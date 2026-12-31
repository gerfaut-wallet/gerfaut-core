//! Encrypted persistence: one vault file holding everything.
//!
//! The vault is a single encrypted file (see [`cipher`]) containing the
//! wallet list, per-wallet chain state (BDK change sets, address-watch
//! state), and settings. The whole payload is rewritten atomically on
//! each save — no partial-write states to reason about, and the file is
//! unreadable at rest without the key. The price is a save that grows
//! with the wallets: a BDK change set keeps every transaction, and a
//! setting toggled rewrites them all.

pub mod cipher;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::broadcast::{RECENT_BROADCASTS, RecentBroadcast};
use crate::chain::BackendConfig;
use crate::chain::tor::TorSettings;
use crate::error::VaultError;
use crate::lock::AppLock;
use crate::network::Network;
use crate::prefs::Preferences;
use crate::price::{DollarRates, PriceQuote};
use crate::timelock::{TimelockAlerts, TimelockMarks};
use crate::updates::UpdateRecord;
use crate::wallet::AddressWatchState;
use crate::wallet::meta::StoredMeta;

pub use cipher::VaultKey;

/// Current payload schema version. A build refuses a vault of a later
/// version rather than read it without the fields it does not know and
/// write it back without them, so the version goes up with every field
/// whose loss costs something, not only with a breaking change. An
/// earlier version is read as it is, new fields at their defaults, and
/// written back as the current one; a migration that needs more goes in
/// [`Vault::load`]. A field an earlier build wrote and this one no
/// longer has is skipped as the payload is read, and left out of the
/// next save.
const PAYLOAD_VERSION: u32 = 3;

/// One wallet and its chain state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletRecord {
    pub meta: StoredMeta,
    /// Aggregate BDK change set for descriptor wallets. The full wallet
    /// state reloads from this alone.
    #[serde(default)]
    pub changeset: Option<bdk_wallet::ChangeSet>,
    /// State of single-address wallets.
    #[serde(default, serialize_with = "address_state_as_stored")]
    pub address_state: Option<AddressWatchState>,
    /// What was said and muted of its near timelocks, on this device:
    /// absent while nothing was, and from vaults written before.
    #[serde(default, skip_serializing_if = "TimelockMarks::is_empty")]
    pub(crate) timelocks: TimelockMarks,
    /// The tip of the last sync before a restore brought in receive
    /// addresses another device handed out: what those received by then
    /// is history, not news. Absent once a sync read them all, and from
    /// vaults written before; an earlier build that drops it announces
    /// those payments, nothing worse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) caught_up_at: Option<u32>,
    /// The last sync that read every script of the wallet, which the
    /// stamp of its last sync does not tell: the live watch reads only
    /// the scripts that moved. Absent until one did, and from vaults
    /// written before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) whole_read: Option<WholeRead>,
}

/// When a sync read a wallet from end to end. What it did not find was
/// not there when it began; what the server learned while it ran may be
/// missing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WholeRead {
    /// When it began, unix seconds.
    pub from: u64,
    /// When it ended.
    pub to: u64,
    /// The height of the last block it read.
    pub tip_height: u32,
}

/// A watched address as the vault keeps it: with two totals that vaults
/// of the first version carried, written as zero. No build reads them
/// any more, but a build of that version requires them, and reads the
/// whole payload before its version: without them, it would call a
/// vault of a later build corrupted instead of refusing it as one.
fn address_state_as_stored<S: serde::Serializer>(
    state: &Option<AddressWatchState>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Stored<'a> {
        #[serde(flatten)]
        state: &'a AddressWatchState,
        funded_sats: u64,
        spent_sats: u64,
    }
    state
        .as_ref()
        .map(|state| Stored {
            state,
            funded_sats: 0,
            spent_sats: 0,
        })
        .serialize(serializer)
}

/// Global settings stored in the vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    /// The workspace network: which wallets are shown and what network
    /// new imports default to.
    pub active_network: Network,
    /// Backend configuration, per network.
    #[serde(default)]
    pub backends: BTreeMap<Network, BackendConfig>,
    /// Gap limit shared by every wallet: how far past the last used
    /// address syncs scan, and where the apps warn on Receive.
    #[serde(default = "default_gap_limit")]
    pub gap_limit: u32,
    /// Small preferences of one app (theme, sidebar, welcome tour, ...)
    /// kept in the same encrypted file so nothing leaks in plain
    /// preference stores. Keys are namespaced by the apps. What both
    /// apps keep with the same meaning is in [`Self::preferences`].
    #[serde(default)]
    pub app_prefs: BTreeMap<String, String>,
    /// Electrum certificates the user accepted, by `host:port`. An
    /// entry is added only by an explicit acceptance, and a server whose
    /// certificate stops matching its entry is refused, never trusted
    /// again silently.
    #[serde(default)]
    pub electrum_certs: BTreeMap<String, String>,
    /// The PIN or password asked before the interface shows, when the
    /// user set one. Its hash lives here, in the encrypted file, so a
    /// plain preference store never learns it exists.
    #[serde(default)]
    pub app_lock: Option<AppLock>,
    /// How `.onion` backends are reached. Vaults written before it
    /// existed read as the default, the system Tor first.
    #[serde(default)]
    pub tor: TorSettings,
    /// The preferences both apps keep with the same meaning. A vault
    /// written before they had a record of their own kept them among
    /// [`Self::app_prefs`], and they are taken from there when it is
    /// read: see [`crate::prefs`].
    #[serde(default)]
    pub preferences: Preferences,
    /// The alerts about timelocks that come near, for every wallet:
    /// absent while they are the defaults, nothing shown, and from
    /// vaults written before.
    #[serde(default, skip_serializing_if = "TimelockAlerts::is_default")]
    pub timelock_alerts: TimelockAlerts,
    /// The public server the backend of a network names and this build
    /// no longer offers, by network: its name, as the settings screen
    /// says it. The syncs of that network spread over the public
    /// servers until another is chosen ([`crate::chain::endpoints`]).
    /// Read from [`Self::backends`] in what
    /// [`crate::WalletManager::settings`] answers, never stored: absent
    /// when no network names one.
    #[serde(
        default,
        skip_deserializing,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub retired_servers: BTreeMap<Network, String>,
}

fn default_gap_limit() -> u32 {
    crate::wallet::meta::DEFAULT_GAP_LIMIT
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            active_network: Network::Mainnet,
            backends: BTreeMap::new(),
            gap_limit: default_gap_limit(),
            app_prefs: BTreeMap::new(),
            electrum_certs: BTreeMap::new(),
            app_lock: None,
            tor: TorSettings::default(),
            preferences: Preferences::default(),
            timelock_alerts: TimelockAlerts::default(),
            retired_servers: BTreeMap::new(),
        }
    }
}

impl Settings {
    /// Backend for a network, falling back to the public default.
    pub fn backend_for(&self, network: Network) -> BackendConfig {
        self.backends.get(&network).cloned().unwrap_or_default()
    }

    /// The settings with [`Self::retired_servers`] read from the
    /// backends.
    pub(crate) fn with_retired_servers(mut self) -> Self {
        self.retired_servers = self
            .backends
            .iter()
            .filter_map(|(network, config)| Some((*network, config.retired_server(*network)?)))
            .collect();
        self
    }
}

/// How far a transaction had come when it was announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxStage {
    /// Seen, not yet in a block.
    Mempool,
    /// In a block.
    Confirmed,
    /// An incoming payment announced at the [`TxStage::Mempool`] stage
    /// left the mempool, and nothing the wallet holds pays nearly as
    /// much in its place: the sender replaced it with a transaction
    /// that pays elsewhere, or pays the wallet much less, or pays only
    /// for another payment it replaced too, or it was evicted. The money
    /// it announced is not coming, unless it is broadcast again, in which
    /// case its confirmation is announced as usual.
    Dropped,
}

/// One announcement already made: see
/// [`crate::WalletManager::claim_announcements`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Announced {
    /// The wallet it was made for: a transaction between two watched
    /// wallets is news for each. Empty in a record written before
    /// announcements were kept by wallet, which then stands for every
    /// wallet, so that nothing it covered is said again.
    #[serde(default)]
    pub wallet_id: String,
    pub txid: String,
    pub stage: TxStage,
    /// The transaction announced first for the same payment, when this
    /// one is a fee bump of it, however many bumps lie between: see
    /// [`crate::live::LiveTx::replaces`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
    /// At the [`TxStage::Mempool`] stage, the payments the app was told
    /// of that this transaction stands for: itself, or those it
    /// replaced and pays for, the largest first. Once another stands for
    /// them, the first is left here. Empty at the other stages, and in a
    /// record written before amounts were kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payments: Vec<AnnouncedPayment>,
}

/// A payment as the app was told of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnouncedPayment {
    /// The transaction it was announced under.
    pub txid: String,
    /// The amount announced, net effect on the wallet, in satoshis.
    pub net_sats: i64,
}

impl Announced {
    /// Whether this record covers an announcement for this wallet.
    pub(crate) fn covers(&self, wallet_id: &str) -> bool {
        self.wallet_id.is_empty() || self.wallet_id == wallet_id
    }
}

/// A transaction a sync found worth announcing, kept until a caller
/// claims it: see [`crate::WalletManager::claim_announcements`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unclaimed {
    pub wallet_id: String,
    pub txid: String,
    /// Net effect on the wallet, in satoshis.
    pub net_sats: i64,
    pub stage: TxStage,
    /// When the sync found it, unix seconds.
    pub found_at: u64,
    /// The transaction announced first for the same payment: see
    /// [`crate::live::LiveTx::replaces`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
}

/// An incoming payment announced as pending that a sync no longer saw,
/// nothing paying the wallet in its place: it is said dropped once a
/// later sync has read its scripts again and not seen it either. See
/// [`crate::live::news`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Vanishing {
    pub wallet_id: String,
    pub txid: String,
    /// The txid the payment was announced under: its own, or the first
    /// one of the payment it is a fee bump of.
    pub told_as: String,
    /// Net effect on the wallet, in satoshis.
    pub net_sats: i64,
    /// The outputs it spends, txid and index: a replacement spends one
    /// of them too.
    pub spends: Vec<(String, u32)>,
    /// When a sync first missed it, unix seconds.
    pub missed_at: u64,
}

/// Everything the vault persists.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPayload {
    pub version: u32,
    pub settings: Settings,
    pub wallets: Vec<WalletRecord>,
    /// What was announced, oldest first, so that no transaction is
    /// announced twice at the same stage by two callers or after a
    /// restart. Absent from vaults written before live alerts.
    #[serde(default)]
    pub announced: Vec<Announced>,
    /// What syncs found worth announcing and nobody has claimed yet,
    /// oldest first. Written with the sync that found it, whoever ran
    /// that sync, so nothing found is lost when that caller announces
    /// nothing.
    #[serde(default)]
    pub unclaimed: Vec<Unclaimed>,
    /// Payments a sync saw vanish, oldest first, waiting for another
    /// sync to say whether they dropped. Absent while there are none, and
    /// from vaults written before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) vanishing: Vec<Vanishing>,
    /// The update check: its setting, when it last went out, and what
    /// it found and the user closed. Apart from the app preferences,
    /// which the apps write as they like: the core decides all of it.
    /// A vault written before reads as the check on, nothing known.
    #[serde(default)]
    pub updates: UpdateRecord,
    /// The transactions this app broadcast, newest first, one per txid
    /// and [`RECENT_BROADCASTS`] at most. Absent while there are none,
    /// and from vaults written before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) broadcasts: Vec<RecentBroadcast>,
    /// The last fiat price a source gave, in the currency in use, so a
    /// restart without network still has one to show. Absent until a
    /// price was had, and from vaults written before; one this version
    /// cannot read (a newer currency, a source that left) is let go.
    #[serde(
        default,
        deserialize_with = "readable_quote",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) price: Option<PriceQuote>,
    /// The exchange rates last had, for a price in a currency converted
    /// from the dollar. Absent and let go like the price above.
    #[serde(
        default,
        deserialize_with = "readable_rates",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) dollar_rates: Option<DollarRates>,
}

/// A stored quote, or none when it cannot be read: losing it costs a
/// price on screen until the source answers, never the vault.
fn readable_quote<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<PriceQuote>, D::Error> {
    let stored = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(stored
        .and_then(|value| serde_json::from_value::<PriceQuote>(value).ok())
        .filter(|quote| quote.rate.is_finite() && quote.rate > 0.0))
}

/// The stored rates, or none when they cannot be read, as with
/// [`readable_quote`].
fn readable_rates<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<DollarRates>, D::Error> {
    let stored = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(stored
        .and_then(|value| serde_json::from_value::<DollarRates>(value).ok())
        .filter(DollarRates::is_sound))
}

impl Default for VaultPayload {
    fn default() -> Self {
        VaultPayload {
            version: PAYLOAD_VERSION,
            settings: Settings::default(),
            wallets: Vec::new(),
            announced: Vec::new(),
            unclaimed: Vec::new(),
            vanishing: Vec::new(),
            updates: UpdateRecord::default(),
            broadcasts: Vec::new(),
            price: None,
            dollar_rates: None,
        }
    }
}

impl VaultPayload {
    /// Puts a transaction just sent at the head of the recent
    /// broadcasts, in place of an earlier record of the same txid, and
    /// lets the oldest go past [`RECENT_BROADCASTS`].
    pub(crate) fn remember_broadcast(&mut self, sent: RecentBroadcast) {
        self.broadcasts.retain(|kept| kept.txid != sent.txid);
        self.broadcasts.insert(0, sent);
        self.broadcasts.truncate(RECENT_BROADCASTS);
    }

    /// Takes in the broadcasts an app kept under [`APP_BROADCASTS`]
    /// before the vault kept them itself, after those it already holds,
    /// and removes the preference: whether there was one. An entry that
    /// does not read, or whose bytes are not the transaction its txid
    /// names, stays out.
    fn adopt_app_broadcasts(&mut self) -> bool {
        let Some(raw) = self.settings.app_prefs.remove(APP_BROADCASTS) else {
            return false;
        };
        let entries: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap_or_default();
        for entry in entries {
            if self.broadcasts.len() >= RECENT_BROADCASTS {
                break;
            }
            let Ok(entry) = serde_json::from_value::<RecentBroadcast>(entry) else {
                continue;
            };
            if entry.holds_together() && !self.broadcasts.iter().any(|kept| kept.txid == entry.txid)
            {
                self.broadcasts.push(entry);
            }
        }
        true
    }
}

/// What earlier builds kept in the settings and this one no longer
/// has: the Premium account, its key and device tokens among it. Read
/// only to know whether a vault still holds it.
#[derive(Deserialize)]
struct Retired {
    #[serde(default)]
    premium: Option<serde::de::IgnoredAny>,
}

/// Whether the settings, as written, hold the record of the preferences
/// both apps keep. A vault written before it existed kept them among the
/// app preferences, where they are taken from once: see
/// [`crate::prefs`].
#[derive(Deserialize)]
struct Recorded {
    #[serde(default)]
    preferences: Option<serde::de::IgnoredAny>,
}

/// The app preferences earlier builds kept under keys that start with
/// these, which nothing reads any more and which leave the vault at the
/// open: the ones kept for that account, the ntfy topic of each of its
/// channels among them, and the ones the desktop (`update.`) and Android
/// (`updates.`) kept for the update check, which the vault now keeps in
/// a record of its own.
const RETIRED_PREFS: [&str; 3] = ["premium.", "update.", "updates."];

/// The app preference the recent broadcasts were kept under, as a JSON
/// list, before the vault kept them: see
/// [`VaultPayload::adopt_app_broadcasts`].
const APP_BROADCASTS: &str = "broadcast.recent";

/// Handle on the vault file. Owns the key material, and the exclusive
/// lock that keeps every other opener out while it lives.
pub struct Vault {
    path: PathBuf,
    key: VaultKey,
    /// The open lock file, locked. Dropping it releases the lock, and
    /// so does the death of the process, however it dies. `None` when
    /// the file system cannot lock at all, or the lock file cannot be
    /// opened.
    lock: Option<std::fs::File>,
    /// Makes every save fail, so a test can meet a full disk.
    #[cfg(test)]
    fail_saves: std::sync::atomic::AtomicBool,
}

impl Vault {
    /// Opens an existing vault or creates an empty one at `path`.
    ///
    /// The vault is locked first, so no other process, and no other
    /// open in this one, can read or write it until this handle is
    /// dropped. A vault already open elsewhere is refused with
    /// [`VaultError::AlreadyOpen`] before anything is read.
    ///
    /// Creation writes the file immediately so that a wrong permission
    /// or path fails now, not at the first save.
    pub fn open_or_create(
        path: impl Into<PathBuf>,
        key: VaultKey,
    ) -> Result<(Self, VaultPayload), VaultError> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            create_owner_only_dir(parent)?;
        }
        let lock = acquire_lock(&lock_path(&path))?;
        let vault = Vault {
            path,
            key,
            lock,
            #[cfg(test)]
            fail_saves: std::sync::atomic::AtomicBool::new(false),
        };
        // Nobody else writes here now: whatever temporary file is left
        // was abandoned by a save that never finished. Unlocked, another
        // copy of the app may be halfway through a save of its own, and
        // its file is left alone.
        if vault.lock.is_some() {
            vault.remove_stale_temporaries();
        }
        // Only a vault that is certainly absent is created: one that
        // cannot be looked at (a permission, a storage error) fails the
        // open rather than being replaced by an empty one.
        if vault.path.try_exists()? {
            // A vault an earlier build created with the default mode is
            // closed to others now, not at the next save, which a vault
            // that is only read may not see for weeks. One that cannot
            // be changed, on a file system without modes, opens all the
            // same.
            #[cfg(unix)]
            if let Err(error) = keep_to_owner(&vault.path) {
                log::warn!("the vault could not be made its owner's alone: {error}");
            }
            let (payload, retired) = vault.read()?;
            // What earlier builds kept and this one dropped, secrets
            // among it, leaves the file now rather than at the next
            // change. Only under the lock: unlocked, another copy of the
            // app may be saving too. A save that fails leaves it to the
            // next one, and the vault opens all the same.
            if retired
                && vault.lock.is_some()
                && let Err(error) = vault.save(&payload)
            {
                log::warn!(
                    "the vault could not be written back without its retired fields: {}",
                    error.code()
                );
            }
            Ok((vault, payload))
        } else {
            let payload = VaultPayload::default();
            vault.save(&payload)?;
            Ok((vault, payload))
        }
    }

    /// Reads and decrypts the whole payload. Its version is read first,
    /// alone: a later build may give a field another shape, and its
    /// vault is one to refuse as newer, not one to call corrupted.
    pub fn load(&self) -> Result<VaultPayload, VaultError> {
        self.read().map(|(payload, _)| payload)
    }

    /// [`Self::load`], and whether the file still holds what earlier
    /// builds kept and this one dropped or keeps elsewhere: see
    /// [`Retired`], [`RETIRED_PREFS`] and [`APP_BROADCASTS`]. The payload
    /// comes without any of them.
    fn read(&self) -> Result<(VaultPayload, bool), VaultError> {
        #[derive(Deserialize)]
        struct Head<'a> {
            version: u32,
            /// As written: in a vault of a later build it may have
            /// another shape.
            #[serde(borrow, default)]
            settings: Option<&'a serde_json::value::RawValue>,
        }
        let file = std::fs::read(&self.path)?;
        let plaintext = cipher::unseal(&file, &self.key)?;
        let corrupted = |e: serde_json::Error| VaultError::CorruptedPayload(e.to_string());
        let Head { version, settings } = serde_json::from_slice(&plaintext).map_err(corrupted)?;
        if version > PAYLOAD_VERSION {
            return Err(VaultError::UnsupportedVersion(version.min(255) as u8));
        }
        let retired = settings.is_some_and(|settings| {
            serde_json::from_str::<Retired>(settings.get())
                .is_ok_and(|retired| retired.premium.is_some())
        });
        let unrecorded = settings.is_some_and(|settings| {
            serde_json::from_str::<Recorded>(settings.get())
                .is_ok_and(|recorded| recorded.preferences.is_none())
        });
        let mut payload: VaultPayload = serde_json::from_slice(&plaintext).map_err(corrupted)?;
        payload.version = PAYLOAD_VERSION;
        if unrecorded {
            let settings = &mut payload.settings;
            settings.preferences = crate::prefs::adopt(&mut settings.app_prefs);
        }
        let prefs = &mut payload.settings.app_prefs;
        let before = prefs.len();
        prefs.retain(|key, _| !RETIRED_PREFS.iter().any(|retired| key.starts_with(retired)));
        let retired = retired || prefs.len() < before;
        // Taken in once: the vault written back without the preference
        // is one no later open reads it from.
        let retired = payload.adopt_app_broadcasts() || retired;
        Ok((payload, retired))
    }

    /// Encrypts and writes the whole payload, atomically: the new file
    /// is written and flushed to disk next to the old one, then swapped
    /// in with a rename, so neither a crash mid-write nor a power loss
    /// right after the rename can leave a truncated vault. Each save
    /// writes to a temporary file of its own, removed if the save fails.
    pub fn save(&self, payload: &VaultPayload) -> Result<(), VaultError> {
        #[cfg(test)]
        if self.fail_saves.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(VaultError::Io(std::io::Error::other("saves fail")));
        }
        let plaintext =
            serde_json::to_vec(payload).map_err(|e| VaultError::CorruptedPayload(e.to_string()))?;
        let sealed = cipher::seal(&plaintext, &self.key)?;
        let tmp = self.temporary_path();
        let written = write_then_swap(&tmp, &sealed, &self.path);
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written?;
        // Persist the rename itself where the platform allows it.
        #[cfg(unix)]
        if let Some(parent) = self.path.parent()
            && let Ok(dir) = std::fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    /// The vault file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Makes every later save fail, or succeed again.
    #[cfg(test)]
    pub(crate) fn fail_saves(&self, fail: bool) {
        self.fail_saves
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    /// `gerfaut.vault.<random>.tmp` beside `gerfaut.vault`: a name no
    /// other save picks.
    fn temporary_path(&self) -> PathBuf {
        let mut name = self.file_name();
        name.push(format!(".{:016x}{TEMP_SUFFIX}", rand::random::<u64>()));
        self.path.with_file_name(name)
    }

    fn file_name(&self) -> std::ffi::OsString {
        self.path.file_name().unwrap_or_default().to_owned()
    }

    /// Removes the temporary files of saves that never finished: those
    /// named after this vault, and the one fixed name older builds used.
    /// Only files, and never the vault or its lock.
    fn remove_stale_temporaries(&self) {
        let prefix = {
            let mut prefix = self.file_name();
            prefix.push(".");
            prefix.to_string_lossy().into_owned()
        };
        let legacy = self.path.with_extension("tmp");
        let dir = match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let ours = name.starts_with(&prefix) && name.ends_with(TEMP_SUFFIX);
            let is_file = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
            if is_file && (ours || entry.path() == legacy) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// What ends the name of a vault's temporary file.
const TEMP_SUFFIX: &str = ".tmp";

/// `gerfaut.vault.lock` beside `gerfaut.vault`. It stays on disk after
/// the vault is closed: the lock lives in the open file, not in the
/// file's existence, and removing it would only let two openers lock
/// two different files.
fn lock_path(vault: &Path) -> PathBuf {
    let mut name = vault.file_name().unwrap_or_default().to_owned();
    name.push(".lock");
    vault.with_file_name(name)
}

/// Takes the exclusive lock on the lock file, without waiting.
///
/// The lock is advisory and belongs to the open file: flock on Unix and
/// Android, where a second open of the same file conflicts even within
/// one process, and LockFileEx on Windows, which behaves the same. The
/// system drops it when the file is closed or the process dies, so a
/// crash never leaves a vault that cannot be opened again.
///
/// A lock file that cannot be written, left read-only by a copy or a
/// restore, is locked through a handle that only reads it. A file
/// system that cannot lock at all (some network and FUSE mounts), or a
/// lock file that cannot be opened at all (a read-only directory, a
/// full disk on the first open after an upgrade), gets the vault
/// unlocked, as every earlier build had it, rather than no vault: that
/// is logged, and one copy of the app per data directory is then up to
/// the user.
fn acquire_lock(path: &Path) -> Result<Option<std::fs::File>, VaultError> {
    let opened = owner_only(
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false),
    )
    .open(path)
    .or_else(|_| std::fs::File::open(path));
    let file = match opened {
        Ok(file) => file,
        Err(error) => {
            log::warn!("the vault lock file cannot be opened, opening the vault unlocked: {error}");
            return Ok(None);
        }
    };
    match fs4::FileExt::try_lock(&file) {
        Ok(()) => Ok(Some(file)),
        Err(fs4::TryLockError::WouldBlock) => Err(VaultError::AlreadyOpen),
        Err(fs4::TryLockError::Error(error)) => {
            log::warn!("the vault cannot be locked here, opening it unlocked: {error}");
            Ok(None)
        }
    }
}

/// Writes `bytes` to the new file `tmp`, flushes them to disk, and
/// renames `tmp` over `target`.
fn write_then_swap(tmp: &Path, bytes: &[u8], target: &Path) -> std::io::Result<()> {
    {
        use std::io::Write;
        let mut file =
            owner_only(std::fs::OpenOptions::new().write(true).create_new(true)).open(tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    rename_over(tmp, target)
}

/// Renames `from` over `to`. On Windows a rename fails for as long as
/// something else holds either file open without delete sharing: a
/// virus scanner or an indexer reading the temporary file just written,
/// a backup tool reading the vault. It is tried again a few times,
/// 310 ms in all, before giving up.
pub(crate) fn rename_over(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        rename_waiting(from, to, std::thread::sleep)
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to)
    }
}

/// [`rename_over`] on Windows, `wait` taking each pause between two
/// tries.
#[cfg(windows)]
fn rename_waiting(
    from: &Path,
    to: &Path,
    mut wait: impl FnMut(std::time::Duration),
) -> std::io::Result<()> {
    let mut delay = std::time::Duration::from_millis(10);
    for _ in 0..5 {
        match std::fs::rename(from, to) {
            Err(e) if held_by_another(&e) => {
                wait(delay);
                delay *= 2;
            }
            other => return other,
        }
    }
    std::fs::rename(from, to)
}

/// Whether a rename failed only because another program holds one of
/// the files: access denied when it is the target, a sharing or lock
/// violation (32, 33) when it is the source, which the standard library
/// leaves uncategorized.
#[cfg(windows)]
fn held_by_another(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(error.raw_os_error(), Some(32 | 33))
}

/// `options`, set so that a file they create is its owner's alone on
/// Unix: the one rule for every file Gerfaut writes about the wallets,
/// the vault and its neighbours here, and the exports and backups an
/// app saves where the person asks. The vault is sealed, but its size,
/// its dates and the record of failed unlocks next to it are nobody
/// else's business on a machine with several accounts, and an export
/// is not sealed at all. A file that already exists keeps its mode.
/// Windows has no mode to give: a file there takes the access list of
/// its folder, which in the profile is already the user's alone.
pub fn owner_only(options: &mut std::fs::OpenOptions) -> &mut std::fs::OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Takes from a file every right of its group and of everyone else,
/// and leaves its owner's as they are. Nothing when there were none.
/// Only a regular file at that very name: it is opened without
/// following a link, and without waiting on a pipe, then held to be the
/// file the name points at, and the mode is set on the file opened.
#[cfg(unix)]
fn keep_to_owner(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        // A link at that name, refused by `O_NOFOLLOW`.
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Ok(()),
        Err(error) => return Err(error),
    };
    let opened = file.metadata()?;
    let seen = std::fs::symlink_metadata(path)?;
    if !opened.file_type().is_file() || (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
        return Ok(());
    }
    let mode = opened.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        file.set_permissions(std::fs::Permissions::from_mode(mode & 0o700))?;
    }
    Ok(())
}

/// Creates `dir` so that only its owner may list or enter it on Unix,
/// with whatever parents it lacks. The parents are created the usual
/// way, since `~/.local/share` is not the app's to close, and a
/// directory already there is left as it is: it may be one the user
/// picked.
pub(crate) fn create_owner_only_dir(dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg_attr(
        not(unix),
        allow(unused_mut, reason = "only unix sets a mode on the builder")
    )]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        created => created,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::{RecognizedKind, ScriptKind};
    use crate::wallet::meta::{CachedTotals, DEFAULT_GAP_LIMIT, WalletIcon, WalletKind};

    fn key() -> VaultKey {
        VaultKey::Raw([42u8; 32])
    }

    fn sample_meta() -> StoredMeta {
        StoredMeta {
            id: "0000-test".to_owned(),
            name: "Cold storage".to_owned(),
            icon: WalletIcon::default(),
            network: Network::Signet,
            kind: WalletKind::Descriptors {
                external: "wpkh(xpub.../0/*)#checksum".to_owned(),
                internal: None,
                script: ScriptKind::Segwit,
            },
            recognized_as: RecognizedKind::Descriptor,
            created_at: 1_755_000_000,
            scan_gap: DEFAULT_GAP_LIMIT,
            labels: Default::default(),
            last_sync: None,
            last_failure: None,
            complete_at: None,
            cached: CachedTotals::default(),
            live_pinned: false,
            timelock_alerts: Default::default(),
        }
    }

    #[test]
    fn create_load_save_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");

        let (vault, mut payload) = Vault::open_or_create(&path, key()).unwrap();
        assert!(path.exists(), "creation writes the file immediately");
        assert!(payload.wallets.is_empty());

        payload.wallets.push(WalletRecord {
            meta: sample_meta(),
            changeset: None,
            address_state: None,
            timelocks: Default::default(),
            caught_up_at: None,
            whole_read: None,
        });
        payload.settings.active_network = Network::Signet;
        vault.save(&payload).unwrap();
        drop(vault);

        let (_, reloaded) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(reloaded.wallets.len(), 1);
        assert_eq!(reloaded.wallets[0].meta.name, "Cold storage");
        assert_eq!(reloaded.settings.active_network, Network::Signet);
    }

    /// A vault of an earlier version opens and is written back as the
    /// current one, so that a build older than this one refuses it
    /// instead of dropping what it cannot read; a later one is refused
    /// here for the same reason.
    #[test]
    fn a_vault_is_written_back_at_the_current_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let written_at = |version: u32| {
            let payload = VaultPayload {
                version,
                ..VaultPayload::default()
            };
            let sealed = cipher::seal(&serde_json::to_vec(&payload).unwrap(), &key()).unwrap();
            std::fs::write(&path, sealed).unwrap();
        };

        written_at(1);
        let (vault, payload) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(payload.version, PAYLOAD_VERSION);
        vault.save(&payload).unwrap();
        assert_eq!(vault.load().unwrap().version, PAYLOAD_VERSION);
        drop(vault);

        written_at(PAYLOAD_VERSION + 1);
        assert!(matches!(
            Vault::open_or_create(&path, key()),
            Err(VaultError::UnsupportedVersion(4))
        ));

        // A later build that gave a field another shape: still a newer
        // vault, not a corrupted one.
        let reshaped = serde_json::json!({
            "version": PAYLOAD_VERSION + 1,
            "settings": "of another shape",
            "wallets": {},
        });
        let sealed = cipher::seal(&serde_json::to_vec(&reshaped).unwrap(), &key()).unwrap();
        std::fs::write(&path, sealed).unwrap();
        assert!(matches!(
            Vault::open_or_create(&path, key()),
            Err(VaultError::UnsupportedVersion(4))
        ));
    }

    /// A build of the first version reads the whole payload before its
    /// version, a watched address with the two totals it requires: it
    /// reads a vault of this build that far, and refuses it for its
    /// version, never as a corrupted one. This build reads it back as
    /// it was.
    #[test]
    fn a_first_version_build_reaches_the_version_of_a_vault() {
        #[derive(Deserialize)]
        struct FirstAddressState {
            tip_height: u32,
            funded_sats: u64,
            spent_sats: u64,
        }
        #[derive(Deserialize)]
        struct FirstRecord {
            address_state: Option<FirstAddressState>,
        }
        #[derive(Deserialize)]
        struct FirstPayload {
            version: u32,
            wallets: Vec<FirstRecord>,
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let (vault, mut payload) = Vault::open_or_create(&path, key()).unwrap();
        payload.wallets.push(WalletRecord {
            meta: sample_meta(),
            changeset: None,
            address_state: Some(AddressWatchState {
                tip_height: 7,
                ..AddressWatchState::default()
            }),
            timelocks: Default::default(),
            caught_up_at: None,
            whole_read: None,
        });
        vault.save(&payload).unwrap();

        let plaintext = cipher::unseal(&std::fs::read(&path).unwrap(), &key()).unwrap();
        let first: FirstPayload = serde_json::from_slice(&plaintext).unwrap();
        assert!(first.version > 1);
        let state = first.wallets[0].address_state.as_ref().unwrap();
        assert_eq!(
            (state.tip_height, state.funded_sats, state.spent_sats),
            (7, 0, 0)
        );
        assert_eq!(
            vault.load().unwrap().wallets[0].address_state,
            payload.wallets[0].address_state
        );
    }

    /// The plaintext of a vault an earlier build wrote at version 2,
    /// field for field, with the Premium account it kept in the
    /// settings: the account key, this device's token, a connection and
    /// a key change still unanswered, the tokens of past connections,
    /// and the ntfy topic of a channel among the app preferences.
    const VAULT_WITH_PREMIUM: &str = r#"{
        "version": 2,
        "settings": {
            "active_network": "signet",
            "backends": {},
            "gap_limit": 42,
            "app_prefs": {
                "desktop.theme": "dark",
                "premium.ntfy.0b9e2d4c-7a1f-4e63-9c58-2f0d1b3a6e7c": "gerfaut-q8Zr3vLmT1xKpW2n"
            },
            "electrum_certs": {},
            "app_lock": null,
            "tor": {"mode": "auto", "socks_proxy": null},
            "premium": {
                "key": "abcdefghijkmnpqr",
                "certificate": "certificate.signature",
                "watched": [{"wallet_id": "0000-test", "consented_at": 1790000000}],
                "acknowledged_offline_until": 1790000100,
                "pending_unwatch": ["1111-gone"],
                "pending_unwatch_account": "abababababababababababababababababababababababababababababababab",
                "device": {
                    "id": "0f3b7c2e-1a2b-4c3d-8e9f-a0b1c2d3e4f5",
                    "token": "gdt1_q83vEjRWeJC6ze8SNFZ4kLrN7xI0VniQus3vEjRWeJA",
                    "connected_at": 1790000000
                },
                "disconnected": false,
                "disconnected_reason": "too many devices",
                "key_saved": true,
                "checklist_hidden": true,
                "announced_devices": ["d2"],
                "pending_connect": {
                    "key": "abcdefghijkmnpqr",
                    "token": "gdt1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "platform": "linux"
                },
                "pending_key": "stuvwxyz23456789",
                "pending_logouts": ["gdt1_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"]
            }
        },
        "wallets": [{
            "meta": {
                "id": "0000-test",
                "name": "Cold storage",
                "icon": "wallet",
                "network": "signet",
                "kind": {
                    "type": "descriptors",
                    "external": "wpkh(xpub.../0/*)#checksum",
                    "internal": null,
                    "script": "segwit"
                },
                "recognized_as": "descriptor",
                "created_at": 1755000000,
                "gap_limit": 20,
                "scan_gap": 20,
                "labels": {},
                "last_sync": null,
                "cached": {
                    "balance": {
                        "confirmed": 0,
                        "trusted_pending": 0,
                        "untrusted_pending": 0,
                        "immature": 0,
                        "total": 0,
                        "pending_net_sats": null
                    },
                    "tx_count": 0
                }
            },
            "changeset": null,
            "address_state": null
        }],
        "announced": [],
        "unclaimed": []
    }"#;

    /// Whether the vault at `path` still holds any of that account: its
    /// section, a preference kept for it, or one of its secrets.
    fn holds_premium(path: &Path) -> bool {
        let plaintext = cipher::unseal(&std::fs::read(path).unwrap(), &key()).unwrap();
        let stored: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
        let text = String::from_utf8(plaintext).unwrap();
        stored["settings"].get("premium").is_some()
            || text.contains("\"premium.")
            || [
                "abcdefghijkmnpqr",
                "gdt1_",
                "stuvwxyz23456789",
                "gerfaut-q8Zr3vLmT1xKpW2n",
            ]
            .iter()
            .any(|secret| text.contains(secret))
    }

    /// A vault with a Premium account opens with everything else as it
    /// was, and the account is gone from the vault once it is saved.
    #[test]
    fn a_vault_with_premium_opens_without_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let sealed = cipher::seal(VAULT_WITH_PREMIUM.as_bytes(), &key()).unwrap();
        std::fs::write(&path, sealed).unwrap();
        assert!(holds_premium(&path));

        let (vault, payload) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(payload.version, PAYLOAD_VERSION);
        assert_eq!(payload.settings.active_network, Network::Signet);
        assert_eq!(payload.settings.gap_limit, 42);
        // The ordinary preference stays, alone.
        assert_eq!(
            payload.settings.app_prefs,
            BTreeMap::from([("desktop.theme".to_owned(), "dark".to_owned())])
        );
        assert_eq!(payload.wallets.len(), 1);
        assert_eq!(payload.wallets[0].meta.name, "Cold storage");
        // Gone from the file at the open, before any change is saved.
        assert!(!holds_premium(&path));

        vault.save(&payload).unwrap();
        assert!(!holds_premium(&path));
        drop(vault);
        let (_, reloaded) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(reloaded.wallets[0].meta.id, "0000-test");
        assert_eq!(reloaded.settings.gap_limit, 42);
        assert_eq!(reloaded.settings.app_prefs["desktop.theme"], "dark");
    }

    /// A vault that holds a preference kept for that account and no
    /// section of it is written back without the preference all the
    /// same, and a preference that only looks like one stays.
    #[test]
    fn a_vault_with_premium_preferences_alone_opens_without_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let mut stored: serde_json::Value = serde_json::from_str(VAULT_WITH_PREMIUM).unwrap();
        let settings = stored["settings"].as_object_mut().unwrap();
        settings.remove("premium");
        settings["app_prefs"]["premiums.note"] = "kept".into();
        let sealed = cipher::seal(stored.to_string().as_bytes(), &key()).unwrap();
        std::fs::write(&path, sealed).unwrap();
        assert!(holds_premium(&path));

        let (_, payload) = Vault::open_or_create(&path, key()).unwrap();
        assert!(!holds_premium(&path));
        let plaintext = cipher::unseal(&std::fs::read(&path).unwrap(), &key()).unwrap();
        let written: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
        assert_eq!(
            written["settings"]["app_prefs"],
            serde_json::json!({"desktop.theme": "dark", "premiums.note": "kept"})
        );
        assert_eq!(payload.settings.app_prefs.len(), 2);
    }

    /// What both apps kept for the update check among the app
    /// preferences, before the vault had a record of it, leaves the file
    /// at the open, and a preference that only looks like one stays.
    #[test]
    fn a_vault_with_update_preferences_opens_without_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let mut stored: serde_json::Value = serde_json::from_str(VAULT_WITH_PREMIUM).unwrap();
        let settings = stored["settings"].as_object_mut().unwrap();
        settings.remove("premium");
        let prefs = &mut settings["app_prefs"];
        prefs
            .as_object_mut()
            .unwrap()
            .retain(|key, _| key == "desktop.theme");
        prefs["update.auto"] = "0".into();
        prefs["update.checked_at"] = "1790000000".into();
        prefs["update.dismissed"] = "0.2.0".into();
        prefs["updates.auto"] = "1".into();
        prefs["updates.latest"] = "9.9.9".into();
        prefs["updated.note"] = "kept".into();
        let sealed = cipher::seal(stored.to_string().as_bytes(), &key()).unwrap();
        std::fs::write(&path, sealed).unwrap();

        let (vault, payload) = Vault::open_or_create(&path, key()).unwrap();
        let kept = serde_json::json!({"desktop.theme": "dark", "updated.note": "kept"});
        assert_eq!(
            serde_json::to_value(&payload.settings.app_prefs).unwrap(),
            kept
        );
        // Gone from the file at the open, before any change is saved.
        let written = |path: &Path| -> serde_json::Value {
            let plaintext = cipher::unseal(&std::fs::read(path).unwrap(), &key()).unwrap();
            serde_json::from_slice(&plaintext).unwrap()
        };
        assert_eq!(written(&path)["settings"]["app_prefs"], kept);
        assert_eq!(payload.updates, UpdateRecord::default());
        drop(vault);
        let (_, reloaded) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(reloaded.settings.app_prefs, payload.settings.app_prefs);
    }

    /// The last price is read back with its currency, source and time;
    /// one this version cannot read (a newer currency, a source that
    /// left, a broken rate) is let go, and the vault opens all the same.
    #[test]
    fn a_stored_price_is_read_back_or_let_go() {
        let quote = PriceQuote {
            rate: 84_000.5,
            currency: crate::price::FiatCurrency::Eur,
            source: crate::price::PriceSource::MempoolSpace,
            at: 1_800_000_000,
        };
        let opened = |price: serde_json::Value| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("gerfaut.vault");
            let mut stored: serde_json::Value = serde_json::from_str(VAULT_WITH_PREMIUM).unwrap();
            stored["price"] = price;
            let sealed = cipher::seal(stored.to_string().as_bytes(), &key()).unwrap();
            std::fs::write(&path, sealed).unwrap();
            let (_, payload) = Vault::open_or_create(&path, key()).unwrap();
            assert_eq!(payload.wallets[0].meta.id, "0000-test");
            payload.price
        };

        assert_eq!(
            opened(serde_json::to_value(&quote).unwrap()),
            Some(quote.clone())
        );
        let mut newer = serde_json::to_value(&quote).unwrap();
        newer["currency"] = "ZZZ".into();
        assert_eq!(opened(newer), None);
        // What a version that asked CoinGecko kept: its price is not
        // shown without the credit it came with.
        let mut left = serde_json::to_value(&quote).unwrap();
        left["source"] = "coingecko".into();
        assert_eq!(opened(left), None);
        let mut broken = serde_json::to_value(&quote).unwrap();
        broken["rate"] = (-1.0).into();
        assert_eq!(opened(broken), None);
        assert_eq!(opened(serde_json::json!("84000")), None);
        assert_eq!(opened(serde_json::Value::Null), None);
    }

    /// The exchange rates are read back the same way, or let go whole:
    /// a rate that is no rate, or a currency only a later version knows.
    #[test]
    fn stored_rates_are_read_back_or_let_go() {
        let opened = |rates: serde_json::Value| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("gerfaut.vault");
            let mut stored: serde_json::Value = serde_json::from_str(VAULT_WITH_PREMIUM).unwrap();
            stored["dollar_rates"] = rates;
            let sealed = cipher::seal(stored.to_string().as_bytes(), &key()).unwrap();
            std::fs::write(&path, sealed).unwrap();
            let (vault, payload) = Vault::open_or_create(&path, key()).unwrap();
            assert_eq!(payload.wallets[0].meta.id, "0000-test");
            vault.save(&payload).unwrap();
            assert_eq!(vault.load().unwrap().dollar_rates, payload.dollar_rates);
            payload.dollar_rates
        };
        let kept = opened(serde_json::json!({"at": 1_800_000_000, "rates": {"inr": 93.4}}));
        let inr = crate::price::FiatCurrency::Inr;
        assert_eq!(kept.unwrap().rate(inr, 1_800_000_000), Some(93.4));
        for unread in [
            serde_json::json!({"at": 1_800_000_000, "rates": {"inr": 0.0}}),
            serde_json::json!({"at": 1_800_000_000, "rates": {"zzz": 2.0}}),
            serde_json::json!([]),
            serde_json::Value::Null,
        ] {
            assert_eq!(opened(unread.clone()), None, "{unread}");
        }
    }

    /// A vault with a Premium account that cannot be written back at the
    /// open, in a directory that takes no new file, opens all the same,
    /// and the account waits for a save that can be made.
    #[cfg(unix)]
    #[test]
    fn a_vault_with_premium_opens_where_it_cannot_be_written() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let sealed = cipher::seal(VAULT_WITH_PREMIUM.as_bytes(), &key()).unwrap();
        std::fs::write(&path, sealed).unwrap();
        std::fs::write(dir.path().join("gerfaut.vault.lock"), b"").unwrap();
        let mode = |mode: u32| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o555);

        let opened = Vault::open_or_create(&path, key());
        let still_there = holds_premium(&path);
        mode(0o755);
        let (vault, payload) = opened.unwrap();
        assert_eq!(payload.wallets[0].meta.name, "Cold storage");
        assert!(still_there);
        vault.save(&payload).unwrap();
        assert!(!holds_premium(&path));
    }

    /// A sent transaction as an app kept it: `n` tells two apart.
    fn sent(n: u8, network: Network) -> RecentBroadcast {
        use crate::testkit::{nowhere, script, transaction};
        let tx = transaction(&[nowhere(n, 0)], &[(&script(n), 50_000)]);
        RecentBroadcast {
            txid: tx.compute_txid().to_string(),
            network,
            hex: bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx),
            backend: "mempool.space".to_owned(),
            at: 1_790_000_000 + u64::from(n),
        }
    }

    /// The last ten broadcasts, every network together, newest first,
    /// and a transaction sent again is moved up rather than listed twice.
    #[test]
    fn the_recent_broadcasts_are_the_last_ten() {
        let mut payload = VaultPayload::default();
        for n in 1..=11 {
            let network = if n % 2 == 0 {
                Network::Signet
            } else {
                Network::Mainnet
            };
            payload.remember_broadcast(sent(n, network));
        }
        let order = |payload: &VaultPayload| -> Vec<u64> {
            payload
                .broadcasts
                .iter()
                .map(|kept| kept.at - 1_790_000_000)
                .collect()
        };
        assert_eq!(order(&payload), [11, 10, 9, 8, 7, 6, 5, 4, 3, 2]);
        payload.remember_broadcast(sent(5, Network::Mainnet));
        assert_eq!(order(&payload), [5, 11, 10, 9, 8, 7, 6, 4, 3, 2]);
    }

    /// The list the apps kept among their preferences is taken in at the
    /// first open, after what the vault holds, and the preference leaves
    /// the file then: no later open reads it again. An entry of the
    /// Android app, which kept no host, comes in with none; one that
    /// does not read, or whose bytes are another transaction, stays out.
    #[test]
    fn the_broadcasts_the_apps_kept_are_taken_in_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let desktop = sent(1, Network::Signet);
        let mut android = serde_json::to_value(sent(2, Network::Mainnet)).unwrap();
        android.as_object_mut().unwrap().remove("backend");
        let mut mismatched = serde_json::to_value(sent(3, Network::Signet)).unwrap();
        mismatched["hex"] = sent(4, Network::Signet).hex.into();
        let kept_already = sent(5, Network::Signet);
        let list = serde_json::json!([
            desktop,
            android,
            {"txid": "ab", "network": "signet"},
            mismatched,
            kept_already,
        ]);
        let mut payload = VaultPayload::default();
        payload.broadcasts.push(kept_already.clone());
        payload
            .settings
            .app_prefs
            .insert("desktop.theme".to_owned(), "dark".to_owned());
        payload
            .settings
            .app_prefs
            .insert(APP_BROADCASTS.to_owned(), list.to_string());
        let sealed = cipher::seal(&serde_json::to_vec(&payload).unwrap(), &key()).unwrap();
        std::fs::write(&path, sealed).unwrap();

        let expected = vec![
            kept_already,
            desktop,
            RecentBroadcast {
                backend: String::new(),
                ..sent(2, Network::Mainnet)
            },
        ];
        let (vault, payload) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(payload.broadcasts, expected);
        assert_eq!(
            payload.settings.app_prefs,
            BTreeMap::from([("desktop.theme".to_owned(), "dark".to_owned())])
        );
        // Gone from the file at the open, before any change is saved.
        let plaintext = cipher::unseal(&std::fs::read(&path).unwrap(), &key()).unwrap();
        assert!(
            !String::from_utf8(plaintext)
                .unwrap()
                .contains(APP_BROADCASTS)
        );
        drop(vault);
        let (_, reopened) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(reopened.broadcasts, expected);
    }

    /// A preference that is no list at all is dropped like any entry
    /// that does not read: the vault opens, with nothing taken in.
    #[test]
    fn an_unreadable_list_of_broadcasts_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let mut payload = VaultPayload::default();
        payload
            .settings
            .app_prefs
            .insert(APP_BROADCASTS.to_owned(), "{not json".to_owned());
        let sealed = cipher::seal(&serde_json::to_vec(&payload).unwrap(), &key()).unwrap();
        std::fs::write(&path, sealed).unwrap();

        let (_, payload) = Vault::open_or_create(&path, key()).unwrap();
        assert!(payload.broadcasts.is_empty());
        assert!(payload.settings.app_prefs.is_empty());
    }

    #[test]
    fn wrong_key_cannot_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        Vault::open_or_create(&path, key()).unwrap();

        let result = Vault::open_or_create(&path, VaultKey::Raw([1u8; 32]));
        assert!(matches!(result, Err(VaultError::WrongKeyOrCorrupted)));
    }

    #[test]
    fn no_tmp_file_left_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let (vault, payload) = Vault::open_or_create(&path, key()).unwrap();
        vault.save(&payload).unwrap();
        vault.save(&payload).unwrap();
        assert_eq!(
            names_in(dir.path()),
            ["gerfaut.vault", "gerfaut.vault.lock"]
        );
    }

    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Two opens of one vault would each save their own copy over the
    /// other's. The second is refused before it reads anything, in this
    /// process as in another, and the vault opens again once the first
    /// handle is gone.
    #[test]
    fn a_vault_opens_once_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let (vault, mut payload) = Vault::open_or_create(&path, key()).unwrap();

        let second = Vault::open_or_create(&path, key());
        assert!(matches!(second, Err(VaultError::AlreadyOpen)));
        // Even with the wrong key: nothing was read to find out.
        let wrong = Vault::open_or_create(&path, VaultKey::Raw([1u8; 32]));
        assert!(matches!(wrong, Err(VaultError::AlreadyOpen)));

        payload.settings.gap_limit = 42;
        vault.save(&payload).unwrap();
        drop(vault);

        let (_, reloaded) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(reloaded.settings.gap_limit, 42);
        // The lock file stays: the lock is in the open file, not in its
        // existence.
        assert!(dir.path().join("gerfaut.vault.lock").exists());
    }

    /// An open that fails, on a wrong key here, lets go of the lock:
    /// the app can set that vault aside and try again.
    #[test]
    fn a_failed_open_releases_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        drop(Vault::open_or_create(&path, key()).unwrap());

        let wrong = Vault::open_or_create(&path, VaultKey::Raw([1u8; 32]));
        assert!(matches!(wrong, Err(VaultError::WrongKeyOrCorrupted)));
        assert!(Vault::open_or_create(&path, key()).is_ok());
    }

    /// A save cut short by a crash leaves its temporary file behind; the
    /// next open clears it, and the name older builds used, and nothing
    /// else.
    #[test]
    fn an_open_clears_abandoned_temporary_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        drop(Vault::open_or_create(&path, key()).unwrap());
        for name in [
            "gerfaut.vault.00000000deadbeef.tmp",
            "gerfaut.tmp",
            "gerfaut.attempts.tmp",
            "notes.tmp",
        ] {
            std::fs::write(dir.path().join(name), b"half a vault").unwrap();
        }
        std::fs::create_dir(dir.path().join("gerfaut.vault.dir.tmp")).unwrap();

        let (_, payload) = Vault::open_or_create(&path, key()).unwrap();
        assert!(payload.wallets.is_empty());
        assert_eq!(
            names_in(dir.path()),
            [
                "gerfaut.attempts.tmp",
                "gerfaut.vault",
                "gerfaut.vault.dir.tmp",
                "gerfaut.vault.lock",
                "notes.tmp",
            ]
        );
    }

    /// A vault whose presence cannot be checked is not taken for a
    /// first launch and replaced with an empty one. A link that loops
    /// stands for any such error here, a permission or a storage fault.
    #[cfg(unix)]
    #[test]
    fn a_vault_that_cannot_be_checked_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        std::os::unix::fs::symlink(&path, &path).unwrap();

        let opened = Vault::open_or_create(&path, key());
        assert!(matches!(opened, Err(VaultError::Io(_))));
        assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());
    }

    /// A save that fails removes what it wrote, and the vault on disk is
    /// the one before it.
    #[test]
    fn a_failed_save_leaves_the_previous_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let (vault, mut payload) = Vault::open_or_create(&path, key()).unwrap();
        let before = std::fs::read(&path).unwrap();

        // A directory where the vault should be: the rename fails after
        // the temporary file was written.
        let elsewhere = dir.path().join("moved.vault");
        std::fs::rename(&path, &elsewhere).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("keep"), b"x").unwrap();
        payload.settings.gap_limit = 42;
        assert!(vault.save(&payload).is_err());
        assert_eq!(
            names_in(dir.path()),
            ["gerfaut.vault", "gerfaut.vault.lock", "moved.vault"]
        );
        assert_eq!(std::fs::read(&elsewhere).unwrap(), before);
    }

    /// A lock file that cannot be written, as a copy or a restore may
    /// leave it, neither keeps the vault shut nor lets a second open
    /// in: it is locked through a handle that only reads it.
    #[test]
    fn a_read_only_lock_file_still_locks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let (vault, mut payload) = Vault::open_or_create(&path, key()).unwrap();
        payload.settings.gap_limit = 42;
        vault.save(&payload).unwrap();
        drop(vault);
        let lock = dir.path().join("gerfaut.vault.lock");
        let set_read_only = |read_only: bool| {
            let mut permissions = std::fs::metadata(&lock).unwrap().permissions();
            #[allow(
                clippy::permissions_set_readonly_false,
                reason = "it gives write access back to a test file in a temporary directory"
            )]
            permissions.set_readonly(read_only);
            std::fs::set_permissions(&lock, permissions).unwrap();
        };
        set_read_only(true);

        let opened = Vault::open_or_create(&path, key());
        let second = Vault::open_or_create(&path, key());
        set_read_only(false);
        let (_vault, reloaded) = opened.unwrap();
        assert_eq!(reloaded.settings.gap_limit, 42);
        assert!(matches!(second, Err(VaultError::AlreadyOpen)));
    }

    /// A directory that takes no new file, the lock file among them,
    /// still opens the vault an earlier build left there, unlocked, as
    /// that build had it.
    #[cfg(unix)]
    #[test]
    fn a_vault_in_a_read_only_directory_still_opens() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let (vault, mut payload) = Vault::open_or_create(&path, key()).unwrap();
        payload.settings.gap_limit = 42;
        vault.save(&payload).unwrap();
        drop(vault);
        std::fs::remove_file(dir.path().join("gerfaut.vault.lock")).unwrap();
        let mode = |mode: u32| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o555);

        let opened = Vault::open_or_create(&path, key());
        mode(0o755);
        assert_eq!(opened.unwrap().1.settings.gap_limit, 42);
    }

    /// On Unix the vault, its lock and the directory created for them
    /// are their owner's alone, and so is every later save, which
    /// replaces the file with a new one.
    #[cfg(unix)]
    #[test]
    fn the_vault_and_its_lock_are_their_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("fresh").join("data");
        let path = data.join("gerfaut.vault");
        let (vault, payload) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(mode(&data), 0o700);
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&data.join("gerfaut.vault.lock")), 0o600);
        vault.save(&payload).unwrap();
        assert_eq!(mode(&path), 0o600);

        // A directory that was there already is not the vault's to
        // close.
        let mine = dir.path().join("mine");
        std::fs::create_dir(&mine).unwrap();
        std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o755)).unwrap();
        drop(Vault::open_or_create(mine.join("gerfaut.vault"), key()).unwrap());
        assert_eq!(mode(&mine), 0o755);
        assert_eq!(mode(&mine.join("gerfaut.vault")), 0o600);

        // A vault an earlier build left open to others is closed as it
        // opens, before any save.
        drop(vault);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (vault, _) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(mode(&path), 0o600);

        // A link at the vault's name is not followed: the file it points
        // to keeps its mode.
        drop(vault);
        let elsewhere = dir.path().join("elsewhere.vault");
        std::fs::rename(&path, &elsewhere).unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        let (_vault, _) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(mode(&elsewhere), 0o644);
    }

    /// Closing an old vault to others neither waits on a pipe planted
    /// at its name nor changes one.
    #[cfg(unix)]
    #[test]
    fn closing_a_vault_never_waits_on_a_pipe() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o644) }, 0);
        let mode = || {
            std::fs::symlink_metadata(&path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        let before = mode();
        keep_to_owner(&path).unwrap();
        assert_eq!(mode(), before);
    }

    /// The rule the apps write their exports with: a file created is
    /// its owner's alone, one that was there keeps the mode it had.
    #[cfg(unix)]
    #[test]
    fn a_file_created_owner_only_is_its_owners_alone() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let write = |path: &Path| {
            owner_only(
                std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true),
            )
            .open(path)
            .unwrap()
            .write_all(b"date,amount\n")
            .unwrap();
        };
        let dir = tempfile::tempdir().unwrap();
        let fresh = dir.path().join("transactions.csv");
        write(&fresh);
        assert_eq!(mode(&fresh), 0o600);
        let theirs = dir.path().join("shared.csv");
        std::fs::write(&theirs, b"x").unwrap();
        std::fs::set_permissions(&theirs, std::fs::Permissions::from_mode(0o644)).unwrap();
        write(&theirs);
        assert_eq!(mode(&theirs), 0o644);
        assert_eq!(std::fs::read(&theirs).unwrap(), b"date,amount\n");
    }

    /// A scanner that holds the file just written, or the vault, for a
    /// moment does not fail the save: the rename waits it out. Here the
    /// holder lets go during the first pause, however long the machine
    /// takes to get there; one the system itself adds, a scanner reading
    /// the new file, is waited out as a save would.
    #[cfg(windows)]
    #[test]
    fn a_rename_waits_for_a_brief_holder_of_either_file() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("gerfaut.vault");
        std::fs::write(&target, b"old").unwrap();
        for held in ["source", "target"] {
            let source = dir.path().join("gerfaut.vault.1.tmp");
            std::fs::write(&source, held).unwrap();
            let mut handle = Some(
                std::fs::OpenOptions::new()
                    .read(true)
                    .share_mode(FILE_SHARE_READ)
                    .open(if held == "source" { &source } else { &target })
                    .unwrap(),
            );
            let mut pauses = 0;
            rename_waiting(&source, &target, |delay| {
                pauses += 1;
                if handle.take().is_none() {
                    std::thread::sleep(delay);
                }
            })
            .unwrap();
            assert!(pauses >= 1, "the {held} was renamed while held");
            assert_eq!(std::fs::read(&target).unwrap(), held.as_bytes());
        }
    }

    #[test]
    fn file_is_actually_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let (vault, mut payload) = Vault::open_or_create(&path, key()).unwrap();
        payload.wallets.push(WalletRecord {
            meta: sample_meta(),
            changeset: None,
            address_state: None,
            timelocks: Default::default(),
            caught_up_at: None,
            whole_read: None,
        });
        vault.save(&payload).unwrap();

        let raw = std::fs::read(&path).unwrap();
        let haystack = String::from_utf8_lossy(&raw);
        assert!(!haystack.contains("Cold storage"));
        assert!(!haystack.contains("wpkh"));
    }

    /// The plaintext of a vault the desktop wrote with an earlier build,
    /// at version 2: the preferences both apps keep, among the app's
    /// own, as the strings it wrote them in.
    const VAULT_BEFORE_PREFERENCES: &str = r#"{
        "version": 2,
        "settings": {
            "active_network": "signet",
            "backends": {},
            "gap_limit": 20,
            "app_prefs": {
                "broadcast.recent": "[]",
                "desktop.masked": "1",
                "desktop.sidebar": "collapsed",
                "desktop.theme": "dark",
                "display.fiat": "1",
                "display.fiat_currency": "chf",
                "display.fiat_source": "kraken",
                "display.unit": "sats",
                "home.price_range": "year",
                "notify.new_tx": "1",
                "onboarding.seen": "1",
                "privacy.explorer_ack": "1",
                "update.auto": "0"
            },
            "electrum_certs": {},
            "app_lock": null,
            "tor": {"mode": "auto", "socks_proxy": null}
        },
        "wallets": [],
        "announced": [],
        "unclaimed": []
    }"#;

    /// A vault written before the preferences had a record opens with
    /// them taken from the app preferences, read the way the app read
    /// them, and written back in their record at the current version.
    /// Once there, they are not taken again.
    #[test]
    fn a_vault_before_the_preferences_record_keeps_them() {
        use crate::prefs::Unit;
        use crate::price::FiatCurrency;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let sealed = cipher::seal(VAULT_BEFORE_PREFERENCES.as_bytes(), &key()).unwrap();
        std::fs::write(&path, sealed).unwrap();
        let adopted = Preferences {
            unit: Unit::Sats,
            masked: true,
            fiat: true,
            fiat_currency: FiatCurrency::Chf,
            notify_new_tx: true,
            notify_timelocks: false,
            explorer_ack: true,
        };
        let own = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect()
        };
        // The recent broadcasts left with the shared preferences: the
        // vault keeps them in a record of their own too, and the update
        // check as well.
        let app_alone = own(&[
            ("desktop.sidebar", "collapsed"),
            ("desktop.theme", "dark"),
            ("home.price_range", "year"),
            ("onboarding.seen", "1"),
        ]);

        let (vault, payload) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(payload.settings.preferences, adopted);
        assert_eq!(payload.settings.app_prefs, app_alone);
        assert_eq!(payload.settings.active_network, Network::Signet);

        vault.save(&payload).unwrap();
        let plaintext = cipher::unseal(&std::fs::read(&path).unwrap(), &key()).unwrap();
        let written: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
        assert_eq!(written["version"], PAYLOAD_VERSION);
        assert_eq!(
            written["settings"]["preferences"],
            serde_json::to_value(adopted).unwrap()
        );
        assert_eq!(
            written["settings"]["app_prefs"],
            serde_json::to_value(&app_alone).unwrap()
        );
        drop(vault);

        let (vault, reloaded) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(reloaded.settings.preferences, adopted);
        assert_eq!(reloaded.settings.app_prefs, app_alone);

        // A record already there is the truth: a key of the old shape
        // beside it is not read again.
        let mut changed = reloaded;
        changed.settings.preferences.unit = Unit::Btc;
        changed
            .settings
            .app_prefs
            .insert("display.unit".to_owned(), "sats".to_owned());
        vault.save(&changed).unwrap();
        assert_eq!(vault.load().unwrap().settings.preferences.unit, Unit::Btc);
    }

    /// A vault from when the source of the price was a choice opens with
    /// every setting it holds, its currency first, and the source is not
    /// written back.
    #[test]
    fn a_vault_that_names_a_price_source_keeps_its_settings() {
        use crate::prefs::Unit;
        use crate::price::FiatCurrency;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let (vault, mut payload) = Vault::open_or_create(&path, key()).unwrap();
        payload.settings.active_network = Network::Signet;
        payload.settings.preferences = Preferences {
            unit: Unit::Sats,
            masked: true,
            fiat: true,
            fiat_currency: FiatCurrency::Inr,
            notify_new_tx: true,
            notify_timelocks: false,
            explorer_ack: true,
        };
        payload
            .settings
            .app_prefs
            .insert("desktop.theme".to_owned(), "dark".to_owned());
        vault.save(&payload).unwrap();
        drop(vault);

        let read = || -> serde_json::Value {
            let plaintext = cipher::unseal(&std::fs::read(&path).unwrap(), &key()).unwrap();
            serde_json::from_slice(&plaintext).unwrap()
        };
        for source in ["coingecko", "kraken"] {
            let mut written = read();
            written["settings"]["preferences"]["price_source"] = source.into();
            let sealed = cipher::seal(&serde_json::to_vec(&written).unwrap(), &key()).unwrap();
            std::fs::write(&path, sealed).unwrap();

            let (vault, reopened) = Vault::open_or_create(&path, key()).unwrap();
            assert_eq!(reopened.settings.preferences, payload.settings.preferences);
            assert_eq!(reopened.settings.app_prefs, payload.settings.app_prefs);
            assert_eq!(reopened.settings.active_network, Network::Signet);
            vault.save(&reopened).unwrap();
            assert_eq!(read()["settings"]["preferences"].get("price_source"), None);
        }
    }

    #[test]
    fn settings_fall_back_to_public_backend() {
        let settings = Settings::default();
        assert_eq!(
            settings.backend_for(Network::Mainnet),
            BackendConfig::default()
        );
    }

    /// A vault written before Tor had settings must open as it always
    /// did, with Tor in its default mode, and write those settings back
    /// in the shape the apps read.
    #[test]
    fn a_vault_without_tor_settings_reads_as_auto() {
        use crate::chain::tor::TorMode;
        let stored: Settings =
            serde_json::from_str(r#"{"active_network":"mainnet","gap_limit":20}"#).unwrap();
        assert_eq!(stored.tor, TorSettings::default());
        assert_eq!(stored.tor.mode, TorMode::Auto);
        assert_eq!(stored.tor.socks_proxy, None);

        let mut settings = stored;
        settings.tor = TorSettings {
            mode: TorMode::System,
            socks_proxy: Some("127.0.0.1:9150".to_owned()),
        };
        let json = serde_json::to_string(&settings).unwrap();
        assert!(json.contains(r#""tor":{"mode":"system","socks_proxy":"127.0.0.1:9150"}"#));
        let again: Settings = serde_json::from_str(&json).unwrap();
        assert_eq!(again.tor, settings.tor);
    }

    /// A vault written before the update check had a record of its own
    /// opens with the check on and nothing known, whatever preferences
    /// the apps kept for it then. The record is written back with the
    /// rest, the settings and the wallets as they were. A build that
    /// predates it does not read that vault: it is written at version 3,
    /// and a build of version 2 refuses it rather than drop the record
    /// and the shared preferences at its next save.
    #[test]
    fn a_vault_without_an_update_record_opens_with_the_check_on() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gerfaut.vault");
        let mut stored: serde_json::Value = serde_json::from_str(VAULT_WITH_PREMIUM).unwrap();
        let prefs = &mut stored["settings"]["app_prefs"];
        prefs["update.auto"] = "0".into();
        prefs["update.latest"] = "9.9.9".into();
        prefs["updates.latest"] = "9.9.9".into();
        prefs["updates.checked_at"] = "1".into();
        let sealed = cipher::seal(&serde_json::to_vec(&stored).unwrap(), &key()).unwrap();
        std::fs::write(&path, sealed).unwrap();

        let (vault, mut payload) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(payload.updates, UpdateRecord::default());
        let status = payload.updates.status("0.1.0");
        assert!(status.automatic);
        assert_eq!(status.announce, None);
        assert_eq!(payload.wallets.len(), 1);

        payload.updates.answered(&crate::updates::Answer {
            tag: "v0.2.0".to_owned(),
            candidate: None,
            notes: vec!["Optional alerts".to_owned()],
            candidate_notes: Vec::new(),
        });
        vault.save(&payload).unwrap();
        drop(vault);
        let (vault, reloaded) = Vault::open_or_create(&path, key()).unwrap();
        assert_eq!(reloaded.updates, payload.updates);

        #[derive(Deserialize)]
        struct Earlier {
            version: u32,
            settings: Settings,
            wallets: Vec<WalletRecord>,
        }
        let plaintext = cipher::unseal(&std::fs::read(vault.path()).unwrap(), &key()).unwrap();
        let earlier: Earlier = serde_json::from_slice(&plaintext).unwrap();
        assert_eq!(earlier.version, PAYLOAD_VERSION);
        assert_eq!(earlier.settings.gap_limit, 42);
        assert_eq!(earlier.wallets.len(), 1);
    }
}
