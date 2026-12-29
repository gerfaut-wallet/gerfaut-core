//! The wallet manager: the facade every consumer talks to.
//!
//! Desktop (Tauri commands) and mobile (FFI bridge) both drive this
//! type. It owns the encrypted vault, keeps loaded BDK engines in
//! memory, and coordinates syncs so that network I/O never blocks
//! reads: requests are built under the lock, executed outside it, and
//! applied back under the lock.
//!
//! [`WalletManager`] is one type, its methods in the file that answers
//! their question:
//!
//! - `settings.rs`: which backend and which certificates, the gap limit,
//!   the app's preferences, and whether a connection goes through Tor.
//! - `wallets.rs`: which wallets, in which order, and what each holds.
//! - `sync.rs`: how far a sync reads, and which caller waits for which.
//! - `broadcast.rs`: what a transaction does, the last ones sent, and
//!   where each stands.
//! - `price.rs`: what a bitcoin is worth, asked by the route the syncs
//!   take.
//! - `app_lock.rs`: who may open the app.
//! - `backup.rs`: what a backup carries, and what a restore brings back.
//! - `updates.rs`: when the app asks for the latest release on its own,
//!   what it announces, and what the user closed.
//! - `live.rs`, beside this module: what the live watch follows, and
//!   what is worth announcing.
//!
//! This file holds what they share: the vault and the loaded engines
//! behind one lock, the commit every decision of the user goes through,
//! and the helpers that find, build and load a wallet's record and
//! engine. The tests of each file are in its folder, `sync/tests.rs` for
//! `sync.rs`, and what they share is in `tests/support.rs`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::time::Instant;

use tokio::sync::Mutex;

use crate::chain::{self, BackendConfig};
use crate::error::{CoreError, CoreResult};
use crate::input::RecognizedKind;
use crate::lock::LockAttempts;
use crate::network::Network;
use crate::now_secs;
use crate::store::{Vault, VaultKey, VaultPayload, WalletRecord};
use crate::timelock::{TimelockMarks, WalletTimelockAlerts};
use crate::wallet::meta::{CachedTotals, StoredMeta, WalletIcon, WalletKind};
use crate::wallet::snapshot::SyncReport;
use crate::wallet::views;

mod app_lock;
mod backup;
mod broadcast;
mod price;
mod route;
mod settings;
mod sync;
mod timelocks;
mod updates;
mod wallets;

/// For the tests of the proofs, which plant what one left unsure in the
/// history a sync carries over.
#[cfg(test)]
pub(crate) use sync::keep_older_history;
/// For the tests of the live watch, which plant a failure as a sync
/// would have kept it.
#[cfg(test)]
pub(crate) use sync::keep_sync_failure;
pub(crate) use sync::{Reach, complete_lately, sync_code};
pub use sync::{SyncAllReport, SyncFailure, WalletSync, WalletSyncState};

/// Vault file name inside the data directory.
const VAULT_FILE: &str = "gerfaut.vault";
/// The failed unlock attempts, beside the vault: a count and a time,
/// nothing secret, kept so a restart does not reset the delays.
const ATTEMPTS_FILE: &str = "gerfaut.attempts";

pub(crate) struct ManagerState {
    vault: Vault,
    pub(crate) payload: VaultPayload,
    /// Loaded BDK engines, keyed by wallet id. Lazily populated.
    engines: HashMap<String, bdk_wallet::Wallet>,
    /// Where the vault lives, and where the embedded Tor client keeps
    /// its state.
    pub(crate) data_dir: PathBuf,
    /// The order an Electrum server listed each script's history in, as
    /// the syncs read it: what the statuses handed to the watch hash.
    pub(crate) orders: views::HistoryOrders,
    /// The paths said open to the host in this run, by wallet id.
    openings: HashMap<String, crate::timelock::Openings>,
    /// Told when a change to the settings may lead to the servers of a
    /// network by another way: see [`WalletManager::on_current_route`].
    route_moved: tokio::sync::watch::Sender<()>,
}

impl ManagerState {
    /// Everything a connection needs from the settings: which backend,
    /// and the certificates the user accepted for it.
    fn chain_setup(&self, network: Network) -> (BackendConfig, chain::TrustedCerts) {
        (
            self.payload.settings.backend_for(network),
            self.payload.settings.electrum_certs.clone(),
        )
    }

    /// Applies `change` to a copy of the payload, saves that copy, and
    /// only then makes it the state. A save that fails leaves memory as
    /// it was: the error the caller reports is then the whole truth, and
    /// no later save, made for something else, quietly commits a change
    /// nobody was told about.
    ///
    /// What the user decides goes through here. Chain state does not:
    /// a sync, more history, an address revealed are written in place,
    /// engine and payload alike, and saved after. That state is a cache
    /// of the chain, which the next sync reads again, so a save that
    /// fails there keeps it in memory, and a later save writes it.
    pub(crate) fn commit<T>(
        &mut self,
        change: impl FnOnce(&mut VaultPayload) -> CoreResult<T>,
    ) -> CoreResult<T> {
        let mut next = self.payload.clone();
        let value = change(&mut next)?;
        self.vault.save(&next)?;
        let moved = route::may_differ(&self.payload.settings, &next.settings);
        self.payload = next;
        if moved {
            self.route_moved.send_replace(());
        }
        Ok(value)
    }
}

/// The facade. A handle: cloning it is cheap and every clone is the
/// same manager, which is how a task that outlives a call, the live
/// watch for one, keeps it.
#[derive(Clone)]
pub struct WalletManager {
    shared: std::sync::Arc<Shared>,
}

/// What every clone of the manager shares.
pub struct Shared {
    pub(crate) state: Mutex<ManagerState>,
    /// Recent failed unlock attempts, kept apart from the vault lock so
    /// an unlock never waits on a sync.
    attempts: Mutex<LockAttempts>,
    /// The live watch, while one runs. Held for a few instructions,
    /// never across an await: stopping the watch never waits on
    /// anything.
    pub(crate) live: std::sync::Mutex<Option<crate::live::Running>>,
    /// Counts the readings of what the watch should follow, so an older
    /// one never replaces a newer one on the running watch.
    pub(crate) watch_setups: std::sync::atomic::AtomicU64,
    /// The starts of the live watch under way: a sync that names no
    /// server waits for them, then for the first pass of the watch they
    /// start ([`WalletManager::live_first_pass`]).
    pub(crate) live_starting: tokio::sync::watch::Sender<usize>,
    /// What the notifications of Live may still spend this minute, for
    /// every caller of the process: see [`WalletManager::notices`].
    pub(crate) notice_budgets: std::sync::Mutex<crate::live::notice::Budgets>,
    /// One sync at a time per wallet, and when the last one ended.
    syncing: std::sync::Mutex<HashMap<String, SyncSlot>>,
    /// The syncs under way by wallet, and who listens to where each
    /// wallet stands: see [`WalletManager::sync_states`].
    sync_board: std::sync::Mutex<sync::SyncBoard>,
    /// The wallets a complete sync has read since the vault was opened:
    /// see [`WalletManager::sync_wallet`].
    complete_here: std::sync::Mutex<HashSet<String>>,
    /// The servers the syncs try after the others for a while.
    relegated: std::sync::Mutex<sync::Relegations>,
    /// The test of a backend under way for each network: see
    /// [`WalletManager::check_backend`].
    pub(crate) backend_checks: std::sync::Mutex<settings::BackendChecks>,
    /// The transactions a server may have without having said so: see
    /// [`WalletManager::broadcast_transaction`].
    unanswered: std::sync::Mutex<broadcast::Unanswered>,
    /// The last quotes and the failing sources, and the turn of the
    /// price request under way: see [`WalletManager::fetch_price`].
    pub(crate) prices: price::PriceDesk,
}

/// The last sync of a wallet to finish, when it started and how far it
/// read, behind the lock a sync of that wallet holds while it runs.
type SyncSlot = std::sync::Arc<Mutex<Option<(Instant, SyncReport, Reach)>>>;

impl std::ops::Deref for WalletManager {
    type Target = Shared;

    fn deref(&self) -> &Shared {
        &self.shared
    }
}

impl WalletManager {
    /// Opens (or creates) the vault at `data_dir/gerfaut.vault`, and
    /// reads back the unlock attempts recorded beside it.
    pub fn open(data_dir: impl Into<PathBuf>, key: VaultKey) -> CoreResult<Self> {
        // Before anything here can open a socket. With two rustls
        // backends compiled in, the first one installed serves the whole
        // process, so the choice is made in the open rather than won by
        // whichever connection happens to go first. See
        // `chain::tls::provider`.
        crate::chain::tls::provider();
        let data_dir = data_dir.into();
        let (vault, payload) = Vault::open_or_create(data_dir.join(VAULT_FILE), key)?;
        let attempts = LockAttempts::load(data_dir.join(ATTEMPTS_FILE));
        Ok(WalletManager {
            shared: std::sync::Arc::new(Shared {
                state: Mutex::new(ManagerState {
                    vault,
                    payload,
                    engines: HashMap::new(),
                    data_dir,
                    orders: views::HistoryOrders::new(),
                    openings: HashMap::new(),
                    route_moved: tokio::sync::watch::Sender::new(()),
                }),
                attempts: Mutex::new(attempts),
                live: std::sync::Mutex::new(None),
                watch_setups: std::sync::atomic::AtomicU64::new(0),
                live_starting: tokio::sync::watch::Sender::new(0),
                notice_budgets: std::sync::Mutex::new(crate::live::notice::Budgets::new()),
                syncing: std::sync::Mutex::new(HashMap::new()),
                sync_board: std::sync::Mutex::new(sync::SyncBoard::default()),
                complete_here: std::sync::Mutex::new(HashSet::new()),
                relegated: std::sync::Mutex::new(sync::Relegations::default()),
                backend_checks: std::sync::Mutex::new(settings::BackendChecks::default()),
                unanswered: std::sync::Mutex::new(broadcast::Unanswered::new()),
                prices: price::PriceDesk::default(),
            }),
        })
    }
}

// --- helpers -----------------------------------------------------------

pub(crate) fn find_record<'a>(payload: &'a VaultPayload, id: &str) -> CoreResult<&'a WalletRecord> {
    payload
        .wallets
        .iter()
        .find(|record| record.meta.id == id)
        .ok_or_else(|| CoreError::WalletNotFound(id.to_owned()))
}

fn find_record_mut<'a>(
    payload: &'a mut VaultPayload,
    id: &str,
) -> CoreResult<&'a mut WalletRecord> {
    payload
        .wallets
        .iter_mut()
        .find(|record| record.meta.id == id)
        .ok_or_else(|| CoreError::WalletNotFound(id.to_owned()))
}

fn create_engine(
    external: &str,
    internal: Option<&str>,
    network: Network,
) -> CoreResult<bdk_wallet::Wallet> {
    // The engine is given what was read, never the text again.
    let (external, internal) = read_pair(external, internal)?;
    // A bare script has no address, and the engine panics the first
    // time one is asked of it: refused here, on the path reading,
    // adding and restoring a wallet all take.
    if external.desc_type() == bdk_wallet::miniscript::descriptor::DescriptorType::Bare {
        return Err(CoreError::Descriptor(
            "a bare descriptor has no address, so it cannot be watched; Gerfaut watches pkh, \
             wpkh, sh, wsh and tr descriptors"
                .to_owned(),
        ));
    }
    let params = match internal {
        Some(internal) => bdk_wallet::Wallet::create(external, internal),
        None => bdk_wallet::Wallet::create_single(external),
    };
    params
        .network(network.to_bitcoin())
        .create_wallet_no_persist()
        .map_err(|e| match e {
            // The engine tells a branch by its first address: two that
            // share it, written apart by a key origin or by the order of
            // a `sortedmulti`, are one branch to it.
            bdk_wallet::descriptor::DescriptorError::ExternalAndInternalAreTheSame => {
                CoreError::Descriptor(
                    "the two descriptors begin with the same address; change needs a path of \
                     its own"
                        .to_owned(),
                )
            }
            other => CoreError::Descriptor(other.to_string()),
        })
}

/// Reads the descriptors of a wallet as they reach the engine: from the
/// parser, but also from a backup file and from whatever the app hands
/// back as a parsed input. The engine takes a descriptor with private
/// keys as readily as one without, and would sign with them, so each is
/// held to watch-only again; and the pair to being one wallet on two
/// branches, which a backup written by hand could break, pairing a
/// receive descriptor, which the policy page reads, with a change
/// descriptor of another wallet.
fn read_pair(
    external: &str,
    internal: Option<&str>,
) -> CoreResult<(
    bdk_wallet::descriptor::ExtendedDescriptor,
    Option<bdk_wallet::descriptor::ExtendedDescriptor>,
)> {
    let external = require_public_descriptor(external)?;
    let internal = internal.map(require_public_descriptor).transpose()?;
    if let Some(internal) = &internal {
        crate::input::check_stored_pair(&external, internal).map_err(as_descriptor_error)?;
    }
    Ok((external, internal))
}

/// Reads a descriptor of public keys alone, held to what an import is
/// held to: one that carries private key material, or that does not
/// read as public keys alone, is refused.
fn require_public_descriptor(
    descriptor: &str,
) -> CoreResult<bdk_wallet::descriptor::ExtendedDescriptor> {
    crate::input::reject_private_material(descriptor)?;
    crate::input::read_descriptor(descriptor).map_err(as_descriptor_error)
}

/// An input error about stored material, said as a descriptor error.
fn as_descriptor_error(error: CoreError) -> CoreError {
    match error {
        CoreError::InvalidInput { detail, .. } => CoreError::Descriptor(detail),
        other => other,
    }
}

/// The wallet already watching the same material on the same network,
/// if any ([`Identity`]). Identity is the material, never the name.
fn find_watched<'a>(
    payload: &'a VaultPayload,
    network: Network,
    kind: &WalletKind,
) -> Option<&'a WalletRecord> {
    let wanted = Identity::of(network, kind);
    payload.wallets.iter().find(|record| {
        record.meta.network == network && Identity::of(network, &record.meta.kind) == wanted
    })
}

/// What tells a wallet's material from another's, on its network: its
/// descriptors read and written back as an import stores them, so one
/// descriptor written with `h` or `'`, with its checksum or without, is
/// one wallet; its address as an import stores it, bech32 in lower case.
/// The script kind, which the descriptors decide, is left out. Material
/// that does not read is kept as written, and is never taken for
/// material that reads.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    network: Network,
    material: Material,
}

#[derive(Debug, PartialEq, Eq)]
enum Material {
    Descriptors {
        external: Written,
        internal: Option<Written>,
    },
    Address(Written),
}

/// One piece of material, as it is compared.
#[derive(Debug, PartialEq, Eq)]
enum Written {
    /// Read, and written back in the form an import stores.
    Read(String),
    /// As stored: it does not read.
    Raw(String),
}

impl Identity {
    pub(crate) fn of(network: Network, kind: &WalletKind) -> Self {
        let descriptor = |text: &str| match crate::input::read_descriptor(text) {
            Ok(descriptor) => Written::Read(descriptor.to_string()),
            Err(_) => Written::Raw(text.to_owned()),
        };
        let material =
            match kind {
                WalletKind::Descriptors {
                    external, internal, ..
                } => Material::Descriptors {
                    external: descriptor(external),
                    internal: internal.as_deref().map(descriptor),
                },
                WalletKind::SingleAddress { address } => {
                    Material::Address(
                        match address.parse::<bdk_wallet::bitcoin::Address<
                            bdk_wallet::bitcoin::address::NetworkUnchecked,
                        >>() {
                            Ok(read) => Written::Read(read.assume_checked().to_string()),
                            Err(_) => Written::Raw(address.clone()),
                        },
                    )
                }
            };
        Identity { network, material }
    }
}

/// The wallets of a vault, each with its [`Identity`], read once for
/// the many lookups of a restore.
pub(crate) struct Watched<'a>(Vec<(Identity, &'a WalletRecord)>);

impl<'a> Watched<'a> {
    pub(crate) fn of(payload: &'a VaultPayload) -> Self {
        Watched(
            payload
                .wallets
                .iter()
                .map(|record| (Identity::of(record.meta.network, &record.meta.kind), record))
                .collect(),
        )
    }

    /// The wallet of the vault with this identity, if any.
    pub(crate) fn find(&self, identity: &Identity) -> Option<&'a WalletRecord> {
        self.0
            .iter()
            .find(|(watched, _)| watched == identity)
            .map(|(_, record)| *record)
    }
}

/// A brand new wallet identity: fresh id, created now, never scanned.
fn fresh_meta(
    name: &str,
    network: Network,
    kind: WalletKind,
    recognized_as: RecognizedKind,
) -> StoredMeta {
    StoredMeta {
        id: uuid::Uuid::new_v4().to_string(),
        name: name.to_owned(),
        icon: WalletIcon::default(),
        network,
        kind,
        recognized_as,
        created_at: now_secs(),
        scan_gap: 0,
        labels: Default::default(),
        last_sync: None,
        last_failure: None,
        complete_at: None,
        cached: CachedTotals::default(),
        live_pinned: false,
        timelock_alerts: WalletTimelockAlerts::default(),
    }
}

/// Turns a new identity into its stored record, plus the engine to cache
/// for a descriptor wallet. The engine is built now so an invalid
/// descriptor/network combination fails here, not at the first sync; a
/// single address is re-checked against its network as a defense in
/// depth, whatever validated it upstream.
fn build_record(meta: StoredMeta) -> CoreResult<(WalletRecord, Option<bdk_wallet::Wallet>)> {
    let engine = engine_for(&meta.kind, meta.network)?;
    record_with(meta, engine)
}

/// The stored record of a new identity whose engine [`engine_for`]
/// built already, from the same material on the same network: what a
/// restore keeps of the engine its plan built.
fn record_with(
    meta: StoredMeta,
    mut engine: Option<bdk_wallet::Wallet>,
) -> CoreResult<(WalletRecord, Option<bdk_wallet::Wallet>)> {
    let changeset = match &mut engine {
        Some(engine) => Some(engine.take_staged().ok_or_else(|| {
            CoreError::Internal("new wallet produced no initial change set".to_owned())
        })?),
        None => None,
    };
    Ok((
        WalletRecord {
            meta,
            changeset,
            address_state: None,
            timelocks: TimelockMarks::default(),
            caught_up_at: None,
            whole_read: None,
        },
        engine,
    ))
}

/// What a wallet of this material is watched with on `network`: the
/// engine of a descriptor wallet, nothing for a single address, which is
/// checked against the network instead.
pub(crate) fn engine_for(
    kind: &WalletKind,
    network: Network,
) -> CoreResult<Option<bdk_wallet::Wallet>> {
    match kind {
        WalletKind::Descriptors {
            external, internal, ..
        } => create_engine(external, internal.as_deref(), network).map(Some),
        WalletKind::SingleAddress { address } => {
            check_address(address, network)?;
            Ok(None)
        }
    }
}

/// What is refused about this material on `network`, in words that name
/// it, before any engine is built: the descriptors held to public keys
/// and to one wallet on two branches, the keys and the address to the
/// network. Not the last word: [`engine_for`] checks its own way after
/// it, and a restore builds the engine in its plan, preview included.
pub(crate) fn check_material(kind: &WalletKind, network: Network) -> CoreResult<()> {
    match kind {
        WalletKind::Descriptors {
            external, internal, ..
        } => {
            let (external, internal) = read_pair(external, internal.as_deref())?;
            for descriptor in std::iter::once(&external).chain(internal.as_ref()) {
                let networks =
                    crate::input::descriptor_networks(descriptor).map_err(as_descriptor_error)?;
                if !networks.contains(&network) {
                    return Err(network_mismatch(network, &networks));
                }
                // What the engine checks of each descriptor too, said
                // here in the core's words rather than in its own.
                if descriptor.is_multipath() {
                    return Err(CoreError::Descriptor(
                        "a stored descriptor cannot hold both branches in one".to_owned(),
                    ));
                }
                descriptor
                    .sanity_check()
                    .map_err(|e| CoreError::Descriptor(e.to_string()))?;
            }
            Ok(())
        }
        WalletKind::SingleAddress { address } => check_address(address, network),
    }
}

/// Refuses an address that is not one of `network`, naming the networks
/// it is one of, and one no key holds, as adding it does.
fn check_address(address: &str, network: Network) -> CoreResult<()> {
    let address = address
        .parse::<bdk_wallet::bitcoin::Address<_>>()
        .map_err(|e| CoreError::InvalidInput {
            kind: "address",
            detail: e.to_string(),
        })?;
    if address.is_valid_for_network(network.to_bitcoin()) {
        return crate::input::refuse_keyless(&address.assume_checked());
    }
    let networks: Vec<Network> = Network::ALL
        .into_iter()
        .filter(|candidate| address.is_valid_for_network(candidate.to_bitcoin()))
        .collect();
    Err(network_mismatch(network, &networks))
}

/// The refusal of material for `expected` that is for `found`, the
/// networks it was read as, named the way a person reads them.
pub(crate) fn network_mismatch(expected: Network, found: &[Network]) -> CoreError {
    let names: Vec<&str> = found.iter().map(|network| network.as_str()).collect();
    let found = match names.split_last() {
        None => "no network Gerfaut knows".to_owned(),
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
    };
    CoreError::NetworkMismatch {
        expected: expected.to_string(),
        found,
    }
}

/// Loads the BDK engine for a wallet from its stored change set, caching
/// it for the manager's lifetime.
pub(crate) fn ensure_engine<'a>(
    state: &'a mut ManagerState,
    id: &str,
) -> CoreResult<&'a mut bdk_wallet::Wallet> {
    if !state.engines.contains_key(id) {
        let record = find_record(&state.payload, id)?;
        let changeset = record
            .changeset
            .clone()
            .ok_or_else(|| CoreError::Internal(format!("wallet {id} has no stored change set")))?;
        let network = record.meta.network;
        let engine = bdk_wallet::Wallet::load()
            .check_network(network.to_bitcoin())
            .load_wallet_no_persist(changeset)
            .map_err(|e| CoreError::Internal(format!("vault change set rejected: {e}")))?
            .ok_or_else(|| {
                CoreError::Internal(format!("wallet {id} change set holds no wallet"))
            })?;
        state.engines.insert(id.to_owned(), engine);
    }
    Ok(state
        .engines
        .get_mut(id)
        .expect("inserted or present just above"))
}

/// Merges a freshly staged change set into the stored aggregate.
fn merge_changeset(
    state: &mut ManagerState,
    id: &str,
    staged: bdk_wallet::ChangeSet,
) -> CoreResult<()> {
    use bdk_wallet::chain::Merge;
    let record = find_record_mut(&mut state.payload, id)?;
    record.changeset = Some(match record.changeset.take() {
        Some(mut aggregate) => {
            aggregate.merge(staged);
            aggregate
        }
        None => staged,
    });
    Ok(())
}

/// Moves what a wallet's loaded engine staged into its stored change set,
/// and tells whether there was anything to move. The vault is not saved
/// here: the caller saves once its own change is whole.
fn keep_staged(state: &mut ManagerState, id: &str) -> CoreResult<bool> {
    let staged = state
        .engines
        .get_mut(id)
        .and_then(|engine| engine.take_staged());
    match staged {
        Some(staged) => merge_changeset(state, id, staged).map(|()| true),
        None => Ok(false),
    }
}

/// Takes every block above `height` out of a wallet's chain: blocks a
/// lying server put there, which no update can take out, since none
/// will ever hold a block at their height (see
/// [`chain::Synced::drop_above`]). The engine is loaded again from its
/// stored change set, what it staged merged in first, with those
/// heights removed.
fn drop_blocks_above(state: &mut ManagerState, id: &str, height: u32) -> CoreResult<()> {
    let engine = ensure_engine(state, id)?;
    let above: BTreeMap<u32, Option<bdk_wallet::bitcoin::BlockHash>> = engine
        .checkpoints()
        .map(|checkpoint| checkpoint.height())
        .take_while(|at| *at > height)
        .map(|at| (at, None))
        .collect();
    if above.is_empty() {
        return Ok(());
    }
    keep_staged(state, id)?;
    let mut dropped = bdk_wallet::ChangeSet::default();
    dropped.local_chain.blocks = above;
    merge_changeset(state, id, dropped)?;
    state.engines.remove(id);
    ensure_engine(state, id).map(|_| ())
}

/// Puts a block in a wallet's stored chain, the way a sync that took it
/// from a lying server stored it before such blocks were refused.
#[cfg(test)]
pub(crate) fn store_block(
    state: &mut ManagerState,
    id: &str,
    block: bdk_wallet::chain::BlockId,
) -> CoreResult<()> {
    let engine = ensure_engine(state, id)?;
    let tip = engine
        .latest_checkpoint()
        .push(block)
        .map_err(|_| CoreError::Internal("a block below the tip".to_owned()))?;
    engine
        .apply_update(bdk_wallet::Update {
            chain: Some(tip),
            ..Default::default()
        })
        .map_err(|e| CoreError::Internal(e.to_string()))?;
    keep_staged(state, id)?;
    state.engines.remove(id);
    Ok(())
}

/// The height of a wallet's tip, as its stored change set gives it.
#[cfg(test)]
pub(crate) fn stored_tip(state: &mut ManagerState, id: &str) -> CoreResult<u32> {
    state.engines.remove(id);
    Ok(ensure_engine(state, id)?.latest_checkpoint().height())
}

#[cfg(test)]
pub(crate) mod tests;
