//! Live alerts: the watcher of [`crate::watch`] wired to the vault.
//!
//! [`crate::watch::LiveWatch`] says "this wallet moved" and knows
//! nothing of the vault. Here the manager, which owns the vault,
//! answers: it syncs the wallet that was named, with the sync every
//! other caller uses, and turns what that sync found into events. One
//! process holds one manager, so the watch, the syncs it triggers and
//! the record of what was announced all have a single owner, however
//! many isolates or tasks call in.
//!
//! # For the apps
//!
//! - [`WalletManager::live_start`] returns the single receiver of the
//!   events. Consume it from one task, in Rust: a desktop window that
//!   is minimised throttles its timers, a Tauri task does not care. A
//!   watch that starts catches up on what happened while nothing ran:
//!   the contract is written there.
//! - [`LiveEvent::Transaction`] is what to announce: a transaction
//!   seen for the first time, in the mempool or already in a block,
//!   and later its first confirmation; a fee bump is not a new
//!   transaction, and a payment that vanished from the mempool is said
//!   so ([`TxStage::Dropped`]). Each is handed out once, and the record
//!   of that lives in the vault: a restart, a second isolate or a
//!   background job syncing on its own never makes it twice.
//! - Every sync, whoever runs it, records what it found in the vault,
//!   and nothing of it goes out until someone claims it.
//!   The watch claims after each sync it runs, and, while it runs,
//!   whatever a host sync left unclaimed. A host that runs a sync
//!   of its own claims after it with
//!   [`WalletManager::claim_announcements`] and announces what it gets:
//!   the contract is written there.
//! - Settings and wallets change under a running watch without any
//!   call from the app: the backend, the network, Tor, an accepted
//!   certificate, a wallet added or removed, the scripts a sync
//!   revealed.
//! - [`WalletManager::live_tick`] is for a host whose timers stop
//!   while it sleeps: call it from an alarm every few minutes, and
//!   when the network comes back.
//! - The status ([`WalletManager::live_status`], [`LiveEvent::Status`])
//!   says how much of each wallet the watch hears, and what it leaves
//!   to the regular syncs: the scripts past what it takes of one
//!   wallet, or of all of them ([`crate::watch::WatchLimits`]). A
//!   payment to one of those shows at the next sync. The user's own
//!   node lifts both limits ([`crate::chain::BackendConfig::is_own_node`]);
//!   pinned wallets come first
//!   ([`WalletManager::set_wallet_live_pinned`]), then those holding
//!   coins.
//! - What to say about a transaction is composed here too, the same on
//!   every platform: [`WalletManager::notices`] turns what was claimed
//!   into notifications ready to post, within a budget of twenty a
//!   minute for the whole process ([`notice`]).
//! - Stop the watch before the vault locks.
//!
//! # At exit
//!
//! [`WalletManager::live_stop`] returns at once, whatever the
//! connection is doing: the watcher is dropped where it waits, the
//! syncs it started are abandoned with their connections, and the
//! receiver of the events ends right after what it already holds.
//! Nothing of the core waits on a server from the blocking pool of the
//! runtime: what runs there is a name lookup, which the system resolver
//! bounds, and the parsing of an Esplora answer as it arrives, which
//! ends the moment the answer stops coming. So a host can then exit the
//! process, or drop its runtime with
//! [`tokio::runtime::Runtime::shutdown_timeout`], without waiting on a
//! server. A sync the host started itself is abandoned the same way
//! when its future is dropped.

use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;

use bdk_wallet::bitcoin::{Address, ScriptBuf};

use crate::chain::electrum::status::Told;
use crate::chain::{Endpoint, Spare};
use crate::error::{CoreError, CoreResult, ErrorCode};
use crate::manager::{ManagerState, Reach, WalletManager, ensure_engine, find_record};
use crate::network::Network;
use crate::store::TxStage;
use crate::wallet::meta::WalletKind;
use crate::wallet::snapshot::SyncReport;
use crate::wallet::views;
use crate::watch::{
    ChangeReason, LiveWatch, Proven, ProvenTip, Timings, Waiting, WatchConfig, WatchEvent,
    WatchEvents, WatchLimits, WatchStatus, WatchedScript, WatchedWallet,
};

pub(crate) mod news;
pub mod notice;
#[cfg(test)]
mod tests;

/// The longest a sync waits for a start of the live watch under way,
/// before the first pass of that watch: a start reads the vault, and
/// takes a moment.
const LIVE_START: Duration = Duration::from_secs(5);

/// A start of the live watch under way, counted while it lasts, however
/// it ends.
struct Starting<'a>(&'a watch::Sender<usize>);

impl<'a> Starting<'a> {
    fn begin(starts: &'a watch::Sender<usize>) -> Self {
        starts.send_modify(|starts| *starts += 1);
        Starting(starts)
    }
}

impl Drop for Starting<'_> {
    fn drop(&mut self) {
        self.0
            .send_modify(|starts| *starts = starts.saturating_sub(1));
    }
}

/// Announcements remembered. Past this the oldest are forgotten, which
/// costs nothing: a sync reports a transaction once, and the record
/// only has to outlive the callers racing for that one report.
pub(crate) const ANNOUNCED_MAX: usize = 2_000;
/// Events held for a consumer that lags.
const EVENT_QUEUE: usize = 256;
/// Pushed changes of a wallet the syncs may find nothing behind, in a
/// row, before the next one is made to wait: see [`Futile`].
const FREE_FUTILE: u32 = 2;
/// Transactions claimed, and handed out, at a time.
const CLAIM_BATCH: usize = 32;
/// Syncs the watch runs at once. A wallet that takes long to sync holds
/// one of them and never the others; a backend, often a public one, is
/// never asked for every wallet at the same moment.
const SYNCS_AT_ONCE: usize = 2;
/// How long a wallet whose complete sync the watch ran, and failed, is
/// left before the watch tries again.
const DUE_RETRY: Duration = Duration::from_secs(60 * 60);

/// One transaction to announce.
///
/// # Contract for a host
///
/// Use `replaces.unwrap_or(txid)` as the notification id. A fee bump
/// confirms under a txid of its own, and `replaces` names the one the
/// payment was first announced under, so the confirmation takes the
/// place of the pending notice instead of showing beside it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveTx {
    pub wallet_id: String,
    pub txid: String,
    /// Net effect on the wallet, in satoshis.
    pub net_sats: i64,
    pub stage: TxStage,
    /// The txid this payment was first announced under, for this wallet,
    /// when `txid` is a fee bump the core recognised of it, however many
    /// bumps lie between: the first one announced, never an intermediate
    /// one. When it replaced several payments and pays for them, the
    /// largest. `None` for a transaction announced under its own txid. A
    /// [`TxStage::Dropped`] carries the txid the payment was announced
    /// under as its `txid`, and no `replaces`.
    #[serde(default)]
    pub replaces: Option<String>,
}

/// What a running live watch says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LiveEvent {
    /// Announce this. Handed out once per transaction and stage: see
    /// [`WalletManager::claim_announcements`] for what each stage means.
    /// With [`TxStage::Dropped`], warn that a payment said to be coming
    /// has vanished.
    Transaction(LiveTx),
    /// A wallet was synced because it moved: refresh what shows it.
    WalletSynced {
        report: SyncReport,
    },
    /// The sync a change asked for failed; the next change, or the
    /// next regular sync, tries again. `message` is the core's words,
    /// `kind` the code of the failure ([`crate::error::CoreError::code`]),
    /// which a host picks its sentence on, a false proof's among them.
    SyncFailed {
        wallet_id: String,
        message: String,
        #[serde(default = "crate::manager::sync_code")]
        kind: ErrorCode,
    },
    NewBlock {
        height: u32,
    },
    Status(WatchStatus),
}

/// The single receiver of the live events.
#[derive(Debug)]
pub struct LiveEvents {
    events: mpsc::Receiver<LiveEvent>,
}

impl LiveEvents {
    /// The next event; `None` once the watch has stopped.
    pub async fn next(&mut self) -> Option<LiveEvent> {
        self.events.recv().await
    }
}

/// A running watch, kept by the manager.
pub(crate) struct Running {
    watch: LiveWatch,
    config: WatchConfig,
    wallets: Vec<WatchedWallet>,
    /// The reading of the settings and wallets last handed to the watch.
    applied: u64,
    /// Stops the task that turns what the watch says into events.
    halt: watch::Sender<bool>,
    /// The syncs someone else ran while the watch runs, for their news.
    offers: mpsc::UnboundedSender<SyncReport>,
    /// Counts the configurations handed to the watch after its first.
    reconfigured: watch::Sender<u64>,
}

impl Running {
    fn stop(&self) {
        self.watch.stop();
        let _ = self.halt.send(true);
    }
}

/// What the watch asked of a wallet: the strongest reason, and the
/// scripts that moved, `None` for the whole wallet; or the confirmations
/// it proved on some of them, which a sync of those scripts stands in
/// for when the wallet cannot take them as they are.
#[derive(Debug, Clone)]
struct Asked {
    reason: ChangeReason,
    scripts: Option<BTreeSet<String>>,
    /// Empty unless all that was asked is these.
    proven: Vec<Proven>,
}

impl Asked {
    fn of(reason: ChangeReason, scripts: Vec<String>) -> Asked {
        Asked {
            reason,
            scripts: (!scripts.is_empty()).then(|| scripts.into_iter().collect()),
            proven: Vec::new(),
        }
    }

    /// What a confirmation the watch reported asks: its proofs taken as
    /// they are, or, read back without them, a sync of its scripts.
    fn confirmed(scripts: Vec<String>, proven: Vec<Proven>) -> Asked {
        if proven.is_empty() {
            Asked::of(ChangeReason::Activity, scripts)
        } else {
            Asked::proven(proven)
        }
    }

    /// Confirmations the watch proved: pushed by the server, so a
    /// change it claims.
    fn proven(proven: Vec<Proven>) -> Asked {
        Asked {
            reason: ChangeReason::Activity,
            scripts: Some(proven.iter().map(|proven| proven.script.clone()).collect()),
            proven,
        }
    }

    /// Both together. Confirmations proven stay so only with nothing
    /// else asked: a sync that reads anything reads their scripts too.
    fn and(self, other: Asked) -> Asked {
        let proven = if self.proven.is_empty() || other.proven.is_empty() {
            Vec::new()
        } else {
            self.proven.into_iter().chain(other.proven).collect()
        };
        Asked {
            reason: self.reason.max(other.reason),
            scripts: match (self.scripts, other.scripts) {
                (Some(mut these), Some(those)) => {
                    these.extend(those);
                    Some(these)
                }
                _ => None,
            },
            proven,
        }
    }

    /// Whether this is the server's word that scripts moved: a change it
    /// pushed, or the scripts whose status differs at a start or after a
    /// reconnection. A block is not, nor a catch-up that cannot say what
    /// moved, nor what the watch reads of its own accord, nor
    /// confirmations it proved: taking them costs the server nothing,
    /// and their proofs are more than a word.
    fn claimed(&self) -> bool {
        self.proven.is_empty()
            && (self.reason == ChangeReason::Activity
                || (self.scripts.is_some() && self.reason != ChangeReason::NewBlock))
    }

    /// How much of the wallet the sync reads: the scripts that moved; the
    /// ones waiting for a block, for a block; every script, counters
    /// first, when the transport cannot say which moved. A script past
    /// what the wallet's index looks ahead turns it into a full scan
    /// (see [`crate::manager::Reach`]).
    fn reach(&self) -> Reach {
        match &self.scripts {
            Some(scripts) => Reach::Scripts(
                scripts
                    .iter()
                    .filter_map(|hex| ScriptBuf::from_hex(hex).ok())
                    .collect(),
            ),
            None => match self.reason {
                ChangeReason::NewBlock => Reach::Pending,
                ChangeReason::Started | ChangeReason::Reconnected => Reach::Complete,
                ChangeReason::Activity => Reach::Checked,
            },
        }
    }
}

/// What a sync the watch ran came to: its report, or why it failed.
type Synced = Result<SyncReport, Failed>;

/// Why a sync the watch ran failed: the core's words, and the code of the
/// failure ([`CoreError::code`]).
#[derive(Debug)]
struct Failed {
    message: String,
    kind: ErrorCode,
}

impl From<CoreError> for Failed {
    fn from(error: CoreError) -> Failed {
        Failed {
            message: error.to_string(),
            kind: error.code(),
        }
    }
}

/// Pushed changes the syncs found nothing behind, in a row, by wallet.
///
/// A sync costs the backend's answers, a vault written to disk and a
/// radio kept awake. A server that keeps saying a wallet moved when
/// nothing did, a status forged anew every few seconds, would have the
/// app pay that for as long as the watch runs. So past [`FREE_FUTILE`]
/// such changes in a row, the sync the next one asks for waits, twice
/// as long each time, up to a cap. A sync that finds something,
/// whatever asked for it, ends the wait. A block, and the catch-up of a
/// start or a reconnection that cannot say what moved, never wait: only
/// what the server claims about a script does ([`Asked::claimed`]). A
/// status that differs after a reconnection is such a claim: a server
/// that drops the connection every minute and answers with statuses it
/// made up would otherwise have them synced as often.
#[derive(Debug, Default)]
struct Futile(HashMap<String, u32>);

impl Futile {
    /// How long the sync `asked` for this wallet waits before it runs.
    fn hold(&self, wallet_id: &str, asked: &Asked, timings: &Timings) -> Duration {
        if !asked.claimed() {
            return Duration::ZERO;
        }
        let futile = self.0.get(wallet_id).copied().unwrap_or(0);
        let Some(doublings) = futile.checked_sub(FREE_FUTILE) else {
            return Duration::ZERO;
        };
        timings
            .hold
            .saturating_mul(2u32.saturating_pow(doublings))
            .min(timings.hold_cap)
    }

    /// Takes what a sync `asked` for this wallet came to: whether it
    /// found anything, a failure counting as nothing found.
    fn settle(&mut self, wallet_id: &str, asked: &Asked, found: bool) {
        if found {
            self.0.remove(wallet_id);
        } else if asked.claimed() {
            let futile = self.0.entry(wallet_id.to_owned()).or_default();
            *futile = futile.saturating_add(1);
        }
    }
}

/// Resolves once the watch is asked to stop, or its handle is gone.
async fn stopped(halted: &mut watch::Receiver<bool>) {
    loop {
        if *halted.borrow_and_update() {
            return;
        }
        if halted.changed().await.is_err() {
            return;
        }
    }
}

/// Hands an event over, unless the watch stops first. False when the
/// watch stopped or nobody is left to take it.
async fn deliver(
    events: &mpsc::Sender<LiveEvent>,
    event: LiveEvent,
    halted: &mut watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        sent = events.send(event) => sent.is_ok(),
        () = stopped(halted) => false,
    }
}

/// What the watcher needs to reach the backend of the active network.
fn config_of(state: &ManagerState) -> WatchConfig {
    let settings = &state.payload.settings;
    WatchConfig {
        network: settings.active_network,
        backend: settings.backend_for(settings.active_network),
        electrum_certs: settings.electrum_certs.clone(),
        tor: settings.tor.clone(),
        data_dir: state.data_dir.clone(),
        keepalive_secs: None,
    }
}

/// The highest tip the syncs of a mainnet wallet proved, and when: the
/// last sync of each wallet proved the height of the tip it kept. The
/// latest of two stamps at the same height. `None` on another network,
/// whose tips nothing binds to their height, and before any sync.
fn proven_tip_of(state: &ManagerState, network: Network) -> Option<ProvenTip> {
    if network != Network::Mainnet {
        return None;
    }
    state
        .payload
        .wallets
        .iter()
        .filter(|record| record.meta.network == network)
        .filter_map(|record| record.meta.last_sync.as_ref())
        .map(|stamp| ProvenTip {
            height: stamp.tip_height,
            at: stamp.at,
        })
        .max_by_key(|tip| (tip.height, tip.at))
}

/// The wallets of a network as the watcher takes them, each listed up
/// to what a watch under the network's backend takes of one wallet.
fn list_of(state: &mut ManagerState, network: Network) -> Vec<WatchedWallet> {
    let gap_limit = state.payload.settings.gap_limit;
    let limits = WatchLimits::of(&state.payload.settings.backend_for(network));
    let ids: Vec<String> = state
        .payload
        .wallets
        .iter()
        .filter(|record| record.meta.network == network)
        .map(|record| record.meta.id.clone())
        .collect();
    ids.into_iter()
        .filter_map(|id| watched_wallet(state, &id, gap_limit, limits.per_wallet))
        .collect()
}

/// One wallet as the live watch takes it: its scripts in the order a
/// transport should cover them, `per_wallet` at most, whether it waits
/// for a block, whether the user pinned it and whether it holds coins.
/// `None` for a wallet that cannot be read, which is then not watched.
fn watched_wallet(
    state: &mut ManagerState,
    id: &str,
    gap_limit: u32,
    per_wallet: usize,
) -> Option<WatchedWallet> {
    let record = find_record(&state.payload, id).ok()?;
    let pinned = record.meta.live_pinned;
    let tip = record.meta.last_sync.as_ref().map(|stamp| stamp.tip_height);
    let (scripts, waiting, has_pending, holds_coins) = match &record.meta.kind {
        WalletKind::SingleAddress { address } => {
            let script = Address::from_str(address)
                .ok()?
                .require_network(record.meta.network.to_bitcoin())
                .ok()?
                .script_pubkey();
            let has_pending = record
                .address_state
                .as_ref()
                .is_some_and(|watch| watch.txs.iter().any(|tx| tx.height.is_none()));
            let holds_coins = record
                .address_state
                .as_ref()
                .is_some_and(|watch| !watch.utxos.is_empty());
            let scripts = (
                vec![WatchedScript {
                    script: script.to_hex_string(),
                    lookahead: false,
                    status: record
                        .address_state
                        .as_ref()
                        .and_then(views::address_status),
                    // Its history may be cut short: nothing to compare
                    // counters with.
                    counts: None,
                    history: record
                        .address_state
                        .as_ref()
                        .map(views::address_history)
                        .unwrap_or_default(),
                }],
                0,
            );
            let waiting = vec![script.to_hex_string()];
            (scripts, waiting, has_pending, holds_coins)
        }
        WalletKind::Descriptors { .. } => {
            let orders = std::mem::take(&mut state.orders);
            let listed = ensure_engine(state, id).ok().map(|engine| {
                let has_pending = views::has_pending(engine);
                let waiting = if has_pending {
                    views::pending_scripts(engine)
                } else {
                    Vec::new()
                };
                (
                    views::watch_scripts(engine, gap_limit, &orders, per_wallet),
                    waiting.iter().map(|s| s.to_hex_string()).collect(),
                    has_pending,
                    views::holds_coins(engine),
                )
            });
            state.orders = orders;
            listed?
        }
    };
    // A wallet never synced holds nothing yet, which says nothing of
    // what its scripts hold: an empty status matches none a server
    // gives, and the watch syncs it once it starts.
    let never_synced = find_record(&state.payload, id)
        .ok()?
        .meta
        .last_sync
        .is_none();
    let (scripts, unlisted) = scripts;
    let scripts = scripts
        .into_iter()
        .map(|script| WatchedScript {
            status: if never_synced {
                Some(String::new())
            } else {
                script.status
            },
            ..script
        })
        .collect();
    Some(WatchedWallet {
        wallet_id: id.to_owned(),
        scripts,
        has_pending,
        pinned,
        holds_coins,
        unlisted,
        // Nothing of it while nothing waits: the list is then the same
        // from one block to the next, and is not handed over again.
        waiting: if has_pending {
            Waiting {
                scripts: waiting,
                tip,
            }
        } else {
            Waiting::default()
        },
    })
}

/// The scripts a sync reads to look again for the payments of a wallet
/// earlier syncs saw vanish, those whose second look is due at `now`:
/// `None` when none is, empty for a watched address, whose sync reads
/// its one script whatever it is asked.
fn vanished_scripts(state: &mut ManagerState, id: &str, now: u64) -> Option<Vec<String>> {
    let due = news::vanishing_due(&state.payload, id, now);
    if due.is_empty() {
        return None;
    }
    let record = find_record(&state.payload, id).ok()?;
    if matches!(record.meta.kind, WalletKind::SingleAddress { .. }) {
        return Some(Vec::new());
    }
    let engine = ensure_engine(state, id).ok()?;
    Some(views::scripts_touched_by(engine, &due)).filter(|scripts| !scripts.is_empty())
}

impl WalletManager {
    /// Starts the live watch of the active network, or starts it over:
    /// a watch already running is stopped and its receiver closes.
    /// Must be called inside a tokio runtime.
    ///
    /// # Contract for a host
    ///
    /// - Start it as soon as the vault is open, before or alongside the
    ///   app's own opening sync; there is nothing to wait for.
    /// - Once its connection is up and has read every script once, the
    ///   watch syncs, two at a time, the wallets whose scripts moved
    ///   while nothing listened, and hands out through
    ///   [`LiveEvent::Transaction`] what happened then: a payment that
    ///   arrived while the app was closed, the phone off, the service
    ///   killed. An Electrum server says which scripts moved; over any
    ///   other backend every wallet of the network is synced. The same
    ///   after a new configuration, and after a lost connection.
    /// - The opening sync of the app may race that catch-up. Each
    ///   transaction still comes out exactly once, through the watch or
    ///   through the app, provided the app claims after its own syncs
    ///   ([`Self::claim_announcements`]) and announces what it claims.
    /// - The events of one wallet come as its transactions, then its
    ///   [`LiveEvent::WalletSynced`]: a host may hold the first until
    ///   the second, to say them together.
    /// - At exit, see the module documentation: [`Self::live_stop`]
    ///   returns at once, and nothing of the core holds the runtime.
    pub async fn live_start(&self) -> CoreResult<LiveEvents> {
        self.live_start_with(None).await
    }

    pub(crate) async fn live_start_with(&self, timings: Option<Timings>) -> CoreResult<LiveEvents> {
        // From here a sync that names no server waits: the watch's first
        // pass opens before the watch exists, and the reading below takes
        // the lock a sync may be holding.
        let _starting = Starting::begin(&self.live_starting);
        let (config, wallets, applied, proven_tip) = self.watch_setup().await;
        let pace = timings.unwrap_or_else(|| Timings::of(&config));
        let (watch, changes) = LiveWatch::start_with(config.clone(), wallets.clone(), timings);
        watch.set_proven_tip(proven_tip);
        let (halt, halted) = watch::channel(false);
        let (events, receiver) = mpsc::channel(EVENT_QUEUE);
        let (offers, offered) = mpsc::unbounded_channel();
        let (reconfigured, configs) = watch::channel(0);
        let previous = self.live_slot().replace(Running {
            watch,
            config,
            wallets,
            applied,
            halt,
            offers,
            reconfigured,
        });
        if let Some(previous) = previous {
            previous.stop();
        }
        tokio::spawn(
            self.clone()
                .relay(changes, offered, configs, events, halted, pace),
        );
        // Whatever changed between the reading above and now.
        self.live_refresh().await;
        Ok(LiveEvents { events: receiver })
    }

    /// Stops the live watch and closes its connection. Returns at once,
    /// whatever the connection is doing, and abandons the syncs the
    /// watch started; the receiver of the events ends right after what
    /// it already holds. Idempotent.
    pub async fn live_stop(&self) {
        let running = self.live_slot().take();
        if let Some(running) = running {
            running.stop();
        }
    }

    /// Checks the connection now; see [`LiveWatch::tick`]. Nothing
    /// when no watch runs.
    pub async fn live_tick(&self) {
        if let Some(running) = self.live_slot().as_ref() {
            running.watch.tick();
        }
    }

    /// Where the watch stands, and how much of each wallet it hears;
    /// off, and nothing heard, when none runs.
    pub async fn live_status(&self) -> WatchStatus {
        match self.live_slot().as_ref() {
            Some(running) => running.watch.status(),
            None => WatchStatus::default(),
        }
    }

    /// Hands a running watch a sync someone else ran. What that sync
    /// found and nobody claimed is announced by the watch: a watch that
    /// starts no longer syncs a wallet whose scripts did not move, and
    /// its news would otherwise wait for the next one that does.
    pub(crate) fn live_offer(&self, report: &SyncReport) {
        if let Some(running) = self.live_slot().as_ref() {
            let _ = running.offers.send(report.clone());
        }
    }

    fn live_slot(&self) -> std::sync::MutexGuard<'_, Option<Running>> {
        self.live
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Hands a running watch the settings and the wallets as they are
    /// now. Every change that matters calls this; with no watch running
    /// it costs a lock. Of two calls that race, the later reading wins.
    pub(crate) async fn live_refresh(&self) {
        if self.live_slot().is_none() {
            return;
        }
        let (config, wallets, reading, proven_tip) = self.watch_setup().await;
        let mut slot = self.live_slot();
        let Some(running) = slot.as_mut() else {
            return;
        };
        if reading <= running.applied {
            return;
        }
        running.applied = reading;
        running.watch.set_proven_tip(proven_tip);
        if config != running.config {
            running.config = config.clone();
            running.wallets = wallets.clone();
            running.watch.reconfigure(config, wallets);
            running.reconfigured.send_modify(|count| *count += 1);
        } else if wallets != running.wallets {
            running.wallets = wallets.clone();
            running.watch.set_wallets(wallets);
        }
    }

    /// What the watcher needs to reach the backend of the active
    /// network: a copy of four settings, and nothing of the wallets.
    pub async fn watch_config(&self) -> WatchConfig {
        config_of(&*self.state.lock().await)
    }

    /// The scripts of every wallet of a network, in the order a
    /// transport should cover them; see
    /// [`crate::wallet::views::watch_scripts`]. A wallet whose engine
    /// cannot be loaded is left out.
    pub async fn watch_list(&self, network: Network) -> Vec<WatchedWallet> {
        list_of(&mut *self.state.lock().await, network)
    }

    /// The configuration and the list together, read under one lock,
    /// with the rank of that reading and the highest tip a sync of the
    /// network proved.
    async fn watch_setup(&self) -> (WatchConfig, Vec<WatchedWallet>, u64, Option<ProvenTip>) {
        let mut state = self.state.lock().await;
        let reading = self.watch_setups.fetch_add(1, Ordering::SeqCst) + 1;
        let config = config_of(&state);
        let wallets = list_of(&mut state, config.network);
        let proven_tip = proven_tip_of(&state, config.network);
        (config, wallets, reading, proven_tip)
    }

    /// What the syncs of `report.wallet_id` found worth announcing and
    /// nobody has claimed yet, now recorded as announced. Only the
    /// wallet of `report` is read: every sync, whoever ran it, recorded
    /// its findings in the vault, and they are handed out here to the
    /// first caller that asks. The record is in the vault, so this
    /// holds across restarts and across every caller of the process.
    ///
    /// What comes out, once per transaction and stage:
    ///
    /// - [`TxStage::Mempool`]: a transaction seen for the first time,
    ///   not yet in a block.
    /// - [`TxStage::Confirmed`]: its first confirmation, or a
    ///   transaction first seen already in a block. One seen and
    ///   confirmed before anyone claimed it comes out once, confirmed.
    /// - [`TxStage::Dropped`]: an incoming payment that came out at the
    ///   mempool stage left the mempool, and nothing the wallet holds
    ///   pays it instead. Warn that the money is not coming.
    ///
    /// A fee bump comes out as nothing. A new unconfirmed transaction
    /// that spends an output a pending one of the wallet spent, one
    /// that came out at the mempool stage, and that moves the wallet the
    /// same way, in or out, and by nearly as much, is recorded as said.
    /// As much is measured from the amount that came out. Whichever of
    /// them confirms comes out once, confirmed. A replacement that pays
    /// the wallet much less, or sends much more out, comes out as a
    /// transaction of its own, and an incoming payment it cut down, or
    /// stopped paying, comes out as dropped. One that replaces several
    /// payments stands for those its amount holds together, and each of
    /// the others comes out as dropped.
    ///
    /// A wallet's first sync records nothing: its whole history is an
    /// import, not news. What was pending then is news when it
    /// confirms.
    ///
    /// # Contract for a host
    ///
    /// - Claim after every sync you run, [`WalletManager::sync_wallet`],
    ///   [`WalletManager::rescan_wallet`] and each report of
    ///   [`WalletManager::sync_all`], whatever the report lists. A
    ///   report with nothing listed may come from a sync that ran for
    ///   another caller, and what it found waits here.
    /// - Announce everything returned, or drop it on purpose (alerts
    ///   off, a disguised app): nothing returned is ever returned
    ///   again. Whoever claims announces.
    /// - Do not leave out the wallets you saw synced for the first
    ///   time: the core already did, and what you would leave out may
    ///   be news another sync of that wallet found meanwhile.
    /// - Claims race safely. The live watch claims after each of its
    ///   own syncs, and after a host's when the host did not; a host sync and a watch sync of the same wallet,
    ///   at the same moment, announce each transaction exactly once
    ///   between them.
    /// - What nobody claims is kept twelve hours, then forgotten: a host
    ///   that syncs with its alerts off claims all the same, and drops
    ///   what it gets, or all of it is said the day they are turned on.
    pub async fn claim_announcements(&self, report: &SyncReport) -> CoreResult<Vec<LiveTx>> {
        self.claim_news(&report.wallet_id, usize::MAX).await
    }

    /// What one sync of one wallet amounts to, as notifications ready to
    /// post: [`notice::compose`], within the budget the process keeps for
    /// every caller, twenty a minute and twenty more for the payments no
    /// longer coming. The last one a budget lets through in a minute says
    /// that more is waiting; past it, nothing until the minute is over.
    ///
    /// # Contract for a host
    ///
    /// - Post what comes back, in order, as it is: the title, the text,
    ///   and, where the system lets one notification replace another,
    ///   the id, which names the payment. A notice without one is a line
    ///   that counts or sums up, and takes no payment's place.
    /// - Read the context at the moment of posting: a name changed, a
    ///   mask raised or a lock drawn since the sync began all count.
    /// - Ask only for what you post: what comes back has been counted.
    ///   With the alerts off or the app disguised, drop what you claimed
    ///   and ask for nothing.
    /// - A wallet removed since its news was claimed is said nothing of:
    ///   nothing comes back for it, not even under the app's name, and
    ///   nothing is counted. Post nothing for it either.
    pub async fn notices(
        &self,
        wallet_id: &str,
        held: &notice::Held,
        context: &notice::Context,
    ) -> Vec<notice::Notice> {
        if find_record(&self.state.lock().await.payload, wallet_id).is_err() {
            return Vec::new();
        }
        self.within_budget(notice::compose(wallet_id, held, context))
    }

    /// [`Self::notices`] for a batch of any wallets, as
    /// [`Self::claim_announcements`] or the live events hand them: wallet
    /// by wallet, in the order each one first appears, those removed
    /// since left out.
    pub async fn notices_of(
        &self,
        txs: impl IntoIterator<Item = LiveTx>,
        context: &notice::Context,
    ) -> Vec<notice::Notice> {
        let batch = notice::by_wallet(txs);
        let kept: Vec<_> = {
            let state = self.state.lock().await;
            batch
                .into_iter()
                .filter(|(wallet_id, _)| find_record(&state.payload, wallet_id).is_ok())
                .collect()
        };
        kept.into_iter()
            .flat_map(|(wallet_id, held)| {
                self.within_budget(notice::compose(&wallet_id, &held, context))
            })
            .collect()
    }

    pub(crate) fn within_budget(&self, composed: Vec<notice::Notice>) -> Vec<notice::Notice> {
        notice::within_budget(&mut self.budgets(), composed, SystemTime::now())
    }

    /// The notification that shows the person what an alert looks like,
    /// drawn on the budget of the transactions: a screen gone wrong
    /// cannot flood with it. `None` from the minute's twentieth on, the
    /// one a budget keeps for the line that says more is waiting.
    pub fn test_notice(&self) -> Option<notice::Notice> {
        let allowance = self.budgets().transactions.allow(SystemTime::now());
        (allowance == notice::Allowance::Post).then(notice::test_notice)
    }

    fn budgets(&self) -> std::sync::MutexGuard<'_, notice::Budgets> {
        self.notice_budgets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Takes up to `max` pieces of the news waiting for a wallet.
    async fn claim_news(&self, wallet_id: &str, max: usize) -> CoreResult<Vec<LiveTx>> {
        let now = crate::now_secs();
        let mut state = self.state.lock().await;
        if max == 0 || news::waiting(&state.payload, wallet_id, now) == 0 {
            return Ok(Vec::new());
        }
        state.commit(|payload| Ok(news::claim(payload, wallet_id, max, now)))
    }

    /// The wallets of the watched network with news nobody claimed, each
    /// with a report of its last sync, as the vault keeps it.
    async fn unclaimed_reports(&self) -> Vec<SyncReport> {
        let now = crate::now_secs();
        let state = self.state.lock().await;
        let network = state.payload.settings.active_network;
        state
            .payload
            .wallets
            .iter()
            .filter(|record| record.meta.network == network)
            .filter(|record| news::waiting(&state.payload, &record.meta.id, now) > 0)
            .map(|record| SyncReport {
                wallet_id: record.meta.id.clone(),
                new_tx_count: 0,
                new_txs: Vec::new(),
                confirmed_txs: Vec::new(),
                balance: record.meta.cached.balance,
                tip_height: record
                    .meta
                    .last_sync
                    .as_ref()
                    .map_or(0, |stamp| stamp.tip_height),
                took_ms: 0,
                backend: record
                    .meta
                    .last_sync
                    .as_ref()
                    .map(|stamp| stamp.backend.clone())
                    .unwrap_or_default(),
            })
            .collect()
    }

    /// How much news waits for a wallet.
    async fn news_waiting(&self, wallet_id: &str) -> usize {
        let now = crate::now_secs();
        news::waiting(&self.state.lock().await.payload, wallet_id, now)
    }

    /// Turns what the watch says into events: syncs the wallets it
    /// names, a few at a time and one at a time per wallet, and hands
    /// out what they found. Ends when the watch stops, and abandons the
    /// syncs still running then.
    async fn relay(
        self,
        mut changes: WatchEvents,
        mut offered: mpsc::UnboundedReceiver<SyncReport>,
        mut configs: watch::Receiver<u64>,
        events: mpsc::Sender<LiveEvent>,
        mut halted: watch::Receiver<bool>,
        pace: Timings,
    ) {
        let permits = Arc::new(Semaphore::new(SYNCS_AT_ONCE));
        let mut syncs: JoinSet<Synced> = JoinSet::new();
        // The wallet of each sync, and what that sync was asked for.
        let mut wallet_of: HashMap<tokio::task::Id, (String, Asked)> = HashMap::new();
        // A wallet with a sync under way, and what was asked of it since.
        let mut again: HashMap<String, Option<Asked>> = HashMap::new();
        let mut futile = Futile::default();
        // What a sync that failed was asked, run again at the next look.
        let mut owed: HashMap<String, Asked> = HashMap::new();
        // When the watch last ran the complete sync of a wallet it found
        // due: one that failed is not tried again at every look.
        let mut tried: HashMap<String, tokio::time::Instant> = HashMap::new();
        // The same for the look at a payment a sync saw vanish.
        let mut rechecked: HashMap<String, tokio::time::Instant> = HashMap::new();
        // How often the watch looks for both, besides at each block.
        let mut looks = tokio::time::interval_at(tokio::time::Instant::now() + pace.due, pace.due);
        looks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // What a sync found before the watch started, and nobody claimed:
        // a start no longer syncs a wallet whose scripts did not move.
        for report in self.unclaimed_reports().await {
            let wallet_id = report.wallet_id.clone();
            if !self
                .announce(&wallet_id, Ok(report), &events, &mut halted)
                .await
            {
                return;
            }
        }
        // The loop waits on its own copy: the ones below hand theirs to
        // what they call.
        let mut stop = halted.clone();
        loop {
            tokio::select! {
                () = stopped(&mut stop) => break,
                change = changes.next() => {
                    let Some(change) = change else {
                        break;
                    };
                    let event = match change {
                        WatchEvent::WalletChanged {
                            wallet_id,
                            reason,
                            scripts,
                            ..
                        } => {
                            let asked = Asked::of(reason, scripts);
                            self.ask(&mut syncs, &mut wallet_of, &mut again, &futile, &permits, &pace, wallet_id, asked);
                            continue;
                        }
                        WatchEvent::Confirmed { wallet_id, scripts, proven } => {
                            let asked = Asked::confirmed(scripts, proven);
                            self.ask(&mut syncs, &mut wallet_of, &mut again, &futile, &permits, &pace, wallet_id, asked);
                            continue;
                        }
                        WatchEvent::NewBlock { height } => {
                            self.look(&mut syncs, &mut wallet_of, &mut again, &futile, &permits, &pace, &mut owed, &mut tried, &mut rechecked).await;
                            LiveEvent::NewBlock { height }
                        }
                        WatchEvent::Status(status) => LiveEvent::Status(status),
                    };
                    if !deliver(&events, event, &mut halted).await {
                        break;
                    }
                }
                Ok(()) = configs.changed() => {
                    // Another network, another backend: what was asked
                    // under the old one is dropped, the syncs running or
                    // waiting for a permit with it. The watch catches up
                    // under the new one, as a start does.
                    syncs.abort_all();
                    wallet_of.clear();
                    again.clear();
                    owed.clear();
                    tried.clear();
                    rechecked.clear();
                }
                Some(report) = offered.recv() => {
                    // A sync of the watch's own under way claims it.
                    if again.contains_key(&report.wallet_id)
                        || self.news_waiting(&report.wallet_id).await == 0
                    {
                        continue;
                    }
                    let wallet_id = report.wallet_id.clone();
                    let report = SyncReport {
                        new_tx_count: 0,
                        new_txs: Vec::new(),
                        confirmed_txs: Vec::new(),
                        ..report
                    };
                    if !self.announce(&wallet_id, Ok(report), &events, &mut halted).await {
                        break;
                    }
                }
                _ = looks.tick() => {
                    self.look(&mut syncs, &mut wallet_of, &mut again, &futile, &permits, &pace, &mut owed, &mut tried, &mut rechecked).await;
                }
                Some(done) = syncs.join_next_with_id() => {
                    let (task, outcome) = match done {
                        Ok((task, outcome)) => (task, outcome),
                        Err(error) => (
                            error.id(),
                            Err(Failed {
                                message: "the sync stopped unexpectedly".to_owned(),
                                kind: ErrorCode::Internal,
                            }),
                        ),
                    };
                    let Some((wallet_id, asked)) = wallet_of.remove(&task) else {
                        continue;
                    };
                    // Before the news is claimed and handed out below.
                    let found = match &outcome {
                        Ok(report) => {
                            !report.new_txs.is_empty()
                                || !report.confirmed_txs.is_empty()
                                || self.news_waiting(&wallet_id).await > 0
                        }
                        Err(_) => false,
                    };
                    futile.settle(&wallet_id, &asked, found);
                    if outcome.is_err() {
                        let asked = match owed.remove(&wallet_id) {
                            Some(earlier) => earlier.and(asked),
                            None => asked,
                        };
                        owed.insert(wallet_id.clone(), asked);
                    }
                    if !self.announce(&wallet_id, outcome, &events, &mut halted).await {
                        break;
                    }
                    if let Some(Some(next)) = again.remove(&wallet_id) {
                        again.insert(wallet_id.clone(), None);
                        let hold = futile.hold(&wallet_id, &next, &pace);
                        let task = syncs.spawn(self.clone().live_sync(
                            wallet_id.clone(),
                            next.clone(),
                            permits.clone(),
                            hold,
                            pace.retries,
                        ));
                        wallet_of.insert(task.id(), (wallet_id, next));
                    }
                }
            }
        }
        syncs.abort_all();
        let _ = events.try_send(LiveEvent::Status(WatchStatus::default()));
    }

    /// Hands out what one sync of a wallet came to. False when the
    /// watch stopped or nobody takes the events any more.
    async fn announce(
        &self,
        wallet_id: &str,
        outcome: Synced,
        events: &mpsc::Sender<LiveEvent>,
        halted: &mut watch::Receiver<bool>,
    ) -> bool {
        match outcome {
            Ok(report) => {
                // Room is made in the queue before anything is claimed,
                // and what is claimed goes into that room at once: a
                // watch that stops, or a host that stops reading,
                // leaves the news in the vault, never claimed and lost.
                loop {
                    let waiting = self.news_waiting(wallet_id).await.min(CLAIM_BATCH);
                    if waiting == 0 {
                        break;
                    }
                    let room = tokio::select! {
                        room = events.reserve_many(waiting) => room,
                        () = stopped(halted) => return false,
                    };
                    let Ok(mut room) = room else {
                        return false;
                    };
                    let Ok(claimed) = self.claim_news(wallet_id, waiting).await else {
                        break;
                    };
                    let all = claimed.len() < waiting;
                    for tx in claimed {
                        if let Some(slot) = room.next() {
                            slot.send(LiveEvent::Transaction(tx));
                        }
                    }
                    if all {
                        break;
                    }
                }
                deliver(events, LiveEvent::WalletSynced { report }, halted).await
            }
            Err(Failed { message, kind }) => {
                deliver(
                    events,
                    LiveEvent::SyncFailed {
                        wallet_id: wallet_id.to_owned(),
                        message,
                        kind,
                    },
                    halted,
                )
                .await
            }
        }
    }

    /// Runs the sync `asked` of a wallet, or, with one under way, keeps
    /// it for when that one ends.
    #[allow(
        clippy::too_many_arguments,
        reason = "it borrows the run loop's locals one by one; a struct would have to own the loop's state"
    )]
    fn ask(
        &self,
        syncs: &mut JoinSet<Synced>,
        wallet_of: &mut HashMap<tokio::task::Id, (String, Asked)>,
        again: &mut HashMap<String, Option<Asked>>,
        futile: &Futile,
        permits: &Arc<Semaphore>,
        pace: &Timings,
        wallet_id: String,
        asked: Asked,
    ) {
        match again.get_mut(&wallet_id) {
            Some(next) => {
                *next = Some(match next.take() {
                    Some(earlier) => earlier.and(asked),
                    None => asked,
                });
            }
            None => {
                again.insert(wallet_id.clone(), None);
                let hold = futile.hold(&wallet_id, &asked, pace);
                let task = syncs.spawn(self.clone().live_sync(
                    wallet_id.clone(),
                    asked.clone(),
                    permits.clone(),
                    hold,
                    pace.retries,
                ));
                wallet_of.insert(task.id(), (wallet_id, asked));
            }
        }
    }

    /// What the watch runs of its own accord, at each block and every
    /// [`Timings::due`], while it has a session: the syncs that failed,
    /// again, and a complete sync of each wallet that has had none for a
    /// day. The syncs the watch asks for read only what moved, and a
    /// phone can keep a watch for days with no other sync: this is what
    /// reads, once a day, whatever the watch cannot hear, such as a
    /// script past what it follows of a wallet. And the scripts of a
    /// payment a sync saw vanish, ten minutes on, for a second sync to
    /// say whether it dropped: nothing moves on them after it left.
    #[allow(
        clippy::too_many_arguments,
        reason = "it borrows the run loop's locals one by one; a struct would have to own the loop's state"
    )]
    async fn look(
        &self,
        syncs: &mut JoinSet<Synced>,
        wallet_of: &mut HashMap<tokio::task::Id, (String, Asked)>,
        again: &mut HashMap<String, Option<Asked>>,
        futile: &Futile,
        permits: &Arc<Semaphore>,
        pace: &Timings,
        owed: &mut HashMap<String, Asked>,
        tried: &mut HashMap<String, tokio::time::Instant>,
        rechecked: &mut HashMap<String, tokio::time::Instant>,
    ) {
        if self.watch_serving().is_none() {
            return;
        }
        let now = tokio::time::Instant::now();
        tried.retain(|_, at| now.duration_since(*at) < DUE_RETRY);
        rechecked.retain(|_, at| now.duration_since(*at) < DUE_RETRY);
        let mut asks: Vec<(String, Asked)> = owed.drain().collect();
        for wallet_id in self.due_complete().await {
            if tried.contains_key(&wallet_id) {
                continue;
            }
            tried.insert(wallet_id.clone(), now);
            asks.push((wallet_id, Asked::of(ChangeReason::Started, Vec::new())));
        }
        for (wallet_id, scripts) in self.due_rechecks().await {
            if rechecked.contains_key(&wallet_id) {
                continue;
            }
            rechecked.insert(wallet_id.clone(), now);
            // Read as for a block: what is named, and no wait.
            asks.push((wallet_id, Asked::of(ChangeReason::NewBlock, scripts)));
        }
        for (wallet_id, asked) in asks {
            self.ask(
                syncs, wallet_of, again, futile, permits, pace, wallet_id, asked,
            );
        }
    }

    /// The wallets of the watched network whose last complete sync is a
    /// day old, or that never had one.
    async fn due_complete(&self) -> Vec<String> {
        let now = crate::now_secs();
        let state = self.state.lock().await;
        let network = state.payload.settings.active_network;
        state
            .payload
            .wallets
            .iter()
            .filter(|record| record.meta.network == network)
            .filter(|record| !crate::manager::complete_lately(&record.meta, now))
            .map(|record| record.meta.id.clone())
            .collect()
    }

    /// The wallets of the watched network with a payment a sync saw
    /// vanish whose second look is due, and the scripts to read for it.
    async fn due_rechecks(&self) -> Vec<(String, Vec<String>)> {
        let now = crate::now_secs();
        let mut state = self.state.lock().await;
        let network = state.payload.settings.active_network;
        let ids: Vec<String> = state
            .payload
            .wallets
            .iter()
            .filter(|record| record.meta.network == network)
            .map(|record| record.meta.id.clone())
            .collect();
        ids.into_iter()
            .filter_map(|id| vanished_scripts(&mut state, &id, now).map(|scripts| (id, scripts)))
            .collect()
    }

    /// The server the live watch has a session with, if any.
    fn watch_serving(&self) -> Option<(Network, Endpoint)> {
        self.live_slot()
            .as_ref()
            .and_then(|running| running.watch.serving())
    }

    /// What a sync on `endpoint` checks the histories it reads against:
    /// the statuses a running watch heard from that server, while its
    /// session there is open ([`crate::chain::electrum::status`]).
    pub(crate) fn told_on(&self, endpoint: &Endpoint) -> Option<Told> {
        let slot = self.live_slot();
        let watch = &slot.as_ref()?.watch;
        matches!(endpoint, Endpoint::Electrum(_)).then(|| Told {
            announced: watch.announced(),
            server: endpoint.clone(),
        })
    }

    /// The server a sync tries first while the live watch runs, and the
    /// network the watch is on: the one the watch has a session with,
    /// or, between two sessions, the one it last had a session with,
    /// unless it failed to reach it since or leaves it alone
    /// ([`crate::watch::LiveWatch::held`]). The watch already shows that
    /// server every script it follows, so a sync there shows the wallet
    /// to no other operator. None before the watch's first session: a
    /// server the watch has yet to reach may be one the network drops,
    /// and every sync would then wait on it before the next one.
    pub(crate) fn live_server(&self) -> Option<(Network, Endpoint)> {
        let slot = self.live_slot();
        let watch = &slot.as_ref()?.watch;
        watch.serving().or_else(|| watch.held())
    }

    /// Waits out the first pass of a running watch over its servers
    /// ([`LiveWatch::first_pass`]), for a sync of a wallet of `network`
    /// that names no server. Before its first session the watch names
    /// none, and the sync would go to the first of its own order: under
    /// the automatic backend, the head of the rotation, an operator other
    /// than the watch's, which would see every address of the wallet each
    /// time the app opens, the opening sync and the watch racing from the
    /// same start. A watch of another network has no server for this
    /// wallet: nothing to wait for.
    pub(crate) async fn live_first_pass(&self, network: Network) {
        let mut starting = self.live_starting.subscribe();
        let _ = tokio::time::timeout(LIVE_START, starting.wait_for(|starts| *starts == 0)).await;
        let first_pass = self
            .live_slot()
            .as_ref()
            .filter(|running| running.config.network == network)
            .map(|running| running.watch.first_pass());
        if let Some(first_pass) = first_pass {
            first_pass.await;
        }
    }

    /// The sync a change asked for, run under one of the permits once
    /// `hold` has passed: of the scripts that moved when the watch named
    /// them, on the server the watch listens to first, which holds what
    /// it said moved. A sync that found nothing behind a pushed change,
    /// read from another server, is run again after each of `retries`:
    /// that server may hear of the transaction a moment later. Read from
    /// the watch's own server, it found all there was.
    async fn live_sync(
        self,
        wallet_id: String,
        asked: Asked,
        permits: Arc<Semaphore>,
        hold: Duration,
        retries: [Duration; 2],
    ) -> Synced {
        if !hold.is_zero() {
            tokio::time::sleep(hold).await;
        }
        // One sync for the screens, from the proofs to the last retry:
        // the turns inside say nothing while this one is out.
        let turn = self.sync_turn(&wallet_id);
        let synced = self
            .live_sync_in_turn(&wallet_id, &asked, &permits, retries)
            .await;
        turn.end().await;
        synced
    }

    async fn live_sync_in_turn(
        &self,
        wallet_id: &str,
        asked: &Asked,
        permits: &Semaphore,
        retries: [Duration; 2],
    ) -> Synced {
        if !asked.proven.is_empty() {
            match self.take_confirmations(wallet_id, &asked.proven).await {
                Ok(Some(report)) => return Ok(report),
                // The wallet no longer holds what they were foretold
                // from: their scripts are read.
                Ok(None) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let reach = asked.reach();
        let sync = async || {
            let _permit = permits.acquire().await;
            let serving = self.watch_serving();
            let outcome = self
                .sync_wallet_read(wallet_id, reach.clone(), serving.clone(), &Spare::default())
                .await;
            (outcome, serving)
        };
        let (mut outcome, mut serving) = sync().await;
        for delay in retries {
            let found_nothing = matches!(
                &outcome,
                Ok((report, _)) if report.new_txs.is_empty() && report.confirmed_txs.is_empty()
            );
            let read_where_told = matches!(
                (&outcome, &serving),
                (Ok((_, Some(read))), Some((_, told))) if read == told
            );
            if asked.reason != ChangeReason::Activity
                || !found_nothing
                || read_where_told
                || self.news_waiting(wallet_id).await > 0
            {
                break;
            }
            tokio::time::sleep(delay).await;
            (outcome, serving) = sync().await;
        }
        outcome.map(|(report, _)| report).map_err(Failed::from)
    }
}
