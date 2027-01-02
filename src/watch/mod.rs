//! The live watcher: one long-lived connection to the configured
//! backend, turned into "something changed for wallet X".
//!
//! A sync asks the backend a question and hangs up. Between two syncs
//! nothing listens, so a payment is noticed at the next one. The
//! watcher is what listens: it keeps one connection open for the
//! active network and says when a watched script moved and when a
//! block arrived. It is a trigger and nothing more. It fetches no
//! transaction, holds no balance and never opens the vault: whoever
//! owns the vault runs the usual sync of the wallet that was named,
//! and the usual diff of that sync says what happened. One thing it
//! asks for besides: the proof of a confirmation it foretold, so that
//! the block that takes a payment costs that proof instead of a sync
//! ([`Proven`]). In the apps
//! that owner is [`crate::WalletManager`], whose `live_start` wires
//! the two together; this module can be driven on its own as well.
//!
//! # Transports
//!
//! In the order they are preferred:
//!
//! 1. **Electrum subscriptions.** `blockchain.scripthash.subscribe`
//!    for every watched script and `blockchain.headers.subscribe`, on
//!    one connection. The server pushes a new status the moment a
//!    script gains a mempool transaction, and again when it confirms.
//! 2. **The WebSocket of a mempool instance** (`/api/v1/ws`), for an
//!    Esplora backend that is one. It pushes every block, and
//!    transactions for as many scripts as the server allows on one
//!    connection and one message carries: ten on the public instances
//!    of mainnet, some six hundred on those of signet and the
//!    testnets, one by default. The scripts past that number are
//!    covered by polling.
//! 3. **Short polling** of any other Esplora: once a minute, the tip
//!    hash and at most three script lookups, the first two of the list
//!    every round and one more in rotation. About 240 requests an hour;
//!    with N scripts past the first two, each is read about every N
//!    minutes. On the user's own node, thirty lookups a round, every
//!    N/28 minutes each. Past what a mempool instance pushes, all
//!    three, or thirty, take turns: every N/3 minutes, or N/30.
//!
//! With the automatic public backend, an Electrum server of the
//! catalogue run by an operator that mode already rotates through is
//! tried first, so that push works without a setting. No host is ever
//! contacted that the configured backend does not already name.
//!
//! # What the server learns
//!
//! The scripts of the wallets, which every sync already hands it, and
//! one thing a sync does not: for how long the app stays connected,
//! and from which address. Onion hosts are reached through the same
//! Tor proxy a sync resolves and are refused without one; TLS is
//! checked as a sync checks it, accepted fingerprints included.
//!
//! # Contract
//!
//! - [`LiveWatch::start`] is called inside a tokio runtime and returns
//!   a handle and the single receiver of its events.
//! - The caller owns the list of what is watched and hands it over
//!   again after each sync ([`LiveWatch::set_wallets`]): newly revealed
//!   scripts are subscribed on the open connection, nothing else is
//!   sent again.
//! - [`WatchEvent::WalletChanged`] means "sync this wallet now", and
//!   names the scripts that moved when the transport can say: a sync
//!   of those scripts is enough. With `rescan` set, the change was seen
//!   past the addresses the wallet has revealed.
//! - [`WatchEvent::Confirmed`] means "take these confirmations": an
//!   Electrum server pushed, for a script whose wallet waits for a
//!   block, the status that what it holds comes to once the latest
//!   block took it, and proved each of those transactions in that
//!   block. The wallet checks the block against its own chain, and that
//!   it still holds what the guess was made from, and syncs the scripts
//!   named otherwise.
//! - Each script is listed with the status of the history the wallet
//!   holds for it ([`WatchedScript::status`]). An Electrum server is
//!   asked for every status once the connection is up, and a script
//!   whose status differs from the one listed is reported
//!   ([`ChangeReason::Started`]): what happened while nothing listened,
//!   and only that. The other transports cannot tell, and report every
//!   wallet once, scripts unnamed. The same after a new configuration.
//! - A lost connection is reopened with a capped, jittered backoff. An
//!   Electrum server is asked for every status again and the scripts
//!   whose status differs from what the wallet holds are reported; the
//!   other transports report every wallet once.
//! - An Electrum server that refuses a script, or takes no more past
//!   some number on one connection, is not asked for them again under
//!   the configuration: they are reported once, when refused, and left
//!   to the regular syncs. The status counts them with what the watch
//!   leaves out ([`WalletCoverage`]), and says which of the two left
//!   them out and what would bring them in ([`LeftOut`]): the apps
//!   phrase it and work nothing out. That number is asked again a day
//!   after it was learned, an hour after when it is none: the session
//!   open there ends, the next one asks for the whole list, and what
//!   the server refuses again is not reported again. A number learned
//!   from a cut for cost is not: the whole list would be cut again.
//! - A server is asked for its genesis block before it hears of any
//!   script. One of another network is refused, and left alone for a
//!   quarter of an hour ([`Exit::Refused`]) while the next one is
//!   tried. So is an Electrum server that cuts the watch for what it
//!   costs; back there, the watch asks it for half as many scripts.
//! - Timers stop while a phone sleeps. [`LiveWatch::tick`] is the
//!   entry point a host alarm calls: it measures the pause on the wall
//!   clock, pings at once, and cuts a backoff short.
//! - Start the watcher before the opening sync, so nothing falls
//!   between the two. Stop it when the vault locks.

mod electrum;
mod mempool;
mod poll;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bdk_wallet::bitcoin::block::Header;
use bdk_wallet::bitcoin::{ScriptBuf, Txid};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use crate::chain::electrum::status::{Announced, scripthash};
use crate::chain::tor::TorSettings;
use crate::chain::{self, BackendConfig, Endpoint, TrustedCerts};
use crate::network::Network;

/// Scripts watched for one wallet, past which the tail of its list is
/// left to the regular syncs.
pub const MAX_SCRIPTS_PER_WALLET: usize = 200;
/// Scripts watched in all.
pub const MAX_SCRIPTS: usize = 2_000;
/// Scripts watched in all on the user's own node. Every one is a
/// subscription the server keeps for the session. By default, Fulcrum
/// takes 75,000 from one address, and electrs as its author publishes it
/// sets no limit. Blockstream's electrs takes 10,000 on a connection
/// (`--electrum-subscription-limit`) and mempool's 100
/// (`--electrum-max-subscriptions`). ElectrumX counts a cost instead,
/// slows a session down past 1,000 and cuts it at 10,000
/// (`COST_SOFT_LIMIT`, `COST_HARD_LIMIT`): 20,000 subscriptions pass the
/// cut by its documentation, and are slowed down hard by its code. What
/// a server will not take is left to the syncs. A public server would
/// refuse what passes its own limit, which is why this is for a node the
/// user runs, whose owner can raise it.
pub const OWN_NODE_MAX_SCRIPTS: usize = 20_000;
/// Scripts watched for one wallet on the user's own node: as many as
/// in all, so that one large wallet may take the whole of it. They are
/// shared out between wallets rank by rank, so a large one never
/// crowds out the head of a small one. What a longer list costs is the
/// list itself, built under the lock of the vault after every sync,
/// from scripts the wallet's index already holds: measured on a wallet
/// that revealed 150,000 addresses, 20,000 of them take some tens of
/// milliseconds where deriving them took seconds, and on a wallet of
/// 30,000 transactions most of the time goes to reading its history,
/// which a list of 200 reads all the same.
pub const OWN_NODE_MAX_SCRIPTS_PER_WALLET: usize = OWN_NODE_MAX_SCRIPTS;
/// The longest script read from a list, in bytes: the consensus limit.
const MAX_SCRIPT_BYTES: usize = 10_000;
/// Events held for a consumer that lags. They coalesce, so a full
/// queue delays an event and never loses a wallet.
const EVENT_QUEUE: usize = 64;

/// How many scripts a watch takes of one wallet, and of all of them.
/// What it leaves out is heard at the next regular sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchLimits {
    pub per_wallet: usize,
    pub total: usize,
}

impl WatchLimits {
    /// What a watch asks of any server.
    pub const DEFAULT: WatchLimits = WatchLimits {
        per_wallet: MAX_SCRIPTS_PER_WALLET,
        total: MAX_SCRIPTS,
    };
    /// What it asks of the user's own node.
    pub const OWN_NODE: WatchLimits = WatchLimits {
        per_wallet: OWN_NODE_MAX_SCRIPTS_PER_WALLET,
        total: OWN_NODE_MAX_SCRIPTS,
    };

    /// The limits under a backend: higher when the user said it is their
    /// own node ([`BackendConfig::is_own_node`]).
    pub fn of(backend: &BackendConfig) -> WatchLimits {
        if backend.is_own_node() {
            WatchLimits::OWN_NODE
        } else {
            WatchLimits::DEFAULT
        }
    }
}

/// The two sets of limits the "This is my node" setting chooses
/// between, for the words under it: an app names them from here and
/// never keeps a copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchLimitsChoice {
    /// On any server: [`WatchLimits::DEFAULT`].
    pub any: WatchLimits,
    /// On the user's own node: [`WatchLimits::OWN_NODE`].
    pub own_node: WatchLimits,
}

impl WatchLimitsChoice {
    pub const CURRENT: WatchLimitsChoice = WatchLimitsChoice {
        any: WatchLimits::DEFAULT,
        own_node: WatchLimits::OWN_NODE,
    };
}

/// Everything the watcher needs to reach the backend, and nothing of
/// the vault: a copy of four settings and the data directory, where
/// the embedded Tor client keeps its state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchConfig {
    pub network: Network,
    pub backend: BackendConfig,
    pub electrum_certs: TrustedCerts,
    pub tor: TorSettings,
    pub data_dir: PathBuf,
    /// Seconds between two keepalive pings at most; `None` is 240. Each
    /// wait is drawn between seven tenths of it and all of it: a ping on
    /// the dot every four minutes marks the connection even through Tor.
    /// Electrum servers drop a session idle for about ten minutes. Held
    /// between 30 and 540.
    #[serde(default)]
    pub keepalive_secs: Option<u32>,
}

/// One script of a watched wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchedScript {
    /// The script pubkey, in hex.
    pub script: String,
    /// Past the addresses the wallet has revealed.
    pub lookahead: bool,
    /// The Electrum status of the history the wallet holds for this
    /// script, `None` when it holds none. An Electrum server that gives
    /// another status has something the wallet lacks, or lists the same
    /// transactions in another order; either way the script is synced.
    #[serde(default)]
    pub status: Option<String>,
    /// The counters an Esplora server keeps for this script, as the
    /// wallet's history makes them, `None` when unknown. The first
    /// counters polling reads of a script are compared with them: what
    /// arrived before the watch first read the script is not taken for
    /// where it stands.
    #[serde(skip)]
    pub(crate) counts: Option<poll::Fingerprint>,
    /// The history `status` hashes, in its order, when a transaction of
    /// it waits for a block; empty otherwise. What a block that takes
    /// them makes of the status is guessed from it ([`confirmed_at`]).
    #[serde(skip)]
    pub(crate) history: Vec<(Txid, i32)>,
}

/// One wallet to watch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchedWallet {
    pub wallet_id: String,
    /// Most likely to move first: a transport that cannot cover them
    /// all covers the head of the list.
    pub scripts: Vec<WatchedScript>,
    /// The wallet holds an unconfirmed transaction, so a new block is
    /// worth a sync on a transport that does not push confirmations.
    pub has_pending: bool,
    /// The user asked for this wallet to be watched before any other:
    /// its scripts come first, up to what a watch takes of one wallet.
    #[serde(default)]
    pub pinned: bool,
    /// The wallet holds a coin, confirmed or not. When the scripts are
    /// shared out, its script of each rank goes before an empty
    /// wallet's.
    #[serde(default)]
    pub holds_coins: bool,
    /// Scripts worth watching past the end of `scripts`, which the list
    /// stopped short of at what a watch takes of one wallet: zero when
    /// it is whole. Counted in what the watch leaves out of the wallet
    /// ([`WalletCoverage`]).
    #[serde(default)]
    pub unlisted: u32,
    /// What the wallet waits on, for a block to read the part of it the
    /// watch does not hear.
    #[serde(skip)]
    pub(crate) waiting: Waiting,
}

/// What a wallet waits for a block on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Waiting {
    /// The scripts of its transactions still waiting, in hex, listed or
    /// not. Empty when none waits, or when they are unknown.
    pub scripts: Vec<String>,
    /// The tip of the last sync that read the wallet.
    pub tip: Option<u32>,
}

/// Why a wallet is reported. Reasons heard together are kept as the
/// greatest, in the order below: a block asks only for what waits for
/// one, and a change on one script only for that script, and neither
/// may narrow a start or a reconnection heard with them, which ask for
/// the whole wallet and never wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeReason {
    /// A block arrived while the wallet held an unconfirmed
    /// transaction.
    NewBlock,
    /// The backend reported a change on one of the wallet's scripts.
    Activity,
    /// The watch started, or started over under a new configuration:
    /// what happened before it listened is unknown.
    Started,
    /// The connection was lost and reopened, and the transport cannot
    /// say what happened meanwhile.
    Reconnected,
}

/// What the watcher says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WatchEvent {
    /// Sync this wallet now. `scripts` are the scripts that moved, in
    /// hex, when the transport can say which, or for a block, those the
    /// wallet waits on and the server does not push; empty, the whole
    /// wallet. `rescan` says one of them lies past the addresses the
    /// wallet has revealed.
    WalletChanged {
        wallet_id: String,
        reason: ChangeReason,
        rescan: bool,
        #[serde(default)]
        scripts: Vec<String>,
    },
    /// A block took what the wallet waited for on the scripts named, in
    /// hex, as the status the server pushed for each foretold, and the
    /// watch holds the proof of each transaction in that block: the
    /// wallet takes the confirmations as they are, and syncs those
    /// scripts only if it no longer holds what the guess was made from.
    /// The proofs stay in the process: read back through serde, the
    /// event has none, and is a sync of the scripts named.
    Confirmed {
        wallet_id: String,
        scripts: Vec<String>,
        #[serde(skip)]
        proven: Vec<Proven>,
    },
    /// The chain has a new tip.
    NewBlock { height: u32 },
    /// The status changed; also readable at any time from
    /// [`LiveWatch::status`].
    Status(WatchStatus),
}

/// The confirmations of one script, foretold by the status its server
/// pushed and proven in the block that took them ([`WatchEvent::Confirmed`]).
///
/// The status a server gives a script hashes its history. When a block
/// takes what waited in the mempool there, that history becomes, in all
/// likelihood, the one the wallet holds with those transactions at the
/// height of the block, in the same order: the watch hashes that and
/// compares, as Electrum does, instead of having the history read
/// again. A status that matches is only the server's word, so each of
/// those transactions is proven in the block before anything is said,
/// as a sync proves it: the merkle branch the server hands for it must
/// lead to the root of the header it pushed, a header with the work of
/// its height. The wallet then checks that header against its
/// own chain ([`crate::manager`]) and that it still holds what the guess
/// was made from, and syncs the script when anything differs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proven {
    /// The script, in hex.
    pub(crate) script: String,
    /// The status the server pushed for it, which the guess matched.
    pub(crate) status: String,
    /// The transactions the block took, each proven in it.
    pub(crate) txids: Vec<Txid>,
    /// The latest headers the watch was given, up to that block, oldest
    /// first, each the parent of the next, and each with the work its
    /// network asks for.
    pub(crate) headers: Arc<Headers>,
    /// The server that pushed the status and the proofs.
    pub(crate) server: Endpoint,
}

/// Headers in a row, oldest first, from `first`: each the parent of the
/// next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Headers {
    pub first: u32,
    pub chain: Vec<Header>,
}

impl Headers {
    /// The height of the last one.
    pub fn last_height(&self) -> u32 {
        let len = u32::try_from(self.chain.len()).unwrap_or(u32::MAX);
        self.first.saturating_add(len).saturating_sub(1)
    }

    /// The header at `height`, if this holds it.
    pub fn at(&self, height: u32) -> Option<&Header> {
        let offset = height.checked_sub(self.first)?;
        self.chain.get(usize::try_from(offset).ok()?)
    }
}

/// What `held` comes to once a block at `height` takes every
/// transaction of it still waiting for one, 0 or -1, in the same order:
/// the history a server lists then, unless it took only some of them, or
/// put two of them in its block in another order. `None` when none
/// waits, or the history holds one past that height.
pub(crate) fn confirmed_at(held: &[(Txid, i32)], height: u32) -> Option<Vec<(Txid, i32)>> {
    let at = i32::try_from(height).ok()?;
    if !held.iter().any(|(_, height)| *height <= 0) || held.iter().any(|(_, height)| *height > at) {
        return None;
    }
    Some(
        held.iter()
            .map(|(txid, height)| (*txid, if *height <= 0 { at } else { *height }))
            .collect(),
    )
}

/// Where the watcher stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchState {
    /// Stopped, or nothing to watch.
    #[default]
    Off,
    /// Opening the first connection.
    Connecting,
    /// A push connection is open.
    Connected,
    /// The connection was lost; the next attempt is scheduled.
    Reconnecting,
    /// No push is available from this backend: it is polled.
    Polling,
}

/// How changes reach the watcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchTransport {
    Electrum,
    MempoolWebsocket,
    EsploraPolling,
}

/// What a screen, or a persistent notification, shows about the watch.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WatchStatus {
    pub state: WatchState,
    pub transport: Option<WatchTransport>,
    /// The host in use or being tried, never a full address.
    pub server: Option<String>,
    /// Why the last connection failed, while reconnecting.
    pub detail: Option<String>,
    /// Scripts in the list.
    pub watched_scripts: u32,
    /// Scripts the server pushes changes for; the rest are polled.
    /// Counted in steps of a hundred while an Electrum server answers
    /// the subscriptions, the last count always.
    pub pushed_scripts: u32,
    /// Scripts worth watching that the watch leaves to the regular
    /// syncs, past what it takes of one wallet or of all of them, or
    /// refused by the server it last opened a session with: a payment to
    /// one of them shows at the next sync, not at once.
    #[serde(default)]
    pub left_out_scripts: u32,
    /// The wallets those scripts belong to.
    #[serde(default)]
    pub left_out_wallets: u32,
    /// How much of each wallet of the list the watch hears, in the
    /// order of the list.
    #[serde(default)]
    pub wallets: Vec<WalletCoverage>,
    /// What an Electrum server says it runs, the way it answers
    /// `server.version`: "ElectrumX 1.18.0", "Fulcrum 1.12.0" and the
    /// like, from which [`Remedy::RaiseServerLimit`] names the setting
    /// of the user's own node that takes more.
    /// `None` over the other transports. Kept to one short line, as any
    /// words of a server.
    #[serde(default)]
    pub server_software: Option<String>,
    /// Why the watch leaves scripts to the regular syncs, and what would
    /// let it hear them: present exactly when it runs and
    /// `left_out_scripts` is not zero.
    #[serde(default)]
    pub left_out: Option<LeftOut>,
}

/// Why the watch leaves scripts to the regular syncs, the limits it
/// keeps to, and the way out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftOut {
    pub reason: LeftOutReason,
    /// What the watch takes under the backend in use.
    pub limits: WatchLimits,
    /// The backend is the user's own node, so `limits` are
    /// [`WatchLimits::OWN_NODE`].
    pub own_node: bool,
    /// `None` when nothing the user can do takes more: the limits of
    /// their own node reached, a server that turned scripts down one by
    /// one, or one that sets no limit to raise.
    pub remedy: Option<Remedy>,
}

/// What leaves the scripts out. The server, as soon as it refused any
/// of them: on the user's own node that is the one thing its owner can
/// change. Which wallets each reason touches, and how much,
/// [`WalletCoverage::refused_scripts`] says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftOutReason {
    /// The limits of the watch, per wallet or in all.
    LiveLimit,
    /// The server refused some, past the most it takes on one
    /// connection or one by one.
    ServerRefused,
}

/// What lets the watch hear the scripts it leaves out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Remedy {
    /// Watch through a node of the user's own and say so ("This is my
    /// node"): the watch then takes `limits`.
    OwnNode { limits: WatchLimits },
    /// Raise the subscription limit of the user's own node: `settings`
    /// are what its software calls it, empty with `server` when that
    /// software is not one the watch knows.
    RaiseServerLimit {
        server: Option<ServerSoftware>,
        settings: Vec<String>,
    },
}

/// An Electrum server whose subscription limit the watch knows how to
/// name, as it answers `server.version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerSoftware {
    /// `max_subs_per_ip`, 75,000 by default.
    Fulcrum,
    /// A cost per session rather than a count of subscriptions:
    /// `COST_SOFT_LIMIT` and `COST_HARD_LIMIT`.
    #[serde(rename = "electrumx")]
    ElectrumX,
    /// Blockstream's electrs, `electrs-esplora`:
    /// `--electrum-subscription-limit`.
    ElectrsEsplora,
    /// mempool's electrs: `--electrum-max-subscriptions`.
    MempoolElectrs,
}

impl ServerSoftware {
    /// The settings that raise its limit.
    fn settings(self) -> &'static [&'static str] {
        match self {
            ServerSoftware::Fulcrum => &["max_subs_per_ip"],
            ServerSoftware::ElectrumX => &["COST_SOFT_LIMIT", "COST_HARD_LIMIT"],
            ServerSoftware::ElectrsEsplora => &["--electrum-subscription-limit"],
            ServerSoftware::MempoolElectrs => &["--electrum-max-subscriptions"],
        }
    }
}

/// What an Electrum server says it runs, first in its answer to
/// `server.version`, read in this one place for every use the watch has
/// of it: the setting that raises its limit, and how many subscriptions
/// a session keeps awaiting their answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Software {
    /// One whose limit the watch knows how to name.
    Named(ServerSoftware),
    /// electrs as its author publishes it (`electrs/0.10.9`), which caps
    /// nothing.
    Electrs,
    /// Anything else, or nothing said.
    Unknown,
}

impl Software {
    pub(crate) fn of(words: Option<&str>) -> Software {
        use ServerSoftware::*;
        let name = words.unwrap_or_default().trim().to_ascii_lowercase();
        let named = if name.starts_with("fulcrum") {
            Fulcrum
        } else if name.starts_with("electrumx") {
            ElectrumX
        } else if name.starts_with("electrs-esplora") {
            ElectrsEsplora
        } else if name.starts_with("mempool-electrs") {
            MempoolElectrs
        } else if name.starts_with("electrs/") {
            return Software::Electrs;
        } else {
            return Software::Unknown;
        };
        Software::Named(named)
    }
}

impl Remedy {
    /// What raises the limit of the user's own node, by what it says it
    /// runs. electrs as its author publishes it caps nothing, so there is
    /// nothing to raise.
    fn raise(software: Option<&str>) -> Option<Remedy> {
        let server = match Software::of(software) {
            Software::Named(server) => Some(server),
            Software::Electrs => return None,
            Software::Unknown => None,
        };
        let settings = server.map_or(&[][..], ServerSoftware::settings);
        Some(Remedy::RaiseServerLimit {
            server,
            settings: settings.iter().map(|&setting| setting.to_owned()).collect(),
        })
    }
}

impl LeftOut {
    /// The verdict on what `coverage` leaves out under `backend`.
    /// `past_server_limit` says the server's limit on one connection
    /// left scripts out, the one refusal a setting of the server lifts;
    /// `software` is what that server says it runs.
    fn of(
        coverage: &[WalletCoverage],
        backend: &BackendConfig,
        past_server_limit: bool,
        software: Option<&str>,
    ) -> LeftOut {
        let own_node = backend.is_own_node();
        let reason = if coverage.iter().any(|wallet| wallet.refused_scripts > 0) {
            LeftOutReason::ServerRefused
        } else {
            LeftOutReason::LiveLimit
        };
        let remedy = if !own_node {
            Some(Remedy::OwnNode {
                limits: WatchLimits::OWN_NODE,
            })
        } else if past_server_limit {
            Remedy::raise(software)
        } else {
            None
        };
        LeftOut {
            reason,
            limits: WatchLimits::of(backend),
            own_node,
            remedy,
        }
    }
}

/// How much of one wallet the live watch hears.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletCoverage {
    pub wallet_id: String,
    pub coverage: Coverage,
    /// Scripts of the wallet the watch hears, one it shares with
    /// another wallet included: those of the list the server took, or
    /// is still to be asked for.
    pub watched_scripts: u32,
    /// Scripts of the wallet worth watching that it leaves to the
    /// regular syncs: past the caps on the list, or refused by the
    /// server.
    pub left_out_scripts: u32,
    /// Of those, the ones the server refused, one by one or past the
    /// most it takes on one connection; the rest are past the limits of
    /// the watch.
    #[serde(default)]
    pub refused_scripts: u32,
}

/// Whether a wallet is watched whole, in part, or only synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    /// Every script worth watching is: a payment shows at once.
    Live,
    /// The head of the wallet is: its coins first, then its newest
    /// unused addresses and the ones ahead. A payment to the rest
    /// shows at the next sync.
    Partial,
    /// None is: every payment shows at the next sync.
    SyncOnly,
}

impl WalletCoverage {
    fn of(
        wallet_id: String,
        watched_scripts: u32,
        left_out_scripts: u32,
        refused_scripts: u32,
    ) -> WalletCoverage {
        let coverage = if watched_scripts == 0 {
            Coverage::SyncOnly
        } else if left_out_scripts == 0 {
            Coverage::Live
        } else {
            Coverage::Partial
        };
        WalletCoverage {
            wallet_id,
            coverage,
            watched_scripts,
            left_out_scripts,
            refused_scripts,
        }
    }
}

/// Durations of the watcher, in one place so tests can shorten them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timings {
    /// Quiet time after the last change of a burst before the wallet
    /// is reported.
    pub quiet: Duration,
    /// The longest a burst may hold a report back.
    pub burst: Duration,
    /// The shortest time between two reports of the same wallet. Short:
    /// a confirmation often follows the arrival it confirms by a second,
    /// and waits for it. What a server that floods notifications costs
    /// is held down further on, where the syncs run: one at a time per
    /// wallet, and less and less often when they find nothing.
    pub gap: Duration,
    /// The longest wait between two keepalive pings: see
    /// [`Timings::keepalive_wait`].
    pub keepalive: Duration,
    /// How long a ping may go unanswered.
    pub pong: Duration,
    pub backoff_first: Duration,
    pub backoff_cap: Duration,
    /// A connection that lasted this long resets the backoff.
    pub stable: Duration,
    pub connect: Duration,
    pub tor_connect: Duration,
    pub poll: Duration,
    /// While polling, how often push is tried again.
    pub reprobe: Duration,
    /// For the live alerts ([`crate::live`]): the delays after which a
    /// sync that found nothing behind a pushed change is run again. The
    /// push may come from one server and the sync read another, which
    /// hears of the transaction a moment later.
    pub retries: [Duration; 2],
    /// For the live alerts too: the first wait put before the sync of a
    /// wallet whose pushed changes the syncs keep finding nothing
    /// behind, doubled each time after, up to `hold_cap`.
    pub hold: Duration,
    pub hold_cap: Duration,
    /// For the live alerts too: how often the watch runs again the syncs
    /// that failed, and looks for a wallet whose last complete sync is a
    /// day old. It also does at each block.
    pub due: Duration,
    /// How long a server that refused the watch is left alone: see
    /// [`Exit::Refused`].
    pub refused: Duration,
    /// How long the most an Electrum server takes on one connection is
    /// kept before it is asked for the whole list again: see
    /// [`Refusals::ran_out`].
    pub limit_kept: Duration,
    /// The same for a server that took none, which leaves the watch
    /// nothing to push: kept a shorter while.
    pub zero_limit_kept: Duration,
    /// For the live alerts too: how long after the watch starts, takes
    /// a new configuration or gets its first wallets, a sync waits for
    /// its first session at the most: see [`LiveWatch::first_pass`].
    /// When a server of the configuration is a `.onion`, the longer of
    /// this and `tor_connect`: Tor carries the connections to onion
    /// servers, and to no other.
    pub first_session: Duration,
    /// How long an Electrum session may go without a new block before
    /// the tip of another server of the same operator is read: see
    /// [`electrum`]. Two hours: on mainnet, about one window of two
    /// hours in 160 000 sees no block.
    pub stale: Duration,
}

impl Timings {
    /// The wait before the next keepalive ping, drawn between seven
    /// tenths of [`Self::keepalive`] and all of it, never more: a server
    /// drops a session idle for ten minutes.
    pub(crate) fn keepalive_wait(&self) -> Duration {
        self.keepalive.mul_f64(0.7 + 0.3 * rand::random::<f64>())
    }

    pub(crate) fn of(config: &WatchConfig) -> Self {
        let keepalive = config.keepalive_secs.unwrap_or(240).clamp(30, 540);
        Timings {
            quiet: Duration::from_millis(300),
            burst: Duration::from_secs(2),
            gap: Duration::from_secs(1),
            keepalive: Duration::from_secs(u64::from(keepalive)),
            pong: Duration::from_secs(20),
            backoff_first: Duration::from_secs(2),
            backoff_cap: Duration::from_secs(120),
            stable: Duration::from_secs(60),
            connect: Duration::from_secs(20),
            tor_connect: Duration::from_secs(60),
            poll: Duration::from_secs(60),
            reprobe: Duration::from_secs(30 * 60),
            retries: [Duration::from_secs(3), Duration::from_secs(10)],
            hold: Duration::from_secs(30),
            hold_cap: Duration::from_secs(10 * 60),
            due: Duration::from_secs(10 * 60),
            refused: Duration::from_secs(15 * 60),
            limit_kept: Duration::from_secs(24 * 60 * 60),
            zero_limit_kept: Duration::from_secs(60 * 60),
            first_session: Duration::from_secs(20),
            stale: Duration::from_secs(2 * 60 * 60),
        }
    }
}

enum Command {
    /// The wallets, and, when they come to a watch that followed no
    /// script, the count of setups handed over so far, this one
    /// included: see [`LiveWatch::first_pass`].
    Wallets(Vec<WatchedWallet>, Option<u64>),
    /// The new configuration, the wallets, and the count of setups.
    Reconfigure(Box<WatchConfig>, Vec<WatchedWallet>, u64),
    Tick,
    Stop,
}

/// The handle on a running watcher. Dropping it stops the watcher.
#[derive(Debug)]
pub struct LiveWatch {
    commands: mpsc::UnboundedSender<Command>,
    status: watch::Receiver<WatchStatus>,
    /// The server the open session talks to.
    serving: watch::Receiver<Option<(Network, Endpoint)>>,
    /// The server of the last session, while the watch still counts on
    /// it: see [`LiveWatch::held`].
    held: watch::Receiver<Option<(Network, Endpoint)>>,
    /// Where the first pass of the latest setup the watcher took stands:
    /// see [`LiveWatch::first_pass`].
    first_pass: watch::Receiver<FirstPass>,
    /// The setups handed to the watcher so far that may open a first
    /// pass, the first one counted: a configuration, or wallets coming to
    /// a watch that followed no script. The watcher may not have taken
    /// the latest yet.
    setups: std::sync::atomic::AtomicU64,
    /// Whether the last list of wallets handed over held no script. Held
    /// while a setup is counted and sent: two lists handed over at once
    /// reach the watcher in the order they were counted, and the one that
    /// opens a pass is the one that comes to a watch that followed none.
    followed_none: std::sync::Mutex<bool>,
    /// Set once to stop the watcher, whatever it is waiting on.
    halt: watch::Sender<bool>,
    /// What the server of the open session announced of each script.
    announced: Announced,
    /// The highest tip a sync of the network proved: see
    /// [`LiveWatch::set_proven_tip`].
    proven_tip: watch::Sender<Option<ProvenTip>>,
}

/// A tip a sync proved the height of, and when, by the device's clock,
/// as the stamp of that sync keeps both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenTip {
    pub height: u32,
    /// Unix seconds.
    pub at: u64,
}

/// The first pass of the watch over its servers, which a sync that names
/// no server waits out: see [`LiveWatch::first_pass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FirstPass {
    /// The latest setup the watcher took, counted from 1.
    setup: u64,
    /// Until when a sync waits for the pass; `None` once it is over: a
    /// session opened, every server was tried, there is nothing to
    /// watch, or the configuration names a single server, which leaves
    /// a sync no other.
    until: Option<Instant>,
}

/// Whether a list of wallets gives the watch no script to follow: none
/// it takes ([`watchable`]). The watch takes the first script it can of
/// any list, whatever its limits, so this is what the watcher finds once
/// it reads the list ([`Watched::new`]): a list of scripts it cannot
/// take, which used to count as one to follow, left the next list,
/// the first it could, without the first pass it opens.
fn no_scripts(wallets: &[WatchedWallet]) -> bool {
    wallets.iter().all(|wallet| {
        wallet
            .scripts
            .iter()
            .all(|listed| !watchable(&listed.script))
    })
}

/// Whether the watch takes a script listed, in hex: one no longer than
/// the consensus allows, and spelled right.
fn watchable(script: &str) -> bool {
    !script.is_empty()
        && script.len() <= 2 * MAX_SCRIPT_BYTES
        && ScriptBuf::from_hex(script).is_ok()
}

/// How long a sync waits for the watcher to take a setup just handed to
/// it, which it does between two awaits: a bound, never reached in
/// practice.
const TAKE_SETUP: Duration = Duration::from_secs(1);

/// The single receiver of a watcher's events.
#[derive(Debug)]
pub struct WatchEvents {
    events: mpsc::Receiver<WatchEvent>,
}

impl WatchEvents {
    /// The next event; `None` once the watcher has stopped.
    pub async fn next(&mut self) -> Option<WatchEvent> {
        self.events.recv().await
    }
}

impl LiveWatch {
    /// Starts watching. Must be called inside a tokio runtime, which
    /// the watcher's task then lives on.
    pub fn start(config: WatchConfig, wallets: Vec<WatchedWallet>) -> (LiveWatch, WatchEvents) {
        Self::start_with(config, wallets, None)
    }

    pub(crate) fn start_with(
        config: WatchConfig,
        wallets: Vec<WatchedWallet>,
        timings: Option<Timings>,
    ) -> (LiveWatch, WatchEvents) {
        let fixed_timings = timings.is_some();
        let timings = timings.unwrap_or_else(|| Timings::of(&config));
        let (commands, command_rx) = mpsc::unbounded_channel();
        let (event_tx, events) = mpsc::channel(EVENT_QUEUE);
        let (status_tx, status) = watch::channel(WatchStatus::default());
        let (serving_tx, serving) = watch::channel(None);
        let (held_tx, held) = watch::channel(None);
        let announced = Announced::default();
        let (first_pass_tx, first_pass) = watch::channel(FirstPass {
            setup: 1,
            until: None,
        });
        let (proven_tip, proven_tip_rx) = watch::channel(None);
        let mut hub = Hub {
            proven_tip: proven_tip_rx,
            announced: announced.clone(),
            serving: serving_tx,
            held: held_tx,
            first_pass: first_pass_tx,
            config,
            timings,
            watched: Watched::default(),
            commands: command_rx,
            events: event_tx,
            status: status_tx,
            debounce: Debouncer::default(),
            tip: None,
            block_at: None,
            tip_moved: false,
            caught_up: false,
            interrupted: false,
            statuses: HashMap::new(),
            fingerprints: HashMap::new(),
            track_limit: None,
            shunned: HashMap::new(),
            refusals: HashMap::new(),
            paces: HashMap::new(),
            turns: poll::Turns::default(),
            heard_by: None,
            last_alive: SystemTime::now(),
            fixed_timings,
            reopened: false,
        };
        let followed_none = no_scripts(&wallets);
        hub.watched = Watched::new(wallets, WatchLimits::of(&hub.config.backend));
        hub.open_first_pass(1);
        let (halt, halted) = watch::channel(false);
        tokio::spawn(watcher(hub, halted));
        (
            LiveWatch {
                commands,
                status,
                serving,
                held,
                first_pass,
                setups: std::sync::atomic::AtomicU64::new(1),
                followed_none: std::sync::Mutex::new(followed_none),
                halt,
                announced,
                proven_tip,
            },
            WatchEvents { events },
        )
    }

    /// The highest tip a sync of the watched network proved, `None` when
    /// none did. On mainnet, a tip the server announces past what the
    /// chain can have grown since ([`chain::height_limit_from`]) is not
    /// read, as one past [`chain::height_limit`] is not: it would be the
    /// height every block after it is compared with. Cheap, and safe to
    /// call at any rate.
    pub fn set_proven_tip(&self, tip: Option<ProvenTip>) {
        self.proven_tip.send_replace(tip);
    }

    /// Replaces the list of what is watched: after a sync, a wallet
    /// added or removed. Scripts already subscribed stay as they are.
    pub fn set_wallets(&self, wallets: Vec<WatchedWallet>) {
        // Only wallets coming to a watch that followed no script open a
        // first pass; any other list leaves the syncs as they were.
        let mut followed_none = self.handing();
        let had_none = std::mem::replace(&mut *followed_none, no_scripts(&wallets));
        let count = had_none.then(|| self.next_setup());
        let _ = self.commands.send(Command::Wallets(wallets, count));
    }

    /// Counts one more setup handed to the watcher.
    fn next_setup(&self) -> u64 {
        self.setups
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1
    }

    /// Another network, another backend, other Tor settings, a newly
    /// accepted certificate: the connection is reopened under them.
    pub fn reconfigure(&self, config: WatchConfig, wallets: Vec<WatchedWallet>) {
        let mut followed_none = self.handing();
        *followed_none = no_scripts(&wallets);
        let count = self.next_setup();
        let _ = self
            .commands
            .send(Command::Reconfigure(Box::new(config), wallets, count));
    }

    /// The lock under which a setup is counted and sent: see
    /// [`LiveWatch::followed_none`].
    fn handing(&self) -> std::sync::MutexGuard<'_, bool> {
        self.followed_none
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Checks the connection now. For a host whose timers stop while
    /// it sleeps: called from an alarm, and when the network changes.
    /// Pings at once and gives the answer a short budget, cuts a
    /// backoff short, and runs a poll round that is due. Cheap, and
    /// safe to call at any rate.
    pub fn tick(&self) {
        let _ = self.commands.send(Command::Tick);
    }

    pub fn status(&self) -> WatchStatus {
        if *self.halt.borrow() {
            return WatchStatus::default();
        }
        self.status.borrow().clone()
    }

    /// The server the open session talks to, and the network it is
    /// watched for, if one is open: it holds whatever it said moved, so
    /// a sync of a wallet of that network that follows reads it there.
    pub(crate) fn serving(&self) -> Option<(Network, Endpoint)> {
        if *self.halt.borrow() {
            return None;
        }
        self.serving.borrow().clone()
    }

    /// The server of the last session the watch opened, and the network
    /// it is watched for, until the watch fails to reach it again or
    /// leaves it alone: between two sessions, the server the watch most
    /// likely comes back to. A lost session keeps it, since the phone
    /// that slept or changed networks lost it, not the server. None
    /// before a first session, under a new configuration, and once the
    /// watch stops.
    pub(crate) fn held(&self) -> Option<(Network, Endpoint)> {
        if *self.halt.borrow() {
            return None;
        }
        self.held.borrow().clone()
    }

    /// The statuses the server of the open session announced, as a sync
    /// on that server checks the histories it reads against them.
    pub(crate) fn announced(&self) -> Announced {
        self.announced.clone()
    }

    /// Waits for the end of the watch's first pass over its servers: a
    /// session open, none to be had from any of them, nothing to watch,
    /// or the watch stopped. A pass opens when the watch starts, when it
    /// takes a new configuration, and when wallets come to a watch that
    /// had none to follow, an empty vault that gets its first wallet:
    /// one deadline each, [`Timings::first_session`] after the watcher
    /// took it, so that a server that does not answer holds the syncs
    /// back that long once, not each of them in turn; past it, and once
    /// the pass is over, this returns at once. A configuration that names
    /// a single server has nothing to wait for. Owns what it waits on:
    /// the handle may go while it waits.
    pub(crate) fn first_pass(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut pass = self.first_pass.clone();
        let wanted = self.setups.load(std::sync::atomic::Ordering::SeqCst);
        let halted = *self.halt.borrow();
        async move {
            if halted {
                return;
            }
            let taking = Instant::now() + TAKE_SETUP;
            loop {
                let FirstPass { setup, until } = *pass.borrow_and_update();
                let until = match until {
                    // The watcher is still on an older setup.
                    _ if setup < wanted => taking,
                    Some(until) => until,
                    None => return,
                };
                if Instant::now() >= until {
                    return;
                }
                tokio::select! {
                    changed = pass.changed() => if changed.is_err() {
                        return;
                    },
                    () = tokio::time::sleep_until(until) => {}
                }
            }
        }
    }

    /// Stops the watcher and closes its connection, at once: the task
    /// is dropped wherever it waits, a connection being opened, a
    /// server that stopped answering, a Tor circuit being built.
    /// Idempotent.
    pub fn stop(&self) {
        let _ = self.halt.send(true);
        let _ = self.commands.send(Command::Stop);
    }
}

impl Drop for LiveWatch {
    fn drop(&mut self) {
        self.stop();
    }
}

// --- what is watched ------------------------------------------------------

/// One script as the transports need it.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    pub script: ScriptBuf,
    /// Hex of the script: its key here and on a mempool WebSocket.
    pub hex: String,
    /// The Electrum script hash: SHA-256 of the script, reversed.
    pub scripthash: String,
    pub lookahead: bool,
    /// Indexes into [`Watched::wallets`].
    pub owners: Vec<usize>,
    /// The status each owner holds for the script, in the same order.
    pub statuses: Vec<Option<String>>,
    /// The counters each owner holds for it, in the same order.
    pub counts: Vec<Option<poll::Fingerprint>>,
    /// The history behind each owner's status, in the same order, when
    /// a transaction of it waits for a block: see
    /// [`WatchedScript::history`].
    pub histories: Vec<Vec<(Txid, i32)>>,
}

/// The list in the order transports cover it, a transport that covers
/// ten scripts covering its head. The scripts are taken rank by rank:
/// the first script of every wallet, then the second of each, and so
/// on, so the head of every wallet comes before the tail of any. The
/// wallets the user pinned come first, rank by rank among themselves,
/// up to what a watch takes of one wallet. The others follow, and at
/// each rank a wallet that holds coins goes before an empty one, in the
/// order of the list otherwise. Past the cap on the whole list, a script
/// is left out, pinned or not, unless a wallet already in the list
/// shares it: then it is heard for both.
#[derive(Debug, Default)]
pub(crate) struct Watched {
    pub wallets: Vec<(String, bool)>,
    pub entries: Vec<Entry>,
    /// Scripts worth watching of each wallet, listed or not, in the
    /// order of the wallets.
    worth: Vec<u32>,
    /// What each wallet waits on, in the same order.
    waiting: Vec<Waiting>,
    by_hex: HashMap<String, usize>,
    by_scripthash: HashMap<String, usize>,
}

/// What a server refused of the list, kept for the configuration: the
/// scripts it turned down one by one, a history too long for it to hash
/// for instance, and the most it takes on one connection, once it said
/// so or refused several in a row. The next session there asks for the
/// head of the list up to that many, the scripts it turned down left
/// out, and leaves the rest to the regular syncs, the way the cap on
/// the list does. That most is only what the server took at one time:
/// its operator may raise it, and a limit per address counts the other
/// connections from it, which close. It is asked again once it ran out
/// ([`Refusals::ran_out`]), unless it came from a cut for cost.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Refusals {
    pub limit: Option<usize>,
    /// When `limit` was learned, on the wall clock: it keeps running
    /// while the computer sleeps, as the server's limit does.
    pub learned: Option<SystemTime>,
    /// `limit` is what was left after a cut for cost, ElectrumX past its
    /// budget: asked again, the whole list would only be cut again, so
    /// it holds for the configuration.
    pub cut: bool,
    /// Script hashes.
    pub scripts: HashSet<String>,
    /// Script hashes a limit that ran out had left out: reported when it
    /// was learned and left to the regular syncs since, they are not
    /// reported again if the server refuses them anew. Kept until a
    /// session has had an answer for every script of its first pass, so
    /// that one lost before the server refused them does not undo it.
    pub left_out: HashSet<String>,
}

impl Refusals {
    /// The server takes `limit` subscriptions on one connection, as of
    /// now.
    pub fn learn(&mut self, limit: usize) {
        self.limit = Some(limit);
        self.learned = Some(SystemTime::now());
        self.cut = false;
    }

    /// The server cut the watch for what it costs, and the next session
    /// there asks for `limit` scripts: see [`Self::cut`].
    pub fn learn_cut(&mut self, limit: usize) {
        self.learn(limit);
        self.cut = true;
    }

    /// Whether the limit was kept long enough for the server to be asked
    /// for the whole list again: [`Timings::limit_kept`] after it was
    /// learned, [`Timings::zero_limit_kept`] when the server took none,
    /// and never when it came from a cut for cost.
    pub fn ran_out(&self, timings: &Timings, now: SystemTime) -> bool {
        let (Some(limit), Some(learned)) = (self.limit, self.learned) else {
            return false;
        };
        if self.cut {
            return false;
        }
        let kept = if limit == 0 {
            timings.zero_limit_kept
        } else {
            timings.limit_kept
        };
        match now.duration_since(learned) {
            Ok(kept_for) => kept_for >= kept,
            // The clock was set back past the moment it was learned:
            // how long it was kept is unknown.
            Err(_) => true,
        }
    }
}

impl Watched {
    fn new(wallets: Vec<WatchedWallet>, limits: WatchLimits) -> Self {
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let mut watched = Watched {
            wallets: wallets
                .iter()
                .map(|wallet| (wallet.wallet_id.clone(), wallet.has_pending))
                .collect(),
            // What is left out of each wallet is what is worth watching
            // and not heard: the scripts listed past what a watch takes
            // of one wallet, or whose rank the cap on the whole list cut
            // off, and those the list itself stopped short of. A script
            // listed twice counts once.
            worth: wallets
                .iter()
                .map(|wallet| {
                    let listed: HashSet<String> = wallet
                        .scripts
                        .iter()
                        .map(|listed| listed.script.to_ascii_lowercase())
                        .collect();
                    count(listed.len()).saturating_add(wallet.unlisted)
                })
                .collect(),
            waiting: wallets
                .iter()
                .map(|wallet| wallet.waiting.clone())
                .collect(),
            ..Watched::default()
        };
        let (pinned, mut others): (Vec<usize>, Vec<usize>) =
            (0..wallets.len()).partition(|&owner| wallets[owner].pinned);
        // A stable sort: the list keeps its order within each side.
        others.sort_by_key(|&owner| !wallets[owner].holds_coins);
        for group in [pinned, others] {
            let longest = group
                .iter()
                .map(|&owner| wallets[owner].scripts.len().min(limits.per_wallet))
                .max()
                .unwrap_or(0);
            for rank in 0..longest {
                for &owner in &group {
                    let Some(listed) = wallets[owner].scripts.get(rank) else {
                        continue;
                    };
                    if !watchable(&listed.script) {
                        continue;
                    }
                    let hex = listed.script.to_ascii_lowercase();
                    let status = || {
                        listed
                            .status
                            .as_deref()
                            .map(|status| status.chars().take(64).collect::<String>())
                    };
                    if let Some(&index) = watched.by_hex.get(&hex) {
                        let entry = &mut watched.entries[index];
                        if !entry.owners.contains(&owner) {
                            entry.owners.push(owner);
                            entry.statuses.push(status());
                            entry.counts.push(listed.counts);
                            entry.histories.push(listed.history.clone());
                        }
                        entry.lookahead &= listed.lookahead;
                        continue;
                    }
                    if watched.entries.len() >= limits.total {
                        continue;
                    }
                    let Ok(script) = ScriptBuf::from_hex(&listed.script) else {
                        continue;
                    };
                    let scripthash = scripthash(&script);
                    watched.by_hex.insert(hex.clone(), watched.entries.len());
                    watched
                        .by_scripthash
                        .insert(scripthash.clone(), watched.entries.len());
                    watched.entries.push(Entry {
                        script,
                        hex,
                        scripthash,
                        lookahead: listed.lookahead,
                        owners: vec![owner],
                        statuses: vec![status()],
                        counts: vec![listed.counts],
                        histories: vec![listed.history.clone()],
                    });
                }
            }
        }
        watched
    }

    /// The entries a server is asked for, in the order of the list: all
    /// of them, or under `refusals` of that server, the head of the list
    /// up to what it takes, those it turned down left out.
    pub fn heard<'a>(&'a self, refusals: Option<&'a Refusals>) -> impl Iterator<Item = &'a Entry> {
        let limit = refusals.and_then(|r| r.limit).unwrap_or(usize::MAX);
        self.entries
            .iter()
            .filter(move |entry| refusals.is_none_or(|r| !r.scripts.contains(&entry.scripthash)))
            .take(limit)
    }

    /// The entries the limit of `refusals` keeps from a server: those
    /// past the head of the list it takes, the ones it turned down
    /// aside.
    pub fn past_limit<'a>(&'a self, refusals: &'a Refusals) -> impl Iterator<Item = &'a Entry> {
        self.entries
            .iter()
            .filter(move |entry| !refusals.scripts.contains(&entry.scripthash))
            .skip(refusals.limit.unwrap_or(usize::MAX))
    }

    /// How much of each wallet is heard, in the order of the wallets:
    /// see [`Self::heard`]. What the list holds of a wallet and the
    /// server does not hear is what it refused.
    pub fn coverage(&self, refusals: Option<&Refusals>) -> Vec<WalletCoverage> {
        let per_wallet = |entries: &mut dyn Iterator<Item = &Entry>| {
            let mut counts = vec![0u32; self.wallets.len()];
            for entry in entries {
                for &owner in &entry.owners {
                    counts[owner] = counts[owner].saturating_add(1);
                }
            }
            counts
        };
        let listed = per_wallet(&mut self.entries.iter());
        let heard = per_wallet(&mut self.heard(refusals));
        self.wallets
            .iter()
            .zip(heard.into_iter().zip(listed))
            .zip(&self.worth)
            .map(|(((wallet_id, _), (heard, listed)), worth)| {
                WalletCoverage::of(
                    wallet_id.clone(),
                    heard,
                    worth.saturating_sub(heard),
                    listed.saturating_sub(heard),
                )
            })
            .collect()
    }

    /// The wallets with scripts that are not heard: past what a watch
    /// takes of one wallet, or of all of them, or past what the server
    /// takes.
    pub fn capped(&self, refusals: Option<&Refusals>) -> Vec<String> {
        self.coverage(refusals)
            .into_iter()
            .filter(|wallet| wallet.left_out_scripts > 0)
            .map(|wallet| wallet.wallet_id)
            .collect()
    }

    pub fn by_hex(&self, hex: &str) -> Option<&Entry> {
        self.by_hex.get(hex).map(|&index| &self.entries[index])
    }

    pub fn by_scripthash(&self, scripthash: &str) -> Option<&Entry> {
        self.by_scripthash
            .get(scripthash)
            .map(|&index| &self.entries[index])
    }
}

// --- bursts ---------------------------------------------------------------

#[derive(Debug, Clone)]
struct Pending {
    first: Instant,
    last: Instant,
    reason: ChangeReason,
    rescan: bool,
    /// The scripts that moved, in hex; `None` for the whole wallet.
    scripts: Option<BTreeSet<String>>,
    /// Confirmations the watch proved, which need no sync: see
    /// [`Debouncer::mark_proven`].
    proven: Vec<Proven>,
}

impl Pending {
    /// What goes out for it: the confirmations proven, when nothing
    /// else was marked, or a sync of what moved and of the scripts of
    /// those confirmations.
    fn event(&self, wallet_id: &str) -> WatchEvent {
        if self.scripts.as_ref().is_some_and(BTreeSet::is_empty) && !self.proven.is_empty() {
            let scripts: BTreeSet<String> = self
                .proven
                .iter()
                .map(|proven| proven.script.clone())
                .collect();
            return WatchEvent::Confirmed {
                wallet_id: wallet_id.to_owned(),
                scripts: scripts.into_iter().collect(),
                proven: self.proven.clone(),
            };
        }
        WatchEvent::WalletChanged {
            wallet_id: wallet_id.to_owned(),
            reason: self.reason,
            rescan: self.rescan,
            scripts: match &self.scripts {
                Some(scripts) => {
                    let proven = self.proven.iter().map(|proven| proven.script.clone());
                    let all: BTreeSet<String> = scripts.iter().cloned().chain(proven).collect();
                    all.into_iter().collect()
                }
                None => Vec::new(),
            },
        }
    }
}

/// One report per wallet per burst, and never two closer than the gap.
#[derive(Debug, Default)]
struct Debouncer {
    pending: BTreeMap<String, Pending>,
    reported: HashMap<String, Instant>,
}

impl Debouncer {
    /// Marks a wallet: `script` moved, or the whole wallet with `None`.
    fn mark(
        &mut self,
        wallet_id: &str,
        reason: ChangeReason,
        rescan: bool,
        script: Option<&str>,
        now: Instant,
    ) {
        let script = script.map(str::to_owned);
        self.pending
            .entry(wallet_id.to_owned())
            .and_modify(|pending| {
                pending.last = now;
                pending.reason = pending.reason.max(reason);
                pending.rescan |= rescan;
                match (&mut pending.scripts, &script) {
                    (Some(scripts), Some(script)) => {
                        scripts.insert(script.clone());
                    }
                    (scripts, _) => *scripts = None,
                }
            })
            .or_insert(Pending {
                first: now,
                last: now,
                reason,
                rescan,
                scripts: script.map(|script| BTreeSet::from([script])),
                proven: Vec::new(),
            });
    }

    /// Marks a wallet whose confirmations on one script the watch
    /// proved. Alone in its burst, it goes out as those confirmations;
    /// with a script that moved, or the whole wallet, it goes out as the
    /// sync of what moved, which reads its script too: one sync reads
    /// everything once.
    fn mark_proven(&mut self, wallet_id: &str, proven: Proven, now: Instant) {
        self.pending
            .entry(wallet_id.to_owned())
            .and_modify(|pending| {
                pending.last = now;
                pending.reason = pending.reason.max(ChangeReason::Activity);
                pending.proven.push(proven.clone());
            })
            .or_insert(Pending {
                first: now,
                last: now,
                reason: ChangeReason::Activity,
                rescan: false,
                scripts: Some(BTreeSet::new()),
                proven: vec![proven],
            });
    }

    fn due_at(&self, wallet_id: &str, pending: &Pending, timings: &Timings) -> Instant {
        let settled = (pending.last + timings.quiet).min(pending.first + timings.burst);
        match self.reported.get(wallet_id) {
            Some(reported) => settled.max(*reported + timings.gap),
            None => settled,
        }
    }

    fn next_deadline(&self, timings: &Timings) -> Option<Instant> {
        self.pending
            .iter()
            .map(|(id, pending)| self.due_at(id, pending, timings))
            .min()
    }

    fn take_due(&mut self, now: Instant, timings: &Timings) -> Vec<(String, Pending)> {
        let due: Vec<String> = self
            .pending
            .iter()
            .filter(|(id, pending)| self.due_at(id, pending, timings) <= now)
            .map(|(id, _)| id.clone())
            .collect();
        due.into_iter()
            .filter_map(|id| self.pending.remove(&id).map(|pending| (id, pending)))
            .collect()
    }
}

/// Capped exponential backoff, each delay drawn between half of it and
/// all of it so a fleet of clients does not come back in step.
#[derive(Debug)]
struct Backoff {
    next: Duration,
}

impl Backoff {
    fn delay(&mut self, timings: &Timings) -> Duration {
        let base = self.next.max(timings.backoff_first);
        self.next = (base * 2).min(timings.backoff_cap);
        base.mul_f64(0.5 + rand::random::<f64>() / 2.0)
    }

    fn reset(&mut self) {
        self.next = Duration::ZERO;
    }
}

// --- the hub --------------------------------------------------------------

/// How a session, or a wait, ended.
#[derive(Debug)]
pub(crate) enum Exit {
    Stop,
    Reconfigured,
    /// Try the transports again now: polling gives push another chance,
    /// and a session whose server's limit ran out asks it for the whole
    /// list again.
    Reprobe,
    /// A session was open and ended.
    Lost(String),
    /// No session could be opened with this server.
    Unreachable(String),
    /// The server is there and offers no push (a WebSocket upgrade
    /// answered with an HTTP refusal).
    NoPush(String),
    /// The server will not do: one of another network, or one that cut
    /// the watch for what it costs. It is left alone for
    /// [`Timings::refused`], whatever else is tried meanwhile, so that
    /// coming back does not cost it, or the watch, what it just did.
    Refused(String),
}

/// What a session is woken for, besides its socket.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Wake {
    Stop,
    Reconfigured,
    /// The list changed.
    Wallets,
    /// The host asks for a liveness check. `idle` is the time since the
    /// last sign of life on the wall clock, which keeps running while a
    /// device sleeps and its timers do not.
    Tick {
        idle: Duration,
    },
    /// Due reports were sent; nothing for the session to do.
    Flushed,
}

/// The state every transport shares and that outlives a connection.
pub(crate) struct Hub {
    pub config: WatchConfig,
    pub timings: Timings,
    pub watched: Watched,
    commands: mpsc::UnboundedReceiver<Command>,
    events: mpsc::Sender<WatchEvent>,
    status: watch::Sender<WatchStatus>,
    serving: watch::Sender<Option<(Network, Endpoint)>>,
    /// See [`LiveWatch::held`].
    held: watch::Sender<Option<(Network, Endpoint)>>,
    /// See [`LiveWatch::first_pass`].
    first_pass: watch::Sender<FirstPass>,
    debounce: Debouncer,
    tip: Option<u32>,
    /// When an Electrum session last told of a block, until one is
    /// lost: see [`Hub::lost_at_block`].
    block_at: Option<Instant>,
    /// See [`LiveWatch::set_proven_tip`].
    proven_tip: watch::Receiver<Option<ProvenTip>>,
    /// The watch moved to another server since the last tip it read:
    /// see [`Hub::new_tip`].
    tip_moved: bool,
    /// Every wallet was reported once under this configuration, when
    /// its first session was ready.
    pub caught_up: bool,
    /// A session was lost since the last one was ready.
    pub interrupted: bool,
    /// Electrum statuses by script hash: the baseline a reconnection is
    /// compared against.
    pub statuses: HashMap<String, Option<String>>,
    /// The same, of the session open now only, for the syncs to read.
    pub announced: Announced,
    /// Esplora counters by script hex: the same for polling.
    pub fingerprints: HashMap<String, poll::Fingerprint>,
    /// Scripts a mempool instance said it tracks per connection.
    pub track_limit: Option<usize>,
    /// The servers that refused the watch, and until when each is left
    /// alone: see [`Exit::Refused`].
    shunned: HashMap<Endpoint, Instant>,
    /// What each Electrum server refused of the list.
    pub refusals: HashMap<Endpoint, Refusals>,
    /// How often each Esplora server is read: its own, kept from one
    /// session to the next.
    paces: HashMap<Endpoint, poll::Pace>,
    /// Which script polling reads next, kept from one session to the
    /// next as well.
    turns: poll::Turns,
    /// The server of the last session to open, whose refusals say how
    /// much of each wallet is heard.
    heard_by: Option<Endpoint>,
    /// Wall clock of the last sign of life, to measure a suspension.
    last_alive: SystemTime,
    /// Timings given by a test, which a new configuration leaves alone.
    fixed_timings: bool,
    /// Wallets came to a watch that followed nothing and opened a first
    /// pass: a backoff under way ends.
    reopened: bool,
}

impl Hub {
    pub fn set_status(&mut self, change: impl FnOnce(&mut WatchStatus)) {
        let mut next = self.status.borrow().clone();
        change(&mut next);
        // Off, the watch covers nothing, whatever wallets it was given.
        let off = next.state == WatchState::Off;
        next.watched_scripts = if off {
            0
        } else {
            self.watched.entries.len() as u32
        };
        let coverage = if off {
            Vec::new()
        } else {
            self.watched.coverage(self.heard_refusals())
        };
        next.left_out_scripts = coverage.iter().fold(0u32, |sum, wallet| {
            sum.saturating_add(wallet.left_out_scripts)
        });
        next.left_out_wallets = coverage
            .iter()
            .filter(|wallet| wallet.left_out_scripts > 0)
            .count() as u32;
        next.left_out = (next.left_out_scripts > 0).then(|| {
            let past_server_limit = self
                .heard_refusals()
                .is_some_and(|refusals| self.watched.past_limit(refusals).next().is_some());
            LeftOut::of(
                &coverage,
                &self.config.backend,
                past_server_limit,
                next.server_software.as_deref(),
            )
        });
        next.wallets = coverage;
        if *self.status.borrow() == next {
            return;
        }
        let _ = self.status.send(next.clone());
        let _ = self.events.try_send(WatchEvent::Status(next));
    }

    /// What the server of the last session refused of the list.
    fn heard_refusals(&self) -> Option<&Refusals> {
        self.heard_by
            .as_ref()
            .and_then(|endpoint| self.refusals.get(endpoint))
    }

    /// Whether the limit learned of `endpoint` ran out: see
    /// [`Refusals::ran_out`].
    pub fn limit_ran_out(&self, endpoint: &Endpoint) -> bool {
        self.refusals
            .get(endpoint)
            .is_some_and(|refusals| refusals.ran_out(&self.timings, SystemTime::now()))
    }

    /// Forgets the limit learned of `endpoint` once it ran out, so that
    /// the session about to open asks that server for the whole list
    /// again. The script hashes that limit left out go to
    /// [`Refusals::left_out`]: reported when it was learned and left to
    /// the regular syncs since, they are not reported again if the
    /// server refuses them anew.
    pub fn retry_limit(&mut self, endpoint: &Endpoint) {
        if !self.limit_ran_out(endpoint) {
            return;
        }
        let Some(refusals) = self.refusals.get_mut(endpoint) else {
            return;
        };
        let left_out: Vec<String> = self
            .watched
            .past_limit(refusals)
            .map(|entry| entry.scripthash.clone())
            .collect();
        refusals.left_out.extend(left_out);
        refusals.limit = None;
        refusals.learned = None;
    }

    /// Notes the server a session is open with, or that none is.
    pub fn serve(&mut self, endpoint: Option<&Endpoint>) {
        if let Some(endpoint) = endpoint {
            self.settle();
            if self.heard_by.as_ref() != Some(endpoint) {
                self.tip_moved = true;
            }
            self.heard_by = Some(endpoint.clone());
            let held = Some((self.config.network, endpoint.clone()));
            self.held.send_if_modified(|was| {
                let changed = *was != held;
                *was = held;
                changed
            });
        }
        let endpoint = endpoint.map(|endpoint| (self.config.network, endpoint.clone()));
        self.serving.send_if_modified(|serving| {
            let changed = *serving != endpoint;
            *serving = endpoint;
            changed
        });
    }

    /// A script moved: its wallets are reported once the burst settles,
    /// the script named.
    pub fn mark_entry(&mut self, entry_hex: &str, reason: ChangeReason) {
        let Some(entry) = self.watched.by_hex(entry_hex) else {
            return;
        };
        let lookahead = entry.lookahead;
        let hex = entry.hex.clone();
        let owners: Vec<String> = entry
            .owners
            .iter()
            .filter_map(|&owner| self.watched.wallets.get(owner))
            .map(|(id, _)| id.clone())
            .collect();
        let now = Instant::now();
        for id in owners {
            self.debounce.mark(&id, reason, lookahead, Some(&hex), now);
        }
    }

    /// The confirmations of a script were proven: its wallets are
    /// reported once the burst settles, with them.
    pub fn mark_proven(&mut self, proven: &Proven) {
        let Some(entry) = self.watched.by_hex(&proven.script) else {
            return;
        };
        let owners: Vec<String> = entry
            .owners
            .iter()
            .filter_map(|&owner| self.watched.wallets.get(owner))
            .map(|(id, _)| id.clone())
            .collect();
        let now = Instant::now();
        for id in owners {
            self.debounce.mark_proven(&id, proven.clone(), now);
        }
    }

    /// Every wallet, whole.
    pub fn mark_all(&mut self, reason: ChangeReason) {
        let now = Instant::now();
        for (id, _) in &self.watched.wallets {
            self.debounce.mark(id, reason, false, None, now);
        }
    }

    /// A tip was read. The first one is a baseline; a higher one after
    /// that is a block, and `sync_pending` says whether wallets waiting
    /// for a confirmation are worth a sync on this transport. One that
    /// pushes every change it hears says no, and a block then syncs only
    /// the scripts of the transactions waiting that it does not hear
    /// ([`Self::unheard_waiting`]). A lower one is a server that lags, or
    /// one of several behind an address. One far lower says the height
    /// kept was never real, a server's invention or a slip: it becomes the
    /// baseline again, silently, so that one height of four billion does
    /// not hide every block after it. So does the first one no higher from
    /// a server the watch moved to: the height kept was another server's
    /// word, and one that set it a few blocks too high silenced the blocks
    /// of every server after it for a day. A height no chain can have
    /// reached ([`chain::height_limit`]) is not read at all, nor, on
    /// mainnet, one past what the chain can have grown since the tip a
    /// sync proved ([`chain::height_limit_from`]).
    pub fn new_tip(&mut self, height: u32, sync_pending: bool) {
        let network = self.config.network;
        let now = crate::now_secs();
        let limit = match *self.proven_tip.borrow() {
            Some(proven) => chain::height_limit_from(network, proven.height, proven.at, now),
            None => chain::height_limit(network, now),
        };
        if height > limit {
            return;
        }
        let moved = std::mem::take(&mut self.tip_moved);
        let Some(previous) = self.tip else {
            self.tip = Some(height);
            return;
        };
        if height.saturating_add(chain::TIP_LAG_MAX) < previous || (moved && height <= previous) {
            self.tip = Some(height);
            return;
        }
        if height <= previous {
            return;
        }
        self.tip = Some(height);
        let _ = self.events.try_send(WatchEvent::NewBlock { height });
        if !sync_pending {
            self.block_at = Some(Instant::now());
            for (id, waiting) in self.unheard_waiting() {
                self.mark_waiting(&id, &waiting.scripts);
            }
            return;
        }
        let now = Instant::now();
        for (id, has_pending) in &self.watched.wallets {
            if *has_pending {
                self.debounce
                    .mark(id, ChangeReason::NewBlock, false, None, now);
            }
        }
    }

    /// The scripts of the transactions waiting for a block that an
    /// Electrum session does not hear for the wallet they belong to: a
    /// block may move them and nothing will say so. By wallet, those with
    /// none left out. Every other script waiting is pushed, and reading
    /// it at each block would only ask again for what is told. One whose
    /// last status is not that of what the wallet holds counts as not
    /// heard: what was told of it did not reach the wallet, a sync having
    /// read a server that lags for instance, and will not be told again.
    /// A wallet heard in part whose scripts waiting are unknown comes
    /// with no script, to be read whole.
    fn unheard_waiting(&self) -> HashMap<String, Waiting> {
        let refusals = self.heard_refusals();
        let cut: HashSet<String> = self.watched.capped(refusals).into_iter().collect();
        let heard: HashSet<&str> = self
            .watched
            .heard(refusals)
            .map(|entry| entry.hex.as_str())
            .collect();
        let told = |script: &str, owner: usize| {
            let Some(entry) = self.watched.by_hex(script) else {
                return false;
            };
            // Listed for another wallet alone, a script is pushed for that
            // one.
            let Some(at) = entry.owners.iter().position(|listed| *listed == owner) else {
                return false;
            };
            match self.announced.last(&entry.scripthash) {
                Some(status) => entry.statuses.get(at) == Some(&status),
                // A server answers for every script it is asked, or refuses
                // it, which reports it. One that refused some may hold a
                // script the list still counts as taken, the list having
                // changed since.
                None => refusals.is_none(),
            }
        };
        let mut unheard = HashMap::new();
        for (owner, (id, has_pending)) in self.watched.wallets.iter().enumerate() {
            if !has_pending || !cut.contains(id) {
                continue;
            }
            let mut waiting = self.watched.waiting[owner].clone();
            let unknown = waiting.scripts.is_empty();
            waiting
                .scripts
                .retain(|script| !(heard.contains(script.as_str()) && told(script, owner)));
            if unknown || !waiting.scripts.is_empty() {
                unheard.insert(id.clone(), waiting);
            }
        }
        unheard
    }

    /// A script left the list while the confirmation the server told of
    /// it was being proven: the wallets still waiting on it read it.
    fn mark_left(&mut self, script: &str) {
        let left: Vec<String> = self
            .watched
            .wallets
            .iter()
            .zip(&self.watched.waiting)
            .filter(|(_, waiting)| waiting.scripts.iter().any(|waits| waits == script))
            .map(|((id, _), _)| id.clone())
            .collect();
        for id in left {
            self.mark_waiting(&id, &[script.to_owned()]);
        }
    }

    /// A block may have moved `scripts` of a wallet: they are read, or
    /// with none named, the whole wallet.
    fn mark_waiting(&mut self, id: &str, scripts: &[String]) {
        let now = Instant::now();
        if scripts.is_empty() {
            self.debounce
                .mark(id, ChangeReason::NewBlock, false, None, now);
        }
        for script in scripts {
            self.debounce
                .mark(id, ChangeReason::NewBlock, false, Some(script), now);
        }
    }

    /// An Electrum session was lost. Right after a block, what that block
    /// moved may not have been told, and the next session only tells it
    /// once the backoff has passed: a wallet the watch hears in part
    /// reads now all it waits on, over the connection of a sync. Once
    /// for a block, however many sessions are lost after it. A wallet
    /// heard whole waits for the next session.
    fn lost_at_block(&mut self) {
        let lately = |at: Instant| at.elapsed() < self.timings.pong;
        if !self.block_at.take().is_some_and(lately) {
            return;
        }
        for id in self.watched.capped(self.heard_refusals()) {
            let Some(owner) = self.watched.wallets.iter().position(|(own, _)| *own == id) else {
                continue;
            };
            let scripts = self.watched.waiting[owner].scripts.clone();
            // None named: nothing waits, or the block had it read whole.
            if !scripts.is_empty() {
                self.mark_waiting(&id, &scripts);
            }
        }
    }

    /// A new list came. A block that arrived while the sync behind it
    /// ran, after that sync read the chain, was not looked at for the
    /// scripts it found waiting: those not heard, and not in `before`,
    /// what was not heard under the list before, are read now.
    fn catch_up_waiting(&mut self, before: &HashMap<String, Waiting>) {
        let Some(tip) = self.tip else {
            return;
        };
        for (id, mut waiting) in self.unheard_waiting() {
            if waiting.tip.is_none_or(|read_at| read_at >= tip) {
                continue;
            }
            if let Some(looked_at) = before.get(&id) {
                waiting
                    .scripts
                    .retain(|script| !looked_at.scripts.contains(script));
            }
            if !waiting.scripts.is_empty() {
                self.mark_waiting(&id, &waiting.scripts);
            }
        }
    }

    /// Whether the last session to open was with an Electrum server,
    /// which pushes every change of what it hears.
    fn on_electrum(&self) -> bool {
        matches!(self.heard_by, Some(Endpoint::Electrum(_)))
    }

    /// A session is up and has read every script it covers once. When
    /// the transport cannot say what happened before it listened
    /// (`exact` false), the first one under a configuration reports
    /// every wallet, so the syncs that follow catch up, and one after a
    /// lost connection does the same. An exact transport has already
    /// reported each script whose status differs from what its wallet
    /// holds, or that the server refused; the first session reports
    /// whole the wallets whose list was cut, since nothing tells what
    /// their tail did.
    pub fn ready(&mut self, exact: bool) {
        if !self.caught_up {
            self.caught_up = true;
            if exact {
                let now = Instant::now();
                for id in self.watched.capped(None) {
                    self.debounce
                        .mark(&id, ChangeReason::Started, false, None, now);
                }
            } else {
                self.mark_all(ChangeReason::Started);
            }
        } else if self.interrupted && !exact {
            self.mark_all(ChangeReason::Reconnected);
        }
        self.interrupted = false;
    }

    /// Notes a sign of life from the server.
    pub fn alive(&mut self) {
        self.last_alive = SystemTime::now();
    }

    fn flush(&mut self) {
        for (wallet_id, pending) in self.debounce.take_due(Instant::now(), &self.timings) {
            match self.events.try_send(pending.event(&wallet_id)) {
                Ok(()) => {
                    self.debounce.reported.insert(wallet_id, Instant::now());
                }
                // The consumer lags: the wallet stays marked and goes
                // out with the next flush.
                Err(_) => {
                    let now = Instant::now();
                    self.debounce.pending.insert(
                        wallet_id,
                        Pending {
                            first: now,
                            last: now,
                            ..pending
                        },
                    );
                }
            }
        }
    }

    /// Waits for whatever concerns a session besides its socket. Cancel
    /// safe: a command is applied in the same poll that receives it.
    pub async fn wake(&mut self) -> Wake {
        let deadline = self.debounce.next_deadline(&self.timings);
        tokio::select! {
            command = self.commands.recv() => match command {
                None | Some(Command::Stop) => Wake::Stop,
                Some(Command::Reconfigure(config, wallets, count)) => {
                    if !self.fixed_timings {
                        self.timings = Timings::of(&config);
                    }
                    self.config = *config;
                    self.watched = Watched::new(wallets, WatchLimits::of(&self.config.backend));
                    self.forget_baselines();
                    // Its servers may not be the old ones: until one of
                    // them opens a session, a sync waits again.
                    self.open_first_pass(count);
                    // The server of the old configuration, its certificate
                    // and its route with it, is no longer one to sync on.
                    self.serve(None);
                    Wake::Reconfigured
                }
                Some(Command::Wallets(wallets, count)) => {
                    let had_none = self.watched.entries.is_empty();
                    let before: Vec<String> =
                        self.watched.wallets.iter().map(|(id, _)| id.clone()).collect();
                    let unheard = self.on_electrum().then(|| self.unheard_waiting());
                    self.watched = Watched::new(wallets, WatchLimits::of(&self.config.backend));
                    // A watch that had nothing to follow opened no session:
                    // its first one starts now, at once even in a backoff,
                    // and the sync of the wallet just added waits for it.
                    // A session open already, one that opened on a list
                    // emptied while it did, hears the new list now: a pass
                    // opened under it would never end before its deadline,
                    // no session being left to open.
                    if let Some(count) = count {
                        let serving = self.serving.borrow().is_some();
                        if had_none && !self.watched.entries.is_empty() && !serving {
                            self.open_first_pass(count);
                            self.reopened = true;
                        } else {
                            self.first_pass.send_modify(|pass| {
                                pass.setup = count;
                                if serving {
                                    pass.until = None;
                                }
                            });
                        }
                    }
                    let kept: HashSet<&String> =
                        self.watched.wallets.iter().map(|(id, _)| id).collect();
                    self.debounce.pending.retain(|id, _| kept.contains(id));
                    self.debounce.reported.retain(|id, _| kept.contains(id));
                    let wallet_left = before.iter().any(|id| !kept.contains(id));
                    self.forget_unlisted(wallet_left);
                    if let Some(unheard) = unheard {
                        self.catch_up_waiting(&unheard);
                    }
                    self.set_status(|_| {});
                    Wake::Wallets
                }
                Some(Command::Tick) => {
                    let idle = self.last_alive.elapsed().unwrap_or_default();
                    Wake::Tick { idle }
                }
            },
            () = sleep_until(deadline), if deadline.is_some() => {
                self.flush();
                Wake::Flushed
            }
            () = self.events.closed() => Wake::Stop,
        }
    }

    /// Drops what is known of the scripts that left the list, whether or
    /// not a session is open to hear it: their statuses and their
    /// readings, as a session drops those of the scripts it stops
    /// hearing. What a server refused of them goes only when a wallet
    /// left the list, removed: a script the caps alone pushed out comes
    /// back, and the server would only be asked for it again and refuse
    /// it again.
    fn forget_unlisted(&mut self, wallet_left: bool) {
        let watched = &self.watched;
        let listed = |scripthash: &str| watched.by_scripthash(scripthash).is_some();
        self.statuses.retain(|scripthash, _| listed(scripthash));
        self.fingerprints
            .retain(|hex, _| watched.by_hex(hex).is_some());
        if wallet_left {
            for refusals in self.refusals.values_mut() {
                refusals.scripts.retain(|scripthash| listed(scripthash));
                refusals.left_out.retain(|scripthash| listed(scripthash));
            }
        }
        self.announced.keep_only(listed);
    }

    fn forget_baselines(&mut self) {
        self.tip = None;
        self.block_at = None;
        self.tip_moved = false;
        self.caught_up = false;
        self.interrupted = false;
        self.statuses.clear();
        self.fingerprints.clear();
        self.track_limit = None;
        self.shunned.clear();
        self.refusals.clear();
        self.heard_by = None;
        self.held.send_replace(None);
        self.debounce = Debouncer::default();
    }

    /// Starts the first pass of setup `count`: a sync that names no
    /// server waits for it, [`Timings::first_session`] at most, or
    /// `tor_connect` when a server is an onion, reached through Tor. Over
    /// at once when the configuration names a single server: a sync has
    /// no other to go to.
    fn open_first_pass(&self, count: u64) {
        let until = match candidates(&self.config) {
            Ok(servers) if servers.len() > 1 => {
                let budget = if servers.iter().any(Endpoint::is_onion) {
                    self.timings.first_session.max(self.timings.tor_connect)
                } else {
                    self.timings.first_session
                };
                Some(Instant::now() + budget)
            }
            _ => None,
        };
        self.first_pass.send_replace(FirstPass {
            setup: count,
            until,
        });
    }

    /// The first pass over the servers is over: see
    /// [`LiveWatch::first_pass`].
    fn settle(&self) {
        self.first_pass
            .send_if_modified(|pass| pass.until.take().is_some());
    }

    /// The watch could not open a session with this server, or leaves
    /// it alone: no sync is to count on it any longer.
    fn give_up_on(&mut self, endpoint: &Endpoint) {
        self.held.send_if_modified(|held| match held {
            Some((_, held_by)) if held_by == endpoint => {
                *held = None;
                true
            }
            _ => false,
        });
    }

    /// Leaves a server alone for a while, a little more or less than
    /// [`Timings::refused`] so that a fleet of clients does not come back
    /// at once.
    fn shun(&mut self, endpoint: &Endpoint) {
        let wait = self
            .timings
            .refused
            .mul_f64(0.8 + 0.4 * rand::random::<f64>());
        self.shunned.insert(endpoint.clone(), Instant::now() + wait);
        self.give_up_on(endpoint);
    }

    /// The pace of the rounds that read an Esplora server.
    fn pace(&mut self, endpoint: &Endpoint) -> &mut poll::Pace {
        self.paces.entry(endpoint.clone()).or_default()
    }

    /// Whether a server is being left alone, and until when.
    fn shunned_until(&self, endpoint: &Endpoint) -> Option<Instant> {
        let now = Instant::now();
        let named = self
            .paces
            .get(endpoint)
            .and_then(|pace| pace.passed_over_until(now));
        self.shunned
            .get(endpoint)
            .copied()
            .max(named)
            .filter(|until| *until > now)
    }

    /// Waits out a delay, or for ever without one, while commands and
    /// due reports are still served. `None` when the delay ran out or
    /// the host ticked; the exit otherwise.
    async fn idle(&mut self, delay: Option<Duration>) -> Option<Exit> {
        let until = delay.map(|delay| Instant::now() + delay);
        loop {
            tokio::select! {
                wake = self.wake() => match wake {
                    Wake::Stop => return Some(Exit::Stop),
                    Wake::Reconfigured => return Some(Exit::Reconfigured),
                    // A list that arrives while nothing is watched is
                    // the end of that wait, and so is one that opened a
                    // first pass, which a backoff must not hold; a tick
                    // ends any wait.
                    Wake::Wallets if until.is_none() || std::mem::take(&mut self.reopened) => {
                        return None;
                    }
                    Wake::Tick { .. } => return None,
                    Wake::Wallets | Wake::Flushed => {}
                },
                () = sleep_until(until), if until.is_some() => return None,
            }
        }
    }

    /// Runs `work`, which must not need the hub, while commands are
    /// still served; a stop or a new configuration ends it early.
    pub async fn during<T>(&mut self, work: impl Future<Output = T>) -> Result<T, Exit> {
        tokio::pin!(work);
        loop {
            tokio::select! {
                output = &mut work => return Ok(output),
                wake = self.wake() => match wake {
                    Wake::Stop => return Err(Exit::Stop),
                    Wake::Reconfigured => return Err(Exit::Reconfigured),
                    Wake::Wallets | Wake::Tick { .. } | Wake::Flushed => {}
                },
            }
        }
    }

    /// The Tor proxy for this endpoint: resolved when it is an onion,
    /// `None` otherwise. Without a route the server is out of reach:
    /// never a reason to go around Tor.
    pub async fn proxy_for(&mut self, endpoint: &Endpoint) -> Result<Option<String>, Exit> {
        if !endpoint.is_onion() {
            return Ok(None);
        }
        let settings = self.config.tor.clone();
        let data_dir = self.config.data_dir.clone();
        let route = self
            .during(async move { chain::tor::resolve(&settings, &data_dir).await })
            .await?;
        match route {
            Ok(route) => Ok(Some(route.proxy(chain::tor::TorUse::Live))),
            Err(error) => Err(Exit::Unreachable(error.to_string())),
        }
    }

    /// How long a ping may go unanswered: three times as long through
    /// Tor, where a circuit can stall and recover.
    pub fn pong_budget(&self, endpoint: &Endpoint) -> Duration {
        if endpoint.is_onion() {
            self.timings.pong * 3
        } else {
            self.timings.pong
        }
    }

    pub fn connect_budget(&self, endpoint: &Endpoint) -> Duration {
        if endpoint.is_onion() {
            self.timings.tor_connect
        } else {
            self.timings.connect
        }
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

// --- the supervisor ---------------------------------------------------------

/// The servers to try, in order. An automatic public backend names no
/// server: the Electrum servers of the catalogue run by one operator
/// the rotation already goes through come first, because they can push
/// every script, and the rotation itself follows.
fn candidates(config: &WatchConfig) -> Result<Vec<Endpoint>, String> {
    servers_for(&config.backend, config.network, &config.electrum_certs)
}

/// The servers a watch of `network` under `backend` may talk to, in the
/// order it tries them: the only ones a sync of a wallet of that network
/// may be sent to because the watch talks to them.
pub(crate) fn servers_for(
    backend: &BackendConfig,
    network: Network,
    certs: &TrustedCerts,
) -> Result<Vec<Endpoint>, String> {
    let config = WatchConfig {
        network,
        backend: backend.clone(),
        electrum_certs: certs.clone(),
        tor: TorSettings::default(),
        data_dir: PathBuf::new(),
        keepalive_secs: None,
    };
    let config = &config;
    let mut endpoints = chain::endpoints(&config.backend, config.network, &config.electrum_certs)
        .map_err(|e| e.to_string())?;
    if matches!(
        config.backend,
        BackendConfig::Public {
            server: None,
            tor: false
        }
    ) {
        let operators: Vec<String> = endpoints.iter().map(Endpoint::label).collect();
        let pushing: Vec<(String, Endpoint)> = chain::public::public_servers(config.network)
            .into_iter()
            .filter(|server| {
                server.protocol == chain::public::ServerProtocol::Electrum && !server.self_signed
            })
            .filter_map(|server| {
                let host = chain::host_of(&server.url)?;
                let operator = operators
                    .iter()
                    .find(|operator| chain::same_operator(&host, operator))?
                    .clone();
                let chosen = BackendConfig::Public {
                    server: Some(server.id),
                    tor: false,
                };
                let endpoint = chain::endpoints(&chosen, config.network, &config.electrum_certs)
                    .ok()?
                    .into_iter()
                    .next()?;
                Some((operator, endpoint))
            })
            .collect();
        // Every Electrum server of the first operator that runs one, in
        // the order of the catalogue: when one fails, the next one of
        // the same operator pushes every script, where the mempool
        // WebSocket after them pushes ten on mainnet, and the wallets
        // stay with the one operator the syncs follow the watch to.
        let first = pushing.first().map(|(operator, _)| operator.clone());
        let pushing = pushing
            .into_iter()
            .filter(|(operator, _)| Some(operator) == first.as_ref())
            .map(|(_, endpoint)| endpoint);
        endpoints.splice(0..0, pushing);
    }
    // Through Tor, the onion Electrum servers of the first operator of
    // the onion rotation, told by the catalogue: an onion host names no
    // operator.
    if matches!(
        config.backend,
        BackendConfig::Public {
            server: None,
            tor: true
        }
    ) {
        let pushing = chain::public::onion_pushing(config.network)
            .into_iter()
            .map(|url| Endpoint::Electrum(chain::electrum::Target::new(url, None)));
        endpoints.splice(0..0, pushing);
    }
    Ok(endpoints)
}

/// The task of a watcher: the supervisor, cut short the moment the
/// handle asks it to stop, wherever it waits. Whatever it held, sockets
/// included, is dropped there and then.
async fn watcher(mut hub: Hub, mut halted: watch::Receiver<bool>) {
    tokio::select! {
        () = supervise(&mut hub) => {}
        // A dropped handle stops the watcher too.
        _ = halted.wait_for(|halt| *halt) => {}
    }
    hub.watched = Watched::default();
    hub.serve(None);
    hub.announced.close();
    hub.held.send_replace(None);
    hub.set_status(|status| *status = WatchStatus::default());
}

async fn supervise(hub: &mut Hub) {
    let mut backoff = Backoff {
        next: Duration::ZERO,
    };
    // When push was last found missing on every Esplora endpoint.
    let mut no_push: Option<Instant> = None;
    loop {
        if hub.watched.entries.is_empty() {
            // No session is coming: nothing waits for one.
            hub.settle();
            hub.serve(None);
            hub.set_status(|status| *status = WatchStatus::default());
            match hub.idle(None).await {
                Some(Exit::Stop) => break,
                _ => continue,
            }
        }
        let started = Instant::now();
        let exit = match candidates(&hub.config) {
            Ok(endpoints) => run_once(hub, &endpoints, &mut no_push).await,
            Err(detail) => Exit::Lost(detail),
        };
        match exit {
            Exit::Stop => break,
            Exit::Reconfigured => {
                backoff.reset();
                no_push = None;
            }
            Exit::Reprobe => no_push = None,
            exit @ (Exit::Lost(_) | Exit::Unreachable(_) | Exit::NoPush(_) | Exit::Refused(_)) => {
                if started.elapsed() >= hub.timings.stable {
                    backoff.reset();
                }
                let mut delay = backoff.delay(&hub.timings);
                // Every server refused the watch: none is asked again
                // before the first of them may be.
                if let Some(until) = candidates(&hub.config)
                    .unwrap_or_default()
                    .iter()
                    .map(|endpoint| hub.shunned_until(endpoint))
                    .collect::<Option<Vec<Instant>>>()
                    .and_then(|untils| untils.into_iter().min())
                {
                    delay = delay.max(until.saturating_duration_since(Instant::now()));
                }
                // Without a session, the transport last tried is not one
                // in use.
                let established = matches!(exit, Exit::Lost(_));
                hub.interrupted |= established;
                let (Exit::Lost(detail)
                | Exit::Unreachable(detail)
                | Exit::NoPush(detail)
                | Exit::Refused(detail)) = exit
                else {
                    continue;
                };
                // Every server was tried, or the session lost: a sync
                // that waited for one goes its own way now.
                hub.settle();
                hub.serve(None);
                hub.set_status(|status| {
                    if !established {
                        status.transport = None;
                    }
                    status.state = WatchState::Reconnecting;
                    status.detail = Some(detail);
                    status.pushed_scripts = 0;
                });
                match hub.idle(Some(delay)).await {
                    Some(Exit::Stop) => break,
                    Some(Exit::Reconfigured) => {
                        backoff.reset();
                        no_push = None;
                    }
                    _ => {}
                }
            }
        }
    }
}

/// One pass over the candidates: the first that holds a session keeps
/// it until it ends.
async fn run_once(hub: &mut Hub, endpoints: &[Endpoint], no_push: &mut Option<Instant>) -> Exit {
    let mut last = Exit::Lost("no backend to watch".to_owned());
    let mut esplora: Vec<&Endpoint> = Vec::new();
    for endpoint in endpoints {
        if hub.shunned_until(endpoint).is_some() {
            last = Exit::Refused("the server refused the watch a moment ago".to_owned());
            continue;
        }
        match endpoint {
            Endpoint::Electrum(target) => {
                let target = target.clone();
                let exit = electrum::run(hub, endpoint, &target).await;
                // Whatever the session heard holds no longer.
                hub.announced.close();
                if matches!(exit, Exit::Lost(_)) {
                    hub.lost_at_block();
                }
                match exit {
                    // The next candidate may do.
                    Exit::Unreachable(detail) => {
                        hub.give_up_on(endpoint);
                        last = Exit::Unreachable(detail);
                    }
                    Exit::Refused(detail) => {
                        hub.shun(endpoint);
                        last = Exit::Refused(detail);
                    }
                    exit => return exit,
                }
            }
            Endpoint::Esplora(_) => esplora.push(endpoint),
        }
    }
    let push_worth_trying = no_push.is_none_or(|at| at.elapsed() >= hub.timings.reprobe);
    if push_worth_trying {
        for endpoint in &esplora {
            let Endpoint::Esplora(url) = endpoint else {
                continue;
            };
            match mempool::run(hub, endpoint, url).await {
                exit @ Exit::NoPush(_) => last = exit,
                exit @ Exit::Unreachable(_) => {
                    hub.give_up_on(endpoint);
                    last = exit;
                }
                exit @ Exit::Refused(_) => {
                    hub.shun(endpoint);
                    last = exit;
                }
                exit => return exit,
            }
        }
        *no_push = Some(Instant::now());
    }
    for endpoint in &esplora {
        let Endpoint::Esplora(url) = endpoint else {
            continue;
        };
        if hub.shunned_until(endpoint).is_some() {
            continue;
        }
        match poll::run(hub, endpoint, url).await {
            exit @ Exit::Unreachable(_) => {
                hub.give_up_on(endpoint);
                last = exit;
            }
            exit @ Exit::Refused(_) => {
                hub.shun(endpoint);
                last = exit;
            }
            exit => return exit,
        }
    }
    last
}
