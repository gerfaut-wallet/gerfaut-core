//! Chain data sources: backend configuration and synchronization.
//!
//! And what every request of the core to a server keeps to, the price
//! and the update check included: what a server's words may show on a
//! screen (`server_words`), and which redirections a client follows
//! (`redirects`).

pub(crate) mod address;
pub(crate) mod check;
pub mod connect;
mod dial;
pub(crate) mod electrum;
pub(crate) mod esplora;
mod fault;
pub(crate) mod net;
pub(crate) mod ours;
mod patience;
pub(crate) mod proof;
pub mod public;
pub(crate) mod tls;
pub mod tor;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use bdk_wallet::KeychainKind;
use bdk_wallet::bitcoin::{OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use bdk_wallet::chain::{CheckPoint, ConfirmationBlockTime};
use serde::{Deserialize, Serialize};
use url::{Host, ParseError, Url};

pub use check::{BackendCheck, BackendProblem};
pub(crate) use electrum::spare::Spare;
pub(crate) use fault::{Fault, FaultKind, IoOutage};

use crate::error::{CoreError, CoreResult};
use crate::network::Network;
use crate::wallet::AddressWatchState;
use address::AddressRead;
use patience::Patience;

/// Where a wallet's chain data comes from.
///
/// One configuration per network is stored in the settings; wallets on
/// that network all use it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BackendConfig {
    /// One of the public servers listed in [`public`]. Without a chosen
    /// operator, the public Esplora instances are tried in order. The
    /// honest default: the server that answers sees the wallet's
    /// addresses, and the settings screen says so.
    ///
    /// The tag stays `public_esplora`, the spelling every stored vault
    /// already carries, and `server` is omitted when unset so an
    /// automatic configuration serializes exactly as it always did.
    #[serde(rename = "public_esplora")]
    Public {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server: Option<String>,
        /// Whether the automatic rotation is reached through Tor, at the
        /// onion addresses its operators publish ([`public::onion_rotation`]),
        /// never in the clear. Only without a chosen server
        /// ([`Self::canonical`]). Off unless set, and left out of the
        /// stored form while off, so a vault or a backup written before
        /// it existed reads and writes back the same.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        tor: bool,
    },
    /// The user's own Esplora-compatible HTTP endpoint.
    CustomEsplora {
        url: String,
        /// See [`BackendConfig::is_own_node`].
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        own_node: bool,
    },
    /// The user's own Electrum server, `ssl://host:port` or
    /// `tcp://host:port`.
    CustomElectrum {
        url: String,
        /// See [`BackendConfig::is_own_node`].
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        own_node: bool,
    },
}

impl Default for BackendConfig {
    fn default() -> Self {
        BackendConfig::Public {
            server: None,
            tor: false,
        }
    }
}

impl BackendConfig {
    /// Short human-readable identifier for sync reports and logs:
    /// the host, never a full URL with potential credentials.
    pub fn label(&self, network: Network) -> String {
        match self {
            // Through Tor, the onion first tried: never a host in the
            // clear, which nothing of it reaches.
            BackendConfig::Public {
                server: None,
                tor: true,
            } => public::onion_rotation(network)
                .first()
                .and_then(|url| host_of(url))
                .unwrap_or_else(|| "public esplora over tor".to_owned()),
            BackendConfig::Public { server, .. } => server
                .as_deref()
                .and_then(|id| public::find(network, id))
                .map(|entry| entry.label().to_owned())
                .or_else(|| {
                    network
                        .default_esplora_urls()
                        .first()
                        .and_then(|url| host_of(url))
                })
                .unwrap_or_else(|| "public esplora".to_owned()),
            BackendConfig::CustomEsplora { url, .. }
            | BackendConfig::CustomElectrum { url, .. } => {
                host_of(url).unwrap_or_else(|| "custom backend".to_owned())
            }
        }
    }

    /// The name of the public server this configuration names, when
    /// this build no longer offers it on `network`: its identifier, the
    /// protocol it was told by left out, cut to one line a screen may
    /// show. `None` for any other configuration.
    pub fn retired_server(&self, network: Network) -> Option<String> {
        let BackendConfig::Public {
            server: Some(id), ..
        } = self
        else {
            return None;
        };
        if public::find(network, id).is_some() {
            return None;
        }
        Some(server_words(id.strip_prefix("electrum:").unwrap_or(id)))
    }

    /// Whether this configuration reaches the public servers of
    /// `network` in turn, rather than one server alone: none is chosen,
    /// or the one chosen is no longer offered
    /// ([`Self::retired_server`]). [`Self::label`] then names only the
    /// first that is tried.
    pub fn is_automatic(&self, network: Network) -> bool {
        match self {
            BackendConfig::Public { server, .. } => server
                .as_deref()
                .is_none_or(|id| public::find(network, id).is_none()),
            BackendConfig::CustomEsplora { .. } | BackendConfig::CustomElectrum { .. } => false,
        }
    }

    /// Whether the user said this server is their own node. Nothing
    /// checks it: the app cannot tell a node at home from a public
    /// server typed in by hand. What it changes is how much the live
    /// watch asks of the server ([`crate::watch::WatchLimits`]): a
    /// public server charges every subscription to the session and
    /// refuses them past a limit of its own, a node of one's own serves
    /// all it is asked. The public backend never is one. Off unless
    /// set, and left out of the stored form while off, so a vault or a
    /// backup written before it existed reads and writes back the same.
    pub fn is_own_node(&self) -> bool {
        match self {
            BackendConfig::Public { .. } => false,
            BackendConfig::CustomEsplora { own_node, .. }
            | BackendConfig::CustomElectrum { own_node, .. } => *own_node,
        }
    }

    /// Whether what this server is asked, and what it answers, travels
    /// unencrypted: an Electrum server over `tcp://` or an Esplora over
    /// `http://`. Not a `.onion`, which Tor carries encrypted whatever
    /// the scheme, and never a public server, which all speak TLS. Read
    /// on the address as a sync reads it ([`Self::canonical`]): an older
    /// spelling, `host:50001:t` or `electrum://`, is plain TCP all the
    /// same. An address that cannot be read reaches no server at all.
    pub fn is_cleartext(&self) -> bool {
        let Ok(canonical) = self.clone().canonical() else {
            return false;
        };
        let (url, plain) = match &canonical {
            BackendConfig::Public { .. } => return false,
            BackendConfig::CustomEsplora { url, .. } => (url, "http://"),
            BackendConfig::CustomElectrum { url, .. } => (url, "tcp://"),
        };
        url.starts_with(plain) && !is_onion(url)
    }

    /// The configuration with a custom address in the form the settings
    /// store it in ([`connect::stored_form`]), or the reason the address
    /// cannot be read. Everything that takes a configuration from
    /// outside the settings screen goes through here too: a vault
    /// written before addresses were stored that way, a backup made by
    /// such a vault. Read as typed, `tcp://x.onion:50001:extra` names no
    /// host to the URL parser, so no onion, and would reach the
    /// resolver in the clear. An address already in that form comes
    /// back byte for byte.
    pub fn canonical(self) -> CoreResult<Self> {
        use connect::ScannedBackendKind::{Electrum, Esplora};
        Ok(match self {
            BackendConfig::CustomEsplora { url, own_node } => BackendConfig::CustomEsplora {
                url: connect::stored_form(Esplora, &url)?,
                own_node,
            },
            BackendConfig::CustomElectrum { url, own_node } => BackendConfig::CustomElectrum {
                url: connect::stored_form(Electrum, &url)?,
                own_node,
            },
            BackendConfig::Public {
                server: Some(_),
                tor: true,
            } => {
                return Err(CoreError::InvalidInput {
                    kind: "backend",
                    detail: "Tor is only for the automatic public servers".to_owned(),
                });
            }
            public @ BackendConfig::Public { .. } => public,
        })
    }

    /// [`Self::canonical`], and refused on a network where it reaches no
    /// server: the automatic public servers through Tor exist only where
    /// their operators publish onion addresses. What the settings store
    /// and what a restore puts in place both come through here.
    pub fn canonical_on(self, network: Network) -> CoreResult<Self> {
        let config = self.canonical()?;
        if matches!(
            config,
            BackendConfig::Public {
                server: None,
                tor: true
            }
        ) && public::onion_rotation(network).is_empty()
        {
            return Err(CoreError::InvalidInput {
                kind: "backend",
                detail: format!("no public server over Tor on {network}"),
            });
        }
        Ok(config)
    }
}

/// What a server whose genesis block is another network's is refused
/// with.
pub(crate) const ANOTHER_NETWORK: &str = "the server is on another network";

/// Whether a block is the genesis block of `network`.
pub(crate) fn is_genesis_of(network: Network, hash: bdk_wallet::bitcoin::BlockHash) -> bool {
    bdk_wallet::bitcoin::constants::genesis_block(network.to_bitcoin()).block_hash() == hash
}

/// How far below the height a wallet or a watch holds a server's tip may
/// read and still be a server that lags: past a day of blocks, the
/// height held was never a real one.
pub(crate) const TIP_LAG_MAX: u32 = 144;

/// What a server behind the wallet is refused with when it disagrees
/// with the wallet below its tip, and its answer would take a block of
/// the wallet that holds a confirmation out.
pub(crate) const BEHIND: &str = "the server is behind a confirmation the wallet holds";

/// What a server far behind the wallet, whose tip is no block of today,
/// is refused with ([`follows_far_below`]).
pub(crate) const FAR_BEHIND: &str = "the server is far behind the wallet, its tip no recent block";

/// What a server that stops listing a history before the end it counts is
/// refused with.
pub(crate) const CUT_SHORT: &str =
    "the server lists fewer transactions of this address than it counts";

/// How old, by the device's clock, the tip of a server far below the
/// wallet's may be for the server to be followed: six hours. A block's
/// time may sit an hour or two behind the moment it was found, as
/// consensus only asks it to be past the median of the eleven before
/// it; two hours or so between two blocks comes a few times a year; and
/// the device's clock may be off by some minutes. A lagging server is
/// a day behind at least, 144 blocks, and its tip that old. A clock set
/// behind a tip finds it fresh, two hours behind at most
/// ([`AHEAD_TIP_SECS`]): the server then proves again what it lists, and
/// lists nothing it does not have.
pub(crate) const FRESH_TIP_SECS: u64 = 6 * 3_600;

/// How far ahead of the device's clock the tip of a server far below the
/// wallet's may be for the server to be followed: two hours, what
/// consensus lets a block's time run ahead of the nodes' clocks. A time
/// further ahead is no block found today, and would make a header
/// written once pass for fresh for good.
pub(crate) const AHEAD_TIP_SECS: u64 = 2 * 3_600;

/// Whether a server whose tip is `server_tip`, a block of `tip_time`,
/// is followed when the wallet holds blocks above it, `highest` the
/// highest of those a chain can have reached: the wallet's blocks above
/// that tip then go, confirmations with them, and the server proves
/// again what it lists.
///
/// On mainnet, a tip's height is proven ([`proof::height`]), so a server
/// whose tip is fresh at `now`, and costs today's work to forge
/// ([`proof::at_the_head`]), is at the chain's tip, and the wallet's
/// blocks far above it were never real, put there by a server that
/// lied: they go, and a vault it fooled is repaired. A fresh tip in an
/// older period is a header made for the purpose, a few cents of work,
/// and would take every confirmation of the wallet out: it is refused
/// as one that lags. One whose tip is old lags, or stopped, and is
/// refused, the wallet left as it is; it
/// used to drop the wallet's blocks when none held a confirmation, and
/// to be refused for good once one did, whatever the server. Within
/// [`TIP_LAG_MAX`], or where work proves nothing, the blocks go, as any
/// a server made up.
pub(crate) fn follows_far_below(
    network: Network,
    highest: u32,
    server_tip: u32,
    tip_time: u32,
    now: u64,
) -> bool {
    network != Network::Mainnet
        || highest <= server_tip.saturating_add(TIP_LAG_MAX)
        || (proof::at_the_head(network, server_tip)
            && now.saturating_sub(u64::from(tip_time)) <= FRESH_TIP_SECS
            && u64::from(tip_time).saturating_sub(now) <= AHEAD_TIP_SECS)
}

/// What a server whose tip is higher than any chain of its network can
/// have reached is refused with.
pub(crate) const IMPOSSIBLE_TIP: &str = "the server claims a block height no chain has reached";

/// What a server whose tip is a header without the work of its height is
/// refused with.
pub(crate) const UNWORKED_TIP: &str = "the server's tip is a header no one mined";

/// What a server that puts, in place of a block of the wallet, a header
/// without the work of its height ([`has_proof_of_work`]) is refused
/// with: below its latest blocks, the block it names there goes into the
/// wallet's chain as it is.
pub(crate) const UNWORKED_BLOCK: &str =
    "the server replaces a block of the wallet with a header no one mined";

/// What an attempt fails with when the server no longer has a block it
/// named a request before: a reorganisation moved its chain in between.
/// Not a refusal of the server; the next sync reads the chain again.
pub(crate) const CHAIN_MOVED: &str = "the server's chain moved while it was read";

/// The tip a server announced over Electrum, `height` and its `header`,
/// checked as the sync of a descriptor wallet checks it: no higher than
/// any chain of `network` can have reached ([`height_limit`]), and with
/// the work `network` asks for at that height ([`has_proof_of_work`]).
/// Without them, a server makes a sent transaction or a watched address
/// as deep in the chain as it cares to say. No request: the header comes
/// with the height.
pub(crate) fn checked_tip(
    network: Network,
    height: u32,
    header: &bdk_wallet::bitcoin::block::Header,
) -> Result<u32, Fault> {
    if height > height_limit(network, crate::now_secs()) {
        return Err(Fault::other(IMPOSSIBLE_TIP));
    }
    if !has_proof_of_work(network, height, header) {
        return Err(Fault::other(UNWORKED_TIP));
    }
    Ok(height)
}

/// What a transaction does to an address, from what it pays it and what
/// it spends of it, as a server tells both: past what a signed number
/// holds, which no coin comes near and a server may still claim, it
/// stops there instead of wrapping around to its opposite.
pub(crate) fn net_sats(received: u64, spent: u64) -> i64 {
    let signed = |sats: u64| i64::try_from(sats).unwrap_or(i64::MAX);
    signed(received).saturating_sub(signed(spent))
}

/// The longest a server's words are shown, in characters.
pub(crate) const SERVER_WORDS_MAX: usize = 200;

/// What a server wrote, a refusal or an error, kept to what a screen may
/// show it as: one line of 200 characters at most, an ellipsis past them,
/// without the control characters that break a line, the marks that
/// turn the text around them
/// ([`crate::wallet::tx_extras::is_bidi_control`]), or the characters
/// that show nothing or stack on the one before them
/// ([`is_unseen_or_stacked`]). Anyone who runs a server writes them, and
/// they end up on a screen beside amounts.
pub(crate) fn server_words(text: &str) -> String {
    let mut kept = text.chars().filter(|c| {
        !c.is_control()
            && !crate::wallet::tx_extras::is_bidi_control(*c)
            && !is_unseen_or_stacked(*c)
    });
    let mut short: String = kept.by_ref().take(SERVER_WORDS_MAX).collect();
    if kept.next().is_some() {
        short.push('\u{2026}');
    }
    short
}

/// The characters that format text without showing (soft hyphen,
/// zero-width spaces and joiners, invisible operators, byte-order mark,
/// tags), and the marks that combine with the character before them,
/// which a server can pile up past the line it is shown on.
const UNSEEN_OR_STACKED: &[(char, char)] = &[
    ('\u{00AD}', '\u{00AD}'),
    ('\u{0300}', '\u{036F}'),
    ('\u{0483}', '\u{0489}'),
    ('\u{0600}', '\u{0605}'),
    ('\u{06DD}', '\u{06DD}'),
    ('\u{070F}', '\u{070F}'),
    ('\u{0890}', '\u{0891}'),
    ('\u{08E2}', '\u{08E2}'),
    ('\u{180B}', '\u{180F}'),
    ('\u{1AB0}', '\u{1AFF}'),
    ('\u{1DC0}', '\u{1DFF}'),
    ('\u{200B}', '\u{200F}'),
    ('\u{2060}', '\u{2064}'),
    ('\u{206A}', '\u{206F}'),
    ('\u{20D0}', '\u{20FF}'),
    ('\u{FE00}', '\u{FE0F}'),
    ('\u{FE20}', '\u{FE2F}'),
    ('\u{FEFF}', '\u{FEFF}'),
    ('\u{FFF9}', '\u{FFFB}'),
    ('\u{110BD}', '\u{110BD}'),
    ('\u{110CD}', '\u{110CD}'),
    ('\u{13430}', '\u{1343F}'),
    ('\u{1BCA0}', '\u{1BCA3}'),
    ('\u{1D173}', '\u{1D17A}'),
    ('\u{E0000}', '\u{E007F}'),
    ('\u{E0100}', '\u{E01EF}'),
];

/// Whether a character is one of [`UNSEEN_OR_STACKED`].
fn is_unseen_or_stacked(c: char) -> bool {
    UNSEEN_OR_STACKED
        .iter()
        .any(|(first, last)| (*first..=*last).contains(&c))
}

/// What every HTTP client of the core is built from: one that takes no
/// proxy but the one its caller sets, the Tor proxy. Left to itself,
/// reqwest sends its requests through whatever `HTTP_PROXY`,
/// `HTTPS_PROXY` or `ALL_PROXY` the environment names, which the
/// Electrum connections never did: the price and update checks and
/// every Esplora sync would leave the machine by a route the person
/// never chose, and the choice of Tor in the settings would not be the
/// whole story of where they go.
///
/// Its TLS is the core's own: ring, and the public authorities of
/// `webpki-roots`, the ones an Electrum server is checked against.
/// Left to itself, reqwest asks the operating system which authorities
/// to trust, which on Android needs the app to hand it a Java context
/// first, and panics when no crypto provider was installed before it.
/// Should the configuration fail to build, the client trusts no
/// authority at all: every HTTPS request fails, none goes out unchecked.
pub(crate) fn http_client() -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder().no_proxy();
    match tls::public_config() {
        Ok(config) => {
            let mut config = (*config).clone();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            builder.tls_backend_preconfigured(config)
        }
        Err(_) => builder.tls_certs_only(Vec::new()),
    }
}

/// How long a direct connection of an HTTP client of the core may take
/// to open, its TCP and TLS handshakes together. reqwest gives each
/// address a name resolves to its share of it and then tries the next,
/// so an address that ignores the connection costs its share. Without
/// it, that address holds the connection until the request's own time
/// is up, and the request fails though the other addresses answer.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The route of a request to a public service: through the Tor proxy
/// when there is one, `socks5h` so the proxy resolves the name and an
/// onion never reaches this machine's resolver, with the request's
/// whole time for the circuit; directly otherwise, within
/// [`CONNECT_TIMEOUT`].
pub(crate) fn route(
    builder: reqwest::ClientBuilder,
    proxy: Option<&str>,
) -> reqwest::Result<reqwest::ClientBuilder> {
    Ok(match proxy {
        Some(proxy) => builder.proxy(reqwest::Proxy::all(format!("socks5h://{proxy}"))?),
        None => builder.connect_timeout(CONNECT_TIMEOUT),
    })
}

/// Whether a client sends its requests through a proxy of any kind.
/// The client prints its proxies, and one left to read the environment
/// counts the system's among them, whatever the environment holds.
#[cfg(test)]
pub(crate) fn takes_a_proxy(client: &reqwest::Client) -> bool {
    format!("{client:?}").contains("proxies")
}

/// The redirections an HTTP client of the core follows, to fixed public
/// services: to the same host, port and scheme, over HTTPS, five at
/// most. One anywhere else ends there, as an answer that is no success:
/// it would carry the request where its route was never checked, in the
/// clear, or an onion name to the system's resolver.
pub(crate) fn redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if follows(attempt.previous(), attempt.url()) {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// Whether a request that went through `previous` (the URLs it asked
/// so far, the first being the one the client was given) follows a
/// redirection to `next`: the rule of [`redirects`], apart from the
/// client that applies it.
fn follows(previous: &[Url], next: &Url) -> bool {
    let same = previous
        .first()
        .is_some_and(|first| first.origin() == next.origin());
    same && next.scheme() == "https" && previous.len() <= 5
}

/// What one sync may keep of the transactions it reads, those the wallet
/// lacks: what it stores then. A wallet paid dozens of the largest
/// inscriptions there are fits; a server that invents transactions to
/// fill memory does not.
pub(crate) const KEEP_MAX: usize = 256 << 20;

/// What a sync kept so far of the transactions it read, held to a cap.
#[derive(Debug)]
pub(crate) struct Kept {
    bytes: std::sync::atomic::AtomicUsize,
    max: usize,
}

impl Kept {
    pub(crate) fn up_to(max: usize) -> Self {
        Kept {
            bytes: std::sync::atomic::AtomicUsize::new(0),
            max,
        }
    }

    /// Counts `bytes` of transactions against the cap.
    pub(crate) fn add(&self, bytes: usize) -> Result<(), String> {
        let kept = self
            .bytes
            .fetch_add(bytes, std::sync::atomic::Ordering::Relaxed)
            .saturating_add(bytes);
        if kept > self.max {
            return Err(format!(
                "the server sent more than {} MiB of transactions for one sync",
                self.max >> 20
            ));
        }
        Ok(())
    }
}

/// About what a transaction of a watched address holds in memory, all of
/// which its sync keeps and stores: its raw bytes in hex, and each of its
/// inputs and outputs, however many a server lists.
pub(crate) fn held_by(tx: &crate::wallet::AddressTx) -> usize {
    use crate::wallet::snapshot::TxIo;
    let text = |text: &Option<String>| text.as_ref().map_or(0, String::len);
    let side = |io: &TxIo| {
        std::mem::size_of::<TxIo>()
            + text(&io.address)
            + text(&io.prev_txid)
            + io.op_return.as_ref().map_or(0, |data| {
                data.hex.len() + text(&data.text) + text(&data.label)
            })
    };
    let extras = tx.extras.as_ref().map_or(0, |extras| {
        extras.raw_hex.len() + text(&extras.coinbase_pool) + text(&extras.coinbase_tag)
    });
    std::mem::size_of::<crate::wallet::AddressTx>()
        + tx.txid.len()
        + extras
        + tx.inputs.iter().chain(&tx.outputs).map(side).sum::<usize>()
}

/// The fastest a chain is taken to have grown since its genesis block,
/// in seconds per block: ten times the pace of every network there is.
const FASTEST_BLOCK_SECS: u64 = 60;
/// A time this code was written after, 1 October 2026: a device clock
/// that reads earlier is wrong, and is not believed over it.
const WRITTEN_AFTER: u64 = 1_790_812_800;

/// The highest block a chain of `network` can have reached at `now`, in
/// unix seconds: one block a minute since its genesis block, ten times
/// any pace there is, with a clock set back read as the day this was
/// written. Loose on purpose, since a clock may be wrong, and enough to
/// refuse a tip of four billion, which a lying server once had only to
/// send for it to stay in the wallet's chain for good. A regtest chain
/// is made at will, and has none.
pub(crate) fn height_limit(network: Network, now: u64) -> u32 {
    if network == Network::Regtest {
        return u32::MAX;
    }
    let genesis = bdk_wallet::bitcoin::constants::genesis_block(network.to_bitcoin());
    let elapsed = now
        .max(WRITTEN_AFTER)
        .saturating_sub(u64::from(genesis.header.time));
    u32::try_from(elapsed / FASTEST_BLOCK_SECS).unwrap_or(u32::MAX)
}

/// The least time a tip proven at a moment is given to grow from it,
/// in seconds: a year. The moment is the device's clock at the sync
/// that proved it, and a clock may have been ahead then, or set back
/// since: a year of blocks at one a minute is some ten years of the
/// real chain.
const PROVEN_TIP_SLACK_SECS: u64 = 365 * 24 * 3_600;

/// The highest block a chain of `network` can have reached at `now`,
/// knowing that a sync proved `height` its tip at `at`, both in unix
/// seconds: one block a minute since then, ten times any pace there
/// is, and never less than a year of them ([`PROVEN_TIP_SLACK_SECS`]),
/// so that a device left off for months, or a clock gone wrong, still
/// reads the blocks found meanwhile. Never above [`height_limit`].
/// Mainnet alone binds a tip to its height ([`proof::height`]): on the
/// other networks the tip of a sync is a server's word, and the limit
/// stays [`height_limit`].
pub(crate) fn height_limit_from(network: Network, height: u32, at: u64, now: u64) -> u32 {
    let limit = height_limit(network, now);
    if network != Network::Mainnet {
        return limit;
    }
    let elapsed = now.saturating_sub(at).max(PROVEN_TIP_SLACK_SECS);
    let margin = u32::try_from(elapsed / FASTEST_BLOCK_SECS).unwrap_or(u32::MAX);
    height.saturating_add(margin).min(limit)
}

pub(crate) use proof::has_proof_of_work;

/// Whether a backend URL points at a Tor hidden service. Onion hosts
/// are routed through the Tor proxy [`tor`] resolves, never looked up.
///
/// Host names have no case, and a QR code prints them in capitals: an
/// address read as `.ONION` is the same hidden service, and taking it
/// for a clearnet host would hand its name to the resolver.
pub(crate) fn is_onion(url: &str) -> bool {
    host_of(url).is_some_and(|host| is_onion_host(&host))
}

/// What a connection that would leave without Tor is refused with when
/// `host` is a hidden service.
pub(crate) fn onion_needs_tor(host: &str) -> String {
    format!("{host} is an onion address and needs Tor")
}

/// Whether a bare host name is a hidden service, in whatever case it
/// was spelled, and with or without the trailing dot a fully qualified
/// name may carry: `x.onion.` names the same service as `x.onion`, and
/// a resolver handed either would tell the world about it. Compared on
/// bytes: the name may be anything a camera decoded, and a byte index
/// into the middle of a character would panic.
pub(crate) fn is_onion_host(host: &str) -> bool {
    const SUFFIX: &[u8] = b".onion";
    let bytes = host.as_bytes();
    let bytes = bytes.strip_suffix(b".").unwrap_or(bytes);
    bytes.len() >= SUFFIX.len() && bytes[bytes.len() - SUFFIX.len()..].eq_ignore_ascii_case(SUFFIX)
}

/// Whether reaching this list means going through Tor. The manager asks
/// before resolving a route, so clearnet-only syncs never touch Tor.
pub(crate) fn needs_tor(endpoints: &[Endpoint]) -> bool {
    endpoints.iter().any(Endpoint::is_onion)
}

/// The host of a server address, without any userinfo.
pub(crate) fn host_of(url: &str) -> Option<String> {
    host_and_port(url).map(|(host, _)| host)
}

/// The host of a server address and the port it names, read by the
/// URL parser the HTTP client reads with, so that whatever the two
/// could disagree on is settled the client's way: under `http` and
/// `https` a `\` ends the host, `%2E` is a dot, capitals are not, and
/// the userinfo before an `@` is not the host. `ssl://` and `tcp://`
/// are not schemes the standard knows; a host under them is read as
/// written, then given the same reading, and a bare `host:port` is
/// read as `ssl://`, the way the Electrum client reads it. An IPv6
/// literal comes back without its brackets. `None` for anything that
/// names no host a client could connect to.
pub(crate) fn host_and_port(url: &str) -> Option<(String, Option<u16>)> {
    let text = if url.contains("://") {
        Cow::Borrowed(url)
    } else {
        Cow::Owned(format!("ssl://{url}"))
    };
    let parsed = Url::parse(&text).ok()?;
    let host = host_of_parsed(&parsed)?;
    Some((host, parsed.port()))
}

/// The host of a parsed URL in canonical form. Under a standard
/// scheme the parser already read it; under any other it is the text
/// as written, and this is where it gets the same reading.
pub(crate) fn host_of_parsed(parsed: &Url) -> Option<String> {
    let host = match parsed.host()? {
        Host::Domain(domain) => canonical_host(domain).ok()?,
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    };
    (!host.is_empty()).then_some(host)
}

/// A host as the URL standard reads it: percent-decoded, in lower
/// case, an IP address in its canonical spelling, an IPv6 literal with
/// or without brackets given back without them, and the trailing dot
/// of a fully qualified name dropped. Refuses whatever a host cannot
/// contain, a `\` or a space among them.
pub(crate) fn canonical_host(host: &str) -> Result<String, ParseError> {
    let literal = if host.contains(':') && !host.starts_with('[') {
        Cow::Owned(format!("[{host}]"))
    } else {
        Cow::Borrowed(host)
    };
    let host = match Host::parse(&literal)? {
        Host::Domain(domain) => domain.strip_suffix('.').unwrap_or(&domain).to_owned(),
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    };
    if host.is_empty() {
        return Err(ParseError::EmptyHost);
    }
    Ok(host)
}

/// One concrete server to talk to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Endpoint {
    Esplora(String),
    Electrum(electrum::Target),
}

impl Endpoint {
    fn url(&self) -> &str {
        match self {
            Endpoint::Esplora(url) => url.as_str(),
            Endpoint::Electrum(target) => target.url.as_str(),
        }
    }

    pub(crate) fn label(&self) -> String {
        host_of(self.url()).unwrap_or_else(|| "backend".to_owned())
    }

    /// `host:port` when the address names a port, the host otherwise:
    /// what a settings screen says it tested.
    pub(crate) fn label_with_port(&self) -> String {
        match host_and_port(self.url()) {
            Some((host, Some(port))) => format!("{host}:{port}"),
            Some((host, None)) => host,
            None => self.label(),
        }
    }

    /// What tells this server from any other a wallet may be synced
    /// with: its protocol, its host and its port, never a path or what
    /// comes before the host. The host alone does not:
    /// `blockstream.info:700` is an Electrum server, and
    /// `blockstream.info` the web API of the same operator, with limits
    /// of its own.
    pub(crate) fn key(&self) -> String {
        let protocol = match self {
            Endpoint::Esplora(_) => "esplora",
            Endpoint::Electrum(_) => "electrum",
        };
        match host_and_port(self.url()) {
            Some((host, Some(port))) => format!("{protocol} {host} {port}"),
            Some((host, None)) => format!("{protocol} {host}"),
            None => protocol.to_owned(),
        }
    }

    pub(crate) fn is_onion(&self) -> bool {
        is_onion(self.url())
    }
}

/// Certificate fingerprints the user accepted, by `host:port`. Kept in
/// the encrypted vault and handed to every Electrum connection.
pub type TrustedCerts = BTreeMap<String, String>;

/// The fingerprint accepted for this server, if any.
fn pin_for(certs: &TrustedCerts, url: &str) -> Option<String> {
    certs.get(&electrum::certificate_key(url)).cloned()
}

/// Resolves a backend configuration into concrete endpoints, in the
/// order they should be tried. A custom address is read in its stored
/// form whatever form the vault holds it in, and one that has none is
/// refused here, before anything could connect to it.
pub(crate) fn endpoints(
    config: &BackendConfig,
    network: Network,
    certs: &TrustedCerts,
) -> CoreResult<Vec<Endpoint>> {
    let config = &config.clone().canonical()?;
    match config {
        // A chosen operator is the only endpoint: the point of picking
        // one is that no other host sees these addresses.
        BackendConfig::Public {
            server: Some(id), ..
        } => match public::find(network, id) {
            Some(entry) => Ok(vec![match entry.protocol() {
                public::ServerProtocol::Esplora => Endpoint::Esplora(entry.url().to_owned()),
                public::ServerProtocol::Electrum => Endpoint::Electrum(electrum::Target::new(
                    entry.url(),
                    pin_for(certs, entry.url()),
                )),
            }]),
            // A server dropped by a later version must not brick syncs:
            // fall back to the rotation, which the settings say
            // ([`BackendConfig::retired_server`]).
            None => automatic_endpoints(network),
        },
        BackendConfig::Public {
            server: None,
            tor: false,
        } => automatic_endpoints(network),
        BackendConfig::Public {
            server: None,
            tor: true,
        } => onion_endpoints(network),
        BackendConfig::CustomEsplora { url, .. } => Ok(vec![Endpoint::Esplora(url.clone())]),
        BackendConfig::CustomElectrum { url, .. } => Ok(vec![Endpoint::Electrum(
            electrum::Target::new(url.clone(), pin_for(certs, url)),
        )]),
    }
}

/// The public Esplora rotation: every operator for the network, tried in
/// order so that one blocked or down instance never looks like an empty
/// wallet.
fn automatic_endpoints(network: Network) -> CoreResult<Vec<Endpoint>> {
    let urls = public::rotation(network);
    if urls.is_empty() {
        return Err(CoreError::BackendUnavailable(format!(
            "no public backend exists for {network}; configure your own node"
        )));
    }
    Ok(urls
        .iter()
        .map(|url| Endpoint::Esplora((*url).to_owned()))
        .collect())
}

/// The public Esplora rotation through Tor: the onion addresses of its
/// operators, and nothing in the clear, even when no onion is listed
/// for the network.
fn onion_endpoints(network: Network) -> CoreResult<Vec<Endpoint>> {
    let urls = public::onion_rotation(network);
    if urls.is_empty() {
        return Err(CoreError::BackendUnavailable(format!(
            "no public server over Tor exists for {network}"
        )));
    }
    Ok(urls
        .iter()
        .map(|url| Endpoint::Esplora((*url).to_owned()))
        .collect())
}

/// The operator of an onion endpoint of the catalogue, which its host
/// does not tell: see [`public::onion_operator`]. `None` for any other
/// endpoint.
pub(crate) fn onion_operator(endpoint: &Endpoint) -> Option<&'static str> {
    host_of(endpoint.url()).and_then(|host| public::onion_operator(&host))
}

/// How long a whole scan of one endpoint may take, every request
/// together. Each request has a timeout of its own; this bounds their
/// sum, which a server answering just fast enough to stay under every one
/// of them would otherwise make endless. Past it the attempt is abandoned
/// and the next endpoint tried; the sync of a descriptor wallet goes on
/// for as long as it advances ([`patience`]).
const SCAN_DEADLINE: Duration = Duration::from_secs(10 * 60);
/// Through Tor, where everything is slower.
const TOR_SCAN_DEADLINE: Duration = Duration::from_secs(20 * 60);

fn scan_deadline(endpoint: &Endpoint) -> Duration {
    if endpoint.is_onion() {
        TOR_SCAN_DEADLINE
    } else {
        SCAN_DEADLINE
    }
}

/// `work`, given up once `deadline` has passed.
async fn within<T>(
    deadline: Duration,
    work: impl Future<Output = Result<T, Fault>>,
) -> Result<T, Fault> {
    tokio::time::timeout(deadline, work)
        .await
        .unwrap_or_else(|_| {
            Err(Fault::other(format!(
                "no answer within {} s",
                deadline.as_secs()
            )))
        })
}

/// What a sync of a descriptor wallet reads, and what the wallet
/// already holds: built under the lock of the vault, consumed by one
/// attempt against one endpoint.
pub(crate) struct Plan {
    /// The network of the wallet, whose chain the server's must be.
    pub network: Network,
    /// The wallet's chain, which the answer extends.
    pub tip: CheckPoint,
    /// The time a transaction seen in the mempool is stamped with.
    pub start_time: u64,
    /// Scripts whose history is read.
    pub scripts: Vec<ScriptBuf>,
    /// Keychains walked past what the wallet knows, each until
    /// `stop_gap` scripts in a row show nothing.
    pub scans: Vec<Scan>,
    pub stop_gap: u32,
    /// How an Esplora server is read. Electrum is always read the same
    /// way: a history is a list of txids, cheaper than any check.
    pub reading: Reading,
    pub held: Held,
    /// What the server of a running live watch announced of each script,
    /// when this plan runs on that server: an Electrum history that does
    /// not hash to it, and leaves out what the wallet holds there, is set
    /// aside ([`electrum::status`]).
    pub told: Option<electrum::status::Told>,
}

/// The scripts of one keychain, from the first one to read on.
pub(crate) struct Scan {
    pub keychain: KeychainKind,
    pub spks: Box<dyn Iterator<Item = (u32, ScriptBuf)> + Send>,
    /// The last index of the keychain the wallet revealed, when the walk
    /// starts at or below it: the gap counts from there at the least. A
    /// routine sync reads every revealed script and walks on from the
    /// next one; a walk from the first script, which stops a gap past
    /// the last one paid, would otherwise leave out an address handed
    /// out further, by "New address" or on the device a backup came
    /// from, and what was paid past it.
    pub revealed: Option<u32>,
}

/// How much of each script an Esplora server is asked for. Either way
/// its counters come first, and its history is read, down to what the
/// wallet holds, only when they differ from what the wallet holds or a
/// reorganisation moved one of its confirmations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reading {
    /// And the unconfirmed transactions of a script that has some are
    /// listed whatever its counters say: a replacement that pays the
    /// same amount to the same script leaves them as they were.
    Complete,
    /// The counters alone.
    Checked,
}

/// What the wallet already holds, so that a sync asks the server only
/// for what it lacks: no transaction twice, no proof of a confirmation
/// already proven.
#[derive(Debug, Default)]
pub(crate) struct Held {
    /// Every transaction of the wallet's graph.
    pub txs: HashMap<Txid, Arc<Transaction>>,
    /// Where each transaction confirmed in the wallet's best chain sits.
    pub anchors: HashMap<Txid, ConfirmationBlockTime>,
    /// Outputs the graph holds without their transaction: the coins the
    /// wallet's transactions spend from others, fetched once for the fee.
    pub txouts: HashSet<OutPoint>,
    /// What the wallet holds for each script it revealed, and each
    /// script of the plan.
    pub scripts: HashMap<ScriptBuf, ScriptFacts>,
    /// Every script the wallet counts as its own: the ones it revealed,
    /// and the ones past them it looks ahead to. A coin on one of them
    /// is a coin of the wallet's, and what a transaction spending it
    /// sends. A sync takes them, to read those it finds paid.
    pub ours: ours::Ours,
    /// Every output of the graph's transactions and every coin it holds
    /// alone, added up: see [`check_amounts`].
    pub sats: u64,
}

impl Held {
    /// The scripts not in `read` holding a confirmation above
    /// `agreed_up_to`, in a block the server no longer has: a
    /// reorganisation moved it, and its script may not have moved with
    /// it, a transaction mined again at the same height leaving the
    /// history as it was. A sync reads them whatever its plan, or the
    /// block it carries would leave that confirmation out of the chain.
    pub(crate) fn reorganised(
        &self,
        agreed_up_to: u32,
        read: &HashSet<ScriptBuf>,
    ) -> Vec<ScriptBuf> {
        let mut moved: Vec<ScriptBuf> = self
            .scripts
            .iter()
            .filter(|(script, _)| !read.contains(*script))
            .filter(|(_, facts)| {
                facts.confirmed.iter().any(|txid| {
                    self.anchors
                        .get(txid)
                        .is_some_and(|anchor| anchor.block_id.height > agreed_up_to)
                })
            })
            .map(|(script, _)| script.clone())
            .collect();
        moved.sort();
        moved
    }
}

/// What the wallet holds for one script.
#[derive(Debug, Default, Clone)]
pub(crate) struct ScriptFacts {
    /// Every transaction of the wallet's view that touches it: a server
    /// that no longer lists one of them saw it leave the mempool.
    pub expected: HashSet<Txid>,
    /// Those among them confirmed in the wallet's best chain.
    pub confirmed: HashSet<Txid>,
    /// Its coins the wallet counts as unspent.
    pub unspent: HashSet<OutPoint>,
    /// Its counters, as an Esplora server keeps them.
    pub counts: esplora::Counts,
}

/// What one sync attempt brought back.
pub(crate) struct Synced {
    pub update: bdk_wallet::Update,
    /// Set when the wallet's chain holds blocks above the server's tip
    /// that no server will ever have: far above that tip, or above any
    /// height a chain can have reached ([`TIP_LAG_MAX`],
    /// [`height_limit`]). A lying server put them there, once, and an
    /// update cannot take them out. The blocks above this height are to
    /// be dropped before the update is applied, which was built as if
    /// they were gone.
    pub drop_above: Option<u32>,
    /// The histories an Electrum server listed, in its order, by script:
    /// the order its statuses hash them in.
    pub orders: Vec<(ScriptBuf, Vec<(Txid, i32)>)>,
    /// A history was set aside unread ([`electrum::status`]), or some
    /// spends a server left off its list could not be looked up: the sync
    /// did not read every script it was to read, whole.
    pub set_aside: bool,
    /// The time the server's tip carries, unix seconds.
    pub tip_time: u32,
}

/// The most the transactions of one wallet may carry, every output of
/// each of them and every coin of another they spend added up: past
/// whatever a wallet ever sees, by millions of times, and short of what
/// the sums the wallet engine makes, and the signed figures shown from
/// them, can hold.
const HELD_MAX_SATS: u64 = i64::MAX as u64;

/// What the outputs of `tx` pay together, when that is no more than the
/// 21 million bitcoin there will ever be. `None` past it: a consensus
/// rule every node applies, and each output is within the total.
pub(crate) fn outputs_within_max_money(tx: &bdk_wallet::bitcoin::Transaction) -> Option<u64> {
    tx.output
        .iter()
        .try_fold(0u64, |sum, out| sum.checked_add(out.value.to_sat()))
        .filter(|&paid| paid <= bdk_wallet::bitcoin::Amount::MAX_MONEY.to_sat())
}

/// Refuses an update holding amounts no chain can carry: an output, or
/// the outputs of one transaction together, above the 21 million bitcoin
/// there will ever be; a transaction that spends one coin twice; or,
/// with what the wallet holds (`held_sats`, see [`Held::sats`]), more
/// than [`HELD_MAX_SATS`] in all. Nothing in a block can, but an
/// unconfirmed transaction is only the server's word, and the wallet
/// engine adds amounts up with a panic on overflow, across transactions
/// for a balance and across the coins one spends: once stored, such an
/// update brought down every later look at the wallet. Each amount it
/// can add is one of those counted here, once, so none of its sums can
/// pass the bound.
pub(crate) fn check_amounts(update: &bdk_wallet::Update, held_sats: u64) -> Result<(), String> {
    let refused = || "the server sent a transaction worth more than every bitcoin".to_owned();
    let max_money = bdk_wallet::bitcoin::Amount::MAX_MONEY.to_sat();
    let mut total = held_sats;
    for tx in &update.tx_update.txs {
        let paid = outputs_within_max_money(tx).ok_or_else(refused)?;
        let mut spent = HashSet::with_capacity(tx.input.len());
        if !tx
            .input
            .iter()
            .all(|input| spent.insert(input.previous_output))
        {
            return Err("the server sent a transaction that spends one coin twice".to_owned());
        }
        total = total.saturating_add(paid);
    }
    for out in update.tx_update.txouts.values() {
        if out.value.to_sat() > max_money {
            return Err(refused());
        }
        total = total.saturating_add(out.value.to_sat());
    }
    if total > HELD_MAX_SATS {
        return Err("the server sent more bitcoin than a wallet can hold".to_owned());
    }
    Ok(())
}

/// Runs one sync attempt against one endpoint, for as long as
/// [`patience`] gives it, and refuses an answer whose amounts no chain
/// can carry (see [`check_amounts`]). The error is the server's failure,
/// its words and their kind ([`Fault`]): the caller owns retry logic and
/// error wrapping. Dropping the future abandons the attempt, an Electrum
/// connection included.
///
/// `proxy`, here and below, is the Tor SOCKS proxy the caller resolved
/// for this operation; `None` when no endpoint of the list is an onion.
pub(crate) async fn sync_engine(
    endpoint: &Endpoint,
    plan: Plan,
    proxy: Option<&str>,
    spare: &Spare,
) -> Result<Synced, Fault> {
    let patience = Patience::with(endpoint);
    let held_sats = plan.held.sats;
    let synced = match endpoint {
        Endpoint::Esplora(url) => {
            let client = esplora::client_for_run(url, proxy)?;
            patience
                .hold(client.progress(), esplora::sync::run(&client, plan))
                .await
        }
        Endpoint::Electrum(target) => electrum::sync(target, plan, proxy, patience, spare).await,
    }?;
    check_amounts(&synced.update, held_sats)?;
    Ok(synced)
}

/// Fetches the state of a single watched address from one endpoint,
/// within the deadline of a scan: the same state from an Esplora or an
/// Electrum server. `held`, what the wallet holds of it, is not read
/// again where the server lists it as it was. `None` when an Electrum
/// server listed a history that does not hash to the status it
/// announced to a running watch (`told`) and leaves out what the wallet
/// holds: nothing was read.
pub(crate) async fn fetch_address_state(
    endpoint: &Endpoint,
    address: &str,
    network: Network,
    proxy: Option<&str>,
    held: &AddressWatchState,
    told: Option<&electrum::status::Told>,
    spare: &Spare,
) -> Result<Option<AddressRead>, Fault> {
    let txs = &held.txs;
    let read = match endpoint {
        Endpoint::Esplora(url) => {
            let client = esplora::client_for_run(url, proxy)?;
            within(
                scan_deadline(endpoint),
                esplora::fetch_address_state(&client, address, network, txs),
            )
            .await
            .map(Some)
        }
        Endpoint::Electrum(target) => {
            within(
                scan_deadline(endpoint),
                electrum::address::fetch_state(target, address, network, proxy, txs, told, spare),
            )
            .await
        }
    }?;
    if let Some(read) = &read {
        address::refuse_behind(network, held, read, crate::now_secs())?;
    }
    Ok(read)
}

// --- what is sent ----------------------------------------------------------

/// Why one endpoint gave no answer to use about a transaction about to
/// be sent, or being sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failure {
    /// Anything but the node's verdict: no connection, a time limit, a
    /// server error, a rate limit, a server short of memory twice, a
    /// proxy's page, an answer that is not the protocol, a request the
    /// server turned away. Nothing was said about the transaction, and
    /// the next endpoint may be asked. Its kind says whether the server
    /// itself is down ([`FaultKind::Outage`]). Of a transaction being
    /// sent, it says one thing more: the server does not have it.
    Transport(Fault),
    /// Only of a transaction being sent: it was handed over, or may have
    /// been, and what came back is no verdict of the node's. The server
    /// may have passed it on before it failed. The next endpoint may be
    /// asked as well: the same transaction sent twice is one transaction.
    Unanswered(Fault),
    /// The node itself turned the transaction down, in these words: a
    /// verdict recognised as bitcoind's ([`node_verdict`]). That is the
    /// answer: another operator's node would say the same, and seeing
    /// the transaction would cost it its privacy for nothing.
    Refused(String),
}

impl Failure {
    /// What went wrong on the way, `None` for a node's verdict.
    pub(crate) fn fault(&self) -> Option<&Fault> {
        match self {
            Failure::Transport(fault) | Failure::Unanswered(fault) => Some(fault),
            Failure::Refused(_) => None,
        }
    }

    /// The same failure once the transaction is known to have been handed
    /// over: whatever failed then failed after it left.
    fn once_handed(self) -> Failure {
        match self {
            Failure::Transport(fault) => Failure::Unanswered(fault),
            other => other,
        }
    }
}

/// The node's own words when `message` is bitcoind's verdict on a
/// transaction handed to it, in one of the forms the server software
/// that relays `sendrawtransaction` gives it; `None` for anything else,
/// which is then no refusal of the transaction:
/// - ElectrumX and Fulcrum: "the transaction was rejected by network
///   rules.", the node's words on the lines after, the transaction last;
/// - the electrs of Blockstream, over Electrum and its web API:
///   "sendrawtransaction RPC error -26: …", the code before the words;
/// - the electrs of mempool.space: "sendrawtransaction RPC error:
///   {"code":-26,"message":"…"}", and its own server the same without the
///   message;
/// - electrs (romanz): the node's words alone, under code 2, told by the
///   reasons bitcoind gives ([`REJECT_REASONS`]).
///
/// Of bitcoind's codes, only its verdicts on the transaction count:
/// -25 (an input missing or spent), -26 (rejected by policy or
/// consensus), -27 (already in the chain). A node warming up (-28) or one
/// that cannot be reached is the way there failing.
pub(crate) fn node_verdict(message: &str) -> Option<String> {
    const VERDICTS: [i64; 3] = [-25, -26, -27];
    // A body quoted inside another error arrives with its quotes
    // escaped: read it as if it were not.
    let message = &message.replace("\\\"", "\"");
    let lower = message.to_ascii_lowercase();
    if let Some(at) = lower.find("rejected by network rules") {
        // The node's words sit between the sentence and the bracketed
        // transaction ElectrumX echoes back.
        let rest = &message[at + "rejected by network rules".len()..];
        let words = rest
            .lines()
            .map(|line| line.trim().trim_start_matches('.').trim())
            .find(|line| !line.is_empty() && !line.starts_with('['))
            .unwrap_or("the transaction was rejected by network rules");
        return Some(server_words(words));
    }
    if let Some(at) = lower.find("sendrawtransaction rpc error") {
        let rest = message[at + "sendrawtransaction rpc error".len()..].trim_start();
        // mempool.space: the node's error object, after a colon.
        if let Some(object) = rest.strip_prefix(':').map(str::trim)
            && let Ok(error) = serde_json::from_str::<serde_json::Value>(object)
        {
            let code = error.get("code").and_then(serde_json::Value::as_i64)?;
            let words = match error.get("message").and_then(serde_json::Value::as_str) {
                Some(words) => words.to_owned(),
                // The one thing bitcoind says under that code.
                None if code == -27 => "Transaction outputs already in utxo set".to_owned(),
                None => format!("error {code}, with no reason given"),
            };
            return VERDICTS.contains(&code).then(|| server_words(&words));
        }
        // Blockstream: the code, a colon, the words.
        let (code, words) = rest.split_once(':')?;
        let code: i64 = code.trim().parse().ok()?;
        return VERDICTS.contains(&code).then(|| server_words(words.trim()));
    }
    (REJECT_REASONS
        .iter()
        .any(|reason| lower.starts_with(reason))
        || REJECT_WORDS.contains(&lower.trim()))
    .then(|| server_words(message.trim()))
}

/// How bitcoind's refusals of a transaction begin, its reject reasons and
/// the messages of its codes -25 to -27, in lower case: what tells the
/// node's words when a server passes them on bare (electrs, romanz).
const REJECT_REASONS: &[&str] = &[
    "min relay fee not met",
    "mempool min fee not met",
    "mempool full",
    "insufficient fee",
    "bad-txns-",
    "bad-witness-",
    "txn-mempool-conflict",
    "txn-already-in-mempool",
    "txn-already-known",
    "txn-same-nonwitness-data-in-mempool",
    "transaction outputs already in utxo set",
    "transaction already in block chain",
    "non-mandatory-script-verify-flag",
    "mandatory-script-verify-flag-failed",
    "too-long-mempool-chain",
    "non-final",
    "non-bip68-final",
    "dust",
    "tx-size",
    "scriptsig-size",
    "scriptsig-not-pushonly",
    "scriptpubkey",
    "bare-multisig",
    "multi-op-return",
    "too many potential replacements",
    "replacement-adds-unconfirmed",
    "missing inputs",
    "missing-inputs",
    "fee exceeds maximum configured",
    "unspendable output exceeds maximum configured",
    "max-fee-exceeded",
    "absurdly-high-fee",
    "max feerate exceeded",
    "mempool-script-verify-flag-failed",
    "truc-violation",
    "datacarrier",
    "bip125-replacement-disallowed",
    "replacement-failed",
    "too-large-cluster",
];

/// Reject reasons of a single common word: the whole message, or it is
/// something else that starts the same.
const REJECT_WORDS: &[&str] = &["version", "coinbase"];

/// What the endpoints are asked for about a transaction to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// The preview: the coins it spends, whether they are spent, the tip.
    Preview,
    /// The broadcast itself.
    Broadcast,
}

/// The endpoints asked about a transaction to send, in the order they
/// are tried. With a live watch on one of the backend's servers, its
/// operator comes first, the operator that already sees every script
/// the wallets hold, so the transaction and its inputs go to no other
/// unless that one stops answering. For a preview, its web API before
/// its Electrum server: the web API says in one request whether a coin
/// is spent, and by what. For a broadcast, the server of the watch,
/// then its operator's web API. The rest after them, in the backend's
/// order.
pub(crate) fn send_order(
    mut endpoints: Vec<Endpoint>,
    live: Option<Endpoint>,
    purpose: Purpose,
) -> Vec<Endpoint> {
    let Some(live) = live else {
        return endpoints;
    };
    endpoints.retain(|endpoint| *endpoint != live);
    let live_host = host_of(live.url());
    let live_operator = onion_operator(&live);
    let web = endpoints.iter().position(|endpoint| {
        matches!(endpoint, Endpoint::Esplora(_))
            && match live_operator {
                // An onion of the catalogue: its operator's onion web
                // API, which no host would tell.
                Some(operator) => onion_operator(endpoint) == Some(operator),
                None => live_host
                    .as_deref()
                    .is_some_and(|host| same_operator(host, &endpoint.label())),
            }
    });
    let web = web.map(|position| endpoints.remove(position));
    let first: Vec<Endpoint> = match (purpose, web) {
        (Purpose::Preview, Some(web)) => vec![web, live],
        (Purpose::Broadcast, Some(web)) => vec![live, web],
        (_, None) => vec![live],
    };
    endpoints.splice(0..0, first);
    endpoints
}

/// Whether a host belongs to the operator whose web API is at
/// `operator`: the same host, or one under it
/// (`electrum.blockstream.info` and `blockstream.info`). The one rule
/// for it: the live watch picks its servers by it too, and their
/// siblings (`watch::servers_for`, `watch::electrum::siblings`).
pub(crate) fn same_operator(host: &str, operator: &str) -> bool {
    host == operator || host.ends_with(&format!(".{operator}"))
}

/// Whether a node's refusal says it already holds the transaction: in
/// its mempool (`txn-already-in-mempool`, `txn-already-known`, "already
/// known") or in a block ("Transaction outputs already in utxo set",
/// "Transaction already in block chain"). A broadcast that hears this
/// was not refused: the same server is asked for the transaction.
pub(crate) fn already_known(words: &str) -> bool {
    let words = words.to_ascii_lowercase();
    [
        "already known",
        "txn-already-known",
        "txn-already-in-mempool",
        "already in utxo set",
        "already in block chain",
    ]
    .iter()
    .any(|phrase| words.contains(phrase))
}

/// Hands a signed transaction to one endpoint. Sent means the server
/// answered with the txid the transaction hashes to; another txid is a
/// failure. A node that says it already holds the transaction did not
/// refuse it when the same server hands it over, hashing to that txid.
pub(crate) async fn broadcast(
    endpoint: &Endpoint,
    tx: &Transaction,
    proxy: Option<&str>,
) -> Result<(), Failure> {
    let txid = tx.compute_txid();
    let answered = match endpoint {
        Endpoint::Esplora(url) => {
            let client = esplora::client(url, proxy).map_err(Failure::Transport)?;
            esplora::broadcast(&client, tx).await
        }
        Endpoint::Electrum(target) => electrum::broadcast(target, tx, proxy).await,
    };
    match answered {
        Ok(answered) if answered == txid => Ok(()),
        // No verdict of the node's: a server that says it took another
        // transaction has not said it took this one.
        Ok(answered) => Err(Failure::Unanswered(Fault::other(format!(
            "the server answered with the txid {answered}, not {txid}"
        )))),
        // The node says it holds it already. The same server is asked for
        // it: handed over, it is the transaction; not there, the server's
        // index may not have caught up with its node, whose word stands.
        // A server that cannot be reached is no answer, and another
        // transaction under that txid is no answer either.
        Err(Failure::Refused(words)) if already_known(&words) => {
            match fetch_tx(endpoint, txid, proxy).await {
                Ok(Some(held)) if held.compute_txid() == txid => Ok(()),
                Ok(Some(_)) => Err(Failure::Unanswered(Fault::other(format!(
                    "the server handed over another transaction as {txid}"
                )))),
                Ok(None) => Ok(()),
                Err(failure) => Err(failure.once_handed()),
            }
        }
        Err(failure) => Err(failure),
    }
}

/// The transaction `txid` as one endpoint holds it, `None` when it does
/// not: the caller checks what it hashes to.
async fn fetch_tx(
    endpoint: &Endpoint,
    txid: Txid,
    proxy: Option<&str>,
) -> Result<Option<Transaction>, Failure> {
    match endpoint {
        Endpoint::Esplora(url) => {
            let client = esplora::client(url, proxy).map_err(Failure::Transport)?;
            client.tx(&txid).await.map_err(Failure::Transport)
        }
        Endpoint::Electrum(target) => electrum::fetch_tx(target, txid, proxy).await,
    }
}

/// What a server's certificate amounts to, for a settings screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CertificateStatus {
    /// Plain TCP: there is no certificate, and anything on the path
    /// reads the traffic.
    NotTls,
    /// A Tor hidden service: the onion address is the server's identity,
    /// so no certificate has to vouch for it.
    Tor,
    /// A public certificate authority vouches for it.
    Trusted,
    /// It is exactly the certificate accepted for this host.
    Pinned { fingerprint: String },
    /// No authority vouches for it and this host has no accepted
    /// certificate yet: the user decides, once, with what the
    /// certificate says about itself in front of them.
    Unknown {
        fingerprint: String,
        reason: String,
        subject: Option<String>,
        expires: Option<i64>,
    },
    /// This host was accepted with a different certificate. Something
    /// changed on the server, or something sits in between.
    Changed { stored: String, presented: String },
    /// The server could not be reached, so nothing can be said about
    /// its certificate.
    Unreachable { detail: String },
}

/// One server's certificate, and where it is stored from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateReport {
    /// `host:port`: what the acceptance is recorded against.
    pub host: String,
    #[serde(flatten)]
    pub status: CertificateStatus,
}

/// What the settings screen should say about an Electrum server's
/// certificate, and the fingerprint to offer for acceptance.
pub(crate) async fn inspect_certificate(
    url: String,
    pin: Option<String>,
) -> Result<electrum::Inspection, String> {
    electrum::inspect(&electrum::Target::new(url, pin)).await
}

/// The output an outpoint names, in the transaction a server returned
/// for its txid. The txid commits to every output, so a transaction
/// that does not hash to it is the server's invention, refused rather
/// than read for the value and the fee the preview shows.
pub(crate) fn output_at(tx: &Transaction, outpoint: OutPoint) -> Result<Option<TxOut>, Fault> {
    if tx.compute_txid() != outpoint.txid {
        return Err(Fault::other(
            "the server answered with another transaction than the one asked for",
        ));
    }
    Ok(tx.output.get(outpoint.vout as usize).cloned())
}

/// Whether `tx`, which a server handed over as `txid`, is that
/// transaction and spends `outpoint`: what makes a server's word that a
/// coin is spent more than its word.
pub(crate) fn spends(tx: &Transaction, txid: Txid, outpoint: OutPoint) -> bool {
    tx.compute_txid() == txid
        && tx
            .input
            .iter()
            .any(|input| input.previous_output == outpoint)
}

/// What one endpoint knows about a coin about to be spent.
pub(crate) struct PrevoutFacts {
    pub txout: Option<TxOut>,
    /// `None` when the endpoint cannot say.
    pub spent: Option<bool>,
    /// The transaction that spends it, when the endpoint names it.
    pub spent_by: Option<crate::broadcast::SpentBy>,
}

/// What a server proved, while it was asked about the coins of one
/// transaction, of the blocks it says they are spent in: its tip, and
/// whether each spender is in its block. Coins that one transaction
/// spent together cost one proof.
#[derive(Default)]
pub(crate) struct SpendProofs {
    pub tip: Option<u32>,
    pub spenders: HashMap<Txid, bool>,
}

/// What one endpoint knows about the coins at `outpoints`, asked in turn
/// over one connection (one HTTP client, one Electrum session): the facts
/// of the coins it answered about, in order, and the failure that stopped
/// it before the rest, if one did. A failure is never the node's verdict
/// here: those coins go to the next endpoint.
pub(crate) async fn fetch_prevouts(
    endpoint: &Endpoint,
    network: Network,
    outpoints: &[OutPoint],
    proxy: Option<&str>,
) -> (Vec<PrevoutFacts>, Option<Failure>) {
    match endpoint {
        Endpoint::Esplora(url) => {
            let client = match esplora::client(url, proxy) {
                Ok(client) => client,
                Err(text) => return (Vec::new(), Some(Failure::Transport(text))),
            };
            let mut facts = Vec::with_capacity(outpoints.len());
            let mut proofs = SpendProofs::default();
            for outpoint in outpoints {
                match esplora::fetch_prevout(&client, network, *outpoint, &mut proofs).await {
                    Ok(fact) => facts.push(fact),
                    Err(failure) => return (facts, Some(failure)),
                }
            }
            (facts, None)
        }
        Endpoint::Electrum(target) => {
            electrum::fetch_prevouts(target, network, outpoints.to_vec(), proxy).await
        }
    }
}

/// The height of the endpoint's tip: the one a time lock is judged
/// against when the transaction reaches that node. Checked as the tip
/// of a sync is: on mainnet, proven, its work and the coinbase of its
/// block ([`proof::height`]); anywhere, no higher than a chain can have
/// reached ([`height_limit`]). It was the server's word, and a lock
/// still far off was shown as one that holds nothing back.
pub(crate) async fn tip_height(
    endpoint: &Endpoint,
    network: Network,
    proxy: Option<&str>,
) -> Result<u32, Failure> {
    match endpoint {
        Endpoint::Esplora(url) => {
            let client = esplora::client(url, proxy).map_err(Failure::Transport)?;
            let height = if network == Network::Mainnet {
                esplora::sync::proven_tip(&client, network)
                    .await
                    .map(|(tip, _)| tip)
            } else {
                client.height().await.and_then(|height| {
                    if height > height_limit(network, crate::now_secs()) {
                        Err(Fault::other(IMPOSSIBLE_TIP))
                    } else {
                        Ok(height)
                    }
                })
            };
            height.map_err(Failure::Transport)
        }
        Endpoint::Electrum(target) => electrum::tip_height(target, network, proxy).await,
    }
}

/// The output scripts of a transaction an Electrum server can be asked
/// for it through, in the order they are tried: the ones a coin may sit
/// on first, an OP_RETURN, whose history only says who else wrote one,
/// last, and four at most, each once.
pub(crate) fn lookup_scripts(tx: &Transaction) -> Vec<ScriptBuf> {
    let mut scripts: Vec<ScriptBuf> = Vec::new();
    let (data, coins): (Vec<&TxOut>, Vec<&TxOut>) = tx
        .output
        .iter()
        .partition(|output| output.script_pubkey.is_op_return());
    for output in coins.into_iter().chain(data) {
        if !scripts.contains(&output.script_pubkey) {
            scripts.push(output.script_pubkey.clone());
        }
    }
    scripts.truncate(4);
    scripts
}

/// Where a transaction stands at one endpoint. `scripts` are output
/// scripts of the transaction, the handle Electrum needs: see
/// [`lookup_scripts`].
pub(crate) struct TxStanding {
    pub found: bool,
    pub block_height: Option<u32>,
    pub tip_height: u32,
}

pub(crate) async fn tx_standing(
    endpoint: &Endpoint,
    network: Network,
    txid: Txid,
    scripts: Vec<ScriptBuf>,
    proxy: Option<&str>,
) -> Result<TxStanding, Fault> {
    match endpoint {
        Endpoint::Esplora(url) => {
            let client = esplora::client(url, proxy)?;
            let standing = esplora::tx_standing(&client, network, &txid).await?;
            Ok(TxStanding {
                found: standing.found,
                block_height: standing
                    .confirmed
                    .then_some(standing.block_height)
                    .flatten(),
                tip_height: standing.tip_height,
            })
        }
        Endpoint::Electrum(target) => {
            let (found, block_height, tip_height) =
                electrum::tx_standing(target, network, txid, scripts, proxy).await?;
            Ok(TxStanding {
                found,
                block_height,
                tip_height,
            })
        }
    }
}

/// Fetches an older round of address history from one endpoint.
pub(crate) async fn fetch_address_history(
    endpoint: &Endpoint,
    address: &str,
    network: Network,
    from: &str,
    proxy: Option<&str>,
) -> Result<esplora::HistoryRound, Fault> {
    match endpoint {
        Endpoint::Esplora(url) => {
            let client = esplora::client_for_run(url, proxy)?;
            within(
                scan_deadline(endpoint),
                esplora::fetch_address_history(&client, address, network, from),
            )
            .await
        }
        Endpoint::Electrum(target) => {
            within(
                scan_deadline(endpoint),
                electrum::address::fetch_history(target, address, network, from, proxy),
            )
            .await
        }
    }
}

/// How many confirmed transactions one endpoint lists of an address that a
/// list whose top is `top` was read too early to hold.
pub(crate) async fn confirmed_above(
    endpoint: &Endpoint,
    address: &str,
    network: Network,
    proxy: Option<&str>,
    top: &address::ListTop,
) -> Result<usize, Fault> {
    match endpoint {
        Endpoint::Esplora(url) => {
            let client = esplora::client_for_run(url, proxy)?;
            within(
                scan_deadline(endpoint),
                esplora::confirmed_above(&client, address, network, top),
            )
            .await
        }
        Endpoint::Electrum(target) => {
            within(
                scan_deadline(endpoint),
                electrum::address::confirmed_above(target, address, network, proxy, top),
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server's words lose what shows nothing and what stacks on the
    /// character before it, and keep the letters around them, accented
    /// ones written as one character included.
    #[test]
    fn a_servers_words_keep_only_what_shows_on_its_line() {
        let unseen = [
            '\u{00AD}',
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{2060}',
            '\u{2064}',
            '\u{FEFF}',
            '\u{E0001}',
            '\u{E0041}',
            '\u{E007F}',
        ];
        for c in unseen {
            assert_eq!(server_words(&format!("a{c}b")), "ab", "{:X}", c as u32);
        }
        let stacked = [
            '\u{0300}', '\u{036F}', '\u{1AB0}', '\u{1DC0}', '\u{20D0}', '\u{FE20}', '\u{FE0F}',
        ];
        for c in stacked {
            let piled: String = std::iter::repeat_n(c, 50).collect();
            assert_eq!(server_words(&format!("Z{piled}!")), "Z!", "{:X}", c as u32);
        }
        assert_eq!(server_words("café déjà"), "café déjà");
    }

    /// What tells a client that reads the environment's proxy from one
    /// that does not, whatever this machine's environment holds.
    #[test]
    fn a_client_built_for_the_core_takes_no_proxy_of_its_own() {
        assert!(
            takes_a_proxy(&reqwest::Client::new()),
            "reqwest's default does"
        );
        assert!(!takes_a_proxy(&http_client().build().unwrap()));
    }

    /// Plain TCP to an Electrum server and plain HTTP to an Esplora are
    /// in the clear; TLS, a hidden service and every public server of
    /// the catalogue are not.
    #[test]
    fn a_server_is_in_the_clear_without_tls_outside_tor() {
        const ONION: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567";
        let electrum = |url: &str| BackendConfig::CustomElectrum {
            url: url.to_owned(),
            own_node: false,
        };
        let esplora = |url: &str| BackendConfig::CustomEsplora {
            url: url.to_owned(),
            own_node: false,
        };
        assert!(electrum("tcp://node.example:50001").is_cleartext());
        assert!(electrum("TCP://192.168.1.10:50001").is_cleartext());
        assert!(esplora("http://node.example/api").is_cleartext());
        // Older spellings a vault may still hold are plain TCP too.
        assert!(electrum("umbrel.local:50001:t").is_cleartext());
        assert!(electrum(" tcp://node.example:50001 ").is_cleartext());
        assert!(!electrum(&format!(" tcp://{ONION}.onion:50001")).is_cleartext());
        assert!(!electrum("ssl://node.example:50002").is_cleartext());
        assert!(!esplora("https://node.example/api").is_cleartext());
        assert!(!electrum(&format!("tcp://{ONION}.onion:50001")).is_cleartext());
        assert!(!esplora(&format!("http://{ONION}.onion/api")).is_cleartext());
        assert!(
            !BackendConfig::Public {
                server: None,
                tor: false,
            }
            .is_cleartext()
        );
        // What makes the public backend never in the clear.
        for network in Network::ALL {
            for server in public::public_servers(network) {
                assert!(
                    server.url.starts_with("https://") || server.url.starts_with("ssl://"),
                    "{} is a public server without TLS",
                    server.url
                );
            }
        }
    }

    /// A hidden service is one whatever case its name was read in: a QR
    /// code prints capitals, and a `.ONION` taken for a clearnet host
    /// would be looked up and reached outside Tor.
    #[test]
    fn an_onion_host_is_one_in_any_case() {
        const ONION: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567";
        assert!(is_onion(&format!("tcp://{ONION}.onion:50001")));
        assert!(is_onion(&format!(
            "tcp://{}.ONION:50001",
            ONION.to_ascii_uppercase()
        )));
        assert!(is_onion(&format!("http://{ONION}.Onion/api")));
        assert!(!is_onion("ssl://electrum.example.org:50002"));
        assert!(!is_onion("ssl://onion.example.org:50002"));
        // Nothing a camera decodes may panic the check.
        assert!(!is_onion_host("a\u{e9}\u{e9}\u{e9}\u{e9}"));
        assert!(!is_onion_host("\u{e9}\u{e9}"));
        assert!(is_onion_host("\u{e9}.onion"));
        assert!(needs_tor(&[Endpoint::Electrum(electrum::Target::new(
            format!("tcp://{}.ONION:50001", ONION.to_ascii_uppercase()),
            None
        ))]));
    }

    /// A fragment glued to the name is not part of the host, and the
    /// backend parser already reads it that way: an onion followed by
    /// `#` must not be taken for a clearnet host and reached outside Tor.
    #[test]
    fn a_fragment_does_not_hide_an_onion_host() {
        assert!(is_onion("http://abc.onion#frag"));
        assert!(is_onion("http://abc.onion?q"));
        assert_eq!(
            host_of("http://abc.onion#frag").as_deref(),
            Some("abc.onion")
        );
        assert!(needs_tor(&[Endpoint::Esplora(
            "http://abc.onion#frag".to_owned()
        )]));
    }

    /// The host is read with the parser the HTTP client reads with, so
    /// a disguised onion goes through Tor and a disguised clearnet host
    /// does not: the two never mean different machines.
    #[test]
    fn a_host_is_read_the_way_the_client_connects_to_it() {
        // Under a standard scheme a backslash ends the host: the client
        // would reach evil.com, in the clear, with `/.onion` as a path.
        assert_eq!(
            host_of("https://evil.com\\.onion").as_deref(),
            Some("evil.com")
        );
        assert!(!is_onion("https://evil.com\\.onion"));
        // A percent-encoded dot is a dot to the client: an onion, and
        // one that must never reach a resolver.
        assert_eq!(
            host_of("https://evil%2Eonion").as_deref(),
            Some("evil.onion")
        );
        assert!(is_onion("https://evil%2Eonion"));
        assert!(is_onion("https://EVIL%2eONION/api"));
        // A fully qualified name is the same name.
        assert_eq!(host_of("https://x.onion.").as_deref(), Some("x.onion"));
        assert!(is_onion("https://x.onion."));
        assert!(is_onion_host("X.ONION."));
        // The userinfo is not the host, whatever it holds.
        assert_eq!(
            host_and_port("https://user:Pass@Host.Example:3002/api"),
            Some(("host.example".to_owned(), Some(3002)))
        );
        assert_eq!(
            host_of("https://x.onion@evil.com/").as_deref(),
            Some("evil.com")
        );
        assert!(!is_onion("https://x.onion@evil.com/"));

        // The Electrum schemes, and a bare address, read the same way.
        assert_eq!(
            host_and_port("ssl://xxx.onion:50002"),
            Some(("xxx.onion".to_owned(), Some(50002)))
        );
        assert!(is_onion("ssl://xxx.onion:50002"));
        assert_eq!(
            host_and_port("tcp://XXX%2Eonion:50001"),
            Some(("xxx.onion".to_owned(), Some(50001)))
        );
        assert!(is_onion("tcp://XXX%2Eonion:50001"));
        assert!(is_onion("tcp://xxx.onion.:50001"));
        assert_eq!(
            host_and_port("node.example:50001"),
            Some(("node.example".to_owned(), Some(50001)))
        );
        assert_eq!(
            host_and_port("ssl://user:pass@node.example"),
            Some(("node.example".to_owned(), None))
        );
        // Under a scheme the standard does not know a backslash is not
        // a character a host may hold: there is no host to name, and
        // nothing to route through Tor.
        assert_eq!(host_of("ssl://evil.com\\.onion:50002"), None);
        assert!(!is_onion("ssl://evil.com\\.onion:50002"));

        // An IPv6 literal, bracketed on the way in, bare on the way out.
        assert_eq!(
            host_and_port("ssl://[2001:DB8::1]:50002"),
            Some(("2001:db8::1".to_owned(), Some(50002)))
        );
        assert_eq!(
            host_and_port("https://[::1]:3002/api"),
            Some(("::1".to_owned(), Some(3002)))
        );

        // Nothing to connect to.
        assert_eq!(host_of("https://"), None);
        assert_eq!(host_of("ssl://:50002"), None);
        assert_eq!(host_of("https://host name/"), None);
        assert_eq!(host_of(""), None);
    }

    /// A key names the protocol, the host and the port, and nothing a
    /// URL may carry besides.
    #[test]
    fn keys_tell_the_servers_of_one_host_apart() {
        let electrum = |url: &str| Endpoint::Electrum(electrum::Target::new(url, None));
        let esplora = |url: &str| Endpoint::Esplora(url.to_owned());
        assert_eq!(
            electrum("ssl://blockstream.info:700").key(),
            "electrum blockstream.info 700"
        );
        assert_eq!(
            esplora("https://blockstream.info/api").key(),
            "esplora blockstream.info"
        );
        assert_eq!(
            esplora("http://user:pass@Node.Example.org:3002/api").key(),
            "esplora node.example.org 3002"
        );
        assert_ne!(
            esplora("http://node.example.org:3002/api").key(),
            electrum("tcp://node.example.org:50001").key()
        );
    }

    #[test]
    fn labels_are_hosts_only() {
        assert_eq!(
            BackendConfig::default().label(Network::Mainnet),
            "mempool.space"
        );
        assert_eq!(
            BackendConfig::CustomEsplora {
                url: "https://user:pass@node.example.org:3002/api".to_owned(),
                own_node: false,
            }
            .label(Network::Mainnet),
            "node.example.org"
        );
        assert_eq!(
            BackendConfig::CustomElectrum {
                url: "ssl://fulcrum.example.org:50002".to_owned(),
                own_node: false,
            }
            .label(Network::Signet),
            "fulcrum.example.org"
        );
        assert_eq!(
            BackendConfig::Public {
                server: Some("electrum:electrum.blockstream.info".to_owned()),
                tor: false,
            }
            .label(Network::Mainnet),
            "electrum.blockstream.info:50002"
        );
    }

    /// Vaults written before the operator choice existed carry a bare
    /// `{"type":"public_esplora"}`, and must keep reading and writing
    /// that exact shape while nothing is chosen.
    #[test]
    fn the_automatic_public_backend_keeps_its_stored_shape() {
        let stored: BackendConfig = serde_json::from_str(r#"{"type":"public_esplora"}"#).unwrap();
        assert_eq!(stored, BackendConfig::default());
        assert_eq!(
            serde_json::to_string(&stored).unwrap(),
            r#"{"type":"public_esplora"}"#
        );
        let chosen = BackendConfig::Public {
            server: Some("blockstream.info".to_owned()),
            tor: false,
        };
        assert_eq!(
            serde_json::to_string(&chosen).unwrap(),
            r#"{"type":"public_esplora","server":"blockstream.info"}"#
        );
        assert_eq!(
            serde_json::from_str::<BackendConfig>(
                r#"{"type":"public_esplora","server":"blockstream.info"}"#
            )
            .unwrap(),
            chosen
        );
    }

    /// The automatic backend through Tor shows in the stored form once
    /// turned on, and reads back the same.
    #[test]
    fn the_tor_switch_is_stored_only_when_on() {
        let over_tor = BackendConfig::Public {
            server: None,
            tor: true,
        };
        let stored = r#"{"type":"public_esplora","tor":true}"#;
        assert_eq!(serde_json::to_string(&over_tor).unwrap(), stored);
        assert_eq!(
            serde_json::from_str::<BackendConfig>(stored).unwrap(),
            over_tor
        );
        assert_eq!(over_tor.clone().canonical().unwrap(), over_tor);
    }

    /// Tor goes with the automatic rotation only: a chosen server
    /// through Tor is refused, from the settings as from a backup, and
    /// never reached.
    #[test]
    fn a_chosen_server_through_tor_is_refused() {
        let stored = r#"{"type":"public_esplora","server":"blockstream.info","tor":true}"#;
        let config: BackendConfig = serde_json::from_str(stored).unwrap();
        assert!(matches!(
            config.clone().canonical(),
            Err(CoreError::InvalidInput {
                kind: "backend",
                ..
            })
        ));
        assert!(endpoints(&config, Network::Mainnet, &TrustedCerts::new()).is_err());
    }

    /// A custom backend stored before the switch existed reads as a
    /// server that is not the user's node, and writes back byte for
    /// byte; the switch shows in the stored form only once turned on,
    /// and the canonical form keeps it.
    #[test]
    fn the_own_node_switch_is_stored_only_when_on() {
        for stored in [
            r#"{"type":"custom_electrum","url":"ssl://node.example.org:50002"}"#,
            r#"{"type":"custom_esplora","url":"https://node.example.org/api"}"#,
        ] {
            let config: BackendConfig = serde_json::from_str(stored).unwrap();
            assert!(!config.is_own_node());
            assert_eq!(serde_json::to_string(&config).unwrap(), stored);
        }
        let own = BackendConfig::CustomElectrum {
            url: "Node.Example.ORG.:50002".to_owned(),
            own_node: true,
        };
        assert!(own.is_own_node());
        let canonical = own.canonical().unwrap();
        assert_eq!(
            serde_json::to_string(&canonical).unwrap(),
            r#"{"type":"custom_electrum","url":"ssl://node.example.org:50002","own_node":true}"#
        );
        let esplora: BackendConfig = serde_json::from_str(
            r#"{"type":"custom_esplora","url":"https://node.example.org/api","own_node":true}"#,
        )
        .unwrap();
        assert!(esplora.is_own_node());
        // The public backend has no such switch, whatever a stored form
        // says.
        let public: BackendConfig =
            serde_json::from_str(r#"{"type":"public_esplora","own_node":true}"#).unwrap();
        assert_eq!(public, BackendConfig::default());
        assert!(!public.is_own_node());
    }

    #[test]
    fn a_chosen_operator_is_the_only_endpoint() {
        let none = TrustedCerts::new();
        let esplora = BackendConfig::Public {
            server: Some("mempool.emzy.de".to_owned()),
            tor: false,
        };
        assert_eq!(
            endpoints(&esplora, Network::Testnet4, &none).unwrap(),
            vec![Endpoint::Esplora(
                "https://mempool.emzy.de/testnet4/api".to_owned()
            )]
        );
        let electrum = BackendConfig::Public {
            server: Some("electrum:blackie.c3-soft.com".to_owned()),
            tor: false,
        };
        assert_eq!(
            endpoints(&electrum, Network::Testnet4, &none).unwrap(),
            vec![Endpoint::Electrum(electrum::Target::new(
                "ssl://blackie.c3-soft.com:57010",
                None
            ))]
        );
    }

    /// The fingerprint the user accepted travels with the endpoint,
    /// whether the server comes from the catalogue or from their own
    /// configuration, and however they spelled the address.
    #[test]
    fn an_accepted_certificate_reaches_the_endpoint() {
        let mut certs = TrustedCerts::new();
        certs.insert(
            "blackie.c3-soft.com:57010".to_owned(),
            "AA:BB".repeat(16).trim_end_matches(':').to_owned(),
        );
        let pinned = certs.values().next().cloned();
        let catalogue = BackendConfig::Public {
            server: Some("electrum:blackie.c3-soft.com".to_owned()),
            tor: false,
        };
        assert_eq!(
            endpoints(&catalogue, Network::Testnet4, &certs).unwrap(),
            vec![Endpoint::Electrum(electrum::Target::new(
                "ssl://blackie.c3-soft.com:57010",
                pinned.clone()
            ))]
        );
        let own = BackendConfig::CustomElectrum {
            url: "blackie.c3-soft.com:57010".to_owned(),
            own_node: false,
        };
        // Read in the form the settings store, the fingerprint with it.
        assert_eq!(
            endpoints(&own, Network::Testnet4, &certs).unwrap(),
            vec![Endpoint::Electrum(electrum::Target::new(
                "ssl://blackie.c3-soft.com:57010",
                pinned
            ))]
        );
        // A server with nothing accepted for it carries no fingerprint.
        let other = BackendConfig::CustomElectrum {
            url: "ssl://elsewhere.example:50002".to_owned(),
            own_node: false,
        };
        assert_eq!(
            endpoints(&other, Network::Testnet4, &certs).unwrap(),
            vec![Endpoint::Electrum(electrum::Target::new(
                "ssl://elsewhere.example:50002",
                None
            ))]
        );
    }

    /// A vault written before custom addresses were stored in canonical
    /// form still holds them as typed. They are read in that form on
    /// the way to a connection, and one that has none is refused before
    /// anything connects: to the URL parser `tcp://x.onion:50001:extra`
    /// names no host, so no onion, and the resolver would see the name.
    #[test]
    fn a_stored_address_is_read_in_canonical_form() {
        let none = TrustedCerts::new();
        let electrum = BackendConfig::CustomElectrum {
            url: "Node.Example.ORG.:50002".to_owned(),
            own_node: false,
        };
        assert_eq!(
            endpoints(&electrum, Network::Signet, &none).unwrap(),
            vec![Endpoint::Electrum(electrum::Target::new(
                "ssl://node.example.org:50002",
                None
            ))]
        );
        let esplora = BackendConfig::CustomEsplora {
            url: "HTTPS://Esplora.Example.ORG./api/".to_owned(),
            own_node: false,
        };
        assert_eq!(
            endpoints(&esplora, Network::Signet, &none).unwrap(),
            vec![Endpoint::Esplora(
                "https://esplora.example.org/api".to_owned()
            )]
        );
        for unreadable in [
            BackendConfig::CustomElectrum {
                url: "tcp://x.onion:50001:extra".to_owned(),
                own_node: false,
            },
            BackendConfig::CustomEsplora {
                url: "x.onion/api".to_owned(),
                own_node: false,
            },
        ] {
            assert!(
                matches!(
                    endpoints(&unreadable, Network::Signet, &none),
                    Err(CoreError::InvalidInput { kind: "server", .. })
                ),
                "{unreadable:?}"
            );
        }
    }

    #[test]
    fn automatic_and_unknown_operators_rotate_over_every_instance() {
        let none = TrustedCerts::new();
        let automatic = endpoints(&BackendConfig::default(), Network::Mainnet, &none).unwrap();
        assert_eq!(automatic.len(), 3);
        // An identifier no build knew, and one a later build dropped:
        // `frigate.2140.dev`, a Silent Payments server that hands every
        // other request to an Electrum server behind it.
        for gone in ["gone.example.org", "electrum:frigate.2140.dev"] {
            let retired = BackendConfig::Public {
                server: Some(gone.to_owned()),
                tor: false,
            };
            assert_eq!(
                endpoints(&retired, Network::Mainnet, &none).unwrap(),
                automatic,
                "{gone}"
            );
        }
        // A network without a public instance still says so.
        assert!(endpoints(&BackendConfig::default(), Network::Regtest, &none).is_err());
    }

    /// A server may say anything about a transaction still out of a
    /// block. One that sums past every bitcoin is refused before the
    /// wallet engine, which would panic adding it up at every look.
    #[test]
    fn a_response_worth_more_than_every_bitcoin_is_refused() {
        use bdk_wallet::bitcoin::Amount;
        use std::sync::Arc;
        let tx = |values: &[u64]| {
            let outputs: Vec<(&str, u64)> = values.iter().map(|&value| ("", value)).collect();
            Arc::new(crate::testkit::transaction(&[], &outputs))
        };
        let full = |txs: Vec<Arc<Transaction>>, txouts: Vec<u64>| {
            let mut update = bdk_wallet::Update::default();
            update.tx_update.txs = txs;
            update.tx_update.txouts = txouts
                .into_iter()
                .enumerate()
                .map(|(vout, value)| {
                    (
                        OutPoint::new(Txid::from_byte_array([7; 32]), vout as u32),
                        TxOut {
                            value: Amount::from_sat(value),
                            script_pubkey: ScriptBuf::new(),
                        },
                    )
                })
                .collect();
            update
        };
        let max = Amount::MAX_MONEY.to_sat();
        use bdk_wallet::bitcoin::hashes::Hash;

        assert!(check_amounts(&full(vec![tx(&[max])], vec![max]), 0).is_ok());
        for update in [
            full(vec![tx(&[1 << 63, 1 << 63])], Vec::new()),
            full(vec![tx(&[max, 1])], Vec::new()),
            full(Vec::new(), vec![max + 1]),
        ] {
            assert!(check_amounts(&update, 0).is_err());
        }
    }

    /// Each transaction within the bound, and thousands of them paying
    /// every bitcoin there is, all unconfirmed: the wallet engine would
    /// add them up into a balance and panic. Refused, whether the excess
    /// comes from the answer alone or from the answer and what the wallet
    /// holds already; so is a transaction spending one coin twice, whose
    /// spent amount the engine adds up as many times.
    #[test]
    fn a_response_whose_sums_overflow_is_refused() {
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::{Amount, Sequence, TxIn, Witness, absolute, transaction};
        use std::sync::Arc;
        let max = Amount::MAX_MONEY;
        let paying = |n: u32, inputs: Vec<OutPoint>| {
            Arc::new(Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::from_consensus(n),
                input: inputs
                    .into_iter()
                    .map(|previous_output| TxIn {
                        previous_output,
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                        witness: Witness::new(),
                    })
                    .collect(),
                output: vec![TxOut {
                    value: max,
                    script_pubkey: ScriptBuf::new(),
                }],
            })
        };
        let flood = |count: u32| {
            let mut update = bdk_wallet::Update::default();
            update.tx_update.txs = (0..count).map(|n| paying(n, Vec::new())).collect();
            update
        };
        assert!(check_amounts(&flood(9_000), 0).is_err());
        assert!(check_amounts(&flood(10), 0).is_ok());
        // Within the bound alone, past it with what the wallet holds.
        assert!(check_amounts(&flood(10), HELD_MAX_SATS - max.to_sat()).is_err());
        assert!(check_amounts(&flood(1), HELD_MAX_SATS - max.to_sat()).is_ok());
        // The coins of others an answer brings count too.
        let mut coins = bdk_wallet::Update::default();
        coins.tx_update.txouts = (0..9_000u32)
            .map(|vout| {
                (
                    OutPoint::new(Txid::from_byte_array([7; 32]), vout),
                    TxOut {
                        value: max,
                        script_pubkey: ScriptBuf::new(),
                    },
                )
            })
            .collect();
        assert!(check_amounts(&coins, 0).is_err());

        let coin = OutPoint::new(Txid::from_byte_array([8; 32]), 0);
        let mut twice = bdk_wallet::Update::default();
        twice.tx_update.txs = vec![paying(0, vec![coin, coin])];
        assert_eq!(
            check_amounts(&twice, 0).unwrap_err(),
            "the server sent a transaction that spends one coin twice"
        );
        twice.tx_update.txs = vec![paying(0, vec![coin, OutPoint { vout: 1, ..coin }])];
        assert!(check_amounts(&twice, 0).is_ok());
    }

    /// A server down, or asking for less, is an outage; a refusal of what
    /// was asked is not, whatever words the server put in it, unless it
    /// turned the request down for want of memory. Nor is a server that
    /// lies, nor what the core says of an answer it would not take.
    #[test]
    fn an_outage_is_told_from_a_refused_request() {
        use electrum::rpc::CallError;
        let changed = tls::ConnectError::Certificate(tls::Verdict::Changed {
            stored: "AA".to_owned(),
            presented: "BB".to_owned(),
        });
        assert!(Fault::from(changed.clone()).is_outage(), "{changed}");
        let busy = Fault::from(CallError::Refused {
            words: "response budget exhausted, retry later".to_owned(),
            busy: true,
        });
        assert!(busy.is_outage(), "{busy}");
        // The words of a refusal choose nothing, those of an outage or of
        // a false proof included.
        for words in [
            "history too large",
            "request timed out",
            "could not connect",
            "HTTP 503: server error",
            "response budget exhausted, retry later",
            proof::FALSE_PROOF,
            proof::COIN_NOT_PAID,
            proof::UNPROVEN_REORGANISATION,
        ] {
            let refused = Fault::from(CallError::refused(words));
            assert_eq!(refused.kind(), FaultKind::Other, "{refused}");
        }
        for said in [
            "no answer within 600 s",
            "the connection ended unexpectedly",
            "request failed",
            "unexpected response",
            ANOTHER_NETWORK,
            IMPOSSIBLE_TIP,
            "the history of this address changed since the last sync; sync the wallet and try again",
        ] {
            assert_eq!(
                Fault::from(said.to_owned()).kind(),
                FaultKind::Other,
                "{said}"
            );
        }
        assert!(Fault::false_proof().is_false_proof());
        assert!(Fault::coin_not_paid().is_false_proof());
        assert!(Fault::unproven_reorganisation().is_false_proof());
        assert_eq!(Fault::false_proof(), proof::FALSE_PROOF);
        assert_eq!(Fault::coin_not_paid(), proof::COIN_NOT_PAID);
        assert_eq!(
            Fault::unproven_reorganisation(),
            proof::UNPROVEN_REORGANISATION
        );
    }

    /// The highest tip a chain can have is far past the real one, with
    /// room for a clock that is wrong, and far short of four billion.
    #[test]
    fn a_tip_is_bounded_by_the_clock() {
        let now = 1_790_812_800 + 365 * 24 * 3600;
        for network in [Network::Mainnet, Network::Signet, Network::Testnet4] {
            let limit = height_limit(network, now);
            assert!(limit > 1_000_000, "{network}: {limit}");
            assert!(limit < 20_000_000, "{network}: {limit}");
            // A clock set back to 1970 is not believed over the code.
            assert!(height_limit(network, 0) > 1_000_000, "{network}");
        }
        assert_eq!(height_limit(Network::Regtest, now), u32::MAX);
    }

    /// From a mainnet tip a sync proved, the highest tip is a year of
    /// blocks at one a minute past it, more the longer since, and never
    /// past what the clock alone allows. Elsewhere, the clock alone.
    #[test]
    fn a_proven_tip_bounds_the_tips_after_it() {
        const YEAR: u64 = 365 * 24 * 3600;
        let now = 1_790_812_800 + YEAR;
        let tip = 950_000;
        let bound = height_limit_from(Network::Mainnet, tip, now, now);
        assert_eq!(bound, tip + 525_600);
        assert!(bound < 9_000_000);
        // Off for two years: more room, two years of blocks a minute.
        let later = height_limit_from(Network::Mainnet, tip, now, now + 2 * YEAR);
        assert_eq!(later, tip + 2 * 525_600);
        // Proven by a clock far ahead, now set right: still a year.
        assert_eq!(
            height_limit_from(Network::Mainnet, tip, now + 5 * YEAR, now),
            tip + 525_600
        );
        // A stamp written before heights were proven is no tighter than
        // the clock.
        assert_eq!(
            height_limit_from(Network::Mainnet, u32::MAX, now, now),
            height_limit(Network::Mainnet, now)
        );
        for network in [Network::Signet, Network::Testnet4, Network::Regtest] {
            assert_eq!(
                height_limit_from(network, tip, now, now),
                height_limit(network, now),
                "{network}"
            );
        }
    }

    /// A mainnet header is held to the work its target asks for; a signet
    /// one, made valid by a signature, is not.
    #[test]
    fn a_header_no_one_mined_has_no_work() {
        use bdk_wallet::bitcoin::constants::genesis_block;
        let genesis = genesis_block(bdk_wallet::bitcoin::Network::Bitcoin).header;
        assert!(has_proof_of_work(Network::Mainnet, 0, &genesis));
        let unmined = bdk_wallet::bitcoin::block::Header {
            nonce: genesis.nonce.wrapping_add(1),
            ..genesis
        };
        assert!(!has_proof_of_work(Network::Mainnet, 0, &unmined));
        // The easiest target there is, on a network that asks for more.
        let easy = bdk_wallet::bitcoin::block::Header {
            bits: bdk_wallet::bitcoin::CompactTarget::from_consensus(0x207f_ffff),
            ..genesis
        };
        assert!(!has_proof_of_work(Network::Testnet4, 0, &easy));
        assert!(has_proof_of_work(Network::Signet, 0, &unmined));
    }

    /// The descriptor of the wallets these tests sync.
    const WALLET: &str = "wpkh([9a6a2580/84'/1'/0']tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/<0;1>/*)";

    /// The script of the first address of `wallet`, in hex.
    async fn first_script(manager: &crate::WalletManager, wallet: &str) -> String {
        let address = &manager.receive_addresses(wallet, 0).await.unwrap()[0].address;
        address
            .parse::<bdk_wallet::bitcoin::Address<_>>()
            .unwrap()
            .assume_checked()
            .script_pubkey()
            .to_hex_string()
    }

    /// A descriptor wallet on signet whose backend is `backend`, synced
    /// once.
    async fn synced_wallet(
        dir: &std::path::Path,
        backend: BackendConfig,
    ) -> (crate::WalletManager, String) {
        let manager =
            crate::WalletManager::open(dir, crate::store::VaultKey::Raw([7; 32])).unwrap();
        manager.set_backend(Network::Signet, backend).await.unwrap();
        let parsed = crate::input::parse_input(WALLET).unwrap();
        let wallet = manager
            .add_wallet("Watched", &parsed, Network::Signet)
            .await
            .unwrap();
        manager.sync_wallet(&wallet.id).await.unwrap();
        (manager, wallet.id)
    }

    /// An Electrum tip is held to the work of its height, with no request
    /// more: the genesis header is a tip at height 0, and no tip at all
    /// a few hundred thousand blocks on.
    #[test]
    fn an_electrum_tip_carries_the_work_of_its_height() {
        let genesis =
            bdk_wallet::bitcoin::constants::genesis_block(Network::Mainnet.to_bitcoin()).header;
        assert_eq!(checked_tip(Network::Mainnet, 0, &genesis), Ok(0));
        assert_eq!(
            checked_tip(Network::Mainnet, 900_000, &genesis).unwrap_err(),
            UNWORKED_TIP
        );
        assert_eq!(
            checked_tip(Network::Mainnet, 4_000_000_000, &genesis).unwrap_err(),
            IMPOSSIBLE_TIP
        );
        assert_eq!(checked_tip(Network::Signet, 900_000, &genesis), Ok(900_000));
    }

    /// A tip of four billion, from either kind of server, is refused,
    /// and the wallet syncs as before once the server stops lying.
    #[tokio::test]
    async fn a_tip_no_chain_has_reached_is_refused() {
        let electrum = crate::testkit::FakeElectrum::start().await;
        let dir = tempfile::tempdir().unwrap();
        let (manager, wallet) = synced_wallet(dir.path(), electrum.backend()).await;
        electrum.state.lock().unwrap().height = 4_000_000_000;
        let refused = manager.sync_wallet(&wallet).await.unwrap_err().to_string();
        assert!(refused.contains(IMPOSSIBLE_TIP), "{refused}");
        electrum.state.lock().unwrap().height = 100;
        assert_eq!(manager.sync_wallet(&wallet).await.unwrap().tip_height, 100);

        let esplora = crate::testkit::FakeMempool::start(false, 0).await;
        let dir = tempfile::tempdir().unwrap();
        let (manager, wallet) = synced_wallet(dir.path(), esplora.backend()).await;
        esplora.state.lock().unwrap().tip = 4_000_000_000;
        let refused = manager.sync_wallet(&wallet).await.unwrap_err().to_string();
        assert!(refused.contains(IMPOSSIBLE_TIP), "{refused}");
        esplora.state.lock().unwrap().tip = 500;
        assert_eq!(manager.sync_wallet(&wallet).await.unwrap().tip_height, 500);
    }

    /// A failed sync stays with the wallet until the next good one,
    /// which clears it, and says so.
    #[tokio::test]
    async fn a_good_sync_clears_the_failure_before_it() {
        use crate::manager::WalletSyncState;
        let electrum = crate::testkit::FakeElectrum::start().await;
        let dir = tempfile::tempdir().unwrap();
        let (manager, wallet) = synced_wallet(dir.path(), electrum.backend()).await;
        electrum.state.lock().unwrap().height = 4_000_000_000;
        assert!(manager.sync_wallet(&wallet).await.is_err());
        assert!(matches!(
            manager.sync_states(None).await[0].state,
            WalletSyncState::Failed(_)
        ));

        let mut changes = manager.sync_changes();
        electrum.state.lock().unwrap().height = 100;
        manager.sync_wallet(&wallet).await.unwrap();
        assert_eq!(
            changes.recv().await.unwrap().state,
            WalletSyncState::Syncing
        );
        assert_eq!(changes.recv().await.unwrap().state, WalletSyncState::Idle);
        let listed = manager.list_wallets(None).await;
        assert_eq!(listed[0].last_failure, None);
        assert!(listed[0].last_sync.is_some());
    }

    /// A block a lying server once put in a wallet's chain, far above
    /// any real tip, is stored with it. No update can take it out, and
    /// every Esplora sync failed on it for good. The next sync, on an
    /// honest server of either kind, drops it, and the wallet's chain
    /// is back on the server's, in the vault too.
    #[tokio::test]
    async fn a_block_a_lying_server_left_is_dropped() {
        use bdk_wallet::bitcoin::hashes::Hash;
        let forged = bdk_wallet::chain::BlockId {
            height: 4_000_000_000,
            hash: bdk_wallet::bitcoin::BlockHash::from_byte_array([0xee; 32]),
        };
        let electrum = crate::testkit::FakeElectrum::start().await;
        let esplora = crate::testkit::FakeMempool::start(false, 0).await;
        for (backend, honest) in [(electrum.backend(), 100), (esplora.backend(), 500)] {
            let dir = tempfile::tempdir().unwrap();
            let (manager, wallet) = synced_wallet(dir.path(), backend.clone()).await;
            {
                let mut state = manager.state.lock().await;
                crate::manager::store_block(&mut state, &wallet, forged).unwrap();
                assert_eq!(
                    crate::manager::stored_tip(&mut state, &wallet).unwrap(),
                    forged.height
                );
            }
            let report = manager.sync_wallet(&wallet).await.unwrap();
            assert_eq!(report.tip_height, honest, "{backend:?}");
            drop(manager);
            let manager =
                crate::WalletManager::open(dir.path(), crate::store::VaultKey::Raw([7; 32]))
                    .unwrap();
            assert_eq!(
                crate::manager::stored_tip(&mut *manager.state.lock().await, &wallet).unwrap(),
                honest,
                "{backend:?}"
            );
            assert_eq!(
                manager.sync_wallet(&wallet).await.unwrap().tip_height,
                honest
            );
        }
    }

    /// A payment confirmed in block 80 of a signet server at 100, then
    /// a chain at 110 that has the payment nowhere. A server whose block
    /// 80 does not chain up to its latest blocks is refused, and the
    /// payment stays confirmed; one whose chain does takes it out, a
    /// reorganisation like any other.
    #[tokio::test]
    async fn a_confirmation_is_taken_back_on_proof_alone() {
        use crate::testkit::{FakeElectrum, nowhere, script, transaction};
        for forged in [true, false] {
            let server = FakeElectrum::start().await;
            let dir = tempfile::tempdir().unwrap();
            let manager =
                crate::WalletManager::open(dir.path(), crate::store::VaultKey::Raw([7; 32]))
                    .unwrap();
            manager
                .set_backend(Network::Signet, server.backend())
                .await
                .unwrap();
            let parsed = crate::input::parse_input(WALLET).unwrap();
            let wallet = manager
                .add_wallet("Watched", &parsed, Network::Signet)
                .await
                .unwrap()
                .id;
            let ours = first_script(&manager, &wallet).await;
            let parent = transaction(&[nowhere(1, 0)], &[(&script(9), 60_000)]);
            let payment = transaction(
                &[OutPoint::new(parent.compute_txid(), 0)],
                &[(&ours, 50_000)],
            );
            server.add_tx(&parent);
            server.add_tx(&payment);
            server.set_history(&ours, &[(payment.compute_txid(), 80)]);
            manager.sync_wallet(&wallet).await.unwrap();
            let confirmations = |snapshot: crate::wallet::snapshot::WalletSnapshot| {
                snapshot
                    .txs
                    .iter()
                    .map(|tx| tx.confirmations)
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                confirmations(manager.wallet_snapshot(&wallet).await.unwrap()),
                [21]
            );

            // The payment mined nowhere: every block from 80 up changes.
            {
                let mut state = server.state.lock().unwrap();
                state.histories.clear();
                state.height = 110;
                if forged {
                    let mut header = state.header_of(80);
                    header.nonce = 7;
                    state.served.insert(80, header);
                }
            }
            let synced = manager.sync_wallet(&wallet).await;
            let snapshot = manager.wallet_snapshot(&wallet).await.unwrap();
            if forged {
                let refused = synced.unwrap_err();
                assert_eq!(
                    refused.code(),
                    crate::error::ErrorCode::FalseProof,
                    "{refused}"
                );
                assert!(
                    refused.to_string().contains(proof::UNPROVEN_REORGANISATION),
                    "{refused}"
                );
                assert_eq!(confirmations(snapshot), [21]);
            } else {
                assert_eq!(synced.unwrap().tip_height, 110);
                assert_eq!(confirmations(snapshot), Vec::<u32>::new());
            }
        }
    }

    /// A descriptor wallet on signet over the Esplora instance `server`,
    /// synced once, and the script of its first address.
    async fn esplora_wallet(
        dir: &std::path::Path,
        server: &crate::testkit::FakeMempool,
    ) -> (crate::WalletManager, String, String) {
        let (manager, wallet) = synced_wallet(dir, server.backend()).await;
        let ours = first_script(&manager, &wallet).await;
        (manager, wallet, ours)
    }

    /// A payment labelled `label` of `sats` to `ours`, confirmed at
    /// `height`, as Esplora lists it.
    fn paying(ours: &str, label: u8, sats: u64, height: u32) -> serde_json::Value {
        let mut payment = crate::testkit::esplora_payment(label, label, sats, true);
        payment["vout"][0]["scriptpubkey"] = serde_json::json!(ours);
        payment["status"]["block_height"] = serde_json::json!(height);
        payment["txid"] = serde_json::json!(crate::testkit::listed_txid(&payment));
        payment
    }

    /// Where each transaction of the wallet stands: its confirmations and
    /// the time of its block.
    async fn standing(manager: &crate::WalletManager, wallet: &str) -> Vec<(u32, Option<u64>)> {
        use crate::wallet::snapshot::TxStatus;
        let mut txs: Vec<(u32, Option<u64>)> = manager
            .wallet_snapshot(wallet)
            .await
            .unwrap()
            .txs
            .iter()
            .map(|tx| match tx.status {
                TxStatus::Confirmed { timestamp, .. } => (tx.confirmations, timestamp),
                TxStatus::Pending => (tx.confirmations, None),
            })
            .collect();
        txs.sort_unstable();
        txs
    }

    /// A payment proven in block 80 of an Esplora instance at 500 that
    /// names another block at 80 when asked for the hash there: the
    /// wallet's chain takes the block the payment was proven in, and the
    /// payment is confirmed, then still after a sync on an honest
    /// instance. The hash the server named went into the chain instead,
    /// and the payment stayed pending for good.
    #[tokio::test]
    async fn an_esplora_confirmation_is_chained_in_its_proven_block() {
        let server = crate::testkit::FakeMempool::start(false, 0).await;
        let dir = tempfile::tempdir().unwrap();
        let (manager, wallet, ours) = esplora_wallet(dir.path(), &server).await;
        {
            let mut state = server.state.lock().unwrap();
            let key = crate::testkit::FakeMempool::rest_key(&ours);
            state
                .scripts
                .insert(key, vec![paying(&ours, 0x71, 50_000, 80)]);
            state.height_hashes.insert(80, "ab".repeat(32));
        }
        manager.sync_wallet(&wallet).await.unwrap();
        let mined = Some(1_700_000_000);
        assert_eq!(standing(&manager, &wallet).await, [(421, mined)]);
        server.state.lock().unwrap().height_hashes.clear();
        manager.sync_wallet(&wallet).await.unwrap();
        assert_eq!(standing(&manager, &wallet).await, [(421, mined)]);
    }

    /// A confirmation the wallet holds, listed again by an Esplora
    /// instance at another time for its block, as a new payment to the
    /// same address has its history read again: the wallet keeps the
    /// time of the block's header, then still after a sync on an honest
    /// instance. The earlier time the server gave stood for good, the
    /// engine keeping the earliest of two times for one block.
    #[tokio::test]
    async fn an_esplora_confirmation_held_keeps_its_time() {
        let server = crate::testkit::FakeMempool::start(false, 0).await;
        let dir = tempfile::tempdir().unwrap();
        let (manager, wallet, ours) = esplora_wallet(dir.path(), &server).await;
        let key = crate::testkit::FakeMempool::rest_key(&ours);
        let first = paying(&ours, 0x73, 50_000, 80);
        let txid = first["txid"].as_str().unwrap().to_owned();
        server
            .state
            .lock()
            .unwrap()
            .scripts
            .insert(key.clone(), vec![first.clone()]);
        manager.sync_wallet(&wallet).await.unwrap();
        let mined = Some(1_700_000_000);
        assert_eq!(standing(&manager, &wallet).await, [(421, mined)]);

        // A new payment, and the first one listed at the time 1.
        {
            let mut state = server.state.lock().unwrap();
            state
                .scripts
                .insert(key, vec![paying(&ours, 0x74, 20_000, 90), first]);
            state.listed_times.insert(txid, 1);
        }
        manager.sync_wallet(&wallet).await.unwrap();
        assert_eq!(
            standing(&manager, &wallet).await,
            [(411, mined), (421, mined)]
        );
        server.state.lock().unwrap().listed_times.clear();
        manager.sync_wallet(&wallet).await.unwrap();
        assert_eq!(
            standing(&manager, &wallet).await,
            [(411, mined), (421, mined)]
        );
    }

    /// On mainnet, a server far below the wallet's blocks is followed
    /// only on a tip six hours old at most by the device's clock, two
    /// hours ahead of it at most, and from the last period with a
    /// checkpoint on; within a day of blocks, or on another network, it always
    /// is. A fresh tip in an older period is no real block: a header
    /// mined there costs the work of its period, a few cents in 2013,
    /// and its time is the miner's to write. It used to be followed, and
    /// take every confirmation of the wallet out, as one whose time is
    /// set far ahead.
    #[test]
    fn a_server_far_behind_is_followed_on_a_fresh_tip_alone() {
        let mined = 1_790_000_000;
        let follows = |network, highest, tip, age: i64| {
            let now = u64::try_from(i64::from(mined) + age).unwrap();
            follows_far_below(network, highest, tip, mined, now)
        };
        let head = 976_000;
        assert!(follows(Network::Mainnet, 1_000_000, head, 0));
        assert!(follows(Network::Mainnet, 1_000_000, head, 6 * 3_600));
        assert!(!follows(Network::Mainnet, 1_000_000, head, 6 * 3_600 + 1));
        assert!(follows(Network::Mainnet, 1_000_000, head, -2 * 3_600));
        assert!(!follows(Network::Mainnet, 1_000_000, head, -2 * 3_600 - 1));
        assert!(!follows(Network::Mainnet, 963_600, 228_000, 0));
        assert!(!follows(Network::Mainnet, 1_000_000, 900_000, 0));
        assert!(follows(Network::Mainnet, 1_100_000, 1_000_000, 0));
        let month = 30 * 24 * 3_600;
        assert!(follows(Network::Mainnet, head + 144, head, month));
        assert!(!follows(Network::Mainnet, head + 145, head, month));
        assert!(follows(Network::Mainnet, 900_144, 900_000, month));
        assert!(follows(Network::Signet, 1_000_000, 228_000, -month));
    }

    /// A previous transaction is read only if it is the one asked for:
    /// its txid is what vouches for the value of the coin.
    #[test]
    fn a_previous_transaction_must_hash_to_its_txid() {
        use bdk_wallet::bitcoin::Amount;
        let tx = |value: u64| crate::testkit::transaction(&[], &[("", value)]);
        let real = tx(1_000);
        let forged = tx(900_000);
        let outpoint = OutPoint::new(real.compute_txid(), 0);
        assert_eq!(
            output_at(&real, outpoint).unwrap().unwrap().value,
            Amount::from_sat(1_000)
        );
        assert_eq!(
            output_at(&real, OutPoint::new(real.compute_txid(), 1)).unwrap(),
            None
        );
        assert!(output_at(&forged, outpoint).is_err());
    }

    /// With a live watch, its operator first, the rest in the backend's
    /// order behind it: for a preview its web API, which says in one
    /// request whether a coin is spent, then the watch's own server; for
    /// a broadcast the watch's server, then the web API. Without one, the
    /// backend's order as it is.
    #[test]
    fn what_is_sent_goes_to_the_operator_of_the_watch_first() {
        let esplora = |host: &str| Endpoint::Esplora(format!("https://{host}/api"));
        let live = Endpoint::Electrum(electrum::Target::new(
            "ssl://electrum.blockstream.info:50002",
            None,
        ));
        let rotation = vec![
            esplora("mempool.space"),
            esplora("blockstream.info"),
            esplora("mempool.emzy.de"),
        ];
        assert_eq!(
            send_order(rotation.clone(), Some(live.clone()), Purpose::Preview),
            [
                esplora("blockstream.info"),
                live.clone(),
                esplora("mempool.space"),
                esplora("mempool.emzy.de"),
            ]
        );
        assert_eq!(
            send_order(rotation.clone(), Some(live.clone()), Purpose::Broadcast),
            [
                live.clone(),
                esplora("blockstream.info"),
                esplora("mempool.space"),
                esplora("mempool.emzy.de"),
            ]
        );
        assert_eq!(
            send_order(rotation.clone(), None, Purpose::Broadcast),
            rotation
        );
        // A host that only ends like the operator's is another operator.
        let elsewhere = Endpoint::Electrum(electrum::Target::new(
            "ssl://notblockstream.info:50002",
            None,
        ));
        assert_eq!(
            send_order(rotation.clone(), Some(elsewhere.clone()), Purpose::Preview)[1..],
            rotation[..]
        );
        // An Electrum server of one's own is its own operator: alone.
        assert_eq!(
            send_order(vec![live.clone()], Some(live.clone()), Purpose::Preview),
            [live]
        );
    }

    /// Through Tor, the operator of the watch's onion server is the one
    /// the catalogue names, which no onion host tells: Blockstream's
    /// onion web API goes with its onion Electrum server, and nothing
    /// sent leaves the onions.
    #[test]
    fn what_is_sent_through_tor_goes_to_the_operator_of_the_watch_first() {
        let over_tor = BackendConfig::Public {
            server: None,
            tor: true,
        };
        let rotation = endpoints(&over_tor, Network::Mainnet, &TrustedCerts::new()).unwrap();
        let live = Endpoint::Electrum(electrum::Target::new(
            "tcp://btcmxqzlrigojf2sdp6ekwjibucdqifpw34yidjez3x7ecdtbkuzavid.onion:50001",
            None,
        ));
        let web = Endpoint::Esplora(
            "http://explorerzydxu5ecjrkwceayqybizmpjjznk5izmitf2modhcusuqlid.onion/api".to_owned(),
        );
        let preview = send_order(rotation.clone(), Some(live.clone()), Purpose::Preview);
        assert_eq!(preview[..2], [web.clone(), live.clone()]);
        let broadcast = send_order(rotation.clone(), Some(live.clone()), Purpose::Broadcast);
        assert_eq!(broadcast[..2], [live.clone(), web.clone()]);
        for sent in [preview, broadcast] {
            assert_eq!(sent.len(), rotation.len() + 1);
            assert!(sent.iter().all(Endpoint::is_onion), "{sent:?}");
        }
    }

    /// The automatic backend through Tor syncs from the onions of its
    /// operators and from nothing in the clear; where no operator
    /// publishes one, from nothing at all, never the rotation in the
    /// clear.
    #[test]
    fn the_automatic_backend_through_tor_reaches_onions_only() {
        let over_tor = BackendConfig::Public {
            server: None,
            tor: true,
        };
        for network in [Network::Mainnet, Network::Signet, Network::Testnet4] {
            let reached = endpoints(&over_tor, network, &TrustedCerts::new()).unwrap();
            assert!(!reached.is_empty(), "{network}");
            assert!(reached.iter().all(Endpoint::is_onion), "{reached:?}");
            assert!(needs_tor(&reached));
        }
        assert!(matches!(
            endpoints(&over_tor, Network::Regtest, &TrustedCerts::new()),
            Err(CoreError::BackendUnavailable(_))
        ));
    }

    /// The node's words for a transaction it already holds, in its
    /// mempool or in a block, whichever server passes them on; any other
    /// refusal is not that.
    #[test]
    fn a_node_that_already_holds_the_transaction_is_told_by_its_words() {
        for words in [
            "sendrawtransaction RPC error -26: txn-already-in-mempool",
            "txn-already-known",
            "Transaction already known",
            "sendrawtransaction RPC error -27: Transaction outputs already in utxo set",
            "Transaction already in block chain",
        ] {
            assert!(already_known(words), "{words}");
        }
        for words in [
            "sendrawtransaction RPC error -26: min relay fee not met",
            "bad-txns-inputs-missingorspent",
            "txn-mempool-conflict",
        ] {
            assert!(!already_known(words), "{words}");
        }
    }

    /// bitcoind's verdict on a transaction, in each form the server
    /// software that relays `sendrawtransaction` gives it, comes back as
    /// the node's own words; anything else is no verdict, and the next
    /// endpoint may be asked.
    #[test]
    fn only_bitcoinds_verdict_is_a_refusal() {
        for (message, words) in [
            // ElectrumX: the node's words, then the transaction echoed.
            (
                "the transaction was rejected by network rules.\n\nmin relay fee not met, 0 < 11\n[0200000001ab]",
                "min relay fee not met, 0 < 11",
            ),
            // Fulcrum: the same, without the transaction.
            (
                "the transaction was rejected by network rules.\n\nTransaction outputs already in utxo set\n",
                "Transaction outputs already in utxo set",
            ),
            // The electrs of Blockstream, Electrum and web API alike.
            (
                "sendrawtransaction RPC error -26: mandatory-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation)",
                "mandatory-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation)",
            ),
            (
                "sendrawtransaction RPC error -25: bad-txns-inputs-missingorspent",
                "bad-txns-inputs-missingorspent",
            ),
            // The electrs of mempool.space, and its body quoted again.
            (
                r#"sendrawtransaction RPC error: {"code":-27,"message":"Transaction outputs already in utxo set"}"#,
                "Transaction outputs already in utxo set",
            ),
            (
                r#"sendrawtransaction RPC error: {\"code\":-26,\"message\":\"bad-txns-inputs-missingorspent\"}"#,
                "bad-txns-inputs-missingorspent",
            ),
            // electrs (romanz): the node's words alone.
            (
                "min relay fee not met, 0 < 11",
                "min relay fee not met, 0 < 11",
            ),
            ("txn-mempool-conflict", "txn-mempool-conflict"),
            ("non-BIP68-final", "non-BIP68-final"),
            (
                "mempool-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation)",
                "mempool-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation)",
            ),
            (
                "TRUC-violation, version=3 tx is too big",
                "TRUC-violation, version=3 tx is too big",
            ),
            ("too-large-cluster", "too-large-cluster"),
            ("version", "version"),
            // mempool.space's own server: the code without the words.
            (
                r#"sendrawtransaction RPC error: {"code":-25}"#,
                "error -25, with no reason given",
            ),
            (
                r#"sendrawtransaction RPC error: {"code":-27}"#,
                "Transaction outputs already in utxo set",
            ),
        ] {
            assert_eq!(node_verdict(message).as_deref(), Some(words), "{message}");
        }
        for message in [
            "response budget exhausted, retry later",
            "excessive resource usage",
            "daemon error: DaemonError({'code': -28, 'message': 'Loading block index...'})",
            "Daemon is unavailable: connection refused",
            "sendrawtransaction RPC error -28: Loading block index...",
            "sendrawtransaction RPC error -22: TX decode failed",
            r#"sendrawtransaction RPC error: {"code":-28}"#,
            "version negotiation failed",
            "<html><title>Attention Required! | Cloudflare</title></html>",
            "unsupported protocol version: 1.2",
            "failed to broadcast transaction: connection refused",
            "",
        ] {
            assert_eq!(node_verdict(message), None, "{message}");
        }
        // The words are the node's, cut to a line a screen holds.
        let long = node_verdict(&format!("bad-txns-{}", "x".repeat(1 << 20))).unwrap();
        assert_eq!(long.chars().count(), 201);
    }

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    /// A service that moves a path on its own host is followed.
    #[test]
    fn a_redirection_within_the_same_origin_is_followed() {
        let first = [url("https://esplora.example/api/blocks/tip/height")];
        assert!(follows(&first, &url("https://esplora.example/v2/tip")));
        // The default port written out is the same origin.
        assert!(follows(&first, &url("https://esplora.example:443/v2/tip")));
        let custom = [url("https://esplora.example:8443/api")];
        assert!(follows(&custom, &url("https://esplora.example:8443/v2")));
    }

    /// Another host is another service, whose route was never checked.
    #[test]
    fn a_redirection_to_another_host_is_refused() {
        let first = [url("https://esplora.example/api")];
        assert!(!follows(&first, &url("https://elsewhere.example/api")));
        assert!(!follows(&first, &url("https://sub.esplora.example/api")));
    }

    /// Another port on the same host is another service too.
    #[test]
    fn a_redirection_to_another_port_is_refused() {
        let first = [url("https://esplora.example/api")];
        assert!(!follows(&first, &url("https://esplora.example:8443/api")));
        let custom = [url("https://esplora.example:8443/api")];
        assert!(!follows(&custom, &url("https://esplora.example/api")));
    }

    /// A step from HTTPS down to HTTP sends the request in the clear.
    #[test]
    fn a_redirection_from_https_to_http_is_refused() {
        let first = [url("https://esplora.example/api")];
        assert!(!follows(&first, &url("http://esplora.example/api")));
        assert!(!follows(&first, &url("http://esplora.example:443/api")));
    }

    /// Even within one origin, a redirection followed only over HTTPS:
    /// a client given a plain `http` URL does not follow one more.
    #[test]
    fn a_redirection_over_plain_http_is_refused() {
        let first = [url("http://esplora.example/api")];
        assert!(!follows(&first, &url("http://esplora.example/v2")));
    }

    /// Later in a chain, a redirection is still held to the origin of the
    /// URL the client was given, never to that of the step before it.
    #[test]
    fn the_origin_is_the_one_the_client_was_given() {
        let chain = [
            url("https://esplora.example/api"),
            url("https://esplora.example/v2"),
        ];
        assert!(follows(&chain, &url("https://esplora.example/v3")));
        assert!(!follows(&chain, &url("https://elsewhere.example/v3")));
        // Were the step before the one off the origin, its own origin
        // would still not be the client's.
        let strayed = [
            url("https://esplora.example/api"),
            url("https://elsewhere.example/v2"),
        ];
        assert!(!follows(&strayed, &url("https://elsewhere.example/v3")));
    }

    /// Five redirections are followed, the sixth ends the request.
    #[test]
    fn the_sixth_redirection_is_refused() {
        let hop = |n: usize| url(&format!("https://esplora.example/hop/{n}"));
        let asked: Vec<Url> = (0..=6).map(hop).collect();
        // `previous` holds what was asked so far: the redirection to
        // hop `n` comes after n URLs.
        for n in 1..=5 {
            assert!(follows(&asked[..n], &hop(n)), "redirection {n}");
        }
        assert!(!follows(&asked[..6], &hop(6)), "redirection 6");
    }
}
