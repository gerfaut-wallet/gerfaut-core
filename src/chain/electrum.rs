//! Electrum backend: what is asked of the user's own server, a wallet
//! ([`sync`]), an address ([`address`]), one transaction, a broadcast.
//!
//! Every operation opens a connection of its own ([`rpc::Connection`]),
//! but for the wallets one `sync_all` reads in turn ([`spare`]), and runs
//! on it as a future, under a deadline: whoever stops waiting,
//! the deadline passed or the future dropped, closes the socket there and
//! then, and nothing of it goes on in a thread. The one exception reads a
//! certificate for the settings screen ([`inspect`]).

use std::collections::HashMap;
use std::time::Duration;

use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
use bdk_wallet::bitcoin::{OutPoint, ScriptBuf, Transaction, Txid};
use serde::Deserialize;
use serde_json::json;

use self::reads::Entry;
use self::rpc::{CallError, Connection};
use self::spare::Spare;
use super::tls::{self, Verdict};
use super::{Failure, Fault, Plan, SpendProofs, within};
use crate::broadcast::{SpentBy, SpentIn};
use crate::network::Network;

pub(crate) mod address;
pub(crate) mod check;
pub(crate) mod reads;
pub(crate) mod rpc;
pub(crate) mod spare;
pub(crate) mod status;
pub(crate) mod sync;

/// Socket timeout, each read and each write. Without it a stalled
/// server holds a call until its deadline.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(20);
/// Onion endpoints get more room: Tor circuits are slow to build.
pub(crate) const TOR_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest an operation of a few calls may take, all of them
/// together: a broadcast, a lookup, a certificate check.
const CALL_DEADLINE: Duration = Duration::from_secs(90);
const TOR_CALL_DEADLINE: Duration = Duration::from_secs(4 * 60);
/// The longest line read from a server. A whole transaction, hex
/// encoded, fits with room to spare, and so does a history as long as
/// the public servers hand out. A server that sends more without a
/// line end is not speaking the protocol, and is cut off rather than
/// buffered.
pub(crate) const MAX_LINE: usize = 16 << 20;
/// Name Gerfaut announces in `server.version`.
pub(crate) const CLIENT_NAME: &str = "gerfaut";
/// Protocol version asked for, as an exact range: block headers are read
/// in the 1.4 shape, and pinning both sides to it keeps the wire and the
/// parser in agreement.
pub(crate) const PROTOCOL: &str = "1.4";

/// Default ports of the Electrum protocol.
const SSL_PORT: u16 = 50002;
const TCP_PORT: u16 = 50001;

/// One Electrum server, with the certificate fingerprint the user
/// accepted for it, if any.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Target {
    pub url: String,
    pub pin: Option<String>,
}

impl Target {
    pub(crate) fn new(url: impl Into<String>, pin: Option<String>) -> Self {
        Target {
            url: url.into(),
            pin,
        }
    }

    /// How a connection to this server is secured, `tls` as [`parse`]
    /// read the address: TLS checked by the verifier every Electrum
    /// connection goes through, the fingerprint accepted for this server
    /// included, or nothing over plain TCP.
    pub(crate) fn security(&self, tls: bool) -> crate::chain::net::Security<'_> {
        if tls {
            crate::chain::net::Security::Electrum {
                pin: self.pin.as_deref(),
            }
        } else {
            crate::chain::net::Security::Plain
        }
    }
}

/// What a settings screen needs to know about a server's certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Inspection {
    /// Plain TCP: there is no certificate, and anything on the path
    /// reads the traffic.
    NotTls,
    /// A Tor hidden service: the onion address is the server's identity.
    Tor,
    /// A TLS server, and what its certificate amounts to.
    Tls(Verdict),
}

/// Splits `ssl://host:port` into its parts. A bare `host:port` is TLS,
/// the way every Electrum client has always read it.
pub(crate) fn parse(url: &str) -> Result<(bool, String, u16), String> {
    let (scheme, rest) = match url.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => ("ssl".to_owned(), url),
    };
    let tls = match scheme.as_str() {
        "ssl" | "tls" => true,
        "tcp" => false,
        other => return Err(format!("{other}:// is not an Electrum address")),
    };
    let rest = rest.split(['/', '?']).next().unwrap_or_default();
    let default_port = if tls { SSL_PORT } else { TCP_PORT };
    let port_of = |port: &str| {
        port.parse::<u16>()
            .map_err(|_| format!("{port} is not a port number"))
    };
    // An IPv6 literal is bracketed precisely so its own colons are not
    // read as a port separator.
    let (host, port) = match rest.strip_prefix('[') {
        Some(bracketed) => {
            let (host, tail) = bracketed
                .split_once(']')
                .ok_or_else(|| "the address opens a bracket it never closes".to_owned())?;
            match tail.strip_prefix(':') {
                Some(port) => (host, port_of(port)?),
                None => (host, default_port),
            }
        }
        None => match rest.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, port_of(port)?),
            _ => (rest, default_port),
        },
    };
    if host.is_empty() {
        return Err("the address has no host".to_owned());
    }
    // Read the way the URL standard reads a host, as the Tor check
    // reads it. A name it cannot read, such as one with a port still in
    // it (`[x.onion:50001]`, or `x.onion:50001:50002`), is refused here:
    // passed on, it looked like no onion at all, and the system
    // resolver was asked for it in the clear.
    let host =
        crate::chain::canonical_host(host).map_err(|_| format!("{host} is not a server name"))?;
    Ok((tls, host, port))
}

/// The key a trusted fingerprint is stored under: the host and port
/// that identify the socket, scheme and path stripped. The host is
/// read the way the settings store it, in lower case and without the
/// trailing dot of a fully qualified name, so a certificate accepted
/// under one spelling of the address is found under every other. A
/// host the URL standard cannot read keys as written.
pub fn certificate_key(url: &str) -> String {
    match parse(url) {
        Ok((_, host, port)) => {
            let host = crate::chain::canonical_host(&host).unwrap_or(host);
            format!("{host}:{port}")
        }
        Err(_) => url.to_owned(),
    }
}

/// The most one connection reads, every answer together: far past the
/// full scan of any wallet a phone holds.
pub(crate) const MAX_READ: usize = 256 << 20;

/// What a server that sent more than a line may hold is told it did.
pub(crate) fn too_long(limit: usize) -> String {
    format!("the server sent an answer longer than {} MiB", limit >> 20)
}

/// Whether this server is a hidden service: by the URL parser, and by
/// the host [`parse`] reads out of the address, which is the name a
/// connection would hand the resolver. The two agree on every address
/// stored the way the settings store it. One typed as
/// `ssl://[x.onion]:50002`, which the URL parser gives up on and
/// [`parse`] reads as `x.onion`, is still an onion.
fn is_onion(target: &Target, host: &str) -> bool {
    crate::chain::is_onion(&target.url) || crate::chain::is_onion_host(host)
}

/// The deadline of an operation of a few calls against this server.
fn call_deadline(target: &Target) -> Duration {
    if crate::chain::is_onion(&target.url) {
        TOR_CALL_DEADLINE
    } else {
        CALL_DEADLINE
    }
}

/// What the settings screen shows about this server's certificate.
pub(crate) fn inspect_blocking(target: &Target) -> Result<Inspection, String> {
    let (tls_wanted, host, port) = parse(&target.url)?;
    if is_onion(target, &host) {
        return Ok(Inspection::Tor);
    }
    if !tls_wanted {
        return Ok(Inspection::NotTls);
    }
    tls::inspect(&host, port, target.pin.as_deref(), TIMEOUT)
        .map(Inspection::Tls)
        .map_err(|e| e.to_string())
}

/// The same, on a thread of its own and within a deadline. The check
/// opens a connection and closes it: nothing to abort on the way.
pub(crate) async fn inspect(target: &Target) -> Result<Inspection, String> {
    let deadline = call_deadline(target);
    let target = target.clone();
    let (done, outcome) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("gerfaut-electrum".to_owned())
        .spawn(move || {
            let _ = done.send(inspect_blocking(&target));
        })
        .map_err(|e| format!("could not start the connection: {e}"))?;
    match tokio::time::timeout(deadline, outcome).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err("the connection ended unexpectedly".to_owned()),
        Err(_) => Err(format!("no answer within {} s", deadline.as_secs())),
    }
}

/// Runs a sync plan on one connection, within `deadline`. What is
/// asked for, and what is not, is written in the `sync` module.
pub(crate) async fn sync(
    target: &Target,
    plan: Plan,
    proxy: Option<&str>,
    deadline: Duration,
    spare: &Spare,
) -> Result<super::Synced, Fault> {
    within(deadline, async {
        let mut loan = spare.borrow(plan.network, target, proxy).await?;
        let synced = sync::run(&mut loan.connection, loan.announced, plan).await?;
        spare.give_back(loan);
        Ok(synced)
    })
    .await
}

// --- a server out of memory for its answers --------------------------------

/// The shortest wait before a request a server turned down for want of
/// memory is asked again: the five seconds an Esplora server that limits
/// the rate of requests is given at least.
const BUSY_WAIT: Duration = Duration::from_secs(5);

/// Whether an error is the electrs of Blockstream turning a request down
/// because the answers it holds for all its clients at that moment take
/// the memory it allows them, 64 MiB by default: code 2, "response budget
/// exhausted, retry later". Only an answer over 16 KiB is counted, a big
/// transaction or a long history, and a moment later the same request
/// may go through. Code 2 also carries the refusals of the node behind
/// the server, a broadcast it turned down among them, which asking again
/// would not change: the words tell the two apart.
pub(crate) fn out_of_budget(error: &serde_json::Value) -> bool {
    error.get("code").and_then(serde_json::Value::as_i64) == Some(2)
        && error
            .get("message")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|message| message.to_ascii_lowercase().contains("budget exhausted"))
}

/// The waits one connection takes at most for a server out of memory,
/// fifteen seconds or so. A wallet of a hundred batches under a server
/// that stays out of memory would otherwise wait for each, past the
/// deadline of its sync, which relegates nothing, and the next sync
/// would start over. Past them, a refusal for want of memory is the
/// answer at once: the sync moves to the next server, and this one is
/// relegated for it ([`crate::chain::FaultKind::Outage`]).
pub(crate) const PAUSES: u32 = 3;

/// The wait before such a request is asked again: [`BUSY_WAIT`], and up
/// to a fifth more so that the clients turned down together do not come
/// back together.
pub(crate) fn busy_pause() -> Duration {
    BUSY_WAIT.mul_f64(1.0 + 0.2 * rand::random::<f64>())
}

/// The message of a JSON-RPC error, as a screen may show it: see
/// [`crate::chain::server_words`].
pub(crate) fn words(error: &serde_json::Value) -> String {
    crate::chain::server_words(&rpc::message(error))
}

// --- broadcast ------------------------------------------------------------

/// Hands a transaction to the server, and returns the txid it answers
/// with. A server short of memory is asked again once. Once the request
/// may have been written, a failure says so ([`Failure::Unanswered`]),
/// the time limit of the whole included.
pub(crate) async fn broadcast(
    target: &Target,
    tx: &Transaction,
    proxy: Option<&str>,
) -> Result<Txid, Failure> {
    let hex = serialize_hex(tx);
    let mut handed = false;
    let sent = within(call_deadline(target), async {
        let mut connection = Connection::open(target, proxy).await?;
        handed = true;
        Ok(connection
            .call("blockchain.transaction.broadcast", json!([hex]))
            .await)
    })
    .await;
    match sent {
        Ok(answer) => answer.map_err(sent_failure),
        Err(fault) if handed => Err(Failure::Unanswered(fault)),
        Err(fault) => Err(Failure::Transport(fault)),
    }
}

/// A broadcast that failed, as [`Failure`] reads it: a refusal only when
/// the server's error is the node's verdict in one of the forms server
/// software gives it ([`crate::chain::node_verdict`]); anything else, a
/// server short of memory, "excessive resource usage", a daemon it cannot
/// reach, an answer that is not the protocol, leaves the transaction
/// without a verdict, and maybe on its way.
fn sent_failure(error: CallError) -> Failure {
    let verdict = match &error {
        CallError::Refused { words, busy: false } => crate::chain::node_verdict(words),
        _ => None,
    };
    verdict.map_or_else(|| Failure::Unanswered(error.into()), Failure::Refused)
}

/// Whether an error says the server has no such transaction, in the
/// words of the servers there are: Fulcrum, ElectrumX and electrs pass
/// on the node's "No such mempool or blockchain transaction", the electrs
/// of Blockstream and mempool.space say "missing transaction" or "not
/// found". Any other refusal is not that.
fn no_such_transaction(error: &CallError) -> bool {
    let CallError::Refused { words, .. } = error else {
        return false;
    };
    let words = words.to_ascii_lowercase();
    [
        "no such mempool or blockchain transaction",
        "missing transaction",
        "not found",
    ]
    .iter()
    .any(|phrase| words.contains(phrase))
}

/// The transaction `txid` as the server holds it, `None` when it says it
/// has no such transaction: the caller checks what it hashes to.
/// Whatever fails is the way there failing, and the next endpoint may be
/// asked: nothing a lookup gets back is the node's verdict on a
/// transaction.
pub(crate) async fn fetch_tx(
    target: &Target,
    txid: Txid,
    proxy: Option<&str>,
) -> Result<Option<Transaction>, Failure> {
    within(call_deadline(target), async {
        let mut connection = Connection::open(target, proxy).await?;
        tx_on(&mut connection, txid).await
    })
    .await
    .map_err(Failure::Transport)
}

/// The same, on a connection already open.
async fn tx_on(connection: &mut Connection, txid: Txid) -> Result<Option<Transaction>, Fault> {
    let hex: Result<String, _> = connection
        .call("blockchain.transaction.get", json!([txid]))
        .await;
    match hex {
        Ok(hex) => Ok(Some(reads::decoded(&hex)?)),
        Err(error) if no_such_transaction(&error) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Transactions of a script's history read, at most, to find the one
/// that spends a coin: an address used over and over has a history no
/// preview should download, and past this the coin is said to be spent
/// by a transaction the server did not show.
const SPENDER_LOOKUPS: usize = 32;

/// The output an input spends, and whether it is spent. Electrum has no
/// "is it spent" call: the coins of the output's script say whether it
/// is still there, and when it is not, the script's history holds the
/// transaction that spends it, which is read, its txid checked, to see
/// it does. The same server, about a script it already knows from the
/// transaction it just served: nobody new learns anything. A spend it
/// lists in a block is held to the proof of a confirmation
/// ([`proven_on`]).
///
/// Every coin of a preview goes over one connection, in turn: a
/// consolidation of dozens of inputs costs one handshake, not one each.
/// The facts of the coins answered about, in order, and the failure that
/// stopped the rest, if one did: those go to the next endpoint.
pub(crate) async fn fetch_prevouts(
    target: &Target,
    network: Network,
    outpoints: Vec<OutPoint>,
    proxy: Option<&str>,
) -> (Vec<crate::chain::PrevoutFacts>, Option<Failure>) {
    // A few calls a coin, each a round trip, and a wait when the server
    // is short of memory: room for a large consolidation.
    let deadline = call_deadline(target).saturating_mul(1 + outpoints.len() as u32 / 8);
    let mut facts = Vec::with_capacity(outpoints.len());
    let read = within(deadline, async {
        let mut connection = Connection::open(target, proxy).await?;
        let mut proofs = SpendProofs::default();
        for outpoint in outpoints {
            facts.push(prevout_on(&mut connection, network, outpoint, &mut proofs).await?);
        }
        Ok(())
    })
    .await;
    (facts, read.err().map(Failure::Transport))
}

/// One coin, on a connection already open: see [`fetch_prevouts`]. Only
/// a server that says it has no such transaction says the coin is
/// unknown; anything else that fails is the way there failing.
async fn prevout_on(
    connection: &mut Connection,
    network: Network,
    outpoint: OutPoint,
    proofs: &mut SpendProofs,
) -> Result<crate::chain::PrevoutFacts, Fault> {
    let txout = match tx_on(connection, outpoint.txid).await? {
        Some(tx) => crate::chain::output_at(&tx, outpoint)?,
        None => None,
    };
    let (spent, spent_by) = match &txout {
        Some(txout) => {
            spent_status(connection, network, outpoint, &txout.script_pubkey, proofs).await
        }
        None => (None, None),
    };
    Ok(crate::chain::PrevoutFacts {
        txout,
        spent,
        spent_by,
    })
}

/// Whether the coin at `outpoint`, on `script`, is spent, and by what.
/// Anything the server refuses or fails to say leaves the question open:
/// the coin is then neither spent nor unspent, and nothing holds the
/// broadcast back.
async fn spent_status(
    connection: &mut Connection,
    network: Network,
    outpoint: OutPoint,
    script: &bdk_wallet::bitcoin::Script,
    proofs: &mut SpendProofs,
) -> (Option<bool>, Option<SpentBy>) {
    #[derive(Deserialize)]
    struct Coin {
        tx_hash: Txid,
        tx_pos: u32,
    }
    let hash = json!([status::scripthash(script)]);
    let coins: Result<Vec<Coin>, _> = connection
        .call("blockchain.scripthash.listunspent", hash.clone())
        .await;
    let Ok(coins) = coins else {
        return (None, None);
    };
    if coins
        .iter()
        .any(|coin| OutPoint::new(coin.tx_hash, coin.tx_pos) == outpoint)
    {
        return (Some(false), None);
    }
    let history: Result<Vec<Entry>, _> = connection
        .call("blockchain.scripthash.get_history", hash)
        .await;
    let Ok(history) = history else {
        return (None, None);
    };
    // Only what came at the coin's height or after can spend it: in the
    // same block or a later one once it is confirmed, in the mempool in
    // any case. The newest first: a coin a preview finds spent is most
    // often spent by the transaction pasted, just sent, or by the one it
    // replaces.
    let funded = history
        .iter()
        .find(|entry| entry.tx_hash == outpoint.txid)
        .map(|entry| entry.height);
    let candidates: Vec<(Txid, i32)> = history
        .iter()
        .rev()
        .filter(|entry| entry.tx_hash != outpoint.txid)
        .filter(|entry| match funded {
            Some(funded) if funded > 0 => entry.height <= 0 || entry.height >= funded,
            Some(_) => entry.height <= 0,
            None => true,
        })
        .map(|entry| (entry.tx_hash, entry.height))
        .collect();
    let read = candidates.len().min(SPENDER_LOOKUPS);
    let txids: Vec<Txid> = candidates[..read].iter().map(|(txid, _)| *txid).collect();
    let Ok(txs) = reads::fetch_txs(connection, &txids).await else {
        return (None, None);
    };
    for (tx, (txid, height)) in txs.iter().zip(&candidates) {
        if crate::chain::spends(tx, *txid, outpoint) {
            // 0 and -1 are the mempool, the latter with a parent there
            // too.
            let place = match u32::try_from(*height) {
                Ok(height) if height > 0 => {
                    if spend_proven(connection, network, *txid, height, proofs).await {
                        SpentIn::Block
                    } else {
                        SpentIn::BlockUnproven
                    }
                }
                _ => SpentIn::Mempool,
            };
            return (Some(true), Some(SpentBy { txid: *txid, place }));
        }
    }
    if read < candidates.len() {
        // Not among its coins, and a history too long to read through:
        // spent, by a transaction this preview does not name.
        return (Some(true), None);
    }
    // Not among its coins, and nothing in its history spends it: the two
    // answers disagree, and neither is taken.
    (None, None)
}

/// Whether the server proves that `txid`, which spends a coin, is in the
/// block at `height`, as [`tx_standing`] has it prove a confirmation. One
/// that fails, refuses or proves something else has only its word: the
/// coin is said spent all the same, and holds nothing back.
async fn spend_proven(
    connection: &mut Connection,
    network: Network,
    txid: Txid,
    height: u32,
    proofs: &mut SpendProofs,
) -> bool {
    if let Some(proven) = proofs.spenders.get(&txid) {
        return *proven;
    }
    let proof = async {
        let tip = match proofs.tip {
            Some(tip) => tip,
            None => {
                let announced = reads::announced_tip(connection).await?;
                let tip = reads::proven_tip(connection, network, announced).await?;
                *proofs.tip.insert(tip)
            }
        };
        proven_on(connection, network, txid, height, tip).await
    };
    let proven = proof.await.unwrap_or(false);
    proofs.spenders.insert(txid, proven);
    proven
}

/// The height of the server's tip, proven as a sync's is
/// ([`reads::proven_tip`]).
pub(crate) async fn tip_height(
    target: &Target,
    network: Network,
    proxy: Option<&str>,
) -> Result<u32, Failure> {
    within(call_deadline(target), async {
        let mut connection = Connection::open(target, proxy).await?;
        let announced = reads::announced_tip(&mut connection).await?;
        reads::proven_tip(&mut connection, network, announced).await
    })
    .await
    .map_err(Failure::Transport)
}

/// Where a transaction stands, read off the history of one of its
/// output scripts, `scripts` in the order they are tried: height 0
/// means mempool, a height means confirmed, absence means the server
/// does not have it. A script whose history the server refuses, one too
/// long for it, is passed over for the next.
///
/// A confirmation counts once proven, as a sync's: its merkle branch
/// against the header of its block ([`crate::chain::proof`]). A proof
/// that does not hold refuses the server; one that cannot be had leaves
/// the transaction waiting.
pub(crate) async fn tx_standing(
    target: &Target,
    network: Network,
    txid: Txid,
    scripts: Vec<ScriptBuf>,
    proxy: Option<&str>,
) -> Result<(bool, Option<u32>, u32), Fault> {
    within(call_deadline(target), async {
        let mut connection = Connection::open(target, proxy).await?;
        let announced = reads::announced_tip(&mut connection).await?;
        let tip = reads::proven_tip(&mut connection, network, announced).await?;
        let mut refused = None;
        for script in &scripts {
            let hash = json!([status::scripthash(script)]);
            let history: Result<Vec<Entry>, _> = connection
                .call("blockchain.scripthash.get_history", hash)
                .await;
            let history = match history {
                Err(error @ CallError::Refused { .. }) => {
                    refused = Some(error);
                    continue;
                }
                history => history?,
            };
            let Some(entry) = history.iter().find(|entry| entry.tx_hash == txid) else {
                return Ok((false, None, tip));
            };
            let height = u32::try_from(entry.height).unwrap_or_default();
            let proven =
                height > 0 && proven_on(&mut connection, network, txid, height, tip).await?;
            // Proven above the tip read first: a block came in since.
            return Ok(if proven {
                (true, Some(height), tip.max(height))
            } else {
                (true, None, tip)
            });
        }
        Err(refused.map_or_else(
            || Fault::other("the transaction creates nothing"),
            Fault::from,
        ))
    })
    .await
}

/// Whether the server proves that `txid` confirmed at `height`, its tip
/// at `tip` ([`reads::prove`]). `false` when it is unsure, a block come
/// in since or no branch to be had; an error, the server's false proof.
async fn proven_on(
    connection: &mut Connection,
    network: Network,
    txid: Txid,
    height: u32,
    tip: u32,
) -> Result<bool, Fault> {
    let claimed = [(txid, height)];
    if height > reads::tip_above(connection, network, tip, &claimed).await? {
        return Ok(false);
    }
    let headers = reads::headers_at(connection, network, vec![height], &HashMap::new()).await?;
    let proven = reads::prove(connection, network, &claimed, &headers).await?;
    Ok(!proven.is_empty())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use super::*;

    /// Blocks come in between the tip and the history: the confirmation
    /// the last one holds is proven, and the tip given with it is no lower.
    #[tokio::test]
    async fn a_confirmation_newer_than_the_tip_raises_it() {
        use crate::testkit::{FakeElectrum, nowhere, script, transaction};
        let server = FakeElectrum::start().await;
        let tx = transaction(&[nowhere(1, 0)], &[(&script(1), 1_000)]);
        server.set_history(&script(1), &[(tx.compute_txid(), 110)]);
        server.state.lock().unwrap().tip_later = Some(110);
        let target = Target::new(format!("tcp://{}", server.address), None);
        let scripts = crate::chain::lookup_scripts(&tx);
        let standing = tx_standing(&target, Network::Signet, tx.compute_txid(), scripts, None)
            .await
            .unwrap();
        assert_eq!(standing, (true, Some(110), 110));
    }

    /// A transaction is looked up through one of its scripts: one a coin
    /// may sit on before an OP_RETURN, and past one whose history the
    /// server refuses, an exchange's deposit address for instance, the
    /// next one.
    #[tokio::test]
    async fn a_transaction_is_found_past_a_script_the_server_refuses() {
        use crate::testkit::{FakeElectrum, nowhere, script, scripthash, transaction};
        let server = FakeElectrum::start().await;
        let tx = transaction(
            &[nowhere(1, 0)],
            &[
                ("6a0474657374", 0),
                (&script(1), 1_000),
                (&script(2), 2_000),
                (&script(1), 3_000),
            ],
        );
        let scripts = crate::chain::lookup_scripts(&tx);
        let hex: Vec<String> = scripts.iter().map(|s| s.to_hex_string()).collect();
        assert_eq!(hex, [script(1), script(2), "6a0474657374".to_owned()]);
        server.set_history(&script(2), &[(tx.compute_txid(), 90)]);
        server
            .state
            .lock()
            .unwrap()
            .refused_histories
            .insert(scripthash(&script(1)));
        let target = Target::new(format!("tcp://{}", server.address), None);
        let standing = tx_standing(
            &target,
            crate::network::Network::Signet,
            tx.compute_txid(),
            scripts,
            None,
        )
        .await
        .unwrap();
        assert_eq!(standing, (true, Some(90), 100));
    }

    /// ElectrumX holds small answers back until a kilobyte of them
    /// waits, or a second has passed: a sync asks for a list it knows in
    /// full in few batches, so that it waits that second a few times,
    /// not once every ten scripts.
    #[tokio::test]
    async fn a_sync_waits_little_on_a_server_that_holds_answers_back() {
        use bdk_wallet::bitcoin::constants::genesis_block;
        use bdk_wallet::chain::{BlockId, CheckPoint};

        use crate::testkit::{FakeElectrum, script};
        let server = FakeElectrum::start().await;
        server.state.lock().unwrap().hold = Some((1024, Duration::from_millis(50)));
        let genesis = genesis_block(bdk_wallet::bitcoin::Network::Signet).block_hash();
        let plan = crate::chain::Plan {
            network: crate::network::Network::Signet,
            tip: CheckPoint::new(BlockId {
                height: 0,
                hash: genesis,
            }),
            start_time: 0,
            scripts: (0..200)
                .map(|n| ScriptBuf::from_hex(&script(n)).unwrap())
                .collect(),
            scans: Vec::new(),
            stop_gap: 20,
            reading: crate::chain::Reading::Complete,
            held: crate::chain::Held::default(),
            told: None,
        };
        let target = Target::new(format!("tcp://{}", server.address), None);
        sync(
            &target,
            plan,
            None,
            Duration::from_secs(60),
            &Spare::default(),
        )
        .await
        .unwrap();
        let waits = server.state.lock().unwrap().timed_flushes;
        assert!(waits < 10, "{waits} waits");
    }

    /// A keychain is walked as many scripts at a time as the gap, within
    /// bounds, and never past it: with nothing on it, the gap of twenty
    /// is one batch, and a gap of three a batch of three.
    #[tokio::test]
    async fn a_keychain_is_walked_a_gap_at_a_time() {
        use bdk_wallet::KeychainKind;
        use bdk_wallet::bitcoin::constants::genesis_block;
        use bdk_wallet::chain::{BlockId, CheckPoint};

        use crate::testkit::FakeElectrum;
        for (stop_gap, batch) in [(20, 20), (3, 3), (500, 50)] {
            let server = FakeElectrum::start().await;
            {
                let mut state = server.state.lock().unwrap();
                state.hold = Some((usize::MAX, Duration::from_millis(100)));
                // The whole batch is waited for, then 100 ms for one past it.
                state.hold_full = Some((batch, stop_gap as usize));
            }
            let genesis = genesis_block(bdk_wallet::bitcoin::Network::Signet).block_hash();
            let spks = (0u32..).map(|i| {
                let script = format!("0014{i:04x}{}", "cd".repeat(18));
                (i, ScriptBuf::from_hex(&script).unwrap())
            });
            let plan = crate::chain::Plan {
                network: crate::network::Network::Signet,
                tip: CheckPoint::new(BlockId {
                    height: 0,
                    hash: genesis,
                }),
                start_time: 0,
                scripts: Vec::new(),
                scans: vec![crate::chain::Scan {
                    keychain: KeychainKind::External,
                    spks: Box::new(spks),
                    revealed: None,
                }],
                stop_gap,
                reading: crate::chain::Reading::Complete,
                held: crate::chain::Held::default(),
                told: None,
            };
            let target = Target::new(format!("tcp://{}", server.address), None);
            sync(
                &target,
                plan,
                None,
                Duration::from_secs(60),
                &Spare::default(),
            )
            .await
            .unwrap();
            let state = server.state.lock().unwrap();
            assert_eq!(state.held_most, batch, "gap {stop_gap}");
            let read = state
                .asked
                .iter()
                .filter(|method| *method == "blockchain.scripthash.get_history")
                .count();
            assert_eq!(read, stop_gap as usize, "gap {stop_gap}");
        }
    }

    /// The server hears of the gap past the last address used, and of no
    /// address further: the last batch of a walk is cut to the unused
    /// addresses that complete the gap. A used address at the head of a
    /// batch costs a batch of one.
    #[tokio::test]
    async fn a_keychain_walk_shows_the_server_the_gap_and_no_more() {
        use bdk_wallet::KeychainKind;
        use bdk_wallet::bitcoin::constants::genesis_block;
        use bdk_wallet::chain::{BlockId, CheckPoint};

        use crate::testkit::{FakeElectrum, nowhere, script, scripthash, transaction};
        fn walked(i: u32) -> String {
            format!("0014{i:04x}{}", "cd".repeat(18))
        }
        // The addresses used, the gap, and the addresses the server hears
        // of: before the cut, 60 for the second, 40 for the third.
        let cases: [(&[u32], u32, u32); 6] = [
            (&[], 20, 20),
            (&[0, 20], 20, 41),
            (&[5], 20, 26),
            (&[19], 20, 40),
            (&[], 3, 3),
            (&[2], 3, 6),
        ];
        for (used, stop_gap, heard) in cases {
            let server = FakeElectrum::start().await;
            for &index in used {
                let parent = transaction(&[nowhere(1, index)], &[(&script(9), 2_000)]);
                let payment = transaction(
                    &[OutPoint::new(parent.compute_txid(), 0)],
                    &[(&walked(index), 1_000)],
                );
                server.add_tx(&parent);
                server.add_tx(&payment);
                server.set_history(&walked(index), &[(payment.compute_txid(), 0)]);
            }
            let genesis = genesis_block(bdk_wallet::bitcoin::Network::Signet).block_hash();
            let spks = (0u32..).map(|i| (i, ScriptBuf::from_hex(&walked(i)).unwrap()));
            let plan = crate::chain::Plan {
                network: crate::network::Network::Signet,
                tip: CheckPoint::new(BlockId {
                    height: 0,
                    hash: genesis,
                }),
                start_time: 0,
                scripts: Vec::new(),
                scans: vec![crate::chain::Scan {
                    keychain: KeychainKind::External,
                    spks: Box::new(spks),
                    revealed: None,
                }],
                stop_gap,
                reading: crate::chain::Reading::Complete,
                held: crate::chain::Held::default(),
                told: None,
            };
            let target = Target::new(format!("tcp://{}", server.address), None);
            let synced = sync(
                &target,
                plan,
                None,
                Duration::from_secs(60),
                &Spare::default(),
            )
            .await
            .unwrap();
            assert_eq!(
                synced
                    .update
                    .last_active_indices
                    .get(&KeychainKind::External),
                used.last(),
                "{used:?}"
            );
            let index_of: std::collections::HashMap<String, u32> =
                (0..1000).map(|i| (scripthash(&walked(i)), i)).collect();
            let asked: Vec<u32> = server
                .state
                .lock()
                .unwrap()
                .calls
                .iter()
                .filter(|(method, _)| method == "blockchain.scripthash.get_history")
                .map(|(_, hash)| index_of[hash])
                .collect();
            assert_eq!(
                asked,
                (0..heard).collect::<Vec<_>>(),
                "{used:?}, gap {stop_gap}"
            );
            let last_used = used.last().map_or(0, |last| last + 1);
            assert_eq!(heard - last_used, stop_gap, "{used:?}");
        }
    }

    /// A walk from the first address of a keychain revealed up to an
    /// index reads every address up to it, and the gap from there or
    /// from the last one paid, whichever is further: an address handed
    /// out past the gap, and what was paid a little further on, are read
    /// as a routine sync reads them. Only what was paid is active.
    #[tokio::test]
    async fn a_walk_goes_a_gap_past_the_last_revealed_address() {
        use bdk_wallet::KeychainKind;
        use bdk_wallet::bitcoin::constants::genesis_block;
        use bdk_wallet::chain::{BlockId, CheckPoint};

        use crate::testkit::{FakeElectrum, nowhere, script, scripthash, transaction};
        fn walked(i: u32) -> String {
            format!("0014{i:04x}{}", "cd".repeat(18))
        }
        // The addresses used, the last one revealed, and the addresses
        // the server hears of, with a gap of 20.
        let cases: [(&[u32], u32, u32); 4] = [
            (&[], 30, 51),
            (&[30], 30, 51),
            (&[45], 30, 66),
            (&[5], 3, 26),
        ];
        for (used, revealed, heard) in cases {
            let server = FakeElectrum::start().await;
            for &index in used {
                let parent = transaction(&[nowhere(1, index)], &[(&script(9), 2_000)]);
                let payment = transaction(
                    &[OutPoint::new(parent.compute_txid(), 0)],
                    &[(&walked(index), 1_000)],
                );
                server.add_tx(&parent);
                server.add_tx(&payment);
                server.set_history(&walked(index), &[(payment.compute_txid(), 0)]);
            }
            let genesis = genesis_block(bdk_wallet::bitcoin::Network::Signet).block_hash();
            let spks = (0u32..).map(|i| (i, ScriptBuf::from_hex(&walked(i)).unwrap()));
            let plan = crate::chain::Plan {
                network: crate::network::Network::Signet,
                tip: CheckPoint::new(BlockId {
                    height: 0,
                    hash: genesis,
                }),
                start_time: 0,
                scripts: Vec::new(),
                scans: vec![crate::chain::Scan {
                    keychain: KeychainKind::External,
                    spks: Box::new(spks),
                    revealed: Some(revealed),
                }],
                stop_gap: 20,
                reading: crate::chain::Reading::Complete,
                held: crate::chain::Held::default(),
                told: None,
            };
            let target = Target::new(format!("tcp://{}", server.address), None);
            let synced = sync(
                &target,
                plan,
                None,
                Duration::from_secs(60),
                &Spare::default(),
            )
            .await
            .unwrap();
            assert_eq!(
                synced
                    .update
                    .last_active_indices
                    .get(&KeychainKind::External),
                used.last(),
                "{used:?}, revealed up to {revealed}"
            );
            let index_of: std::collections::HashMap<String, u32> =
                (0..1000).map(|i| (scripthash(&walked(i)), i)).collect();
            let asked: Vec<u32> = server
                .state
                .lock()
                .unwrap()
                .calls
                .iter()
                .filter(|(method, _)| method == "blockchain.scripthash.get_history")
                .map(|(_, hash)| index_of[hash])
                .collect();
            assert_eq!(
                asked,
                (0..heard).collect::<Vec<_>>(),
                "{used:?}, revealed up to {revealed}"
            );
        }
    }

    /// The addresses a wallet revealed are walked in batches as long as a
    /// routine sync's, the gap after them a gap at a time: a restore that
    /// revealed thousands waits on ElectrumX once every fifty, not every
    /// twenty.
    #[tokio::test]
    async fn a_walk_reads_revealed_addresses_in_long_batches() {
        use bdk_wallet::KeychainKind;
        use bdk_wallet::bitcoin::constants::genesis_block;
        use bdk_wallet::chain::{BlockId, CheckPoint};

        use crate::testkit::FakeElectrum;
        let server = FakeElectrum::start().await;
        {
            let mut state = server.state.lock().unwrap();
            state.hold = Some((usize::MAX, Duration::from_millis(100)));
            // The two long batches are waited for whole, then 100 ms for
            // one script past them.
            state.hold_full = Some((50, 100));
        }
        let genesis = genesis_block(bdk_wallet::bitcoin::Network::Signet).block_hash();
        let spks = (0u32..).map(|i| {
            let script = format!("0014{i:04x}{}", "cd".repeat(18));
            (i, ScriptBuf::from_hex(&script).unwrap())
        });
        let plan = crate::chain::Plan {
            network: crate::network::Network::Signet,
            tip: CheckPoint::new(BlockId {
                height: 0,
                hash: genesis,
            }),
            start_time: 0,
            scripts: Vec::new(),
            scans: vec![crate::chain::Scan {
                keychain: KeychainKind::External,
                spks: Box::new(spks),
                revealed: Some(119),
            }],
            stop_gap: 20,
            reading: crate::chain::Reading::Complete,
            held: crate::chain::Held::default(),
            told: None,
        };
        let target = Target::new(format!("tcp://{}", server.address), None);
        sync(
            &target,
            plan,
            None,
            Duration::from_secs(60),
            &Spare::default(),
        )
        .await
        .unwrap();
        let state = server.state.lock().unwrap();
        assert_eq!(state.held_most, 50);
        let read = state
            .asked
            .iter()
            .filter(|method| *method == "blockchain.scripthash.get_history")
            .count();
        assert_eq!(read, 140);
    }

    /// A walk counts an address used only once a transaction pays it: a
    /// server that lists, for each of the first 200 addresses, a
    /// transaction of someone else's that pays none of them has the walk
    /// stop at the gap, the server hearing of no more. A real payment
    /// among them is found, and the gap counts from it. The transactions
    /// listed are asked for once each, as before.
    #[tokio::test]
    async fn a_walk_goes_no_further_than_what_was_paid() {
        use bdk_wallet::KeychainKind;
        use bdk_wallet::bitcoin::constants::genesis_block;
        use bdk_wallet::chain::{BlockId, CheckPoint};

        use crate::testkit::{FakeElectrum, nowhere, script, scripthash, transaction};
        fn walked(i: u32) -> String {
            format!("0014{i:04x}{}", "cd".repeat(18))
        }
        const GAP: u32 = 20;
        for paid_at in [None, Some(5u32)] {
            let server = FakeElectrum::start().await;
            let paid_by = |label: u8, to: &str, sats: u64| {
                let parent = transaction(&[nowhere(label, 0)], &[(&script(8), sats + 1_000)]);
                let tx = transaction(&[OutPoint::new(parent.compute_txid(), 0)], &[(to, sats)]);
                server.add_tx(&parent);
                server.add_tx(&tx);
                tx
            };
            let stranger = paid_by(3, &script(9), 5_000);
            let payment = paid_by(4, &walked(5), 1_000);
            for index in 0..200u32 {
                let mut history = vec![(stranger.compute_txid(), 0)];
                if Some(index) == paid_at {
                    history.push((payment.compute_txid(), 0));
                }
                server.set_history(&walked(index), &history);
            }
            let genesis = genesis_block(bdk_wallet::bitcoin::Network::Signet).block_hash();
            let spks = (0u32..).map(|i| (i, ScriptBuf::from_hex(&walked(i)).unwrap()));
            let plan = crate::chain::Plan {
                network: crate::network::Network::Signet,
                tip: CheckPoint::new(BlockId {
                    height: 0,
                    hash: genesis,
                }),
                start_time: 0,
                scripts: Vec::new(),
                scans: vec![crate::chain::Scan {
                    keychain: KeychainKind::External,
                    spks: Box::new(spks),
                    revealed: None,
                }],
                stop_gap: GAP,
                reading: crate::chain::Reading::Complete,
                held: crate::chain::Held::default(),
                told: None,
            };
            let target = Target::new(format!("tcp://{}", server.address), None);
            let synced = sync(
                &target,
                plan,
                None,
                Duration::from_secs(60),
                &Spare::default(),
            )
            .await
            .unwrap();
            assert_eq!(
                synced
                    .update
                    .last_active_indices
                    .get(&KeychainKind::External),
                paid_at.as_ref()
            );
            let index_of: std::collections::HashMap<String, u32> =
                (0..1000).map(|i| (scripthash(&walked(i)), i)).collect();
            let state = server.state.lock().unwrap();
            let asked: Vec<u32> = state
                .calls
                .iter()
                .filter(|(method, _)| method == "blockchain.scripthash.get_history")
                .map(|(_, hash)| index_of[hash])
                .collect();
            let heard = paid_at.map_or(0, |at| at + 1) + GAP;
            assert_eq!(asked, (0..heard).collect::<Vec<_>>(), "{paid_at:?}");
            let fetched: Vec<&String> = state
                .calls
                .iter()
                .filter(|(method, _)| method == "blockchain.transaction.get")
                .map(|(_, txid)| txid)
                .collect();
            let once: std::collections::HashSet<&&String> = fetched.iter().collect();
            assert_eq!(once.len(), fetched.len(), "{fetched:?}");
            assert!(once.contains(&&stranger.compute_txid().to_string()));
        }
    }

    /// The electrs of Blockstream turns a request down for want of memory
    /// with code 2 and words that say so. The same code in the words of
    /// the node, a broadcast it refused, is not that, and neither is code
    /// 1, an answer too long or a history too large.
    #[test]
    fn a_server_out_of_memory_is_told_by_its_code_and_its_words() {
        assert!(out_of_budget(&json!({
            "code": 2, "message": "response budget exhausted, retry later",
        })));
        assert!(out_of_budget(&json!({
            "code": 2, "message": "batch response budget exhausted; not executed",
        })));
        assert!(!out_of_budget(&json!({
            "code": 2, "message": "sendrawtransaction RPC error -26: min relay fee not met",
        })));
        assert!(!out_of_budget(&json!({
            "code": 1, "message": "response line exceeds max_response_bytes",
        })));
        assert!(!out_of_budget(&json!({ "code": 2 })));
    }

    /// A sync whose server turns transactions down for want of memory,
    /// the electrs of Blockstream under load, waits and asks for them
    /// again on its connection, and reads the wallet there: before, the
    /// sync failed over to the next server of the rotation, another
    /// operator.
    #[tokio::test]
    async fn a_sync_turned_down_for_memory_asks_again_and_reads_the_wallet() {
        use crate::testkit::{FakeElectrum, nowhere, transaction};
        const WALLET: &str = "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/0/*)";
        let server = FakeElectrum::start().await;
        let receive = bdk_wallet::Wallet::create_single(WALLET.to_owned())
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap()
            .peek_address(bdk_wallet::KeychainKind::External, 0)
            .script_pubkey()
            .to_hex_string();
        let parent = transaction(&[nowhere(1, 0)], &[(&crate::testkit::script(9), 11_000)]);
        let payment = transaction(
            &[OutPoint::new(parent.compute_txid(), 0)],
            &[(&receive, 10_000)],
        );
        server.add_tx(&parent);
        server.add_tx(&payment);
        server.set_history(&receive, &[(payment.compute_txid(), 90)]);
        server
            .state
            .lock()
            .unwrap()
            .busy
            .insert("blockchain.transaction.get", 1);

        let dir = tempfile::tempdir().unwrap();
        let manager =
            crate::WalletManager::open(dir.path(), crate::store::VaultKey::Raw([7; 32])).unwrap();
        manager
            .set_backend(crate::network::Network::Signet, server.backend())
            .await
            .unwrap();
        let wallet = manager
            .add_wallet(
                "Cold",
                &crate::input::parse_input(WALLET).unwrap(),
                crate::network::Network::Signet,
            )
            .await
            .unwrap();
        let started = Instant::now();
        let report = manager.sync_wallet(&wallet.id).await.unwrap();
        assert!(started.elapsed() >= BUSY_WAIT);
        assert_eq!(report.balance.confirmed, 10_000);
        let asked = server.state.lock().unwrap().asked.clone();
        let fetched = asked
            .iter()
            .filter(|method| *method == "blockchain.transaction.get")
            .count();
        // The payment twice, then the coin it spends.
        assert_eq!(fetched, 3, "{asked:?}");
    }

    /// A server that starts its answer to `method` and never finishes it,
    /// and a plan that has nothing to ask but for the server's chain.
    async fn stalled_on(method: &'static str) -> (crate::testkit::FakeElectrum, Target, Plan) {
        let server = crate::testkit::FakeElectrum::start().await;
        server.state.lock().unwrap().stall = Some(method);
        let genesis =
            bdk_wallet::bitcoin::constants::genesis_block(bdk_wallet::bitcoin::Network::Signet);
        let plan = Plan {
            network: Network::Signet,
            tip: bdk_wallet::chain::CheckPoint::new(bdk_wallet::chain::BlockId {
                height: 0,
                hash: genesis.block_hash(),
            }),
            start_time: 0,
            scripts: Vec::new(),
            scans: Vec::new(),
            stop_gap: 20,
            reading: crate::chain::Reading::Complete,
            held: crate::chain::Held::default(),
            told: None,
        };
        let target = Target::new(format!("tcp://{}", server.address), None);
        (server, target, plan)
    }

    /// A sync that runs out of time closes the connection it was given,
    /// and leaves none to the next.
    #[tokio::test]
    async fn a_sync_out_of_time_leaves_no_connection() {
        let (server, target, plan) = stalled_on("blockchain.block.headers").await;
        let spare = Spare::default();
        let loan = spare.borrow(plan.network, &target, None).await.unwrap();
        spare.give_back(loan);
        let late = sync(&target, plan, None, Duration::from_secs(1), &spare).await;
        assert!(late.is_err());
        until("the connection closed", || server.closed() == 1).await;
        server.state.lock().unwrap().stall = None;
        spare.borrow(Network::Signet, &target, None).await.unwrap();
        assert_eq!(server.state.lock().unwrap().connections.len(), 2);
    }

    /// Waits for `seen`, for ten seconds at most: a machine busy with the
    /// rest of the suite may be slow to get there.
    async fn until(what: &str, seen: impl Fn() -> bool) {
        for _ in 0..1_000 {
            if seen() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("never saw {what}");
    }

    /// A sync is held to its deadline however the server stalls, and the
    /// connection is closed when it runs out.
    #[tokio::test]
    async fn a_stalled_sync_is_abandoned_at_its_deadline() {
        let (server, target, plan) = stalled_on("blockchain.headers.subscribe").await;
        let deadline = Duration::from_secs(1);
        let started = Instant::now();
        let outcome = sync(&target, plan, None, deadline, &Spare::default()).await;
        assert_eq!(
            outcome.err().as_ref().map(Fault::detail),
            Some("no answer within 1 s")
        );
        assert!(started.elapsed() >= deadline && started.elapsed() < TIMEOUT);
        until("the connection closed", || server.closed() == 1).await;
    }

    /// Nothing of a call is left behind by a runtime that shuts down: it
    /// does not wait on the server, and the connection closes with it.
    #[test]
    fn a_runtime_shutdown_never_waits_on_an_electrum_call() {
        let runtime = || tokio::runtime::Runtime::new().unwrap();
        let (servers, clients) = (runtime(), runtime());
        let (server, target, plan) = servers.block_on(stalled_on("blockchain.headers.subscribe"));
        clients.spawn(async move {
            sync(
                &target,
                plan,
                None,
                Duration::from_secs(3600),
                &Spare::default(),
            )
            .await
        });
        let asked = || server.state.lock().unwrap().asked.len() == 2;
        servers.block_on(until("the request", asked));
        let dropped = Instant::now();
        drop(clients);
        let waited = dropped.elapsed();
        assert!(waited < TIMEOUT / 2, "it waited {waited:?}");
        servers.block_on(until("the connection closed", || server.closed() == 1));
    }

    /// A sync given up on midway, its histories read and its transactions
    /// on their way, closes its connection and leaves the vault as it was,
    /// to the byte.
    #[tokio::test]
    async fn a_sync_given_up_on_midway_writes_nothing() {
        use crate::testkit::{FakeElectrum, nowhere, script, transaction};
        const WALLET: &str = "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/0/*)";
        let server = FakeElectrum::start().await;
        let receive = bdk_wallet::Wallet::create_single(WALLET.to_owned())
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap()
            .peek_address(bdk_wallet::KeychainKind::External, 0)
            .script_pubkey()
            .to_hex_string();
        let parent = transaction(&[nowhere(1, 0)], &[(&script(9), 11_000)]);
        let coin = OutPoint::new(parent.compute_txid(), 0);
        let payment = transaction(&[coin], &[(&receive, 10_000)]);
        server.add_tx(&parent);
        server.add_tx(&payment);
        server.set_history(&receive, &[(payment.compute_txid(), 90)]);

        let dir = tempfile::tempdir().unwrap();
        let manager =
            crate::WalletManager::open(dir.path(), crate::store::VaultKey::Raw([7; 32])).unwrap();
        manager
            .set_backend(Network::Signet, server.backend())
            .await
            .unwrap();
        let input = crate::input::parse_input(WALLET).unwrap();
        let wallet = manager
            .add_wallet("Cold", &input, Network::Signet)
            .await
            .unwrap();
        let on_disk = || {
            let files = std::fs::read_dir(dir.path()).unwrap();
            let files = files.map(|file| file.unwrap().path());
            let read = files.map(|path| (path.clone(), std::fs::read(path).unwrap_or_default()));
            read.collect::<std::collections::BTreeMap<_, _>>()
        };
        let before = on_disk();
        assert!(before.values().any(|bytes| !bytes.is_empty()));

        let asked = |method: &str| {
            let state = server.state.lock().unwrap();
            state.asked.iter().any(|asked| asked == method)
        };
        for method in [
            "blockchain.transaction.get",
            "blockchain.transaction.get_merkle",
        ] {
            server.state.lock().unwrap().stall = Some(method);
            let closed = server.closed();
            tokio::select! {
                synced = manager.sync_wallet(&wallet.id) => panic!("{synced:?}"),
                () = until(method, || asked(method)) => {}
            }
            until("the connection closed", || server.closed() == closed + 1).await;
            assert!(
                on_disk() == before,
                "the vault changed, stalled on {method}"
            );
        }

        server.state.lock().unwrap().stall = None;
        let report = manager.sync_wallet(&wallet.id).await.unwrap();
        assert_eq!(report.balance.confirmed, 10_000);
    }

    /// What a wallet's first sync asks of a server, request by request:
    /// the tip and the latest blocks, the histories of the addresses up to
    /// the gap past the last one paid, each transaction once, a header and
    /// a branch a confirmation, and the coins spent. The next one, with
    /// nothing new, asks for the chain and the histories alone.
    #[tokio::test]
    async fn a_sync_asks_for_what_the_wallet_lacks_and_no_more() {
        use crate::testkit::{FakeElectrum, nowhere, script, transaction};
        const WALLET: &str = "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/0/*)";
        let server = FakeElectrum::start().await;
        let addresses = bdk_wallet::Wallet::create_single(WALLET.to_owned())
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        for (index, height) in [(0, 60), (2, 99), (3, 0)] {
            let receive = addresses
                .peek_address(bdk_wallet::KeychainKind::External, index)
                .script_pubkey()
                .to_hex_string();
            let parent = transaction(&[nowhere(1, index)], &[(&script(9), 11_000)]);
            let coin = OutPoint::new(parent.compute_txid(), 0);
            let payment = transaction(&[coin], &[(&receive, 10_000)]);
            server.add_tx(&parent);
            server.add_tx(&payment);
            server.set_history(&receive, &[(payment.compute_txid(), height)]);
        }
        let dir = tempfile::tempdir().unwrap();
        let manager =
            crate::WalletManager::open(dir.path(), crate::store::VaultKey::Raw([7; 32])).unwrap();
        manager
            .set_backend(crate::network::Network::Signet, server.backend())
            .await
            .unwrap();
        let input = crate::input::parse_input(WALLET).unwrap();
        let wallet = manager
            .add_wallet("Cold", &input, crate::network::Network::Signet)
            .await
            .unwrap();
        let mut heard = Vec::new();
        for _ in 0..2 {
            manager.sync_wallet(&wallet.id).await.unwrap();
            let asked = std::mem::take(&mut server.state.lock().unwrap().asked);
            let mut runs: Vec<(String, usize)> = Vec::new();
            for method in asked {
                match runs.last_mut() {
                    Some((last, count)) if *last == method => *count += 1,
                    _ => runs.push((method, 1)),
                }
            }
            let runs: Vec<String> = runs
                .iter()
                .map(|(method, count)| {
                    format!("{} {count}", method.trim_start_matches("blockchain."))
                })
                .collect();
            heard.push(runs.join(", "));
        }
        assert_eq!(
            heard,
            [
                "server.version 1, headers.subscribe 1, block.headers 1, block.header 1, \
                 scripthash.get_history 20, transaction.get 3, scripthash.get_history 4, \
                 block.header 1, transaction.get_merkle 2, transaction.get 3",
                "server.version 1, headers.subscribe 1, block.headers 1, \
                 scripthash.get_history 24",
            ]
        );
    }

    /// An onion server is reached through the proxy, by name, with the
    /// proxy's credentials; nothing looks the name up on the way.
    #[tokio::test]
    async fn an_onion_server_is_reached_through_the_proxy_by_name() {
        use crate::chain::tor::socks;
        const ONION: &str = "gerfautexample000000000000000000000000000000000000000.onion";
        let server = crate::testkit::FakeElectrum::start().await;
        let upstream = server.address;
        let asked: Arc<Mutex<Vec<(String, u16)>>> = Arc::default();
        let (listener, address) = socks::bind().await.unwrap();
        let seen = asked.clone();
        tokio::spawn(socks::serve(
            listener,
            socks::Password::new("pass"),
            move |_, host, port| {
                seen.lock().unwrap().push((host, port));
                async move { tokio::net::TcpStream::connect(upstream).await }
            },
        ));
        let target = Target::new(format!("tcp://{ONION}:50001"), None);
        let proxy = format!("user:pass@{address}");
        Connection::open(&target, Some(&proxy)).await.unwrap();
        assert_eq!(*asked.lock().unwrap(), vec![(ONION.to_owned(), 50001)]);
        // Without a route, nothing is opened at all.
        let refused = Connection::open(&target, None).await.err().unwrap();
        assert!(refused.starts_with("tor: "), "{refused}");
    }

    #[test]
    fn an_address_splits_into_transport_host_and_port() {
        assert_eq!(
            parse("ssl://electrum.example:50002").unwrap(),
            (true, "electrum.example".to_owned(), 50002)
        );
        assert_eq!(
            parse("tcp://192.168.1.10:50001").unwrap(),
            (false, "192.168.1.10".to_owned(), 50001)
        );
        // No scheme means TLS, the Electrum convention.
        assert_eq!(
            parse("electrum.example:51002").unwrap(),
            (true, "electrum.example".to_owned(), 51002)
        );
        // No port means the protocol default, per transport.
        assert_eq!(parse("ssl://host").unwrap().2, SSL_PORT);
        assert_eq!(parse("tcp://host").unwrap().2, TCP_PORT);
        // An IPv6 literal keeps its own colons.
        assert_eq!(
            parse("ssl://[2001:db8::1]:50002").unwrap(),
            (true, "2001:db8::1".to_owned(), 50002)
        );
        assert!(parse("http://host:50002").is_err());
        assert!(parse("ssl://host:not-a-port").is_err());
    }

    /// A port typed into the host field leaves a name no resolver should
    /// see. Once it hid an onion from the Tor check, and the certificate
    /// check, which runs before the address is saved, handed that name to
    /// the system resolver.
    #[test]
    fn a_host_with_a_port_still_in_it_is_refused() {
        let onion = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
        for url in [
            format!("ssl://[{onion}:50001]:50002"),
            format!("ssl://{onion}:50001:50002"),
            format!("{onion}:50001:50002"),
            format!("tcp://[{onion}:50001]"),
        ] {
            assert!(parse(&url).is_err(), "{url}");
            assert!(inspect_blocking(&Target::new(url.clone(), None)).is_err());
        }
        // Spelled any way the standard allows, an onion is read as one.
        let (_, host, _) = parse(&format!("ssl://{}%2E:50002", onion.to_uppercase())).unwrap();
        assert_eq!(host, onion);
        assert!(matches!(
            inspect_blocking(&Target::new(format!("ssl://{onion}%2e:50002"), None)),
            Ok(Inspection::Tor)
        ));
    }

    /// Live. The whole trust-on-first-use path against real servers:
    /// a certificate a public authority signs needs no acceptance, one a
    /// server signed itself is described precisely and refused until it
    /// is accepted, then it carries real data, and a different
    /// certificate on the same host is refused again.
    #[tokio::test]
    #[ignore = "talks to public Electrum servers"]
    async fn a_self_signed_server_asks_once_and_then_serves() {
        let vouched = Target::new("ssl://electrum.blockstream.info:50002", None);
        assert_eq!(
            inspect_blocking(&vouched).unwrap(),
            Inspection::Tls(Verdict::Trusted),
            "blockstream's certificate is signed by a public authority"
        );

        // One of the servers Sparrow ships that signs its own.
        let url = "ssl://electrum.emzy.de:50002";
        let Inspection::Tls(Verdict::Unknown {
            fingerprint,
            reason,
            subject,
            expires,
        }) = inspect_blocking(&Target::new(url, None)).unwrap()
        else {
            panic!("emzy's Electrum server is expected to sign its own certificate");
        };
        assert!(tls::is_fingerprint(&fingerprint), "{fingerprint}");
        assert!(!reason.is_empty());
        // The certificate says who it is and until when, even the one
        // written in a version webpki refuses to read.
        assert!(subject.is_some_and(|s| !s.is_empty()));
        assert!(expires.is_some_and(|at| at > 1_700_000_000));

        // Accepted once: the connection opens, and the server answers
        // with real chain data over it.
        let accepted = Target::new(url, Some(fingerprint.clone()));
        assert_eq!(
            inspect_blocking(&accepted).unwrap(),
            Inspection::Tls(Verdict::Pinned)
        );
        let pizza: Txid = "a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d"
            .parse()
            .unwrap();
        let (facts, failed) = fetch_prevouts(
            &accepted,
            Network::Mainnet,
            vec![OutPoint::new(pizza, 0)],
            None,
        )
        .await;
        assert_eq!(
            failed, None,
            "an accepted certificate carries Electrum traffic"
        );
        let txout = facts[0]
            .txout
            .clone()
            .expect("the server knows that transaction");
        assert_eq!(txout.value.to_sat(), 1_000_000_000_000);

        // Any other certificate on that host is refused, and named.
        let elsewhere = Target::new(url, Some(["AA"; 32].join(":")));
        match inspect_blocking(&elsewhere).unwrap() {
            Inspection::Tls(Verdict::Changed { presented, stored }) => {
                assert_eq!(presented, fingerprint);
                assert_eq!(stored, ["AA"; 32].join(":"));
            }
            other => panic!("a changed certificate must be refused, got {other:?}"),
        }
    }

    /// The inspection of an onion server is decided before any socket
    /// exists, and in whatever case the address was stored: a `.ONION`
    /// is a hidden service, not a plain TCP host to be looked up.
    #[tokio::test]
    async fn an_onion_is_inspected_as_tor_in_any_case() {
        const ONION: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567";
        let shouted = format!("tcp://{}.ONION:50001", ONION.to_ascii_uppercase());
        assert_eq!(
            inspect_blocking(&Target::new(format!("tcp://{ONION}.onion:50001"), None)).unwrap(),
            Inspection::Tor
        );
        assert_eq!(
            inspect_blocking(&Target::new(shouted.clone(), None)).unwrap(),
            Inspection::Tor
        );
        // And without a route, the connection is refused before the
        // name could reach a resolver, whatever the case.
        let error = Connection::open(&Target::new(shouted, None), None)
            .await
            .err()
            .expect("no route, no connection");
        assert!(error.starts_with("tor: "), "{error}");
    }

    /// An onion in brackets is no address the URL parser reads, and the
    /// Electrum reading of it names the onion all the same: it is taken
    /// for one, inspected as one and never handed to a resolver.
    #[tokio::test]
    async fn an_onion_in_brackets_is_still_an_onion() {
        const ONION: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567";
        let bracketed = Target::new(format!("ssl://[{ONION}.onion]:50002"), None);
        assert!(!crate::chain::is_onion(&bracketed.url));
        assert_eq!(inspect_blocking(&bracketed).unwrap(), Inspection::Tor);
        let error = Connection::open(&bracketed, None)
            .await
            .err()
            .expect("no route, no connection");
        assert!(error.starts_with("tor: "), "{error}");
    }

    #[test]
    fn the_trust_key_is_the_socket_scheme_and_path_stripped() {
        assert_eq!(
            certificate_key("ssl://electrum.example:50002"),
            "electrum.example:50002"
        );
        // Two spellings of the same server share one accepted certificate.
        assert_eq!(
            certificate_key("electrum.example:50002"),
            certificate_key("ssl://electrum.example:50002")
        );
        // A default port is spelled out, so the key never depends on how
        // the user typed the address.
        assert_eq!(certificate_key("ssl://host"), "host:50002");
    }

    /// The settings store the address in canonical form. The key has
    /// to read the host the same way, or a certificate accepted from
    /// the address as typed is looked up under another key and asked
    /// for a second time.
    #[test]
    fn the_trust_key_reads_the_host_the_way_the_store_does() {
        let canonical = certificate_key("ssl://node.example.org:50002");
        assert_eq!(canonical, "node.example.org:50002");
        assert_eq!(certificate_key("SSL://Node.Example.ORG.:50002"), canonical);
        assert_eq!(certificate_key("node.example.org.:50002"), canonical);
        assert_eq!(certificate_key("ssl://NODE.EXAMPLE.ORG:50002"), canonical);
        // An IPv6 literal in its canonical spelling, keyed as before.
        assert_eq!(
            certificate_key("ssl://[2001:DB8:0:0::1]:50002"),
            "2001:db8::1:50002"
        );
        assert_eq!(certificate_key("[2001:db8::1]:50002"), "2001:db8::1:50002");
    }

    /// What a call fails with when the server answers with this error.
    fn answered(code: i64, message: &str) -> CallError {
        CallError::Refused {
            words: message.to_owned(),
            busy: out_of_budget(&json!({ "code": code, "message": message })),
        }
    }

    /// What an Electrum server answers a broadcast with is a refusal only
    /// when it is the node's verdict, in the forms of ElectrumX, Fulcrum,
    /// both electrs of Blockstream and mempool.space, and electrs; a
    /// server short of memory, one that finds the request too costly, a
    /// daemon it cannot reach, an answer that is not the protocol, a
    /// connection that fails, is the way there failing.
    #[test]
    fn a_refusal_is_told_from_a_failure_of_the_way_there() {
        for (code, message, words) in [
            (
                1,
                "the transaction was rejected by network rules.\n\nmin relay fee not met, 0 < 11\n[0200]",
                "min relay fee not met, 0 < 11",
            ),
            (
                2,
                "sendrawtransaction RPC error -26: min relay fee not met",
                "min relay fee not met",
            ),
            (
                -32603,
                r#"sendrawtransaction RPC error: {"code":-25,"message":"bad-txns-inputs-missingorspent"}"#,
                "bad-txns-inputs-missingorspent",
            ),
            (
                2,
                "Transaction outputs already in utxo set",
                "Transaction outputs already in utxo set",
            ),
        ] {
            let refused = answered(code, message);
            assert_eq!(
                sent_failure(refused),
                Failure::Refused(words.to_owned()),
                "{message}"
            );
        }
        for (code, message) in [
            (2, "response budget exhausted, retry later"),
            (-101, "excessive resource usage"),
            (
                2,
                "daemon error: DaemonError({'code': -28, 'message': 'Loading block index...'})",
            ),
            (2, "Daemon is unavailable: connection refused"),
            (1, "failed to broadcast transaction: connection refused"),
        ] {
            assert!(
                matches!(
                    sent_failure(answered(code, message)),
                    Failure::Unanswered(_)
                ),
                "{message}"
            );
        }
        let cut = CallError::Failed(Fault::outage("the connection was closed"));
        assert!(matches!(sent_failure(cut), Failure::Unanswered(_)));
        assert!(matches!(
            sent_failure(reads::unexpected()),
            Failure::Unanswered(_)
        ));
    }

    /// A coin is unknown only when the server says it has no such
    /// transaction, in the words of the servers there are; a server that
    /// refuses for another reason has said nothing of the coin.
    #[test]
    fn only_no_such_transaction_makes_a_coin_unknown() {
        for message in [
            "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.",
            "daemon error: DaemonError({'code': -5, 'message': 'No such mempool or blockchain transaction. Use gettransaction for wallet transactions.'})",
            "missing transaction",
            "tx not found",
        ] {
            assert!(no_such_transaction(&answered(1, message)), "{message}");
        }
        for message in [
            "response budget exhausted, retry later",
            "excessive resource usage",
        ] {
            assert!(!no_such_transaction(&answered(2, message)), "{message}");
        }
    }

    /// The standing of a sent transaction: a history the server turns
    /// down for want of memory is asked again, not passed over.
    #[tokio::test]
    async fn a_standing_asks_again_a_server_short_of_memory() {
        use crate::testkit::{FakeElectrum, nowhere, script, transaction};
        let server = FakeElectrum::start().await;
        let tx = transaction(&[nowhere(1, 0)], &[(&script(1), 1_000)]);
        server.set_history(&script(1), &[(tx.compute_txid(), 90)]);
        server
            .state
            .lock()
            .unwrap()
            .busy
            .insert("blockchain.scripthash.get_history", 1);
        let target = Target::new(format!("tcp://{}", server.address), None);
        let standing = tx_standing(
            &target,
            crate::network::Network::Signet,
            tx.compute_txid(),
            crate::chain::lookup_scripts(&tx),
            None,
        )
        .await
        .unwrap();
        assert_eq!(standing, (true, Some(90), 100));
    }

    /// The standing of a sent transaction takes no confirmation on the
    /// server's word: one claimed far above the tip it gave is a false
    /// proof, one a block or two above it waits for the next look.
    #[tokio::test]
    async fn a_standing_takes_no_confirmation_on_the_servers_word() {
        use crate::chain::proof::FALSE_PROOF;
        use crate::testkit::{FakeElectrum, nowhere, script, transaction};
        let server = FakeElectrum::start().await;
        let tx = transaction(&[nowhere(1, 0)], &[(&script(1), 1_000)]);
        let target = Target::new(format!("tcp://{}", server.address), None);
        let standing = |height: i64| {
            server.set_history(&script(1), &[(tx.compute_txid(), height)]);
            tx_standing(
                &target,
                crate::network::Network::Signet,
                tx.compute_txid(),
                crate::chain::lookup_scripts(&tx),
                None,
            )
        };
        assert_eq!(standing(102).await.unwrap(), (true, None, 100));
        assert_eq!(standing(200).await.unwrap_err(), FALSE_PROOF);
        assert_eq!(standing(90).await.unwrap(), (true, Some(90), 100));
    }
}
