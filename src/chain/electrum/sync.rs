//! A descriptor wallet read from an Electrum server, asking for no more
//! than the wallet lacks.
//!
//! The history of a script is a list of txids and heights, a few dozen
//! bytes each, and it is read for every script of the plan. What costs is
//! what follows, and the engine of BDK asked for all of it at every sync:
//! each transaction again, the transaction behind every coin each one
//! spends, and a header and a merkle proof per confirmation. Here:
//!
//! - A transaction the wallet holds is not asked for again. One it lacks
//!   is asked for once, and refused unless it hashes to its txid.
//! - A confirmation the wallet holds is taken as proven when the server
//!   puts the transaction at the same height and that block is still
//!   the one the server has there: below the last block both chains
//!   agree on, or among the latest blocks with the same hash. Anything
//!   else, a new confirmation or one moved by a reorganisation, is
//!   proven again, header and merkle branch.
//! - The coins a transaction spends are asked for only for a
//!   transaction the wallet lacked, and only those it cannot find in
//!   what it holds: they are what its fee is counted from.
//! - A history read on the server of a running live watch that does not
//!   hash to the status that server announced for the script, and
//!   leaves out a transaction the wallet holds there, is set aside
//!   unread ([`super::status`]).
//!
//! A script of the wallet's that a transaction read here pays, and that
//! the plan left out, is read in its turn ([`crate::chain::ours`]):
//! change spent since the last sync leads to the transaction spending it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use bdk_wallet::bitcoin::block::Header;
use bdk_wallet::bitcoin::{BlockHash, ScriptBuf, Transaction, Txid};
use bdk_wallet::chain::{BlockId, CheckPoint, ConfirmationBlockTime, TxUpdate};
use serde_json::json;

use super::reads::{self, Entry};
use super::rpc::{Connection, WINDOW};
use super::status::{Told, scripthash};
use crate::chain::proof::{chains_up_to, height};
use crate::chain::{
    FAR_BEHIND, Fault, Held, IMPOSSIBLE_TIP, Plan, Scan, Synced, TIP_LAG_MAX, UNWORKED_BLOCK,
    follows_far_below, has_proof_of_work, height_limit,
};
use crate::network::Network;

/// The fewest scripts asked for at once while walking a keychain, before
/// the cut to what completes the gap: see [`walk_batch`]. The most is
/// [`WINDOW`].
const BATCH: usize = 10;
/// The latest blocks read with the tip, as the engine of BDK reads them:
/// a reorganisation that deep is met without a request per block.
const CHAIN_SUFFIX: u32 = 8;

/// What a server whose chain shares no block with the wallet's is refused
/// with.
const NEVER_MEETS: &str = "the server's chain never meets the wallet's";

/// Runs a plan on an open connection, whose server just `announced` its
/// tip.
pub(crate) async fn run(
    connection: &mut Connection,
    announced: (u32, Header),
    plan: Plan,
) -> Result<Synced, Fault> {
    let Plan {
        network,
        tip,
        start_time,
        scripts,
        scans,
        stop_gap,
        mut held,
        told,
        ..
    } = plan;
    let mut ours = std::mem::take(&mut held.ours);
    let confirmed: BTreeSet<u32> = held
        .anchors
        .values()
        .map(|anchor| anchor.block_id.height)
        .collect();
    let chain = Chain::read(connection, announced, &tip, network, start_time, &confirmed).await?;
    let mut pass = Pass {
        held: &held,
        told: told.as_ref(),
        chain: &chain,
        start_time,
        update: TxUpdate::default(),
        wanted: Vec::new(),
        fetched: HashMap::new(),
        to_prove: Vec::new(),
        taken: HashSet::new(),
        orders: Vec::new(),
        set_aside: false,
    };
    pass.read(connection, &scripts).await?;
    let mut covered: HashSet<ScriptBuf> = scripts.into_iter().collect();

    let mut last_active = BTreeMap::new();
    let gap = (stop_gap as usize).max(1);
    for Scan {
        keychain,
        spks,
        revealed,
    } in scans
    {
        let mut spks = spks.peekable();
        let mut unused = 0usize;
        'scan: loop {
            // Up to the last address revealed, the batches are as long as
            // a routine sync's: it asks for every one of them already, so
            // the server learns nothing a short batch would keep from it.
            let size = match (revealed, spks.peek()) {
                (Some(last), Some((index, _))) if *index <= last => {
                    usize::try_from(last - index).map_or(WINDOW, |n| (n + 1).min(WINDOW))
                }
                _ => walk_batch(stop_gap, gap - unused),
            };
            let (indexes, batch): (Vec<u32>, Vec<ScriptBuf>) = spks.by_ref().take(size).unzip();
            if batch.is_empty() {
                break;
            }
            let histories = pass.read(connection, &batch).await?;
            // The transactions listed are read now rather than at the end:
            // whether a script was paid is theirs to say.
            pass.fetch_missing(connection).await?;
            covered.extend(batch.iter().cloned());
            for ((index, script), history) in indexes.into_iter().zip(&batch).zip(&histories) {
                // Set aside, it holds something the wallet holds: it is
                // used, the scan goes on past it, and the wallet reveals
                // it.
                let used = match history {
                    Some(history) => pass.paid(script, history),
                    None => true,
                };
                if used {
                    unused = 0;
                    last_active.insert(keychain, index);
                } else if revealed.is_some_and(|last| index <= last) {
                    unused = 0;
                } else {
                    unused = unused.saturating_add(1);
                    if unused >= gap {
                        break 'scan;
                    }
                }
            }
        }
    }

    // The scripts of the confirmations a reorganisation moved, read
    // whatever the plan: see [`Held::reorganised`].
    let moved = held.reorganised(chain.agreement, &covered);
    pass.read(connection, &moved).await?;
    covered.extend(moved);

    pass.fetch_missing(connection).await?;
    // Then the scripts the transactions read pay, and what those lead
    // to: each is read once, and the last link pays none unread.
    loop {
        let mut paid = ours.paid_by(&pass.update.txs);
        paid.retain(|script| covered.insert(script.clone()));
        if paid.is_empty() {
            break;
        }
        pass.read(connection, &paid).await?;
        pass.fetch_missing(connection).await?;
    }
    ours.reveal(&mut last_active);

    pass.prove(connection, network).await?;
    pass.fetch_prevouts(connection).await?;
    let tip = chain.update(&pass.update);
    Ok(Synced {
        update: bdk_wallet::Update {
            last_active_indices: last_active,
            tx_update: pass.update,
            chain: Some(tip),
        },
        orders: pass.orders,
        drop_above: chain.dropped,
        set_aside: pass.set_aside,
        tip_time: chain.tip_time,
    })
}

/// Requests per batch while walking a keychain: as many as the gap, so
/// that a walk that finds nothing past the last address used reads that
/// gap in one batch, as ElectrumX, which waits a second at the end of
/// each, would have it, within [`BATCH`] and [`WINDOW`]. Then cut to
/// the `missing` unused addresses that would complete the gap: every
/// script asked for is an address the server learns before it is used,
/// and the gap is how many the user lets it learn past the last one
/// used. A used address at the head of a batch costs one batch more.
fn walk_batch(stop_gap: u32, missing: usize) -> usize {
    usize::try_from(stop_gap)
        .unwrap_or(usize::MAX)
        .clamp(BATCH, WINDOW)
        .min(missing)
}

/// The server's chain against the wallet's.
struct Chain {
    /// The wallet's chain up to the last block both agree on, then the
    /// server's latest blocks.
    tip: CheckPoint,
    /// The server's hash at each height read: the latest blocks, and the
    /// ones read on the way down to the agreement.
    hashes: BTreeMap<u32, BlockHash>,
    /// Headers read, by height.
    headers: HashMap<u32, Header>,
    /// The height of the last block both chains agree on.
    agreement: u32,
    /// The wallet's blocks above this height are no chain's, and the
    /// chain of the update was built without them: see
    /// [`Synced::drop_above`].
    dropped: Option<u32>,
    /// The tip the server announced: no confirmation sits above it but
    /// for blocks that came in since ([`reads::tip_above`]).
    server_tip: u32,
    /// The time that tip carried when it was read.
    tip_time: u32,
}

impl Chain {
    /// The tip and the latest blocks, then the wallet's chain walked down
    /// to a block the server has too. A server behind the wallet leaves
    /// the wallet's chain as it is, once it is found on it all the same:
    /// a server whose chain never meets the wallet's, one of another
    /// network, is refused rather than read, or every transaction the
    /// wallet holds would look gone from the chain.
    ///
    /// The tip is a claim, refused past any height a chain of the
    /// network can have reached ([`height_limit`]); its height is proven
    /// by the coinbase of its block ([`reads::prove_height`]), and the latest
    /// blocks under it are checked ([`checked_suffix`]). The wallet's
    /// own blocks are read the same way: those past that height came
    /// from a server that made them up, and so did those far above the
    /// server's tip when that tip is fresh. They are left out of the
    /// walk, and dropped, confirmations and all; a server whose tip is
    /// old lags, and is refused ([`follows_far_below`]), `now` the
    /// device's clock.
    ///
    /// A block of the wallet that holds a confirmation, in `confirmed`,
    /// and that the server replaces below its latest blocks, is replaced
    /// on proof alone ([`prove_below_the_latest`]); any other the server
    /// replaces there, with a header that carries the work of its height
    /// ([`proven_in_place`]).
    async fn read(
        connection: &mut Connection,
        (height, announced): (u32, Header),
        local: &CheckPoint,
        network: Network,
        now: u64,
        confirmed: &BTreeSet<u32>,
    ) -> Result<Self, Fault> {
        let limit = height_limit(network, now);
        if height > limit {
            return Err(Fault::other(IMPOSSIBLE_TIP));
        }
        let proof = reads::prove_height(connection, network, height, &announced).await?;
        height::tip_proven(proof)?;
        let (local, dropped) =
            if local.height() > height.saturating_add(TIP_LAG_MAX) || local.height() > limit {
                let highest = local
                    .iter()
                    .map(|checkpoint| checkpoint.height())
                    .find(|at| *at <= limit)
                    .unwrap_or_default();
                if !follows_far_below(network, highest, height, announced.time, now) {
                    return Err(Fault::other(FAR_BEHIND));
                }
                let kept = local
                    .iter()
                    .find(|checkpoint| checkpoint.height() <= height)
                    .unwrap_or_else(|| local.clone());
                (kept, Some(height))
            } else {
                (local.clone(), None)
            };
        // The server's latest blocks, unless it is behind the wallet.
        let behind = height < local.height();
        let start = height.saturating_sub(CHAIN_SUFFIX - 1);
        let mut headers: HashMap<u32, Header> = HashMap::new();
        if !behind {
            let latest = reads::some_headers_from(connection, start, CHAIN_SUFFIX).await?;
            let latest = checked_suffix(network, start, height, &announced, latest)?;
            // Each the parent of the next up to the tip, whose height
            // holds: theirs hold too.
            height::remember(
                network,
                (start..).zip(latest.iter().map(Header::block_hash)),
            );
            headers.extend((start..).zip(latest));
        }
        let mut hashes: BTreeMap<u32, BlockHash> = headers
            .iter()
            .map(|(at, header)| (*at, header.block_hash()))
            .collect();
        let mut network_checked = false;
        let mut agreement = None;
        for checkpoint in local.iter().filter(|block| block.height() <= height) {
            let at = checkpoint.height();
            // A header read here, below the latest blocks, which were
            // checked already.
            let (hash, read) = match hashes.get(&at) {
                Some(hash) => (*hash, None),
                None => {
                    let header = reads::header_at(connection, at).await?;
                    let hash = header.block_hash();
                    hashes.insert(at, hash);
                    headers.insert(at, header);
                    (hash, Some(header))
                }
            };
            if hash == checkpoint.hash() {
                agreement = Some(checkpoint);
                break;
            }
            // Their chains disagree: a server of another network is told
            // now, rather than by a request for every block the wallet
            // holds down to the first.
            if !std::mem::replace(&mut network_checked, true) {
                reads::check_network(connection, network).await?;
            }
            if let Some(header) = read {
                proven_in_place(connection, network, at, &header).await?;
            }
        }
        let agreement = agreement.ok_or_else(|| Fault::other(NEVER_MEETS))?;
        let tip = if behind {
            local
        } else {
            // Every block of the wallet above the agreement is one the
            // server replaces; the lowest of those below the latest blocks
            // that holds a confirmation.
            let replaced = local
                .iter()
                .map(|checkpoint| checkpoint.height())
                .take_while(|at| *at > agreement.height())
                .filter(|at| *at < start && confirmed.contains(at))
                .last();
            if let Some(from) = replaced {
                prove_below_the_latest(connection, network, from, start, &hashes).await?;
            }
            agreement
                .clone()
                .extend(
                    hashes
                        .range(agreement.height() + 1..)
                        .map(|(&height, &hash)| BlockId { height, hash }),
                )
                .map_err(|_| Fault::other(NEVER_MEETS))?
        };
        Ok(Chain {
            tip,
            hashes,
            headers,
            agreement: agreement.height(),
            dropped,
            server_tip: height,
            tip_time: announced.time,
        })
    }

    /// Whether a confirmation the wallet holds still stands where the
    /// server puts the transaction.
    fn still_holds(&self, anchor: &ConfirmationBlockTime, height: u32) -> bool {
        if anchor.block_id.height != height {
            return false;
        }
        match self.hashes.get(&height) {
            Some(hash) => *hash == anchor.block_id.hash,
            None => height <= self.agreement,
        }
    }

    /// The chain of the update: a block per height a transaction
    /// confirmed at, below the tip, as the engine of BDK builds it.
    fn update(&self, update: &TxUpdate<ConfirmationBlockTime>) -> CheckPoint {
        let mut tip = self.tip.clone();
        for (anchor, _) in &update.anchors {
            let height = anchor.block_id.height;
            if tip.get(height).is_none() && height <= tip.height() {
                let hash = self
                    .hashes
                    .get(&height)
                    .copied()
                    .unwrap_or(anchor.block_id.hash);
                tip = tip.insert(BlockId { height, hash });
            }
        }
        tip
    }
}

/// The latest headers a server sent, from `start` up to its tip at
/// `height`, checked: one for each height, the extra ones dropped, each
/// the parent of the next, the last one the tip the server announced,
/// and each with the work its network asks for ([`has_proof_of_work`]).
/// They go into the wallet's chain as they are: a server that sends
/// fewer, or headers that do not chain to its tip, is refused.
fn checked_suffix(
    network: Network,
    start: u32,
    height: u32,
    tip: &Header,
    mut headers: Vec<Header>,
) -> Result<Vec<Header>, Fault> {
    let wanted = height.saturating_sub(start) as usize + 1;
    if headers.len() >= wanted {
        headers.truncate(wanted);
        let chained = headers
            .windows(2)
            .all(|pair| pair[1].prev_blockhash == pair[0].block_hash());
        let at_tip = headers
            .last()
            .is_some_and(|last| last.block_hash() == tip.block_hash());
        let worked = (start..)
            .zip(&headers)
            .all(|(at, header)| has_proof_of_work(network, at, header));
        if chained && at_tip && worked {
            return Ok(headers);
        }
    }
    Err(Fault::other("the server's latest blocks do not chain"))
}

/// Proves the server's blocks from `from` up to `start`, the first of
/// its latest blocks, checked already: a reorganisation that takes back
/// a confirmation the wallet proved at `from` ([`chains_up_to`]). The
/// hashes read on the way down must be those of the chain. Refused as
/// [`Fault::unproven_reorganisation`] otherwise, the server's refusal
/// to send the headers included.
async fn prove_below_the_latest(
    connection: &mut Connection,
    network: Network,
    from: u32,
    start: u32,
    hashes: &BTreeMap<u32, BlockHash>,
) -> Result<(), Fault> {
    let unproven = Fault::unproven_reorganisation;
    let top = *hashes.get(&start).ok_or_else(unproven)?;
    let count = start - from + 1;
    let mut read = reads::headers_from(connection, &[(from, count)]).await?;
    let headers = read.remove(&from).ok_or_else(unproven)?;
    if headers.len() as u32 != count || !chains_up_to(network, from, &headers, top) {
        return Err(unproven());
    }
    let agrees = (from..).zip(&headers).all(|(at, header)| {
        hashes
            .get(&at)
            .is_none_or(|read| *read == header.block_hash())
    });
    if !agrees {
        return Err(unproven());
    }
    Ok(())
}

/// Refuses a header the server puts at `at` in place of the wallet's
/// block without the work `network` asks for there
/// ([`has_proof_of_work`]), or without the proof that it is the block of
/// that very height ([`height::replacement_proven`]): it goes into the
/// wallet's chain as that block, a confirmation there or not.
async fn proven_in_place(
    connection: &mut Connection,
    network: Network,
    at: u32,
    header: &Header,
) -> Result<(), Fault> {
    if !has_proof_of_work(network, at, header) {
        return Err(Fault::other(UNWORKED_BLOCK));
    }
    let proof = reads::prove_height(connection, network, at, header).await?;
    height::replacement_proven(at, proof)
}

/// The update being put together.
struct Pass<'h> {
    held: &'h Held,
    told: Option<&'h Told>,
    chain: &'h Chain,
    start_time: u64,
    update: TxUpdate<ConfirmationBlockTime>,
    /// Transactions the wallet lacks, in the order they were met.
    wanted: Vec<Txid>,
    fetched: HashMap<Txid, Arc<Transaction>>,
    /// Confirmations to prove: txid and height.
    to_prove: Vec<(Txid, u32)>,
    /// Transactions already taken from another script.
    taken: HashSet<Txid>,
    /// Each history as the server listed it.
    orders: Vec<(ScriptBuf, Vec<(Txid, i32)>)>,
    /// Whether a history was set aside ([`reads::stood_by`]).
    set_aside: bool,
}

impl Pass<'_> {
    /// Reads and takes the history of each of `scripts`, and returns them
    /// in their order, `None` for one set aside ([`reads::stood_by`]).
    async fn read(
        &mut self,
        connection: &mut Connection,
        scripts: &[ScriptBuf],
    ) -> Result<Vec<Option<Vec<Entry>>>, Fault> {
        let params = scripts
            .iter()
            .map(|script| json!([scripthash(script)]))
            .collect();
        let listed = connection
            .each("blockchain.scripthash.get_history", params, |_, history| {
                history
            })
            .await?;
        let none = HashSet::new();
        let mut histories = Vec::with_capacity(scripts.len());
        for (script, history) in scripts.iter().zip(listed) {
            let facts = self.held.scripts.get(script);
            let expected = facts.map_or(&none, |facts| &facts.expected);
            let history = reads::stood_by(connection, self.told, expected, script, history).await?;
            match &history {
                Some(history) => self.take(script, history),
                None => self.set_aside = true,
            }
            histories.push(history);
        }
        Ok(histories)
    }

    /// Takes the history of one script.
    fn take(&mut self, script: &ScriptBuf, history: &[Entry]) {
        self.orders.push((
            script.clone(),
            history
                .iter()
                .map(|entry| (entry.tx_hash, entry.height))
                .collect(),
        ));
        if let Some(facts) = self.held.scripts.get(script) {
            let listed: HashSet<Txid> = history.iter().map(|entry| entry.tx_hash).collect();
            self.update.evicted_ats.extend(
                facts
                    .expected
                    .iter()
                    .filter(|txid| !listed.contains(*txid))
                    .map(|txid| (*txid, self.start_time)),
            );
        }
        for entry in history {
            let txid = entry.tx_hash;
            if !self.taken.insert(txid) {
                continue;
            }
            if !self.held.txs.contains_key(&txid) {
                self.wanted.push(txid);
            }
            match u32::try_from(entry.height) {
                // 0 and -1 are the mempool.
                Ok(height) if height > 0 => match self.held.anchors.get(&txid) {
                    Some(anchor) if self.chain.still_holds(anchor, height) => {}
                    _ => self.to_prove.push((txid, height)),
                },
                _ => {
                    self.update.seen_ats.insert((txid, self.start_time));
                }
            }
        }
    }

    /// Whether a script walked past what the wallet knows was paid: a
    /// transaction its history lists, held or read and so hashed to its
    /// txid, pays it, or the wallet already holds a transaction on it. A
    /// history the server lists is its word alone, and paying a script
    /// takes knowing it, where the server is only given its hash: a walk
    /// goes no further than what was paid, and the server learns of no
    /// more than the gap past the last address paid. The transactions
    /// listed are to be read first ([`Pass::fetch_missing`]).
    fn paid(&self, script: &ScriptBuf, history: &[Entry]) -> bool {
        self.held
            .scripts
            .get(script)
            .is_some_and(|facts| !facts.expected.is_empty())
            || history.iter().any(|entry| {
                self.held
                    .txs
                    .get(&entry.tx_hash)
                    .or_else(|| self.fetched.get(&entry.tx_hash))
                    .is_some_and(|tx| tx.output.iter().any(|out| out.script_pubkey == *script))
            })
    }

    /// Asks for the transactions the wallet lacks.
    async fn fetch_missing(&mut self, connection: &mut Connection) -> Result<(), Fault> {
        let wanted = std::mem::take(&mut self.wanted);
        let txs = reads::fetch_txs(connection, &wanted).await?;
        for (txid, tx) in wanted.into_iter().zip(txs) {
            let tx = Arc::new(tx);
            self.update.txs.push(tx.clone());
            self.fetched.insert(txid, tx);
        }
        Ok(())
    }

    /// Proves the confirmations the wallet does not hold: the header of
    /// each block, then what [`reads::prove`] makes of it. One that is
    /// unsure, or in a block that came in since the tip was read, leaves
    /// the transaction unconfirmed, as seen in the mempool now.
    async fn prove(&mut self, connection: &mut Connection, network: Network) -> Result<(), Fault> {
        let mut claimed = std::mem::take(&mut self.to_prove);
        let seen = claimed.iter().map(|(txid, _)| (*txid, self.start_time));
        let mut unproven: HashSet<(Txid, u64)> = seen.collect();
        let tip = reads::tip_above(connection, network, self.chain.server_tip, &claimed).await?;
        claimed.retain(|(_, height)| *height <= tip);
        let heights = claimed.iter().map(|(_, height)| *height).collect();
        let headers = reads::headers_at(connection, network, heights, &self.chain.headers).await?;
        for (txid, height, header) in reads::prove(connection, network, &claimed, &headers).await? {
            unproven.remove(&(txid, self.start_time));
            let anchor = ConfirmationBlockTime {
                block_id: BlockId {
                    height,
                    hash: header.block_hash(),
                },
                confirmation_time: u64::from(header.time),
            };
            self.update.anchors.insert((anchor, txid));
        }
        self.update.seen_ats.extend(unproven);
        Ok(())
    }

    /// Asks for the coins the new transactions spend that the wallet
    /// cannot find in what it holds.
    async fn fetch_prevouts(&mut self, connection: &mut Connection) -> Result<(), Fault> {
        let mut spent = Vec::new();
        let mut wanted = Vec::new();
        let mut asked = HashSet::new();
        for tx in self.fetched.values() {
            if tx.is_coinbase() {
                continue;
            }
            for input in &tx.input {
                let outpoint = input.previous_output;
                if self.held.txs.contains_key(&outpoint.txid)
                    || self.fetched.contains_key(&outpoint.txid)
                    || self.held.txouts.contains(&outpoint)
                {
                    continue;
                }
                spent.push(outpoint);
                if asked.insert(outpoint.txid) {
                    wanted.push(outpoint.txid);
                }
            }
        }
        let txs = reads::fetch_txs(connection, &wanted).await?;
        let previous: HashMap<Txid, Transaction> = wanted.into_iter().zip(txs).collect();
        for outpoint in spent {
            let txout = previous
                .get(&outpoint.txid)
                .and_then(|tx| tx.output.get(outpoint.vout as usize))
                .ok_or_else(|| Fault::other(format!("the coin {outpoint} does not exist")))?;
            self.update.txouts.insert(outpoint, txout.clone());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::block::{Header, Version};
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::{CompactTarget, TxMerkleNode};

    use super::*;

    /// Headers on top of one another, from a parent of none.
    fn headers(count: u32) -> Vec<Header> {
        let mut chain: Vec<Header> = Vec::new();
        for at in 0..count {
            chain.push(Header {
                version: Version::TWO,
                prev_blockhash: chain
                    .last()
                    .map_or_else(BlockHash::all_zeros, Header::block_hash),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 1_700_000_000 + at,
                bits: CompactTarget::from_consensus(0x1e03_77ae),
                nonce: 0,
            });
        }
        chain
    }

    /// The latest headers are taken only as a chain that ends at the tip
    /// the server announced; extra ones are dropped, and missing ones,
    /// one that does not follow the one before, or a tip of another
    /// chain, refuse the server.
    #[test]
    fn the_latest_headers_must_chain_to_the_tip() {
        let chain = headers(8);
        let tip = chain[7];
        let suffix = checked_suffix(Network::Signet, 92, 99, &tip, chain.clone()).unwrap();
        assert_eq!(suffix.len(), 8);
        let mut longer = chain.clone();
        longer.extend(headers(3));
        assert_eq!(
            checked_suffix(Network::Signet, 92, 99, &tip, longer).unwrap(),
            chain
        );
        assert!(checked_suffix(Network::Signet, 92, 99, &tip, chain[..7].to_vec()).is_err());
        let mut broken = chain.clone();
        broken[4].prev_blockhash = BlockHash::all_zeros();
        assert!(checked_suffix(Network::Signet, 92, 99, &tip, broken).is_err());
        assert!(checked_suffix(Network::Signet, 92, 99, &chain[6], chain.clone()).is_err());
        // On mainnet, none of them was mined.
        assert!(checked_suffix(Network::Mainnet, 92, 99, &tip, chain).is_err());
    }
}
