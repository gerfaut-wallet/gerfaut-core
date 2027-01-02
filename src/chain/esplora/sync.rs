//! A descriptor wallet read from an Esplora server, asking for no more
//! than the wallet lacks.
//!
//! An Esplora server lists the history of a script in pages, newest
//! first: every unconfirmed transaction and the 25 latest confirmed ones,
//! then 25 at a time. Each comes whole, with the coins it spends, so a
//! page weighs tens of kilobytes where the list of its txids would weigh
//! one. Read from the top every time, as the engine of BDK reads it, the
//! history of a busy wallet cost megabytes at each sync.
//!
//! Here each script is read the way the plan asks:
//!
//! - Its counters first (`/scripthash/:hash`, a few hundred bytes). A
//!   [`Reading::Checked`] plan compares them with what the wallet holds
//!   for the script and reads nothing more when they agree: nothing
//!   arrived, left the mempool or confirmed there.
//! - Then its pages, down to the first transaction the wallet already
//!   holds confirmed in the same block, and no further once what the
//!   wallet holds and what was read together make up the count the
//!   server gave: nothing older is missing. The first page lists every
//!   unconfirmed transaction, so a replacement or an eviction is seen
//!   whatever page the reading stops at.
//!
//! A transaction the wallet holds is not taken again, only where it now
//! stands. The keychains walked past what the wallet knows are read
//! whole, as before: those scripts are empty, or new to the wallet. So
//! is a script of the wallet's that a transaction read here pays, and
//! that the plan left out ([`crate::chain::ours`]): change spent since
//! the last sync leads to the transaction spending it.
//!
//! A confirmation the wallet does not hold in the same block is proven
//! before it is taken ([`prove`]): its merkle branch, and the header of
//! its block, both from the server that listed it, as an Electrum
//! server's are. Two requests for the first confirmation of a block, one
//! for each other one in it; none for a confirmation the wallet holds.
//! One in the first years of the chain is chained to its mark too
//! ([`read_chains`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use super::api::{ScriptHashStats, TxStatus};
use bdk_wallet::bitcoin::block::{Header, Version};
use bdk_wallet::bitcoin::consensus::encode::deserialize_hex;
use bdk_wallet::bitcoin::hashes::{Hash, sha256};
use bdk_wallet::bitcoin::{
    BlockHash, CompactTarget, OutPoint, ScriptBuf, Transaction, TxMerkleNode, TxOut, Txid,
};
use bdk_wallet::chain::{BlockId, CheckPoint, ConfirmationBlockTime, TxUpdate};
use futures_util::future::try_join_all;

use super::page::PageTx;
use super::{Client, Counts, PAGE, PARALLEL_REQUESTS};
use crate::chain::address::SPENDS_LOOKED_UP;
use crate::chain::ours::Ours;
use crate::chain::proof::{
    Branch, HeaderReads, Proof, above_the_tip, chain_to_mark, chained, chains_up_to,
    check_confirmation, esplora_chains, height, recheck, work_proves,
};
use crate::chain::{
    BEHIND, CHAIN_MOVED, FAR_BEHIND, Fault, Held, IMPOSSIBLE_TIP, Plan, Reading, Scan, ScriptFacts,
    Synced, TIP_LAG_MAX, UNWORKED_BLOCK, follows_far_below, has_proof_of_work, height_limit,
};
use crate::network::Network;
/// Pages read of one script at most: 10,000 confirmed transactions. A
/// server that keeps listing new ones past that is refused rather than
/// read on until the deadline, holding every page in memory.
const MAX_PAGES: usize = 400;

/// Latest blocks kept of what a server lists: the ten Esplora lists.
const LATEST: usize = 10;

/// Blocks Esplora lists a request, down from the height asked
/// (`/blocks/:height`): ten on Blockstream's electrs and on mempool's,
/// whose limit an operator may lower.
const BLOCKS_PER_REQUEST: u32 = 10;

/// Requests one proving of confirmations may spend chaining them to
/// their marks ([`crate::chain::proof::esplora_chains`]): some sixty
/// runs at worst, a hundred on average, about what the first sync of a
/// wallet of a few dozen addresses costs. A confirmation whose run does
/// not fit is left unconfirmed, and the next sync goes on, the runs read
/// being kept for the session.
const CHAIN_REQUESTS_MAX: u32 = 404;

/// A block as Esplora sums it up: its height, and every field of its
/// header, which make its hash.
#[derive(serde::Deserialize)]
struct Block {
    id: BlockHash,
    height: u32,
    version: u32,
    timestamp: u32,
    bits: u32,
    nonce: u32,
    merkle_root: TxMerkleNode,
    /// `None` for the genesis block alone.
    #[serde(default)]
    previousblockhash: Option<BlockHash>,
}

impl Block {
    /// The header the summary spells out. Its hash is the block's only
    /// if the summary told the truth: [`Block::id`] is a claim.
    fn header(&self) -> Header {
        Header {
            version: Version::from_consensus(self.version as i32),
            prev_blockhash: self.previousblockhash.unwrap_or_else(BlockHash::all_zeros),
            merkle_root: self.merkle_root,
            time: self.timestamp,
            bits: CompactTarget::from_consensus(self.bits),
            nonce: self.nonce,
        }
    }
}

/// A transaction a history lists: where it stands, and, when the wallet
/// lacks it, the transaction and the coins it spends. What the wallet
/// holds already is not kept.
struct Listed {
    txid: Txid,
    status: TxStatus,
    whole: Option<(Transaction, Vec<(OutPoint, TxOut)>)>,
}

/// A page as the engine keeps it: see [`Listed`]. What it keeps counts
/// against what the sync may keep.
fn listed(client: &Client, page: Vec<PageTx>, held: &Held) -> Result<Vec<Listed>, Fault> {
    page.into_iter()
        .map(|tx| {
            let whole = if held.txs.contains_key(&tx.txid) {
                None
            } else {
                let whole = tx.to_tx();
                // The txid commits to the transaction: one that does not
                // hash to it is not the one listed.
                if whole.compute_txid() != tx.txid {
                    return Err(Fault::other(
                        "the server answered with another transaction than the one it listed",
                    ));
                }
                let prevouts: Vec<(OutPoint, TxOut)> = tx.prevouts().collect();
                let spent: usize = prevouts
                    .iter()
                    .map(|(_, out)| 44 + out.script_pubkey.len())
                    .sum();
                client.keep(whole.total_size().saturating_add(spent))?;
                Some((whole, prevouts))
            };
            Ok(Listed {
                txid: tx.txid,
                status: tx.status,
                whole,
            })
        })
        .collect()
}

/// What was read of one script.
#[derive(Default)]
struct Read {
    txs: Vec<Listed>,
    /// Transactions the wallet expected there that the server no longer
    /// lists.
    evicted: Vec<Txid>,
    /// Spends the server left off its list were not all looked up.
    cut: bool,
}

/// Whether a script walked past what the wallet knows was paid: a
/// transaction listed for it, which hashes to its txid, pays it, or the
/// wallet already holds a transaction on it. A history the server lists,
/// or counters it gives, are its word alone, and paying a script takes
/// knowing it, where the server is only given its hash: a walk goes no
/// further than what was paid, and the server learns of no more than the
/// gap past the last address paid.
fn paid(script: &ScriptBuf, read: &Read, held: &Held) -> bool {
    held.scripts
        .get(script)
        .is_some_and(|facts| !facts.expected.is_empty())
        || read.txs.iter().any(|listed| {
            let tx = match &listed.whole {
                Some((tx, _)) => Some(tx),
                None => held.txs.get(&listed.txid).map(|tx| tx.as_ref()),
            };
            tx.is_some_and(|tx| tx.output.iter().any(|out| out.script_pubkey == *script))
        })
}

/// Runs a plan against one instance.
pub(crate) async fn run(client: &Client, plan: Plan) -> Result<Synced, Fault> {
    let Plan {
        network,
        tip,
        start_time,
        scripts,
        scans,
        stop_gap,
        reading,
        mut held,
        // Esplora gives no status to check a history against.
        told: _,
    } = plan;
    let mut ours = std::mem::take(&mut held.ours);
    // Before any history, and so never past it: the tip of the answer
    // is what the wallet counts itself synced up to.
    let limit = height_limit(network, start_time);
    let (latest, tip_header) = latest_blocks(client, network, limit).await?;
    let server_tip = latest.keys().next_back().copied().unwrap_or_default();
    // The wallet's blocks past any height a chain can have reached, or
    // far above a fresh tip of the server's, came from a server that
    // made them up: left out of the walk, and dropped, confirmations and
    // all (see [`Synced::drop_above`]). A server whose tip is old lags,
    // and is refused ([`follows_far_below`]).
    let confirmed: BTreeSet<u32> = held
        .anchors
        .values()
        .map(|anchor| anchor.block_id.height)
        .collect();
    let (tip, dropped) =
        if tip.height() > server_tip.saturating_add(TIP_LAG_MAX) || tip.height() > limit {
            let highest = tip
                .iter()
                .map(|checkpoint| checkpoint.height())
                .find(|at| *at <= limit)
                .unwrap_or_default();
            if !follows_far_below(network, highest, server_tip, tip_header.time, start_time) {
                return Err(Fault::other(FAR_BEHIND));
            }
            let kept = tip
                .iter()
                .find(|checkpoint| checkpoint.height() <= server_tip)
                .unwrap_or_else(|| tip.clone());
            (kept, Some(server_tip))
        } else {
            (tip, None)
        };
    let meeting = Meeting::find(client, network, &latest, &tip).await?;
    // A server behind the wallet that disagrees with it below its tip
    // has an update built without the wallet's blocks above that tip,
    // which the engine of BDK then takes out: a confirmation there is
    // one the server has no block to prove.
    if dropped.is_none()
        && meeting.ahead.is_none()
        && confirmed.iter().any(|height| *height > server_tip)
    {
        return Err(Fault::other(BEHIND));
    }
    meeting.prove(client, network, &latest, &confirmed).await?;
    let mut found = Found::new(start_time);

    let mut covered: HashSet<ScriptBuf> = scripts.iter().cloned().collect();
    for batch in scripts.chunks(PARALLEL_REQUESTS) {
        let mut reads = Vec::with_capacity(batch.len());
        for script in batch {
            reads.push(read_script(client, script, &held, reading, meeting.height));
        }
        for read in try_join_all(reads).await? {
            found.take(read);
        }
    }

    let mut last_active = BTreeMap::new();
    // Never more requests at a time than the unused addresses that would
    // complete the gap: the server learns of no more than the gap past
    // the last address used.
    let gap = (stop_gap as usize).max(1);
    for Scan {
        keychain,
        mut spks,
        revealed,
    } in scans
    {
        let mut unused = 0usize;
        loop {
            let batch: Vec<(u32, ScriptBuf)> = spks
                .by_ref()
                .take(PARALLEL_REQUESTS.min(gap - unused))
                .collect();
            if batch.is_empty() {
                break;
            }
            let mut reads = Vec::with_capacity(batch.len());
            for (_, script) in &batch {
                reads.push(read_scanned(client, script, &held, meeting.height));
                covered.insert(script.clone());
            }
            for ((index, script), read) in batch.iter().zip(try_join_all(reads).await?) {
                if paid(script, &read, &held) {
                    unused = 0;
                    last_active.insert(keychain, *index);
                } else if revealed.is_some_and(|last| *index <= last) {
                    unused = 0;
                } else {
                    unused = unused.saturating_add(1);
                }
                found.take(read);
            }
            if unused >= gap {
                break;
            }
        }
    }

    // The scripts of the confirmations a reorganisation moved, read
    // whatever the plan: see [`Held::reorganised`].
    let moved = held.reorganised(meeting.height, &covered);
    for batch in moved.chunks(PARALLEL_REQUESTS) {
        let mut reads = Vec::with_capacity(batch.len());
        for script in batch {
            reads.push(read_script(
                client,
                script,
                &held,
                Reading::Complete,
                meeting.height,
            ));
        }
        for read in try_join_all(reads).await? {
            found.take(read);
        }
    }
    covered.extend(moved);

    // Then the scripts the transactions read pay, and what those lead
    // to: each is read once, and the last link pays none unread.
    loop {
        let mut paid = ours.paid_by(&found.update.txs);
        paid.retain(|script| covered.insert(script.clone()));
        if paid.is_empty() {
            break;
        }
        for batch in paid.chunks(PARALLEL_REQUESTS) {
            let mut reads = Vec::with_capacity(batch.len());
            for script in batch {
                reads.push(read_scanned(client, script, &held, meeting.height));
            }
            for read in try_join_all(reads).await? {
                found.take(read);
            }
        }
    }
    ours.reveal(&mut last_active);

    let set_aside = found.cut;
    let mut update = found.update;
    check_spent(client, &held, &ours, &covered, &update).await?;
    prove(client, network, server_tip, &held, start_time, &mut update).await?;
    let chain = meeting.chain(&latest, &update.anchors)?;
    Ok(Synced {
        update: bdk_wallet::Update {
            last_active_indices: last_active,
            tx_update: update,
            chain: Some(chain),
        },
        orders: Vec::new(),
        drop_above: dropped,
        set_aside,
        tip_time: tip_header.time,
    })
}

/// The path of a script on the server: SHA-256 of the script, in the
/// order it was computed (Electrum reverses it, Esplora does not).
pub(crate) fn script_path(script: &ScriptBuf) -> String {
    format!("/scripthash/{:x}", sha256::Hash::hash(script.as_bytes()))
}

/// One script of the plan: its counters, then what they call for.
///
/// Counters that agree with what the wallet holds say nothing arrived,
/// left or confirmed there, and nothing more is read, with two
/// exceptions. A script holding a confirmation in a block the server no
/// longer has is read, a reorganisation having moved it; and a
/// [`Reading::Complete`] plan lists the unconfirmed transactions of a
/// script that has some, a replacement paying the same amount to the
/// same script leaving the counters as they were.
async fn read_script(
    client: &Client,
    script: &ScriptBuf,
    held: &Held,
    reading: Reading,
    agreed_up_to: u32,
) -> Result<Read, Fault> {
    let stats: ScriptHashStats = client.get_json(&script_path(script)).await?;
    let facts = held.scripts.get(script).cloned().unwrap_or_default();
    let reorganised = facts.confirmed.iter().any(|txid| {
        held.anchors
            .get(txid)
            .is_some_and(|anchor| anchor.block_id.height > agreed_up_to)
    });
    if Counts::of(&stats) == facts.counts && !reorganised {
        if reading == Reading::Checked || stats.mempool_stats.tx_count == 0 {
            return Ok(Read::default());
        }
        let path = format!("{}/txs/mempool", script_path(script));
        let txs = listed(client, client.get_page(&path).await?, held)?;
        let listed_mempool = txs.len();
        let mut read = Read {
            txs,
            ..Read::default()
        };
        read.evicted = evicted(&read, &facts, &stats, listed_mempool, false);
        return Ok(read);
    }
    let (mut read, listed_mempool, whole) =
        read_pages_down_to(client, script, held, Some((&facts, &stats))).await?;
    read.evicted = evicted(&read, &facts, &stats, listed_mempool, whole);
    if (listed_mempool as u64) < u64::from(stats.mempool_stats.tx_count) {
        read_hidden_spends(client, script, held, &facts, &mut read).await?;
    }
    Ok(read)
}

/// A script of a keychain walked past what the wallet knows, or found
/// paid outside the plan: one the wallet already holds, in a rescan, as
/// a script of the plan is read; any other, every page, it being empty
/// or new to the wallet.
async fn read_scanned(
    client: &Client,
    script: &ScriptBuf,
    held: &Held,
    agreed_up_to: u32,
) -> Result<Read, Fault> {
    if held.scripts.contains_key(script) {
        return read_script(client, script, held, Reading::Complete, agreed_up_to).await;
    }
    let (mut read, listed_mempool, _) = read_pages_down_to(client, script, held, None).await?;
    if listed_mempool >= MEMPOOL_PAGE {
        read_hidden_spends(client, script, held, &ScriptFacts::default(), &mut read).await?;
    }
    Ok(read)
}

/// Unconfirmed transactions an Esplora server lists of a script, at most:
/// there is no page after them.
const MEMPOOL_PAGE: usize = 50;

/// Reads the spends of the script's coins that the server left off its
/// list, too many unconfirmed transactions being on the script: each coin
/// the wallet holds there or this reading found, and that nothing read
/// spends, is asked for (`/tx/:txid/outspend/:vout`), and the transaction
/// that spends it read. Without them a coin spent whole would still count
/// in the balance. The reading is said cut when there are more coins than
/// [`SPENDS_LOOKED_UP`], or when the server cannot say of one.
async fn read_hidden_spends(
    client: &Client,
    script: &ScriptBuf,
    held: &Held,
    facts: &ScriptFacts,
    read: &mut Read,
) -> Result<(), Fault> {
    let mut coins: BTreeSet<OutPoint> = facts.unspent.iter().copied().collect();
    let mut spent: HashSet<OutPoint> = HashSet::new();
    for listed in &read.txs {
        let tx = match (&listed.whole, held.txs.get(&listed.txid)) {
            (Some((tx, _)), _) => tx,
            (None, Some(tx)) => tx.as_ref(),
            (None, None) => continue,
        };
        spent.extend(tx.input.iter().map(|input| input.previous_output));
        coins.extend(
            tx.output
                .iter()
                .zip(0..)
                .filter(|(output, _)| output.script_pubkey == *script)
                .map(|(_, vout)| OutPoint::new(listed.txid, vout)),
        );
    }
    let coins: Vec<OutPoint> = coins
        .into_iter()
        .filter(|coin| !spent.contains(coin))
        .collect();
    read.cut = coins.len() > SPENDS_LOOKED_UP;
    for batch in coins[..coins.len().min(SPENDS_LOOKED_UP)].chunks(PARALLEL_REQUESTS) {
        let statuses = try_join_all(
            batch
                .iter()
                .map(|coin| client.output_status(&coin.txid, coin.vout)),
        )
        .await?;
        for (coin, status) in batch.iter().zip(statuses) {
            let spender = match status {
                Some(status) if !status.spent => continue,
                Some(status) => status.txid,
                None => None,
            };
            let Some(spender) = spender else {
                read.cut = true;
                continue;
            };
            if read.txs.iter().any(|tx| tx.txid == spender) {
                continue;
            }
            match client.spender(&spender, coin).await? {
                Some(tx) => read.txs.extend(listed(client, vec![tx], held)?),
                None => read.cut = true,
            }
        }
    }
    Ok(())
}

/// Reads the pages of a script, newest first: every page, or with
/// `known`, down to what the wallet holds, as [`enough`] decides. Also
/// says how many unconfirmed transactions the first page listed, and
/// whether the pages were read to the end.
async fn read_pages_down_to(
    client: &Client,
    script: &ScriptBuf,
    held: &Held,
    known: Option<(&ScriptFacts, &ScriptHashStats)>,
) -> Result<(Read, usize, bool), Fault> {
    let base = format!("{}/txs", script_path(script));
    let mut txs: Vec<Listed> = Vec::new();
    let mut after: Option<Txid> = None;
    let mut listed_mempool = 0usize;
    let mut whole = false;
    for pages in 1.. {
        if pages > MAX_PAGES {
            return Err(Fault::other(format!(
                "the server lists more than {} transactions for one address",
                MAX_PAGES * PAGE
            )));
        }
        let path = match after {
            Some(txid) => format!("{base}/chain/{txid}"),
            None => base.clone(),
        };
        let page = listed(client, client.get_page(&path).await?, held)?;
        let confirmed = page.iter().filter(|tx| tx.status.confirmed).count();
        if after.is_none() {
            listed_mempool = page.len() - confirmed;
        }
        let next = page
            .iter()
            .rev()
            .find(|tx| tx.status.confirmed)
            .map(|tx| tx.txid);
        txs.extend(page);
        if confirmed < PAGE || next.is_none() || next == after {
            whole = true;
            break;
        }
        if let Some((facts, stats)) = known
            && enough(&txs, facts, held, stats)
        {
            break;
        }
        after = next;
    }
    Ok((
        Read {
            txs,
            ..Read::default()
        },
        listed_mempool,
        whole,
    ))
}

/// The transactions the wallet expected on a script that the server no
/// longer lists: they left the mempool, or a reorganisation took them
/// out of the chain.
fn evicted(
    read: &Read,
    facts: &ScriptFacts,
    stats: &ScriptHashStats,
    listed_mempool: usize,
    whole: bool,
) -> Vec<Txid> {
    // A server lists 50 unconfirmed transactions at most: past that, one
    // missing from the list may only have been left off it.
    if (listed_mempool as u64) < u64::from(stats.mempool_stats.tx_count) {
        return Vec::new();
    }
    let listed: HashSet<Txid> = read.txs.iter().map(|tx| tx.txid).collect();
    facts
        .expected
        .iter()
        // Read to the end, the whole history is there. Otherwise only
        // what the wallet holds unconfirmed must be: the rest sits
        // below where the reading stopped.
        .filter(|txid| whole || !facts.confirmed.contains(*txid))
        .filter(|txid| !listed.contains(*txid))
        .copied()
        .collect()
}

/// Whether the pages read so far leave nothing out: every transaction
/// the wallet holds unconfirmed on the script is listed, the reading has
/// reached one it holds confirmed in the same block, and what it holds
/// and what was read together make up the server's count.
fn enough(txs: &[Listed], facts: &ScriptFacts, held: &Held, stats: &ScriptHashStats) -> bool {
    let listed: HashSet<Txid> = txs.iter().map(|tx| tx.txid).collect();
    let pending = facts
        .expected
        .iter()
        .filter(|txid| !facts.confirmed.contains(*txid));
    if pending.clone().any(|txid| !listed.contains(txid)) {
        return false;
    }
    let reached = txs.iter().any(|tx| {
        tx.status.confirmed
            && facts.confirmed.contains(&tx.txid)
            && held
                .anchors
                .get(&tx.txid)
                .is_some_and(|anchor| Some(anchor.block_id.hash) == tx.status.block_hash)
    });
    if !reached {
        return false;
    }
    let read_confirmed: HashSet<Txid> = txs
        .iter()
        .filter(|tx| tx.status.confirmed)
        .map(|tx| tx.txid)
        .collect();
    let covered = facts.confirmed.union(&read_confirmed).count();
    covered as u64 >= u64::from(stats.chain_stats.tx_count)
}

/// Refuses a server that says a coin a new transaction spends is other
/// than what the transaction that pays it pays ([`COIN_NOT_PAID`]):
/// transactions hash to their txids, the coins Esplora attaches to each
/// input do not. The transaction that pays it is the one the wallet
/// holds or this sync read.
///
/// A coin said to be the wallet's, on a script the wallet counts as its
/// own or this sync read, is the wallet's only once the transaction that pays it is
/// in hand: when neither holds it, it is asked for (`/tx/:txid/raw`), and
/// one the server does not have, or that does not pay the coin, refuses
/// the server. What a transaction spends of the wallet, and so what it
/// sends, is the word of the transaction that paid it. An honest server lists that transaction in the history of
/// the script it pays, which the sync reads: it is asked for only when it
/// came in after that history was read.
///
/// The coins of others whose transaction neither holds are the server's
/// word still, as they are for a watched address: they make the fee
/// shown, and the facts read of an input. Reading each of their
/// transactions would prove them: a request for each payer's
/// transaction, a third more requests for the first sync of a wallet of
/// twenty addresses paid twice each (122 requests, measured against a
/// server of the tests), 42 per cent more for one of a hundred addresses
/// paid five times each (1,202), as much again for each other coin a
/// payer spends, and every byte of those transactions, for figures that
/// do not move the balance.
async fn check_spent(
    client: &Client,
    held: &Held,
    ours: &Ours,
    covered: &HashSet<ScriptBuf>,
    update: &TxUpdate<ConfirmationBlockTime>,
) -> Result<(), Fault> {
    let read: HashMap<Txid, &Transaction> = update
        .txs
        .iter()
        .map(|tx| (tx.compute_txid(), tx.as_ref()))
        .collect();
    let mut unpaid: BTreeMap<Txid, Vec<(u32, &TxOut)>> = BTreeMap::new();
    for (outpoint, said) in &update.txouts {
        let paying = held
            .txs
            .get(&outpoint.txid)
            .map(|tx| tx.as_ref())
            .or_else(|| read.get(&outpoint.txid).copied());
        match paying {
            Some(paying) => {
                if paying.output.get(outpoint.vout as usize) != Some(said) {
                    return Err(Fault::coin_not_paid());
                }
            }
            None if covered.contains(&said.script_pubkey)
                || ours.contains(&said.script_pubkey)
                || held.scripts.contains_key(&said.script_pubkey) =>
            {
                unpaid
                    .entry(outpoint.txid)
                    .or_default()
                    .push((outpoint.vout, said));
            }
            None => {}
        }
    }
    let unpaid: Vec<(Txid, Vec<(u32, &TxOut)>)> = unpaid.into_iter().collect();
    for batch in unpaid.chunks(PARALLEL_REQUESTS) {
        let paying = try_join_all(batch.iter().map(|(txid, _)| client.tx(txid))).await?;
        for ((txid, coins), paying) in batch.iter().zip(paying) {
            let Some(paying) = paying.filter(|tx| tx.compute_txid() == *txid) else {
                return Err(Fault::coin_not_paid());
            };
            if coins
                .iter()
                .any(|(vout, said)| paying.output.get(*vout as usize) != Some(*said))
            {
                return Err(Fault::coin_not_paid());
            }
        }
    }
    Ok(())
}

/// The update being put together.
struct Found {
    start_time: u64,
    update: TxUpdate<ConfirmationBlockTime>,
    taken: HashSet<Txid>,
    /// One of the scripts was not read whole: see [`Read::cut`].
    cut: bool,
}

impl Found {
    fn new(start_time: u64) -> Self {
        Found {
            start_time,
            update: TxUpdate::default(),
            taken: HashSet::new(),
            cut: false,
        }
    }

    /// Takes what was read of one script: where each transaction stands,
    /// the ones the wallet lacks with the coins they spend, and what left
    /// the mempool.
    fn take(&mut self, read: Read) {
        self.cut |= read.cut;
        for tx in read.txs {
            let txid = tx.txid;
            if !self.taken.insert(txid) {
                continue;
            }
            match (
                tx.status.block_height,
                tx.status.block_hash,
                tx.status.block_time,
            ) {
                (Some(height), Some(hash), Some(time)) if tx.status.confirmed => {
                    self.update.anchors.insert((
                        ConfirmationBlockTime {
                            block_id: BlockId { height, hash },
                            confirmation_time: time,
                        },
                        txid,
                    ));
                }
                _ => {
                    self.update.seen_ats.insert((txid, self.start_time));
                }
            }
            let Some((whole, prevouts)) = tx.whole else {
                continue;
            };
            self.update.txouts.extend(prevouts);
            self.update.txs.push(Arc::new(whole));
        }
        self.update
            .evicted_ats
            .extend(read.evicted.into_iter().map(|txid| (txid, self.start_time)));
    }
}

/// Proves the confirmations of `update` the wallet does not hold in the
/// same block ([`prove_confirmations`]). One proven takes the time of its
/// block's header; one unsure is taken as unconfirmed, as the server's
/// word alone is; a false one refuses the server. One the wallet holds in
/// the same block keeps the time it holds, proven when it was taken: the
/// time the server lists it with is its word, and the engine keeps the
/// earliest of two times for one block, for good.
async fn prove(
    client: &Client,
    network: Network,
    tip: u32,
    held: &Held,
    start_time: u64,
    update: &mut TxUpdate<ConfirmationBlockTime>,
) -> Result<(), Fault> {
    let retimed: Vec<(ConfirmationBlockTime, Txid, ConfirmationBlockTime)> = update
        .anchors
        .iter()
        .filter_map(|(anchor, txid)| {
            let kept = held.anchors.get(txid)?;
            (kept.block_id == anchor.block_id && kept != anchor).then_some((*anchor, *txid, *kept))
        })
        .collect();
    for (listed, txid, kept) in retimed {
        update.anchors.remove(&(listed, txid));
        update.anchors.insert((kept, txid));
    }
    let new: Vec<(ConfirmationBlockTime, Txid)> = update
        .anchors
        .iter()
        .filter(|(anchor, txid)| {
            held.anchors
                .get(txid)
                .is_none_or(|held| held.block_id != anchor.block_id)
        })
        .copied()
        .collect();
    let claimed: Vec<(Txid, BlockId)> = new
        .iter()
        .map(|(anchor, txid)| (*txid, anchor.block_id))
        .collect();
    let times = prove_confirmations(client, network, tip, &claimed).await?;
    for ((anchor, txid), time) in new.into_iter().zip(times) {
        update.anchors.remove(&(anchor, txid));
        match time {
            Some(time) => {
                update.anchors.insert((
                    ConfirmationBlockTime {
                        confirmation_time: time,
                        ..anchor
                    },
                    txid,
                ));
            }
            None => {
                update.seen_ats.insert((txid, start_time));
            }
        }
    }
    Ok(())
}

/// Proves that each transaction of `claimed` confirmed in the block it
/// names: its merkle branch (`/tx/:txid/merkle-proof`) against the header
/// of that block (`/block/:hash/header`), which must be the block named
/// and is read once however many of them it holds
/// ([`check_confirmation`]). Gives, for each, the time of its block once
/// proven, `None` when the proof is unsure, or when the server has no
/// branch or no header for it, as when a block came in since it listed
/// it. A proof that does not hold refuses the server ([`crate::chain::proof::FALSE_PROOF`]),
/// and so does a header that is not the block named. A sound branch into
/// another block has the block at its height read again ([`recheck`]):
/// one that replaced the block named leaves the confirmation unsure. One
/// above `tip`, the tip the server gave before, is weighed by
/// [`above_the_tip`] without a request.
///
/// A confirmation in one of the first periods of the chain, whose
/// header costs next to nothing to forge, is chained to the mark that
/// follows it ([`read_chains`]). One later on stands on its
/// header's work, as Esplora sends headers ten at a time and chaining
/// them all would cost more requests than the rest of the sync (see
/// [`crate::chain::proof`]), and on its block's coinbase for its height
/// ([`prove_height`]): three requests a block, once a session.
pub(crate) async fn prove_confirmations(
    client: &Client,
    network: Network,
    tip: u32,
    claimed: &[(Txid, BlockId)],
) -> Result<Vec<Option<u64>>, Fault> {
    let too_high = |tip: u32| {
        claimed
            .iter()
            .any(|(_, block)| above_the_tip(block.height, tip) == Some(Proof::False))
    };
    // A long sync may have seen blocks come in since the tip was read:
    // the tip is read again before anything is refused for it.
    let mut tip = tip;
    // Proven as the first one was: a height alone would let a server
    // raise the bound it is held to.
    if too_high(tip) {
        match proven_tip(client, network).await {
            Ok((again, _)) => tip = tip.max(again),
            Err(fault) if fault.is_outage() => return Err(fault),
            // A tip that does not hold either is no excuse for the
            // confirmation above the first one: it is refused for that.
            Err(_) => {}
        }
    }
    if too_high(tip) {
        return Err(Fault::false_proof());
    }
    let below: Vec<(Txid, BlockId)> = claimed
        .iter()
        .copied()
        .filter(|(_, block)| block.height <= tip)
        .collect();
    let mut proven = prove_below_the_tip(client, network, &below)
        .await?
        .into_iter();
    Ok(claimed
        .iter()
        .map(|(_, block)| {
            if block.height <= tip {
                proven.next().flatten()
            } else {
                None
            }
        })
        .collect())
}

/// [`prove_confirmations`], for confirmations at the tip or below it.
async fn prove_below_the_tip(
    client: &Client,
    network: Network,
    claimed: &[(Txid, BlockId)],
) -> Result<Vec<Option<u64>>, Fault> {
    let mut blocks: Vec<BlockHash> = claimed.iter().map(|(_, block)| block.hash).collect();
    blocks.sort_unstable();
    blocks.dedup();
    let mut headers: HashMap<BlockHash, Header> = HashMap::with_capacity(blocks.len());
    for chunk in blocks.chunks(PARALLEL_REQUESTS) {
        let read = try_join_all(chunk.iter().map(|hash| block_header(client, *hash))).await?;
        for (hash, header) in chunk.iter().zip(read) {
            if let Some(header) = header {
                headers.insert(*hash, header);
            }
        }
    }
    let mut times = Vec::with_capacity(claimed.len());
    // The confirmations proven in a period whose header costs little to
    // forge: where each sits in `times`, its height and its block.
    let mut early: Vec<(usize, u32, BlockHash)> = Vec::new();
    // The others, whose block's height its coinbase proves.
    let mut late: Vec<(usize, u32, BlockHash)> = Vec::new();
    for chunk in claimed.chunks(PARALLEL_REQUESTS) {
        let branches = try_join_all(chunk.iter().map(|(txid, _)| async move {
            let path = format!("/tx/{txid}/merkle-proof");
            client.get_json_opt::<Branch>(&path).await
        }))
        .await?;
        for ((txid, block), branch) in chunk.iter().zip(branches) {
            let proof = match (branch, headers.get(&block.hash)) {
                (Some(branch), Some(header)) => {
                    match check_confirmation(network, block.height, header, *txid, &branch) {
                        Proof::Elsewhere => match block_at_height(client, block.height).await? {
                            Some(again) => {
                                recheck(network, block.height, header, &again, *txid, &branch)
                            }
                            None => Proof::Unsure,
                        },
                        verdict => verdict,
                    }
                }
                _ => Proof::Unsure,
            };
            match proof {
                Proof::Holds => {
                    if esplora_chains(network, block.height) {
                        early.push((times.len(), block.height, block.hash));
                    } else {
                        late.push((times.len(), block.height, block.hash));
                    }
                    times.push(Some(u64::from(headers[&block.hash].time)));
                }
                Proof::Unsure => times.push(None),
                Proof::False | Proof::Elsewhere => return Err(Fault::false_proof()),
            }
        }
    }
    if !early.is_empty() {
        let blocks: Vec<(u32, BlockHash)> = early
            .iter()
            .map(|(_, height, hash)| (*height, *hash))
            .collect();
        let read = read_chains(client, network, &blocks).await?;
        for (at, height, hash) in early {
            match chained(network, height, hash, &read) {
                Proof::Holds => {}
                Proof::Unsure => times[at] = None,
                Proof::False | Proof::Elsewhere => return Err(Fault::false_proof()),
            }
        }
    }
    let mut late_blocks: Vec<(u32, BlockHash)> = late
        .iter()
        .map(|(_, height, hash)| (*height, *hash))
        .collect();
    late_blocks.sort_unstable();
    late_blocks.dedup();
    let mut heights: HashMap<(u32, BlockHash), Proof> = HashMap::with_capacity(late_blocks.len());
    for chunk in late_blocks.chunks(PARALLEL_REQUESTS) {
        let proofs = try_join_all(
            chunk
                .iter()
                .map(|(height, hash)| prove_height(client, network, *height, &headers[hash])),
        )
        .await?;
        heights.extend(chunk.iter().copied().zip(proofs));
    }
    for (at, height, hash) in late {
        match heights[&(height, hash)] {
            Proof::Holds => {}
            Proof::Unsure => times[at] = None,
            Proof::False | Proof::Elsewhere => return Err(Fault::false_proof()),
        }
    }
    Ok(times)
}

/// The runs to their marks that `blocks`, proven at their
/// heights in periods Esplora chains, need and this session has not
/// read: by the height each starts at, as [`chained`] takes them. Each
/// is read down from its mark, as many requests as
/// [`CHAIN_REQUESTS_MAX`] leaves, the runs that do not fit left out:
/// their confirmations are unsure, as are those of a chain a request
/// failed in. The newest come first: a watched address keeps its older
/// history down to the first one unsure, and goes on from there. A run
/// that does not end at its mark refuses the server
/// ([`crate::chain::proof::FALSE_PROOF`]).
async fn read_chains(
    client: &Client,
    network: Network,
    blocks: &[(u32, BlockHash)],
) -> Result<HashMap<u32, Vec<BlockHash>>, Fault> {
    let mut budget = CHAIN_REQUESTS_MAX;
    let mut read = HashMap::new();
    let heights = blocks.iter().map(|(height, _)| *height);
    for (from, count) in HeaderReads::of(network, heights).runs.into_iter().rev() {
        let cost = count.div_ceil(BLOCKS_PER_REQUEST);
        if cost > budget {
            continue;
        }
        let headers = match read_down_to(client, from, count, &mut budget).await {
            Ok(Some(headers)) => headers,
            Ok(None) => continue,
            // A chain the server did not finish sending, down, rate
            // limited or turning a request away, proves nothing either
            // way: its confirmations, and those of the runs after it,
            // stay unsure, and the sync goes on. Failing the sync instead
            // would fail every sync of an old wallet on a server that
            // limits these reads, and send them all to the next server.
            Err(_) => break,
        };
        let hashes = chain_to_mark(network, from, &headers).ok_or_else(Fault::false_proof)?;
        read.insert(from, hashes);
    }
    Ok(read)
}

/// The `count` headers from `from` up, read down from the highest of
/// them, [`PARALLEL_REQUESTS`] requests at a time, each asking for the
/// [`BLOCKS_PER_REQUEST`] blocks below the one before it and taken from
/// `budget`; a server that lists fewer a request is asked again for the
/// highest block still missing. `None` when the budget runs out first,
/// or when the server does not list the highest block missing, as one
/// that is lying may: a chain not read proves nothing either way.
async fn read_down_to(
    client: &Client,
    from: u32,
    count: u32,
    budget: &mut u32,
) -> Result<Option<Vec<Header>>, Fault> {
    let end = from + count - 1;
    let mut headers: BTreeMap<u32, Header> = BTreeMap::new();
    // The highest height still missing.
    let mut next = end;
    loop {
        let asked: Vec<u32> = (0..PARALLEL_REQUESTS as u32)
            .map_while(|step| {
                next.checked_sub(step * BLOCKS_PER_REQUEST)
                    .filter(|height| *height >= from)
            })
            .take(*budget as usize)
            .collect();
        if asked.is_empty() {
            return Ok(None);
        }
        *budget -= asked.len() as u32;
        let lists = try_join_all(asked.iter().map(|height| async move {
            client
                .get_json_opt::<Vec<Block>>(&format!("/blocks/{height}"))
                .await
        }))
        .await?;
        for (height, listed) in asked.iter().zip(lists) {
            let Some(listed) = listed else {
                return Ok(None);
            };
            for block in &listed {
                if (from..=*height).contains(&block.height) {
                    headers
                        .entry(block.height)
                        .or_insert_with(|| block.header());
                }
            }
        }
        if !headers.contains_key(&next) {
            return Ok(None);
        }
        match (from..next)
            .rev()
            .find(|height| !headers.contains_key(height))
        {
            Some(missing) => next = missing,
            None => break,
        }
    }
    let headers: Option<Vec<Header>> = (from..=end)
        .map(|height| headers.get(&height).copied())
        .collect();
    Ok(headers)
}

/// The header of the block `hash`, which must hash to it; `None` when
/// the server has no such block, one a reorganisation left behind.
async fn block_header(client: &Client, hash: BlockHash) -> Result<Option<Header>, Fault> {
    let Some(text) = client
        .fetch(&format!("/block/{hash}/header"), 1 << 10)
        .await?
    else {
        return Ok(None);
    };
    std::str::from_utf8(&text)
        .ok()
        .and_then(|text| deserialize_hex::<Header>(text.trim()).ok())
        .filter(|header| header.block_hash() == hash)
        .map(Some)
        .ok_or_else(Fault::false_proof)
}

/// The header of the block the server has at `height` now; `None` when
/// it has none there.
async fn block_at_height(client: &Client, height: u32) -> Result<Option<Header>, Fault> {
    let Some(text) = client
        .fetch(&format!("/block-height/{height}"), 1 << 10)
        .await?
    else {
        return Ok(None);
    };
    let hash: BlockHash = std::str::from_utf8(&text)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .ok_or_else(|| Fault::other("unexpected response"))?;
    block_header(client, hash).await
}

/// The latest blocks, by height: ten on the instances there are,
/// checked ([`checked_latest`]), the height of the tip proven by its
/// coinbase ([`prove_height`]) and those of the others with it, each
/// the parent of the one above.
async fn latest_blocks(
    client: &Client,
    network: Network,
    limit: u32,
) -> Result<(BTreeMap<u32, BlockHash>, Header), Fault> {
    let (latest, tip) = checked_latest(network, client.get_json("/blocks").await?, limit)?;
    let height = latest.keys().next_back().copied().unwrap_or_default();
    height::tip_proven(prove_height(client, network, height, &tip).await?)?;
    height::remember(network, latest.iter().map(|(at, hash)| (*at, *hash)));
    Ok((latest, tip))
}

/// What the server proves of the height of `header`, its block at
/// `height` ([`height`]): nothing to ask when it is known already, the
/// coinbase of the block otherwise: its txid (`/block/:hash/txid/0`),
/// the transaction (`/tx/:txid/raw`) and its branch
/// (`/tx/:txid/merkle-proof`), which must be the one at position 0 of a
/// block at that height. The block is asked for by its hash, so a branch
/// into another root is no reorganisation but a false proof. What the
/// server does not have leaves it unsure. Kept for the session once it
/// holds.
async fn prove_height(
    client: &Client,
    network: Network,
    height: u32,
    header: &Header,
) -> Result<Proof, Fault> {
    let hash = header.block_hash();
    if let Some(known) = height::known(network, height, hash) {
        return Ok(known);
    }
    let Some(text) = client
        .fetch(&format!("/block/{hash}/txid/0"), 1 << 10)
        .await?
    else {
        return Ok(Proof::Unsure);
    };
    let txid: Txid = std::str::from_utf8(&text)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .ok_or_else(|| Fault::other("unexpected response"))?;
    let Some(coinbase) = client.tx(&txid).await? else {
        return Ok(Proof::Unsure);
    };
    let Some(branch) = client
        .get_json_opt::<Branch>(&format!("/tx/{txid}/merkle-proof"))
        .await?
    else {
        return Ok(Proof::Unsure);
    };
    if u32::try_from(branch.block_height) != Ok(height) {
        return Ok(Proof::False);
    }
    let verdict =
        match height::coinbase_proof(height, header, &coinbase, txid, branch.pos, &branch.merkle) {
            Proof::Elsewhere => Proof::False,
            verdict => verdict,
        };
    if verdict == Proof::Holds {
        height::remember(network, [(height, hash)]);
    }
    Ok(verdict)
}

/// The server's tip, proven as a descriptor wallet's sync proves it
/// ([`checked_latest`]): its latest blocks chain, each with the work of
/// its height, under any height a chain of `network` can have reached.
/// What a watched address counts its confirmations from: the height
/// alone would make each as deep as a server cared to say. One request.
/// With it, the time that tip carries.
pub(crate) async fn proven_tip(client: &Client, network: Network) -> Result<(u32, u32), Fault> {
    let limit = height_limit(network, crate::now_secs());
    let (latest, header) = latest_blocks(client, network, limit).await?;
    latest
        .keys()
        .next_back()
        .map(|tip| (*tip, header.time))
        .ok_or_else(|| Fault::other("unexpected response"))
}

/// What a server whose latest blocks do not make a chain, with the
/// work of their heights, is refused with.
pub(crate) const UNCHAINED: &str = "the server's latest blocks do not chain";

/// The latest blocks a server listed, checked, as they go into the
/// wallet's chain: the highest [`LATEST`] kept, one for each height down
/// from the tip, each the parent of the one above it, each with the
/// work `network` asks for at its height ([`has_proof_of_work`]), the
/// hash a summary names the hash of the header it spells out, and the
/// tip no higher than `limit`, the most a chain can have reached
/// ([`height_limit`]). A server that lists blocks that do not chain, or
/// a tip no one mined, is refused, and so is one past the limit: a tip
/// made up costs what mining a block of its height costs, as over
/// Electrum. With them, the header of the tip.
fn checked_latest(
    network: Network,
    mut blocks: Vec<Block>,
    limit: u32,
) -> Result<(BTreeMap<u32, BlockHash>, Header), Fault> {
    blocks.sort_by_key(|block| std::cmp::Reverse(block.height));
    blocks.truncate(LATEST);
    let tip = blocks
        .first()
        .ok_or_else(|| Fault::other("unexpected response"))?;
    if tip.height > limit {
        return Err(Fault::other(IMPOSSIBLE_TIP));
    }
    let chained = blocks.windows(2).all(|pair| {
        pair[1].height.checked_add(1) == Some(pair[0].height)
            && pair[0].previousblockhash == Some(pair[1].id)
    });
    let worked = blocks.iter().all(|block| {
        let header = block.header();
        header.block_hash() == block.id && has_proof_of_work(network, block.height, &header)
    });
    if !chained || !worked {
        return Err(Fault::other(UNCHAINED));
    }
    let tip = tip.header();
    let latest = blocks
        .into_iter()
        .map(|block| (block.height, block.id))
        .collect();
    Ok((latest, tip))
}

/// The hash of the block at `height`: from the latest blocks when it is
/// one of them, asked for otherwise, and `None` above the latest tip.
async fn block_at(
    client: &Client,
    latest: &BTreeMap<u32, BlockHash>,
    height: u32,
) -> Result<Option<BlockHash>, Fault> {
    if let Some(hash) = latest.get(&height) {
        return Ok(Some(*hash));
    }
    if latest
        .keys()
        .next_back()
        .is_none_or(|&tip_height| height > tip_height)
    {
        return Ok(None);
    }
    let text = client.get_bytes(&format!("/block-height/{height}")).await?;
    std::str::from_utf8(&text)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .map(Some)
        .ok_or_else(|| Fault::other("unexpected response"))
}

/// Where the wallet's chain and the server's meet: the last block both
/// have, and the server's blocks at the heights of the wallet's above it.
struct Meeting {
    agreement: CheckPoint,
    /// The height of `agreement`: a confirmation the wallet holds above
    /// it sits in a block the server no longer has.
    height: u32,
    conflicts: Vec<BlockId>,
    /// The wallet's tip, when the server is behind it and agrees with it
    /// on every block both have: a server that lags, whose answer keeps
    /// the wallet's chain as it is.
    ahead: Option<CheckPoint>,
}

impl Meeting {
    /// Walks the wallet's chain down from its tip to a block the server
    /// has too. The first block they disagree on has the server's
    /// genesis block checked: one of another network would otherwise
    /// cost a request for every block the wallet holds. A block the
    /// server puts in place of the wallet's below its latest blocks
    /// carries the work of its height, its header read for it, and is
    /// proven to be the block of that height, or the server is refused.
    async fn find(
        client: &Client,
        network: Network,
        latest: &BTreeMap<u32, BlockHash>,
        local_tip: &CheckPoint,
    ) -> Result<Self, Fault> {
        let mut conflicts = Vec::new();
        for local in local_tip.iter() {
            let Some(remote) = block_at(client, latest, local.height()).await? else {
                continue;
            };
            if remote == local.hash() {
                let behind = latest
                    .keys()
                    .next_back()
                    .is_some_and(|&tip| tip < local_tip.height());
                return Ok(Meeting {
                    height: local.height(),
                    ahead: (behind && conflicts.is_empty()).then(|| local_tip.clone()),
                    agreement: local,
                    conflicts,
                });
            }
            if conflicts.is_empty() {
                super::check_network(client, network).await?;
            }
            // Below the latest blocks, checked already, the block the
            // server names goes into the wallet's chain as it is: its
            // header must carry the work of its height. A header the
            // server no longer has is a block a reorganisation took off
            // its chain between the two requests: this attempt fails
            // as any other, and the next sync reads the chain again.
            // Where work proves nothing, the header is not read at all.
            if !latest.contains_key(&local.height()) && work_proves(network, local.height()) {
                let Some(header) = block_header(client, remote).await? else {
                    return Err(Fault::other(CHAIN_MOVED));
                };
                if !has_proof_of_work(network, local.height(), &header) {
                    return Err(Fault::other(UNWORKED_BLOCK));
                }
                // The work says its period, its coinbase its height.
                let proof = prove_height(client, network, local.height(), &header).await?;
                height::replacement_proven(local.height(), proof)?;
            }
            conflicts.push(BlockId {
                height: local.height(),
                hash: remote,
            });
        }
        Err(Fault::other("the server's chain never meets the wallet's"))
    }

    /// Proves the server's blocks that replace one of the wallet's
    /// holding a confirmation, in `confirmed`, below the latest blocks:
    /// the chain from the lowest of them up to the first of the latest
    /// ([`chains_up_to`]), read within [`CHAIN_REQUESTS_MAX`], and the
    /// hashes the server gave for the wallet's blocks on the way down are
    /// those of that chain. Refused as
    /// [`Fault::unproven_reorganisation`] otherwise, a chain the server
    /// does not send in full included.
    async fn prove(
        &self,
        client: &Client,
        network: Network,
        latest: &BTreeMap<u32, BlockHash>,
        confirmed: &BTreeSet<u32>,
    ) -> Result<(), Fault> {
        let Some((&start, &top)) = latest.first_key_value() else {
            return Ok(());
        };
        let Some(from) = self
            .conflicts
            .iter()
            .map(|conflict| conflict.height)
            .filter(|at| *at < start && confirmed.contains(at))
            .min()
        else {
            return Ok(());
        };
        let mut budget = CHAIN_REQUESTS_MAX;
        let headers = read_down_to(client, from, start - from + 1, &mut budget)
            .await?
            .ok_or_else(Fault::unproven_reorganisation)?;
        let agrees = self.conflicts.iter().all(|conflict| {
            conflict
                .height
                .checked_sub(from)
                .and_then(|index| headers.get(index as usize))
                .is_none_or(|header| header.block_hash() == conflict.hash)
        });
        if !chains_up_to(network, from, &headers, top) || !agrees {
            return Err(Fault::unproven_reorganisation());
        }
        Ok(())
    }

    /// The wallet's chain as the server sees it: from the meeting point,
    /// the server's blocks where the wallet's differ, one per height a
    /// transaction confirmed at, and the latest ones. The engine of BDK
    /// builds it this way. A server behind the wallet leaves the
    /// wallet's blocks above its tip where they are, which an update
    /// built from the meeting point could not.
    fn chain(
        self,
        latest: &BTreeMap<u32, BlockHash>,
        anchors: &BTreeSet<(ConfirmationBlockTime, Txid)>,
    ) -> Result<CheckPoint, Fault> {
        let meeting = self.height;
        let mut tip = match self.ahead {
            Some(local) => local,
            None => self
                .agreement
                .extend(self.conflicts.into_iter().rev())
                .map_err(|_| "the server's chain never meets the wallet's".to_owned())?,
        };
        // The block each confirmation was proven in, as over Electrum: the
        // one the latest blocks hold at its height, or the proven one. The
        // server's word for the hash at a height below the latest is no
        // proof, and a block it named there in place of the proven one
        // kept the confirmation out of the chain for good.
        let server_tip = latest.keys().next_back().copied().unwrap_or_default();
        for (anchor, _) in anchors {
            let height = anchor.block_id.height;
            if tip.get(height).is_none() && height <= server_tip {
                let hash = latest.get(&height).copied().unwrap_or(anchor.block_id.hash);
                tip = tip.insert(BlockId { height, hash });
            }
        }
        for (&height, &hash) in latest {
            // Below the meeting point the two chains are one: a latest
            // block that says otherwise is a server contradicting itself,
            // refused, since putting it in would replace the wallet's
            // genesis block, or blocks both agreed on.
            if height <= meeting {
                if tip.get(height).is_some_and(|held| held.hash() != hash) {
                    return Err(Fault::other("the server's chain contradicts itself"));
                }
                if tip.get(height).is_some() {
                    continue;
                }
            }
            tip = tip.insert(BlockId { height, hash });
        }
        Ok(tip)
    }
}

#[cfg(test)]
mod tests {
    use crate::chain::proof::UNPROVEN_REORGANISATION;
    use bdk_wallet::bitcoin::hashes::Hash;

    use super::*;

    /// A server whose latest blocks contradict, below the meeting point,
    /// the chain it agreed on: a genesis block of its own among them. The
    /// sync fails; it neither panics nor replaces the wallet's genesis.
    #[tokio::test]
    async fn latest_blocks_that_contradict_the_meeting_are_refused() {
        let hash = |byte: u8| BlockHash::from_byte_array([byte; 32]);
        let local = CheckPoint::new(BlockId {
            height: 0,
            hash: hash(0),
        })
        .push(BlockId {
            height: 1,
            hash: hash(1),
        })
        .unwrap();
        let meeting = || Meeting {
            agreement: local.clone(),
            height: 1,
            conflicts: Vec::new(),
            ahead: None,
        };
        let lying = BTreeMap::from([(0, hash(9)), (1, hash(1)), (2, hash(2))]);
        let refused = meeting().chain(&lying, &BTreeSet::new()).unwrap_err();
        assert!(refused.contains("contradicts"), "{refused}");

        let honest = BTreeMap::from([(0, hash(0)), (1, hash(1)), (2, hash(2))]);
        let tip = meeting().chain(&honest, &BTreeSet::new()).unwrap();
        assert_eq!(tip.height(), 2);
        assert_eq!(tip.get(0).unwrap().hash(), hash(0));
    }

    /// A block of the wallet holding a confirmation, which the server
    /// replaces below its latest blocks, is replaced only by a block of
    /// the chain the server sends up to them; one that holds none is
    /// replaced with no request.
    #[tokio::test]
    async fn a_confirmation_is_taken_back_on_proof_alone() {
        let server = crate::testkit::FakeMempool::start(false, 0).await;
        server.state.lock().unwrap().tip = 500;
        let client =
            super::super::client_for_run(&format!("http://{}/api", server.address), None).unwrap();
        let (latest, _) = latest_blocks(&client, Network::Signet, u32::MAX)
            .await
            .unwrap();
        let real = crate::testkit::FakeMempool::header_at_height(&server.state.lock().unwrap(), 80)
            .block_hash();
        let meeting = |hash: BlockHash| Meeting {
            agreement: CheckPoint::new(BlockId {
                height: 0,
                hash: BlockHash::from_byte_array([0; 32]),
            }),
            height: 0,
            conflicts: vec![BlockId { height: 80, hash }],
            ahead: None,
        };
        let confirmed = BTreeSet::from([80]);

        meeting(real)
            .prove(&client, Network::Signet, &latest, &confirmed)
            .await
            .unwrap();
        let refused = meeting(BlockHash::from_byte_array([7; 32]))
            .prove(&client, Network::Signet, &latest, &confirmed)
            .await
            .unwrap_err();
        assert!(refused.is_false_proof(), "{refused}");
        assert!(refused.contains(UNPROVEN_REORGANISATION), "{refused}");

        let asked = server.state.lock().unwrap().paths.len();
        meeting(BlockHash::from_byte_array([7; 32]))
            .prove(&client, Network::Signet, &latest, &BTreeSet::new())
            .await
            .unwrap();
        assert_eq!(server.state.lock().unwrap().paths.len(), asked);
    }

    /// A block summed up as Esplora sums it up, from its header.
    fn summary(height: u32, header: &Header) -> Block {
        Block {
            id: header.block_hash(),
            height,
            version: header.version.to_consensus() as u32,
            timestamp: header.time,
            bits: header.bits.to_consensus(),
            nonce: header.nonce,
            merkle_root: header.merkle_root,
            previousblockhash: (height > 0).then_some(header.prev_blockhash),
        }
    }

    /// The latest blocks go into the wallet's chain only as a chain: the
    /// highest ten, one per height, each the parent of the one above it,
    /// each the block its header makes, under a tip a chain can have
    /// reached.
    #[test]
    fn the_latest_blocks_must_chain() {
        let mut headers: Vec<Header> = Vec::new();
        for height in 0..=100u32 {
            headers.push(Header {
                version: Version::TWO,
                prev_blockhash: headers
                    .last()
                    .map_or_else(BlockHash::all_zeros, Header::block_hash),
                merkle_root: TxMerkleNode::all_zeros(),
                time: height,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            });
        }
        let block = |height: u32| summary(height, &headers[height as usize]);
        let latest = |range: std::ops::RangeInclusive<u32>| range.rev().map(block).collect();
        let checked = |blocks: Vec<Block>, limit: u32| {
            checked_latest(Network::Signet, blocks, limit).map(|(latest, _)| latest)
        };
        let read = checked(latest(91..=100), 1_000).unwrap();
        let (_, tip) = checked_latest(Network::Signet, latest(91..=100), 1_000).unwrap();
        assert_eq!(tip, headers[100]);
        assert_eq!(
            read.keys().copied().collect::<Vec<_>>(),
            (91..=100).collect::<Vec<_>>()
        );
        assert_eq!(read[&100], headers[100].block_hash());
        // More than ten: the highest ten are read, in any order given.
        let mut many: Vec<Block> = latest(0..=100);
        many.reverse();
        assert_eq!(checked(many, 1_000).unwrap(), read);
        // A tip past what a chain can have reached.
        assert_eq!(checked(latest(91..=100), 99).unwrap_err(), IMPOSSIBLE_TIP);
        // A gap, a block twice, a parent that is not the block below.
        let mut gap: Vec<Block> = latest(91..=100);
        gap.remove(3);
        assert!(checked(gap, 1_000).is_err());
        let mut twice: Vec<Block> = latest(91..=100);
        twice.push(block(95));
        assert!(checked(twice, 1_000).is_err());
        let mut forged: Vec<Block> = latest(91..=100);
        forged[0].previousblockhash = Some(headers[7].block_hash());
        assert!(checked(forged, 1_000).is_err());
        // A summary whose fields make another block than the one named.
        let mut renamed: Vec<Block> = latest(91..=100);
        renamed[0].nonce ^= 1;
        assert_eq!(checked(renamed, 1_000).unwrap_err(), UNCHAINED);
        // A lone tip of four billion, once refused for its height alone.
        assert!(checked(vec![summary(4_000_000_000, &headers[0])], 1_000).is_err());
        assert!(checked(Vec::new(), 1_000).is_err());
    }

    /// The indexes, by `index_of`, of the scripts the server was asked
    /// about, each once, in order.
    fn heard(server: &crate::testkit::FakeMempool, index_of: &HashMap<String, u32>) -> Vec<u32> {
        let mut heard: Vec<u32> = server
            .state
            .lock()
            .unwrap()
            .paths
            .iter()
            .filter_map(|path| path.split_once("/scripthash/"))
            .map(|(_, rest)| index_of[rest.split('/').next().unwrap()])
            .collect();
        heard.sort_unstable();
        heard.dedup();
        heard
    }

    /// A keychain with nothing on it is walked to the gap and no further,
    /// whatever the gap: the last requests at a time are cut to what
    /// completes it, where four went out every time.
    #[tokio::test]
    async fn an_empty_keychain_shows_the_server_the_gap_and_no_more() {
        use crate::testkit::{FakeMempool, walk_plan, walked, walked_spks};
        for stop_gap in [20, 18, 2, 1] {
            let server = FakeMempool::start(false, 0).await;
            let client =
                super::super::client_for_run(&format!("http://{}/api", server.address), None)
                    .unwrap();
            let plan = walk_plan(walked_spks(), None, stop_gap);
            run(&client, plan).await.unwrap();
            let index_of: HashMap<String, u32> = (0..100)
                .map(|i| (FakeMempool::rest_key(&walked(i)), i))
                .collect();
            let heard = heard(&server, &index_of);
            assert_eq!(heard, (0..stop_gap).collect::<Vec<_>>(), "gap {stop_gap}");
        }
    }

    /// A keychain revealed up to an index is walked through it, and a gap
    /// past it, though nothing on it was paid: a full scan reads every
    /// address the wallet handed out, as a routine sync does.
    #[tokio::test]
    async fn a_walk_goes_a_gap_past_the_last_revealed_address() {
        use crate::testkit::{FakeMempool, walk_plan, walked, walked_spks};
        let server = FakeMempool::start(false, 0).await;
        let client =
            super::super::client_for_run(&format!("http://{}/api", server.address), None).unwrap();
        let plan = walk_plan(walked_spks(), Some(30), 20);
        let synced = run(&client, plan).await.unwrap();
        assert!(synced.update.last_active_indices.is_empty());
        let index_of: HashMap<String, u32> = (0..100)
            .map(|i| (FakeMempool::rest_key(&walked(i)), i))
            .collect();
        let heard = heard(&server, &index_of);
        assert_eq!(heard, (0..51).collect::<Vec<_>>());
    }

    /// Every answer of a sync counts as progress, and a "not found", which
    /// a server gives for nothing, does not.
    #[tokio::test]
    async fn an_answer_counts_as_progress_and_not_found_does_not() {
        use crate::testkit::{FakeMempool, walk_plan, walked_spks};
        let server = FakeMempool::start(false, 0).await;
        let client =
            super::super::client_for_run(&format!("http://{}/api", server.address), None).unwrap();
        let plan = walk_plan(walked_spks(), None, 20);
        run(&client, plan).await.unwrap();
        let asked = server.state.lock().unwrap().paths.len() as u64;
        assert!(asked > 20, "{asked}");
        assert_eq!(client.progress().count(), asked);
        let txid = crate::testkit::signed_tx(1).compute_txid();
        assert_eq!(client.tx(&txid).await.unwrap(), None);
        assert!(!client.knows_tx(&txid).await.unwrap());
        assert_eq!(client.progress().count(), asked);
    }

    /// A sync that may go on for an hour keeps no more than before: past
    /// the cap on what it holds, it fails.
    #[tokio::test]
    async fn a_walk_keeps_so_much_and_no_more() {
        use crate::testkit::{FakeMempool, walk_plan, walked, walked_spks};
        let server = FakeMempool::start(false, 0).await;
        let paid = (1..=3u8)
            .map(|n| crate::testkit::esplora_payment_to(&walked(0), n, n + 10, 1_000, false))
            .collect();
        let key = FakeMempool::rest_key(&walked(0));
        server.state.lock().unwrap().scripts.insert(key, paid);
        let url = format!("http://{}/api", server.address);
        let mut client = super::super::client_for_run(&url, None).unwrap();
        let synced = run(&client, walk_plan(walked_spks(), None, 20)).await;
        assert_eq!(synced.unwrap().update.tx_update.txs.len(), 3);
        client.kept = crate::chain::Kept::up_to(200);
        let refused = run(&client, walk_plan(walked_spks(), None, 20)).await;
        assert_eq!(
            refused.err().as_ref().map(Fault::detail),
            Some("the server sent more than 0 MiB of transactions for one sync")
        );
    }

    /// A walk counts an address used only once a transaction pays it: a
    /// server that lists, for each of the first 200 addresses of a fresh
    /// keychain, a transaction of someone else's that pays none of them
    /// has the wallet reveal none, and hears of the gap and no more. A
    /// real payment among them is found, and the gap counts from it.
    #[tokio::test]
    async fn a_walk_goes_no_further_than_what_was_paid() {
        use crate::testkit::FakeMempool;
        use bdk_wallet::KeychainKind;
        use bdk_wallet::chain::SpkIterator;
        const EXTERNAL: &str = "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/0/*)";
        const GAP: u32 = 20;
        for paid_at in [None, Some(5u32)] {
            let mut wallet = bdk_wallet::Wallet::create_single(EXTERNAL)
                .network(bdk_wallet::bitcoin::Network::Signet)
                .create_wallet_no_persist()
                .unwrap();
            let server = FakeMempool::start(false, 0).await;
            let stranger = crate::testkit::esplora_payment_to(
                &format!("0014{}", "ab".repeat(20)),
                0x7c,
                0x7d,
                40_000,
                false,
            );
            let mut index_of = HashMap::new();
            {
                let mut state = server.state.lock().unwrap();
                state.tip = 600;
                state.genesis = Some(bdk_wallet::bitcoin::Network::Signet);
                for index in 0..200u32 {
                    let script = wallet
                        .peek_address(KeychainKind::External, index)
                        .address
                        .script_pubkey()
                        .to_hex_string();
                    let key = FakeMempool::rest_key(&script);
                    index_of.insert(key.clone(), index);
                    let history = if Some(index) == paid_at {
                        vec![
                            stranger.clone(),
                            crate::testkit::esplora_payment_to(&script, 0x7e, 0x7f, 1_000, false),
                        ]
                    } else {
                        vec![stranger.clone()]
                    };
                    state.scripts.insert(key, history);
                }
            }
            let client =
                super::super::client_for_run(&format!("http://{}/api", server.address), None)
                    .unwrap();
            let descriptor = wallet.public_descriptor(KeychainKind::External).clone();
            let plan = Plan {
                start_time: crate::now_secs(),
                ..crate::testkit::walk_plan(SpkIterator::new(descriptor), None, GAP)
            };
            let synced = run(&client, plan).await.unwrap();
            assert_eq!(
                synced
                    .update
                    .last_active_indices
                    .get(&KeychainKind::External),
                paid_at.as_ref()
            );
            let heard = heard(&server, &index_of);
            let walked = paid_at.map_or(0, |at| at + 1) + GAP;
            assert_eq!(heard, (0..walked).collect::<Vec<_>>(), "{paid_at:?}");
            wallet.apply_update(synced.update).unwrap();
            assert_eq!(wallet.derivation_index(KeychainKind::External), paid_at);
        }
    }
}
