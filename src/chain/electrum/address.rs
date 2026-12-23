//! A single watched address over Electrum: the state the Esplora path
//! builds ([`crate::chain::esplora::fetch_address_state`]), read from
//! what an Electrum server answers. The history comes whole in one
//! call where Esplora pages it; the rounds are cut the same way, the
//! newest first and at most [`CONFIRMED_PER_ROUND`] confirmed ones, so
//! "load older transactions" goes on from the same cursor on both.
//!
//! Esplora hands every input its previous output. Electrum does not, so
//! they are read here: the transaction that created each one is fetched
//! and only the outputs spent are kept, because the fee, the taproot
//! facts and the sigops of a transaction are read from them. A round is
//! read a few transactions at a time, each turned into what the wallet
//! keeps before the next ones come: what a round holds in memory is its
//! result, not its transactions, and that result counts against what one
//! sync may keep ([`crate::chain::KEEP_MAX`]).
//!
//! A transaction the wallet holds, at the height the server lists it
//! now, is kept as it is, with the time of its block: a sync reads what
//! is new or moved, and the transactions its inputs spend, not a round
//! of a thousand transactions and their parents for each payment.
//!
//! What is new or moved and confirmed is proven, as a descriptor
//! wallet's confirmations are: the header of its block and its merkle
//! branch ([`crate::chain::proof`]). A proof that does not hold refuses
//! the server. The coins are read against what was read and proven
//! ([`coins`]): what the server says of a coin alone confirms nothing.

use std::collections::{HashMap, HashSet};

use bdk_wallet::bitcoin::block::Header;
use bdk_wallet::bitcoin::consensus::encode::deserialize_hex;
use bdk_wallet::bitcoin::{BlockHash, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use serde::Deserialize;
use serde_json::json;

use electrum_client::{GetMerkleRes, TxidFromPosRes};

use super::rpc::{CallError, Connection};
use super::status::{Check, Told, Verdict, scripthash};
use super::{MAX_LINE, Target};
use crate::chain::esplora::{HISTORY_PAGES_PER_ROUND, HistoryRound, parse_address};
use crate::chain::proof::{
    Proof, ProvenCoin, above_the_tip, chain_to_checkpoint, chained, chains_to_read,
    check_confirmation, checkpoint_for, height, proven_coin, recheck, remember_coin,
};
use crate::chain::{Fault, KEEP_MAX, Kept};
use crate::network::Network;
use crate::wallet::snapshot::TxIo;
use crate::wallet::{AddressTx, AddressUtxo, AddressWatchState, tx_extras};

/// Unconfirmed transactions in a round: what the first page of an
/// Esplora history holds.
pub(crate) const MEMPOOL_PER_ROUND: usize = 50;
/// Confirmed transactions in a round: as many as Esplora pages hold in
/// one, 25 a page.
pub(crate) const CONFIRMED_PER_ROUND: usize = HISTORY_PAGES_PER_ROUND * 25;
/// Transactions of a round held at once while their inputs are read.
const TXS_AT_ONCE: usize = 10;
/// Blocks whose time is read for one round, at most.
const MAX_HEADERS: usize = 2_000;

#[derive(Deserialize)]
struct Tip {
    height: u32,
    hex: String,
}

/// One line of a history: height 0 or -1 is the mempool.
#[derive(Debug, Clone, Deserialize)]
struct Entry {
    tx_hash: Txid,
    height: i64,
}

/// A coin as `listunspent` lists it. The height it gives is not read:
/// a coin is as confirmed as its transaction ([`coins`]).
#[derive(Deserialize)]
struct Unspent {
    tx_hash: Txid,
    tx_pos: u32,
    value: u64,
}

/// A transaction picked for a round, and its height when confirmed.
type Picked = (Txid, Option<u32>);

/// A height the chain has, from what a server wrote.
fn height_of(height: i64) -> Option<u32> {
    u32::try_from(height).ok().filter(|height| *height > 0)
}

/// Fetches the complete state of a single watched address. `held` is
/// what the wallet holds of it: a transaction it holds at the height the
/// server lists it is kept as it is, and only the others are read.
/// `None` when the history the server listed does not hash to the
/// status it announced to a running watch (`told`) and leaves out a
/// transaction of `held`: nothing was read, see [`super::status`].
pub(crate) async fn fetch_state(
    target: &Target,
    address: &str,
    network: Network,
    proxy: Option<&str>,
    held: &[AddressTx],
    told: Option<&Told>,
) -> Result<Option<AddressWatchState>, Fault> {
    state_in_rounds_of(
        target,
        address,
        network,
        proxy,
        CONFIRMED_PER_ROUND,
        held,
        told,
    )
    .await
}

/// Fetches the next round of older transactions, after `from`.
pub(crate) async fn fetch_history(
    target: &Target,
    address: &str,
    network: Network,
    from: &str,
    proxy: Option<&str>,
) -> Result<HistoryRound, Fault> {
    history_in_rounds_of(target, address, network, from, proxy, CONFIRMED_PER_ROUND).await
}

/// [`fetch_state`], with rounds of `per_round` confirmed transactions.
pub(crate) async fn state_in_rounds_of(
    target: &Target,
    address: &str,
    network: Network,
    proxy: Option<&str>,
    per_round: usize,
    held: &[AddressTx],
    told: Option<&Told>,
) -> Result<Option<AddressWatchState>, Fault> {
    let ours = parse_address(address, network)?.script_pubkey();
    let hash = scripthash(&ours);
    let mut connection = Connection::open(target, proxy).await?;
    check_network(&mut connection, network).await?;
    let tip = read_tip(&mut connection, network).await?;
    let history = history(&mut connection, &hash).await?;
    let Some(history) = stood_by(&mut connection, told, held, &ours, &hash, history).await? else {
        return Ok(None);
    };
    let unspent: Vec<Unspent> = connection
        .call("blockchain.scripthash.listunspent", json!([hash]))
        .await?;
    let (round, cursor) = round_of(&history, None, per_round)?;
    let listed_ids = listed_txids(&history);
    let listed = first_heights(&history);
    // After the round, the older ones to read again: past the cursor,
    // where the wallet tells them from the round.
    let mut picked = round.clone();
    picked.extend(misread_past(&round, held, &listed, &listed_ids, per_round));
    let kept = Kept::up_to(KEEP_MAX);
    let mut txs = read(
        &mut connection,
        &picked,
        &ours,
        network,
        &kept,
        held,
        &listed_ids,
    )
    .await?;
    let unproven = unproven(&round, held);

    // The time of a block a transaction kept from `held` has already.
    let mut times: HashMap<u32, u64> = txs
        .iter()
        .filter_map(|tx| Some((tx.height?, tx.timestamp?)))
        .collect();
    let (mut past, unread) =
        past_the_round(network, &target.url, &ours, &unspent, &listed, &round, held);
    // The blocks to prove in first, those of the coins past the round
    // among them, then those whose time is still to read.
    let heights: Vec<u32> = unproven
        .iter()
        .chain(&unread)
        .map(|(_, height)| *height)
        .chain(
            txs.iter()
                .filter_map(|tx| tx.height)
                .filter(|height| !times.contains_key(height)),
        )
        .collect();
    let headers = block_headers(&mut connection, heights).await?;
    let unsure = prove(&mut connection, network, tip, &unproven, &headers).await?;
    let read_again = ReadAgain {
        server: &target.url,
        network,
        tip,
        ours: &ours,
        unspent: &unspent,
        kept: &kept,
    };
    past.extend(read_again.prove(&mut connection, &unread, &headers).await?);
    times.extend(
        headers
            .found
            .iter()
            .map(|(height, header)| (*height, u64::from(header.time))),
    );
    for tx in &mut txs {
        if unsure.contains(&tx.txid) {
            tx.height = None;
        }
        tx.timestamp = tx.height.and_then(|height| times.get(&height).copied());
    }
    let utxos = coins(unspent, &listed, &txs, &past, &times)?;
    Ok(Some(AddressWatchState {
        txs,
        utxos,
        tip_height: tip,
        truncated: cursor.is_some(),
        history_cursor: cursor,
    }))
}

/// The history of the address the server listed, when the sync reads
/// it: see [`super::sync`], which checks a descriptor wallet's the same
/// way, `held` being what the wallet expects there. `None` when it is
/// set aside. A height past what a status can spell is not checked.
async fn stood_by(
    connection: &mut Connection,
    told: Option<&Told>,
    held: &[AddressTx],
    ours: &ScriptBuf,
    hash: &str,
    history: Vec<Entry>,
) -> Result<Option<Vec<Entry>>, Fault> {
    let expected: HashSet<Txid> = held.iter().filter_map(|tx| tx.txid.parse().ok()).collect();
    let mut check = Check::new(told, ours, &expected);
    let mut history = history;
    loop {
        let listed: Option<Vec<(Txid, i32)>> = history
            .iter()
            .map(|entry| Some((entry.tx_hash, i32::try_from(entry.height).ok()?)))
            .collect();
        match check.verdict(listed.as_deref()) {
            Verdict::Read => return Ok(Some(history)),
            Verdict::SetAside => return Ok(None),
            Verdict::AskAgain => history = self::history(connection, hash).await?,
        }
    }
}

async fn history_in_rounds_of(
    target: &Target,
    address: &str,
    network: Network,
    from: &str,
    proxy: Option<&str>,
    per_round: usize,
) -> Result<HistoryRound, Fault> {
    let ours = parse_address(address, network)?.script_pubkey();
    let from: Txid = from
        .parse()
        .map_err(|_| format!("invalid history cursor: {from}"))?;
    let mut connection = Connection::open(target, proxy).await?;
    check_network(&mut connection, network).await?;
    let tip = read_tip(&mut connection, network).await?;
    let history = history(&mut connection, &scripthash(&ours)).await?;
    let (round, cursor) = round_of(&history, Some(from), per_round)?;
    let kept = Kept::up_to(KEEP_MAX);
    let listed = listed_txids(&history);
    let mut txs = read(&mut connection, &round, &ours, network, &kept, &[], &listed).await?;
    let unproven = unproven(&round, &[]);
    let heights: Vec<u32> = unproven.iter().map(|(_, height)| *height).collect();
    let headers = block_headers(&mut connection, heights).await?;
    let unsure = prove(&mut connection, network, tip, &unproven, &headers).await?;
    for tx in &mut txs {
        if unsure.contains(&tx.txid) {
            tx.height = None;
        }
        tx.timestamp = tx
            .height
            .and_then(|height| headers.found.get(&height))
            .map(|header| u64::from(header.time));
    }
    Ok(HistoryRound { txs, cursor })
}

/// Whether a transaction the wallet holds was read without the value of
/// a coin it spends, that coin being of a transaction the server lists
/// for the address: the coin may be the address's own, and the spend
/// was then counted as the receipt of its change. A sync refuses such a
/// reading since ([`fetch_outputs`]); an earlier version kept it. A coin
/// of a transaction off the history is not the address's, and only
/// leaves the fee unknown: nothing to read again.
fn misread(tx: &AddressTx, listed: &HashSet<Txid>) -> bool {
    tx.inputs.iter().any(|input| {
        input.value_sats.is_none()
            && input
                .prev_txid
                .as_ref()
                .and_then(|txid| txid.parse::<Txid>().ok())
                .is_some_and(|txid| listed.contains(&txid))
    })
}

/// The transactions held past the round that are to be read again
/// ([`misread`]), where the server still lists them at the height held:
/// `at_most` a sync, each one right for good once read.
fn misread_past(
    round: &[Picked],
    held: &[AddressTx],
    listed: &HashMap<Txid, Option<u32>>,
    listed_ids: &HashSet<Txid>,
    at_most: usize,
) -> Vec<Picked> {
    let in_round: HashSet<Txid> = round.iter().map(|(txid, _)| *txid).collect();
    held.iter()
        .filter(|tx| tx.height.is_some() && misread(tx, listed_ids))
        .filter_map(|tx| Some((tx.txid.parse().ok()?, tx.height)))
        .filter(|(txid, height)| !in_round.contains(txid) && listed.get(txid) == Some(height))
        .take(at_most)
        .collect()
}

/// Every transaction a history names.
fn listed_txids(history: &[Entry]) -> HashSet<Txid> {
    history.iter().map(|entry| entry.tx_hash).collect()
}

/// The whole history of a script. A server that will not send one this
/// long says so in its own words, and the message says what reads it.
async fn history(connection: &mut Connection, hash: &str) -> Result<Vec<Entry>, Fault> {
    match connection
        .call::<Vec<Entry>>("blockchain.scripthash.get_history", json!([hash]))
        .await
    {
        Ok(history) => Ok(history),
        Err(CallError::Refused { words, busy }) => {
            let lower = words.to_ascii_lowercase();
            let about_size = [
                "too large",
                "too long",
                "too many",
                "exceed",
                "limit",
                "max",
            ]
            .iter()
            .any(|phrase| lower.contains(phrase));
            // The words choose the sentence, never the kind: only a
            // server out of memory for its answers is down.
            let said = if about_size {
                format!(
                    "the server will not send the history of this address, too long for it \
                     ({words}); an Esplora backend, or an Electrum server that allows longer \
                     histories, can read it"
                )
            } else {
                format!("the server refused the history of this address: {words}")
            };
            Err(if busy {
                Fault::outage(said)
            } else {
                Fault::other(said)
            })
        }
        Err(CallError::TooLong) => Err(Fault::other(format!(
            "the history of this address is longer than an Electrum answer read here may be \
             ({} MiB); an Esplora backend can read it",
            MAX_LINE >> 20
        ))),
        Err(other) => Err(other.into()),
    }
}

/// The transactions of one round, newest first: the unconfirmed ones
/// on the first round only, then up to `per_round` confirmed ones after
/// `from`. The cursor names the oldest one taken when older ones remain.
fn round_of(
    history: &[Entry],
    from: Option<Txid>,
    per_round: usize,
) -> Result<(Vec<Picked>, Option<String>), Fault> {
    // A server may list a transaction twice; it is read once.
    let mut seen = HashSet::new();
    let unique: Vec<&Entry> = history
        .iter()
        .filter(|entry| seen.insert(entry.tx_hash))
        .collect();
    // Servers list a history oldest first. Reversed, then sorted by
    // height with a stable sort, it reads newest first, and in reverse
    // block order within a block, the way Esplora lists it.
    let mut confirmed: Vec<&Entry> = unique
        .iter()
        .copied()
        .filter(|entry| height_of(entry.height).is_some())
        .collect();
    confirmed.reverse();
    confirmed.sort_by_key(|entry| std::cmp::Reverse(entry.height));
    let start = match from {
        None => 0,
        Some(from) => {
            confirmed
                .iter()
                .position(|entry| entry.tx_hash == from)
                .ok_or_else(|| {
                    "the history of this address changed since the last sync; sync the wallet \
                     and try again"
                        .to_owned()
                })?
                + 1
        }
    };
    let rest = &confirmed[start..];
    let taken = &rest[..rest.len().min(per_round)];
    let cursor = (rest.len() > taken.len())
        .then(|| taken.last().map(|entry| entry.tx_hash.to_string()))
        .flatten();
    let mut round: Vec<Picked> = Vec::new();
    if from.is_none() {
        round.extend(
            unique
                .iter()
                .filter(|entry| height_of(entry.height).is_none())
                .take(MEMPOOL_PER_ROUND)
                .map(|entry| (entry.tx_hash, None)),
        );
    }
    round.extend(
        taken
            .iter()
            .map(|entry| (entry.tx_hash, height_of(entry.height))),
    );
    Ok((round, cursor))
}

/// A transaction as the server sent it, refused unless it is the one
/// asked for: its hash is what names it, and a server cannot pass off
/// another as this one.
fn decode(hex: &str, expected: Txid) -> Result<Transaction, CallError> {
    let tx: Transaction =
        deserialize_hex(hex).map_err(|_| CallError::Failed(Fault::other("unexpected response")))?;
    if tx.compute_txid() != expected {
        return Err(CallError::Failed(Fault::other("unexpected response")));
    }
    Ok(tx)
}

/// The transactions of a round, as the wallet keeps them, each counted
/// in `kept`. One of `held`, what the wallet holds, at the height the
/// server lists it now, is kept as it is, unless it was read wrong
/// ([`misread`]) and reads right now ([`reread`]): a sync reads only what
/// is new or moved, and the transactions its inputs spend. `listed` is
/// every transaction of the history the server sent for the address.
async fn read(
    connection: &mut Connection,
    round: &[Picked],
    ours: &ScriptBuf,
    network: Network,
    kept: &Kept,
    held: &[AddressTx],
    listed: &HashSet<Txid>,
) -> Result<Vec<AddressTx>, Fault> {
    // Outputs paying the address, from the transactions read so far and
    // every one the wallet holds, in this round or an older one: what a
    // spend from it takes as input, no fetch needed. A txid commits to
    // its outputs, whatever height it is listed at now.
    let mut paid_to_us: HashMap<OutPoint, TxOut> = HashMap::new();
    for tx in held {
        let Ok(txid) = tx.txid.parse::<Txid>() else {
            continue;
        };
        for (vout, output) in tx.outputs.iter().enumerate() {
            if output.is_mine
                && let Some(value) = output.value_sats
            {
                paid_to_us.insert(
                    OutPoint::new(txid, vout as u32),
                    TxOut {
                        value: bdk_wallet::bitcoin::Amount::from_sat(value),
                        script_pubkey: ours.clone(),
                    },
                );
            }
        }
    }
    let held: HashMap<&str, &AddressTx> = held.iter().map(|tx| (tx.txid.as_str(), tx)).collect();
    let mut read: Vec<Option<AddressTx>> = vec![None; round.len()];
    let mut fresh: Vec<(usize, Picked)> = Vec::new();
    let mut wrong: Vec<(usize, Txid)> = Vec::new();
    for (at, (txid, height)) in round.iter().enumerate() {
        match held.get(txid.to_string().as_str()) {
            Some(tx) if tx.height == *height => {
                kept.add(crate::chain::held_by(tx))?;
                read[at] = Some((*tx).clone());
                if misread(tx, listed) {
                    wrong.push((at, *txid));
                }
            }
            _ => fresh.push((at, (*txid, *height))),
        }
    }
    for picked in fresh.chunks(TXS_AT_ONCE) {
        let chunk: Vec<Picked> = picked.iter().map(|(_, picked)| *picked).collect();
        let txids: Vec<Txid> = chunk.iter().map(|(txid, _)| *txid).collect();
        let txs = fetch_txs(connection, &txids).await?;
        for tx in &txs {
            let txid = tx.compute_txid();
            for (vout, output) in tx.output.iter().enumerate() {
                if output.script_pubkey == *ours {
                    paid_to_us.insert(OutPoint::new(txid, vout as u32), output.clone());
                }
            }
        }
        let in_chunk: HashMap<Txid, &Transaction> = txids.iter().copied().zip(&txs).collect();
        let mut prevouts: HashMap<OutPoint, TxOut> = HashMap::new();
        let mut wanted: HashMap<Txid, Vec<u32>> = HashMap::new();
        for tx in txs.iter().filter(|tx| !tx.is_coinbase()) {
            for input in &tx.input {
                let spent = input.previous_output;
                let known = paid_to_us.get(&spent).cloned().or_else(|| {
                    in_chunk
                        .get(&spent.txid)
                        .and_then(|parent| parent.output.get(spent.vout as usize).cloned())
                });
                match known {
                    Some(output) => {
                        prevouts.insert(spent, output);
                    }
                    None => wanted.entry(spent.txid).or_default().push(spent.vout),
                }
            }
        }
        fetch_outputs(connection, wanted, listed, &mut prevouts).await?;
        for ((tx, (_, height)), (at, _)) in txs.iter().zip(&chunk).zip(picked) {
            let tx = to_address_tx(tx, *height, &prevouts, ours, network);
            kept.add(crate::chain::held_by(&tx))?;
            read[*at] = Some(tx);
        }
    }
    for picked in wrong.chunks(TXS_AT_ONCE) {
        let txids: Vec<Txid> = picked.iter().map(|(_, txid)| *txid).collect();
        for (tx, (at, _)) in reread(connection, &txids, &paid_to_us)
            .await?
            .into_iter()
            .zip(picked)
        {
            let (Some((tx, prevouts)), Some(held)) = (tx, &mut read[*at]) else {
                continue;
            };
            let better = to_address_tx(&tx, held.height, &prevouts, ours, network);
            if !misread(&better, listed) {
                // Its block has not moved: the time proven with it holds.
                let timestamp = held.timestamp;
                *held = AddressTx {
                    timestamp,
                    ..better
                };
            }
        }
    }
    Ok(read.into_iter().flatten().collect())
}

/// Transactions the wallet holds, read again with the outputs they
/// spend, those of `known` not asked for. One the server refuses, or
/// whose funds it refuses, is not worth the sync: the wallet has done
/// without it so far, and asks again at the next one.
async fn reread(
    connection: &mut Connection,
    txids: &[Txid],
    known: &HashMap<OutPoint, TxOut>,
) -> Result<Vec<Option<(Transaction, HashMap<OutPoint, TxOut>)>>, Fault> {
    let mut found: Vec<Option<(Transaction, HashMap<OutPoint, TxOut>)>> = vec![None; txids.len()];
    connection
        .batch::<String>(
            "blockchain.transaction.get",
            txids.iter().map(|txid| json!([txid.to_string()])).collect(),
            |index, answer| {
                match answer {
                    Ok(hex) => found[index] = Some((decode(&hex, txids[index])?, HashMap::new())),
                    Err(CallError::Refused { .. }) => {}
                    Err(other) => return Err(other),
                }
                Ok(())
            },
        )
        .await?;
    let mut wanted: HashMap<Txid, Vec<u32>> = HashMap::new();
    let spent: Vec<OutPoint> = found
        .iter()
        .flatten()
        .flat_map(|(tx, _)| tx.input.iter().map(|input| input.previous_output))
        .collect();
    for outpoint in spent
        .iter()
        .filter(|outpoint| !known.contains_key(*outpoint))
    {
        wanted.entry(outpoint.txid).or_default().push(outpoint.vout);
    }
    let mut read = HashMap::new();
    fetch_outputs(connection, wanted, &HashSet::new(), &mut read).await?;
    for (tx, prevouts) in found.iter_mut().flatten() {
        for input in &tx.input {
            let outpoint = input.previous_output;
            if let Some(output) = known.get(&outpoint).or_else(|| read.get(&outpoint)) {
                prevouts.insert(outpoint, output.clone());
            }
        }
    }
    Ok(found)
}

/// Transactions by txid, in the order asked. One the server does not
/// have fails the round: the history it sent named it.
async fn fetch_txs(connection: &mut Connection, txids: &[Txid]) -> Result<Vec<Transaction>, Fault> {
    let mut found: Vec<Option<Transaction>> = vec![None; txids.len()];
    connection
        .batch::<String>(
            "blockchain.transaction.get",
            txids.iter().map(|txid| json!([txid.to_string()])).collect(),
            |index, answer| {
                let tx = decode(&answer?, txids[index])?;
                found[index] = Some(tx);
                Ok(())
            },
        )
        .await?;
    found
        .into_iter()
        .zip(txids)
        .map(|(tx, txid)| {
            tx.ok_or_else(|| Fault::other(format!("the server did not send transaction {txid}")))
        })
        .collect()
}

/// The outputs `wanted` names, read off the transactions that created
/// them, each dropped once its outputs are kept. One the server does
/// not have is left unknown: the fee of its spender is then unknown too.
/// But one of `listed`, the history the server sent for the address,
/// fails the round as [`fetch_txs`] does: a coin the address spent was
/// paid by a transaction of that history, and left unknown, the spend
/// would read as a payment received of its change.
async fn fetch_outputs(
    connection: &mut Connection,
    wanted: HashMap<Txid, Vec<u32>>,
    listed: &HashSet<Txid>,
    prevouts: &mut HashMap<OutPoint, TxOut>,
) -> Result<(), Fault> {
    let wanted: Vec<(Txid, Vec<u32>)> = wanted.into_iter().collect();
    connection
        .batch::<String>(
            "blockchain.transaction.get",
            wanted
                .iter()
                .map(|(txid, _)| json!([txid.to_string()]))
                .collect(),
            |index, answer| {
                let (txid, vouts) = &wanted[index];
                let hex = match answer {
                    Ok(hex) => hex,
                    Err(CallError::Refused { .. }) if !listed.contains(txid) => return Ok(()),
                    Err(other) => return Err(other),
                };
                let tx = decode(&hex, *txid)?;
                for vout in vouts {
                    if let Some(output) = tx.output.get(*vout as usize) {
                        prevouts.insert(OutPoint::new(*txid, *vout), output.clone());
                    }
                }
                Ok(())
            },
        )
        .await?;
    Ok(())
}

/// Refuses a server whose genesis block is not the network's, as
/// [`crate::chain::esplora::check_network`] does over Esplora.
async fn check_network(connection: &mut Connection, network: Network) -> Result<(), Fault> {
    let hex: String = connection
        .call("blockchain.block.header", json!([0]))
        .await?;
    let genesis: Header = deserialize_hex(&hex).map_err(|_| Fault::other("unexpected response"))?;
    if !crate::chain::is_genesis_of(network, genesis.block_hash()) {
        return Err(Fault::other(crate::chain::ANOTHER_NETWORK));
    }
    Ok(())
}

/// The headers of a round, by height: those asked for, those the server
/// sent, and the words of its refusal for those it would not.
struct Headers {
    asked: HashSet<u32>,
    found: HashMap<u32, Header>,
    refused: HashMap<u32, String>,
}

/// The headers of the blocks at these heights, the first ones first.
/// Past [`MAX_HEADERS`] distinct heights the rest are not read. A header
/// the server cannot send leaves its transactions without a time, or, to
/// be proven, unproven.
async fn block_headers(
    connection: &mut Connection,
    heights: impl IntoIterator<Item = u32>,
) -> Result<Headers, Fault> {
    let mut seen = HashSet::new();
    let heights: Vec<u32> = heights
        .into_iter()
        .filter(|height| seen.insert(*height))
        .take(MAX_HEADERS)
        .collect();
    let mut headers = Headers {
        asked: heights.iter().copied().collect(),
        found: HashMap::new(),
        refused: HashMap::new(),
    };
    connection
        .batch::<String>(
            "blockchain.block.header",
            heights.iter().map(|height| json!([height])).collect(),
            |index, answer| {
                match answer.map(|hex| deserialize_hex::<Header>(&hex)) {
                    Ok(Ok(header)) => {
                        headers.found.insert(heights[index], header);
                    }
                    Err(CallError::Refused { words, .. }) => {
                        headers.refused.insert(heights[index], words);
                    }
                    // Not a header: what it would prove is a false proof.
                    Ok(Err(_)) | Err(_) => {}
                }
                Ok(())
            },
        )
        .await?;
    Ok(headers)
}

/// The confirmations of a round the wallet does not hold at the height
/// the server gives them: a transaction it holds there is kept as it is,
/// as [`read`] keeps it.
fn unproven(round: &[Picked], held: &[AddressTx]) -> Vec<(Txid, u32)> {
    let held: HashMap<&str, Option<u32>> = held
        .iter()
        .map(|tx| (tx.txid.as_str(), tx.height))
        .collect();
    round
        .iter()
        .filter_map(|(txid, height)| {
            let height = (*height)?;
            (held.get(txid.to_string().as_str()) != Some(&Some(height))).then_some((*txid, height))
        })
        .collect()
}

/// Proves each of `unproven` in the block at its height: its merkle
/// branch, against the header `headers` holds for it
/// ([`check_confirmation`]). One the server proves with a branch or a
/// header that does not hold refuses the server. Returns the txids of the
/// confirmations left unsure, which stay unconfirmed: those whose header
/// was past what a round reads ([`MAX_HEADERS`]) or refused, those whose
/// branch the server refused, as it does when a block came in since it
/// listed the history, those whose branch leads into a block that
/// replaced the one read ([`recheck`]), and those in a block that came in
/// since the server gave `tip` ([`above_the_tip`]). One further above it
/// refuses the server. An early confirmation is then chained to its
/// checkpoint ([`chains_to_read`]): a chain that does not end there, or
/// holds another block, refuses the server; one it would not send leaves
/// the confirmation unsure. Past the checkpoints, the height of the block
/// is proven by its coinbase ([`prove_height`]).
async fn prove(
    connection: &mut Connection,
    network: Network,
    tip: u32,
    unproven: &[(Txid, u32)],
    headers: &Headers,
) -> Result<HashSet<String>, Fault> {
    let mut unsure = HashSet::new();
    let mut proven: Vec<(Txid, u32, BlockHash)> = Vec::new();
    for (txid, height) in unproven {
        match above_the_tip(*height, tip) {
            Some(Proof::False) => return Err(Fault::false_proof()),
            Some(_) => {
                unsure.insert(txid.to_string());
            }
            None => {}
        }
    }
    let unproven: Vec<(Txid, u32)> = unproven
        .iter()
        .copied()
        .filter(|(_, height)| *height <= tip)
        .collect();
    let unproven = unproven.as_slice();
    let mut verdicts: Vec<(Proof, Option<GetMerkleRes>)> =
        vec![(Proof::False, None); unproven.len()];
    connection
        .batch::<GetMerkleRes>(
            "blockchain.transaction.get_merkle",
            unproven
                .iter()
                .map(|(txid, height)| json!([txid.to_string(), height]))
                .collect(),
            |index, answer| {
                let (txid, height) = unproven[index];
                verdicts[index] = match (answer, headers.found.get(&height)) {
                    _ if !headers.asked.contains(&height)
                        || headers.refused.contains_key(&height) =>
                    {
                        (Proof::Unsure, None)
                    }
                    (Ok(branch), Some(header)) => (
                        check_confirmation(network, height, header, txid, &branch),
                        Some(branch),
                    ),
                    (Err(CallError::Refused { .. }), _) => (Proof::Unsure, None),
                    _ => (Proof::False, None),
                };
                Ok(())
            },
        )
        .await?;
    for ((txid, height), (verdict, branch)) in unproven.iter().zip(verdicts) {
        let verdict = match (verdict, branch, headers.found.get(height)) {
            (Proof::Elsewhere, Some(branch), Some(first)) => {
                match header_again(connection, *height).await? {
                    Some(again) => recheck(network, *height, first, &again, *txid, &branch),
                    None => Proof::Unsure,
                }
            }
            (verdict, _, _) => verdict,
        };
        match (verdict, headers.found.get(height)) {
            (Proof::Holds, Some(header)) => proven.push((*txid, *height, header.block_hash())),
            (Proof::Unsure, _) => {
                unsure.insert(txid.to_string());
            }
            _ => return Err(Fault::false_proof()),
        }
    }

    // Then the chains to the checkpoints the early ones need.
    let blocks: Vec<(u32, BlockHash)> = proven
        .iter()
        .map(|(_, height, hash)| (*height, *hash))
        .collect();
    let mut read = HashMap::new();
    for (from, headers) in chains_from(connection, &chains_to_read(network, &blocks)).await? {
        let hashes = chain_to_checkpoint(network, from, &headers).ok_or_else(Fault::false_proof)?;
        read.insert(from, hashes);
    }
    // And the heights of the blocks past the checkpoints by their
    // coinbase, once a block, the blocks of a batch asked together.
    let chained: Vec<(Txid, u32, Proof)> = proven
        .into_iter()
        .map(|(txid, at, hash)| (txid, at, chained(network, at, hash, &read)))
        .collect();
    let unbound =
        |at: u32, verdict: Proof| verdict == Proof::Holds && checkpoint_for(network, at).is_none();
    let to_bind: Vec<(u32, Header)> = chained
        .iter()
        .filter(|(_, at, verdict)| unbound(*at, *verdict))
        .filter_map(|(_, at, _)| headers.found.get(at).map(|header| (*at, *header)))
        .collect();
    let heights = prove_heights(connection, network, &to_bind).await?;
    for (txid, at, verdict) in chained {
        let verdict = if unbound(at, verdict) {
            heights.get(&at).copied().unwrap_or(Proof::Unsure)
        } else {
            verdict
        };
        match verdict {
            Proof::Holds => {}
            Proof::Unsure => {
                unsure.insert(txid.to_string());
            }
            Proof::False | Proof::Elsewhere => return Err(Fault::false_proof()),
        }
    }
    Ok(unsure)
}

/// What `blockchain.block.headers` answers: so many headers, end to end
/// in one hex string.
#[derive(Deserialize)]
struct HeadersAnswer {
    hex: String,
}

/// Chains to the checkpoints read at once: see
/// [`crate::chain::electrum::sync::chains_from`], whose limit this is.
const CHAINS_AT_ONCE: usize = 8;

/// The headers of each of `reads`, a start and a count, a few reads at a
/// time, each as [`headers_from`] reads one: what a server sends short of
/// the count is asked for again, and a read it refuses is left out.
async fn chains_from(
    connection: &mut Connection,
    reads: &[(u32, u32)],
) -> Result<Vec<(u32, Vec<Header>)>, Fault> {
    let mut chains = Vec::with_capacity(reads.len());
    for batch in reads.chunks(CHAINS_AT_ONCE) {
        let params = batch
            .iter()
            .map(|(from, count)| json!([from, count]))
            .collect();
        let mut answers: Vec<Option<Vec<Header>>> = vec![None; batch.len()];
        connection
            .batch::<HeadersAnswer>("blockchain.block.headers", params, |index, result| {
                match result {
                    Ok(answer) => answers[index] = Some(headers_in(&answer)?),
                    Err(CallError::Refused { .. }) => {}
                    Err(other) => return Err(other),
                }
                Ok(())
            })
            .await?;
        for ((from, count), answer) in batch.iter().zip(answers) {
            let Some(mut headers) = answer else {
                continue;
            };
            headers.truncate(*count as usize);
            let got = headers.len() as u32;
            if got < *count && got > 0 {
                match headers_from(connection, from + got, count - got).await? {
                    Some(more) => headers.extend(more),
                    None => continue,
                }
            }
            chains.push((*from, headers));
        }
    }
    Ok(chains)
}

/// The headers of one answer, end to end in its hex string.
fn headers_in(answer: &HeadersAnswer) -> Result<Vec<Header>, CallError> {
    let unexpected = || CallError::Failed(Fault::other("unexpected response"));
    let bytes = data_encoding::HEXLOWER_PERMISSIVE
        .decode(answer.hex.as_bytes())
        .map_err(|_| unexpected())?;
    if bytes.len() % 80 != 0 {
        return Err(unexpected());
    }
    bytes
        .chunks(80)
        .map(|chunk| {
            bdk_wallet::bitcoin::consensus::encode::deserialize(chunk).map_err(|_| unexpected())
        })
        .collect()
}

/// The `count` headers from `from`, asked as many times as the server's
/// own limit takes; `None` when it refuses them.
async fn headers_from(
    connection: &mut Connection,
    from: u32,
    count: u32,
) -> Result<Option<Vec<Header>>, Fault> {
    let mut headers: Vec<Header> = Vec::with_capacity(count as usize);
    while (headers.len() as u32) < count {
        let next = from + headers.len() as u32;
        let left = count - headers.len() as u32;
        let answer = match connection
            .call::<HeadersAnswer>("blockchain.block.headers", json!([next, left]))
            .await
        {
            Ok(answer) => answer,
            Err(CallError::Refused { .. }) => return Ok(None),
            Err(other) => return Err(other.into()),
        };
        let bytes = data_encoding::HEXLOWER_PERMISSIVE
            .decode(answer.hex.as_bytes())
            .map_err(|_| Fault::other("unexpected response"))?;
        if bytes.is_empty() || bytes.len() % 80 != 0 {
            break;
        }
        for chunk in bytes.chunks(80) {
            let header: Header = bdk_wallet::bitcoin::consensus::encode::deserialize(chunk)
                .map_err(|_| Fault::other("unexpected response"))?;
            headers.push(header);
        }
    }
    headers.truncate(count as usize);
    Ok(Some(headers))
}

/// The server's tip, refused past any height a chain of `network` can
/// have reached, or in a header without the work of its height
/// ([`crate::chain::checked_tip`]), its height proven by its coinbase
/// ([`prove_height`]).
async fn read_tip(connection: &mut Connection, network: Network) -> Result<u32, Fault> {
    let tip: Tip = connection
        .call("blockchain.headers.subscribe", json!([]))
        .await?;
    let header: Header =
        deserialize_hex(&tip.hex).map_err(|_| Fault::other("unexpected response"))?;
    let height = crate::chain::checked_tip(network, tip.height, &header)?;
    height::tip_proven(prove_height(connection, network, height, &header).await?)?;
    Ok(height)
}

/// What the server proves of the height of `header`, its block at
/// `height`, as a descriptor wallet's sync asks it
/// ([`crate::chain::electrum::sync::prove_height`]): known already, or
/// its coinbase, txid and branch at position 0, then the transaction.
async fn prove_height(
    connection: &mut Connection,
    network: Network,
    height: u32,
    header: &Header,
) -> Result<Proof, Fault> {
    let hash = header.block_hash();
    if let Some(known) = height::known(network, height, hash) {
        return Ok(known);
    }
    let found: TxidFromPosRes = match connection
        .call(
            "blockchain.transaction.id_from_pos",
            json!([height, 0, true]),
        )
        .await
    {
        Ok(found) => found,
        Err(CallError::Refused { .. }) => return Ok(Proof::Unsure),
        Err(other) => return Err(other.into()),
    };
    let coinbase = match connection
        .call::<String>(
            "blockchain.transaction.get",
            json!([found.tx_hash.to_string()]),
        )
        .await
    {
        Ok(hex) => {
            deserialize_hex::<Transaction>(&hex).map_err(|_| Fault::other("unexpected response"))?
        }
        Err(CallError::Refused { .. }) => return Ok(Proof::Unsure),
        Err(other) => return Err(other.into()),
    };
    judge_height(connection, network, height, header, &found, &coinbase).await
}

/// What a coinbase the server sent proves of the height of `header`:
/// see [`prove_height`].
async fn judge_height(
    connection: &mut Connection,
    network: Network,
    height: u32,
    header: &Header,
    found: &TxidFromPosRes,
    coinbase: &Transaction,
) -> Result<Proof, Fault> {
    let hash = header.block_hash();
    let verdict =
        match height::coinbase_proof(height, header, coinbase, found.tx_hash, 0, &found.merkle) {
            Proof::Elsewhere => match header_again(connection, height).await? {
                Some(again) if again.block_hash() != hash => Proof::Unsure,
                Some(_) => Proof::False,
                None => Proof::Unsure,
            },
            verdict => verdict,
        };
    if verdict == Proof::Holds {
        height::remember(network, [(height, hash)]);
    }
    Ok(verdict)
}

/// [`prove_height`] for each of `blocks`, by height, those not known
/// already a batch at a time: their coinbases' positions in one round,
/// their transactions in the next, as a descriptor wallet's sync asks
/// them ([`crate::chain::electrum::sync::prove_heights`]). A request the
/// server refuses leaves its block unsure.
async fn prove_heights(
    connection: &mut Connection,
    network: Network,
    blocks: &[(u32, Header)],
) -> Result<HashMap<u32, Proof>, Fault> {
    let mut verdicts = HashMap::new();
    let mut unknown: Vec<(u32, Header)> = Vec::new();
    for (height, header) in blocks {
        if verdicts.contains_key(height) || unknown.iter().any(|(at, _)| at == height) {
            continue;
        }
        match height::known(network, *height, header.block_hash()) {
            Some(verdict) => {
                verdicts.insert(*height, verdict);
            }
            None => unknown.push((*height, *header)),
        }
    }
    for batch in unknown.chunks(TXS_PER_BATCH) {
        let params = batch
            .iter()
            .map(|(height, _)| json!([height, 0, true]))
            .collect();
        let mut found: Vec<Option<TxidFromPosRes>> = vec![None; batch.len()];
        connection
            .batch::<TxidFromPosRes>(
                "blockchain.transaction.id_from_pos",
                params,
                |index, result| {
                    match result {
                        Ok(position) => found[index] = Some(position),
                        Err(CallError::Refused { .. }) => {}
                        Err(other) => return Err(other),
                    }
                    Ok(())
                },
            )
            .await?;
        let asked: Vec<usize> = (0..batch.len()).filter(|i| found[*i].is_some()).collect();
        let params = asked
            .iter()
            .filter_map(|i| found[*i].as_ref())
            .map(|position| json!([position.tx_hash.to_string()]))
            .collect();
        let mut coinbases: Vec<Option<Transaction>> = vec![None; batch.len()];
        connection
            .batch::<String>("blockchain.transaction.get", params, |index, result| {
                match result {
                    Ok(hex) => {
                        coinbases[asked[index]] =
                            Some(deserialize_hex(&hex).map_err(|_| {
                                CallError::Failed(Fault::other("unexpected response"))
                            })?);
                    }
                    Err(CallError::Refused { .. }) => {}
                    Err(other) => return Err(other),
                }
                Ok(())
            })
            .await?;
        for (index, (height, header)) in batch.iter().enumerate() {
            let verdict = match (&found[index], &coinbases[index]) {
                (Some(position), Some(coinbase)) => {
                    judge_height(connection, network, *height, header, position, coinbase).await?
                }
                _ => Proof::Unsure,
            };
            verdicts.insert(*height, verdict);
        }
    }
    Ok(verdicts)
}

/// Coinbases asked at once: Fulcrum reads each from bitcoind, as it does
/// every transaction, and holds a client back past fifty waiting there.
const TXS_PER_BATCH: usize = 40;

/// The header at `height`, read again; `None` when the server refuses it.
async fn header_again(connection: &mut Connection, height: u32) -> Result<Option<Header>, Fault> {
    match connection
        .call::<String>("blockchain.block.header", json!([height]))
        .await
    {
        Ok(hex) => deserialize_hex::<Header>(&hex)
            .map(Some)
            .map_err(|_| Fault::other("unexpected response")),
        Err(CallError::Refused { .. }) => Ok(None),
        Err(other) => Err(other.into()),
    }
}

/// The height the history first lists each transaction at: the one
/// [`round_of`] reads it at, `None` in the mempool.
fn first_heights(history: &[Entry]) -> HashMap<Txid, Option<u32>> {
    let mut listed: HashMap<Txid, Option<u32>> = HashMap::with_capacity(history.len());
    for entry in history {
        listed
            .entry(entry.tx_hash)
            .or_insert_with(|| height_of(entry.height));
    }
    listed
}

/// Transactions past the round vouched for, with the time of their block.
type Vouched = HashMap<Txid, Option<u64>>;

/// The transactions past the round whose coins may be confirmed where
/// the history puts them, and the time of their block. Vouched for
/// already: those the wallet holds there, each coin of them paying as
/// listed, and those this session proved on the same server for every
/// coin listed of them ([`proven_coin`]). The
/// others are returned, with their height, to read again and prove
/// ([`ReadAgain::prove`]).
fn past_the_round(
    network: Network,
    server: &str,
    ours: &ScriptBuf,
    unspent: &[Unspent],
    listed: &HashMap<Txid, Option<u32>>,
    round: &[Picked],
    held: &[AddressTx],
) -> (Vouched, Vec<(Txid, u32)>) {
    let in_round: HashSet<Txid> = round.iter().map(|(txid, _)| *txid).collect();
    let held: HashMap<&str, &AddressTx> = held.iter().map(|tx| (tx.txid.as_str(), tx)).collect();
    // Each transaction past the round, its height, and whether every coin
    // of it is vouched for so far, and when.
    let mut past: HashMap<Txid, (u32, Option<Option<u64>>)> = HashMap::new();
    let mut order: Vec<Txid> = Vec::new();
    for coin in unspent {
        if in_round.contains(&coin.tx_hash) {
            continue;
        }
        let Some(Some(height)) = listed.get(&coin.tx_hash).copied() else {
            continue;
        };
        let txid = coin.tx_hash.to_string();
        let from_held = held
            .get(txid.as_str())
            .filter(|tx| tx.height == Some(height) && tx.pays(coin.tx_pos, coin.value))
            .map(|tx| tx.timestamp);
        let proven = || {
            let coin_proven = ProvenCoin {
                script: ours.clone(),
                value: coin.value,
                height,
                time: None,
            };
            proven_coin(
                network,
                server,
                OutPoint::new(coin.tx_hash, coin.tx_pos),
                &coin_proven,
            )
        };
        let vouched = from_held.or_else(proven);
        let entry = past.entry(coin.tx_hash).or_insert_with(|| {
            order.push(coin.tx_hash);
            (height, vouched)
        });
        // One coin not vouched for leaves the transaction to read again.
        if vouched.is_none() {
            entry.1 = None;
        }
    }
    let mut vouched = HashMap::new();
    let mut unread = Vec::new();
    for txid in order {
        match past[&txid] {
            (_, Some(time)) => {
                vouched.insert(txid, time);
            }
            (height, None) => unread.push((txid, height)),
        }
    }
    (vouched, unread)
}

/// What reading again the transactions past the round needs.
struct ReadAgain<'a> {
    server: &'a str,
    network: Network,
    tip: u32,
    ours: &'a ScriptBuf,
    unspent: &'a [Unspent],
    kept: &'a Kept,
}

impl ReadAgain<'_> {
    /// Reads again each transaction of `unread`, a few at a time, each
    /// counted against what the sync may keep and dropped once its coins
    /// are checked, then proves it where the history puts it ([`prove`]).
    /// One read that does not pay the coins listed of it refuses the
    /// server, as a proof that does not hold does; one whose proof is
    /// unsure is left out of those returned. The others are remembered
    /// for the session ([`remember_coin`]), with the time of their block.
    async fn prove(
        &self,
        connection: &mut Connection,
        unread: &[(Txid, u32)],
        headers: &Headers,
    ) -> Result<Vouched, Fault> {
        if unread.is_empty() {
            return Ok(HashMap::new());
        }
        let mut coins: HashMap<Txid, Vec<&Unspent>> = HashMap::new();
        for coin in self.unspent {
            coins.entry(coin.tx_hash).or_default().push(coin);
        }
        for chunk in unread.chunks(TXS_AT_ONCE) {
            let txids: Vec<Txid> = chunk.iter().map(|(txid, _)| *txid).collect();
            for (txid, tx) in txids.iter().zip(fetch_txs(connection, &txids).await?) {
                self.kept.add(tx.total_size())?;
                let paid =
                    coins.get(txid).into_iter().flatten().all(|coin| {
                        crate::chain::proof::pays(&tx, coin.tx_pos, self.ours, coin.value)
                    });
                if !paid {
                    return Err(Fault::coin_not_paid());
                }
            }
        }
        let unsure = prove(connection, self.network, self.tip, unread, headers).await?;
        let mut proven = HashMap::new();
        for (txid, height) in unread {
            if unsure.contains(&txid.to_string()) {
                continue;
            }
            let time = headers
                .found
                .get(height)
                .map(|header| u64::from(header.time));
            for coin in coins.get(txid).into_iter().flatten() {
                let coin_proven = ProvenCoin {
                    script: self.ours.clone(),
                    value: coin.value,
                    height: *height,
                    time,
                };
                remember_coin(
                    self.network,
                    self.server,
                    OutPoint::new(*txid, coin.tx_pos),
                    coin_proven,
                );
            }
            proven.insert(*txid, time);
        }
        Ok(proven)
    }
}

/// The coins of the address, as far as what was read vouches for each.
/// A coin of a transaction of the round must be an output of it that
/// pays the address that much, or the server is refused, and it is as
/// confirmed as that transaction. One of a transaction past the round is
/// confirmed where the history puts it once [`past_the_round`] or
/// [`ReadAgain::prove`] vouches for it, at the time they give. Any other
/// one is taken as unconfirmed: what the server says of a coin alone
/// confirms nothing. A coin listed twice counts once.
fn coins(
    unspent: Vec<Unspent>,
    listed: &HashMap<Txid, Option<u32>>,
    txs: &[AddressTx],
    past: &Vouched,
    times: &HashMap<u32, u64>,
) -> Result<Vec<AddressUtxo>, Fault> {
    let in_round: HashMap<&str, &AddressTx> = txs.iter().map(|tx| (tx.txid.as_str(), tx)).collect();
    let mut seen = HashSet::new();
    let mut coins = Vec::new();
    for coin in unspent {
        if !seen.insert((coin.tx_hash, coin.tx_pos)) {
            continue;
        }
        let txid = coin.tx_hash.to_string();
        let (height, timestamp) = match in_round.get(txid.as_str()) {
            Some(tx) => {
                if !tx.pays(coin.tx_pos, coin.value) {
                    return Err(Fault::coin_not_paid());
                }
                let height = tx.height;
                (
                    height,
                    height.and_then(|height| times.get(&height).copied()),
                )
            }
            None => match (
                listed.get(&coin.tx_hash).copied().flatten(),
                past.get(&coin.tx_hash),
            ) {
                (Some(height), Some(time)) => {
                    (Some(height), time.or_else(|| times.get(&height).copied()))
                }
                _ => (None, None),
            },
        };
        coins.push(AddressUtxo {
            txid,
            vout: coin.tx_pos,
            value_sats: coin.value,
            height,
            timestamp,
        });
    }
    Ok(coins)
}

/// One transaction as seen from the watched address: the shape the
/// Esplora path gives it.
fn to_address_tx(
    tx: &Transaction,
    height: Option<u32>,
    prevouts: &HashMap<OutPoint, TxOut>,
    ours: &ScriptBuf,
    network: Network,
) -> AddressTx {
    let coinbase = tx.is_coinbase();
    let received: u64 = tx
        .output
        .iter()
        .filter(|output| output.script_pubkey == *ours)
        .map(|output| output.value.to_sat())
        .fold(0, u64::saturating_add);
    let mut spent = 0u64;
    let mut paid_in = Some(0u64);
    let inputs = tx
        .input
        .iter()
        .map(|input| {
            // A coinbase input spends nothing: its outpoint is all
            // zeroes and must never reach a screen.
            if coinbase {
                return TxIo::default();
            }
            let spends = input.previous_output;
            match prevouts.get(&spends) {
                Some(prevout) => {
                    let value = prevout.value.to_sat();
                    let is_mine = prevout.script_pubkey == *ours;
                    if is_mine {
                        spent = spent.saturating_add(value);
                    }
                    paid_in = paid_in.and_then(|sum| sum.checked_add(value));
                    TxIo {
                        address: network.address_of(&prevout.script_pubkey),
                        value_sats: Some(value),
                        is_mine,
                        prev_txid: Some(spends.txid.to_string()),
                        prev_vout: Some(spends.vout),
                        ..TxIo::default()
                    }
                }
                None => {
                    paid_in = None;
                    TxIo {
                        prev_txid: Some(spends.txid.to_string()),
                        prev_vout: Some(spends.vout),
                        ..TxIo::default()
                    }
                }
            }
        })
        .collect();
    let outputs = tx
        .output
        .iter()
        .map(|output| TxIo {
            address: network.address_of(&output.script_pubkey),
            value_sats: Some(output.value.to_sat()),
            is_mine: output.script_pubkey == *ours,
            change: false,
            op_return: tx_extras::op_return_of(&output.script_pubkey),
            ..TxIo::default()
        })
        .collect();
    let paid_out = tx
        .output
        .iter()
        .try_fold(0u64, |sum, output| sum.checked_add(output.value.to_sat()));
    let fee = match (coinbase, paid_in, paid_out) {
        (false, Some(paid_in), Some(paid_out)) => paid_in.checked_sub(paid_out),
        _ => None,
    };
    let extras = tx_extras::analyze(tx, |outpoint| prevouts.get(outpoint).cloned());
    AddressTx {
        txid: tx.compute_txid().to_string(),
        net_sats: crate::chain::net_sats(received, spent),
        fee_sats: fee,
        height,
        timestamp: None,
        vsize: tx.vsize() as u64,
        inputs,
        outputs,
        extras: Some(extras),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{FakeElectrum, nowhere, script, transaction};

    /// The state of the address, read with no status heard: never set
    /// aside.
    async fn fetch_state(
        target: &Target,
        address: &str,
        network: Network,
        proxy: Option<&str>,
        held: &[AddressTx],
    ) -> Result<AddressWatchState, Fault> {
        super::fetch_state(target, address, network, proxy, held, None)
            .await
            .map(|state| state.expect("nothing is set aside with no status heard"))
    }

    /// The BIP-173 test vector address, and its script.
    const ADDRESS: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    const OURS: &str = "0014751e76e8199196d454941c45d1b3a323f1433bd6";

    fn target(server: &FakeElectrum) -> Target {
        Target::new(format!("tcp://{}", server.address), None)
    }

    /// Someone funds a transaction, pays the address from it, and the
    /// address pays onwards, keeping change.
    fn story() -> (Transaction, Transaction, Transaction) {
        let parent = transaction(&[nowhere(7, 0)], &[(&script(9), 80_000)]);
        let payment = transaction(
            &[OutPoint::new(parent.compute_txid(), 0)],
            &[(OURS, 50_000), (&script(9), 29_000)],
        );
        let spend = transaction(
            &[OutPoint::new(payment.compute_txid(), 0)],
            &[(&script(8), 30_000), (OURS, 19_500)],
        );
        (parent, payment, spend)
    }

    /// What a round keeps of each transaction, its raw bytes and every
    /// input and output, counts against what one sync may keep: a server
    /// that sends enough of them fails the sync instead of filling
    /// memory.
    #[tokio::test]
    async fn a_round_keeps_so_much_and_no_more() {
        let server = FakeElectrum::start().await;
        let (parent, payment, spend) = story();
        for tx in [&parent, &payment, &spend] {
            server.add_tx(tx);
        }
        let round: Vec<Picked> = vec![
            (spend.compute_txid(), None),
            (payment.compute_txid(), Some(90)),
        ];
        let ours = ScriptBuf::from_hex(OURS).unwrap();
        let mut connection = Connection::open(&target(&server), None).await.unwrap();
        let unbound = Kept::up_to(usize::MAX);
        let all = read(
            &mut connection,
            &round,
            &ours,
            Network::Signet,
            &unbound,
            &[],
            &HashSet::new(),
        )
        .await
        .unwrap();
        let first = crate::chain::held_by(&all[0]);
        let tight = Kept::up_to(first);
        let refused = read(
            &mut connection,
            &round,
            &ours,
            Network::Signet,
            &tight,
            &[],
            &HashSet::new(),
        )
        .await
        .unwrap_err();
        assert!(
            refused.starts_with("the server sent more than"),
            "{refused}"
        );
    }

    /// What the wallet holds, at the height the server lists it now, is
    /// not read again, nor the block it is in: a sync reads what is new
    /// or moved, and comes to the state a whole reading gives.
    #[tokio::test]
    async fn a_sync_reads_only_what_is_new_or_moved() {
        let server = FakeElectrum::start().await;
        let (parent, payment, spend) = story();
        for tx in [&parent, &payment, &spend] {
            server.add_tx(tx);
        }
        server.set_history(
            OURS,
            &[(payment.compute_txid(), 90), (spend.compute_txid(), 0)],
        );
        server.set_unspent(OURS, &[(spend.compute_txid(), 1, 0, 19_500)]);
        let asked = |method: &str| {
            let state = server.state.lock().unwrap();
            state.asked.iter().filter(|asked| *asked == method).count()
        };
        let fetch = |held: Vec<AddressTx>| {
            let target = target(&server);
            async move {
                fetch_state(&target, ADDRESS, Network::Signet, None, &held)
                    .await
                    .unwrap()
            }
        };

        let whole = fetch(Vec::new()).await;
        let (txs, headers) = (
            asked("blockchain.transaction.get"),
            asked("blockchain.block.header"),
        );
        assert_eq!(txs, 3, "both, and the parent of the payment");
        let again = fetch(whole.txs.clone()).await;
        assert_eq!(again, whole);
        assert_eq!(asked("blockchain.transaction.get"), txs);
        // The genesis block, and no other.
        assert_eq!(asked("blockchain.block.header"), headers + 1);

        // The spend confirms: it alone is read, its input paid by the
        // payment the wallet holds, and the one block it is in.
        server.set_history(
            OURS,
            &[(payment.compute_txid(), 90), (spend.compute_txid(), 95)],
        );
        server.set_unspent(OURS, &[(spend.compute_txid(), 1, 95, 19_500)]);
        let moved = fetch(again.txs.clone()).await;
        assert_eq!(asked("blockchain.transaction.get"), txs + 1);
        assert_eq!(asked("blockchain.block.header"), headers + 3);
        assert_eq!(moved.txs[0].height, Some(95));
        assert_eq!(moved, fetch(Vec::new()).await);
    }

    #[tokio::test]
    async fn an_address_reads_over_electrum_as_over_esplora() {
        let server = FakeElectrum::start().await;
        let (parent, payment, spend) = story();
        for tx in [&parent, &payment, &spend] {
            server.add_tx(tx);
        }
        server.set_history(
            OURS,
            &[(payment.compute_txid(), 90), (spend.compute_txid(), 0)],
        );
        server.set_unspent(OURS, &[(spend.compute_txid(), 1, 0, 19_500)]);

        let state = fetch_state(&target(&server), ADDRESS, Network::Signet, None, &[])
            .await
            .unwrap();
        assert_eq!(state.tip_height, 100);
        assert_eq!(state.txs.len(), 2);
        // Newest first: the one still in the mempool.
        let (pending, received) = (&state.txs[0], &state.txs[1]);
        assert_eq!(pending.txid, spend.compute_txid().to_string());
        assert_eq!(pending.height, None);
        assert_eq!(pending.net_sats, 19_500 - 50_000);
        assert_eq!(pending.fee_sats, Some(500));
        assert!(pending.inputs[0].is_mine);
        assert_eq!(
            pending.inputs[0].prev_txid,
            Some(payment.compute_txid().to_string())
        );
        assert_eq!(received.txid, payment.compute_txid().to_string());
        assert_eq!(received.net_sats, 50_000);
        assert_eq!(received.fee_sats, Some(1_000));
        assert_eq!(received.height, Some(90));
        assert_eq!(received.timestamp, Some(1_700_000_090));
        assert_eq!(received.vsize, payment.vsize() as u64);
        assert_eq!(received.inputs[0].value_sats, Some(80_000));
        assert!(!received.inputs[0].is_mine);
        assert_eq!(received.outputs[0].address.as_deref(), Some(ADDRESS));
        assert!(received.outputs[0].is_mine);
        assert!(received.extras.is_some());
        assert_eq!(
            state.utxos,
            vec![AddressUtxo {
                txid: spend.compute_txid().to_string(),
                vout: 1,
                value_sats: 19_500,
                height: None,
                timestamp: None,
            }]
        );
        assert!(!state.truncated);
        assert_eq!(state.history_cursor, None);
        assert_eq!(crate::wallet::views::address_balance(&state).total, 19_500);
    }

    /// A long history comes in rounds, newest first, each continuing
    /// from the cursor the one before left.
    #[tokio::test]
    async fn a_long_history_comes_in_rounds() {
        let server = FakeElectrum::start().await;
        let payments: Vec<Transaction> = (0..5u8)
            .map(|n| transaction(&[nowhere(n, 0)], &[(OURS, 1_000 + u64::from(n))]))
            .collect();
        for tx in &payments {
            server.add_tx(tx);
        }
        // Two in block 10, in that order within it, then one a block.
        let heights = [10, 10, 11, 12, 13];
        let history: Vec<(Txid, i64)> = payments
            .iter()
            .zip(heights)
            .map(|(tx, height)| (tx.compute_txid(), height))
            .collect();
        server.set_history(OURS, &history);
        let txid = |n: usize| payments[n].compute_txid().to_string();
        let target = target(&server);

        let first = state_in_rounds_of(&target, ADDRESS, Network::Signet, None, 2, &[], None)
            .await
            .unwrap()
            .unwrap();
        let listed: Vec<String> = first.txs.iter().map(|tx| tx.txid.clone()).collect();
        assert_eq!(listed, [txid(4), txid(3)]);
        assert!(first.truncated);
        assert_eq!(first.history_cursor, Some(txid(3)));
        // A payment whose funding transaction the server does not have
        // has no known fee, and nothing worse.
        assert_eq!(first.txs[0].fee_sats, None);
        assert_eq!(first.txs[0].net_sats, 1_004);

        let second = history_in_rounds_of(&target, ADDRESS, Network::Signet, &txid(3), None, 2)
            .await
            .unwrap();
        let listed: Vec<String> = second.txs.iter().map(|tx| tx.txid.clone()).collect();
        assert_eq!(listed, [txid(2), txid(1)]);
        assert_eq!(second.cursor, Some(txid(1)));
        let last = history_in_rounds_of(&target, ADDRESS, Network::Signet, &txid(1), None, 2)
            .await
            .unwrap();
        let listed: Vec<String> = last.txs.iter().map(|tx| tx.txid.clone()).collect();
        assert_eq!(listed, [txid(0)]);
        assert_eq!(last.cursor, None);

        // A cursor the history no longer holds: sync first.
        let moved = history_in_rounds_of(
            &target,
            ADDRESS,
            Network::Signet,
            &nowhere(9, 0).txid.to_string(),
            None,
            2,
        )
        .await
        .unwrap_err();
        assert!(moved.contains("changed since the last sync"), "{moved}");
    }

    /// What an earlier version kept of a spend whose own coin it could not
    /// read: the coin without its value, the change as a receipt.
    fn read_wrong(spend: &AddressTx) -> AddressTx {
        let mut wrong = spend.clone();
        for input in &mut wrong.inputs {
            input.value_sats = None;
            input.is_mine = false;
        }
        wrong.net_sats = 19_500;
        wrong.fee_sats = None;
        wrong
    }

    /// A server that will not send what a wrong reading needs to be
    /// corrected does not fail the sync, which went through without it:
    /// the reading stays, and is corrected by the next server that will.
    /// Its time, proven with its block, is not read again from a header.
    #[tokio::test]
    async fn a_reading_that_cannot_be_corrected_yet_stays_as_it_was() {
        let server = FakeElectrum::start().await;
        let (_, payment, spend) = story();
        let newer = transaction(&[nowhere(3, 0)], &[(OURS, 1_000)]);
        server.add_tx(&spend);
        server.add_tx(&newer);
        server.set_history(
            OURS,
            &[
                (payment.compute_txid(), 90),
                (spend.compute_txid(), 95),
                (newer.compute_txid(), 99),
            ],
        );
        server.set_unspent(OURS, &[]);
        let sync = |held: Vec<AddressTx>| {
            let target = target(&server);
            async move {
                state_in_rounds_of(&target, ADDRESS, Network::Signet, None, 1, &held, None)
                    .await
                    .unwrap()
                    .unwrap()
                    .txs
            }
        };
        let prevouts = HashMap::from([(
            OutPoint::new(payment.compute_txid(), 0),
            payment.output[0].clone(),
        )]);
        let ours = ScriptBuf::from_hex(OURS).unwrap();
        let mut right = to_address_tx(&spend, Some(95), &prevouts, &ours, Network::Signet);
        right.timestamp = Some(1_700_000_000);
        let wrong = read_wrong(&right);

        assert_eq!(sync(vec![wrong.clone()]).await[1], wrong);
        server.add_tx(&payment);
        assert_eq!(sync(vec![wrong]).await[1], right);
    }

    /// A spend an earlier version read as the receipt of its change is
    /// read again at the next sync, in the round and past it, at the
    /// height it was held at all along, and then no more. A transaction
    /// whose funds are not the address's, its fee unknown for good, is
    /// not read again.
    #[tokio::test]
    async fn a_spend_kept_as_the_receipt_of_its_change_is_read_again() {
        let server = FakeElectrum::start().await;
        let (parent, payment, spend) = story();
        let newer = transaction(&[nowhere(3, 0)], &[(OURS, 1_000)]);
        for tx in [&parent, &payment, &spend, &newer] {
            server.add_tx(tx);
        }
        let listed = [
            (payment.compute_txid(), 90),
            (spend.compute_txid(), 95),
            (newer.compute_txid(), 99),
        ];
        server.set_history(OURS, &listed);
        server.set_unspent(OURS, &[]);
        let sync = |per_round: usize, held: Vec<AddressTx>| {
            let target = target(&server);
            async move {
                state_in_rounds_of(
                    &target,
                    ADDRESS,
                    Network::Signet,
                    None,
                    per_round,
                    &held,
                    None,
                )
                .await
                .unwrap()
                .unwrap()
                .txs
            }
        };
        let gets = || {
            let state = server.state.lock().unwrap();
            let get = "blockchain.transaction.get";
            state.asked.iter().filter(|asked| *asked == get).count()
        };

        let right = sync(10, Vec::new()).await;
        assert_eq!(right[1].txid, spend.compute_txid().to_string());
        assert_eq!(right[1].net_sats, 19_500 - 50_000);
        let mut held = right.clone();
        held[1] = read_wrong(&right[1]);

        // In the round, then past it: only the newest is in a round of
        // one, and the spend comes after it.
        assert_eq!(sync(10, held.clone()).await, right);
        let past = sync(1, held).await;
        assert_eq!(past, right[..2]);

        // Right, it is not read again, nor the payment, whose own funds
        // are of a transaction the address has no part in.
        let mut held = right.clone();
        held[2].inputs[0].value_sats = None;
        held[2].fee_sats = None;
        let before = gets();
        sync(1, held.clone()).await;
        assert_eq!(sync(10, held.clone()).await, held);
        assert_eq!(gets(), before);
    }

    /// The payment that funded a spend of the address, listed in its
    /// history but out of the round: a server that will not send it
    /// fails the reading, or the spend would read as its change received.
    /// Served, the spend reads as what it is.
    #[tokio::test]
    async fn a_listed_payment_the_server_will_not_send_fails_the_round() {
        let (parent, payment, spend) = story();
        for serves_payment in [false, true] {
            let server = FakeElectrum::start().await;
            server.add_tx(&parent);
            server.add_tx(&spend);
            if serves_payment {
                server.add_tx(&payment);
            }
            server.set_history(
                OURS,
                &[(payment.compute_txid(), 10), (spend.compute_txid(), 11)],
            );
            server.set_unspent(OURS, &[(spend.compute_txid(), 1, 11, 19_500)]);
            let read = state_in_rounds_of(
                &target(&server),
                ADDRESS,
                Network::Signet,
                None,
                1,
                &[],
                None,
            )
            .await;
            if serves_payment {
                let state = read.unwrap().unwrap();
                assert_eq!(state.txs.len(), 1);
                assert_eq!(state.txs[0].txid, spend.compute_txid().to_string());
                assert_eq!(state.txs[0].net_sats, 19_500 - 50_000);
            } else {
                let refused = read.unwrap_err();
                assert!(refused.contains("refused"), "{refused}");
            }
        }

        // Held by the wallet from an older round, the payment is not
        // asked for: the spend reads as what it is on a server that will
        // not send it.
        let serving = FakeElectrum::start().await;
        for tx in [&parent, &payment, &spend] {
            serving.add_tx(tx);
        }
        serving.set_history(OURS, &[(payment.compute_txid(), 10)]);
        let held = state_in_rounds_of(
            &target(&serving),
            ADDRESS,
            Network::Signet,
            None,
            1,
            &[],
            None,
        )
        .await
        .unwrap()
        .unwrap()
        .txs;
        let server = FakeElectrum::start().await;
        server.add_tx(&parent);
        server.add_tx(&spend);
        server.set_history(
            OURS,
            &[(payment.compute_txid(), 10), (spend.compute_txid(), 11)],
        );
        server.set_unspent(OURS, &[(spend.compute_txid(), 1, 11, 19_500)]);
        let state = state_in_rounds_of(
            &target(&server),
            ADDRESS,
            Network::Signet,
            None,
            1,
            &held,
            None,
        )
        .await
        .unwrap()
        .unwrap();
        let read = state
            .txs
            .iter()
            .find(|tx| tx.txid == spend.compute_txid().to_string())
            .expect("the spend is read");
        assert_eq!(read.net_sats, 19_500 - 50_000);
    }

    /// A server that will not send a history this long says so, and the
    /// message names what can read it. One that sends more than a line
    /// may hold is cut off with the same kind of message.
    #[tokio::test]
    async fn a_history_too_long_for_the_server_says_what_reads_it() {
        let server = FakeElectrum::start().await;
        server.state.lock().unwrap().refuse.insert(
            "blockchain.scripthash.get_history",
            "history too large".to_owned(),
        );
        let refused = fetch_state(&target(&server), ADDRESS, Network::Signet, None, &[])
            .await
            .unwrap_err();
        assert!(
            refused.contains("too long for it (history too large)"),
            "{refused}"
        );
        assert!(refused.contains("Esplora"), "{refused}");

        let server = FakeElectrum::start().await;
        server.state.lock().unwrap().flood =
            Some(("blockchain.scripthash.get_history", MAX_LINE + 4096));
        let flooded = fetch_state(&target(&server), ADDRESS, Network::Signet, None, &[])
            .await
            .unwrap_err();
        assert!(
            flooded.contains("longer than an Electrum answer"),
            "{flooded}"
        );
    }

    /// A transaction is what its hash says: bytes of another one sent in
    /// its place are refused, whatever they hold.
    #[tokio::test]
    async fn a_transaction_passed_off_as_another_is_refused() {
        let server = FakeElectrum::start().await;
        let (_, payment, spend) = story();
        server.set_history(OURS, &[(payment.compute_txid(), 90)]);
        server.state.lock().unwrap().txs.insert(
            payment.compute_txid(),
            bdk_wallet::bitcoin::consensus::encode::serialize_hex(&spend),
        );
        let error = fetch_state(&target(&server), ADDRESS, Network::Signet, None, &[])
            .await
            .unwrap_err();
        assert_eq!(error, "unexpected response");
    }

    /// A coin of a transaction past the round counts as confirmed once
    /// that transaction, read again, pays it and is proven where the
    /// history puts it, or once the wallet holds it there: a server that
    /// fills the round with what it can prove and lists a coin past it,
    /// of any value, confirms nothing it cannot back. Proven once, it is
    /// not read and proven again for the rest of the session.
    #[tokio::test]
    async fn a_coin_past_the_round_counts_once_proven() {
        use bdk_wallet::bitcoin::hashes::Hash;
        // An address of this test alone: a test that removes a wallet of
        // the shared one forgets what was proven of it, on every server.
        let alone = ScriptBuf::new_p2wsh(&bdk_wallet::bitcoin::WScriptHash::from_byte_array(
            [0xc5; 32],
        ));
        let address =
            bdk_wallet::bitcoin::Address::from_script(&alone, bdk_wallet::bitcoin::Network::Signet)
                .unwrap()
                .to_string();
        let ours = alone.to_hex_string();
        let parent = transaction(&[nowhere(7, 0)], &[(&script(9), 80_000)]);
        let payment = transaction(
            &[OutPoint::new(parent.compute_txid(), 0)],
            &[(&ours, 50_000), (&script(9), 29_000)],
        );
        let newer = transaction(&[nowhere(3, 0)], &[(&ours, 1_000)]);
        let paid = payment.compute_txid();
        let start = || async {
            let server = FakeElectrum::start().await;
            for tx in [&parent, &payment, &newer] {
                server.add_tx(tx);
            }
            server.set_history(&ours, &[(paid, 90), (newer.compute_txid(), 95)]);
            server.set_unspent(&ours, &[(paid, 0, 90, 50_000)]);
            server
        };
        let state_with = |server: &FakeElectrum, held: Vec<AddressTx>| {
            let target = target(server);
            let address = address.clone();
            async move {
                state_in_rounds_of(&target, &address, Network::Signet, None, 1, &held, None)
                    .await
                    .map(|state| state.expect("nothing is set aside with no status heard"))
            }
        };
        let asked = |server: &FakeElectrum, method: &str| {
            let state = server.state.lock().unwrap();
            state.asked.iter().filter(|asked| *asked == method).count()
        };
        let reads = |server: &FakeElectrum| {
            (
                asked(server, "blockchain.transaction.get"),
                asked(server, "blockchain.transaction.get_merkle"),
            )
        };

        let server = start().await;
        let state = state_with(&server, Vec::new()).await.unwrap();
        assert_eq!(state.txs.len(), 1, "the round holds the newer one alone");
        assert_eq!(state.utxos[0].height, Some(90));
        assert_eq!(state.utxos[0].timestamp, Some(1_700_000_090));
        // Proven this session: nothing read again for it, the round
        // held as it was.
        let before = reads(&server);
        let again = state_with(&server, state.txs.clone()).await.unwrap();
        assert_eq!(again.utxos, state.utxos);
        assert_eq!(reads(&server), before);

        // Held there, paying it, on another server: nothing read for it.
        let server = start().await;
        let held = state_in_rounds_of(
            &target(&server),
            &address,
            Network::Signet,
            None,
            10,
            &[],
            None,
        )
        .await
        .unwrap()
        .unwrap()
        .txs;
        let before = reads(&server);
        let state = state_with(&server, held).await.unwrap();
        assert_eq!(state.utxos[0].height, Some(90));
        assert_eq!(reads(&server), before);

        // More than its transaction pays.
        server.set_unspent(&ours, &[(paid, 0, 90, 5_000_000)]);
        let refused = state_with(&server, Vec::new()).await.unwrap_err();
        assert!(refused.contains("does not pay"), "{refused}");

        // A branch that does not hold, for the coin past the round.
        let server = start().await;
        server
            .state
            .lock()
            .unwrap()
            .branches
            .insert(paid, (vec!["ab".repeat(32)], 0));
        let refused = state_with(&server, Vec::new()).await.unwrap_err();
        assert_eq!(refused, crate::chain::proof::FALSE_PROOF);
    }

    /// What is read again past the round counts against what one sync
    /// may keep, as what a round reads does.
    #[tokio::test]
    async fn what_is_read_past_the_round_keeps_so_much_and_no_more() {
        let server = FakeElectrum::start().await;
        let (parent, payment, _) = story();
        server.add_tx(&parent);
        server.add_tx(&payment);
        let paid = payment.compute_txid();
        server.set_history(OURS, &[(paid, 90)]);
        let unspent = vec![Unspent {
            tx_hash: paid,
            tx_pos: 0,
            value: 50_000,
        }];
        let ours = ScriptBuf::from_hex(OURS).unwrap();
        let tight = Kept::up_to(payment.total_size() - 1);
        let read_again = ReadAgain {
            server: "nowhere",
            network: Network::Signet,
            tip: 100,
            ours: &ours,
            unspent: &unspent,
            kept: &tight,
        };
        let mut connection = Connection::open(&target(&server), None).await.unwrap();
        let headers = block_headers(&mut connection, [90]).await.unwrap();
        let refused = read_again
            .prove(&mut connection, &[(paid, 90)], &headers)
            .await
            .unwrap_err();
        assert!(
            refused.starts_with("the server sent more than"),
            "{refused}"
        );
    }

    /// An onion server without a route to it: nothing is opened.
    #[tokio::test]
    async fn an_onion_server_without_tor_is_never_reached() {
        let onion = Target::new(
            "tcp://gerfautexample000000000000000000000000000000000000000.onion:50001",
            None,
        );
        let error = fetch_state(&onion, ADDRESS, Network::Signet, None, &[])
            .await
            .unwrap_err();
        assert!(error.starts_with("tor: "), "{error}");
    }

    /// The wallet manager syncs a watched address over Electrum, where
    /// it used to ask for an Esplora backend.
    #[tokio::test]
    async fn the_manager_syncs_a_watched_address_over_electrum() {
        let server = FakeElectrum::start().await;
        let (parent, payment, _) = story();
        server.add_tx(&parent);
        server.add_tx(&payment);
        server.set_history(OURS, &[(payment.compute_txid(), 90)]);
        server.set_unspent(OURS, &[(payment.compute_txid(), 0, 90, 50_000)]);
        let dir = tempfile::tempdir().unwrap();
        let manager =
            crate::WalletManager::open(dir.path(), crate::store::VaultKey::Raw([7; 32])).unwrap();
        manager
            .set_backend(Network::Signet, server.backend())
            .await
            .unwrap();
        let parsed = crate::input::parse_input(ADDRESS).unwrap();
        let wallet = manager
            .add_wallet("Watched", &parsed, Network::Signet)
            .await
            .unwrap();
        let report = manager.sync_wallet(&wallet.id).await.unwrap();
        assert_eq!(report.new_txs.len(), 1);
        assert_eq!(report.balance.confirmed, 50_000);
        let snapshot = manager.wallet_snapshot(&wallet.id).await.unwrap();
        assert_eq!(snapshot.txs[0].fee_sats, Some(1_000));
        assert_eq!(manager.load_more_history(&wallet.id).await.unwrap(), 0);
    }

    const SIGNET_ELECTRUM: &str = "ssl://signet-electrumx.wakiyamap.dev:50002";
    /// Where a recent block is read. It serves no address routes.
    const SIGNET_ESPLORA: &str = "https://mempool.emzy.de/signet/api";
    /// Where the address is read. It limits requests per address: this
    /// test asks it for a handful.
    const SIGNET_ADDRESSES: &str = "https://blockstream.info/signet/api";

    /// Live. An address a recent signet transaction spent from, with a
    /// short history, read over Electrum and over Esplora: the same
    /// transactions, with the same amounts, fees, sizes, heights, times
    /// and deep facts, and the same coins. A few requests to each
    /// Esplora server, and the Electrum calls of one round.
    #[tokio::test]
    #[ignore = "talks to public signet servers"]
    async fn live_an_address_reads_the_same_over_electrum_and_esplora() {
        let esplora = crate::chain::esplora::client(SIGNET_ESPLORA, None).unwrap();
        let addresses = crate::chain::esplora::client(SIGNET_ADDRESSES, None).unwrap();
        let tip = esplora.height().await.unwrap();
        let block = esplora
            .get_bytes(&format!("/block-height/{}", tip - 3))
            .await
            .unwrap();
        let block = String::from_utf8(block).unwrap();
        let txids: Vec<bdk_wallet::bitcoin::Txid> = esplora
            .get_json(&format!("/block/{}/txids", block.trim()))
            .await
            .unwrap();
        let mut address = None;
        // The address an input of a recent transaction spent from: one
        // that was paid, then spent, so both sides are read.
        for txid in txids.iter().skip(1).take(12) {
            let Ok(Some(tx)) = esplora.tx(txid).await else {
                continue;
            };
            let spent = tx.input[0].previous_output;
            let Ok(Some(parent)) = esplora.tx(&spent.txid).await else {
                continue;
            };
            let Some(candidate) = parent.output.get(spent.vout as usize).and_then(|output| {
                bdk_wallet::bitcoin::Address::from_script(
                    &output.script_pubkey,
                    bdk_wallet::bitcoin::Network::Signet,
                )
                .ok()
            }) else {
                continue;
            };
            let Ok(stats) = addresses
                .get_json::<crate::chain::esplora::api::AddressStats>(&format!(
                    "/address/{candidate}"
                ))
                .await
            else {
                continue;
            };
            if (1..=40).contains(&(stats.chain_stats.tx_count + stats.mempool_stats.tx_count)) {
                address = Some(candidate.to_string());
                break;
            }
        }
        let address = address.expect("a recent signet address with a short history");
        println!("reading {address}");
        let by_esplora =
            crate::chain::esplora::fetch_address_state(&addresses, &address, Network::Signet, &[])
                .await
                .unwrap();

        // The server signs its own certificate: accepted by its
        // fingerprint, the way the settings screen does it.
        let pin = match super::super::inspect(&Target::new(SIGNET_ELECTRUM, None))
            .await
            .expect("the signet Electrum server answers")
        {
            super::super::Inspection::Tls(crate::chain::tls::Verdict::Unknown {
                fingerprint,
                ..
            }) => Some(fingerprint),
            _ => None,
        };
        let by_electrum = fetch_state(
            &Target::new(SIGNET_ELECTRUM, pin),
            &address,
            Network::Signet,
            None,
            &[],
        )
        .await
        .unwrap();

        // One line per transaction and per coin, in a fixed order.
        let key = |state: &AddressWatchState| {
            let mut lines: Vec<String> = state
                .txs
                .iter()
                .map(|tx| {
                    format!(
                        "tx {} net {} fee {:?} at {:?} time {:?} vsize {}",
                        tx.txid, tx.net_sats, tx.fee_sats, tx.height, tx.timestamp, tx.vsize
                    )
                })
                .chain(state.utxos.iter().map(|coin| {
                    format!(
                        "coin {}:{} {} at {:?} time {:?}",
                        coin.txid, coin.vout, coin.value_sats, coin.height, coin.timestamp
                    )
                }))
                .collect();
            lines.sort();
            lines
        };
        assert_eq!(key(&by_electrum), key(&by_esplora));
        assert!(by_electrum.tip_height.abs_diff(by_esplora.tip_height) <= 1);
        let extras = |state: &AddressWatchState| {
            let mut all: Vec<(String, Option<crate::wallet::tx_extras::TxExtras>)> = state
                .txs
                .iter()
                .map(|tx| (tx.txid.clone(), tx.extras.clone()))
                .collect();
            all.sort_by(|a, b| a.0.cmp(&b.0));
            all
        };
        assert_eq!(extras(&by_electrum), extras(&by_esplora));
        println!(
            "{} transactions, {} coins, the same both ways",
            by_electrum.txs.len(),
            by_electrum.utxos.len()
        );
    }
}
