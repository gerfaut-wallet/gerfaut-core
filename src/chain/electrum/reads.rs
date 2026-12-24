//! What every read of an Electrum server shares, a descriptor wallet's,
//! a watched address's and a single transaction's: the tip, a history
//! held to the status a live watch heard, transactions by txid, headers,
//! and the proof of a confirmation. One copy of each, so that a server
//! is held to the same whoever asks.

use std::collections::{HashMap, HashSet};

use bdk_wallet::bitcoin::block::Header;
use bdk_wallet::bitcoin::consensus::Decodable;
use bdk_wallet::bitcoin::consensus::encode::{deserialize, deserialize_hex};
use bdk_wallet::bitcoin::{Script, Transaction, Txid};
use serde::Deserialize;
use serde_json::json;

use super::rpc::{CallError, Connection, unless_refused};
use super::status::{self, Check, Told, Verdict, scripthash};
use crate::chain::proof::{
    Branch, HeaderReads, Proof, above_the_tip, chain_to_mark, check_confirmation, hashes, height,
    mark_for, recheck,
};
use crate::chain::{ANOTHER_NETWORK, Fault, IMPOSSIBLE_TIP, checked_tip, height_limit};
use crate::network::Network;

/// One line of a history: height 0 or -1 is the mempool.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Entry {
    pub tx_hash: Txid,
    pub height: i32,
}

/// What a server sends in hex, read as what it should be.
pub(crate) fn decoded<T: Decodable>(hex: &str) -> Result<T, CallError> {
    deserialize_hex(hex).map_err(|_| unexpected())
}

pub(crate) fn unexpected() -> CallError {
    CallError::Failed(Fault::other("unexpected response"))
}

// --- the tip --------------------------------------------------------------

/// The tip the server announces, height and header, on its word.
pub(crate) async fn announced_tip(connection: &mut Connection) -> Result<(u32, Header), Fault> {
    #[derive(Deserialize)]
    struct Tip {
        height: u64,
        hex: String,
    }
    let tip: Tip = connection
        .call("blockchain.headers.subscribe", json!([]))
        .await?;
    let height = u32::try_from(tip.height).map_err(|_| Fault::other(IMPOSSIBLE_TIP))?;
    Ok((height, decoded(&tip.hex)?))
}

/// The server's tip, refused past any height a chain of `network` can
/// have reached and in a header without the work of its height
/// ([`checked_tip`]), its height proven by its coinbase
/// ([`prove_height`]). Without the last, a server served a real recent
/// block at whatever height it liked.
pub(crate) async fn proven_tip(
    connection: &mut Connection,
    network: Network,
) -> Result<u32, Fault> {
    let (height, header) = announced_tip(connection).await?;
    let height = checked_tip(network, height, &header)?;
    height::tip_proven(prove_height(connection, network, height, &header).await?)?;
    Ok(height)
}

/// The tip the confirmations `claimed` by a server are held to: `tip`, or
/// the one it gives now when a claim sits further above it than blocks
/// that came in since ([`above_the_tip`]), as after a long sync. A claim
/// still that far above it refuses the server.
pub(crate) async fn tip_above(
    connection: &mut Connection,
    network: Network,
    tip: u32,
    claimed: &[(Txid, u32)],
) -> Result<u32, Fault> {
    let highest = claimed.iter().map(|(_, height)| *height).max();
    let highest = highest.unwrap_or_default();
    if above_the_tip(highest, tip) != Some(Proof::False) {
        return Ok(tip);
    }
    let (now, _) = announced_tip(connection).await?;
    let tip = match now <= height_limit(network, crate::now_secs()) {
        true => tip.max(now),
        false => tip,
    };
    match above_the_tip(highest, tip) {
        Some(Proof::False) => Err(Fault::false_proof()),
        _ => Ok(tip),
    }
}

/// Refuses a server whose genesis block is not the network's.
pub(crate) async fn check_network(
    connection: &mut Connection,
    network: Network,
) -> Result<(), Fault> {
    let genesis = header_at(connection, 0).await?;
    if !crate::chain::is_genesis_of(network, genesis.block_hash()) {
        return Err(Fault::other(ANOTHER_NETWORK));
    }
    Ok(())
}

// --- histories and transactions -------------------------------------------

/// The history of `script` the server listed, when the sync reads it: no
/// status was heard from the server for the script, or the history stands
/// up to it ([`Check`]), `expected` being what the wallet holds there.
/// `None` when it is set aside. The server is asked for it once more at
/// most.
pub(crate) async fn stood_by(
    connection: &mut Connection,
    told: Option<&Told>,
    expected: &HashSet<Txid>,
    script: &Script,
    mut history: Vec<Entry>,
) -> Result<Option<Vec<Entry>>, CallError> {
    let mut check = Check::new(told, script, expected);
    loop {
        let listed: Vec<status::Entry> = history
            .iter()
            .map(|entry| (entry.tx_hash, entry.height))
            .collect();
        match check.verdict(&listed) {
            Verdict::Read => return Ok(Some(history)),
            Verdict::SetAside => return Ok(None),
            Verdict::AskAgain => {
                let script = json!([scripthash(script)]);
                history = connection
                    .call("blockchain.scripthash.get_history", script)
                    .await?;
            }
        }
    }
}

/// A transaction as the server sent it, refused unless it is the one
/// asked for: its hash is what names it, and a server cannot pass off
/// another as this one.
pub(crate) fn transaction(hex: &str, expected: Txid) -> Result<Transaction, CallError> {
    let tx: Transaction = decoded(hex)?;
    if tx.compute_txid() != expected {
        return Err(CallError::Failed(Fault::other(
            "the server answered with another transaction than the one asked for",
        )));
    }
    Ok(tx)
}

/// Transactions by txid, in the order asked. One the server does not
/// have fails the read: the history it sent named it.
pub(crate) async fn fetch_txs(
    connection: &mut Connection,
    txids: &[Txid],
) -> Result<Vec<Transaction>, CallError> {
    let params = txids.iter().map(|txid| json!([txid])).collect();
    connection
        .each(
            "blockchain.transaction.get",
            params,
            |at, hex: Result<String, _>| transaction(&hex?, txids[at]),
        )
        .await
}

// --- headers --------------------------------------------------------------

/// What `blockchain.block.headers` answers, protocol 1.4: so many
/// headers, end to end in one hex string.
#[derive(Deserialize)]
struct Run {
    hex: String,
}

impl Run {
    fn headers(&self) -> Result<Vec<Header>, CallError> {
        let bytes = data_encoding::HEXLOWER_PERMISSIVE
            .decode(self.hex.as_bytes())
            .map_err(|_| unexpected())?;
        if bytes.len() % Header::SIZE != 0 {
            return Err(unexpected());
        }
        bytes
            .chunks(Header::SIZE)
            .map(|header| deserialize(header).map_err(|_| unexpected()))
            .collect()
    }
}

pub(crate) async fn header_at(
    connection: &mut Connection,
    height: u32,
) -> Result<Header, CallError> {
    let hex: String = connection
        .call("blockchain.block.header", json!([height]))
        .await?;
    decoded(&hex)
}

/// The headers from `from`, `count` of them or what the server sends of
/// them in one answer.
pub(crate) async fn some_headers_from(
    connection: &mut Connection,
    from: u32,
    count: u32,
) -> Result<Vec<Header>, CallError> {
    let run: Run = connection
        .call("blockchain.block.headers", json!([from, count]))
        .await?;
    run.headers()
}

/// The headers of each of `reads`, a start and a count, asked together,
/// by start. What a server sends short of the count is asked for again.
/// A read it refuses is left out, and so is one it has no more headers
/// for: a server still catching up has none past its tip, which makes it
/// late, not a liar.
pub(crate) async fn headers_from(
    connection: &mut Connection,
    reads: &[(u32, u32)],
) -> Result<HashMap<u32, Vec<Header>>, Fault> {
    let params = reads
        .iter()
        .map(|(from, count)| json!([from, count]))
        .collect();
    let answers = connection
        .each("blockchain.block.headers", params, |_, run| {
            unless_refused(run)?
                .map(|run: Run| run.headers())
                .transpose()
        })
        .await?;
    let mut read = HashMap::new();
    'reads: for ((from, count), headers) in reads.iter().zip(answers) {
        let Some(mut headers) = headers else {
            continue;
        };
        while headers.len() < *count as usize {
            let got = headers.len() as u32;
            let more = some_headers_from(connection, from + got, count - got).await;
            match unless_refused(more)? {
                Some(more) if !more.is_empty() => headers.extend(more),
                _ => continue 'reads,
            }
        }
        headers.truncate(*count as usize);
        read.insert(*from, headers);
    }
    Ok(read)
}

/// The headers of the blocks at `heights`, by height: those a mark covers
/// from the run that binds them to it ([`HeaderReads`]), the others from
/// `read`, what was read already, or asked for alone. One the server
/// refuses is left out: what it would prove is unsure. A run that does
/// not end at its mark, or a header that is not the one its run holds,
/// refuses the server ([`Fault::false_proof`]).
pub(crate) async fn headers_at(
    connection: &mut Connection,
    network: Network,
    heights: Vec<u32>,
    read: &HashMap<u32, Header>,
) -> Result<HashMap<u32, Header>, Fault> {
    let reads = HeaderReads::of(network, heights);
    let mut found: HashMap<u32, Header> = HashMap::new();
    for (from, headers) in headers_from(connection, &reads.runs).await? {
        chain_to_mark(network, from, &headers).ok_or_else(Fault::false_proof)?;
        found.extend((from..).zip(headers));
    }
    let (held, missing): (Vec<u32>, Vec<u32>) = reads
        .alone
        .iter()
        .partition(|height| read.contains_key(height));
    found.extend(held.into_iter().map(|height| (height, read[&height])));
    let params = missing.iter().map(|height| json!([height])).collect();
    let answers = connection
        .each("blockchain.block.header", params, |_, hex| {
            unless_refused(hex)?
                .map(|hex: String| decoded(&hex))
                .transpose()
        })
        .await?;
    found.extend(
        missing
            .into_iter()
            .zip(answers)
            .filter_map(|(height, header)| Some((height, header?))),
    );
    let lies = |(height, header): (&u32, &Header)| {
        reads.contradicts(*height, header) || read.get(height).is_some_and(|held| held != header)
    };
    if found.iter().any(lies) {
        return Err(Fault::false_proof());
    }
    Ok(found)
}

// --- proofs ---------------------------------------------------------------

/// The confirmations of `claimed` the server proves, each with the header
/// of its block, out of `headers`: its merkle branch, held to
/// [`check_confirmation`], then past the marks the height of the block by
/// its coinbase ([`prove_heights`]).
///
/// A proof that does not hold refuses the server
/// ([`crate::chain::proof::FALSE_PROOF`]): it named a confirmation it
/// cannot back, and the next server is asked instead of this one being
/// believed on anything else. One that is unsure is left out: a header
/// that was not read, a branch the server refused, as it does when a
/// block came in since it listed the history, one into a block that
/// replaced the one read ([`recheck`]). Under the marks, no block is ever
/// replaced: a branch that leads elsewhere is false, with no second
/// reading.
pub(crate) async fn prove(
    connection: &mut Connection,
    network: Network,
    claimed: &[(Txid, u32)],
    headers: &HashMap<u32, Header>,
) -> Result<Vec<(Txid, u32, Header)>, Fault> {
    let claimed: Vec<(Txid, u32, Header)> = claimed
        .iter()
        .filter_map(|(txid, height)| Some((*txid, *height, *headers.get(height)?)))
        .collect();
    let params = claimed
        .iter()
        .map(|(txid, height, _)| json!([txid, height]))
        .collect();
    let branches = connection
        .each("blockchain.transaction.get_merkle", params, |_, branch| {
            unless_refused::<Branch>(branch)
        })
        .await?;
    let mut proven = Vec::new();
    for ((txid, height, header), branch) in claimed.into_iter().zip(branches) {
        let Some(branch) = branch else {
            continue;
        };
        let verdict = match check_confirmation(network, height, &header, txid, &branch) {
            Proof::Elsewhere if mark_for(network, height).is_some() => Proof::False,
            Proof::Elsewhere => match unless_refused(header_at(connection, height).await)? {
                Some(again) => recheck(network, height, &header, &again, txid, &branch),
                None => Proof::Unsure,
            },
            verdict => verdict,
        };
        match verdict {
            Proof::Holds => proven.push((txid, height, header)),
            Proof::Unsure => {}
            Proof::False | Proof::Elsewhere => return Err(Fault::false_proof()),
        }
    }
    let unbound: Vec<(u32, Header)> = proven
        .iter()
        .filter(|(_, height, _)| mark_for(network, *height).is_none())
        .map(|(_, height, header)| (*height, *header))
        .collect();
    let heights = prove_heights(connection, network, &unbound).await?;
    if heights.values().any(|proof| *proof == Proof::False) {
        return Err(Fault::false_proof());
    }
    proven.retain(|(_, height, _)| {
        heights
            .get(height)
            .is_none_or(|proof| *proof == Proof::Holds)
    });
    Ok(proven)
}

/// What the server proves of the height of `header`, its block at
/// `height`: see [`prove_heights`].
pub(crate) async fn prove_height(
    connection: &mut Connection,
    network: Network,
    height: u32,
    header: &Header,
) -> Result<Proof, Fault> {
    let proofs = prove_heights(connection, network, &[(height, *header)]).await?;
    Ok(proofs.get(&height).copied().unwrap_or(Proof::Unsure))
}

/// The transaction at a position of a block, and its branch there.
#[derive(Deserialize)]
struct Placed {
    tx_hash: Txid,
    #[serde(deserialize_with = "hashes")]
    merkle: Vec<[u8; 32]>,
}

/// What the server proves of the height of each of `blocks` ([`height`]),
/// the first header given for a height standing for it: nothing to ask
/// when it is known already, its coinbase otherwise. The txid and branch
/// at position 0 of every block are asked together, then the transactions,
/// so that a wallet that first meets a hundred blocks pays for them in a
/// few round trips. A branch into another root has the header at that
/// height read again: another block there is a reorganisation in between,
/// unsure; the same one, a false proof. A request the server refuses
/// leaves its block unsure. Kept for the session once it holds.
pub(crate) async fn prove_heights(
    connection: &mut Connection,
    network: Network,
    blocks: &[(u32, Header)],
) -> Result<HashMap<u32, Proof>, Fault> {
    let mut proofs = HashMap::new();
    let mut unknown: Vec<(u32, Header)> = Vec::new();
    for (height, header) in blocks {
        if proofs.contains_key(height) {
            continue;
        }
        let known = height::known(network, *height, header.block_hash());
        proofs.insert(*height, known.unwrap_or(Proof::Unsure));
        if known.is_none() {
            unknown.push((*height, *header));
        }
    }
    let params = unknown
        .iter()
        .map(|(height, _)| json!([height, 0, true]))
        .collect();
    let positions = connection
        .each(
            "blockchain.transaction.id_from_pos",
            params,
            |_, position| unless_refused::<Placed>(position),
        )
        .await?;
    let asked: Vec<((u32, Header), Placed)> = unknown
        .into_iter()
        .zip(positions)
        .filter_map(|(block, position)| Some((block, position?)))
        .collect();
    let params = asked
        .iter()
        .map(|(_, position)| json!([position.tx_hash]))
        .collect();
    let verdicts = connection
        .each("blockchain.transaction.get", params, |at, hex| {
            let Some(hex) = unless_refused::<String>(hex)? else {
                return Ok(Proof::Unsure);
            };
            let ((height, header), found) = &asked[at];
            let coinbase = decoded(&hex)?;
            let (txid, branch) = (found.tx_hash, &found.merkle);
            Ok(height::coinbase_proof(
                *height, header, &coinbase, txid, 0, branch,
            ))
        })
        .await?;
    for (((height, header), _), verdict) in asked.into_iter().zip(verdicts) {
        let hash = header.block_hash();
        let verdict = match verdict {
            Proof::Elsewhere => match unless_refused(header_at(connection, height).await)? {
                Some(again) if again.block_hash() == hash => Proof::False,
                _ => Proof::Unsure,
            },
            verdict => verdict,
        };
        if verdict == Proof::Holds {
            height::remember(network, [(height, hash)]);
        }
        proofs.insert(height, verdict);
    }
    Ok(proofs)
}
