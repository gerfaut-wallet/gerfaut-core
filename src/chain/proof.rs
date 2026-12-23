//! What proves that a transaction confirmed: a header with the work its
//! network asks for at its height, and a merkle branch that leads from
//! the transaction to the root that header commits to. Every path of the
//! core that takes a confirmation from a server goes through
//! [`check_confirmation`], and every header it takes for the chain alone
//! through [`has_proof_of_work`].
//!
//! Without the work, a server makes a confirmation up for nothing: a
//! header that commits to its transaction, mined by no one. A mainnet
//! header is held to the target of its retarget period, read from the
//! checkpoints Electrum ships ([`targets`]). Past the last of them, the
//! target may grow four times easier a period, as consensus lets it, for
//! [`PAST_THE_TABLE`] periods and no more: the height is the server's
//! word, and a bound that kept loosening with it would reach the easiest
//! target two dozen periods on, a height any server can claim. A header
//! for a recent block then costs what a block costs a miner, a sixteenth
//! of it at least.
//!
//! A header alone costs only its period's work, and a server picks the
//! height it claims: in the first years of the chain that work is close
//! to nothing. So a block the table covers is bound to one of its marks
//! ([`mark_for`]): the hash of one block in every [`MARK_STEP`], up to
//! the last checkpoint. The headers from the block to the mark that
//! follows it, 63 at most, must follow one another up to that hash
//! ([`chain_to_mark`]): the real blocks, which no amount of work can
//! stand in for, each at its height. Over Electrum every block the marks
//! cover is read that way, its own header among the run's
//! ([`HeaderReads`]). The runs read are kept for the session, whichever
//! kind of server they were read from.
//!
//! Esplora sends ten headers a request (`/blocks/:height`, ten blocks
//! down from that height, every field of their headers), so a run costs
//! up to seven requests there, where Electrum sends it in one, dozens
//! at a time. Over Esplora, only the blocks of the periods whose forged
//! header costs less than [`ESPLORA_CHAIN_BELOW_DIFFICULTY`] are
//! chained, the first five years of the chain, 404 requests at most each
//! time a sync proves its confirmations ([`esplora_chains`]); one past
//! that budget is left unconfirmed, never refused. A confirmation from
//! 2014 on stands on its header's work, about ten dollars of it then and
//! up from there. Past the last mark, there is no hash to chain to
//! either way, and the work of a recent block is the price of a forged
//! confirmation, as it is for any wallet that reads headers.
//!
//! Work proves a block was mined, not where it sits. Within the table a
//! header carries the `bits` of its period exactly, and wherever no run
//! to a mark binds a block to its height, the coinbase of the block does
//! ([`height`]): the tip of every server, and the block of a
//! confirmation past what is chained.
//!
//! The run goes up to the mark that follows the block. The one before it
//! proves nothing: a forger builds on a real block as easily as on any
//! other.
//!
//! The tables are written again before each release: the targets from the
//! checkpoints of the latest Electrum release, then the marks from every
//! header of the chain up to the last of those checkpoints, 80 bytes
//! each, end to end. Every period of them must chain from one checkpoint
//! to the next, so the marks are as sure as the checkpoints, whoever
//! sent the headers:
//!
//! ```text
//! curl -sSfLo /tmp/checkpoints.json https://raw.githubusercontent.com/spesmilo/electrum/<commit>/electrum/chains/mainnet/checkpoints.json
//! GERFAUT_WRITE_TARGETS=/tmp/checkpoints.json GERFAUT_TARGETS_COMMIT=<commit> cargo test --lib the_target_table
//! GERFAUT_WRITE_MARKS=<headers> cargo test --lib the_marks_table -- --nocapture
//! cargo test --lib chain::proof
//! ```
//!
//! Confirmations a wallet stored before these checks are kept as they
//! are, never proven again: no release read them the old way, only the
//! testers' vaults of the unpublished 0.1.0.
//!
//! Testnet4 and signet keep the check they had, the easiest target of
//! the network: a testnet4 block may be mined at that target twenty
//! minutes after the one before it, and a signet block is made valid by
//! a signature, so on neither does work prove more. Regtest blocks are
//! made at will.
//!
//! The branch is read the way Electrum reads it. The position must fit
//! in the branch, and no node may be the right copy of its left sibling:
//! that is the copy an odd row makes of its last node, which stands for
//! no transaction (CVE-2012-2459). No inner node may read as a
//! transaction either: a transaction of 64 bytes is also two hashes, and
//! a branch through it passes off one of its halves as a transaction of
//! the block (CVE-2017-12842). Two hashes read as a transaction by
//! chance too, about once in a million branches, and every server sends
//! the same branch for a transaction: such a branch proves nothing, and
//! refuses no server ([`Proof::Unsure`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{LazyLock, Mutex};

use bdk_wallet::bitcoin::block::Header;
use bdk_wallet::bitcoin::consensus::encode::deserialize;
use bdk_wallet::bitcoin::hashes::{Hash, sha256d};
use bdk_wallet::bitcoin::hex::FromHex;
use bdk_wallet::bitcoin::params::Params;
use bdk_wallet::bitcoin::{
    BlockHash, CompactTarget, OutPoint, Script, ScriptBuf, Target, Transaction, TxMerkleNode, Txid,
};
use serde::{Deserialize, Deserializer, de::Error as _};

use crate::network::Network;

pub(crate) mod height;
mod targets;
#[cfg(test)]
mod tests;

/// What a server whose proof of a confirmation does not hold is refused
/// with: a header without the work of its height, or a branch that does
/// not lead to its root. Raised as a [`crate::chain::Fault`] of its own
/// kind ([`crate::chain::Fault::false_proof`]), which is what a sync's
/// code is decided on: the same words in a server's refusal are none.
pub(crate) const FALSE_PROOF: &str = "the server sent a false proof of a confirmation";

/// What a server that lists a coin its own transaction does not pay is
/// refused with, under the same kind
/// ([`crate::chain::Fault::coin_not_paid`]).
pub(crate) const COIN_NOT_PAID: &str = "the server listed a coin its transaction does not pay";

/// What a server whose chain takes a confirmation the wallet proved out
/// of the wallet's chain, without proving the blocks it puts in its
/// place, is refused with, under the same kind
/// ([`crate::chain::Fault::unproven_reorganisation`]): see
/// [`chains_up_to`].
pub(crate) const UNPROVEN_REORGANISATION: &str =
    "the server's chain takes back a proven confirmation without proof";

/// Blocks between two retargets.
const RETARGET_PERIOD: u32 = 2_016;

/// Blocks between two marks: thirty-two marks a period, the last of them
/// its checkpoint.
const MARK_STEP: u32 = 63;
const _: () = assert!(RETARGET_PERIOD.is_multiple_of(MARK_STEP));

/// The hash of the last block of each [`MARK_STEP`] of mainnet, blocks
/// 62, 125, 188 and so on up to the last checkpoint, 32 bytes each, in
/// the order they are hashed. Written by `the_marks_table` in `tests.rs`,
/// never edited; a mark once published never changes.
static MARKS: &[u8] = include_bytes!("proof/marks.bin");

/// Periods past the table over which the target may grow four times
/// easier each: sixteen times easier in all. The difficulty of mainnet
/// never fell to half of what it was in any year of its history.
const PAST_THE_TABLE: usize = 2;

/// The longest branch read: a block of more than four billion
/// transactions is past what any block can hold.
const BRANCH_MAX: usize = 32;

/// Whether a header at `height` carries the work `network` asks for
/// there: its hash meets its own target, and that target is no easier
/// than the network allows at that height ([`easiest_target`]). A
/// header of a network whose blocks work does not prove passes.
///
/// In a period of the table, a mainnet header carries the `bits` of its
/// period exactly, as every block of a mainnet period does: no easier,
/// and no harder either. A target no easier was enough to prove the
/// work, and not where the block sits: a recent header, harder than any
/// period before it, passed at any height under its own, and a server
/// could serve the real blocks of the chain at the heights it liked.
/// Held to its period, a header is at most one period away from where
/// it claims to be; what binds it to its very height is chaining to a
/// mark, or its coinbase ([`height`]).
pub(crate) fn has_proof_of_work(network: Network, height: u32, header: &Header) -> bool {
    let Some(easiest) = easiest_target(network, height) else {
        return true;
    };
    if let Some(bits) = period_bits(network, height)
        && header.bits.to_consensus() != bits
    {
        return false;
    }
    let target = header.target();
    target <= easiest && target.is_met_by(header.block_hash())
}

/// Whether the work of a header at `height` proves anything on
/// `network`: where it does not, [`has_proof_of_work`] passes any
/// header, and reading one only to check it is a request for nothing.
pub(crate) fn work_proves(network: Network, height: u32) -> bool {
    easiest_target(network, height).is_some()
}

/// Whether a header at `height` costs about the work of today's chain
/// to forge: on mainnet, from the last period with a checkpoint on,
/// where it carries the target of one of the latest periods of the
/// table, or one sixteen times easier than the last at most. An older
/// period was easy to mine in its time, some of them still are,
/// and a header's time is the miner's to write: a header there that
/// claims to be recent is one made for the purpose. Another network's
/// work proves little anywhere, and passes.
pub(crate) fn at_the_head(network: Network, height: u32) -> bool {
    network != Network::Mainnet
        || (height / RETARGET_PERIOD) as usize + 1 >= targets::MAINNET_ENDS.len()
}

/// The `bits` every header of the period of `height` carries, when the
/// table has that period: mainnet alone.
fn period_bits(network: Network, height: u32) -> Option<u32> {
    if network != Network::Mainnet {
        return None;
    }
    targets::MAINNET_BITS
        .get((height / RETARGET_PERIOD) as usize)
        .copied()
}

/// The easiest target a header of `network` at `height` may carry, or
/// `None` where work proves nothing. On mainnet, the target of its
/// period in the table, and past the table, the last one four times
/// easier for each period since, [`PAST_THE_TABLE`] times at most, never
/// easier than the easiest target of the network.
fn easiest_target(network: Network, height: u32) -> Option<Target> {
    match network {
        Network::Mainnet => {
            let params = Params::new(network.to_bitcoin());
            let table = targets::MAINNET_BITS;
            let period = (height / RETARGET_PERIOD) as usize;
            let last = table.len() - 1;
            let bits = table[period.min(last)];
            let mut easiest = Target::from_compact(CompactTarget::from_consensus(bits));
            for _ in last..period.min(last + PAST_THE_TABLE) {
                let looser = easiest.max_transition_threshold(&params);
                if looser == easiest {
                    break;
                }
                easiest = looser;
            }
            Some(easiest)
        }
        Network::Testnet4 => Some(Params::new(network.to_bitcoin()).max_attainable_target),
        Network::Signet | Network::Regtest => None,
    }
}

/// The merkle branch of a transaction as a server sends it: the block it
/// says it is for, the position of the transaction there, and the hashes
/// beside its way up to the root, spelled as a txid is shown.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Branch {
    pub block_height: usize,
    pub pos: usize,
    #[serde(deserialize_with = "hashes")]
    pub merkle: Vec<[u8; 32]>,
}

/// Hashes read from their hex.
pub(crate) fn hashes<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<[u8; 32]>, D::Error> {
    let hashes = Vec::<String>::deserialize(from)?;
    hashes
        .iter()
        .map(|hash| FromHex::from_hex(hash).map_err(D::Error::custom))
        .collect()
}

/// What a branch and a header make of a confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Proof {
    /// The branch leads from the transaction to the root of a header
    /// with the work of its height: the transaction confirmed there.
    Holds,
    /// A header without the work of its height, or a branch that is no
    /// branch of any block: a position past it, a node paired with a copy
    /// of itself, more hashes than any block needs. The server is to be
    /// refused.
    False,
    /// Not proven, and no lie either: a branch for another height than
    /// the one asked about, as a server answers when a block came in
    /// between, or one through an inner node that reads as a transaction.
    /// The transaction is left unconfirmed, as it was.
    Unsure,
    /// A sound branch that leads to another root than the header's: the
    /// block at that height may have changed since the header was read,
    /// a reorganisation in between. Read the header again, once, and ask
    /// [`recheck`].
    Elsewhere,
}

/// What `branch` proves of `txid` in the block of `header`, at `height`:
/// see [`Proof`]. Every path that takes a confirmation from a server
/// asks it here.
pub(crate) fn check_confirmation(
    network: Network,
    height: u32,
    header: &Header,
    txid: Txid,
    branch: &Branch,
) -> Proof {
    if u32::try_from(branch.block_height) != Ok(height) {
        return Proof::Unsure;
    }
    if !has_proof_of_work(network, height, header) {
        return Proof::False;
    }
    match merkle_root(txid, branch.pos, &branch.merkle) {
        Ok(root) if root == header.merkle_root => Proof::Holds,
        Ok(_) => Proof::Elsewhere,
        Err(Fault::Transaction) => Proof::Unsure,
        Err(Fault::Shape) => Proof::False,
    }
}

/// Blocks a confirmation may sit above the tip the same server gave a
/// moment before: blocks that came in since.
pub(crate) const ABOVE_THE_TIP: u32 = 3;

/// What a confirmation claimed at `height` is worth against `tip`, the
/// tip the same server gave just before: above it by more than
/// [`ABOVE_THE_TIP`], a false proof whatever header comes with it; above
/// it within that, unsure, a block that came in since and that the next
/// sync reads. `None` at the tip or below it.
pub(crate) fn above_the_tip(height: u32, tip: u32) -> Option<Proof> {
    if height > tip.saturating_add(ABOVE_THE_TIP) {
        Some(Proof::False)
    } else if height > tip {
        Some(Proof::Unsure)
    } else {
        None
    }
}

/// What a branch that led elsewhere ([`Proof::Elsewhere`]) proves once
/// the header at its height is read `again`: a block that is not the one
/// first read, which the branch proves the transaction in, says a
/// reorganisation came in between, and the confirmation is unsure. The
/// same block, or a branch that proves nothing in the new one, is a
/// false proof.
pub(crate) fn recheck(
    network: Network,
    height: u32,
    first: &Header,
    again: &Header,
    txid: Txid,
    branch: &Branch,
) -> Proof {
    let moved = again.block_hash() != first.block_hash();
    if moved && check_confirmation(network, height, again, txid, branch) == Proof::Holds {
        Proof::Unsure
    } else {
        Proof::False
    }
}

/// Why a branch leads to no root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// It is no branch of a block: longer than any block needs, a
    /// position past what it holds, or a node paired with a copy of
    /// itself on its left.
    Shape,
    /// An inner node reads as a transaction.
    Transaction,
}

/// The root a branch leads to from `txid` at position `pos`, or why it
/// leads to none ([`Fault`]). The hashes of the branch are spelled the
/// way servers send them, as a txid is shown: byte for byte reversed.
fn merkle_root(txid: Txid, pos: usize, branch: &[[u8; 32]]) -> Result<TxMerkleNode, Fault> {
    if branch.len() > BRANCH_MAX {
        return Err(Fault::Shape);
    }
    let mut index = pos;
    let mut node = txid.to_byte_array();
    for sibling in branch {
        let mut sibling = *sibling;
        sibling.reverse();
        let right = index & 1 == 1;
        if right && sibling == node {
            return Err(Fault::Shape);
        }
        let (left, right) = if right {
            (sibling, node)
        } else {
            (node, sibling)
        };
        let mut inner = [0u8; 64];
        inner[..32].copy_from_slice(&left);
        inner[32..].copy_from_slice(&right);
        if deserialize::<Transaction>(&inner).is_ok() {
            return Err(Fault::Transaction);
        }
        node = sha256d::Hash::hash(&inner).to_byte_array();
        index >>= 1;
    }
    if index != 0 {
        return Err(Fault::Shape);
    }
    Ok(TxMerkleNode::from_byte_array(node))
}

/// Whether output `vout` of `tx` pays `ours` `value` sats: what a coin of
/// it a server lists must be.
pub(crate) fn pays(tx: &Transaction, vout: u32, ours: &Script, value: u64) -> bool {
    tx.output
        .get(vout as usize)
        .is_some_and(|output| output.script_pubkey == *ours && output.value.to_sat() == value)
}

/// A coin past the round of a watched address, proven: what its
/// transaction pays, where it confirmed, and the time of its block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProvenCoin {
    pub script: ScriptBuf,
    pub value: u64,
    pub height: u32,
    pub time: Option<u64>,
}

/// Where a coin was proven: its network, the server, its outpoint.
type ProvenAt = (Network, String, OutPoint);

/// The coins past the round proven in this session, by network, server
/// and outpoint: one the same server lists again at the same height,
/// paying the same script as much, is not read and proven again at each
/// sync. Forgotten all at once past [`PROVEN_COINS_MAX`], and with the
/// process.
static PROVEN_COINS: LazyLock<Mutex<HashMap<ProvenAt, ProvenCoin>>> =
    LazyLock::new(Default::default);

/// Coins kept proven at most: a few hundred kilobytes.
const PROVEN_COINS_MAX: usize = 10_000;

/// The time of the block a coin was proven in this session on `server`,
/// when it was proven as `coin` says; `None` when it was not.
pub(crate) fn proven_coin(
    network: Network,
    server: &str,
    outpoint: OutPoint,
    coin: &ProvenCoin,
) -> Option<Option<u64>> {
    let proven = PROVEN_COINS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    proven
        .get(&(network, server.to_owned(), outpoint))
        .filter(|held| {
            held.script == coin.script && held.value == coin.value && held.height == coin.height
        })
        .map(|held| held.time)
}

/// Remembers a coin proven on `server` for the rest of the session.
pub(crate) fn remember_coin(network: Network, server: &str, outpoint: OutPoint, coin: ProvenCoin) {
    let mut proven = PROVEN_COINS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if proven.len() >= PROVEN_COINS_MAX {
        proven.clear();
    }
    proven.insert((network, server.to_owned(), outpoint), coin);
}

/// Forgets the coins proven on `network` that pay any of `scripts`, on
/// every server: those of a wallet just removed, of which the session
/// keeps nothing, whichever server proved them.
pub(crate) fn forget_proven_on(network: Network, scripts: &std::collections::HashSet<ScriptBuf>) {
    let mut proven = PROVEN_COINS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    proven.retain(|(at, _, _), coin| !(*at == network && scripts.contains(&coin.script)));
}

/// Forgets what was proven on the servers whose address holds `server`:
/// a server of the tests starts on a port a test before it may have
/// used, and inherits nothing from it.
#[cfg(test)]
pub(crate) fn forget_proven_coins(server: &str) {
    let mut proven = PROVEN_COINS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    proven.retain(|(_, at, _), _| !at.contains(server));
}

/// The mark a block at `height` chains to: its height and hash, the
/// first one from `height` up, the block itself when it is one. `None`
/// on another network than mainnet, and past the last mark, where the
/// coinbase of a block is what binds it to its height ([`height`]).
pub(crate) fn mark_for(network: Network, height: u32) -> Option<(u32, BlockHash)> {
    if network != Network::Mainnet {
        return None;
    }
    let index = height / MARK_STEP;
    let hash = MARKS.as_chunks().0.get(index as usize)?;
    let hash = BlockHash::from_byte_array(*hash);
    Some(((index + 1) * MARK_STEP - 1, hash))
}

/// The difficulty under which a confirmation read over Esplora is
/// chained to its mark: 2^32, the first 145 periods, blocks up to
/// 292,319 (March 2014).
///
/// A forged header costs its difficulty times 2^32 hashes. Hashrate rents
/// for about $50 a day per PH/s, what mining earns at the time of writing
/// (October 2026: some 3.2 BTC a block at about $100,000, over some
/// 900 EH/s), which puts 2^32 hashes at about $2.5 × 10^-9. Under this
/// bound, a forged header costs fewer than 2^64 hashes, about $11, and
/// nothing at all in the first periods, which a CPU mines in minutes.
/// Above it, a run costs up to seven requests, as Esplora sends ten
/// headers a request, once per wallet, as a confirmation the wallet
/// holds is not proven again. A wallet in use since 2014, a payment or
/// two a month, touches a hundred runs or more, some hundreds of
/// requests to chain, where its whole first sync costs about 1,200 (a
/// hundred addresses, five hundred confirmations, measured against a
/// server of the tests), and blockstream.info bans an IP that asks too
/// much. Under the bound, a descriptor wallet seldom pays anything,
/// wallets that export an extended public key being few before 2014; an
/// address watched since the early years does, once.
const ESPLORA_CHAIN_BELOW_DIFFICULTY: u128 = 1 << 32;

/// Whether a confirmation at `height`, read over Esplora, is to be
/// chained to its mark ([`ESPLORA_CHAIN_BELOW_DIFFICULTY`]).
pub(crate) fn esplora_chains(network: Network, height: u32) -> bool {
    let Some(bits) = period_bits(network, height).filter(|_| mark_for(network, height).is_some())
    else {
        return false;
    };
    let target = Target::from_compact(CompactTarget::from_consensus(bits));
    target.difficulty(Params::new(network.to_bitcoin())) < ESPLORA_CHAIN_BELOW_DIFFICULTY
}

/// Whether `headers`, the server's from `from` up, prove the blocks it
/// puts there in place of the wallet's: each the parent of the next,
/// each with the work `network` asks for at its height
/// ([`has_proof_of_work`]), the last one the block `top`, one of the
/// latest blocks the server sent, checked already. A reorganisation
/// that takes back a confirmation the wallet proved is taken on this
/// proof alone, below the latest blocks: the server's word for the hash
/// of a block there costs nothing, where a chain of blocks up to its
/// tip costs the work of every one of them.
pub(crate) fn chains_up_to(
    network: Network,
    from: u32,
    headers: &[Header],
    top: BlockHash,
) -> bool {
    headers
        .windows(2)
        .all(|pair| pair[1].prev_blockhash == pair[0].block_hash())
        && headers.last().is_some_and(|last| last.block_hash() == top)
        && (from..)
            .zip(headers)
            .all(|(height, header)| has_proof_of_work(network, height, header))
}

/// The hashes of the blocks from `from` up to its mark ([`mark_for`]),
/// read from `headers`, when they follow one another up to the hash of
/// that mark: the real blocks, which no amount of work can stand in for.
/// Remembered for the session. `None` when they do not, or when no mark
/// covers them.
pub(crate) fn chain_to_mark(
    network: Network,
    from: u32,
    headers: &[Header],
) -> Option<Vec<BlockHash>> {
    let (mark, mark_hash) = mark_for(network, from)?;
    if u32::try_from(headers.len()).ok()? != mark.checked_sub(from)? + 1 {
        return None;
    }
    let hashes: Vec<BlockHash> = headers.iter().map(Header::block_hash).collect();
    let chained = headers
        .windows(2)
        .all(|pair| pair[1].prev_blockhash == pair[0].block_hash());
    if !chained || hashes.last() != Some(&mark_hash) {
        return None;
    }
    remember_chained(from, &hashes);
    Some(hashes)
}

/// What chaining says of a confirmation proven in the block `hash` at
/// `height`: [`Proof::Holds`] when no mark covers it or the block is the
/// one the run to its mark holds there, [`Proof::False`] when it holds
/// another, [`Proof::Unsure`] when that run could not be read. `read`
/// holds the runs this sync read, by the height they start at
/// ([`chain_to_mark`]); the session's are asked too.
pub(crate) fn chained(
    network: Network,
    height: u32,
    hash: BlockHash,
    read: &HashMap<u32, Vec<BlockHash>>,
) -> Proof {
    let Some((mark, _)) = mark_for(network, height) else {
        return Proof::Holds;
    };
    let in_read = read.iter().find_map(|(from, hashes)| {
        let in_run = *from <= height && from + hashes.len() as u32 - 1 == mark;
        in_run.then(|| hashes[(height - from) as usize])
    });
    match in_read.or_else(|| chained_before(height)) {
        Some(real) if real == hash => Proof::Holds,
        Some(_) => Proof::False,
        None => Proof::Unsure,
    }
}

/// How the headers of blocks a wallet asks about are read over Electrum:
/// those a mark covers in a run up to it, which binds them to their
/// heights ([`chain_to_mark`]), the others alone. A block whose run the
/// session holds is read alone too: only hashes are kept, and its header
/// must be the one that hashes to it.
pub(crate) struct HeaderReads {
    /// The runs to read: the height each starts at, and how many headers.
    pub(crate) runs: Vec<(u32, u32)>,
    /// The blocks to read alone, by height.
    pub(crate) alone: Vec<u32>,
    /// Among them, those the session holds the hash of, taken now: what
    /// it holds may be forgotten before they are read.
    held: HashMap<u32, BlockHash>,
}

impl HeaderReads {
    /// What the blocks at `heights` need, each height counted once.
    pub(crate) fn of(network: Network, heights: impl IntoIterator<Item = u32>) -> Self {
        let heights: BTreeSet<u32> = heights.into_iter().collect();
        let mut lowest: BTreeMap<u32, u32> = BTreeMap::new();
        let mut alone = Vec::new();
        let mut held = HashMap::new();
        for height in heights {
            let Some((mark, _)) = mark_for(network, height) else {
                alone.push(height);
                continue;
            };
            // The lowest height of a run comes first: the others are in it.
            if lowest.contains_key(&mark) {
                continue;
            }
            match chained_before(height) {
                Some(hash) => {
                    held.insert(height, hash);
                    alone.push(height);
                }
                None => {
                    lowest.insert(mark, height);
                }
            }
        }
        let runs = lowest
            .into_iter()
            .map(|(mark, from)| (from, mark - from + 1))
            .collect();
        HeaderReads { runs, alone, held }
    }

    /// Whether `header`, read alone at `height`, is not the block the
    /// session holds there: no block under a mark is ever replaced, so
    /// the server that sent it lies.
    pub(crate) fn contradicts(&self, height: u32, header: &Header) -> bool {
        self.held
            .get(&height)
            .is_some_and(|held| *held != header.block_hash())
    }
}

/// A run to a mark: the height it starts at, and the hashes from there
/// to the mark.
type Run = (u32, Vec<BlockHash>);

/// The runs to the marks read in this session, by the place of their
/// mark in the table.
static CHAINED: LazyLock<Mutex<HashMap<u32, Run>>> = LazyLock::new(Default::default);

/// Runs kept at most: some 2 KiB each, 4 MiB in all.
const CHAINED_MAX: usize = 2_048;

/// The block the session's run to a mark holds at `height`, on mainnet.
fn chained_before(height: u32) -> Option<BlockHash> {
    let chained = CHAINED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (from, hashes) = chained.get(&(height / MARK_STEP))?;
    hashes.get(height.checked_sub(*from)? as usize).copied()
}

/// Keeps a run to a mark for the session, unless one that starts lower
/// is kept already.
fn remember_chained(from: u32, hashes: &[BlockHash]) {
    let mut chained = CHAINED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mark = from / MARK_STEP;
    if chained.get(&mark).is_some_and(|(kept, _)| *kept <= from) {
        return;
    }
    if chained.len() >= CHAINED_MAX {
        chained.clear();
    }
    chained.insert(mark, (from, hashes.to_vec()));
}

/// Forgets the runs read below `height`: a test that counts what a proof
/// costs starts from none.
#[cfg(test)]
pub(crate) fn forget_runs_below(height: u32) {
    CHAINED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|mark, _| *mark * MARK_STEP >= height);
}
