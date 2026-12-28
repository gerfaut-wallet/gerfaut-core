//! Builders turning engine state into the serializable snapshots of
//! [`crate::wallet::snapshot`], and into the facts syncs and the live
//! watch read from it: what the wallet already holds, which scripts to
//! watch, what moved. No I/O. Two of them change the engine:
//! `receive_addresses` and `reveal_receive_address` reveal addresses, a
//! change set the caller persists.

use std::collections::{BTreeSet, HashMap, HashSet};

use bdk_wallet::KeychainKind;
use bdk_wallet::bitcoin::{OutPoint, Script, Txid};
use bdk_wallet::chain::ChainPosition;

use crate::error::{CoreError, CoreResult};
use crate::live::news::{Moves, Recheck, Seen};
use crate::network::Network;
use crate::wallet::policy::Coin;
use crate::wallet::snapshot::{
    AddressEntry, AddressList, AddressReuse, AddressRow, BalanceSnapshot, Keychain, TxDetail, TxIo,
    TxStatus, TxSummary, UtxoInfo,
};
use crate::wallet::{AddressTx, AddressWatchState, tx_extras};

/// Confirmations of a block at `height` when the tip is `tip`.
fn confirmations(height: u32, tip: u32) -> u32 {
    tip.saturating_sub(height).saturating_add(1)
}

/// How deep `status` is when the tip is `tip`: 0 while it waits.
fn depth(status: &TxStatus, tip: u32) -> u32 {
    match status {
        TxStatus::Confirmed { height, .. } => confirmations(*height, tip),
        TxStatus::Pending => 0,
    }
}

/// A transaction as a list shows it, its confirmations counted against
/// `tip`.
fn summary(
    txid: String,
    net_sats: i64,
    fee_sats: Option<u64>,
    status: TxStatus,
    tip: u32,
) -> TxSummary {
    TxSummary {
        txid,
        net_sats,
        fee_sats,
        confirmations: depth(&status, tip),
        status,
    }
}

// --- descriptor wallets (BDK engine) -----------------------------------

pub(crate) fn balance(wallet: &bdk_wallet::Wallet) -> BalanceSnapshot {
    let balance = wallet.balance();
    BalanceSnapshot {
        confirmed: balance.confirmed.to_sat(),
        trusted_pending: balance.trusted_pending.to_sat(),
        untrusted_pending: balance.untrusted_pending.to_sat(),
        immature: balance.immature.to_sat(),
        total: balance.total().to_sat(),
        pending_net_sats: pending_net(
            wallet
                .transactions()
                .filter(|wtx| matches!(wtx.chain_position, ChainPosition::Unconfirmed { .. }))
                .map(|wtx| net_of(wallet, &wtx.tx_node.tx)),
        ),
    }
}

/// What a transaction did to the wallet, in sats: what came in less
/// what went out, the fee included on the way out.
fn net_of(wallet: &bdk_wallet::Wallet, tx: &bdk_wallet::bitcoin::Transaction) -> i64 {
    let (sent, received) = wallet.sent_and_received(tx);
    received.to_sat() as i64 - sent.to_sat() as i64
}

/// The signed sum of what is still out of a block, or `None` when
/// nothing is. The figure and the fact travel as one value: a spend
/// that happens to net to zero is still pending, and still shows.
fn pending_net(nets: impl Iterator<Item = i64>) -> Option<i64> {
    nets.fold(None, |sum, net| Some(sum.unwrap_or(0).saturating_add(net)))
}

pub(crate) fn tip_height(wallet: &bdk_wallet::Wallet) -> u32 {
    wallet.latest_checkpoint().height()
}

fn status_of(position: &ChainPosition<bdk_wallet::chain::ConfirmationBlockTime>) -> TxStatus {
    match position {
        ChainPosition::Confirmed { anchor, .. } => TxStatus::Confirmed {
            height: anchor.block_id.height,
            timestamp: Some(anchor.confirmation_time),
        },
        ChainPosition::Unconfirmed { .. } => TxStatus::Pending,
    }
}

/// Transaction list, pending first, then newest confirmed first.
pub(crate) fn tx_summaries(wallet: &bdk_wallet::Wallet) -> Vec<TxSummary> {
    let tip = tip_height(wallet);
    let mut txs: Vec<TxSummary> = wallet
        .transactions()
        .map(|wtx| {
            summary(
                wtx.tx_node.txid.to_string(),
                net_of(wallet, &wtx.tx_node.tx),
                wallet
                    .calculate_fee(&wtx.tx_node.tx)
                    .ok()
                    .map(|f| f.to_sat()),
                status_of(&wtx.chain_position),
                tip,
            )
        })
        .collect();
    sort_summaries(&mut txs);
    txs
}

/// What the engine held before a sync, to tell afterwards what the
/// sync changed.
pub(crate) struct Known {
    /// Every transaction.
    pub all: std::collections::HashSet<Txid>,
    /// Those still waiting for a block, as they were then.
    pub pending: std::collections::HashMap<Txid, Seen>,
}

/// A transaction of the engine as a sync sees it.
fn seen_of(
    wallet: &bdk_wallet::Wallet,
    tx: &bdk_wallet::bitcoin::Transaction,
    confirmed: bool,
) -> Seen {
    Seen {
        txid: tx.compute_txid().to_string(),
        net_sats: net_of(wallet, tx),
        confirmed,
        spends: tx
            .input
            .iter()
            .map(|input| {
                (
                    input.previous_output.txid.to_string(),
                    input.previous_output.vout,
                )
            })
            .collect(),
    }
}

pub(crate) fn known(wallet: &bdk_wallet::Wallet) -> Known {
    let mut known = Known {
        all: Default::default(),
        pending: Default::default(),
    };
    for wtx in wallet.transactions() {
        known.all.insert(wtx.tx_node.txid);
        if !wtx.chain_position.is_confirmed() {
            known
                .pending
                .insert(wtx.tx_node.txid, seen_of(wallet, &wtx.tx_node.tx, false));
        }
    }
    known
}

/// The scripts worth watching live for a descriptor wallet, the ones
/// most likely to move first, since a transport may only cover the
/// head of the list: the scripts holding coins, where a spend shows and
/// what a thief would move; the newest receive addresses the wallet
/// revealed and has not seen used, up to the gap limit, the ones a
/// payer was last handed, and the gap limit past the last revealed one;
/// the change addresses the same way; and then the rest, newest first,
/// older unused addresses and used, empty ones. A merchant's wallet
/// reveals an address per invoice, and many are never paid: the oldest
/// of them never come before its coins. A script past the revealed
/// range is marked as such. Each comes with the Electrum
/// status of the history the wallet holds for it, in the order
/// [`electrum_histories`] gives, that history itself while a transaction
/// of it waits for a block, and the counters an Esplora server would
/// keep for it.
///
/// The list stops at `cap`, all a watch takes of one wallet (see
/// [`crate::watch::WatchLimits`]), and comes back with the number of
/// scripts it left out past that, counted and not derived: none when it
/// is whole.
///
/// This runs under the lock of the vault after every sync, for every
/// wallet of the network, so nothing past the cap is looked at, and
/// every script the wallet revealed is read from its index, where
/// revealing it stored it, instead of being derived again: measured, a
/// derivation costs a hundred microseconds or more, and more again for
/// a multisig, where a lookup costs a fraction of one. Only the scripts
/// past what the index looks ahead are derived, a gap limit's worth at
/// most.
pub(crate) fn watch_scripts(
    wallet: &bdk_wallet::Wallet,
    gap_limit: u32,
    orders: &HistoryOrders,
    cap: usize,
) -> (Vec<crate::watch::WatchedScript>, u32) {
    let index = wallet.spk_index();
    let mut seen = std::collections::HashSet::new();
    let mut listed: Vec<(bdk_wallet::bitcoin::ScriptBuf, bool)> = Vec::new();
    // True once the list is full.
    let mut push = |script: bdk_wallet::bitcoin::ScriptBuf, lookahead: bool| {
        if seen.insert(script.clone()) {
            listed.push((script, lookahead));
        }
        listed.len() >= cap
    };
    let keychains: Vec<KeychainKind> = wallet.keychains().map(|(keychain, _)| keychain).collect();
    let ahead = |keychain: KeychainKind| {
        let next = wallet
            .derivation_index(keychain)
            .map_or(0, |last| last.saturating_add(1));
        (next..next.saturating_add(gap_limit)).map(move |at| {
            index
                .spk_at_index(keychain, at)
                .unwrap_or_else(|| wallet.peek_address(keychain, at).script_pubkey())
        })
    };
    let newest_unused = |keychain: KeychainKind| {
        index
            .unused_keychain_spks(keychain)
            .rev()
            .take(gap_limit as usize)
            .map(|(_, script)| script)
    };
    let cut = 'full: {
        for coin in wallet.list_unspent() {
            if push(coin.txout.script_pubkey, false) {
                break 'full true;
            }
        }
        for script in newest_unused(KeychainKind::External) {
            if push(script, false) {
                break 'full true;
            }
        }
        for script in ahead(KeychainKind::External) {
            if push(script, true) {
                break 'full true;
            }
        }
        if keychains.contains(&KeychainKind::Internal) {
            for script in newest_unused(KeychainKind::Internal) {
                if push(script, false) {
                    break 'full true;
                }
            }
            for script in ahead(KeychainKind::Internal) {
                if push(script, true) {
                    break 'full true;
                }
            }
        }
        for &keychain in &keychains {
            for (_, script) in index.revealed_keychain_spks(keychain).rev() {
                if push(script, false) {
                    break 'full true;
                }
            }
        }
        false
    };
    // What the list holds whole: the scripts each keychain revealed and
    // a gap limit past them, or the one script of a descriptor without
    // a wildcard.
    let unlisted = if cut {
        let whole: u64 = wallet
            .keychains()
            .map(|(keychain, descriptor)| {
                if descriptor.has_wildcard() {
                    wallet
                        .derivation_index(keychain)
                        .map_or(0, |last| u64::from(last) + 1)
                        + u64::from(gap_limit)
                } else {
                    1
                }
            })
            .sum();
        u32::try_from(whole.saturating_sub(listed.len() as u64)).unwrap_or(u32::MAX)
    } else {
        0
    };
    let scripts: Vec<bdk_wallet::bitcoin::ScriptBuf> =
        listed.iter().map(|(script, _)| script.clone()).collect();
    let histories = electrum_histories(wallet, &scripts, orders);
    let facts = script_facts(wallet, &scripts);
    let listed = listed
        .into_iter()
        .zip(histories)
        .zip(facts)
        .map(
            |(((script, lookahead), history), facts)| crate::watch::WatchedScript {
                script: script.to_hex_string(),
                lookahead,
                status: (!history.is_empty())
                    .then(|| crate::chain::electrum::status::history_status(&history)),
                counts: Some(facts.counts),
                history: waiting(history),
            },
        )
        .collect();
    (listed, unlisted)
}

/// Whether the wallet holds a coin, confirmed or not: what puts it
/// ahead of an empty wallet when the live watch shares out its scripts.
pub(crate) fn holds_coins(wallet: &bdk_wallet::Wallet) -> bool {
    wallet.list_unspent().next().is_some()
}

/// The order an Electrum server listed the history of each script in,
/// the last time a sync read it there: txids and heights, 0 or -1 for
/// the mempool.
pub(crate) type HistoryOrders =
    std::collections::HashMap<bdk_wallet::bitcoin::ScriptBuf, Vec<(Txid, i32)>>;

/// The Electrum status of the history a watched address holds, the
/// same way: its transactions by height and txid, then the mempool.
/// `None` when it holds none, or a txid or a height does not read.
pub(crate) fn address_status(state: &AddressWatchState) -> Option<String> {
    address_entries(state)
        .filter(|history| !history.is_empty())
        .map(|history| crate::chain::electrum::status::history_status(&history))
}

/// The history a watched address holds, in the order its status hashes
/// it: by height and txid, then the mempool. `None` when a txid or a
/// height does not read.
fn address_entries(state: &AddressWatchState) -> Option<Vec<(Txid, i32)>> {
    let mut history = state
        .txs
        .iter()
        .map(|tx| {
            let txid = tx.txid.parse::<Txid>().ok()?;
            let height = i32::try_from(tx.height.unwrap_or(0)).ok()?;
            Some((txid, height))
        })
        .collect::<Option<Vec<(Txid, i32)>>>()?;
    history.sort_by_key(|(txid, height)| (*height <= 0, *height, txid.to_string()));
    Some(history)
}

/// The history behind a status, kept when a transaction of it waits
/// for a block: what the live watch guesses a confirmation from.
fn waiting(history: Vec<(Txid, i32)>) -> Vec<(Txid, i32)> {
    if history.iter().any(|(_, height)| *height <= 0) {
        history
    } else {
        Vec::new()
    }
}

/// The history behind [`address_status`], when a transaction of it
/// waits for a block: see [`crate::watch::WatchedScript::history`].
/// Empty when none does, or a txid or a height does not read.
pub(crate) fn address_history(state: &AddressWatchState) -> Vec<(Txid, i32)> {
    address_entries(state).map(waiting).unwrap_or_default()
}

/// The history the wallet holds for each script, empty for one it holds
/// nothing for: txids and heights, 0 or -1 for the mempool, in the
/// order the server lists them. Its Electrum status is the SHA-256 of
/// `txid:height:` for each, in that order
/// ([`crate::chain::electrum::status::history_status`]).
///
/// That order is the server's: confirmed transactions by height, then
/// by their place in the block, which the wallet does not know, then
/// the mempool. When a sync read the script from an Electrum server and
/// the wallet holds the same transactions it listed, its order is used;
/// otherwise the transactions of one block are taken by txid, and a
/// script with two in one block may get a status no server gives. That
/// costs a sync of the script when a watch starts, and nothing else.
pub(crate) fn electrum_histories(
    wallet: &bdk_wallet::Wallet,
    scripts: &[bdk_wallet::bitcoin::ScriptBuf],
    orders: &HistoryOrders,
) -> Vec<Vec<(Txid, i32)>> {
    let graph = wallet.tx_graph();
    let position: std::collections::HashMap<&Script, usize> = scripts
        .iter()
        .enumerate()
        .map(|(index, script)| (script.as_script(), index))
        .collect();
    let unconfirmed: std::collections::HashSet<Txid> = wallet
        .transactions()
        .filter(|wtx| !wtx.chain_position.is_confirmed())
        .map(|wtx| wtx.tx_node.txid)
        .collect();
    let mut histories: Vec<Vec<(Txid, i32)>> = vec![Vec::new(); scripts.len()];
    for wtx in wallet.transactions() {
        let tx = &wtx.tx_node.tx;
        let height = match wtx.chain_position {
            ChainPosition::Confirmed { anchor, .. } => {
                i32::try_from(anchor.block_id.height).unwrap_or(i32::MAX)
            }
            ChainPosition::Unconfirmed { .. } => {
                // -1 when it spends an output still in the mempool.
                if tx
                    .input
                    .iter()
                    .any(|input| unconfirmed.contains(&input.previous_output.txid))
                {
                    -1
                } else {
                    0
                }
            }
        };
        let mut touched = std::collections::BTreeSet::new();
        for output in &tx.output {
            if let Some(&index) = position.get(output.script_pubkey.as_script()) {
                touched.insert(index);
            }
        }
        for input in &tx.input {
            if let Some(previous) = graph.get_txout(input.previous_output)
                && let Some(&index) = position.get(previous.script_pubkey.as_script())
            {
                touched.insert(index);
            }
        }
        for index in touched {
            histories[index].push((wtx.tx_node.txid, height));
        }
    }
    // What a history holds, the order and the mempool heights aside.
    let content = |history: &[(Txid, i32)]| {
        let mut content: Vec<(Txid, i32)> = history
            .iter()
            .map(|(txid, height)| (*txid, (*height).max(0)))
            .collect();
        content.sort_unstable();
        content
    };
    scripts
        .iter()
        .zip(histories)
        .map(|(script, mut history)| match orders.get(script) {
            Some(order) if content(order) == content(&history) => order.clone(),
            _ => {
                history.sort_by_key(|(txid, height)| {
                    (*height <= 0, (*height).max(0), txid.to_string())
                });
                history
            }
        })
        .collect()
}

/// What the wallet already holds, handed to a sync so that it asks the
/// server only for what is missing, and what it holds for each of
/// `scripts`: the transactions touching it, which of them confirmed, and
/// the counters an Esplora server keeps for it.
pub(crate) fn held(
    wallet: &bdk_wallet::Wallet,
    scripts: &[bdk_wallet::bitcoin::ScriptBuf],
) -> crate::chain::Held {
    use crate::chain::Held;
    let graph = wallet.tx_graph();
    let mut held = Held {
        txs: graph
            .full_txs()
            .map(|node| (node.txid, node.tx.clone()))
            .collect(),
        txouts: graph
            .floating_txouts()
            .map(|(outpoint, _)| outpoint)
            .collect(),
        ours: wallet
            .spk_index()
            .inner()
            .all_spks()
            .values()
            .cloned()
            .collect(),
        ..Held::default()
    };
    held.sats = held
        .txs
        .values()
        .flat_map(|tx| &tx.output)
        .map(|out| out.value.to_sat())
        .chain(graph.floating_txouts().map(|(_, out)| out.value.to_sat()))
        .fold(0, u64::saturating_add);
    for wtx in wallet.transactions() {
        if let ChainPosition::Confirmed {
            anchor,
            transitively: None,
        } = wtx.chain_position
        {
            held.anchors.insert(wtx.tx_node.txid, anchor);
        }
    }
    held.scripts = scripts
        .iter()
        .cloned()
        .zip(script_facts(wallet, scripts))
        .collect();
    held
}

/// What the wallet holds for each of `scripts`: the transactions
/// touching it, which of them confirmed, and the counters an Esplora
/// server keeps for it.
pub(crate) fn script_facts(
    wallet: &bdk_wallet::Wallet,
    scripts: &[bdk_wallet::bitcoin::ScriptBuf],
) -> Vec<crate::chain::ScriptFacts> {
    let graph = wallet.tx_graph();
    let position: std::collections::HashMap<&Script, usize> = scripts
        .iter()
        .enumerate()
        .map(|(index, script)| (script.as_script(), index))
        .collect();
    let mut facts = vec![crate::chain::ScriptFacts::default(); scripts.len()];
    for wtx in wallet.transactions() {
        let txid = wtx.tx_node.txid;
        let confirmed = wtx.chain_position.is_confirmed();
        // What the transaction does to each script it touches: coins
        // paid to it, and coins of it spent.
        let mut touched: std::collections::BTreeMap<usize, crate::chain::esplora::Tally> =
            Default::default();
        for output in &wtx.tx_node.tx.output {
            if let Some(&index) = position.get(output.script_pubkey.as_script()) {
                let tally = touched.entry(index).or_default();
                tally.funded += 1;
                tally.funded_sats = tally.funded_sats.saturating_add(output.value.to_sat());
            }
        }
        for input in &wtx.tx_node.tx.input {
            if let Some(previous) = graph.get_txout(input.previous_output)
                && let Some(&index) = position.get(previous.script_pubkey.as_script())
            {
                let tally = touched.entry(index).or_default();
                tally.spent += 1;
                tally.spent_sats = tally.spent_sats.saturating_add(previous.value.to_sat());
            }
        }
        for (index, tally) in touched {
            let facts = &mut facts[index];
            facts.expected.insert(txid);
            let side = if confirmed {
                facts.confirmed.insert(txid);
                &mut facts.counts.chain
            } else {
                &mut facts.counts.mempool
            };
            side.txs += 1;
            side.funded += tally.funded;
            side.funded_sats = side.funded_sats.saturating_add(tally.funded_sats);
            side.spent += tally.spent;
            side.spent_sats = side.spent_sats.saturating_add(tally.spent_sats);
        }
    }
    facts
}

/// The scripts of the transactions still waiting for a block: those
/// they pay the wallet on, and those of the wallet's coins they spend.
/// A block that confirms them moves these and no other.
pub(crate) fn pending_scripts(wallet: &bdk_wallet::Wallet) -> Vec<bdk_wallet::bitcoin::ScriptBuf> {
    let mut scripts = std::collections::BTreeSet::new();
    for wtx in wallet
        .transactions()
        .filter(|wtx| !wtx.chain_position.is_confirmed())
    {
        scripts.extend(touched(wallet, &wtx.tx_node.tx));
    }
    scripts.into_iter().collect()
}

/// The scripts of the wallet a transaction touches: those it pays, and
/// those of the wallet's coins it spends.
fn touched<'w>(
    wallet: &'w bdk_wallet::Wallet,
    tx: &'w bdk_wallet::bitcoin::Transaction,
) -> impl Iterator<Item = bdk_wallet::bitcoin::ScriptBuf> + 'w {
    let graph = wallet.tx_graph();
    let paid = tx.output.iter().map(|output| output.script_pubkey.clone());
    let spent = tx
        .input
        .iter()
        .filter_map(move |input| graph.get_txout(input.previous_output))
        .map(|previous| previous.script_pubkey.clone());
    paid.chain(spent)
        .filter(move |script| wallet.is_mine(script.clone()))
}

/// What a sync of a descriptor wallet found of the payments earlier
/// syncs saw vanish, `txids`: the ones it holds again, and the ones the
/// sync read the scripts of again, every script when `read` is `None`,
/// without seeing them. The wallet engine keeps a transaction that left,
/// and with it the scripts it touched.
pub(crate) fn recheck(
    wallet: &bdk_wallet::Wallet,
    txids: &[String],
    read: Option<&std::collections::HashSet<bdk_wallet::bitcoin::ScriptBuf>>,
) -> Recheck {
    let looked_for: std::collections::HashSet<&str> = txids.iter().map(String::as_str).collect();
    let held: std::collections::HashSet<String> = wallet
        .transactions()
        .map(|wtx| wtx.tx_node.txid.to_string())
        .filter(|txid| looked_for.contains(txid.as_str()))
        .collect();
    let reread = txids
        .iter()
        .filter(|txid| !held.contains(*txid))
        .filter(|txid| match read {
            None => true,
            Some(read) => txid
                .parse::<Txid>()
                .ok()
                .and_then(|txid| wallet.tx_graph().get_tx(txid))
                .is_some_and(|tx| touched(wallet, &tx).any(|script| read.contains(&script))),
        })
        .cloned()
        .collect();
    Recheck { held, reread }
}

/// The scripts of the wallet the transactions `txids` touch, in hex:
/// what a sync reads to look for them again.
pub(crate) fn scripts_touched_by(wallet: &bdk_wallet::Wallet, txids: &[String]) -> Vec<String> {
    let mut scripts = std::collections::BTreeSet::new();
    for txid in txids {
        if let Some(tx) = txid
            .parse::<Txid>()
            .ok()
            .and_then(|txid| wallet.tx_graph().get_tx(txid))
        {
            scripts.extend(touched(wallet, &tx).map(|script| script.to_hex_string()));
        }
    }
    scripts.into_iter().collect()
}

/// The same for a watched address, from the state a sync read. A sync
/// reads its one script whole, unless the page of its unconfirmed
/// transactions came back full: see [`address_moves`].
pub(crate) fn address_recheck(txids: &[String], watch: &AddressWatchState) -> Recheck {
    let now: std::collections::HashSet<&str> =
        watch.txs.iter().map(|tx| tx.txid.as_str()).collect();
    let (held, gone): (Vec<&String>, Vec<&String>) =
        txids.iter().partition(|txid| now.contains(txid.as_str()));
    Recheck {
        held: held.into_iter().cloned().collect(),
        reread: if mempool_page_full(watch) {
            Default::default()
        } else {
            gone.into_iter().cloned().collect()
        },
    }
}

/// Whether a sync of an address read as many unconfirmed transactions
/// as it reads at most: one missing from them may only have been pushed
/// off the page.
fn mempool_page_full(watch: &AddressWatchState) -> bool {
    watch.txs.iter().filter(|tx| tx.height.is_none()).count()
        >= crate::chain::electrum::address::MEMPOOL_PER_ROUND
}

/// Whether the wallet holds a transaction still waiting for a block, one
/// a server still has.
pub(crate) fn has_pending(wallet: &bdk_wallet::Wallet) -> bool {
    wallet
        .transactions()
        .any(|wtx| !wtx.chain_position.is_confirmed())
}

/// What a sync of a descriptor wallet moved, against what the engine
/// held before it: the transactions it brought in, the ones it saw
/// confirm, and the pending ones the wallet no longer holds, replaced
/// by a conflicting transaction or evicted from the mempool.
pub(crate) fn moves(wallet: &bdk_wallet::Wallet, known: &Known) -> Moves {
    let mut moves = Moves {
        pending_before: known.pending.values().cloned().collect(),
        ..Moves::default()
    };
    let mut held = std::collections::HashSet::new();
    for wtx in wallet.transactions() {
        let txid = wtx.tx_node.txid;
        held.insert(txid);
        let confirmed = wtx.chain_position.is_confirmed();
        if !known.all.contains(&txid) {
            moves.new.push(seen_of(wallet, &wtx.tx_node.tx, confirmed));
        } else if confirmed && known.pending.contains_key(&txid) {
            moves.confirmed.push(seen_of(wallet, &wtx.tx_node.tx, true));
        }
    }
    moves.gone = known
        .pending
        .iter()
        .filter(|(txid, _)| !held.contains(*txid))
        .map(|(_, seen)| seen.clone())
        .collect();
    moves
}

/// Whether the wallet holds `txid` in a block no higher than `height`.
pub(crate) fn confirmed_by(wallet: &bdk_wallet::Wallet, txid: &str, height: u32) -> bool {
    txid.parse()
        .ok()
        .and_then(|txid| wallet.get_tx(txid))
        .is_some_and(|tx| {
            matches!(
                status_of(&tx.chain_position),
                TxStatus::Confirmed { height: at, .. } if at <= height
            )
        })
}

/// A transaction of a watched address as a sync sees it.
fn address_seen(tx: &AddressTx) -> Seen {
    Seen {
        txid: tx.txid.clone(),
        net_sats: tx.net_sats,
        confirmed: tx.height.is_some(),
        spends: tx
            .inputs
            .iter()
            .filter_map(|input| Some((input.prev_txid.clone()?, input.prev_vout?)))
            .collect(),
    }
}

/// How far under the last tip a transaction the wallet held unconfirmed
/// can turn out to be and still have just confirmed, in blocks: a day.
const JUST_CONFIRMED: u32 = 144;

/// The same for a watched address, whose state is replaced whole by
/// each sync: what `watch` holds that `previous` did not, what
/// `previous` held unconfirmed that `watch` has in a block, and what
/// `previous` held unconfirmed that `watch` does not hold at all.
///
/// One held unconfirmed whose block is far under the last tip was there
/// all along, its proof having been unsure ([`JUST_CONFIRMED`]): it does
/// not confirm now. One the wallet did not hold is told however old it
/// is: a server may have kept it from the wallet.
pub(crate) fn address_moves(
    previous: Option<&AddressWatchState>,
    watch: &AddressWatchState,
) -> Moves {
    let before: std::collections::HashMap<&str, bool> = previous
        .iter()
        .flat_map(|state| &state.txs)
        .map(|tx| (tx.txid.as_str(), tx.height.is_some()))
        .collect();
    let now: std::collections::HashSet<&str> =
        watch.txs.iter().map(|tx| tx.txid.as_str()).collect();
    let pending_before: Vec<&AddressTx> = previous
        .iter()
        .flat_map(|state| &state.txs)
        .filter(|tx| tx.height.is_none())
        .collect();
    // A sync reads at most a page of unconfirmed transactions. When it
    // came back full, one missing from it may only have been pushed
    // off the page, by anyone who sends the address enough dust: that
    // is no sign it left the mempool, and nothing is said gone.
    let page_full = mempool_page_full(watch);
    let last_tip = previous.map_or(0, |state| state.tip_height);
    Moves {
        new: watch
            .txs
            .iter()
            .filter(|tx| !before.contains_key(tx.txid.as_str()))
            .map(address_seen)
            .collect(),
        confirmed: watch
            .txs
            .iter()
            .filter(|tx| {
                tx.height
                    .is_some_and(|height| height.saturating_add(JUST_CONFIRMED) > last_tip)
                    && before.get(tx.txid.as_str()) == Some(&false)
            })
            .map(address_seen)
            .collect(),
        gone: pending_before
            .iter()
            .filter(|tx| !page_full && !now.contains(tx.txid.as_str()))
            .map(|tx| address_seen(tx))
            .collect(),
        pending_before: pending_before.into_iter().map(address_seen).collect(),
    }
}

pub(crate) fn sort_summaries(txs: &mut [TxSummary]) {
    txs.sort_by(|a, b| {
        let key = |t: &TxSummary| match t.status {
            TxStatus::Pending => (0u8, 0i64),
            TxStatus::Confirmed { height, .. } => (1, -(height as i64)),
        };
        key(a).cmp(&key(b)).then_with(|| a.txid.cmp(&b.txid))
    });
}

pub(crate) fn tx_detail(
    wallet: &bdk_wallet::Wallet,
    network: Network,
    txid: &str,
) -> CoreResult<TxDetail> {
    let txid: Txid = txid.parse().map_err(|_| CoreError::InvalidInput {
        kind: "txid",
        detail: format!("not a transaction id: {txid}"),
    })?;
    let wtx = wallet
        .get_tx(txid)
        .ok_or_else(|| CoreError::WalletNotFound(format!("transaction {txid} not in wallet")))?;
    let tx = wtx.tx_node.tx.clone();
    let status = status_of(&wtx.chain_position);
    let tip = tip_height(wallet);

    let inputs: Vec<TxIo> = tx
        .input
        .iter()
        .map(|txin| {
            let previous = wallet.tx_graph().get_txout(txin.previous_output);
            // A coinbase input spends nothing: its outpoint is the null
            // one the consensus rules require, all zeroes and a vout of
            // u32::MAX. Handing that to a screen as an identifier would
            // have it draw a transaction that does not exist.
            let outpoint = (!txin.previous_output.is_null()).then_some(txin.previous_output);
            TxIo {
                address: previous.and_then(|p| network.address_of(&p.script_pubkey)),
                value_sats: previous.map(|p| p.value.to_sat()),
                is_mine: previous.is_some_and(|p| wallet.is_mine(p.script_pubkey.clone())),
                prev_txid: outpoint.map(|o| o.txid.to_string()),
                prev_vout: outpoint.map(|o| o.vout),
                ..TxIo::default()
            }
        })
        .collect();
    let outputs: Vec<TxIo> = tx
        .output
        .iter()
        .map(|txout| TxIo {
            address: network.address_of(&txout.script_pubkey),
            value_sats: Some(txout.value.to_sat()),
            is_mine: wallet.is_mine(txout.script_pubkey.clone()),
            change: matches!(
                wallet.derivation_of_spk(txout.script_pubkey.clone()),
                Some((KeychainKind::Internal, _))
            ),
            op_return: tx_extras::op_return_of(&txout.script_pubkey),
            ..TxIo::default()
        })
        .collect();

    let reused = reused(wallet);
    let reused_addresses: BTreeSet<String> = touched(wallet, &tx)
        .filter(|script| {
            wallet
                .derivation_of_spk(script.clone())
                .is_some_and(|address| reused.contains(&address))
        })
        .filter_map(|script| network.address_of(&script))
        .collect();

    let (sent, received) = wallet.sent_and_received(&tx);
    let fee_sats = wallet.calculate_fee(&tx).ok().map(|f| f.to_sat());
    let vsize = tx.vsize() as u64;
    let extras = tx_extras::analyze(&tx, |outpoint| {
        wallet.tx_graph().get_txout(*outpoint).cloned()
    })
    .in_block(match status {
        TxStatus::Confirmed { height, .. } => Some(height),
        TxStatus::Pending => None,
    });
    Ok(TxDetail {
        summary: summary(
            txid.to_string(),
            received.to_sat() as i64 - sent.to_sat() as i64,
            fee_sats,
            status,
            tip,
        ),
        inputs,
        outputs,
        vsize,
        fee_rate_sat_vb: fee_sats.map(|fee| fee as f64 / vsize as f64),
        extras: Some(extras),
        reused_addresses: reused_addresses.into_iter().collect(),
    })
}

/// How many transactions paid each address of the wallet, by keychain
/// and index. Only those the wallet counts: one replaced, dropped from
/// the mempool or left behind by a reorganisation is not among its
/// outputs. Several outputs of one transaction count once.
fn payments(wallet: &bdk_wallet::Wallet) -> HashMap<(KeychainKind, u32), u32> {
    let mut seen = HashSet::new();
    let mut payments = HashMap::new();
    for output in wallet.list_output() {
        let address = (output.keychain, output.derivation_index);
        if seen.insert((address, output.outpoint.txid)) {
            *payments.entry(address).or_default() += 1;
        }
    }
    payments
}

/// Transactions that pay an address before it counts as reused.
const REUSED_FROM: u32 = 2;

/// Whether the wallet has one address to give, used for every payment.
fn has_one_address(wallet: &bdk_wallet::Wallet) -> bool {
    !wallet
        .public_descriptor(KeychainKind::External)
        .has_wildcard()
}

/// The addresses at least two transactions paid ([`payments`]); none in
/// a wallet that has no other to give.
fn reused(wallet: &bdk_wallet::Wallet) -> BTreeSet<(KeychainKind, u32)> {
    if has_one_address(wallet) {
        return BTreeSet::new();
    }
    payments(wallet)
        .into_iter()
        .filter(|(_, count)| *count >= REUSED_FROM)
        .map(|(address, _)| address)
        .collect()
}

pub(crate) fn utxos(wallet: &bdk_wallet::Wallet, network: Network) -> Vec<UtxoInfo> {
    let tip = tip_height(wallet);
    let reused = reused(wallet);
    let mut utxos: Vec<UtxoInfo> = wallet
        .list_unspent()
        .map(|output| {
            let status = status_of(&output.chain_position);
            UtxoInfo {
                txid: output.outpoint.txid.to_string(),
                vout: output.outpoint.vout,
                address: network.address_of(&output.txout.script_pubkey),
                value_sats: output.txout.value.to_sat(),
                confirmations: depth(&status, tip),
                status,
                keychain: Some(match output.keychain {
                    KeychainKind::External => Keychain::External,
                    KeychainKind::Internal => Keychain::Internal,
                }),
                derivation_index: Some(output.derivation_index),
                reused: reused.contains(&(output.keychain, output.derivation_index)),
            }
        })
        .collect();
    utxos.sort_by_key(|utxo| std::cmp::Reverse(utxo.value_sats));
    utxos
}

/// The unspent outputs reduced to what the policy analysis counts
/// relative locks from: where and when each one confirmed.
pub(crate) fn coins(wallet: &bdk_wallet::Wallet) -> Vec<Coin> {
    wallet.list_unspent().map(coin).collect()
}

/// The coins in a block that a transaction still out of one spends. The
/// wallet counts them as gone; until that transaction is in a block,
/// whoever can spend them can still replace it.
pub(crate) fn coins_leaving(wallet: &bdk_wallet::Wallet) -> Vec<Coin> {
    let leaving: HashSet<OutPoint> = wallet
        .transactions()
        .filter(|wtx| matches!(wtx.chain_position, ChainPosition::Unconfirmed { .. }))
        .flat_map(|wtx| {
            let tx = wtx.tx_node.tx;
            let spent: Vec<OutPoint> = tx.input.iter().map(|input| input.previous_output).collect();
            spent
        })
        .collect();
    if leaving.is_empty() {
        return Vec::new();
    }
    wallet
        .list_output()
        .filter(|output| leaving.contains(&output.outpoint))
        .map(coin)
        .filter(|coin| coin.height.is_some())
        .collect()
}

fn coin(output: bdk_wallet::LocalOutput) -> Coin {
    let (height, timestamp) = match &output.chain_position {
        ChainPosition::Confirmed { anchor, .. } => {
            (Some(anchor.block_id.height), Some(anchor.confirmation_time))
        }
        ChainPosition::Unconfirmed { .. } => (None, None),
    };
    Coin {
        outpoint: output.outpoint.to_string(),
        value_sats: output.txout.value.to_sat(),
        height,
        timestamp,
    }
}

/// Rows shown per keychain on the address page before truncation: an
/// audit view, not an infinite scroll.
pub(crate) const ADDRESS_LIST_CAP: usize = 200;

/// Revealed addresses of both keychains, ascending, with usage and the
/// balance currently sitting on each. When every revealed external
/// address is used, the first one included, the next one is listed too,
/// peeked and not revealed: revealing is the receive page's alone, which
/// shows that address in full and tells it apart from one shown before
/// ([`receive_addresses`]). Reveals nothing, so nothing to persist.
pub(crate) fn address_list(wallet: &bdk_wallet::Wallet) -> AddressList {
    // Balance per (keychain, index) from the unspent set.
    let mut balances: std::collections::HashMap<(KeychainKind, u32), u64> =
        std::collections::HashMap::new();
    for output in wallet.list_unspent() {
        *balances
            .entry((output.keychain, output.derivation_index))
            .or_default() += output.txout.value.to_sat();
    }
    let reused = reused(wallet);
    let row = |keychain: KeychainKind, index: u32| AddressRow {
        index,
        address: wallet.peek_address(keychain, index).address.to_string(),
        used: wallet.spk_index().is_used(keychain, index),
        balance_sats: balances.get(&(keychain, index)).copied().unwrap_or(0),
        reused: reused.contains(&(keychain, index)),
    };

    let mut truncated = false;
    let mut rows = |keychain: KeychainKind| -> Vec<AddressRow> {
        let Some(last) = wallet.derivation_index(keychain) else {
            return Vec::new();
        };
        let count = last as usize + 1;
        if count > ADDRESS_LIST_CAP {
            truncated = true;
        }
        (0..count.min(ADDRESS_LIST_CAP) as u32)
            .map(|index| row(keychain, index))
            .collect()
    };
    let mut external = rows(KeychainKind::External);
    let internal = rows(KeychainKind::Internal);

    // At least one visible external address: the next unused one. A
    // descriptor with no wildcard has no next one past its first.
    let wildcard = wallet
        .public_descriptor(KeychainKind::External)
        .has_wildcard();
    if external.len() < ADDRESS_LIST_CAP
        && external.iter().all(|r| r.used)
        && (wildcard || external.is_empty())
    {
        external.push(row(KeychainKind::External, external.len() as u32));
    }
    let reuse = if has_one_address(wallet) {
        AddressReuse::OneAddress {
            payments: payments(wallet)
                .get(&(KeychainKind::External, 0))
                .copied()
                .unwrap_or(0),
            partial: false,
        }
    } else {
        let of = |wanted: KeychainKind| {
            reused
                .iter()
                .filter(move |(keychain, _)| *keychain == wanted)
        };
        let rows = |keychain: KeychainKind| -> Vec<AddressRow> {
            of(keychain)
                .take(ADDRESS_LIST_CAP)
                .map(|(keychain, index)| row(*keychain, *index))
                .collect()
        };
        AddressReuse::Addresses {
            count: reused.len() as u32,
            external: rows(KeychainKind::External),
            internal: rows(KeychainKind::Internal),
            truncated: [KeychainKind::External, KeychainKind::Internal]
                .into_iter()
                .any(|keychain| of(keychain).count() > ADDRESS_LIST_CAP),
        }
    };
    AddressList {
        external,
        internal,
        truncated,
        reuse,
    }
}

/// Most upcoming addresses handed out at once, past the next unused
/// one: the count comes from the app, and derivation is not free.
const MAX_LOOKAHEAD: u32 = 200;

/// Highest index a non-hardened derivation step can take.
const MAX_INDEX: u32 = (1 << 31) - 1;

/// The next unused receive address plus up to `lookahead` upcoming
/// unused ones, 200 at most.
///
/// An upcoming address that already received a payment, one a sync
/// found past addresses nobody paid, is skipped rather than offered
/// again. A descriptor with no wildcard has one address, given once.
///
/// Each entry says whether it was revealed before this call: the first
/// one that was not is an address nobody has been given yet.
///
/// Reveals the next unused address if needed: the caller must persist
/// the staged change set afterwards.
pub(crate) fn receive_addresses(
    wallet: &mut bdk_wallet::Wallet,
    lookahead: u32,
) -> Vec<AddressEntry> {
    let last_revealed = wallet.derivation_index(KeychainKind::External);
    let revealed = |index: u32| last_revealed.is_some_and(|last| index <= last);
    let next = wallet.next_unused_address(KeychainKind::External);
    let mut entries = vec![AddressEntry {
        index: next.index,
        address: next.address.to_string(),
        used: false,
        derivation: derivation_path(wallet, next.index),
        revealed: revealed(next.index),
    }];
    if !wallet
        .public_descriptor(KeychainKind::External)
        .has_wildcard()
    {
        return entries;
    }
    let wanted = lookahead.min(MAX_LOOKAHEAD) as usize + 1;
    let mut index = next.index;
    while entries.len() < wanted && index < MAX_INDEX {
        index += 1;
        // Only a script the index holds can have been paid; one past it
        // reads as "used" to the index, and is not.
        let index_holds = wallet
            .spk_index()
            .spk_at_index(KeychainKind::External, index)
            .is_some();
        if index_holds && wallet.spk_index().is_used(KeychainKind::External, index) {
            continue;
        }
        let peeked = wallet.peek_address(KeychainKind::External, index);
        entries.push(AddressEntry {
            index: peeked.index,
            address: peeked.address.to_string(),
            used: false,
            derivation: derivation_path(wallet, peeked.index),
            revealed: revealed(peeked.index),
        });
    }
    entries
}

/// Reveals every receive address up to `index`, the one the receive
/// page shows: shown, an address counts as handed out, a sync watches
/// it, and [`receive_addresses`] says so from then on. An address
/// already revealed changes nothing.
///
/// Refuses an index [`receive_addresses`] could not have handed out:
/// past the last revealed one by more than its reach, or any index but
/// 0 for a descriptor with no wildcard.
///
/// The caller must persist the staged change set afterwards.
pub(crate) fn reveal_receive_address(
    wallet: &mut bdk_wallet::Wallet,
    index: u32,
) -> CoreResult<()> {
    let wildcard = wallet
        .public_descriptor(KeychainKind::External)
        .has_wildcard();
    let next = wallet
        .derivation_index(KeychainKind::External)
        .map_or(0, |last| last.saturating_add(1));
    let reach = next.saturating_add(MAX_LOOKAHEAD).min(MAX_INDEX);
    if (!wildcard && index != 0) || index > reach {
        return Err(CoreError::InvalidInput {
            kind: "receive address",
            detail: format!("index {index} is past the addresses the receive page shows"),
        });
    }
    // Revealed as soon as it is called: the addresses it yields are not
    // needed.
    let _ = wallet.reveal_addresses_to(KeychainKind::External, index);
    Ok(())
}

/// Absolute derivation path of one external address, when the
/// descriptor carries a single unambiguous origin (`m/84'/1'/0'/0/5`).
/// Multi-key descriptors with diverging origins fall back to the
/// keychain-relative path (`0/5`).
fn derivation_path(wallet: &bdk_wallet::Wallet, index: u32) -> Option<String> {
    use bdk_wallet::miniscript::ForEachKey;
    let descriptor = wallet.public_descriptor(KeychainKind::External);
    let definite = descriptor.at_derivation_index(index).ok()?;
    let mut paths: Vec<String> = Vec::new();
    definite.for_each_key(|key| {
        if let Some(path) = key.full_derivation_path() {
            let text = path.to_string();
            paths.push(text.strip_prefix("m/").unwrap_or(&text).to_owned());
        }
        true
    });
    paths.sort();
    paths.dedup();
    match paths.as_slice() {
        [only] => Some(format!("m/{only}")),
        _ => Some(format!("0/{index}")),
    }
}

// --- single-address wallets --------------------------------------------

pub(crate) fn address_balance(state: &AddressWatchState) -> BalanceSnapshot {
    use bdk_wallet::bitcoin::constants::COINBASE_MATURITY;

    // A block's reward is spendable from its hundredth confirmation, as
    // the engine counts it for a descriptor. Whether a coin is one is
    // read from its transaction's facts, when the sync holds them.
    let rewards: std::collections::HashSet<&str> = state
        .txs
        .iter()
        .filter(|tx| tx.extras.as_ref().is_some_and(|extras| extras.is_coinbase))
        .map(|tx| tx.txid.as_str())
        .collect();
    let mut confirmed = 0u64;
    let mut pending = 0u64;
    let mut immature = 0u64;
    // The coins are the server's word. Summed with a plain `+`, values
    // no coin can hold panicked a debug build and wrapped around to a
    // small balance in a release one.
    for coin in &state.utxos {
        let bucket = match coin.height {
            None => &mut pending,
            Some(height)
                if rewards.contains(coin.txid.as_str())
                    && confirmations(height, state.tip_height) < COINBASE_MATURITY =>
            {
                &mut immature
            }
            Some(_) => &mut confirmed,
        };
        *bucket = bucket.saturating_add(coin.value_sats);
    }
    BalanceSnapshot {
        confirmed,
        trusted_pending: 0,
        untrusted_pending: pending,
        immature,
        total: confirmed.saturating_add(pending).saturating_add(immature),
        pending_net_sats: pending_net(
            state
                .txs
                .iter()
                .filter(|tx| tx.height.is_none())
                .map(|tx| tx.net_sats),
        ),
    }
}

fn address_tx_status(tx: &AddressTx) -> TxStatus {
    match tx.height {
        Some(height) => TxStatus::Confirmed {
            height,
            timestamp: tx.timestamp,
        },
        None => TxStatus::Pending,
    }
}

pub(crate) fn address_tx_summaries(state: &AddressWatchState) -> Vec<TxSummary> {
    let mut txs: Vec<TxSummary> = state
        .txs
        .iter()
        .map(|tx| {
            summary(
                tx.txid.clone(),
                tx.net_sats,
                tx.fee_sats,
                address_tx_status(tx),
                state.tip_height,
            )
        })
        .collect();
    sort_summaries(&mut txs);
    txs
}

pub(crate) fn address_tx_detail(state: &AddressWatchState, txid: &str) -> CoreResult<TxDetail> {
    let tx =
        state.txs.iter().find(|t| t.txid == txid).ok_or_else(|| {
            CoreError::WalletNotFound(format!("transaction {txid} not in wallet"))
        })?;
    Ok(TxDetail {
        summary: summary(
            tx.txid.clone(),
            tx.net_sats,
            tx.fee_sats,
            address_tx_status(tx),
            state.tip_height,
        ),
        inputs: tx.inputs.clone(),
        outputs: tx.outputs.clone(),
        vsize: tx.vsize,
        fee_rate_sat_vb: tx
            .fee_sats
            .filter(|_| tx.vsize > 0)
            .map(|fee| fee as f64 / tx.vsize as f64),
        extras: tx.extras.clone().map(|extras| extras.in_block(tx.height)),
        reused_addresses: Vec::new(),
    })
}

/// The one address of a watched address, as the audit lists it, and how
/// many of the transactions held paid it.
pub(crate) fn single_address_list(state: Option<&AddressWatchState>, address: &str) -> AddressList {
    let payments = state.map_or(0, |state| {
        let paying = |tx: &&AddressTx| tx.outputs.iter().any(|output| output.is_mine);
        state.txs.iter().filter(paying).count() as u32
    });
    AddressList {
        external: vec![AddressRow {
            index: 0,
            address: address.to_owned(),
            used: state.is_some_and(|state| !state.txs.is_empty()),
            balance_sats: state.map_or(0, |state| address_balance(state).total),
            reused: false,
        }],
        internal: Vec::new(),
        truncated: false,
        reuse: AddressReuse::OneAddress {
            payments,
            partial: state.is_some_and(|state| state.truncated),
        },
    }
}

pub(crate) fn address_utxos(state: &AddressWatchState, address: &str) -> Vec<UtxoInfo> {
    let mut utxos: Vec<UtxoInfo> = state
        .utxos
        .iter()
        .map(|utxo| {
            let status = match utxo.height {
                Some(height) => TxStatus::Confirmed {
                    height,
                    timestamp: utxo.timestamp,
                },
                None => TxStatus::Pending,
            };
            UtxoInfo {
                txid: utxo.txid.clone(),
                vout: utxo.vout,
                address: Some(address.to_owned()),
                value_sats: utxo.value_sats,
                confirmations: depth(&status, state.tip_height),
                status,
                keychain: None,
                derivation_index: None,
                reused: false,
            }
        })
        .collect();
    utxos.sort_by_key(|utxo| std::cmp::Reverse(utxo.value_sats));
    utxos
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::snapshot::NewTx;

    /// Before BIP-34 the script of a coinbase starts with whatever the
    /// miner wrote, often the difficulty: only the height of the block
    /// the transaction is in is a height. A wallet synced by an earlier
    /// version holds such a number: it is not shown either.
    #[test]
    fn a_coinbase_gives_no_height_but_its_block_s() {
        let shown = |written: u32, height: Option<u32>| {
            let state = AddressWatchState {
                txs: vec![AddressTx {
                    extras: Some(tx_extras::TxExtras {
                        is_coinbase: true,
                        coinbase_height: Some(written),
                        ..Default::default()
                    }),
                    ..address_tx("reward", 5_000_000_000, height)
                }],
                tip_height: 300_000,
                ..Default::default()
            };
            let detail = address_tx_detail(&state, "reward").unwrap();
            detail.extras.unwrap().coinbase_height
        };
        assert_eq!(shown(0x1d00_ffff, Some(1_000)), None);
        assert_eq!(shown(0x1d00_ffff, None), None);
        assert_eq!(shown(230_000, Some(230_000)), Some(230_000));
    }

    /// The same for a wallet with descriptors, which reads the coinbase
    /// itself.
    #[test]
    fn a_coinbase_paid_to_a_descriptor_gives_no_height_but_its_block_s() {
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::{
            Amount, BlockHash, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, absolute, transaction,
        };
        use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};
        let shown = |mined_at: u32| {
            let mut wallet = bdk_wallet::Wallet::create(EXTERNAL, INTERNAL)
                .network(bdk_wallet::bitcoin::Network::Signet)
                .create_wallet_no_persist()
                .unwrap();
            let paid = wallet.peek_address(KeychainKind::External, 0).address;
            let reward = Transaction {
                version: transaction::Version::ONE,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::null(),
                    // The height 230,000 as BIP-34 writes it.
                    script_sig: ScriptBuf::from_bytes(vec![0x03, 0x70, 0x82, 0x03]),
                    ..TxIn::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(5_000_000_000),
                    script_pubkey: paid.script_pubkey(),
                }],
            };
            let txid = reward.compute_txid();
            let block_id = BlockId {
                height: mined_at,
                hash: BlockHash::from_byte_array([1; 32]),
            };
            let mut update = bdk_wallet::Update {
                chain: Some(wallet.latest_checkpoint().push(block_id).unwrap()),
                ..Default::default()
            };
            let anchor = ConfirmationBlockTime {
                block_id,
                confirmation_time: 1_700_000_000,
            };
            update.tx_update.anchors.insert((anchor, txid));
            update.tx_update.txs.push(reward.into());
            wallet.apply_update(update).unwrap();
            let detail = tx_detail(&wallet, Network::Signet, &txid.to_string()).unwrap();
            detail.extras.unwrap().coinbase_height
        };
        assert_eq!(shown(230_000), Some(230_000));
        assert_eq!(shown(1_000), None);
    }

    /// A coinbase input carries the null outpoint the consensus rules
    /// require. It must never reach a screen as an identifier: the
    /// diagram would name a transaction of all zeroes that never
    /// existed, and the same address-free input would look spendable.
    #[test]
    fn a_coinbase_input_hands_out_no_outpoint() {
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::{BlockHash, OutPoint};
        use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};
        let mut wallet = new_wallet();
        let ours = wallet
            .peek_address(KeychainKind::External, 0)
            .script_pubkey()
            .to_hex_string();
        let spent = crate::testkit::nowhere(1, 2);
        let block_id = BlockId {
            height: 10,
            hash: BlockHash::from_byte_array([1; 32]),
        };
        let mut update = bdk_wallet::Update {
            chain: Some(wallet.latest_checkpoint().push(block_id).unwrap()),
            ..Default::default()
        };
        let [reward, payment] = [OutPoint::null(), spent].map(|input| {
            let tx = crate::testkit::transaction(&[input], &[(&ours, 50_000)]);
            let txid = tx.compute_txid();
            let anchor = ConfirmationBlockTime {
                block_id,
                confirmation_time: 1_700_000_000,
            };
            update.tx_update.anchors.insert((anchor, txid));
            update.tx_update.txs.push(std::sync::Arc::new(tx));
            txid.to_string()
        });
        wallet.apply_update(update).unwrap();
        let spends = |txid: &str| {
            let detail = tx_detail(&wallet, Network::Signet, txid).unwrap();
            let input = &detail.inputs[0];
            (input.prev_txid.clone(), input.prev_vout)
        };
        assert_eq!(spends(&reward), (None, None));
        // A real one still comes through whole, index included.
        assert_eq!(spends(&payment), (Some(spent.txid.to_string()), Some(2)));
    }

    /// BIP-84 test vector account, on testnet paths: public, and used
    /// across the tests of this crate.
    const EXTERNAL: &str = "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/0/*)";
    const INTERNAL: &str = "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/1/*)";

    /// Upcoming addresses skip one a payment already reached, stop at
    /// the cap whatever the app asks, and a descriptor without a
    /// wildcard hands out its one address once.
    #[test]
    fn upcoming_receive_addresses_are_unused_bounded_and_distinct() {
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::{
            Amount, OutPoint, Transaction, TxIn, TxOut, absolute, transaction,
        };

        let mut wallet = bdk_wallet::Wallet::create(EXTERNAL, INTERNAL)
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        // Index 2 is paid while 0 and 1 stay empty: another app handed
        // it out.
        let paid = wallet.peek_address(KeychainKind::External, 2).address;
        let payment = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: paid.script_pubkey(),
            }],
        };
        wallet.apply_unconfirmed_txs([(payment, 1_700_000_000)]);

        let entries = receive_addresses(&mut wallet, 3);
        let indexes: Vec<u32> = entries.iter().map(|e| e.index).collect();
        assert_eq!(indexes, [0, 1, 3, 4]);
        assert!(entries.iter().all(|e| e.address != paid.to_string()));

        assert_eq!(
            receive_addresses(&mut wallet, u32::MAX).len(),
            MAX_LOOKAHEAD as usize + 1
        );

        let mut single = bdk_wallet::Wallet::create_single(
            "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/0/0)",
        )
        .network(bdk_wallet::bitcoin::Network::Signet)
        .create_wallet_no_persist()
        .unwrap();
        assert_eq!(receive_addresses(&mut single, 5).len(), 1);
    }

    /// The page starts at the oldest unused address, often one handed
    /// out long ago; the first address past all those handed out is
    /// told apart, for an address nobody has been given yet.
    #[test]
    fn receive_addresses_tell_the_ones_handed_out_before() {
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::{
            Amount, OutPoint, Transaction, TxIn, TxOut, absolute, transaction,
        };

        let mut wallet = bdk_wallet::Wallet::create(EXTERNAL, INTERNAL)
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        // A first visit: the address it shows was never shown before.
        let first = receive_addresses(&mut wallet, 1);
        assert_eq!(first[0].index, 0);
        assert!(!first[0].revealed);
        // The next visit shows it again, now as handed out.
        assert!(receive_addresses(&mut wallet, 0)[0].revealed);

        // Indexes 1 and 3 are paid, 0 and 2 stay empty.
        let payments = [1u32, 3].map(|index| Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([index as u8; 32]), 0),
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: wallet
                    .peek_address(KeychainKind::External, index)
                    .script_pubkey(),
            }],
        });
        wallet.apply_unconfirmed_txs(payments.map(|tx| (tx, 1_700_000_000)));

        let entries = receive_addresses(&mut wallet, 3);
        let seen: Vec<(u32, bool)> = entries.iter().map(|e| (e.index, e.revealed)).collect();
        assert_eq!(seen, [(0, true), (2, true), (4, false), (5, false)]);
    }

    /// The receive page offers the first address nobody paid, shown
    /// before or not: once a payment to it shows up, still in the
    /// mempool, it is no longer offered at all.
    #[test]
    fn the_address_on_offer_gives_way_to_a_mempool_payment() {
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::{
            Amount, OutPoint, Transaction, TxIn, TxOut, absolute, transaction,
        };

        let mut wallet = bdk_wallet::Wallet::create(EXTERNAL, INTERNAL)
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        let shown = receive_addresses(&mut wallet, 1);
        reveal_receive_address(&mut wallet, 1).unwrap();
        // Shown before, so told apart, but still the one on offer.
        let again = receive_addresses(&mut wallet, 1);
        assert_eq!((again[0].index, again[0].revealed), (0, true));

        let payment = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), 0),
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: wallet
                    .peek_address(KeychainKind::External, 0)
                    .script_pubkey(),
            }],
        };
        wallet.apply_unconfirmed_txs([(payment, 1_700_000_000)]);

        let after = receive_addresses(&mut wallet, 3);
        assert_eq!((after[0].index, after[0].revealed), (1, true));
        assert!(after.iter().all(|e| e.address != shown[0].address));
    }

    fn new_wallet() -> bdk_wallet::Wallet {
        bdk_wallet::Wallet::create(EXTERNAL, INTERNAL)
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap()
    }

    /// A transaction that spends a coin nobody has, `spends` in its id, to
    /// one output for each of `to`.
    fn payment_to(
        wallet: &bdk_wallet::Wallet,
        spends: u8,
        to: &[(KeychainKind, u32)],
    ) -> bdk_wallet::bitcoin::Transaction {
        let scripts: Vec<String> = to
            .iter()
            .map(|(keychain, index)| {
                wallet
                    .peek_address(*keychain, *index)
                    .script_pubkey()
                    .to_hex_string()
            })
            .collect();
        // The amounts differ from one payment to the next, or two of them
        // that spend the same coin would be one transaction.
        let outputs: Vec<(&str, u64)> = scripts
            .iter()
            .map(String::as_str)
            .zip(10_000 + 10 * to.len() as u64..)
            .collect();
        crate::testkit::transaction(&[crate::testkit::nowhere(spends, 0)], &outputs)
    }

    /// The reused addresses a wallet counts, and those it lists.
    fn reused_of(wallet: &bdk_wallet::Wallet) -> (u32, Vec<u32>, Vec<u32>) {
        match address_list(wallet).reuse {
            AddressReuse::Addresses {
                count,
                external,
                internal,
                ..
            } => {
                assert!(external.iter().chain(&internal).all(|row| row.reused));
                let indexes = |rows: Vec<AddressRow>| rows.iter().map(|row| row.index).collect();
                (count, indexes(external), indexes(internal))
            }
            other => panic!("{other:?}"),
        }
    }

    /// Two transactions that pay the same address reuse it, still pending
    /// or not, a change address too, and every view says so: the list, the
    /// coins, the detail of each transaction that touches it.
    #[test]
    fn an_address_two_transactions_paid_is_reused() {
        use KeychainKind::{External, Internal};
        let mut wallet = new_wallet();
        let first = payment_to(&wallet, 1, &[(External, 0), (External, 1), (Internal, 0)]);
        let second = payment_to(&wallet, 2, &[(External, 0)]);
        let third = payment_to(&wallet, 3, &[(Internal, 0)]);
        wallet.apply_unconfirmed_txs([(first.clone(), 1)]);
        assert_eq!(reused_of(&wallet), (0, vec![], vec![]));

        wallet.apply_unconfirmed_txs([(second.clone(), 2), (third, 3)]);
        assert_eq!(reused_of(&wallet), (2, vec![0], vec![0]));

        let list = address_list(&wallet);
        let marked: Vec<bool> = list.external.iter().map(|row| row.reused).collect();
        assert_eq!(marked, [true, false, false]);

        let coins = utxos(&wallet, Network::Signet);
        for coin in &coins {
            let once =
                (coin.keychain, coin.derivation_index) == (Some(Keychain::External), Some(1));
            assert_eq!(coin.reused, !once, "{coin:?}");
        }
        assert_eq!(coins.len(), 5);

        let address = |keychain| wallet.peek_address(keychain, 0).address.to_string();
        let detail = |tx: &bdk_wallet::bitcoin::Transaction| {
            tx_detail(&wallet, Network::Signet, &tx.compute_txid().to_string())
                .unwrap()
                .reused_addresses
        };
        let mut both = vec![address(External), address(Internal)];
        both.sort();
        assert_eq!(detail(&first), both);
        assert_eq!(detail(&second), [address(External)]);
    }

    /// The transaction that spends from a reused address shows it too.
    #[test]
    fn a_spend_from_a_reused_address_names_it() {
        use bdk_wallet::bitcoin::OutPoint;
        let mut wallet = new_wallet();
        let to = [(KeychainKind::External, 0)];
        let (first, second) = (payment_to(&wallet, 1, &to), payment_to(&wallet, 2, &to));
        let spend = crate::testkit::transaction(
            &[OutPoint::new(first.compute_txid(), 0)],
            &[(&crate::testkit::script(9), 5_000)],
        );
        let txid = spend.compute_txid().to_string();
        wallet.apply_unconfirmed_txs([(first, 1), (second, 2), (spend, 3)]);
        let detail = tx_detail(&wallet, Network::Signet, &txid).unwrap();
        assert_eq!(
            detail.reused_addresses,
            [wallet
                .peek_address(KeychainKind::External, 0)
                .address
                .to_string()]
        );
    }

    #[test]
    fn two_outputs_of_one_transaction_reuse_nothing() {
        let mut wallet = new_wallet();
        let to = [(KeychainKind::External, 0); 2];
        let payment = payment_to(&wallet, 1, &to);
        wallet.apply_unconfirmed_txs([(payment, 1)]);
        assert_eq!(utxos(&wallet, Network::Signet).len(), 2);
        assert_eq!(reused_of(&wallet), (0, vec![], vec![]));
    }

    /// A payment and the one that replaced it are one payment.
    #[test]
    fn a_replaced_transaction_reuses_nothing() {
        let mut wallet = new_wallet();
        let address = (KeychainKind::External, 0);
        let replaced = payment_to(&wallet, 1, &[address]);
        let replacement = payment_to(&wallet, 1, &[address, (KeychainKind::External, 1)]);
        assert_ne!(replaced.compute_txid(), replacement.compute_txid());
        wallet.apply_unconfirmed_txs([(replaced, 1), (replacement, 2)]);
        assert_eq!(reused_of(&wallet), (0, vec![], vec![]));
    }

    /// A payment dropped from the mempool no longer counts.
    #[test]
    fn an_evicted_transaction_reuses_nothing() {
        let mut wallet = new_wallet();
        let to = [(KeychainKind::External, 0)];
        let (kept, dropped) = (payment_to(&wallet, 1, &to), payment_to(&wallet, 2, &to));
        let gone = dropped.compute_txid();
        wallet.apply_unconfirmed_txs([(kept, 1), (dropped, 1)]);
        assert_eq!(reused_of(&wallet).0, 1);
        wallet.apply_evicted_txs([(gone, 2)]);
        assert_eq!(reused_of(&wallet), (0, vec![], vec![]));
    }

    /// Nor does one whose block a reorganisation replaced, once the new
    /// block spends its coin elsewhere.
    #[test]
    fn a_transaction_a_reorganisation_replaced_reuses_nothing() {
        use bdk_wallet::bitcoin::BlockHash;
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::chain::{BlockId, CheckPoint, ConfirmationBlockTime, TxUpdate};
        let mut wallet = new_wallet();
        let genesis = wallet.latest_checkpoint().block_id();
        let block = |height: u32, n: u8| BlockId {
            height,
            hash: BlockHash::from_byte_array([n; 32]),
        };
        let mut mined = |spends: u8, index: u32, blocks: &[BlockId]| {
            let payment = payment_to(&wallet, spends, &[(KeychainKind::External, index)]);
            let anchor = ConfirmationBlockTime {
                block_id: *blocks.last().unwrap(),
                confirmation_time: 1_700_000_000,
            };
            let mut tx_update = TxUpdate::default();
            tx_update.anchors.insert((anchor, payment.compute_txid()));
            tx_update.txs.push(payment.into());
            let chain = std::iter::once(genesis).chain(blocks.iter().copied());
            wallet
                .apply_update(bdk_wallet::Update {
                    chain: Some(CheckPoint::from_block_ids(chain).unwrap()),
                    tx_update,
                    ..Default::default()
                })
                .unwrap();
            reused_of(&wallet).0
        };
        assert_eq!(mined(1, 0, &[block(10, 1)]), 0);
        assert_eq!(mined(2, 0, &[block(10, 1), block(11, 2)]), 1);
        assert_eq!(mined(2, 1, &[block(10, 1), block(11, 3)]), 0);
    }

    /// The list stops at its cap, the count and the reused rows do not:
    /// the filter finds an address far down a long wallet.
    #[test]
    fn a_reused_address_past_the_cap_is_counted_and_listed() {
        let mut wallet = new_wallet();
        let far = ADDRESS_LIST_CAP as u32 + 50;
        let _ = wallet
            .reveal_addresses_to(KeychainKind::External, far)
            .count();
        let to = [(KeychainKind::External, far)];
        let payments = [payment_to(&wallet, 1, &to), payment_to(&wallet, 2, &to)];
        wallet.apply_unconfirmed_txs(payments.map(|payment| (payment, 1)));
        assert_eq!(address_list(&wallet).external.len(), ADDRESS_LIST_CAP);
        assert_eq!(reused_of(&wallet), (1, vec![far], vec![]));
    }

    /// A descriptor with one address uses it for every payment, by
    /// nature: nothing is marked, and the list says how many paid it.
    #[test]
    fn a_descriptor_with_one_address_marks_nothing() {
        let fixed = |descriptor: &str, index: u32| {
            let body = descriptor.split('#').next().unwrap();
            body.replace("/*", &format!("/{index}"))
        };
        let mut wallet = bdk_wallet::Wallet::create(fixed(EXTERNAL, 0), fixed(INTERNAL, 0))
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        let to = [(KeychainKind::External, 0)];
        let payments = [payment_to(&wallet, 1, &to), payment_to(&wallet, 2, &to)];
        let txid = payments[0].compute_txid().to_string();
        wallet.apply_unconfirmed_txs(payments.map(|payment| (payment, 1)));

        let list = address_list(&wallet);
        assert!(list.external.iter().all(|row| row.used && !row.reused));
        assert_eq!(
            list.reuse,
            AddressReuse::OneAddress {
                payments: 2,
                partial: false
            }
        );
        let coins = utxos(&wallet, Network::Signet);
        assert_eq!(coins.len(), 2);
        assert!(coins.iter().all(|coin| !coin.reused));
        let detail = tx_detail(&wallet, Network::Signet, &txid).unwrap();
        assert!(detail.reused_addresses.is_empty());
    }

    /// A watched address counts the transactions that paid it, not those
    /// that only spent from it, among the ones held, and says when older
    /// ones are left to load.
    #[test]
    fn a_watched_address_counts_its_payments_and_marks_nothing() {
        let tx = |txid: &str, pays: bool| AddressTx {
            txid: txid.to_owned(),
            net_sats: 0,
            fee_sats: None,
            height: Some(10),
            timestamp: None,
            vsize: 100,
            inputs: vec![],
            outputs: vec![
                TxIo {
                    is_mine: pays,
                    ..TxIo::default()
                };
                2
            ],
            extras: None,
        };
        let state = AddressWatchState {
            txs: vec![tx("aa", true), tx("bb", false), tx("cc", true)],
            truncated: true,
            ..Default::default()
        };
        let list = single_address_list(Some(&state), crate::testkit::ADDRESS);
        assert!(list.external[0].used && !list.external[0].reused);
        assert_eq!(
            list.reuse,
            AddressReuse::OneAddress {
                payments: 2,
                partial: true
            }
        );
    }

    /// A payment is worth two words: when it shows up, and when a block
    /// takes it. The first sync lists it as new and pending, the one
    /// that finds it in a block lists it as confirmed, and neither
    /// says it twice.
    #[test]
    fn a_sync_tells_an_arrival_from_a_confirmation() {
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::{
            Amount, BlockHash, OutPoint, Transaction, TxIn, TxOut, absolute, transaction,
        };
        use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};

        let mut wallet = bdk_wallet::Wallet::create(EXTERNAL, INTERNAL)
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        let address = wallet.reveal_next_address(KeychainKind::External).address;
        let payment = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: address.script_pubkey(),
            }],
        };
        let txid = payment.compute_txid();

        // It enters the mempool.
        let before = known(&wallet);
        wallet.apply_unconfirmed_txs([(payment.clone(), 1_700_000_000)]);
        assert_eq!(
            moves(&wallet, &before).lines(),
            (
                vec![NewTx {
                    txid: txid.to_string(),
                    net_sats: 50_000,
                    confirmed: false,
                }],
                vec![]
            )
        );

        // A sync that finds nothing changed says nothing.
        let before = known(&wallet);
        assert!(before.pending.contains_key(&txid));
        assert_eq!(moves(&wallet, &before).lines(), (vec![], vec![]));

        // A block takes it.
        let block = BlockId {
            height: 10,
            hash: BlockHash::from_byte_array([1; 32]),
        };
        let mut update = bdk_wallet::Update {
            chain: Some(wallet.latest_checkpoint().push(block).unwrap()),
            ..Default::default()
        };
        update.tx_update.anchors.insert((
            ConfirmationBlockTime {
                block_id: block,
                confirmation_time: 1_700_000_600,
            },
            txid,
        ));
        wallet.apply_update(update).unwrap();
        assert_eq!(
            moves(&wallet, &before).lines(),
            (
                vec![],
                vec![NewTx {
                    txid: txid.to_string(),
                    net_sats: 50_000,
                    confirmed: true,
                }]
            )
        );
        assert!(moves(&wallet, &before).gone.is_empty());

        // And the sync after that has nothing left to say about it.
        let before = known(&wallet);
        assert!(before.pending.is_empty());
        assert_eq!(moves(&wallet, &before).lines(), (vec![], vec![]));
    }

    /// A wallet that revealed far more addresses than a watch takes of
    /// one wallet lists what the watch takes, the head first, and stops
    /// there.
    #[test]
    fn a_long_wallet_lists_what_a_watch_takes_and_no_more() {
        let mut wallet = bdk_wallet::Wallet::create(EXTERNAL, INTERNAL)
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        let _ = wallet
            .reveal_addresses_to(KeychainKind::External, 1_000)
            .count();
        let (scripts, unlisted) = watch_scripts(
            &wallet,
            20,
            &HistoryOrders::new(),
            crate::watch::MAX_SCRIPTS_PER_WALLET,
        );
        assert_eq!(scripts.len(), crate::watch::MAX_SCRIPTS_PER_WALLET);
        // The 1,001 receive addresses revealed and a gap limit past
        // them, and a gap limit of change addresses: counted, not
        // listed.
        assert_eq!(unlisted, 1_001 + 20 + 20 - 200);
        let (whole, unlisted) = watch_scripts(&wallet, 20, &HistoryOrders::new(), 5_000);
        assert_eq!((whole.len(), unlisted), (1_041, 0));
        // The newest first, the oldest left out.
        let derived = |index| {
            wallet
                .peek_address(KeychainKind::External, index)
                .script_pubkey()
                .to_hex_string()
        };
        assert_eq!(scripts[0].script, derived(1_000));
        assert!(!scripts.iter().any(|script| script.script == derived(0)));
        // A gap limit past the last revealed address of each keychain.
        let ahead = scripts.iter().filter(|script| script.lookahead).count();
        assert_eq!(ahead, 40);
    }

    /// The scripts read from the index are the ones a derivation gives,
    /// in the same order: the coins, the unused addresses newest first, a
    /// gap limit past the last revealed address on each keychain, further
    /// than the index looks ahead, then the rest, newest first.
    #[test]
    fn the_listed_scripts_are_the_derived_ones() {
        let mut wallet = bdk_wallet::Wallet::create(EXTERNAL, INTERNAL)
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        let _ = wallet
            .reveal_addresses_to(KeychainKind::External, 9)
            .count();
        let _ = wallet
            .reveal_addresses_to(KeychainKind::Internal, 1)
            .count();
        let derived = |wallet: &bdk_wallet::Wallet, keychain, index| {
            wallet
                .peek_address(keychain, index)
                .script_pubkey()
                .to_hex_string()
        };
        let paid = derived(&wallet, KeychainKind::External, 3);
        wallet.apply_unconfirmed_txs([(
            crate::testkit::transaction(
                &[crate::testkit::nowhere(1, 0)],
                &[(paid.as_str(), 50_000)],
            ),
            1_700_000_000,
        )]);
        // Past the 25 scripts the index derives ahead of the last one
        // revealed.
        let gap = 40;
        let (scripts, unlisted) = watch_scripts(&wallet, gap, &HistoryOrders::new(), usize::MAX);
        assert_eq!(unlisted, 0);
        let mut expected: Vec<(String, bool)> = vec![(paid.clone(), false)];
        for index in [9, 8, 7, 6, 5, 4, 2, 1, 0] {
            expected.push((derived(&wallet, KeychainKind::External, index), false));
        }
        for index in 10..10 + gap {
            expected.push((derived(&wallet, KeychainKind::External, index), true));
        }
        for index in [1, 0] {
            expected.push((derived(&wallet, KeychainKind::Internal, index), false));
        }
        for index in 2..2 + gap {
            expected.push((derived(&wallet, KeychainKind::Internal, index), true));
        }
        let listed: Vec<(String, bool)> = scripts
            .iter()
            .map(|script| (script.script.clone(), script.lookahead))
            .collect();
        assert_eq!(listed, expected);
    }

    /// The same for a watched address, whose state each sync replaces
    /// whole: one seen for the first time already in a block is new,
    /// not "confirmed" as well.
    #[test]
    fn a_watched_address_tells_an_arrival_from_a_confirmation() {
        let tx = |txid: &str, height: Option<u32>| AddressTx {
            txid: txid.to_owned(),
            net_sats: 1_000,
            fee_sats: None,
            height,
            timestamp: None,
            vsize: 100,
            inputs: vec![],
            outputs: vec![],
            extras: None,
        };
        let line = |txid: &str, confirmed: bool| NewTx {
            txid: txid.to_owned(),
            net_sats: 1_000,
            confirmed,
        };
        let first = AddressWatchState {
            txs: vec![tx("pending", None), tx("old", Some(100))],
            ..Default::default()
        };
        assert_eq!(
            address_moves(None, &first).lines(),
            (vec![line("pending", false), line("old", true)], vec![])
        );
        let second = AddressWatchState {
            txs: vec![
                tx("fresh", Some(201)),
                tx("pending", Some(200)),
                tx("old", Some(100)),
            ],
            ..Default::default()
        };
        assert_eq!(
            address_moves(Some(&first), &second).lines(),
            (vec![line("fresh", true)], vec![line("pending", true)])
        );
        assert!(address_moves(Some(&first), &second).gone.is_empty());
        assert_eq!(
            address_moves(Some(&second), &second).lines(),
            (vec![], vec![])
        );
        // A pending one the next state does not hold is gone.
        let third = AddressWatchState {
            txs: vec![tx("old", Some(100))],
            ..Default::default()
        };
        let moves = address_moves(Some(&first), &third);
        assert_eq!(moves.gone.len(), 1);
        assert_eq!(moves.gone[0].txid, "pending");

        // Proven at last, one a year deep did not confirm just now; one
        // in the block before the last tip did.
        let held = AddressWatchState {
            txs: vec![tx("late", None), tx("unproven", None)],
            tip_height: 60_000,
            ..Default::default()
        };
        let proven = AddressWatchState {
            txs: vec![tx("late", Some(59_999)), tx("unproven", Some(100))],
            tip_height: 60_001,
            ..Default::default()
        };
        assert_eq!(
            address_moves(Some(&held), &proven).lines(),
            (vec![], vec![line("late", true)])
        );
    }

    fn summary(txid: &str, status: TxStatus) -> TxSummary {
        TxSummary {
            txid: txid.to_owned(),
            net_sats: 0,
            fee_sats: None,
            confirmations: 0,
            status,
        }
    }

    #[test]
    fn pending_sorts_before_confirmed_newest_first() {
        let mut txs = vec![
            summary(
                "aa",
                TxStatus::Confirmed {
                    height: 100,
                    timestamp: None,
                },
            ),
            summary(
                "bb",
                TxStatus::Confirmed {
                    height: 200,
                    timestamp: None,
                },
            ),
            summary("cc", TxStatus::Pending),
        ];
        sort_summaries(&mut txs);
        let order: Vec<&str> = txs.iter().map(|t| t.txid.as_str()).collect();
        assert_eq!(order, vec!["cc", "bb", "aa"]);
    }

    #[test]
    fn confirmation_math() {
        assert_eq!(confirmations(100, 100), 1);
        assert_eq!(confirmations(90, 100), 11);
        assert_eq!(confirmations(101, 100), 1, "tip behind anchor saturates");
    }

    #[test]
    fn an_address_coin_counts_its_depth_from_the_tip() {
        let coin = |txid: &str, value_sats: u64, height: Option<u32>| crate::wallet::AddressUtxo {
            txid: txid.into(),
            vout: 0,
            value_sats,
            height,
            timestamp: None,
        };
        let state = AddressWatchState {
            utxos: vec![
                coin("tip", 1000, Some(100)),
                coin("deep", 4000, Some(95)),
                coin("waiting", 3000, None),
                // A block the tip of this sync has not reached yet.
                coin("ahead", 2000, Some(101)),
            ],
            tip_height: 100,
            ..Default::default()
        };
        let depths: Vec<(String, u32)> = address_utxos(&state, "an address")
            .into_iter()
            .map(|utxo| (utxo.txid, utxo.confirmations))
            .collect();
        // Largest first, as before: the depth changes nothing to the order.
        assert_eq!(
            depths,
            vec![
                ("deep".to_owned(), 6),
                ("waiting".to_owned(), 0),
                ("ahead".to_owned(), 1),
                ("tip".to_owned(), 1)
            ]
        );
    }

    #[test]
    fn a_wallet_coin_counts_its_depth_from_the_tip() {
        use bdk_wallet::bitcoin::BlockHash;
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};

        let mut engine = bdk_wallet::Wallet::create(EXTERNAL, INTERNAL)
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        let ours = engine
            .reveal_next_address(KeychainKind::External)
            .script_pubkey();
        let pay = |from: u8, sats: u64| {
            crate::testkit::transaction(
                &[crate::testkit::nowhere(from, 0)],
                &[(ours.to_hex_string().as_str(), sats)],
            )
        };
        let mined = pay(1, 50_000);
        let waiting = pay(2, 80_000);
        let block = |height: u32| BlockId {
            height,
            hash: BlockHash::from_byte_array([height as u8; 32]),
        };
        let mut update = bdk_wallet::Update {
            chain: Some(engine.latest_checkpoint().push(block(10)).unwrap()),
            ..Default::default()
        };
        update.tx_update.anchors.insert((
            ConfirmationBlockTime {
                block_id: block(10),
                confirmation_time: 1_700_000_000,
            },
            mined.compute_txid(),
        ));
        update.tx_update.txs.push(std::sync::Arc::new(mined));
        engine.apply_update(update).unwrap();
        engine.apply_unconfirmed_txs([(waiting, 1_700_000_100)]);
        let depths = |engine: &bdk_wallet::Wallet| -> Vec<(u64, u32)> {
            utxos(engine, Network::Signet)
                .into_iter()
                .map(|utxo| (utxo.value_sats, utxo.confirmations))
                .collect()
        };
        // In the tip block it counts one, and the one that waits none;
        // the larger one still comes first, mined or not.
        assert_eq!(depths(&engine), vec![(80_000, 0), (50_000, 1)]);

        // Two blocks on top: three deep.
        let mut tip = engine.latest_checkpoint();
        for height in [11, 12] {
            tip = tip.push(block(height)).unwrap();
        }
        engine
            .apply_update(bdk_wallet::Update {
                chain: Some(tip),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(depths(&engine), vec![(80_000, 0), (50_000, 3)]);
    }

    /// The reward of a block, paid to a descriptor wallet, is counted
    /// apart until its hundredth confirmation, then as any coin.
    #[test]
    fn a_young_coinbase_coin_of_a_wallet_is_immature() {
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::{BlockHash, OutPoint};
        use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};

        let mut engine = new_wallet();
        let ours = engine
            .reveal_next_address(KeychainKind::External)
            .script_pubkey()
            .to_hex_string();
        let block = |height: u32| BlockId {
            height,
            hash: BlockHash::from_byte_array([height as u8; 32]),
        };
        let reward = crate::testkit::transaction(&[OutPoint::null()], &[(&ours, 50_000)]);
        let mut update = bdk_wallet::Update {
            chain: Some(engine.latest_checkpoint().push(block(10)).unwrap()),
            ..Default::default()
        };
        let anchor = ConfirmationBlockTime {
            block_id: block(10),
            confirmation_time: 1_700_000_000,
        };
        update
            .tx_update
            .anchors
            .insert((anchor, reward.compute_txid()));
        update.tx_update.txs.push(std::sync::Arc::new(reward));
        engine.apply_update(update).unwrap();

        let mut at = |tip: u32| {
            let chain = engine.latest_checkpoint().push(block(tip)).unwrap();
            engine
                .apply_update(bdk_wallet::Update {
                    chain: Some(chain),
                    ..Default::default()
                })
                .unwrap();
            let read = balance(&engine);
            (read.immature, read.confirmed, read.total)
        };
        // 99 confirmations, one block short, then 100.
        assert_eq!(at(108), (50_000, 0, 50_000));
        assert_eq!(at(109), (0, 50_000, 50_000));
    }

    #[test]
    fn address_balance_splits_confirmed_and_pending() {
        let state = AddressWatchState {
            utxos: vec![
                crate::wallet::AddressUtxo {
                    txid: "aa".into(),
                    vout: 0,
                    value_sats: 1000,
                    height: Some(10),
                    timestamp: None,
                },
                crate::wallet::AddressUtxo {
                    txid: "bb".into(),
                    vout: 1,
                    value_sats: 500,
                    height: None,
                    timestamp: None,
                },
            ],
            ..Default::default()
        };
        let balance = address_balance(&state);
        assert_eq!(balance.confirmed, 1000);
        assert_eq!(balance.untrusted_pending, 500);
        assert_eq!(balance.total, 1500);
        assert_eq!(balance.pending_net_sats, None, "no transaction listed");
    }

    /// A coin a block's reward pays to the address cannot be spent
    /// before its hundredth confirmation, as consensus has it: until
    /// then it is maturing, the way the engine counts one for a
    /// descriptor, and never confirmed. A coin of a transaction the
    /// sync does not hold, or holds without its facts, stays where it
    /// was.
    #[test]
    fn a_young_coinbase_coin_of_an_address_is_immature() {
        let coin = |txid: &str, value_sats: u64, height: Option<u32>| crate::wallet::AddressUtxo {
            txid: txid.into(),
            vout: 0,
            value_sats,
            height,
            timestamp: None,
        };
        let reward = |txid: &str, height: u32| AddressTx {
            extras: Some(tx_extras::TxExtras {
                is_coinbase: true,
                ..Default::default()
            }),
            ..address_tx(txid, 0, Some(height))
        };
        let state = AddressWatchState {
            utxos: vec![
                // 99 confirmations at a tip of 1000: one block short.
                coin("young", 5_000, Some(902)),
                // 100 confirmations: spendable.
                coin("ripe", 7_000, Some(901)),
                coin("plain", 1_000, Some(1000)),
                coin("unknown", 300, Some(1000)),
                coin("waiting", 20, None),
            ],
            txs: vec![
                reward("young", 902),
                reward("ripe", 901),
                address_tx("plain", 1_000, Some(1000)),
            ],
            tip_height: 1000,
            ..Default::default()
        };
        let balance = address_balance(&state);
        assert_eq!(balance.immature, 5_000);
        assert_eq!(balance.confirmed, 7_000 + 1_000 + 300);
        assert_eq!(balance.untrusted_pending, 20);
        assert_eq!(balance.total, 5_000 + 7_000 + 1_000 + 300 + 20);
    }

    /// Coins no one can hold, as a hostile server may list them, stop
    /// at the largest balance there is instead of panicking or wrapping
    /// around to a small one.
    #[test]
    fn address_balance_never_overflows() {
        let coin = |txid: &str, height: Option<u32>| crate::wallet::AddressUtxo {
            txid: txid.into(),
            vout: 0,
            value_sats: u64::MAX,
            height,
            timestamp: None,
        };
        let state = AddressWatchState {
            utxos: vec![coin("aa", Some(1)), coin("bb", Some(2)), coin("cc", None)],
            txs: vec![
                address_tx("dd", i64::MAX, None),
                address_tx("ee", i64::MAX, None),
            ],
            ..Default::default()
        };
        let balance = address_balance(&state);
        assert_eq!(balance.confirmed, u64::MAX);
        assert_eq!(balance.total, u64::MAX);
        assert_eq!(balance.pending_net_sats, Some(i64::MAX));
    }

    fn address_tx(txid: &str, net_sats: i64, height: Option<u32>) -> AddressTx {
        AddressTx {
            txid: txid.into(),
            net_sats,
            fee_sats: None,
            height,
            timestamp: None,
            vsize: 0,
            inputs: Vec::new(),
            outputs: Vec::new(),
            extras: None,
        }
    }

    /// A payment pushed off a full page of unconfirmed transactions,
    /// by dust anyone can send, is not said gone: only one missing from
    /// a page with room left is.
    #[test]
    fn a_full_page_of_pending_transactions_says_nothing_gone() {
        let first = AddressWatchState {
            txs: vec![address_tx("paid", 50_000, None)],
            ..Default::default()
        };
        let dust = |count: usize| AddressWatchState {
            txs: (0..count)
                .map(|n| address_tx(&format!("dust{n}"), 546, None))
                .collect(),
            ..Default::default()
        };
        let full = crate::chain::electrum::address::MEMPOOL_PER_ROUND;
        assert!(address_moves(Some(&first), &dust(full)).gone.is_empty());
        let room = address_moves(Some(&first), &dust(full - 1));
        assert_eq!(room.gone.len(), 1);
        assert_eq!(room.gone[0].txid, "paid");
    }

    /// The pending line under a balance reads the transactions, not the
    /// pending buckets: a spend that returns no change leaves both
    /// buckets at zero while the total has already dropped, and the
    /// buckets can only ever say "plus".
    #[test]
    fn address_balance_nets_what_is_still_out_of_a_block() {
        let settled = AddressWatchState {
            txs: vec![address_tx("aa", 100_000, Some(10))],
            ..Default::default()
        };
        assert_eq!(address_balance(&settled).pending_net_sats, None);

        let arriving = AddressWatchState {
            txs: vec![
                address_tx("bb", 50_000, None),
                address_tx("aa", 100_000, Some(10)),
            ],
            ..Default::default()
        };
        assert_eq!(address_balance(&arriving).pending_net_sats, Some(50_000));

        // A sweep leaves nothing behind: no change, no pending bucket.
        let leaving = AddressWatchState {
            txs: vec![
                address_tx("cc", -100_000, None),
                address_tx("aa", 100_000, Some(10)),
            ],
            ..Default::default()
        };
        let balance = address_balance(&leaving);
        assert_eq!(balance.untrusted_pending, 0);
        assert_eq!(balance.pending_net_sats, Some(-100_000));

        // Both at once: one figure, the net of the two.
        let both = AddressWatchState {
            txs: vec![
                address_tx("bb", 50_000, None),
                address_tx("cc", -31_000, None),
                address_tx("aa", 100_000, Some(10)),
            ],
            ..Default::default()
        };
        assert_eq!(address_balance(&both).pending_net_sats, Some(19_000));
    }

    #[test]
    fn a_pending_spend_that_nets_to_nothing_is_still_pending() {
        assert_eq!(pending_net(std::iter::empty()), None);
        assert_eq!(pending_net([0].into_iter()), Some(0));
        assert_eq!(pending_net([700, -700].into_iter()), Some(0));
    }

    /// Vaults written before the field existed still open: the cached
    /// balance of every wallet is stored in them.
    #[test]
    fn a_balance_saved_without_the_pending_net_still_loads() {
        let old = r#"{"confirmed":1500,"trusted_pending":0,"untrusted_pending":0,"immature":0,"total":1500}"#;
        let balance: BalanceSnapshot = serde_json::from_str(old).expect("old balance");
        assert_eq!(balance.pending_net_sats, None);
        assert_eq!(balance.total, 1500);
    }

    /// A payment confirmed, then taken out of the chain by a
    /// reorganisation that mines a conflicting spend in its place. Once a
    /// sync has seen it gone from the server, the wallet engine no longer
    /// shows it, and the syncs and the watch stop expecting it there;
    /// listed again, it is shown and expected again.
    #[test]
    fn a_payment_a_reorganisation_took_is_not_expected_of_a_server() {
        use bdk_wallet::bitcoin::BlockHash;
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};

        const EXTERNAL: &str = "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/0/*)";
        let mut engine = bdk_wallet::Wallet::create_single(EXTERNAL)
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        let ours = engine
            .reveal_next_address(KeychainKind::External)
            .script_pubkey();
        let payment = crate::testkit::transaction(
            &[crate::testkit::nowhere(1, 0)],
            &[(ours.to_hex_string().as_str(), 50_000)],
        );
        let txid = payment.compute_txid();
        let listed = payment.clone();
        let genesis = engine.latest_checkpoint();
        let block = |byte: u8| BlockId {
            height: 10,
            hash: BlockHash::from_byte_array([byte; 32]),
        };
        let mut update = bdk_wallet::Update {
            chain: Some(genesis.clone().push(block(1)).unwrap()),
            ..Default::default()
        };
        update.tx_update.txs.push(std::sync::Arc::new(payment));
        update.tx_update.anchors.insert((
            ConfirmationBlockTime {
                block_id: block(1),
                confirmation_time: 1_700_000_000,
            },
            txid,
        ));
        engine.apply_update(update).unwrap();
        let facts = script_facts(&engine, std::slice::from_ref(&ours));
        assert_eq!(facts[0].confirmed.len(), 1);

        // Another block at that height, without it, and a sync that no
        // longer finds it on its script.
        engine
            .apply_update(bdk_wallet::Update {
                chain: Some(genesis.push(block(2)).unwrap()),
                ..Default::default()
            })
            .unwrap();
        engine.apply_evicted_txs([(txid, 1_800_000_000)]);
        // The engine shows it no more, and nothing expects it of a
        // server.
        assert_eq!(engine.transactions().count(), 0);
        let facts = script_facts(&engine, std::slice::from_ref(&ours));
        assert!(facts[0].expected.is_empty());
        assert_eq!(facts[0].counts, crate::chain::esplora::Counts::default());
        assert!(!has_pending(&engine));
        assert!(pending_scripts(&engine).is_empty());
        assert_eq!(
            electrum_histories(&engine, std::slice::from_ref(&ours), &HistoryOrders::new()),
            vec![Vec::new()]
        );

        // Listed by a server again, it is expected again.
        engine.apply_unconfirmed_txs([(listed, 1_800_000_100)]);
        let shown: Vec<_> = engine.transactions().collect();
        assert_eq!(shown.len(), 1);
        assert!(!shown[0].chain_position.is_confirmed());
        let facts = script_facts(&engine, std::slice::from_ref(&ours));
        assert!(facts[0].expected.contains(&txid));
        assert!(has_pending(&engine));
    }
}
