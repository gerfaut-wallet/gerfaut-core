//! What a sync found worth announcing, kept in the vault until a caller
//! claims it.
//!
//! A sync compares a wallet before and after: what it sees for the
//! first time, and what it sees confirm, is news. The news is written
//! to the vault in the same save as the sync itself, whoever ran the
//! sync, and it is not handed to that caller. A caller takes it with a
//! claim, and the first to claim takes it all: whoever claims
//! announces. So a sync whose caller announces nothing, or a caller
//! that arrives while another sync of the wallet runs and gets that
//! sync's result with nothing listed as new, never swallows a
//! transaction. It waits in the vault for the next claim.
//!
//! News is kept by wallet, and so is the record of what was announced:
//! a payment from one watched wallet to another is said for each, going
//! out of the first and coming into the second, once per wallet and
//! stage. Everything below is read wallet by wallet.
//!
//! # Replacements
//!
//! A sender who bumps the fee of a payment replaces it with another
//! transaction spending the same coins. Announced as it arrives, each
//! replacement would be one more identical notification. So a new
//! unconfirmed transaction that spends an output a pending transaction
//! of the wallet spent, one already announced at the mempool stage,
//! and that moves the wallet the same way (in, or out) and by nearly as
//! much, is recorded as announced and not said. As much is measured from
//! the amount announced, not from the bump before, so small cuts in a
//! row do not add up unsaid. Whichever of them
//! confirms is said once, as confirmed, and names in `replaces` the
//! txid the payment was first announced under, however many bumps lie
//! between, so the app can put the confirmation in place of the pending
//! notice. A bumped payment that vanishes is said dropped under that
//! same first txid. A replacement that moves the
//! wallet by much less, or sends much more out, is no fee bump: it is
//! said as a transaction of its own.
//!
//! One transaction may replace several payments. It stands for as many
//! of them as its amount holds together, the largest first, and each
//! of the others is said dropped. The record keeps the payments a
//! transaction stands for ([`Announced::payments`]): if it goes in its
//! turn, each of them is said dropped.
//!
//! An incoming payment announced at the mempool stage that leaves the
//! wallet with nothing paying it nearly as much in its place, replaced
//! by one that pays elsewhere, one that pays the wallet a few sats, or
//! evicted, is news of its own: [`TxStage::Dropped`], said once.
//!
//! A payment seen replaced by one that pays the wallet a few sats is
//! said dropped at once: the server has that replacement in its place.
//! One that only stopped being listed may be missing from one server
//! and not the others, a server that lags or one of a rotation that
//! never heard of it: it is kept aside ([`Vanishing`]), and said dropped
//! only once a later sync, [`DROPPED_AFTER`] or more after the first,
//! has read its scripts again and not seen it either ([`settle`]). A
//! sync that did not read them says nothing of it, one that sees it
//! again forgets it, and one that sees a fee bump of it takes the bump
//! for it, as when both are seen at once.
//!
//! Every function here works on the payload, under the lock of the
//! caller, and does no I/O.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use crate::live::{ANNOUNCED_MAX, LiveTx};
use crate::store::{Announced, AnnouncedPayment, TxStage, Unclaimed, Vanishing, VaultPayload};
use crate::wallet::snapshot::NewTx;

/// A transaction as a sync saw it: enough to tell a replacement from a
/// new payment, and a payment that vanished from one replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Seen {
    pub txid: String,
    /// Net effect on the wallet, in satoshis.
    pub net_sats: i64,
    pub confirmed: bool,
    /// The outputs it spends, txid and index.
    pub spends: Vec<(String, u32)>,
}

impl Seen {
    fn line(&self) -> NewTx {
        NewTx {
            txid: self.txid.clone(),
            net_sats: self.net_sats,
            confirmed: self.confirmed,
        }
    }

    /// Whether this transaction moves the wallet the same way as what it
    /// replaces, `replaced_sats` in all, and by nearly as much: a fee
    /// bump. A sender who pays the fee out of the amount takes a little
    /// from it with each bump, a tenth at most and never more than
    /// [`BUMP_ALLOWANCE_SATS`]. One who cuts a payment down to a few
    /// sats, so that something still pays the wallet, has not bumped a
    /// fee, and neither has a replacement that sends much more out.
    fn makes_up_for(&self, replaced_sats: i128) -> bool {
        let net_sats = i128::from(self.net_sats);
        let allowance = (replaced_sats.abs() / 10).min(BUMP_ALLOWANCE_SATS);
        net_sats.signum() == replaced_sats.signum() && net_sats >= replaced_sats - allowance
    }

    /// Those of `payments`, all replaced by this transaction, it stands
    /// for: as many as its amount holds together, the largest first. A
    /// spend stands for one: what two of them sent out together is no
    /// measure of what this one may send.
    fn stands_for(&self, mut payments: Vec<AnnouncedPayment>) -> Vec<AnnouncedPayment> {
        payments.sort_by(|a, b| {
            let key = |payment: &AnnouncedPayment| Reverse(payment.net_sats);
            key(a).cmp(&key(b)).then_with(|| a.txid.cmp(&b.txid))
        });
        let mut held: Vec<AnnouncedPayment> = Vec::new();
        let mut held_sats = 0;
        for payment in payments {
            let same_way = payment.net_sats.signum() == self.net_sats.signum();
            let with_it = held_sats + i128::from(payment.net_sats);
            let room = held.is_empty() || self.net_sats > 0;
            if same_way && room && self.makes_up_for(with_it) {
                held_sats = with_it;
                held.push(payment);
            }
        }
        held
    }
}

/// The most a fee bump may take from what a transaction moves, in
/// satoshis: well past the fee of a replacement, and far short of what
/// is worth stealing.
const BUMP_ALLOWANCE_SATS: i128 = 10_000;

/// What one sync of a wallet moved.
#[derive(Debug, Clone, Default)]
pub(crate) struct Moves {
    /// Transactions seen for the first time.
    pub new: Vec<Seen>,
    /// Transactions pending before the sync and in a block now.
    pub confirmed: Vec<Seen>,
    /// Transactions pending before the sync, as they were then.
    pub pending_before: Vec<Seen>,
    /// Of those, the ones the wallet no longer holds: replaced by a
    /// conflicting transaction, or evicted from the mempool.
    pub gone: Vec<Seen>,
}

impl Moves {
    /// The two lists of a sync report: the transactions seen for the
    /// first time, and those seen confirm.
    pub(crate) fn lines(&self) -> (Vec<NewTx>, Vec<NewTx>) {
        (
            self.new.iter().map(Seen::line).collect(),
            self.confirmed.iter().map(Seen::line).collect(),
        )
    }
}

/// The transactions of `txs` by each output they spend: who conflicts
/// with whom, read in one pass however many inputs a server lists.
fn by_spent(txs: &[Seen]) -> HashMap<(&str, u32), Vec<&Seen>> {
    let mut spenders: HashMap<(&str, u32), Vec<&Seen>> = HashMap::new();
    for tx in txs {
        for (txid, vout) in &tx.spends {
            spenders.entry((txid.as_str(), *vout)).or_default().push(tx);
        }
    }
    spenders
}

/// The transactions of `spenders` that spend an output `tx` spends:
/// the ones it replaces, or that replace it. No more than one of them
/// can ever be in a block.
fn conflicting<'a>(
    spenders: &'a HashMap<(&str, u32), Vec<&'a Seen>>,
    tx: &'a Seen,
) -> impl Iterator<Item = &'a Seen> + 'a {
    tx.spends
        .iter()
        .filter_map(|(txid, vout)| spenders.get(&(txid.as_str(), *vout)))
        .flatten()
        .copied()
        .filter(move |other| other.txid != tx.txid)
}

/// Unclaimed news kept, at most. Past this the oldest goes: it is news
/// no caller took for hundreds of transactions.
pub(crate) const UNCLAIMED_MAX: usize = 500;
/// How long after a sync first missed a payment a sync that misses it
/// again says it dropped, in seconds: see the module documentation.
pub(crate) const DROPPED_AFTER: u64 = 10 * 60;
/// How long a payment that vanished waits for that sync, in seconds.
/// The daily sync that reads every script comes well before; past this
/// the app was not opened for days, and it is not news any more.
const VANISHING_FOR: u64 = 3 * 24 * 3600;
/// How long news waits for a claim, in seconds. Longer and it is not
/// news any more: whoever syncs with alerts off and claims nothing
/// would have it all said the day the alerts are turned on.
pub(crate) const UNCLAIMED_FOR: u64 = 12 * 3600;

/// Whether this transaction was announced for this wallet at exactly
/// this stage.
fn announced_as(payload: &VaultPayload, wallet_id: &str, txid: &str, stage: TxStage) -> bool {
    payload
        .announced
        .iter()
        .any(|entry| entry.covers(wallet_id) && entry.txid == txid && entry.stage == stage)
}

/// The txid the app was told of this transaction's payment under, for
/// this wallet: its own, or the first one of the payment it is a fee
/// bump of. `None` when it was never announced.
fn announced_under(payload: &VaultPayload, wallet_id: &str, txid: &str) -> Option<String> {
    record_of(&payload.announced, wallet_id, txid).map(first_txid)
}

/// The last record of this transaction announced for this wallet, as
/// pending or confirmed.
fn record_of<'a>(announced: &'a [Announced], wallet_id: &str, txid: &str) -> Option<&'a Announced> {
    announced.iter().rev().find(|entry| {
        entry.covers(wallet_id)
            && entry.txid == txid
            && matches!(entry.stage, TxStage::Mempool | TxStage::Confirmed)
    })
}

/// The txid announced first for the payment of this record.
fn first_txid(entry: &Announced) -> String {
    entry.replaces.as_ref().unwrap_or(&entry.txid).clone()
}

/// The payments announced for this wallet that this transaction stands
/// for. A record from before amounts were kept stands for one, of the
/// amount the wallet last held it at, `net_sats`. None when it was never
/// announced.
fn payments_of(
    announced: &[Announced],
    wallet_id: &str,
    txid: &str,
    net_sats: i64,
) -> Vec<AnnouncedPayment> {
    match record_of(announced, wallet_id, txid) {
        None => Vec::new(),
        Some(entry) if entry.payments.is_empty() => vec![AnnouncedPayment {
            txid: first_txid(entry),
            net_sats,
        }],
        Some(entry) => entry.payments.clone(),
    }
}

/// The payments a transaction kept aside takes with it.
fn payments_lost(announced: &[Announced], entry: &Vanishing) -> Vec<AnnouncedPayment> {
    let mut lost = payments_of(announced, &entry.wallet_id, &entry.txid, entry.net_sats);
    if lost.is_empty() {
        lost.push(AnnouncedPayment {
            txid: entry.told_as.clone(),
            net_sats: entry.net_sats,
        });
    }
    lost
}

/// Says each of these payments dropped, under the txid it was announced
/// under and for the amount announced.
fn push_dropped(
    payload: &mut VaultPayload,
    wallet_id: &str,
    lost: Vec<AnnouncedPayment>,
    now: u64,
) {
    for payment in lost {
        push(
            payload,
            wallet_id,
            &payment.txid,
            payment.net_sats,
            TxStage::Dropped,
            None,
            now,
        );
    }
}

/// The first txid of the payment `txid` is a fee bump of, when it is
/// one the core recognised and that payment was announced: what
/// [`LiveTx::replaces`] carries.
fn first_of(payload: &VaultPayload, wallet_id: &str, txid: &str) -> Option<String> {
    announced_under(payload, wallet_id, txid).filter(|first| first != txid)
}

/// Takes the arrival of a transaction out of the news still waiting.
/// True when there was one.
fn unsay_arrival(payload: &mut VaultPayload, wallet_id: &str, txid: &str) -> bool {
    let before = payload.unclaimed.len();
    payload.unclaimed.retain(|entry| {
        !(entry.wallet_id == wallet_id && entry.txid == txid && entry.stage == TxStage::Mempool)
    });
    payload.unclaimed.len() < before
}

/// Puts `by` in the place of the arrival of a transaction it bumps, in
/// the news still waiting, so the notification names the transaction
/// that is there. True when there was one.
fn rename_arrival(
    payload: &mut VaultPayload,
    wallet_id: &str,
    replaced: &[&Seen],
    by: &Seen,
) -> bool {
    let waiting = replaced
        .iter()
        .filter(|old| by.makes_up_for(old.net_sats.into()))
        .find_map(|old| {
            payload.unclaimed.iter().position(|entry| {
                entry.wallet_id == wallet_id
                    && entry.txid == old.txid
                    && entry.stage == TxStage::Mempool
            })
        });
    let Some(at) = waiting else {
        return false;
    };
    let entry = &mut payload.unclaimed[at];
    entry.txid = by.txid.clone();
    entry.net_sats = by.net_sats;
    true
}

/// Whether this transaction was announced for this wallet at this stage
/// already. A confirmation announced covers its arrival too: nobody is
/// told a transaction is pending after being told it confirmed.
pub(crate) fn told(payload: &VaultPayload, wallet_id: &str, txid: &str, stage: TxStage) -> bool {
    payload.announced.iter().any(|entry| {
        entry.covers(wallet_id)
            && entry.txid == txid
            && (entry.stage == stage
                || (stage == TxStage::Mempool && entry.stage == TxStage::Confirmed))
    })
}

/// Forgets news older than [`UNCLAIMED_FOR`]. A clock set back leaves
/// it be.
fn expire(payload: &mut VaultPayload, now: u64) {
    payload
        .unclaimed
        .retain(|entry| entry.found_at.saturating_add(UNCLAIMED_FOR) >= now);
}

/// Records one piece of news for a wallet, unless it was announced or
/// is waiting already. A confirmation replaces the arrival of the same
/// transaction still waiting: it is said once, as confirmed. `replaces`
/// is the first txid of the payment, when this one is a fee bump of it.
pub(crate) fn push(
    payload: &mut VaultPayload,
    wallet_id: &str,
    txid: &str,
    net_sats: i64,
    stage: TxStage,
    replaces: Option<String>,
    now: u64,
) {
    if told(payload, wallet_id, txid, stage) {
        return;
    }
    let waiting = payload.unclaimed.iter().any(|entry| {
        entry.wallet_id == wallet_id
            && entry.txid == txid
            && (entry.stage == stage
                || (stage == TxStage::Mempool && entry.stage == TxStage::Confirmed))
    });
    if waiting {
        return;
    }
    let mut replaces = replaces;
    if stage == TxStage::Confirmed {
        payload.unclaimed.retain(|entry| {
            let arrival = entry.wallet_id == wallet_id
                && entry.txid == txid
                && entry.stage == TxStage::Mempool;
            if arrival && replaces.is_none() {
                replaces.clone_from(&entry.replaces);
            }
            !arrival
        });
    }
    payload.unclaimed.push(Unclaimed {
        wallet_id: wallet_id.to_owned(),
        txid: txid.to_owned(),
        net_sats,
        stage,
        found_at: now,
        replaces,
    });
    let excess = payload.unclaimed.len().saturating_sub(UNCLAIMED_MAX);
    payload.unclaimed.drain(..excess);
}

/// Records what one sync of a wallet found: what it saw for the first
/// time, what it saw confirm, and the payments it saw vanish, kept aside
/// for [`settle`] unless a transaction seen now replaces them. A
/// wallet's first sync records nothing: its whole history is "new",
/// and that is an import, not news.
pub(crate) fn record(
    payload: &mut VaultPayload,
    wallet_id: &str,
    first_sync: bool,
    moves: &Moves,
    now: u64,
) {
    expire(payload, now);
    if first_sync {
        return;
    }
    for tx in &moves.confirmed {
        let first = first_of(payload, wallet_id, &tx.txid);
        push(
            payload,
            wallet_id,
            &tx.txid,
            tx.net_sats,
            TxStage::Confirmed,
            first,
            now,
        );
    }
    // What was pending before the sync, and the payments earlier syncs
    // saw vanish: what a transaction seen now may replace.
    let vanished: Vec<Seen> = payload
        .vanishing
        .iter()
        .filter(|entry| entry.wallet_id == wallet_id)
        .map(seen_of)
        .collect();
    let pending: Vec<Seen> = moves
        .pending_before
        .iter()
        .chain(&vanished)
        .cloned()
        .collect();
    let before = by_spent(&pending);
    // The payments each of them stands for, read once however many
    // transactions conflict with it, and whether it was announced as
    // pending.
    let mut promised: HashMap<&str, (Vec<AnnouncedPayment>, bool)> = HashMap::new();
    if !moves.new.is_empty() {
        for old in &pending {
            promised.entry(&old.txid).or_insert_with(|| {
                (
                    payments_of(&payload.announced, wallet_id, &old.txid, old.net_sats),
                    announced_as(payload, wallet_id, &old.txid, TxStage::Mempool),
                )
            });
        }
    }
    // The payments announced that a transaction seen now stands for, by
    // txid, and which one does: a payment has one transaction to stand
    // for it.
    let mut stood_for: HashMap<String, &str> = HashMap::new();
    for tx in &moves.new {
        // Two that conflict may share several inputs.
        let mut met = HashSet::new();
        let replaced: Vec<&Seen> = conflicting(&before, tx)
            .filter(|old| met.insert(old.txid.as_str()))
            .collect();
        let mut listed = HashSet::new();
        let payments: Vec<AnnouncedPayment> = replaced
            .iter()
            .filter_map(|old| promised.get(old.txid.as_str()))
            // One seen for the first time in a block takes the place of
            // whatever notice there is, a confirmation's included.
            .filter(|(_, as_pending)| tx.confirmed || *as_pending)
            .flat_map(|(payments, _)| payments)
            .filter(|payment| !stood_for.contains_key(&payment.txid))
            .filter(|payment| listed.insert(payment.txid.as_str()))
            .cloned()
            .collect();
        let payments = tx.stands_for(payments);
        let first = payments.first().map(|payment| payment.txid.clone());
        for payment in &payments {
            stood_for.insert(payment.txid.clone(), &tx.txid);
        }
        if tx.confirmed {
            // A fee bump seen for the first time in a block: its
            // confirmation takes the place of the pending notice.
            push(
                payload,
                wallet_id,
                &tx.txid,
                tx.net_sats,
                TxStage::Confirmed,
                first,
                now,
            );
        } else if first.is_some() {
            // A fee bump of what was announced: said.
            remember(
                payload,
                [Announced {
                    wallet_id: wallet_id.to_owned(),
                    txid: tx.txid.clone(),
                    stage: TxStage::Mempool,
                    replaces: first,
                    payments,
                }],
            );
        } else if !rename_arrival(payload, wallet_id, &replaced, tx) {
            push(
                payload,
                wallet_id,
                &tx.txid,
                tx.net_sats,
                TxStage::Mempool,
                None,
                now,
            );
        }
    }
    for old in &moves.gone {
        // Never said: nothing to take back.
        if unsay_arrival(payload, wallet_id, &old.txid) {
            continue;
        }
        let said_pending = announced_as(payload, wallet_id, &old.txid, TxStage::Mempool)
            && !announced_as(payload, wallet_id, &old.txid, TxStage::Confirmed);
        if !said_pending || old.net_sats <= 0 {
            continue;
        }
        // Under the txid the app was told of, a fee bump the app never
        // saw its own id for included.
        let told_as =
            announced_under(payload, wallet_id, &old.txid).unwrap_or_else(|| old.txid.clone());
        vanish(payload, wallet_id, old, told_as, now);
    }
    // A payment gone, at this sync or an earlier one, that a transaction
    // seen now replaces: paid instead by one that stands for it, there is
    // nothing to say; otherwise it is said dropped at once.
    let arrived = by_spent(&moves.new);
    let announced = &payload.announced;
    let mut cut = Vec::new();
    payload.vanishing.retain(|entry| {
        if entry.wallet_id != wallet_id {
            return true;
        }
        let mut lost = payments_lost(announced, entry);
        let all = lost.len();
        lost.retain(|payment| !stood_for.contains_key(&payment.txid));
        let old = seen_of(entry);
        if lost.len() == all && conflicting(&arrived, &old).next().is_none() {
            return true;
        }
        cut.extend(lost);
        false
    });
    push_dropped(payload, wallet_id, cut, now);
    // The others a transaction stood for go to the record of the one that
    // stands for them now, so a long list is not kept once for each bump.
    // The first stays: it is the payment it was announced for.
    if !stood_for.is_empty() {
        for entry in &mut payload.announced {
            if entry.wallet_id != wallet_id || entry.payments.len() < 2 {
                continue;
            }
            let first = entry.payments[0].txid.clone();
            entry.payments.retain(|payment| {
                payment.txid == first
                    || stood_for
                        .get(&payment.txid)
                        .is_none_or(|by| *by == entry.txid)
            });
        }
    }
}

/// Outputs of a payment that vanished kept to recognise a replacement,
/// at most: a replacement spends one of them, mostly the first, and a
/// sender's transaction of thousands of inputs would otherwise be kept
/// whole in the vault for days.
const SPENDS_KEPT: usize = 100;

/// A payment that vanished, as a sync sees a transaction.
fn seen_of(entry: &Vanishing) -> Seen {
    Seen {
        txid: entry.txid.clone(),
        net_sats: entry.net_sats,
        confirmed: false,
        spends: entry.spends.clone(),
    }
}

/// Keeps aside a payment a sync no longer saw, unless it is already.
fn vanish(payload: &mut VaultPayload, wallet_id: &str, old: &Seen, told_as: String, now: u64) {
    if payload
        .vanishing
        .iter()
        .any(|entry| entry.wallet_id == wallet_id && entry.txid == old.txid)
    {
        return;
    }
    payload.vanishing.push(Vanishing {
        wallet_id: wallet_id.to_owned(),
        txid: old.txid.clone(),
        told_as,
        net_sats: old.net_sats,
        spends: old.spends.iter().take(SPENDS_KEPT).cloned().collect(),
        missed_at: now,
    });
    let excess = payload.vanishing.len().saturating_sub(UNCLAIMED_MAX);
    payload.vanishing.drain(..excess);
}

/// The payments of a wallet earlier syncs saw vanish, by txid: what a
/// sync of the wallet looks for, for [`settle`].
pub(crate) fn vanishing(payload: &VaultPayload, wallet_id: &str) -> Vec<String> {
    payload
        .vanishing
        .iter()
        .filter(|entry| entry.wallet_id == wallet_id)
        .map(|entry| entry.txid.clone())
        .collect()
}

/// Those whose second look is due at `now`: [`DROPPED_AFTER`] or more
/// since a sync first missed them.
pub(crate) fn vanishing_due(payload: &VaultPayload, wallet_id: &str, now: u64) -> Vec<String> {
    payload
        .vanishing
        .iter()
        .filter(|entry| entry.wallet_id == wallet_id)
        .filter(|entry| now >= entry.missed_at.saturating_add(DROPPED_AFTER))
        .map(|entry| entry.txid.clone())
        .collect()
}

/// What a sync of a wallet found of the payments earlier syncs saw
/// vanish, by txid: the ones the wallet holds again, and the ones whose
/// scripts it read again without seeing them.
#[derive(Debug, Default)]
pub(crate) struct Recheck {
    pub held: HashSet<String>,
    pub reread: HashSet<String>,
}

/// Settles, after a sync of a wallet, the payments earlier syncs saw
/// vanish: one the wallet holds again came back, and is forgotten; one
/// the sync read the scripts of again, [`DROPPED_AFTER`] or more after
/// the first missed it, and did not see either, is said dropped. One a
/// sync did not read again waits, [`VANISHING_FOR`] at most.
pub(crate) fn settle(payload: &mut VaultPayload, wallet_id: &str, recheck: &Recheck, now: u64) {
    let announced = &payload.announced;
    let mut dropped = Vec::new();
    payload.vanishing.retain(|entry| {
        if entry.missed_at.saturating_add(VANISHING_FOR) < now {
            return false;
        }
        if entry.wallet_id != wallet_id {
            return true;
        }
        if recheck.held.contains(&entry.txid) {
            return false;
        }
        let due = now >= entry.missed_at.saturating_add(DROPPED_AFTER);
        if due && recheck.reread.contains(&entry.txid) {
            dropped.extend(payments_lost(announced, entry));
            return false;
        }
        true
    });
    push_dropped(payload, wallet_id, dropped, now);
}

/// How much news waits for a wallet.
pub(crate) fn waiting(payload: &VaultPayload, wallet_id: &str, now: u64) -> usize {
    payload
        .unclaimed
        .iter()
        .filter(|entry| entry.wallet_id == wallet_id)
        .filter(|entry| entry.found_at.saturating_add(UNCLAIMED_FOR) >= now)
        .count()
}

/// Takes up to `max` pieces of news waiting for a wallet, oldest first,
/// and records them as announced.
pub(crate) fn claim(
    payload: &mut VaultPayload,
    wallet_id: &str,
    max: usize,
    now: u64,
) -> Vec<LiveTx> {
    expire(payload, now);
    let mut claimed: Vec<LiveTx> = Vec::new();
    let announced = &payload.announced;
    payload.unclaimed.retain(|entry| {
        if entry.wallet_id != wallet_id || claimed.len() >= max {
            return true;
        }
        let already = announced.iter().any(|told| {
            told.covers(wallet_id)
                && told.txid == entry.txid
                && (told.stage == entry.stage
                    || (entry.stage == TxStage::Mempool && told.stage == TxStage::Confirmed))
        });
        if !already {
            claimed.push(LiveTx {
                wallet_id: entry.wallet_id.clone(),
                txid: entry.txid.clone(),
                net_sats: entry.net_sats,
                stage: entry.stage,
                replaces: entry.replaces.clone(),
            });
        }
        false
    });
    remember(
        payload,
        claimed.iter().map(|tx| Announced {
            wallet_id: tx.wallet_id.clone(),
            txid: tx.txid.clone(),
            stage: tx.stage,
            replaces: tx.replaces.clone(),
            payments: match tx.stage {
                TxStage::Mempool => vec![AnnouncedPayment {
                    txid: tx.txid.clone(),
                    net_sats: tx.net_sats,
                }],
                TxStage::Confirmed | TxStage::Dropped => Vec::new(),
            },
        }),
    );
    claimed
}

/// Adds to the record of what was announced, the oldest forgotten past
/// [`ANNOUNCED_MAX`].
pub(crate) fn remember(payload: &mut VaultPayload, told: impl IntoIterator<Item = Announced>) {
    payload.announced.extend(told);
    let excess = payload.announced.len().saturating_sub(ANNOUNCED_MAX);
    payload.announced.drain(..excess);
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn seen(txid: &str, net_sats: i64, confirmed: bool) -> Seen {
        Seen {
            txid: txid.to_owned(),
            net_sats,
            confirmed,
            spends: vec![(format!("parent-of-{txid}"), 0)],
        }
    }

    /// Spending the same output as `other`.
    fn replacing(other: &Seen, txid: &str, net_sats: i64, confirmed: bool) -> Seen {
        Seen {
            txid: txid.to_owned(),
            net_sats,
            confirmed,
            spends: other.spends.clone(),
        }
    }

    fn arrived(new: &[Seen]) -> Moves {
        Moves {
            new: new.to_vec(),
            ..Moves::default()
        }
    }

    fn confirmed(txs: &[Seen]) -> Moves {
        Moves {
            confirmed: txs.to_vec(),
            ..Moves::default()
        }
    }

    fn stages(claimed: &[LiveTx]) -> Vec<(&str, TxStage)> {
        claimed
            .iter()
            .map(|tx| (tx.txid.as_str(), tx.stage))
            .collect()
    }

    /// The arrival of `tx` in the wallet `w`, recorded and announced.
    fn announced(payload: &mut VaultPayload, tx: &Seen) {
        record(payload, "w", false, &arrived(std::slice::from_ref(tx)), NOW);
        claim(payload, "w", 10, NOW);
    }

    /// A later sync, `after` seconds past [`NOW`], that read the scripts
    /// of every payment of the wallet that vanished and saw none of them.
    fn reread(payload: &mut VaultPayload, wallet_id: &str, after: u64) {
        let recheck = Recheck {
            held: HashSet::new(),
            reread: vanishing(payload, wallet_id).into_iter().collect(),
        };
        settle(payload, wallet_id, &recheck, NOW + after);
    }

    #[test]
    fn news_is_claimed_once_by_whoever_asks_first() {
        let mut payload = VaultPayload::default();
        record(
            &mut payload,
            "w",
            false,
            &arrived(&[seen("a", 5, false)]),
            NOW,
        );
        assert_eq!(waiting(&payload, "w", NOW), 1);
        assert!(claim(&mut payload, "other", 10, NOW).is_empty());
        let claimed = claim(&mut payload, "w", 10, NOW);
        assert_eq!(stages(&claimed), [("a", TxStage::Mempool)]);
        assert_eq!(claimed[0].net_sats, 5);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
        // Seen again, by another sync: said already.
        record(
            &mut payload,
            "w",
            false,
            &arrived(&[seen("a", 5, false)]),
            NOW,
        );
        assert_eq!(waiting(&payload, "w", NOW), 0);
        // Its confirmation is news of its own, once.
        record(
            &mut payload,
            "w",
            false,
            &confirmed(&[seen("a", 5, true)]),
            NOW,
        );
        record(
            &mut payload,
            "w",
            false,
            &confirmed(&[seen("a", 5, true)]),
            NOW,
        );
        assert_eq!(
            stages(&claim(&mut payload, "w", 10, NOW)),
            [("a", TxStage::Confirmed)]
        );
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
    }

    #[test]
    fn a_first_sync_is_an_import_and_records_nothing() {
        let mut payload = VaultPayload::default();
        record(
            &mut payload,
            "w",
            true,
            &arrived(&[seen("old", 1, true), seen("pending", 2, false)]),
            NOW,
        );
        assert_eq!(waiting(&payload, "w", NOW), 0);
        // What was pending then is news when it confirms.
        record(
            &mut payload,
            "w",
            false,
            &confirmed(&[seen("pending", 2, true)]),
            NOW,
        );
        assert_eq!(
            stages(&claim(&mut payload, "w", 10, NOW)),
            [("pending", TxStage::Confirmed)]
        );
    }

    /// One watched wallet pays another: the transaction is news for
    /// each, going out of one and coming into the other, at each stage,
    /// once per wallet, whichever claims first. If it vanishes, the
    /// wallet it was paying is told, and only that one.
    #[test]
    fn a_transfer_between_two_wallets_is_said_for_each() {
        let mut payload = VaultPayload::default();
        let out = seen("t", -40_500, false);
        let into = seen("t", 40_000, false);
        record(
            &mut payload,
            "a",
            false,
            &arrived(std::slice::from_ref(&out)),
            NOW,
        );
        record(
            &mut payload,
            "b",
            false,
            &arrived(std::slice::from_ref(&into)),
            NOW,
        );
        let said_b = claim(&mut payload, "b", 10, NOW);
        let said_a = claim(&mut payload, "a", 10, NOW);
        assert_eq!(stages(&said_a), [("t", TxStage::Mempool)]);
        assert_eq!(stages(&said_b), [("t", TxStage::Mempool)]);
        assert_eq!((said_a[0].net_sats, said_b[0].net_sats), (-40_500, 40_000));
        // Seen again by either: said already, for each.
        record(
            &mut payload,
            "a",
            false,
            &arrived(std::slice::from_ref(&out)),
            NOW,
        );
        record(
            &mut payload,
            "b",
            false,
            &arrived(std::slice::from_ref(&into)),
            NOW,
        );
        assert!(claim(&mut payload, "a", 10, NOW).is_empty());
        assert!(claim(&mut payload, "b", 10, NOW).is_empty());

        let confirm = |tx: &Seen| Seen {
            confirmed: true,
            ..tx.clone()
        };
        record(&mut payload, "a", false, &confirmed(&[confirm(&out)]), NOW);
        assert_eq!(
            stages(&claim(&mut payload, "a", 10, NOW)),
            [("t", TxStage::Confirmed)]
        );
        record(&mut payload, "b", false, &confirmed(&[confirm(&into)]), NOW);
        assert_eq!(
            stages(&claim(&mut payload, "b", 10, NOW)),
            [("t", TxStage::Confirmed)]
        );
        for wallet in ["a", "b"] {
            record(
                &mut payload,
                wallet,
                false,
                &confirmed(&[confirm(&out)]),
                NOW,
            );
            assert!(claim(&mut payload, wallet, 10, NOW).is_empty(), "{wallet}");
        }

        // Another transfer, evicted before it confirms.
        let mut payload = VaultPayload::default();
        let out = seen("u", -10_500, false);
        let into = seen("u", 10_000, false);
        record(
            &mut payload,
            "a",
            false,
            &arrived(std::slice::from_ref(&out)),
            NOW,
        );
        record(
            &mut payload,
            "b",
            false,
            &arrived(std::slice::from_ref(&into)),
            NOW,
        );
        claim(&mut payload, "a", 10, NOW);
        claim(&mut payload, "b", 10, NOW);
        let gone = |tx: &Seen| Moves {
            pending_before: vec![tx.clone()],
            gone: vec![tx.clone()],
            ..Moves::default()
        };
        record(&mut payload, "a", false, &gone(&out), NOW);
        record(&mut payload, "b", false, &gone(&into), NOW);
        assert!(claim(&mut payload, "b", 10, NOW).is_empty());
        reread(&mut payload, "a", DROPPED_AFTER);
        reread(&mut payload, "b", DROPPED_AFTER);
        assert!(claim(&mut payload, "a", 10, NOW).is_empty());
        assert_eq!(
            stages(&claim(&mut payload, "b", 10, NOW)),
            [("u", TxStage::Dropped)]
        );
    }

    /// A record written before announcements were kept by wallet names
    /// none: it covers every wallet, and nothing it covered is said
    /// again.
    #[test]
    fn a_record_from_before_wallets_covers_every_wallet() {
        let mut stored = serde_json::to_value(VaultPayload::default()).unwrap();
        stored["announced"] = serde_json::json!([{ "txid": "old", "stage": "mempool" }]);
        let mut payload: VaultPayload = serde_json::from_value(stored).unwrap();
        assert_eq!(payload.announced[0].wallet_id, "");
        for wallet in ["a", "b"] {
            record(
                &mut payload,
                wallet,
                false,
                &arrived(&[seen("old", 1, false)]),
                NOW,
            );
            assert!(claim(&mut payload, wallet, 10, NOW).is_empty(), "{wallet}");
        }
    }

    /// Arrived and confirmed before anyone claimed: said once, as
    /// confirmed. And a claim takes no more than it is allowed.
    #[test]
    fn a_confirmation_replaces_an_arrival_nobody_claimed() {
        let mut payload = VaultPayload::default();
        record(
            &mut payload,
            "w",
            false,
            &arrived(&[seen("a", 1, false), seen("b", 2, false)]),
            NOW,
        );
        record(
            &mut payload,
            "w",
            false,
            &confirmed(&[seen("a", 1, true)]),
            NOW,
        );
        let first = claim(&mut payload, "w", 1, NOW);
        assert_eq!(stages(&first), [("b", TxStage::Mempool)]);
        let rest = claim(&mut payload, "w", 10, NOW);
        assert_eq!(stages(&rest), [("a", TxStage::Confirmed)]);
    }

    /// A sender bumps the fee again and again: every replacement pays
    /// the wallet as the first did, none is said again, and the one
    /// that confirms is said once.
    #[test]
    fn a_fee_bump_is_not_said_again() {
        let mut payload = VaultPayload::default();
        let a = seen("a", 50_000, false);
        record(
            &mut payload,
            "w",
            false,
            &arrived(std::slice::from_ref(&a)),
            NOW,
        );
        assert_eq!(
            stages(&claim(&mut payload, "w", 10, NOW)),
            [("a", TxStage::Mempool)]
        );
        let mut current = a;
        for (txid, sats) in [("b", 49_800), ("c", 49_600), ("d", 49_400)] {
            let bump = replacing(&current, txid, sats, false);
            let moves = Moves {
                new: vec![bump.clone()],
                pending_before: vec![current.clone()],
                gone: vec![current.clone()],
                ..Moves::default()
            };
            record(&mut payload, "w", false, &moves, NOW);
            assert!(claim(&mut payload, "w", 10, NOW).is_empty(), "{txid}");
            current = bump;
        }
        let mined = Seen {
            confirmed: true,
            ..current.clone()
        };
        record(&mut payload, "w", false, &confirmed(&[mined]), NOW);
        assert_eq!(
            stages(&claim(&mut payload, "w", 10, NOW)),
            [("d", TxStage::Confirmed)]
        );
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
    }

    /// What each claim hands out, with the txid it replaces.
    fn replacing_of(claimed: &[LiveTx]) -> Vec<(&str, TxStage, Option<&str>)> {
        claimed
            .iter()
            .map(|tx| (tx.txid.as_str(), tx.stage, tx.replaces.as_deref()))
            .collect()
    }

    /// A payment announced, then bumped once or twice, confirms under
    /// the last txid: the confirmation names the first one announced,
    /// never one between. A payment that was not bumped names none.
    #[test]
    fn a_bumped_payment_confirms_naming_the_first_txid() {
        for bumps in [0usize, 1, 2] {
            let mut payload = VaultPayload::default();
            let a = seen("a", 50_000, false);
            record(
                &mut payload,
                "w",
                false,
                &arrived(std::slice::from_ref(&a)),
                NOW,
            );
            assert_eq!(
                replacing_of(&claim(&mut payload, "w", 10, NOW)),
                [("a", TxStage::Mempool, None)]
            );
            let mut current = a;
            for (txid, sats) in [("b", 49_800), ("c", 49_600)].into_iter().take(bumps) {
                let bump = replacing(&current, txid, sats, false);
                let moves = Moves {
                    new: vec![bump.clone()],
                    pending_before: vec![current.clone()],
                    gone: vec![current.clone()],
                    ..Moves::default()
                };
                record(&mut payload, "w", false, &moves, NOW);
                assert!(claim(&mut payload, "w", 10, NOW).is_empty());
                current = bump;
            }
            let mined = Seen {
                confirmed: true,
                ..current.clone()
            };
            record(&mut payload, "w", false, &confirmed(&[mined]), NOW);
            let first = (bumps > 0).then_some("a");
            assert_eq!(
                replacing_of(&claim(&mut payload, "w", 10, NOW)),
                [(current.txid.as_str(), TxStage::Confirmed, first)],
                "{bumps} bumps"
            );
        }
    }

    /// Bumped straight into a block: the confirmation names the txid
    /// announced as pending.
    #[test]
    fn a_bump_first_seen_in_a_block_names_the_first_txid() {
        let mut payload = VaultPayload::default();
        let a = seen("a", 50_000, false);
        announced(&mut payload, &a);
        let moves = Moves {
            new: vec![replacing(&a, "b", 49_800, true)],
            pending_before: vec![a.clone()],
            gone: vec![a],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &moves, NOW);
        assert_eq!(
            replacing_of(&claim(&mut payload, "w", 10, NOW)),
            [("b", TxStage::Confirmed, Some("a"))]
        );
    }

    /// Bumped, then evicted: the payment is said dropped under the txid
    /// the app was told of, the first one, not the bump's.
    #[test]
    fn a_bumped_payment_that_vanishes_is_dropped_under_the_first_txid() {
        let mut payload = VaultPayload::default();
        let a = seen("a", 50_000, false);
        announced(&mut payload, &a);
        let b = replacing(&a, "b", 49_800, false);
        let moves = Moves {
            new: vec![b.clone()],
            pending_before: vec![a.clone()],
            gone: vec![a],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &moves, NOW);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
        let vanished = Moves {
            pending_before: vec![b.clone()],
            gone: vec![b],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &vanished, NOW);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
        reread(&mut payload, "w", DROPPED_AFTER);
        let claimed = claim(&mut payload, "w", 10, NOW);
        assert_eq!(replacing_of(&claimed), [("a", TxStage::Dropped, None)]);
        assert_eq!(claimed[0].net_sats, 50_000, "the amount announced");
        record(&mut payload, "w", false, &vanished, NOW);
        reread(&mut payload, "w", 2 * DROPPED_AFTER);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
    }

    /// A vault from before `replaces` was kept reads as naming none.
    #[test]
    fn records_from_before_replaces_read_as_none() {
        let mut stored = serde_json::to_value(VaultPayload::default()).unwrap();
        stored["announced"] = serde_json::json!([
            { "wallet_id": "w", "txid": "a", "stage": "mempool" }
        ]);
        stored["unclaimed"] = serde_json::json!([
            { "wallet_id": "w", "txid": "b", "net_sats": 1, "stage": "mempool", "found_at": NOW }
        ]);
        let payload: VaultPayload = serde_json::from_value(stored).unwrap();
        assert_eq!(payload.announced[0].replaces, None);
        assert_eq!(payload.unclaimed[0].replaces, None);
        let tx: LiveTx = serde_json::from_value(serde_json::json!({
            "wallet_id": "w", "txid": "a", "net_sats": 1, "stage": "confirmed"
        }))
        .unwrap();
        assert_eq!(tx.replaces, None);
    }

    /// Replaced before anyone claimed the first: one notice, naming the
    /// transaction that is there.
    #[test]
    fn a_replacement_takes_the_place_of_an_arrival_nobody_claimed() {
        let mut payload = VaultPayload::default();
        let a = seen("a", 50_000, false);
        record(
            &mut payload,
            "w",
            false,
            &arrived(std::slice::from_ref(&a)),
            NOW,
        );
        let b = replacing(&a, "b", 49_800, false);
        let moves = Moves {
            new: vec![b],
            pending_before: vec![a.clone()],
            gone: vec![a],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &moves, NOW);
        let claimed = claim(&mut payload, "w", 10, NOW);
        assert_eq!(stages(&claimed), [("b", TxStage::Mempool)]);
        assert_eq!(claimed[0].net_sats, 49_800);
    }

    /// The sender replaces the payment with one that pays elsewhere, or
    /// it is evicted: the wallet holds nothing that pays it instead.
    /// Said once, as dropped. Nothing is taken back that was never said,
    /// and a spend that vanishes is no loss to warn about.
    #[test]
    fn a_payment_that_vanishes_is_said_once() {
        let mut payload = VaultPayload::default();
        let a = seen("a", 50_000, false);
        let out = seen("out", -10_000, false);
        record(
            &mut payload,
            "w",
            false,
            &arrived(&[a.clone(), out.clone()]),
            NOW,
        );
        assert_eq!(claim(&mut payload, "w", 10, NOW).len(), 2);
        let vanished = Moves {
            pending_before: vec![a.clone(), out.clone()],
            gone: vec![a.clone(), out],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &vanished, NOW);
        reread(&mut payload, "w", DROPPED_AFTER);
        let claimed = claim(&mut payload, "w", 10, NOW);
        assert_eq!(stages(&claimed), [("a", TxStage::Dropped)]);
        assert_eq!(claimed[0].net_sats, 50_000);
        record(&mut payload, "w", false, &vanished, NOW);
        reread(&mut payload, "w", 2 * DROPPED_AFTER);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());

        let x = seen("x", 1_000, false);
        record(
            &mut payload,
            "w",
            false,
            &arrived(std::slice::from_ref(&x)),
            NOW,
        );
        let unsaid = Moves {
            pending_before: vec![x.clone()],
            gone: vec![x],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &unsaid, NOW);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
    }

    /// A payment one sync no longer sees is said dropped only once a
    /// later sync, ten minutes or more after it, has read its scripts
    /// again and not seen it either: not sooner, not on a sync that did
    /// not read them, and once.
    #[test]
    fn a_payment_is_said_dropped_by_a_second_sync_ten_minutes_on() {
        let mut payload = VaultPayload::default();
        let a = seen("a", 50_000, false);
        announced(&mut payload, &a);
        let vanished = Moves {
            pending_before: vec![a.clone()],
            gone: vec![a],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &vanished, NOW);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
        reread(&mut payload, "w", DROPPED_AFTER - 1);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty(), "too soon");
        settle(&mut payload, "w", &Recheck::default(), NOW + DROPPED_AFTER);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty(), "not read");
        reread(&mut payload, "w", DROPPED_AFTER);
        assert_eq!(
            stages(&claim(&mut payload, "w", 10, NOW)),
            [("a", TxStage::Dropped)]
        );
        assert!(payload.vanishing.is_empty());
        reread(&mut payload, "w", 2 * DROPPED_AFTER);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
    }

    /// A payment one sync no longer saw comes back, as it was or bumped,
    /// at a later sync: nothing is said, and the bump confirms under the
    /// txid announced first. One cut down at a later sync is said dropped
    /// at once, the replacement said for what it pays.
    #[test]
    fn a_payment_that_comes_back_is_not_said_dropped() {
        let vanished = |payload: &mut VaultPayload, a: &Seen| {
            record(payload, "w", false, &arrived(std::slice::from_ref(a)), NOW);
            claim(payload, "w", 10, NOW);
            let moves = Moves {
                pending_before: vec![a.clone()],
                gone: vec![a.clone()],
                ..Moves::default()
            };
            record(payload, "w", false, &moves, NOW);
        };
        let a = seen("a", 50_000, false);

        let mut payload = VaultPayload::default();
        vanished(&mut payload, &a);
        let back = Recheck {
            held: HashSet::from(["a".to_owned()]),
            reread: HashSet::new(),
        };
        settle(&mut payload, "w", &back, NOW + DROPPED_AFTER);
        reread(&mut payload, "w", 2 * DROPPED_AFTER);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());

        let mut payload = VaultPayload::default();
        vanished(&mut payload, &a);
        let bump = replacing(&a, "b", 49_800, false);
        record(
            &mut payload,
            "w",
            false,
            &arrived(std::slice::from_ref(&bump)),
            NOW,
        );
        reread(&mut payload, "w", DROPPED_AFTER);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
        let mined = Seen {
            confirmed: true,
            ..bump.clone()
        };
        record(&mut payload, "w", false, &confirmed(&[mined]), NOW);
        assert_eq!(
            replacing_of(&claim(&mut payload, "w", 10, NOW)),
            [("b", TxStage::Confirmed, Some("a"))]
        );

        let mut payload = VaultPayload::default();
        vanished(&mut payload, &a);
        let cut = replacing(&a, "c", 1, false);
        record(
            &mut payload,
            "w",
            false,
            &arrived(std::slice::from_ref(&cut)),
            NOW,
        );
        assert_eq!(
            stages(&claim(&mut payload, "w", 10, NOW)),
            [("c", TxStage::Mempool), ("a", TxStage::Dropped)]
        );
        assert!(payload.vanishing.is_empty());
    }

    /// A payment kept aside that no sync reads again for days is
    /// forgotten, said by none.
    #[test]
    fn a_payment_kept_aside_for_days_is_forgotten() {
        let mut payload = VaultPayload::default();
        let a = seen("a", 50_000, false);
        announced(&mut payload, &a);
        let moves = Moves {
            pending_before: vec![a.clone()],
            gone: vec![a],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &moves, NOW);
        // Another wallet's sync forgets it too.
        settle(
            &mut payload,
            "other",
            &Recheck::default(),
            NOW + VANISHING_FOR + 1,
        );
        assert!(payload.vanishing.is_empty());
        reread(&mut payload, "w", VANISHING_FOR + 2);
        assert!(claim(&mut payload, "w", 10, NOW + VANISHING_FOR).is_empty());
    }

    /// A vault from before payments were kept aside reads with none, and
    /// one with none is written as it was before.
    #[test]
    fn a_vault_with_no_payment_kept_aside_reads_and_writes_as_before() {
        let stored = serde_json::to_value(VaultPayload::default()).unwrap();
        assert!(stored.get("vanishing").is_none());
        let payload: VaultPayload = serde_json::from_value(stored).unwrap();
        assert!(payload.vanishing.is_empty());
    }

    /// The sender replaces a payment with one that still pays the
    /// wallet, but a few sats: that is no fee bump. The replacement is
    /// said for what it pays, and the payment announced is said to be
    /// dropped. So is a cut past what a fee bump takes, even when most
    /// of the payment is left.
    #[test]
    fn a_replacement_that_cuts_a_payment_is_said() {
        for (kept, cut_to) in [(1_000_000, 1), (1_000_000, 985_000), (50_000, 44_000)] {
            let mut payload = VaultPayload::default();
            let a = seen("a", kept, false);
            record(
                &mut payload,
                "w",
                false,
                &arrived(std::slice::from_ref(&a)),
                NOW,
            );
            assert_eq!(
                stages(&claim(&mut payload, "w", 10, NOW)),
                [("a", TxStage::Mempool)]
            );
            let cut = replacing(&a, "b", cut_to, false);
            let moves = Moves {
                new: vec![cut],
                pending_before: vec![a.clone()],
                gone: vec![a],
                ..Moves::default()
            };
            record(&mut payload, "w", false, &moves, NOW);
            let claimed = claim(&mut payload, "w", 10, NOW);
            assert_eq!(
                stages(&claimed),
                [("b", TxStage::Mempool), ("a", TxStage::Dropped)],
                "{kept} cut to {cut_to}"
            );
            assert_eq!(claimed[0].net_sats, cut_to);
            assert_eq!(claimed[1].net_sats, kept);
        }
    }

    /// Cut before anyone claimed the payment: one notice, for what the
    /// replacement pays, and nothing to take back.
    #[test]
    fn a_cut_before_the_payment_was_said_is_said_once() {
        let mut payload = VaultPayload::default();
        let a = seen("a", 1_000_000, false);
        record(
            &mut payload,
            "w",
            false,
            &arrived(std::slice::from_ref(&a)),
            NOW,
        );
        let moves = Moves {
            new: vec![replacing(&a, "b", 1, false)],
            pending_before: vec![a.clone()],
            gone: vec![a],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &moves, NOW);
        let claimed = claim(&mut payload, "w", 10, NOW);
        assert_eq!(stages(&claimed), [("b", TxStage::Mempool)]);
        assert_eq!(claimed[0].net_sats, 1);
    }

    /// A spend bumped from the change is not said again. One replaced
    /// by a transaction that sends far more out is said: whoever holds
    /// the keys redirected it.
    #[test]
    fn a_spend_replaced_by_a_larger_one_is_said() {
        let mut payload = VaultPayload::default();
        let out = seen("out", -20_000, false);
        record(
            &mut payload,
            "w",
            false,
            &arrived(std::slice::from_ref(&out)),
            NOW,
        );
        assert_eq!(claim(&mut payload, "w", 10, NOW).len(), 1);
        let bumped = replacing(&out, "bumped", -21_000, false);
        let moves = Moves {
            new: vec![bumped.clone()],
            pending_before: vec![out.clone()],
            gone: vec![out],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &moves, NOW);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
        let drained = replacing(&bumped, "drained", -900_000, false);
        let moves = Moves {
            new: vec![drained.clone()],
            pending_before: vec![bumped.clone()],
            gone: vec![bumped],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &moves, NOW);
        let claimed = claim(&mut payload, "w", 10, NOW);
        assert_eq!(stages(&claimed), [("drained", TxStage::Mempool)]);
        assert_eq!(claimed[0].net_sats, -900_000);
    }

    /// `txs` arrived in the wallet `w` and were announced as pending.
    fn all_announced(payload: &mut VaultPayload, txs: &[Seen]) {
        record(payload, "w", false, &arrived(txs), NOW);
        assert_eq!(claim(payload, "w", 10, NOW).len(), txs.len());
    }

    /// One transaction spending what each of `others` spends.
    fn merging(others: &[&Seen], txid: &str, net_sats: i64, confirmed: bool) -> Seen {
        Seen {
            txid: txid.to_owned(),
            net_sats,
            confirmed,
            spends: others.iter().flat_map(|tx| tx.spends.clone()).collect(),
        }
    }

    /// A sync that sees `by` in the place of `gone`.
    fn replaced(payload: &mut VaultPayload, gone: &[&Seen], by: &Seen) -> Vec<LiveTx> {
        let gone: Vec<Seen> = gone.iter().map(|tx| (*tx).clone()).collect();
        let moves = Moves {
            new: vec![by.clone()],
            pending_before: gone.clone(),
            gone,
            ..Moves::default()
        };
        record(payload, "w", false, &moves, NOW);
        claim(payload, "w", 10, NOW)
    }

    /// A sync that no longer sees `tx`, then the one that settles it.
    fn evicted(payload: &mut VaultPayload, tx: &Seen) -> Vec<LiveTx> {
        let moves = Moves {
            pending_before: vec![tx.clone()],
            gone: vec![tx.clone()],
            ..Moves::default()
        };
        record(payload, "w", false, &moves, NOW);
        reread(payload, "w", DROPPED_AFTER);
        claim(payload, "w", 10, NOW)
    }

    fn amounts(claimed: &[LiveTx]) -> Vec<(&str, TxStage, i64)> {
        claimed
            .iter()
            .map(|tx| (tx.txid.as_str(), tx.stage, tx.net_sats))
            .collect()
    }

    /// Two payments announced, replaced by one transaction that pays for
    /// one of them only: it stands for that one, and the other is said
    /// to be dropped, whether the replacement is pending or in a block.
    #[test]
    fn a_replacement_that_pays_for_one_of_two_payments_drops_the_other() {
        let a = seen("a", 50_000, false);
        let b = seen("b", 50_000, false);
        let mut payload = VaultPayload::default();
        all_announced(&mut payload, &[a.clone(), b.clone()]);
        let c = merging(&[&a, &b], "c", 49_800, false);
        assert_eq!(
            amounts(&replaced(&mut payload, &[&a, &b], &c)),
            [("b", TxStage::Dropped, 50_000)]
        );
        reread(&mut payload, "w", DROPPED_AFTER);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
        let mined = Seen {
            confirmed: true,
            ..c
        };
        record(&mut payload, "w", false, &confirmed(&[mined]), NOW);
        assert_eq!(
            replacing_of(&claim(&mut payload, "w", 10, NOW)),
            [("c", TxStage::Confirmed, Some("a"))]
        );

        let mut payload = VaultPayload::default();
        all_announced(&mut payload, &[a.clone(), b.clone()]);
        let c = merging(&[&a, &b], "c", 49_800, true);
        assert_eq!(
            replacing_of(&replaced(&mut payload, &[&a, &b], &c)),
            [
                ("c", TxStage::Confirmed, Some("a")),
                ("b", TxStage::Dropped, None)
            ]
        );
    }

    /// The payment a replacement stands for is the one it can pay: the
    /// largest that holds in its amount, whatever the order they came
    /// in, and every other one is said dropped.
    #[test]
    fn a_replacement_stands_for_the_payments_its_amount_holds() {
        let a = seen("a", 100_000, false);
        let b = seen("b", 20_000, false);
        let c = seen("c", 50_000, false);
        let mut payload = VaultPayload::default();
        all_announced(&mut payload, &[a.clone(), b.clone(), c.clone()]);
        let d = merging(&[&a, &b, &c], "d", 70_000, false);
        assert_eq!(
            amounts(&replaced(&mut payload, &[&a, &b, &c], &d)),
            [("a", TxStage::Dropped, 100_000)]
        );
    }

    /// Two payments announced, replaced by one transaction that pays for
    /// both: nothing to say. If it vanishes, or is cut down, each of the
    /// payments it stood for is said dropped.
    #[test]
    fn a_replacement_that_pays_for_two_payments_stands_for_both() {
        let a = seen("a", 50_000, false);
        let b = seen("b", 30_000, false);
        let c = merging(&[&a, &b], "c", 79_500, false);
        let mut payload = VaultPayload::default();
        all_announced(&mut payload, &[a.clone(), b.clone()]);
        assert!(replaced(&mut payload, &[&a, &b], &c).is_empty());
        assert_eq!(
            amounts(&evicted(&mut payload, &c)),
            [
                ("a", TxStage::Dropped, 50_000),
                ("b", TxStage::Dropped, 30_000)
            ]
        );

        let mut payload = VaultPayload::default();
        all_announced(&mut payload, &[a.clone(), b.clone()]);
        assert!(replaced(&mut payload, &[&a, &b], &c).is_empty());
        // The vault closes and opens in between.
        let stored = serde_json::to_value(&payload).unwrap();
        let mut payload: VaultPayload = serde_json::from_value(stored).unwrap();
        let d = replacing(&c, "d", 30_000, false);
        assert_eq!(
            amounts(&replaced(&mut payload, &[&c], &d)),
            [("a", TxStage::Dropped, 50_000)]
        );
        assert_eq!(
            amounts(&evicted(&mut payload, &d)),
            [("b", TxStage::Dropped, 30_000)]
        );
    }

    /// Two payments a sync no longer saw, then one transaction in their
    /// place that pays for one of them.
    #[test]
    fn a_late_replacement_of_two_payments_drops_the_one_it_does_not_pay() {
        let a = seen("a", 50_000, false);
        let b = seen("b", 50_000, false);
        let mut payload = VaultPayload::default();
        all_announced(&mut payload, &[a.clone(), b.clone()]);
        let moves = Moves {
            pending_before: vec![a.clone(), b.clone()],
            gone: vec![a.clone(), b.clone()],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &moves, NOW);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
        let c = merging(&[&a, &b], "c", 50_000, false);
        assert_eq!(
            amounts(&replaced(&mut payload, &[], &c)),
            [("b", TxStage::Dropped, 50_000)]
        );
        assert!(payload.vanishing.is_empty());
    }

    /// What fee bumps may take is measured from the amount announced,
    /// however many there are: a payment brought down little by little
    /// is said once it is past that, and so is a spend that grows.
    #[test]
    fn small_cuts_in_a_row_are_measured_from_the_amount_announced() {
        let mut payload = VaultPayload::default();
        let a = seen("a", 100_000, false);
        announced(&mut payload, &a);
        let b = replacing(&a, "b", 90_000, false);
        assert!(replaced(&mut payload, &[&a], &b).is_empty());
        let c = replacing(&a, "c", 81_000, false);
        assert_eq!(
            amounts(&replaced(&mut payload, &[&b], &c)),
            [
                ("c", TxStage::Mempool, 81_000),
                ("a", TxStage::Dropped, 100_000)
            ]
        );

        let mut payload = VaultPayload::default();
        let out = seen("out", -100_000, false);
        announced(&mut payload, &out);
        let more = replacing(&out, "more", -110_000, false);
        assert!(replaced(&mut payload, &[&out], &more).is_empty());
        let most = replacing(&out, "most", -120_000, false);
        assert_eq!(
            amounts(&replaced(&mut payload, &[&more], &most)),
            [("most", TxStage::Mempool, -120_000)]
        );
    }

    /// One payment replaced by two transactions that each pay as much:
    /// one stands for it, the other is a payment nobody was told of.
    #[test]
    fn a_payment_is_stood_for_by_one_transaction() {
        let mut payload = VaultPayload::default();
        let mut a = seen("a", 50_000, false);
        a.spends.push(("second-parent-of-a".to_owned(), 0));
        announced(&mut payload, &a);
        let half = |txid: &str, input: usize| Seen {
            spends: vec![a.spends[input].clone()],
            ..seen(txid, 50_000, false)
        };
        let moves = Moves {
            new: vec![half("b", 0), half("c", 1)],
            pending_before: vec![a.clone()],
            gone: vec![a.clone()],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &moves, NOW);
        assert_eq!(
            amounts(&claim(&mut payload, "w", 10, NOW)),
            [("c", TxStage::Mempool, 50_000)]
        );
    }

    /// A server lists two transactions that spend the same coin, both in
    /// the place of a payment announced. What replaces them in turn is
    /// still measured from the amount announced.
    #[test]
    fn a_payment_replaced_twice_over_keeps_the_amount_announced() {
        let mut payload = VaultPayload::default();
        let a = seen("a", 100_000, false);
        announced(&mut payload, &a);
        let b = replacing(&a, "b", 90_000, false);
        assert!(replaced(&mut payload, &[&a], &b).is_empty());
        let c = replacing(&a, "c", 90_000, false);
        let both = Moves {
            new: vec![c.clone()],
            pending_before: vec![b.clone()],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &both, NOW);
        assert!(claim(&mut payload, "w", 10, NOW).is_empty());
        let d = replacing(&a, "d", 81_000, false);
        assert_eq!(
            amounts(&replaced(&mut payload, &[&b, &c], &d)),
            [
                ("d", TxStage::Mempool, 81_000),
                ("a", TxStage::Dropped, 100_000)
            ]
        );
    }

    /// Announced by a build that kept no amount: a fee bump is measured
    /// from the payment as the wallet last held it, and two payments
    /// replaced by one that pays for one of them are told apart.
    #[test]
    fn payments_announced_without_an_amount_are_replaced_as_before() {
        let from_before = |txids: &[&str]| {
            let mut stored = serde_json::to_value(VaultPayload::default()).unwrap();
            stored["announced"] = txids
                .iter()
                .map(|txid| {
                    serde_json::json!({ "wallet_id": "w", "txid": txid, "stage": "mempool" })
                })
                .collect();
            serde_json::from_value::<VaultPayload>(stored).unwrap()
        };
        let a = seen("a", 50_000, false);
        let b = seen("b", 50_000, false);

        let mut payload = from_before(&["a"]);
        let bump = replacing(&a, "bump", 49_800, false);
        assert!(replaced(&mut payload, &[&a], &bump).is_empty());
        assert_eq!(
            amounts(&evicted(&mut payload, &bump)),
            [("a", TxStage::Dropped, 50_000)]
        );

        let mut payload = from_before(&["a", "b"]);
        let c = merging(&[&a, &b], "c", 50_000, false);
        assert_eq!(
            amounts(&replaced(&mut payload, &[&a, &b], &c)),
            [("b", TxStage::Dropped, 50_000)]
        );
    }

    /// Replaced by a transaction that pays the wallet and is already in
    /// a block: its confirmation is said, and nothing vanished.
    #[test]
    fn a_replacement_that_confirms_is_said_once() {
        let mut payload = VaultPayload::default();
        let a = seen("a", 50_000, false);
        announced(&mut payload, &a);
        let mined = replacing(&a, "b", 49_800, true);
        let moves = Moves {
            new: vec![mined],
            pending_before: vec![a.clone()],
            gone: vec![a],
            ..Moves::default()
        };
        record(&mut payload, "w", false, &moves, NOW);
        assert_eq!(
            stages(&claim(&mut payload, "w", 10, NOW)),
            [("b", TxStage::Confirmed)]
        );
    }

    #[test]
    fn news_nobody_claims_is_forgotten_in_time_and_in_number() {
        let mut payload = VaultPayload::default();
        record(
            &mut payload,
            "w",
            false,
            &arrived(&[seen("a", 1, false)]),
            NOW,
        );
        let later = NOW + UNCLAIMED_FOR + 1;
        assert_eq!(waiting(&payload, "w", later), 0);
        assert!(claim(&mut payload, "w", 10, later).is_empty());

        let many: Vec<Seen> = (0..UNCLAIMED_MAX + 20)
            .map(|n| seen(&format!("t{n}"), 1, false))
            .collect();
        record(&mut payload, "w", false, &arrived(&many), NOW);
        assert_eq!(payload.unclaimed.len(), UNCLAIMED_MAX);
        assert_eq!(payload.unclaimed[0].txid, "t20", "the oldest went first");
    }
}
