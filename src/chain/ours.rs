//! The scripts a descriptor wallet counts as its own, and the ones a
//! sync finds paid as it goes.
//!
//! A sync plans the scripts the wallet revealed. A coin spent on another
//! device leaves its change on an address the wallet never revealed, and
//! that change may be spent in its turn: each link of such a chain is
//! only known once the transaction before it was read. [`Ours`] names
//! the scripts the transactions read so far pay, for the sync to read
//! them too, until none is left.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use bdk_wallet::KeychainKind;
use bdk_wallet::bitcoin::{ScriptBuf, Transaction};
use bdk_wallet::chain::SpkIterator;
use bdk_wallet::descriptor::ExtendedDescriptor;

/// The scripts of the wallet, looked ahead to as far past the last one
/// paid as the wallet itself looks: see the module.
#[derive(Debug, Default)]
pub(crate) struct Ours {
    /// Where each script sits, by keychain and index.
    places: HashMap<ScriptBuf, (KeychainKind, u32)>,
    /// What derives the next ones.
    keychains: Vec<Keychain>,
    /// How far past the last script paid the wallet looks.
    lookahead: u32,
    /// Every script the transactions looked at pay, someone else's
    /// included: one may prove to be the wallet's further on.
    paid: HashSet<ScriptBuf>,
    /// How many transactions were looked at.
    seen: usize,
    /// The last script of each keychain they pay.
    last: BTreeMap<KeychainKind, u32>,
}

/// One keychain of the wallet.
#[derive(Debug)]
struct Keychain {
    kind: KeychainKind,
    descriptor: ExtendedDescriptor,
    /// The first index not derived yet.
    next: u32,
}

impl Ours {
    /// The scripts `wallet` revealed, and the ones it looks ahead to.
    pub(crate) fn of(wallet: &bdk_wallet::Wallet) -> Self {
        let index = wallet.spk_index();
        let scripts = index.inner().all_spks();
        let keychains = wallet
            .keychains()
            .map(|(kind, descriptor)| Keychain {
                kind,
                descriptor: descriptor.clone(),
                next: scripts
                    .range((kind, u32::MIN)..=(kind, u32::MAX))
                    .next_back()
                    .map_or(0, |((_, last), _)| last.saturating_add(1)),
            })
            .collect();
        Ours {
            places: scripts
                .iter()
                .map(|(place, script)| (script.clone(), *place))
                .collect(),
            keychains,
            lookahead: index.lookahead(),
            ..Ours::default()
        }
    }

    pub(crate) fn contains(&self, script: &ScriptBuf) -> bool {
        self.places.contains_key(script)
    }

    /// The scripts of the wallet that `txs` pay, each given once. `txs`
    /// is the list of the sync, which only grows: what was looked at
    /// before is not looked at again.
    pub(crate) fn paid_by(&mut self, txs: &[Arc<Transaction>]) -> Vec<ScriptBuf> {
        let mut found: Vec<ScriptBuf> = Vec::new();
        for out in txs.iter().skip(self.seen).flat_map(|tx| &tx.output) {
            if self.paid.contains(&out.script_pubkey) {
                continue;
            }
            self.paid.insert(out.script_pubkey.clone());
            if self.contains(&out.script_pubkey) {
                found.push(out.script_pubkey.clone());
            }
        }
        self.seen = txs.len();
        // Each one found moves the wallet's look ahead, which may reach
        // others already paid.
        let mut at = 0;
        while let Some(&(kind, index)) = found.get(at).and_then(|script| self.places.get(script)) {
            let last = self.last.entry(kind).or_insert(index);
            *last = index.max(*last);
            found.extend(self.look_past(kind, index));
            at += 1;
        }
        found
    }

    /// Derives the scripts of a keychain up to what the wallet looks
    /// ahead to once `index` is paid, and gives those paid already.
    fn look_past(&mut self, kind: KeychainKind, index: u32) -> Vec<ScriptBuf> {
        let until = index.saturating_add(self.lookahead);
        let Some(keychain) = self
            .keychains
            .iter_mut()
            .find(|keychain| keychain.kind == kind && keychain.next <= until)
        else {
            return Vec::new();
        };
        let range = keychain.next..=until;
        keychain.next = until.saturating_add(1);
        let mut paid = Vec::new();
        for (at, script) in SpkIterator::new_with_range(&keychain.descriptor, range) {
            if self.paid.contains(&script) {
                paid.push(script.clone());
            }
            self.places.insert(script, (kind, at));
        }
        paid
    }

    /// Moves `last_active` up to the last script of each keychain found
    /// paid: the wallet reveals them before it takes the transactions,
    /// in whatever order these come.
    pub(crate) fn reveal(&self, last_active: &mut BTreeMap<KeychainKind, u32>) {
        for (kind, index) in &self.last {
            let last = last_active.entry(*kind).or_insert(*index);
            *last = (*last).max(*index);
        }
    }
}

#[cfg(test)]
impl<const N: usize> From<[ScriptBuf; N]> for Ours {
    /// These scripts, on no keychain that has others.
    fn from(scripts: [ScriptBuf; N]) -> Self {
        Ours {
            places: scripts
                .into_iter()
                .zip((0..).map(|index| (KeychainKind::External, index)))
                .collect(),
            ..Ours::default()
        }
    }
}
