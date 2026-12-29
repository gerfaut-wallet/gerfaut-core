//! What a read of a watched address is weighed by before the wallet
//! takes it, the same over Esplora and Electrum.

use std::collections::HashSet;

use bdk_wallet::bitcoin::{OutPoint, Txid};

use super::{BEHIND, FAR_BEHIND, Fault, TIP_LAG_MAX, follows_far_below, height_limit};
use crate::network::Network;
use crate::wallet::{AddressTx, AddressWatchState};

/// Coins whose spend a read looks up one by one, at most.
pub(crate) const SPENDS_LOOKED_UP: usize = 100;

/// The state a server gave of an address, and what it is weighed by.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct AddressRead {
    pub state: AddressWatchState,
    /// The time the server's tip carries, unix seconds.
    pub tip_time: u32,
    /// Confirmed transactions the server counts of the address, less those
    /// of the round it did not prove: what a list that says it is whole
    /// holds confirmed.
    pub confirmed: usize,
}

impl std::ops::Deref for AddressRead {
    type Target = AddressWatchState;

    fn deref(&self) -> &AddressWatchState {
        &self.state
    }
}

/// The newest block a list of an address reaches, and the transactions of
/// the list that are in a block.
pub(crate) struct ListTop {
    pub height: u32,
    txids: HashSet<Txid>,
}

impl ListTop {
    /// Of `mined`, those of the list that are in a block, proven there or
    /// not. `None` when none is proven.
    pub(crate) fn of(mined: &[AddressTx]) -> Option<Self> {
        let height = mined.iter().filter_map(|tx| tx.height).max()?;
        let txids = mined.iter().filter_map(|tx| tx.txid.parse().ok()).collect();
        Some(ListTop { height, txids })
    }

    /// Whether a transaction confirmed at `height` is one the list was
    /// read too early to hold: the next sync reads it.
    pub(crate) fn is_under(&self, txid: &Txid, height: u32) -> bool {
        height >= self.height && !self.txids.contains(txid)
    }
}

/// Refuses a read from a server behind what the wallet holds (`held`), as
/// the sync of a descriptor wallet does. Far below, only a server at the
/// chain's own tip is followed ([`follows_far_below`]). Closer, one whose
/// tip is under a confirmation the wallet holds, and that does not give
/// that transaction in a block, has not read that far yet: taking its word
/// would lose the payment. A reorganisation that moved the payment is
/// followed as soon as the server proves it in another block, or its chain
/// is as high as the payment was.
pub(crate) fn refuse_behind(
    network: Network,
    held: &AddressWatchState,
    read: &AddressRead,
    now: u64,
) -> Result<(), Fault> {
    // Past any height a chain can have reached, a server made it up.
    let limit = height_limit(network, now);
    let confirmed: Vec<(&str, u32)> = held
        .txs
        .iter()
        .filter_map(|tx| Some((tx.txid.as_str(), tx.height?)))
        .filter(|(_, height)| *height <= limit)
        .collect();
    let highest = confirmed
        .iter()
        .map(|(_, height)| *height)
        .chain([held.tip_height].into_iter().filter(|tip| *tip <= limit))
        .max()
        .unwrap_or_default();
    let tip = read.tip_height;
    if highest > tip.saturating_add(TIP_LAG_MAX) {
        return if follows_far_below(network, highest, tip, read.tip_time, now) {
            Ok(())
        } else {
            Err(Fault::other(FAR_BEHIND))
        };
    }
    let listed: HashSet<&str> = read
        .txs
        .iter()
        .filter(|tx| tx.height.is_some())
        .map(|tx| tx.txid.as_str())
        .collect();
    match confirmed
        .iter()
        .any(|(txid, height)| *height > tip && !listed.contains(txid))
    {
        true => Err(Fault::other(BEHIND)),
        false => Ok(()),
    }
}

/// The coins of the address that were spent by a transaction nobody named:
/// paid by one of `read`, what the server gave, or of `held`, what the
/// wallet holds, missing from the coins the server lists (`unspent`), and
/// spent by none of `read` nor by a confirmed one of `held`. At most
/// [`SPENDS_LOOKED_UP`].
pub(crate) fn spent_unseen(
    read: &[AddressTx],
    held: &[AddressTx],
    unspent: &HashSet<OutPoint>,
) -> Vec<OutPoint> {
    let coin = |txid: &str, vout: u32| Some(OutPoint::new(txid.parse().ok()?, vout));
    let spent: HashSet<OutPoint> = read
        .iter()
        .chain(held.iter().filter(|tx| tx.height.is_some()))
        .flat_map(|tx| &tx.inputs)
        .filter_map(|input| coin(input.prev_txid.as_ref()?, input.prev_vout?))
        .collect();
    let mut seen = HashSet::new();
    read.iter()
        .chain(held)
        .flat_map(|tx| {
            tx.outputs
                .iter()
                .zip(0..)
                .filter(|(output, _)| output.is_mine)
                .filter_map(|(_, vout)| coin(&tx.txid, vout))
        })
        .filter(|coin| !unspent.contains(coin) && !spent.contains(coin) && seen.insert(*coin))
        .take(SPENDS_LOOKED_UP)
        .collect()
}
