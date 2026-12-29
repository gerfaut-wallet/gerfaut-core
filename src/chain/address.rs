//! What a watched address is read by, the same over Esplora and Electrum.

use std::collections::HashSet;

use bdk_wallet::bitcoin::OutPoint;

use crate::wallet::AddressTx;

/// Coins whose spend a read looks up one by one, at most.
pub(crate) const SPENDS_LOOKED_UP: usize = 100;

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
