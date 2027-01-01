//! Wallet model: metadata, serializable snapshots, and the lightweight
//! state of single-address wallets.

pub(crate) mod canon;
pub mod meta;
pub mod policy;
pub mod snapshot;
pub(crate) mod tally;
pub mod tx_extras;
pub mod views;

use serde::{Deserialize, Serialize};

use crate::wallet::snapshot::TxIo;
use crate::wallet::tx_extras::TxExtras;

/// Chain state of a single watched address, tracked without the BDK
/// engine (a lone address has no descriptor to derive from). Rebuilt
/// from the backend at each sync.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AddressWatchState {
    /// Transactions touching the address, newest first.
    pub txs: Vec<AddressTx>,
    /// Unspent outputs of the address, as reported by the backend.
    #[serde(default)]
    pub utxos: Vec<AddressUtxo>,
    /// Chain tip height at the last sync.
    pub tip_height: u32,
    /// True when the address has more history than the sync fetched;
    /// the coins above, and the balance read from them, still cover
    /// all of it.
    #[serde(default)]
    pub truncated: bool,
    /// Txid to continue the history from, when older transactions
    /// remain to be fetched on demand.
    #[serde(default)]
    pub history_cursor: Option<String>,
}

/// One transaction as seen from a watched address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AddressTx {
    pub txid: String,
    /// Net effect on the address, in satoshis.
    pub net_sats: i64,
    pub fee_sats: Option<u64>,
    pub height: Option<u32>,
    /// Block time, unix seconds, when confirmed.
    pub timestamp: Option<u64>,
    pub vsize: u64,
    pub inputs: Vec<TxIo>,
    pub outputs: Vec<TxIo>,
    /// Deep facts captured at sync time; absent on entries synced by
    /// older versions until the next refresh.
    #[serde(default)]
    pub extras: Option<TxExtras>,
}

impl AddressTx {
    /// Whether output `vout` pays the watched address `value` sats: what
    /// a coin of this transaction must be for the wallet to count it.
    pub(crate) fn pays(&self, vout: u32, value: u64) -> bool {
        self.outputs
            .get(vout as usize)
            .is_some_and(|output| output.is_mine && output.value_sats == Some(value))
    }

    /// Whether an input names neither the coin it spends nor its value,
    /// though only a coinbase spends none. An earlier version may have
    /// kept it so: the transaction is to be read again.
    pub(crate) fn lacks_a_coin(&self) -> bool {
        let coinbase = self.extras.as_ref().is_some_and(|facts| facts.is_coinbase);
        !coinbase
            && self
                .inputs
                .iter()
                .any(|input| input.prev_txid.is_none() && input.value_sats.is_none())
    }
}

/// One unspent output of a watched address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressUtxo {
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
    pub height: Option<u32>,
    pub timestamp: Option<u64>,
}
