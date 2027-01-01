//! What a descriptor wallet holds, read from its engine in one pass.
//!
//! The engine of BDK answers the same questions, and walks its chain
//! down from the tip, one block at a time, to place each transaction. A
//! sync stores a block for every height a transaction confirmed at, so
//! each answer costs the square of the history. Here the blocks are
//! listed once and searched, and the rules stay those of BDK, which
//! still decides what is canonical.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;

use bdk_wallet::bitcoin::{Amount, BlockHash, OutPoint, Txid};
use bdk_wallet::chain::{
    BlockId, CanonicalizationParams, ChainOracle, ChainPosition, CheckPoint, FullTxOut, Indexer,
};
use bdk_wallet::{Balance, KeychainKind, LocalOutput, Wallet, WalletTx};

/// The blocks of a wallet's chain, highest first.
struct Blocks(Vec<BlockId>);

impl Blocks {
    fn below(tip: CheckPoint) -> Self {
        let blocks: Vec<BlockId> = tip.into_iter().map(|block| block.block_id()).collect();
        #[cfg(test)]
        tests::count(blocks.len());
        Self(blocks)
    }

    fn hash_at(&self, height: u32) -> Option<BlockHash> {
        let at = self
            .0
            .binary_search_by(|block| height.cmp(&block.height))
            .ok()?;
        Some(self.0[at].hash)
    }
}

impl ChainOracle for Blocks {
    type Error = Infallible;

    fn is_block_in_chain(
        &self,
        block: BlockId,
        chain_tip: BlockId,
    ) -> Result<Option<bool>, Infallible> {
        #[cfg(test)]
        tests::count(1);
        // Nothing can be said under a tip the chain does not hold, nor of
        // a block above it.
        if self.hash_at(chain_tip.height) != Some(chain_tip.hash) || block.height > chain_tip.height
        {
            return Ok(None);
        }
        Ok(self.hash_at(block.height).map(|hash| hash == block.hash))
    }

    fn get_chain_tip(&self) -> Result<BlockId, Infallible> {
        Ok(self.0[0])
    }
}

/// The transactions of a wallet that stand, conflicts settled, and what
/// follows from them. Each answer is the one the method of
/// [`Wallet`] named beside it gives, in the same order.
///
/// Building it is what costs: whoever asks for several answers asks them
/// of the same one.
pub(crate) struct Canon<'w> {
    wallet: &'w Wallet,
    txs: Vec<WalletTx<'w>>,
    /// Where each transaction is in `txs`.
    places: HashMap<Txid, usize>,
    /// The coins those transactions spend.
    spent: HashSet<OutPoint>,
}

impl<'w> Canon<'w> {
    pub(crate) fn of(wallet: &'w Wallet) -> Self {
        let graph = wallet.tx_graph();
        let tip = wallet.latest_checkpoint();
        let tip_id = tip.block_id();
        let blocks = Blocks::below(tip);
        let txs: Vec<WalletTx<'w>> = graph
            .list_canonical_txs(&blocks, tip_id, CanonicalizationParams::default())
            .filter_map(|tx| {
                // Read again from the graph, to outlive `blocks`.
                Some(WalletTx {
                    tx_node: graph.get_tx_node(tx.tx_node.txid)?,
                    chain_position: tx.chain_position,
                })
            })
            .collect();
        let places = txs
            .iter()
            .enumerate()
            .map(|(place, tx)| (tx.tx_node.txid, place))
            .collect();
        let spent = txs
            .iter()
            .filter(|tx| !tx.tx_node.tx.is_coinbase())
            .flat_map(|tx| &tx.tx_node.tx.input)
            .map(|input| input.previous_output)
            .collect();
        Self {
            wallet,
            txs,
            places,
            spent,
        }
    }

    /// The engine it was read from.
    pub(crate) fn wallet(&self) -> &'w Wallet {
        self.wallet
    }

    /// The transactions that touch the wallet: [`Wallet::transactions`].
    pub(crate) fn transactions(&self) -> impl Iterator<Item = &WalletTx<'w>> {
        let index = self.wallet.spk_index();
        self.txs
            .iter()
            .filter(|tx| index.is_tx_relevant(&tx.tx_node.tx))
    }

    /// One transaction, even one that does not touch the wallet:
    /// [`Wallet::get_tx`].
    pub(crate) fn get(&self, txid: Txid) -> Option<&WalletTx<'w>> {
        self.places.get(&txid).map(|&place| &self.txs[place])
    }

    /// Every output paid to the wallet, spent or not:
    /// [`Wallet::list_output`].
    pub(crate) fn outputs(&self) -> impl Iterator<Item = LocalOutput> {
        self.wallet.spk_index().outpoints().iter().filter_map(
            |&((keychain, derivation_index), outpoint)| {
                let tx = self.get(outpoint.txid)?;
                let txout = tx.tx_node.tx.output.get(outpoint.vout as usize)?;
                Some(LocalOutput {
                    outpoint,
                    txout: txout.clone(),
                    keychain,
                    is_spent: self.spent.contains(&outpoint),
                    derivation_index,
                    chain_position: tx.chain_position,
                })
            },
        )
    }

    /// The coins of the wallet: [`Wallet::list_unspent`].
    pub(crate) fn unspent(&self) -> impl Iterator<Item = LocalOutput> {
        self.outputs().filter(|output| !output.is_spent)
    }

    /// What those coins are worth: [`Wallet::balance`], which trusts a
    /// coin out of a block when it is change.
    pub(crate) fn balance(&self) -> Balance {
        let tip = self.wallet.latest_checkpoint().height();
        let mut balance = Balance {
            immature: Amount::ZERO,
            trusted_pending: Amount::ZERO,
            untrusted_pending: Amount::ZERO,
            confirmed: Amount::ZERO,
        };
        for output in self.unspent() {
            let value = output.txout.value;
            if let ChainPosition::Unconfirmed { .. } = output.chain_position {
                if output.keychain == KeychainKind::Internal {
                    balance.trusted_pending += value;
                } else {
                    balance.untrusted_pending += value;
                }
                continue;
            }
            let coin = FullTxOut {
                chain_position: output.chain_position,
                outpoint: output.outpoint,
                txout: output.txout,
                spent_by: None,
                is_on_coinbase: self
                    .get(output.outpoint.txid)
                    .is_some_and(|tx| tx.tx_node.tx.is_coinbase()),
            };
            if coin.is_confirmed_and_spendable(tip) {
                balance.confirmed += value;
            } else if !coin.is_mature(tip) {
                balance.immature += value;
            }
        }
        balance
    }
}

#[cfg(test)]
mod tests;
