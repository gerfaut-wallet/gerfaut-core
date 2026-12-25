//! What several wallets hold together: each coin counted once, and each
//! transaction still out of a block counted once, however many of the
//! wallets watch them.

use std::collections::{HashMap, HashSet};

use bdk_wallet::bitcoin::Amount;
use bdk_wallet::chain::ChainPosition;

use crate::wallet::AddressWatchState;
use crate::wallet::snapshot::PendingTotal;

/// An output, by the transaction that pays it and its place there.
type Outpoint = (String, u32);

/// The coins and the pending transactions of the wallets read so far.
///
/// An amount that both kinds of wallets know keeps the engine's value,
/// whatever the order they are read in: the engine read it from a
/// transaction, a watched address takes the server's word for it.
#[derive(Debug, Default)]
pub(crate) struct Tally {
    unspent: HashMap<Outpoint, u64>,
    pending: HashMap<String, Moved>,
    /// The transactions one of the wallets holds in a block. Another may
    /// have synced before the block, and still hold one as pending.
    settled: HashSet<String>,
    /// The coins those transactions spend, as seen by a wallet that also
    /// knows its change: another that has not synced since may still hold
    /// one as unspent, or hold the transaction this one replaced as
    /// pending. A watched address, or a wallet without a change keychain,
    /// sees a coin go and not the change that came back: the reading of
    /// the wallet that has yet to sync, older but whole, stands.
    gone: HashSet<Outpoint>,
}

/// What a transaction moves of the wallets' own coins.
#[derive(Debug, Default)]
struct Moved {
    /// The outputs that pay one of them, by their index.
    received: HashMap<u32, u64>,
    /// The coins of theirs it spends.
    spent: HashMap<Outpoint, u64>,
}

impl Tally {
    /// Reads a descriptor wallet.
    pub(crate) fn add_engine(&mut self, wallet: &bdk_wallet::Wallet) {
        for output in wallet.list_unspent() {
            self.unspent.insert(
                (output.outpoint.txid.to_string(), output.outpoint.vout),
                output.txout.value.to_sat(),
            );
        }
        let knows_change = wallet.keychains().count() > 1;
        for wtx in wallet.transactions() {
            let txid = wtx.tx_node.txid.to_string();
            if !matches!(wtx.chain_position, ChainPosition::Unconfirmed { .. }) {
                self.settled.insert(txid);
                if !knows_change {
                    continue;
                }
                let spent = wtx
                    .tx_node
                    .tx
                    .input
                    .iter()
                    .map(|input| input.previous_output);
                self.gone.extend(
                    spent
                        .filter(|coin| wallet.spk_index().txout(*coin).is_some())
                        .map(|coin| (coin.txid.to_string(), coin.vout)),
                );
                continue;
            }
            let moved = self.pending.entry(txid).or_default();
            for (vout, output) in (0u32..).zip(&wtx.tx_node.tx.output) {
                if wallet.is_mine(output.script_pubkey.clone()) {
                    moved.received.insert(vout, output.value.to_sat());
                }
            }
            for input in &wtx.tx_node.tx.input {
                let coin = input.previous_output;
                if let Some((_, output)) = wallet.spk_index().txout(coin) {
                    moved
                        .spent
                        .insert((coin.txid.to_string(), coin.vout), output.value.to_sat());
                }
            }
        }
    }

    /// Reads a watched address.
    pub(crate) fn add_address(&mut self, watch: &AddressWatchState) {
        for coin in &watch.utxos {
            self.unspent
                .entry((coin.txid.clone(), coin.vout))
                .or_insert(coin.value_sats);
        }
        for tx in &watch.txs {
            if tx.height.is_some() {
                self.settled.insert(tx.txid.clone());
                continue;
            }
            let moved = self.pending.entry(tx.txid.clone()).or_default();
            for (vout, output) in (0u32..).zip(&tx.outputs) {
                if let (true, Some(value)) = (output.is_mine, output.value_sats) {
                    moved.received.entry(vout).or_insert(value);
                }
            }
            for input in &tx.inputs {
                if let (true, Some(value), Some(txid), Some(vout)) = (
                    input.is_mine,
                    input.value_sats,
                    &input.prev_txid,
                    input.prev_vout,
                ) {
                    moved.spent.entry((txid.clone(), vout)).or_insert(value);
                }
            }
        }
    }

    /// Every unspent coin, confirmed or not.
    pub(crate) fn total_sats(&self) -> u64 {
        let replaced = self.replaced();
        sum(self
            .unspent
            .iter()
            .filter(|(coin, _)| !self.gone.contains(coin) && !replaced.contains(coin.0.as_str()))
            .map(|(_, value)| value))
    }

    /// The transactions one wallet holds as pending that can no longer
    /// confirm: they spend a coin another saw spent in a block by another
    /// transaction, or what one of those would have paid.
    fn replaced(&self) -> HashSet<&str> {
        let mut replaced = HashSet::new();
        loop {
            let before = replaced.len();
            for (txid, moved) in &self.pending {
                let lost = |coin: &Outpoint| {
                    self.gone.contains(coin) || replaced.contains(coin.0.as_str())
                };
                if !self.settled.contains(txid) && moved.spent.keys().any(lost) {
                    replaced.insert(txid.as_str());
                }
            }
            if replaced.len() == before {
                return replaced;
            }
        }
    }

    /// What is still out of a block, or `None` when nothing is.
    pub(crate) fn pending(&self) -> Option<PendingTotal> {
        let replaced = self.replaced();
        let mut total: Option<PendingTotal> = None;
        for (txid, moved) in &self.pending {
            if self.settled.contains(txid) || replaced.contains(txid.as_str()) {
                continue;
            }
            let (received, spent) = (sum(moved.received.values()), sum(moved.spent.values()));
            let total = total.get_or_insert_default();
            total.incoming_sats = add(total.incoming_sats, received.saturating_sub(spent));
            total.outgoing_sats = add(total.outgoing_sats, spent.saturating_sub(received));
        }
        total
    }
}

/// An address's amounts are the server's word: a sum past all the
/// bitcoin there will ever be stops there, which every application can
/// read as a whole number.
fn sum<'a>(values: impl Iterator<Item = &'a u64>) -> u64 {
    values.copied().fold(0, add)
}

fn add(sum: u64, value: u64) -> u64 {
    sum.saturating_add(value).min(Amount::MAX_MONEY.to_sat())
}

#[cfg(test)]
mod tests {
    use bdk_wallet::KeychainKind::{External, Internal};
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::{BlockHash, OutPoint, Transaction};
    use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxUpdate};

    use super::*;
    use crate::testkit::{nowhere, script, transaction};
    use crate::wallet::snapshot::TxIo;
    use crate::wallet::{AddressTx, AddressUtxo};

    const EXTERNAL: &str = "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/0/*)";
    const INTERNAL: &str = "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/1/*)";

    fn engine() -> bdk_wallet::Wallet {
        bdk_wallet::Wallet::create(EXTERNAL, INTERNAL)
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap()
    }

    fn script_of(wallet: &bdk_wallet::Wallet, keychain: bdk_wallet::KeychainKind) -> String {
        wallet
            .peek_address(keychain, 0)
            .script_pubkey()
            .to_hex_string()
    }

    /// Puts `tx` in a block of the chain `wallet` follows.
    fn mine(wallet: &mut bdk_wallet::Wallet, tx: &Transaction) {
        let block_id = BlockId {
            height: 10,
            hash: BlockHash::from_byte_array([1; 32]),
        };
        let mut tx_update = TxUpdate::default();
        tx_update.txs.push(tx.clone().into());
        tx_update.anchors.insert((
            ConfirmationBlockTime {
                block_id,
                confirmation_time: 1_700_000_000,
            },
            tx.compute_txid(),
        ));
        let chain = wallet.latest_checkpoint().insert(block_id);
        wallet
            .apply_update(bdk_wallet::Update {
                chain: Some(chain),
                tx_update,
                ..Default::default()
            })
            .unwrap();
    }

    fn side(value_sats: u64, spends: Option<OutPoint>) -> TxIo {
        TxIo {
            address: None,
            value_sats: Some(value_sats),
            is_mine: true,
            change: false,
            op_return: None,
            prev_txid: spends.map(|coin| coin.txid.to_string()),
            prev_vout: spends.map(|coin| coin.vout),
        }
    }

    /// A watched address that lists `tx`, still pending, with these sides
    /// of its own, and holds the coins of `unspent`.
    fn address(
        tx: &Transaction,
        inputs: Vec<TxIo>,
        outputs: Vec<TxIo>,
        unspent: &[(OutPoint, u64)],
    ) -> AddressWatchState {
        AddressWatchState {
            txs: vec![AddressTx {
                txid: tx.compute_txid().to_string(),
                net_sats: 0,
                fee_sats: None,
                height: None,
                timestamp: None,
                vsize: 0,
                inputs,
                outputs,
                extras: None,
            }],
            utxos: unspent
                .iter()
                .map(|(coin, value_sats)| AddressUtxo {
                    txid: coin.txid.to_string(),
                    vout: coin.vout,
                    value_sats: *value_sats,
                    height: None,
                    timestamp: None,
                })
                .collect(),
            ..Default::default()
        }
    }

    fn moving(incoming_sats: u64, outgoing_sats: u64) -> Option<PendingTotal> {
        Some(PendingTotal {
            incoming_sats,
            outgoing_sats,
        })
    }

    /// A payment out of a descriptor wallet alone takes out what it pays
    /// and its fee, not the change that comes back.
    #[test]
    fn a_payment_out_leaves_its_change_in() {
        let mut wallet = engine();
        let coin = transaction(
            &[nowhere(1, 0)],
            &[(&script_of(&wallet, External), 100_000)],
        );
        let paid = transaction(
            &[OutPoint::new(coin.compute_txid(), 0)],
            &[
                (&script(9), 30_000),
                (&script_of(&wallet, Internal), 69_000),
            ],
        );
        mine(&mut wallet, &coin);
        wallet.apply_unconfirmed_txs([(paid.clone(), 1_700_000_100)]);
        let mut tally = Tally::default();
        tally.add_engine(&wallet);
        assert_eq!(tally.total_sats(), 69_000);
        assert_eq!(tally.pending(), moving(0, 31_000));

        // The same payment replaced by one that pays more fee: only the
        // one that stands counts.
        let raised = transaction(
            &[OutPoint::new(coin.compute_txid(), 0)],
            &[
                (&script(9), 30_000),
                (&script_of(&wallet, Internal), 65_000),
            ],
        );
        wallet.apply_unconfirmed_txs([(raised, 1_700_000_200)]);
        let mut tally = Tally::default();
        tally.add_engine(&wallet);
        assert_eq!(tally.total_sats(), 65_000);
        assert_eq!(tally.pending(), moving(0, 35_000));
    }

    /// An address watched beside its wallet, whose last sync is older: it
    /// still lists the coin the wallet saw spent in a block, or the
    /// payment another one replaced. Neither counts.
    #[test]
    fn a_coin_one_wallet_saw_spent_is_not_counted_for_another() {
        let mut wallet = engine();
        let ours = script_of(&wallet, External);
        let coin = transaction(&[nowhere(1, 0)], &[(&ours, 100_000)]);
        let spent = OutPoint::new(coin.compute_txid(), 0);
        let paid = transaction(
            &[spent],
            &[
                (&script(9), 30_000),
                (&script_of(&wallet, Internal), 69_000),
            ],
        );
        mine(&mut wallet, &coin);
        mine(&mut wallet, &paid);
        let replaced = transaction(&[spent], &[(&ours, 99_000)]);
        let late = [
            address(
                &coin,
                vec![],
                vec![side(100_000, None)],
                &[(spent, 100_000)],
            ),
            address(
                &replaced,
                vec![side(100_000, Some(spent))],
                vec![side(99_000, None)],
                &[(OutPoint::new(replaced.compute_txid(), 0), 99_000)],
            ),
        ];
        for watch in late {
            let mut tally = Tally::default();
            tally.add_address(&watch);
            tally.add_engine(&wallet);
            assert_eq!(tally.total_sats(), 69_000);
            assert_eq!(tally.pending(), None);
        }
    }

    /// A payment another one replaced takes with it the one that spends
    /// its change, which will never confirm either.
    #[test]
    fn a_payment_out_of_a_replaced_one_goes_with_it() {
        let (mut synced, mut late) = (engine(), engine());
        let ours = script_of(&synced, External);
        let change = script_of(&synced, Internal);
        let coin = transaction(&[nowhere(1, 0)], &[(&ours, 100_000)]);
        let spent = OutPoint::new(coin.compute_txid(), 0);
        let paid = transaction(&[spent], &[(&script(9), 30_000), (&change, 69_000)]);
        let first = transaction(&[spent], &[(&script(8), 10_000), (&change, 89_000)]);
        let then = transaction(
            &[OutPoint::new(first.compute_txid(), 1)],
            &[(&script(7), 8_000), (&change, 80_000)],
        );
        mine(&mut synced, &coin);
        mine(&mut synced, &paid);
        mine(&mut late, &coin);
        late.apply_unconfirmed_txs([(first, 1_700_000_100), (then, 1_700_000_200)]);
        let mut tally = Tally::default();
        tally.add_engine(&late);
        tally.add_engine(&synced);
        assert_eq!(tally.total_sats(), 69_000);
        assert_eq!(tally.pending(), None);
    }

    /// The other way round: the address synced since the wallet did. It
    /// saw the coin go and knows nothing of the change, so the total
    /// stays what the wallet last read rather than drop by all of it.
    #[test]
    fn a_spend_only_the_address_saw_leaves_the_wallet_s_reading() {
        let mut wallet = engine();
        let ours = script_of(&wallet, External);
        let coin = transaction(&[nowhere(1, 0)], &[(&ours, 100_000)]);
        let spent = OutPoint::new(coin.compute_txid(), 0);
        let change = script_of(&wallet, Internal);
        let paying = |change_sats: u64| {
            transaction(&[spent], &[(&script(9), 30_000), (&change, change_sats)])
        };
        let mut settled = address(
            &paying(68_000),
            vec![side(100_000, Some(spent))],
            vec![side(30_000, None)],
            &[],
        );
        settled.txs[0].height = Some(101);
        let total = |wallet: &bdk_wallet::Wallet| {
            let mut tally = Tally::default();
            tally.add_engine(wallet);
            tally.add_address(&settled);
            tally.total_sats()
        };
        mine(&mut wallet, &coin);
        assert_eq!(total(&wallet), 100_000);
        // The payment the wallet holds as pending is not the one that
        // confirmed: its change stands until the wallet reads the other.
        wallet.apply_unconfirmed_txs([(paying(69_000), 1_700_000_100)]);
        assert_eq!(total(&wallet), 69_000);

        // Nor does a wallet watched without its change keychain.
        let mut receiving = bdk_wallet::Wallet::create_single(EXTERNAL)
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        mine(&mut receiving, &coin);
        mine(&mut receiving, &paying(68_000));
        let mut tally = Tally::default();
        tally.add_engine(&receiving);
        tally.add_engine(&wallet);
        assert_eq!(tally.total_sats(), 69_000);
    }

    /// The same, seen by a watched address alone.
    #[test]
    fn a_watched_address_tells_its_own_payment_out() {
        let paid = transaction(&[nowhere(1, 0)], &[(&script(9), 30_000)]);
        let change = OutPoint::new(paid.compute_txid(), 1);
        let watch = address(
            &paid,
            vec![side(100_000, Some(nowhere(1, 0)))],
            vec![
                TxIo {
                    is_mine: false,
                    ..side(30_000, None)
                },
                side(69_000, None),
            ],
            &[(change, 69_000)],
        );
        let mut tally = Tally::default();
        tally.add_address(&watch);
        assert_eq!(tally.total_sats(), 69_000);
        assert_eq!(tally.pending(), moving(0, 31_000));
    }

    /// An address that has not synced since the block still lists as
    /// pending what the descriptor wallet holds confirmed: nothing is on
    /// its way any more, whichever of the two is read first.
    #[test]
    fn a_payment_one_of_them_holds_in_a_block_is_settled() {
        let mut wallet = engine();
        let ours = script_of(&wallet, External);
        let payment = transaction(&[nowhere(1, 0)], &[(&ours, 50_000)]);
        mine(&mut wallet, &payment);
        let coin = OutPoint::new(payment.compute_txid(), 0);
        let late = address(
            &payment,
            vec![],
            vec![side(50_000, None)],
            &[(coin, 50_000)],
        );
        for engine_first in [true, false] {
            let mut tally = Tally::default();
            if engine_first {
                tally.add_engine(&wallet);
            }
            tally.add_address(&late);
            if !engine_first {
                tally.add_engine(&wallet);
            }
            assert_eq!(tally.total_sats(), 50_000);
            assert_eq!(tally.pending(), None);
        }
    }

    /// Two kinds of wallets that tell another amount for the same output:
    /// what is pending goes by the transaction, as the total does.
    #[test]
    fn a_listing_never_overrules_the_transaction() {
        let mut wallet = engine();
        let ours = script_of(&wallet, External);
        let payment = transaction(&[nowhere(1, 0)], &[(&ours, 50_000)]);
        wallet.apply_unconfirmed_txs([(payment.clone(), 1_700_000_000)]);
        let coin = OutPoint::new(payment.compute_txid(), 0);
        let wrong = address(&payment, vec![], vec![side(9_000, None)], &[(coin, 9_000)]);
        for engine_first in [true, false] {
            let mut tally = Tally::default();
            if engine_first {
                tally.add_engine(&wallet);
            }
            tally.add_address(&wrong);
            if !engine_first {
                tally.add_engine(&wallet);
            }
            assert_eq!(tally.total_sats(), 50_000);
            assert_eq!(tally.pending(), moving(50_000, 0));
        }
    }
}
