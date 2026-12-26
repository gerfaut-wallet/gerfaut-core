//! What several wallets hold together: each coin counted once, and each
//! transaction still out of a block counted once, however many of the
//! wallets watch them.

use std::collections::{BinaryHeap, HashMap, HashSet};
use std::str::FromStr;

use bdk_wallet::bitcoin::{Address, Amount, OutPoint, ScriptBuf, Txid};
use bdk_wallet::chain::ChainPosition;

use crate::store::WholeRead;
use crate::wallet::AddressWatchState;
use crate::wallet::snapshot::{PendingTotal, TxIo};

/// The wallets to read together, each as of the last sync that read it
/// whole.
///
/// They may disagree, one having seen a payment another has yet to read.
/// The transactions they know are put side by side first, and of two that
/// spend the same coin only one stands: the one in a block, else the last
/// seen. What stands then pays whichever of the wallets owns each output,
/// whether that one has read it or not: a payment from one wallet to
/// another moves both ends at once, change included.
#[derive(Default)]
pub(crate) struct Tally<'a> {
    readings: Vec<Reading<'a>>,
}

/// One wallet, and the last sync that read it whole. A later one may have
/// read some of its scripts: what it found is in the wallet, and what it
/// did not find says nothing.
struct Reading<'a> {
    wallet: Watched<'a>,
    read: WholeRead,
}

enum Watched<'a> {
    Engine(&'a bdk_wallet::Wallet),
    /// `None` for an address that cannot be read back, which then only
    /// owns what its own listing says.
    Address(Option<ScriptBuf>, &'a AddressWatchState),
}

/// What the wallets hold together.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Held {
    /// Every unspent coin, confirmed or not.
    pub total_sats: u64,
    /// What is still out of a block, or `None` when nothing is.
    pub pending: Option<PendingTotal>,
}

impl<'a> Tally<'a> {
    /// Adds a descriptor wallet.
    pub(crate) fn add_engine(&mut self, wallet: &'a bdk_wallet::Wallet, read: WholeRead) {
        self.readings.push(Reading {
            wallet: Watched::Engine(wallet),
            read,
        });
    }

    /// Adds a watched address.
    pub(crate) fn add_address(
        &mut self,
        address: &str,
        watch: &'a AddressWatchState,
        read: WholeRead,
    ) {
        self.readings.push(Reading {
            wallet: Watched::Address(script_of(address), watch),
            read,
        });
    }

    pub(crate) fn held(&self) -> Held {
        let known = Known::of(&self.readings);
        let standing = known.standing();
        let total_sats = sum(known
            .coins
            .iter()
            .filter(|(coin, held)| {
                let paid = !known.txs.contains_key(&coin.txid) || standing.txs.contains(&coin.txid);
                paid && !standing.spent.contains(coin) && known.is_there(coin, held)
            })
            .map(|(_, held)| held.value));
        let mut pending: Option<PendingTotal> = None;
        for txid in &standing.txs {
            let tx = &known.txs[txid];
            if tx.height.is_some() {
                continue;
            }
            let received: Vec<u64> = (0..tx.outputs)
                .map(|vout| OutPoint::new(*txid, vout))
                .filter_map(|coin| Some((coin, known.coins.get(&coin)?)))
                .filter(|(coin, held)| {
                    standing.spent.contains(coin)
                        || (known.is_vouched(coin, held) && !known.is_missed(coin, held))
                })
                .map(|(_, held)| held.value)
                .collect();
            let spent: Vec<u64> = tx
                .inputs
                .iter()
                .filter_map(|coin| Some(known.coins.get(coin)?.value))
                .collect();
            if received.is_empty() && spent.is_empty() {
                continue;
            }
            let (received, spent) = (sum(received.into_iter()), sum(spent.into_iter()));
            let total = pending.get_or_insert_default();
            total.incoming_sats = add(total.incoming_sats, received.saturating_sub(spent));
            total.outgoing_sats = add(total.outgoing_sats, spent.saturating_sub(received));
        }
        Held {
            total_sats,
            pending,
        }
    }
}

impl Reading<'_> {
    fn owns(&self, script: &ScriptBuf) -> bool {
        match &self.wallet {
            Watched::Engine(wallet) => wallet.is_mine(script.clone()),
            Watched::Address(own, _) => own.as_ref() == Some(script),
        }
    }

    /// Whether its syncs read `script`. A descriptor wallet also knows as
    /// its own the scripts of the addresses to come, which they may not.
    fn asks_for(&self, script: &ScriptBuf) -> bool {
        match &self.wallet {
            Watched::Engine(wallet) => wallet
                .derivation_of_spk(script.clone())
                .is_some_and(|(keychain, index)| wallet.derivation_index(keychain) >= Some(index)),
            Watched::Address(..) => true,
        }
    }

    /// Whether `tx` was there to be read when it was: not finding it then
    /// says something.
    fn is_past(&self, tx: &Tx) -> bool {
        match tx.height {
            Some(height) => self.read.tip_height >= height,
            None => self.read.from > tx.seen,
        }
    }
}

/// Everything the wallets know, put side by side. A wallet goes by its
/// place in `readings`.
struct Known<'a> {
    readings: &'a [Reading<'a>],
    txs: HashMap<Txid, Tx>,
    /// The coins of the wallets, spent ones among them.
    coins: HashMap<OutPoint, Coin>,
    /// The wallets that list a spend of a coin.
    spent_in: HashMap<OutPoint, Vec<usize>>,
}

struct Tx {
    /// Its block, for one of the wallets at least.
    height: Option<u32>,
    /// When it was last found.
    seen: u64,
    inputs: Vec<OutPoint>,
    outputs: u32,
    /// The wallets that list it.
    listed_in: Vec<usize>,
}

struct Coin {
    /// The engine's when two kinds of wallets know it: it read the amount
    /// from a transaction, a watched address takes the server's word.
    value: u64,
    owners: Vec<usize>,
    /// Those of them whose syncs read its script.
    asked_by: Vec<usize>,
    /// Those of them that hold it unspent.
    held_by: Vec<usize>,
}

/// The transactions that stand, and the coins they spend.
#[derive(Default)]
struct Standing {
    txs: HashSet<Txid>,
    spent: HashSet<OutPoint>,
}

impl<'a> Known<'a> {
    fn of(readings: &'a [Reading<'a>]) -> Self {
        let mut known = Known {
            readings,
            txs: HashMap::new(),
            coins: HashMap::new(),
            spent_in: HashMap::new(),
        };
        // The first amount told for a coin stays: the engines go first.
        for (index, reading) in readings.iter().enumerate() {
            if let Watched::Engine(wallet) = &reading.wallet {
                known.read_engine(index, wallet);
            }
        }
        for (index, reading) in readings.iter().enumerate() {
            if let Watched::Address(_, watch) = &reading.wallet {
                known.read_address(index, watch);
            }
        }
        known.imply();
        known
    }

    fn read_engine(&mut self, index: usize, wallet: &bdk_wallet::Wallet) {
        for output in wallet.list_unspent() {
            self.own(output.outpoint, output.txout.value.to_sat(), index)
                .held_by
                .push(index);
        }
        for wtx in wallet.transactions() {
            let (txid, tx) = (wtx.tx_node.txid, &wtx.tx_node.tx);
            let (height, seen) = match &wtx.chain_position {
                ChainPosition::Confirmed { anchor, .. } => (Some(anchor.block_id.height), None),
                ChainPosition::Unconfirmed { last_seen, .. } => (None, *last_seen),
            };
            let inputs = tx.input.iter().map(|input| input.previous_output);
            for coin in inputs.clone() {
                if let Some((_, output)) = wallet.spk_index().txout(coin) {
                    self.own(coin, output.value.to_sat(), index);
                }
            }
            if self.list(txid, height, seen, index, inputs, tx.output.len()) {
                for (vout, output) in (0u32..).zip(&tx.output) {
                    let coin = OutPoint::new(txid, vout);
                    self.pay(coin, output.value.to_sat(), &output.script_pubkey);
                }
            }
        }
    }

    fn read_address(&mut self, index: usize, watch: &AddressWatchState) {
        for coin in &watch.utxos {
            let Ok(txid) = coin.txid.parse() else {
                continue;
            };
            self.own(OutPoint::new(txid, coin.vout), coin.value_sats, index)
                .held_by
                .push(index);
        }
        for tx in &watch.txs {
            let Ok(txid) = tx.txid.parse() else {
                continue;
            };
            for input in tx.inputs.iter().filter(|input| input.is_mine) {
                if let (Some(coin), Some(value)) = (spent_by(input), input.value_sats) {
                    self.own(coin, value, index);
                }
            }
            for (vout, output) in (0u32..).zip(&tx.outputs) {
                if let (true, Some(value)) = (output.is_mine, output.value_sats) {
                    self.own(OutPoint::new(txid, vout), value, index);
                }
            }
            let inputs = tx.inputs.iter().filter_map(spent_by);
            if self.list(txid, tx.height, None, index, inputs, tx.outputs.len()) {
                for (vout, output) in (0u32..).zip(&tx.outputs) {
                    let script = output.address.as_deref().and_then(script_of);
                    if let (Some(script), Some(value)) = (script, output.value_sats) {
                        self.pay(OutPoint::new(txid, vout), value, &script);
                    }
                }
            }
        }
    }

    /// Notes that the wallet `index` lists a transaction, found at `seen`
    /// when a sync since the last whole one did; whether none did before.
    fn list(
        &mut self,
        txid: Txid,
        height: Option<u32>,
        seen: Option<u64>,
        index: usize,
        inputs: impl Iterator<Item = OutPoint>,
        outputs: usize,
    ) -> bool {
        // The coin a coinbase names is no coin.
        let inputs: Vec<OutPoint> = inputs.filter(|coin| !coin.is_null()).collect();
        for coin in &inputs {
            self.spent_in.entry(*coin).or_default().push(index);
        }
        let mut first = false;
        let tx = self.txs.entry(txid).or_insert_with(|| {
            first = true;
            Tx {
                height,
                seen: 0,
                inputs,
                outputs: u32::try_from(outputs).unwrap_or(u32::MAX),
                listed_in: Vec::new(),
            }
        });
        tx.height = tx.height.or(height);
        tx.seen = tx
            .seen
            .max(self.readings[index].read.to)
            .max(seen.unwrap_or(0));
        tx.listed_in.push(index);
        first
    }

    /// Gives an output to the wallets that own its script.
    fn pay(&mut self, coin: OutPoint, value: u64, script: &ScriptBuf) {
        let readings = self.readings;
        for (index, reading) in readings.iter().enumerate() {
            if reading.owns(script) {
                let held = self.own(coin, value, index);
                if reading.asks_for(script) {
                    held.asked_by.push(index);
                }
            }
        }
    }

    fn own(&mut self, coin: OutPoint, value: u64, index: usize) -> &mut Coin {
        let held = self.coins.entry(coin).or_insert_with(|| Coin {
            value,
            owners: Vec::new(),
            asked_by: Vec::new(),
            held_by: Vec::new(),
        });
        if !held.owners.contains(&index) {
            held.owners.push(index);
        }
        held
    }

    /// A transaction is there as long as a coin it pays is held, or spent
    /// by one that is, and in a block when that one is.
    fn imply(&mut self) {
        for (coin, held) in &self.coins {
            let seen = held
                .held_by
                .iter()
                .map(|index| self.readings[*index].read.to);
            if let (Some(tx), Some(seen)) = (self.txs.get_mut(&coin.txid), seen.max()) {
                tx.seen = tx.seen.max(seen);
            }
        }
        let mut found: Vec<Txid> = self.txs.keys().copied().collect();
        while let Some(txid) = found.pop() {
            let tx = &self.txs[&txid];
            let (height, seen) = (tx.height, tx.seen);
            for parent in tx.parents() {
                let Some(tx) = self.txs.get_mut(&parent) else {
                    continue;
                };
                if tx.seen < seen || (tx.height.is_none() && height.is_some()) {
                    tx.seen = tx.seen.max(seen);
                    tx.height = tx.height.or(height);
                    found.push(parent);
                }
            }
        }
    }

    /// Chooses the transactions that stand, the ones in a block first,
    /// then the last seen, each after those it spends from.
    fn standing(&self) -> Standing {
        let mut waits: HashMap<Txid, usize> = HashMap::new();
        let mut children: HashMap<Txid, Vec<Txid>> = HashMap::new();
        let mut ready = BinaryHeap::new();
        let rank = |txid: Txid| {
            let tx = &self.txs[&txid];
            (tx.height.is_some(), tx.seen, txid)
        };
        for (txid, tx) in &self.txs {
            let parents: Vec<Txid> = tx
                .parents()
                .into_iter()
                .filter(|parent| self.txs.contains_key(parent))
                .collect();
            if parents.is_empty() {
                ready.push(rank(*txid));
            }
            waits.insert(*txid, parents.len());
            for parent in parents {
                children.entry(parent).or_default().push(*txid);
            }
        }
        let mut standing = Standing::default();
        while let Some((_, _, txid)) = ready.pop() {
            if self.stands(&txid, &standing) {
                standing.spent.extend(&self.txs[&txid].inputs);
                standing.txs.insert(txid);
            }
            for child in children.remove(&txid).unwrap_or_default() {
                let left = waits.entry(child).or_default();
                *left = left.saturating_sub(1);
                if *left == 0 {
                    ready.push(rank(child));
                }
            }
        }
        standing
    }

    /// Whether every coin `txid` spends is there for it: paid by a
    /// transaction that stands, not spent by a better one, and not held by
    /// a wallet that synced since and would have read this one.
    fn stands(&self, txid: &Txid, chosen: &Standing) -> bool {
        let tx = &self.txs[txid];
        tx.inputs.iter().all(|coin| {
            let paid = !self.txs.contains_key(&coin.txid) || chosen.txs.contains(&coin.txid);
            let held_since = self.coins.get(coin).is_some_and(|held| {
                held.held_by.iter().any(|index| {
                    let reading = &self.readings[*index];
                    reading.read.from > tx.seen && reading.is_past(tx)
                })
            });
            paid && !held_since && !chosen.spent.contains(coin)
        })
    }

    /// Whether a coin that is paid, and that no standing transaction
    /// spends, is there: held by one of its owners, or paid by a
    /// transaction they have yet to read. An owner that lists what pays it
    /// and does not hold it has seen it go, unless it only saw it spent by
    /// a transaction that fell.
    fn is_there(&self, coin: &OutPoint, held: &Coin) -> bool {
        if self.is_missed(coin, held) || !self.is_vouched(coin, held) {
            return false;
        }
        let Some(tx) = self.txs.get(&coin.txid) else {
            return !held.held_by.is_empty();
        };
        let spent_in = self.spent_in.get(coin);
        !held.held_by.is_empty()
            || held.owners.iter().all(|index| {
                !tx.listed_in.contains(index) || spent_in.is_some_and(|spent| spent.contains(index))
            })
    }

    /// Whether a coin can count: one of its owners knows what pays it, or
    /// what pays it takes from them all it brings. Another wallet alone
    /// may show a payment that spends a coin none of them has read: what
    /// that coin was made of may still count, and the change would come
    /// on top. One that replaces a transaction an owner lists is known
    /// well enough.
    fn is_vouched(&self, coin: &OutPoint, held: &Coin) -> bool {
        let Some(tx) = self.txs.get(&coin.txid) else {
            return true;
        };
        let listed = |index: &usize| tx.listed_in.contains(index);
        let replaces = |index: &usize| {
            let spent_in = |coin| self.spent_in.get(coin);
            tx.inputs
                .iter()
                .filter_map(spent_in)
                .any(|spent| spent.contains(index))
        };
        !held.held_by.is_empty()
            || held
                .owners
                .iter()
                .any(|index| listed(index) || replaces(index))
            || tx.inputs.iter().all(|coin| self.coins.contains_key(coin))
    }

    /// Whether an owner that lists neither the coin nor what pays it was
    /// read whole since the last that knows it: it would have found it.
    fn is_missed(&self, coin: &OutPoint, held: &Coin) -> bool {
        let Some(tx) = self.txs.get(&coin.txid) else {
            return false;
        };
        let last_held = held
            .held_by
            .iter()
            .map(|index| self.readings[*index].read.to);
        let last_held = last_held.max();
        held.asked_by.iter().any(|index| {
            let reading = &self.readings[*index];
            !held.held_by.contains(index)
                && !tx.listed_in.contains(index)
                && reading.is_past(tx)
                && last_held.is_none_or(|last| reading.read.from > last)
        })
    }
}

impl Tx {
    /// The transactions it spends from, each once.
    fn parents(&self) -> HashSet<Txid> {
        self.inputs.iter().map(|coin| coin.txid).collect()
    }
}

/// The coin an input of a watched address's transaction spends.
fn spent_by(input: &TxIo) -> Option<OutPoint> {
    let txid = input.prev_txid.as_ref()?.parse().ok()?;
    Some(OutPoint::new(txid, input.prev_vout?))
}

fn script_of(address: &str) -> Option<ScriptBuf> {
    let address = Address::from_str(address).ok()?;
    Some(address.assume_checked().script_pubkey())
}

/// An address's amounts are the server's word: a sum past all the
/// bitcoin there will ever be stops there, which every application can
/// read as a whole number.
fn sum(values: impl Iterator<Item = u64>) -> u64 {
    values.fold(0, add)
}

fn add(sum: u64, value: u64) -> u64 {
    sum.saturating_add(value).min(Amount::MAX_MONEY.to_sat())
}

#[cfg(test)]
mod tests {
    use bdk_wallet::KeychainKind::{External, Internal};
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::{BlockHash, Transaction};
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

    /// The first receive address of `engine`, as a wallet of its own.
    fn receive_address() -> String {
        engine().peek_address(External, 0).address.to_string()
    }

    /// A sync that read everything, the `nth` of the test, past the
    /// times the test gives its transactions.
    fn whole(nth: u64, tip_height: u32) -> WholeRead {
        let at = 1_700_001_000 + nth * 100;
        WholeRead {
            from: at,
            to: at + 10,
            tip_height,
        }
    }

    /// Puts `tx` in a block of the chain `wallet` follows.
    fn mine(wallet: &mut bdk_wallet::Wallet, tx: &Transaction) {
        mine_at(wallet, tx, 10);
    }

    fn mine_at(wallet: &mut bdk_wallet::Wallet, tx: &Transaction, height: u32) {
        let block_id = BlockId {
            height,
            hash: BlockHash::from_byte_array([u8::try_from(height).unwrap(); 32]),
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
        tally.add_engine(&wallet, whole(1, 10));
        assert_eq!(tally.held().total_sats, 69_000);
        assert_eq!(tally.held().pending, moving(0, 31_000));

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
        tally.add_engine(&wallet, whole(1, 10));
        assert_eq!(tally.held().total_sats, 65_000);
        assert_eq!(tally.held().pending, moving(0, 35_000));
    }

    /// Two wallets of the same keys, one of which has not synced since a
    /// payment out was replaced: only the replacement counts, whichever
    /// is read first.
    #[test]
    fn a_replacement_only_one_wallet_saw_stands_alone() {
        let (mut late, mut synced) = (engine(), engine());
        let ours = script_of(&late, External);
        let change = script_of(&late, Internal);
        let coin = transaction(&[nowhere(1, 0)], &[(&ours, 100_000)]);
        let paying = |change_sats: u64| {
            transaction(
                &[OutPoint::new(coin.compute_txid(), 0)],
                &[(&script(9), 30_000), (&change, change_sats)],
            )
        };
        mine(&mut late, &coin);
        mine(&mut synced, &coin);
        late.apply_unconfirmed_txs([(paying(69_000), 1_700_000_100)]);
        synced.apply_unconfirmed_txs([(paying(65_000), 1_700_000_200)]);
        for late_first in [true, false] {
            let mut tally = Tally::default();
            if late_first {
                tally.add_engine(&late, whole(1, 10));
            }
            tally.add_engine(&synced, whole(2, 10));
            if !late_first {
                tally.add_engine(&late, whole(1, 10));
            }
            assert_eq!(tally.held().total_sats, 65_000);
            assert_eq!(tally.held().pending, moving(0, 35_000));
        }
    }

    /// The same for a payment received: the sender replaced it, and one
    /// of the two wallets has not read it since.
    #[test]
    fn a_receipt_replaced_is_not_counted_beside_its_replacement() {
        let (mut late, mut synced) = (engine(), engine());
        let ours = script_of(&late, External);
        let paying = |sats: u64| transaction(&[nowhere(1, 0)], &[(&ours, sats)]);
        late.apply_unconfirmed_txs([(paying(50_000), 1_700_000_100)]);
        synced.apply_unconfirmed_txs([(paying(48_000), 1_700_000_200)]);
        for late_first in [true, false] {
            let mut tally = Tally::default();
            if late_first {
                tally.add_engine(&late, whole(1, 10));
            }
            tally.add_engine(&synced, whole(2, 10));
            if !late_first {
                tally.add_engine(&late, whole(1, 10));
            }
            assert_eq!(tally.held().total_sats, 48_000);
            assert_eq!(tally.held().pending, moving(48_000, 0));
        }
    }

    /// A payment out that one wallet still waits for, and that another,
    /// synced since, no longer has: its coin is back. Synced before, that
    /// other one only has not seen it yet.
    #[test]
    fn a_coin_goes_by_the_wallet_that_synced_last() {
        let (mut paying, mut holding) = (engine(), engine());
        let coin = transaction(
            &[nowhere(1, 0)],
            &[(&script_of(&paying, External), 100_000)],
        );
        let paid = transaction(
            &[OutPoint::new(coin.compute_txid(), 0)],
            &[
                (&script(9), 30_000),
                (&script_of(&paying, Internal), 69_000),
            ],
        );
        mine(&mut paying, &coin);
        mine(&mut holding, &coin);
        paying.apply_unconfirmed_txs([(paid, 1_700_000_100)]);
        for (held_at, total, pending) in [(2, 100_000, None), (0, 69_000, moving(0, 31_000))] {
            let mut tally = Tally::default();
            tally.add_engine(&paying, whole(1, 10));
            tally.add_engine(&holding, whole(held_at, 10));
            assert_eq!(tally.held().total_sats, total);
            assert_eq!(tally.held().pending, pending);
        }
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
            tally.add_address(&receive_address(), &watch, whole(1, watch.tip_height));
            tally.add_engine(&wallet, whole(1, 10));
            assert_eq!(tally.held().total_sats, 69_000);
            assert_eq!(tally.held().pending, None);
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
        tally.add_engine(&late, whole(1, 10));
        tally.add_engine(&synced, whole(2, 10));
        assert_eq!(tally.held().total_sats, 69_000);
        assert_eq!(tally.held().pending, None);
    }

    /// The other way round: the address synced since the wallet did, and
    /// saw the coin go. The change is the wallet's, which it has yet to
    /// read: the total takes both.
    #[test]
    fn a_spend_only_the_address_saw_brings_the_change_back() {
        let mut wallet = engine();
        let ours = script_of(&wallet, External);
        let coin = transaction(&[nowhere(1, 0)], &[(&ours, 100_000)]);
        let spent = OutPoint::new(coin.compute_txid(), 0);
        let change = script_of(&wallet, Internal);
        let paying = |change_sats: u64| {
            transaction(&[spent], &[(&script(9), 30_000), (&change, change_sats)])
        };
        let to = |address: Option<String>, sats: u64| TxIo {
            address,
            is_mine: false,
            ..side(sats, None)
        };
        let change_address = wallet.peek_address(Internal, 0).address.to_string();
        let mut settled = address(
            &paying(68_000),
            vec![side(100_000, Some(spent))],
            vec![to(None, 30_000), to(Some(change_address), 68_000)],
            &[],
        );
        settled.txs[0].height = Some(101);
        let total = |wallet: &bdk_wallet::Wallet| {
            let mut tally = Tally::default();
            tally.add_engine(wallet, whole(1, 10));
            tally.add_address(&receive_address(), &settled, whole(2, settled.tip_height));
            tally.held()
        };
        let settled = Held {
            total_sats: 68_000,
            pending: None,
        };
        mine(&mut wallet, &coin);
        assert_eq!(total(&wallet), settled);
        // Nor does it stay with the payment the wallet holds as pending,
        // which is not the one that confirmed.
        wallet.apply_unconfirmed_txs([(paying(69_000), 1_700_000_100)]);
        assert_eq!(total(&wallet), settled);

        // The same read by a wallet watched without its change keychain.
        let mut receiving = bdk_wallet::Wallet::create_single(EXTERNAL)
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        mine(&mut receiving, &coin);
        mine_at(&mut receiving, &paying(68_000), 11);
        assert_eq!(read([(&receiving, 2), (&wallet, 1)]), (68_000, None));
    }

    /// Another wallet, of keychains of its own.
    fn other_engine() -> bdk_wallet::Wallet {
        bdk_wallet::Wallet::create(
            EXTERNAL.replace("/0/*", "/2/*"),
            INTERNAL.replace("/1/*", "/3/*"),
        )
        .network(bdk_wallet::bitcoin::Network::Signet)
        .create_wallet_no_persist()
        .unwrap()
    }

    /// The total and what is pending of wallets, each with its last sync,
    /// whichever is read first.
    fn read(wallets: [(&bdk_wallet::Wallet, u64); 2]) -> (u64, Option<PendingTotal>) {
        let of = |wallets: [(&bdk_wallet::Wallet, u64); 2]| {
            let mut tally = Tally::default();
            for (wallet, at) in wallets {
                tally.add_engine(wallet, whole(at, 10));
            }
            let held = tally.held();
            (held.total_sats, held.pending)
        };
        let [first, second] = wallets;
        let said = of([first, second]);
        assert_eq!(said, of([second, first]), "the order tells nothing");
        said
    }

    /// A payment from one wallet to another, which only one of them has
    /// read: both ends move together, the amount, the change and the fee.
    /// So does the payment that replaces it, whichever wallet read that
    /// one, and nothing of the first stays.
    #[test]
    fn a_payment_between_two_wallets_moves_both_ends_at_once() {
        let (paying, paid) = (engine(), other_engine());
        let coin = transaction(
            &[nowhere(1, 0)],
            &[(&script_of(&paying, External), 100_000)],
        );
        let payment = |change_sats: u64| {
            transaction(
                &[OutPoint::new(coin.compute_txid(), 0)],
                &[
                    (&script_of(&paid, External), 90_000),
                    (&script_of(&paying, Internal), change_sats),
                ],
            )
        };
        let (first, raised) = (payment(9_000), payment(8_000));
        let reading = |mut wallet: bdk_wallet::Wallet, tx: &Transaction, mined: bool| {
            if mined {
                mine_at(&mut wallet, tx, 11);
            } else {
                wallet.apply_unconfirmed_txs([(tx.clone(), 1_700_000_100)]);
            }
            wallet
        };
        let holding = || {
            let mut wallet = engine();
            mine(&mut wallet, &coin);
            wallet
        };
        for mined in [false, true] {
            let out = |sats: u64| (!mined).then(|| moving(0, sats)).flatten();
            // The wallet paid alone has read it.
            let received = reading(other_engine(), &first, mined);
            assert_eq!(
                read([(&holding(), 1), (&received, 2)]),
                (99_000, out(1_000))
            );
            // One has read the replacement, the other still the first.
            let late = reading(holding(), &first, false);
            let received = reading(other_engine(), &raised, mined);
            assert_eq!(read([(&late, 1), (&received, 2)]), (98_000, out(2_000)));
            let late = reading(other_engine(), &first, false);
            let sent = reading(holding(), &raised, mined);
            assert_eq!(read([(&sent, 2), (&late, 1)]), (98_000, out(2_000)));
        }
    }

    /// Someone pays two wallets at once, then replaces the payment: only
    /// one of the two has read the second, and both stay paid.
    #[test]
    fn a_batch_replaced_still_pays_the_wallet_that_has_yet_to_read_it() {
        let (mut late, mut synced) = (engine(), other_engine());
        let paying = |back: u64| {
            transaction(
                &[nowhere(1, 0)],
                &[
                    (&script_of(&engine(), External), 50_000),
                    (&script_of(&other_engine(), External), 70_000),
                    (&script(9), back),
                ],
            )
        };
        late.apply_unconfirmed_txs([(paying(5_000), 1_700_000_100)]);
        synced.apply_unconfirmed_txs([(paying(4_000), 1_700_000_200)]);
        assert_eq!(
            read([(&late, 1), (&synced, 2)]),
            (120_000, moving(120_000, 0))
        );
    }

    /// A payment redirected from one wallet to another, each of which has
    /// read the one that pays it, while the wallet that pays has read
    /// neither: only the last one stands.
    #[test]
    fn a_payment_redirected_is_not_counted_at_both_ends() {
        let mut paying = engine();
        let mut first = other_engine();
        let mut then = bdk_wallet::Wallet::create_single(EXTERNAL.replace("/0/*", "/4/*"))
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        let coin = transaction(
            &[nowhere(1, 0)],
            &[(&script_of(&paying, External), 100_000)],
        );
        mine(&mut paying, &coin);
        let change = script_of(&paying, Internal);
        let to = |wallet: &bdk_wallet::Wallet, change_sats: u64| {
            transaction(
                &[OutPoint::new(coin.compute_txid(), 0)],
                &[
                    (&script_of(wallet, External), 50_000),
                    (&change, change_sats),
                ],
            )
        };
        let (sent, redirected) = (to(&first, 49_000), to(&then, 48_000));
        first.apply_unconfirmed_txs([(sent, 1_700_000_100)]);
        then.apply_unconfirmed_txs([(redirected, 1_700_000_200)]);
        let mut tally = Tally::default();
        tally.add_engine(&paying, whole(1, 10));
        tally.add_engine(&first, whole(2, 10));
        tally.add_engine(&then, whole(3, 10));
        assert_eq!(tally.held().total_sats, 98_000);
        assert_eq!(tally.held().pending, moving(0, 2_000));
    }

    /// Two payments in a row, the second out of the change of the first,
    /// and only the wallet the second one pays has read it: nothing says
    /// that its change comes from the coin the first wallet still holds.
    #[test]
    fn change_of_a_coin_nobody_has_read_is_not_counted_beside_what_it_was() {
        let (mut paying, mut paid) = (engine(), other_engine());
        let coin = transaction(
            &[nowhere(1, 0)],
            &[(&script_of(&paying, External), 1_000_000)],
        );
        mine(&mut paying, &coin);
        let change = script_of(&paying, Internal);
        let first = transaction(
            &[OutPoint::new(coin.compute_txid(), 0)],
            &[(&script(9), 300_000), (&change, 699_000)],
        );
        let then = transaction(
            &[OutPoint::new(first.compute_txid(), 1)],
            &[(&script_of(&paid, External), 50_000), (&change, 648_000)],
        );
        paid.apply_unconfirmed_txs([(then, 1_700_000_100)]);
        assert_eq!(
            read([(&paying, 1), (&paid, 2)]),
            (1_050_000, moving(50_000, 0))
        );
    }

    /// A receipt the network dropped: the wallet has synced since and no
    /// longer has it, one of its addresses watched alone still lists it.
    #[test]
    fn a_receipt_the_wallet_no_longer_finds_is_gone() {
        let mut wallet = engine();
        let _ = wallet.reveal_next_address(External);
        let receipt = transaction(&[nowhere(1, 0)], &[(&script_of(&wallet, External), 50_000)]);
        let coin = OutPoint::new(receipt.compute_txid(), 0);
        let late = address(
            &receipt,
            vec![],
            vec![TxIo {
                address: Some(receive_address()),
                ..side(50_000, None)
            }],
            &[(coin, 50_000)],
        );
        for (synced_at, total, pending) in [(2, 0, None), (0, 50_000, moving(50_000, 0))] {
            let mut tally = Tally::default();
            tally.add_engine(&wallet, whole(synced_at, 10));
            tally.add_address(&receive_address(), &late, whole(1, late.tip_height));
            assert_eq!(tally.held().total_sats, total);
            assert_eq!(tally.held().pending, pending);
        }
    }

    /// An address watched alone that its wallet has yet to hand out: the
    /// wallet knows it as its own, and no sync of it reads it. What the
    /// address holds stays, however late the wallet was read.
    #[test]
    fn a_coin_on_an_address_the_wallet_never_asked_for_stays() {
        let mut wallet = engine();
        let _ = wallet.reveal_next_address(External);
        let ahead = wallet.peek_address(External, 20);
        assert!(wallet.is_mine(ahead.script_pubkey()));
        let receipt = transaction(
            &[nowhere(1, 0)],
            &[(&ahead.script_pubkey().to_hex_string(), 50_000)],
        );
        let coin = OutPoint::new(receipt.compute_txid(), 0);
        let mut watch = address(
            &receipt,
            vec![],
            vec![TxIo {
                address: Some(ahead.address.to_string()),
                ..side(50_000, None)
            }],
            &[(coin, 50_000)],
        );
        for height in [None, Some(5)] {
            watch.txs[0].height = height;
            let mut tally = Tally::default();
            tally.add_address(&ahead.address.to_string(), &watch, whole(1, 10));
            tally.add_engine(&wallet, whole(2, 10));
            assert_eq!(tally.held().total_sats, 50_000);
        }
    }

    /// A payment out seen by one of two wallets of the same keys, while
    /// the other was being read: that one ended later and still holds the
    /// coin, which it may have read before the payment. It takes a sync
    /// begun since to say the payment is gone, and one that found the
    /// payment again later has the last word.
    #[test]
    fn only_a_sync_begun_since_takes_a_payment_back() {
        let (mut paying, mut holding) = (engine(), engine());
        let coin = transaction(
            &[nowhere(1, 0)],
            &[(&script_of(&paying, External), 100_000)],
        );
        let paid = transaction(
            &[OutPoint::new(coin.compute_txid(), 0)],
            &[
                (&script(9), 30_000),
                (&script_of(&paying, Internal), 69_000),
            ],
        );
        mine(&mut paying, &coin);
        mine(&mut holding, &coin);
        let seen = whole(1, 10);
        let read = |from: u64, to: u64| WholeRead {
            from,
            to,
            tip_height: 10,
        };
        paying.apply_unconfirmed_txs([(paid.clone(), seen.from)]);
        for (held, total) in [
            (read(seen.from - 60, seen.to + 60), 69_000),
            (read(seen.to + 1, seen.to + 60), 100_000),
        ] {
            let mut tally = Tally::default();
            tally.add_engine(&paying, seen);
            tally.add_engine(&holding, held);
            assert_eq!(tally.held().total_sats, total);
        }
        // Found by a sync of that script alone, after the other was read.
        paying.apply_unconfirmed_txs([(paid, seen.to + 90)]);
        let mut tally = Tally::default();
        tally.add_engine(&paying, seen);
        tally.add_engine(&holding, read(seen.to + 1, seen.to + 60));
        assert_eq!(tally.held().total_sats, 69_000);
    }

    /// An address whose older history was never loaded: another wallet
    /// paid it long ago, and the address has spent the coin since.
    #[test]
    fn an_old_coin_the_address_no_longer_holds_is_not_brought_back() {
        let mut paying = other_engine();
        let coin = transaction(
            &[nowhere(1, 0)],
            &[(&script_of(&paying, External), 101_000)],
        );
        let payment = transaction(
            &[OutPoint::new(coin.compute_txid(), 0)],
            &[
                (&script_of(&engine(), External), 40_000),
                (&script_of(&paying, Internal), 60_000),
            ],
        );
        mine(&mut paying, &coin);
        mine(&mut paying, &payment);
        let watch = AddressWatchState {
            tip_height: 200,
            truncated: true,
            ..Default::default()
        };
        // Synced before the other wallet all the same: it had read the
        // block by then.
        let mut tally = Tally::default();
        tally.add_engine(&paying, whole(2, 10));
        tally.add_address(&receive_address(), &watch, whole(1, watch.tip_height));
        assert_eq!(tally.held().total_sats, 60_000);
    }

    /// A payment out of a coin of the wallet and of a receipt the sender
    /// has replaced since: it can no longer confirm, and the coin is the
    /// wallet's again.
    #[test]
    fn a_coin_spent_beside_a_replaced_receipt_comes_back() {
        let (mut late, mut synced) = (engine(), engine());
        let ours = script_of(&late, External);
        let coin = transaction(&[nowhere(1, 0)], &[(&ours, 100_000)]);
        let receipt = transaction(&[nowhere(2, 0)], &[(&ours, 5_000)]);
        let instead = transaction(&[nowhere(2, 0)], &[(&ours, 4_000)]);
        let out = transaction(
            &[
                OutPoint::new(coin.compute_txid(), 0),
                OutPoint::new(receipt.compute_txid(), 0),
            ],
            &[(&script(9), 10_000), (&script_of(&late, Internal), 94_000)],
        );
        mine(&mut late, &coin);
        mine(&mut synced, &coin);
        late.apply_unconfirmed_txs([(receipt, 1_700_000_100), (out, 1_700_000_200)]);
        synced.apply_unconfirmed_txs([(instead, 1_700_000_300)]);
        assert_eq!(
            read([(&late, 1), (&synced, 2)]),
            (104_000, moving(4_000, 0))
        );
    }

    /// A wallet that has yet to sync, and its receive addresses watched
    /// alone, which saw it pay itself: what became of the coin counts, and
    /// the coin no longer does.
    #[test]
    fn a_coin_and_what_it_became_are_not_both_counted() {
        let mut wallet = engine();
        let ours = script_of(&wallet, External);
        let coin = transaction(&[nowhere(1, 0)], &[(&ours, 100_000)]);
        let itself = transaction(&[OutPoint::new(coin.compute_txid(), 0)], &[(&ours, 99_000)]);
        mine(&mut wallet, &coin);
        for mined in [true, false] {
            let mut receiving = bdk_wallet::Wallet::create_single(EXTERNAL)
                .network(bdk_wallet::bitcoin::Network::Signet)
                .create_wallet_no_persist()
                .unwrap();
            mine(&mut receiving, &coin);
            if mined {
                mine_at(&mut receiving, &itself, 11);
            } else {
                receiving.apply_unconfirmed_txs([(itself.clone(), 1_700_000_100)]);
            }
            let pending = (!mined).then(|| moving(0, 1_000)).flatten();
            assert_eq!(read([(&wallet, 1), (&receiving, 2)]), (99_000, pending));
        }
    }

    /// A spend in a block stands, whichever synced last, unless the other
    /// has read past that block and still holds the coin: the block was
    /// replaced. One out of a block stands unless the other has the coin
    /// since.
    #[test]
    fn a_spend_goes_by_its_block_then_by_the_last_sync() {
        let ours = script_of(&engine(), External);
        let coin = transaction(&[nowhere(1, 0)], &[(&ours, 100_000)]);
        let spent = OutPoint::new(coin.compute_txid(), 0);
        let paid = transaction(&[spent], &[(&script(9), 99_000)]);
        let holding = address(
            &coin,
            vec![],
            vec![side(100_000, None)],
            &[(spent, 100_000)],
        );
        for (height, held_at, tip, total) in [
            (Some(101), 1, 100, 0),
            (Some(101), 3, 100, 0),
            (Some(101), 3, 102, 100_000),
            (None, 1, 100, 0),
            (None, 3, 100, 100_000),
        ] {
            let holding = AddressWatchState {
                tip_height: tip,
                ..holding.clone()
            };
            let mut paying = address(&paid, vec![side(100_000, Some(spent))], vec![], &[]);
            paying.txs[0].height = height;
            let mut tally = Tally::default();
            tally.add_address(
                &receive_address(),
                &holding,
                whole(held_at, holding.tip_height),
            );
            tally.add_address(&receive_address(), &paying, whole(2, paying.tip_height));
            assert_eq!(
                tally.held().total_sats,
                total,
                "{height:?}, held at {held_at} up to {tip}"
            );
        }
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
        tally.add_address(&receive_address(), &watch, whole(1, watch.tip_height));
        assert_eq!(tally.held().total_sats, 69_000);
        assert_eq!(tally.held().pending, moving(0, 31_000));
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
                tally.add_engine(&wallet, whole(1, 10));
            }
            tally.add_address(&receive_address(), &late, whole(1, late.tip_height));
            if !engine_first {
                tally.add_engine(&wallet, whole(1, 10));
            }
            assert_eq!(tally.held().total_sats, 50_000);
            assert_eq!(tally.held().pending, None);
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
                tally.add_engine(&wallet, whole(1, 10));
            }
            tally.add_address(&receive_address(), &wrong, whole(1, wrong.tip_height));
            if !engine_first {
                tally.add_engine(&wallet, whole(1, 10));
            }
            assert_eq!(tally.held().total_sats, 50_000);
            assert_eq!(tally.held().pending, moving(50_000, 0));
        }
    }
}
