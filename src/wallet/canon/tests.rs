use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use bdk_wallet::Update;
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::{ScriptBuf, Transaction};
use bdk_wallet::chain::{ConfirmationBlockTime, TxUpdate};

use super::*;
use crate::network::Network;
use crate::store::WholeRead;
use crate::testkit::{EXTERNAL, new_wallet, nowhere, script, transaction};
use crate::wallet::tally::Tally;
use crate::wallet::views;

thread_local! {
    static STEPS: Cell<usize> = const { Cell::new(0) };
}

/// Notes `steps` more blocks of a chain read, or looked up.
pub(super) fn count(steps: usize) {
    STEPS.set(STEPS.get() + steps);
}

/// Numbers that look drawn and are the same at each run (SplitMix64).
struct Dice(u64);

impl Dice {
    fn below(&mut self, sides: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((mixed ^ (mixed >> 31)) % sides as u64) as usize
    }

    fn pick<T: Clone>(&mut self, among: &[T]) -> T {
        among[self.below(among.len())].clone()
    }
}

/// The block at `height` of the chain numbered `fork`.
fn block(height: u32, fork: u8) -> BlockId {
    let mut hash = [fork; 32];
    hash[..4].copy_from_slice(&height.to_le_bytes());
    BlockId {
        height,
        hash: BlockHash::from_byte_array(hash),
    }
}

fn in_block(block_id: BlockId) -> ConfirmationBlockTime {
    ConfirmationBlockTime {
        block_id,
        confirmation_time: 1_700_000_000 + u64::from(block_id.height),
    }
}

/// The chain of `wallet`, lowest block first.
fn chain_of(wallet: &Wallet) -> Vec<BlockId> {
    let mut blocks: Vec<BlockId> = wallet.checkpoints().map(|held| held.block_id()).collect();
    blocks.reverse();
    blocks
}

/// A wallet whose history is drawn: payments, spends, change, rewards
/// and transactions of others, in a block of its chain, in one it does
/// not hold, in the mempool or dropped from it, coins spent twice, and a
/// chain that grows and is replaced.
struct Drawn {
    dice: Dice,
    wallet: Wallet,
    txs: Vec<Transaction>,
    fork: u8,
    clock: u64,
}

impl Drawn {
    fn new(seed: u64) -> Self {
        let wallet = if seed.is_multiple_of(4) {
            Wallet::create_single(EXTERNAL)
                .network(bdk_wallet::bitcoin::Network::Signet)
                .create_wallet_no_persist()
                .unwrap()
        } else {
            new_wallet()
        };
        Self {
            dice: Dice(seed),
            wallet,
            txs: Vec::new(),
            fork: 1,
            clock: 1_700_000_000,
        }
    }

    fn script(&mut self) -> String {
        let index = self.dice.below(6) as u32;
        let keychain = match self.dice.below(5) {
            0 => return script(index as u8),
            1 | 2 => KeychainKind::Internal,
            _ => KeychainKind::External,
        };
        let address = self.wallet.peek_address(keychain, index);
        address.script_pubkey().to_hex_string()
    }

    fn coin(&mut self) -> OutPoint {
        if self.txs.is_empty() || self.dice.below(3) == 0 {
            return nowhere(self.dice.below(200) as u8, self.dice.below(3) as u32);
        }
        // Any output drawn before, spent already or not.
        let from = self.dice.pick(&self.txs);
        let vout = self.dice.below(from.output.len()) as u32;
        OutPoint::new(from.compute_txid(), vout)
    }

    fn transaction(&mut self) -> Transaction {
        let inputs: BTreeSet<OutPoint> = if self.dice.below(6) == 0 {
            BTreeSet::from([OutPoint::null()])
        } else {
            (0..=self.dice.below(3)).map(|_| self.coin()).collect()
        };
        let inputs: Vec<OutPoint> = inputs.into_iter().collect();
        let outputs: Vec<(String, u64)> = (0..=self.dice.below(3))
            .map(|_| (self.script(), 1_000 + self.dice.below(1_000_000) as u64))
            .collect();
        let outputs: Vec<(&str, u64)> = outputs
            .iter()
            .map(|(script, sats)| (script.as_str(), *sats))
            .collect();
        transaction(&inputs, &outputs)
    }

    /// A block a confirmation may name: of the chain, of another one, at
    /// a height the chain holds no block at, or above its tip.
    fn anchor(&mut self) -> ConfirmationBlockTime {
        let chain = chain_of(&self.wallet);
        let tip = chain[chain.len() - 1].height;
        in_block(match self.dice.below(8) {
            0 => block(self.dice.pick(&chain).height, 200),
            1 => block(tip + 1 + self.dice.below(5) as u32, self.fork),
            2 => block(self.dice.below(tip as usize + 1) as u32, self.fork),
            _ => self.dice.pick(&chain),
        })
    }

    /// Where `tx` was found.
    fn place(&mut self, tx: &Transaction, update: &mut TxUpdate<ConfirmationBlockTime>) {
        let txid = tx.compute_txid();
        self.clock += 1;
        let drawn = self.dice.below(8);
        if drawn < 5 || tx.is_coinbase() {
            for _ in 0..=self.dice.below(2) {
                update.anchors.insert((self.anchor(), txid));
            }
        }
        // A reward is never seen in the mempool.
        if drawn >= 4 && !tx.is_coinbase() {
            update.seen_ats.insert((txid, self.clock));
        }
        if self.dice.below(6) == 0 {
            update
                .evicted_ats
                .insert((txid, self.clock - 1 + self.dice.below(3) as u64));
        }
    }

    /// One more update of the wallet.
    fn step(&mut self) {
        let mut update = Update::default();
        let mut chain = chain_of(&self.wallet);
        let tip = chain[chain.len() - 1].height;
        match self.dice.below(6) {
            0 | 1 => {
                let mut height = tip;
                for _ in 0..=self.dice.below(4) {
                    height += 1 + self.dice.pick(&[0, 0, 0, 2, 120]);
                    chain.push(block(height, self.fork));
                }
                update.chain = CheckPoint::from_block_ids(chain).ok();
            }
            2 if chain.len() > 1 => {
                // The chain from one of its blocks on, replaced.
                self.fork += 1;
                let from = 1 + self.dice.below(chain.len() - 1);
                let height = chain[from].height;
                chain.truncate(from);
                chain.push(block(height, self.fork));
                if self.dice.below(2) == 0 {
                    chain.push(block(height + 1, self.fork));
                }
                update.chain = CheckPoint::from_block_ids(chain).ok();
            }
            3 if !self.txs.is_empty() => {
                // One already held, found elsewhere.
                let tx = self.dice.pick(&self.txs);
                self.place(&tx, &mut update.tx_update);
            }
            _ => {
                for _ in 0..=self.dice.below(3) {
                    let tx = self.transaction();
                    self.place(&tx, &mut update.tx_update);
                    update.tx_update.txs.push(tx.clone().into());
                    self.txs.push(tx);
                }
            }
        }
        self.wallet.apply_update(update).unwrap();
    }

    /// What makes the present state worth comparing.
    fn cases(&self, cases: &mut BTreeMap<&'static str, usize>) {
        let wallet = &self.wallet;
        let graph = wallet.tx_graph();
        let chain = chain_of(wallet);
        let tip = chain[chain.len() - 1].height;
        let mut met = |case: &'static str, times: usize| {
            if times > 0 {
                *cases.entry(case).or_default() += 1;
            }
        };
        met("one block", usize::from(chain.len() == 1));
        let anchors = || graph.all_anchors().values().flatten();
        let held = |anchor: &&ConfirmationBlockTime| chain.contains(&anchor.block_id);
        met(
            "anchor off the chain",
            anchors().filter(|a| !held(a)).count(),
        );
        met(
            "anchor above the tip",
            anchors().filter(|a| a.block_id.height > tip).count(),
        );
        for tx in wallet.transactions() {
            match tx.chain_position {
                ChainPosition::Confirmed { transitively, .. } => {
                    met("confirmed", 1);
                    met("confirmed by a spend", transitively.iter().count());
                }
                ChainPosition::Unconfirmed { last_seen, .. } => {
                    met("in the mempool", last_seen.iter().count());
                    met("out of its block", usize::from(last_seen.is_none()));
                }
            }
        }
        let canonical: HashSet<Txid> = graph
            .list_canonical_txs(
                wallet.local_chain(),
                wallet.local_chain().tip().block_id(),
                CanonicalizationParams::default(),
            )
            .map(|tx| tx.tx_node.txid)
            .collect();
        for tx in graph.full_txs().filter(|tx| !canonical.contains(&tx.txid)) {
            let mut rivals = graph.direct_conflicts(&tx.tx).map(|(_, txid)| txid);
            met(
                "replaced",
                usize::from(rivals.any(|txid| canonical.contains(&txid))),
            );
            met("evicted", graph.get_last_evicted(tx.txid).iter().count());
        }
        met(
            "none of the wallet's",
            canonical.len() - wallet.transactions().count(),
        );
        let balance = wallet.balance();
        met("immature", balance.immature.to_sat() as usize);
        met("spendable", balance.confirmed.to_sat() as usize);
        met("change pending", balance.trusted_pending.to_sat() as usize);
        met(
            "payment pending",
            balance.untrusted_pending.to_sat() as usize,
        );
        met(
            "spent",
            wallet
                .list_output()
                .filter(|output| output.is_spent)
                .count(),
        );
    }
}

/// Every answer, against the one of the engine, order included.
fn assert_same(wallet: &Wallet, seed: u64) {
    let canon = Canon::of(wallet);
    assert_eq!(
        canon.transactions().cloned().collect::<Vec<_>>(),
        wallet.transactions().collect::<Vec<_>>(),
        "transactions, seed {seed}"
    );
    assert_eq!(
        canon.outputs().collect::<Vec<_>>(),
        wallet.list_output().collect::<Vec<_>>(),
        "outputs, seed {seed}"
    );
    assert_eq!(
        canon.unspent().collect::<Vec<_>>(),
        wallet.list_unspent().collect::<Vec<_>>(),
        "unspent, seed {seed}"
    );
    assert_eq!(canon.balance(), wallet.balance(), "balance, seed {seed}");
    let held = wallet.tx_graph().full_txs().map(|tx| tx.txid);
    for txid in held.chain([nowhere(250, 0).txid]) {
        assert_eq!(
            canon.get(txid).cloned(),
            wallet.get_tx(txid),
            "{txid}, seed {seed}"
        );
    }
}

#[test]
fn the_answers_are_those_of_the_engine() {
    let mut cases = BTreeMap::new();
    for seed in 0..120 {
        let mut drawn = Drawn::new(seed);
        assert_same(&drawn.wallet, seed);
        for _ in 0..14 {
            drawn.step();
            drawn.cases(&mut cases);
            assert_same(&drawn.wallet, seed);
        }
    }
    // The draw reaches what the comparison is for, and not once by luck.
    for case in [
        "one block",
        "anchor off the chain",
        "anchor above the tip",
        "confirmed",
        "confirmed by a spend",
        "in the mempool",
        "out of its block",
        "replaced",
        "evicted",
        "none of the wallet's",
        "immature",
        "spendable",
        "change pending",
        "payment pending",
        "spent",
    ] {
        let times = cases.get(case).copied().unwrap_or_default();
        assert!(times >= 50, "{case}: met {times} times");
    }
}

/// A block is in the chain, out of it or unknown as the engine says,
/// under its tip, a block below, or one it does not hold.
#[test]
fn a_block_is_placed_as_the_engine_places_it() {
    for seed in 0..50 {
        let mut drawn = Drawn::new(seed);
        for _ in 0..14 {
            drawn.step();
        }
        let chain = drawn.wallet.local_chain();
        let blocks = Blocks::below(chain.tip());
        assert_eq!(blocks.get_chain_tip(), chain.get_chain_tip());
        let held = chain_of(&drawn.wallet);
        let around: Vec<BlockId> = held
            .iter()
            .flat_map(|held| [*held, block(held.height, 200), block(held.height + 1, 200)])
            .collect();
        for tip in &around {
            for block in &around {
                assert_eq!(
                    blocks.is_block_in_chain(*block, *tip),
                    chain.is_block_in_chain(*block, *tip),
                    "{block:?} under {tip:?}, seed {seed}"
                );
            }
        }
    }
}

/// A wallet paid `payments` times, each in a block of its own.
fn paid(payments: u32) -> Wallet {
    let mut wallet = new_wallet();
    let mut update = Update::default();
    let genesis = wallet.latest_checkpoint().block_id();
    let blocks = (1..=payments).map(|height| block(height, 1));
    update.chain = CheckPoint::from_block_ids(std::iter::once(genesis).chain(blocks)).ok();
    for nth in 1..=payments {
        let to = wallet
            .peek_address(KeychainKind::External, nth % 20)
            .script_pubkey()
            .to_hex_string();
        let tx = transaction(&[nowhere(1, nth)], &[(&to, 1_000)]);
        let anchor = in_block(block(nth, 1));
        update.tx_update.anchors.insert((anchor, tx.compute_txid()));
        update.tx_update.txs.push(tx.into());
    }
    wallet.apply_update(update).unwrap();
    wallet
}

/// The blocks read to answer are as many as the history is long: twice
/// the history, twice the blocks at most, where a walk of the chain for
/// each transaction reads four times as many.
#[test]
fn a_read_costs_what_the_history_is_long() {
    type Read = fn(&Wallet);
    let reads: [(&str, Read); 16] = [
        ("balance", |w| assert!(views::balance(w).total > 0)),
        ("summaries", |w| drop(views::tx_summaries(&Canon::of(w)))),
        ("known", |w| drop(views::known(w))),
        ("watch", |w| {
            drop(views::watch_scripts(w, 20, &Default::default(), 1_000));
        }),
        ("holds coins", |w| assert!(views::holds_coins(w))),
        ("histories", |w| {
            drop(views::electrum_histories(
                w,
                &scripts(w),
                &Default::default(),
            ));
        }),
        ("held", |w| drop(views::held(w, &scripts(w)))),
        ("pending scripts", |w| drop(views::pending_scripts(w))),
        ("recheck", |w| {
            drop(views::recheck(w, &[nowhere(250, 0).txid.to_string()], None));
        }),
        ("has pending", |w| assert!(!views::has_pending(w))),
        ("moves", |w| drop(views::moves(w, &views::known(w)))),
        ("detail", |w| {
            let txid = Canon::of(w).transactions().next().unwrap().tx_node.txid;
            views::tx_detail(w, Network::Signet, &txid.to_string()).unwrap();
        }),
        ("utxos", |w| drop(views::utxos(w, Network::Signet))),
        ("coins", |w| {
            let canon = Canon::of(w);
            drop((views::coins(&canon), views::coins_leaving(&canon)));
        }),
        ("addresses", |w| drop(views::address_list(w))),
        ("total", |w| {
            let mut tally = Tally::default();
            tally.add_engine(w, WholeRead::default());
            tally.held();
        }),
    ];
    let (short, long) = (paid(150), paid(300));
    for (name, read) in reads {
        let steps = |wallet: &Wallet| {
            STEPS.set(0);
            read(wallet);
            STEPS.get()
        };
        let (few, many) = (steps(&short), steps(&long));
        assert!(few >= 150, "{name} read {few} blocks");
        assert!(many <= 2 * few, "{name}: {few} blocks, then {many}");
    }
}

/// The scripts [`paid`] pays.
fn scripts(wallet: &Wallet) -> Vec<ScriptBuf> {
    (0..20)
        .map(|index| wallet.peek_address(KeychainKind::External, index))
        .map(|address| address.script_pubkey())
        .collect()
}
