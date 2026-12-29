//! Syncs of a watched address, the same transactions on a server of each
//! protocol: a server behind the wallet, spends the server leaves off its
//! lists, histories cut short.

use std::collections::HashSet;

use bdk_wallet::bitcoin::{OutPoint, Transaction, Txid};
use serde_json::json;

use crate::error::CoreResult;
use crate::input::parse_input;
use crate::manager::WalletManager;
use crate::manager::tests::support::manager;
use crate::network::Network;
use crate::testkit::{
    ADDRESS, ADDRESS_SCRIPT, FakeElectrum, FakeMempool, esplora_listed, nowhere, script,
    transaction,
};
use crate::wallet::AddressTx;
use crate::wallet::snapshot::{SyncReport, TxIo, WalletSnapshot};

/// A transaction and the height of its block.
type Mined = (Transaction, Option<u32>);

/// Two servers that watch the same address.
struct Servers {
    electrum: FakeElectrum,
    esplora: FakeMempool,
}

impl Servers {
    async fn start() -> Self {
        Servers {
            electrum: FakeElectrum::start().await,
            esplora: FakeMempool::start(false, 0).await,
        }
    }

    /// The chain at `tip`, and all the address has: its confirmed
    /// transactions, oldest first, then the unconfirmed ones in the order
    /// the servers list them.
    fn show(&self, tip: u32, txs: &[Mined]) {
        let paid = |coin: &OutPoint| {
            let (tx, height) = txs.iter().find(|(tx, _)| tx.compute_txid() == coin.txid)?;
            let out = tx.output.get(coin.vout as usize)?;
            Some((
                out.script_pubkey.to_hex_string(),
                out.value.to_sat(),
                *height,
            ))
        };
        let spent: HashSet<OutPoint> = txs
            .iter()
            .flat_map(|(tx, _)| tx.input.iter().map(|input| input.previous_output))
            .collect();
        let coins: Vec<(Txid, u32, i64, u64)> = txs
            .iter()
            .flat_map(|(tx, _)| (0..tx.output.len()).map(|at| (tx.compute_txid(), at as u32)))
            .filter(|(txid, vout)| !spent.contains(&OutPoint::new(*txid, *vout)))
            .filter_map(|(txid, vout)| {
                let (script, value, height) = paid(&OutPoint::new(txid, vout))?;
                let height = height.map_or(0, i64::from);
                (script == ADDRESS_SCRIPT).then_some((txid, vout, height, value))
            })
            .collect();
        for (tx, _) in txs {
            self.electrum.add_tx(tx);
        }
        let history: Vec<(Txid, i64)> = txs
            .iter()
            .map(|(tx, height)| (tx.compute_txid(), height.map_or(0, i64::from)))
            .collect();
        self.electrum.set_history(ADDRESS_SCRIPT, &history);
        self.electrum.set_unspent(ADDRESS_SCRIPT, &coins);
        self.electrum.state.lock().unwrap().height = tip;

        let listed = |(tx, height): &Mined| {
            esplora_listed(tx, *height, |coin| {
                Some(paid(coin).map_or((script(8), 0), |(script, value, _)| (script, value)))
            })
        };
        let mut state = self.esplora.state.lock().unwrap();
        state.tip = tip;
        state.address_txs = txs
            .iter()
            .filter(|(_, height)| height.is_none())
            .chain(txs.iter().rev().filter(|(_, height)| height.is_some()))
            .map(listed)
            .collect();
        state.utxos = coins
            .iter()
            .map(|(txid, vout, height, value)| {
                let status = match height {
                    0 => json!({ "confirmed": false }),
                    height => json!({ "confirmed": true, "block_height": height }),
                };
                json!({ "txid": txid.to_string(), "vout": vout, "value": value, "status": status })
            })
            .collect();
        state.outspends = txs
            .iter()
            .flat_map(|mined| {
                mined.0.input.iter().map(|input| {
                    let coin = input.previous_output;
                    (
                        format!("{}/outspend/{}", coin.txid, coin.vout),
                        listed(mined),
                    )
                })
            })
            .collect();
    }

    /// The address watched on each server, synced once.
    async fn wallets(&self) -> Vec<Wallet> {
        let mut wallets = Vec::new();
        for (protocol, backend) in [
            ("Electrum", self.electrum.backend()),
            ("Esplora", self.esplora.backend()),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let manager = manager(dir.path()).await;
            manager.set_backend(Network::Signet, backend).await.unwrap();
            let input = parse_input(ADDRESS).unwrap();
            let wallet = manager
                .add_wallet("Watch", &input, Network::Signet)
                .await
                .unwrap();
            manager.sync_wallet(&wallet.id).await.unwrap();
            wallets.push(Wallet {
                protocol,
                manager,
                id: wallet.id,
                _dir: dir,
            });
        }
        wallets
    }
}

struct Wallet {
    protocol: &'static str,
    manager: WalletManager,
    id: String,
    _dir: tempfile::TempDir,
}

impl Wallet {
    async fn sync(&self) -> CoreResult<SyncReport> {
        self.manager.sync_wallet(&self.id).await
    }

    async fn shown(&self) -> WalletSnapshot {
        self.manager.wallet_snapshot(&self.id).await.unwrap()
    }

    /// The list as a round that stopped at the `at`th leaves it, then
    /// changed by `edit`.
    async fn stops_after(&self, at: usize, edit: impl FnOnce(&mut Vec<AddressTx>)) {
        let mut state = self.manager.state.lock().await;
        let record = crate::manager::find_record_mut(&mut state.payload, &self.id).unwrap();
        let watch = record.address_state.as_mut().unwrap();
        watch.txs.truncate(at);
        watch.history_cursor = Some(watch.txs[at - 1].txid.clone());
        watch.truncated = true;
        edit(&mut watch.txs);
    }
}

/// A payment to the address, of its own for each `n`.
fn payment(n: u32, sats: u64) -> Transaction {
    transaction(&[nowhere(0xee, n)], &[(ADDRESS_SCRIPT, sats)])
}

/// A server two blocks below a payment the wallet holds, that does not
/// have it or has it waiting for a block, is behind: the sync fails and
/// says so, and the payment stays.
#[tokio::test]
async fn a_server_behind_a_payment_does_not_take_it_back() {
    let servers = Servers::start().await;
    let (old, new) = (payment(1, 10_000), payment(2, 50_000));
    servers.show(500, &[(old.clone(), Some(490)), (new.clone(), Some(500))]);
    for wallet in servers.wallets().await {
        let before = wallet.shown().await;
        assert_eq!(before.balance.confirmed, 60_000, "{}", wallet.protocol);
        for behind in [vec![], vec![(new.clone(), None)]] {
            let mined = [vec![(old.clone(), Some(490))], behind].concat();
            servers.show(498, &mined);
            let error = wallet.sync().await.unwrap_err().to_string();
            assert!(error.contains(crate::chain::BEHIND), "{error}");
            let after = wallet.shown().await;
            assert_eq!(after.balance, before.balance, "{}", wallet.protocol);
            assert_eq!(after.txs.len(), 2);
            assert!(after.meta.last_failure.is_some());
        }
        servers.show(500, &[(old.clone(), Some(490)), (new.clone(), Some(500))]);
        wallet.sync().await.unwrap();
    }
}

/// A chain that replaced the last blocks is followed: once as high as the
/// payment was, whatever became of it, or before, when it holds the
/// payment in another block.
#[tokio::test]
async fn a_payment_a_reorganisation_moved_follows_it() {
    let servers = Servers::start().await;
    let (old, new) = (payment(1, 10_000), payment(2, 50_000));
    let was = [(old.clone(), Some(490)), (new.clone(), Some(500))];
    servers.show(500, &was);
    for wallet in servers.wallets().await {
        for (tip, height, confirmed, total) in [
            (499, Some(498), 60_000, 60_000),
            (500, None, 10_000, 60_000),
        ] {
            servers.show(500, &was);
            wallet.sync().await.unwrap();
            servers.show(tip, &[(old.clone(), Some(490)), (new.clone(), height)]);
            let balance = wallet.sync().await.unwrap().balance;
            assert_eq!(
                (balance.confirmed, balance.total),
                (confirmed, total),
                "{} {tip}",
                wallet.protocol
            );
        }
        servers.show(500, &[(old.clone(), Some(490))]);
        assert_eq!(wallet.sync().await.unwrap().balance.total, 10_000);
    }
}

/// A spend waiting behind more unconfirmed payments than a server lists,
/// or than a round reads, is listed all the same, at every sync, and goes
/// into its block with the others.
#[tokio::test]
async fn a_spend_waiting_behind_many_payments_is_listed() {
    let servers = Servers::start().await;
    let held = payment(1, 50_000);
    servers.show(500, &[(held.clone(), Some(490))]);
    let wallets = servers.wallets().await;
    let spend = transaction(
        &[OutPoint::new(held.compute_txid(), 0)],
        &[(&script(9), 49_000)],
    );
    let mut txs = vec![(held, Some(490))];
    txs.extend((10..70).map(|n| (payment(n, 1_000), None)));
    txs.push((spend.clone(), None));
    servers.show(500, &txs);
    for wallet in &wallets {
        for _ in 0..2 {
            assert_eq!(wallet.sync().await.unwrap().balance.total, 60_000);
            let shown = wallet.shown().await;
            let listed: Vec<i64> = shown
                .txs
                .iter()
                .filter(|tx| tx.txid == spend.compute_txid().to_string())
                .map(|tx| tx.net_sats)
                .collect();
            assert_eq!(listed, [-50_000], "{}", wallet.protocol);
        }
    }
    let mined: Vec<Mined> = txs
        .into_iter()
        .map(|(tx, height)| (tx, height.or(Some(501))))
        .collect();
    servers.show(501, &mined);
    for wallet in &wallets {
        assert_eq!(wallet.sync().await.unwrap().balance.confirmed, 60_000);
        assert_eq!(wallet.shown().await.txs.len(), 62, "{}", wallet.protocol);
    }
}

/// A server that stops listing before the end of the history it counts
/// does not make the list whole: "load older" fails, as a sync does, and
/// may be asked again.
#[tokio::test]
async fn a_history_cut_short_is_never_said_whole() {
    let servers = Servers::start().await;
    let paid: Vec<Mined> = (0..60)
        .map(|n| (payment(n, 1_000), Some(400 + n)))
        .collect();
    servers.show(500, &paid);
    let wallet = servers.wallets().await.remove(1);
    // The list as a round that stopped at the fortieth leaves it.
    let mut state = wallet.manager.state.lock().await;
    let record = crate::manager::find_record_mut(&mut state.payload, &wallet.id).unwrap();
    let watch = record.address_state.as_mut().unwrap();
    watch.txs.truncate(40);
    watch.history_cursor = Some(watch.txs[39].txid.clone());
    watch.truncated = true;
    drop(state);
    let listed = async || {
        let shown = wallet.shown().await;
        assert_eq!(shown.balance.total, 60_000);
        (shown.txs.len(), shown.truncated)
    };
    let stops_at = |at: Option<usize>| servers.esplora.state.lock().unwrap().listed_up_to = at;
    let load = async || wallet.manager.load_more_history(&wallet.id).await;
    assert_eq!(listed().await, (40, true));

    // Nothing below.
    stops_at(Some(40));
    let error = load().await.unwrap_err().to_string();
    assert!(error.contains(crate::chain::CUT_SHORT), "{error}");
    let error = wallet.sync().await.unwrap_err().to_string();
    assert!(error.contains(crate::chain::CUT_SHORT), "{error}");
    assert_eq!(listed().await, (40, true));

    // Some of it: what came is kept, the rest is still to read.
    stops_at(Some(50));
    assert_eq!(load().await.unwrap(), 10);
    assert_eq!(listed().await, (50, true));

    stops_at(None);
    assert_eq!(load().await.unwrap(), 10);
    assert_eq!(listed().await, (60, false));
    wallet.sync().await.unwrap();
    assert_eq!(listed().await, (60, false));
}

/// Payments confirmed since the last sync are no gap in the older history:
/// "load older" keeps all it reads and says the list is whole, and the
/// next sync adds them.
#[tokio::test]
async fn older_history_loads_whole_under_newer_payments() {
    let servers = Servers::start().await;
    let mut paid: Vec<Mined> = (0..60)
        .map(|n| (payment(n, 1_000), Some(400 + n / 2)))
        .collect();
    servers.show(500, &paid);
    let wallets = servers.wallets().await;
    paid.extend((100..102).map(|n| (payment(n, 1_000), Some(501))));
    servers.show(501, &paid);
    for wallet in &wallets {
        // The newest of the list, in the block of the next one, was not
        // proven.
        wallet.stops_after(40, |txs| txs[0].height = None).await;
        let listed = async || {
            let shown = wallet.shown().await;
            (shown.txs.len(), shown.truncated)
        };
        let added = wallet.manager.load_more_history(&wallet.id).await;
        assert_eq!(added.unwrap(), 20, "{}", wallet.protocol);
        assert_eq!(listed().await, (60, false), "{}", wallet.protocol);
        wallet.sync().await.unwrap();
        assert_eq!(listed().await, (62, false), "{}", wallet.protocol);
    }
}

/// A payment missing from the middle of the list is still to read, however
/// many wait for a block or are newer than the list.
#[tokio::test]
async fn a_gap_is_told_from_waiting_and_newer_payments() {
    let servers = Servers::start().await;
    let mut txs: Vec<Mined> = (0..60)
        .map(|n| (payment(n, 1_000), Some(400 + n / 2)))
        .collect();
    txs.extend((100..103).map(|n| (payment(n, 1_000), None)));
    servers.show(500, &txs);
    let wallets = servers.wallets().await;
    txs.push((payment(200, 1_000), Some(501)));
    servers.show(501, &txs);
    for wallet in &wallets {
        wallet
            .stops_after(40, |txs| {
                // Under the three that wait, the second of the newest
                // block was not proven.
                txs[4].height = None;
                txs.remove(20);
            })
            .await;
        wallet.manager.load_more_history(&wallet.id).await.unwrap();
        assert!(wallet.shown().await.truncated, "{}", wallet.protocol);
        wallet.sync().await.unwrap();
        let shown = wallet.shown().await;
        assert_eq!(shown.txs.len(), 64, "{}", wallet.protocol);
        assert!(!shown.truncated, "{}", wallet.protocol);
    }
}

/// A spend an earlier version kept without the coin it spends, and so as a
/// payment received, is read again at the next sync, wherever it stands in
/// the list, and listed once.
#[tokio::test]
async fn a_spend_kept_without_its_coin_is_read_again() {
    let servers = Servers::start().await;
    let coin = payment(900, 50_000);
    let spend = transaction(
        &[OutPoint::new(coin.compute_txid(), 0)],
        &[(&script(9), 20_000), (ADDRESS_SCRIPT, 29_000)],
    );
    let mut txs: Vec<Mined> = vec![(coin, Some(390)), (spend.clone(), Some(391))];
    txs.extend((0..60).map(|n| (payment(n, 1_000), Some(400 + n))));
    let waiting = (100..160).map(|n| (payment(n, 1_000), None));
    let crowded: Vec<Mined> = txs.iter().cloned().chain(waiting).collect();
    let txid = spend.compute_txid().to_string();
    for (shown, total) in [(&txs, 89_000), (&crowded, 149_000)] {
        servers.show(500, &txs);
        for wallet in servers.wallets().await {
            let mut state = wallet.manager.state.lock().await;
            let record = crate::manager::find_record_mut(&mut state.payload, &wallet.id).unwrap();
            let watch = record.address_state.as_mut().unwrap();
            let line = watch.txs.iter_mut().find(|tx| tx.txid == txid).unwrap();
            line.net_sats = 29_000;
            line.fee_sats = None;
            line.inputs = vec![TxIo::default()];
            drop(state);
            servers.show(500, shown);
            assert_eq!(wallet.sync().await.unwrap().balance.total, total);
            let after = wallet.shown().await;
            let lines: Vec<(i64, bool)> = after
                .txs
                .iter()
                .filter(|tx| tx.txid == txid)
                .map(|tx| (tx.net_sats, tx.confirmations > 0))
                .collect();
            assert_eq!(lines, [(-21_000, true)], "{} {total}", wallet.protocol);
            servers.show(500, &txs);
        }
    }
}
