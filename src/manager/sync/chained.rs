//! Spends chained between two syncs: a coin spent, then its change, then
//! the change of that, on another device. The first sync that comes reads
//! them all, whatever the protocol, and asks for nothing more when there
//! is nothing new. And a spend a server leaves off a list too long.

use bdk_wallet::KeychainKind;
use bdk_wallet::bitcoin::{OutPoint, Transaction, Txid};
use serde_json::Value;

use crate::input::parse_input;
use crate::manager::WalletManager;
use crate::manager::tests::support::{MULTIPATH, manager};
use crate::network::Network;
use crate::testkit::{
    FakeElectrum, FakeMempool, esplora_listed, new_wallet, nowhere, script, transaction,
};
use crate::wallet::snapshot::SyncReport;

/// The tip of both servers.
const TIP: u32 = 200;
/// What each spend pays someone, and its fee.
const PAID: u64 = 20_000;
const FEE: u64 = 1_000;

/// The change script of the wallet at `index`, in hex.
fn change(index: u32) -> String {
    ours(KeychainKind::Internal, index)
}

fn ours(keychain: KeychainKind, index: u32) -> String {
    new_wallet()
        .peek_address(keychain, index)
        .script_pubkey()
        .to_hex_string()
}

/// `count` spends in a row from `coin`, of `value` sats: each pays
/// [`PAID`] to someone and gives the rest back to the next change
/// address, from `first` on, which the one after it spends.
fn spends(mut coin: OutPoint, mut value: u64, first: u32, count: u32) -> Vec<Transaction> {
    (first..first + count)
        .map(|index| {
            value -= PAID + FEE;
            let tx = transaction(&[coin], &[(&script(9), PAID), (&change(index), value)]);
            coin = OutPoint::new(tx.compute_txid(), 1);
            tx
        })
        .collect()
}

/// The history of a script in hex, as an Electrum server lists it, then
/// as an Esplora server does.
type History = (String, Vec<(Txid, i64)>, Vec<Value>);

/// The same transactions on a server of each protocol.
struct Servers {
    electrum: FakeElectrum,
    esplora: FakeMempool,
    /// Every transaction published, oldest first, with its height.
    txs: Vec<(Transaction, Option<u32>)>,
}

impl Servers {
    /// Two servers that list `coin`, a payment of `value` sats to the
    /// first receive address, confirmed.
    async fn start(value: u64) -> (Self, OutPoint) {
        let mut servers = Servers {
            electrum: FakeElectrum::start().await,
            esplora: FakeMempool::start(false, 0).await,
            txs: Vec::new(),
        };
        servers.electrum.state.lock().unwrap().height = TIP;
        servers.esplora.state.lock().unwrap().tip = TIP;
        let payer = transaction(&[nowhere(1, 0)], &[(&script(8), value + FEE)]);
        servers.electrum.add_tx(&payer);
        let payment = transaction(
            &[OutPoint::new(payer.compute_txid(), 0)],
            &[(&ours(KeychainKind::External, 0), value)],
        );
        let coin = OutPoint::new(payment.compute_txid(), 0);
        servers.publish(vec![(payment, Some(100))]);
        (servers, coin)
    }

    /// The output `coin` leads to, among what was published: script and
    /// value. Any other is the payer's, someone else's.
    fn coin(&self, coin: &OutPoint) -> Option<(String, u64)> {
        let (tx, _) = self
            .txs
            .iter()
            .find(|(tx, _)| tx.compute_txid() == coin.txid)?;
        let out = &tx.output[coin.vout as usize];
        Some((out.script_pubkey.to_hex_string(), out.value.to_sat()))
    }

    /// Adds `txs`, each at its height, to the history of every script
    /// they pay or spend from.
    fn publish(&mut self, txs: Vec<(Transaction, Option<u32>)>) {
        self.txs.extend(txs);
        let mut histories: Vec<History> = Vec::new();
        for (tx, height) in &self.txs {
            let coins = tx.input.iter().map(|input| {
                self.coin(&input.previous_output)
                    .unwrap_or_else(|| (script(8), 0))
            });
            let mut touched: Vec<String> = coins.map(|(script, _)| script).collect();
            touched.extend(
                tx.output
                    .iter()
                    .map(|out| out.script_pubkey.to_hex_string()),
            );
            for script in touched {
                let at = match histories.iter().position(|(known, ..)| *known == script) {
                    Some(at) => at,
                    None => {
                        histories.push((script, Vec::new(), Vec::new()));
                        histories.len() - 1
                    }
                };
                let (_, electrum, esplora) = &mut histories[at];
                electrum.push((tx.compute_txid(), height.map_or(0, i64::from)));
                // Newest first, as Esplora lists them.
                esplora.insert(0, self.listed(tx, *height));
            }
            self.electrum.add_tx(tx);
        }
        for (script, electrum, esplora) in histories {
            self.electrum.set_history(&script, &electrum);
            let mut state = self.esplora.state.lock().unwrap();
            state
                .scripts
                .insert(FakeMempool::rest_key(&script), esplora);
        }
    }

    /// A transaction as Esplora lists it.
    fn listed(&self, tx: &Transaction, height: Option<u32>) -> Value {
        esplora_listed(tx, height, |coin| {
            Some(self.coin(coin).unwrap_or_else(|| (script(8), 0)))
        })
    }

    /// A wallet of its own on each server, synced once.
    async fn wallets(&self) -> Vec<Wallet> {
        let mut wallets = Vec::new();
        for (protocol, backend) in [
            ("Electrum", self.electrum.backend()),
            ("Esplora", self.esplora.backend()),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let manager = manager(dir.path()).await;
            manager.set_backend(Network::Signet, backend).await.unwrap();
            let input = parse_input(MULTIPATH).unwrap();
            let wallet = manager
                .add_wallet("Cold", &input, Network::Signet)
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

    /// Forgets what was asked so far.
    fn forget(&self) {
        let mut electrum = self.electrum.state.lock().unwrap();
        electrum.asked.clear();
        electrum.calls.clear();
        self.esplora.state.lock().unwrap().paths.clear();
    }

    /// How many times the history of `script` was asked for, on each
    /// server.
    fn read(&self, script: &str) -> [usize; 2] {
        let key = format!("/scripthash/{}/txs", FakeMempool::rest_key(script));
        let paths = &self.esplora.state.lock().unwrap().paths;
        let pages = paths.iter().filter(|path| path.contains(&key)).count();
        [self.electrum.histories_of(script), pages]
    }
}

struct Wallet {
    protocol: &'static str,
    manager: WalletManager,
    id: String,
    _dir: tempfile::TempDir,
}

impl Wallet {
    async fn sync(&self) -> SyncReport {
        self.manager.sync_wallet(&self.id).await.unwrap()
    }

    /// The protocol, the balance, how many transactions the sync of
    /// `report` found, and how many the wallet lists.
    async fn read(&self, report: &SyncReport) -> (&'static str, u64, u32, usize) {
        let listed = self.manager.wallet_snapshot(&self.id).await.unwrap().txs;
        let (total, found) = (report.balance.total, report.new_tx_count);
        (self.protocol, total, found, listed.len())
    }
}

/// Three spends in a row since the last sync, all waiting for a block:
/// the balance is what the last one leaves, and the list has the three.
#[tokio::test]
async fn one_sync_reads_every_pending_spend_of_a_chain() {
    let (mut servers, coin) = Servers::start(100_000).await;
    let wallets = servers.wallets().await;
    let chain = spends(coin, 100_000, 0, 3);
    servers.publish(chain.into_iter().map(|tx| (tx, None)).collect());
    servers.forget();
    let mut read = Vec::new();
    for wallet in wallets {
        let report = wallet.sync().await;
        assert_eq!(report.balance.confirmed, 0, "{}", wallet.protocol);
        read.push(wallet.read(&report).await);
    }
    assert_eq!(
        read,
        [("Electrum", 37_000, 3, 4), ("Esplora", 37_000, 3, 4)]
    );
    // Each change address is read once, the last one included.
    for index in 0..3 {
        assert_eq!(servers.read(&change(index)), [1, 1], "change {index}");
    }
    assert_eq!(servers.read(&change(3)), [0, 0]);
}

/// A coin spent whole while more payments than an Esplora page lists wait
/// on its address: the spend is not among those listed, and the coin is
/// gone all the same.
#[tokio::test]
async fn a_spend_waiting_behind_many_payments_is_read() {
    let (mut servers, coin) = Servers::start(1_000_000).await;
    let wallets = servers.wallets().await;
    let spend = transaction(&[coin], &[(&script(9), 999_000)]);
    let mut waiting = vec![(spend.clone(), None)];
    let payer = transaction(&[nowhere(3, 0)], &[(script(8).as_str(), 1_500); 60]);
    servers.electrum.add_tx(&payer);
    waiting.extend((0..60).map(|n| {
        let to = ours(KeychainKind::External, 0);
        let coin = OutPoint::new(payer.compute_txid(), n);
        (transaction(&[coin], &[(&to, 1_000)]), None)
    }));
    servers.publish(waiting);
    let spent = servers.listed(&spend, None);
    servers
        .esplora
        .state
        .lock()
        .unwrap()
        .outspends
        .insert(format!("{}/outspend/{}", coin.txid, coin.vout), spent);
    for wallet in wallets {
        let report = wallet.sync().await;
        assert_eq!(report.balance.confirmed, 0, "{}", wallet.protocol);
        let listed = wallet.manager.wallet_snapshot(&wallet.id).await.unwrap();
        let spend = spend.compute_txid().to_string();
        assert!(listed.txs.iter().any(|tx| tx.txid == spend));
    }
}

/// The same three spends, each in a block of its own.
#[tokio::test]
async fn one_sync_reads_every_confirmed_spend_of_a_chain() {
    let (mut servers, coin) = Servers::start(100_000).await;
    let wallets = servers.wallets().await;
    let chain = spends(coin, 100_000, 0, 3);
    servers.publish(chain.into_iter().zip((110..).map(Some)).collect());
    let mut read = Vec::new();
    for wallet in wallets {
        let report = wallet.sync().await;
        assert_eq!(report.balance.pending_net_sats, None);
        read.push(wallet.read(&report).await);
    }
    assert_eq!(
        read,
        [("Electrum", 37_000, 3, 4), ("Esplora", 37_000, 3, 4)]
    );
}

/// More spends in a row than the change addresses the wallet looks ahead
/// to, 25: a wallet left closed for months. One sync reads them all.
#[tokio::test]
async fn a_chain_is_read_past_the_addresses_looked_ahead_to() {
    let (mut servers, coin) = Servers::start(1_000_000).await;
    let wallets = servers.wallets().await;
    let chain = spends(coin, 1_000_000, 0, 40);
    servers.publish(chain.into_iter().zip((110..).map(Some)).collect());
    let mut read = Vec::new();
    for wallet in wallets {
        let report = wallet.sync().await;
        read.push(wallet.read(&report).await);
        // Nothing was left for the next one.
        let report = wallet.sync().await;
        read.push(wallet.read(&report).await);
    }
    assert_eq!(
        read,
        [
            ("Electrum", 160_000, 40, 41),
            ("Electrum", 160_000, 0, 41),
            ("Esplora", 160_000, 40, 41),
            ("Esplora", 160_000, 0, 41),
        ]
    );
}

/// With nothing new, a sync asks for each address once and for no other:
/// the ones handed out, one receive and one change, and the 20 receive
/// addresses past them.
#[tokio::test]
async fn a_sync_with_nothing_new_asks_for_nothing_more() {
    let (mut servers, _) = Servers::start(100_000).await;
    let payer = transaction(&[nowhere(2, 0)], &[(&script(8), 51_000)]);
    servers.electrum.add_tx(&payer);
    let to_change = transaction(
        &[OutPoint::new(payer.compute_txid(), 0)],
        &[(&change(0), 50_000)],
    );
    servers.publish(vec![(to_change, Some(101))]);
    for wallet in servers.wallets().await {
        servers.forget();
        let report = wallet.sync().await;
        assert_eq!(report.new_tx_count, 0);
        assert_eq!(report.balance.confirmed, 150_000);
        if wallet.protocol == "Electrum" {
            let asked = servers.electrum.state.lock().unwrap().asked.clone();
            let histories = asked
                .iter()
                .filter(|method| *method == "blockchain.scripthash.get_history")
                .count();
            assert_eq!((histories, asked.len()), (22, 25), "{asked:?}");
        } else {
            let paths = servers.esplora.state.lock().unwrap().paths.clone();
            let scripts = paths
                .iter()
                .filter(|path| path.contains("/scripthash/"))
                .count();
            assert_eq!((scripts, paths.len()), (22, 23), "{paths:?}");
        }
    }
}
