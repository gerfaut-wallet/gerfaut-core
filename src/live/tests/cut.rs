//! A wallet of more coins than a watch follows of one: what a block
//! costs it, and what it still finds.

use bdk_wallet::bitcoin::Txid;

use super::*;
use crate::chain::BackendConfig;
use crate::testkit::status_of;

/// Coins of the wallet, one on each of its first addresses: more than a
/// watch takes of one wallet on a server that is not the user's.
const COINS: usize = 230;

/// A watch over a wallet of [`COINS`] coins, caught up.
struct Cut {
    manager: WalletManager,
    wallet: String,
    events: LiveEvents,
    /// The script and the payment of each coin.
    coins: Vec<(String, Txid)>,
}

impl Cut {
    async fn start(server: &FakeElectrum, dir: &std::path::Path, own_node: bool) -> Cut {
        Cut::start_paced(server, dir, own_node, timings()).await
    }

    async fn start_paced(
        server: &FakeElectrum,
        dir: &std::path::Path,
        own_node: bool,
        pace: crate::watch::Timings,
    ) -> Cut {
        let (manager, wallet) = never_synced(dir, server).await;
        let BackendConfig::CustomElectrum { url, .. } = server.backend() else {
            panic!("an Electrum server");
        };
        manager
            .set_backend(
                Network::Signet,
                BackendConfig::CustomElectrum { url, own_node },
            )
            .await
            .unwrap();
        let derived = bdk_wallet::Wallet::create_single(DESCRIPTOR.to_owned())
            .network(bdk_wallet::bitcoin::Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        let coins: Vec<(String, Txid)> = (0..COINS)
            .map(|index| {
                let script = derived
                    .peek_address(bdk_wallet::KeychainKind::External, index as u32)
                    .script_pubkey()
                    .to_hex_string();
                let paid = payment(server, index as u8, &script, 10_000 + index as u64);
                server.set_history(&script, &[(paid, 90)]);
                (script, paid)
            })
            .collect();
        manager.sync_wallet(&wallet).await.unwrap();
        let mut events = manager.live_start_with(Some(pace)).await.unwrap();
        if own_node {
            quiet_start(&mut events).await;
        } else {
            // A list cut short is caught up whole once.
            assert!(caught_up(&mut events, &wallet).await.is_empty());
        }
        Cut {
            manager,
            wallet,
            events,
            coins,
        }
    }

    async fn watched(&self) -> Vec<String> {
        let list = self.manager.watch_list(Network::Signet).await;
        list[0].scripts.iter().map(|s| s.script.clone()).collect()
    }

    /// The first coin the watch does not follow, from the last one.
    async fn unheard(&self, skip: usize) -> usize {
        let watched = self.watched().await;
        (0..COINS)
            .rev()
            .filter(|&coin| !watched.contains(&self.coins[coin].0))
            .nth(skip)
            .expect("a coin past the limit")
    }

    /// The history of a coin's script, with more after its payment.
    fn history(&self, coin: usize, more: &[(Txid, i64)]) -> Vec<(Txid, i64)> {
        let mut history = vec![(self.coins[coin].1, 90)];
        history.extend(more);
        history
    }

    /// Someone pays the script of a coin the watch follows: it pushes.
    async fn paid_heard(&mut self, server: &FakeElectrum, coin: usize, sats: u64) -> Txid {
        let script = self.coins[coin].0.clone();
        let paid = payment(server, 240, &script, sats);
        let history = self.history(coin, &[(paid, 0)]);
        server.set_history(&script, &history);
        server.set_status(&script, &status_of(&history));
        let arrival = next_announcement(&mut self.events).await;
        assert_eq!(staged(&[arrival]), [(paid.to_string(), TxStage::Mempool)]);
        next_sync(&mut self.events, &self.wallet).await;
        tokio::time::sleep(QUIET).await;
        paid
    }

    /// Someone pays the script of a coin the watch does not follow:
    /// nothing tells, and a sync of the app finds it.
    async fn paid_unheard(&mut self, server: &FakeElectrum, coin: usize, sats: u64) -> Txid {
        let script = self.coins[coin].0.clone();
        let paid = payment(server, 241, &script, sats);
        let history = self.history(coin, &[(paid, 0)]);
        server.set_history(&script, &history);
        server.set_status(&script, &status_of(&history));
        nothing_said(&mut self.events).await;
        self.manager.sync_wallet(&self.wallet).await.unwrap();
        let arrival = next_announcement(&mut self.events).await;
        assert_eq!(staged(&[arrival]), [(paid.to_string(), TxStage::Mempool)]);
        next_sync(&mut self.events, &self.wallet).await;
        tokio::time::sleep(QUIET).await;
        paid
    }

    /// The server's next block leaves `script` with `history`.
    fn mined(&self, server: &FakeElectrum, height: u32, script: &str, history: &[(Txid, i64)]) {
        server.set_history(script, history);
        block(server, height, script, history);
    }

    /// The announcements up to `count` of them, then what the server was
    /// asked since `mark` once nothing more comes.
    async fn announced(&mut self, count: usize) -> Vec<(String, TxStage)> {
        let mut said = Vec::new();
        while said.len() < count {
            said.push(next_announcement(&mut self.events).await);
        }
        nothing_said(&mut self.events).await;
        let mut said = staged(&said);
        said.sort_by(|(one, _), (other, _)| one.cmp(other));
        said
    }
}

/// No transaction for a while.
async fn nothing_said(events: &mut LiveEvents) {
    let said = async {
        loop {
            match events.next().await {
                Some(LiveEvent::Transaction(tx)) => return tx,
                Some(LiveEvent::SyncFailed { message, .. }) => panic!("a sync failed: {message}"),
                Some(_) => {}
                None => panic!("the watch stopped"),
            }
        }
    };
    if let Ok(tx) = tokio::time::timeout(QUIET * 2, said).await {
        panic!("expected nothing, got {tx:?}");
    }
}

fn confirmed(txid: Txid) -> (String, TxStage) {
    (txid.to_string(), TxStage::Confirmed)
}

/// A payment the watch follows confirms, in a wallet whose list it does
/// not follow whole: the status pushed foretells it, and one proof is
/// all the server is asked for. No script is read again.
#[tokio::test]
async fn a_confirmation_heard_reads_no_script_of_a_cut_list() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cut = Cut::start(&server, dir.path(), false).await;
    assert_eq!(
        cut.watched().await.len(),
        crate::watch::MAX_SCRIPTS_PER_WALLET
    );
    let paid = cut.paid_heard(&server, 0, 50_000).await;

    let mark = server_mark(&server);
    let script = cut.coins[0].0.clone();
    cut.mined(&server, 101, &script, &cut.history(0, &[(paid, 101)]));
    assert_eq!(cut.announced(1).await, [confirmed(paid)]);
    let (asked, connections) = asked_since(&server, mark);
    println!("a confirmation asked {} requests", asked.len());
    assert_eq!(histories_since(&server, mark.0), 0, "scripts read");
    assert_eq!(asked, ["blockchain.transaction.get_merkle"]);
    assert_eq!(connections, 0);
    cut.manager.live_stop().await;
}

/// A payment on a script the watch does not follow, found by a sync of
/// the app, confirms: the next block reads that script, and no other.
#[tokio::test]
async fn a_block_reads_the_one_script_waiting_nobody_hears() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cut = Cut::start(&server, dir.path(), false).await;
    let coin = cut.unheard(0).await;
    let paid = cut.paid_unheard(&server, coin, 50_000).await;

    let mark = server_mark(&server);
    let script = cut.coins[coin].0.clone();
    let before = server.histories_of(&script);
    cut.mined(&server, 101, &script, &cut.history(coin, &[(paid, 101)]));
    assert_eq!(cut.announced(1).await, [confirmed(paid)]);
    assert_eq!(histories_since(&server, mark.0), 1);
    assert_eq!(server.histories_of(&script), before + 1);

    // Nothing waits any more: a block reads nothing.
    let mark = server_mark(&server);
    cut.mined(&server, 102, &script, &cut.history(coin, &[(paid, 101)]));
    nothing_said(&mut cut.events).await;
    assert_eq!(histories_since(&server, mark.0), 0);
    cut.manager.live_stop().await;
}

/// Two payments wait, one the watch follows and one it does not. A block
/// takes the first alone: it is announced, the second still waits, and
/// the block that takes it is not missed. Each block reads what nobody
/// hears, and at most the script it comes with.
#[tokio::test]
async fn two_waiting_of_which_one_is_heard_both_confirm() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cut = Cut::start(&server, dir.path(), false).await;
    let coin = cut.unheard(0).await;
    let unheard = cut.paid_unheard(&server, coin, 50_000).await;
    let heard = cut.paid_heard(&server, 0, 60_000).await;

    let mark = server_mark(&server);
    let script = cut.coins[0].0.clone();
    cut.mined(&server, 101, &script, &cut.history(0, &[(heard, 101)]));
    assert_eq!(cut.announced(1).await, [confirmed(heard)]);
    let read = histories_since(&server, mark.0);
    assert!((1..=2).contains(&read), "{read} scripts read");
    let depth = confirmations(&cut.manager, &cut.wallet, &unheard.to_string()).await;
    assert_eq!(depth, 0);

    let mark = server_mark(&server);
    let script = cut.coins[coin].0.clone();
    cut.mined(&server, 102, &script, &cut.history(coin, &[(unheard, 102)]));
    assert_eq!(cut.announced(1).await, [confirmed(unheard)]);
    assert_eq!(histories_since(&server, mark.0), 1);
    cut.manager.live_stop().await;
}

/// What waits on scripts the watch does not follow leaves the mempool
/// without confirming: one payment is replaced by another that the block
/// takes, one is simply dropped. The block reads both scripts, and the
/// wallet shows neither of the two that left.
#[tokio::test]
async fn a_waiting_payment_nobody_hears_is_replaced_or_dropped() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cut = Cut::start(&server, dir.path(), false).await;
    let (one, two) = (cut.unheard(0).await, cut.unheard(1).await);
    let replaced = cut.paid_unheard(&server, one, 50_000).await;
    let dropped = cut.paid_unheard(&server, two, 60_000).await;

    // The same coin spent again, to the same script, for a little less.
    let script = cut.coins[one].0.clone();
    let parent = transaction(
        &[nowhere(241, 0)],
        &[(crate::testkit::script(9).as_str(), 51_000)],
    );
    let bump = transaction(
        &[bdk_wallet::bitcoin::OutPoint::new(parent.compute_txid(), 0)],
        &[(script.as_str(), 49_500)],
    );
    server.add_tx(&bump);
    let bump = bump.compute_txid();
    server.set_history(&cut.coins[two].0, &cut.history(two, &[]));

    let mark = server_mark(&server);
    cut.mined(&server, 101, &script, &cut.history(one, &[(bump, 101)]));
    assert_eq!(cut.announced(1).await, [confirmed(bump)]);
    assert_eq!(histories_since(&server, mark.0), 2);
    let shown = shown(&cut.manager, &cut.wallet).await;
    assert!(shown.contains(&bump.to_string()));
    assert!(!shown.contains(&replaced.to_string()));
    assert!(!shown.contains(&dropped.to_string()));
    cut.manager.live_stop().await;
}

/// A block took a payment nobody hears, and a reorganisation takes that
/// block back while another payment still waits: the next block reads the
/// one waiting, finds the chain changed, and reads the other as well,
/// which waits again until a block takes it for good.
#[tokio::test]
async fn a_reorganisation_moves_a_payment_nobody_hears() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cut = Cut::start(&server, dir.path(), false).await;
    let (one, two) = (cut.unheard(0).await, cut.unheard(1).await);
    let moved = cut.paid_unheard(&server, one, 50_000).await;
    let waiting = cut.paid_unheard(&server, two, 60_000).await;
    let script = cut.coins[one].0.clone();
    cut.mined(&server, 101, &script, &cut.history(one, &[(moved, 101)]));
    assert_eq!(cut.announced(1).await, [confirmed(moved)]);

    // Another block 101, without it, and a block on top of that one.
    let mark = server_mark(&server);
    cut.mined(&server, 102, &script, &cut.history(one, &[(moved, 0)]));
    next_sync(&mut cut.events, &cut.wallet).await;
    nothing_said(&mut cut.events).await;
    assert_eq!(histories_since(&server, mark.0), 2);
    for txid in [moved, waiting] {
        let depth = confirmations(&cut.manager, &cut.wallet, &txid.to_string()).await;
        assert_eq!(depth, 0);
    }

    cut.mined(&server, 103, &script, &cut.history(one, &[(moved, 103)]));
    next_sync(&mut cut.events, &cut.wallet).await;
    let depth = confirmations(&cut.manager, &cut.wallet, &moved.to_string()).await;
    assert_eq!(depth, 1);
    cut.manager.live_stop().await;
}

/// The connection is lost right after the header of a block, before the
/// status of what it confirmed. Back on the server, the watch reads the
/// scripts that moved and the one it does not hear, not the wallet.
#[tokio::test]
async fn a_session_lost_after_a_block_reads_what_waited_only() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cut = Cut::start(&server, dir.path(), false).await;
    let coin = cut.unheard(0).await;
    let unheard = cut.paid_unheard(&server, coin, 50_000).await;
    let heard = cut.paid_heard(&server, 0, 60_000).await;

    let mark = server_mark(&server);
    server.set_history(&cut.coins[coin].0, &cut.history(coin, &[(unheard, 101)]));
    let history = cut.history(0, &[(heard, 101)]);
    server.set_history(&cut.coins[0].0, &history);
    let header = {
        let mut state = server.state.lock().unwrap();
        state.height = 101;
        state.header(101)
    };
    server.push(
        serde_json::json!({
            "jsonrpc": "2.0", "method": "blockchain.headers.subscribe",
            "params": [{ "height": 101, "hex": header }],
        })
        .to_string(),
    );
    server.hang_up();
    server.set_status(&cut.coins[0].0, &status_of(&history));
    let mut both = [confirmed(unheard), confirmed(heard)];
    both.sort_by(|(one, _), (other, _)| one.cmp(other));
    assert_eq!(cut.announced(2).await, both);
    let read = histories_since(&server, mark.0);
    assert!(read <= 4, "{read} scripts read");
    cut.manager.live_stop().await;
}

/// The connection is lost right after the header of a block, and the watch
/// is not to come back for an hour: the confirmation is announced all the
/// same, for one script read, and said once.
#[tokio::test]
async fn a_confirmation_does_not_wait_for_the_next_session() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let pace = crate::watch::Timings {
        backoff_first: Duration::from_secs(3600),
        backoff_cap: Duration::from_secs(3600),
        ..timings()
    };
    let mut cut = Cut::start_paced(&server, dir.path(), false, pace).await;
    let paid = cut.paid_heard(&server, 0, 60_000).await;

    let mark = server_mark(&server);
    server.set_history(&cut.coins[0].0, &cut.history(0, &[(paid, 101)]));
    let header = {
        let mut state = server.state.lock().unwrap();
        state.height = 101;
        state.header(101)
    };
    server.push(
        serde_json::json!({
            "jsonrpc": "2.0", "method": "blockchain.headers.subscribe",
            "params": [{ "height": 101, "hex": header }],
        })
        .to_string(),
    );
    server.hang_up();
    assert_eq!(cut.announced(1).await, [confirmed(paid)]);
    assert_eq!(histories_since(&server, mark.0), 1);
    let (_, connections) = asked_since(&server, mark);
    assert_eq!(connections, 1, "the sync's own");
    cut.manager.live_stop().await;
}

/// The address the receive page shows is followed however many coins the
/// wallet holds: a payment to it is announced at once, and the block
/// that takes it as well, for one script read each time.
#[tokio::test]
async fn the_address_on_offer_is_heard_past_a_cut_list() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cut = Cut::start(&server, dir.path(), false).await;
    let offered = cut
        .manager
        .receive_addresses(&cut.wallet, 0)
        .await
        .unwrap()
        .remove(0);
    let script = receive_script(offered.index);
    assert!(cut.watched().await.contains(&script));

    let mark = server_mark(&server);
    let paid = payment(&server, 242, &script, 70_000);
    server.set_history(&script, &[(paid, 0)]);
    server.set_status(&script, &status_of(&[(paid, 0)]));
    assert_eq!(
        cut.announced(1).await,
        [(paid.to_string(), TxStage::Mempool)]
    );
    assert_eq!(histories_since(&server, mark.0), 1);

    let mark = server_mark(&server);
    cut.mined(&server, 101, &script, &[(paid, 101)]);
    assert_eq!(cut.announced(1).await, [confirmed(paid)]);
    assert!(histories_since(&server, mark.0) <= 1);
    cut.manager.live_stop().await;
}

/// A payment to an address the watch does not follow is left to the
/// regular syncs, as the status of the watch says: a confirmation
/// elsewhere in the wallet does not look for it, and the next sync finds
/// it.
#[tokio::test]
async fn a_payment_past_the_list_waits_for_a_regular_sync() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cut = Cut::start(&server, dir.path(), false).await;
    let heard = cut.paid_heard(&server, 0, 60_000).await;
    let coin = cut.unheard(0).await;
    let script = cut.coins[coin].0.clone();
    let silent = payment(&server, 243, &script, 50_000);
    server.set_history(&script, &cut.history(coin, &[(silent, 0)]));

    let first = cut.coins[0].0.clone();
    cut.mined(&server, 101, &first, &cut.history(0, &[(heard, 101)]));
    assert_eq!(cut.announced(1).await, [confirmed(heard)]);
    assert!(
        !shown(&cut.manager, &cut.wallet)
            .await
            .contains(&silent.to_string())
    );
    cut.manager.sync_wallet(&cut.wallet).await.unwrap();
    assert_eq!(
        cut.announced(1).await,
        [(silent.to_string(), TxStage::Mempool)]
    );
    cut.manager.live_stop().await;
}

/// On the user's own node the same wallet is heard whole: a block reads
/// nothing of it, whatever waits.
#[tokio::test]
async fn a_block_reads_nothing_on_the_users_own_node() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cut = Cut::start(&server, dir.path(), true).await;
    assert!(cut.watched().await.len() > COINS);
    let last = COINS - 1;
    let paid = cut.paid_heard(&server, last, 50_000).await;
    let mark = server_mark(&server);
    let script = cut.coins[last].0.clone();
    cut.mined(&server, 101, &script, &cut.history(last, &[(paid, 101)]));
    assert_eq!(cut.announced(1).await, [confirmed(paid)]);
    assert_eq!(
        asked_since(&server, mark).0,
        ["blockchain.transaction.get_merkle"]
    );
    cut.manager.live_stop().await;
}
