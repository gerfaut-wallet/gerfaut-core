//! Live alerts end to end: the wallet manager, its vault, and the fake
//! servers of [`crate::testkit`].

use std::time::Duration;

use super::*;
use crate::prefs::Unit;
use crate::store::VaultKey;
use crate::testkit::{
    ADDRESS, ADDRESS_SCRIPT, FakeElectrum, FakeMempool, esplora_payment, nowhere, transaction,
};

fn key() -> VaultKey {
    VaultKey::Raw([7; 32])
}

/// A manager whose signet backend is `backend`, watching [`ADDRESS`].
async fn watching(
    dir: &std::path::Path,
    backend: crate::chain::BackendConfig,
) -> (WalletManager, String) {
    let manager = WalletManager::open(dir, key()).unwrap();
    manager.set_active_network(Network::Signet).await.unwrap();
    manager.set_backend(Network::Signet, backend).await.unwrap();
    let parsed = crate::input::parse_input(ADDRESS).unwrap();
    let wallet = manager
        .add_wallet("Watched", &parsed, Network::Signet)
        .await
        .unwrap();
    (manager, wallet.id)
}

fn staged(claimed: &[LiveTx]) -> Vec<(String, TxStage)> {
    claimed
        .iter()
        .map(|tx| (tx.txid.clone(), tx.stage))
        .collect()
}

fn txid(label: u8) -> String {
    crate::testkit::esplora_txid(label)
}

/// A sync whose caller announces nothing loses nothing: what it found
/// waits in the vault, across a restart, for the next claim, whoever
/// makes it, and goes out once.
#[tokio::test]
async fn what_a_sync_finds_waits_for_whoever_claims() {
    let server = FakeMempool::start(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    // The import: an old payment, already confirmed, is no news.
    server.state.lock().unwrap().address_txs = vec![esplora_payment(0x10, 0x20, 1_000, true)];
    let import = manager.sync_wallet(&wallet).await.unwrap();
    assert_eq!(import.new_txs.len(), 1);
    assert!(
        manager
            .claim_announcements(&import)
            .await
            .unwrap()
            .is_empty()
    );

    // A payment lands; the sync that sees it claims nothing.
    server
        .state
        .lock()
        .unwrap()
        .address_txs
        .insert(0, esplora_payment(0x11, 0x21, 50_000, false));
    let unannounced = manager.sync_wallet(&wallet).await.unwrap();
    assert_eq!(unannounced.new_txs.len(), 1);
    // Another caller's sync lists nothing new, and its claim gets it.
    let later = manager.sync_wallet(&wallet).await.unwrap();
    assert!(later.new_txs.is_empty());
    assert_eq!(
        staged(&manager.claim_announcements(&later).await.unwrap()),
        [(txid(0x11), TxStage::Mempool)]
    );
    assert!(
        manager
            .claim_announcements(&later)
            .await
            .unwrap()
            .is_empty()
    );

    // It confirms, and the process dies before anyone claims.
    server.state.lock().unwrap().address_txs[0] = esplora_payment(0x11, 0x21, 50_000, true);
    let confirmed = manager.sync_wallet(&wallet).await.unwrap();
    assert_eq!(confirmed.confirmed_txs.len(), 1);
    drop(manager);
    let reopened = WalletManager::open(dir.path(), key()).unwrap();
    assert_eq!(
        staged(&reopened.claim_announcements(&confirmed).await.unwrap()),
        [(txid(0x11), TxStage::Confirmed)]
    );
    assert!(
        reopened
            .claim_announcements(&confirmed)
            .await
            .unwrap()
            .is_empty()
    );
}

/// Two callers sync the same wallet at the same moment: one runs the
/// sync, the other waits and gets it with nothing listed. Each claims
/// after its sync, and the payment comes out exactly once between them.
#[tokio::test]
async fn two_syncs_at_once_announce_a_payment_once() {
    let server = FakeMempool::start(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();
    for round in 0..5u8 {
        server
            .state
            .lock()
            .unwrap()
            .address_txs
            .insert(0, esplora_payment(0x40 + round, 0x60 + round, 1_000, false));
        let claim_after_sync = || async {
            let report = manager.sync_wallet(&wallet).await.unwrap();
            manager.claim_announcements(&report).await.unwrap()
        };
        let (one, other) = tokio::join!(claim_after_sync(), claim_after_sync());
        let all: Vec<LiveTx> = one.into_iter().chain(other).collect();
        assert_eq!(
            staged(&all),
            [(txid(0x40 + round), TxStage::Mempool)],
            "round {round}"
        );
    }
}

/// A caller arrives while a sync of the wallet runs, one that read the
/// address before the payment the caller came for arrived: the watch
/// heard of it a moment ago. The caller does not take that sync's
/// result, which lacks the payment, but runs one of its own after it.
#[tokio::test]
async fn a_caller_does_not_take_a_sync_that_read_before_it_came() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();

    let histories = || {
        server
            .state
            .lock()
            .unwrap()
            .asked
            .iter()
            .filter(|method| *method == "blockchain.scripthash.get_history")
            .count()
    };
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    server.state.lock().unwrap().gate = Some(("blockchain.scripthash.get_history", gate.clone()));
    let read_before = histories();
    let first = tokio::spawn({
        let (manager, wallet) = (manager.clone(), wallet.clone());
        async move { manager.sync_wallet(&wallet).await }
    });
    while histories() == read_before {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Read, and held back on its way: the payment lands after.
    let payment = transaction(&[nowhere(1, 0)], &[(ADDRESS_SCRIPT, 7_000)]);
    let paid = payment.compute_txid().to_string();
    server.add_tx(&payment);
    server.set_history(ADDRESS_SCRIPT, &[(payment.compute_txid(), 0)]);
    let second = tokio::spawn({
        let (manager, wallet) = (manager.clone(), wallet.clone());
        async move { manager.sync_wallet(&wallet).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    gate.add_permits(1_000);
    let first = first.await.unwrap().unwrap();
    assert!(first.new_txs.is_empty(), "it read before the payment");
    let second = second.await.unwrap().unwrap();
    let found: Vec<&str> = second.new_txs.iter().map(|tx| tx.txid.as_str()).collect();
    assert_eq!(found, [paid.as_str()]);
}

/// An address paid by an inscription of the largest kind: its history
/// page carries some 16 MB of JSON, the 4 MB witness spelled as hex and
/// again as assembly. The sync reads it, whatever the page weighs.
#[tokio::test]
async fn an_address_paid_by_a_large_inscription_syncs() {
    let server = FakeMempool::start(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    let mut payment = esplora_payment(0x12, 0x22, 546, true);
    let item = "ab".repeat(4_000_000);
    payment["vin"][0]["witness"] = serde_json::json!([item]);
    payment["vin"][0]["inner_witnessscript_asm"] =
        serde_json::json!(format!("OP_PUSHBYTES_4000000 {item}"));
    assert!(payment.to_string().len() > 16_000_000);
    server.state.lock().unwrap().address_txs = vec![payment];
    let report = manager.sync_wallet(&wallet).await.unwrap();
    assert_eq!(report.new_txs.len(), 1);
}

/// A wallet removed takes its unclaimed news with it.
#[tokio::test]
async fn a_removed_wallet_leaves_no_news_behind() {
    let server = FakeMempool::start(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();
    server.state.lock().unwrap().address_txs = vec![esplora_payment(0x11, 0x21, 5_000, false)];
    manager.sync_wallet(&wallet).await.unwrap();
    assert_eq!(manager.news_waiting(&wallet).await, 1);
    manager.remove_wallet(&wallet).await.unwrap();
    assert!(manager.state.lock().await.payload.unclaimed.is_empty());
}

// --- a watch that starts --------------------------------------------------------

const WAIT: Duration = Duration::from_secs(15);
/// How long nothing more may come for the count to be the final one.
const QUIET: Duration = Duration::from_millis(400);

fn timings() -> crate::watch::Timings {
    crate::watch::Timings {
        quiet: Duration::from_millis(40),
        burst: Duration::from_millis(200),
        gap: Duration::from_millis(150),
        keepalive: Duration::from_secs(3600),
        pong: Duration::from_secs(60),
        backoff_first: Duration::from_millis(20),
        backoff_cap: Duration::from_millis(100),
        stable: Duration::from_secs(1),
        connect: Duration::from_secs(5),
        tor_connect: Duration::from_secs(5),
        poll: Duration::from_millis(100),
        reprobe: Duration::from_secs(3600),
        retries: [Duration::from_millis(20), Duration::from_millis(50)],
        hold: Duration::from_millis(100),
        hold_cap: Duration::from_millis(400),
        due: Duration::from_millis(100),
        refused: Duration::from_millis(600),
        limit_kept: Duration::from_secs(3600),
        zero_limit_kept: Duration::from_secs(3600),
        first_session: Duration::from_secs(5),
        stale: Duration::from_secs(3600),
    }
}

/// The transactions the watch hands out up to its first sync of
/// `wallet`, and for a quiet moment past it: anything then would be an
/// announcement too many.
async fn caught_up(events: &mut LiveEvents, wallet: &str) -> Vec<LiveTx> {
    let mut txs = Vec::new();
    loop {
        match tokio::time::timeout(WAIT, events.next()).await {
            Ok(Some(LiveEvent::Transaction(tx))) => txs.push(tx),
            Ok(Some(LiveEvent::WalletSynced { report })) if report.wallet_id == wallet => break,
            Ok(Some(LiveEvent::SyncFailed { message, .. })) => panic!("the sync failed: {message}"),
            Ok(Some(_)) => {}
            Ok(None) => panic!("the watch stopped"),
            Err(_) => panic!("no catch-up within {WAIT:?}"),
        }
    }
    while let Ok(Some(event)) = tokio::time::timeout(QUIET, events.next()).await {
        if let LiveEvent::Transaction(tx) = event {
            txs.push(tx);
        }
    }
    txs
}

/// The transactions the watch hands out once it has read every script,
/// up to a second in which nothing more comes: whether it syncs depends
/// on what the host's own sync, racing it, already found.
async fn settled(events: &mut LiveEvents) -> Vec<LiveTx> {
    let mut txs = Vec::new();
    let mut subscribed = false;
    loop {
        let wait = if subscribed {
            Duration::from_secs(1)
        } else {
            WAIT
        };
        match tokio::time::timeout(wait, events.next()).await {
            Ok(Some(LiveEvent::Transaction(tx))) => txs.push(tx),
            Ok(Some(LiveEvent::Status(status))) if status.pushed_scripts > 0 => subscribed = true,
            Ok(Some(LiveEvent::SyncFailed { message, .. })) => panic!("the sync failed: {message}"),
            Ok(Some(_)) => {}
            Ok(None) => panic!("the watch stopped"),
            Err(_) if subscribed => return txs,
            Err(_) => panic!("never subscribed within {WAIT:?}"),
        }
    }
}

/// Once the watch has read every script, nothing more for a while: no
/// sync, since nothing moved, and nothing to announce.
async fn quiet_start(events: &mut LiveEvents) {
    loop {
        match tokio::time::timeout(WAIT, events.next()).await {
            Ok(Some(LiveEvent::Status(status))) if status.pushed_scripts > 0 => break,
            Ok(Some(LiveEvent::Status(_) | LiveEvent::NewBlock { .. })) => {}
            Ok(Some(other)) => panic!("expected a quiet start, got {other:?}"),
            Ok(None) => panic!("the watch stopped"),
            Err(_) => panic!("never subscribed within {WAIT:?}"),
        }
    }
    while let Ok(Some(event)) = tokio::time::timeout(QUIET, events.next()).await {
        assert!(
            matches!(event, LiveEvent::Status(_) | LiveEvent::NewBlock { .. }),
            "expected a quiet start, got {event:?}"
        );
    }
}

/// A payment that arrived while nothing ran, the app closed or killed,
/// is announced when the watch starts, once; its confirmation, come
/// while nothing ran either, at the next start, once; and a start with
/// nothing new says nothing, and syncs nothing.
#[tokio::test]
async fn what_arrived_while_nothing_ran_is_announced_when_the_watch_starts() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();

    let payment = transaction(&[nowhere(1, 0)], &[(ADDRESS_SCRIPT, 42_000)]);
    let paid = payment.compute_txid();
    server.add_tx(&payment);
    server.set_history(ADDRESS_SCRIPT, &[(paid, 0)]);
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    let said = caught_up(&mut events, &wallet).await;
    assert_eq!(staged(&said), [(paid.to_string(), TxStage::Mempool)]);
    assert_eq!(said[0].net_sats, 42_000);
    manager.live_stop().await;

    server.set_history(ADDRESS_SCRIPT, &[(paid, 90)]);
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    assert_eq!(
        staged(&caught_up(&mut events, &wallet).await),
        [(paid.to_string(), TxStage::Confirmed)]
    );
    manager.live_stop().await;

    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    quiet_start(&mut events).await;
    manager.live_stop().await;
}

/// The app opens: its own sync and the watch's catch-up run at the same
/// moment, in whatever order the scheduler gives them. The payment that
/// arrived meanwhile comes out exactly once between the two, whether
/// the app announces what its sync found or announces nothing at all.
#[tokio::test]
async fn an_opening_sync_racing_the_catch_up_announces_once() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();
    let mut history = Vec::new();
    for round in 0..6u8 {
        let payment = transaction(
            &[nowhere(10 + round, 0)],
            &[(ADDRESS_SCRIPT, 1_000 + u64::from(round))],
        );
        server.add_tx(&payment);
        history.push((payment.compute_txid(), 0));
        server.set_history(ADDRESS_SCRIPT, &history);
        let app_claims = round % 2 == 0;
        let app = async {
            tokio::time::sleep(Duration::from_millis(40 * u64::from(round / 2))).await;
            let report = manager.sync_wallet(&wallet).await.unwrap();
            if app_claims {
                manager.claim_announcements(&report).await.unwrap()
            } else {
                Vec::new()
            }
        };
        let watch = async {
            let mut events = manager.live_start_with(Some(timings())).await.unwrap();
            (settled(&mut events).await, events)
        };
        let (by_app, (by_watch, mut events)) = tokio::join!(app, watch);
        let mut all: Vec<LiveTx> = by_app.into_iter().chain(by_watch).collect();
        // A quiet second is no proof on a busy machine: told by nobody
        // yet, the payment is waited for, then a second telling of it.
        if all.is_empty() {
            all.push(next_announcement(&mut events).await);
            while let Ok(Some(event)) = tokio::time::timeout(QUIET, events.next()).await {
                if let LiveEvent::Transaction(tx) = event {
                    all.push(tx);
                }
            }
        }
        assert_eq!(
            staged(&all),
            [(payment.compute_txid().to_string(), TxStage::Mempool)],
            "round {round}"
        );
        manager.live_stop().await;
    }
}

/// A host sync finds a payment and claims nothing, before the watch
/// starts and while it runs. The watch has no sync of its own to run,
/// nothing having moved since, and announces the payment all the same,
/// once.
#[tokio::test]
async fn what_a_host_sync_left_unclaimed_is_announced_by_the_watch() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();

    let before = transaction(&[nowhere(1, 0)], &[(ADDRESS_SCRIPT, 3_000)]);
    server.add_tx(&before);
    server.set_history(ADDRESS_SCRIPT, &[(before.compute_txid(), 0)]);
    manager.sync_wallet(&wallet).await.unwrap();
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    assert_eq!(
        staged(&caught_up(&mut events, &wallet).await),
        [(before.compute_txid().to_string(), TxStage::Mempool)]
    );

    // Found by the host while the watch runs, and never pushed.
    let during = transaction(&[nowhere(2, 0)], &[(ADDRESS_SCRIPT, 4_000)]);
    server.add_tx(&during);
    server.set_history(
        ADDRESS_SCRIPT,
        &[(before.compute_txid(), 0), (during.compute_txid(), 0)],
    );
    manager.sync_wallet(&wallet).await.unwrap();
    assert_eq!(
        staged(&caught_up(&mut events, &wallet).await),
        [(during.compute_txid().to_string(), TxStage::Mempool)]
    );
    manager.live_stop().await;
}

/// One wallet of the vault pays another: each is told, the first of a
/// payment going out and the second of one coming in, when it enters
/// the mempool and when it confirms, once each, whichever claims first.
#[tokio::test]
async fn a_transfer_between_two_wallets_is_announced_for_each() {
    use bdk_wallet::bitcoin::{Address, ScriptBuf};

    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, payer) = watching(dir.path(), server.backend()).await;
    let theirs = crate::testkit::script(5);
    let other = Address::from_script(
        &ScriptBuf::from_hex(&theirs).unwrap(),
        bdk_wallet::bitcoin::Network::Signet,
    )
    .unwrap()
    .to_string();
    let payee = manager
        .add_wallet(
            "Savings",
            &crate::input::parse_input(&other).unwrap(),
            Network::Signet,
        )
        .await
        .unwrap()
        .id;

    let funding = transaction(&[nowhere(1, 0)], &[(ADDRESS_SCRIPT, 50_000)]);
    server.add_tx(&funding);
    server.set_history(ADDRESS_SCRIPT, &[(funding.compute_txid(), 90)]);
    for wallet in [&payer, &payee] {
        manager.sync_wallet(wallet).await.unwrap();
    }

    let transfer = transaction(
        &[bdk_wallet::bitcoin::OutPoint::new(
            funding.compute_txid(),
            0,
        )],
        &[(theirs.as_str(), 40_000), (ADDRESS_SCRIPT, 9_000)],
    );
    let moved = transfer.compute_txid();
    server.add_tx(&transfer);
    for height in [0, 95] {
        server.set_history(
            ADDRESS_SCRIPT,
            &[(funding.compute_txid(), 90), (moved, height)],
        );
        server.set_history(&theirs, &[(moved, height)]);
        let stage = if height == 0 {
            TxStage::Mempool
        } else {
            TxStage::Confirmed
        };
        // The payee claims first once, the payer the other time.
        let order = if height == 0 {
            [&payee, &payer]
        } else {
            [&payer, &payee]
        };
        for wallet in order {
            let claimed = sync_and_claim(&manager, wallet).await;
            assert_eq!(
                staged(&claimed),
                [(moved.to_string(), stage)],
                "{wallet} at {height}"
            );
            let net = if *wallet == payer { -41_000 } else { 40_000 };
            assert_eq!(claimed[0].net_sats, net);
        }
        for wallet in [&payer, &payee] {
            assert!(sync_and_claim(&manager, wallet).await.is_empty());
        }
    }
}

// --- addresses the wallet never showed ---------------------------------------

/// BIP-84 test vector account, on testnet paths: public.
const DESCRIPTOR: &str = "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/0/*)";

/// The receive script at `index` of [`DESCRIPTOR`], in hex.
fn receive_script(index: u32) -> String {
    bdk_wallet::Wallet::create_single(DESCRIPTOR.to_owned())
        .network(bdk_wallet::bitcoin::Network::Signet)
        .create_wallet_no_persist()
        .unwrap()
        .peek_address(bdk_wallet::KeychainKind::External, index)
        .script_pubkey()
        .to_hex_string()
}

/// A payment of `sats` to `script`, at `height` (0 for the mempool),
/// with the transaction it spends, both on the server.
fn pay(server: &FakeElectrum, n: u8, script: &str, sats: u64, height: i64) -> String {
    let parent = transaction(
        &[nowhere(n, 0)],
        &[(crate::testkit::script(9).as_str(), sats + 1_000)],
    );
    let payment = transaction(
        &[bdk_wallet::bitcoin::OutPoint::new(parent.compute_txid(), 0)],
        &[(script, sats)],
    );
    server.add_tx(&parent);
    server.add_tx(&payment);
    server.set_history(script, &[(payment.compute_txid(), height)]);
    payment.compute_txid().to_string()
}

/// Someone pays the wallet at a receive address it never showed, one
/// another app or the signing device handed out, while nothing runs:
/// five past the next one it would show. The watch that starts next
/// announces it, once; its confirmation and the next such payment are
/// found by a plain sync, whoever runs it.
#[tokio::test]
async fn a_payment_to_an_address_the_wallet_never_showed_is_announced() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    manager.set_active_network(Network::Signet).await.unwrap();
    manager
        .set_backend(Network::Signet, server.backend())
        .await
        .unwrap();
    let wallet = manager
        .add_wallet(
            "Cold",
            &crate::input::parse_input(DESCRIPTOR).unwrap(),
            Network::Signet,
        )
        .await
        .unwrap()
        .id;
    // Paid at its first address before the import, which finds it.
    pay(&server, 1, &receive_script(0), 10_000, 90);
    let import = manager.sync_wallet(&wallet).await.unwrap();
    assert_eq!(import.new_txs.len(), 1);
    assert!(
        manager
            .claim_announcements(&import)
            .await
            .unwrap()
            .is_empty()
    );

    let unseen = pay(&server, 2, &receive_script(6), 20_000, 0);
    let asked_before = server.state.lock().unwrap().asked.len();
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    assert_eq!(
        staged(&caught_up(&mut events, &wallet).await),
        [(unseen.clone(), TxStage::Mempool)]
    );
    manager.live_stop().await;
    // The watch saw that one script move, and the sync it ran read that
    // one: its history, the payment, and the coin it spends, for the fee.
    let asked: Vec<String> = server.state.lock().unwrap().asked[asked_before..].to_vec();
    let count = |method: &str| asked.iter().filter(|asked| *asked == method).count();
    assert_eq!(count("blockchain.scripthash.get_history"), 1, "{asked:?}");
    assert_eq!(count("blockchain.transaction.get"), 2, "{asked:?}");

    // A new block takes it.
    server.state.lock().unwrap().height = 101;
    server.set_history(&receive_script(6), &[(unseen.parse().unwrap(), 101)]);
    assert_eq!(
        staged(&sync_and_claim(&manager, &wallet).await),
        [(unseen, TxStage::Confirmed)]
    );
    let next = pay(&server, 3, &receive_script(12), 30_000, 0);
    assert_eq!(
        staged(&sync_and_claim(&manager, &wallet).await),
        [(next, TxStage::Mempool)]
    );

    // What that costs a sync with nothing new: one history for each of
    // the 13 addresses shown, and one for each of the 20 past them.
    let asked_before = server.state.lock().unwrap().asked.len();
    assert!(sync_and_claim(&manager, &wallet).await.is_empty());
    let asked: Vec<String> = server.state.lock().unwrap().asked[asked_before..].to_vec();
    let histories = asked
        .iter()
        .filter(|method| *method == "blockchain.scripthash.get_history")
        .count();
    println!("a sync with nothing new asked {asked:?}");
    assert_eq!(histories, 13 + 20);
    // And nothing the wallet holds: no transaction, no proof of a
    // confirmation it has proven already.
    assert!(
        !asked
            .iter()
            .any(|method| method.starts_with("blockchain.transaction.")),
        "{asked:?}"
    );
}

// --- once a day, whatever the watch hears ------------------------------------------

/// A descriptor wallet of [`DESCRIPTOR`] on `server`, imported with one
/// confirmed payment at its first address.
async fn cold_wallet(dir: &std::path::Path, server: &FakeElectrum) -> (WalletManager, String) {
    let manager = WalletManager::open(dir, key()).unwrap();
    manager.set_active_network(Network::Signet).await.unwrap();
    manager
        .set_backend(Network::Signet, server.backend())
        .await
        .unwrap();
    let wallet = manager
        .add_wallet(
            "Cold",
            &crate::input::parse_input(DESCRIPTOR).unwrap(),
            Network::Signet,
        )
        .await
        .unwrap()
        .id;
    pay(server, 1, &receive_script(0), 10_000, 90);
    manager.sync_wallet(&wallet).await.unwrap();
    (manager, wallet)
}

/// Makes the last complete sync of a wallet a day and an hour old.
async fn age(manager: &WalletManager, wallet: &str) -> u64 {
    let old = crate::now_secs() - 25 * 60 * 60;
    let mut state = manager.state.lock().await;
    let record = state
        .payload
        .wallets
        .iter_mut()
        .find(|record| record.meta.id == wallet)
        .unwrap();
    record.meta.complete_at = Some(old);
    old
}

async fn complete_at(manager: &WalletManager, wallet: &str) -> Option<u64> {
    let state = manager.state.lock().await;
    state
        .payload
        .wallets
        .iter()
        .find(|record| record.meta.id == wallet)
        .and_then(|record| record.meta.complete_at)
}

fn histories_since(server: &FakeElectrum, from: usize) -> usize {
    server.state.lock().unwrap().asked[from..]
        .iter()
        .filter(|method| *method == "blockchain.scripthash.get_history")
        .count()
}

/// A sync of the scripts that moved, a day after the last one that read
/// every script, reads every script: the syncs the watch asks for are
/// the only ones a phone may run for days. The narrow one is no reading
/// of the whole wallet, which the total of several wallets goes by.
#[tokio::test]
async fn a_narrow_sync_a_day_after_a_complete_one_reads_it_all() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = cold_wallet(dir.path(), &server).await;
    let moved = Reach::Scripts(vec![ScriptBuf::from_hex(&receive_script(0)).unwrap()]);
    let aged = crate::store::WholeRead {
        from: 1,
        to: 2,
        tip_height: 3,
    };
    let whole_read = async || {
        let mut state = manager.state.lock().await;
        let mut records = state.payload.wallets.iter_mut();
        let record = records.find(|record| record.meta.id == wallet).unwrap();
        record.whole_read.replace(aged)
    };
    assert!(whole_read().await.unwrap().tip_height > 3);

    let before = server.state.lock().unwrap().asked.len();
    manager
        .sync_wallet_read(&wallet, moved.clone(), None, &Spare::default())
        .await
        .unwrap();
    assert_eq!(histories_since(&server, before), 1, "recent: that script");
    assert_eq!(whole_read().await, Some(aged));

    let old = age(&manager, &wallet).await;
    let before = server.state.lock().unwrap().asked.len();
    manager
        .sync_wallet_read(&wallet, moved, None, &Spare::default())
        .await
        .unwrap();
    // The one address shown, and the 20 past it.
    assert_eq!(histories_since(&server, before), 1 + 20);
    assert!(complete_at(&manager, &wallet).await.unwrap() > old);
    assert!(whole_read().await.unwrap().from > old);
}

async fn scan_gap(manager: &WalletManager, wallet: &str) -> u32 {
    let state = manager.state.lock().await;
    find_record(&state.payload, wallet).unwrap().meta.scan_gap
}

/// A gap limit raised after a wallet was scanned scans it again with the
/// new limit at the next sync, and the wallet keeps how far it was
/// scanned: a payment past the old limit is found, and the scan is not
/// asked for again.
#[tokio::test]
async fn a_raised_gap_limit_scans_the_wallet_again_that_far() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = cold_wallet(dir.path(), &server).await;
    assert_eq!(scan_gap(&manager, &wallet).await, 20);

    manager.set_gap_limit(50).await.unwrap();
    // Thirty addresses past the one used: beyond the old limit, within
    // the new one.
    pay(&server, 2, &receive_script(30), 5_000, 91);
    let report = manager.sync_wallet(&wallet).await.unwrap();

    assert_eq!(report.balance.total, 15_000, "{report:?}");
    assert_eq!(scan_gap(&manager, &wallet).await, 50);
}

/// A watch that hears nothing for a day still reads every wallet whole
/// once that day, on its own: a phone may keep a watch for days with no
/// other sync, and some scripts it never hears of. Not again after.
#[tokio::test]
async fn a_quiet_watch_reads_each_wallet_whole_once_a_day() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = cold_wallet(dir.path(), &server).await;
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    quiet_start(&mut events).await;

    let old = age(&manager, &wallet).await;
    let before = server.state.lock().unwrap().asked.len();
    let (report, _) = next_sync(&mut events, &wallet).await;
    assert!(report.new_txs.is_empty());
    assert_eq!(histories_since(&server, before), 1 + 20);
    assert!(complete_at(&manager, &wallet).await.unwrap() > old);
    quiet_start_after(&mut events).await;
    manager.live_stop().await;
}

/// Nothing but statuses and blocks for a while.
async fn quiet_start_after(events: &mut LiveEvents) {
    while let Ok(Some(event)) = tokio::time::timeout(QUIET, events.next()).await {
        assert!(
            matches!(event, LiveEvent::Status(_) | LiveEvent::NewBlock { .. }),
            "expected nothing more, got {event:?}"
        );
    }
}

/// The sync a pushed change asked for fails, the server refusing it for
/// a moment. The watch runs it again on its own, at its next look, and
/// the payment is announced without waiting for another change.
#[tokio::test]
async fn a_sync_that_failed_is_run_again() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    quiet_start(&mut events).await;

    server
        .state
        .lock()
        .unwrap()
        .refuse
        .insert("blockchain.scripthash.get_history", "busy".to_owned());
    let payment = transaction(&[nowhere(5, 0)], &[(ADDRESS_SCRIPT, 13_000)]);
    let paid = payment.compute_txid();
    server.add_tx(&payment);
    server.set_history(ADDRESS_SCRIPT, &[(paid, 0)]);
    server.set_status(ADDRESS_SCRIPT, "in the mempool");
    loop {
        match tokio::time::timeout(WAIT, events.next()).await {
            Ok(Some(LiveEvent::SyncFailed { wallet_id, .. })) if wallet_id == wallet => break,
            Ok(Some(LiveEvent::Transaction(tx))) => panic!("announced while refused: {tx:?}"),
            Ok(Some(_)) => {}
            other => panic!("the sync never failed: {other:?}"),
        }
    }
    server.state.lock().unwrap().refuse.clear();
    assert_eq!(
        staged(&[next_announcement(&mut events).await]),
        [(paid.to_string(), TxStage::Mempool)]
    );
    manager.live_stop().await;
}

// --- the network a wallet belongs to ------------------------------------------------

/// The live watch hands a sync the server it listens to, to try first.
/// A wallet's sync takes it only when the watch listens for the
/// wallet's own network, on a server its backend names: the watch may
/// have moved to another network, or another backend, since the sync
/// was asked for, and a wallet's addresses never go to a server of
/// another network. A descriptor wallet and a single address alike.
#[tokio::test]
async fn a_sync_never_takes_a_watch_server_of_another_network() {
    let ours = FakeElectrum::start().await;
    let theirs = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, descriptor) = cold_wallet(dir.path(), &ours).await;
    let address = manager
        .add_wallet(
            "Watched",
            &crate::input::parse_input(ADDRESS).unwrap(),
            Network::Signet,
        )
        .await
        .unwrap()
        .id;
    let endpoint = |server: &FakeElectrum| {
        crate::chain::endpoints(
            &server.backend(),
            Network::Signet,
            &crate::chain::TrustedCerts::new(),
        )
        .unwrap()
        .remove(0)
    };
    for wallet in [&descriptor, &address] {
        for told in [
            (Network::Mainnet, endpoint(&theirs)),
            (Network::Signet, endpoint(&theirs)),
            (Network::Mainnet, endpoint(&ours)),
        ] {
            let (_, answered) = manager
                .sync_wallet_read(
                    wallet,
                    Reach::Checked,
                    Some(told.clone()),
                    &Spare::default(),
                )
                .await
                .unwrap();
            assert_eq!(answered, Some(endpoint(&ours)), "{told:?}");
        }
        let (_, answered) = manager
            .sync_wallet_read(
                wallet,
                Reach::Checked,
                Some((Network::Signet, endpoint(&ours))),
                &Spare::default(),
            )
            .await
            .unwrap();
        assert_eq!(answered, Some(endpoint(&ours)));
    }
    assert!(
        theirs.state.lock().unwrap().asked.is_empty(),
        "the other server heard of the wallet"
    );
}

/// The server whose answer a wallet's last sync is stamped with.
async fn answered_by(manager: &WalletManager, wallet: &str) -> Option<String> {
    let state = manager.state.lock().await;
    find_record(&state.payload, wallet)
        .ok()?
        .meta
        .last_sync
        .as_ref()?
        .server
        .clone()
}

/// An automatic backend whose rotation is one Esplora server and whose
/// catalogue lists `electrum`, all of them local, and a manager on it
/// watching [`ADDRESS`], synced once before any watch.
async fn automatic(
    dir: &std::path::Path,
    rotation: &FakeMempool,
    electrum: &[&FakeElectrum],
) -> (crate::chain::public::StandIn, WalletManager, String) {
    let stand_in = crate::chain::public::stand_in(
        &[format!("http://{}/api", rotation.address)],
        &electrum
            .iter()
            .map(|server| format!("tcp://{}", server.address))
            .collect::<Vec<_>>(),
    );
    let (manager, wallet) = watching(dir, crate::chain::BackendConfig::default()).await;
    manager.sync_wallet(&wallet).await.unwrap();
    (stand_in, manager, wallet)
}

/// While the watch has a session, a sync that names no server, such as
/// the one the app runs when it opens, goes first to the watch's server
/// and not to the head of the rotation: with the automatic backend, the
/// syncs show the wallets to the operator the watch already shows them
/// to, not to a second one.
#[tokio::test]
async fn a_sync_goes_first_to_the_server_the_watch_talks_to() {
    let rotation = FakeMempool::start(false, 0).await;
    let live = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (_stand_in, manager, wallet) = automatic(dir.path(), &rotation, &[&live]).await;
    let rotation_key = format!("esplora 127.0.0.1 {}", rotation.address.port());
    assert_eq!(answered_by(&manager, &wallet).await, Some(rotation_key));

    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    quiet_start(&mut events).await;
    manager.sync_wallet(&wallet).await.unwrap();
    assert_eq!(
        answered_by(&manager, &wallet).await,
        Some(format!("electrum 127.0.0.1 {}", live.address.port()))
    );
    manager.live_stop().await;
}

/// The sync the app runs as it opens races the watch that starts with
/// it: it waits for the watch's first session, then goes to its server,
/// not to the head of the rotation, so that opening the app shows the
/// wallets to one operator only.
#[tokio::test]
async fn the_opening_sync_waits_for_the_first_session() {
    let rotation = FakeMempool::start(false, 0).await;
    let live = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (_stand_in, manager, wallet) = automatic(dir.path(), &rotation, &[&live]).await;
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    live.state.lock().unwrap().gate = Some(("server.version", gate.clone()));

    let _events = manager.live_start_with(Some(timings())).await.unwrap();
    let opening = {
        let manager = manager.clone();
        let wallet = wallet.clone();
        tokio::spawn(async move { manager.sync_wallet(&wallet).await })
    };
    let started = std::time::Instant::now();
    while !live.was_asked("server.version") {
        assert!(
            started.elapsed() < WAIT,
            "the watch never reached its server"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !opening.is_finished(),
        "the sync went out before the watch's first session"
    );
    gate.add_permits(100);
    opening.await.unwrap().unwrap();
    assert_eq!(
        answered_by(&manager, &wallet).await,
        Some(format!("electrum 127.0.0.1 {}", live.address.port()))
    );
    manager.live_stop().await;
}

/// A watch that has no session yet, its first server refused and the
/// next one not answering, sends no sync to either: a server the watch
/// could not reach, such as one on a port the network drops, would make
/// every sync wait on it before the next. The sync waits for the
/// watch's first session no longer than [`Timings::first_session`],
/// then keeps to its order.
#[tokio::test]
async fn a_sync_never_goes_first_where_the_watch_failed() {
    let rotation = FakeMempool::start(false, 0).await;
    let refused = FakeElectrum::start().await;
    refused.state.lock().unwrap().genesis = Some(bdk_wallet::bitcoin::Network::Testnet4);
    let stalled = FakeElectrum::start().await;
    stalled.state.lock().unwrap().silent = true;
    let dir = tempfile::tempdir().unwrap();
    let (_stand_in, manager, wallet) =
        automatic(dir.path(), &rotation, &[&refused, &stalled]).await;

    let pace = crate::watch::Timings {
        connect: Duration::from_secs(60),
        refused: Duration::from_secs(3600),
        first_session: Duration::from_millis(300),
        ..timings()
    };
    let _events = manager.live_start_with(Some(pace)).await.unwrap();
    let opening = std::time::Instant::now();
    while !stalled.was_asked("server.version") {
        assert!(
            opening.elapsed() < WAIT,
            "the watch never reached the second server"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(refused.was_asked("server.version"));
    assert_eq!(manager.live_server(), None);

    let asked = |server: &FakeElectrum| server.state.lock().unwrap().asked.len();
    let (refused_before, stalled_before) = (asked(&refused), asked(&stalled));
    manager.sync_wallet(&wallet).await.unwrap();
    assert_eq!(
        asked(&refused),
        refused_before,
        "the sync went to the refused server"
    );
    assert_eq!(
        asked(&stalled),
        stalled_before,
        "the sync went to the stalled server"
    );
    assert_eq!(
        answered_by(&manager, &wallet).await,
        Some(format!("esplora 127.0.0.1 {}", rotation.address.port()))
    );
    manager.live_stop().await;
}

/// The first pass has one deadline, counted from the start of the
/// watch: a server that never answers holds the first sync back once,
/// not every sync in turn. A new configuration opens a pass of its own,
/// which the syncs wait out again.
#[tokio::test]
async fn the_first_pass_has_one_deadline_per_configuration() {
    let rotation = FakeMempool::start(false, 0).await;
    let stalled = FakeElectrum::start().await;
    stalled.state.lock().unwrap().silent = true;
    let dir = tempfile::tempdir().unwrap();
    let (_stand_in, manager, wallet) = automatic(dir.path(), &rotation, &[&stalled]).await;
    let budget = Duration::from_secs(1);
    let pace = crate::watch::Timings {
        connect: Duration::from_secs(60),
        first_session: budget,
        ..timings()
    };
    let started = std::time::Instant::now();
    let _events = manager.live_start_with(Some(pace)).await.unwrap();
    manager.sync_wallet(&wallet).await.unwrap();
    let first = started.elapsed();
    assert!(
        first >= budget,
        "the first sync went out at once: {first:?}"
    );
    // One that waits takes the whole budget every time; one that does not
    // is only now and then as slow, on a busy machine.
    let mut later = Vec::new();
    while later.last().is_none_or(|took| *took >= budget) {
        assert!(later.len() < 10, "every sync waited again: {later:?}");
        let started = std::time::Instant::now();
        manager.sync_wallet(&wallet).await.unwrap();
        later.push(started.elapsed());
    }

    let started = std::time::Instant::now();
    manager
        .set_tor_settings(crate::chain::tor::TorSettings {
            mode: crate::chain::tor::TorMode::System,
            socks_proxy: None,
        })
        .await
        .unwrap();
    manager.sync_wallet(&wallet).await.unwrap();
    let anew = started.elapsed();
    assert!(
        anew >= budget,
        "a new configuration was not waited for: {anew:?}"
    );
    manager.live_stop().await;
}

/// What does not wait for the first pass: a rescan the person asked
/// for, and the sync of a wallet of another network than the watch's,
/// which has no server for it.
#[tokio::test]
async fn a_rescan_and_another_network_do_not_wait_for_the_first_pass() {
    let rotation = FakeMempool::start(false, 0).await;
    let stalled = FakeElectrum::start().await;
    stalled.state.lock().unwrap().silent = true;
    let dir = tempfile::tempdir().unwrap();
    let (_stand_in, manager, wallet) = automatic(dir.path(), &rotation, &[&stalled]).await;
    // A testnet4 wallet, its own server one that refuses at once.
    manager
        .set_backend(
            Network::Testnet4,
            crate::chain::BackendConfig::CustomEsplora {
                url: "http://127.0.0.1:9".to_owned(),
                own_node: false,
            },
        )
        .await
        .unwrap();
    let parsed = crate::input::parse_input(
        "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/<0;1>/*)",
    )
    .unwrap();
    let elsewhere = manager
        .add_wallet("Elsewhere", &parsed, Network::Testnet4)
        .await
        .unwrap()
        .id;
    // Nothing here waits it out, unless it is wrong.
    let budget = Duration::from_secs(60);
    let pace = crate::watch::Timings {
        connect: budget * 2,
        first_session: budget,
        ..timings()
    };
    let _events = manager.live_start_with(Some(pace)).await.unwrap();

    let started = std::time::Instant::now();
    manager.rescan_wallet(&wallet).await.unwrap();
    let rescan = started.elapsed();
    let started = std::time::Instant::now();
    let _ = manager.sync_wallet(&elsewhere).await;
    let other = started.elapsed();
    assert!(rescan < budget / 2, "the rescan waited: {rescan:?}");
    assert!(
        other < budget / 2,
        "a testnet4 sync waited for a signet watch: {other:?}"
    );
    manager.live_stop().await;
}

/// A watch started on an empty vault has no session to open, and its
/// first pass is over at once; the first wallet added opens one, which
/// the sync of that wallet waits for, instead of going to the head of
/// the rotation while the watch reaches its operator.
#[tokio::test]
async fn the_first_wallet_of_an_empty_watch_waits_for_its_session() {
    let rotation = FakeMempool::start(false, 0).await;
    let stalled = FakeElectrum::start().await;
    stalled.state.lock().unwrap().silent = true;
    let _stand_in = crate::chain::public::stand_in(
        &[format!("http://{}/api", rotation.address)],
        &[format!("tcp://{}", stalled.address)],
    );
    let dir = tempfile::tempdir().unwrap();
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    manager.set_active_network(Network::Signet).await.unwrap();
    let budget = Duration::from_millis(800);
    let pace = crate::watch::Timings {
        connect: Duration::from_secs(60),
        first_session: budget,
        ..timings()
    };
    let _events = manager.live_start_with(Some(pace)).await.unwrap();
    // Past the deadline of the empty start, whatever it was.
    tokio::time::sleep(budget * 2).await;

    let parsed = crate::input::parse_input(ADDRESS).unwrap();
    let wallet = manager
        .add_wallet("Watched", &parsed, Network::Signet)
        .await
        .unwrap()
        .id;
    let started = std::time::Instant::now();
    manager.sync_wallet(&wallet).await.unwrap();
    let first = started.elapsed();
    assert!(
        first >= budget * 3 / 4,
        "the first sync of the first wallet went out at once: {first:?}"
    );
    manager.live_stop().await;
}

/// A sync that arrives while the watch is being started waits for that
/// start, then for the first pass of the watch it starts, instead of
/// going out before the watch exists.
#[tokio::test]
async fn a_sync_waits_for_a_start_under_way() {
    let rotation = FakeMempool::start(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let (_stand_in, manager, wallet) = automatic(dir.path(), &rotation, &[]).await;
    let starting = Starting::begin(&manager.live_starting);
    let sync = {
        let manager = manager.clone();
        let wallet = wallet.clone();
        tokio::spawn(async move { manager.sync_wallet(&wallet).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!sync.is_finished(), "the sync went out during the start");
    drop(starting);
    sync.await.unwrap().unwrap();
}

/// Once the first pass is over, the lists of wallets the syncs hand the
/// watch make no later sync wait.
#[tokio::test]
async fn syncs_after_the_first_pass_do_not_wait() {
    let rotation = FakeMempool::start(false, 0).await;
    let live = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (_stand_in, manager, wallet) = automatic(dir.path(), &rotation, &[&live]).await;
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    quiet_start(&mut events).await;
    // It hands the watch its list, which the next ones could wait for.
    manager.sync_wallet(&wallet).await.unwrap();
    // One that waits takes a second at least every time; one that does not
    // is only now and then as slow, on a busy machine.
    let wait = Duration::from_secs(1);
    let mut later = Vec::new();
    while later.last().is_none_or(|took| *took >= wait) {
        assert!(later.len() < 10, "every sync waited: {later:?}");
        let started = std::time::Instant::now();
        manager.sync_wallet(&wallet).await.unwrap();
        later.push(started.elapsed());
    }
    manager.live_stop().await;
}

/// A server behind the wallet whose chain never meets the wallet's, one
/// of another network: the sync fails, saying so once the first block
/// differs, and the payment the wallet holds is not taken for gone from
/// the chain. A server that only lags is read as before.
#[tokio::test]
async fn a_server_behind_on_another_chain_is_refused() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = cold_wallet(dir.path(), &server).await;
    let pending = pay(&server, 2, &receive_script(1), 5_000, 0);
    manager.sync_wallet(&wallet).await.unwrap();
    let held = || async {
        let snapshot = manager.wallet_snapshot(&wallet).await.unwrap();
        snapshot.txs.iter().any(|tx| tx.txid == pending)
    };
    assert!(held().await);

    {
        let mut state = server.state.lock().unwrap();
        state.height = 50;
        state.genesis = Some(bdk_wallet::bitcoin::Network::Testnet4);
        state.histories.clear();
    }
    let refused = manager.rescan_wallet(&wallet).await.unwrap_err();
    assert!(
        refused.to_string().contains(crate::chain::ANOTHER_NETWORK),
        "{refused}"
    );
    assert!(manager.sync_wallet(&wallet).await.is_err());
    assert!(held().await, "the payment was taken for gone");

    // The same chain, only behind: read.
    server.state.lock().unwrap().genesis = None;
    manager.sync_wallet(&wallet).await.unwrap();
}

/// A watched address keeps no chain to hold a server to: the server is
/// asked for its genesis block instead, over either protocol, and one of
/// another network is refused before it answers for an address that
/// network spells alike.
#[tokio::test]
async fn an_address_is_never_read_on_another_network() {
    let electrum = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), electrum.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();
    electrum.state.lock().unwrap().genesis = Some(bdk_wallet::bitcoin::Network::Testnet4);
    let refused = manager.sync_wallet(&wallet).await.unwrap_err();
    assert!(refused.to_string().contains("another network"), "{refused}");

    let esplora = FakeMempool::start(false, 0).await;
    manager
        .set_backend(Network::Signet, esplora.backend())
        .await
        .unwrap();
    manager.sync_wallet(&wallet).await.unwrap();
    esplora.state.lock().unwrap().genesis = Some(bdk_wallet::bitcoin::Network::Testnet4);
    let refused = manager.sync_wallet(&wallet).await.unwrap_err();
    assert!(refused.to_string().contains("another network"), "{refused}");
}

/// The watch moves to another network while it owes a wallet of the old
/// one a sync that failed. That sync is dropped with the old network:
/// a block on the new one runs nothing for the old wallet.
#[tokio::test]
async fn a_new_network_drops_what_the_watch_owed_the_old_one() {
    let old = FakeElectrum::start().await;
    let new = FakeElectrum::start().await;
    new.state.lock().unwrap().genesis = Some(bdk_wallet::bitcoin::Network::Regtest);
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), old.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();
    manager
        .set_backend(Network::Regtest, new.backend())
        .await
        .unwrap();
    manager
        .add_wallet(
            "Elsewhere",
            &crate::input::parse_input(DESCRIPTOR).unwrap(),
            Network::Regtest,
        )
        .await
        .unwrap();
    let pace = crate::watch::Timings {
        due: Duration::from_secs(3600),
        ..timings()
    };
    let mut events = manager.live_start_with(Some(pace)).await.unwrap();
    quiet_start(&mut events).await;

    old.state
        .lock()
        .unwrap()
        .refuse
        .insert("blockchain.scripthash.get_history", "busy".to_owned());
    let payment = transaction(&[nowhere(6, 0)], &[(ADDRESS_SCRIPT, 14_000)]);
    old.add_tx(&payment);
    old.set_history(ADDRESS_SCRIPT, &[(payment.compute_txid(), 0)]);
    old.set_status(ADDRESS_SCRIPT, "in the mempool");
    loop {
        match tokio::time::timeout(WAIT, events.next()).await {
            Ok(Some(LiveEvent::SyncFailed { wallet_id, .. })) if wallet_id == wallet => break,
            Ok(Some(_)) => {}
            other => panic!("the sync never failed: {other:?}"),
        }
    }
    let asked_before = old.state.lock().unwrap().asked.len();
    manager.set_active_network(Network::Regtest).await.unwrap();
    old.state.lock().unwrap().refuse.clear();

    // Subscribed on the new server, then a block there.
    let started = std::time::Instant::now();
    while new.subscriptions().first().is_none_or(Vec::is_empty) {
        assert!(started.elapsed() < WAIT, "never subscribed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    new.state.lock().unwrap().height = 101;
    new.push(
        serde_json::json!({
            "jsonrpc": "2.0", "method": "blockchain.headers.subscribe",
            "params": [{ "height": 101, "hex": crate::testkit::header_at(101) }],
        })
        .to_string(),
    );
    loop {
        match tokio::time::timeout(WAIT, events.next()).await {
            Ok(Some(LiveEvent::NewBlock { height: 101 })) => break,
            Ok(Some(_)) => {}
            other => panic!("no block: {other:?}"),
        }
    }
    while tokio::time::timeout(QUIET, events.next()).await.is_ok() {}
    let asked: Vec<String> = old.state.lock().unwrap().asked[asked_before..].to_vec();
    assert!(asked.is_empty(), "the old wallet was synced: {asked:?}");
    manager.live_stop().await;
}

// --- how soon ---------------------------------------------------------------------

/// The next transaction the watch hands out.
async fn next_announcement(events: &mut LiveEvents) -> LiveTx {
    loop {
        match tokio::time::timeout(WAIT, events.next()).await {
            Ok(Some(LiveEvent::Transaction(tx))) => return tx,
            Ok(Some(LiveEvent::SyncFailed { message, .. })) => panic!("the sync failed: {message}"),
            Ok(Some(_)) => {}
            Ok(None) => panic!("the watch stopped"),
            Err(_) => panic!("nothing announced within {WAIT:?}"),
        }
    }
}

/// With the watch's own timings, not the short ones of the other tests:
/// a payment enters the mempool right after the watch caught up, and a
/// block takes it half a second after it was announced. The server
/// pushes each change, and each is announced within about a second of
/// the push, however soon it follows the one before.
#[tokio::test]
async fn an_arrival_and_its_confirmation_are_announced_within_seconds() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();
    let pace = crate::watch::Timings::of(&manager.watch_config().await);
    // How long the watch may hold an announcement back is read from its
    // timings: the clock of a busy machine cannot tell one second from
    // three.
    let held = pace.quiet + pace.gap;
    assert!(held < Duration::from_secs(2), "held back {held:?}");
    let burst = pace.burst;
    assert!(burst <= Duration::from_secs(2), "a burst holds {burst:?}");
    let mut events = manager.live_start_with(Some(pace)).await.unwrap();
    quiet_start(&mut events).await;

    let payment = transaction(&[nowhere(4, 0)], &[(ADDRESS_SCRIPT, 12_000)]);
    let paid = payment.compute_txid();
    server.add_tx(&payment);
    server.set_history(ADDRESS_SCRIPT, &[(paid, 0)]);
    let pushed = std::time::Instant::now();
    server.set_status(ADDRESS_SCRIPT, "in the mempool");
    let arrival = next_announcement(&mut events).await;
    let arrived_in = pushed.elapsed();
    assert_eq!(staged(&[arrival]), [(paid.to_string(), TxStage::Mempool)]);

    tokio::time::sleep(Duration::from_millis(500)).await;
    server.state.lock().unwrap().height = 101;
    server.set_history(ADDRESS_SCRIPT, &[(paid, 101)]);
    let pushed = std::time::Instant::now();
    server.push(
        serde_json::json!({
            "jsonrpc": "2.0", "method": "blockchain.headers.subscribe",
            "params": [{ "height": 101, "hex": crate::testkit::header_at(101) }],
        })
        .to_string(),
    );
    server.set_status(ADDRESS_SCRIPT, "in a block");
    let confirmation = next_announcement(&mut events).await;
    let confirmed_in = pushed.elapsed();
    assert_eq!(
        staged(&[confirmation]),
        [(paid.to_string(), TxStage::Confirmed)]
    );
    println!("announced {arrived_in:?} and {confirmed_in:?} after the push");
    // Locally both come in about half a second. A shared CI runner can
    // stall for seconds on its own, and a push the watch missed would
    // wait for the next poll, a minute away: ten seconds tells the two
    // apart without failing on a busy machine.
    let bound = Duration::from_secs(10);
    assert!(arrived_in < bound, "the arrival took {arrived_in:?}");
    assert!(
        confirmed_in < bound,
        "the confirmation took {confirmed_in:?}"
    );
    manager.live_stop().await;
}

// --- a server that forges changes ---------------------------------------------

/// The next sync of `wallet` the watch hands out, and how long it took
/// to come.
async fn next_sync(events: &mut LiveEvents, wallet: &str) -> (SyncReport, Duration) {
    let started = std::time::Instant::now();
    loop {
        match tokio::time::timeout(WAIT, events.next()).await {
            Ok(Some(LiveEvent::WalletSynced { report })) if report.wallet_id == wallet => {
                return (report, started.elapsed());
            }
            Ok(Some(LiveEvent::SyncFailed { message, .. })) => panic!("the sync failed: {message}"),
            Ok(Some(_)) => {}
            Ok(None) => panic!("the watch stopped"),
            Err(_) => panic!("no sync within {WAIT:?}"),
        }
    }
}

/// Past two pushed changes in a row that a sync found nothing behind,
/// the next one waits, twice as long each time, up to the cap. Blocks
/// never wait, nor does another wallet, and a sync that finds something
/// ends the wait.
#[test]
fn a_change_no_sync_finds_is_heard_less_and_less_often() {
    let second = Duration::from_secs(1);
    let pace = crate::watch::Timings {
        hold: second,
        hold_cap: second * 5,
        ..timings()
    };
    let pushed = &Asked::of(ChangeReason::Activity, Vec::new());
    let block = &Asked::of(ChangeReason::NewBlock, Vec::new());
    let mut futile = Futile::default();
    for _ in 0..FREE_FUTILE {
        assert_eq!(futile.hold("w", pushed, &pace), Duration::ZERO);
        futile.settle("w", pushed, false);
    }
    let holds: Vec<Duration> = (0..5)
        .map(|_| {
            let hold = futile.hold("w", pushed, &pace);
            futile.settle("w", pushed, false);
            hold
        })
        .collect();
    assert_eq!(holds, [1, 2, 4, 5, 5].map(|n| second * n));
    assert_eq!(futile.hold("w", block, &pace), Duration::ZERO);
    assert_eq!(futile.hold("other", pushed, &pace), Duration::ZERO);
    // A block that finds nothing is no claim of the server's.
    futile.settle("w", block, false);
    assert_eq!(futile.hold("w", pushed, &pace), second * 5);
    futile.settle("w", block, true);
    assert_eq!(futile.hold("w", pushed, &pace), Duration::ZERO);

    // Statuses that differ after a reconnection are the server's word as
    // much as a pushed change: one that drops the connection again and
    // again with statuses it made up is held the same. What the watch
    // reads of its own accord is not.
    let reconnected = &Asked::of(ChangeReason::Reconnected, vec!["00".to_owned()]);
    let looked = &Asked::of(ChangeReason::NewBlock, vec!["00".to_owned()]);
    let mut futile = Futile::default();
    for _ in 0..FREE_FUTILE {
        futile.settle("w", reconnected, false);
        futile.settle("w", looked, false);
    }
    assert_eq!(futile.hold("w", reconnected, &pace), second);
    assert_eq!(futile.hold("w", looked, &pace), Duration::ZERO);
}

/// A server forges a new status for the watched address again and
/// again, where nothing moved. The first two are synced at once, the
/// next ones wait longer and longer, and a payment that does arrive is
/// still announced.
#[tokio::test]
async fn a_server_that_forges_changes_is_heard_less_and_less() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();
    let hold = Duration::from_secs(1);
    let pace = crate::watch::Timings {
        hold,
        hold_cap: hold * 2,
        ..timings()
    };
    let mut events = manager.live_start_with(Some(pace)).await.unwrap();
    quiet_start(&mut events).await;

    let mut forged = 0u32;
    let mut forge = || {
        forged += 1;
        server.set_status(ADDRESS_SCRIPT, &format!("forged {forged}"));
    };
    for _ in 0..FREE_FUTILE {
        forge();
        let (report, _) = next_sync(&mut events, &wallet).await;
        assert!(report.new_txs.is_empty());
    }
    forge();
    let (_, waited) = next_sync(&mut events, &wallet).await;
    assert!(waited >= hold, "{waited:?}");
    forge();
    let (_, waited) = next_sync(&mut events, &wallet).await;
    assert!(waited >= hold * 2, "{waited:?}");

    let payment = transaction(&[nowhere(3, 0)], &[(ADDRESS_SCRIPT, 7_000)]);
    server.add_tx(&payment);
    server.set_history(ADDRESS_SCRIPT, &[(payment.compute_txid(), 0)]);
    server.set_status(ADDRESS_SCRIPT, "paid");
    assert_eq!(
        staged(&caught_up(&mut events, &wallet).await),
        [(payment.compute_txid().to_string(), TxStage::Mempool)]
    );
    manager.live_stop().await;
}

// --- replacements ---------------------------------------------------------------

/// Syncs, then claims what the sync found.
async fn sync_and_claim(manager: &WalletManager, wallet: &str) -> Vec<LiveTx> {
    let report = manager.sync_wallet(wallet).await.unwrap();
    manager.claim_announcements(&report).await.unwrap()
}

/// A watched address, synced once with nothing on it, then paid 50 000
/// sats by a transaction spending output 0 of `0x22…`, announced.
async fn paid(server: &FakeMempool, dir: &std::path::Path) -> (WalletManager, String) {
    let (manager, wallet) = watching(dir, server.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();
    server.state.lock().unwrap().address_txs = vec![esplora_payment(0x11, 0x22, 50_000, false)];
    assert_eq!(
        staged(&sync_and_claim(&manager, &wallet).await),
        [(txid(0x11), TxStage::Mempool)]
    );
    (manager, wallet)
}

/// The sender bumps the fee twice: the wallet is told once that the
/// payment is coming, and once that it confirmed.
#[tokio::test]
async fn a_fee_bump_is_announced_once_and_confirms_once() {
    let server = FakeMempool::start(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = paid(&server, dir.path()).await;
    for (bump, sats) in [(0x12, 49_800), (0x13, 49_600)] {
        server.state.lock().unwrap().address_txs = vec![esplora_payment(bump, 0x22, sats, false)];
        assert!(sync_and_claim(&manager, &wallet).await.is_empty());
    }
    server.state.lock().unwrap().address_txs = vec![esplora_payment(0x13, 0x22, 49_600, true)];
    let claimed = sync_and_claim(&manager, &wallet).await;
    assert_eq!(staged(&claimed), [(txid(0x13), TxStage::Confirmed)]);
    assert_eq!(claimed[0].net_sats, 49_600);
    // Under the txid it was first announced under, across both bumps.
    assert_eq!(claimed[0].replaces, Some(txid(0x11)));
    assert!(sync_and_claim(&manager, &wallet).await.is_empty());
}

/// Moves the payments a sync saw vanish ten minutes back, as if the
/// next sync came that much later.
async fn ten_minutes_on(manager: &WalletManager) {
    for entry in &mut manager.state.lock().await.payload.vanishing {
        entry.missed_at -= news::DROPPED_AFTER;
    }
}

/// The sender replaces the payment with one that no longer pays the
/// address: it vanishes, and that is said once, by the sync that does
/// not see it either ten minutes after the first.
#[tokio::test]
async fn a_bump_that_stops_paying_is_announced_as_dropped_once() {
    let server = FakeMempool::start(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = paid(&server, dir.path()).await;
    server.state.lock().unwrap().address_txs = Vec::new();
    assert!(sync_and_claim(&manager, &wallet).await.is_empty());
    // Read again at once: the same server may still lag.
    assert!(sync_and_claim(&manager, &wallet).await.is_empty());
    ten_minutes_on(&manager).await;
    let claimed = sync_and_claim(&manager, &wallet).await;
    assert_eq!(
        claimed,
        [LiveTx {
            wallet_id: wallet.clone(),
            txid: txid(0x11),
            net_sats: 50_000,
            stage: TxStage::Dropped,
            replaces: None,
        }]
    );
    assert!(sync_and_claim(&manager, &wallet).await.is_empty());
}

/// A server that does not list the payment, one that lags or one of a
/// rotation that never heard of it, and the next sync lists it again:
/// it is never said dropped, and the vault keeps nothing of it.
#[tokio::test]
async fn a_payment_one_sync_misses_is_not_announced_as_dropped() {
    let server = FakeMempool::start(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = paid(&server, dir.path()).await;
    server.state.lock().unwrap().address_txs = Vec::new();
    assert!(sync_and_claim(&manager, &wallet).await.is_empty());
    server.state.lock().unwrap().address_txs = vec![esplora_payment(0x11, 0x22, 50_000, false)];
    ten_minutes_on(&manager).await;
    assert!(sync_and_claim(&manager, &wallet).await.is_empty());
    assert!(manager.state.lock().await.payload.vanishing.is_empty());
    assert!(sync_and_claim(&manager, &wallet).await.is_empty());
}

/// A wallet removed takes with it the payments its syncs saw vanish:
/// kept, they stayed in the vault for days, a removed wallet's.
#[tokio::test]
async fn a_removed_wallet_leaves_no_vanished_payment_behind() {
    let server = FakeMempool::start(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = paid(&server, dir.path()).await;
    server.state.lock().unwrap().address_txs = Vec::new();
    assert!(sync_and_claim(&manager, &wallet).await.is_empty());
    assert_eq!(manager.state.lock().await.payload.vanishing.len(), 1);
    manager.remove_wallet(&wallet).await.unwrap();
    assert!(manager.state.lock().await.payload.vanishing.is_empty());
}

/// While the watch runs, a payment a sync saw vanish is looked at again
/// ten minutes on, and said dropped then: nothing moves on its scripts
/// after it left, and the next sync that reads them may be a day away.
#[tokio::test]
async fn the_watch_looks_again_at_a_payment_that_vanished() {
    let server = FakeMempool::start(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = paid(&server, dir.path()).await;
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    assert!(caught_up(&mut events, &wallet).await.is_empty());
    server.state.lock().unwrap().address_txs = Vec::new();
    assert!(sync_and_claim(&manager, &wallet).await.is_empty());
    ten_minutes_on(&manager).await;
    let dropped = next_announcement(&mut events).await;
    assert_eq!(
        (dropped.txid.as_str(), dropped.stage),
        (txid(0x11).as_str(), TxStage::Dropped)
    );
    manager.live_stop().await;
}

/// The sender replaces the payment with one that leaves the address a
/// single sat: no fee bump. The replacement is announced for what it
/// pays, and the payment announced first as dropped.
#[tokio::test]
async fn a_replacement_that_cuts_the_payment_is_announced() {
    let server = FakeMempool::start(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = paid(&server, dir.path()).await;
    server.state.lock().unwrap().address_txs = vec![esplora_payment(0x12, 0x22, 1, false)];
    let claimed = sync_and_claim(&manager, &wallet).await;
    assert_eq!(
        staged(&claimed),
        [
            (txid(0x12), TxStage::Mempool),
            (txid(0x11), TxStage::Dropped)
        ]
    );
    assert_eq!(claimed[0].net_sats, 1);
    assert_eq!(claimed[1].net_sats, 50_000);
    assert!(sync_and_claim(&manager, &wallet).await.is_empty());
}

/// Replaced by a transaction that pays the address and is already in a
/// block: one confirmation, and nothing vanished.
#[tokio::test]
async fn a_replacement_that_confirms_is_announced_once() {
    let server = FakeMempool::start(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = paid(&server, dir.path()).await;
    server.state.lock().unwrap().address_txs = vec![esplora_payment(0x12, 0x22, 49_800, true)];
    assert_eq!(
        staged(&sync_and_claim(&manager, &wallet).await),
        [(txid(0x12), TxStage::Confirmed)]
    );
    assert!(sync_and_claim(&manager, &wallet).await.is_empty());
}

/// The same three cases through the engine of a descriptor wallet: a
/// replacement it sees last in the mempool wins, an eviction removes a
/// payment, a block settles it.
#[test]
fn a_descriptor_wallet_tells_replacements_and_vanished_payments() {
    use bdk_wallet::KeychainKind;
    use bdk_wallet::bitcoin::BlockHash;
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};

    use crate::store::VaultPayload;
    use crate::wallet::views;

    /// BIP-84 test vector account, on testnet paths: public.
    const EXTERNAL: &str = "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/0/*)";
    const NOW: u64 = 1_800_000_000;

    let mut engine = bdk_wallet::Wallet::create_single(EXTERNAL)
        .network(bdk_wallet::bitcoin::Network::Signet)
        .create_wallet_no_persist()
        .unwrap();
    let ours = engine
        .reveal_next_address(KeychainKind::External)
        .script_pubkey()
        .to_hex_string();
    let theirs = crate::testkit::script(9);
    let mut payload = VaultPayload::default();
    // One sync at `now` that read `read` of the wallet's scripts, all of
    // them with `None`: what the engine holds after `change`, against
    // before.
    let mut sync_reading = |engine: &mut bdk_wallet::Wallet,
                            now: u64,
                            read: Option<&std::collections::HashSet<ScriptBuf>>,
                            change: &dyn Fn(&mut bdk_wallet::Wallet)| {
        let vanishing = news::vanishing(&payload, "w");
        let before = views::known(engine);
        change(engine);
        let moves = views::moves(engine, &before);
        let recheck = views::recheck(engine, &vanishing, read);
        news::record(&mut payload, "w", false, &moves, now);
        news::settle(&mut payload, "w", &recheck, now);
        news::claim(&mut payload, "w", 10, now)
    };
    let mut sync = |engine: &mut bdk_wallet::Wallet, change: &dyn Fn(&mut bdk_wallet::Wallet)| {
        sync_reading(engine, NOW, None, change)
    };
    let pays = |n: u8, sats: u64| transaction(&[nowhere(n, 0)], &[(ours.as_str(), sats)]);

    // A payment, then two fee bumps of it, seen later each time.
    let first = pays(1, 50_000);
    let claimed = sync(&mut engine, &|engine| {
        engine.apply_unconfirmed_txs([(first.clone(), 100)])
    });
    assert_eq!(
        staged(&claimed),
        [(first.compute_txid().to_string(), TxStage::Mempool)]
    );
    let mut last = first;
    for (sats, seen_at) in [(49_800, 200), (49_600, 300)] {
        let bump = pays(1, sats);
        let claimed = sync(&mut engine, &|engine| {
            engine.apply_unconfirmed_txs([(bump.clone(), seen_at)])
        });
        assert!(claimed.is_empty(), "{claimed:?}");
        last = bump;
    }
    // A block takes the last one.
    let block = BlockId {
        height: 10,
        hash: BlockHash::from_byte_array([1; 32]),
    };
    let mined = last.compute_txid();
    let claimed = sync(&mut engine, &|engine| {
        let mut update = bdk_wallet::Update {
            chain: Some(engine.latest_checkpoint().push(block).unwrap()),
            ..Default::default()
        };
        update.tx_update.anchors.insert((
            ConfirmationBlockTime {
                block_id: block,
                confirmation_time: 1_700_000_600,
            },
            mined,
        ));
        engine.apply_update(update).unwrap();
    });
    assert_eq!(staged(&claimed), [(mined.to_string(), TxStage::Confirmed)]);

    // Another payment, evicted: the replacement that paid elsewhere is
    // not the wallet's to see.
    let second = pays(2, 20_000);
    sync(&mut engine, &|engine| {
        engine.apply_unconfirmed_txs([(second.clone(), 400)])
    });
    let elsewhere = transaction(&[nowhere(2, 0)], &[(theirs.as_str(), 19_900)]);
    let claimed = sync(&mut engine, &|engine| {
        engine.apply_unconfirmed_txs([(elsewhere.clone(), 500)]);
        engine.apply_evicted_txs([(second.compute_txid(), 500)]);
    });
    assert!(claimed.is_empty(), "one sync says nothing yet");
    // What the watch reads to look for it again: the script it paid.
    assert_eq!(
        views::scripts_touched_by(&engine, &[second.compute_txid().to_string()]),
        [ours.as_str()]
    );
    // Ten minutes on, a sync that read other scripts says nothing either;
    // one that read the payment's says it dropped.
    let later = NOW + news::DROPPED_AFTER;
    let other = std::collections::HashSet::from([ScriptBuf::from_hex(&theirs).unwrap()]);
    assert!(sync_reading(&mut engine, later, Some(&other), &|_| {}).is_empty());
    let paid_to = std::collections::HashSet::from([ScriptBuf::from_hex(&ours).unwrap()]);
    let claimed = sync_reading(&mut engine, later, Some(&paid_to), &|_| {});
    assert_eq!(
        staged(&claimed),
        [(second.compute_txid().to_string(), TxStage::Dropped)]
    );
    assert_eq!(claimed[0].net_sats, 20_000);
    assert!(sync_reading(&mut engine, later, None, &|_| {}).is_empty());
}

/// A block heard in the same burst as a start or a reconnection, which
/// ask for the whole wallet, or while their sync runs: the sync that
/// follows still reads the whole wallet, not only what waits for a
/// block, or a payment that landed elsewhere meanwhile is missed.
#[test]
fn a_block_does_not_narrow_a_catch_up() {
    let block = || Asked::of(ChangeReason::NewBlock, Vec::new());
    for whole in [ChangeReason::Started, ChangeReason::Reconnected] {
        let asked = Asked::of(whole, Vec::new());
        assert_eq!(asked.clone().and(block()).reach(), Reach::Complete);
        assert_eq!(block().and(asked).reach(), Reach::Complete);
    }
    assert_eq!(block().reach(), Reach::Pending);
    let pushed = Asked::of(ChangeReason::Activity, Vec::new());
    assert_eq!(pushed.and(block()).reach(), Reach::Checked);
}

/// A change pushed on one script, heard in the same burst as a start or
/// a reconnection over a transport that cannot name what it missed: the
/// sync that follows still reads the whole wallet as a catch-up does,
/// unconfirmed transactions listed, and never waits as a change the
/// syncs keep finding nothing behind may.
#[test]
fn a_pushed_change_does_not_narrow_a_catch_up() {
    let script = ScriptBuf::from_bytes(vec![0x51]);
    let pushed = || Asked::of(ChangeReason::Activity, vec![script.to_hex_string()]);
    let mut futile = Futile::default();
    for _ in 0..10 {
        futile.settle("w", &pushed(), false);
    }
    for whole in [ChangeReason::Started, ChangeReason::Reconnected] {
        let asked = Asked::of(whole, Vec::new());
        for merged in [asked.clone().and(pushed()), pushed().and(asked)] {
            assert_eq!(merged.reach(), Reach::Complete);
            assert_eq!(futile.hold("w", &merged, &timings()), Duration::ZERO);
        }
    }
    // Named scripts heard with a catch-up that names its own stay a
    // sync of those scripts.
    let named = Asked::of(ChangeReason::Started, vec!["00".to_owned()]).and(pushed());
    assert_eq!(
        named.reach(),
        Reach::Scripts(vec![ScriptBuf::from_bytes(vec![0x00]), script])
    );
}

/// The budget of the notifications is the process's, not a caller's:
/// the open app, the live watch and a background job of one process
/// draw on the same twenty a minute, and the test notification with
/// them.
/// A watched address over a script of `n`, nobody's, on signet: a
/// wallet of its own for each `n`.
async fn watching_nobodys(manager: &WalletManager, n: u8) -> String {
    use bdk_wallet::bitcoin::hashes::Hash;
    let script = bdk_wallet::bitcoin::ScriptBuf::new_p2wsh(
        &bdk_wallet::bitcoin::WScriptHash::from_byte_array([n; 32]),
    );
    let address = Address::from_script(&script, bdk_wallet::bitcoin::Network::Signet)
        .unwrap()
        .to_string();
    let parsed = crate::input::parse_input(&address).unwrap();
    manager
        .add_wallet(&format!("Wallet {n}"), &parsed, Network::Signet)
        .await
        .unwrap()
        .id
}

#[tokio::test]
async fn every_caller_draws_on_one_budget() {
    let dir = tempfile::tempdir().unwrap();
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    let caller = manager.clone();
    let mut wallets = Vec::new();
    for n in 0..30 {
        wallets.push(watching_nobodys(&manager, n).await);
    }
    let context = notice::Context {
        names: HashMap::new(),
        unit: Unit::Btc,
        masked: false,
        details: true,
    };
    let mut posted = Vec::new();
    for (i, wallet_id) in (0..30).zip(&wallets) {
        let tx = LiveTx {
            wallet_id: wallet_id.clone(),
            txid: txid(i),
            net_sats: 1_000,
            stage: TxStage::Mempool,
            replaces: None,
        };
        let held: notice::Held = std::iter::once(tx).collect();
        let by = if i % 2 == 0 { &manager } else { &caller };
        posted.extend(by.notices(wallet_id, &held, &context).await);
    }
    assert_eq!(posted.len(), notice::BUDGET as usize);
    assert_eq!(
        posted.last().map(|notice| notice.body.as_str()),
        Some("More transactions are coming in. Open Gerfaut to see them.")
    );
    assert_eq!(manager.test_notice(), None);
}

/// A batch of several wallets comes out wallet by wallet, each under its
/// own name, and the test notification says what it is.
#[tokio::test]
async fn a_batch_of_several_wallets_is_said_under_each_name() {
    let dir = tempfile::tempdir().unwrap();
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    let (w1, w2) = (
        watching_nobodys(&manager, 1).await,
        watching_nobodys(&manager, 2).await,
    );
    let test = manager.test_notice().expect("the budget is untouched");
    assert_eq!(test.title, "Gerfaut");
    assert_eq!(test.id, None);
    let tx = |wallet_id: &str, net_sats: i64| LiveTx {
        wallet_id: wallet_id.to_owned(),
        txid: txid(1),
        net_sats,
        stage: TxStage::Mempool,
        replaces: None,
    };
    let context = notice::Context {
        names: HashMap::from([
            (w1.clone(), "Spending".to_owned()),
            (w2.clone(), "Cold storage".to_owned()),
        ]),
        unit: Unit::Btc,
        masked: false,
        details: true,
    };
    let said = manager
        .notices_of([tx(&w1, -50_000), tx(&w2, 50_000)], &context)
        .await;
    assert_eq!(
        said.iter()
            .map(|notice| (notice.title.as_str(), notice.body.as_str()))
            .collect::<Vec<_>>(),
        [
            ("Spending", "0.00050000 BTC left this wallet · pending"),
            ("Cold storage", "Received 0.00050000 BTC · pending"),
        ]
    );
    assert_ne!(said[0].id, said[1].id);
}

/// A wallet removed while one of its transactions waited to be posted
/// is said nothing of: no title, no amount, not even under the app's
/// name. The other wallets of the batch are said as usual.
#[tokio::test]
async fn a_removed_wallet_is_said_nothing_of() {
    let dir = tempfile::tempdir().unwrap();
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    let add = async |name: &str, address: &str| {
        let parsed = crate::input::parse_input(address).unwrap();
        manager
            .add_wallet(name, &parsed, Network::Signet)
            .await
            .unwrap()
    };
    let cold = add(
        "Cold",
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
    )
    .await;
    let watch = add("Watch", ADDRESS).await;
    manager.remove_wallet(&cold.id).await.unwrap();
    let tx = |wallet_id: &str| LiveTx {
        wallet_id: wallet_id.to_owned(),
        txid: txid(1),
        net_sats: 50_000,
        stage: TxStage::Mempool,
        replaces: None,
    };
    // As an app may still hold it: the names read before the removal.
    let context = notice::Context {
        names: HashMap::from([
            (cold.id.clone(), "Cold".to_owned()),
            (watch.id.clone(), "Watch".to_owned()),
        ]),
        unit: Unit::Btc,
        masked: false,
        details: true,
    };
    let said = manager
        .notices_of([tx(&cold.id), tx(&watch.id)], &context)
        .await;
    let said: Vec<Option<&str>> = said
        .iter()
        .map(|notice| notice.wallet_id.as_deref())
        .collect();
    assert_eq!(said, [Some(watch.id.as_str())]);
    let held: notice::Held = std::iter::once(tx(&cold.id)).collect();
    assert!(manager.notices(&cold.id, &held, &context).await.is_empty());
}

/// An Esplora on loopback, reached as `localhost`, that knows one
/// transaction and says its first output unspent; its address, and every
/// request it had as `METHOD path`.
async fn web_api_knowing(
    tx: bdk_wallet::bitcoin::Transaction,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = asked.clone();
    let txid = tx.compute_txid();
    let raw = bdk_wallet::bitcoin::consensus::serialize(&tx);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            let line: Vec<&str> = head.split_whitespace().take(2).collect();
            let path = line.get(1).copied().unwrap_or_default().to_owned();
            log.lock().unwrap().push(line.join(" "));
            let (status, body) = if path == format!("/api/tx/{txid}/raw") {
                ("200 OK", raw.clone())
            } else if path == format!("/api/tx/{txid}/outspend/0") {
                ("200 OK", br#"{"spent":false}"#.to_vec())
            } else {
                ("404 Not Found", b"not found".to_vec())
            };
            let mut response = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            response.extend(body);
            let _ = stream.write_all(&response).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://localhost:{port}/api"), asked)
}

/// With the watch on the Electrum server of one operator, what is sent
/// goes to that operator: the preview to its web API, which says
/// in one request whether a coin is spent, and the broadcast to the
/// watch's own server. The head of the rotation, another operator, hears
/// of neither.
#[tokio::test]
async fn what_is_sent_goes_to_the_operator_of_the_watch() {
    use crate::testkit::{nowhere, script, transaction};
    use bdk_wallet::bitcoin::OutPoint;

    let rotation = FakeMempool::start(false, 0).await;
    let live = FakeElectrum::start().await;
    let funding = transaction(&[nowhere(1, 0)], &[(script(3).as_str(), 50_000)]);
    let (web, web_asked) = web_api_knowing(funding.clone()).await;
    let _stand_in = crate::chain::public::stand_in(
        &[format!("http://{}/api", rotation.address), web],
        &[format!("tcp://localhost:{}", live.address.port())],
    );
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), crate::chain::BackendConfig::default()).await;
    manager.sync_wallet(&wallet).await.unwrap();
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    quiet_start(&mut events).await;

    let mut pasted = transaction(
        &[OutPoint::new(funding.compute_txid(), 0)],
        &[(script(9).as_str(), 49_000)],
    );
    pasted.input[0].witness.push([0x30; 71]);
    pasted.input[0].witness.push([0x02; 33]);
    let hex = bdk_wallet::bitcoin::consensus::encode::serialize_hex(&pasted);

    let preview = manager
        .preview_transaction(&hex, Network::Signet)
        .await
        .unwrap();
    assert_eq!(
        preview.inputs[0].value_sats,
        Some(50_000),
        "{:?}",
        preview.warnings
    );
    assert!(
        web_asked
            .lock()
            .unwrap()
            .iter()
            .any(|line| line == &format!("GET /api/tx/{}/raw", funding.compute_txid())),
    );
    assert!(!live.was_asked("blockchain.transaction.get"));

    let report = manager
        .broadcast_transaction(Network::Signet, &hex)
        .await
        .unwrap();
    assert_eq!(report.backend, "localhost");
    assert!(live.was_asked("blockchain.transaction.broadcast"));
    assert!(
        !web_asked
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.starts_with("POST")),
        "the watch's own server took it"
    );
    // Where it stands is asked of the same operator.
    let standing = manager
        .transaction_status(Network::Signet, &hex)
        .await
        .unwrap();
    assert_eq!(standing.backend, "localhost");
    manager.live_stop().await;
}

// --- a confirmation the status foretold ---------------------------------------------

/// Where the server's log of requests and connections stands.
fn server_mark(server: &FakeElectrum) -> (usize, usize) {
    let state = server.state.lock().unwrap();
    (state.asked.len(), state.connections.len())
}

/// What the server was asked since `mark`, and how many connections
/// were opened to it.
fn asked_since(server: &FakeElectrum, mark: (usize, usize)) -> (Vec<String>, usize) {
    let state = server.state.lock().unwrap();
    (
        state.asked[mark.0..].to_vec(),
        state.connections.len() - mark.1,
    )
}

/// A block at `height` on the server: its header pushed, chained to the
/// blocks under it, then the status of `script` hashing `status`.
fn block(
    server: &FakeElectrum,
    height: u32,
    script: &str,
    status: &[(bdk_wallet::bitcoin::Txid, i64)],
) {
    let header = {
        let mut state = server.state.lock().unwrap();
        state.height = height;
        state.header(height)
    };
    server.push(
        serde_json::json!({
            "jsonrpc": "2.0", "method": "blockchain.headers.subscribe",
            "params": [{ "height": height, "hex": header }],
        })
        .to_string(),
    );
    server.set_status(script, &crate::testkit::status_of(status));
}

/// A watch over the descriptor wallet of [`cold_wallet`], once a payment
/// to its second receive address has come into the mempool, been
/// announced, and the sync that found it handed out: the wallet waits
/// for a block, and the watch holds what the wallet holds.
async fn waiting_for_a_block(
    server: &FakeElectrum,
    dir: &std::path::Path,
) -> (
    WalletManager,
    String,
    LiveEvents,
    String,
    bdk_wallet::bitcoin::Txid,
) {
    waiting_for_a_block_at(server, dir, timings()).await
}

/// [`waiting_for_a_block`], the watch running at `pace`.
async fn waiting_for_a_block_at(
    server: &FakeElectrum,
    dir: &std::path::Path,
    pace: crate::watch::Timings,
) -> (
    WalletManager,
    String,
    LiveEvents,
    String,
    bdk_wallet::bitcoin::Txid,
) {
    let (manager, wallet) = cold_wallet(dir, server).await;
    let mut events = manager.live_start_with(Some(pace)).await.unwrap();
    quiet_start(&mut events).await;
    let script = receive_script(1);
    let paid: bdk_wallet::bitcoin::Txid = pay(server, 7, &script, 12_000, 0).parse().unwrap();
    server.set_status(&script, &crate::testkit::status_of(&[(paid, 0)]));
    let arrival = next_announcement(&mut events).await;
    assert_eq!(staged(&[arrival]), [(paid.to_string(), TxStage::Mempool)]);
    next_sync(&mut events, &wallet).await;
    // The watch takes the wallet as that sync left it.
    tokio::time::sleep(QUIET).await;
    (manager, wallet, events, script, paid)
}

/// The confirmations the wallet shows for `txid`.
async fn confirmations(manager: &WalletManager, wallet: &str, txid: &str) -> u32 {
    manager
        .wallet_snapshot(wallet)
        .await
        .unwrap()
        .txs
        .iter()
        .find(|tx| tx.txid == txid)
        .expect("the wallet shows the payment")
        .confirmations
}

/// A block confirms the payment a wallet waits for, and the server
/// pushes the status the wallet's history comes to once that block took
/// it. The watch asks for the proof of that one transaction in the
/// header it was pushed, on its own connection, and the confirmation is
/// announced with no sync: no new connection, no history read. A sync
/// cost a connection and five requests: the version, the tip, the
/// latest headers, the history, the proof.
#[tokio::test]
async fn a_confirmation_the_status_foretold_costs_one_proof() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet, mut events, script, paid) =
        waiting_for_a_block(&server, dir.path()).await;

    let mark = server_mark(&server);
    server.set_history(&script, &[(paid, 101)]);
    block(&server, 101, &script, &[(paid, 101)]);
    let confirmation = next_announcement(&mut events).await;
    assert_eq!(
        staged(&[confirmation]),
        [(paid.to_string(), TxStage::Confirmed)]
    );
    let (report, _) = next_sync(&mut events, &wallet).await;
    assert_eq!(report.tip_height, 101);
    tokio::time::sleep(QUIET).await;
    let (asked, connections) = asked_since(&server, mark);
    println!("a confirmation foretold asked {asked:?} over {connections} new connection(s)");
    assert_eq!(asked, ["blockchain.transaction.get_merkle"]);
    assert_eq!(connections, 0);
    assert_eq!(confirmations(&manager, &wallet, &paid.to_string()).await, 1);

    // The wallet holds what the server lists: a watch that starts over
    // finds every status as the wallet holds it, and syncs nothing.
    manager.live_stop().await;
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    quiet_start(&mut events).await;
    manager.live_stop().await;
}

/// A confirmation the watch proved and took stands for a good sync of
/// the wallet: it is syncing while it is taken, and the failure it kept
/// from an earlier sync is gone after.
#[tokio::test]
async fn a_proven_confirmation_clears_a_kept_failure() {
    use crate::manager::WalletSyncState;
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet, mut events, script, paid) =
        waiting_for_a_block(&server, dir.path()).await;
    crate::manager::keep_sync_failure(
        &mut *manager.state.lock().await,
        &wallet,
        &crate::error::CoreError::BackendUnavailable("down".to_owned()),
    );
    let mut changes = manager.sync_changes();

    server.set_history(&script, &[(paid, 101)]);
    block(&server, 101, &script, &[(paid, 101)]);
    next_announcement(&mut events).await;
    next_sync(&mut events, &wallet).await;
    let mut seen = Vec::new();
    while let Ok(change) = changes.try_recv() {
        if change.wallet_id == wallet {
            seen.push(change.state);
        }
    }
    assert_eq!(seen, [WalletSyncState::Syncing, WalletSyncState::Idle]);
    let listed = manager.list_wallets(None).await;
    assert_eq!(listed[0].last_failure, None);
    manager.live_stop().await;
}

/// A server pushes the status of a payment confirmed in its new block
/// while that block does not hold it: its header commits to no such
/// transaction, so no branch the server hands proves it there. Nothing
/// is shown confirmed on that guess: the script is synced, and the
/// sync, which reads the payment still in the mempool, leaves it
/// waiting.
#[tokio::test]
async fn a_status_the_block_does_not_bear_out_confirms_nothing() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet, mut events, script, paid) =
        waiting_for_a_block(&server, dir.path()).await;

    let mark = server_mark(&server);
    block(&server, 101, &script, &[(paid, 101)]);
    loop {
        match tokio::time::timeout(WAIT, events.next()).await {
            Ok(Some(LiveEvent::WalletSynced { report })) if report.wallet_id == wallet => break,
            Ok(Some(LiveEvent::Transaction(tx))) => panic!("announced {tx:?}"),
            Ok(Some(LiveEvent::SyncFailed { message, .. })) => panic!("the sync failed: {message}"),
            Ok(Some(_)) => {}
            Ok(None) => panic!("the watch stopped"),
            Err(_) => panic!("no sync within {WAIT:?}"),
        }
    }
    let (asked, _) = asked_since(&server, mark);
    let proof = asked
        .iter()
        .position(|method| method == "blockchain.transaction.get_merkle");
    let history = asked
        .iter()
        .position(|method| method == "blockchain.scripthash.get_history");
    assert!(proof.is_some() && history > proof, "{asked:?}");
    assert_eq!(confirmations(&manager, &wallet, &paid.to_string()).await, 0);
    manager.live_stop().await;
}

/// The server's tip moves two blocks at once, and the block that takes
/// the payment is the second: the watch was given no header between the
/// wallet's tip and it, so nothing ties that block to the wallet's
/// chain. The confirmation is foretold and proven all the same, and the
/// wallet syncs the script instead of taking it as it is.
#[tokio::test]
async fn a_block_the_wallet_cannot_chain_to_is_synced() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet, mut events, script, paid) =
        waiting_for_a_block(&server, dir.path()).await;

    let mark = server_mark(&server);
    server.set_history(&script, &[(paid, 102)]);
    block(&server, 102, &script, &[(paid, 102)]);
    let confirmation = next_announcement(&mut events).await;
    assert_eq!(
        staged(&[confirmation]),
        [(paid.to_string(), TxStage::Confirmed)]
    );
    let (report, _) = next_sync(&mut events, &wallet).await;
    assert_eq!(report.tip_height, 102);
    let (asked, connections) = asked_since(&server, mark);
    let proof = asked
        .iter()
        .position(|method| method == "blockchain.transaction.get_merkle");
    let history = asked
        .iter()
        .position(|method| method == "blockchain.scripthash.get_history");
    assert!(proof.is_some() && history > proof, "{asked:?}");
    assert_eq!(connections, 1);
    assert_eq!(confirmations(&manager, &wallet, &paid.to_string()).await, 1);
    manager.live_stop().await;
}

/// A watched address waits for a block the same way: the block that
/// takes its payment costs the proof of that payment, the coin it holds
/// confirmed with it. A sync cost a connection and eight requests: the
/// version, the genesis block, the tip, the history, the coins, the
/// payment and the coin it spends, and the time of the block.
#[tokio::test]
async fn a_watched_address_takes_a_confirmation_the_status_foretold() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    quiet_start(&mut events).await;
    let payment = transaction(&[nowhere(4, 0)], &[(ADDRESS_SCRIPT, 12_000)]);
    let paid = payment.compute_txid();
    server.add_tx(&payment);
    server.set_history(ADDRESS_SCRIPT, &[(paid, 0)]);
    server.set_unspent(ADDRESS_SCRIPT, &[(paid, 0, 0, 12_000)]);
    server.set_status(ADDRESS_SCRIPT, &crate::testkit::status_of(&[(paid, 0)]));
    let arrival = next_announcement(&mut events).await;
    assert_eq!(staged(&[arrival]), [(paid.to_string(), TxStage::Mempool)]);
    next_sync(&mut events, &wallet).await;
    tokio::time::sleep(QUIET).await;

    let mark = server_mark(&server);
    server.set_history(ADDRESS_SCRIPT, &[(paid, 101)]);
    server.set_unspent(ADDRESS_SCRIPT, &[(paid, 0, 101, 12_000)]);
    block(&server, 101, ADDRESS_SCRIPT, &[(paid, 101)]);
    let confirmation = next_announcement(&mut events).await;
    assert_eq!(
        staged(&[confirmation]),
        [(paid.to_string(), TxStage::Confirmed)]
    );
    let (report, _) = next_sync(&mut events, &wallet).await;
    assert_eq!(report.tip_height, 101);
    assert_eq!(report.balance.confirmed, 12_000);
    tokio::time::sleep(QUIET).await;
    let (asked, connections) = asked_since(&server, mark);
    println!("a confirmation foretold asked {asked:?} over {connections} new connection(s)");
    assert_eq!(asked, ["blockchain.transaction.get_merkle"]);
    assert_eq!(connections, 0);
    assert_eq!(confirmations(&manager, &wallet, &paid.to_string()).await, 1);

    manager.live_stop().await;
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    quiet_start(&mut events).await;
    manager.live_stop().await;
}

// --- a history its own status disowns -----------------------------------------------

/// A payment of `sats` to `script` and the transaction it spends, both
/// on the server, in no history yet.
fn payment(server: &FakeElectrum, n: u8, script: &str, sats: u64) -> bdk_wallet::bitcoin::Txid {
    let parent = transaction(
        &[nowhere(n, 0)],
        &[(crate::testkit::script(9).as_str(), sats + 1_000)],
    );
    let payment = transaction(
        &[bdk_wallet::bitcoin::OutPoint::new(parent.compute_txid(), 0)],
        &[(script, sats)],
    );
    server.add_tx(&parent);
    server.add_tx(&payment);
    payment.compute_txid()
}

/// A watch over the descriptor wallet of [`cold_wallet`], once `count`
/// payments to its second receive address have come into the mempool
/// together, been announced, and the sync that found them handed out:
/// the server announced the status of that history, in that order.
async fn several_waiting(
    server: &FakeElectrum,
    dir: &std::path::Path,
    count: u8,
) -> (
    WalletManager,
    String,
    LiveEvents,
    String,
    Vec<bdk_wallet::bitcoin::Txid>,
) {
    let (manager, wallet) = cold_wallet(dir, server).await;
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    quiet_start(&mut events).await;
    let script = receive_script(1);
    let paid: Vec<bdk_wallet::bitcoin::Txid> = (0..count)
        .map(|n| payment(server, 20 + n, &script, 1_000 * (u64::from(n) + 1)))
        .collect();
    let history: Vec<(bdk_wallet::bitcoin::Txid, i64)> =
        paid.iter().map(|txid| (*txid, 0)).collect();
    server.set_history(&script, &history);
    server.set_status(&script, &crate::testkit::status_of(&history));
    let mut announced = 0;
    while announced < count {
        assert_eq!(next_announcement(&mut events).await.stage, TxStage::Mempool);
        announced += 1;
    }
    next_sync(&mut events, &wallet).await;
    tokio::time::sleep(QUIET).await;
    (manager, wallet, events, script, paid)
}

/// The txids the wallet shows.
async fn shown(manager: &WalletManager, wallet: &str) -> Vec<String> {
    manager
        .wallet_snapshot(wallet)
        .await
        .unwrap()
        .txs
        .into_iter()
        .map(|tx| tx.txid)
        .collect()
}

/// The server of the watch announced the status of a history holding a
/// payment the wallet waits for, then lists the script without it, as a
/// server behind its own word does. That history does not hash to the
/// status: a sync on that server sets it aside unread, asks nothing more
/// for it, and the payment stays as the wallet held it, instead of being
/// taken for gone. Nothing comes back for it after.
#[tokio::test]
async fn a_history_that_misses_its_own_status_is_set_aside() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet, _events, script, paid) = several_waiting(&server, dir.path(), 1).await;

    server.set_history(&script, &[]);
    let before = server.histories_of(&script);
    let report = manager.sync_wallet(&wallet).await.unwrap();
    assert!(report.new_txs.is_empty() && report.confirmed_txs.is_empty());
    assert_eq!(server.histories_of(&script), before + 1);
    assert!(
        shown(&manager, &wallet)
            .await
            .contains(&paid[0].to_string())
    );
    tokio::time::sleep(QUIET).await;
    assert_eq!(server.histories_of(&script), before + 1);
    manager.live_stop().await;
}

/// Three payments wait on one script; one leaves the mempool, and the
/// server announces the status of the two left, then lists them in
/// another order: before protocol 1.6 that order is the server's to
/// choose. The same transactions in another order are no disagreement:
/// the sync the watch runs reads the history once, and the payment that
/// left is taken for gone.
#[tokio::test]
async fn the_mempool_in_another_order_is_no_disagreement() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet, mut events, script, paid) = several_waiting(&server, dir.path(), 3).await;

    let before = server.histories_of(&script);
    server.set_history(&script, &[(paid[1], 0), (paid[0], 0)]);
    server.set_status(
        &script,
        &crate::testkit::status_of(&[(paid[0], 0), (paid[1], 0)]),
    );
    next_sync(&mut events, &wallet).await;
    assert_eq!(server.histories_of(&script), before + 1);
    let shown = shown(&manager, &wallet).await;
    assert!(shown.contains(&paid[0].to_string()) && shown.contains(&paid[1].to_string()));
    assert!(!shown.contains(&paid[2].to_string()), "{shown:?}");
    manager.live_stop().await;
}

/// Two payments wait on one script, and the server lists one of them
/// and another transaction: no order of its mempool hashes to its
/// status. The history is asked for once more, in case the server moved
/// between the two; still not its status, it is set aside, and the
/// payment it lacks stays as the wallet held it.
#[tokio::test]
async fn a_disagreement_over_several_waiting_is_asked_again_once() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet, _events, script, paid) = several_waiting(&server, dir.path(), 2).await;

    let stranger = payment(&server, 40, &script, 9_000);
    server.set_history(&script, &[(paid[0], 0), (stranger, 0)]);
    let before = server.histories_of(&script);
    manager.sync_wallet(&wallet).await.unwrap();
    assert_eq!(server.histories_of(&script), before + 2);
    let shown = shown(&manager, &wallet).await;
    assert!(shown.contains(&paid[1].to_string()), "{shown:?}");
    assert!(!shown.contains(&stranger.to_string()), "{shown:?}");
    tokio::time::sleep(QUIET).await;
    assert_eq!(server.histories_of(&script), before + 2);
    manager.live_stop().await;
}

/// Eight payments wait on one script, and the server lists seven of
/// them, in another order than its status hashed: too many orders to
/// try them all, so nothing tells a payment gone from a server that
/// orders its mempool its own way. The history is asked for once more,
/// and read as it then comes: an honest server is never refused for an
/// order the protocol left to it.
#[tokio::test]
async fn too_many_waiting_to_reorder_are_asked_again_then_read() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet, _events, script, paid) = several_waiting(&server, dir.path(), 8).await;

    let listed: Vec<(bdk_wallet::bitcoin::Txid, i64)> =
        paid[..7].iter().rev().map(|txid| (*txid, 0)).collect();
    server.set_history(&script, &listed);
    let before = server.histories_of(&script);
    manager.sync_wallet(&wallet).await.unwrap();
    assert_eq!(server.histories_of(&script), before + 2);
    let shown = shown(&manager, &wallet).await;
    assert!(
        paid[..7]
            .iter()
            .all(|txid| shown.contains(&txid.to_string()))
    );
    assert!(!shown.contains(&paid[7].to_string()), "{shown:?}");
    manager.live_stop().await;
}

/// A watched address, the same way: the server of the watch lists the
/// address without the payment its status holds. The sync sets that
/// history aside and says it read nothing, a failure rather than a sync
/// with nothing new; it asks no other server, and the payment stays.
#[tokio::test]
async fn a_watched_address_sets_aside_a_history_its_status_disowns() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    manager.sync_wallet(&wallet).await.unwrap();
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    quiet_start(&mut events).await;
    let payment = transaction(&[nowhere(4, 0)], &[(ADDRESS_SCRIPT, 12_000)]);
    let paid = payment.compute_txid();
    server.add_tx(&payment);
    server.set_history(ADDRESS_SCRIPT, &[(paid, 0)]);
    server.set_unspent(ADDRESS_SCRIPT, &[(paid, 0, 0, 12_000)]);
    server.set_status(ADDRESS_SCRIPT, &crate::testkit::status_of(&[(paid, 0)]));
    assert_eq!(next_announcement(&mut events).await.stage, TxStage::Mempool);
    next_sync(&mut events, &wallet).await;
    tokio::time::sleep(QUIET).await;

    server.set_history(ADDRESS_SCRIPT, &[]);
    server.set_unspent(ADDRESS_SCRIPT, &[]);
    let before = server.histories_of(ADDRESS_SCRIPT);
    let error = manager.sync_wallet(&wallet).await.unwrap_err().to_string();
    assert!(error.contains("not read"), "{error}");
    assert_eq!(server.histories_of(ADDRESS_SCRIPT), before + 1);
    assert!(shown(&manager, &wallet).await.contains(&paid.to_string()));
    manager.live_stop().await;
}

/// A complete sync that set a history aside did not read every script:
/// it is not taken for the complete read of the day, and the next look
/// reads the wallet whole again.
#[tokio::test]
async fn a_sync_that_set_a_history_aside_is_not_complete() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet, _events, script, _) = several_waiting(&server, dir.path(), 1).await;

    server.set_history(&script, &[]);
    let old = age(&manager, &wallet).await;
    manager.sync_wallet(&wallet).await.unwrap();
    assert_eq!(complete_at(&manager, &wallet).await, Some(old));
    manager.live_stop().await;
}

/// A confirmation the watch reports keeps its scripts through serde, the
/// proofs left behind: what reads it back syncs those scripts, where a
/// confirmation with nothing in it would be dropped.
#[test]
fn a_confirmation_read_back_without_its_proofs_is_a_sync() {
    let script = ScriptBuf::from_bytes(vec![0x51]);
    let proven = crate::watch::Proven {
        script: script.to_hex_string(),
        status: "ff".to_owned(),
        txids: Vec::new(),
        headers: Arc::new(crate::watch::Headers {
            first: 100,
            chain: Vec::new(),
        }),
        server: Endpoint::Esplora("http://127.0.0.1".to_owned()),
    };
    let reported = WatchEvent::Confirmed {
        wallet_id: "w".to_owned(),
        scripts: vec![script.to_hex_string()],
        proven: vec![proven],
    };
    let read_back: WatchEvent =
        serde_json::from_str(&serde_json::to_string(&reported).unwrap()).unwrap();
    let WatchEvent::Confirmed {
        scripts, proven, ..
    } = read_back
    else {
        panic!("not a confirmation: {read_back:?}");
    };
    let asked = Asked::confirmed(scripts, proven);
    assert!(asked.proven.is_empty());
    assert_eq!(asked.reach(), Reach::Scripts(vec![script]));
}

/// A server that forged changes no sync found anything behind has its
/// next claims held back. A confirmation the watch proved is no claim:
/// it is taken at once, held back by nothing.
#[tokio::test]
async fn a_proven_confirmation_is_never_held_back() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let hold = Duration::from_secs(2);
    let pace = crate::watch::Timings {
        hold,
        hold_cap: hold * 2,
        ..timings()
    };
    let (manager, wallet, mut events, script, paid) =
        waiting_for_a_block_at(&server, dir.path(), pace).await;
    for forged in 0..=FREE_FUTILE {
        server.set_status(&script, &format!("forged {forged}"));
        let (report, _) = next_sync(&mut events, &wallet).await;
        assert!(report.new_txs.is_empty());
    }

    server.set_history(&script, &[(paid, 101)]);
    let pushed = std::time::Instant::now();
    block(&server, 101, &script, &[(paid, 101)]);
    let confirmation = next_announcement(&mut events).await;
    assert_eq!(confirmation.stage, TxStage::Confirmed);
    // The claim before it was held once, this one would be twice as long.
    let took = pushed.elapsed();
    assert!(took < hold * 2, "{took:?}");
    manager.live_stop().await;
}
