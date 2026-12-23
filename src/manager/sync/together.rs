//! Several wallets synced in turn on one Electrum server: they share a
//! connection, and the tests say when they must not.

use std::time::Duration;

use tokio::time::Instant;

use super::*;
use crate::chain::BackendConfig;
use crate::chain::tor::{TorMode, TorSettings};
use crate::input::parse_input;
use crate::manager::tests::support::{MULTIPATH, closed_port, seeded};
use crate::testkit::{ADDRESS_SCRIPT, FakeElectrum, nowhere, script, transaction};

const THIRD: &str = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7";

/// A descriptor wallet and two watched addresses, on `server`.
async fn watching(dir: &std::path::Path, server: &FakeElectrum) -> (WalletManager, [String; 3]) {
    let (manager, cold, watch) = seeded(dir).await;
    let third = manager
        .add_wallet("Third", &parse_input(THIRD).unwrap(), Network::Signet)
        .await
        .unwrap();
    manager
        .set_backend(Network::Signet, server.backend())
        .await
        .unwrap();
    (manager, [cold.id, watch.id, third.id])
}

/// How many times the server was asked `method`.
fn asked(server: &FakeElectrum, method: &str) -> usize {
    let state = server.state.lock().unwrap();
    state.asked.iter().filter(|asked| *asked == method).count()
}

/// The connections opened so far, told by the call each starts with.
fn opened(server: &FakeElectrum) -> usize {
    asked(server, "server.version")
}

/// Waits for `seen`, for ten seconds at most.
async fn until(what: &str, seen: impl Fn() -> bool) {
    let started = Instant::now();
    while !seen() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "never saw {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `sync_all` reads its wallets on one connection and closes it at the
/// end. A sync of one wallet and a rescan open their own, and leave
/// nothing behind them.
#[tokio::test]
async fn wallets_synced_together_share_one_connection() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, [cold, _, _]) = watching(dir.path(), &server).await;
    let all = manager.sync_all(None).await;
    assert_eq!((all.reports.len(), all.failures.len()), (3, 0));
    assert_eq!(opened(&server), 1);
    until("it closed", || server.closed() == 1).await;

    manager.sync_wallet(&cold).await.unwrap();
    assert_eq!(opened(&server), 2);
    manager.rescan_wallet(&cold).await.unwrap();
    assert_eq!(opened(&server), 3);
    manager.sync_all(None).await;
    assert_eq!(opened(&server), 4);
    until("every one closed", || server.closed() == 4).await;
}

/// The tip is asked again for each wallet: a block found between two is
/// seen by the second.
#[tokio::test]
async fn a_block_found_between_two_wallets_is_seen() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, [cold, watch, _]) = watching(dir.path(), &server).await;
    let spare = Spare::default();
    let first = manager.sync_wallet_with(&cold, &spare).await.unwrap();
    server.state.lock().unwrap().height += 1;
    let second = manager.sync_wallet_with(&watch, &spare).await.unwrap();
    assert_eq!(second.tip_height, first.tip_height + 1);
    assert_eq!(opened(&server), 1);
}

/// A server may close a connection that waits, or forget it without a
/// word: the next wallet opens another one to the same server, and its
/// sync is none the worse.
#[tokio::test]
async fn a_connection_lost_between_two_wallets_is_opened_again() {
    const TIP: &str = "blockchain.headers.subscribe";
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, [cold, watch, third]) = watching(dir.path(), &server).await;
    let spare = Spare::default();
    manager.sync_wallet_with(&cold, &spare).await.unwrap();
    server.hang_up();
    manager.sync_wallet_with(&watch, &spare).await.unwrap();
    assert_eq!(opened(&server), 2);

    // Silent from here on that connection, and well again for the next.
    server.state.lock().unwrap().unanswered = Some(TIP);
    let before = asked(&server, TIP);
    let started = Instant::now();
    let well = async {
        until("the first request", || asked(&server, TIP) > before).await;
        server.state.lock().unwrap().unanswered = None;
    };
    let (read, ()) = tokio::join!(manager.sync_wallet_with(&third, &spare), well);
    read.unwrap();
    assert_eq!(opened(&server), 3);
    // Not the twenty seconds an answer has.
    assert!(started.elapsed() < Duration::from_secs(15));
}

/// Past its first answer, a kept connection that fails is a server that
/// fails, as on a new one: the sync does not start over by itself.
#[tokio::test]
async fn a_connection_lost_while_a_wallet_is_read_fails_its_sync() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, [cold, watch, third]) = watching(dir.path(), &server).await;
    let spare = Spare::default();
    manager.sync_wallet_with(&cold, &spare).await.unwrap();
    server.state.lock().unwrap().cut = Some("blockchain.scripthash.get_history");
    manager.sync_wallet_with(&watch, &spare).await.unwrap_err();
    assert_eq!(opened(&server), 1);
    server.state.lock().unwrap().cut = None;
    manager.sync_wallet_with(&third, &spare).await.unwrap();
    assert_eq!(opened(&server), 2);
}

/// A sync refused for a false proof, of an address or of a descriptor
/// wallet, and one given up on halfway, close the connection they were
/// on: the next wallet never reads what was meant for them.
#[tokio::test]
async fn a_sync_that_did_not_end_well_leaves_no_connection() {
    let server = FakeElectrum::start().await;
    let parent = transaction(&[nowhere(1, 0)], &[(&script(9), 60_000)]);
    let coin = bdk_wallet::bitcoin::OutPoint::new(parent.compute_txid(), 0);
    let first = bdk_wallet::Wallet::create_from_two_path_descriptor(MULTIPATH)
        .network(bdk_wallet::bitcoin::Network::Signet)
        .create_wallet_no_persist()
        .unwrap()
        .peek_address(bdk_wallet::KeychainKind::External, 0)
        .script_pubkey()
        .to_hex_string();
    let payment = transaction(&[coin], &[(ADDRESS_SCRIPT, 30_000), (&first, 20_000)]);
    server.add_tx(&parent);
    server.add_tx(&payment);
    server.set_history(ADDRESS_SCRIPT, &[(payment.compute_txid(), 90)]);
    server.set_history(&first, &[(payment.compute_txid(), 90)]);
    let lie = (vec!["ab".repeat(32)], 0);
    server
        .state
        .lock()
        .unwrap()
        .branches
        .insert(payment.compute_txid(), lie);
    let dir = tempfile::tempdir().unwrap();
    let (manager, [cold, watch, third]) = watching(dir.path(), &server).await;
    let spare = Spare::default();
    manager.sync_wallet_with(&third, &spare).await.unwrap();
    for (wallet, count) in [(&cold, 1), (&watch, 2)] {
        let refused = manager.sync_wallet_with(wallet, &spare).await.unwrap_err();
        assert_eq!(refused.code(), ErrorCode::FalseProof, "{refused}");
        assert_eq!(opened(&server), count);
    }
    manager.sync_wallet_with(&third, &spare).await.unwrap();
    assert_eq!(opened(&server), 3);

    const HISTORY: &str = "blockchain.scripthash.get_history";
    server.state.lock().unwrap().unanswered = Some(HISTORY);
    let before = asked(&server, HISTORY);
    tokio::select! {
        _ = manager.sync_wallet_with(&third, &spare) => panic!("nothing answers it"),
        () = until("its request", || asked(&server, HISTORY) > before) => {}
    }
    until("every one closed", || server.closed() == 3).await;
    server.state.lock().unwrap().unanswered = None;
    manager.sync_wallet_with(&third, &spare).await.unwrap();
    assert_eq!(opened(&server), 4);
}

/// Between two wallets, nobody reads the connection. The settings that
/// send the network through Tor close it all the same, before the next
/// wallet has its turn, and nothing more is asked in the clear.
#[tokio::test]
async fn a_connection_that_waits_is_closed_as_the_way_changes() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, [_, watch, _]) = watching(dir.path(), &server).await;
    let no_tor = TorSettings {
        mode: TorMode::System,
        socks_proxy: Some(closed_port().await),
    };
    manager.set_tor_settings(no_tor).await.unwrap();
    let slot = {
        let mut slots = manager.syncing.lock().unwrap();
        slots.entry(watch).or_default().clone()
    };
    // The second wallet waits for its turn, the connection with it.
    let turn = slot.lock().await;
    let leave = async {
        loop {
            let first = manager.list_wallets(None).await.remove(0);
            if first.last_sync.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(server.closed(), 0);
        let before = server.state.lock().unwrap().asked.len();
        let onion = BackendConfig::CustomElectrum {
            url: format!("tcp://{}.onion:50001", "a".repeat(56)),
            own_node: false,
        };
        manager.set_backend(Network::Signet, onion).await.unwrap();
        until("it closed", || server.closed() == 1).await;
        before
    };
    let all = manager.sync_all(None);
    tokio::pin!(all);
    let before = tokio::select! {
        _ = &mut all => panic!("the second wallet has no turn"),
        before = leave => before,
    };
    drop(turn);
    // No Tor listens where the settings say: the others fail there, and
    // do not come back to the server.
    let report = all.await;
    assert_eq!((report.reports.len(), report.failures.len()), (1, 2));
    assert_eq!(server.state.lock().unwrap().asked.len(), before);
}
