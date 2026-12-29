//! Syncs, against a vault on disk and no server at all, or the fake
//! servers of `crate::testkit` where the order of the servers matters.

use super::*;
use crate::chain::BackendConfig;
use crate::input::parse_input;
use crate::manager::tests::support::{MULTIPATH, manager};
use bdk_wallet::bitcoin::Txid;

/// A transaction of a watched address that moves nothing.
fn tx(txid: &str, height: Option<u32>) -> AddressTx {
    AddressTx {
        txid: txid.to_owned(),
        net_sats: 0,
        fee_sats: None,
        height,
        timestamp: None,
        vsize: 100,
        inputs: vec![],
        outputs: vec![],
        extras: None,
    }
}

#[test]
fn deep_history_survives_a_sync() {
    // The user had loaded two rounds; a sync only refetches the newest.
    let previous = AddressWatchState {
        txs: vec![
            tx("aa", Some(900)),
            tx("bb", Some(500)),
            tx("cc", Some(100)),
        ],
        history_cursor: Some("cc".to_owned()),
        truncated: true,
        ..Default::default()
    };
    let mut fresh = AddressWatchState {
        txs: vec![tx("new", None), tx("aa", Some(900))],
        history_cursor: Some("aa".to_owned()),
        truncated: true,
        ..Default::default()
    };
    keep_older_history(&mut fresh, &previous);
    let ids: Vec<&str> = fresh.txs.iter().map(|t| t.txid.as_str()).collect();
    assert_eq!(ids, vec!["new", "aa", "bb", "cc"], "older rounds are kept");
    assert_eq!(
        fresh.history_cursor.as_deref(),
        Some("cc"),
        "the deeper cursor wins"
    );
}

/// An older transaction the sync read again past its round takes the
/// place of the one held, where it was, and the rounds loaded before are
/// all kept.
#[test]
fn an_older_transaction_read_again_replaces_the_one_held() {
    let tx = |txid: &str, height: u32, net_sats: i64| AddressTx {
        txid: txid.to_owned(),
        net_sats,
        fee_sats: None,
        height: Some(height),
        timestamp: None,
        vsize: 100,
        inputs: vec![],
        outputs: vec![],
        extras: None,
    };
    let previous = AddressWatchState {
        txs: vec![
            tx("aa", 900, 10),
            tx("bb", 500, 50_000),
            tx("cc", 300, 19_500),
            tx("dd", 100, 5),
        ],
        history_cursor: Some("dd".to_owned()),
        truncated: true,
        ..Default::default()
    };
    let mut fresh = AddressWatchState {
        txs: vec![tx("aa", 900, 10), tx("cc", 300, -30_500)],
        history_cursor: Some("aa".to_owned()),
        truncated: true,
        ..Default::default()
    };
    keep_older_history(&mut fresh, &previous);
    let kept: Vec<(&str, i64)> = fresh
        .txs
        .iter()
        .map(|tx| (tx.txid.as_str(), tx.net_sats))
        .collect();
    assert_eq!(
        kept,
        [("aa", 10), ("bb", 50_000), ("cc", -30_500), ("dd", 5)]
    );
    assert_eq!(fresh.history_cursor.as_deref(), Some("dd"));
}

/// One an earlier version kept without the coin it spends, past the round,
/// is read again too: the list stops above it, for "load older" to go on
/// from there. A coinbase spends no coin, and stays.
#[test]
fn an_older_spend_kept_without_its_coin_is_read_again() {
    let without_coin = |txid: &str, height: u32, coinbase: bool| {
        let mut extras = crate::wallet::tx_extras::analyze(
            &crate::testkit::transaction(&[crate::testkit::nowhere(0xee, height)], &[]),
            |_| None,
        );
        extras.is_coinbase = coinbase;
        AddressTx {
            inputs: vec![crate::wallet::snapshot::TxIo::default()],
            extras: Some(extras),
            ..tx(txid, Some(height))
        }
    };
    let previous = AddressWatchState {
        txs: vec![
            tx("aa", Some(900)),
            without_coin("mined", 500, true),
            without_coin("spend", 300, false),
            tx("dd", Some(100)),
        ],
        ..Default::default()
    };
    let mut fresh = AddressWatchState {
        txs: vec![tx("aa", Some(900))],
        history_cursor: Some("aa".to_owned()),
        truncated: true,
        ..Default::default()
    };
    keep_older_history(&mut fresh, &previous);
    let ids: Vec<&str> = fresh.txs.iter().map(|t| t.txid.as_str()).collect();
    assert_eq!(ids, ["aa", "mined"]);
    assert_eq!(fresh.history_cursor.as_deref(), Some("mined"));
    assert!(fresh.truncated);
}

#[test]
fn a_replaced_transaction_is_not_resurrected() {
    // "gone" sat inside the fresh window and vanished from the chain.
    let previous = AddressWatchState {
        txs: vec![tx("gone", Some(950)), tx("old", Some(10))],
        ..Default::default()
    };
    let mut fresh = AddressWatchState {
        txs: vec![tx("kept", Some(900))],
        ..Default::default()
    };
    keep_older_history(&mut fresh, &previous);
    let ids: Vec<&str> = fresh.txs.iter().map(|t| t.txid.as_str()).collect();
    assert_eq!(
        ids,
        vec!["kept", "old"],
        "only settled history is carried over"
    );
}

/// A round that ends in the middle of a block leaves the rest of it
/// unread: what was held past the cursor stays, in its place, when the
/// round lists the block as it was held. When it does not, one held
/// before the cursor missing, the cursor of another block until now or a
/// transaction of the block never held, nothing says which ones were not
/// reached: the list stops at the round's cursor, to be read on.
#[test]
fn the_block_a_round_stops_in_keeps_what_the_round_did_not_reach() {
    let tx = |txid: &str, height: u32| AddressTx {
        txid: txid.to_owned(),
        net_sats: 0,
        fee_sats: None,
        height: Some(height),
        timestamp: None,
        vsize: 100,
        inputs: vec![],
        outputs: vec![],
        extras: None,
    };
    let held_after = |previous: Vec<AddressTx>| {
        let previous = AddressWatchState {
            txs: previous,
            history_cursor: Some("dd".to_owned()),
            truncated: true,
            ..Default::default()
        };
        let mut fresh = AddressWatchState {
            txs: vec![tx("aa", 900), tx("b1", 500), tx("b2", 500)],
            history_cursor: Some("b2".to_owned()),
            truncated: true,
            ..Default::default()
        };
        keep_older_history(&mut fresh, &previous);
        assert!(fresh.truncated);
        let ids: Vec<String> = fresh.txs.into_iter().map(|tx| tx.txid).collect();
        (ids.join(" "), fresh.history_cursor.unwrap())
    };
    let whole = ("aa b1 b2 cc dd".to_owned(), "dd".to_owned());
    let stopped = ("aa b1 b2".to_owned(), "b2".to_owned());
    let (above, below) = (tx("aa", 900), tx("dd", 100));
    for (block, expected) in [
        (vec![tx("b1", 500), tx("b2", 500), tx("cc", 500)], &whole),
        // The same block in two orders that agree up to the cursor.
        (vec![tx("b2", 500), tx("b1", 500), tx("cc", 500)], &stopped),
        (
            vec![tx("b1", 500), tx("xx", 500), tx("b2", 500), tx("cc", 500)],
            &stopped,
        ),
        (vec![tx("b1", 500), tx("b2", 499)], &stopped),
        (vec![tx("b2", 500), tx("cc", 500)], &stopped),
    ] {
        let held = [vec![above.clone()], block, vec![below.clone()]].concat();
        assert_eq!(held_after(held.clone()), *expected, "{held:?}");
    }
}

/// Two transactions held unconfirmed went into the block the round stops
/// in, one past the cursor. Nothing held confirmed is in the round, so
/// nothing says the rest of that block was read before: the round keeps
/// its own cursor, and "load older" reads on from there.
#[test]
fn a_round_that_reaches_nothing_held_keeps_its_own_cursor() {
    let previous = AddressWatchState {
        txs: vec![
            tx("p1", None),
            tx("p2", None),
            tx("old", Some(100)),
            tx("older", Some(50)),
        ],
        history_cursor: Some("older".to_owned()),
        truncated: true,
        ..Default::default()
    };
    let mut fresh = AddressWatchState {
        txs: vec![tx("new", Some(900)), tx("p1", Some(500))],
        history_cursor: Some("p1".to_owned()),
        truncated: true,
        ..Default::default()
    };
    keep_older_history(&mut fresh, &previous);
    let ids: Vec<&str> = fresh.txs.iter().map(|t| t.txid.as_str()).collect();
    assert_eq!(ids, ["new", "p1"]);
    assert_eq!(fresh.history_cursor.as_deref(), Some("p1"));
    assert!(fresh.truncated);
}

/// What a sync keeps of the older transactions held when a proof left one
/// of them unsure: those before it, and the history goes on from there.
/// The cursor held, further down, would leave it out for good.
#[test]
fn an_older_transaction_left_unproven_is_read_again() {
    let after_a_sync = |held: Vec<AddressTx>, cursor: Option<&str>| {
        let previous = AddressWatchState {
            txs: held,
            history_cursor: None,
            ..Default::default()
        };
        let mut fresh = AddressWatchState {
            txs: vec![tx("new", None), tx("aa", Some(900)), tx("bb", Some(500))],
            history_cursor: cursor.map(str::to_owned),
            truncated: cursor.is_some(),
            ..Default::default()
        };
        keep_older_history(&mut fresh, &previous);
        assert_eq!(fresh.truncated, fresh.history_cursor.is_some());
        let ids: Vec<String> = fresh.txs.into_iter().map(|tx| tx.txid).collect();
        (ids.join(" "), fresh.history_cursor)
    };
    let stops_at = |ids: &str, cursor: &str| (ids.to_owned(), Some(cursor.to_owned()));
    let whole = |ids: &str| (ids.to_owned(), None);
    let held = |unproven: &[&str]| {
        [("aa", 900), ("bb", 500), ("cc", 500), ("dd", 100)]
            .map(|(txid, height)| tx(txid, (!unproven.contains(&txid)).then_some(height)))
            .to_vec()
    };
    assert_eq!(
        after_a_sync(held(&["dd"]), Some("bb")),
        stops_at("new aa bb cc", "cc")
    );
    assert_eq!(
        after_a_sync(held(&["cc"]), Some("bb")),
        stops_at("new aa bb", "bb")
    );
    // The one the round stops at, proven since: the rest of its block is
    // still past the round.
    assert_eq!(
        after_a_sync(held(&["bb"]), Some("bb")),
        whole("new aa bb cc dd")
    );
    // One that waited for a block, and is gone, stops nothing.
    let mut replaced = held(&[]);
    replaced.insert(0, tx("gone", None));
    assert_eq!(after_a_sync(replaced, Some("bb")), whole("new aa bb cc dd"));
    // Nor does one the server no longer lists, its history read whole.
    assert_eq!(after_a_sync(held(&["dd"]), None), whole("new aa bb"));
}

/// One left unproven where a round stopped, in a block another server
/// lists in another order: the round stops past it without naming it, and
/// the list goes on from the round, not around the one missing.
#[test]
fn one_left_unproven_in_the_block_a_round_stops_in_is_not_skipped() {
    let after_a_sync = |held: Vec<AddressTx>| {
        let previous = AddressWatchState {
            txs: held,
            history_cursor: None,
            ..Default::default()
        };
        let mut fresh = AddressWatchState {
            txs: vec![tx("aa", Some(900)), tx("b2", Some(500))],
            history_cursor: Some("b2".to_owned()),
            truncated: true,
            ..Default::default()
        };
        keep_older_history(&mut fresh, &previous);
        assert_eq!(fresh.truncated, fresh.history_cursor.is_some());
        let ids: Vec<String> = fresh.txs.into_iter().map(|tx| tx.txid).collect();
        (ids.join(" "), fresh.history_cursor)
    };
    let (aa, b1, b2, cc) = (
        tx("aa", Some(900)),
        tx("b1", None),
        tx("b2", Some(500)),
        tx("cc", Some(100)),
    );
    assert_eq!(
        after_a_sync(vec![aa.clone(), b1.clone(), b2.clone(), cc.clone()]),
        ("aa b2".to_owned(), Some("b2".to_owned()))
    );
    // One that waited for a block, above every confirmation, is gone.
    assert_eq!(
        after_a_sync(vec![b1, aa, b2, cc]),
        ("aa b2 cc".to_owned(), None)
    );
}

/// A list held as whole that lacks one the server counts, below the round
/// of the sync: the round alone is kept, and "load older" goes on from it.
/// One the round could not prove is not counted.
#[test]
fn a_list_short_of_the_servers_count_is_not_whole() {
    let after_a_sync = |held: &[(&str, u32)], confirmed: usize| {
        let previous = AddressWatchState {
            txs: held
                .iter()
                .map(|(txid, height)| tx(txid, Some(*height)))
                .collect(),
            ..Default::default()
        };
        let mut fresh = AddressWatchState {
            txs: vec![tx("new", None), tx("aa", Some(900)), tx("bb", Some(500))],
            history_cursor: Some("bb".to_owned()),
            truncated: true,
            ..Default::default()
        };
        keep_whole_history(&mut fresh, &previous, confirmed);
        assert_eq!(fresh.truncated, fresh.history_cursor.is_some());
        let ids: Vec<String> = fresh.txs.into_iter().map(|tx| tx.txid).collect();
        (ids.join(" "), fresh.history_cursor)
    };
    let held = [("aa", 900), ("bb", 500), ("dd", 100)];
    assert_eq!(after_a_sync(&held, 3), ("new aa bb dd".to_owned(), None));
    assert_eq!(
        after_a_sync(&held, 4),
        ("new aa bb".to_owned(), Some("bb".to_owned()))
    );
}

/// A sync of the watched [`ADDRESS`](crate::testkit::ADDRESS), its rounds
/// two transactions long.
async fn sync_in_rounds_of_two(manager: &WalletManager, id: &str) {
    use crate::chain::electrum::address::state_in_rounds_of;
    use crate::testkit::ADDRESS;
    let mut state = manager.state.lock().await;
    let record = find_record(&state.payload, id).unwrap().clone();
    let held = record.address_state.unwrap_or_default().txs;
    let (config, certs) = state.chain_setup(Network::Signet);
    let endpoint = chain::endpoints(&config, Network::Signet, &certs)
        .unwrap()
        .remove(0);
    let Endpoint::Electrum(target) = &endpoint else {
        panic!("an Electrum server");
    };
    let watch = state_in_rounds_of(
        target,
        ADDRESS,
        Network::Signet,
        None,
        2,
        &held,
        None,
        &Spare::default(),
    )
    .await
    .unwrap()
    .unwrap();
    apply_address_state(
        &mut state,
        &record.meta,
        watch.state,
        watch.confirmed,
        &endpoint,
        Instant::now(),
        true,
    )
    .unwrap();
}

/// An older round holds a transaction the server could not prove that
/// time. The sync after it stops the list above it and says so, "load
/// older" reads it again, once each time it is asked, and it takes its
/// height once proven. What the address holds never moves.
#[tokio::test]
async fn an_unproven_transaction_of_an_older_round_is_not_lost() {
    use crate::testkit::{ADDRESS, ADDRESS_SCRIPT};
    use crate::wallet::snapshot::TxStatus;
    let server = crate::testkit::FakeElectrum::start().await;
    let paid = paid_in_blocks(&server, 4);
    lists(&server, &paid, 4);
    let coins: Vec<(Txid, u32, i64, u64)> = paid
        .iter()
        .zip(1..)
        .map(|(txid, height)| (*txid, 0, height, 1_000))
        .collect();
    server.set_unspent(ADDRESS_SCRIPT, &coins);
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    manager
        .set_backend(Network::Signet, server.backend())
        .await
        .unwrap();
    let parsed = parse_input(ADDRESS).unwrap();
    let wallet = manager
        .add_wallet("Watch", &parsed, Network::Signet)
        .await
        .unwrap();
    // A sync, its rounds two transactions long.
    let sync = async || sync_in_rounds_of_two(&manager, &wallet.id).await;
    // The ids listed, whether older ones are said to remain, and the
    // status of `paid[1]`.
    let shown = async || {
        let snapshot = manager.wallet_snapshot(&wallet.id).await.unwrap();
        assert_eq!(snapshot.balance.total, 4_000);
        let status = snapshot
            .txs
            .iter()
            .find(|tx| tx.txid == paid[1].to_string())
            .map(|tx| tx.status);
        let ids: Vec<String> = snapshot.txs.into_iter().map(|tx| tx.txid).collect();
        (ids, snapshot.truncated, status)
    };
    let newest_first: Vec<String> = paid.iter().rev().map(Txid::to_string).collect();
    sync().await;

    server
        .state
        .lock()
        .unwrap()
        .refused_branches
        .insert(paid[1]);
    for _ in 0..2 {
        let asked = server.histories_of(ADDRESS_SCRIPT);
        assert_eq!(manager.load_more_history(&wallet.id).await.unwrap(), 2);
        assert_eq!(server.histories_of(ADDRESS_SCRIPT), asked + 1);
        let (ids, truncated, status) = shown().await;
        assert_eq!((ids.len(), truncated), (4, false));
        assert!(ids.contains(&paid[1].to_string()));
        assert_eq!(status, Some(TxStatus::Pending));
        sync().await;
        assert_eq!(shown().await, (newest_first[..2].to_vec(), true, None));
    }

    server.state.lock().unwrap().refused_branches.clear();
    assert_eq!(manager.load_more_history(&wallet.id).await.unwrap(), 2);
    for _ in 0..2 {
        let (ids, truncated, status) = shown().await;
        assert_eq!((ids, truncated), (newest_first.clone(), false));
        assert!(
            matches!(status, Some(TxStatus::Confirmed { height: 2, .. })),
            "{status:?}"
        );
        sync().await;
    }
}

/// `count` payments to the watched address of the tests, each alone in
/// its block from height 1 on, given to `server`: their ids, oldest first.
fn paid_in_blocks(server: &crate::testkit::FakeElectrum, count: u32) -> Vec<Txid> {
    use crate::testkit::{ADDRESS_SCRIPT, nowhere, transaction};
    (1..=count)
        .map(|n| {
            let payment = transaction(&[nowhere(0xee, n)], &[(ADDRESS_SCRIPT, 1_000)]);
            server.add_tx(&payment);
            payment.compute_txid()
        })
        .collect()
}

/// The watched address of the tests over `server`, which lists the first
/// `listed` of `paid` ([`paid_in_blocks`]).
fn lists(server: &crate::testkit::FakeElectrum, paid: &[Txid], listed: usize) {
    let history: Vec<(Txid, i64)> = paid[..listed].iter().copied().zip(1..).collect();
    server.set_history(crate::testkit::ADDRESS_SCRIPT, &history);
    server.state.lock().unwrap().height = listed as u32;
}

/// More payments than one round reads confirm between two syncs: the
/// list stops where the round did, says so, and "load older" reads the
/// gap. Joined to what was held, the list had a hole nothing named.
#[tokio::test]
async fn more_new_payments_than_a_round_reads_leave_no_hole() {
    use crate::testkit::ADDRESS;
    let server = crate::testkit::FakeElectrum::start().await;
    let paid = paid_in_blocks(&server, 6);
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    manager
        .set_backend(Network::Signet, server.backend())
        .await
        .unwrap();
    let parsed = parse_input(ADDRESS).unwrap();
    let wallet = manager
        .add_wallet("Watch", &parsed, Network::Signet)
        .await
        .unwrap();
    // A sync, its rounds two transactions long.
    let sync = async || sync_in_rounds_of_two(&manager, &wallet.id).await;
    lists(&server, &paid, 2);
    sync().await;
    lists(&server, &paid, paid.len());
    sync().await;
    let snapshot = manager.wallet_snapshot(&wallet.id).await.unwrap();
    assert!(snapshot.truncated);
    assert_eq!(snapshot.txs.len(), 2);

    while manager.load_more_history(&wallet.id).await.unwrap() > 0 {}
    let snapshot = manager.wallet_snapshot(&wallet.id).await.unwrap();
    assert!(!snapshot.truncated);
    let listed: Vec<String> = snapshot.txs.into_iter().map(|tx| tx.txid).collect();
    let newest_first: Vec<String> = paid.iter().rev().map(Txid::to_string).collect();
    assert_eq!(listed, newest_first);
}

/// Two servers list a block in two orders, and a round stops in the middle
/// of it: whichever of the two is asked next, for the older transactions
/// or for a sync, none of the block leaves the list while it reads as
/// complete, and "load older" brings back every one.
#[tokio::test]
async fn a_block_two_servers_list_in_two_orders_loses_nothing() {
    use crate::testkit::{ADDRESS, ADDRESS_SCRIPT};
    let server = crate::testkit::FakeElectrum::start().await;
    // One, then three in the same block, then one.
    let paid = paid_in_blocks(&server, 5);
    let (first, block, last) = (paid[0], &paid[1..4], paid[4]);
    let lists_block_as = |order: [usize; 3]| {
        let mut history = vec![(first, 1)];
        history.extend(order.map(|at| (block[at], 2)));
        history.push((last, 3));
        server.set_history(ADDRESS_SCRIPT, &history);
        server.state.lock().unwrap().height = 3;
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    manager
        .set_backend(Network::Signet, server.backend())
        .await
        .unwrap();
    let parsed = parse_input(ADDRESS).unwrap();
    let wallet = manager
        .add_wallet("Watch", &parsed, Network::Signet)
        .await
        .unwrap();
    // A sync, its rounds two transactions long: the last payment, and one
    // of the block.
    let sync = async || sync_in_rounds_of_two(&manager, &wallet.id).await;
    let shown = async || {
        let snapshot = manager.wallet_snapshot(&wallet.id).await.unwrap();
        let mut ids: Vec<String> = snapshot.txs.into_iter().map(|tx| tx.txid).collect();
        ids.sort();
        (ids, snapshot.truncated)
    };
    let mut all: Vec<String> = paid.iter().map(Txid::to_string).collect();
    all.sort();

    // The round stops at the first of the block one server lists; the other
    // lists that one last.
    lists_block_as([0, 1, 2]);
    sync().await;
    assert_eq!(shown().await.0.len(), 2);
    lists_block_as([2, 1, 0]);
    assert_eq!(manager.load_more_history(&wallet.id).await.unwrap(), 3);
    assert_eq!(shown().await, (all.clone(), false));

    // The whole list held, a sync over the first server stops at one the
    // other listed last: what it did not reach is said to remain.
    for order in [[0, 1, 2], [1, 2, 0], [2, 1, 0]] {
        lists_block_as(order);
        sync().await;
        let (ids, truncated) = shown().await;
        assert!(truncated || ids == all, "{order:?}: {ids:?}");
        while manager.load_more_history(&wallet.id).await.unwrap() > 0 {}
        assert_eq!(shown().await, (all.clone(), false), "{order:?}");
    }
}

/// A sync that ends while an older round is read may bring the list back
/// up to its own cursor: the round read from the old one would leave a
/// gap over it, so the older history is read again from the new one.
#[tokio::test]
async fn older_history_starts_again_where_a_sync_left_the_list() {
    let server = crate::testkit::FakeElectrum::start().await;
    let paid = paid_in_blocks(&server, 4);
    lists(&server, &paid, 4);
    let dir = tempfile::tempdir().unwrap();
    let manager = std::sync::Arc::new(manager(dir.path()).await);
    manager
        .set_backend(Network::Signet, server.backend())
        .await
        .unwrap();
    let parsed = parse_input(crate::testkit::ADDRESS).unwrap();
    let wallet = manager
        .add_wallet("Watch", &parsed, Network::Signet)
        .await
        .unwrap();
    manager.sync_wallet(&wallet.id).await.unwrap();
    // The list down to `paid[at]`, as a round that stopped there left it.
    let stop_at = async |at: usize| {
        let mut state = manager.state.lock().await;
        let record = find_record_mut(&mut state.payload, &wallet.id).unwrap();
        let watch = record.address_state.as_mut().unwrap();
        let cursor = paid[at].to_string();
        let end = watch.txs.iter().position(|tx| tx.txid == cursor).unwrap();
        watch.txs.truncate(end + 1);
        watch.history_cursor = Some(cursor);
        watch.truncated = true;
    };
    stop_at(1).await;

    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let asked = server.histories_of(crate::testkit::ADDRESS_SCRIPT);
    server.state.lock().unwrap().gate = Some(("blockchain.scripthash.get_history", gate.clone()));
    let loading = tokio::spawn({
        let (manager, id) = (manager.clone(), wallet.id.clone());
        async move { manager.load_more_history(&id).await }
    });
    while server.histories_of(crate::testkit::ADDRESS_SCRIPT) == asked {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    stop_at(3).await;
    gate.add_permits(100);

    assert_eq!(loading.await.unwrap().unwrap(), 3);
    let snapshot = manager.wallet_snapshot(&wallet.id).await.unwrap();
    let listed: Vec<String> = snapshot.txs.into_iter().map(|tx| tx.txid).collect();
    let newest_first: Vec<String> = paid.iter().rev().map(Txid::to_string).collect();
    assert_eq!(listed, newest_first);
}

#[tokio::test]
async fn load_more_history_refuses_descriptor_wallets() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let parsed = parse_input(MULTIPATH).unwrap();
    let meta = manager
        .add_wallet("Cold", &parsed, Network::Signet)
        .await
        .unwrap();
    let error = manager.load_more_history(&meta.id).await.unwrap_err();
    assert!(
        error.to_string().contains("full history"),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn load_more_history_is_a_no_op_without_a_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let parsed = parse_input("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx").unwrap();
    let meta = manager
        .add_wallet("Watch", &parsed, Network::Signet)
        .await
        .unwrap();
    assert_eq!(manager.load_more_history(&meta.id).await.unwrap(), 0);
}

/// A wallet whose last sync failed says so after the vault is opened
/// again: until a sync succeeds, the app must not show it as synced.
#[tokio::test]
async fn a_failed_sync_is_still_failed_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let id = {
        let manager = manager(dir.path()).await;
        let parsed = parse_input(MULTIPATH).unwrap();
        let meta = manager
            .add_wallet("Regtest", &parsed, Network::Regtest)
            .await
            .unwrap();
        assert!(manager.sync_wallet(&meta.id).await.is_err());
        meta.id
    };
    let manager = manager(dir.path()).await;
    let listed = serde_json::to_value(manager.list_wallets(None).await).unwrap();
    let wallet = &listed[0];
    assert_eq!(wallet["id"], id.as_str());
    assert_eq!(
        wallet["last_failure"]["kind"], "backend_unavailable",
        "{wallet}"
    );
}

/// A sync says the wallet is syncing when it starts, and where it
/// stands when it ends; the list says the same.
#[tokio::test]
async fn a_sync_says_when_it_starts_and_where_it_ends() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let parsed = parse_input(MULTIPATH).unwrap();
    let meta = manager
        .add_wallet("Regtest", &parsed, Network::Regtest)
        .await
        .unwrap();
    let idle = WalletSync {
        wallet_id: meta.id.clone(),
        state: WalletSyncState::Idle,
    };
    assert_eq!(manager.sync_states(None).await, vec![idle]);
    assert!(manager.sync_states(Some(Network::Signet)).await.is_empty());

    let mut changes = manager.sync_changes();
    assert!(matches!(
        manager.sync_wallet(&meta.id).await,
        Err(CoreError::BackendUnavailable(_))
    ));
    let started = changes.try_recv().unwrap();
    assert_eq!(started.state, WalletSyncState::Syncing);
    // One start and one end, however many turns the sync took inside.
    let ended = changes.try_recv().unwrap();
    assert!(changes.try_recv().is_err(), "said once");
    let WalletSyncState::Failed(failure) = &ended.state else {
        panic!("not failed: {ended:?}");
    };
    assert_eq!(failure.kind, ErrorCode::BackendUnavailable);
    assert_eq!(manager.sync_states(None).await, vec![ended.clone()]);

    // The shape both apps read: the state beside the id, flat.
    let json = serde_json::to_value(&ended).unwrap();
    assert_eq!(json["wallet_id"], meta.id.as_str());
    assert_eq!(json["state"], "failed");
    assert_eq!(json["kind"], "backend_unavailable");
}

/// A sync given up halfway, its task dropped, still says where the
/// wallet stands: never syncing for ever.
#[tokio::test]
async fn a_sync_given_up_halfway_is_not_syncing_for_ever() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let parsed = parse_input(MULTIPATH).unwrap();
    let meta = manager
        .add_wallet("Regtest", &parsed, Network::Regtest)
        .await
        .unwrap();
    let mut changes = manager.sync_changes();
    drop(manager.sync_turn(&meta.id));
    assert_eq!(
        changes.recv().await.unwrap().state,
        WalletSyncState::Syncing
    );
    assert_eq!(changes.recv().await.unwrap().state, WalletSyncState::Idle);
    assert_eq!(
        manager.sync_states(None).await[0].state,
        WalletSyncState::Idle
    );
}

/// A sync given up while it says where it ends, the vault's lock busy,
/// still says it once the lock is free.
#[tokio::test]
async fn a_sync_given_up_while_it_ends_still_says_where_it_stands() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let parsed = parse_input(MULTIPATH).unwrap();
    let meta = manager
        .add_wallet("Regtest", &parsed, Network::Regtest)
        .await
        .unwrap();
    let mut changes = manager.sync_changes();
    let turn = manager.sync_turn(&meta.id);
    let busy = manager.state.lock().await;
    tokio::select! {
        biased;
        () = turn.end() => panic!("ended with the vault's lock held"),
        () = tokio::task::yield_now() => {}
    }
    drop(busy);
    assert_eq!(
        changes.recv().await.unwrap().state,
        WalletSyncState::Syncing
    );
    assert_eq!(changes.recv().await.unwrap().state, WalletSyncState::Idle);
}

/// The server that answered the last sync goes first in the next one,
/// told by its protocol and port as well as its host. Blockstream's
/// Electrum server, `blockstream.info:700`, answering a sync the live
/// watch asked for used to put Blockstream's web API, at the same host
/// and with limits of its own, ahead of the rotation in every sync
/// after it.
#[test]
fn the_server_that_answered_is_told_by_protocol_and_port() {
    let (rotation, electrum) = mainnet();
    let web = rotation[1].clone();
    assert_eq!(web.label(), "blockstream.info");
    assert_eq!(electrum.label(), web.label(), "one host for both");

    // Electrum answered: the rotation keeps its order.
    assert_eq!(
        sync_order(rotation.clone(), Some(&electrum.key()), None),
        rotation
    );
    // The web API answered: it goes first.
    assert_eq!(
        sync_order(rotation.clone(), Some(&web.key()), None),
        vec![web.clone(), rotation[0].clone(), rotation[2].clone()]
    );
    // A stamp written before servers were told apart names none.
    assert_eq!(sync_order(rotation.clone(), None, None), rotation);
    // The server of the watch comes before the one that answered.
    assert_eq!(
        sync_order(rotation.clone(), Some(&web.key()), Some(electrum.clone())),
        vec![electrum, web, rotation[0].clone(), rotation[2].clone()]
    );
}

/// The servers of a mainnet rotation, and the Electrum server of its
/// second operator.
fn mainnet() -> (Vec<Endpoint>, Endpoint) {
    let none = chain::TrustedCerts::new();
    let rotation =
        chain::endpoints(&chain::BackendConfig::default(), Network::Mainnet, &none).unwrap();
    let electrum = chain::endpoints(
        &chain::BackendConfig::Public {
            server: Some("electrum:blockstream.info".to_owned()),
            tor: false,
        },
        Network::Mainnet,
        &none,
    )
    .unwrap()
    .remove(0);
    (rotation, electrum)
}

/// A server that failed while a later one answered is tried after the
/// others for five minutes, then ten, twenty, forty, and an hour at
/// most, each time it fails so again before it answers; one answer and
/// it starts over. A failure seen again while it is relegated, by a
/// sync that started before it was, does not count twice.
#[tokio::test(start_paused = true)]
async fn a_server_that_fails_where_another_answers_is_tried_last_for_longer_each_time() {
    use tokio::time::{Instant, advance};
    let (rotation, _) = mainnet();
    let (mempool, blockstream, emzy) = (&rotation[0], &rotation[1], &rotation[2]);
    let mut relegated = Relegations::default();
    let order = |relegated: &Relegations| relegated.order(rotation.clone(), None, Instant::now());
    assert_eq!(order(&relegated), rotation);

    for minutes in [5, 10, 20, 40, 60, 60] {
        relegated.answered(blockstream, &[mempool], Instant::now());
        assert_eq!(
            order(&relegated),
            [blockstream.clone(), emzy.clone(), mempool.clone()]
        );
        relegated.answered(blockstream, &[mempool], Instant::now());
        advance(Duration::from_secs(minutes * 60 - 1)).await;
        assert_eq!(order(&relegated)[2], *mempool, "{minutes} min");
        advance(Duration::from_secs(1)).await;
        assert_eq!(order(&relegated), rotation, "{minutes} min");
    }

    relegated.answered(mempool, &[], Instant::now());
    relegated.answered(emzy, &[mempool, blockstream], Instant::now());
    assert_eq!(
        order(&relegated),
        [emzy.clone(), mempool.clone(), blockstream.clone()]
    );
    advance(Duration::from_secs(5 * 60)).await;
    assert_eq!(order(&relegated), rotation, "back to five minutes");
}

/// The server of the live watch stays first, whatever it did: behind
/// another, it would show the wallet to a second operator. The others
/// are relegated behind it as behind any other.
#[tokio::test(start_paused = true)]
async fn the_server_of_the_watch_is_never_put_behind_another() {
    use tokio::time::Instant;
    let (rotation, electrum) = mainnet();
    let mut relegated = Relegations::default();
    relegated.answered(&rotation[0], &[&electrum, &rotation[1]], Instant::now());
    let watched = sync_order(rotation.clone(), None, Some(electrum.clone()));
    assert_eq!(
        relegated.order(watched, Some(&electrum), Instant::now()),
        [
            electrum.clone(),
            rotation[0].clone(),
            rotation[2].clone(),
            rotation[1].clone()
        ]
    );
}

/// A second watched address: the P2WSH test vector of BIP-173.
const SECOND_ADDRESS: &str = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7";

/// What the syncs asked of a fake mempool instance so far, forgotten.
fn asked(server: &crate::testkit::FakeMempool) -> Vec<String> {
    std::mem::take(&mut server.state.lock().unwrap().paths)
}

/// The rotation of the automatic backend, one server that is down and
/// one that answers: the first sync asks both, and the next one, of
/// another wallet, asks only the one that answered. A server that
/// refuses one request, here one of another network, is not relegated
/// for it. When every server is down, none is: the next sync asks them
/// in their order.
#[tokio::test]
async fn a_sync_tries_last_a_server_that_was_down_where_another_answered() {
    use crate::testkit::FakeMempool;
    let flaky = FakeMempool::start(false, 0).await;
    let steady = FakeMempool::start(false, 0).await;
    let _stand_in = crate::chain::public::stand_in(
        &[
            format!("http://{}/api", flaky.address),
            format!("http://{}/api", steady.address),
        ],
        &[],
    );
    let watching = |addresses: &'static [&'static str]| async move {
        let dir = tempfile::tempdir().unwrap();
        let watcher = manager(dir.path()).await;
        let mut wallets = Vec::new();
        for address in addresses {
            let parsed = parse_input(address).unwrap();
            let wallet = watcher.add_wallet(address, &parsed, Network::Signet).await;
            wallets.push(wallet.unwrap().id);
        }
        (dir, watcher, wallets)
    };
    let both = &[crate::testkit::ADDRESS, SECOND_ADDRESS];

    let (_dir, watcher, wallets) = watching(both).await;
    flaky.state.lock().unwrap().down = true;
    watcher.sync_wallet(&wallets[0]).await.unwrap();
    assert!(!asked(&flaky).is_empty());
    assert!(!asked(&steady).is_empty());
    // The other wallet has no server it last synced with.
    watcher.sync_wallet(&wallets[1]).await.unwrap();
    assert_eq!(asked(&flaky), Vec::<String>::new());
    assert!(!asked(&steady).is_empty());

    // A refusal of what was asked: the next wallet asks it first again.
    let (_dir, watcher, wallets) = watching(both).await;
    {
        let mut flaky = flaky.state.lock().unwrap();
        flaky.down = false;
        flaky.genesis = Some(bdk_wallet::bitcoin::Network::Testnet4);
    }
    watcher.sync_wallet(&wallets[0]).await.unwrap();
    assert!(!asked(&flaky).is_empty());
    watcher.sync_wallet(&wallets[1]).await.unwrap();
    assert!(!asked(&flaky).is_empty(), "relegated for one refusal");
    flaky.state.lock().unwrap().genesis = None;

    // Every server is down: none is relegated.
    let (_dir, watcher, wallets) = watching(&[SECOND_ADDRESS]).await;
    flaky.state.lock().unwrap().down = true;
    steady.state.lock().unwrap().down = true;
    assert!(watcher.sync_wallet(&wallets[0]).await.is_err());
    flaky.state.lock().unwrap().down = false;
    steady.state.lock().unwrap().down = false;
    asked(&flaky);
    asked(&steady);
    watcher.sync_wallet(&wallets[0]).await.unwrap();
    assert!(!asked(&flaky).is_empty());
    assert_eq!(asked(&steady), Vec::<String>::new());
}

/// The alerts of near timelocks read a date by the time of the tip's
/// block, which a sync takes from either kind of server.
#[tokio::test]
async fn a_sync_keeps_the_time_of_the_tip() {
    let electrum = crate::testkit::FakeElectrum::start().await;
    let esplora = crate::testkit::FakeMempool::start(false, 0).await;
    let electrum_backend = BackendConfig::CustomElectrum {
        url: format!("tcp://{}", electrum.address),
        own_node: true,
    };
    for (backend, block_time) in [
        (electrum_backend, 1_700_000_100),
        (esplora.backend(), 1_700_000_500),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path()).await;
        let parsed = parse_input(MULTIPATH).unwrap();
        let wallet = manager.add_wallet("Cold", &parsed, Network::Signet).await;
        let id = wallet.unwrap().id;
        manager.set_backend(Network::Signet, backend).await.unwrap();
        manager.sync_wallet(&id).await.unwrap();
        let mut state = manager.state.lock().await;
        let record = find_record_mut(&mut state.payload, &id).unwrap();
        assert_eq!(
            record.timelocks.moment(u64::MAX, u64::MAX).reached,
            block_time
        );
    }
}

/// A relegation over for an hour is forgotten: the next outage, days
/// later, relegates the server for five minutes again, not for longer.
#[tokio::test(start_paused = true)]
async fn an_old_relegation_is_forgotten() {
    use tokio::time::{Instant, advance};
    let (rotation, _) = mainnet();
    let (mempool, blockstream) = (&rotation[0], &rotation[1]);
    let mut relegated = Relegations::default();
    let last = |relegated: &Relegations| {
        relegated.order(rotation.clone(), None, Instant::now())[2].clone()
    };
    for minutes in [5, 10, 20] {
        relegated.answered(blockstream, &[mempool], Instant::now());
        advance(Duration::from_secs(minutes * 60)).await;
    }
    // Within the hour after the last one: twice as long again.
    advance(Duration::from_secs(59 * 60)).await;
    relegated.answered(blockstream, &[mempool], Instant::now());
    advance(Duration::from_secs(39 * 60)).await;
    assert_eq!(last(&relegated), *mempool);
    advance(Duration::from_secs(60)).await;
    assert_eq!(
        relegated.order(rotation.clone(), None, Instant::now()),
        rotation
    );
    // Past the hour: five minutes, as the first time.
    advance(Duration::from_secs(60 * 60)).await;
    relegated.answered(blockstream, &[mempool], Instant::now());
    advance(Duration::from_secs(5 * 60)).await;
    assert_eq!(
        relegated.order(rotation.clone(), None, Instant::now()),
        rotation
    );
}

/// The older history of a watched address goes first to the server the
/// watch talks to, as a sync does, and is never put behind another: it
/// already sees the address.
#[tokio::test]
async fn older_history_goes_first_to_the_server_of_the_watch() {
    use crate::testkit::{FakeElectrum, FakeMempool};
    let rotation = FakeMempool::start(false, 0).await;
    let live = FakeElectrum::start().await;
    let _stand_in = crate::chain::public::stand_in(
        &[format!("http://{}/api", rotation.address)],
        &[format!("tcp://{}", live.address)],
    );
    let dir = tempfile::tempdir().unwrap();
    let watcher = manager(dir.path()).await;
    watcher.set_active_network(Network::Signet).await.unwrap();
    let parsed = parse_input(crate::testkit::ADDRESS).unwrap();
    let wallet = watcher
        .add_wallet("Watch", &parsed, Network::Signet)
        .await
        .unwrap();
    let _events = watcher.live_start_with(None).await.unwrap();
    let started = std::time::Instant::now();
    while watcher.live_server().is_none() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the watch never connected"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (_, served) = watcher.live_server().unwrap();
    let (config, certs) = watcher.state.lock().await.chain_setup(Network::Signet);
    let meta: StoredMeta = watcher.list_wallets(None).await.remove(0).into();
    assert_eq!(meta.id, wallet.id);
    let order = watcher
        .sync_endpoints(&meta, &config, &certs, None)
        .unwrap();
    assert_eq!(order[0], served);
    // Down for a sync, it stays first all the same.
    watcher.answered_after(&order[1], &[&served]);
    let order = watcher
        .sync_endpoints(&meta, &config, &certs, None)
        .unwrap();
    assert_eq!(order[0], served);
    watcher.live_stop().await;
}

/// A sync that fails once the server has answered, the vault not saved,
/// relegates nothing: what failed may well be this device. The next
/// wallet asks the first server first.
#[tokio::test]
async fn a_sync_that_fails_after_the_answer_relegates_nothing() {
    use crate::testkit::FakeMempool;
    let flaky = FakeMempool::start(false, 0).await;
    let steady = FakeMempool::start(false, 0).await;
    let _stand_in = crate::chain::public::stand_in(
        &[
            format!("http://{}/api", flaky.address),
            format!("http://{}/api", steady.address),
        ],
        &[],
    );
    let dir = tempfile::tempdir().unwrap();
    let watcher = manager(dir.path()).await;
    let mut wallets = Vec::new();
    for address in [crate::testkit::ADDRESS, SECOND_ADDRESS] {
        let parsed = parse_input(address).unwrap();
        let wallet = watcher.add_wallet(address, &parsed, Network::Signet).await;
        wallets.push(wallet.unwrap().id);
    }
    flaky.state.lock().unwrap().down = true;
    watcher.state.lock().await.vault.fail_saves(true);
    assert!(watcher.sync_wallet(&wallets[0]).await.is_err());
    assert!(!asked(&steady).is_empty(), "the other one answered");
    watcher.state.lock().await.vault.fail_saves(false);
    flaky.state.lock().unwrap().down = false;
    asked(&flaky);
    watcher.sync_wallet(&wallets[1]).await.unwrap();
    assert!(!asked(&flaky).is_empty(), "relegated by a sync that failed");
}

/// What a sync fails with is decided on the kind of each failure, never
/// on its words: a server the core refused for a proof that does not
/// hold makes the sync fail under `false_proof`, and only one that was
/// down is relegated. A server's own refusal, in the same words, is a
/// refusal: the sync fails under `sync`, and nobody is relegated.
#[test]
fn a_server_does_not_choose_the_false_proof_code() {
    use crate::chain::Fault;
    use crate::chain::electrum::rpc::CallError;
    use crate::chain::proof::{COIN_NOT_PAID, FALSE_PROOF};
    use crate::error::ErrorCode;
    let server = |host: &str| {
        Endpoint::Electrum(crate::chain::electrum::Target::new(
            format!("ssl://{host}:50002"),
            None,
        ))
    };
    let (down, lying) = (server("a.example.org"), server("b.example.org"));
    let mut attempts = Attempts::default();
    attempts.failed(&down, &Fault::outage("could not connect"));
    attempts.failed(&lying, &Fault::coin_not_paid());
    assert_eq!(attempts.down, [&down]);
    let failed = sync_failure(&[down.clone(), lying.clone()], attempts);
    assert_eq!(failed.code(), ErrorCode::FalseProof, "{failed}");
    assert!(failed.to_string().contains(COIN_NOT_PAID), "{failed}");

    for words in [FALSE_PROOF, COIN_NOT_PAID, "could not connect"] {
        let mut attempts = Attempts::default();
        attempts.failed(&lying, &Fault::from(CallError::refused(words)));
        assert!(attempts.down.is_empty(), "{words}");
        let failed = sync_failure(std::slice::from_ref(&lying), attempts);
        assert_eq!(failed.code(), ErrorCode::Sync, "{failed}");
        assert!(failed.to_string().contains(words), "{failed}");
    }
}

/// A failure handed over before failures carried their code reads as a
/// sync failure, as the one a sync of every wallet keeps, and as the one
/// of a sync the live watch ran.
#[test]
fn a_failure_without_its_code_reads_as_a_sync_failure() {
    use crate::error::ErrorCode;
    use crate::live::LiveEvent;
    let failure: SyncFailure =
        serde_json::from_str(r#"{"wallet_id":"w1","message":"timed out"}"#).unwrap();
    assert_eq!(failure.kind, ErrorCode::Sync);
    let event: LiveEvent =
        serde_json::from_str(r#"{"type":"sync_failed","wallet_id":"w1","message":"timed out"}"#)
            .unwrap();
    assert!(
        matches!(
            event,
            LiveEvent::SyncFailed {
                kind: ErrorCode::Sync,
                ..
            }
        ),
        "{event:?}"
    );
}

/// A wallet scanned with the gap limit of the settings is not scanned
/// again until the setting goes above it, and one never synced is
/// scanned in full whatever it is asked.
#[test]
fn only_a_gap_limit_above_the_last_scan_asks_for_a_full_scan() {
    let now = now_secs();
    let mut meta = crate::manager::fresh_meta(
        "Cold",
        Network::Signet,
        WalletKind::SingleAddress {
            address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_owned(),
        },
        crate::input::RecognizedKind::Address,
    );
    assert_eq!(reach_for(Reach::Checked, &meta, 20, now), Reach::Full);

    meta.last_sync = Some(SyncStamp {
        at: now,
        tip_height: 100,
        backend: "test".to_owned(),
        server: None,
    });
    meta.scan_gap = 50;
    meta.complete_at = Some(now);
    assert_eq!(reach_for(Reach::Checked, &meta, 50, now), Reach::Checked);
    assert_eq!(reach_for(Reach::Checked, &meta, 20, now), Reach::Checked);
    assert_eq!(reach_for(Reach::Checked, &meta, 51, now), Reach::Full);
}

/// A watched address removed while a sync of it ran forgets what that
/// sync proved of it, whatever the sync came to: a failure may follow
/// coins proven on a server before it, as a removal may come between
/// the proof and the end of the sync.
#[tokio::test]
async fn a_sync_of_a_removed_address_forgets_what_it_proved() {
    use crate::chain::proof::{ProvenCoin, proven_coin, remember_coin};
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::{Address, OutPoint, ScriptBuf, Txid, WScriptHash};

    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    // An address of this test alone.
    let ours = ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array([0xc4; 32]));
    let address = Address::from_script(&ours, bdk_wallet::bitcoin::Network::Signet)
        .unwrap()
        .to_string();
    let meta = manager
        .add_wallet("Watched", &parse_input(&address).unwrap(), Network::Signet)
        .await
        .unwrap();
    // A server that takes the connection and never answers: the sync is
    // still under way when the wallet goes.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = BackendConfig::CustomElectrum {
        url: format!("tcp://{}", silent.local_addr().unwrap()),
        own_node: true,
    };
    manager.set_backend(Network::Signet, backend).await.unwrap();
    let syncing = tokio::spawn({
        let (manager, id) = (manager.clone(), meta.id.clone());
        async move { manager.sync_wallet(&id).await }
    });
    let (socket, _) = tokio::time::timeout(Duration::from_secs(5), silent.accept())
        .await
        .expect("the sync connects")
        .unwrap();
    manager.remove_wallet(&meta.id).await.unwrap();

    // What the sync under way proved, after the removal forgot the rest.
    let server = "tcp://in-flight.invalid:50001";
    let outpoint = OutPoint::new(Txid::from_byte_array([0xc4; 32]), 0);
    let coin = ProvenCoin {
        script: ours,
        value: 1_000,
        height: 10,
        time: None,
    };
    remember_coin(Network::Signet, server, outpoint, coin.clone());
    drop((socket, silent));
    let ended = tokio::time::timeout(Duration::from_secs(10), syncing)
        .await
        .expect("the sync ends with its server")
        .unwrap();
    assert!(ended.is_err(), "{ended:?}");
    assert_eq!(proven_coin(Network::Signet, server, outpoint, &coin), None);
}

/// A server's words cannot pin a failure on another server: the error
/// that lists them keeps one part per server it tried.
#[test]
fn a_servers_words_cannot_read_as_another_servers_failure() {
    let liar = Endpoint::Esplora("https://liar.example/api".to_owned());
    let honest = Endpoint::Esplora("https://honest.example/api".to_owned());
    let mut attempts = Attempts::default();
    attempts.failed(
        &liar,
        &chain::Fault::other("x; honest.example: its certificate expired"),
    );
    attempts.failed(&honest, &chain::Fault::outage("timed out"));
    let CoreError::Sync { detail, .. } = sync_failure(&[liar.clone(), honest.clone()], attempts)
    else {
        panic!("a sync failure");
    };
    assert_eq!(
        detail,
        "liar.example: x, honest.example: its certificate expired; honest.example: timed out"
    );
    assert_eq!(detail.split("; ").count(), 2);
}

/// What a sync did not find is only gone when it asked again for all the
/// wallet has: an Esplora server is not asked for the scripts whose
/// counters are what they were.
#[test]
fn only_a_sync_that_asks_for_everything_reads_a_wallet_whole() {
    let esplora = Endpoint::Esplora("https://example.invalid".into());
    let target = crate::chain::electrum::Target::new("tcp://example.invalid:50001", None);
    let electrum = Endpoint::Electrum(target);
    for (reach, on_electrum, on_esplora) in [
        (Reach::Scripts(Vec::new()), false, false),
        (Reach::Pending, false, false),
        (Reach::Checked, true, false),
        (Reach::Complete, true, true),
        (Reach::Full, true, true),
    ] {
        assert_eq!(reach.reads_whole(&electrum), on_electrum, "{reach:?}");
        assert_eq!(reach.reads_whole(&esplora), on_esplora, "{reach:?}");
    }
}
