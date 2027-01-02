//! The watcher against the servers of [`crate::testkit`]: an Electrum
//! server, and a mempool instance with its WebSocket and the REST
//! routes polling reads.

use std::net::Ipv4Addr;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use super::*;
use crate::chain::electrum::status::history_status;
use crate::chain::tor::{TorMode, TorSettings};
use crate::testkit::{
    ADDRESS_SCRIPT, FakeElectrum, FakeMempool, asked, automatic, esplora_payment, script,
    scripthash, status_of, watching,
};
use bdk_wallet::bitcoin::hashes::Hash;

/// The longest a test waits for what must happen. Only one that fails
/// waits it out, so it leaves a busy machine its time, and stays under
/// the twenty seconds a silent server gets.
const WAIT: Duration = Duration::from_secs(15);
/// How long the tests about a server that says nothing wait for it. The
/// others take the wait of [`timings`]: a busy machine answers late too.
const SILENCE: Duration = Duration::from_millis(400);

fn timings() -> Timings {
    Timings {
        quiet: Duration::from_millis(40),
        burst: Duration::from_millis(200),
        gap: Duration::from_millis(150),
        keepalive: Duration::from_millis(150),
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
        due: Duration::from_secs(3600),
        refused: Duration::from_millis(600),
        limit_kept: Duration::from_secs(3600),
        zero_limit_kept: Duration::from_secs(3600),
        first_session: Duration::from_secs(5),
        stale: Duration::from_secs(3600),
    }
}

/// The same, with a server that may answer late: a test that counts what
/// one connection was asked must not lose it on a busy machine.
fn patient() -> Timings {
    Timings {
        pong: Duration::from_secs(30),
        ..timings()
    }
}

/// The same, but a server that refuses the watch for its cost is left
/// alone longer than any test waits: a second session is then the
/// ordinary backoff, however long the machine takes to open it.
fn left_alone_for_good() -> Timings {
    Timings {
        refused: Duration::from_secs(3600),
        ..timings()
    }
}

fn config(backend: BackendConfig) -> WatchConfig {
    WatchConfig {
        network: Network::Signet,
        backend,
        electrum_certs: TrustedCerts::new(),
        tor: TorSettings::default(),
        data_dir: std::env::temp_dir(),
        keepalive_secs: None,
    }
}

fn wallet(id: &str, scripts: &[u8], lookahead: &[u8], has_pending: bool) -> WatchedWallet {
    WatchedWallet {
        wallet_id: id.to_owned(),
        scripts: scripts
            .iter()
            .map(|n| WatchedScript {
                script: script(*n),
                lookahead: lookahead.contains(n),
                status: None,
                counts: None,
                history: Vec::new(),
            })
            .collect(),
        has_pending,
        pinned: false,
        holds_coins: false,
        unlisted: 0,
        waiting: Default::default(),
    }
}

/// The next event that is not a status, within the wait.
async fn next_event(events: &mut WatchEvents) -> WatchEvent {
    loop {
        match tokio::time::timeout(WAIT, events.next()).await {
            Ok(Some(WatchEvent::Status(_))) => {}
            Ok(Some(event)) => return event,
            Ok(None) => panic!("the watcher stopped"),
            Err(_) => panic!("no event within {WAIT:?}"),
        }
    }
}

/// Nothing but statuses for a while.
async fn no_event(events: &mut WatchEvents, during: Duration) {
    let quiet = async {
        loop {
            match events.next().await {
                Some(WatchEvent::Status(_)) => {}
                other => return other,
            }
        }
    };
    if let Ok(event) = tokio::time::timeout(during, quiet).await {
        panic!("expected silence, got {event:?}");
    }
}

async fn until(watch: &LiveWatch, what: &str, holds: impl Fn(&WatchStatus) -> bool) -> WatchStatus {
    let started = std::time::Instant::now();
    loop {
        let status = watch.status();
        if holds(&status) {
            return status;
        }
        assert!(started.elapsed() < WAIT, "never {what}: {status:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A wallet reported whole.
fn changed(id: &str, reason: ChangeReason, rescan: bool) -> WatchEvent {
    moved(id, reason, rescan, &[])
}

/// A wallet reported with the scripts that moved.
fn moved(id: &str, reason: ChangeReason, rescan: bool, scripts: &[u8]) -> WatchEvent {
    let mut scripts: Vec<String> = scripts.iter().map(|n| script(*n)).collect();
    scripts.sort();
    WatchEvent::WalletChanged {
        wallet_id: id.to_owned(),
        reason,
        rescan,
        scripts,
    }
}

/// The next reports, one per wallet named, in whatever order they come.
async fn reported(events: &mut WatchEvents, ids: &[&str], reason: ChangeReason) {
    let mut seen = Vec::new();
    for _ in ids {
        seen.push(next_event(events).await);
    }
    seen.sort_by_key(|event| format!("{event:?}"));
    let mut expected: Vec<WatchEvent> = ids.iter().map(|id| changed(id, reason, false)).collect();
    expected.sort_by_key(|event| format!("{event:?}"));
    assert_eq!(seen, expected);
}

/// The scripts reported, whatever the wallet and the reason, until there
/// are `count` of them.
async fn reported_scripts(events: &mut WatchEvents, count: usize) -> BTreeSet<String> {
    let mut reported = BTreeSet::new();
    while reported.len() < count {
        match next_event(events).await {
            WatchEvent::WalletChanged { scripts, .. } => reported.extend(scripts),
            other => panic!("unexpected {other:?}"),
        }
    }
    reported
}

/// The same, each reported of the wallet `a` as the watch starts.
async fn left_to_the_syncs(events: &mut WatchEvents, count: usize) -> BTreeSet<String> {
    let mut reported = BTreeSet::new();
    while reported.len() < count {
        match next_event(events).await {
            WatchEvent::WalletChanged {
                wallet_id,
                reason,
                scripts,
                ..
            } => {
                assert_eq!((wallet_id.as_str(), reason), ("a", ChangeReason::Started));
                reported.extend(scripts);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    reported
}

#[tokio::test]
async fn electrum_pushes_a_change_once_per_burst() {
    let server = FakeElectrum::start().await;
    // Something landed on "b" while nothing listened.
    server.set_status(&script(4), "dd");
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![
            wallet("a", &[1, 2, 3], &[3], false),
            wallet("b", &[4], &[], false),
        ],
        Some(timings()),
    );
    let status = until(&watch, "subscribed", |s| s.pushed_scripts == 4).await;
    assert_eq!(status.state, WatchState::Connected);
    assert_eq!(status.transport, Some(WatchTransport::Electrum));
    assert_eq!(status.server.as_deref(), Some("127.0.0.1"));
    // What the server says it runs, for the settings of a node.
    assert_eq!(status.server_software.as_deref(), Some("fake 1.0"));
    assert_eq!(status.watched_scripts, 4);
    // The head of every wallet first, then the next rank.
    assert_eq!(
        server.subscriptions(),
        vec![vec![
            scripthash(&script(1)),
            scripthash(&script(4)),
            scripthash(&script(2)),
            scripthash(&script(3)),
        ]]
    );
    // A script whose status differs from what its wallet holds is
    // reported, named, once every script has its first status: what
    // happened before anything listened, and nothing else.
    assert_eq!(
        next_event(&mut events).await,
        moved("b", ChangeReason::Started, false, &[4])
    );
    no_event(&mut events, Duration::from_millis(300)).await;

    // A transaction touching two scripts of one wallet: two notices,
    // one report, naming both.
    server.set_status(&script(1), "aa");
    server.set_status(&script(2), "bb");
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::Activity, false, &[1, 2])
    );
    no_event(&mut events, Duration::from_millis(300)).await;

    // The same status again is no change, however often it is sent.
    for _ in 0..50 {
        server.set_status(&script(1), "aa");
    }
    no_event(&mut events, Duration::from_millis(300)).await;

    // Past the revealed addresses.
    server.set_status(&script(3), "cc");
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::Activity, true, &[3])
    );

    // The wallet synced and now holds what the server lists: the same
    // status again is nothing new.
    watch.set_wallets(vec![
        WatchedWallet {
            scripts: vec![WatchedScript {
                script: script(1),
                lookahead: false,
                status: Some("ab".to_owned()),
                counts: None,
                history: Vec::new(),
            }],
            ..wallet("a", &[], &[], false)
        },
        wallet("b", &[4], &[], false),
    ]);
    until(&watch, "the list shrinks", |s| s.watched_scripts == 2).await;
    server.set_status(&script(1), "ab");
    no_event(&mut events, Duration::from_millis(300)).await;

    // A block.
    block(&server, 101);
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 101 }
    );

    // Garbage, an unknown script and an answer nobody asked for are
    // read and dropped.
    server.push("not json".to_owned());
    server.push(json!({ "id": 999_999, "result": "zz" }).to_string());
    server.push(
        json!({ "method": "blockchain.scripthash.subscribe", "params": ["ff", "zz"] }).to_string(),
    );
    no_event(&mut events, Duration::from_millis(300)).await;
    assert_eq!(watch.status().state, WatchState::Connected);

    watch.stop();
    assert!(
        tokio::time::timeout(WAIT, async { while events.next().await.is_some() {} })
            .await
            .is_ok(),
        "a stopped watcher closes its events"
    );
    assert_eq!(watch.status(), WatchStatus::default());
}

#[tokio::test]
async fn electrum_reconnects_and_reports_what_moved_meanwhile() {
    let server = FakeElectrum::start().await;
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &[1], &[], false), wallet("b", &[2], &[], false)],
        Some(timings()),
    );
    until(&watch, "subscribed", |s| s.pushed_scripts == 2).await;
    // Nothing differs from what the wallets hold: nothing to report.
    no_event(&mut events, Duration::from_millis(300)).await;

    // The connection drops, and a payment to "b" lands while it is down.
    server.hang_up();
    server
        .state
        .lock()
        .unwrap()
        .statuses
        .insert(scripthash(&script(2)), Some("dd".to_owned()));
    // Every script is asked for again, and only the one that moved is
    // reported.
    assert_eq!(
        next_event(&mut events).await,
        moved("b", ChangeReason::Reconnected, false, &[2])
    );
    no_event(&mut events, Duration::from_millis(300)).await;
    let subscriptions = server.subscriptions();
    assert_eq!(subscriptions.len(), 2, "one reconnection");
    assert_eq!(subscriptions[1].len(), 2, "both scripts asked for again");
    assert_eq!(watch.status().state, WatchState::Connected);

    // A script revealed by a sync is subscribed on the open connection,
    // and nothing else is sent again.
    watch.set_wallets(vec![
        wallet("a", &[1, 5], &[], false),
        wallet("b", &[2], &[], false),
    ]);
    until(&watch, "the new script is subscribed", |s| {
        s.pushed_scripts == 3
    })
    .await;
    let subscriptions = server.subscriptions();
    assert_eq!(subscriptions.len(), 2);
    assert_eq!(subscriptions[1].last(), Some(&scripthash(&script(5))));
    assert_eq!(subscriptions[1].len(), 3);
    server.set_status(&script(5), "ee");
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::Activity, false, &[5])
    );

    // A removed wallet is heard no more.
    watch.set_wallets(vec![wallet("a", &[1, 5], &[], false)]);
    until(&watch, "the list shrinks", |s| s.watched_scripts == 2).await;
    server.set_status(&script(2), "ff");
    no_event(&mut events, Duration::from_millis(300)).await;
    assert_eq!(server.subscriptions().len(), 2, "no reconnection for that");
}

/// Drops the connection and waits for the next one to have asked for
/// what it asks for, and for whatever it reports to be reported.
async fn reconnected(server: &FakeElectrum, events: &mut WatchEvents) {
    let sessions = asked(server, "blockchain.headers.subscribe");
    server.hang_up();
    within("connected again", WAIT, || {
        asked(server, "blockchain.headers.subscribe") > sessions
    })
    .await;
    no_event(events, Duration::from_millis(300)).await;
}

/// A script the server refused has no status to compare with: it is
/// reported once, for a sync to say what it holds, and is not asked of
/// that server again. A reconnection neither asks for it nor reports
/// it: it is left to the regular syncs, and the status counts it out.
/// A new configuration asks for it again.
#[tokio::test]
async fn a_script_the_server_refused_is_left_to_the_syncs() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().refuse.insert(
        "blockchain.scripthash.subscribe",
        "history too long".to_owned(),
    );
    let wallets = vec![wallet("a", &[1], &[], false), wallet("b", &[2], &[], false)];
    let (watch, mut events) =
        LiveWatch::start_with(config(server.backend()), wallets.clone(), Some(timings()));
    // Refused, and answered all the same: the watch is ready.
    let mut seen = vec![next_event(&mut events).await, next_event(&mut events).await];
    seen.sort_by_key(|event| format!("{event:?}"));
    assert_eq!(
        seen,
        vec![
            moved("a", ChangeReason::Started, false, &[1]),
            moved("b", ChangeReason::Started, false, &[2]),
        ]
    );
    let status = watch.status();
    assert_eq!(status.pushed_scripts, 0);
    assert_eq!((status.left_out_wallets, status.left_out_scripts), (2, 2));
    assert!(
        status
            .wallets
            .iter()
            .all(|wallet| wallet.coverage == Coverage::SyncOnly)
    );

    // The server would take them now, and one of them moved: the next
    // connection asks for neither, and reports nothing.
    server.state.lock().unwrap().refuse.clear();
    server
        .state
        .lock()
        .unwrap()
        .statuses
        .insert(scripthash(&script(2)), Some("bb".to_owned()));
    reconnected(&server, &mut events).await;
    assert_eq!(asked(&server, "blockchain.scripthash.subscribe"), 2);
    assert_eq!(watch.status().left_out_scripts, 2);

    watch.reconfigure(config(server.backend()), wallets);
    assert_eq!(
        next_event(&mut events).await,
        moved("b", ChangeReason::Started, false, &[2])
    );
    let status = until(&watch, "subscribed", |s| s.pushed_scripts == 2).await;
    assert_eq!(status.left_out_scripts, 0);
    no_event(&mut events, Duration::from_millis(300)).await;
}

/// ElectrumX, from 1.18 on, holds small answers back until a kilobyte
/// of them waits, or a second has passed since it last wrote. The watch
/// keeps enough subscriptions awaiting their answer to fill that
/// kilobyte, so the server's wait comes once, at the end of the list,
/// not every few subscriptions: ten at a time went through at ten a
/// second.
#[tokio::test]
async fn electrum_fills_what_a_padding_server_holds_back() {
    let server = FakeElectrum::start().await;
    // One wait of the server is longer than the test's own.
    server.state.lock().unwrap().hold = Some((1024, WAIT * 6));
    let all: Vec<u8> = (0..200).collect();
    let (watch, _events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &all, &[], false)],
        Some(Timings {
            // No ping to be answered within the hold.
            keepalive: Duration::from_secs(3600),
            pong: Duration::from_secs(3600),
            ..timings()
        }),
    );
    until(&watch, "half subscribed", |s| s.pushed_scripts >= 100).await;
}

/// The watch keeps a window of subscriptions awaiting their answer, a
/// wider one on the user's own node, where electrs, as its author
/// publishes it, looks at every subscription again after each round;
/// not on ElectrumX, where requests that wait too long are errors that
/// cost the session. The lists are longer than either window, and every
/// answer is held a moment: what the server holds at most is what the
/// watch kept waiting on.
#[tokio::test]
async fn electrum_keeps_a_wider_window_on_the_users_node() {
    let own = 2 * electrum::OWN_NODE_WINDOW + 50;
    for (own_node, software, window, scripts) in [
        (
            false,
            "electrs/0.12.0",
            electrum::WINDOW,
            MAX_SCRIPTS_PER_WALLET,
        ),
        (true, "electrs/0.12.0", electrum::OWN_NODE_WINDOW, own),
        (true, "ElectrumX 1.18.0", electrum::WINDOW, own),
        (true, " ElectrumX 2.0.0", electrum::WINDOW, own),
    ] {
        let server = FakeElectrum::start().await;
        {
            let mut state = server.state.lock().unwrap();
            state.software = software;
            state.hold = Some((usize::MAX, Duration::from_millis(100)));
            // The whole window is waited for, then 100 ms for one past it.
            state.hold_full = Some((window, scripts));
        }
        let BackendConfig::CustomElectrum { url, .. } = server.backend() else {
            unreachable!()
        };
        let (watch, _events) = LiveWatch::start_with(
            config(BackendConfig::CustomElectrum { url, own_node }),
            vec![numbered("a", 0, scripts as u32)],
            Some(Timings {
                keepalive: Duration::from_secs(60),
                pong: Duration::from_secs(10),
                ..timings()
            }),
        );
        until(&watch, "subscribed", |s| {
            s.pushed_scripts as usize == scripts
        })
        .await;
        assert_eq!(
            server.state.lock().unwrap().held_most,
            window,
            "own node {own_node}, {software:?}"
        );
    }
}

/// Busy words from a server that is not ElectrumX refusing for cost, a
/// node that starts or indexes, keep the ordinary backoff: the watch
/// comes back as soon as after any other failure.
#[tokio::test]
async fn electrum_comes_back_soon_to_a_server_merely_busy() {
    for refusal in [(1, "server busy, indexing"), (-32603, "Server busy")] {
        let server = FakeElectrum::start().await;
        server
            .state
            .lock()
            .unwrap()
            .refuse_coded
            .insert("server.version", refusal);
        let (_watch, _events) = LiveWatch::start_with(
            config(server.backend()),
            vec![wallet("a", &[1, 2], &[], false)],
            Some(left_alone_for_good()),
        );
        within(&format!("back after {refusal:?}"), WAIT, || {
            asked(&server, "server.version") >= 2
        })
        .await;
    }
}

/// ElectrumX keeps the cost of a session it cut against the address,
/// and refuses a client that comes back too early at its first request:
/// the watch leaves the server alone, as after a cut, instead of
/// knocking again at every backoff, each knock adding to that cost.
#[tokio::test]
async fn electrum_leaves_alone_a_server_that_refuses_the_hello_for_cost() {
    let server = FakeElectrum::start().await;
    server
        .state
        .lock()
        .unwrap()
        .refuse_coded
        .insert("server.version", (-101, "excessive resource usage"));
    let (watch, _events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &[1, 2], &[], false)],
        Some(timings()),
    );
    until(&watch, "refused", |s| {
        s.detail
            .as_deref()
            .is_some_and(|detail| detail.contains("excessive resource usage"))
    })
    .await;
    // Left alone for at least 480 ms; the backoff alone would have come
    // back within 100.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(asked(&server, "server.version"), 1);
}

/// A server that takes so many subscriptions on one connection and no
/// more, whether its refusal says so or it only refuses one after the
/// other: what it took is watched, and every script past it is reported
/// once, for a sync of its own. The next connection asks for the head
/// of the list up to what it took, and reports nothing for the rest;
/// the status says how much of the wallet is heard.
#[tokio::test]
async fn electrum_keeps_to_what_a_server_takes() {
    let all: Vec<u8> = (1..=10).collect();
    for words in ["subscription limit reached (3 max per client)", "nope"] {
        let server = FakeElectrum::start().await;
        server.state.lock().unwrap().subscription_limit = Some((3, words));
        let (watch, mut events) = LiveWatch::start_with(
            config(server.backend()),
            vec![wallet("a", &all, &[], false)],
            Some(timings()),
        );
        let reported = left_to_the_syncs(&mut events, 7).await;
        let past: BTreeSet<String> = (4..=10).map(script).collect();
        assert_eq!(reported, past, "{words}");
        let status = watch.status();
        assert_eq!(status.pushed_scripts, 3);
        assert_eq!(
            status.wallets,
            [WalletCoverage {
                wallet_id: "a".to_owned(),
                coverage: Coverage::Partial,
                watched_scripts: 3,
                left_out_scripts: 7,
                refused_scripts: 7,
            }]
        );
        // Not the user's own node: the way out is one.
        assert_eq!(
            status.left_out,
            Some(LeftOut {
                reason: LeftOutReason::ServerRefused,
                limits: WatchLimits::DEFAULT,
                own_node: false,
                remedy: Some(Remedy::OwnNode {
                    limits: WatchLimits::OWN_NODE
                }),
            }),
            "{words}"
        );

        let before = asked(&server, "blockchain.scripthash.subscribe");
        reconnected(&server, &mut events).await;
        within("asked for the head", WAIT, || {
            server
                .subscriptions()
                .get(1)
                .is_some_and(|asked| asked.len() == 3)
        })
        .await;
        let head: Vec<String> = (1..=3).map(|n| scripthash(&script(n))).collect();
        assert_eq!(server.subscriptions()[1], head, "{words}");
        assert_eq!(
            asked(&server, "blockchain.scripthash.subscribe"),
            before + 3
        );
        until(&watch, "subscribed again", |s| s.pushed_scripts == 3).await;
        // The scripts past the limit are not reported again.
        no_event(&mut events, Duration::from_millis(300)).await;
    }
}

/// The user's own node, the backend as a test sets it up.
fn own_node(server: &FakeElectrum) -> BackendConfig {
    let BackendConfig::CustomElectrum { url, .. } = server.backend() else {
        unreachable!("the fake server is an Electrum one");
    };
    BackendConfig::CustomElectrum {
        url,
        own_node: true,
    }
}

/// On the user's own node, a server that takes so many subscriptions on
/// one connection and no more is what its owner can change: the status
/// names the setting of the software it says it runs, and none for
/// electrs as its author publishes it, which caps nothing. Scripts it
/// turned down one by one, a history too long for it, no such setting
/// brings in.
#[tokio::test]
async fn the_status_names_what_lets_an_own_node_take_more() {
    let all: Vec<u8> = (1..=10).collect();
    for (software, remedy) in [
        (
            "Fulcrum 1.12.0",
            Some(Remedy::RaiseServerLimit {
                server: Some(ServerSoftware::Fulcrum),
                settings: vec!["max_subs_per_ip".to_owned()],
            }),
        ),
        (
            "SomethingElse 2.0",
            Some(Remedy::RaiseServerLimit {
                server: None,
                settings: Vec::new(),
            }),
        ),
        ("electrs/0.10.9", None),
    ] {
        let server = FakeElectrum::start().await;
        {
            let mut state = server.state.lock().unwrap();
            state.software = software;
            state.subscription_limit = Some((3, "subscription limit reached (3 max per client)"));
        }
        let (watch, _events) = LiveWatch::start_with(
            config(own_node(&server)),
            vec![
                wallet("a", &all, &[], false),
                wallet("b", &[20], &[], false),
            ],
            Some(timings()),
        );
        let status = until(&watch, "refused past three", |s| {
            s.pushed_scripts == 3 && s.left_out_scripts == 8
        })
        .await;
        let refused: Vec<(u32, u32)> = status
            .wallets
            .iter()
            .map(|wallet| (wallet.left_out_scripts, wallet.refused_scripts))
            .collect();
        // Rank by rank, the head of "b" is heard before the tail of "a".
        assert_eq!(refused, [(8, 8), (0, 0)], "{software}");
        assert_eq!(
            status.left_out,
            Some(LeftOut {
                reason: LeftOutReason::ServerRefused,
                limits: WatchLimits::OWN_NODE,
                own_node: true,
                remedy,
            }),
            "{software}"
        );
    }

    let server = FakeElectrum::start().await;
    {
        let mut state = server.state.lock().unwrap();
        state.software = "Fulcrum 1.12.0";
        state.refuse.insert(
            "blockchain.scripthash.subscribe",
            "history too long".to_owned(),
        );
    }
    let (watch, _events) = LiveWatch::start_with(
        config(own_node(&server)),
        vec![wallet("a", &[1, 2], &[], false)],
        Some(timings()),
    );
    let status = until(&watch, "refused one by one", |s| s.left_out_scripts == 2).await;
    assert_eq!(status.wallets[0].refused_scripts, 2);
    assert_eq!(
        status.left_out,
        Some(LeftOut {
            reason: LeftOutReason::ServerRefused,
            limits: WatchLimits::OWN_NODE,
            own_node: true,
            remedy: None,
        })
    );
}

/// The most a server takes is asked again once it ran out, on a new
/// connection while the one open holds: the next session asks for the
/// whole list. Refused again past the same point, the scripts that
/// limit left out are not reported again: the regular syncs have them.
/// Once the server takes them all, the watch hears the whole list.
#[tokio::test]
async fn a_learned_limit_is_asked_again_once_it_ran_out() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().subscription_limit =
        Some((3, "subscription limit reached (3 max per client)"));
    let all: Vec<u8> = (1..=10).collect();
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &all, &[], false)],
        Some(Timings {
            limit_kept: Duration::from_millis(500),
            ..timings()
        }),
    );
    let reported = reported_scripts(&mut events, 7).await;
    let past: BTreeSet<String> = (4..=10).map(script).collect();
    assert_eq!(reported, past);
    // Read from the first connection: the second may already be open.
    assert_eq!(server.subscriptions()[0].len(), 3);

    within("asked for the whole list again", WAIT, || {
        asked(&server, "blockchain.scripthash.subscribe") >= 2 * all.len()
    })
    .await;
    assert!(server.subscriptions().len() >= 2);
    no_event(&mut events, Duration::from_millis(300)).await;

    server.state.lock().unwrap().subscription_limit = None;
    let status = until(&watch, "heard whole", |s| s.pushed_scripts == 10).await;
    assert_eq!(
        status.wallets,
        [WalletCoverage {
            wallet_id: "a".to_owned(),
            coverage: Coverage::Live,
            watched_scripts: 10,
            left_out_scripts: 0,
            refused_scripts: 0,
        }]
    );
    assert_eq!(status.left_out, None);
    no_event(&mut events, Duration::from_millis(300)).await;
}

/// A session that asks for the whole list again may be lost before the
/// server refuses anything: the next one, which has no limit to keep
/// to, still does not report again what the limit had left out.
#[tokio::test]
async fn a_retry_lost_before_a_refusal_reports_nothing_again() {
    const SUBSCRIBE: &str = "blockchain.scripthash.subscribe";
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().subscription_limit =
        Some((3, "subscription limit reached (3 max per client)"));
    let all: Vec<u8> = (1..=10).collect();
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &all, &[], false)],
        Some(Timings {
            limit_kept: Duration::from_millis(500),
            pong: SILENCE,
            ..timings()
        }),
    );
    reported_scripts(&mut events, 7).await;
    // The retry hears nothing back, and is given up on.
    server.state.lock().unwrap().stall = Some(SUBSCRIBE);
    within("the retry asks", WAIT, || {
        asked(&server, SUBSCRIBE) > all.len()
    })
    .await;
    server.state.lock().unwrap().stall = None;

    within("a third connection refused past three", WAIT, || {
        server
            .subscriptions()
            .get(2)
            .is_some_and(|taken| taken.len() == 3)
    })
    .await;
    let status = until(&watch, "connected", |s| {
        s.state == WatchState::Connected && s.pushed_scripts == 3
    })
    .await;
    assert_eq!(status.wallets[0].left_out_scripts, 7);
    no_event(&mut events, Duration::from_millis(500)).await;
}

/// A server that took no subscription at all leaves Live nothing to
/// push: it is asked again sooner than one that took some.
#[tokio::test]
async fn a_server_that_took_none_is_asked_again_sooner() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().subscription_limit =
        Some((0, "subscription limit reached (0 max per client)"));
    let all: Vec<u8> = (1..=10).collect();
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &all, &[], false)],
        Some(Timings {
            limit_kept: Duration::from_secs(3600),
            zero_limit_kept: Duration::from_millis(500),
            ..timings()
        }),
    );
    reported_scripts(&mut events, all.len()).await;
    let status = until(&watch, "refused", |s| {
        s.pushed_scripts == 0 && s.detail.is_some()
    })
    .await;
    assert_eq!(status.wallets[0].coverage, Coverage::SyncOnly);

    server.state.lock().unwrap().subscription_limit = None;
    let status = until(&watch, "heard whole", |s| s.pushed_scripts == 10).await;
    assert_eq!(status.wallets[0].coverage, Coverage::Live);
    no_event(&mut events, Duration::from_millis(300)).await;
}

/// On a session ElectrumX slows down for what it costs, subscriptions
/// past the few it serves at once wait their turn too long and are
/// refused: the watch narrows its window and sends them again, instead
/// of cutting a session that ten at a time would only have slowed down.
#[tokio::test]
async fn electrum_narrows_its_window_when_subscriptions_wait_too_long() {
    let server = FakeElectrum::start().await;
    {
        let mut state = server.state.lock().unwrap();
        state.hold = Some((usize::MAX, Duration::from_millis(50)));
        state.busy_past = Some(10);
    }
    let all: Vec<u8> = (0..100).collect();
    let (watch, _events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &all, &[], false)],
        Some(Timings {
            keepalive: Duration::from_secs(60),
            pong: Duration::from_secs(10),
            ..timings()
        }),
    );
    let status = until(&watch, "subscribed", |s| s.pushed_scripts == 100).await;
    assert_eq!(status.state, WatchState::Connected);
    assert_eq!(asked(&server, "server.version"), 1);

    // Refused again once narrowed: the session is cut.
    let server = FakeElectrum::start().await;
    {
        let mut state = server.state.lock().unwrap();
        state.hold = Some((usize::MAX, Duration::from_millis(50)));
        state.busy_past = Some(0);
    }
    let (watch, _events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &all, &[], false)],
        Some(Timings {
            keepalive: Duration::from_secs(60),
            pong: Duration::from_secs(10),
            ..timings()
        }),
    );
    let status = until(&watch, "cut", |s| s.state == WatchState::Reconnecting).await;
    assert_eq!(
        status.detail.as_deref(),
        Some("server busy - request timed out")
    );
}

/// ElectrumX that refuses the handshake for what the watch costs it
/// still holds the cost of an earlier session against the address: when
/// the watch comes back, it asks for half the list, and reports the rest
/// once for the syncs.
#[tokio::test]
async fn a_server_refusing_the_hello_for_cost_is_asked_less() {
    let server = FakeElectrum::start().await;
    server
        .state
        .lock()
        .unwrap()
        .refuse_coded
        .insert("server.version", (-101, "excessive resource usage"));
    let all: Vec<u8> = (1..=10).collect();
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &all, &[], false)],
        Some(Timings {
            refused: Duration::from_millis(300),
            ..timings()
        }),
    );
    // Statuses keep coming while the server refuses: the wait is on the
    // whole of it.
    let reported = tokio::time::timeout(WAIT, async {
        let mut reported = BTreeSet::new();
        while reported.len() < 5 {
            match next_event(&mut events).await {
                WatchEvent::WalletChanged {
                    reason, scripts, ..
                } => {
                    assert_eq!(reason, ChangeReason::Started);
                    reported.extend(scripts);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        reported
    })
    .await
    .expect("the scripts past the half reported");
    assert_eq!(reported, (6..=10).map(script).collect::<BTreeSet<_>>());
    server.state.lock().unwrap().refuse_coded.clear();
    let status = until(&watch, "half heard", |s| s.pushed_scripts == 5).await;
    assert_eq!(status.left_out_scripts, 5);
    assert_eq!(server.subscriptions().last().map(Vec::len), Some(5));
    no_event(&mut events, Duration::from_millis(300)).await;
}

/// The user's own node that refuses the watch for what it costs, at the
/// handshake or during a session, is tried again at the ordinary pace:
/// its limits are the user's to raise, and a node that restarts must
/// not keep Live off a quarter of an hour.
#[tokio::test]
async fn the_users_node_refusing_for_cost_is_tried_again_soon() {
    for at_hello in [true, false] {
        let server = FakeElectrum::start().await;
        {
            let mut state = server.state.lock().unwrap();
            if at_hello {
                state
                    .refuse_coded
                    .insert("server.version", (-101, "excessive resource usage"));
            } else {
                state.cost_cut = Some(3);
            }
        }
        let all: Vec<u8> = (1..=10).collect();
        let (_watch, _events) = LiveWatch::start_with(
            config(own_node(&server)),
            vec![wallet("a", &all, &[], false)],
            Some(left_alone_for_good()),
        );
        within(&format!("back, at hello {at_hello}"), WAIT, || {
            asked(&server, "server.version") >= 2
        })
        .await;
    }
}

/// A server that cuts the watch for what it costs, ElectrumX past its
/// budget, is left alone a long while, and asked for half as many
/// scripts when the watch comes back to it. Each script that leaves
/// out is reported once, for a sync of its own, as one given up on a
/// refusal is.
#[tokio::test]
async fn a_server_that_cuts_the_watch_for_its_cost_is_asked_less() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().cost_cut = Some(6);
    let refused = Duration::from_secs(1);
    let started = std::time::Instant::now();
    let all: Vec<u8> = (1..=10).collect();
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &all, &[], false)],
        Some(Timings {
            refused,
            // What a cut leaves is not asked again, however long it is kept.
            limit_kept: Duration::from_millis(200),
            ..timings()
        }),
    );
    let status = until(&watch, "cut", |s| s.state == WatchState::Reconnecting).await;
    assert_eq!(status.detail.as_deref(), Some("excessive resource usage"));
    let reported = left_to_the_syncs(&mut events, 7).await;
    let past: BTreeSet<String> = (4..=10).map(script).collect();
    assert_eq!(reported, past);
    within("connected again", WAIT, || {
        server.subscriptions().len() == 2
    })
    .await;
    // Left alone four fifths of the wait at least, not the backoff of a
    // lost connection.
    assert!(started.elapsed() >= refused.mul_f64(0.8));
    within("asked for half", WAIT, || {
        server.subscriptions()[1].len() == 3
    })
    .await;
    let head: Vec<String> = (1..=3).map(|n| scripthash(&script(n))).collect();
    assert_eq!(server.subscriptions()[1], head);
    let status = until(&watch, "connected", |s| s.state == WatchState::Connected).await;
    assert_eq!(
        status.wallets[0],
        WalletCoverage {
            wallet_id: "a".to_owned(),
            coverage: Coverage::Partial,
            watched_scripts: 3,
            left_out_scripts: 7,
            refused_scripts: 7,
        }
    );
    assert_eq!(
        status.left_out.map(|left_out| left_out.reason),
        Some(LeftOutReason::ServerRefused)
    );
    no_event(&mut events, Duration::from_millis(800)).await;
    assert_eq!(server.subscriptions().len(), 2);
}

/// Over Electrum a confirmation comes as the new status of the scripts
/// of the transaction. A wallet waiting for one, whose list the watch
/// does not hear whole, past the caps or what the server takes, may
/// wait on a script nothing pushes: a block syncs it. One heard whole
/// waits for the push.
#[tokio::test]
async fn a_block_syncs_a_waiting_wallet_the_watch_does_not_hear_whole() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().subscription_limit =
        Some((2, "subscription limit reached (2 max per client)"));
    // The list is 1, 5, 2, 3, 4: the server takes 1 and 5.
    let (_watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![
            wallet("a", &[1, 2, 3, 4], &[], true),
            wallet("b", &[5], &[], true),
        ],
        Some(timings()),
    );
    let mut refused = BTreeSet::new();
    while refused.len() < 3 {
        match next_event(&mut events).await {
            WatchEvent::WalletChanged {
                wallet_id, scripts, ..
            } if wallet_id == "a" => refused.extend(scripts),
            other => panic!("unexpected {other:?}"),
        }
    }
    block(&server, 101);
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 101 }
    );
    assert_eq!(
        next_event(&mut events).await,
        changed("a", ChangeReason::NewBlock, false)
    );
    no_event(&mut events, Duration::from_millis(300)).await;
}

/// `wallet`, whose transactions waiting for a block are on `waiting`,
/// last read at `tip`.
fn waits_on(wallet: WatchedWallet, waiting: &[u8], tip: u32) -> WatchedWallet {
    WatchedWallet {
        has_pending: true,
        waiting: Waiting {
            scripts: waiting.iter().map(|n| script(*n)).collect(),
            tip: Some(tip),
        },
        ..wallet
    }
}

/// When the scripts a wallet waits on are known, a block names those the
/// server does not hear, refused here past its limit, and leaves the
/// rest to what it pushes.
#[tokio::test]
async fn a_block_names_the_scripts_waiting_the_server_refused() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().subscription_limit =
        Some((2, "subscription limit reached (2 max per client)"));
    let list = |waiting: &[u8]| {
        vec![waits_on(
            wallet("a", &[1, 2, 3, 4], &[], true),
            waiting,
            100,
        )]
    };
    let (watch, mut events) =
        LiveWatch::start_with(config(server.backend()), list(&[1, 2, 4]), Some(timings()));
    let refused: BTreeSet<String> = [3, 4].into_iter().map(script).collect();
    assert_eq!(left_to_the_syncs(&mut events, 2).await, refused);
    block(&server, 101);
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 101 }
    );
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::NewBlock, false, &[4])
    );

    // All it waits on is heard: a block asks for nothing.
    watch.set_wallets(list(&[1, 2]));
    no_event(&mut events, Duration::from_millis(300)).await;
    block(&server, 102);
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 102 }
    );
    no_event(&mut events, Duration::from_millis(300)).await;

    // The list turns round: 3 and 4 now come first, where the limit
    // would have them heard, but this connection was refused both.
    watch.set_wallets(vec![waits_on(
        wallet("a", &[4, 3, 1, 2], &[], true),
        &[1, 4],
        102,
    )]);
    no_event(&mut events, Duration::from_millis(300)).await;
    block(&server, 103);
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 103 }
    );
    let WatchEvent::WalletChanged { scripts, .. } = next_event(&mut events).await else {
        panic!("the wallet waits on a script refused");
    };
    assert!(scripts.contains(&script(4)), "{scripts:?}");
}

/// A script heard for one wallet and past what the watch takes of
/// another, which waits on it: the server tells the first only, so a
/// block names it for the second.
#[tokio::test]
async fn a_script_heard_for_another_wallet_is_named() {
    let server = FakeElectrum::start().await;
    let long = numbered("long", 1_000, MAX_SCRIPTS_PER_WALLET as u32);
    let long = WatchedWallet {
        unlisted: 1,
        ..waits_on(long, &[7], 100)
    };
    let (_watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("other", &[7], &[], false), long],
        Some(timings()),
    );
    assert_eq!(
        next_event(&mut events).await,
        changed("long", ChangeReason::Started, false)
    );
    block(&server, 101);
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 101 }
    );
    assert_eq!(
        next_event(&mut events).await,
        moved("long", ChangeReason::NewBlock, false, &[7])
    );
}

/// A block comes while a sync that read the chain before it is still
/// out. The list that sync leaves waits on a script nobody hears: it is
/// named then, once, without waiting for the next block. A list read at
/// that block already names nothing.
#[tokio::test]
async fn a_list_from_before_the_latest_block_catches_up_on_it() {
    let server = FakeElectrum::start().await;
    let list = |waiting: &[u8], tip: u32| {
        let wallet = WatchedWallet {
            unlisted: 5,
            ..wallet("a", &[1, 2], &[], true)
        };
        vec![waits_on(wallet, waiting, tip)]
    };
    let (watch, mut events) =
        LiveWatch::start_with(config(server.backend()), list(&[1], 100), Some(timings()));
    assert_eq!(
        next_event(&mut events).await,
        changed("a", ChangeReason::Started, false)
    );
    block(&server, 101);
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 101 }
    );
    no_event(&mut events, Duration::from_millis(300)).await;

    watch.set_wallets(list(&[1, 8], 100));
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::NewBlock, false, &[8])
    );
    // The same script again, or another found at that block.
    watch.set_wallets(list(&[2, 8], 100));
    no_event(&mut events, Duration::from_millis(300)).await;
    watch.set_wallets(list(&[2, 8, 9], 101));
    no_event(&mut events, Duration::from_millis(300)).await;
}

/// A session lost right after a block names what a wallet heard in part
/// waits on, once for that block. A wallet heard whole is left to the next
/// session, and so is a session lost long after the block.
#[tokio::test]
async fn a_session_lost_at_a_block_names_what_waits_once() {
    let server = FakeElectrum::start().await;
    let list = |unlisted: u32| {
        let wallet = WatchedWallet {
            unlisted,
            ..wallet("a", &[1, 2], &[], true)
        };
        vec![waits_on(wallet, &[1, 2], 100)]
    };
    let pace = Timings {
        pong: Duration::from_secs(1),
        ..timings()
    };
    let (watch, mut events) = LiveWatch::start_with(config(server.backend()), list(5), Some(pace));
    assert_eq!(
        next_event(&mut events).await,
        changed("a", ChangeReason::Started, false)
    );
    let told = async |height: u32, events: &mut WatchEvents| {
        until(&watch, "connected", |s| s.state == WatchState::Connected).await;
        block(&server, height);
        assert_eq!(next_event(events).await, WatchEvent::NewBlock { height });
        no_event(events, Duration::from_millis(300)).await;
    };
    told(101, &mut events).await;
    server.hang_up();
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::NewBlock, false, &[1, 2])
    );
    until(&watch, "back", |s| s.state == WatchState::Connected).await;
    server.hang_up();
    no_event(&mut events, Duration::from_millis(300)).await;

    told(102, &mut events).await;
    no_event(&mut events, pace.pong).await;
    server.hang_up();
    no_event(&mut events, Duration::from_millis(300)).await;

    watch.set_wallets(list(0));
    told(103, &mut events).await;
    server.hang_up();
    no_event(&mut events, Duration::from_millis(300)).await;
}

/// The server told of a change on a script heard, and the sync that
/// followed did not bring it: a server behind the same name that lags,
/// or an older list. It is not told again, so the next block reads that
/// script, until the wallet holds what was told.
#[tokio::test]
async fn a_block_reads_a_script_whose_change_did_not_reach_the_wallet() {
    let server = FakeElectrum::start().await;
    let list = |status: Option<String>, tip: u32| {
        let mut wallet = WatchedWallet {
            unlisted: 5,
            ..wallet("a", &[1, 2], &[], true)
        };
        wallet.scripts[0].status = status;
        vec![waits_on(wallet, &[1, 2], tip)]
    };
    let (watch, mut events) =
        LiveWatch::start_with(config(server.backend()), list(None, 100), Some(timings()));
    assert_eq!(
        next_event(&mut events).await,
        changed("a", ChangeReason::Started, false)
    );
    server.set_status(&script(1), "told");
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::Activity, false, &[1])
    );
    // The sync is over, and the wallet holds nothing new.
    watch.set_wallets(list(None, 101));
    no_event(&mut events, Duration::from_millis(300)).await;
    block(&server, 102);
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 102 }
    );
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::NewBlock, false, &[1])
    );

    watch.set_wallets(list(Some("told".to_owned()), 102));
    no_event(&mut events, Duration::from_millis(300)).await;
    block(&server, 103);
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 103 }
    );
    no_event(&mut events, Duration::from_millis(300)).await;
}

/// A backend that is polled says nothing of a confirmation: a block asks
/// for all a wallet waits on, known or not, listed or not, as the wallet
/// holds it when the sync runs.
#[tokio::test]
async fn a_block_on_a_polled_backend_asks_for_all_that_waits() {
    let server = FakeMempool::start(false, 0).await;
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![waits_on(wallet("a", &[1, 2], &[], true), &[1, 2], 500)],
        Some(timings()),
    );
    until(&watch, "polling", |s| s.state == WatchState::Polling).await;
    assert_eq!(
        next_event(&mut events).await,
        changed("a", ChangeReason::Started, false)
    );
    server.state.lock().unwrap().tip += 1;
    assert!(matches!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { .. }
    ));
    assert_eq!(
        next_event(&mut events).await,
        changed("a", ChangeReason::NewBlock, false)
    );
}

/// A server that says it takes no more subscriptions is at its limit,
/// and the scripts still waiting their turn are not asked for. Nothing
/// watches them from then on, and nothing says what they did while
/// nothing listened: each is reported, as a refused one is, for a sync
/// to catch up on it. Once: the next connection asks for none.
#[tokio::test]
async fn electrum_reports_the_scripts_it_gave_up_on() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().refuse.insert(
        "blockchain.scripthash.subscribe",
        "too many subscriptions".to_owned(),
    );
    let all: Vec<u8> = (1..=40).collect();
    let (_watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &all, &[], false)],
        Some(timings()),
    );
    let mut reported = BTreeSet::new();
    while reported.len() < all.len() {
        match next_event(&mut events).await {
            WatchEvent::WalletChanged {
                wallet_id,
                reason,
                scripts,
                ..
            } => {
                assert_eq!((wallet_id.as_str(), reason), ("a", ChangeReason::Started));
                assert!(!scripts.is_empty(), "named, not the whole wallet");
                reported.extend(scripts);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    let expected: BTreeSet<String> = all.iter().map(|n| script(*n)).collect();
    assert_eq!(reported, expected);
    let before = asked(&server, "blockchain.scripthash.subscribe");
    assert!(before < all.len(), "the queue was given up");
    reconnected(&server, &mut events).await;
    assert_eq!(asked(&server, "blockchain.scripthash.subscribe"), before);
}

#[tokio::test]
async fn electrum_unsubscribes_where_the_server_can() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().version = "1.4.2";
    let (watch, _events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &[1], &[], false), wallet("b", &[2], &[], false)],
        Some(timings()),
    );
    until(&watch, "subscribed", |s| s.pushed_scripts == 2).await;
    watch.set_wallets(vec![wallet("a", &[1], &[], false)]);
    within("unsubscribed", WAIT, || {
        !server.state.lock().unwrap().unsubscribed.is_empty()
    })
    .await;
    assert_eq!(
        server.state.lock().unwrap().unsubscribed,
        vec![scripthash(&script(2))]
    );
}

/// A socket that stays open and says nothing is found by the ping, and
/// by the tick of a host whose timers were asleep.
#[tokio::test]
async fn electrum_gives_up_on_a_server_that_stops_answering() {
    let server = FakeElectrum::start().await;
    let (watch, _events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            keepalive: Duration::from_secs(3600),
            pong: SILENCE,
            ..timings()
        }),
    );
    until(&watch, "subscribed", |s| s.pushed_scripts == 1).await;
    server.state.lock().unwrap().silent = true;
    // No timer will ping for an hour; the host's tick does.
    watch.tick();
    let status = until(&watch, "reconnecting", |s| {
        s.state == WatchState::Reconnecting
    })
    .await;
    assert_eq!(
        status.detail.as_deref(),
        Some("the server stopped answering")
    );
    // And once the server answers again, the watcher is back.
    server.state.lock().unwrap().silent = false;
    watch.tick();
    until(&watch, "connected again", |s| {
        s.state == WatchState::Connected && s.pushed_scripts == 1
    })
    .await;
}

/// Between two sessions, the server of the last one stays the one a
/// sync may try first: a lost session keeps it, since the device lost
/// it, and a failed attempt to reach that server again drops it.
#[tokio::test]
async fn a_lost_session_keeps_its_server_until_it_cannot_be_reached() {
    let server = FakeElectrum::start().await;
    let (watch, _events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            keepalive: Duration::from_secs(3600),
            pong: SILENCE,
            connect: Duration::from_secs(2),
            ..timings()
        }),
    );
    // Before a first session, nothing to count on.
    assert_eq!(watch.held(), None);
    until(&watch, "subscribed", |s| s.pushed_scripts == 1).await;
    let serving = watch.serving().expect("a session is open");
    assert_eq!(watch.held(), Some(serving.clone()));

    server.state.lock().unwrap().silent = true;
    watch.tick();
    until(&watch, "reconnecting", |s| {
        s.state == WatchState::Reconnecting
    })
    .await;
    assert_eq!(watch.serving(), None);
    assert_eq!(watch.held(), Some(serving));
    // The server does not answer the next session either.
    within("dropped", WAIT, || watch.held().is_none()).await;
}

/// A server of another network is refused before it hears of a script,
/// over Electrum as over Esplora, and left alone a while: it would
/// report changes that never happened on the wallet's network. Once it
/// serves the wallet's network, the watch takes it.
#[tokio::test]
async fn a_server_of_another_network_is_refused_and_left_alone() {
    let electrum = FakeElectrum::start().await;
    electrum.state.lock().unwrap().genesis = Some(bdk_wallet::bitcoin::Network::Testnet4);
    let wallets = vec![wallet("a", &[1], &[], false)];
    let (watch, _events) = LiveWatch::start_with(
        config(electrum.backend()),
        wallets.clone(),
        Some(Timings {
            refused: Duration::from_secs(3600),
            ..timings()
        }),
    );
    let status = until(&watch, "refused", |s| s.state == WatchState::Reconnecting).await;
    assert_eq!(
        status.detail.as_deref(),
        Some(crate::chain::ANOTHER_NETWORK)
    );
    assert!(!electrum.was_asked("blockchain.scripthash.subscribe"));
    // Left alone, whatever the host asks meanwhile.
    watch.tick();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(electrum.subscriptions().len(), 1);
    // A new configuration tries it again at once.
    electrum.state.lock().unwrap().genesis = None;
    watch.reconfigure(config(electrum.backend()), wallets);
    until(&watch, "connected", |s| {
        s.state == WatchState::Connected && s.pushed_scripts == 1
    })
    .await;

    let mempool = FakeMempool::start(false, 0).await;
    mempool.state.lock().unwrap().genesis = Some(bdk_wallet::bitcoin::Network::Testnet4);
    let (watch, _events) = LiveWatch::start_with(
        config(mempool.backend()),
        vec![wallet("a", &[1], &[], false)],
        Some(timings()),
    );
    let status = until(&watch, "refused", |s| s.state == WatchState::Reconnecting).await;
    assert_eq!(
        status.detail.as_deref(),
        Some(crate::chain::ANOTHER_NETWORK)
    );
    assert!(mempool.state.lock().unwrap().looked_up.is_empty());
    mempool.state.lock().unwrap().genesis = None;
    until(&watch, "polling", |s| s.state == WatchState::Polling).await;
}

/// A header notification at `height`, as a server pushes a block.
fn block(server: &FakeElectrum, height: u32) {
    server.state.lock().unwrap().height = height;
    let hex = crate::testkit::header_at(height);
    server.push(
        json!({
            "jsonrpc": "2.0", "method": "blockchain.headers.subscribe",
            "params": [{ "height": height, "hex": hex }],
        })
        .to_string(),
    );
}

fn electrum_endpoint(server: &FakeElectrum) -> Endpoint {
    Endpoint::Electrum(crate::chain::electrum::Target::new(
        format!("tcp://{}", server.address),
        None,
    ))
}

/// The server Live listens to stops seeing blocks while its connection
/// stays up and answers every ping. Past the wait without a block, the
/// tip of the other Electrum server of the same operator is read, on a
/// connection that subscribes nothing: it is ahead, so the watch moves
/// there, hears of the block, and leaves the first one alone.
#[tokio::test]
async fn live_leaves_a_server_that_stopped_seeing_blocks() {
    let rotation = FakeMempool::start(false, 0).await;
    let (stuck, other) = (FakeElectrum::start().await, FakeElectrum::start().await);
    let _stand_in = automatic(&rotation, &[&stuck, &other]);
    let (watch, mut events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            stale: Duration::from_millis(400),
            refused: Duration::from_secs(3600),
            ..timings()
        }),
    );
    until(&watch, "connected", |s| {
        s.state == WatchState::Connected && s.pushed_scripts == 1
    })
    .await;
    assert_eq!(
        watch.serving().map(|(_, at)| at),
        Some(electrum_endpoint(&stuck))
    );
    other.state.lock().unwrap().height = 102;

    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 102 }
    );
    assert_eq!(
        watch.serving().map(|(_, at)| at),
        Some(electrum_endpoint(&other))
    );
    let subscribed = other.subscriptions();
    assert_eq!(subscribed.len(), 2, "one probe, then the session");
    assert!(subscribed[0].is_empty(), "the probe subscribed a script");
    assert_eq!(subscribed[1], vec![scripthash(&script(1))]);
    // The first one is left alone, and no other operator was asked.
    stuck.hang_up();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(stuck.subscriptions().len(), 1);
    assert!(rotation.state.lock().unwrap().paths.is_empty());
}

/// A block the server announces puts the look at another one that much
/// later.
#[tokio::test]
async fn live_asks_nowhere_else_while_blocks_come() {
    let rotation = FakeMempool::start(false, 0).await;
    let (listened, other) = (FakeElectrum::start().await, FakeElectrum::start().await);
    let _stand_in = automatic(&rotation, &[&listened, &other]);
    // Two blocks come within the first wait, which ends halfway to the
    // third: on a loaded machine too, that leaves the time to ask, were
    // the blocks not to count.
    let stale = Duration::from_secs(4);
    let (watch, mut events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings { stale, ..timings() }),
    );
    until(&watch, "connected", |s| {
        s.state == WatchState::Connected && s.pushed_scripts == 1
    })
    .await;
    for height in 101..=103 {
        tokio::time::sleep(stale * 2 / 5).await;
        block(&listened, height);
        other.state.lock().unwrap().height = height;
        assert_eq!(
            next_event(&mut events).await,
            WatchEvent::NewBlock { height }
        );
    }
    assert!(other.subscriptions().is_empty(), "asked while blocks came");
}

/// No block anywhere, a long wait the chain does have once in a while:
/// the other server's tip is the same, and the session stays where it
/// is, asking again after the same wait, and so again after a block.
#[tokio::test]
async fn live_stays_through_a_long_wait_for_a_block() {
    let rotation = FakeMempool::start(false, 0).await;
    let (listened, other) = (FakeElectrum::start().await, FakeElectrum::start().await);
    let _stand_in = automatic(&rotation, &[&listened, &other]);
    let (watch, mut events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            stale: Duration::from_millis(300),
            ..timings()
        }),
    );
    until(&watch, "connected", |s| {
        s.state == WatchState::Connected && s.pushed_scripts == 1
    })
    .await;
    // The tip is read there, twice, and found level.
    within("two looks", WAIT, || other.subscriptions().len() >= 2).await;
    // A block, then none again: the first look since may have begun
    // before it, the second has not.
    other.state.lock().unwrap().height = 101;
    block(&listened, 101);
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 101 }
    );
    let asked = other.subscriptions().len();
    within("two looks after a block", WAIT, || {
        other.subscriptions().len() >= asked + 2
    })
    .await;
    assert!(other.subscriptions().iter().all(Vec::is_empty));
    assert_eq!(listened.subscriptions().len(), 1, "the session moved");
    assert_eq!(
        watch.serving().map(|(_, at)| at),
        Some(electrum_endpoint(&listened))
    );
    assert_eq!(watch.status().state, WatchState::Connected);
}

/// The other server is the one behind: it is left alone, and when the
/// session ends the watch does not go to it.
#[tokio::test]
async fn a_server_found_behind_is_left_alone() {
    let rotation = FakeMempool::start(false, 0).await;
    let (listened, behind) = (FakeElectrum::start().await, FakeElectrum::start().await);
    let _stand_in = automatic(&rotation, &[&listened, &behind]);
    let (watch, _events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            stale: Duration::from_millis(300),
            refused: Duration::from_secs(3600),
            ..timings()
        }),
    );
    until(&watch, "connected", |s| {
        s.state == WatchState::Connected && s.pushed_scripts == 1
    })
    .await;
    behind.state.lock().unwrap().height = 98;
    within("a look", WAIT, || !behind.subscriptions().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    listened.state.lock().unwrap().genesis = Some(bdk_wallet::bitcoin::Network::Testnet4);
    listened.hang_up();
    until(&watch, "polling", |s| s.state == WatchState::Polling).await;
    assert_eq!(behind.subscriptions().len(), 1, "the watch went to it");
}

/// A session that opens on a tip below a block the watch already heard
/// of compares at once, without waiting for the hours without a block:
/// the server the watch comes back to may be the one that stopped.
#[tokio::test]
async fn a_session_that_opens_behind_compares_at_once() {
    let rotation = FakeMempool::start(false, 0).await;
    let (stuck, other) = (FakeElectrum::start().await, FakeElectrum::start().await);
    stuck.state.lock().unwrap().genesis = Some(bdk_wallet::bitcoin::Network::Testnet4);
    other.state.lock().unwrap().height = 102;
    let _stand_in = automatic(&rotation, &[&stuck, &other]);
    let (watch, _events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            refused: Duration::from_millis(300),
            ..timings()
        }),
    );
    // The first one turned away a moment, the watch hears of block 101
    // from the other.
    until(&watch, "on the other", |_| {
        watch.serving().map(|(_, at)| at) == Some(electrum_endpoint(&other))
    })
    .await;
    stuck.state.lock().unwrap().genesis = None;
    tokio::time::sleep(Duration::from_millis(400)).await;
    // Back on the first one, at 100.
    other.hang_up();
    within("back on the first", WAIT, || {
        stuck.subscriptions().len() == 2
    })
    .await;
    until(&watch, "on the other again", |_| {
        watch.serving().map(|(_, at)| at) == Some(electrum_endpoint(&other))
    })
    .await;
    let looked = other.subscriptions();
    assert_eq!(looked.len(), 3, "the session, a look, the session");
    assert!(looked[1].is_empty());
}

/// A tip one server set too high is forgotten once the watch moves to
/// another: the next block the other announces is a block, where every
/// block under the height kept went unheard for up to a day.
#[tokio::test]
async fn a_tip_set_too_high_is_forgotten_on_another_server() {
    let rotation = FakeMempool::start(false, 0).await;
    let (high, honest) = (FakeElectrum::start().await, FakeElectrum::start().await);
    high.state.lock().unwrap().height = 110;
    honest.state.lock().unwrap().height = 101;
    let _stand_in = automatic(&rotation, &[&high, &honest]);
    let (watch, mut events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            refused: Duration::from_secs(3600),
            ..timings()
        }),
    );
    until(&watch, "on the high one", |_| {
        watch.serving().map(|(_, at)| at) == Some(electrum_endpoint(&high))
    })
    .await;
    high.state.lock().unwrap().genesis = Some(bdk_wallet::bitcoin::Network::Testnet4);
    high.hang_up();
    until(&watch, "on the honest one", |_| {
        watch.serving().map(|(_, at)| at) == Some(electrum_endpoint(&honest))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    block(&honest, 102);
    loop {
        match next_event(&mut events).await {
            WatchEvent::NewBlock { height } => {
                assert_eq!(height, 102);
                break;
            }
            _ => continue,
        }
    }
}

/// When the wait without a block runs out, the server is asked for its
/// tip again before any other is: one that moved without a word, or
/// whose word is still on its way, is not compared on an old tip.
#[tokio::test]
async fn a_stale_tip_is_asked_again_before_it_is_compared() {
    let rotation = FakeMempool::start(false, 0).await;
    let (listened, other) = (FakeElectrum::start().await, FakeElectrum::start().await);
    // It moves once its first tip is told, before any wait can run out.
    listened.state.lock().unwrap().tip_later = Some(101);
    other.state.lock().unwrap().height = 101;
    let _stand_in = automatic(&rotation, &[&listened, &other]);
    let (watch, mut events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            // Room for a loaded machine: a late answer is compared on the
            // old tip, and the next look comes one wait after the block.
            stale: Duration::from_secs(1),
            pong: Duration::from_secs(10),
            ..timings()
        }),
    );
    until(&watch, "connected", |s| {
        s.state == WatchState::Connected && s.pushed_scripts == 1
    })
    .await;
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 101 }
    );
    assert!(other.subscriptions().is_empty(), "compared on the old tip");
    assert_eq!(
        watch.serving().map(|(_, at)| at),
        Some(electrum_endpoint(&listened))
    );
}

/// A server that tells no tip at all is not compared: there is nothing
/// to put another one's against.
#[tokio::test]
async fn a_server_without_a_tip_is_not_compared() {
    let rotation = FakeMempool::start(false, 0).await;
    let (silent, other) = (FakeElectrum::start().await, FakeElectrum::start().await);
    silent
        .state
        .lock()
        .unwrap()
        .refuse
        .insert("blockchain.headers.subscribe", "not now".to_owned());
    other.state.lock().unwrap().height = 102;
    let _stand_in = automatic(&rotation, &[&silent, &other]);
    let (watch, _events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            stale: Duration::from_millis(200),
            ..timings()
        }),
    );
    until(&watch, "connected", |s| {
        s.state == WatchState::Connected && s.pushed_scripts == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(other.subscriptions().is_empty());
    assert_eq!(
        watch.serving().map(|(_, at)| at),
        Some(electrum_endpoint(&silent))
    );
}

/// Two servers a block apart are not one behind the other: indexers
/// read a block a few seconds apart. Neither is left alone, and the
/// watch stays where it is.
#[tokio::test]
async fn a_block_apart_is_not_behind() {
    let rotation = FakeMempool::start(false, 0).await;
    let (listened, other) = (FakeElectrum::start().await, FakeElectrum::start().await);
    other.state.lock().unwrap().height = 101;
    let _stand_in = automatic(&rotation, &[&listened, &other]);
    let (watch, _events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            stale: Duration::from_millis(200),
            ..timings()
        }),
    );
    until(&watch, "connected", |s| {
        s.state == WatchState::Connected && s.pushed_scripts == 1
    })
    .await;
    within("two looks", WAIT, || other.subscriptions().len() >= 2).await;
    assert_eq!(listened.subscriptions().len(), 1, "the session moved");
    assert_eq!(
        watch.serving().map(|(_, at)| at),
        Some(electrum_endpoint(&listened))
    );
}

/// A server that answers its pings but no longer the request for its
/// tip is compared on the last tip it gave, once the time to answer has
/// run out: an indexer that stopped is the case looked for.
#[tokio::test]
async fn a_server_that_does_not_say_its_tip_is_compared_on_the_last_one() {
    let rotation = FakeMempool::start(false, 0).await;
    let (stuck, other) = (FakeElectrum::start().await, FakeElectrum::start().await);
    stuck
        .state
        .lock()
        .unwrap()
        .answered_only
        .insert("blockchain.headers.subscribe", 1);
    other.state.lock().unwrap().height = 102;
    let _stand_in = automatic(&rotation, &[&stuck, &other]);
    let (watch, _events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            stale: Duration::from_millis(300),
            pong: SILENCE,
            refused: Duration::from_secs(3600),
            ..timings()
        }),
    );
    until(&watch, "on the other", |_| {
        watch.serving().map(|(_, at)| at) == Some(electrum_endpoint(&other))
    })
    .await;
    assert_eq!(asked(&stuck, "blockchain.headers.subscribe"), 2);
}

/// A server that announces a tip below its last one is compared at
/// once, without the hours without a block.
#[tokio::test]
async fn a_server_that_goes_back_is_compared_at_once() {
    let rotation = FakeMempool::start(false, 0).await;
    let (back, other) = (FakeElectrum::start().await, FakeElectrum::start().await);
    let _stand_in = automatic(&rotation, &[&back, &other]);
    let (watch, _events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            refused: Duration::from_secs(3600),
            ..timings()
        }),
    );
    until(&watch, "connected", |s| {
        s.state == WatchState::Connected && s.pushed_scripts == 1
    })
    .await;
    block(&back, 98);
    until(&watch, "on the other", |_| {
        watch.serving().map(|(_, at)| at) == Some(electrum_endpoint(&other))
    })
    .await;
}

/// A host that wakes the watch up more often than the wait without a
/// block keeps it counting: the time awake adds up, and the server is
/// asked for its tip once the wait has run out, from one wake-up to the
/// next.
#[tokio::test]
async fn wake_ups_do_not_put_the_look_off() {
    let rotation = FakeMempool::start(false, 0).await;
    let (quiet, other) = (FakeElectrum::start().await, FakeElectrum::start().await);
    let _stand_in = automatic(&rotation, &[&quiet, &other]);
    let (watch, _events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            keepalive: Duration::from_millis(100),
            pong: Duration::from_secs(5),
            stale: Duration::from_millis(600),
            ..timings()
        }),
    );
    until(&watch, "connected", |s| {
        s.state == WatchState::Connected && s.pushed_scripts == 1
    })
    .await;
    // Nothing more from the server: each wake-up finds it idle.
    quiet.state.lock().unwrap().silent = true;
    let started = std::time::Instant::now();
    while asked(&quiet, "blockchain.headers.subscribe") < 2 {
        assert!(started.elapsed() < WAIT, "the look never came");
        tokio::time::sleep(Duration::from_millis(100)).await;
        watch.tick();
    }
}

/// The tip of a stale server is read only from another Electrum server
/// of its operator: on mainnet, Blockstream's other one, and never the
/// Esplora servers of the rotation, nor an Electrum server of the
/// catalogue run by someone else. A server of its own has none.
#[test]
fn a_stale_server_is_compared_with_its_operator_only() {
    let mut mainnet = config(BackendConfig::default());
    mainnet.network = Network::Mainnet;
    let listed = candidates(&mainnet).unwrap();
    let others = |endpoint: &Endpoint| -> Vec<String> {
        electrum::siblings(listed.clone(), endpoint)
            .iter()
            .map(|(other, _)| other.label())
            .collect()
    };
    assert_eq!(others(&listed[0]), ["electrum.blockstream.info"]);
    assert_eq!(others(&listed[1]), ["blockstream.info"]);
    let diynodes = Endpoint::Electrum(crate::chain::electrum::Target::new(
        "ssl://electrum.diynodes.com:50022",
        None,
    ));
    let mut with_another = listed.clone();
    with_another.insert(1, diynodes.clone());
    let found: Vec<Endpoint> = electrum::siblings(with_another, &listed[0])
        .into_iter()
        .map(|(other, _)| other)
        .collect();
    assert_eq!(found, [listed[1].clone()]);
    assert!(electrum::siblings(listed.clone(), &diynodes).is_empty());
    let own = candidates(&config(BackendConfig::CustomElectrum {
        url: "ssl://node.example.org:50002".to_owned(),
        own_node: true,
    }))
    .unwrap();
    assert!(electrum::siblings(own.clone(), &own[0]).is_empty());
}

/// An onion backend with no Tor to go through: the watcher says why and
/// keeps trying, and no connection is ever opened around Tor.
#[tokio::test]
async fn an_onion_backend_without_tor_never_connects_in_the_clear() {
    let closed = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        listener.local_addr().unwrap().to_string()
    };
    let onion = "gerfautexample000000000000000000000000000000000000000.onion";
    for backend in [
        BackendConfig::CustomElectrum {
            url: format!("tcp://{onion}:50001"),
            own_node: false,
        },
        BackendConfig::CustomEsplora {
            url: format!("http://{onion}/api"),
            own_node: false,
        },
    ] {
        let mut config = config(backend);
        config.tor = TorSettings {
            mode: TorMode::System,
            socks_proxy: Some(closed.clone()),
        };
        let (watch, mut events) =
            LiveWatch::start_with(config, vec![wallet("a", &[1], &[], false)], Some(timings()));
        let status = until(&watch, "reconnecting", |s| {
            s.state == WatchState::Reconnecting
        })
        .await;
        let detail = status.detail.unwrap();
        assert!(detail.starts_with("tor: "), "{detail}");
        assert_eq!(status.pushed_scripts, 0);
        no_event(&mut events, Duration::from_millis(300)).await;
    }
}

#[tokio::test]
async fn a_mempool_websocket_pushes_what_it_tracks_and_polls_the_rest() {
    let server = FakeMempool::start(true, 2).await;
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![
            wallet("a", &[1, 2, 3], &[], true),
            wallet("b", &[4], &[], false),
        ],
        Some(timings()),
    );
    // The server names its limit by refusing the list, and the head of
    // every wallet is what it is given then.
    let status = until(&watch, "tracking", |s| s.pushed_scripts == 2).await;
    assert_eq!(status.state, WatchState::Connected);
    assert_eq!(status.transport, Some(WatchTransport::MempoolWebsocket));
    assert_eq!(status.watched_scripts, 4);
    // The status counts the list once it is sent, the server answering
    // only a refusal: what the server read is what it records, a moment
    // later on a loaded machine.
    within("tracked", WAIT, || {
        !server.state.lock().unwrap().tracked.is_empty()
    })
    .await;
    assert_eq!(
        server.state.lock().unwrap().tracked,
        vec![vec![script(1), script(4)]]
    );
    reported(&mut events, &["a", "b"], ChangeReason::Started).await;

    // A pushed transaction.
    server.push(json!({ "multi-scriptpubkey-transactions": {
        script(4): { "mempool": [{ "txid": "00" }], "confirmed": [], "removed": [] }
    } }));
    assert_eq!(
        next_event(&mut events).await,
        moved("b", ChangeReason::Activity, false, &[4])
    );

    // A block: the wallet waiting for a confirmation is worth a sync,
    // the other is not.
    server.push(json!({ "block": { "height": 501, "id": "00" } }));
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 501 }
    );
    assert_eq!(
        next_event(&mut events).await,
        changed("a", ChangeReason::NewBlock, false)
    );

    // The scripts the server does not push are polled, and only those.
    let third = FakeMempool::rest_key(&script(3));
    within("polled", WAIT, || {
        server.state.lock().unwrap().looked_up.contains(&third)
    })
    .await;
    server.state.lock().unwrap().counts.insert(third, 1);
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::Activity, false, &[3])
    );
    let looked_up = server.state.lock().unwrap().looked_up.clone();
    assert!(!looked_up.contains(&FakeMempool::rest_key(&script(1))));
    assert!(!looked_up.contains(&FakeMempool::rest_key(&script(4))));

    // The connection drops: this transport cannot say what it missed,
    // so every wallet is reported once, and the list is tracked again.
    for socket in &server.state.lock().unwrap().sockets {
        let _ = socket.send(None);
    }
    reported(&mut events, &["a", "b"], ChangeReason::Reconnected).await;
    until(&watch, "tracking again", |s| {
        s.state == WatchState::Connected && s.pushed_scripts == 2
    })
    .await;
}

/// The list changes before the server has refused the first one: it
/// refuses both, naming the same limit twice, and the head of the list
/// is pushed all the same.
#[tokio::test]
async fn two_lists_refused_in_a_row_leave_the_head_pushed() {
    let server = FakeMempool::start(true, 2).await;
    let slow = Duration::from_millis(300);
    server.state.lock().unwrap().slow = slow;
    let (watch, _events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &[1, 2, 3], &[], false)],
        Some(patient()),
    );
    until(&watch, "asked", |s| s.pushed_scripts == 3).await;
    watch.set_wallets(vec![wallet("a", &[5, 1, 2, 3], &[], false)]);
    within("tracked", WAIT, || {
        !server.state.lock().unwrap().tracked.is_empty()
    })
    .await;
    // Past the second refusal.
    tokio::time::sleep(slow * 4).await;
    assert_eq!(
        server.state.lock().unwrap().tracked,
        vec![vec![script(5), script(1)]]
    );
    assert_eq!(watch.status().pushed_scripts, 2);
}

/// The list changes while the scripts past the limit are looked up: its
/// new head is pushed once they are.
#[tokio::test]
async fn a_list_changed_during_a_round_is_tracked_after_it() {
    let server = FakeMempool::start(true, 2).await;
    let (watch, _events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &[1, 2, 3], &[], false)],
        Some(patient()),
    );
    within("tracked", WAIT, || {
        !server.state.lock().unwrap().tracked.is_empty()
    })
    .await;
    {
        let mut state = server.state.lock().unwrap();
        state.slow = Duration::from_millis(200);
        state.looked_up.clear();
    }
    within("looked up", WAIT, || {
        !server.state.lock().unwrap().looked_up.is_empty()
    })
    .await;
    watch.set_wallets(vec![wallet("a", &[5, 1, 2, 3], &[], false)]);
    server.state.lock().unwrap().slow = Duration::ZERO;
    within("tracked again", WAIT, || {
        server.state.lock().unwrap().tracked.last() == Some(&vec![script(5), script(1)])
    })
    .await;
    // On the same connection: a new one tracks the list from scratch.
    assert_eq!(server.state.lock().unwrap().sockets.len(), 1);
}

/// Looking scripts up takes longer than a ping may wait: that time, when
/// nothing is read of the connection, is not held against the server.
#[tokio::test]
async fn a_long_round_is_no_silence_of_the_server() {
    let server = FakeMempool::start(true, 2).await;
    let (watch, _events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &[1, 2, 3], &[], false)],
        Some(Timings {
            pong: Duration::from_secs(2),
            ..timings()
        }),
    );
    until(&watch, "tracked", |s| s.pushed_scripts == 2).await;
    {
        let mut state = server.state.lock().unwrap();
        state.slow = Duration::from_millis(2500);
        state.pongless = true;
        state.looked_up.clear();
    }
    // A ping goes out before the second round at the latest, and the
    // third one opens after its second is over.
    within("a third round", WAIT, || {
        server.state.lock().unwrap().looked_up.len() >= 3
    })
    .await;
    assert_eq!(server.state.lock().unwrap().sockets.len(), 1);
}

#[tokio::test]
async fn an_esplora_without_a_websocket_is_polled() {
    let server = FakeMempool::start(false, 0).await;
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &[1, 2], &[2], true)],
        Some(timings()),
    );
    let status = until(&watch, "polling", |s| s.state == WatchState::Polling).await;
    assert_eq!(status.transport, Some(WatchTransport::EsploraPolling));
    assert_eq!(status.pushed_scripts, 0);
    reported(&mut events, &["a"], ChangeReason::Started).await;
    no_event(&mut events, Duration::from_millis(300)).await;

    server
        .state
        .lock()
        .unwrap()
        .counts
        .insert(FakeMempool::rest_key(&script(2)), 1);
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::Activity, true, &[2])
    );

    server.state.lock().unwrap().tip = 501;
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 501 }
    );
    assert_eq!(
        next_event(&mut events).await,
        changed("a", ChangeReason::NewBlock, false)
    );
}

/// Polling reads a few scripts a round, the rest in turn: a script may
/// be read for the first time well after the watch started, and what
/// arrived there meanwhile, after the catch-up sync read it, must not
/// be taken for where it stands. Its first reading is compared with
/// what the wallet holds for it.
#[tokio::test]
async fn a_first_poll_is_compared_with_what_the_wallet_holds() {
    let server = FakeMempool::start(false, 0).await;
    let mut listed = wallet("a", &[1, 2, 3, 4, 5, 6], &[], false);
    let one_payment = poll::Fingerprint {
        mempool: crate::chain::esplora::Tally {
            txs: 1,
            funded: 1,
            funded_sats: 1_000,
            ..Default::default()
        },
        ..Default::default()
    };
    for (index, script) in listed.scripts.iter_mut().enumerate() {
        script.counts = Some(if index == 4 {
            one_payment
        } else {
            poll::Fingerprint::default()
        });
    }
    {
        let mut state = server.state.lock().unwrap();
        // Held by the wallet already: nothing to say.
        state.counts.insert(FakeMempool::rest_key(&script(5)), 1);
        // Arrived after the catch-up, before the first reading.
        state.counts.insert(FakeMempool::rest_key(&script(6)), 1);
    }
    let (_watch, mut events) =
        LiveWatch::start_with(config(server.backend()), vec![listed], Some(timings()));
    reported(&mut events, &["a"], ChangeReason::Started).await;
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::Activity, false, &[6])
    );
    no_event(&mut events, Duration::from_millis(500)).await;
}

/// One impossible height, from a lying server or a slip, is not read:
/// it is no block, and hides none of the blocks that follow it. It used
/// to be a block, and the baseline until a height far below it came.
#[tokio::test]
async fn one_impossible_height_does_not_hide_later_blocks() {
    let server = FakeMempool::start(false, 0).await;
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &[1, 2], &[2], true)],
        Some(timings()),
    );
    until(&watch, "polling", |s| s.state == WatchState::Polling).await;
    reported(&mut events, &["a"], ChangeReason::Started).await;

    server.state.lock().unwrap().tip = 4_000_000_000;
    no_event(&mut events, Duration::from_millis(300)).await;
    server.state.lock().unwrap().tip = 501;
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 501 }
    );
    assert_eq!(
        next_event(&mut events).await,
        changed("a", ChangeReason::NewBlock, false)
    );
}

/// On mainnet, a height far past what the chain can have grown since
/// the tip a sync proved is not read either, though the clock alone
/// would allow it: the blocks after it are heard.
#[tokio::test]
async fn a_height_far_past_the_proven_tip_does_not_hide_later_blocks() {
    let server = FakeMempool::start(false, 0).await;
    server.state.lock().unwrap().genesis = Some(bdk_wallet::bitcoin::Network::Bitcoin);
    let mainnet = WatchConfig {
        network: Network::Mainnet,
        ..config(server.backend())
    };
    let (watch, mut events) = LiveWatch::start_with(
        mainnet,
        vec![wallet("a", &[1, 2], &[2], true)],
        Some(timings()),
    );
    watch.set_proven_tip(Some(ProvenTip {
        height: 500,
        at: crate::now_secs(),
    }));
    until(&watch, "polling", |s| s.state == WatchState::Polling).await;
    reported(&mut events, &["a"], ChangeReason::Started).await;

    let far = 5_000_000;
    assert!(far <= crate::chain::height_limit(Network::Mainnet, crate::now_secs()));
    server.state.lock().unwrap().tip = far;
    no_event(&mut events, Duration::from_millis(300)).await;
    server.state.lock().unwrap().tip = 501;
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 501 }
    );
    assert_eq!(
        next_event(&mut events).await,
        changed("a", ChangeReason::NewBlock, false)
    );
}

/// Another backend: the old connection is closed, the new one opened,
/// and nothing of the old baseline is compared with the new server.
#[tokio::test]
async fn a_new_configuration_moves_the_watch() {
    let first = FakeElectrum::start().await;
    let second = FakeElectrum::start().await;
    second
        .state
        .lock()
        .unwrap()
        .statuses
        .insert(scripthash(&script(1)), Some("other".to_owned()));
    let (watch, mut events) = LiveWatch::start_with(
        config(first.backend()),
        vec![wallet("a", &[1], &[], false)],
        Some(timings()),
    );
    until(&watch, "subscribed", |s| s.pushed_scripts == 1).await;
    no_event(&mut events, Duration::from_millis(300)).await;
    watch.reconfigure(
        config(second.backend()),
        vec![wallet("a", &[1], &[], false)],
    );
    within("moved", WAIT, || !second.subscriptions().is_empty()).await;
    until(&watch, "subscribed again", |s| s.pushed_scripts == 1).await;
    // Another server, which lists something the wallet does not hold.
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::Started, false, &[1])
    );
    no_event(&mut events, Duration::from_millis(300)).await;

    // Nothing left to watch: the connection is given up.
    watch.set_wallets(Vec::new());
    until(&watch, "off", |s| s.state == WatchState::Off).await;
}

/// Off, the watch says it covers nothing, wallets with no script to
/// watch included: an app shows no coverage while Live does not run.
#[tokio::test]
async fn an_idle_watch_covers_no_wallet() {
    let server = FakeElectrum::start().await;
    let (watch, _events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &[], &[], false)],
        Some(timings()),
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    let status = watch.status();
    assert_eq!(status.state, WatchState::Off);
    assert!(status.wallets.is_empty(), "{:?}", status.wallets);
    assert_eq!(
        (
            status.watched_scripts,
            status.left_out_scripts,
            status.left_out_wallets
        ),
        (0, 0, 0)
    );
}

// --- the parts on their own ---------------------------------------------------

#[test]
fn the_automatic_backend_prefers_a_server_that_pushes() {
    let candidates_of = |network| {
        let mut config = config(BackendConfig::default());
        config.network = network;
        candidates(&config)
            .unwrap()
            .iter()
            .map(Endpoint::label)
            .collect::<Vec<_>>()
    };
    // The Electrum servers of one operator the rotation already goes
    // through, then the rotation: no host the mode did not name. When
    // `blockstream.info:700` fails, Blockstream's other Electrum server
    // pushes every script, where mempool.space's WebSocket pushes ten.
    assert_eq!(
        candidates_of(Network::Mainnet),
        vec![
            "blockstream.info",
            "electrum.blockstream.info",
            "mempool.space",
            "blockstream.info",
            "mempool.emzy.de"
        ]
    );
    let mut mainnet = config(BackendConfig::default());
    mainnet.network = Network::Mainnet;
    let mainnet = candidates(&mainnet).unwrap();
    assert!(
        mainnet[..2]
            .iter()
            .all(|endpoint| matches!(endpoint, Endpoint::Electrum(_)))
    );
    assert!(
        mainnet[2..]
            .iter()
            .all(|endpoint| matches!(endpoint, Endpoint::Esplora(_)))
    );
    assert_eq!(candidates_of(Network::Signet)[0], "mempool.space");
    assert_eq!(candidates_of(Network::Signet).len(), 4);
    // Testnet4 lists the Electrum server of an operator the rotation
    // does not go through: left out.
    assert_eq!(
        candidates_of(Network::Testnet4),
        vec!["mempool.space", "mempool.space", "mempool.emzy.de"]
    );
    assert!(matches!(
        candidates(&config(BackendConfig::default())).unwrap()[0],
        Endpoint::Electrum(_)
    ));

    // A chosen server is the only one, whatever it speaks.
    let chosen = config(BackendConfig::Public {
        server: Some("blockstream.info".to_owned()),
        tor: false,
    });
    assert_eq!(
        candidates(&chosen).unwrap(),
        vec![Endpoint::Esplora(
            "https://blockstream.info/signet/api".to_owned()
        )]
    );
}

/// The automatic backend through Tor: the onion Electrum servers of one
/// operator of the onion rotation, then the very onions a sync is sent
/// to, in their order, and nothing in the clear. A sync that follows
/// the watch finds its server among them, and stays with its operator.
#[test]
fn the_automatic_backend_through_tor_watches_onions_only() {
    let over_tor = BackendConfig::Public {
        server: None,
        tor: true,
    };
    let certs = crate::chain::TrustedCerts::new();
    for network in [Network::Mainnet, Network::Signet, Network::Testnet4] {
        let watched = servers_for(&over_tor, network, &certs).unwrap();
        let synced = crate::chain::endpoints(&over_tor, network, &certs).unwrap();
        assert!(watched.iter().all(Endpoint::is_onion), "{watched:?}");
        let (pushing, rotating): (Vec<Endpoint>, Vec<Endpoint>) = watched
            .into_iter()
            .partition(|endpoint| matches!(endpoint, Endpoint::Electrum(_)));
        assert_eq!(rotating, synced, "{network}");
        let operators: std::collections::BTreeSet<_> = pushing
            .iter()
            .map(|endpoint| crate::chain::onion_operator(endpoint).expect("in the catalogue"))
            .collect();
        assert!(operators.len() <= 1, "{network}: {operators:?}");
        for operator in operators {
            assert!(
                synced
                    .iter()
                    .any(|endpoint| crate::chain::onion_operator(endpoint) == Some(operator))
            );
        }
    }

    // Mainnet: Blockstream's two onion Electrum servers first, each the
    // other's sibling for the tip of a stale one.
    let mainnet = servers_for(&over_tor, Network::Mainnet, &certs).unwrap();
    assert_eq!(
        mainnet
            .iter()
            .map(|endpoint| crate::chain::onion_operator(endpoint).unwrap())
            .collect::<Vec<_>>(),
        [
            "blockstream.info",
            "blockstream.info",
            "mempool.space",
            "blockstream.info",
            "mempool.emzy.de"
        ]
    );
    assert!(matches!(mainnet[0], Endpoint::Electrum(_)));
    assert!(matches!(mainnet[1], Endpoint::Electrum(_)));
    let found: Vec<Endpoint> = electrum::siblings(mainnet.clone(), &mainnet[0])
        .into_iter()
        .map(|(other, _)| other)
        .collect();
    assert_eq!(found, [mainnet[1].clone()]);
    assert!(servers_for(&over_tor, Network::Regtest, &certs).is_err());
}

/// Wallets each below what a watch takes of one, together past what it
/// takes of all: the tail of each is cut, and each is reported whole at
/// the start, since nothing will say what those scripts did. A wallet
/// the cut spared is not.
#[test]
fn wallets_the_whole_list_cut_short_are_caught_up_whole() {
    let mut wallets: Vec<WatchedWallet> = (0..15u32)
        .map(|w| numbered(&format!("w{w}"), w * 1_000, 150))
        .collect();
    wallets.insert(0, wallet("small", &[1, 2, 3], &[], false));
    let watched = Watched::new(wallets, WatchLimits::DEFAULT);
    assert_eq!(watched.entries.len(), MAX_SCRIPTS);
    let expected: Vec<String> = (0..15).map(|w| format!("w{w}")).collect();
    assert_eq!(watched.capped(None), expected);
}

#[test]
fn a_list_is_cut_to_what_can_be_watched() {
    let long: Vec<u8> = (0..=255).collect();
    let mut wallets = vec![wallet("a", &long, &[], false)];
    wallets[0].scripts.push(WatchedScript {
        script: "not hex".to_owned(),
        lookahead: false,
        status: None,
        counts: None,
        history: Vec::new(),
    });
    wallets.push(wallet("b", &[1, 1, 250], &[1], false));
    let watched = Watched::new(wallets, WatchLimits::DEFAULT);
    assert_eq!(watched.entries.len(), MAX_SCRIPTS_PER_WALLET + 1);
    // Cut, so a start reports it whole.
    assert_eq!(watched.capped(None), vec!["a".to_owned()]);
    // Shared by two wallets, and revealed in one of them: not lookahead.
    let shared = watched.by_hex(&script(1)).unwrap();
    assert_eq!(shared.owners.len(), 2);
    assert!(!shared.lookahead);
    assert_eq!(
        watched
            .by_scripthash(&scripthash(&script(250)))
            .unwrap()
            .hex,
        script(250)
    );
}

/// A wallet of `count` distinct scripts, numbered from `first`.
pub(super) fn numbered(id: &str, first: u32, count: u32) -> WatchedWallet {
    WatchedWallet {
        wallet_id: id.to_owned(),
        scripts: (first..first + count)
            .map(|n| WatchedScript {
                script: format!("0014{n:040x}"),
                lookahead: false,
                status: None,
                counts: None,
                history: Vec::new(),
            })
            .collect(),
        has_pending: false,
        pinned: false,
        holds_coins: false,
        unlisted: 0,
        waiting: Default::default(),
    }
}

/// The same, pinned or holding coins as said.
fn flagged(id: &str, first: u32, count: u32, pinned: bool, holds_coins: bool) -> WatchedWallet {
    WatchedWallet {
        pinned,
        holds_coins,
        ..numbered(id, first, count)
    }
}

/// The wallet of each script of the list, in its order: the first that
/// lists it.
fn first_owners(watched: &Watched) -> Vec<usize> {
    watched
        .entries
        .iter()
        .map(|entry| entry.owners[0])
        .collect()
}

/// The wallets the user pinned come first, rank by rank among
/// themselves and up to what a watch takes of one wallet, whatever the
/// others hold. Pinned past the cap on the whole list, they leave the
/// others nothing.
#[test]
fn pinned_wallets_are_watched_first() {
    let wallets = || {
        vec![
            flagged("funded", 0, 10, false, true),
            flagged("pinned", 100, 10, true, false),
            flagged("also pinned", 200, 10, true, false),
        ]
    };
    let roomy = WatchLimits {
        per_wallet: 20,
        total: 25,
    };
    let watched = Watched::new(wallets(), roomy);
    let owners = first_owners(&watched);
    assert_eq!(owners[..4], [1, 2, 1, 2]);
    assert!(owners[..20].iter().all(|&owner| owner != 0));
    assert_eq!(owners[20..], [0; 5]);
    assert_eq!(watched.capped(None), vec!["funded".to_owned()]);

    let tight = WatchLimits {
        per_wallet: 20,
        total: 15,
    };
    let watched = Watched::new(wallets(), tight);
    let owners = first_owners(&watched);
    assert_eq!(owners.len(), 15);
    assert!(!owners.contains(&0));
    assert_eq!(watched.capped(None).len(), 3);
}

/// Among the wallets nobody pinned, at each rank one that holds coins
/// goes first, and the order of the list holds otherwise: when the cap
/// cuts a rank short, an empty wallet loses its script before a funded
/// one does.
#[test]
fn wallets_holding_coins_go_first_at_each_rank() {
    let wallets = vec![
        flagged("empty", 0, 10, false, false),
        flagged("funded", 100, 10, false, true),
        flagged("also empty", 200, 10, false, false),
    ];
    let limits = WatchLimits {
        per_wallet: 20,
        total: 25,
    };
    let watched = Watched::new(wallets, limits);
    let owners = first_owners(&watched);
    assert_eq!(owners[..6], [1, 0, 2, 1, 0, 2]);
    let kept = |owner| owners.iter().filter(|&&listed| listed == owner).count();
    assert_eq!((kept(0), kept(1), kept(2)), (8, 9, 8));
}

/// A script two wallets list is one subscription heard for both, the
/// pinned one and the other, even once the list is full.
#[test]
fn a_shared_script_is_heard_for_every_wallet_that_lists_it() {
    let shared = numbered("", 3, 1).scripts.remove(0);
    let own = numbered("", 600, 1).scripts.remove(0);
    let other = WatchedWallet {
        scripts: vec![shared.clone(), own.clone()],
        ..flagged("other", 0, 0, false, true)
    };
    let limits = WatchLimits {
        per_wallet: 20,
        total: 10,
    };
    let watched = Watched::new(vec![other, flagged("pinned", 0, 10, true, false)], limits);
    assert_eq!(watched.entries.len(), 10);
    assert_eq!(watched.by_hex(&shared.script).unwrap().owners, [1, 0]);
    assert!(watched.by_hex(&own.script).is_none());
    assert_eq!(watched.capped(None), vec!["other".to_owned()]);
}

/// What the watch hears of each wallet: all of it, its head, or
/// nothing, with what it leaves out counted, the scripts a list stopped
/// short of included.
#[test]
fn each_wallet_is_live_in_part_or_left_to_the_syncs() {
    fn coverage(wallets: &[WalletCoverage]) -> Vec<(&str, Coverage, u32, u32)> {
        wallets
            .iter()
            .map(|wallet| {
                (
                    wallet.wallet_id.as_str(),
                    wallet.coverage,
                    wallet.watched_scripts,
                    wallet.left_out_scripts,
                )
            })
            .collect::<Vec<_>>()
    }
    let cut_short = WatchedWallet {
        unlisted: 7,
        ..numbered("cut short", 100, 10)
    };
    let limits = WatchLimits {
        per_wallet: 20,
        total: 30,
    };
    let watched = Watched::new(
        vec![
            numbered("small", 0, 5),
            numbered("large", 200, 30),
            cut_short,
        ],
        limits,
    );
    assert_eq!(
        coverage(&watched.coverage(None)),
        [
            ("small", Coverage::Live, 5, 0),
            ("large", Coverage::Partial, 15, 15),
            ("cut short", Coverage::Partial, 10, 7),
        ]
    );
    assert_eq!(
        watched.capped(None),
        vec!["large".to_owned(), "cut short".to_owned()]
    );
    // Past the limits of the watch, none of it refused.
    assert!(
        watched
            .coverage(None)
            .iter()
            .all(|wallet| wallet.refused_scripts == 0)
    );

    // Pinned wallets that take it all leave nothing to the others.
    let limits = WatchLimits {
        per_wallet: 20,
        total: 2,
    };
    let watched = Watched::new(
        vec![
            numbered("other", 10, 1),
            flagged("pinned", 0, 2, true, false),
        ],
        limits,
    );
    assert_eq!(
        coverage(&watched.coverage(None)),
        [
            ("other", Coverage::SyncOnly, 0, 1),
            ("pinned", Coverage::Live, 2, 0),
        ]
    );
}

/// What a server refused is counted out of each wallet: the scripts it
/// turned down one by one, and those past the most it takes, the head
/// of the list being what it is asked for.
#[test]
fn what_a_server_refused_is_counted_out() {
    let watched = Watched::new(
        vec![
            wallet("a", &[1, 2, 3], &[], false),
            wallet("b", &[4, 5], &[], false),
        ],
        WatchLimits::DEFAULT,
    );
    // The list is 1, 4, 2, 5, 3; 4 was refused, and two are taken.
    let refusals = Refusals {
        limit: Some(2),
        scripts: HashSet::from([scripthash(&script(4))]),
        ..Refusals::default()
    };
    let heard: Vec<&str> = watched
        .heard(Some(&refusals))
        .map(|entry| entry.hex.as_str())
        .collect();
    assert_eq!(heard, [script(1), script(2)]);
    let coverage: Vec<(Coverage, u32, u32, u32)> = watched
        .coverage(Some(&refusals))
        .iter()
        .map(|wallet| {
            (
                wallet.coverage,
                wallet.watched_scripts,
                wallet.left_out_scripts,
                wallet.refused_scripts,
            )
        })
        .collect();
    assert_eq!(
        coverage,
        [(Coverage::Partial, 2, 1, 1), (Coverage::SyncOnly, 0, 2, 2)]
    );
    assert!(
        watched
            .coverage(None)
            .iter()
            .all(|wallet| wallet.refused_scripts == 0)
    );
    assert_eq!(
        watched.capped(Some(&refusals)),
        ["a".to_owned(), "b".to_owned()]
    );
    assert!(watched.capped(None).is_empty());
    assert_eq!(watched.heard(None).count(), 5);
    let past: Vec<&str> = watched
        .past_limit(&refusals)
        .map(|entry| entry.hex.as_str())
        .collect();
    assert_eq!(past, [script(5), script(3)]);
}

/// What raises the limit of a node, by what it answers to
/// `server.version`: the setting each of these servers documents.
#[test]
fn a_node_is_told_the_setting_of_its_software() {
    let raise = |software: Option<&str>| match Remedy::raise(software) {
        Some(Remedy::RaiseServerLimit { server, settings }) => Some((server, settings)),
        None => None,
        Some(other) => panic!("not a setting to raise: {other:?}"),
    };
    let named = |server, settings: &[&str]| {
        Some((
            Some(server),
            settings.iter().map(|&setting| setting.to_owned()).collect(),
        ))
    };
    assert_eq!(
        raise(Some("Fulcrum 1.12.0")),
        named(ServerSoftware::Fulcrum, &["max_subs_per_ip"])
    );
    assert_eq!(
        raise(Some(" ElectrumX 1.18.0")),
        named(
            ServerSoftware::ElectrumX,
            &["COST_SOFT_LIMIT", "COST_HARD_LIMIT"]
        )
    );
    assert_eq!(
        raise(Some("electrs-esplora 0.4.1")),
        named(
            ServerSoftware::ElectrsEsplora,
            &["--electrum-subscription-limit"]
        )
    );
    assert_eq!(
        raise(Some("mempool-electrs 3.4.0-dev")),
        named(
            ServerSoftware::MempoolElectrs,
            &["--electrum-max-subscriptions"]
        )
    );
    // electrs as its author publishes it caps nothing.
    assert_eq!(raise(Some("electrs/0.10.9")), None);
    // Anything else, or nothing said: a limit to raise, unnamed.
    assert_eq!(raise(Some("SomethingElse 2.0")), Some((None, Vec::new())));
    assert_eq!(raise(None), Some((None, Vec::new())));
}

/// What a server says it runs is read one way for all it decides: an
/// ElectrumX that puts a space before its name is told its own setting
/// and keeps the narrow window on the user's node, as any ElectrumX.
#[test]
fn a_server_is_read_the_same_way_for_its_setting_and_its_window() {
    for words in ["ElectrumX 1.18.0", " ElectrumX 1.18.0", "electrumx 2.0.0\t"] {
        assert_eq!(
            Software::of(Some(words)),
            Software::Named(ServerSoftware::ElectrumX),
            "{words:?}"
        );
        assert_eq!(electrum::window_for(true, Some(words)), electrum::WINDOW);
    }
    assert_eq!(Software::of(Some(" electrs/0.12.0")), Software::Electrs);
    assert_eq!(
        electrum::window_for(true, Some(" electrs/0.12.0")),
        electrum::OWN_NODE_WINDOW
    );
    assert_eq!(
        electrum::window_for(false, Some("electrs/0.12.0")),
        electrum::WINDOW
    );
    assert_eq!(Software::of(None), Software::Unknown);
}

/// The verdict: the server as soon as it refused a script, the limits of
/// the watch otherwise; and the way out, a node of one's own anywhere
/// else, and on it, the setting of the server when its limit on one
/// connection is what left scripts out.
#[test]
fn the_verdict_says_why_scripts_are_left_out_and_the_way_out() {
    let capped = [WalletCoverage::of("a".to_owned(), 200, 50, 0)];
    let refused = [
        WalletCoverage::of("a".to_owned(), 3, 57, 7),
        WalletCoverage::of("b".to_owned(), 2, 0, 0),
    ];
    let public = BackendConfig::Public {
        server: None,
        tor: false,
    };
    let custom = |own_node| BackendConfig::CustomElectrum {
        url: "ssl://node.example.org:50002".to_owned(),
        own_node,
    };
    let verdict = |reason, own_node, remedy| LeftOut {
        reason,
        limits: if own_node {
            WatchLimits::OWN_NODE
        } else {
            WatchLimits::DEFAULT
        },
        own_node,
        remedy,
    };
    let own_node = Some(Remedy::OwnNode {
        limits: WatchLimits::OWN_NODE,
    });
    let fulcrum = Some("Fulcrum 1.12.0");

    assert_eq!(
        LeftOut::of(&capped, &public, false, None),
        verdict(LeftOutReason::LiveLimit, false, own_node.clone())
    );
    assert_eq!(
        LeftOut::of(&refused, &custom(false), true, fulcrum),
        verdict(LeftOutReason::ServerRefused, false, own_node)
    );
    // On the user's own node, its limits reached: nothing takes more.
    assert_eq!(
        LeftOut::of(&capped, &custom(true), false, fulcrum),
        verdict(LeftOutReason::LiveLimit, true, None)
    );
    assert_eq!(
        LeftOut::of(&refused, &custom(true), true, Some("ElectrumX 1.18.0")),
        verdict(
            LeftOutReason::ServerRefused,
            true,
            Some(Remedy::RaiseServerLimit {
                server: Some(ServerSoftware::ElectrumX),
                settings: vec!["COST_SOFT_LIMIT".to_owned(), "COST_HARD_LIMIT".to_owned()],
            })
        )
    );
    // Turned down one by one, which no setting of the server lifts.
    assert_eq!(
        LeftOut::of(&refused, &custom(true), false, fulcrum),
        verdict(LeftOutReason::ServerRefused, true, None)
    );
}

/// The verdict as the apps read it.
#[test]
fn the_verdict_reads_as_the_apps_expect() {
    let json = |left_out: &LeftOut| serde_json::to_string(left_out).unwrap();
    let capped = LeftOut {
        reason: LeftOutReason::LiveLimit,
        limits: WatchLimits::DEFAULT,
        own_node: false,
        remedy: Some(Remedy::OwnNode {
            limits: WatchLimits::OWN_NODE,
        }),
    };
    assert_eq!(
        json(&capped),
        r#"{"reason":"live_limit","limits":{"per_wallet":200,"total":2000},"own_node":false,"remedy":{"type":"own_node","limits":{"per_wallet":20000,"total":20000}}}"#
    );
    let refused = LeftOut {
        reason: LeftOutReason::ServerRefused,
        limits: WatchLimits::OWN_NODE,
        own_node: true,
        remedy: Some(Remedy::RaiseServerLimit {
            server: Some(ServerSoftware::ElectrumX),
            settings: vec!["COST_SOFT_LIMIT".to_owned(), "COST_HARD_LIMIT".to_owned()],
        }),
    };
    assert_eq!(
        json(&refused),
        r#"{"reason":"server_refused","limits":{"per_wallet":20000,"total":20000},"own_node":true,"remedy":{"type":"raise_server_limit","server":"electrumx","settings":["COST_SOFT_LIMIT","COST_HARD_LIMIT"]}}"#
    );
    let unknown = LeftOut {
        remedy: Some(Remedy::RaiseServerLimit {
            server: None,
            settings: Vec::new(),
        }),
        ..refused.clone()
    };
    assert!(
        json(&unknown)
            .ends_with(r#""remedy":{"type":"raise_server_limit","server":null,"settings":[]}}"#)
    );
    for left_out in [capped, refused, unknown] {
        assert_eq!(
            serde_json::from_str::<LeftOut>(&json(&left_out)).unwrap(),
            left_out
        );
    }
}

/// The most a server takes is kept a day, and a limit of none an hour:
/// past that, the server is asked for the whole list again. A wall
/// clock set back before the limit was learned asks again too. What a
/// cut for cost left is kept for the configuration.
#[test]
fn a_learned_limit_runs_out() {
    let timings = Timings::of(&config(BackendConfig::Public {
        server: None,
        tor: false,
    }));
    let learned = SystemTime::now();
    let after = |secs: u64| learned + Duration::from_secs(secs);
    let mut refusals = Refusals {
        limit: Some(100),
        learned: Some(learned),
        ..Refusals::default()
    };
    assert!(!refusals.ran_out(&timings, after(23 * 3600 + 59 * 60)));
    assert!(refusals.ran_out(&timings, after(24 * 3600)));
    refusals.limit = Some(0);
    assert!(!refusals.ran_out(&timings, after(59 * 60)));
    assert!(refusals.ran_out(&timings, after(3600)));
    assert!(refusals.ran_out(&timings, learned - Duration::from_secs(60)));
    // What a cut for cost left is never asked again.
    refusals.limit = Some(100);
    refusals.cut = true;
    assert!(!refusals.ran_out(&timings, after(48 * 3600)));
    assert!(!refusals.ran_out(&timings, learned - Duration::from_secs(60)));
    // Nothing learned, nothing to run out.
    assert!(!Refusals::default().ran_out(&timings, after(48 * 3600)));
}

/// The status a screen reads says how much of each wallet the watch
/// hears and what it leaves to the syncs, and says it again when the
/// backend becomes the user's own node, which takes the whole list.
#[tokio::test]
async fn the_status_says_how_much_of_each_wallet_is_live() {
    let server = FakeElectrum::start().await;
    let wallets = || vec![numbered("large", 0, 250), numbered("small", 1_000, 3)];
    let (watch, _events) =
        LiveWatch::start_with(config(server.backend()), wallets(), Some(timings()));
    let status = until(&watch, "subscribed", |s| s.pushed_scripts == 203).await;
    assert_eq!((status.left_out_wallets, status.left_out_scripts), (1, 50));
    assert_eq!(
        status.wallets,
        vec![
            WalletCoverage {
                wallet_id: "large".to_owned(),
                coverage: Coverage::Partial,
                watched_scripts: 200,
                left_out_scripts: 50,
                refused_scripts: 0,
            },
            WalletCoverage {
                wallet_id: "small".to_owned(),
                coverage: Coverage::Live,
                watched_scripts: 3,
                left_out_scripts: 0,
                refused_scripts: 0,
            },
        ]
    );
    // The limits of the watch, and the way past them.
    assert_eq!(
        status.left_out,
        Some(LeftOut {
            reason: LeftOutReason::LiveLimit,
            limits: WatchLimits::DEFAULT,
            own_node: false,
            remedy: Some(Remedy::OwnNode {
                limits: WatchLimits::OWN_NODE
            }),
        })
    );

    watch.reconfigure(config(own_node(&server)), wallets());
    let status = until(&watch, "subscribed whole", |s| s.pushed_scripts == 253).await;
    assert_eq!((status.left_out_wallets, status.left_out_scripts), (0, 0));
    assert_eq!(status.left_out, None);
    assert!(
        status
            .wallets
            .iter()
            .all(|wallet| wallet.coverage == Coverage::Live)
    );
}

/// A long list is told in steps as the server answers, the last count
/// always: not one status per script.
#[tokio::test]
async fn subscriptions_are_told_in_steps() {
    let server = FakeElectrum::start().await;
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![numbered("large", 0, 150), numbered("small", 1_000, 50)],
        Some(timings()),
    );
    let mut told = Vec::new();
    while told.last() != Some(&200) {
        match tokio::time::timeout(WAIT, events.next()).await {
            Ok(Some(WatchEvent::Status(status))) if status.pushed_scripts > 0 => {
                told.push(status.pushed_scripts);
            }
            Ok(Some(_)) => {}
            other => panic!("never subscribed whole: {other:?}, told {told:?}"),
        }
    }
    told.dedup();
    assert_eq!(told, [100, 200]);
    assert_eq!(watch.status().pushed_scripts, 200);
}

/// A status, or a wallet list, written before coverage and pinning
/// existed still reads, with nothing left out and nothing pinned.
#[test]
fn a_status_and_a_list_from_before_coverage_still_read() {
    let status: WatchStatus = serde_json::from_str(
        r#"{"state":"connected","transport":"electrum","server":"node.example.org","detail":null,"watched_scripts":3,"pushed_scripts":3}"#,
    )
    .unwrap();
    assert_eq!((status.left_out_scripts, status.left_out_wallets), (0, 0));
    assert!(status.wallets.is_empty());
    assert_eq!(status.server_software, None);
    assert_eq!(status.left_out, None);
    let wallet: WatchedWallet =
        serde_json::from_str(r#"{"wallet_id":"w","scripts":[],"has_pending":false}"#).unwrap();
    assert!(!wallet.pinned && !wallet.holds_coins);
    assert_eq!(wallet.unlisted, 0);
    let before =
        r#"{"wallet_id":"w","coverage":"sync_only","watched_scripts":0,"left_out_scripts":4}"#;
    let coverage: WalletCoverage = serde_json::from_str(before).unwrap();
    assert_eq!(coverage.refused_scripts, 0);
    assert_eq!(
        serde_json::to_string(&coverage).unwrap(),
        r#"{"wallet_id":"w","coverage":"sync_only","watched_scripts":0,"left_out_scripts":4,"refused_scripts":0}"#
    );
}

/// On the user's own node a watch takes ten times as many scripts in
/// all, and a wallet may take all of them; anywhere else, what it took
/// before. The two wallets that share the whole of it share it evenly.
#[test]
fn the_users_own_node_lifts_what_a_watch_takes() {
    let own = |own_node| BackendConfig::CustomElectrum {
        url: "ssl://node.example.org:50002".to_owned(),
        own_node,
    };
    assert_eq!(
        WatchLimits::of(&BackendConfig::default()),
        WatchLimits::DEFAULT
    );
    assert_eq!(WatchLimits::of(&own(false)), WatchLimits::DEFAULT);
    assert_eq!(WatchLimits::of(&own(true)), WatchLimits::OWN_NODE);
    assert_eq!(WatchLimits::OWN_NODE.total, 20_000);
    // What the words of the setting are drawn from.
    assert_eq!(
        serde_json::to_string(&WatchLimitsChoice::CURRENT).unwrap(),
        r#"{"any":{"per_wallet":200,"total":2000},"own_node":{"per_wallet":20000,"total":20000}}"#
    );

    let large = || vec![numbered("large", 0, 5_000)];
    let anywhere = Watched::new(large(), WatchLimits::DEFAULT);
    assert_eq!(anywhere.entries.len(), MAX_SCRIPTS_PER_WALLET);
    assert_eq!(anywhere.capped(None), vec!["large".to_owned()]);
    let at_home = Watched::new(large(), WatchLimits::OWN_NODE);
    assert_eq!(at_home.entries.len(), 5_000);
    assert!(at_home.capped(None).is_empty());

    let two = vec![numbered("a", 0, 15_000), numbered("b", 100_000, 15_000)];
    let shared = Watched::new(two, WatchLimits::OWN_NODE);
    assert_eq!(shared.entries.len(), OWN_NODE_MAX_SCRIPTS);
    let owned_by = |owner: usize| {
        shared
            .entries
            .iter()
            .filter(|entry| entry.owners == [owner])
            .count()
    };
    assert_eq!((owned_by(0), owned_by(1)), (10_000, 10_000));
    assert_eq!(shared.capped(None), vec!["a".to_owned(), "b".to_owned()]);
}

/// A block marked in the burst of a reconnection that cannot say what
/// it missed: the wallet goes out whole, for a reconnection, not for a
/// block, which only asks for what waits for one.
#[test]
fn a_block_in_a_catch_up_burst_leaves_it_a_catch_up() {
    let timings = timings();
    let start = Instant::now();
    for whole in [ChangeReason::Started, ChangeReason::Reconnected] {
        let mut debounce = Debouncer::default();
        debounce.mark("a", whole, false, None, start);
        debounce.mark("a", ChangeReason::NewBlock, false, None, start);
        let due = debounce.take_due(start + timings.burst, &timings);
        assert_eq!(due[0].1.reason, whole);
        assert_eq!(due[0].1.scripts, None);
    }
}

#[tokio::test]
async fn a_burst_is_one_report_and_a_flood_is_held_to_the_gap() {
    let timings = timings();
    let mut debounce = Debouncer::default();
    let start = Instant::now();
    debounce.mark("a", ChangeReason::NewBlock, false, Some("x"), start);
    debounce.mark(
        "a",
        ChangeReason::Activity,
        true,
        Some("y"),
        start + Duration::from_millis(10),
    );
    assert_eq!(
        debounce.pending["a"].scripts,
        Some(["x".to_owned(), "y".to_owned()].into())
    );
    debounce.mark(
        "a",
        ChangeReason::Reconnected,
        false,
        None,
        start + Duration::from_millis(20),
    );
    assert!(
        debounce
            .take_due(start + Duration::from_millis(30), &timings)
            .is_empty()
    );
    let due = debounce.take_due(start + Duration::from_millis(61), &timings);
    assert_eq!(due.len(), 1);
    // The reconnection, which asks for the whole wallet, is what the
    // report says: a change heard with it must not turn it into the
    // sync of a change.
    assert_eq!(due[0].1.reason, ChangeReason::Reconnected);
    assert!(due[0].1.rescan);
    // A mark of the whole wallet swallows the scripts named before.
    assert_eq!(due[0].1.scripts, None);

    // Marked without a pause, a wallet still goes out by the end of the
    // burst window.
    for step in 0..20 {
        debounce.mark(
            "b",
            ChangeReason::Activity,
            false,
            None,
            start + Duration::from_millis(step * 20),
        );
    }
    assert_eq!(
        debounce.next_deadline(&timings),
        Some(start + timings.burst)
    );

    // Reported a moment ago: the next report waits for the gap.
    debounce.reported.insert("c".to_owned(), start);
    debounce.mark(
        "c",
        ChangeReason::Activity,
        false,
        None,
        start + Duration::from_millis(1),
    );
    assert_eq!(
        debounce.due_at("c", &debounce.pending["c"], &timings),
        start + timings.gap
    );
}

#[test]
fn a_backoff_doubles_up_to_its_cap() {
    let timings = timings();
    let mut backoff = Backoff {
        next: Duration::ZERO,
    };
    let mut ceiling = timings.backoff_first;
    for _ in 0..8 {
        let delay = backoff.delay(&timings);
        assert!(
            delay >= ceiling / 2 && delay <= ceiling,
            "{delay:?} {ceiling:?}"
        );
        ceiling = (ceiling * 2).min(timings.backoff_cap);
    }
    assert_eq!(ceiling, timings.backoff_cap);
    backoff.reset();
    assert!(backoff.delay(&timings) <= timings.backoff_first);
}

/// A keepalive ping comes at the latest when it is due, and at random
/// before: never on the dot, never past what a server waits for.
#[test]
fn a_keepalive_comes_at_random_within_its_wait() {
    let timings = Timings {
        keepalive: Duration::from_secs(240),
        ..timings()
    };
    let waits: Vec<Duration> = (0..200).map(|_| timings.keepalive_wait()).collect();
    assert!(
        waits
            .iter()
            .all(|wait| { *wait >= Duration::from_secs(168) && *wait <= Duration::from_secs(240) })
    );
    let first = waits[0];
    assert!(waits.iter().any(|wait| *wait != first), "drawn, not fixed");
}

/// A server that limits the rate of requests is polled half as often
/// each time it does, ten minutes apart at most, never sooner than the
/// wait it named, and as usual half an hour after it last did.
#[test]
fn a_server_that_limits_the_rate_is_polled_less_often() {
    let every = Duration::from_secs(60);
    let around = |wait: Duration, pace: Duration| {
        assert!(
            wait >= pace.mul_f64(0.85) && wait <= pace.mul_f64(1.15),
            "{wait:?} {pace:?}"
        );
    };
    let now = Instant::now();
    let mut pace = poll::Pace::default();
    around(pace.wait(every, now), every);
    pace.limited(Duration::from_secs(5), now);
    around(pace.wait(every, now), every * 2);
    pace.limited(Duration::from_secs(5), now);
    around(pace.wait(every, now), every * 4);
    for _ in 0..20 {
        pace.limited(Duration::from_secs(5), now);
    }
    around(pace.wait(every, now), Duration::from_secs(600));
    // A wait the server named longer than that is waited out, by the
    // session that set it as by the next one.
    pace.limited(Duration::from_secs(3_600), now);
    assert!(pace.wait(every, now) >= Duration::from_secs(3_600));
    assert!(pace.first_wait(now) >= Duration::from_secs(3_600));
    // Half an hour after the last limit, the usual pace, the wait the
    // server named still kept to.
    let later = now + Duration::from_secs(30 * 60);
    assert!(pace.wait(every, later) >= Duration::from_secs(30 * 60));
    let past = now + Duration::from_secs(3_600);
    around(pace.wait(every, past), every);
    assert_eq!(poll::Pace::default().first_wait(now), Duration::ZERO);
}

/// A server that names a wait longer than the slowest pace is passed
/// over until that wait is down to the slowest pace; one that names a
/// shorter wait is waited for.
#[test]
fn a_server_that_names_a_long_wait_is_passed_over_meanwhile() {
    let now = Instant::now();
    let mut pace = poll::Pace::default();
    pace.limited(Duration::from_secs(600), now);
    assert_eq!(pace.passed_over_until(now), None);
    let day = Duration::from_secs(24 * 60 * 60);
    pace.limited(day, now);
    let until = now + day - Duration::from_secs(600);
    assert_eq!(pace.passed_over_until(now), Some(until));
    assert_eq!(pace.passed_over_until(until), None);
}

/// The pace of the rounds is the server's, not a session's: a session
/// that ends, here after each round, leaves the next round where it
/// set it, and the next session asks nothing of the server before.
#[tokio::test]
async fn the_next_polling_session_keeps_the_pace() {
    let server = FakeMempool::start(false, 0).await;
    let every = Duration::from_millis(300);
    let (watch, _events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            poll: every,
            reprobe: Duration::ZERO,
            ..timings()
        }),
    );
    let rounds = 4;
    within("polled four rounds", WAIT, || {
        server.state.lock().unwrap().tips_asked.len() >= rounds
    })
    .await;
    watch.stop();
    let asked = server.state.lock().unwrap().tips_asked.clone();
    for (round, pair) in asked.windows(2).enumerate() {
        let gap = pair[1] - pair[0];
        assert!(gap >= every.mul_f64(0.85), "round {round}: {gap:?}");
    }
}

/// The turns of polling are the list's, not a session's: sessions that
/// end after each round, as one does every half hour to try push again,
/// read every script of the list between them, and not the head of the
/// list and the first script in turn over and over.
#[tokio::test]
async fn polling_sessions_read_every_script_in_turn() {
    let server = FakeMempool::start(false, 0).await;
    let numbers: Vec<u8> = (1..=12).collect();
    let (watch, _events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &numbers, &[], false)],
        Some(Timings {
            poll: Duration::from_millis(40),
            reprobe: Duration::ZERO,
            ..timings()
        }),
    );
    let keys: Vec<String> = numbers
        .iter()
        .map(|n| FakeMempool::rest_key(&script(*n)))
        .collect();
    // A session opens for each round, and there are a dozen.
    let deadline = tokio::time::Instant::now() + WAIT * 6;
    loop {
        let (looked_up, rounds) = {
            let state = server.state.lock().unwrap();
            (state.looked_up.clone(), state.tips_asked.len())
        };
        let unread: Vec<usize> = (0..keys.len())
            .filter(|i| !looked_up.contains(&keys[*i]))
            .collect();
        if unread.is_empty() {
            // One round a session: ten of them, one script in turn each
            // past the head, cover the ten scripts that take turns.
            assert!(rounds >= 10, "{rounds} rounds");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "after {rounds} rounds, never read the scripts at {unread:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    watch.stop();
}

// --- the manager ---------------------------------------------------------------

fn payment(confirmed: bool) -> Value {
    esplora_payment(0x11, 0x22, 50_000, confirmed)
}

async fn next_live(events: &mut crate::live::LiveEvents) -> crate::live::LiveEvent {
    loop {
        match tokio::time::timeout(WAIT, events.next()).await {
            Ok(Some(crate::live::LiveEvent::Status(_))) => {}
            Ok(Some(event)) => return event,
            Ok(None) => panic!("the live watch stopped"),
            Err(_) => panic!("no live event within {WAIT:?}"),
        }
    }
}

/// The whole path, against a fake Esplora: the watch sees the script
/// move, the manager syncs the wallet, and the payment is announced
/// when it enters the mempool and again when it confirms, once each,
/// whoever else syncs or asks, and across a restart.
#[tokio::test]
async fn the_manager_announces_a_payment_twice_and_no_more() {
    use crate::live::{LiveEvent, LiveTx};
    use crate::store::TxStage;

    let server = FakeMempool::start(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    assert_eq!(
        manager.watch_list(Network::Signet).await,
        vec![WatchedWallet {
            wallet_id: wallet.clone(),
            scripts: vec![WatchedScript {
                script: ADDRESS_SCRIPT.to_owned(),
                lookahead: false,
                // Never synced: a status no server gives, so that the
                // watch syncs it once it starts.
                status: Some(String::new()),
                counts: None,
                history: Vec::new(),
            }],
            has_pending: false,
            pinned: false,
            holds_coins: false,
            unlisted: 0,
            waiting: Default::default(),
        }]
    );
    manager.sync_wallet(&wallet).await.unwrap();

    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    let rest_key = FakeMempool::rest_key(ADDRESS_SCRIPT);
    let started = std::time::Instant::now();
    while !server.state.lock().unwrap().looked_up.contains(&rest_key) {
        assert!(started.elapsed() < WAIT, "never polled");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The lookup is part of a round; the state follows the round.
    while manager.live_status().await.state != WatchState::Polling {
        assert!(started.elapsed() < WAIT, "never polling");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The watch catches up once it polls: a sync that finds nothing.
    match next_live(&mut events).await {
        LiveEvent::WalletSynced { report } => assert!(report.new_txs.is_empty()),
        other => panic!("expected the catch-up, got {other:?}"),
    }

    // The payment enters the mempool.
    {
        let mut state = server.state.lock().unwrap();
        state.address_txs = vec![payment(false)];
        state.counts.insert(rest_key.clone(), 1);
    }
    let announced = |stage| {
        LiveEvent::Transaction(LiveTx {
            wallet_id: wallet.clone(),
            txid: crate::testkit::esplora_txid(0x11),
            net_sats: 50_000,
            stage,
            replaces: None,
        })
    };
    assert_eq!(next_live(&mut events).await, announced(TxStage::Mempool));
    match next_live(&mut events).await {
        LiveEvent::WalletSynced { report } => assert_eq!(report.new_txs.len(), 1),
        other => panic!("expected the sync, got {other:?}"),
    }

    // A block takes it: the wallet waits for one, so the new tip is
    // worth a sync, and that sync finds the confirmation.
    {
        let mut state = server.state.lock().unwrap();
        state.address_txs = vec![payment(true)];
        state.tip = 501;
    }
    loop {
        match next_live(&mut events).await {
            LiveEvent::NewBlock { height } => assert_eq!(height, 501),
            LiveEvent::WalletSynced { .. } => {}
            event => {
                assert_eq!(event, announced(TxStage::Confirmed));
                break;
            }
        }
    }

    // Anyone else reading the same news is told it was said already,
    // in this process and after a restart.
    let said = crate::wallet::snapshot::SyncReport {
        wallet_id: wallet.clone(),
        new_tx_count: 1,
        new_txs: vec![crate::wallet::snapshot::NewTx {
            txid: crate::testkit::esplora_txid(0x11),
            net_sats: 50_000,
            confirmed: false,
        }],
        confirmed_txs: vec![crate::wallet::snapshot::NewTx {
            txid: crate::testkit::esplora_txid(0x11),
            net_sats: 50_000,
            confirmed: true,
        }],
        ..manager.sync_wallet(&wallet).await.unwrap()
    };
    assert!(manager.claim_announcements(&said).await.unwrap().is_empty());
    manager.live_stop().await;
    assert!(
        tokio::time::timeout(WAIT, async { while events.next().await.is_some() {} })
            .await
            .is_ok(),
        "a stopped watch closes its events"
    );
    assert_eq!(manager.live_status().await, WatchStatus::default());
    drop(manager);
    let reopened =
        crate::WalletManager::open(dir.path(), crate::store::VaultKey::Raw([7; 32])).unwrap();
    assert!(
        reopened
            .claim_announcements(&said)
            .await
            .unwrap()
            .is_empty()
    );
    // Something never said is handed out, once, to whoever claims it
    // after the sync that found it, whether or not that is the caller
    // that ran the sync.
    let mut second = payment(false);
    second["vin"][0]["txid"] = json!("55".repeat(32));
    let second_txid = crate::testkit::listed_txid(&second);
    second["txid"] = json!(second_txid);
    server.state.lock().unwrap().address_txs = vec![second, payment(true)];
    let found = reopened.sync_wallet(&wallet).await.unwrap();
    assert_eq!(found.new_txs.len(), 1);
    let nothing_listed = crate::wallet::snapshot::SyncReport {
        new_tx_count: 0,
        new_txs: Vec::new(),
        confirmed_txs: Vec::new(),
        ..found
    };
    let claimed = reopened.claim_announcements(&nothing_listed).await.unwrap();
    assert_eq!(
        claimed,
        vec![LiveTx {
            wallet_id: wallet.clone(),
            txid: second_txid,
            net_sats: 50_000,
            stage: TxStage::Mempool,
            replaces: None,
        }]
    );
    assert!(
        reopened
            .claim_announcements(&nothing_listed)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A descriptor wallet is watched from the address it shows next, past
/// the ones it has revealed, on both keychains.
#[tokio::test]
async fn a_descriptor_wallet_is_watched_past_what_it_revealed() {
    const EXTERNAL: &str = "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/0/*)";
    let dir = tempfile::tempdir().unwrap();
    let key = crate::store::VaultKey::Raw([7; 32]);
    let manager = crate::WalletManager::open(dir.path(), key).unwrap();
    let parsed = crate::input::parse_input(EXTERNAL).unwrap();
    let wallet = manager
        .add_wallet("Cold", &parsed, Network::Signet)
        .await
        .unwrap();
    let next = manager.receive_addresses(&wallet.id, 0).await.unwrap()[0]
        .address
        .clone();
    let next_script = next
        .parse::<bdk_wallet::bitcoin::Address<_>>()
        .unwrap()
        .assume_checked()
        .script_pubkey()
        .to_hex_string();
    let list = manager.watch_list(Network::Signet).await;
    assert_eq!(list.len(), 1);
    assert!(!list[0].has_pending);
    let scripts = &list[0].scripts;
    assert_eq!(
        scripts[0].script, next_script,
        "the address shown comes first"
    );
    assert!(!scripts[0].lookahead);
    let gap = manager.settings().await.gap_limit as usize;
    let ahead = scripts.iter().filter(|script| script.lookahead).count();
    assert!(
        ahead >= gap,
        "{ahead} scripts past the revealed ones, gap {gap}"
    );
    let unique: std::collections::HashSet<&String> =
        scripts.iter().map(|script| &script.script).collect();
    assert_eq!(unique.len(), scripts.len());
    // Another network has nothing to watch.
    assert!(manager.watch_list(Network::Mainnet).await.is_empty());
}

// --- stopping -------------------------------------------------------------------

/// How long a stop may take, whatever the server does.
const PROMPT: Duration = Duration::from_secs(8);
/// How long its effects may take to show through other tasks, on a
/// machine busy with the rest of the suite.
const SETTLE: Duration = Duration::from_secs(5);

async fn within(what: &str, limit: Duration, holds: impl Fn() -> bool) {
    let started = std::time::Instant::now();
    while !holds() {
        assert!(started.elapsed() < limit, "never {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A server that stops in the middle of an answer holds nothing up:
/// the watch stops at once, its events end, its connection is closed.
#[tokio::test]
async fn a_watch_stops_at_once_while_the_server_stalls() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().stall = Some("blockchain.scripthash.subscribe");
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![wallet("a", &[1], &[], false)],
        Some(Timings {
            keepalive: Duration::from_secs(3600),
            ..timings()
        }),
    );
    within("asked to subscribe", WAIT, || {
        server.was_asked("blockchain.scripthash.subscribe")
    })
    .await;
    let started = std::time::Instant::now();
    watch.stop();
    assert_eq!(watch.status(), WatchStatus::default());
    assert!(
        tokio::time::timeout(SETTLE, async { while events.next().await.is_some() {} })
            .await
            .is_ok(),
        "the events of a stopped watch end"
    );
    within("closed the connection", SETTLE, || server.closed() == 1).await;
    assert!(started.elapsed() < SETTLE);
}

/// The live watch stops at once while one of its syncs waits on a
/// server stalled mid-answer: the sync is abandoned with its
/// connection, the events end, and the wallet can be synced again.
#[tokio::test]
async fn live_stop_abandons_a_sync_the_server_stalls() {
    let server = FakeElectrum::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallet) = watching(dir.path(), server.backend()).await;
    // The sync the watch runs to catch up is the one that stalls.
    server.state.lock().unwrap().stall = Some("blockchain.scripthash.get_history");
    let mut events = manager.live_start_with(Some(timings())).await.unwrap();
    within("asked for the history", WAIT, || {
        server.was_asked("blockchain.scripthash.get_history")
    })
    .await;

    let started = std::time::Instant::now();
    manager.live_stop().await;
    assert!(started.elapsed() < PROMPT, "{:?}", started.elapsed());
    assert_eq!(manager.live_status().await, WatchStatus::default());
    assert!(
        tokio::time::timeout(SETTLE, async { while events.next().await.is_some() {} })
            .await
            .is_ok(),
        "the events of a stopped watch end"
    );
    // The watch's connection and the sync's.
    within("closed both connections", SETTLE, || server.closed() == 2).await;
    server.state.lock().unwrap().stall = None;
    manager.sync_wallet(&wallet).await.unwrap();
}

// --- live -----------------------------------------------------------------------

const SIGNET_ELECTRUM: &str = "ssl://signet-electrumx.wakiyamap.dev:50002";
const SIGNET_ESPLORA: &str = "https://mempool.emzy.de/signet/api";

/// Scripts that are about to move: the outputs of transactions sitting
/// in the signet mempool, which the next block confirms. A script with
/// a long history is left out, as servers refuse to hash or count it.
async fn scripts_waiting_for_a_block() -> Vec<String> {
    let client = crate::chain::esplora::client(SIGNET_ESPLORA, None).unwrap();
    let mut scripts = Vec::new();
    let recent: Vec<serde_json::Value> = client.get_json("/mempool/recent").await.unwrap();
    for recent in recent {
        let Some(txid) = recent["txid"].as_str().and_then(|txid| txid.parse().ok()) else {
            continue;
        };
        let Ok(Some(tx)) = client.tx(&txid).await else {
            continue;
        };
        for output in tx.output {
            let Ok(stats) = client.scripthash_stats(&output.script_pubkey).await else {
                continue;
            };
            let hex = output.script_pubkey.to_hex_string();
            if stats.chain_stats.tx_count < 500 && !scripts.contains(&hex) {
                scripts.push(hex);
            }
        }
        if scripts.len() >= 8 {
            break;
        }
    }
    scripts.truncate(8);
    scripts
}

/// Live. The three transports watch the same scripts on signet, each
/// against a public server, until the next block confirms what was
/// pending on them. Every event is printed with the time it arrived:
/// run with `--nocapture` to compare the transports. Takes as long as
/// signet takes to find a block, ten minutes on average.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "talks to public signet servers until the next block"]
async fn live_the_three_transports_see_signet_move() {
    let scripts = scripts_waiting_for_a_block().await;
    assert!(
        !scripts.is_empty(),
        "the signet mempool is empty, try later"
    );
    println!("watching {scripts:?}");
    let wallets = vec![WatchedWallet {
        wallet_id: "pending".to_owned(),
        scripts: scripts
            .into_iter()
            .map(|script| WatchedScript {
                script,
                lookahead: false,
                status: None,
                counts: None,
                history: Vec::new(),
            })
            .collect(),
        has_pending: true,
        pinned: false,
        holds_coins: false,
        unlisted: 0,
        waiting: Default::default(),
    }];
    // The Electrum server may sign its own certificate: accepted here
    // the way the settings screen does it, by its fingerprint.
    let mut electrum = config(BackendConfig::CustomElectrum {
        url: SIGNET_ELECTRUM.to_owned(),
        own_node: false,
    });
    let inspected = crate::chain::electrum::inspect(&crate::chain::electrum::Target::new(
        SIGNET_ELECTRUM,
        None,
    ))
    .await
    .expect("the signet Electrum server answers");
    if let crate::chain::electrum::Inspection::Tls(crate::chain::tls::Verdict::Unknown {
        fingerprint,
        ..
    }) = inspected
    {
        electrum.electrum_certs.insert(
            crate::chain::electrum::certificate_key(SIGNET_ELECTRUM),
            fingerprint,
        );
    }
    let websocket = config(BackendConfig::Public {
        server: Some("mempool.emzy.de".to_owned()),
        tor: false,
    });
    let polling = config(BackendConfig::Public {
        server: Some("blockstream.info".to_owned()),
        tor: false,
    });

    let started = std::time::Instant::now();
    let (seen, mut all_seen) = mpsc::unbounded_channel();
    let mut watches = Vec::new();
    for (name, config, transport, state) in [
        (
            "electrum",
            electrum,
            WatchTransport::Electrum,
            WatchState::Connected,
        ),
        (
            "websocket",
            websocket,
            WatchTransport::MempoolWebsocket,
            WatchState::Connected,
        ),
        (
            "polling",
            polling,
            WatchTransport::EsploraPolling,
            WatchState::Polling,
        ),
    ] {
        let (watch, mut events) = LiveWatch::start(config, wallets.clone());
        watches.push(watch);
        let seen = seen.clone();
        tokio::spawn(async move {
            while let Some(event) = events.next().await {
                let at = started.elapsed().as_secs_f32();
                println!("{at:>8.2} s  {name:<9}  {event:?}");
                match event {
                    WatchEvent::Status(status) if status.state == state => {
                        assert_eq!(status.transport, Some(transport), "{name}");
                    }
                    WatchEvent::WalletChanged { .. } => {
                        let _ = seen.send(name);
                    }
                    _ => {}
                }
            }
        });
    }
    // Polling is printed and not waited for: blockstream.info caps an
    // address at 700 requests an hour, which a machine running these
    // tests may already have spent.
    let mut reported = std::collections::BTreeSet::new();
    while !(reported.contains("electrum") && reported.contains("websocket")) {
        let name = tokio::time::timeout(Duration::from_secs(45 * 60), all_seen.recv())
            .await
            .unwrap_or_else(|_| panic!("only {reported:?} saw the scripts move"))
            .unwrap();
        reported.insert(name);
    }
    // A little longer, for the stragglers of the same block.
    tokio::time::sleep(Duration::from_secs(90)).await;
}

// --- a confirmation foretold ------------------------------------------------------

/// A wallet waiting for a block on `script(n)`: its one transaction,
/// `txid`, in the mempool, as the wallet and the server hold it.
fn waiting_on(server: &FakeElectrum, id: &str, n: u8, txid: Txid) -> WatchedWallet {
    server.set_history(&script(n), &[(txid, 0)]);
    let mut waiting = wallet(id, &[n], &[], true);
    waiting.scripts[0].status = Some(status_of(&[(txid, 0)]));
    waiting.scripts[0].history = vec![(txid, 0)];
    waiting
}

/// The server's next block takes `txids`, the transactions of
/// `script(n)`: the header is pushed, chained to the ones under it,
/// then the status that history hashes to.
fn mined(server: &FakeElectrum, n: u8, txids: &[Txid], height: u32) {
    let history: Vec<(Txid, i64)> = txids
        .iter()
        .map(|txid| (*txid, i64::from(height)))
        .collect();
    server.set_history(&script(n), &history);
    let header = {
        let mut state = server.state.lock().unwrap();
        state.height = height;
        state.header(height)
    };
    server.push(
        json!({
            "jsonrpc": "2.0", "method": "blockchain.headers.subscribe",
            "params": [{ "height": height, "hex": header }],
        })
        .to_string(),
    );
    server.set_status(&script(n), &status_of(&history));
}

/// A watch on a wallet that waits for `txid` on `script(1)`, once it has
/// heard of the block 101 that takes it.
async fn foretold(server: &FakeElectrum, txid: Txid, timings: Timings) -> (LiveWatch, WatchEvents) {
    let waiting = waiting_on(server, "a", 1, txid);
    let (watch, mut events) =
        LiveWatch::start_with(config(server.backend()), vec![waiting], Some(timings));
    until(&watch, "subscribed", |s| s.pushed_scripts == 1).await;
    no_event(&mut events, Duration::from_millis(300)).await;
    mined(server, 1, &[txid], 101);
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 101 }
    );
    (watch, events)
}

/// A status that says the latest block took what a wallet waited for,
/// the history it holds at that height, comes out as that confirmation,
/// once the server has proven the transaction in the block: with the
/// headers that tie the block to the ones before it, and the server.
#[tokio::test]
async fn a_status_that_foretells_a_confirmation_comes_out_proven() {
    let server = FakeElectrum::start().await;
    let txid = Txid::from_byte_array([5; 32]);
    let (watch, mut events) = foretold(&server, txid, timings()).await;
    let WatchEvent::Confirmed {
        wallet_id, proven, ..
    } = next_event(&mut events).await
    else {
        panic!("expected a confirmation");
    };
    assert_eq!(wallet_id, "a");
    let [proven] = proven.as_slice() else {
        panic!("one script: {proven:?}");
    };
    assert_eq!(proven.script, script(1));
    assert_eq!(proven.status, status_of(&[(txid, 101)]));
    assert_eq!(proven.txids, [txid]);
    assert_eq!(
        (proven.headers.first, proven.headers.last_height()),
        (100, 101)
    );
    let state = server.state.lock().unwrap().header(101);
    assert_eq!(
        bdk_wallet::bitcoin::consensus::encode::serialize_hex(proven.headers.at(101).unwrap()),
        state
    );
    assert_eq!(
        Some(proven.server.clone()),
        watch.serving().map(|(_, at)| at)
    );
    no_event(&mut events, Duration::from_millis(300)).await;
}

/// A status that foretells a confirmation the server then never proves
/// is given up on in the time a ping may go unanswered: the script is
/// reported as any change, for a sync, and nothing is said confirmed.
#[tokio::test]
async fn a_proof_the_server_never_sends_is_given_up_on() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().unanswered = Some("blockchain.transaction.get_merkle");
    let txid = Txid::from_byte_array([5; 32]);
    let silent = Timings {
        pong: SILENCE,
        ..timings()
    };
    let (_watch, mut events) = foretold(&server, txid, silent).await;
    let asked = std::time::Instant::now();
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::Activity, false, &[1])
    );
    assert!(server.was_asked("blockchain.transaction.get_merkle"));
    assert!(asked.elapsed() >= SILENCE / 2, "{:?}", asked.elapsed());
}

/// A script leaves the list, newer coins taking its place, while the
/// confirmation told of it is being proven: the wallet, which still
/// waits on it, reads it at once rather than at the next block.
#[tokio::test]
async fn a_proof_dropped_with_its_script_is_read_instead() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().unanswered = Some("blockchain.transaction.get_merkle");
    let txid = Txid::from_byte_array([5; 32]);
    let (watch, mut events) = foretold(&server, txid, timings()).await;
    within("the proof asked for", WAIT, || {
        server.was_asked("blockchain.transaction.get_merkle")
    })
    .await;
    let list = WatchedWallet {
        unlisted: 1,
        ..waits_on(wallet("a", &[2], &[], true), &[1], 101)
    };
    watch.set_wallets(vec![list]);
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::NewBlock, false, &[1])
    );
    no_event(&mut events, Duration::from_millis(300)).await;
}

/// A confirmation proven alone in its burst goes out as such. With a
/// script that moved in the same burst, or the whole wallet, it goes out
/// as the one sync of them, its script read with the rest.
#[test]
fn a_confirmation_proven_with_a_change_goes_out_as_one_sync() {
    let timings = timings();
    let start = Instant::now();
    let proven = |n: u8| Proven {
        script: script(n),
        status: "ff".to_owned(),
        txids: vec![Txid::from_byte_array([n; 32])],
        headers: Arc::new(Headers {
            first: 100,
            chain: Vec::new(),
        }),
        server: Endpoint::Esplora("http://127.0.0.1".to_owned()),
    };
    let mut debounce = Debouncer::default();
    debounce.mark_proven("a", proven(1), start);
    debounce.mark_proven("a", proven(2), start);
    let due = debounce.take_due(start + timings.burst, &timings);
    assert_eq!(
        due[0].1.event("a"),
        WatchEvent::Confirmed {
            wallet_id: "a".to_owned(),
            scripts: vec![script(1), script(2)],
            proven: vec![proven(1), proven(2)],
        }
    );

    debounce.mark_proven("a", proven(1), start);
    debounce.mark("a", ChangeReason::Activity, false, Some(&script(3)), start);
    let due = debounce.take_due(start + timings.burst, &timings);
    assert_eq!(
        due[0].1.event("a"),
        moved("a", ChangeReason::Activity, false, &[1, 3])
    );

    debounce.mark("a", ChangeReason::NewBlock, false, None, start);
    debounce.mark_proven("a", proven(1), start);
    let due = debounce.take_due(start + timings.burst, &timings);
    assert_eq!(
        due[0].1.event("a"),
        changed("a", ChangeReason::Activity, false)
    );
}

/// A block takes every transaction still waiting, in the mempool or on
/// one that is, to its height, and leaves the order and the rest as
/// they were; with nothing waiting, or a confirmation above that height,
/// there is nothing to foretell.
#[test]
fn a_block_takes_what_waits_at_its_height() {
    let [a, b, c] = [1u8, 2, 3].map(|n| Txid::from_byte_array([n; 32]));
    assert_eq!(
        confirmed_at(&[(a, 90), (b, 0), (c, -1)], 101),
        Some(vec![(a, 90), (b, 101), (c, 101)])
    );
    assert_eq!(confirmed_at(&[(a, 90)], 101), None);
    assert_eq!(confirmed_at(&[(a, 102), (b, 0)], 101), None);
    assert_eq!(
        history_status(&[(a, 90), (b, 101)]),
        status_of(&[(a, 90), (b, 101)])
    );
}

/// A server that refuses the proof of a confirmation foretold for what
/// the session costs it, in ElectrumX's words, refuses a proof and
/// nothing more: the guess is given up and the script reported for a
/// sync, on the same session, with no limit learned of what the server
/// takes.
#[tokio::test]
async fn a_proof_refused_for_its_cost_leaves_the_session_alone() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().refuse.insert(
        "blockchain.transaction.get_merkle",
        "excessive resource usage".to_owned(),
    );
    let txid = Txid::from_byte_array([5; 32]);
    let (watch, mut events) = foretold(&server, txid, timings()).await;
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::Activity, false, &[1])
    );
    no_event(&mut events, Duration::from_millis(800)).await;
    assert_eq!(server.subscriptions().len(), 1);
    assert_eq!(watch.status().state, WatchState::Connected);
}

/// Ten proofs the server never sends fill the window of requests a
/// session keeps in flight. Given up on, they leave it: a script listed
/// after them is still subscribed.
#[tokio::test]
async fn proofs_given_up_on_leave_room_for_the_rest() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().unanswered = Some("blockchain.transaction.get_merkle");
    let txids: Vec<Txid> = (0..10u8)
        .map(|n| Txid::from_byte_array([n + 10; 32]))
        .collect();
    let pending: Vec<(Txid, i64)> = txids.iter().map(|txid| (*txid, 0)).collect();
    server.set_history(&script(1), &pending);
    let mut waiting = wallet("a", &[1], &[], true);
    waiting.scripts[0].status = Some(status_of(&pending));
    waiting.scripts[0].history = txids.iter().map(|txid| (*txid, 0)).collect();
    let (watch, mut events) = LiveWatch::start_with(
        config(server.backend()),
        vec![waiting.clone()],
        Some(Timings {
            pong: SILENCE,
            ..timings()
        }),
    );
    until(&watch, "subscribed", |s| s.pushed_scripts == 1).await;
    no_event(&mut events, Duration::from_millis(300)).await;

    mined(&server, 1, &txids, 101);
    assert_eq!(
        next_event(&mut events).await,
        WatchEvent::NewBlock { height: 101 }
    );
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::Activity, false, &[1])
    );

    watch.set_wallets(vec![waiting, wallet("b", &[2], &[], false)]);
    until(&watch, "the next script subscribed", |s| {
        s.pushed_scripts == 2
    })
    .await;
    assert!(server.subscriptions()[0].contains(&scripthash(&script(2))));
}

/// A server that answers the proof of a confirmation foretold with a
/// branch no block has, a position past it, sent a false proof: the
/// guess is given up, the script reported for a sync, and the server is
/// refused and left alone, as a sync refuses it.
#[tokio::test]
async fn a_false_proof_of_a_foretold_confirmation_refuses_the_server() {
    let server = FakeElectrum::start().await;
    let txid = Txid::from_byte_array([5; 32]);
    server
        .state
        .lock()
        .unwrap()
        .branches
        .insert(txid, (Vec::new(), 1));
    let (watch, mut events) = foretold(&server, txid, timings()).await;
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::Activity, false, &[1])
    );
    let refused = until(&watch, "the server refused", |s| {
        s.detail
            .as_deref()
            .is_some_and(|detail| detail.contains(crate::chain::proof::FALSE_PROOF))
    })
    .await;
    assert_eq!(refused.state, WatchState::Reconnecting);
}

/// On a network whose blocks prove their work, a header the server
/// pushes without the work of its height is taken for nothing: no block
/// is heard of, no confirmation is foretold on it and no proof asked
/// for, and the status that says the block took the payment is a change
/// to sync, whose sync holds the server to the same rule. Such a header
/// used to be a block all the same.
#[tokio::test]
async fn a_header_without_its_work_foretells_nothing() {
    let server = FakeElectrum::start().await;
    server.state.lock().unwrap().genesis = Some(bdk_wallet::bitcoin::Network::Testnet4);
    let txid = Txid::from_byte_array([5; 32]);
    let waiting = waiting_on(&server, "a", 1, txid);
    let testnet4 = WatchConfig {
        network: Network::Testnet4,
        ..config(server.backend())
    };
    let (watch, mut events) = LiveWatch::start_with(testnet4, vec![waiting], Some(timings()));
    until(&watch, "subscribed", |s| s.pushed_scripts == 1).await;
    no_event(&mut events, Duration::from_millis(300)).await;

    mined(&server, 1, &[txid], 101);
    assert_eq!(
        next_event(&mut events).await,
        moved("a", ChangeReason::Activity, false, &[1])
    );
    assert!(!server.was_asked("blockchain.transaction.get_merkle"));
}

/// How long the first pass of `watch` holds a sync that names no server.
async fn first_pass_takes(watch: &LiveWatch) -> Duration {
    let started = std::time::Instant::now();
    watch.first_pass().await;
    started.elapsed()
}

/// A list the server refuses whole, its limit reached at the first
/// script: the session is open all the same, and the first pass is over
/// with it. A sync does not wait out the deadline for a session that
/// hears nothing.
#[tokio::test]
async fn a_list_refused_whole_ends_the_first_pass() {
    let rotation = FakeMempool::start(false, 0).await;
    let (refusing, other) = (FakeElectrum::start().await, FakeElectrum::start().await);
    refusing.state.lock().unwrap().subscription_limit =
        Some((0, "subscription limit reached (0 max per client)"));
    other.state.lock().unwrap().silent = true;
    let _stand_in = automatic(&rotation, &[&refusing, &other]);
    // Nothing here waits it out, unless it is wrong.
    let budget = Duration::from_secs(60);
    let (watch, _events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![wallet("a", &[1, 2], &[], false)],
        Some(Timings {
            connect: Duration::from_secs(60),
            refused: Duration::from_secs(3600),
            first_session: budget,
            ..timings()
        }),
    );
    let waited = first_pass_takes(&watch).await;
    assert!(waited < budget / 2, "the first pass held a sync {waited:?}");
    // Once the server refused the list, still nothing to wait for.
    let started = std::time::Instant::now();
    while !refusing.was_asked("blockchain.scripthash.subscribe") {
        assert!(started.elapsed() < WAIT, "nothing was asked of the server");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let waited = first_pass_takes(&watch).await;
    assert!(waited < budget / 2, "the refusal held a sync {waited:?}");
}

/// A list the watch's own limits keep nothing of, a script longer than
/// any a transaction holds: the watch follows nothing, and its first
/// pass is over at once. The first list it can follow then opens one,
/// which a sync waits for, as for the first wallet of an empty vault;
/// it used to be taken for a list that changed, and the sync went its
/// own way while the watch reached its server.
#[tokio::test]
async fn a_list_the_limits_keep_nothing_of_follows_nothing() {
    let rotation = FakeMempool::start(false, 0).await;
    let (stalled, other) = (FakeElectrum::start().await, FakeElectrum::start().await);
    stalled.state.lock().unwrap().silent = true;
    other.state.lock().unwrap().silent = true;
    let _stand_in = automatic(&rotation, &[&stalled, &other]);
    let budget = Duration::from_secs(2);
    let mut cut = wallet("a", &[1], &[], false);
    cut.scripts[0].script = "51".repeat(MAX_SCRIPT_BYTES + 1);
    let (watch, _events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        vec![cut],
        Some(Timings {
            connect: Duration::from_secs(60),
            first_session: budget,
            ..timings()
        }),
    );
    let waited = first_pass_takes(&watch).await;
    assert!(
        waited < budget / 2,
        "nothing to follow held a sync {waited:?}"
    );

    watch.set_wallets(vec![wallet("a", &[1], &[], false)]);
    let waited = first_pass_takes(&watch).await;
    assert!(
        waited >= budget * 3 / 4,
        "the first list to follow opened no pass: {waited:?}"
    );
}

/// Lists that cross while a session opens. The first wallet of an
/// empty watch opens a pass, and the list goes empty again before the
/// server answers: until a session opens, the pass is not over. The
/// session opens on nothing, which ends it. The next wallet comes with
/// that session open: its pass is over at once, where its syncs waited
/// out the deadline for a session there already was.
#[tokio::test]
async fn lists_that_cross_while_a_session_opens() {
    let rotation = FakeMempool::start(false, 0).await;
    let (gated, other) = (FakeElectrum::start().await, FakeElectrum::start().await);
    other.state.lock().unwrap().silent = true;
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    gated.state.lock().unwrap().gate = Some(("server.version", gate.clone()));
    let _stand_in = automatic(&rotation, &[&gated, &other]);
    // Nothing here waits it out, unless it is wrong.
    let budget = Duration::from_secs(60);
    let (watch, _events) = LiveWatch::start_with(
        config(BackendConfig::default()),
        Vec::new(),
        Some(Timings {
            connect: Duration::from_secs(60),
            first_session: budget,
            ..timings()
        }),
    );
    assert!(first_pass_takes(&watch).await < budget / 2);

    watch.set_wallets(vec![wallet("a", &[1], &[], false)]);
    let started = std::time::Instant::now();
    while !gated.was_asked("server.version") {
        assert!(
            started.elapsed() < WAIT,
            "the watch never reached its server"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    watch.set_wallets(Vec::new());
    let pending = tokio::spawn(watch.first_pass());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!pending.is_finished(), "the pass ended before any session");
    gate.add_permits(100);
    let started = std::time::Instant::now();
    pending.await.unwrap();
    assert!(
        started.elapsed() < budget / 2,
        "the session did not end the pass"
    );
    while watch.serving().is_none() {
        assert!(started.elapsed() < WAIT, "no session opened");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    watch.set_wallets(vec![wallet("b", &[2], &[], false)]);
    let waited = first_pass_takes(&watch).await;
    assert!(
        waited < budget / 2,
        "a pass held a sync with a session open: {waited:?}"
    );
    until(&watch, "subscribed", |s| s.pushed_scripts == 1).await;
}
