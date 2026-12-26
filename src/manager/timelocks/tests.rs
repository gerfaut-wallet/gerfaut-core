//! The timelock alerts, against wallets whose engine holds coins and a
//! vault on disk.

use std::collections::HashMap;

use bdk_wallet::KeychainKind;
use bdk_wallet::bitcoin::BlockHash;
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};

use super::*;
use crate::backup::{BackupOptions, ImportChoices};
use crate::input::parse_input;
use crate::live::notice::NoticeKind;
use crate::manager::keep_staged;
use crate::manager::tests::support::{BACKUP_PASSWORD, key, manager, seeded};
use crate::prefs::{PreferencesChange, Unit};
use crate::testkit::{nowhere, transaction};
use crate::timelock::{AlertPaths, MutedUntil, Threshold, TimelockStanding};
use crate::wallet::meta::SyncStamp;
use crate::wallet::policy::{BranchTone, CoinState, LockState};

// Public signet keys the other tests use.
const K1: &str = "tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M";
const K2: &str = "tpubDF5861hj6vR3iJr3aPjGJz4rNbqDCRujQ21mczzKT5SiedaQqNVgHC8HT9ceyxvMFRoPMx4P6HAcL3NZrUPhRUbwCyj3TKSa64bAfnE3sLh";
const TIP: u32 = 300_000;
const DAY: u64 = 86_400;
const RECOVERY: u32 = 52_560;

fn descriptor(blocks: u32) -> String {
    format!("wsh(or_d(pk({K1}/<0;1>/*),and_v(v:pkh({K2}/<0;1>/*),older({blocks}))))")
}

/// A wallet synced at `at`, tip [`TIP`], with one coin for each of
/// `left`: how many blocks its recovery path is from opening.
async fn holding(
    manager: &WalletManager,
    name: &str,
    recovery: u32,
    left: &[u32],
    at: u64,
) -> String {
    let id = manager
        .add_wallet(
            name,
            &parse_input(&descriptor(recovery)).unwrap(),
            Network::Signet,
        )
        .await
        .unwrap()
        .id;
    let mut state = manager.state.lock().await;
    let engine = ensure_engine(&mut state, &id).unwrap();
    let ours = engine
        .reveal_next_address(KeychainKind::External)
        .script_pubkey()
        .to_hex_string();
    let block = |height: u32| BlockId {
        height,
        hash: BlockHash::hash(&height.to_be_bytes()),
    };
    let mut heights: Vec<u32> = left.iter().map(|left| TIP + 1 + left - recovery).collect();
    let mut update = bdk_wallet::Update::default();
    for (n, height) in heights.iter().enumerate() {
        let tx = transaction(&[nowhere(n as u8 + 1, 0)], &[(ours.as_str(), 50_000)]);
        update.tx_update.anchors.insert((
            ConfirmationBlockTime {
                block_id: block(*height),
                confirmation_time: 1_700_000_000,
            },
            tx.compute_txid(),
        ));
        update.tx_update.txs.push(tx.into());
    }
    heights.push(TIP);
    heights.sort_unstable();
    heights.dedup();
    update.chain = Some(
        heights
            .into_iter()
            .fold(engine.latest_checkpoint(), |chain, height| {
                chain.push(block(height)).unwrap()
            }),
    );
    engine.apply_update(update).unwrap();
    keep_staged(&mut state, &id).unwrap();
    find_record_mut(&mut state.payload, &id)
        .unwrap()
        .meta
        .last_sync = Some(SyncStamp {
        at,
        tip_height: TIP,
        backend: "example.org".to_owned(),
        server: None,
    });
    let state = &mut *state;
    state.vault.save(&state.payload).unwrap();
    id
}

async fn context(manager: &WalletManager, details: bool) -> Context {
    let names: HashMap<String, String> = manager
        .list_wallets(None)
        .await
        .into_iter()
        .map(|meta| (meta.id, meta.name))
        .collect();
    Context {
        names,
        unit: Unit::Btc,
        masked: false,
        details,
    }
}

async fn notify(manager: &WalletManager, on: bool) {
    manager
        .set_preferences(PreferencesChange {
            notify_timelocks: Some(on),
            ..PreferencesChange::default()
        })
        .await
        .unwrap();
}

async fn show(manager: &WalletManager) {
    manager
        .set_timelock_settings(TimelockAlertsChange {
            badge: Some(true),
            on_top: Some(true),
            ..TimelockAlertsChange::default()
        })
        .await
        .unwrap();
}

/// The words of what a host posts, as title and text.
async fn posted(manager: &WalletManager, details: bool, now: u64) -> Vec<(String, String)> {
    let mut words = Vec::new();
    for notice in handed(manager, details, now).await {
        if let Some(id) = &notice.wallet_id {
            manager
                .timelock_posted_at(id, &notice.opened, now)
                .await
                .unwrap();
        }
        words.push((notice.title, notice.body));
    }
    words
}

/// What a host is handed, before it posts any of it.
async fn handed(manager: &WalletManager, details: bool, now: u64) -> Vec<Notice> {
    let context = context(manager, details).await;
    let notices = manager.timelock_notices_at(&context, now).await.unwrap();
    for notice in &notices {
        assert_eq!(notice.kind, NoticeKind::Timelock);
        assert_eq!(notice.id, None);
    }
    notices
}

fn words(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(title, body)| ((*title).to_owned(), (*body).to_owned()))
        .collect()
}

/// Nothing is said of a near timelock until one of the switches is on;
/// then the wallets come the most pressing first, those with nothing
/// near left out.
#[tokio::test]
async fn near_wallets_are_listed_the_most_pressing_first_once_asked() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, ..) = seeded(dir.path()).await;
    let now = now_secs();
    let far = holding(&manager, "Far", RECOVERY, &[20_000], now).await;
    let weeks = holding(&manager, "Weeks", RECOVERY + 1, &[2_880], now).await;
    let open = holding(&manager, "Open", RECOVERY + 2, &[0, 9_000], now).await;
    let days = holding(&manager, "Days", RECOVERY + 3, &[432, 30_000], now).await;
    let listed = async || {
        manager
            .timelock_alerts_at(Network::Signet, now)
            .await
            .into_iter()
            .map(|alert| alert.wallet_id)
            .collect::<Vec<_>>()
    };
    assert!(listed().await.is_empty(), "every switch is off");
    // Those a timelock holds back are known all the same, near or not,
    // and the single-key wallets beside them are not among them.
    assert_eq!(
        manager.wallets_with_timelocks(Network::Signet).await,
        [far.clone(), weeks.clone(), open.clone(), days.clone()]
    );

    show(&manager).await;
    assert_eq!(listed().await, [open.clone(), days.clone(), weeks]);
    assert!(!listed().await.contains(&far));
    let alerts = manager.timelock_alerts_at(Network::Signet, now).await;
    assert!(alerts.iter().all(|alert| alert.badge && alert.on_top));
    assert_eq!(alerts[0].standing, TimelockStanding::Open);
    assert_eq!(
        (alerts[1].path.as_str(), alerts[1].coins, alerts[1].of),
        ("Recovery", 1, 2)
    );
    assert!(
        manager
            .timelock_alerts_at(Network::Mainnet, now)
            .await
            .is_empty()
    );

    // Left out of the alerts, a wallet is not listed.
    manager
        .set_wallet_timelock_alerts(
            &open,
            WalletTimelockAlerts {
                enabled: false,
                ..WalletTimelockAlerts::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(listed().await[0], days);
}

/// With the notifications alone, a wallet is listed so its page can mute
/// it, and the list neither marks nor raises it.
#[tokio::test]
async fn notifications_alone_neither_mark_nor_raise() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let now = now_secs();
    holding(&manager, "Days", RECOVERY, &[432], now).await;
    notify(&manager, true).await;
    let alerts = manager.timelock_alerts_at(Network::Signet, now).await;
    assert_eq!(alerts.len(), 1);
    assert!(!alerts[0].badge && !alerts[0].on_top);
}

/// Each wallet is announced once, in the words the context allows, and
/// not again after a restart.
#[tokio::test]
async fn a_near_timelock_is_announced_once_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let opened = manager(dir.path()).await;
    let now = now_secs();
    holding(&opened, "Days", RECOVERY, &[432, 30_000], now).await;
    holding(&opened, "Open", RECOVERY + 1, &[0], now).await;

    // Off: nothing said, and nothing taken as said.
    assert!(posted(&opened, true, now).await.is_empty());
    notify(&opened, true).await;
    assert_eq!(
        posted(&opened, true, now).await,
        words(&[
            ("Open", "Recovery is open"),
            ("Days", "Recovery opens in about 3 days for 1 of 2 coins"),
        ])
    );
    assert!(posted(&opened, true, now + 60).await.is_empty());
    drop(opened);
    let reopened = WalletManager::open(dir.path(), key()).unwrap();
    assert!(posted(&reopened, true, now + 3 * 3_600).await.is_empty());
}

/// A host that could not post that a path opened, or was stopped before
/// it did, is handed it again; one that answered never is, restarts
/// included. A path that only comes near is said once either way.
#[tokio::test]
async fn an_opening_waits_for_the_host_to_have_posted_it() {
    let dir = tempfile::tempdir().unwrap();
    let opened = manager(dir.path()).await;
    let now = now_secs();
    let open = holding(&opened, "Open", RECOVERY, &[0], now).await;
    holding(&opened, "Days", RECOVERY + 1, &[432], now).await;
    notify(&opened, true).await;
    let titles = async |manager: &WalletManager, now: u64| {
        let notices = handed(manager, true, now).await;
        notices.into_iter().map(|n| n.title).collect::<Vec<_>>()
    };
    assert_eq!(titles(&opened, now).await, ["Open", "Days"]);
    assert!(titles(&opened, now + 60).await.is_empty(), "on its way");
    assert_eq!(titles(&opened, now + 3_600).await, ["Open"]);
    drop(opened);

    let reopened = WalletManager::open(dir.path(), key()).unwrap();
    let notices = handed(&reopened, true, now + 3_660).await;
    assert_eq!(notices.len(), 1);
    reopened
        .timelock_posted_at(&open, &notices[0].opened, now + 3_660)
        .await
        .unwrap();
    assert!(titles(&reopened, now + 2 * 3_600).await.is_empty());
    drop(reopened);
    let again = WalletManager::open(dir.path(), key()).unwrap();
    assert!(titles(&again, now + 2 * 3_600).await.is_empty());
}

/// A coin that can wait is said beside those that press more, however
/// many, and takes the place of none.
#[tokio::test]
async fn a_notice_that_can_wait_hides_none_that_presses() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let now = now_secs();
    let id = holding(&manager, "Two", RECOVERY, &[0, 432, 2_880], now).await;
    notify(&manager, true).await;
    let mut said = Vec::new();
    for day in 0..3 {
        let later = now + day * (DAY + 3_600);
        find_record_mut(&mut manager.state.lock().await.payload, &id)
            .unwrap()
            .meta
            .last_sync
            .as_mut()
            .unwrap()
            .at = later;
        for notice in handed(&manager, true, later).await {
            manager
                .timelock_posted_at(&id, &notice.opened, later)
                .await
                .unwrap();
            said.push((notice.body, notice.behind));
        }
    }
    assert_eq!(
        said,
        [
            ("Recovery is open for 1 of 3 coins".to_owned(), 0),
            (
                "Recovery opens in about 3 days for 1 of 3 coins".to_owned(),
                1
            ),
            (
                "Recovery opens in about 20 days for 1 of 3 coins".to_owned(),
                2
            ),
        ]
    );
}

/// Past the notices a minute lets through, the wallets left unsaid are
/// said at the next call.
#[tokio::test]
async fn what_the_budget_holds_back_is_said_later() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let now = now_secs();
    let budget = crate::live::notice::BUDGET;
    for n in 0..budget + 2 {
        holding(&manager, &format!("W{n}"), RECOVERY + n, &[432], now).await;
    }
    notify(&manager, true).await;
    let first = handed(&manager, true, now).await;
    // The last one let through only says that more is waiting.
    assert_eq!(first.len() as u32, budget);
    assert_eq!(first.last().unwrap().wallet_id, None);
    let unsaid = {
        let state = manager.state.lock().await;
        let marked = |record: &&WalletRecord| record.timelocks.is_empty();
        state.payload.wallets.iter().filter(marked).count()
    };
    assert_eq!(unsaid, 3);
}

/// An opening the budget held back was not handed over: it is, at the
/// next chance, and those already posted are not.
#[tokio::test]
async fn an_opening_the_budget_holds_back_is_said_later() {
    let dir = tempfile::tempdir().unwrap();
    let opened = manager(dir.path()).await;
    let now = now_secs();
    let budget = crate::live::notice::BUDGET;
    for n in 0..budget + 2 {
        holding(&opened, &format!("W{n}"), RECOVERY + n, &[0], now).await;
    }
    notify(&opened, true).await;
    assert_eq!(posted(&opened, true, now).await.len() as u32, budget);
    drop(opened);
    // A new run, for the budget to be whole again.
    let reopened = WalletManager::open(dir.path(), key()).unwrap();
    assert_eq!(posted(&reopened, true, now + 60).await.len(), 3);
    assert!(posted(&reopened, true, now + 120).await.is_empty());
}

/// Where a transaction would name neither wallet nor amount, a timelock
/// names neither wallet nor path.
#[tokio::test]
async fn without_details_a_notice_names_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let now = now_secs();
    holding(&manager, "Days", RECOVERY, &[432], now).await;
    holding(&manager, "Open", RECOVERY + 1, &[0], now).await;
    notify(&manager, true).await;
    assert_eq!(
        posted(&manager, false, now).await,
        words(&[
            ("Gerfaut", "A timelock is open"),
            ("Gerfaut", "A timelock opens soon"),
        ])
    );
}

/// A wallet last synced days ago is not announced: its coins may have
/// moved. The next sync says it.
#[tokio::test]
async fn an_old_sync_announces_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let now = now_secs();
    let id = holding(&manager, "Days", RECOVERY, &[432], now - 3 * DAY).await;
    notify(&manager, true).await;
    assert!(posted(&manager, true, now).await.is_empty());
    find_record_mut(&mut manager.state.lock().await.payload, &id)
        .unwrap()
        .meta
        .last_sync
        .as_mut()
        .unwrap()
        .at = now;
    assert_eq!(posted(&manager, true, now).await.len(), 1);
}

/// The screens keep showing it, and are told the reading is old: one the
/// notices would leave out.
#[tokio::test]
async fn an_alert_read_from_an_old_sync_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let now = now_secs();
    holding(&manager, "Old", RECOVERY, &[432], now - 3 * DAY).await;
    holding(&manager, "Days", RECOVERY + 1, &[500], now - DAY).await;
    show(&manager).await;
    let alerts = manager.timelock_alerts_at(Network::Signet, now).await;
    let read: Vec<(u64, bool)> = alerts.iter().map(|a| (a.as_of, a.stale)).collect();
    assert_eq!(read, [(now - 3 * DAY, true), (now - DAY, false)]);
}

/// "Recovery only" follows nothing in a wallet no path of which bears
/// that name: the settings are told which ones.
#[tokio::test]
async fn a_wallet_without_a_recovery_path_is_told_apart() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, ..) = seeded(dir.path()).await;
    let now = now_secs();
    let recovers = holding(&manager, "Recovers", RECOVERY, &[432], now).await;
    // One path, which waits: the only way to spend, not a recovery.
    let waits = manager
        .add_wallet(
            "Waits",
            &parse_input(&format!("wsh(and_v(v:pk({K1}/<0;1>/*),older(1000)))")).unwrap(),
            Network::Signet,
        )
        .await
        .unwrap()
        .id;
    assert_eq!(
        manager.wallets_with_timelocks(Network::Signet).await,
        [recovers, waits.clone()]
    );
    assert_eq!(
        manager.wallets_without_recovery(Network::Signet).await,
        [waits]
    );
    assert!(
        manager
            .wallets_without_recovery(Network::Mainnet)
            .await
            .is_empty()
    );
}

/// Muting holds the mark, the raise and the notices, survives a restart,
/// and is undone by hand.
#[tokio::test]
async fn a_mute_is_kept_and_undone() {
    let dir = tempfile::tempdir().unwrap();
    let opened = manager(dir.path()).await;
    let now = now_secs();
    let id = holding(&opened, "Days", RECOVERY, &[432], now).await;
    notify(&opened, true).await;
    show(&opened).await;
    opened.mute_timelock_alert(&id, true).await.unwrap();
    assert!(posted(&opened, true, now).await.is_empty());
    drop(opened);

    let reopened = WalletManager::open(dir.path(), key()).unwrap();
    let alert = async || {
        reopened
            .timelock_alerts_at(Network::Signet, now)
            .await
            .remove(0)
    };
    let muted = alert().await;
    assert_eq!(muted.muted, Some(MutedUntil::Opening));
    assert!(!muted.badge && !muted.on_top);
    reopened.mute_timelock_alert(&id, false).await.unwrap();
    assert!(alert().await.badge);
    assert_eq!(posted(&reopened, true, now).await.len(), 1);
    assert!(matches!(
        reopened.mute_timelock_alert("nope", true).await,
        Err(CoreError::WalletNotFound(_))
    ));
}

/// A renewal still out of a block silences a path that comes near, and
/// not one that is open: whoever holds its keys can replace the renewal.
/// The renewal falling through, the coin is said again.
#[tokio::test]
async fn a_pending_spend_silences_what_comes_near_and_not_what_is_open() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let now = now_secs();
    let near = holding(&manager, "Days", RECOVERY, &[432], now).await;
    let open = holding(&manager, "Open", RECOVERY + 1, &[0, 20_000], now).await;
    show(&manager).await;
    notify(&manager, true).await;
    assert_eq!(posted(&manager, true, now).await.len(), 2);

    // Both wallets moved whole, by a transaction in the mempool each.
    let mut renewals = Vec::new();
    for id in [&near, &open] {
        let mut state = manager.state.lock().await;
        let engine = ensure_engine(&mut state, id).unwrap();
        let coins: Vec<_> = engine.list_unspent().map(|coin| coin.outpoint).collect();
        let change = engine
            .reveal_next_address(KeychainKind::Internal)
            .script_pubkey()
            .to_hex_string();
        let tx = transaction(&coins, &[(change.as_str(), 49_000)]);
        renewals.push((id, tx.compute_txid()));
        engine.apply_unconfirmed_txs([(tx, now)]);
    }
    let alerts = manager.timelock_alerts_at(Network::Signet, now).await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].wallet_id, open);
    assert_eq!(alerts[0].standing, TimelockStanding::Open);
    // The coin that is far from open is gone, as it is from the wallet.
    assert_eq!((alerts[0].coins, alerts[0].of), (1, 1));
    // Said before the spend, it does not ring for it.
    let later = now + DAY + 3_600;
    assert!(posted(&manager, true, later).await.is_empty());

    for (id, renewal) in renewals {
        let mut state = manager.state.lock().await;
        let engine = ensure_engine(&mut state, id).unwrap();
        engine.apply_evicted_txs([(renewal, now + 1)]);
    }
    assert_eq!(
        posted(&manager, true, later).await,
        words(&[("Days", "Recovery opens in about 2 days")])
    );
}

/// A path that opens while the renewal waits is said open.
#[tokio::test]
async fn a_path_that_opens_under_a_pending_spend_is_said() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let now = now_secs();
    let id = holding(&manager, "Open", RECOVERY, &[0], now).await;
    notify(&manager, true).await;
    {
        let mut state = manager.state.lock().await;
        let engine = ensure_engine(&mut state, &id).unwrap();
        let coin = engine.list_unspent().next().unwrap().outpoint;
        let tx = transaction(&[coin], &[("51", 49_000)]);
        engine.apply_unconfirmed_txs([(tx, now)]);
    }
    assert_eq!(
        posted(&manager, true, now).await,
        words(&[("Open", "Recovery is open")])
    );
}

/// The path that was coming near when the renewal was sent opens at the
/// next block, before the renewal is in one: it is said open.
#[tokio::test]
async fn a_path_near_when_its_coin_was_spent_is_said_once_open() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let now = now_secs();
    let id = holding(&manager, "Close", RECOVERY, &[1], now).await;
    notify(&manager, true).await;
    assert_eq!(
        posted(&manager, true, now).await,
        words(&[("Close", "Recovery opens in about 10 minutes")])
    );
    {
        let mut state = manager.state.lock().await;
        let engine = ensure_engine(&mut state, &id).unwrap();
        let coin = engine.list_unspent().next().unwrap().outpoint;
        let tx = transaction(&[coin], &[("51", 49_000)]);
        engine.apply_unconfirmed_txs([(tx, now)]);
    }
    assert!(posted(&manager, true, now + 60).await.is_empty());
    {
        let mut state = manager.state.lock().await;
        let engine = ensure_engine(&mut state, &id).unwrap();
        let block = BlockId {
            height: TIP + 1,
            hash: BlockHash::hash(&(TIP + 1).to_be_bytes()),
        };
        let update = bdk_wallet::Update {
            chain: Some(engine.latest_checkpoint().push(block).unwrap()),
            ..bdk_wallet::Update::default()
        };
        engine.apply_update(update).unwrap();
    }
    assert_eq!(
        posted(&manager, true, now + 600).await,
        words(&[("Close", "Recovery is open")])
    );
}

/// Thirty hours after the last sync, the policy page and the alert give
/// the same days, in the tone of a lock that is near, and the date the
/// last sync gave. The blocks stay those of the tip the page names.
#[tokio::test]
async fn the_policy_page_counts_as_the_alert_does() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    show(&manager).await;
    let now = now_secs();
    let synced = now - 30 * 3_600;
    // 30 days and 16 hours left at the last sync.
    let left: u32 = 4_416;
    let id = holding(&manager, "Weeks", RECOVERY, &[left], synced).await;

    let alerts = manager.timelock_alerts_at(Network::Signet, now).await;
    let TimelockStanding::Closing { until: said } = alerts[0].standing else {
        panic!("said open");
    };
    assert_eq!(said.remaining_seconds, Some(u64::from(left - 180) * 600));

    let page = manager.policy_at(&id, now).await.unwrap();
    assert_eq!(page.branches[1].tone, BranchTone::Pending);
    let CoinState::Locked { until: shown } = page.branches[1].coins[0].state else {
        panic!("not locked");
    };
    assert_eq!(shown, said);
    assert_eq!(shown.remaining_blocks, Some(left));
    assert_eq!(shown.unlocks_at_unix, Some(synced + u64::from(left) * 600));

    // Not opened for weeks, the alert has stopped at two days, and the
    // page still gives the days that are left.
    let page = manager.policy_at(&id, synced + 20 * DAY).await.unwrap();
    let CoinState::Locked { until: shown } = page.branches[1].coins[0].state else {
        panic!("not locked");
    };
    assert_eq!(
        shown.remaining_seconds,
        Some(u64::from(left) * 600 - 20 * DAY)
    );
    assert_eq!(shown.unlocks_at_unix, Some(synced + u64::from(left) * 600));
}

/// Days after the last sync, two coins are both down to the block that is
/// always left. The one that needed fewer is still the next to open,
/// whichever is listed first.
#[tokio::test]
async fn the_next_coin_is_the_one_with_fewer_blocks_left() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let now = now_secs();
    for (n, left) in [[1, 3], [3, 1]].iter().enumerate() {
        let recovery = RECOVERY + n as u32;
        let id = holding(&manager, "Two", recovery, left, now - DAY).await;
        let page = manager.policy_at(&id, now).await.unwrap();
        let LockState::PerCoin { next, .. } = page.branches[1].timelocks[0].state else {
            panic!("not counted by coin");
        };
        assert_eq!(next.unwrap().remaining_blocks, Some(1), "{left:?}");
    }
}

/// The policy page tones a path by the same threshold as the alerts, the
/// wallet's own first, whether or not anything alerts.
#[tokio::test]
async fn the_policy_reads_near_by_the_same_threshold() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    // 40 days left.
    let id = holding(&manager, "Weeks", RECOVERY, &[5_760], now_secs()).await;
    let tone = async || {
        let policy = manager.policy(&id).await.unwrap();
        assert_eq!(policy.branches[1].coins[0].tone, policy.branches[1].tone);
        policy.branches[1].tone
    };
    assert_eq!(tone().await, BranchTone::Neutral);
    let threshold = |value| Threshold::Days { value };
    manager
        .set_timelock_settings(TimelockAlertsChange {
            threshold: Some(threshold(60)),
            ..TimelockAlertsChange::default()
        })
        .await
        .unwrap();
    assert_eq!(tone().await, BranchTone::Pending);
    manager
        .set_wallet_timelock_alerts(
            &id,
            WalletTimelockAlerts {
                enabled: false,
                threshold: Some(threshold(35)),
                paths: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(tone().await, BranchTone::Neutral);
}

/// The alerts ride in a backup with the settings, a wallet's own with
/// the wallet. A restore puts the settings in place only when asked,
/// never touches what a watched wallet does its own way, and leaves
/// alone the switch that notifies.
#[tokio::test]
async fn the_alerts_travel_in_a_backup() {
    let source_dir = tempfile::tempdir().unwrap();
    let source = manager(source_dir.path()).await;
    let now = now_secs();
    let id = holding(&source, "Days", RECOVERY, &[432], now).await;
    show(&source).await;
    notify(&source, true).await;
    let chosen = source
        .set_timelock_settings(TimelockAlertsChange {
            paths: Some(AlertPaths::Recovery),
            reminders: Some(vec![1, 7]),
            ..TimelockAlertsChange::default()
        })
        .await
        .unwrap();
    assert_eq!(chosen.reminders, [7, 1]);
    assert!(chosen.badge, "a change leaves the rest as it was");
    let own = WalletTimelockAlerts {
        threshold: Some(Threshold::Blocks { value: 2_000 }),
        ..WalletTimelockAlerts::default()
    };
    source.set_wallet_timelock_alerts(&id, own).await.unwrap();
    let export = async |include_settings: bool| {
        let options = BackupOptions {
            wallet_ids: None,
            include_settings,
        };
        source
            .export_backup(&options, BACKUP_PASSWORD)
            .await
            .unwrap()
            .data
    };
    let backup = export(true).await;

    let target_dir = tempfile::tempdir().unwrap();
    let target = manager(target_dir.path()).await;
    let preview = target
        .preview_backup(&backup, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert_eq!(preview.timelock_alerts, Some(chosen.clone()));
    assert_eq!(preview.wallets[0].timelock_alerts, Some(own));
    let restore = async |apply_settings: bool| {
        target
            .import_backup(
                &backup,
                BACKUP_PASSWORD,
                &ImportChoices {
                    indexes: None,
                    apply_settings,
                },
            )
            .await
            .unwrap()
    };
    restore(false).await;
    assert!(target.timelock_settings().await.is_default());
    let wallet = target.list_wallets(None).await.remove(0);
    assert_eq!(wallet.timelock_alerts, own);

    // Watched already, changed here since.
    let changed = WalletTimelockAlerts {
        enabled: false,
        ..WalletTimelockAlerts::default()
    };
    target
        .set_wallet_timelock_alerts(&wallet.id, changed)
        .await
        .unwrap();
    restore(true).await;
    assert_eq!(target.timelock_settings().await, chosen);
    assert_eq!(target.list_wallets(None).await[0].timelock_alerts, changed);
    assert!(!target.preferences().await.notify_timelocks);

    // Without the settings, only the wallet's own go along. A restore
    // leaves the wallet watched here as it is, and says nothing of them;
    // a device that does not watch it is told.
    let bare = export(false).await;
    let preview = target.preview_backup(&bare, BACKUP_PASSWORD).await.unwrap();
    assert!(!preview.has_settings);
    assert_eq!(preview.timelock_alerts, None);
    assert_eq!(preview.wallets[0].timelock_alerts, None);
    let other_dir = tempfile::tempdir().unwrap();
    let other = manager(other_dir.path()).await;
    let preview = other.preview_backup(&bare, BACKUP_PASSWORD).await.unwrap();
    assert_eq!(preview.wallets[0].timelock_alerts, Some(own));

    // One that follows the settings has nothing to say.
    source
        .set_wallet_timelock_alerts(&id, WalletTimelockAlerts::default())
        .await
        .unwrap();
    let following = export(false).await;
    let preview = other
        .preview_backup(&following, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert_eq!(preview.wallets[0].timelock_alerts, None);
}
