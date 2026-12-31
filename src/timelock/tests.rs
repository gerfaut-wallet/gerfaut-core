use super::*;
use crate::input::ScriptKind;
use crate::wallet::policy::{Coin, PolicyInput, analyze};

// BIP-32 test vectors: public keys anyone can look up.
const A: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
const B: &str = "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw";
const C: &str = "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ";

const TIP: u32 = 800_000;
const NOW: u64 = 1_750_000_000;
const BLOCKS_A_DAY: u32 = 144;

/// A recovery path after 52,560 blocks, an emergency one after 60,000.
fn two_paths() -> String {
    format!(
        "wsh(or_d(pk({A}/0/*),or_i(and_v(v:pkh({B}/0/*),older(52560)),and_v(v:pkh({C}/0/*),older(60000)))))"
    )
}

/// A coin whose recovery path of 52,560 blocks opens in `left` blocks.
fn coin(name: &str, left: u32) -> Coin {
    mined(name, TIP + 1 + left - 52_560)
}

fn mined(name: &str, height: u32) -> Coin {
    Coin {
        outpoint: format!("{name}:0"),
        value_sats: 100_000,
        height: Some(height),
        timestamp: Some(NOW - u64::from(TIP - height) * 600),
    }
}

fn settings() -> TimelockAlerts {
    TimelockAlerts {
        badge: true,
        on_top: true,
        reminders: vec![7, 1],
        ..TimelockAlerts::default()
    }
}

fn rules(settings: &TimelockAlerts) -> Rules {
    Rules::of(settings, &WalletTimelockAlerts::default()).unwrap()
}

/// The last stretch is the furthest reminder of a week or less, and a
/// week without one; it always leaves the threshold some room.
#[test]
fn the_last_stretch_follows_the_reminders() {
    let stretch = |days: u32, reminders: &[u32]| {
        let settings = TimelockAlerts {
            threshold: Threshold::Days { value: days },
            reminders: reminders.to_vec(),
            ..TimelockAlerts::default()
        };
        let near = WalletTimelockAlerts::default().near(&settings);
        assert_eq!(near.close, u64::from(days) * DAY);
        near.imminent.map(|left| left / DAY)
    };
    assert_eq!(stretch(30, &[]), Some(7));
    assert_eq!(stretch(30, &[14, 7, 3, 1]), Some(7));
    assert_eq!(stretch(30, &[3, 1]), Some(3));
    assert_eq!(stretch(30, &[14]), Some(7));
    // A week is no nearer than the threshold itself.
    assert_eq!(stretch(5, &[]), None);
    assert_eq!(stretch(7, &[7]), None);
    assert_eq!(stretch(5, &[7, 3]), Some(3));
}

/// An alert carries the tone the policy page gives the coin it is about.
#[test]
fn an_alert_has_the_tone_of_its_coin() {
    let tone = |left: u32| {
        let settings = settings();
        let rules = rules(&settings);
        let reading = read_aged(&two_paths(), vec![coin("aa", left)], &rules, 0);
        alert(&reading, &settings).map(|alert| alert.tone)
    };
    assert_eq!(tone(40 * BLOCKS_A_DAY), None);
    assert_eq!(tone(12 * BLOCKS_A_DAY), Some(BranchTone::Pending));
    assert_eq!(tone(2 * BLOCKS_A_DAY), Some(BranchTone::Imminent));
    assert_eq!(tone(0), Some(BranchTone::Confirmed));
}

/// A wallet read `age` seconds after its last sync.
fn read_aged(descriptor: &str, coins: Vec<Coin>, rules: &Rules, age: u64) -> Reading {
    read_marked(descriptor, coins, rules, age, &TimelockMarks::default())
}

fn read_marked(
    descriptor: &str,
    coins: Vec<Coin>,
    rules: &Rules,
    age: u64,
    marks: &TimelockMarks,
) -> Reading {
    let held = held(&coins);
    let snapshot = analyze(PolicyInput {
        external_descriptor: descriptor,
        script: ScriptKind::WitnessScript,
        coins,
        tip_height: Some(TIP),
        moment: marks.moment(NOW, NOW + age),
        near: rules.near(),
    })
    .unwrap();
    read(&snapshot, &held, rules, NOW)
}

/// Every coin of a wallet, none of them spent.
fn held(coins: &[Coin]) -> Held {
    Held {
        unspent: coins
            .iter()
            .filter(|coin| coin.height.is_some())
            .map(|coin| coin.outpoint.clone())
            .collect(),
        leaving: HashSet::new(),
    }
}

fn read_now(descriptor: &str, coins: Vec<Coin>, settings: &TimelockAlerts) -> Reading {
    read_aged(descriptor, coins, &rules(settings), 0)
}

fn alert(reading: &Reading, settings: &TimelockAlerts) -> Option<TimelockAlert> {
    reading.alert(
        "w",
        settings,
        &rules(settings),
        &TimelockMarks::default(),
        NOW,
    )
}

/// The path, the days left and the coins of an alert.
fn summed(alert: Option<TimelockAlert>) -> Option<(String, Option<u64>, u32, u32)> {
    alert.map(|alert| {
        let days = match alert.standing {
            TimelockStanding::Open => None,
            TimelockStanding::Closing { until } => Some(until.remaining_seconds.unwrap() / DAY),
        };
        (alert.path, days, alert.coins, alert.of)
    })
}

// --- the threshold -----------------------------------------------------

/// Near is under the threshold, not at it, in blocks as in days, for a
/// lock that counts from a coin, one at a height and one at a date.
#[test]
fn a_timelock_is_near_under_the_threshold_and_not_at_it() {
    let days = settings();
    let blocks = TimelockAlerts {
        threshold: Threshold::Blocks { value: 1_000 },
        ..settings()
    };
    let near = |descriptor: &str, coin: Coin, settings: &TimelockAlerts| {
        alert(&read_now(descriptor, vec![coin], settings), settings).is_some()
    };
    for (settings, limit) in [(&days, 30 * BLOCKS_A_DAY), (&blocks, 1_000)] {
        assert!(!near(&two_paths(), coin("aa", limit), settings));
        assert!(near(&two_paths(), coin("aa", limit - 1), settings));

        let at_height = |left: u32| {
            format!(
                "wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),after({}))))",
                TIP + left
            )
        };
        assert!(!near(&at_height(limit), mined("aa", TIP), settings));
        assert!(near(&at_height(limit - 1), mined("aa", TIP), settings));

        let at_date = |left: u64| {
            format!(
                "wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),after({}))))",
                NOW + left
            )
        };
        let limit = u64::from(limit) * 600;
        assert!(!near(&at_date(limit), mined("aa", TIP), settings));
        assert!(near(&at_date(limit - 1), mined("aa", TIP), settings));
    }

    // A lock in 512-second units, counted from the coin's block time.
    let units = 5_000u32;
    let waits = format!(
        "wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),older({}))))",
        (1 << 22) | units
    );
    let waited = |left: u64| Coin {
        timestamp: Some(NOW + left - u64::from(units) * 512),
        ..mined("aa", TIP - 10)
    };
    assert!(near(&waits, waited(29 * DAY), &days));
    assert!(!near(
        &waits,
        waited(DAY),
        &TimelockAlerts {
            threshold: Threshold::Blocks { value: 100 },
            ..settings()
        }
    ));
}

#[test]
fn a_threshold_and_reminders_out_of_bounds_are_brought_back() {
    let alerts: TimelockAlerts = serde_json::from_str(
        r#"{"threshold":{"unit":"days","value":0},"reminders":[0,1,7,7,366,14]}"#,
    )
    .unwrap();
    assert_eq!(alerts.threshold, Threshold::Days { value: 1 });
    assert_eq!(alerts.reminders, [14, 7, 1]);
    let far: Threshold = serde_json::from_str(r#"{"unit":"blocks","value":4294967295}"#).unwrap();
    assert_eq!(
        far,
        Threshold::Blocks {
            value: MAX_THRESHOLD_BLOCKS
        }
    );
    let changed = alerts.change(TimelockAlertsChange {
        threshold: Some(Threshold::Days { value: 9_999 }),
        reminders: Some((1..=20).collect()),
        ..TimelockAlertsChange::default()
    });
    assert_eq!(
        changed.threshold,
        Threshold::Days {
            value: MAX_THRESHOLD_DAYS
        }
    );
    assert_eq!(changed.reminders, [20, 19, 18, 17, 16, 15, 14, 13]);
}

/// What a later build may write is read as well as this one can, rather
/// than refused with everything around it.
#[test]
fn the_choices_of_a_later_build_read_as_the_nearest_known() {
    let alerts: TimelockAlerts = serde_json::from_str(
        r#"{"threshold":{"unit":"months","value":2},"paths":"inheritance","badge":true,"sound":"bell"}"#,
    )
    .unwrap();
    assert_eq!(alerts.threshold, Threshold::default());
    assert_eq!(alerts.paths, AlertPaths::All);
    assert!(alerts.badge);
}

/// Everything is off until asked for, and what is left at its default
/// takes no room.
#[test]
fn nothing_is_on_by_default() {
    let alerts: TimelockAlerts = serde_json::from_str("{}").unwrap();
    assert!(alerts.is_default());
    assert!(!alerts.badge && !alerts.on_top && alerts.reminders.is_empty());
    assert_eq!(alerts.threshold.seconds(), 30 * DAY);
    let own: WalletTimelockAlerts = serde_json::from_str("{}").unwrap();
    assert!(own.is_default() && own.enabled);
}

// --- the coins that count ----------------------------------------------

/// A path that opened is not settled: it is said open, ahead of the
/// coins still waiting, until its coin moves.
#[test]
fn an_open_path_stays_an_alert_until_its_coin_moves() {
    let settings = settings();
    let old = mined("aa", TIP - 52_560);
    let both = read_now(&two_paths(), vec![old, coin("bb", 144)], &settings);
    let told = alert(&both, &settings).unwrap();
    assert_eq!(told.standing, TimelockStanding::Open);
    assert_eq!(summed(Some(told)), Some(("Recovery".into(), None, 1, 2)));

    let left = read_now(&two_paths(), vec![coin("bb", 144)], &settings);
    assert_eq!(
        summed(alert(&left, &settings)),
        Some(("Recovery".into(), Some(1), 1, 1))
    );
    let fresh = read_now(&two_paths(), vec![mined("cc", TIP)], &settings);
    assert_eq!(alert(&fresh, &settings), None);
}

/// A coin still pending raises nothing, even under an absolute lock the
/// chain has passed; nor does a wallet with no coin.
#[test]
fn a_pending_coin_and_an_empty_wallet_raise_nothing() {
    let settings = settings();
    let passed = format!(
        "wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),after({}))))",
        TIP - 1
    );
    let pending = || Coin {
        height: None,
        timestamp: None,
        ..mined("aa", TIP)
    };
    for descriptor in [&passed, &two_paths()] {
        assert_eq!(
            alert(&read_now(descriptor, vec![pending()], &settings), &settings),
            None
        );
        assert_eq!(
            alert(&read_now(descriptor, vec![], &settings), &settings),
            None
        );
    }
    let open = read_now(&passed, vec![pending(), mined("bb", TIP)], &settings);
    assert_eq!(
        summed(alert(&open, &settings)),
        Some(("Recovery".into(), None, 1, 1))
    );
}

/// Keys alone, and a lock the keys do without, never raise anything.
#[test]
fn a_path_no_timelock_holds_back_raises_nothing() {
    let settings = settings();
    let old = || vec![mined("aa", TIP - 70_000)];
    let keys = format!("wsh(multi(2,{A}/0/*,{B}/0/*))");
    // Any two of: key A, key B, a wait. The keys open it at once.
    let optional = format!("wsh(thresh(2,pk({A}/0/*),s:pk({B}/0/*),sln:older(100)))");
    for descriptor in [&keys, &optional] {
        assert_eq!(
            alert(&read_now(descriptor, old(), &settings), &settings),
            None,
            "{descriptor}"
        );
    }
}

/// A relative path ranks by its whole wait and an absolute one by what
/// is left of it, so "Recovery" goes from the first to the second as the
/// chain moves. A policy with both kinds is followed on every path, and
/// the one about to open is not lost with its name.
#[test]
fn the_recovery_alone_is_every_path_when_its_name_can_move() {
    let recovery = TimelockAlerts {
        paths: AlertPaths::Recovery,
        ..settings()
    };
    let descriptor = format!(
        "wsh(or_d(pk({A}/0/*),or_i(and_v(v:pkh({B}/0/*),older(52560)),and_v(v:pkh({C}/0/*),after({})))))",
        TIP + 52_600
    );
    let at = |tip: u32| {
        let rules = rules(&recovery);
        // Ten days left on the relative path when the tip is TIP.
        let coins = vec![coin("aa", 10 * BLOCKS_A_DAY)];
        let held = held(&coins);
        let snapshot = analyze(PolicyInput {
            external_descriptor: &descriptor,
            script: ScriptKind::WitnessScript,
            coins,
            tip_height: Some(tip),
            moment: Moment::at(NOW),
            near: rules.near(),
        })
        .unwrap();
        summed(alert(&read(&snapshot, &held, &rules, NOW), &recovery))
    };
    assert_eq!(at(TIP), Some(("Recovery".into(), Some(10), 1, 1)));
    assert_eq!(at(TIP + 100), Some(("Emergency".into(), Some(9), 1, 1)));
}

/// Of several paths, all are followed or the recovery alone.
#[test]
fn the_paths_followed_are_a_choice() {
    let recovery = TimelockAlerts {
        paths: AlertPaths::Recovery,
        threshold: Threshold::Blocks { value: 2_000 },
        ..settings()
    };
    let all = TimelockAlerts {
        paths: AlertPaths::All,
        ..recovery.clone()
    };
    // Recovery long open; the emergency path opens in 1,000 blocks.
    let coins = || vec![mined("aa", TIP + 1 + 1_000 - 60_000)];
    let near = |settings: &TimelockAlerts| {
        read_now(&two_paths(), coins(), settings)
            .near
            .iter()
            .map(|near| near.branch)
            .collect::<Vec<_>>()
    };
    assert_eq!(near(&all).len(), 2);
    assert_eq!(near(&recovery).len(), 1);
}

/// A wallet follows the settings, but for what it does its own way.
#[test]
fn a_wallet_can_have_a_threshold_of_its_own_or_none() {
    let settings = settings();
    let wide = WalletTimelockAlerts {
        threshold: Some(Threshold::Days { value: 90 }),
        ..WalletTimelockAlerts::default()
    };
    let coins = || vec![coin("aa", 60 * BLOCKS_A_DAY)];
    assert_eq!(
        alert(&read_now(&two_paths(), coins(), &settings), &settings),
        None
    );
    let rules = Rules::of(&settings, &wide).unwrap();
    let reading = read_aged(&two_paths(), coins(), &rules, 0);
    assert!(
        reading
            .alert("w", &settings, &rules, &TimelockMarks::default(), NOW)
            .is_some()
    );
    let off = WalletTimelockAlerts {
        enabled: false,
        ..wide
    };
    assert_eq!(Rules::of(&settings, &off), None);
}

// --- the age of the data -----------------------------------------------

/// Between two syncs a block lock runs down with the clock, but only a
/// block that was seen opens it; two days on, the count stops.
#[test]
fn an_old_sync_never_opens_a_path_nor_runs_on_for_ever() {
    let settings = settings();
    let aged = |left: u32, age: u64| {
        summed(alert(
            &read_aged(&two_paths(), vec![coin("aa", left)], &rules(&settings), age),
            &settings,
        ))
    };
    let days = |days: u64| Some(("Recovery".to_owned(), Some(days), 1, 1));
    assert_eq!(aged(10 * BLOCKS_A_DAY, 0), days(10));
    assert_eq!(aged(10 * BLOCKS_A_DAY, DAY), days(9));
    assert_eq!(aged(10 * BLOCKS_A_DAY, 60 * DAY), days(8));
    // Its last block would be mined by now: not seen, not open.
    assert_eq!(aged(10, DAY), days(0));
    // A coin at the threshold when synced is under it a day later.
    assert_eq!(aged(30 * BLOCKS_A_DAY, 0), None);
    assert_eq!(aged(30 * BLOCKS_A_DAY, DAY), days(29));

    assert!(is_fresh(NOW, NOW + 2 * DAY));
    assert!(!is_fresh(NOW, NOW + 2 * DAY + 1));
    // A clock set back since the sync.
    assert!(is_fresh(NOW, NOW - 10 * DAY));
    assert_eq!(reading_time(NOW, NOW - 10 * DAY), NOW - 10 * DAY);
}

/// A lock at a date runs down with the clock, and stops with it two days
/// after the last sync. The clock alone never opens it: no sync has seen
/// the chain past that date, and the coin may have moved.
#[test]
fn a_date_past_the_last_sync_does_not_open_a_path() {
    let settings = settings();
    let standing = |deadline: u64, age: u64| {
        let descriptor = format!("wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),after({deadline}))))",);
        alert(
            &read_aged(&descriptor, vec![mined("aa", TIP)], &rules(&settings), age),
            &settings,
        )
        .unwrap()
        .standing
    };
    let left = |deadline: u64, age: u64| match standing(deadline, age) {
        TimelockStanding::Open => None,
        TimelockStanding::Closing { until } => until.remaining_seconds,
    };
    assert_eq!(left(NOW + 5 * DAY, DAY), Some(4 * DAY));
    assert_eq!(left(NOW + 5 * DAY, 30 * DAY), Some(3 * DAY));
    assert_eq!(left(NOW + DAY, DAY + 60), Some(1));
    // Synced past the date: open.
    assert_eq!(left(NOW - 60, DAY), None);
}

/// A device whose clock runs weeks ahead syncs past the date by its own
/// count: no block has reached it, and the path is not open.
#[test]
fn a_clock_running_ahead_does_not_open_a_path() {
    let settings = settings();
    let deadline = NOW - DAY;
    let descriptor = format!("wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),after({deadline}))))");
    let standing = |block_time: u64| {
        let mut marks = TimelockMarks::default();
        marks.saw_tip(TIP, block_time, NOW);
        let coins = vec![mined("aa", TIP)];
        let reading = read_marked(&descriptor, coins, &rules(&settings), 0, &marks);
        alert(&reading, &settings).unwrap().standing
    };
    assert!(matches!(
        standing(NOW - 40 * DAY),
        TimelockStanding::Closing { .. }
    ));
    assert_eq!(standing(deadline + 60), TimelockStanding::Open);
}

// --- what is said, and when --------------------------------------------

/// What is said of a reading, by a host that posts it at once.
fn say(marks: &mut TimelockMarks, reading: &Reading, now: u64) -> Option<TimelockAlert> {
    let mut openings = Openings::default();
    marks.settle(reading, &mut openings);
    let due = marks.due("w", reading, &openings, now)?;
    openings.hand(due.opened(), now);
    match openings.post(&due.opened()) {
        opened if opened.is_empty() => marks.say(&due, now),
        opened => marks.say_open(opened, now),
    }
    Some(due.alert)
}

/// The limits said of a wallet at each step, in days.
fn said(marks: &mut TimelockMarks, coins: Vec<Coin>, now: u64) -> Option<(Option<u64>, u32)> {
    let settings = settings();
    let reading = read_now(&two_paths(), coins, &settings);
    summed(say(marks, &reading, now)).map(|(_, days, coins, _)| (days, coins))
}

/// One coin's way to open: said under the threshold, at each reminder,
/// and once open, never twice, however often it is read.
#[test]
fn each_limit_is_said_once() {
    let marks = &mut TimelockMarks::default();
    let steps = [
        (30, None),
        (29, Some(29)),
        (12, None),
        (7, None),
        (6, Some(6)),
        (3, None),
        (1, None),
    ];
    let mut now = NOW;
    for (left, expected) in steps {
        now += 2 * DAY;
        let coins = || vec![coin("aa", left * BLOCKS_A_DAY)];
        assert_eq!(
            said(marks, coins(), now),
            expected.map(|days| (Some(days), 1)),
            "{left} days"
        );
        assert_eq!(said(marks, coins(), now + 1), None, "{left} days again");
    }
    let hours = || vec![coin("aa", 100)];
    assert_eq!(said(marks, hours(), now + DAY), Some((Some(0), 1)));
    let open = || vec![mined("aa", TIP - 52_560)];
    assert_eq!(said(marks, open(), now + 2 * DAY), Some((None, 1)));
    assert_eq!(said(marks, open(), now + 40 * DAY), None);
}

/// A phone off for weeks says where the coin stands, not every limit it
/// crossed meanwhile.
#[test]
fn limits_crossed_together_are_said_once() {
    let marks = &mut TimelockMarks::default();
    assert_eq!(said(marks, vec![coin("aa", 100)], NOW), Some((Some(0), 1)));
    assert_eq!(said(marks, vec![coin("aa", 90)], NOW + 5 * DAY), None);
}

/// Two coins near at the first notice, 5 and 25 days left. It is about
/// the first alone; the second is said a day later, before its path is
/// open, whether or not the first moved.
#[test]
fn a_coin_the_notice_left_out_is_said_the_next_day() {
    let settings = TimelockAlerts {
        reminders: Vec::new(),
        ..settings()
    };
    let marks = &mut TimelockMarks::default();
    let mut said = |coins: Vec<Coin>, now: u64| {
        summed(say(marks, &read_now(&two_paths(), coins, &settings), now))
    };
    let second = |days: u32| coin("bb", days * BLOCKS_A_DAY);
    let both = || vec![coin("aa", 5 * BLOCKS_A_DAY), second(25)];
    assert_eq!(said(both(), NOW), Some(("Recovery".into(), Some(5), 1, 2)));
    assert_eq!(said(both(), NOW + DAY - 1), None, "one notice a day");
    let renewed = |days: u32| vec![mined("cc", TIP), second(days)];
    assert_eq!(
        said(renewed(24), NOW + DAY),
        Some(("Recovery".into(), Some(24), 1, 2))
    );
    for days in 1..24 {
        let now = NOW + u64::from(days) * DAY;
        assert_eq!(said(renewed(24 - days), now + DAY), None, "said once");
    }
    let open = vec![mined("cc", TIP), mined("bb", TIP - 52_560)];
    assert_eq!(
        said(open, NOW + 25 * DAY),
        Some(("Recovery".into(), None, 1, 2))
    );
}

/// The same between two paths of one coin: "Recovery is open" says
/// nothing of the emergency path, 20 days away.
#[test]
fn a_path_the_notice_left_out_is_said_the_next_day() {
    let settings = settings();
    let marks = &mut TimelockMarks::default();
    // The emergency path of 60,000 blocks opens in `days`.
    let mut said = |days: u32, now: u64| {
        let coins = vec![mined("aa", TIP + 1 + days * BLOCKS_A_DAY - 60_000)];
        summed(say(marks, &read_now(&two_paths(), coins, &settings), now))
    };
    assert_eq!(said(20, NOW), Some(("Recovery".into(), None, 1, 1)));
    assert_eq!(said(20, NOW + 60), None);
    assert_eq!(
        said(19, NOW + DAY),
        Some(("Emergency".into(), Some(19), 1, 1))
    );
}

/// Two paths open at the same block: neither is said over the other.
/// And a wallet paid every day keeps a few notices, not one for each coin.
#[test]
fn a_wallet_holds_a_few_notices_side_by_side() {
    let settings = settings();
    let behind = |marks: &mut TimelockMarks, coins: Vec<Coin>, now: u64| {
        let reading = read_now(&two_paths(), coins, &settings);
        let due = marks.due("w", &reading, &Openings::default(), now).unwrap();
        say(marks, &reading, now).unwrap();
        due.behind
    };
    let both = || vec![mined("aa", TIP + 1 - 60_000)];
    let marks = &mut TimelockMarks::default();
    assert_eq!(behind(marks, both(), NOW), 0);
    assert_eq!(behind(marks, both(), NOW + DAY), 1);

    // One coin a day, each 29 days from opening when it is said.
    let marks = &mut TimelockMarks::default();
    let places: Vec<u8> = (0..6u32)
        .map(|day| {
            let coins = (0..=day)
                .map(|n| coin(&format!("a{n}"), (29 - (day - n)) * BLOCKS_A_DAY))
                .collect();
            behind(marks, coins, NOW + u64::from(day) * DAY)
        })
        .collect();
    assert_eq!(places, [0, 1, 2, 3, 3, 3]);
}

/// That a path opened is said until the host answers: again half an hour
/// later, and by the next run at once. Answered, never again, even if the
/// vault could not record it.
#[test]
fn an_opening_is_said_until_the_host_has_posted_it() {
    let settings = settings();
    let reading = read_now(&two_paths(), vec![mined("aa", TIP - 52_560)], &settings);
    let marks = &mut TimelockMarks::default();
    let run = &mut Openings::default();
    let handed = marks.due("w", &reading, run, NOW).unwrap();
    let opened = handed.opened();
    assert_eq!(opened.len(), 1);
    run.hand(opened.clone(), NOW);
    let soon = NOW + POSTING_SECONDS;
    assert_eq!(marks.due("w", &reading, run, soon - 1), None);
    assert_eq!(marks.due("w", &reading, run, soon), Some(handed.clone()));
    assert_eq!(
        marks.due("w", &reading, &Openings::default(), NOW + 1),
        Some(handed)
    );

    let posted = run.post(&["not one of them".to_owned(), opened[0].clone()]);
    assert_eq!(posted, opened);
    assert_eq!(marks.due("w", &reading, run, soon), None, "not recorded");
    marks.say_open(posted, NOW);
    let later = NOW + 40 * DAY;
    assert_eq!(
        marks.due("w", &reading, &Openings::default(), later),
        None,
        "recorded"
    );

    // Not open after all: said again the day it is.
    let closed = read_now(&two_paths(), vec![coin("aa", 100)], &settings);
    marks.settle(&closed, run);
    assert!(marks.due("w", &reading, run, later).is_some());
}

/// An ignored coin, open for good, does not hide the next one.
#[test]
fn a_coin_left_open_hides_no_other() {
    let marks = &mut TimelockMarks::default();
    let dust = || mined("dd", TIP - 55_000);
    assert_eq!(said(marks, vec![dust()], NOW), Some((None, 1)));
    let later = NOW + 3 * DAY;
    assert_eq!(
        said(marks, vec![dust(), coin("aa", 29 * BLOCKS_A_DAY)], later),
        Some((Some(29), 1))
    );
}

/// A coin a day coming under the threshold rings once a day at most; one
/// more pressing than the last notice does not wait.
#[test]
fn a_busy_wallet_rings_once_a_day_unless_it_presses() {
    let marks = &mut TimelockMarks::default();
    let far = |name: &str| coin(name, 29 * BLOCKS_A_DAY);
    assert_eq!(said(marks, vec![far("aa")], NOW), Some((Some(29), 1)));
    let two = || vec![far("aa"), far("bb")];
    assert_eq!(said(marks, two(), NOW + DAY - 1), None);
    // Held, not lost.
    assert_eq!(said(marks, two(), NOW + DAY), Some((Some(29), 2)));
    let three = || vec![far("aa"), far("bb"), coin("cc", 100)];
    assert_eq!(said(marks, three(), NOW + DAY + 1), Some((Some(0), 1)));
    // A clock set back does not hold a notice until it catches up.
    let four = || vec![far("aa"), far("bb"), coin("cc", 100), far("ee")];
    assert_eq!(said(marks, four(), NOW - 90 * DAY), Some((Some(29), 3)));
}

/// A server stuck on a block answers every sync: the count runs from
/// when that block was first seen, and still never says open. A tip
/// that is only a few hours old is taken as it is.
#[test]
fn a_stalled_server_holds_no_alert_back() {
    let settings = settings();
    let left_after = |since: u64| {
        let mut marks = TimelockMarks::default();
        marks.saw_tip(TIP, NOW - since, NOW - since);
        // Found again by later syncs, and lower by a server behind.
        marks.saw_tip(TIP, NOW - 60, NOW - 60);
        marks.saw_tip(TIP - 3, NOW - 60, NOW - 60);
        let coins = vec![coin("aa", 40 * BLOCKS_A_DAY)];
        let reading = read_marked(&two_paths(), coins, &rules(&settings), 0, &marks);
        summed(alert(&reading, &settings)).map(|(_, days, ..)| days.unwrap())
    };
    assert_eq!(left_after(5 * 3_600), None);
    assert_eq!(left_after(9 * DAY), None);
    assert_eq!(left_after(11 * DAY), Some(29));
    assert_eq!(left_after(90 * DAY), Some(0), "never said open");

    let mut marks = TimelockMarks::default();
    marks.saw_tip(TIP - 1, NOW - 90 * DAY, NOW - 90 * DAY);
    marks.saw_tip(TIP, NOW - 60, NOW - 60);
    assert_eq!(marks.tip_read_at(NOW), NOW, "it moves again");
}

/// A server that hands out real blocks weeks old, one more twice a day,
/// moves its tip and stays far behind. The count runs from the time its
/// last block carries.
#[test]
fn a_server_that_trails_the_chain_holds_no_alert_back() {
    let settings = settings();
    let start = NOW - 39 * DAY;
    let shown = 78u32;
    let mut marks = TimelockMarks::default();
    for n in 0..=shown {
        let after = |step: u64| start + u64::from(n) * step;
        marks.saw_tip(TIP - shown + n, after(600), after(DAY / 2));
    }
    let coins = vec![coin("aa", 40 * BLOCKS_A_DAY - shown)];
    let reading = read_marked(&two_paths(), coins, &rules(&settings), 0, &marks);
    assert_eq!(
        summed(alert(&reading, &settings)),
        Some(("Recovery".into(), Some(1), 1, 1))
    );
}

/// A block may carry an earlier time than the one before it. A date the
/// chain passed stays passed, and its opening is said once.
#[test]
fn an_earlier_block_time_closes_nothing() {
    let settings = settings();
    let date = NOW - DAY;
    let descriptor = format!("wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),after({date}))))");
    let mut marks = TimelockMarks::default();
    let mut said = Vec::new();
    for (n, block_time) in [(0, date + 60), (1, date - 600), (2, date + 1_200)] {
        marks.saw_tip(TIP + n, block_time, NOW);
        let coins = vec![mined("aa", TIP)];
        let reading = read_marked(&descriptor, coins, &rules(&settings), 0, &marks);
        said.extend(say(&mut marks, &reading, NOW + u64::from(n) * 2 * DAY));
    }
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].standing, TimelockStanding::Open);
}

/// A server stopped ten days before it was first read is ten days behind
/// all the same, the day the wallet first sees its last block.
#[test]
fn a_server_stopped_before_it_was_first_read_is_as_late() {
    let settings = settings();
    let days_left = |mined: u64, found: u64| {
        let mut marks = TimelockMarks::default();
        marks.saw_tip(TIP, mined, found);
        let coins = vec![coin("aa", 35 * BLOCKS_A_DAY)];
        let reading = read_marked(&two_paths(), coins, &rules(&settings), 0, &marks);
        summed(alert(&reading, &settings)).map(|(_, days, ..)| days.unwrap())
    };
    assert_eq!(days_left(NOW - 10 * DAY, NOW - 10 * DAY), Some(25));
    assert_eq!(days_left(NOW - 10 * DAY, NOW), Some(25));
    // A slow block, and one that claims a time to come.
    assert_eq!(days_left(NOW - 5 * 3_600, NOW), None);
    assert_eq!(days_left(NOW + 7_200, NOW - 10 * DAY), Some(25));
}

/// Said open off a server or a clock that was wrong, a path is said open
/// again the day it is.
#[test]
fn a_path_wrongly_said_open_is_said_again() {
    let marks = &mut TimelockMarks::default();
    let open = || vec![mined("aa", TIP - 52_560)];
    assert_eq!(said(marks, open(), NOW), Some((None, 1)));
    // It has 40 days left after all.
    let far = vec![coin("aa", 40 * BLOCKS_A_DAY)];
    assert_eq!(said(marks, far, NOW + 2 * DAY), None);
    assert_eq!(said(marks, open(), NOW + 42 * DAY), Some((None, 1)));
}

/// A threshold or a reminder set after a notice says nothing the notice
/// did not, and undoes no mute; the next limit still speaks.
#[test]
fn new_limits_a_coin_already_stood_under_are_not_news() {
    let thirty = settings();
    let twenty = TimelockAlerts {
        threshold: Threshold::Days { value: 20 },
        reminders: vec![10, 3],
        ..settings()
    };
    let at = |days: u32, settings: &TimelockAlerts| {
        read_now(
            &two_paths(),
            vec![coin("aa", days * BLOCKS_A_DAY)],
            settings,
        )
    };
    let mut told = TimelockMarks::default();
    assert!(say(&mut told, &at(5, &thirty), NOW).is_some());
    assert_eq!(say(&mut told, &at(5, &twenty), NOW + 60), None);
    assert!(say(&mut told, &at(2, &twenty), NOW + 3 * DAY).is_some());

    let mut muted = TimelockMarks::default();
    muted.mute(&at(5, &thirty));
    assert_eq!(
        at(5, &twenty).muted_until(&rules(&twenty), &muted),
        Some(MutedUntil::Reminder { days: 3 })
    );
    assert_eq!(say(&mut muted, &at(5, &twenty), NOW), None);
    assert!(say(&mut muted, &at(2, &twenty), NOW + 3 * DAY).is_some());
}

/// A coin counted off a clock or a tip that was wrong starts over: what
/// was said of it was not true.
#[test]
fn a_coin_further_than_was_said_is_said_again() {
    let marks = &mut TimelockMarks::default();
    assert_eq!(said(marks, vec![coin("aa", 1)], NOW), Some((Some(0), 1)));
    let back = || vec![coin("aa", 20 * BLOCKS_A_DAY)];
    assert_eq!(said(marks, back(), NOW + 2 * DAY), Some((Some(20), 1)));
    assert_eq!(said(marks, back(), NOW + 4 * DAY), None);
}

/// A tip far under the last one found is the chain's: the higher one was
/// a server's, and the count no longer runs from it.
#[test]
fn a_false_tip_is_forgotten_once_the_chain_is_back() {
    let mut marks = TimelockMarks::default();
    marks.saw_tip(TIP + 1_000, NOW - 40 * DAY, NOW - 40 * DAY);
    marks.saw_tip(TIP - 3, NOW - 30 * DAY, NOW - 30 * DAY);
    assert_eq!(marks.tip_read_at(NOW), NOW - 30 * DAY);
    marks.saw_tip(TIP - 1, NOW - DAY / 8, NOW - DAY / 8);
    assert_eq!(marks.tip_read_at(NOW), NOW);
}

/// The marks of a coin spent since go; those of a coin a reorganisation
/// put back over the threshold stay, so it is not said twice.
#[test]
fn marks_last_as_long_as_their_coin() {
    let marks = &mut TimelockMarks::default();
    said(marks, vec![coin("aa", 29 * BLOCKS_A_DAY)], NOW);
    said(marks, vec![coin("aa", 30 * BLOCKS_A_DAY)], NOW + 2 * DAY);
    assert_eq!(
        said(marks, vec![coin("aa", 29 * BLOCKS_A_DAY)], NOW + 4 * DAY),
        None
    );
    said(marks, vec![coin("bb", 29 * BLOCKS_A_DAY)], NOW + 6 * DAY);
    assert_eq!(marks.told.len(), 1);
}

// --- muting ------------------------------------------------------------

/// Muted, a wallet is neither marked, raised nor announced until its
/// next reminder, and says when that is.
#[test]
fn a_muted_wallet_is_quiet_until_the_next_reminder() {
    let settings = settings();
    let marks = &mut TimelockMarks::default();
    let shown = |marks: &TimelockMarks, coins: Vec<Coin>| {
        let reading = read_now(&two_paths(), coins, &settings);
        let alert = reading
            .alert("w", &settings, &rules(&settings), marks, NOW)
            .unwrap();
        assert_eq!(alert.badge, alert.muted.is_none());
        assert_eq!(alert.on_top, alert.muted.is_none());
        alert.muted
    };
    let mute = |marks: &mut TimelockMarks, coins: Vec<Coin>| {
        marks.mute(&read_now(&two_paths(), coins, &settings));
    };
    let days = |days: u32| vec![coin("aa", days * BLOCKS_A_DAY)];

    assert_eq!(shown(marks, days(20)), None);
    mute(marks, days(20));
    assert_eq!(
        shown(marks, days(10)),
        Some(MutedUntil::Reminder { days: 7 })
    );
    assert_eq!(said(marks, days(10), NOW), None);
    // Its reminder: back, and said.
    assert_eq!(shown(marks, days(6)), None);
    assert_eq!(said(marks, days(6), NOW), Some((Some(6), 1)));

    mute(marks, vec![coin("aa", 100)]);
    assert_eq!(
        shown(marks, vec![coin("aa", 90)]),
        Some(MutedUntil::Opening)
    );
    let open = || mined("aa", TIP - 52_560);
    assert_eq!(shown(marks, vec![open()]), None);
    mute(marks, vec![open()]);
    assert_eq!(shown(marks, vec![open()]), Some(MutedUntil::AnotherCoin));
    // Another coin near: back.
    assert_eq!(
        shown(marks, vec![open(), coin("bb", 20 * BLOCKS_A_DAY)]),
        None
    );
    marks.unmute();
    assert_eq!(shown(marks, vec![open()]), None);
}

/// Of several coins muted together, the first to reach a limit of its
/// own is what the mute lasts until.
#[test]
fn a_mute_lasts_until_the_first_of_its_coins_moves_on() {
    let settings = settings();
    let marks = &mut TimelockMarks::default();
    let reading = read_now(
        &two_paths(),
        vec![coin("aa", 25 * BLOCKS_A_DAY), coin("bb", 100)],
        &settings,
    );
    marks.mute(&reading);
    let alert = reading.alert("w", &settings, &rules(&settings), marks, NOW);
    assert_eq!(alert.unwrap().muted, Some(MutedUntil::Opening));
}

/// The marks read back as they were written, and an empty one takes no
/// room.
#[test]
fn marks_survive_the_vault() {
    let mut marks = TimelockMarks::default();
    assert!(marks.is_empty());
    assert_eq!(serde_json::to_string(&marks).unwrap(), "{}");
    said(&mut marks, vec![coin("aa", 100)], NOW);
    let settings = settings();
    marks.mute(&read_now(&two_paths(), vec![coin("aa", 100)], &settings));
    let written = serde_json::to_string(&marks).unwrap();
    assert!(!written.contains("aa"), "{written}");
    let read: TimelockMarks = serde_json::from_str(&written).unwrap();
    assert_eq!(read, marks);
}
