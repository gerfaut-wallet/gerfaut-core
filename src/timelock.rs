//! Timelocks about to open: what counts as near, and what is said of it.
//!
//! A wallet with a recovery path is safe only as long as its coins are
//! moved before that path opens. [`crate::wallet::policy`] says how far
//! each path is from opening, coin by coin; this module says when that
//! is near enough to show, for which paths, and what was said of it
//! already. The threshold is the one the policy itself is toned by, so
//! an alert and the policy page never disagree on what is near.
//!
//! The rules here are pure; the manager hands them a policy and a clock
//! ([`crate::WalletManager::timelock_alerts`],
//! [`crate::WalletManager::timelock_notices`]).
//!
//! - A path counts when a timelock holds it back, and only for the
//!   coins in a block: a coin still pending may never come.
//! - A path that opened stays an alert, said open, until its coins move
//!   in a block. A spend that still waits silences what comes near, as
//!   it is what an alert asks for; whoever holds the keys of an open
//!   path can replace it, so an open one is still said.
//! - The chain is read as of the last sync. A lock then runs down, at
//!   ten minutes a block or by the clock, but is never said open before
//!   a sync after its deadline. Past [`FRESH_SECONDS`] the count stops,
//!   and nothing is announced: the coins may have moved since. The
//!   policy page counts from the same block ([`TimelockMarks::moment`]),
//!   and alone goes on past that time.
//! - A server whose tip stopped moving, or trails the chain, still
//!   answers every sync. The count then runs from that tip's own time,
//!   so a server behind never holds an alert back.
//! - A notice is about one path and the coins that open together on it.
//!   The rest is still to be said, a day later.
//! - That a path opened is said until the host answers that it is on
//!   screen ([`Openings`]). Any other notice is taken as said when it is
//!   handed over: one lost is better than one said at every sync.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use bdk_wallet::bitcoin::hashes::{Hash, sha256};
use serde::{Deserialize, Serialize};

use crate::chain::TIP_LAG_MAX;
use crate::live::notice::in_words;
use crate::wallet::policy::{
    BLOCK_SECONDS, BranchRole, BranchTone, CoinState, Moment, Nearness, PolicySnapshot, Remaining,
    TimelockRef,
};

const DAY: u64 = 86_400;

/// The threshold until another is chosen.
pub const DEFAULT_THRESHOLD_DAYS: u32 = 30;
/// The furthest a threshold reaches: two years, past the fifteen months
/// a relative lock waits at most.
pub const MAX_THRESHOLD_DAYS: u32 = 730;
pub const MAX_THRESHOLD_BLOCKS: u32 = MAX_THRESHOLD_DAYS * 144;
/// The reminders kept, and the furthest one can be.
pub const MAX_REMINDERS: usize = 8;
pub const MAX_REMINDER_DAYS: u32 = 365;

/// The last stretch before a path opens: a week, or the furthest reminder
/// under it. A threshold no longer than that has no last stretch.
const IMMINENT_SECONDS: u64 = 7 * DAY;

/// How old the last sync of a wallet may be for its timelocks to be
/// announced. The live watch reads every wallet once a day, so a day
/// would leave out a wallet whose turn is just due.
pub(crate) const FRESH_SECONDS: u64 = 2 * DAY;

/// How old the tip may be before the count runs from it rather than from
/// the last sync: six hours, as between two blocks on the slowest day of
/// a chain that is alive.
const STALLED_SECONDS: u64 = 6 * 3_600;

/// How long a wallet stays quiet after a notice, for news no more
/// pressing than what that notice said. A wallet paid every day has a
/// coin nearing its deadline every day, and one notice covers them.
const QUIET_SECONDS: u64 = DAY;

/// How long the host has to post that a path opened before it is handed
/// over again. Longer than any system takes to show a notification, so
/// that one on its way is never doubled.
const POSTING_SECONDS: u64 = 1_800;

// --- what the person chooses -------------------------------------------

/// How near a timelock is near: under this much left. Blocks count ten
/// minutes each. A value out of bounds is brought back within them
/// wherever it is read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "unit", rename_all = "snake_case", from = "RawThreshold")]
pub enum Threshold {
    Days { value: u32 },
    Blocks { value: u32 },
}

#[derive(Deserialize)]
#[serde(tag = "unit", rename_all = "snake_case")]
enum RawThreshold {
    Days {
        value: u32,
    },
    Blocks {
        value: u32,
    },
    /// The unit of a later build, in a backup it wrote: the default
    /// stands in for it, rather than the whole backup being refused.
    #[serde(other)]
    Unknown,
}

impl From<RawThreshold> for Threshold {
    fn from(raw: RawThreshold) -> Self {
        match raw {
            RawThreshold::Days { value } => Threshold::Days { value },
            RawThreshold::Blocks { value } => Threshold::Blocks { value },
            RawThreshold::Unknown => Threshold::default(),
        }
        .bounded()
    }
}

impl Default for Threshold {
    fn default() -> Self {
        Threshold::Days {
            value: DEFAULT_THRESHOLD_DAYS,
        }
    }
}

impl Threshold {
    /// The same threshold, within what a timelock can wait.
    pub fn bounded(self) -> Self {
        match self {
            Threshold::Days { value } => Threshold::Days {
                value: value.clamp(1, MAX_THRESHOLD_DAYS),
            },
            Threshold::Blocks { value } => Threshold::Blocks {
                value: value.clamp(1, MAX_THRESHOLD_BLOCKS),
            },
        }
    }

    pub fn seconds(self) -> u64 {
        match self.bounded() {
            Threshold::Days { value } => u64::from(value) * DAY,
            Threshold::Blocks { value } => u64::from(value) * BLOCK_SECONDS,
        }
    }
}

/// Which paths an alert follows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertPaths {
    /// The recovery path alone, the one the policy page names so. Every
    /// path when the policy has both locks counted from each coin and
    /// locks at a fixed height or date: the second kind comes nearer as
    /// the chain moves and the first does not, so the name goes from one
    /// path to another, and a path about to open would lose it.
    Recovery,
    /// Every path a timelock holds back. A choice of a later build
    /// reads as this one: more is said rather than less.
    #[default]
    #[serde(other)]
    All,
}

/// The timelock alerts of every wallet, kept in the vault and carried
/// by a backup that takes the settings along. Nothing is shown until
/// asked for. Whether this device notifies is a preference of its own
/// ([`crate::prefs::Preferences::notify_timelocks`]), out of backups.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, from = "RawAlerts")]
pub struct TimelockAlerts {
    /// What near means, here and on the policy page.
    pub threshold: Threshold,
    pub paths: AlertPaths,
    /// A mark beside the wallet in the list.
    pub badge: bool,
    /// The wallet shown first in the list, its own place kept.
    pub on_top: bool,
    /// The days left at which a notice is said again, furthest first.
    /// Those the threshold does not reach yet say nothing, and that a
    /// path opened is always said.
    pub reminders: Vec<u32>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawAlerts {
    threshold: Threshold,
    paths: AlertPaths,
    badge: bool,
    on_top: bool,
    reminders: Vec<u32>,
}

impl From<RawAlerts> for TimelockAlerts {
    fn from(raw: RawAlerts) -> Self {
        let RawAlerts {
            threshold,
            paths,
            badge,
            on_top,
            reminders,
        } = raw;
        TimelockAlerts {
            threshold,
            paths,
            badge,
            on_top,
            reminders: tidy(reminders),
        }
    }
}

/// Reminders within bounds, each once, furthest first.
fn tidy(reminders: Vec<u32>) -> Vec<u32> {
    reminders
        .into_iter()
        .filter(|days| (1..=MAX_REMINDER_DAYS).contains(days))
        .collect::<BTreeSet<u32>>()
        .into_iter()
        .rev()
        .take(MAX_REMINDERS)
        .collect()
}

/// A change to some of the [`TimelockAlerts`]: a field left out keeps
/// its value, so that two changes in a row never undo each other.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TimelockAlertsChange {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<Threshold>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paths: Option<AlertPaths>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub badge: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_top: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reminders: Option<Vec<u32>>,
}

impl TimelockAlerts {
    pub fn is_default(&self) -> bool {
        *self == TimelockAlerts::default()
    }

    pub fn change(self, change: TimelockAlertsChange) -> Self {
        TimelockAlerts {
            threshold: change.threshold.unwrap_or(self.threshold).bounded(),
            paths: change.paths.unwrap_or(self.paths),
            badge: change.badge.unwrap_or(self.badge),
            on_top: change.on_top.unwrap_or(self.on_top),
            reminders: change.reminders.map_or(self.reminders, tidy),
        }
    }
}

/// What one wallet does its own way; it follows the settings for the
/// rest. Left out of the stored form, and of a backup, while it follows
/// them for everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WalletTimelockAlerts {
    /// Off, nothing is ever shown nor said of this wallet's timelocks
    /// outside its own pages.
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<Threshold>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paths: Option<AlertPaths>,
}

impl Default for WalletTimelockAlerts {
    fn default() -> Self {
        WalletTimelockAlerts {
            enabled: true,
            threshold: None,
            paths: None,
        }
    }
}

impl WalletTimelockAlerts {
    pub fn is_default(&self) -> bool {
        *self == WalletTimelockAlerts::default()
    }

    /// How near a timelock of this wallet is near, and about to open.
    /// Read off the threshold and the reminders alone: neither the alerts
    /// nor the notifications have to be on for a colour to follow them.
    pub(crate) fn near(&self, settings: &TimelockAlerts) -> Nearness {
        let close = self.threshold.unwrap_or(settings.threshold).seconds();
        // The reminders come furthest first.
        let last = settings
            .reminders
            .iter()
            .map(|days| u64::from(*days) * DAY)
            .find(|left| *left <= IMMINENT_SECONDS && *left < close)
            .unwrap_or(IMMINENT_SECONDS);
        Nearness {
            close,
            imminent: (last < close).then_some(last),
        }
    }
}

// --- what is near ------------------------------------------------------

/// Where the path an alert is about stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TimelockStanding {
    /// It opens once `until` has passed.
    Closing { until: Remaining },
    /// It can be spent from now.
    Open,
}

/// What brings a muted alert back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MutedUntil {
    /// The reminder this many days before the path opens.
    Reminder { days: u32 },
    /// The path opening.
    Opening,
    /// Another coin coming near: the path is open for all of these.
    AnotherCoin,
}

/// One wallet whose timelocks are near.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelockAlert {
    pub wallet_id: String,
    /// The path the alert is about, as the policy page names it: one
    /// that is open if any, else the first to open.
    pub path: String,
    pub role: BranchRole,
    pub standing: TimelockStanding,
    /// The tone the policy page shows that coin in, so that a list and
    /// the page never disagree on how near it is.
    pub tone: BranchTone,
    /// The coins of the wallet the standing is true of, out of `of`
    /// coins in a block: open, or opening in as long, in the words a
    /// notice says it. One that is near too but opens weeks later is
    /// not among them. A coin whose spend is not in a block yet counts
    /// in both while its path is open, and in neither before.
    pub coins: u32,
    pub of: u32,
    /// Whether the list marks the wallet, and whether it shows it
    /// first: asked for in the settings, and not muted.
    pub badge: bool,
    pub on_top: bool,
    /// Muted by the person, and until when.
    #[serde(default)]
    pub muted: Option<MutedUntil>,
    /// The last sync, unix seconds: what the alert was read from.
    pub as_of: u64,
    /// Whether that sync is too old for the alert to be announced: what
    /// is left stopped running down since, and the coins may have moved.
    /// A screen then says `as_of` beside it.
    #[serde(default)]
    pub stale: bool,
}

/// The rules one wallet is read by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rules {
    paths: AlertPaths,
    near: Nearness,
    /// What a coin crosses on its way to open, in seconds left, the
    /// threshold first, then each reminder under it.
    limits: Vec<u64>,
}

impl Rules {
    /// `None` for a wallet whose alerts are off.
    pub(crate) fn of(settings: &TimelockAlerts, wallet: &WalletTimelockAlerts) -> Option<Rules> {
        if !wallet.enabled {
            return None;
        }
        let near = wallet.near(settings);
        let threshold = near.close;
        let mut limits = vec![threshold];
        limits.extend(
            settings
                .reminders
                .iter()
                .map(|days| u64::from(*days) * DAY)
                .filter(|limit| *limit < threshold),
        );
        Some(Rules {
            paths: wallet.paths.unwrap_or(settings.paths),
            near,
            limits,
        })
    }

    /// How near a timelock is near, for the policy to be read by.
    pub(crate) fn near(&self) -> Nearness {
        self.near
    }

    /// The last limit crossed with this much left; `None` above the
    /// threshold. As on the policy page, a limit is crossed under it,
    /// not at it.
    fn crossed(&self, left: u64) -> Option<u64> {
        self.limits
            .iter()
            .rev()
            .copied()
            .find(|limit| left < *limit)
    }

    /// The limit after this one: the next reminder, then the opening.
    fn after(&self, limit: u64) -> u64 {
        self.limits
            .iter()
            .copied()
            .find(|next| *next < limit)
            .unwrap_or(OPEN)
    }
}

/// The limit of a path that opened.
const OPEN: u64 = 0;

/// The notices of one wallet that may stand side by side: a wallet paid
/// every day must not fill the screen with one for each coin. Past them,
/// the last place is shared.
pub(crate) const PLACES: usize = 4;

/// One coin near its deadline on one path.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Near {
    /// Names the coin on that path, in the marks.
    key: String,
    /// The last limit it crossed, in seconds left.
    limit: u64,
    /// Seconds left; none once open.
    left: u64,
    /// The path, by its place in the snapshot.
    branch: usize,
    standing: TimelockStanding,
    tone: BranchTone,
}

impl Near {
    /// Whether what is said of `lead` is true of this coin too: the same
    /// path, opening in the same words.
    fn said_with(&self, lead: &Near) -> bool {
        self.branch == lead.branch
            && (self.limit == OPEN) == (lead.limit == OPEN)
            && in_words(self.left) == in_words(lead.left)
    }
}

/// What a wallet's policy says of its near timelocks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Reading {
    near: Vec<Near>,
    /// Every coin on every path, near or not: what the marks are kept
    /// for.
    keys: HashSet<String>,
    paths: Vec<(String, BranchRole)>,
    /// Coins in a block.
    coins: u32,
    as_of: u64,
}

/// The moment the alerts are read at: now, no later than [`FRESH_SECONDS`]
/// after the last sync.
fn reading_time(last_sync: u64, now: u64) -> u64 {
    now.min(last_sync.saturating_add(FRESH_SECONDS))
}

/// Whether a wallet synced then may be announced now. A clock set back
/// leaves the last sync in the future: it is as fresh as can be.
pub(crate) fn is_fresh(last_sync: u64, now: u64) -> bool {
    now.saturating_sub(last_sync) <= FRESH_SECONDS
}

/// A mark's name for a coin on a path. Hashed, and short, since the
/// vault keeps one per coin.
fn key(path: &str, outpoint: &str) -> String {
    let digest = sha256::Hash::hash(format!("{path}:{outpoint}").as_bytes());
    digest.to_string()[..16].to_owned()
}

/// The coins of a wallet that an alert can be about, by their outpoints.
pub(crate) struct Held {
    /// Unspent, in a block.
    pub(crate) unspent: HashSet<String>,
    /// In a block, spent by a transaction that is not.
    pub(crate) leaving: HashSet<String>,
}

/// Reads the near timelocks off a policy computed at the moment the
/// marks give for that last sync ([`TimelockMarks::moment`]).
pub(crate) fn read(
    snapshot: &PolicySnapshot,
    held: &Held,
    rules: &Rules,
    last_sync: u64,
) -> Reading {
    let mut reading = Reading {
        as_of: last_sync,
        ..Reading::default()
    };
    let every_path = rules.paths == AlertPaths::All || names_move(snapshot);
    let mut still_open: HashSet<&str> = HashSet::new();
    for (index, branch) in snapshot.branches.iter().enumerate() {
        reading.paths.push((branch.label.clone(), branch.role));
        let followed = (every_path || branch.role == BranchRole::Recovery)
            && branch.timelocks.iter().any(|lock| lock.required);
        for coin in &branch.coins {
            let leaving = held.leaving.contains(&coin.outpoint);
            // Its marks go too: a spend that falls through leaves the
            // coin to be said again.
            if leaving && coin.state != CoinState::Unlocked {
                continue;
            }
            let key = key(&branch.id, &coin.outpoint);
            reading.keys.insert(key.clone());
            if !followed || !(leaving || held.unspent.contains(&coin.outpoint)) {
                continue;
            }
            if leaving {
                still_open.insert(&coin.outpoint);
            }
            let (standing, left, limit) = match coin.state {
                CoinState::Waiting => continue,
                CoinState::Unlocked => (TimelockStanding::Open, 0, OPEN),
                CoinState::Locked { until } => {
                    let Some((left, limit)) = until
                        .remaining_seconds
                        .and_then(|left| Some((left, rules.crossed(left)?)))
                    else {
                        continue;
                    };
                    (TimelockStanding::Closing { until }, left, limit)
                }
            };
            reading.near.push(Near {
                key,
                limit,
                left,
                branch: index,
                standing,
                tone: coin.tone,
            });
        }
    }
    reading.coins = (held.unspent.len() + still_open.len()) as u32;
    reading
}

/// Whether [`AlertPaths::Recovery`] follows any path of this policy. One
/// whose paths all wait names the nearest of them its primary path, and
/// with no other has no recovery path at all.
pub(crate) fn has_recovery(snapshot: &PolicySnapshot) -> bool {
    names_move(snapshot)
        || snapshot.branches.iter().any(|branch| {
            branch.role == BranchRole::Recovery && branch.timelocks.iter().any(|lock| lock.required)
        })
}

/// Whether the names of the paths can go from one to another as the
/// chain moves: the policy ranks a lock counted from each coin by its
/// whole wait, and one at a height or a date by what is left of it.
fn names_move(snapshot: &PolicySnapshot) -> bool {
    let has = |relative: bool| {
        snapshot
            .branches
            .iter()
            .flat_map(|branch| &branch.timelocks)
            .any(|lock| {
                lock.required && matches!(lock.lock, TimelockRef::Relative { .. }) == relative
            })
    };
    has(true) && has(false)
}

impl Reading {
    /// The alert these coins amount to, about the most pressing one.
    /// `None` when nothing is near.
    pub(crate) fn alert(
        &self,
        wallet_id: &str,
        settings: &TimelockAlerts,
        rules: &Rules,
        marks: &TimelockMarks,
        now: u64,
    ) -> Option<TimelockAlert> {
        let lead = self.near.iter().min_by_key(|near| near.left)?;
        let muted = self.muted_until(rules, marks);
        Some(TimelockAlert {
            badge: settings.badge && muted.is_none(),
            on_top: settings.on_top && muted.is_none(),
            muted,
            stale: !is_fresh(self.as_of, now),
            ..self.about(wallet_id, lead)
        })
    }

    /// What is said of one coin: its path, and how many coins it is
    /// true of.
    fn about(&self, wallet_id: &str, lead: &Near) -> TimelockAlert {
        let (path, role) = self.paths[lead.branch].clone();
        TimelockAlert {
            wallet_id: wallet_id.to_owned(),
            path,
            role,
            standing: lead.standing,
            tone: lead.tone,
            coins: self.near.iter().filter(|near| near.said_with(lead)).count() as u32,
            of: self.coins,
            badge: false,
            on_top: false,
            muted: None,
            as_of: self.as_of,
            stale: false,
        }
    }

    /// Until when the wallet is muted: every near coin was, and has
    /// crossed no limit since. The first of them to cross its next one
    /// brings the alert back.
    fn muted_until(&self, rules: &Rules, marks: &TimelockMarks) -> Option<MutedUntil> {
        if self.near.is_empty() || self.near.iter().any(|near| is_news(&marks.muted, near)) {
            return None;
        }
        let next = self
            .near
            .iter()
            .filter(|near| near.limit != OPEN)
            .map(|near| {
                let next = rules.after(near.limit);
                (near.left - next, next)
            })
            .min();
        Some(match next {
            None => MutedUntil::AnotherCoin,
            Some((_, OPEN)) => MutedUntil::Opening,
            Some((_, limit)) => MutedUntil::Reminder {
                days: (limit / DAY) as u32,
            },
        })
    }
}

impl TimelockAlert {
    /// Seconds left before the path opens, none once it has: what the
    /// wallets rank by.
    pub(crate) fn left(&self) -> u64 {
        match self.standing {
            TimelockStanding::Open => 0,
            TimelockStanding::Closing { until } => until.remaining_seconds.unwrap_or(u64::MAX),
        }
    }
}

// --- what was said -----------------------------------------------------

/// What was said, and muted, of one wallet's timelocks: for each coin
/// on each path, the seconds it had left then, none once open. What was
/// left, and not the limit it was said at: the limits are the person's
/// to change, and a new one it already stood under is not news. Kept
/// with the wallet in the vault, on this device only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct TimelockMarks {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    told: BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    muted: BTreeMap<String, u64>,
    /// The last notice of the wallet.
    #[serde(skip_serializing_if = "Option::is_none")]
    said: Option<Said>,
    /// The highest tip a sync of the wallet found.
    #[serde(skip_serializing_if = "Option::is_none")]
    tip: Option<Tip>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Tip {
    height: u32,
    /// The time its block carries, unix seconds.
    time: u64,
    /// When a sync first found it, unix seconds.
    since: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Said {
    /// Unix seconds.
    at: u64,
    /// The limit it was about.
    limit: u64,
}

/// Whether a coin has crossed a limit since these marks were made.
/// One that went back up by more than a day, or that was open and is
/// not, was marked off a wrong clock or a wrong tip: all is news again.
fn is_news(marks: &BTreeMap<String, u64>, near: &Near) -> bool {
    match marks.get(&near.key) {
        None => true,
        Some(&OPEN) => near.limit != OPEN,
        Some(left) => near.limit <= *left || near.left > left.saturating_add(DAY),
    }
}

impl TimelockMarks {
    pub(crate) fn is_empty(&self) -> bool {
        *self == TimelockMarks::default()
    }

    /// Takes note of the tip a sync found, a block of `time`. One no
    /// higher than the last changes nothing: the chain did not move. One
    /// far lower is another chain, the last was a server's mistake or a
    /// lie. A block may carry an earlier time than the one before it: the
    /// time reached stays, or a date just passed would be ahead again, and
    /// its path said open twice. A time still to come when it was read is
    /// only held to that reading.
    pub(crate) fn saw_tip(&mut self, height: u32, time: u64, now: u64) {
        let reached = match self.tip {
            Some(tip) if height > tip.height => tip.time.min(tip.since),
            Some(tip) if height.saturating_add(TIP_LAG_MAX) >= tip.height => return,
            _ => 0,
        };
        self.tip = Some(Tip {
            height,
            time: time.max(reached),
            since: now,
        });
    }

    /// The time the policy of a wallet synced then is read at, for its
    /// page and its alerts alike.
    pub(crate) fn moment(&self, last_sync: u64, now: u64) -> Moment {
        Moment {
            now: reading_time(last_sync, now),
            reached: self.time_reached(last_sync, now),
            tip_at: self.tip_read_at(last_sync),
        }
    }

    /// The time the chain is known to have reached: the last sync, whose
    /// tip a policy is read against, or that tip's own time when it is
    /// earlier. A date is then only passed once a block has reached it,
    /// whatever the device's clock said. A clock set back since leaves
    /// both in the future, and now is as far as it goes.
    fn time_reached(&self, last_sync: u64, now: u64) -> u64 {
        let synced = now.min(last_sync);
        self.tip.map_or(synced, |tip| synced.min(tip.time))
    }

    /// The moment the tip is counted from: the last sync, or the tip's
    /// own time once that is hours before. The time is the block's, and
    /// not when a sync first found it: a server that hands out old
    /// blocks one by one, or that stopped before it was first asked,
    /// would hide how far behind it is. A block that claims a time to
    /// come is counted from when it was found. A device whose clock runs
    /// hours ahead counts as many hours too few on its locks in blocks:
    /// the alert comes that much sooner, and never says a path open.
    fn tip_read_at(&self, last_sync: u64) -> u64 {
        self.tip
            .map(|tip| tip.time.min(tip.since))
            .filter(|read| last_sync.saturating_sub(*read) > STALLED_SECONDS)
            .unwrap_or(last_sync)
    }

    /// Mutes every coin near now, until its next limit.
    pub(crate) fn mute(&mut self, reading: &Reading) {
        self.muted = reading
            .near
            .iter()
            .map(|near| (near.key.clone(), near.left))
            .collect();
    }

    pub(crate) fn unmute(&mut self) {
        self.muted.clear();
    }

    /// Drops the marks a reading proves wrong or useless, those of this
    /// run's `openings` with them: of a coin the wallet no longer holds,
    /// and of a path said open that is not. That one was read off a clock
    /// or a server that was wrong, and its opening is still to be said.
    pub(crate) fn settle(&mut self, reading: &Reading, openings: &mut Openings) {
        let open: HashSet<&String> = reading
            .near
            .iter()
            .filter(|near| near.limit == OPEN)
            .map(|near| &near.key)
            .collect();
        for marks in [&mut self.told, &mut self.muted] {
            marks.retain(|key, left| {
                reading.keys.contains(key) && (*left != OPEN || open.contains(key))
            });
        }
        openings.0.retain(|key, _| open.contains(key));
    }

    /// What to say now of a wallet: `None` when every limit crossed was
    /// said or muted, or when it can wait for the end of the quiet that
    /// follows a notice, or for the host to post the last one.
    pub(crate) fn due(
        &self,
        wallet_id: &str,
        reading: &Reading,
        openings: &Openings,
        now: u64,
    ) -> Option<Due> {
        if openings.on_their_way(now) {
            return None;
        }
        let news: Vec<&Near> = reading
            .near
            .iter()
            .filter(|near| is_news(&self.told, near) && is_news(&self.muted, near))
            .filter(|near| !openings.posted(&near.key))
            .collect();
        let lead = *news.iter().min_by_key(|near| near.left)?;
        let quiet = self.said.is_some_and(|said| {
            now.checked_sub(said.at)
                .is_some_and(|since| since < QUIET_SECONDS)
                && lead.limit >= said.limit
        });
        if quiet {
            return None;
        }
        Some(Due {
            alert: reading.about(wallet_id, lead),
            limit: lead.limit,
            behind: self.said_before(reading, openings, lead),
            coins: news
                .into_iter()
                .filter(|near| near.said_with(lead))
                .map(|near| (near.key.clone(), near.left))
                .collect(),
        })
    }

    /// How many notices about other coins were said that press as much as
    /// `lead` or more, those said in the same words counted once.
    fn said_before(&self, reading: &Reading, openings: &Openings, lead: &Near) -> u8 {
        let mut said: Vec<&Near> = Vec::new();
        for near in &reading.near {
            let told = self.told.contains_key(&near.key) || openings.posted(&near.key);
            if told
                && near.left <= lead.left
                && !near.said_with(lead)
                && !said.iter().any(|other| near.said_with(other))
            {
                said.push(near);
            }
        }
        said.len().min(PLACES - 1) as u8
    }

    /// Takes a notice as said at `now`: the coins it is about, and no
    /// other.
    pub(crate) fn say(&mut self, due: &Due, now: u64) {
        self.told.extend(due.coins.iter().cloned());
        self.said = Some(Said {
            at: now,
            limit: due.limit,
        });
    }

    /// Takes these openings as said at `now`, the host having posted
    /// them.
    pub(crate) fn say_open(&mut self, keys: Vec<String>, now: u64) {
        if keys.is_empty() {
            return;
        }
        self.told.extend(keys.into_iter().map(|key| (key, OPEN)));
        self.said = Some(Said {
            at: now,
            limit: OPEN,
        });
    }
}

/// What there is to say of a wallet: one path, and the coins of which it
/// is news.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Due {
    pub(crate) alert: TimelockAlert,
    limit: u64,
    /// Each by its mark, with what it has left.
    coins: Vec<(String, u64)>,
    /// How many others said before press as much or more: this notice must
    /// not take their place.
    pub(crate) behind: u8,
}

impl Due {
    /// The marks of the coins whose path opened: what the host hands back
    /// once the notice is posted. Empty for a path that only comes near.
    pub(crate) fn opened(&self) -> Vec<String> {
        if self.limit != OPEN {
            return Vec::new();
        }
        self.coins.iter().map(|(key, _)| key.clone()).collect()
    }
}

/// The openings of one wallet handed to the host in this run, by the
/// marks of their coins. In memory alone: a run that ends before the host
/// answered leaves nothing, and the next one says them again.
#[derive(Debug, Default)]
pub(crate) struct Openings(BTreeMap<String, Handed>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Handed {
    /// At this time, unix seconds, and no answer yet.
    At(u64),
    /// On screen. Kept so that a vault that cannot record it does not
    /// make it ring again.
    Posted,
}

impl Openings {
    pub(crate) fn hand(&mut self, keys: Vec<String>, now: u64) {
        self.0
            .extend(keys.into_iter().map(|key| (key, Handed::At(now))));
    }

    /// Marks as posted those of `keys` that were handed over, and answers
    /// them.
    pub(crate) fn post(&mut self, keys: &[String]) -> Vec<String> {
        let mut posted = Vec::new();
        for key in keys {
            if let Some(handed) = self.0.get_mut(key) {
                *handed = Handed::Posted;
                posted.push(key.clone());
            }
        }
        posted
    }

    fn posted(&self, key: &str) -> bool {
        self.0.get(key) == Some(&Handed::Posted)
    }

    /// Whether the host may still be posting some of them. Nothing else
    /// is said meanwhile: a notice of the wallet takes the place of the
    /// one before.
    fn on_their_way(&self, now: u64) -> bool {
        self.0.values().any(|handed| match handed {
            Handed::At(at) => now.abs_diff(*at) < POSTING_SECONDS,
            Handed::Posted => false,
        })
    }
}

#[cfg(test)]
mod tests;
