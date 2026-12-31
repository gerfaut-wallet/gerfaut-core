//! A descriptor read as a spending policy: which keys can spend, under
//! which timelocks, and whether each path is open right now.
//!
//! The engine only needs a descriptor to derive addresses. A person
//! needs to know what it says: "any 2 of 3 keys", "key B once a coin
//! has waited a year". This module lifts the descriptor to its semantic
//! policy with miniscript, splits it into its top-level alternatives
//! (the branches), and evaluates every timelock against the chain tip
//! and the wallet's coins. Pure: no I/O and no engine; the manager
//! hands it what it needs.
//!
//! The branches come out in the order a person reads them, each with
//! the tone its state is shown in, so that the applications only have
//! to word them.
//!
//! A branch is read through its thresholds. A threshold is met with the
//! k-th soonest of its items, so an "and" waits for its last lock, an
//! "or" for its first, and `thresh(3, A, B, older(N1), older(N2))` for
//! the nearer of its two locks. Whether a branch is open, and when it
//! opens, come out of that one reading. Which of its locks hold it back
//! comes out of its shape: a lock does when, every key at hand, some
//! way of meeting the branch turns on it.
//!
//! Times are approximate by nature. A block lock is converted at ten
//! minutes a block, and a time lock is compared with the wall clock
//! while the chain judges it by the median time of the last eleven
//! blocks, which lags the clock by up to a couple of hours. Every
//! snapshot says so through its `time_basis`.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;

use bdk_wallet::bitcoin::AddressType;
use bdk_wallet::bitcoin::address::{Address, NetworkUnchecked};
use bdk_wallet::miniscript::descriptor::SinglePubKey;
use bdk_wallet::miniscript::policy::Liftable;
use bdk_wallet::miniscript::policy::semantic::Policy;
use bdk_wallet::miniscript::{
    AbsLockTime, Descriptor, DescriptorPublicKey, MiniscriptKey, RelLockTime, Threshold, Translator,
};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::input::ScriptKind;

/// Seconds a block takes on average; the basis of every estimate here.
pub(crate) const BLOCK_SECONDS: u64 = 600;
/// One unit of a time-based relative lock, per BIP 68.
const RELATIVE_TIME_UNIT: u64 = 512;
/// The low sixteen bits of a sequence number carry the lock's value;
/// bit 22 says whether it counts blocks or time units.
const SEQUENCE_VALUE_MASK: u32 = 0x0000_FFFF;

type Semantic = Policy<DescriptorPublicKey>;

// --- input ---------------------------------------------------------------

/// What the analysis needs: the descriptor, and the chain and coins to
/// evaluate its timelocks against.
#[derive(Debug, Clone)]
pub struct PolicyInput<'a> {
    /// The external (receive) descriptor. A multipath descriptor is
    /// read on its first path; both paths share one policy.
    pub external_descriptor: &'a str,
    pub script: ScriptKind,
    /// The wallet's unspent outputs: relative locks count from them.
    pub coins: Vec<Coin>,
    /// Chain tip height at the last sync; `None` before the first one.
    /// Height locks are then of unknown distance, rather than measured
    /// from a tip of zero.
    pub tip_height: Option<u32>,
    /// The time the locks are read at.
    pub moment: Moment,
    /// How near a branch reads as close, then as about to open: what the
    /// person set for the wallet's alerts.
    pub near: Nearness,
}

/// How much is left when a lock reads as close rather than far off, and
/// when it reads as about to open. In seconds, each crossed under it,
/// not at it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nearness {
    /// The threshold of the alerts: see [`crate::timelock::Threshold`].
    pub close: u64,
    /// The last step before the opening, always under `close`. `None`
    /// when the threshold leaves no room for one.
    pub imminent: Option<u64>,
}

/// The time a policy is read at, all in unix seconds. The chain is
/// known as of a last block, which may be hours or days behind the
/// clock: what is left of a lock runs down with the clock, and only what
/// that block says opens it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    /// What the time left is counted from.
    pub now: u64,
    /// The time the chain is known to have reached: a date, or a wait in
    /// seconds, is over once this is past it.
    pub reached: u64,
    /// When the tip was the chain's: blocks are counted as mined since,
    /// one every ten minutes.
    pub tip_at: u64,
}

impl Moment {
    /// The clock alone, the chain taken as up to date with it.
    pub fn at(now: u64) -> Self {
        Moment {
            now,
            reached: now,
            tip_at: now,
        }
    }
}

/// One unspent output, reduced to what a timelock needs to know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coin {
    /// The coin, `txid:vout`, and its value. The analysis reads neither:
    /// it counts coins by their confirmation alone. They say which coin
    /// it is, to whoever builds the list.
    pub outpoint: String,
    pub value_sats: u64,
    /// Confirmation height; `None` while the coin sits in the mempool.
    pub height: Option<u32>,
    /// Time of the confirming block, unix seconds, when known.
    pub timestamp: Option<u64>,
}

// --- snapshot ------------------------------------------------------------

/// The shape of a wallet's policy, at a glance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyKind {
    /// One key, nothing else.
    SingleKey,
    /// One threshold of plain keys (`multi`, `sortedmulti`, `multi_a`),
    /// each a different key.
    Multisig,
    /// Anything with a timelock, a hash, nested conditions, or a key
    /// named twice.
    Miniscript,
    /// A watched address: no descriptor to read.
    Address,
}

/// What the time-based figures of a snapshot were measured against. A
/// lock they bring to its end is only open once a block says so too: see
/// [`Moment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeBasis {
    /// The device clock. The chain's median time trails its last block
    /// by an hour or so, so a time lock reads as open a little before
    /// the chain agrees.
    WallClock,
}

/// One key of the policy. The same extended key on two derivation
/// paths is one key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyKey {
    /// Stable within the snapshot: `k0`, `k1`, ...
    pub id: String,
    /// `Key A`, `Key B`, ... then `Key 27` past the alphabet.
    pub label: String,
    /// Eight lowercase hex digits: the master fingerprint when the key
    /// carries an origin, else the fingerprint of the key itself.
    pub fingerprint: Option<String>,
    /// Origin path, `m/48'/1'/0'/2'`, when the key carries one.
    pub origin_path: Option<String>,
    /// The key as written, shortened: eight leading and six trailing
    /// characters around an ellipsis.
    pub key_short: String,
}

/// What a spending branch is for, guessed from its timelocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchRole {
    /// No timelock: the everyday path.
    Primary,
    /// The shortest timelocked path.
    Recovery,
    /// The second shortest timelocked path.
    Emergency,
    /// Further timelocked paths, and paths with no key or needing a
    /// hash preimage.
    Other,
}

/// A spending condition, as the policy states it.
///
/// A threshold with `k == n` is an "and", one with `k == 1` an "or";
/// the numbers are kept so the apps word them as they see fit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Condition {
    Key {
        key_id: String,
    },
    Thresh {
        k: u32,
        n: u32,
        items: Vec<Condition>,
    },
    After {
        lock: AbsoluteLock,
    },
    Older {
        lock: RelativeLock,
    },
    /// A hash whose preimage must be revealed: `sha256`, `hash256`,
    /// `ripemd160` or `hash160`.
    Preimage {
        hash: String,
    },
}

/// An absolute lock: `after(n)`. A consensus value of 500,000,000 or
/// more is a unix time, below it a block height.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AbsoluteLock {
    Height { height: u32 },
    Time { unix: u64 },
}

/// A relative lock: `older(n)`, counted from each coin's confirmation.
/// A time-based one is stored in 512-second units; `seconds` is the
/// unit count already multiplied out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RelativeLock {
    Blocks { blocks: u32 },
    Seconds { seconds: u64 },
}

/// Which lock a [`Timelock`] entry is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TimelockRef {
    Absolute { lock: AbsoluteLock },
    Relative { lock: RelativeLock },
}

/// What still separates a lock from opening. Block figures are counted
/// from the tip, and come with their ten-minute estimate, less the time
/// gone by since that tip; a time figure has no block count. All
/// three are `None` when the distance cannot be measured, the wallet
/// never having synced: locked, for an unknown time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remaining {
    pub remaining_blocks: Option<u32>,
    pub remaining_seconds: Option<u64>,
    pub unlocks_at_unix: Option<u64>,
}

/// Where one lock stands against the chain and the coins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LockState {
    /// An absolute lock the chain has passed.
    Unlocked,
    /// An absolute lock still ahead.
    Locked { until: Remaining },
    /// A relative lock, counted coin by coin. `waiting` coins are not
    /// confirmed yet, so their count has not started; `next` is the
    /// locked coin that opens first.
    PerCoin {
        unlocked: u32,
        waiting: u32,
        locked: u32,
        next: Option<Remaining>,
    },
    /// A relative lock with no coin to count from: the raw duration.
    NoCoins {
        blocks: Option<u32>,
        seconds: Option<u64>,
    },
}

/// One timelock of a branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timelock {
    pub lock: TimelockRef,
    /// Whether the lock holds the branch back: whether, every key at
    /// hand, some way of meeting the branch turns on it. Both locks of
    /// an "and" do. False for a lock under a threshold the keys meet
    /// without it, which is listed but never holds the branch back.
    pub required: bool,
    pub state: LockState,
}

/// Whether a branch can be spent from right now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BranchState {
    SpendableNow,
    /// Absolute locks alone hold the branch back, and the chain has not
    /// passed them: the coins have no say.
    Locked {
        until: Remaining,
    },
    /// A relative lock has a say: a coin is unlocked once the branch's
    /// condition holds for it, `waiting` coins are not confirmed yet,
    /// and `next` is the locked coin that opens first.
    PerCoin {
        unlocked: u32,
        waiting: u32,
        locked: u32,
        next: Option<Remaining>,
    },
    /// A relative lock has a say, and there is no coin to count from.
    NoCoins,
    /// The branch needs a hash preimage; keys and locks say nothing
    /// about whether one is at hand.
    NeedsPreimage,
}

/// The tone a branch's state is shown in.
///
/// Colour comes in three steps, and the core draws them all so the
/// applications have no table of their own to keep: a branch open now,
/// one that opens in under the threshold it was given, thirty days
/// unless the person set another, and one in its last stretch, a week
/// unless a reminder says less ([`Nearness`]). A lock further off, a wait
/// of unknown length, a branch with no coin to count from and one that
/// needs a secret are all neutral. No branch puts funds at risk, so
/// none is ever an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchTone {
    /// Open now: the branch, or every coin under it.
    Confirmed,
    /// Opens in under the threshold: the branch, or its next coin.
    Pending,
    /// The same, in the last stretch before it opens.
    Imminent,
    /// Anything else.
    Neutral,
}

impl BranchState {
    /// The tone this state is shown in.
    pub fn tone(&self, near: Nearness) -> BranchTone {
        match self {
            BranchState::SpendableNow => BranchTone::Confirmed,
            BranchState::Locked { until } => until.tone(near),
            BranchState::PerCoin {
                unlocked,
                waiting,
                locked,
                next,
            } => {
                if *locked == 0 && *waiting == 0 && *unlocked > 0 {
                    BranchTone::Confirmed
                } else {
                    next.map_or(BranchTone::Neutral, |next| next.tone(near))
                }
            }
            BranchState::NoCoins | BranchState::NeedsPreimage => BranchTone::Neutral,
        }
    }
}

/// One way to spend: a top-level alternative of the policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBranch {
    /// The branch's place in the policy as written, stable within the
    /// snapshot: `b0`, `b1`, ... The snapshot lists the branches in
    /// reading order, which need not be that one.
    pub id: String,
    pub role: BranchRole,
    /// `Primary`, `Recovery`, `Emergency`, `Primary B`, `Recovery 3`...
    pub label: String,
    /// One sentence: "Key B, once a coin has waited 52,560 blocks".
    pub summary: String,
    pub condition: Condition,
    /// Every lock of the branch, optional ones included, in the order
    /// the policy names them.
    pub timelocks: Vec<Timelock>,
    pub state: BranchState,
    /// `state` is `SpendableNow`, for a quick test.
    pub spendable_now: bool,
    /// The tone `state` is shown in, so that no screen decides it.
    pub tone: BranchTone,
    /// The wait of the coin that opens first, `next` in the state, when
    /// it is one counted from the coin itself: what is left of it is a
    /// share of this. `None` when a fixed height or date is what that
    /// coin waits for, even beside a relative lock it is done with: that
    /// one has no start to measure from. `None` too when nothing is
    /// locked, or for an unknown time.
    #[serde(default)]
    pub wait: Option<CoinWait>,
    /// Where each coin stands on this branch, in the order of the
    /// wallet's coins: the coin-by-coin reading `state` sums up, so
    /// that the nearest locked coin is `next` and the counts match.
    /// Every branch with a timelock lists every coin, one held by
    /// absolute locks alone included, each coin then where the branch
    /// stands: a screen reads any branch coin by coin. Empty when the
    /// branch has no timelock, when it needs a hash preimage, which no
    /// coin has a say in, and when the wallet holds no coin.
    #[serde(default)]
    pub coins: Vec<CoinStanding>,
}

/// A wait counted from a coin's own confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoinWait {
    /// The whole of it, in seconds, blocks at ten minutes each.
    pub total_seconds: u64,
    /// Whether moving the coin starts it over, and can be done now:
    /// another path of the wallet, one with a key, can spend that coin.
    pub restartable: bool,
}

/// Where one coin stands on one branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CoinState {
    /// The branch can spend this coin now.
    Unlocked,
    /// A relative lock has a say and the coin is not confirmed yet, or
    /// has no block time for a time lock: its count has not started.
    Waiting,
    /// The branch can spend this coin once `until` has passed.
    Locked { until: Remaining },
}

impl CoinState {
    /// The tone this state is shown in, by the steps of a branch.
    pub fn tone(&self, near: Nearness) -> BranchTone {
        match self {
            CoinState::Unlocked => BranchTone::Confirmed,
            CoinState::Waiting => BranchTone::Neutral,
            CoinState::Locked { until } => until.tone(near),
        }
    }
}

/// One coin as one branch sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoinStanding {
    /// The coin, `txid:vout`, as the wallet's coins name it.
    pub outpoint: String,
    pub state: CoinState,
    /// The tone `state` is shown in, so that no screen decides it.
    pub tone: BranchTone,
}

/// A wallet's policy read against the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySnapshot {
    pub kind: PolicyKind,
    pub script: ScriptKind,
    /// The external descriptor as given, or the address of a watched
    /// address.
    pub descriptor: String,
    /// The normalized semantic policy with key labels in place of
    /// keys: `or(pk(Key A),and(pk(Key B),older(52560)))`.
    pub policy: String,
    pub keys: Vec<PolicyKey>,
    /// The ways to spend in reading order: the primary paths, then the
    /// recovery, the emergency and the other ones, each from the
    /// nearest to the farthest, and as the policy writes them where
    /// that settles nothing.
    pub branches: Vec<PolicyBranch>,
    /// The tip the height locks were measured against; `None` before
    /// the first sync, when they cannot be.
    pub tip_height: Option<u32>,
    /// When the snapshot was computed, unix seconds.
    pub computed_at: u64,
    pub time_basis: TimeBasis,
    /// Number of coins the relative locks were counted over.
    pub coins: u32,
    pub has_timelocks: bool,
}

// --- analysis ------------------------------------------------------------

/// Reads a descriptor as spending branches and evaluates its timelocks.
///
/// Fails when the descriptor does not parse, when miniscript cannot
/// lift it to a policy, or when the policy lets anyone or no one spend.
/// A taproot descriptor built on the internal key BIP 341 offers as one
/// nobody holds is read through its tree alone.
pub fn analyze(input: PolicyInput<'_>) -> CoreResult<PolicySnapshot> {
    let descriptor = parse_descriptor(input.external_descriptor)?;
    let policy = lift(&descriptor)?.normalized();
    match policy {
        Policy::Trivial => {
            return Err(CoreError::Descriptor(
                "the policy lets anyone spend".to_owned(),
            ));
        }
        Policy::Unsatisfiable => {
            return Err(CoreError::Descriptor(
                "the policy lets no one spend".to_owned(),
            ));
        }
        _ => {}
    }

    let book = KeyBook::collect(&policy);
    let clock = Clock {
        tip: input.tip_height,
        moment: input.moment,
        near: input.near,
    };
    let drafts = disjuncts(&policy)
        .into_iter()
        .map(|branch| draft(&branch, &book, &input.coins, &clock))
        .collect::<CoreResult<Vec<Draft>>>()?;
    let roles = assign_roles(&drafts);
    let waits: Vec<Option<CoinWait>> = (0..drafts.len())
        .map(|index| coin_wait(&drafts, index))
        .collect();
    let mut placed: Vec<((u8, u64), PolicyBranch)> = drafts
        .into_iter()
        .zip(roles)
        .zip(waits)
        .enumerate()
        .map(|(index, ((draft, (role, label)), wait))| {
            // The roles were handed out by the same distance: a branch
            // no lock holds back is as near as can be.
            let place = (role.reading_rank(), draft.distance.unwrap_or(0));
            let branch = PolicyBranch {
                id: format!("b{index}"),
                role,
                label,
                summary: summary(&draft.condition, &book),
                spendable_now: matches!(draft.state, BranchState::SpendableNow),
                tone: draft.state.tone(input.near),
                wait,
                condition: draft.condition,
                timelocks: draft.timelocks,
                state: draft.state,
                coins: draft.coins,
            };
            (place, branch)
        })
        .collect();
    // Stable: branches that tie stay in the order the policy writes them.
    placed.sort_by_key(|(place, _)| *place);
    let branches: Vec<PolicyBranch> = placed.into_iter().map(|(_, branch)| branch).collect();

    Ok(PolicySnapshot {
        kind: kind_of(&policy),
        script: input.script,
        descriptor: input.external_descriptor.to_owned(),
        policy: render(&policy, &book),
        has_timelocks: branches.iter().any(|b| !b.timelocks.is_empty()),
        keys: book.keys,
        branches,
        tip_height: input.tip_height,
        computed_at: input.moment.now,
        time_basis: TimeBasis::WallClock,
        coins: input.coins.len() as u32,
    })
}

/// The snapshot of a watched address: no descriptor, so no keys and no
/// branches. The script type is what the address itself tells.
pub fn address_snapshot(
    address: &str,
    tip_height: Option<u32>,
    coins: u32,
    now_unix: u64,
) -> PolicySnapshot {
    PolicySnapshot {
        kind: PolicyKind::Address,
        script: script_of_address(address),
        descriptor: address.to_owned(),
        policy: "address".to_owned(),
        keys: Vec::new(),
        branches: Vec::new(),
        tip_height,
        computed_at: now_unix,
        time_basis: TimeBasis::WallClock,
        coins,
        has_timelocks: false,
    }
}

fn script_of_address(address: &str) -> ScriptKind {
    let Ok(parsed) = address.parse::<Address<NetworkUnchecked>>() else {
        return ScriptKind::Bare;
    };
    match parsed.assume_checked().address_type() {
        Some(AddressType::P2pkh) => ScriptKind::Legacy,
        Some(AddressType::P2sh) => ScriptKind::LegacyScript,
        Some(AddressType::P2wpkh) => ScriptKind::Segwit,
        Some(AddressType::P2wsh) => ScriptKind::WitnessScript,
        Some(AddressType::P2tr) => ScriptKind::Taproot,
        _ => ScriptKind::Bare,
    }
}

fn parse_descriptor(text: &str) -> CoreResult<Descriptor<DescriptorPublicKey>> {
    let invalid = |detail: String| CoreError::InvalidInput {
        kind: "descriptor",
        detail,
    };
    let descriptor = crate::input::read_descriptor(text.trim())?;
    if !descriptor.is_multipath() {
        return Ok(descriptor);
    }
    descriptor
        .into_single_descriptors()
        .map_err(|e| invalid(e.to_string()))?
        .into_iter()
        .next()
        .ok_or_else(|| invalid("multipath descriptor without a path".to_owned()))
}

/// The x-only point BIP 341 offers as an internal key nobody holds, for
/// a taproot output meant to be spent through its script tree alone. A
/// descriptor built on it has no key path to speak of: the point is
/// left out of the keys, and its branch out of the branches.
const UNSPENDABLE_INTERNAL_KEY: &str =
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

/// The semantic policy of a descriptor, a taproot one around the
/// unspendable point read through its tree alone. Such a descriptor
/// with no tree lets no one spend, and says so.
fn lift(descriptor: &Descriptor<DescriptorPublicKey>) -> CoreResult<Semantic> {
    let unreadable = |e: bdk_wallet::miniscript::Error| {
        CoreError::Descriptor(format!("the policy cannot be read: {e}"))
    };
    if let Descriptor::Tr(tr) = descriptor
        && is_unspendable(tr.internal_key())
    {
        return match tr.tap_tree() {
            Some(tree) => tree.lift().map_err(unreadable),
            None => Ok(Policy::Unsatisfiable),
        };
    }
    descriptor.lift().map_err(unreadable)
}

/// The policy of a descriptor with every key reduced to its material,
/// normalized and sorted: two descriptors that give the same keys the
/// same say, on whatever paths and in whatever order, come out equal.
/// What holds the change descriptor of a pair to the receive one, which
/// alone is read on the policy page.
pub(crate) fn policy_by_material(
    descriptor: &Descriptor<DescriptorPublicKey>,
) -> CoreResult<Policy<String>> {
    let Ok(policy) = lift(descriptor)?.translate_pk(&mut ByMaterial);
    Ok(policy.normalized().sorted())
}

/// The descriptor itself with every key reduced to its material: two
/// branches of one wallet, the same script on the same keys on other
/// paths, come out the same. What holds a pair whose policy does not
/// lift, which [`policy_by_material`] cannot compare. `None` when the
/// translation itself fails, which proves nothing alike.
pub(crate) fn descriptor_by_material(
    descriptor: &Descriptor<DescriptorPublicKey>,
) -> Option<String> {
    use bdk_wallet::miniscript::TranslatePk;
    descriptor
        .translate_pk(&mut ByMaterial)
        .ok()
        .map(|translated| translated.to_string())
}

/// Turns each key into its material, and keeps every hash as written.
struct ByMaterial;

impl Translator<DescriptorPublicKey, String, Infallible> for ByMaterial {
    fn pk(&mut self, pk: &DescriptorPublicKey) -> Result<String, Infallible> {
        Ok(material(pk))
    }
    fn sha256(
        &mut self,
        hash: &<DescriptorPublicKey as MiniscriptKey>::Sha256,
    ) -> Result<String, Infallible> {
        Ok(hash.to_string())
    }
    fn hash256(
        &mut self,
        hash: &<DescriptorPublicKey as MiniscriptKey>::Hash256,
    ) -> Result<String, Infallible> {
        Ok(hash.to_string())
    }
    fn ripemd160(
        &mut self,
        hash: &<DescriptorPublicKey as MiniscriptKey>::Ripemd160,
    ) -> Result<String, Infallible> {
        Ok(hash.to_string())
    }
    fn hash160(
        &mut self,
        hash: &<DescriptorPublicKey as MiniscriptKey>::Hash160,
    ) -> Result<String, Infallible> {
        Ok(hash.to_string())
    }
}

/// Whether a key is the BIP 341 unspendable point, whatever its form:
/// x-only, a full key of either parity, or an extended key built on the
/// point, which is how Liana writes the internal key of a vault whose
/// primary path takes several keys. A child of such an extended key is
/// the point plus a tweak anyone can compute, and nobody holds it
/// either.
fn is_unspendable(key: &DescriptorPublicKey) -> bool {
    let point = match key {
        DescriptorPublicKey::Single(single) => match single.key {
            SinglePubKey::XOnly(key) => key,
            SinglePubKey::FullKey(key) => key.inner.x_only_public_key().0,
        },
        DescriptorPublicKey::XPub(xkey) => xkey.xkey.public_key.x_only_public_key().0,
        DescriptorPublicKey::MultiXPub(xkey) => xkey.xkey.public_key.x_only_public_key().0,
    };
    point.to_string() == UNSPENDABLE_INTERNAL_KEY
}

/// The top-level alternatives: the items of an outer "or", flattened,
/// or the whole policy when it has none. The plain keys among them stay
/// together, where the first of them stands: a 1-of-n multisig, however
/// the descriptor spells it and whatever path stands beside it, is one
/// way to spend, open to any of its keys, not one way per key. The
/// normalized policy no longer tells "A or B, or C after a year" from
/// "A, or B, or C after a year", and the two spend alike.
fn disjuncts(policy: &Semantic) -> Vec<Semantic> {
    fn flatten<'p>(policy: &'p Semantic, into: &mut Vec<&'p Semantic>) {
        match policy {
            Policy::Thresh(thresh) if thresh.k() == 1 && thresh.n() > 1 && !is_multisig(policy) => {
                for sub in thresh.iter() {
                    flatten(sub.as_ref(), into);
                }
            }
            other => into.push(other),
        }
    }
    let mut alternatives = Vec::new();
    flatten(policy, &mut alternatives);
    let keys: Vec<Arc<Semantic>> = alternatives
        .iter()
        .filter(|alternative| matches!(alternative, Policy::Key(_)))
        .map(|key| Arc::new((*key).clone()))
        .collect();
    if keys.len() < 2 {
        return alternatives.into_iter().cloned().collect();
    }
    let mut group = Some(Policy::Thresh(Threshold::or_n(keys)));
    alternatives
        .into_iter()
        .filter_map(|alternative| match alternative {
            Policy::Key(_) => group.take(),
            other => Some(other.clone()),
        })
        .collect()
}

/// A threshold of plain keys, nothing else under it.
fn is_multisig(policy: &Semantic) -> bool {
    match policy {
        Policy::Thresh(thresh) => thresh
            .iter()
            .all(|sub| matches!(sub.as_ref(), Policy::Key(_))),
        _ => false,
    }
}

/// The shape of the policy of an external descriptor, without the rest
/// of the analysis: what the diagnostics say of a wallet. `None` when
/// the descriptor does not lift to a policy.
pub(crate) fn policy_kind(external_descriptor: &str) -> Option<PolicyKind> {
    let descriptor = parse_descriptor(external_descriptor).ok()?;
    Some(kind_of(&lift(&descriptor).ok()?.normalized()))
}

/// The shape of a policy. A threshold that names one key twice, on two
/// paths, is no plain multisig: "2 of 3" with Key A counted twice is
/// Key A alone, plus anyone.
fn kind_of(policy: &Semantic) -> PolicyKind {
    match policy {
        Policy::Key(_) => PolicyKind::SingleKey,
        Policy::Thresh(thresh) if is_multisig(policy) => {
            let mut seen = Vec::with_capacity(thresh.n());
            for sub in thresh.iter() {
                if let Policy::Key(pk) = sub.as_ref() {
                    let material = material(pk);
                    if seen.contains(&material) {
                        return PolicyKind::Miniscript;
                    }
                    seen.push(material);
                }
            }
            PolicyKind::Multisig
        }
        _ => PolicyKind::Miniscript,
    }
}

/// Pre-order visit of every node.
fn walk<'p>(policy: &'p Semantic, visit: &mut impl FnMut(&'p Semantic)) {
    visit(policy);
    if let Policy::Thresh(thresh) = policy {
        for sub in thresh.iter() {
            walk(sub.as_ref(), visit);
        }
    }
}

// --- keys ----------------------------------------------------------------

/// The keys of a policy, in order of first appearance, one entry per
/// distinct key material whatever its derivation path.
struct KeyBook {
    keys: Vec<PolicyKey>,
    index: HashMap<String, usize>,
}

impl KeyBook {
    fn collect(policy: &Semantic) -> KeyBook {
        let mut book = KeyBook {
            keys: Vec::new(),
            index: HashMap::new(),
        };
        walk(policy, &mut |node| {
            if let Policy::Key(pk) = node {
                let material = material(pk);
                if !book.index.contains_key(&material) {
                    let index = book.keys.len();
                    book.keys.push(describe_key(index, pk, &material));
                    book.index.insert(material, index);
                }
            }
        });
        book
    }

    fn key_of(&self, pk: &DescriptorPublicKey) -> &PolicyKey {
        &self.keys[self.index[&material(pk)]]
    }

    fn label_by_id<'a>(&'a self, id: &'a str) -> &'a str {
        self.keys
            .iter()
            .find(|key| key.id == id)
            .map_or(id, |key| key.label.as_str())
    }
}

/// The key as written, without origin, path or wildcard: what makes two
/// occurrences the same key.
fn material(pk: &DescriptorPublicKey) -> String {
    match pk {
        DescriptorPublicKey::XPub(xkey) => xkey.xkey.to_string(),
        DescriptorPublicKey::MultiXPub(xkey) => xkey.xkey.to_string(),
        DescriptorPublicKey::Single(single) => match single.key {
            SinglePubKey::FullKey(key) => key.to_string(),
            SinglePubKey::XOnly(key) => key.to_string(),
        },
    }
}

fn describe_key(index: usize, pk: &DescriptorPublicKey, material: &str) -> PolicyKey {
    let origin = match pk {
        DescriptorPublicKey::XPub(xkey) => xkey.origin.as_ref(),
        DescriptorPublicKey::MultiXPub(xkey) => xkey.origin.as_ref(),
        DescriptorPublicKey::Single(single) => single.origin.as_ref(),
    };
    PolicyKey {
        id: format!("k{index}"),
        label: format!("Key {}", letter(index)),
        fingerprint: Some(pk.master_fingerprint().to_string()),
        origin_path: origin.map(|(_, path)| {
            let path = path.to_string();
            if path.is_empty() {
                "m".to_owned()
            } else {
                format!("m/{path}")
            }
        }),
        key_short: shorten(material),
    }
}

/// `A` through `Z`, then the position itself: `27`, `28`...
fn letter(index: usize) -> String {
    match u8::try_from(index) {
        Ok(index) if index < 26 => char::from(b'A' + index).to_string(),
        _ => (index + 1).to_string(),
    }
}

fn shorten(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= 14 {
        return text.to_owned();
    }
    let head: String = chars[..8].iter().collect();
    let tail: String = chars[chars.len() - 6..].iter().collect();
    format!("{head}\u{2026}{tail}")
}

// --- conditions ----------------------------------------------------------

fn condition(policy: &Semantic, book: &KeyBook) -> CoreResult<Condition> {
    Ok(match policy {
        Policy::Key(pk) => Condition::Key {
            key_id: book.key_of(pk).id.clone(),
        },
        Policy::After(lock) => Condition::After {
            lock: absolute(*lock),
        },
        Policy::Older(lock) => Condition::Older {
            lock: relative(*lock),
        },
        Policy::Sha256(_) => preimage("sha256"),
        Policy::Hash256(_) => preimage("hash256"),
        Policy::Ripemd160(_) => preimage("ripemd160"),
        Policy::Hash160(_) => preimage("hash160"),
        Policy::Thresh(thresh) => Condition::Thresh {
            k: thresh.k() as u32,
            n: thresh.n() as u32,
            items: thresh
                .iter()
                .map(|sub| condition(sub.as_ref(), book))
                .collect::<CoreResult<Vec<Condition>>>()?,
        },
        Policy::Trivial | Policy::Unsatisfiable => {
            return Err(CoreError::Internal(
                "a normalized policy still holds a constant".to_owned(),
            ));
        }
    })
}

fn preimage(hash: &str) -> Condition {
    Condition::Preimage {
        hash: hash.to_owned(),
    }
}

fn absolute(lock: AbsLockTime) -> AbsoluteLock {
    let value = lock.to_consensus_u32();
    if lock.is_block_height() {
        AbsoluteLock::Height { height: value }
    } else {
        AbsoluteLock::Time {
            unix: u64::from(value),
        }
    }
}

fn relative(lock: RelLockTime) -> RelativeLock {
    let value = lock.to_consensus_u32() & SEQUENCE_VALUE_MASK;
    if lock.is_height_locked() {
        RelativeLock::Blocks { blocks: value }
    } else {
        RelativeLock::Seconds {
            seconds: u64::from(value) * RELATIVE_TIME_UNIT,
        }
    }
}

/// The policy in miniscript's own policy language, keys replaced by
/// their labels.
fn render(policy: &Semantic, book: &KeyBook) -> String {
    match policy {
        Policy::Unsatisfiable => "UNSATISFIABLE".to_owned(),
        Policy::Trivial => "TRIVIAL".to_owned(),
        Policy::Key(pk) => format!("pk({})", book.key_of(pk).label),
        Policy::After(lock) => format!("after({})", lock.to_consensus_u32()),
        Policy::Older(lock) => format!("older({})", lock.to_consensus_u32()),
        Policy::Sha256(hash) => format!("sha256({hash})"),
        Policy::Hash256(hash) => format!("hash256({hash})"),
        Policy::Ripemd160(hash) => format!("ripemd160({hash})"),
        Policy::Hash160(hash) => format!("hash160({hash})"),
        Policy::Thresh(thresh) => {
            let items: Vec<String> = thresh
                .iter()
                .map(|sub| render(sub.as_ref(), book))
                .collect();
            let items = items.join(",");
            if thresh.k() == thresh.n() {
                format!("and({items})")
            } else if thresh.k() == 1 {
                format!("or({items})")
            } else {
                format!("thresh({},{items})", thresh.k())
            }
        }
    }
}

// --- timelocks -----------------------------------------------------------

/// The chain as the analysis sees it: the tip, `None` before the first
/// sync, the time it is read at, and how near is near.
struct Clock {
    tip: Option<u32>,
    moment: Moment,
    near: Nearness,
}

#[derive(Clone, Copy)]
enum Lock {
    Absolute(AbsoluteLock),
    Relative(RelativeLock),
}

impl Lock {
    fn reference(self) -> TimelockRef {
        match self {
            Lock::Absolute(lock) => TimelockRef::Absolute { lock },
            Lock::Relative(lock) => TimelockRef::Relative { lock },
        }
    }

    /// Roughly how far off the lock is, in seconds, to rank branches:
    /// an absolute lock by its distance from the tip or the clock, a
    /// relative one by its full duration.
    fn magnitude(self, clock: &Clock) -> u64 {
        match self {
            // Before the first sync, from a tip of zero: a rank among
            // locks, never a figure shown.
            Lock::Absolute(AbsoluteLock::Height { height }) => {
                u64::from(height.saturating_sub(clock.tip.unwrap_or(0))) * BLOCK_SECONDS
            }
            Lock::Absolute(AbsoluteLock::Time { unix }) => unix.saturating_sub(clock.moment.now),
            Lock::Relative(lock) => lock.seconds(),
        }
    }
}

impl Remaining {
    /// So many blocks past the tip. The count is the chain's, as of that
    /// tip; the time left is less by the blocks mined since. No block was
    /// seen to open the lock: one is always left.
    fn blocks(blocks: u32, moment: &Moment) -> Remaining {
        let mined = moment.now.saturating_sub(moment.tip_at) / BLOCK_SECONDS;
        let seconds = u64::from(blocks).saturating_sub(mined).max(1) * BLOCK_SECONDS;
        Remaining {
            remaining_blocks: Some(blocks),
            remaining_seconds: Some(seconds),
            unlocks_at_unix: Some(moment.now.saturating_add(seconds)),
        }
    }

    /// So many seconds past the time the chain has reached, less those
    /// gone by since. It was not seen past them: one is always left.
    fn seconds(seconds: u64, unlocks_at: u64, moment: &Moment) -> Remaining {
        let since = moment.now.saturating_sub(moment.reached);
        Remaining {
            remaining_blocks: None,
            remaining_seconds: Some(seconds.saturating_sub(since).max(1)),
            unlocks_at_unix: Some(unlocks_at),
        }
    }

    /// Pending once close, imminent in the last stretch; neutral further
    /// off, or when the distance is not known.
    fn tone(&self, near: Nearness) -> BranchTone {
        match self.remaining_seconds {
            Some(seconds) if near.imminent.is_some_and(|limit| seconds < limit) => {
                BranchTone::Imminent
            }
            Some(seconds) if seconds < near.close => BranchTone::Pending,
            _ => BranchTone::Neutral,
        }
    }

    /// Known figures rank by their seconds, an unknown one after them.
    /// Long after the last sync, several locks can be down to the one
    /// block that is always left: the blocks past the tip tell them apart.
    fn rank(&self) -> (u8, u64, u32) {
        match self.remaining_seconds {
            Some(seconds) => (0, seconds, self.remaining_blocks.unwrap_or(0)),
            None => (1, 0, 0),
        }
    }

    fn sooner(self, other: Remaining) -> Remaining {
        if other.rank() < self.rank() {
            other
        } else {
            self
        }
    }
}

impl AbsoluteLock {
    /// What still separates the chain from this lock; `None` once the
    /// lock is behind it.
    fn remaining(self, clock: &Clock) -> Option<Remaining> {
        match self {
            AbsoluteLock::Height { height } => {
                // Before the first sync the distance is unknown, not
                // the whole height.
                let Some(tip) = clock.tip else {
                    return Some(Remaining::default());
                };
                // A transaction locked to height H is final in block
                // H + 1 and later. With the tip at H, the next block
                // can carry the spend: the lock is open at the tip.
                if tip >= height {
                    return None;
                }
                Some(Remaining::blocks(height - tip, &clock.moment))
            }
            AbsoluteLock::Time { unix } => {
                // Judged against the last block; the chain's median
                // time lags it by an hour or so.
                if clock.moment.reached >= unix {
                    return None;
                }
                Some(Remaining::seconds(
                    unix - clock.moment.reached,
                    unix,
                    &clock.moment,
                ))
            }
        }
    }
}

impl RelativeLock {
    /// The whole wait, in seconds, blocks at ten minutes each.
    fn seconds(self) -> u64 {
        match self {
            RelativeLock::Blocks { blocks } => u64::from(blocks) * BLOCK_SECONDS,
            RelativeLock::Seconds { seconds } => seconds,
        }
    }

    /// Where one coin stands against this lock. Unconfirmed, or without
    /// the timestamp a time lock needs, the coin is waiting: its count
    /// has not started.
    fn on_coin(self, coin: &Coin, clock: &Clock) -> CoinState {
        let Some(height) = coin.height else {
            return CoinState::Waiting;
        };
        match self {
            RelativeLock::Blocks { blocks } => {
                // No coin exists before the first sync; asked about one
                // all the same, its count is unknown.
                let Some(tip) = clock.tip else {
                    return CoinState::Locked {
                        until: Remaining::default(),
                    };
                };
                // A coin confirmed at height h has waited tip - h + 1
                // blocks by the next block, the first one a spend could
                // land in.
                let waited = tip.saturating_sub(height).saturating_add(1);
                if waited >= blocks {
                    CoinState::Unlocked
                } else {
                    CoinState::Locked {
                        until: Remaining::blocks(blocks - waited, &clock.moment),
                    }
                }
            }
            RelativeLock::Seconds { seconds } => {
                let Some(since) = coin.timestamp else {
                    return CoinState::Waiting;
                };
                let waited = clock.moment.reached.saturating_sub(since);
                if waited >= seconds {
                    CoinState::Unlocked
                } else {
                    // `since` is a server's block time: a date no block
                    // has yet unlocks at the end of time, not in 1970.
                    CoinState::Locked {
                        until: Remaining::seconds(
                            seconds - waited,
                            since.saturating_add(seconds),
                            &clock.moment,
                        ),
                    }
                }
            }
        }
    }
}

/// Coins sorted into unlocked, waiting and locked, with the locked one
/// that opens first.
#[derive(Default)]
struct Tally {
    unlocked: u32,
    waiting: u32,
    locked: u32,
    next: Option<Remaining>,
}

impl Tally {
    fn add(&mut self, state: CoinState) {
        match state {
            CoinState::Unlocked => self.unlocked += 1,
            CoinState::Waiting => self.waiting += 1,
            CoinState::Locked { until } => {
                self.locked += 1;
                self.next = Some(match self.next {
                    Some(next) => next.sooner(until),
                    None => until,
                });
            }
        }
    }
}

fn lock_state(lock: Lock, coins: &[Coin], clock: &Clock) -> LockState {
    match lock {
        Lock::Absolute(lock) => match lock.remaining(clock) {
            None => LockState::Unlocked,
            Some(until) => LockState::Locked { until },
        },
        Lock::Relative(lock) => {
            if coins.is_empty() {
                return match lock {
                    RelativeLock::Blocks { blocks } => LockState::NoCoins {
                        blocks: Some(blocks),
                        seconds: None,
                    },
                    RelativeLock::Seconds { seconds } => LockState::NoCoins {
                        blocks: None,
                        seconds: Some(seconds),
                    },
                };
            }
            let mut tally = Tally::default();
            for coin in coins {
                tally.add(lock.on_coin(coin, clock));
            }
            LockState::PerCoin {
                unlocked: tally.unlocked,
                waiting: tally.waiting,
                locked: tally.locked,
                next: tally.next,
            }
        }
    }
}

// --- evaluation ----------------------------------------------------------

/// When a condition can be met, as far as the analysis can tell, from
/// the soonest to the never. A threshold is met with the k-th soonest
/// of its items, so the order is the whole rule.
#[derive(Debug, Clone, Copy)]
enum Estimate {
    /// Met now.
    Open,
    /// Met later, by this much. With it, the whole wait of the lock that
    /// decides, in seconds, when that one counts from a coin.
    Later(Remaining, Option<u64>),
    /// A relative lock on a coin not confirmed yet: the count has not
    /// started, and the figure is anyone's guess.
    Waiting,
    /// A relative lock with no coin to count from.
    NoCoins,
    /// A hash preimage: nothing the chain or the coins can tell.
    Never,
}

impl Estimate {
    fn rank(self) -> (u8, u64, u32) {
        match self {
            Estimate::Open => (0, 0, 0),
            Estimate::Later(remaining, _) => {
                let (unknown, seconds, blocks) = remaining.rank();
                (1 + unknown, seconds, blocks)
            }
            Estimate::Waiting => (3, 0, 0),
            Estimate::NoCoins => (4, 0, 0),
            Estimate::Never => (5, 0, 0),
        }
    }
}

impl PartialEq for Estimate {
    fn eq(&self, other: &Self) -> bool {
        self.rank() == other.rank()
    }
}

impl Eq for Estimate {}

impl PartialOrd for Estimate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Estimate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank())
    }
}

/// A condition folded to one value, by the rule every reading of a
/// branch follows: a threshold takes the k-th smallest of its items, so
/// an "and" answers with its last item, an "or" with its first, and
/// `thresh(3, A, B, older(N1), older(N2))` with the nearer of its two
/// locks once the keys are counted. `leaf` values the leaves, in the
/// order the policy names them.
fn fold<T: Ord + Copy>(condition: &Condition, leaf: &mut impl FnMut(&Condition) -> T) -> T {
    let Condition::Thresh { k, items, .. } = condition else {
        return leaf(condition);
    };
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        values.push(fold(item, leaf));
    }
    values.sort();
    let index = (*k as usize)
        .saturating_sub(1)
        .min(values.len().saturating_sub(1));
    // Miniscript writes no empty threshold; met with one all the same,
    // the leaf function answers for it.
    values
        .get(index)
        .copied()
        .unwrap_or_else(|| leaf(condition))
}

/// How a reading of a branch values the locks it meets.
enum Lens<'a> {
    /// Absolute locks against the clock; relative ones as given, there
    /// being no coin to count them from.
    NoCoin(Estimate),
    /// Absolute locks against the clock; relative ones on this coin.
    Coin(&'a Coin),
}

/// What `condition` still needs before it can be met, seen through
/// `lens`.
fn estimate(condition: &Condition, lens: &Lens<'_>, clock: &Clock) -> Estimate {
    fold(condition, &mut |leaf| {
        let lock = match leaf {
            Condition::Key { .. } => return Estimate::Open,
            Condition::Preimage { .. } => return Estimate::Never,
            // An empty threshold asks for nothing.
            Condition::Thresh { .. } => return Estimate::Open,
            Condition::After { lock } => Lock::Absolute(*lock),
            Condition::Older { lock } => Lock::Relative(*lock),
        };
        match (lens, lock) {
            (_, Lock::Absolute(lock)) => match lock.remaining(clock) {
                None => Estimate::Open,
                Some(remaining) => Estimate::Later(remaining, None),
            },
            (Lens::NoCoin(estimate), Lock::Relative(_)) => *estimate,
            (Lens::Coin(coin), Lock::Relative(lock)) => match lock.on_coin(coin, clock) {
                CoinState::Unlocked => Estimate::Open,
                CoinState::Waiting => Estimate::Waiting,
                CoinState::Locked { until } => Estimate::Later(until, Some(lock.seconds())),
            },
        }
    })
}

/// Where one coin stands on a branch's condition: the branch read with
/// its relative locks counted on that coin alone.
fn coin_state(condition: &Condition, coin: &Coin, clock: &Clock) -> CoinState {
    match estimate(condition, &Lens::Coin(coin), clock) {
        Estimate::Open => CoinState::Unlocked,
        Estimate::Later(until, _) => CoinState::Locked { until },
        // A preimage branch gets no reading per coin (see `draft`), and
        // a reading over a coin never values a lock as `NoCoins`: left
        // is the count that has not started.
        Estimate::Waiting | Estimate::NoCoins | Estimate::Never => CoinState::Waiting,
    }
}

/// The locks of a condition, in the order the policy names them: the
/// order [`holds_back`] counts positions in.
fn collect_locks(condition: &Condition, into: &mut Vec<Lock>) {
    match condition {
        Condition::After { lock } => into.push(Lock::Absolute(*lock)),
        Condition::Older { lock } => into.push(Lock::Relative(*lock)),
        Condition::Thresh { items, .. } => {
            for item in items {
                collect_locks(item, into);
            }
        }
        Condition::Key { .. } | Condition::Preimage { .. } => {}
    }
}

/// What a condition comes to with every key at hand, chain aside.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// Met by the keys alone.
    Met,
    /// Never met, whatever the locks and preimages say.
    Unmet,
    /// Met or not, depending on its locks and preimages.
    Turns,
}

fn shape(condition: &Condition) -> Shape {
    match condition {
        Condition::Key { .. } => Shape::Met,
        Condition::After { .. } | Condition::Older { .. } | Condition::Preimage { .. } => {
            Shape::Turns
        }
        // Miniscript writes no empty threshold; one asks for nothing.
        Condition::Thresh { items, .. } if items.is_empty() => Shape::Met,
        Condition::Thresh { k, items, .. } => {
            let shapes: Vec<Shape> = items.iter().map(shape).collect();
            let met = shapes.iter().filter(|s| **s == Shape::Met).count();
            let turns = shapes.iter().filter(|s| **s == Shape::Turns).count();
            let k = *k as usize;
            if met >= k {
                Shape::Met
            } else if met + turns < k {
                Shape::Unmet
            } else {
                Shape::Turns
            }
        }
    }
}

/// Whether the lock at `position` holds the branch back: whether, every
/// key at hand, some way of meeting the branch turns on that lock, the
/// other locks and preimages met or not. Two locks an "and" needs both
/// hold it back, each of them; a lock under a threshold the keys meet
/// without it is listed, but never holds the branch back.
///
/// Each lock is a leaf of its own, so the question is asked on the way
/// down: at every threshold above the lock, the other items have to be
/// able to make up exactly one less than the threshold asks.
fn holds_back(condition: &Condition, position: usize) -> bool {
    fn down(condition: &Condition, position: usize, seen: &mut usize) -> Option<bool> {
        match condition {
            Condition::After { .. } | Condition::Older { .. } => {
                let found = *seen == position;
                *seen += 1;
                found.then_some(true)
            }
            Condition::Key { .. } | Condition::Preimage { .. } => None,
            Condition::Thresh { k, items, .. } => {
                for (index, item) in items.iter().enumerate() {
                    let Some(below) = down(item, position, seen) else {
                        continue;
                    };
                    let (mut met, mut turns) = (0usize, 0usize);
                    for (other, item) in items.iter().enumerate() {
                        match shape(item) {
                            _ if other == index => {}
                            Shape::Met => met += 1,
                            Shape::Turns => turns += 1,
                            Shape::Unmet => {}
                        }
                    }
                    let needed = (*k as usize).saturating_sub(1);
                    return Some(below && met <= needed && needed <= met + turns);
                }
                None
            }
        }
    }
    down(condition, position, &mut 0).unwrap_or(false)
}

fn has_key(condition: &Condition) -> bool {
    match condition {
        Condition::Key { .. } => true,
        Condition::Thresh { items, .. } => items.iter().any(has_key),
        Condition::After { .. } | Condition::Older { .. } | Condition::Preimage { .. } => false,
    }
}

/// How far off a branch is, in seconds, its thresholds' rule applied to
/// the distance of each lock: a rank for the roles, not a figure to
/// show.
fn distance(condition: &Condition, clock: &Clock) -> u64 {
    fold(condition, &mut |leaf| match leaf {
        Condition::Key { .. } | Condition::Thresh { .. } => 0,
        Condition::After { lock } => Lock::Absolute(*lock).magnitude(clock),
        Condition::Older { lock } => Lock::Relative(*lock).magnitude(clock),
        Condition::Preimage { .. } => u64::MAX,
    })
}

/// The state of a branch: what its condition still needs, the coins
/// counted where they have a say. `coins` is where each coin stands on
/// the branch, as [`coin_state`] reads it.
fn branch_state(condition: &Condition, coins: &[CoinState], clock: &Clock) -> BranchState {
    // Two readings with no coin, the relative locks taken as the worst
    // they can be, then as the best. Every coin falls between the two,
    // so when they agree the coins have no say and the answer is theirs.
    let worst = estimate(condition, &Lens::NoCoin(Estimate::NoCoins), clock);
    let best = estimate(condition, &Lens::NoCoin(Estimate::Open), clock);
    match worst {
        Estimate::Never => return BranchState::NeedsPreimage,
        Estimate::Open => return BranchState::SpendableNow,
        Estimate::Later(until, _) if best == worst => return BranchState::Locked { until },
        _ => {}
    }
    if coins.is_empty() {
        return BranchState::NoCoins;
    }
    let mut tally = Tally::default();
    for coin in coins {
        tally.add(*coin);
    }
    BranchState::PerCoin {
        unlocked: tally.unlocked,
        waiting: tally.waiting,
        locked: tally.locked,
        next: tally.next,
    }
}

// --- branches ------------------------------------------------------------

struct Draft {
    condition: Condition,
    timelocks: Vec<Timelock>,
    state: BranchState,
    coins: Vec<CoinStanding>,
    has_key: bool,
    /// How far off the branch is, in seconds, when a lock holds it
    /// back; `None` when none does.
    distance: Option<u64>,
    /// The coin that opens first, by its place, and the whole wait of
    /// the lock it opens with, when that one counts from the coin.
    next: Option<(usize, u64)>,
}

impl Draft {
    /// Whether whoever holds the keys of this path can spend the coin at
    /// `index` now.
    fn spends_now(&self, index: usize) -> bool {
        let open = match self.coins.get(index) {
            Some(coin) => coin.state == CoinState::Unlocked,
            None => matches!(self.state, BranchState::SpendableNow),
        };
        self.has_key && open
    }
}

/// The wait of the first coin the draft at `index` opens for, and
/// whether another path can move that coin today.
fn coin_wait(drafts: &[Draft], index: usize) -> Option<CoinWait> {
    let (coin, total_seconds) = drafts[index].next?;
    let restartable = drafts
        .iter()
        .enumerate()
        .any(|(other, draft)| other != index && draft.spends_now(coin));
    Some(CoinWait {
        total_seconds,
        restartable,
    })
}

/// The coin behind the `next` of a branch, and the whole wait that ends
/// then. Which one it is stays the count's to say: `states` is where
/// each of `coins` stands, as the count read them.
fn next_coin(
    condition: &Condition,
    coins: &[Coin],
    states: &[CoinState],
    next: Remaining,
    clock: &Clock,
) -> Option<(usize, u64)> {
    next.remaining_seconds?;
    let index = states
        .iter()
        .position(|state| *state == CoinState::Locked { until: next })?;
    match estimate(condition, &Lens::Coin(coins.get(index)?), clock) {
        Estimate::Later(_, wait) => Some((index, wait?)),
        _ => None,
    }
}

fn draft(policy: &Semantic, book: &KeyBook, coins: &[Coin], clock: &Clock) -> CoreResult<Draft> {
    let condition = condition(policy, book)?;
    let mut locks = Vec::new();
    collect_locks(&condition, &mut locks);
    let timelocks: Vec<Timelock> = locks
        .iter()
        .enumerate()
        .map(|(position, lock)| Timelock {
            lock: lock.reference(),
            required: holds_back(&condition, position),
            state: lock_state(*lock, coins, clock),
        })
        .collect();
    let distance = timelocks
        .iter()
        .any(|lock| lock.required)
        .then(|| distance(&condition, clock));
    // With no lock, every coin stands where the branch does: nothing to
    // read coin by coin, and the coins have no say in its state either.
    let per_coin: Vec<CoinState> = if timelocks.is_empty() {
        Vec::new()
    } else {
        coins
            .iter()
            .map(|coin| coin_state(&condition, coin, clock))
            .collect()
    };
    let state = branch_state(&condition, &per_coin, clock);
    let next = match state {
        BranchState::PerCoin {
            next: Some(next), ..
        } => next_coin(&condition, coins, &per_coin, next, clock),
        _ => None,
    };
    let standings = match state {
        BranchState::NeedsPreimage => Vec::new(),
        _ => coins
            .iter()
            .zip(per_coin)
            .map(|(coin, state)| CoinStanding {
                outpoint: coin.outpoint.clone(),
                tone: state.tone(clock.near),
                state,
            })
            .collect(),
    };
    Ok(Draft {
        next,
        state,
        coins: standings,
        has_key: has_key(&condition),
        timelocks,
        distance,
        condition,
    })
}

/// Roles and labels, one per draft, in the drafts' order.
///
/// Branches no lock holds back are primary. Those a lock holds back
/// rank by how far off they are: the nearest is the recovery path, the
/// next the emergency one, the rest "Recovery 3" and on. When every
/// path waits, the nearest one is the wallet's only way to spend: it is
/// the primary path, and the ranks shift down by one. A branch with no
/// key, or one that needs a hash preimage, is set apart as "other".
fn assign_roles(drafts: &[Draft]) -> Vec<(BranchRole, String)> {
    let mut roles: Vec<Option<(BranchRole, String)>> = vec![None; drafts.len()];
    let mut primaries = 0usize;
    let mut others = 0usize;
    let mut timed: Vec<(usize, u64)> = Vec::new();
    for (index, draft) in drafts.iter().enumerate() {
        if !draft.has_key || matches!(draft.state, BranchState::NeedsPreimage) {
            others += 1;
            roles[index] = Some((BranchRole::Other, numbered("Other", others)));
        } else if let Some(distance) = draft.distance {
            timed.push((index, distance));
        } else {
            roles[index] = Some((BranchRole::Primary, lettered("Primary", primaries)));
            primaries += 1;
        }
    }
    timed.sort_by_key(|(_, distance)| *distance);
    let mut timed = timed.into_iter().map(|(index, _)| index);
    if primaries == 0
        && let Some(index) = timed.next()
    {
        roles[index] = Some((BranchRole::Primary, "Primary".to_owned()));
    }
    for (rank, index) in timed.enumerate() {
        roles[index] = Some(match rank {
            0 => (BranchRole::Recovery, "Recovery".to_owned()),
            1 => (BranchRole::Emergency, "Emergency".to_owned()),
            rank => (BranchRole::Other, numbered("Recovery", rank + 1)),
        });
    }
    roles
        .into_iter()
        .map(|role| role.expect("every branch was given a role"))
        .collect()
}

impl BranchRole {
    /// Where a role reads on the page: the everyday path first, then
    /// the others in the order they come into play.
    fn reading_rank(self) -> u8 {
        match self {
            BranchRole::Primary => 0,
            BranchRole::Recovery => 1,
            BranchRole::Emergency => 2,
            BranchRole::Other => 3,
        }
    }
}

/// `Primary`, then `Primary B`, `Primary C`...
fn lettered(base: &str, index: usize) -> String {
    if index == 0 {
        base.to_owned()
    } else {
        format!("{base} {}", letter(index))
    }
}

/// `Other`, then `Other 2`, `Other 3`...
fn numbered(base: &str, count: usize) -> String {
    if count <= 1 {
        base.to_owned()
    } else {
        format!("{base} {count}")
    }
}

// --- wording -------------------------------------------------------------

/// One sentence for a branch: who, then the absolute locks, then the
/// relative ones. "Key B, once a coin has waited 52,560 blocks". The
/// phrases come in lower case and the sentence is capitalized once,
/// here, so that a group inside it reads as part of it: "Key A and any
/// 2 of 3 keys".
fn summary(condition: &Condition, book: &KeyBook) -> String {
    let parts: Vec<&Condition> = match condition {
        Condition::Thresh { k, n, items } if k == n => items.iter().collect(),
        other => vec![other],
    };
    let mut keys: Vec<&str> = Vec::new();
    let mut groups: Vec<String> = Vec::new();
    let mut preimages: Vec<String> = Vec::new();
    let mut afters: Vec<String> = Vec::new();
    let mut olders: Vec<String> = Vec::new();
    for part in parts {
        match part {
            Condition::Key { key_id } => keys.push(book.label_by_id(key_id)),
            Condition::Thresh { .. } => groups.push(group_phrase(part, book)),
            Condition::Preimage { hash } => preimages.push(preimage_phrase(hash)),
            Condition::After { lock } => afters.push(after_clause(*lock)),
            Condition::Older { lock } => olders.push(older_clause(*lock)),
        }
    }

    let mut subjects: Vec<String> = Vec::new();
    if !keys.is_empty() {
        subjects.push(counted_list(&keys));
    }
    subjects.extend(groups);
    subjects.extend(preimages);
    let mut text = if subjects.is_empty() {
        "No key".to_owned()
    } else {
        capitalize(&join_and(subjects))
    };
    if !afters.is_empty() {
        text.push(' ');
        text.push_str(&join_and(afters));
    }
    if !olders.is_empty() {
        text.push_str(", ");
        text.push_str(&join_and(olders));
    }
    text
}

/// A threshold as a noun phrase, in lower case but for the key labels:
/// "any 2 of 3 keys", "Keys A and B", "either Key B or a coin having
/// waited 100 blocks", "any 2 of: Key A, Key B, a coin having waited
/// 100 blocks".
fn group_phrase(condition: &Condition, book: &KeyBook) -> String {
    let Condition::Thresh { k, n, items } = condition else {
        return noun(condition, book);
    };
    let all_keys = items
        .iter()
        .all(|item| matches!(item, Condition::Key { .. }));
    if all_keys {
        let labels: Vec<&str> = items
            .iter()
            .filter_map(|item| match item {
                Condition::Key { key_id } => Some(book.label_by_id(key_id)),
                _ => None,
            })
            .collect();
        if k == n {
            return counted_list(&labels);
        }
        let group = if *k == 1 {
            format!("any of {n} keys")
        } else {
            format!("any {k} of {n} keys")
        };
        return match repeats(&labels) {
            Some(repeats) => format!("{group}, {repeats}"),
            None => group,
        };
    }
    let nouns: Vec<String> = items.iter().map(|item| noun(item, book)).collect();
    if k == n {
        join_and(nouns)
    } else if *k == 1 {
        format!("either {}", join_or(nouns))
    } else {
        format!("any {k} of: {}", nouns.join(", "))
    }
}

/// A condition as a noun phrase, for use inside a list.
fn noun(condition: &Condition, book: &KeyBook) -> String {
    match condition {
        Condition::Key { key_id } => book.label_by_id(key_id).to_owned(),
        Condition::Thresh { .. } => group_phrase(condition, book),
        Condition::Preimage { hash } => preimage_phrase(hash),
        Condition::After {
            lock: AbsoluteLock::Height { height },
        } => format!("block {} reached", digits(u64::from(*height))),
        Condition::After {
            lock: AbsoluteLock::Time { unix },
        } => format!("{} reached", date(*unix)),
        Condition::Older {
            lock: RelativeLock::Blocks { blocks },
        } => format!("a coin having waited {}", blocks_phrase(*blocks)),
        Condition::Older {
            lock: RelativeLock::Seconds { seconds },
        } => format!("a coin having waited {}", seconds_phrase(*seconds)),
    }
}

fn preimage_phrase(hash: &str) -> String {
    format!("the preimage of a {hash} hash")
}

fn after_clause(lock: AbsoluteLock) -> String {
    match lock {
        AbsoluteLock::Height { height } => format!("after block {}", digits(u64::from(height))),
        AbsoluteLock::Time { unix } => format!("after {}", date(unix)),
    }
}

fn older_clause(lock: RelativeLock) -> String {
    match lock {
        RelativeLock::Blocks { blocks } => {
            format!("once a coin has waited {}", blocks_phrase(blocks))
        }
        RelativeLock::Seconds { seconds } => {
            format!("once a coin has waited {}", seconds_phrase(seconds))
        }
    }
}

/// "Key A", "Keys A and B", "Keys A, B and C".
fn key_list(labels: &[&str]) -> String {
    let letters: Vec<String> = labels
        .iter()
        .map(|label| label.strip_prefix("Key ").unwrap_or(label).to_owned())
        .collect();
    match letters.as_slice() {
        [] => "No key".to_owned(),
        [only] => format!("Key {only}"),
        _ => format!("Keys {}", join_and(letters)),
    }
}

/// The keys of an "and", each named once, then the ones it names more
/// than once: "Keys A and B, Key A counted twice". The same extended
/// key on two paths is two keys to miniscript and one person to the
/// user, who would otherwise read two letters where one signs twice.
fn counted_list(labels: &[&str]) -> String {
    let mut distinct: Vec<&str> = Vec::with_capacity(labels.len());
    for label in labels {
        if !distinct.contains(label) {
            distinct.push(label);
        }
    }
    let list = key_list(&distinct);
    match repeats(labels) {
        Some(_) if distinct.len() == 1 => format!("{list}, counted {}", times(labels.len())),
        Some(repeats) => format!("{list}, {repeats}"),
        None => list,
    }
}

/// The keys a list names more than once, and how often: "Key A counted
/// twice and Key C counted 3 times". `None` when each comes once.
fn repeats(labels: &[&str]) -> Option<String> {
    let mut counted: Vec<(&str, usize)> = Vec::new();
    for label in labels {
        match counted.iter_mut().find(|(seen, _)| seen == label) {
            Some((_, count)) => *count += 1,
            None => counted.push((label, 1)),
        }
    }
    let phrases: Vec<String> = counted
        .into_iter()
        .filter(|(_, count)| *count > 1)
        .map(|(label, count)| format!("{label} counted {}", times(count)))
        .collect();
    (!phrases.is_empty()).then(|| join_and(phrases))
}

/// "twice", then "3 times", "4 times"...
fn times(count: usize) -> String {
    if count == 2 {
        "twice".to_owned()
    } else {
        format!("{count} times")
    }
}

/// "a", "a and b", "a, b and c".
fn join_and(items: Vec<String>) -> String {
    join_with(items, "and")
}

/// "a", "a or b", "a, b or c".
fn join_or(items: Vec<String>) -> String {
    join_with(items, "or")
}

fn join_with(items: Vec<String>, conjunction: &str) -> String {
    match items.len() {
        0 => String::new(),
        1 => items.into_iter().next().unwrap_or_default(),
        n => {
            let (head, last) = items.split_at(n - 1);
            format!("{} {conjunction} {}", head.join(", "), last[0])
        }
    }
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn blocks_phrase(blocks: u32) -> String {
    if blocks == 1 {
        "1 block".to_owned()
    } else {
        format!("{} blocks", digits(u64::from(blocks)))
    }
}

/// A duration in the largest round unit that still reads true: exact
/// days or hours when they divide, "about" otherwise, seconds below an
/// hour.
fn seconds_phrase(seconds: u64) -> String {
    const HOUR: u64 = 3_600;
    const DAY: u64 = 24 * HOUR;
    let unit = |amount: u64, name: &str, exact: bool| {
        let plural = if amount == 1 { "" } else { "s" };
        let about = if exact { "" } else { "about " };
        format!("{about}{} {name}{plural}", digits(amount))
    };
    if seconds >= DAY {
        unit(
            (seconds + DAY / 2) / DAY,
            "day",
            seconds.is_multiple_of(DAY),
        )
    } else if seconds >= HOUR {
        unit(
            (seconds + HOUR / 2) / HOUR,
            "hour",
            seconds.is_multiple_of(HOUR),
        )
    } else {
        unit(seconds, "second", true)
    }
}

/// Thousands separated by commas: 52,560.
fn digits(value: u64) -> String {
    let raw = value.to_string();
    let mut out = String::with_capacity(raw.len() + raw.len() / 3);
    for (index, digit) in raw.chars().enumerate() {
        if index > 0 && (raw.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// A unix time as a civil date, `2030-03-17`, UTC.
fn date(unix: u64) -> String {
    let (year, month, day) = crate::format::civil_date(unix);
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    // BIP-32 test vectors: public keys anyone can look up, no funds
    // behind them.
    const A: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    const B: &str = "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw";
    const C: &str = "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ";
    const D: &str = "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5";
    /// The signet fixture the manager tests use, origin included.
    const TPUB: &str = "[9a6a2580/84'/1'/0']tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks";

    const TIP: u32 = 800_000;
    const NOW: u64 = 1_750_000_000;
    /// The threshold of thirty days alone, with no last stretch: the
    /// tests of the steps say theirs.
    const CLOSE: Nearness = Nearness {
        close: 30 * 86_400,
        imminent: None,
    };

    fn liana() -> String {
        format!("wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),older(52560))))")
    }

    fn coin(outpoint: &str, height: Option<u32>, timestamp: Option<u64>) -> Coin {
        Coin {
            outpoint: outpoint.to_owned(),
            value_sats: 100_000,
            height,
            timestamp,
        }
    }

    fn analyze_with(descriptor: &str, script: ScriptKind, coins: Vec<Coin>) -> PolicySnapshot {
        analyze(PolicyInput {
            external_descriptor: descriptor,
            script,
            coins,
            tip_height: Some(TIP),
            moment: Moment::at(NOW),
            near: CLOSE,
        })
        .expect("policy")
    }

    /// What each branch of `snapshot` is called, in their order.
    fn roles(snapshot: &PolicySnapshot) -> Vec<(BranchRole, &str, &str)> {
        snapshot
            .branches
            .iter()
            .map(|b| (b.role, b.label.as_str(), b.summary.as_str()))
            .collect()
    }

    fn wsh(descriptor: &str, coins: Vec<Coin>) -> PolicySnapshot {
        analyze_with(descriptor, ScriptKind::WitnessScript, coins)
    }

    #[test]
    fn a_single_key_is_one_open_branch() {
        let descriptor = format!("wpkh({TPUB}/0/*)");
        let snapshot = analyze_with(&descriptor, ScriptKind::Segwit, Vec::new());
        assert_eq!(snapshot.kind, PolicyKind::SingleKey);
        assert_eq!(snapshot.script, ScriptKind::Segwit);
        assert_eq!(snapshot.descriptor, descriptor);
        assert_eq!(snapshot.policy, "pk(Key A)");
        assert!(!snapshot.has_timelocks);
        assert_eq!(snapshot.coins, 0);
        assert_eq!(snapshot.tip_height, Some(TIP));
        assert_eq!(snapshot.computed_at, NOW);
        assert_eq!(snapshot.time_basis, TimeBasis::WallClock);

        assert_eq!(
            snapshot.keys,
            vec![PolicyKey {
                id: "k0".into(),
                label: "Key A".into(),
                fingerprint: Some("9a6a2580".into()),
                origin_path: Some("m/84'/1'/0'".into()),
                key_short: "tpubDDnG\u{2026}so9Kks".into(),
            }]
        );
        assert_eq!(snapshot.branches.len(), 1);
        let branch = &snapshot.branches[0];
        assert_eq!(branch.id, "b0");
        assert_eq!(branch.role, BranchRole::Primary);
        assert_eq!(branch.label, "Primary");
        assert_eq!(branch.summary, "Key A");
        assert_eq!(
            branch.condition,
            Condition::Key {
                key_id: "k0".into()
            }
        );
        assert!(branch.timelocks.is_empty());
        assert_eq!(branch.state, BranchState::SpendableNow);
        assert!(branch.spendable_now);
        assert_eq!(branch.tone, BranchTone::Confirmed);
    }

    #[test]
    fn a_sorted_multisig_is_any_k_of_n() {
        let snapshot = wsh(
            &format!("wsh(sortedmulti(2,{A}/0/*,{B}/0/*,{C}/0/*))"),
            Vec::new(),
        );
        assert_eq!(snapshot.kind, PolicyKind::Multisig);
        assert_eq!(snapshot.keys.len(), 3);
        assert_eq!(snapshot.keys[2].label, "Key C");
        assert_eq!(snapshot.policy, "thresh(2,pk(Key A),pk(Key B),pk(Key C))");
        assert_eq!(snapshot.branches.len(), 1);
        let branch = &snapshot.branches[0];
        assert_eq!(branch.summary, "Any 2 of 3 keys");
        assert_eq!(branch.role, BranchRole::Primary);
        assert!(branch.spendable_now);
        assert_eq!(branch.tone, BranchTone::Confirmed);
        assert_eq!(
            branch.condition,
            Condition::Thresh {
                k: 2,
                n: 3,
                items: vec![
                    Condition::Key {
                        key_id: "k0".into()
                    },
                    Condition::Key {
                        key_id: "k1".into()
                    },
                    Condition::Key {
                        key_id: "k2".into()
                    },
                ],
            }
        );
    }

    #[test]
    fn a_one_of_n_multisig_is_one_branch() {
        let snapshot = wsh(
            &format!("wsh(sortedmulti(1,{A}/0/*,{B}/0/*,{C}/0/*))"),
            Vec::new(),
        );
        assert_eq!(snapshot.kind, PolicyKind::Multisig);
        assert_eq!(snapshot.policy, "or(pk(Key A),pk(Key B),pk(Key C))");
        assert_eq!(snapshot.branches.len(), 1, "one way to spend, any key");
        let branch = &snapshot.branches[0];
        assert_eq!(branch.summary, "Any of 3 keys");
        assert_eq!(branch.role, BranchRole::Primary);
        assert_eq!(branch.label, "Primary");
        assert!(branch.spendable_now);
        assert_eq!(
            branch.condition,
            Condition::Thresh {
                k: 1,
                n: 3,
                items: vec![
                    Condition::Key {
                        key_id: "k0".into()
                    },
                    Condition::Key {
                        key_id: "k1".into()
                    },
                    Condition::Key {
                        key_id: "k2".into()
                    },
                ],
            }
        );

        // A taproot tree of single keys around a single internal key
        // says the same thing, and reads the same.
        let descriptor = format!("tr({A}/0/*,{{pk({B}/0/*),pk({C}/0/*)}})");
        let snapshot = analyze_with(&descriptor, ScriptKind::Taproot, Vec::new());
        assert_eq!(snapshot.kind, PolicyKind::Multisig);
        assert_eq!(snapshot.policy, "or(pk(Key A),pk(Key B),pk(Key C))");
        assert_eq!(snapshot.branches.len(), 1);
        assert_eq!(snapshot.branches[0].summary, "Any of 3 keys");
        assert!(snapshot.branches[0].spendable_now);
    }

    /// Two everyday keys, either of them, and a third after a year: the
    /// normalized policy holds three alternatives, and the two keys are
    /// still one way to spend.
    #[test]
    fn a_one_of_n_beside_a_timed_path_stays_one_branch() {
        let descriptor =
            format!("wsh(or_d(multi(1,{A}/0/*,{B}/0/*),and_v(v:pkh({C}/0/*),older(52560))))");
        let snapshot = wsh(&descriptor, Vec::new());
        let roles = roles(&snapshot);
        assert_eq!(
            roles,
            vec![
                (BranchRole::Primary, "Primary", "Any of 2 keys"),
                (
                    BranchRole::Recovery,
                    "Recovery",
                    "Key C, once a coin has waited 52,560 blocks"
                ),
            ]
        );
        assert!(snapshot.branches[0].spendable_now);
    }

    #[test]
    fn a_recovery_path_counts_per_coin() {
        let snapshot = wsh(
            &liana(),
            vec![
                // Waited 100,001 blocks: long open.
                coin("aa:0", Some(700_000), Some(NOW - 60_000_000)),
                // Waited 10,001 blocks: 42,559 to go, the nearest.
                coin("bb:0", Some(790_000), Some(NOW - 6_000_000)),
                // Confirmed in the block before the tip: waited 2.
                coin("cc:1", Some(799_999), Some(NOW - 600)),
            ],
        );
        assert_eq!(snapshot.kind, PolicyKind::Miniscript);
        assert!(snapshot.has_timelocks);
        assert_eq!(snapshot.coins, 3);
        assert_eq!(snapshot.policy, "or(pk(Key A),and(pk(Key B),older(52560)))");
        assert_eq!(snapshot.keys.len(), 2);
        assert_eq!(snapshot.keys[0].fingerprint, Some("3442193e".into()));
        assert_eq!(snapshot.keys[0].origin_path, None);

        let [primary, recovery] = snapshot.branches.as_slice() else {
            panic!("two branches, got {:?}", snapshot.branches);
        };
        assert_eq!(primary.role, BranchRole::Primary);
        assert_eq!(primary.summary, "Key A");
        assert!(primary.spendable_now);
        assert_eq!(primary.tone, BranchTone::Confirmed);

        assert_eq!(recovery.role, BranchRole::Recovery);
        assert_eq!(recovery.label, "Recovery");
        assert_eq!(
            recovery.summary,
            "Key B, once a coin has waited 52,560 blocks"
        );
        assert!(!recovery.spendable_now);
        let next = Remaining {
            remaining_blocks: Some(42_559),
            remaining_seconds: Some(42_559 * 600),
            unlocks_at_unix: Some(NOW + 42_559 * 600),
        };
        assert_eq!(
            recovery.state,
            BranchState::PerCoin {
                unlocked: 1,
                waiting: 0,
                locked: 2,
                next: Some(next),
            }
        );
        // 42,559 blocks to go: far off, so neutral.
        assert_eq!(recovery.tone, BranchTone::Neutral);
        assert_eq!(recovery.timelocks.len(), 1);
        let lock = &recovery.timelocks[0];
        assert!(lock.required);
        assert_eq!(
            lock.lock,
            TimelockRef::Relative {
                lock: RelativeLock::Blocks { blocks: 52_560 }
            }
        );
        assert_eq!(
            lock.state,
            LockState::PerCoin {
                unlocked: 1,
                waiting: 0,
                locked: 2,
                next: Some(next),
            }
        );
    }

    #[test]
    fn an_unconfirmed_coin_is_waiting() {
        let snapshot = wsh(&liana(), vec![coin("aa:0", None, None)]);
        assert_eq!(
            snapshot.branches[1].state,
            BranchState::PerCoin {
                unlocked: 0,
                waiting: 1,
                locked: 0,
                next: None,
            }
        );
    }

    /// One coin of a branch's `coins`: outpoint, state, tone.
    type Standing<'a> = (&'a str, CoinState, BranchTone);

    /// What `coins` of a branch says, outpoint by outpoint.
    fn standings(branch: &PolicyBranch) -> Vec<Standing<'_>> {
        branch
            .coins
            .iter()
            .map(|coin| (coin.outpoint.as_str(), coin.state, coin.tone))
            .collect()
    }

    fn locked(blocks: u32) -> CoinState {
        CoinState::Locked {
            until: Remaining::blocks(blocks, &Moment::at(NOW)),
        }
    }

    #[test]
    fn each_coin_has_its_own_recovery_delay() {
        let snapshot = wsh(
            &liana(),
            vec![
                // Waited 100,001 blocks: open.
                coin("aa:0", Some(700_000), Some(NOW - 60_000_000)),
                // Waited 10,001 blocks: 42,559 to go.
                coin("bb:0", Some(790_000), Some(NOW - 6_000_000)),
                // Waited 52,001 blocks: 559 to go, under thirty days.
                coin("cc:0", Some(748_000), Some(NOW - 31_200_000)),
                // Waited exactly 52,560 blocks by the next one: open.
                coin("dd:0", Some(747_441), Some(NOW - 31_535_400)),
                // In the mempool: the count has not started.
                coin("ee:0", None, None),
            ],
        );
        let [primary, recovery] = snapshot.branches.as_slice() else {
            panic!("two branches, got {:?}", snapshot.branches);
        };
        assert!(primary.coins.is_empty(), "no lock, nothing per coin");
        assert_eq!(
            standings(recovery),
            vec![
                ("aa:0", CoinState::Unlocked, BranchTone::Confirmed),
                ("bb:0", locked(42_559), BranchTone::Neutral),
                ("cc:0", locked(559), BranchTone::Pending),
                ("dd:0", CoinState::Unlocked, BranchTone::Confirmed),
                ("ee:0", CoinState::Waiting, BranchTone::Neutral),
            ]
        );
        // The figure of the whole wallet is its nearest coin's.
        assert_eq!(
            recovery.state,
            BranchState::PerCoin {
                unlocked: 2,
                waiting: 1,
                locked: 2,
                next: Some(Remaining::blocks(559, &Moment::at(NOW))),
            }
        );
    }

    #[test]
    fn each_recovery_path_reads_every_coin() {
        let descriptor = format!(
            "wsh(or_d(multi(2,{A}/0/*,{B}/0/*),or_i(and_v(v:pkh({C}/0/*),older(52560)),or_i(and_v(v:pkh({D}/0/*),older(26280)),and_v(v:multi(2,{C}/1/*,{D}/1/*),older(4320))))))"
        );
        let snapshot = wsh(
            &descriptor,
            vec![
                coin("aa:0", Some(740_000), None),
                coin("bb:0", Some(796_000), None),
                coin("cc:0", None, None),
            ],
        );
        let read: Vec<(&str, Vec<Standing<'_>>)> = snapshot
            .branches
            .iter()
            .map(|branch| (branch.label.as_str(), standings(branch)))
            .collect();
        assert_eq!(
            read,
            vec![
                ("Primary", vec![]),
                (
                    "Recovery",
                    vec![
                        ("aa:0", CoinState::Unlocked, BranchTone::Confirmed),
                        ("bb:0", locked(319), BranchTone::Pending),
                        ("cc:0", CoinState::Waiting, BranchTone::Neutral),
                    ]
                ),
                (
                    "Emergency",
                    vec![
                        ("aa:0", CoinState::Unlocked, BranchTone::Confirmed),
                        ("bb:0", locked(22_279), BranchTone::Neutral),
                        ("cc:0", CoinState::Waiting, BranchTone::Neutral),
                    ]
                ),
                (
                    "Recovery 3",
                    vec![
                        ("aa:0", CoinState::Unlocked, BranchTone::Confirmed),
                        ("bb:0", locked(48_559), BranchTone::Neutral),
                        ("cc:0", CoinState::Waiting, BranchTone::Neutral),
                    ]
                ),
            ]
        );
    }

    #[test]
    fn an_absolute_lock_holds_every_coin_alike() {
        // Block 801,432: 1,432 blocks off, under thirty days, whatever
        // the coin.
        let descriptor = format!("wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),after(801432))))");
        let snapshot = wsh(
            &descriptor,
            vec![coin("aa:0", Some(700_000), None), coin("bb:0", None, None)],
        );
        let recovery = &snapshot.branches[1];
        assert_eq!(
            recovery.state,
            BranchState::Locked {
                until: Remaining::blocks(1_432, &Moment::at(NOW))
            }
        );
        assert_eq!(
            standings(recovery),
            vec![
                ("aa:0", locked(1_432), BranchTone::Pending),
                ("bb:0", locked(1_432), BranchTone::Pending),
            ]
        );
    }

    #[test]
    fn before_the_first_sync_a_coin_has_no_measure() {
        let snapshot = analyze(PolicyInput {
            external_descriptor: &liana(),
            script: ScriptKind::WitnessScript,
            coins: vec![coin("aa:0", Some(790_000), None)],
            tip_height: None,
            moment: Moment::at(NOW),
            near: CLOSE,
        })
        .expect("policy");
        assert_eq!(
            standings(&snapshot.branches[1]),
            vec![(
                "aa:0",
                CoinState::Locked {
                    until: Remaining::default()
                },
                BranchTone::Neutral
            )]
        );
    }

    #[test]
    fn a_branch_no_coin_has_a_say_in_lists_none() {
        let hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let descriptor = format!(
            "wsh(or_d(pk({A}/0/*),and_v(v:pk({B}/0/*),and_v(v:sha256({hash}),older(144)))))"
        );
        let snapshot = wsh(&descriptor, vec![coin("aa:0", Some(700_000), None)]);
        let secret = &snapshot.branches[1];
        assert_eq!(secret.state, BranchState::NeedsPreimage);
        assert!(secret.coins.is_empty(), "a secret, not the coin, decides");

        let empty = wsh(&liana(), Vec::new());
        assert!(empty.branches.iter().all(|branch| branch.coins.is_empty()));
    }

    #[test]
    fn no_coins_leaves_a_relative_lock_uncounted() {
        let snapshot = wsh(&liana(), Vec::new());
        let recovery = &snapshot.branches[1];
        assert_eq!(recovery.state, BranchState::NoCoins);
        assert_eq!(
            recovery.timelocks[0].state,
            LockState::NoCoins {
                blocks: Some(52_560),
                seconds: None,
            }
        );
        assert!(snapshot.branches[0].spendable_now, "keys need no coin");
    }

    /// The one path of a wallet is its primary one, though it waits: its
    /// lock is part of it, and it stays locked until then.
    #[test]
    fn the_only_way_to_spend_is_primary_even_when_it_waits() {
        let descriptor = format!("wsh(and_v(v:pk({A}/0/*),after(900000)))");
        let snapshot = wsh(&descriptor, Vec::new());
        assert_eq!(
            roles(&snapshot),
            [(BranchRole::Primary, "Primary", "Key A after block 900,000")]
        );
        let branch = &snapshot.branches[0];
        assert_eq!(branch.timelocks.len(), 1);
        assert!(branch.timelocks[0].required);
        assert!(matches!(branch.state, BranchState::Locked { .. }));
    }

    /// A wallet whose every path waits still has a way to spend: the
    /// nearest one is its primary path, lock and all.
    #[test]
    fn without_a_free_path_the_nearest_lock_leads() {
        // Longest first: the nearest lock must lead whatever the text says.
        let descriptor = format!(
            "wsh(or_i(and_v(v:pk({A}/0/*),older(52560)),and_v(v:pk({B}/0/*),older(4320))))"
        );
        let snapshot = wsh(&descriptor, Vec::new());
        let roles = roles(&snapshot);
        assert_eq!(
            roles,
            vec![
                (
                    BranchRole::Primary,
                    "Primary",
                    "Key B, once a coin has waited 4,320 blocks"
                ),
                (
                    BranchRole::Recovery,
                    "Recovery",
                    "Key A, once a coin has waited 52,560 blocks"
                ),
            ]
        );
        assert!(!snapshot.branches[0].spendable_now, "primary, yet it waits");
    }

    /// Several recovery paths, written farthest first: the snapshot
    /// lists them as a person reads them, each with the tone of where
    /// it stands.
    #[test]
    fn several_recovery_paths_come_in_reading_order() {
        let descriptor = format!(
            "wsh(or_d(multi(2,{A}/0/*,{B}/0/*),or_i(and_v(v:pkh({C}/0/*),older(52560)),or_i(and_v(v:pkh({D}/0/*),older(26280)),and_v(v:multi(2,{C}/1/*,{D}/1/*),older(4320))))))"
        );
        let snapshot = wsh(
            &descriptor,
            vec![
                // Waited 60,001 blocks: past every lock.
                coin("aa:0", Some(740_000), None),
                // Waited 4,001 blocks: 319 to go on the nearest lock.
                coin("bb:0", Some(796_000), None),
                // Not in a block yet.
                coin("cc:0", None, None),
            ],
        );
        let read: Vec<(&str, BranchRole, &str, BranchTone)> = snapshot
            .branches
            .iter()
            .map(|b| (b.id.as_str(), b.role, b.label.as_str(), b.tone))
            .collect();
        assert_eq!(
            read,
            vec![
                ("b0", BranchRole::Primary, "Primary", BranchTone::Confirmed),
                ("b3", BranchRole::Recovery, "Recovery", BranchTone::Pending),
                (
                    "b2",
                    BranchRole::Emergency,
                    "Emergency",
                    BranchTone::Neutral
                ),
                ("b1", BranchRole::Other, "Recovery 3", BranchTone::Neutral),
            ]
        );
        let per_coin = |left: u32| BranchState::PerCoin {
            unlocked: 1,
            waiting: 1,
            locked: 1,
            next: Some(Remaining::blocks(left, &Moment::at(NOW))),
        };
        let states: Vec<(&str, &BranchState)> = snapshot
            .branches
            .iter()
            .map(|b| (b.summary.as_str(), &b.state))
            .collect();
        assert_eq!(
            states,
            vec![
                ("Keys A and B", &BranchState::SpendableNow),
                (
                    "Keys C and D, once a coin has waited 4,320 blocks",
                    &per_coin(319)
                ),
                (
                    "Key D, once a coin has waited 26,280 blocks",
                    &per_coin(22_279)
                ),
                (
                    "Key C, once a coin has waited 52,560 blocks",
                    &per_coin(48_559)
                ),
            ]
        );
    }

    /// Absolute locks read nearest first too, a date and a height alike:
    /// a height ten days off before a date years away.
    #[test]
    fn absolute_locks_come_nearest_first() {
        let descriptor = format!(
            "wsh(or_d(pk({A}/0/*),or_i(and_v(v:pkh({B}/0/*),after(1899979200)),and_v(v:pkh({C}/0/*),after(801432)))))"
        );
        let snapshot = wsh(&descriptor, vec![coin("aa:0", Some(799_000), None)]);
        let read: Vec<(&str, &str, &str, BranchTone)> = snapshot
            .branches
            .iter()
            .map(|b| (b.id.as_str(), b.label.as_str(), b.summary.as_str(), b.tone))
            .collect();
        assert_eq!(
            read,
            vec![
                ("b0", "Primary", "Key A", BranchTone::Confirmed),
                (
                    "b2",
                    "Recovery",
                    "Key C after block 801,432",
                    BranchTone::Pending
                ),
                (
                    "b1",
                    "Emergency",
                    "Key B after 2030-03-17",
                    BranchTone::Neutral
                ),
            ]
        );
        assert_eq!(
            snapshot.branches[1].state,
            BranchState::Locked {
                until: Remaining::blocks(1_432, &Moment::at(NOW))
            }
        );
    }

    /// A branch turns pending under thirty days, not at them, whatever
    /// counts the wait: the blocks to a height, a coin's own wait, or
    /// the clock.
    #[test]
    fn a_branch_is_pending_under_thirty_days() {
        // 4,320 blocks are thirty days to the minute.
        let height = |left: u32| {
            let descriptor = format!(
                "wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),after({}))))",
                TIP + left
            );
            wsh(&descriptor, Vec::new()).branches[1].tone
        };
        assert_eq!(height(4_320), BranchTone::Neutral);
        assert_eq!(height(4_319), BranchTone::Pending);
        assert_eq!(height(1), BranchTone::Pending);

        // A coin confirmed at height h has waited TIP - h + 1 blocks.
        let coin_left = |left: u32| {
            let confirmed = TIP + 1 + left - 52_560;
            let snapshot = wsh(&liana(), vec![coin("aa:0", Some(confirmed), None)]);
            let recovery = &snapshot.branches[1];
            assert_eq!(
                recovery.state,
                BranchState::PerCoin {
                    unlocked: 0,
                    waiting: 0,
                    locked: 1,
                    next: Some(Remaining::blocks(left, &Moment::at(NOW))),
                }
            );
            recovery.tone
        };
        assert_eq!(coin_left(4_320), BranchTone::Neutral);
        assert_eq!(coin_left(4_319), BranchTone::Pending);

        // A date, against the clock.
        let clock = |left: u64| {
            let descriptor = format!(
                "wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),after({}))))",
                NOW + left
            );
            wsh(&descriptor, Vec::new()).branches[1].tone
        };
        assert_eq!(clock(30 * 86_400), BranchTone::Neutral);
        assert_eq!(clock(30 * 86_400 - 1), BranchTone::Pending);
    }

    /// The last stretch has a tone of its own, crossed under it as the
    /// threshold is, on the branch and on each of its coins.
    #[test]
    fn a_branch_is_imminent_in_its_last_stretch() {
        let near = Nearness {
            close: 30 * 86_400,
            imminent: Some(7 * 86_400),
        };
        let tone = |left: u32| {
            let confirmed = TIP + 1 + left - 52_560;
            let snapshot = analyze(PolicyInput {
                external_descriptor: &liana(),
                script: ScriptKind::WitnessScript,
                coins: vec![coin("aa:0", Some(confirmed), None)],
                tip_height: Some(TIP),
                moment: Moment::at(NOW),
                near,
            })
            .unwrap();
            let recovery = &snapshot.branches[1];
            assert_eq!(recovery.coins[0].tone, recovery.tone);
            recovery.tone
        };
        assert_eq!(tone(4_320), BranchTone::Neutral);
        assert_eq!(tone(4_319), BranchTone::Pending);
        // 1,008 blocks are a week.
        assert_eq!(tone(1_008), BranchTone::Pending);
        assert_eq!(tone(1_007), BranchTone::Imminent);
        assert_eq!(tone(1), BranchTone::Imminent);
    }

    /// The wait of a branch is that of the lock its next coin opens
    /// with, whatever other lock stands beside it; a fixed height has
    /// none.
    #[test]
    fn the_wait_is_that_of_the_lock_the_next_coin_opens_with() {
        const MONTH: u32 = 4_320;
        const YEAR: u32 = 52_560;
        // Blocks waited by the coin, then the wait of the second path.
        let wait = |locks: &str, waited: u32| {
            let descriptor = format!("wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),{locks})))");
            let mined = coin("aa:0", Some(TIP + 1 - waited), None);
            wsh(&descriptor, vec![mined]).branches[1]
                .wait
                .map(|wait| wait.total_seconds / 600)
        };
        assert_eq!(wait(&format!("older({YEAR})"), 100), Some(52_560));
        // Both are needed: the later of the two decides.
        let both = |height: u32| format!("and_v(v:older({MONTH}),after({height}))");
        assert_eq!(
            wait(&both(TIP + 100), 100),
            Some(4_320),
            "the coin's own wait ends last"
        );
        assert_eq!(wait(&both(TIP + 5_000), 100), None, "the height does");
        assert_eq!(
            wait(&both(TIP + 100), MONTH),
            None,
            "the coin is done waiting, and the height still holds it"
        );
        // Either is enough: the sooner of the two decides.
        let either = |height: u32| format!("or_i(older({YEAR}),after({height}))");
        assert_eq!(wait(&either(TIP + 60_000), 100), Some(52_560));
        assert_eq!(wait(&either(TIP + 100), 100), None);
        // Nothing left to wait for.
        assert_eq!(wait(&format!("older({MONTH})"), MONTH), None);
    }

    /// Moving a coin starts its wait over only if some path can move it
    /// today.
    #[test]
    fn a_wait_starts_over_when_another_path_can_spend_the_coin() {
        let restartable = |descriptor: &str, waited: u32| {
            let mined = coin("aa:0", Some(TIP + 1 - waited), None);
            let snapshot = wsh(descriptor, vec![mined]);
            snapshot
                .branches
                .iter()
                .filter_map(|branch| branch.wait)
                .map(|wait| wait.restartable)
                .collect::<Vec<bool>>()
        };
        assert_eq!(restartable(&liana(), 100), [true]);
        // The only way to spend is the one that waits.
        let alone = format!("wsh(and_v(v:pk({A}/0/*),older(1000)))");
        assert_eq!(restartable(&alone, 100), [false]);
        // Both paths wait; once the first opens for the coin, it can
        // start the second one over.
        let two = format!(
            "wsh(or_i(and_v(v:pkh({A}/0/*),older(1000)),and_v(v:pkh({B}/0/*),older(52560))))"
        );
        assert_eq!(restartable(&two, 100), [false, false]);
        assert_eq!(restartable(&two, 1_000), [true]);
    }

    /// Every state has its tone: confirmed when the branch, or every
    /// coin under it, is open; neutral when nothing says how near it is.
    #[test]
    fn every_branch_state_has_a_tone() {
        let tone = |coins: Vec<Coin>| {
            let snapshot = wsh(&liana(), coins);
            assert_eq!(snapshot.branches[0].tone, BranchTone::Confirmed);
            (
                snapshot.branches[1].state.clone(),
                snapshot.branches[1].tone,
            )
        };
        let old = || coin("aa:0", Some(700_000), None);
        let pending = || coin("bb:0", None, None);
        assert_eq!(
            tone(vec![old(), coin("cc:0", Some(740_000), None)]),
            (
                BranchState::PerCoin {
                    unlocked: 2,
                    waiting: 0,
                    locked: 0,
                    next: None,
                },
                BranchTone::Confirmed
            ),
            "every coin past the lock"
        );
        assert_eq!(
            tone(vec![old(), pending()]).1,
            BranchTone::Neutral,
            "a coin whose count has not started"
        );
        assert_eq!(tone(vec![pending()]).1, BranchTone::Neutral);
        assert_eq!(
            tone(Vec::new()),
            (BranchState::NoCoins, BranchTone::Neutral)
        );
        // Far off, the nearest coin as much as the others.
        assert_eq!(
            tone(vec![old(), coin("dd:0", Some(790_000), None)]).1,
            BranchTone::Neutral
        );

        let hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let secret = wsh(
            &format!("wsh(or_d(pk({A}/0/*),and_v(v:pk({B}/0/*),sha256({hash}))))"),
            Vec::new(),
        );
        assert_eq!(secret.branches[1].state, BranchState::NeedsPreimage);
        assert_eq!(secret.branches[1].tone, BranchTone::Neutral);

        // With no tip, a lock of unknown distance is no nearer than any.
        let unsynced = analyze(PolicyInput {
            external_descriptor: &format!("wsh(and_v(v:pk({A}/0/*),after(800001)))"),
            script: ScriptKind::WitnessScript,
            coins: Vec::new(),
            tip_height: None,
            moment: Moment::at(NOW),
            near: CLOSE,
        })
        .unwrap();
        assert_eq!(
            unsynced.branches[0].state,
            BranchState::Locked {
                until: Remaining::default()
            }
        );
        assert_eq!(unsynced.branches[0].tone, BranchTone::Neutral);
        let unsynced = analyze(PolicyInput {
            external_descriptor: &liana(),
            script: ScriptKind::WitnessScript,
            coins: vec![old()],
            tip_height: None,
            moment: Moment::at(NOW),
            near: CLOSE,
        })
        .unwrap();
        assert_eq!(unsynced.branches[1].tone, BranchTone::Neutral);
    }

    #[test]
    fn an_absolute_height_lock_opens_at_the_tip() {
        let descriptor = format!("wsh(and_v(v:pk({A}/0/*),after(900000)))");
        let locked = analyze(PolicyInput {
            external_descriptor: &descriptor,
            script: ScriptKind::WitnessScript,
            coins: Vec::new(),
            tip_height: Some(899_999),
            moment: Moment::at(NOW),
            near: CLOSE,
        })
        .unwrap();
        let branch = &locked.branches[0];
        assert_eq!(branch.summary, "Key A after block 900,000");
        assert_eq!(branch.role, BranchRole::Primary);
        assert_eq!(
            branch.state,
            BranchState::Locked {
                until: Remaining {
                    remaining_blocks: Some(1),
                    remaining_seconds: Some(600),
                    unlocks_at_unix: Some(NOW + 600),
                }
            }
        );
        assert_eq!(
            branch.timelocks[0].state,
            LockState::Locked {
                until: Remaining {
                    remaining_blocks: Some(1),
                    remaining_seconds: Some(600),
                    unlocks_at_unix: Some(NOW + 600),
                }
            }
        );
        // The lock's remaining time is one value, as the branch's is.
        let json = serde_json::to_string(&branch.timelocks[0]).unwrap();
        assert!(
            json.contains(
                r#""state":{"kind":"locked","until":{"remaining_blocks":1,"remaining_seconds":600,"unlocks_at_unix":1750000600}}"#
            ),
            "{json}"
        );
        assert_eq!(
            branch.condition,
            Condition::Thresh {
                k: 2,
                n: 2,
                items: vec![
                    Condition::Key {
                        key_id: "k0".into()
                    },
                    Condition::After {
                        lock: AbsoluteLock::Height { height: 900_000 }
                    },
                ],
            }
        );

        // At the tip itself the next block can carry the spend.
        let open = analyze(PolicyInput {
            external_descriptor: &descriptor,
            script: ScriptKind::WitnessScript,
            coins: Vec::new(),
            tip_height: Some(900_000),
            moment: Moment::at(NOW),
            near: CLOSE,
        })
        .unwrap();
        assert_eq!(open.branches[0].state, BranchState::SpendableNow);
        assert_eq!(open.branches[0].timelocks[0].state, LockState::Unlocked);
    }

    #[test]
    fn an_absolute_time_lock_reads_the_clock() {
        let unix = 1_900_000_000u64;
        let descriptor = format!("wsh(and_v(v:pk({A}/0/*),after({unix})))");
        let snapshot = wsh(&descriptor, Vec::new());
        let branch = &snapshot.branches[0];
        assert_eq!(branch.summary, "Key A after 2030-03-17");
        assert_eq!(
            branch.state,
            BranchState::Locked {
                until: Remaining {
                    remaining_blocks: None,
                    remaining_seconds: Some(unix - NOW),
                    unlocks_at_unix: Some(unix),
                }
            }
        );
        assert_eq!(
            branch.timelocks[0].lock,
            TimelockRef::Absolute {
                lock: AbsoluteLock::Time { unix }
            }
        );

        let later = analyze(PolicyInput {
            external_descriptor: &descriptor,
            script: ScriptKind::WitnessScript,
            coins: Vec::new(),
            tip_height: Some(TIP),
            moment: Moment::at(unix),
            near: CLOSE,
        })
        .unwrap();
        assert!(later.branches[0].spendable_now);
    }

    #[test]
    fn a_time_based_relative_lock_counts_seconds() {
        // Bit 22 set: 100 units of 512 seconds.
        let sequence = (1u32 << 22) | 100;
        let descriptor = format!("wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),older({sequence}))))");
        let snapshot = wsh(
            &descriptor,
            vec![
                coin("aa:0", Some(TIP - 10), Some(NOW - 20_000)),
                coin("bb:0", Some(TIP - 10), None),
                coin("cc:0", Some(TIP - 10), Some(NOW - 60_000)),
            ],
        );
        assert!(snapshot.policy.contains("older(4194404)"));
        let recovery = &snapshot.branches[1];
        assert_eq!(
            recovery.summary,
            "Key B, once a coin has waited about 14 hours"
        );
        assert_eq!(
            recovery.timelocks[0].lock,
            TimelockRef::Relative {
                lock: RelativeLock::Seconds { seconds: 51_200 }
            }
        );
        assert_eq!(
            recovery.state,
            BranchState::PerCoin {
                unlocked: 1,
                waiting: 1,
                locked: 1,
                next: Some(Remaining {
                    remaining_blocks: None,
                    remaining_seconds: Some(31_200),
                    unlocks_at_unix: Some(NOW - 20_000 + 51_200),
                }),
            }
        );
    }

    /// A coin's time is a server's block time, and one past any clock
    /// still reads as locked, until the end of time rather than 1970.
    #[test]
    fn a_coin_dated_past_any_clock_stays_locked() {
        let sequence = (1u32 << 22) | 100;
        let descriptor = format!("wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),older({sequence}))))");
        let snapshot = wsh(
            &descriptor,
            vec![coin("aa:0", Some(TIP - 10), Some(u64::MAX))],
        );
        assert_eq!(
            snapshot.branches[1].state,
            BranchState::PerCoin {
                unlocked: 0,
                waiting: 0,
                locked: 1,
                next: Some(Remaining {
                    remaining_blocks: None,
                    remaining_seconds: Some(51_200),
                    unlocks_at_unix: Some(u64::MAX),
                }),
            }
        );
    }

    /// The key path and a leaf of a single key are any of two keys: one
    /// way to spend, beside the timed leaf.
    #[test]
    fn a_taproot_tree_reads_as_its_ways_to_spend() {
        let descriptor = format!("tr({A}/0/*,{{and_v(v:pk({B}/0/*),older(144)),pk({C}/0/*)}})");
        let snapshot = analyze_with(&descriptor, ScriptKind::Taproot, Vec::new());
        assert_eq!(snapshot.kind, PolicyKind::Miniscript);
        assert_eq!(snapshot.script, ScriptKind::Taproot);
        assert_eq!(
            snapshot.policy,
            "or(pk(Key A),and(pk(Key B),older(144)),pk(Key C))"
        );
        let roles = roles(&snapshot);
        assert_eq!(
            roles,
            vec![
                (BranchRole::Primary, "Primary", "Any of 2 keys"),
                (
                    BranchRole::Recovery,
                    "Recovery",
                    "Key B, once a coin has waited 144 blocks"
                ),
            ]
        );
        assert_eq!(
            snapshot.branches[0].condition,
            Condition::Thresh {
                k: 1,
                n: 2,
                items: vec![
                    Condition::Key {
                        key_id: "k0".into()
                    },
                    Condition::Key {
                        key_id: "k2".into()
                    },
                ],
            }
        );
        // Keys without an origin still carry their own fingerprint.
        assert_eq!(snapshot.keys[0].fingerprint, Some("3442193e".into()));
        assert_eq!(snapshot.keys[1].fingerprint, Some("5c1bd648".into()));
        assert_eq!(snapshot.keys[0].origin_path, None);
    }

    /// A taproot output meant to be spent through its tree alone names
    /// the BIP 341 point nobody holds as its internal key: it is no key
    /// of the wallet, and no way to spend.
    #[test]
    fn the_unspendable_internal_key_is_left_out() {
        let descriptor = format!(
            "tr({UNSPENDABLE_INTERNAL_KEY},{{pk({B}/0/*),and_v(v:pk({C}/0/*),older(144))}})"
        );
        let snapshot = analyze_with(&descriptor, ScriptKind::Taproot, Vec::new());
        assert_eq!(snapshot.kind, PolicyKind::Miniscript);
        assert_eq!(snapshot.policy, "or(pk(Key A),and(pk(Key B),older(144)))");
        assert_eq!(snapshot.keys.len(), 2, "the point is nobody's key");
        assert_eq!(snapshot.keys[0].fingerprint, Some("5c1bd648".into()));
        let roles = roles(&snapshot);
        assert_eq!(
            roles,
            vec![
                (BranchRole::Primary, "Primary", "Key A"),
                (
                    BranchRole::Recovery,
                    "Recovery",
                    "Key B, once a coin has waited 144 blocks"
                ),
            ]
        );

        // Around single keys alone, the tree is a plain multisig.
        let descriptor = format!("tr({UNSPENDABLE_INTERNAL_KEY},{{pk({B}/0/*),pk({C}/0/*)}})");
        let snapshot = analyze_with(&descriptor, ScriptKind::Taproot, Vec::new());
        assert_eq!(snapshot.kind, PolicyKind::Multisig);
        assert_eq!(snapshot.branches.len(), 1);
        assert_eq!(snapshot.branches[0].summary, "Any of 2 keys");

        // With no tree, nobody can spend at all.
        let descriptor = format!("tr({UNSPENDABLE_INTERNAL_KEY})");
        let refused = analyze(PolicyInput {
            external_descriptor: &descriptor,
            script: ScriptKind::Taproot,
            coins: Vec::new(),
            tip_height: Some(TIP),
            moment: Moment::at(NOW),
            near: CLOSE,
        });
        assert!(
            matches!(refused, Err(CoreError::Descriptor(ref detail)) if detail.contains("no one")),
            "{refused:?}"
        );

        // Written as a full key of the other parity, the point is just
        // as nobody's.
        let descriptor = format!("tr(03{UNSPENDABLE_INTERNAL_KEY},{{pk({B}/0/*),pk({C}/0/*)}})");
        let snapshot = analyze_with(&descriptor, ScriptKind::Taproot, Vec::new());
        assert_eq!(snapshot.keys.len(), 2);
    }

    /// The policy page reads a descriptor the way an import does: a
    /// hardened step after a key, or nesting past reason, is refused
    /// before miniscript is asked anything about it.
    #[test]
    fn the_policy_page_refuses_what_an_import_refuses() {
        let refused = |descriptor: &str| {
            analyze(PolicyInput {
                external_descriptor: descriptor,
                script: ScriptKind::WitnessScript,
                coins: Vec::new(),
                tip_height: Some(TIP),
                moment: Moment::at(NOW),
                near: CLOSE,
            })
            .unwrap_err()
            .to_string()
        };
        let error = refused(&format!("wsh(or_d(pk({A}/0/*),pk({B}/1h/*)))"));
        assert!(error.contains("key origin"), "{error}");
        let error = refused(&format!("wsh(pk({A}/0/*h))"));
        assert!(error.contains("key origin"), "{error}");
        let error = refused(&format!("{}pk({A}){}", "sh(".repeat(120), ")".repeat(120)));
        assert!(error.contains("nests deeper"), "{error}");
    }

    /// The BIP 341 point as Liana writes the internal key of a taproot
    /// vault whose primary path takes several keys: an extended key at
    /// depth zero built on the point, here with SHA-256 of the public
    /// keys of A, B and C for its chain code, derived on `<0;1>/*` like
    /// the keys of the tree.
    const NUMS_XPUB: &str = "xpub661MyMwAqRbcGsLpni91inzhhEbBpW2cGZFA476zeaNJtHUb7BVZ1cv4a6zPeKU4SCA773hHndeBrUPrEV5paZX4gfMgS4JhYM4zNJr5yNF";

    #[test]
    fn a_liana_taproot_vault_has_no_key_path() {
        let descriptor = format!(
            "tr({NUMS_XPUB}/<0;1>/*,{{multi_a(2,{A}/<0;1>/*,{B}/<0;1>/*),and_v(v:pk({C}/<0;1>/*),older(52560))}})"
        );
        let snapshot = analyze_with(&descriptor, ScriptKind::Taproot, Vec::new());
        assert_eq!(
            snapshot.policy,
            "or(and(pk(Key A),pk(Key B)),and(pk(Key C),older(52560)))"
        );
        let keys: Vec<&str> = snapshot.keys.iter().map(|k| k.key_short.as_str()).collect();
        assert_eq!(
            keys,
            vec![shorten(A), shorten(B), shorten(C)],
            "the point is nobody's key"
        );
        let roles = roles(&snapshot);
        assert_eq!(
            roles,
            vec![
                (BranchRole::Primary, "Primary", "Keys A and B"),
                (
                    BranchRole::Recovery,
                    "Recovery",
                    "Key C, once a coin has waited 52,560 blocks"
                ),
            ],
            "no key spends this vault alone"
        );
    }

    #[test]
    fn a_hash_preimage_flags_the_branch() {
        let hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let descriptor = format!("wsh(or_d(pk({A}/0/*),and_v(v:pk({B}/0/*),sha256({hash}))))");
        let snapshot = wsh(&descriptor, vec![coin("aa:0", Some(TIP), Some(NOW))]);
        let branch = &snapshot.branches[1];
        assert_eq!(branch.state, BranchState::NeedsPreimage);
        assert!(!branch.spendable_now);
        assert_eq!(branch.role, BranchRole::Other);
        assert_eq!(branch.label, "Other");
        assert_eq!(branch.summary, "Key B and the preimage of a sha256 hash");
        assert_eq!(
            branch.condition,
            Condition::Thresh {
                k: 2,
                n: 2,
                items: vec![
                    Condition::Key {
                        key_id: "k1".into()
                    },
                    Condition::Preimage {
                        hash: "sha256".into()
                    },
                ],
            }
        );
        assert!(snapshot.policy.contains(&format!("sha256({hash})")));
    }

    #[test]
    fn the_same_xpub_on_two_paths_is_one_key() {
        let descriptor = format!("wsh(or_d(pk({A}/0/*),and_v(v:pkh({A}/1/*),older(10))))");
        let snapshot = wsh(&descriptor, Vec::new());
        assert_eq!(snapshot.keys.len(), 1);
        assert_eq!(snapshot.policy, "or(pk(Key A),and(pk(Key A),older(10)))");
        assert_eq!(
            snapshot.branches[1].summary,
            "Key A, once a coin has waited 10 blocks"
        );
    }

    /// One extended key on two paths of a threshold signs twice: a
    /// "2 of 3" where Key A counts twice is Key A alone. The sentence
    /// says so, and the policy is no plain multisig.
    #[test]
    fn a_key_counted_twice_is_said_to_be() {
        let descriptor = format!("wsh(sortedmulti(2,{A}/0/*,{A}/1/*,{B}/0/*))");
        let snapshot = wsh(&descriptor, Vec::new());
        assert_eq!(snapshot.kind, PolicyKind::Miniscript);
        assert_eq!(snapshot.keys.len(), 2);
        assert_eq!(
            snapshot.branches[0].summary,
            "Any 2 of 3 keys, Key A counted twice"
        );

        let descriptor = format!("wsh(multi(2,{A}/0/*,{A}/1/*))");
        let snapshot = wsh(&descriptor, Vec::new());
        assert_eq!(snapshot.kind, PolicyKind::Miniscript);
        assert_eq!(snapshot.branches[0].summary, "Key A, counted twice");

        let descriptor = format!(
            "wsh(and_v(v:pk({A}/0/*),and_v(v:pk({B}/0/*),and_v(v:pk({A}/1/*),pk({A}/2/*)))))"
        );
        let snapshot = wsh(&descriptor, Vec::new());
        assert_eq!(
            snapshot.branches[0].summary,
            "Keys A and B, Key A counted 3 times"
        );

        // Each key once is the plain multisig it always was.
        let descriptor = format!("wsh(sortedmulti(2,{A}/0/*,{B}/0/*,{C}/0/*))");
        assert_eq!(wsh(&descriptor, Vec::new()).kind, PolicyKind::Multisig);
    }

    #[test]
    fn a_multipath_descriptor_is_read_on_its_first_path() {
        let descriptor = format!("wpkh({TPUB}/<0;1>/*)");
        let snapshot = analyze_with(&descriptor, ScriptKind::Segwit, Vec::new());
        assert_eq!(snapshot.kind, PolicyKind::SingleKey);
        assert_eq!(snapshot.descriptor, descriptor, "echoed as given");
        assert_eq!(snapshot.keys[0].fingerprint, Some("9a6a2580".into()));
    }

    #[test]
    fn an_optional_lock_does_not_close_a_branch() {
        let descriptor = format!("wsh(thresh(2,pk({A}/0/*),s:pk({B}/0/*),sln:older(100)))");
        let snapshot = wsh(&descriptor, Vec::new());
        assert_eq!(snapshot.branches.len(), 1, "a threshold is not an or");
        let branch = &snapshot.branches[0];
        assert_eq!(branch.role, BranchRole::Primary);
        assert_eq!(branch.state, BranchState::SpendableNow);
        assert_eq!(branch.timelocks.len(), 1);
        assert!(!branch.timelocks[0].required);
        assert_eq!(
            branch.timelocks[0].state,
            LockState::NoCoins {
                blocks: Some(100),
                seconds: None,
            }
        );
        assert!(snapshot.has_timelocks);
        assert_eq!(
            branch.summary,
            "Any 2 of: Key A, Key B, a coin having waited 100 blocks"
        );

        // Nor does a coin that has not waited: two keys are enough.
        let young = wsh(&descriptor, vec![coin("aa:0", Some(TIP), Some(NOW))]);
        assert_eq!(young.branches[0].state, BranchState::SpendableNow);
        assert_eq!(
            young.branches[0].timelocks[0].state,
            LockState::PerCoin {
                unlocked: 0,
                waiting: 0,
                locked: 1,
                next: Some(Remaining::blocks(99, &Moment::at(NOW))),
            }
        );
    }

    /// A lock the branch can only be met through holds it back, even
    /// under a threshold that could be met without it.
    #[test]
    fn a_lock_behind_an_or_holds_the_branch_back() {
        let descriptor = format!("wsh(and_v(v:pk({A}/0/*),or_i(after(900000),older(100))))");
        let snapshot = wsh(
            &descriptor,
            vec![
                // Waited 100,001 blocks: the relative lock is met.
                coin("aa:0", Some(700_000), Some(NOW - 60_000_000)),
                // Waited 51 blocks: 49 to go, sooner than block 900,000.
                coin("bb:0", Some(799_950), Some(NOW - 30_600)),
            ],
        );
        assert_eq!(
            snapshot.policy,
            "and(pk(Key A),or(after(900000),older(100)))"
        );
        let [branch] = snapshot.branches.as_slice() else {
            panic!("one branch, got {:?}", snapshot.branches);
        };
        assert_eq!(
            branch.summary,
            "Key A and either block 900,000 reached or a coin having waited 100 blocks"
        );
        assert_eq!(branch.role, BranchRole::Primary, "the only way to spend");
        assert!(!branch.spendable_now);
        let next = Remaining::blocks(49, &Moment::at(NOW));
        assert_eq!(
            branch.state,
            BranchState::PerCoin {
                unlocked: 1,
                waiting: 0,
                locked: 1,
                next: Some(next),
            }
        );
        // Both locks hold the branch back: meeting either would open it.
        assert_eq!(branch.timelocks.len(), 2);
        assert!(branch.timelocks.iter().all(|lock| lock.required));
        assert_eq!(
            branch.timelocks[0].state,
            LockState::Locked {
                until: Remaining::blocks(100_000, &Moment::at(NOW))
            }
        );
        assert_eq!(
            branch.timelocks[1].state,
            LockState::PerCoin {
                unlocked: 1,
                waiting: 0,
                locked: 1,
                next: Some(next),
            }
        );

        // With no coin to count from, the branch waits for one.
        let empty = wsh(&descriptor, Vec::new());
        assert_eq!(empty.branches[0].state, BranchState::NoCoins);

        // Once the chain has passed the absolute lock, the branch is
        // open whatever the coins have waited.
        let open = analyze(PolicyInput {
            external_descriptor: &descriptor,
            script: ScriptKind::WitnessScript,
            coins: vec![coin("cc:0", Some(899_999), Some(NOW - 600))],
            tip_height: Some(900_000),
            moment: Moment::at(NOW),
            near: CLOSE,
        })
        .unwrap();
        assert_eq!(open.branches[0].state, BranchState::SpendableNow);
        assert!(open.branches[0].spendable_now);
        assert_eq!(open.branches[0].timelocks[0].state, LockState::Unlocked);
    }

    /// Two locks under one threshold: a coin opens the branch at the
    /// nearer of the two, not the farther, and not at once.
    #[test]
    fn a_threshold_opens_with_its_kth_soonest_item() {
        let descriptor =
            format!("wsh(thresh(3,pk({A}/0/*),s:pk({B}/0/*),sln:older(100),sln:older(200)))");
        let snapshot = wsh(
            &descriptor,
            vec![
                // Waited 151 blocks: the nearer lock is met, and enough.
                coin("aa:0", Some(799_850), Some(NOW - 90_600)),
                // Waited 21 blocks: 79 to the nearer lock.
                coin("bb:0", Some(799_980), Some(NOW - 12_600)),
            ],
        );
        assert_eq!(
            snapshot.policy,
            "thresh(3,pk(Key A),pk(Key B),older(100),older(200))"
        );
        let branch = &snapshot.branches[0];
        assert_eq!(
            branch.summary,
            "Any 3 of: Key A, Key B, a coin having waited 100 blocks, a coin having waited 200 blocks"
        );
        assert!(!branch.spendable_now);
        assert_eq!(
            branch.state,
            BranchState::PerCoin {
                unlocked: 1,
                waiting: 0,
                locked: 1,
                next: Some(Remaining::blocks(79, &Moment::at(NOW))),
            }
        );
        assert!(
            branch.timelocks.iter().all(|lock| lock.required),
            "either lock would open the branch"
        );
        assert_eq!(
            wsh(&descriptor, Vec::new()).branches[0].state,
            BranchState::NoCoins
        );
    }

    /// Two locks a branch needs together each hold it back: meeting one
    /// alone leaves the branch as far as it was, which is no reason to
    /// call either optional. The branch is a timed one, not primary.
    #[test]
    fn locks_needed_together_both_hold_the_branch_back() {
        let descriptor = format!(
            "wsh(or_d(pk({A}/0/*),and_v(v:pkh({B}/0/*),and_v(v:after(900000),older(100)))))"
        );
        let snapshot = wsh(&descriptor, Vec::new());
        let [primary, timed] = snapshot.branches.as_slice() else {
            panic!("two branches, got {:?}", snapshot.branches);
        };
        assert_eq!(primary.role, BranchRole::Primary);
        assert_eq!(timed.role, BranchRole::Recovery);
        assert_eq!(timed.label, "Recovery");
        assert_eq!(timed.timelocks.len(), 2);
        assert!(timed.timelocks.iter().all(|lock| lock.required));
        assert!(!timed.spendable_now);

        // Two relative locks, and a preimage beside a lock, the same.
        for descriptor in [
            format!("wsh(and_v(v:pk({A}/0/*),and_v(v:older(100),older(200))))"),
            format!(
                "wsh(and_v(v:pk({A}/0/*),and_v(v:sha256({}),older(100))))",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            ),
        ] {
            let snapshot = wsh(&descriptor, Vec::new());
            let branch = &snapshot.branches[0];
            assert!(
                branch.timelocks.iter().all(|lock| lock.required),
                "{descriptor}"
            );
        }
    }

    #[test]
    fn a_group_inside_a_sentence_reads_in_lower_case() {
        let descriptor =
            format!("wsh(and_v(v:pk({A}/0/*),thresh(2,pk({B}/0/*),s:pk({C}/0/*),s:pk({D}/0/*))))");
        let snapshot = wsh(&descriptor, Vec::new());
        assert_eq!(snapshot.branches[0].summary, "Key A and any 2 of 3 keys");

        // One of a mixed pair is "either ... or ...".
        let descriptor = format!("wsh(and_v(v:pk({A}/0/*),or_i(pk({B}/0/*),older(100))))");
        let snapshot = wsh(&descriptor, Vec::new());
        assert_eq!(
            snapshot.branches[0].summary,
            "Key A and either Key B or a coin having waited 100 blocks"
        );

        // Past two, the list takes its "or" before the last item.
        let descriptor =
            format!("wsh(and_v(v:pk({A}/0/*),or_i(or_i(pk({B}/0/*),pk({C}/0/*)),older(100))))");
        let snapshot = wsh(&descriptor, Vec::new());
        assert_eq!(
            snapshot.branches[0].summary,
            "Key A and either Key B, Key C or a coin having waited 100 blocks"
        );

        // A group that opens the sentence keeps its capital.
        let descriptor = format!(
            "wsh(or_i(and_v(v:pk({A}/0/*),older(100)),thresh(2,pk({B}/0/*),s:pk({C}/0/*),s:pk({D}/0/*))))"
        );
        let snapshot = wsh(&descriptor, Vec::new());
        assert_eq!(snapshot.branches[0].summary, "Any 2 of 3 keys");
    }

    #[test]
    fn keys_joined_in_an_and_read_as_a_list() {
        let descriptor = format!("wsh(and_v(v:pk({A}/0/*),and_v(v:pk({B}/0/*),pk({C}/0/*))))");
        let snapshot = wsh(&descriptor, Vec::new());
        assert_eq!(snapshot.kind, PolicyKind::Multisig, "3 of 3 is a threshold");
        assert_eq!(snapshot.branches[0].summary, "Keys A, B and C");
        assert_eq!(snapshot.policy, "and(pk(Key A),pk(Key B),pk(Key C))");
    }

    #[test]
    fn an_unreadable_descriptor_is_refused() {
        let garbage = analyze(PolicyInput {
            external_descriptor: "wsh(nothing)",
            script: ScriptKind::WitnessScript,
            coins: Vec::new(),
            tip_height: Some(TIP),
            moment: Moment::at(NOW),
            near: CLOSE,
        });
        assert!(matches!(
            garbage,
            Err(CoreError::InvalidInput {
                kind: "descriptor",
                ..
            })
        ));

        // A height lock and a time lock on one path cannot be read as
        // one policy; miniscript refuses it, and so do we.
        let mixed = format!("wsh(and_v(v:pk({A}/0/*),and_v(v:after(900000),after(1900000000))))");
        assert!(
            analyze(PolicyInput {
                external_descriptor: &mixed,
                script: ScriptKind::WitnessScript,
                coins: Vec::new(),
                tip_height: Some(TIP),
                moment: Moment::at(NOW),
                near: CLOSE,
            })
            .is_err()
        );
    }

    #[test]
    fn a_snapshot_survives_json_with_snake_case_tags() {
        let snapshot = wsh(&liana(), vec![coin("aa:0", Some(790_000), Some(NOW - 600))]);
        let json = serde_json::to_string(&snapshot).unwrap();
        for expected in [
            r#""kind":"miniscript""#,
            r#""script":"witness_script""#,
            r#""role":"recovery""#,
            r#""kind":"per_coin""#,
            r#""kind":"spendable_now""#,
            r#""kind":"relative""#,
            r#""kind":"blocks""#,
            r#""kind":"older""#,
            r#""kind":"thresh""#,
            r#""time_basis":"wall_clock""#,
            r#""spendable_now":true"#,
            r#""tone":"confirmed""#,
            r#""tone":"neutral""#,
        ] {
            assert!(json.contains(expected), "{expected} missing in {json}");
        }
        let back: PolicySnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(back, snapshot);
    }

    /// Before the first sync there is no tip: a height lock is locked
    /// for an unknown time, not for the whole height.
    #[test]
    fn before_the_first_sync_a_height_lock_has_no_measure() {
        let unsynced = |descriptor: &str, coins: Vec<Coin>| {
            analyze(PolicyInput {
                external_descriptor: descriptor,
                script: ScriptKind::WitnessScript,
                coins,
                tip_height: None,
                moment: Moment::at(NOW),
                near: CLOSE,
            })
            .unwrap()
        };
        let snapshot = unsynced(
            &format!("wsh(and_v(v:pk({A}/0/*),after(900000)))"),
            Vec::new(),
        );
        assert_eq!(snapshot.tip_height, None);
        let branch = &snapshot.branches[0];
        assert!(!branch.spendable_now);
        assert_eq!(
            branch.state,
            BranchState::Locked {
                until: Remaining::default()
            }
        );
        assert_eq!(
            branch.timelocks[0].state,
            LockState::Locked {
                until: Remaining::default()
            }
        );
        assert_eq!(branch.role, BranchRole::Primary);
        let json = serde_json::to_string(&snapshot).unwrap();
        assert!(json.contains(r#""tip_height":null"#), "{json}");
        assert!(
            json.contains(
                r#""until":{"remaining_blocks":null,"remaining_seconds":null,"unlocks_at_unix":null}"#
            ),
            "{json}"
        );

        // A time lock reads the clock, which needs no sync.
        let unix = 1_900_000_000u64;
        let snapshot = unsynced(
            &format!("wsh(and_v(v:pk({A}/0/*),after({unix})))"),
            Vec::new(),
        );
        assert_eq!(
            snapshot.branches[0].state,
            BranchState::Locked {
                until: Remaining::seconds(unix - NOW, unix, &Moment::at(NOW))
            }
        );

        // Keys need no tip, and a relative lock has no coin to count
        // from before a sync anyway.
        let snapshot = unsynced(&liana(), Vec::new());
        assert!(snapshot.branches[0].spendable_now);
        assert_eq!(snapshot.branches[1].state, BranchState::NoCoins);
        // Handed a coin all the same, the count is unknown too.
        let snapshot = unsynced(&liana(), vec![coin("aa:0", Some(700_000), Some(NOW - 600))]);
        assert_eq!(
            snapshot.branches[1].state,
            BranchState::PerCoin {
                unlocked: 0,
                waiting: 0,
                locked: 1,
                next: Some(Remaining::default()),
            }
        );
    }

    #[test]
    fn a_watched_address_has_nothing_to_read() {
        let snapshot = address_snapshot(
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            Some(42),
            1,
            NOW,
        );
        assert_eq!(snapshot.kind, PolicyKind::Address);
        assert_eq!(snapshot.script, ScriptKind::Segwit);
        assert_eq!(snapshot.policy, "address");
        assert_eq!(
            snapshot.descriptor,
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        );
        assert!(snapshot.keys.is_empty());
        assert!(snapshot.branches.is_empty());
        assert_eq!(snapshot.tip_height, Some(42));
        assert_eq!(snapshot.coins, 1);
        assert!(!snapshot.has_timelocks);
    }

    #[test]
    fn wording_helpers_read_right() {
        assert_eq!(digits(0), "0");
        assert_eq!(digits(999), "999");
        assert_eq!(digits(52_560), "52,560");
        assert_eq!(digits(1_234_567), "1,234,567");
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(1_700_000_000), "2023-11-14");
        assert_eq!(date(1_900_000_000), "2030-03-17");
        assert_eq!(seconds_phrase(51_200), "about 14 hours");
        assert_eq!(seconds_phrase(3_600), "1 hour");
        assert_eq!(seconds_phrase(86_400 * 30), "30 days");
        assert_eq!(seconds_phrase(512 * 65_535), "about 388 days");
        assert_eq!(seconds_phrase(90), "90 seconds");
        assert_eq!(letter(0), "A");
        assert_eq!(letter(25), "Z");
        assert_eq!(letter(26), "27");
        assert_eq!(shorten("short"), "short");
        assert_eq!(
            join_and(vec!["a".into(), "b".into(), "c".into()]),
            "a, b and c"
        );
        assert_eq!(join_or(vec!["a".into(), "b".into()]), "a or b");
        assert_eq!(
            join_or(vec!["a".into(), "b".into(), "c".into()]),
            "a, b or c"
        );
    }
}
