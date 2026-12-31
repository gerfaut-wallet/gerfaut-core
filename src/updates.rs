//! Release update check against the site, and the rule both apps follow.
//!
//! Read-only: one request for the file the site keeps for the app,
//! `https://gerfaut-wallet.com/releases/` and the name of its
//! [`ReleaseFeed`], which sends the version in no
//! way and nothing about the wallets. The apps run it from a button, and
//! on their own at most once a day unless the user turned that off.
//! Failures (offline, a file missing or unreadable) degrade to "could
//! not check", never to an error state.
//!
//! The request goes out through the wallet manager and nowhere else,
//! because it has to take the route the syncs take. Someone who reaches
//! their backend through Tor does not expect the app to show the site
//! their address once a day: with an onion backend configured the check
//! goes through the same Tor proxy, and when Tor cannot be had it does
//! not go at all.
//!
//! What to make of the answer is decided here too, once for both apps:
//! when a check is due ([`UpdateRecord::due`]), which release is worth
//! announcing and what the user closed ([`UpdateRecord::status`]). The
//! vault keeps the [`UpdateRecord`], and the apps show what the
//! [`UpdateStatus`] says. The page an app opens is its own constant,
//! never an address the answer names: the answer is read for its tags
//! alone.
//!
//! The file also names the release candidate being tested, when there is
//! one. Every app reads it and asks for the same file at the same pace,
//! so the site cannot tell who wants candidates: the setting only
//! decides, here, whether one is offered.
//!
//! Beside each tag the file may carry a signed list of what is new
//! ([`notes`]). It is taken when the signature holds and left out when it
//! does not: a version is announced either way.

use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

pub(crate) mod notes;

/// What the apps say about releases, all of it decided here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    /// The app checks on its own, at most once a day.
    pub automatic: bool,
    /// Release candidates are offered too. Off unless the user turned
    /// it on.
    pub candidates: bool,
    /// The version to announce, in a window the apps open once on their
    /// home screen: [`Self::available`], unless the user closed it or
    /// turned the check off. `None` when there is nothing to say.
    pub announce: Option<String>,
    /// The newer version known, closed or not: what Settings › About
    /// offers to get. A release, or a release candidate when
    /// [`Self::candidates`] is on, and never any other pre-release.
    pub available: Option<String>,
    /// [`Self::available`] is a release candidate: the apps say so, and
    /// open its own page rather than the download page, which only has
    /// releases.
    pub is_candidate: bool,
    /// What is new in [`Self::available`], one short line each: the list
    /// the site gave, signed with the key of the releases. Empty when it
    /// gave none, or none that could be trusted: the version is then
    /// announced by its number alone. Plain text, never to be read as a
    /// link or as markup.
    pub notes: Vec<String>,
    /// The system notification of a new version is on.
    pub notify: bool,
    /// The version to say in a system notification now:
    /// [`Self::announce`], when [`Self::notify`] is on and it was not
    /// said yet. Once it is posted, the app tells
    /// [`crate::WalletManager::update_notified`].
    pub notice: Option<String>,
    /// The last check that was to go out did not, because Tor is needed
    /// and could not be had: for the check a session makes, because no
    /// Tor was running, since that one never starts it. The next check
    /// that goes out clears it.
    pub tor_unavailable: bool,
}

/// What the vault keeps of the update check, in a record of its own.
/// A vault written before it existed reads as the check left on, a
/// first session not yet seen, and nothing known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRecord {
    /// The app checks on its own. On unless the user turned it off.
    #[serde(default = "on")]
    pub(crate) automatic: bool,
    /// Release candidates are offered too. Off unless the user turned
    /// it on.
    #[serde(default)]
    pub(crate) candidates: bool,
    /// When a session first opened on this vault, unix seconds, by a
    /// clock that could be right ([`UpdateRecord::session_at`]). No
    /// check goes out on its own within a day of it: a new install is up
    /// to date, and the user gets to see the setting before the app
    /// asks anything.
    #[serde(default)]
    pub(crate) first_session_at: Option<u64>,
    /// When the last check the app made on its own went out, answered
    /// or not, unix seconds. A day Tor was needed and could not be had
    /// leaves it as it was, and the button leaves it alone.
    #[serde(default)]
    pub(crate) checked_at: Option<u64>,
    /// The release the last answer named, in the one form a version is
    /// kept and shown in. `None` when the answer named no release, a
    /// pre-release among them: a release taken back stops being offered.
    #[serde(default)]
    pub(crate) latest: Option<String>,
    /// The release candidate the last answer named, kept whatever
    /// [`Self::candidates`] says. `None` when it named none: a candidate
    /// taken back stops being offered.
    #[serde(default)]
    pub(crate) candidate: Option<String>,
    /// What is new in [`Self::latest`], as [`notes::verified`] let it
    /// through. The vault is sealed, so it is not checked again.
    #[serde(default)]
    pub(crate) notes: Vec<String>,
    /// What is new in [`Self::candidate`].
    #[serde(default)]
    pub(crate) candidate_notes: Vec<String>,
    /// The release the notice was last closed on: neither it nor any
    /// release before it is announced again, unless an answer names a
    /// release below it ([`UpdateRecord::answered`]).
    #[serde(default)]
    pub(crate) dismissed: Option<String>,
    /// The same for candidates, apart: closing 0.2.0-rc.1 says nothing
    /// about 0.1.2, which someone who turns candidates off has yet to
    /// hear of.
    #[serde(default)]
    pub(crate) dismissed_candidate: Option<String>,
    /// The system notification of a new version is on. `None` until the
    /// app or the user settles it ([`UpdateRecord::settle_notify`]), and
    /// off as long as it is.
    #[serde(default)]
    pub(crate) notify: Option<bool>,
    /// The release the system notification last said. One said is not
    /// said again.
    #[serde(default)]
    pub(crate) notified: Option<String>,
    /// The same for candidates, apart: turning them off and on again
    /// does not say one twice.
    #[serde(default)]
    pub(crate) notified_candidate: Option<String>,
    /// See [`UpdateStatus::tor_unavailable`].
    #[serde(default)]
    pub(crate) tor_unavailable: bool,
}

fn on() -> bool {
    true
}

impl Default for UpdateRecord {
    fn default() -> Self {
        UpdateRecord {
            automatic: true,
            candidates: false,
            first_session_at: None,
            checked_at: None,
            latest: None,
            candidate: None,
            notes: Vec::new(),
            candidate_notes: Vec::new(),
            dismissed: None,
            dismissed_candidate: None,
            notify: None,
            notified: None,
            notified_candidate: None,
            tor_unavailable: false,
        }
    }
}

/// Seconds between two checks the app makes on its own, and between the
/// first session and the first of them.
pub(crate) const CHECK_EVERY: u64 = 24 * 60 * 60;

/// 16 October 2026, midnight UTC, in unix seconds. No build of this
/// code was made before that day, so a clock that is right cannot read
/// an earlier time while it runs: such a time is a clock that is not
/// set yet, or was reset by a flat battery. Taken as the first session,
/// it would end the day that asks nothing once the clock is set right,
/// and the check would go out minutes after the install. Never raised
/// past the day of the build that carries it.
pub(crate) const NO_RIGHT_CLOCK_BEFORE: u64 = 1_792_108_800;

impl UpdateRecord {
    /// Whether the app should check on its own at `now`, unix seconds:
    /// the setting is on, a day has gone by since the first session, and
    /// another since the last check. A last check from the future is a
    /// clock that was moved back, and holds nothing back. A first
    /// session from the future is a clock that was ahead at the first
    /// launch, then set right: it holds the check back until the next
    /// session brings it to now ([`Self::session_at`]), so the first day
    /// still asks nothing.
    pub(crate) fn due(&self, now: u64) -> bool {
        let recent = |at: Option<u64>| at.is_some_and(|at| at <= now && now - at < CHECK_EVERY);
        let first_day = self
            .first_session_at
            .is_none_or(|at| at > now || now - at < CHECK_EVERY);
        self.automatic && !first_day && !recent(self.checked_at)
    }

    /// A session opened at `now`: the first one starts the day that
    /// asks nothing, and a first session from the future comes back to
    /// now. A time before [`NO_RIGHT_CLOCK_BEFORE`] is a clock not yet
    /// set right, and starts nothing: the first session is the next one
    /// that reads a time it could be.
    pub(crate) fn session_at(&mut self, now: u64) {
        if now < NO_RIGHT_CLOCK_BEFORE {
            return;
        }
        if self.first_session_at.is_none_or(|at| at > now) {
            self.first_session_at = Some(now);
        }
    }

    /// The version the setting lets through, whatever runs: the latest
    /// release, or the candidate when candidates are on and it comes
    /// after that release.
    pub(crate) fn offer(&self) -> Option<Version> {
        let release = read(&self.latest).filter(Version::is_release);
        let candidate =
            read(&self.candidate).filter(|version| self.candidates && version.is_candidate());
        release.max(candidate)
    }

    /// What to say to someone running `running`. A running version that
    /// does not read as one hears of nothing.
    pub(crate) fn status(&self, running: &str) -> UpdateStatus {
        let available = Version::parse(running)
            .and_then(|running| self.offer().filter(|offer| *offer > running));
        // With the check off, a version found before says no more: it
        // stays in `available`, for whoever goes and looks.
        let announce = available.as_ref().filter(|offer| {
            let closed = if offer.is_release() {
                &self.dismissed
            } else {
                &self.dismissed_candidate
            };
            self.automatic && read(closed).is_none_or(|closed| **offer > closed)
        });
        let notify = self.notify == Some(true);
        let notice = announce.filter(|offer| {
            let said = if offer.is_release() {
                &self.notified
            } else {
                &self.notified_candidate
            };
            notify && read(said).is_none_or(|said| **offer != said)
        });
        let notes: &[String] = match &available {
            None => &[],
            Some(offer) if offer.is_release() => self.notes.as_slice(),
            Some(_) => self.candidate_notes.as_slice(),
        };
        UpdateStatus {
            automatic: self.automatic,
            candidates: self.candidates,
            announce: announce.map(Version::to_string),
            is_candidate: available.as_ref().is_some_and(Version::is_candidate),
            available: available.as_ref().map(Version::to_string),
            notes: notes.to_vec(),
            notify,
            notice: notice.map(Version::to_string),
            tor_unavailable: self.tor_unavailable,
        }
    }

    /// Takes what a check answered: the release and the candidate it
    /// names, each with its list, or nothing where it names none.
    pub(crate) fn answered(&mut self, answer: &Answer) {
        self.latest = named(&answer.tag, Version::is_release, &mut self.dismissed);
        self.candidate = answer
            .candidate
            .as_deref()
            .and_then(|tag| named(tag, Version::is_candidate, &mut self.dismissed_candidate));
        self.notes.clone_from(&answer.notes);
        self.candidate_notes.clone_from(&answer.candidate_notes);
    }

    /// Closes the notice on `version`, and so on every release up to it,
    /// or on every candidate when it is one. A version closed before
    /// that is later stays the one kept.
    pub(crate) fn dismiss(&mut self, version: &Version) {
        let kept = if version.is_release() {
            &mut self.dismissed
        } else {
            &mut self.dismissed_candidate
        };
        if read(kept).is_none_or(|closed| *version > closed) {
            *kept = Some(version.to_string());
        }
    }

    /// Notes that the system notification of `version` was said.
    pub(crate) fn said(&mut self, version: &Version) {
        let said = if version.is_release() {
            &mut self.notified
        } else {
            &mut self.notified_candidate
        };
        *said = Some(version.to_string());
    }

    /// Turns the system notification on or off where nobody chose yet,
    /// and leaves a choice made alone.
    pub(crate) fn settle_notify(&mut self, on: bool) {
        self.notify.get_or_insert(on);
    }
}

/// What the vault holds, read as a version or not at all.
fn read(kept: &Option<String>) -> Option<Version> {
    kept.as_deref().and_then(Version::parse)
}

/// The version `tag` names, in the form it is kept in, when it is of the
/// `wanted` kind. One below the version the notice was `closed` on says
/// the later one was taken back: the closing goes with it, and what
/// comes after the one named is announced again. A tag that names
/// nothing leaves the closing as it is.
fn named(
    tag: &str,
    wanted: impl Fn(&Version) -> bool,
    closed: &mut Option<String>,
) -> Option<String> {
    let version = Version::parse(tag).filter(|version| wanted(version))?;
    if read(closed).is_some_and(|closed| version < closed) {
        *closed = None;
    }
    Some(version.to_string())
}

/// A version as Semantic Versioning 2.0.0 reads it, strictly, after one
/// leading `v`, and ordered the way it says. Build metadata is read and
/// dropped: it orders nothing. The text may come from the network, so
/// what does not read as a version is none at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Version {
    numbers: [u64; 3],
    /// The identifiers after the hyphen; empty for a release.
    pre: Vec<Identifier>,
}

/// One identifier of a pre-release. A number sorts before a word, and
/// two words sort in ASCII order: the order of the variants.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Identifier {
    Numeric(u64),
    Alphanumeric(String),
}

impl Version {
    /// Reads `1.2.3`, `v1.2.3`, `1.2.3-rc.1` and `1.2.3+build`; `None`
    /// for anything else, a number with a leading zero, a space or a
    /// fourth number among them.
    pub(crate) fn parse(text: &str) -> Option<Version> {
        if text.len() > TAG_MAX {
            return None;
        }
        let text = text.strip_prefix('v').unwrap_or(text);
        let (text, build) = match text.split_once('+') {
            Some((text, build)) => (text, Some(build)),
            None => (text, None),
        };
        if let Some(build) = build
            && !build.split('.').all(|part| word(part).is_some())
        {
            return None;
        }
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (text, None),
        };
        let mut parts = core.split('.');
        let mut numbers = [0u64; 3];
        for slot in &mut numbers {
            *slot = number(parts.next()?)?;
        }
        if parts.next().is_some() {
            return None;
        }
        let pre = match pre {
            None => Vec::new(),
            Some(pre) => pre.split('.').map(identifier).collect::<Option<Vec<_>>>()?,
        };
        Some(Version { numbers, pre })
    }

    /// A release, not a pre-release.
    pub(crate) fn is_release(&self) -> bool {
        self.pre.is_empty()
    }

    /// A release candidate, `1.2.3-rc.1`: the one pre-release that is
    /// ever offered, to those who asked for it. Any other is announced
    /// to nobody.
    pub(crate) fn is_candidate(&self) -> bool {
        matches!(
            self.pre.as_slice(),
            [Identifier::Alphanumeric(word), Identifier::Numeric(_)] if word == "rc"
        )
    }
}

/// Digits, with no leading zero, that fit.
fn number(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !digits || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.parse().ok()
}

/// Letters, digits and hyphens, at least one.
fn word(text: &str) -> Option<&str> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .then_some(text)
}

fn identifier(text: &str) -> Option<Identifier> {
    let text = word(text)?;
    if text.bytes().all(|b| b.is_ascii_digit()) {
        number(text).map(Identifier::Numeric)
    } else {
        Some(Identifier::Alphanumeric(text.to_owned()))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.numbers.cmp(&other.numbers).then_with(|| {
            // A release comes after every pre-release of its numbers;
            // between two pre-releases, the identifiers decide, one by
            // one, and more of them win when all before are equal.
            match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            }
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The one form a version is kept and shown in: no `v`, no build
/// metadata, rebuilt from what was read and never the text that came in.
impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.numbers;
        write!(f, "{major}.{minor}.{patch}")?;
        for (i, identifier) in self.pre.iter().enumerate() {
            f.write_str(if i == 0 { "-" } else { "." })?;
            match identifier {
                Identifier::Numeric(number) => write!(f, "{number}")?,
                Identifier::Alphanumeric(word) => f.write_str(word)?,
            }
        }
        Ok(())
    }
}

/// Where the releases are read from: the site, which keeps one file per
/// app. Not a code host's API: the account that hosts the code can
/// change, and an install must still hear of the next version. Every
/// version from 0.1.1 on reads this address, so it never changes.
pub(crate) const RELEASES_SITE: &str = "https://gerfaut-wallet.com/releases";

/// [`RELEASES_SITE`]; in a debug build only, the address the
/// `GERFAUT_RELEASES_SITE` variable names instead, so that a developer
/// can see the notice against a file served on their own machine, such
/// as `http://127.0.0.1:8765/releases`: the variable of the running process, or
/// else the one the build saw, since an Android app is started with no
/// variable of ours. A release build reads neither: its check goes to
/// the site and nowhere else.
pub(crate) fn releases_site() -> std::borrow::Cow<'static, str> {
    #[cfg(debug_assertions)]
    if let Some(site) = std::env::var("GERFAUT_RELEASES_SITE")
        .ok()
        .or_else(|| option_env!("GERFAUT_RELEASES_SITE").map(str::to_owned))
        .map(|site| site.trim_end_matches('/').to_owned())
        .filter(|site| !site.is_empty())
    {
        return site.into();
    }
    RELEASES_SITE.into()
}

/// The app that asks, and so the file it reads on the site. Each file
/// holds `{"tag_name": "v1.2.3"}`, the tag of the app's latest release;
/// the field and the two names are read by every version from 0.1.1 on,
/// and never change. While a release candidate is being tested, the file
/// names it too, in `candidate_tag_name`, which 0.1.1 does not read.
/// `notes` and `notes_minisig` carry what is new in the release, and
/// `candidate_notes` and `candidate_notes_minisig` in the candidate: the
/// signed text and its signature, which nothing before 0.2.0 reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseFeed {
    /// The desktop app, every system.
    Desktop,
    /// The Android app.
    Android,
}

impl ReleaseFeed {
    fn file(self) -> &'static str {
        match self {
            ReleaseFeed::Desktop => "desktop.json",
            ReleaseFeed::Android => "android.json",
        }
    }

    /// The name of the app in a signed list ([`notes`]).
    fn app(self) -> &'static str {
        match self {
            ReleaseFeed::Desktop => "desktop",
            ReleaseFeed::Android => "android",
        }
    }
}

/// What the site's file names, held to what a tag looks like. Whether a
/// tag reads as a version is the record's question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answer {
    /// The latest release.
    pub(crate) tag: String,
    /// The release candidate being tested, when there is one.
    pub(crate) candidate: Option<String>,
    /// What is new in the release, once its signature held; else empty.
    pub(crate) notes: Vec<String>,
    /// The same for the candidate.
    pub(crate) candidate_notes: Vec<String>,
}

/// Asks the site for the file of `feed` and gives back what it names.
/// `site` is [`releases_site`] but in tests. `proxy` is the Tor
/// SOCKS proxy the manager resolved when the check has to go through
/// Tor; the name of the host then goes to the proxy, never to a
/// resolver.
pub(crate) async fn ask_site(
    site: &str,
    feed: ReleaseFeed,
    proxy: Option<&str>,
) -> CoreResult<Answer> {
    ask_within(site, feed, proxy, budget(proxy)).await
}

/// [`ask_site`], all of it within `budget`.
pub(crate) async fn ask_within(
    site: &str,
    feed: ReleaseFeed,
    proxy: Option<&str>,
    budget: std::time::Duration,
) -> CoreResult<Answer> {
    tokio::time::timeout(budget, ask_once(site, feed, proxy))
        .await
        .map_err(|_| check_error("timed out".to_owned()))?
}

/// One request, and no retry whatever it answers: a check that fails
/// waits for the next day, or the next press of the button. A redirect
/// is followed only to the same origin over HTTPS, as for every request
/// of the core ([`crate::chain::redirects`]).
async fn ask_once(site: &str, feed: ReleaseFeed, proxy: Option<&str>) -> CoreResult<Answer> {
    let response = client(proxy)?
        .get(format!("{site}/{}", feed.file()))
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(failed)?;
    if !response.status().is_success() {
        return Err(check_error(format!("http {}", response.status())));
    }
    let body = body_of(response).await?;
    let value: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| check_error(e.to_string()))?;
    read_answer(&value, feed)
}

fn failed(e: reqwest::Error) -> CoreError {
    check_error(crate::chain::esplora::describe_failure(&e))
}

/// The body of an answer, read a chunk at a time and refused past
/// [`MAX_ANSWER`].
async fn body_of(mut response: reqwest::Response) -> CoreResult<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(failed)? {
        if body.len() + chunk.len() > MAX_ANSWER {
            return Err(check_error("the answer is far too large".to_owned()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// How long a check may take, its every request together: a Tor
/// circuit is slower to build than a connection is to open.
fn budget(proxy: Option<&str>) -> std::time::Duration {
    std::time::Duration::from_secs(if proxy.is_some() { 60 } else { 15 })
}

/// The client the check goes out with: through the Tor proxy when there
/// is one, and through no other proxy at all.
fn client(proxy: Option<&str>) -> CoreResult<reqwest::Client> {
    let builder = crate::chain::http_client()
        .timeout(budget(proxy))
        .user_agent("gerfaut")
        .redirect(crate::chain::redirects());
    crate::chain::route(builder, proxy)
        .map_err(|e| CoreError::Tor(format!("invalid Tor proxy address: {e}")))?
        .build()
        .map_err(|e| CoreError::Internal(format!("http client: {e}")))
}

/// Largest answer read from the site: the file is a few dozen bytes, or
/// under two thousand with its lists, and anything near this size is not
/// that file.
const MAX_ANSWER: usize = 16 * 1024;

/// Longest version taken: `v1.2.3` and any suffix a release could carry
/// fit well within it.
const TAG_MAX: usize = 32;

/// What the answer names. Without the tag of a release it is no answer;
/// a candidate that does not look like a tag is no candidate, and costs
/// nobody the release beside it, and nor does a list that is not ours.
fn read_answer(value: &serde_json::Value, feed: ReleaseFeed) -> CoreResult<Answer> {
    let tag_in = |field: &str| {
        value[field]
            .as_str()
            .filter(|tag| {
                !tag.is_empty() && tag.len() <= TAG_MAX && tag.chars().all(|c| c.is_ascii_graphic())
            })
            .map(str::to_owned)
    };
    let tag =
        tag_in("tag_name").ok_or_else(|| check_error("no version tag in response".to_owned()))?;
    let candidate = tag_in("candidate_tag_name");
    Ok(Answer {
        notes: notes_in(value, feed, Some(&tag), "notes", "notes_minisig"),
        candidate_notes: notes_in(
            value,
            feed,
            candidate.as_deref(),
            "candidate_notes",
            "candidate_notes_minisig",
        ),
        tag,
        candidate,
    })
}

/// The list of what is new in `tag` that the answer carries in `field`,
/// signed in `signature`; empty when there is none, or none that holds.
/// A list that does not hold is a line in the log and nothing on screen:
/// the user can do nothing about it, and the version is still true.
fn notes_in(
    value: &serde_json::Value,
    feed: ReleaseFeed,
    tag: Option<&str>,
    field: &str,
    signature: &str,
) -> Vec<String> {
    let (Some(version), Some(text)) = (tag.and_then(Version::parse), value[field].as_str()) else {
        return Vec::new();
    };
    let signature = value[signature].as_str().unwrap_or_default();
    notes::verified(text, signature, &notes::key(), feed.app(), &version).unwrap_or_else(|why| {
        log::warn!("what is new in {version} is left out: {why}");
        Vec::new()
    })
}

fn check_error(detail: String) -> CoreError {
    CoreError::Sync {
        backend: "releases".to_owned(),
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = CHECK_EVERY;
    const NOW: u64 = 1_800_000_000;

    /// The answer the desktop app reads.
    fn read_answer(value: &serde_json::Value) -> CoreResult<Answer> {
        super::read_answer(value, ReleaseFeed::Desktop)
    }

    fn version(text: &str) -> Version {
        Version::parse(text).unwrap_or_else(|| panic!("{text} reads as a version"))
    }

    /// The site's file naming a release and nothing else.
    fn release(tag: &str) -> Answer {
        Answer {
            tag: tag.to_owned(),
            candidate: None,
            notes: Vec::new(),
            candidate_notes: Vec::new(),
        }
    }

    /// The site's file naming a release and a candidate.
    fn both(tag: &str, candidate: &str) -> Answer {
        Answer {
            candidate: Some(candidate.to_owned()),
            ..release(tag)
        }
    }

    /// A vault opened before today that knows of `latest`.
    fn knowing(latest: &str) -> UpdateRecord {
        UpdateRecord {
            first_session_at: Some(NOW - 10 * DAY),
            latest: Some(latest.to_owned()),
            ..UpdateRecord::default()
        }
    }

    #[test]
    fn a_tag_is_read_as_it_was_written_or_not_at_all() {
        let read = |tag: &str| read_answer(&serde_json::json!({ "tag_name": tag }));
        assert_eq!(read("v0.2.0").unwrap(), release("v0.2.0"));
        // The address the answer names is never read: the apps open
        // their own page.
        assert_eq!(
            read_answer(&serde_json::json!({
                "tag_name": "v0.2.0",
                "html_url": "https://evil.example/download",
            }))
            .unwrap(),
            release("v0.2.0")
        );
        assert!(read(&"9".repeat(33)).is_err());
        assert!(read("").is_err());
        assert!(read("v1.0.0 <b>").is_err());
        assert!(read_answer(&serde_json::json!({ "tag_name": 2 })).is_err());
        assert!(read_answer(&serde_json::json!({})).is_err());
    }

    /// The candidate is read beside the release, and one that is no tag
    /// takes nothing from the release.
    #[test]
    fn a_candidate_is_read_beside_the_release() {
        let read = |candidate: serde_json::Value| {
            read_answer(&serde_json::json!({
                "tag_name": "v0.1.1",
                "candidate_tag_name": candidate,
            }))
            .unwrap()
        };
        assert_eq!(read("v0.2.0-rc.1".into()), both("v0.1.1", "v0.2.0-rc.1"));
        for odd in [
            serde_json::Value::Null,
            2.into(),
            "".into(),
            "v0.2.0-rc.1 <b>".into(),
            "9".repeat(33).into(),
        ] {
            assert_eq!(read(odd.clone()), release("v0.1.1"), "{odd}");
        }
        assert!(
            read_answer(&serde_json::json!({ "candidate_tag_name": "v0.2.0-rc.1" })).is_err(),
            "a file that names no release is no answer"
        );
    }

    /// The file as the site writes it with both lists: each comes with
    /// its version, and only the one offered is shown.
    #[test]
    fn a_signed_list_is_read_beside_its_version() {
        use notes::tests::{CANDIDATE, CANDIDATE_SIGNATURE, DESKTOP, DESKTOP_SIGNATURE};
        let answer = read_answer(&serde_json::json!({
            "tag_name": "v0.2.0",
            "notes": DESKTOP,
            "notes_minisig": DESKTOP_SIGNATURE,
            "candidate_tag_name": "v0.2.0-rc.4",
            "candidate_notes": CANDIDATE,
            "candidate_notes_minisig": CANDIDATE_SIGNATURE,
        }))
        .unwrap();
        assert_eq!(answer.notes.len(), 3);
        assert_eq!(answer.candidate_notes, ["A window tells you what is new"]);

        let mut record = UpdateRecord::default();
        record.answered(&answer);
        let status = record.status("0.1.1");
        assert_eq!(status.announce.as_deref(), Some("0.2.0"));
        assert_eq!(status.notes, answer.notes);
        assert!(record.status("0.2.0").notes.is_empty(), "nothing newer");

        // The candidate alone comes after what runs.
        let earlier = Answer {
            tag: "v0.1.1".to_owned(),
            notes: Vec::new(),
            ..answer
        };
        record.candidates = true;
        record.answered(&earlier);
        let status = record.status("0.1.1");
        assert_eq!(status.announce.as_deref(), Some("0.2.0-rc.4"));
        assert_eq!(status.notes, earlier.candidate_notes);
        record.candidates = false;
        assert!(record.status("0.1.1").notes.is_empty());
    }

    /// Whatever is wrong with the list, the version is announced by its
    /// number: a list is never a reason to say nothing.
    #[test]
    fn a_list_that_does_not_hold_costs_the_list_alone() {
        use notes::tests::{ANDROID, ANDROID_SIGNATURE, DESKTOP, DESKTOP_SIGNATURE};
        let nothing = serde_json::Value::Null;
        for (why, tag, text, signature) in [
            ("no signature", "v0.2.0", DESKTOP.into(), nothing.clone()),
            ("no list", "v0.2.0", nothing, DESKTOP_SIGNATURE.into()),
            ("a list of numbers", "v0.2.0", 3.into(), 4.into()),
            (
                "another version",
                "v0.2.1",
                DESKTOP.into(),
                DESKTOP_SIGNATURE.into(),
            ),
            (
                "the other app",
                "v0.2.0",
                ANDROID.into(),
                ANDROID_SIGNATURE.into(),
            ),
            (
                "a changed line",
                "v0.2.0",
                DESKTOP.replace("mark", "link").into(),
                DESKTOP_SIGNATURE.into(),
            ),
        ] {
            let answer = read_answer(&serde_json::json!({
                "tag_name": tag,
                "notes": text,
                "notes_minisig": signature,
            }))
            .unwrap();
            assert_eq!(answer, release(tag), "{why}");
        }
        let answer = super::read_answer(
            &serde_json::json!({
                "tag_name": "v0.2.0",
                "notes": ANDROID,
                "notes_minisig": ANDROID_SIGNATURE,
            }),
            ReleaseFeed::Android,
        );
        assert_eq!(answer.unwrap().notes.len(), 3);
    }

    /// A list goes when the answer after it carries none.
    #[test]
    fn a_list_does_not_outlive_the_answer_it_came_in() {
        let mut record = UpdateRecord::default();
        record.answered(&Answer {
            notes: vec!["Alerts".to_owned()],
            ..release("v0.2.0")
        });
        record.answered(&release("v0.3.0"));
        assert!(record.status("0.1.1").notes.is_empty());
    }

    /// Off until it is settled, and settled once: what the app takes for
    /// granted never goes over a choice.
    #[test]
    fn a_notification_waits_for_a_choice_and_keeps_to_it() {
        let mut record = knowing("0.2.0");
        assert!(!record.status("0.1.1").notify);
        assert_eq!(record.status("0.1.1").notice, None);
        record.settle_notify(true);
        assert!(record.status("0.1.1").notify);
        assert_eq!(record.status("0.1.1").notice.as_deref(), Some("0.2.0"));
        record.notify = Some(false);
        record.settle_notify(true);
        assert!(!record.status("0.1.1").notify);
        assert_eq!(record.status("0.1.1").notice, None);
        assert_eq!(
            record.status("0.1.1").announce.as_deref(),
            Some("0.2.0"),
            "the window opens all the same"
        );
    }

    /// The switch of the notification is off with the check: a version
    /// known from before says nothing more on its own.
    #[test]
    fn a_version_found_before_is_said_no_more_once_the_check_is_off() {
        let mut record = knowing("0.2.0");
        record.settle_notify(true);
        record.automatic = false;
        let status = record.status("0.1.1");
        assert_eq!((status.announce, status.notice), (None, None));
        assert_eq!(status.available.as_deref(), Some("0.2.0"));
        assert!(status.notify, "the choice is kept for when it is back on");

        record.automatic = true;
        let status = record.status("0.1.1");
        assert_eq!(status.announce.as_deref(), Some("0.2.0"));
        assert_eq!(status.notice.as_deref(), Some("0.2.0"));
    }

    /// Whoever turns candidates off and on again does not hear twice of
    /// the release nor of the candidate.
    #[test]
    fn a_release_and_a_candidate_are_each_said_once() {
        let mut record = knowing("0.2.0");
        record.candidate = Some("0.3.0-rc.1".to_owned());
        record.settle_notify(true);
        for on in [false, true] {
            record.candidates = on;
            let said = record.status("0.1.1").notice.expect("not said yet");
            record.said(&Version::parse(&said).unwrap());
        }
        for on in [false, true] {
            record.candidates = on;
            assert_eq!(record.status("0.1.1").notice, None);
        }
    }

    /// Each version is said once, and one the user closed is not said.
    #[test]
    fn a_version_is_notified_once_and_never_after_it_was_closed() {
        let mut record = knowing("0.2.0");
        record.notify = Some(true);
        record.notified = Some("0.2.0".to_owned());
        assert_eq!(record.status("0.1.1").notice, None);
        assert_eq!(record.status("0.1.1").announce.as_deref(), Some("0.2.0"));

        record.answered(&release("v0.3.0"));
        assert_eq!(record.status("0.1.1").notice.as_deref(), Some("0.3.0"));
        record.dismiss(&version("0.3.0"));
        assert_eq!(record.status("0.1.1").notice, None);

        // Named by mistake, said, then taken back: the right one is said.
        let mut record = knowing("99.0.0");
        record.notify = Some(true);
        record.notified = Some("99.0.0".to_owned());
        record.answered(&release("v0.2.0"));
        assert_eq!(record.status("0.1.1").notice.as_deref(), Some("0.2.0"));
    }

    /// Every version from 0.1.1 on reads these two addresses: they never
    /// change.
    #[test]
    fn the_two_files_stay_where_they_are() {
        let at = |feed: ReleaseFeed| format!("{RELEASES_SITE}/{}", feed.file());
        assert_eq!(
            at(ReleaseFeed::Desktop),
            "https://gerfaut-wallet.com/releases/desktop.json"
        );
        assert_eq!(
            at(ReleaseFeed::Android),
            "https://gerfaut-wallet.com/releases/android.json"
        );
    }

    /// The check goes out straight, or through the Tor proxy, and never
    /// through a proxy the environment names.
    #[test]
    fn a_check_takes_no_proxy_but_tor() {
        assert!(!crate::chain::takes_a_proxy(&client(None).unwrap()));
        assert!(crate::chain::takes_a_proxy(
            &client(Some("127.0.0.1:9050")).unwrap()
        ));
    }

    #[test]
    fn a_leading_v_and_build_metadata_change_nothing() {
        assert_eq!(version("v1.2.3"), version("1.2.3"));
        assert_eq!(version("1.2.3+build.5"), version("1.2.3"));
        assert_eq!(version("v1.2.3-rc.1+sha.abc").to_string(), "1.2.3-rc.1");
        assert_eq!(version("0.10.0").to_string(), "0.10.0");
    }

    #[test]
    fn numbers_compare_as_numbers() {
        assert!(version("0.1.10") > version("0.1.9"));
        assert!(version("1.0.0") > version("0.99.99"));
        assert!(version("v0.2.0") > version("0.1.0"));
        assert_eq!(version("0.1.0").cmp(&version("v0.1.0")), Ordering::Equal);
    }

    /// The example of the specification, §11, in its order.
    #[test]
    fn pre_releases_follow_the_order_of_the_specification() {
        let ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ];
        for pair in ordered.windows(2) {
            assert!(version(pair[0]) < version(pair[1]), "{pair:?}");
        }
        assert!(version("0.2.0") > version("0.2.0-rc.1"));
        assert!(version("0.2.0-rc.1") > version("0.1.0"));
        assert!(version("1.0.0-0.3.7") < version("1.0.0-x.7.z.92"));
        assert!(version("1.0.0-x-y-z.--") > version("1.0.0-x"));
    }

    #[test]
    fn anything_else_is_not_a_version() {
        for text in [
            "",
            "nightly",
            "v",
            "1",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "1.2.3-01",
            "1.2.3-",
            "1.2.3-rc..1",
            "1.2.3+",
            "1.2.3+a+b",
            "1.2.3-rc_1",
            " 1.2.3",
            "1.2.3 ",
            "V1.2.3",
            "vv1.2.3",
            "-1.2.3",
            "1.2.3<b>",
            "<img src=x onerror=alert(1)>",
            "0.2.0<script>alert(1)</script>",
            "99999999999999999999.0.0",
            "1.2.3-99999999999999999999",
        ] {
            assert_eq!(Version::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_check_waits_a_day_after_the_first_session() {
        let fresh = UpdateRecord::default();
        assert!(!fresh.due(NOW), "no first session seen yet");
        let first = UpdateRecord {
            first_session_at: Some(NOW),
            ..UpdateRecord::default()
        };
        assert!(!first.due(NOW));
        assert!(!first.due(NOW + DAY - 1));
        assert!(first.due(NOW + DAY));
    }

    /// A clock a year ahead at the first launch, then set right: the
    /// first day still asks nothing, counted from the session that saw
    /// the right time.
    #[test]
    fn a_first_session_from_the_future_comes_back_to_now() {
        let mut record = UpdateRecord::default();
        record.session_at(NOW + 365 * DAY);
        assert!(
            !record.due(NOW),
            "a first session ahead holds the check back"
        );
        record.session_at(NOW);
        assert_eq!(record.first_session_at, Some(NOW));
        assert!(!record.due(NOW + DAY - 1));
        assert!(record.due(NOW + DAY));
        record.session_at(NOW + 2 * DAY);
        assert_eq!(
            record.first_session_at,
            Some(NOW),
            "a later session moves nothing"
        );
    }

    /// A clock behind at the first launch, never set or reset by a flat
    /// battery, then set right: the time it read starts nothing, and the
    /// first day is counted from the session that saw the right time.
    #[test]
    fn a_first_session_before_any_right_clock_starts_nothing() {
        let mut record = UpdateRecord::default();
        record.session_at(0);
        record.session_at(NO_RIGHT_CLOCK_BEFORE - 1);
        assert_eq!(record.first_session_at, None);
        assert!(!record.due(NOW), "no first session seen yet");
        record.session_at(NOW);
        assert_eq!(record.first_session_at, Some(NOW));
        assert!(!record.due(NOW + DAY - 1));
        assert!(record.due(NOW + DAY));

        let mut fresh = UpdateRecord::default();
        fresh.session_at(NO_RIGHT_CLOCK_BEFORE);
        assert_eq!(fresh.first_session_at, Some(NO_RIGHT_CLOCK_BEFORE));
    }

    #[test]
    fn a_check_goes_at_most_once_a_day() {
        let record = UpdateRecord {
            first_session_at: Some(NOW - 10 * DAY),
            checked_at: Some(NOW),
            ..UpdateRecord::default()
        };
        assert!(!record.due(NOW + 3600));
        assert!(!record.due(NOW + DAY - 1));
        assert!(record.due(NOW + DAY));
        // A clock that went back: the stamp holds nothing back.
        assert!(record.due(NOW - 60));
        let never = UpdateRecord {
            checked_at: None,
            ..record
        };
        assert!(never.due(NOW));
    }

    #[test]
    fn nothing_is_due_once_turned_off() {
        let off = UpdateRecord {
            automatic: false,
            first_session_at: Some(NOW - 10 * DAY),
            ..UpdateRecord::default()
        };
        assert!(!off.due(NOW));
    }

    #[test]
    fn only_a_newer_release_is_announced() {
        let status = knowing("0.2.0").status("0.1.0");
        assert_eq!(status.announce.as_deref(), Some("0.2.0"));
        assert_eq!(status.available.as_deref(), Some("0.2.0"));
        assert!(status.automatic);
        assert!(!status.tor_unavailable);

        for running in ["0.2.0", "0.3.0", "1.0.0"] {
            let status = knowing("0.2.0").status(running);
            assert_eq!(status.announce, None, "{running}");
            assert_eq!(status.available, None, "{running}");
        }
    }

    /// What someone running `running` is offered by `answer`, candidates
    /// on or off.
    fn offered(answer: &Answer, candidates: bool, running: &str) -> Option<String> {
        let mut record = UpdateRecord {
            candidates,
            ..UpdateRecord::default()
        };
        record.answered(answer);
        let status = record.status(running);
        assert_eq!(status.announce, status.available, "nothing was closed");
        status.available
    }

    /// The life of a version, step by step: each is offered to whoever
    /// runs one before it, and to nobody else.
    #[test]
    fn candidates_are_offered_in_their_order() {
        let steps = [
            ("0.1.1", release("v0.1.1")),
            ("0.2.0-rc.1", both("v0.1.1", "v0.2.0-rc.1")),
            ("0.2.0-rc.2", both("v0.1.1", "v0.2.0-rc.2")),
            ("0.2.0-rc.9", both("v0.1.1", "v0.2.0-rc.9")),
            ("0.2.0-rc.10", both("v0.1.1", "v0.2.0-rc.10")),
            ("0.2.0", release("v0.2.0")),
            // Left behind in the file, it comes before its release.
            ("0.2.0", both("v0.2.0", "v0.2.0-rc.10")),
        ];
        for (at, (named, answer)) in steps.iter().enumerate() {
            for (from, (running, _)) in steps.iter().enumerate() {
                let newer = from < at && running != named;
                assert_eq!(
                    offered(answer, true, running).as_deref(),
                    newer.then_some(*named),
                    "{named} to {running}"
                );
            }
        }
    }

    /// Off, a candidate is offered to nobody, whatever they run, and
    /// each still hears of the releases.
    #[test]
    fn without_the_setting_no_candidate_is_ever_offered() {
        assert!(!UpdateRecord::default().candidates, "off by default");
        for running in ["0.1.0", "0.1.1", "0.2.0-rc.1", "0.2.0"] {
            assert_eq!(
                offered(&both("v0.1.1", "v0.2.0-rc.2"), false, running).as_deref(),
                (running == "0.1.0").then_some("0.1.1"),
                "{running}"
            );
        }
        assert_eq!(
            offered(&release("v0.2.0"), false, "0.2.0-rc.1").as_deref(),
            Some("0.2.0"),
            "who runs a candidate hears of its release"
        );
    }

    /// The candidate says what it is, and a release never does.
    #[test]
    fn a_candidate_is_named_as_one() {
        let mut record = UpdateRecord {
            candidates: true,
            ..UpdateRecord::default()
        };
        record.answered(&both("v0.1.1", "v0.2.0-rc.1"));
        assert!(record.status("0.1.1").is_candidate);
        assert!(!record.status("0.2.0-rc.1").is_candidate, "nothing newer");
        record.answered(&both("v0.2.1", "v0.2.0-rc.1"));
        let status = record.status("0.1.1");
        assert_eq!(status.available.as_deref(), Some("0.2.1"));
        assert!(!status.is_candidate);
    }

    /// Only `-rc.N` is a candidate, and only in its own field: a beta,
    /// or a release put there, is offered to nobody.
    #[test]
    fn nothing_but_a_release_candidate_is_offered_as_one() {
        for odd in [
            "v0.2.0-beta.1",
            "v0.2.0-rc",
            "v0.2.0-rc.1.2",
            "v0.2.0-rc1",
            "v0.2.0-RC.1",
            "v0.2.0",
            "nightly",
        ] {
            assert_eq!(offered(&both("v0.1.1", odd), true, "0.1.1"), None, "{odd}");
        }
        assert_eq!(offered(&release("v0.2.0-rc.1"), true, "0.1.1"), None);
    }

    /// Turning the setting off takes back what it announced, and turning
    /// it on again brings it back: nothing is asked for either.
    #[test]
    fn turning_candidates_off_takes_back_the_notice() {
        let mut record = UpdateRecord {
            candidates: true,
            ..UpdateRecord::default()
        };
        record.answered(&both("v0.1.1", "v0.2.0-rc.1"));
        assert_eq!(
            record.status("0.1.1").announce.as_deref(),
            Some("0.2.0-rc.1")
        );
        record.candidates = false;
        let status = record.status("0.1.1");
        assert_eq!(status.announce, None);
        assert_eq!(status.available, None);
        assert!(!status.is_candidate);
        record.candidates = true;
        assert_eq!(
            record.status("0.1.1").announce.as_deref(),
            Some("0.2.0-rc.1")
        );
    }

    #[test]
    fn a_candidate_taken_back_is_no_longer_offered() {
        let mut record = UpdateRecord {
            candidates: true,
            ..UpdateRecord::default()
        };
        record.answered(&both("v0.1.1", "v0.2.0-rc.1"));
        record.answered(&release("v0.1.1"));
        assert_eq!(record.status("0.1.1").available, None);
    }

    /// Closing a candidate holds through the answers that name it again,
    /// lets the next one and the release through, and says nothing about
    /// a release that comes before it.
    #[test]
    fn a_closed_candidate_closes_no_release() {
        let mut record = UpdateRecord {
            candidates: true,
            ..UpdateRecord::default()
        };
        let announce = |record: &UpdateRecord| record.status("0.1.1").announce;
        record.answered(&both("v0.1.1", "v0.2.0-rc.1"));
        record.dismiss(&version("0.2.0-rc.1"));
        record.answered(&both("v0.1.1", "v0.2.0-rc.1"));
        assert_eq!(announce(&record), None);

        record.answered(&both("v0.1.2", "v0.2.0-rc.1"));
        assert_eq!(
            announce(&record),
            None,
            "0.1.2 comes before what was closed"
        );
        record.candidates = false;
        assert_eq!(announce(&record).as_deref(), Some("0.1.2"));

        record.candidates = true;
        record.answered(&both("v0.1.2", "v0.2.0-rc.2"));
        assert_eq!(announce(&record).as_deref(), Some("0.2.0-rc.2"));
        record.dismiss(&version("0.2.0-rc.2"));
        record.answered(&release("v0.2.0"));
        assert_eq!(announce(&record).as_deref(), Some("0.2.0"));
    }

    /// A candidate named by mistake, closed, then taken back: the right
    /// one is announced.
    #[test]
    fn a_candidate_below_the_closed_one_reopens_the_notice() {
        let mut record = UpdateRecord {
            candidates: true,
            ..UpdateRecord::default()
        };
        record.answered(&both("v0.1.1", "v9.0.0-rc.1"));
        record.dismiss(&version("9.0.0-rc.1"));
        record.answered(&both("v0.1.1", "v0.2.0-rc.1"));
        assert_eq!(
            record.status("0.1.1").announce.as_deref(),
            Some("0.2.0-rc.1")
        );
    }

    /// A pre-release in the place of the release is never announced, not
    /// even to someone running one; the release it prepares is announced
    /// to them.
    #[test]
    fn a_pre_release_is_never_announced() {
        for running in ["0.1.0", "0.2.0-rc.1", "0.3.0-beta"] {
            assert_eq!(
                knowing("0.3.0-rc.1").status(running).announce,
                None,
                "{running}"
            );
        }
        assert_eq!(
            knowing("0.2.0").status("0.2.0-rc.1").announce.as_deref(),
            Some("0.2.0")
        );
        let mut record = knowing("0.2.0");
        record.answered(&release("v0.3.0-rc.1"));
        assert_eq!(record.latest, None, "a pre-release named takes back");
    }

    #[test]
    fn an_answer_is_kept_in_its_one_form() {
        let mut record = UpdateRecord::default();
        record.answered(&release("v0.2.0+build.7"));
        assert_eq!(record.latest.as_deref(), Some("0.2.0"));
        record.answered(&release("nightly"));
        assert_eq!(record.latest, None, "no version, nothing known");
        record.answered(&release("v0.1.0"));
        assert_eq!(record.latest.as_deref(), Some("0.1.0"));
    }

    #[test]
    fn a_closed_release_stays_closed_and_a_newer_one_shows() {
        let mut record = knowing("0.2.0");
        record.dismiss(&version("0.2.0"));
        let status = record.status("0.1.0");
        assert_eq!(status.announce, None);
        assert_eq!(
            status.available.as_deref(),
            Some("0.2.0"),
            "About still offers it"
        );

        record.answered(&release("v0.3.0"));
        assert_eq!(record.status("0.1.0").announce.as_deref(), Some("0.3.0"));

        // An older one closed later does not reopen what was closed.
        record.dismiss(&version("0.3.0"));
        record.dismiss(&version("0.2.0"));
        assert_eq!(record.dismissed.as_deref(), Some("0.3.0"));
        assert_eq!(record.status("0.1.0").announce, None);
    }

    /// A release the site named once and then took back does not keep
    /// the notice closed: the notice closed on 99.0.0, an answer that
    /// names 0.2.0 announces 0.2.0, and the closing is gone. An answer
    /// that names the release closed, or no release, keeps it closed.
    #[test]
    fn a_release_taken_back_reopens_the_notice_below_it() {
        let mut record = UpdateRecord::default();
        record.answered(&release("v99.0.0"));
        record.dismiss(&version("99.0.0"));
        record.answered(&release("v0.2.0"));
        let status = record.status("0.1.1");
        assert_eq!(status.available.as_deref(), Some("0.2.0"));
        assert_eq!(status.announce.as_deref(), Some("0.2.0"));
        assert_eq!(record.dismissed, None);

        record.dismiss(&version("0.2.0"));
        record.answered(&release("v0.2.0"));
        assert_eq!(record.status("0.1.1").announce, None);
        record.answered(&release("not a release"));
        assert_eq!(record.dismissed.as_deref(), Some("0.2.0"));
        record.answered(&release("v0.3.0"));
        assert_eq!(record.status("0.1.1").announce.as_deref(), Some("0.3.0"));
    }

    /// What the vault holds is read as a version or not at all: a value
    /// written by hand, or by a build that kept another form, says
    /// nothing.
    #[test]
    fn a_stored_value_that_is_no_version_says_nothing() {
        assert_eq!(knowing("<b>9.9.9</b>").status("0.1.0").announce, None);
        assert_eq!(knowing("0.2.0").status("garbage").announce, None);
        let record = UpdateRecord {
            dismissed: Some("garbage".to_owned()),
            ..knowing("0.2.0")
        };
        assert_eq!(record.status("0.1.0").announce.as_deref(), Some("0.2.0"));
    }

    #[test]
    fn a_vault_written_before_reads_as_on_and_knowing_nothing() {
        let record: UpdateRecord = serde_json::from_str("{}").unwrap();
        assert_eq!(record, UpdateRecord::default());
        assert!(record.automatic);
        assert_eq!(
            record.status("0.1.0"),
            UpdateStatus {
                automatic: true,
                candidates: false,
                announce: None,
                available: None,
                is_candidate: false,
                notes: Vec::new(),
                notify: false,
                notice: None,
                tor_unavailable: false,
            }
        );
    }

    /// Live. The site answers each file with a version, as the check
    /// asks for it. Ignored: it needs the network.
    #[tokio::test]
    #[ignore = "talks to the site"]
    async fn the_site_answers_each_file() {
        for feed in [ReleaseFeed::Desktop, ReleaseFeed::Android] {
            let answer = ask_site(RELEASES_SITE, feed, None)
                .await
                .unwrap_or_else(|error| panic!("{} answers: {error}", feed.file()));
            assert!(Version::parse(&answer.tag).is_some(), "{answer:?}");
        }
    }

    /// Live. The site answers through Tor too, the route of a wallet
    /// with an onion node: a host that turned exits away would leave
    /// those wallets without a notice, silently. Ignored: it bootstraps
    /// the embedded client, which takes up to a minute.
    #[cfg(feature = "embedded-tor")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "bootstraps Tor and talks to the site"]
    async fn the_site_answers_through_tor() {
        use crate::chain::tor::{TorMode, TorSettings, TorUse};
        let dir = tempfile::tempdir().unwrap();
        let settings = TorSettings {
            mode: TorMode::Embedded,
            socks_proxy: None,
        };
        let route = crate::chain::tor::resolve(&settings, dir.path())
            .await
            .expect("the embedded client bootstraps");
        for feed in [ReleaseFeed::Desktop, ReleaseFeed::Android] {
            let answer = ask_site(RELEASES_SITE, feed, Some(&route.proxy(TorUse::UpdateCheck)))
                .await
                .unwrap_or_else(|error| panic!("{} answers over Tor: {error}", feed.file()));
            assert!(Version::parse(&answer.tag).is_some(), "{answer:?}");
        }
    }
}
