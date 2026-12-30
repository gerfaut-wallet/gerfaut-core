//! What the core remembers of the price between two asks: the last
//! quote in each currency, the exchange rates of the day, and how long
//! each host is left alone after it failed.
//!
//! A host that fails is not a price that disappears. The next source is
//! asked in the same breath, and what is remembered here keeps the one
//! that failed out of the asks that follow, later and later
//! ([`backoff_secs`]), never sooner than its `Retry-After`. When none
//! gives a price, the last quote stays on screen with its age for
//! [`KEEP_SECS`], and the screens only call it trouble once a second
//! round failed too ([`PriceTrouble::lasting`]). However many screens
//! ask, at most one request reaches a host per wait.
//!
//! Every function takes the time: the rules are tested on a clock the
//! tests hold.

use serde::{Deserialize, Serialize};

use super::{
    ChartNeeds, DollarRates, FiatCurrency, Host, PriceQuote, PriceSource, REFRESH_SECS, RatesNeed,
    Round,
};

/// How long the last quote in a currency stands in for the price while
/// no source gives one. Past it the amounts show no fiat: a price that old is
/// no longer a fair guess at what bitcoin is worth.
pub const KEEP_SECS: u64 = 6 * 3600;

/// Longest wait between two asks of a host that keeps failing.
pub const MAX_BACKOFF_SECS: u64 = 30 * 60;

/// Longest wait a `Retry-After` is followed for. A host that names a
/// longer one is asked again after this: one request an hour is
/// nothing to a rate limit.
pub const MAX_RETRY_AFTER_SECS: u64 = 3600;

/// How many rounds in a row without a price make trouble worth saying.
/// One is a blip
/// (a timeout, a phone back from sleep before its network): the next
/// ask, a minute later, usually goes through.
const ROUNDS_TO_SAY: u32 = 2;

/// A quote younger than this is answered again rather than asked again:
/// two screens, or an app that comes back to the front twice in a few
/// seconds, never cost two requests.
const REUSE_SECS: u64 = 30;

/// The longest hold the keeper ever sets.
const LONGEST_WAIT_SECS: u64 = if MAX_RETRY_AFTER_SECS > MAX_BACKOFF_SECS {
    MAX_RETRY_AFTER_SECS
} else {
    MAX_BACKOFF_SECS
};

/// The price as the screens should show it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PriceReading {
    /// A source answered at the last ask.
    Fresh { quote: PriceQuote },
    /// No source gives a price; the last quote, younger than
    /// [`KEEP_SECS`], stands in, its age in `quote.at`.
    Kept {
        quote: PriceQuote,
        trouble: PriceTrouble,
    },
    /// No source gives a price and no quote stands in: amounts show no
    /// fiat.
    Missing { trouble: PriceTrouble },
}

impl PriceReading {
    /// The quote an amount may be priced with.
    pub fn quote(&self) -> Option<&PriceQuote> {
        match self {
            PriceReading::Fresh { quote } | PriceReading::Kept { quote, .. } => Some(quote),
            PriceReading::Missing { .. } => None,
        }
    }
}

/// Why there is no new price, since when, and when one is asked again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceTrouble {
    /// What went wrong with the host that is asked again soonest.
    pub kind: TroubleKind,
    /// What no host gives.
    pub lacks: Lacking,
    /// Unix seconds of the first round in a row without a price.
    pub since: u64,
    /// Unix seconds before which the core asks no one again: an ask
    /// before it answers this reading.
    pub next_try: u64,
    /// Whether the screens say it: two rounds in a row gave no price, or
    /// Tor, which no wait fixes, is missing. A single one is quiet.
    pub lasting: bool,
    /// Whether a person's "Try again" reaches a host before `next_try`.
    /// It reaches none when every one it needs asked for its wait.
    pub retry: bool,
}

/// What a price on screen is short of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lacking {
    /// The price itself: no source gives one.
    Price,
    /// The exchange rate of a converted currency: the sources may well
    /// answer, and a currency they quote has its price.
    ExchangeRate,
}

/// What went wrong with the last ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TroubleKind {
    /// Too many requests (HTTP 429). A limit counts by address: a shared
    /// one (a mobile carrier, a VPN, a Tor exit) reaches it with
    /// requests that are not ours.
    RateLimited,
    /// No answer: no connection, a timeout, or a server error (5xx).
    Unreachable,
    /// An answer that is no price: refused (403, often to a Tor exit),
    /// not found, or a body that does not read as a price.
    Refused,
    /// A backend is an onion, so the price goes through Tor, and Tor
    /// cannot be had: nothing was sent.
    Tor,
}

/// One failed ask, as the fetch saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    pub kind: TroubleKind,
    /// The wait the host named, in seconds.
    pub retry_after: Option<u64>,
    pub detail: String,
}

impl Failure {
    /// Whether the host asked to be left alone: a wait it named, or a
    /// limit reached.
    pub fn asks_to_wait(&self) -> bool {
        self.kind == TroubleKind::RateLimited || self.retry_after.is_some()
    }
}

/// How long a host is left alone after its `failures`-th failure in
/// a row: the refresh cadence, doubled at each failure, up to
/// [`MAX_BACKOFF_SECS`].
pub fn backoff_secs(failures: u32) -> u64 {
    let doublings = failures.saturating_sub(1).min(16);
    (REFRESH_SECS << doublings).min(MAX_BACKOFF_SECS)
}

/// A host that failed, until it answers again.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hold {
    failures: u32,
    kind: TroubleKind,
    since: u64,
    next_try: u64,
    /// The host asked for the wait (a 429, or a `Retry-After`): a "Try
    /// again" does not cut it short.
    asked_for: bool,
}

/// Rounds in a row that gave no price, whoever failed.
#[derive(Debug, Clone, Copy)]
struct Dry {
    since: u64,
    rounds: u32,
}

/// What an ask for the price calls for.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Plan {
    /// Nothing to send: this answers it.
    Answer(PriceReading),
    /// `sources` in turn, and the rates of the day beside them, as
    /// `rates` says.
    Ask {
        sources: Vec<PriceSource>,
        rates: RatesNeed,
    },
}

/// What stands between a currency and its price.
#[derive(Debug, Clone, Copy)]
struct Block<'a> {
    hold: &'a Hold,
    lacks: Lacking,
    until: u64,
}

/// The last quote in each currency, the rates of the day, and the hold
/// of each failing host.
#[derive(Debug, Default)]
pub(crate) struct PriceKeeper {
    quotes: Vec<PriceQuote>,
    rates: Option<DollarRates>,
    holds: Vec<(Host, Hold)>,
    dry: Option<Dry>,
}

impl PriceKeeper {
    fn quote(&self, currency: FiatCurrency) -> Option<&PriceQuote> {
        self.quotes.iter().find(|quote| quote.currency == currency)
    }

    /// The hold of `host` as it stands at `now`. One that ends further
    /// off than any wait the keeper sets was set before the clock went
    /// back: it is not followed, or the price would freeze for as long
    /// as the clock jumped.
    fn hold(&self, host: Host, now: u64) -> Option<&Hold> {
        self.holds
            .iter()
            .find(|(held, _)| *held == host)
            .map(|(_, hold)| hold)
            .filter(|hold| hold.next_try <= now.saturating_add(LONGEST_WAIT_SECS))
    }

    /// The hold that keeps `host` from being asked at `now`. `forced`, a
    /// person asked: only a wait the host asked for stands.
    fn waiting(&self, host: Host, now: u64, forced: bool) -> Option<&Hold> {
        self.hold(host, now)
            .filter(|hold| now < hold.next_try && (!forced || hold.asked_for))
    }

    /// The last quote in `currency`, while it may still stand in for the
    /// price: [`KEEP_SECS`] either side of `now`, so a clock that went
    /// back does not keep a quote for ever.
    pub fn latest(&self, currency: FiatCurrency, now: u64) -> Option<PriceQuote> {
        self.quote(currency)
            .filter(|quote| quote.at.abs_diff(now) <= KEEP_SECS)
            .cloned()
    }

    /// The rate that turns dollars into `currency`, one that needs it.
    fn dollar_rate(&self, currency: FiatCurrency, now: u64) -> Option<f64> {
        self.rates.as_ref()?.rate(currency, now)
    }

    /// Whether a price of the sources can be shown in `currency` with
    /// what is known at `now`.
    fn can_convert(&self, currency: FiatCurrency, now: u64) -> bool {
        !currency.is_converted() || self.dollar_rate(currency, now).is_some()
    }

    /// What a price in `currency` calls for beside the sources.
    fn rates_need(&self, currency: FiatCurrency, now: u64) -> RatesNeed {
        if !currency.is_converted() {
            return RatesNeed::Nothing;
        }
        match &self.rates {
            Some(rates) if self.can_convert(currency, now) && !rates.is_late(now) => {
                if rates.is_recent(now) {
                    RatesNeed::Nothing
                } else {
                    RatesNeed::Newer
                }
            }
            _ => RatesNeed::Awaited,
        }
    }

    /// What keeps a price in `currency` from being had at `now`: when
    /// every source waits, the one free soonest, and of two free at the
    /// same time the one that did not ask for its wait; when no rate
    /// converts it, the rates. It needs both, so it waits for the later,
    /// and the price is what is said of the two.
    fn blocked_by(&self, currency: FiatCurrency, now: u64, forced: bool) -> Option<Block<'_>> {
        let sources: Option<Vec<&Hold>> = PriceSource::ALL
            .into_iter()
            .map(|source| self.waiting(Host::Source(source), now, forced))
            .collect();
        let source = sources.and_then(|holds| {
            holds
                .into_iter()
                .min_by_key(|hold| (hold.next_try, hold.asked_for))
        });
        let rates = if self.can_convert(currency, now) {
            None
        } else {
            self.waiting(Host::Rates, now, forced)
        };
        let (hold, lacks) = match (source, rates) {
            (Some(hold), _) => (hold, Lacking::Price),
            (None, Some(hold)) => (hold, Lacking::ExchangeRate),
            (None, None) => return None,
        };
        let until = rates.map_or(hold.next_try, |rates| rates.next_try.max(hold.next_try));
        Some(Block { hold, lacks, until })
    }

    /// The reading in `currency` while `block` stands in the way.
    fn reading_under(&self, block: Block<'_>, currency: FiatCurrency, now: u64) -> PriceReading {
        let Block { hold, lacks, until } = block;
        let trouble = PriceTrouble {
            kind: hold.kind,
            lacks,
            since: self.dry.map_or(hold.since, |dry| dry.since),
            next_try: until,
            lasting: hold.kind == TroubleKind::Tor
                || self.dry.is_some_and(|dry| dry.rounds >= ROUNDS_TO_SAY),
            retry: self.blocked_by(currency, now, true).is_none(),
        };
        match self.latest(currency, now) {
            Some(quote) => PriceReading::Kept { quote, trouble },
            None => PriceReading::Missing { trouble },
        }
    }

    /// What an ask for the price in `currency` at `now` calls for.
    /// `forced`, a person asked: only a wait a host asked for holds it
    /// back.
    pub fn plan(&self, currency: FiatCurrency, now: u64, forced: bool) -> Plan {
        let recent = self
            .quote(currency)
            .filter(|quote| quote.at <= now && now - quote.at < REUSE_SECS);
        if let Some(quote) = recent {
            let quote = quote.clone();
            return Plan::Answer(PriceReading::Fresh { quote });
        }
        if let Some(block) = self.blocked_by(currency, now, forced) {
            return Plan::Answer(self.reading_under(block, currency, now));
        }
        let rates = if self.waiting(Host::Rates, now, forced).is_some() {
            RatesNeed::Nothing
        } else {
            self.rates_need(currency, now)
        };
        Plan::Ask {
            sources: PriceSource::ALL
                .into_iter()
                .filter(|&source| self.waiting(Host::Source(source), now, forced).is_none())
                .collect(),
            rates,
        }
    }

    /// Takes what a round of asks for `currency` brought by `now`:
    /// whoever answered is free again, whoever failed is left alone, and
    /// the reading is what the screens show.
    pub fn settle(&mut self, currency: FiatCurrency, round: Round, now: u64) -> PriceReading {
        for (host, failure) in &round.failures {
            self.hold_host(*host, failure, now);
        }
        let lacks = if round.quote.is_some() {
            Lacking::ExchangeRate
        } else {
            Lacking::Price
        };
        // Why this round went without it: the last to fail of those who
        // give it.
        let gives = |host: Host| (host == Host::Rates) == (lacks == Lacking::ExchangeRate);
        let kind = round
            .failures
            .iter()
            .rfind(|(host, _)| gives(*host))
            .map_or(TroubleKind::Unreachable, |(_, failure)| failure.kind);
        if let Some(rates) = round.rates {
            self.free(Host::Rates);
            self.rates = Some(rates);
        }
        if let Some(quote) = round.quote {
            self.free(Host::Source(quote.source));
            if let Some(quote) = self.in_currency(quote, currency, now) {
                self.dry = None;
                self.quotes.retain(|kept| kept.currency != currency);
                self.quotes.push(quote.clone());
                return PriceReading::Fresh { quote };
            }
        }
        let (since, rounds) = self.dry.map_or((now, 0), |dry| (dry.since, dry.rounds));
        self.dry = Some(Dry {
            since: since.min(now),
            rounds: rounds.saturating_add(1),
        });
        match self.blocked_by(currency, now, false) {
            Some(block) => self.reading_under(block, currency, now),
            // A wait ended during the round, or the rates went out of
            // date: the next ask goes out at once.
            None => {
                let hold = Hold {
                    failures: 0,
                    kind,
                    since: now,
                    next_try: now,
                    asked_for: false,
                };
                let block = Block {
                    hold: &hold,
                    lacks,
                    until: now,
                };
                self.reading_under(block, currency, now)
            }
        }
    }

    /// `quote` as it reads in `currency`: itself, or converted from the
    /// dollar.
    fn in_currency(
        &self,
        quote: PriceQuote,
        currency: FiatCurrency,
        now: u64,
    ) -> Option<PriceQuote> {
        if quote.currency == currency {
            return Some(quote);
        }
        Some(PriceQuote {
            rate: quote.rate * self.dollar_rate(currency, now)?,
            currency,
            ..quote
        })
    }

    /// What an earlier run kept, taken where this one has nothing yet.
    /// It then stands in like any other, for as long as [`Self::latest`]
    /// and [`DollarRates::rate`] let it.
    pub fn restore(&mut self, quote: Option<PriceQuote>, rates: Option<DollarRates>) {
        if let Some(quote) = quote
            && self.quote(quote.currency).is_none()
        {
            self.quotes.push(quote);
        }
        if self.rates.is_none() {
            self.rates = rates;
        }
    }

    /// Records the failure of `host`, asked for the price: it is left
    /// alone for the backoff, or for the wait it named when that is
    /// longer.
    fn hold_host(&mut self, host: Host, failure: &Failure, now: u64) {
        let known = self.holds.iter().find(|(held, _)| *held == host);
        let (failures, since) = match known {
            Some((_, hold)) => (hold.failures.saturating_add(1), hold.since.min(now)),
            None => (1, now),
        };
        // Tor is a matter of this machine, which no wait on a source
        // fixes: asked again at the cadence, as soon as Tor may be back.
        let backoff = match failure.kind {
            TroubleKind::Tor => REFRESH_SECS,
            _ => backoff_secs(failures),
        };
        let named = named_wait(failure);
        let hold = Hold {
            failures,
            kind: failure.kind,
            since,
            next_try: now + backoff.max(named.unwrap_or(0)),
            asked_for: failure.asks_to_wait(),
        };
        self.put_hold(host, hold);
    }

    /// A host that asked a price series to wait at `now`: the price waits
    /// for it too, as long as it asked, without counting as a round
    /// without a price. A chart is no price on screen, and what holds it
    /// back does not make the price's trouble worth saying any sooner.
    pub fn note_wait(&mut self, host: Host, failure: &Failure, now: u64) {
        let until = now + named_wait(failure).unwrap_or(0).max(REFRESH_SECS);
        let hold = match self.hold(host, now) {
            Some(hold) => Hold {
                next_try: hold.next_try.max(until),
                asked_for: true,
                ..hold.clone()
            },
            // No failed price ask yet: the next one that fails is the
            // first.
            None => Hold {
                failures: 0,
                kind: failure.kind,
                since: now,
                next_try: until,
                asked_for: true,
            },
        };
        self.put_hold(host, hold);
    }

    fn put_hold(&mut self, host: Host, hold: Hold) {
        self.free(host);
        self.holds.push((host, hold));
    }

    fn free(&mut self, host: Host) {
        self.holds.retain(|(held, _)| *held != host);
    }

    /// The sources a price series is asked of at `now`, in order: none
    /// that asked to be left alone, and one that just failed after the
    /// others. In `Err`, when the wait that leaves none, or the one the
    /// rates asked for, ends. What `needs` leaves out is in memory, and
    /// no wait holds it back.
    pub fn sources_for_a_chart(
        &self,
        needs: ChartNeeds,
        now: u64,
    ) -> Result<Vec<PriceSource>, u64> {
        // As if a person asked: a chart is, by opening it.
        let waits = |host: Host| self.waiting(host, now, true).map(|hold| hold.next_try);
        if needs.rates
            && let Some(until) = waits(Host::Rates)
        {
            return Err(until);
        }
        if !needs.prices {
            return Ok(PriceSource::ALL.to_vec());
        }
        let mut free: Vec<PriceSource> = PriceSource::ALL
            .into_iter()
            .filter(|&source| waits(Host::Source(source)).is_none())
            .collect();
        free.sort_by_key(|&source| self.hold(Host::Source(source), now).is_some());
        if !free.is_empty() {
            return Ok(free);
        }
        Err(PriceSource::ALL
            .into_iter()
            .filter_map(|source| waits(Host::Source(source)))
            .min()
            .unwrap_or(now))
    }

    /// Makes what is kept `secs` older: the clock moving on, for tests
    /// that run on the real one.
    #[cfg(test)]
    pub fn age_by(&mut self, secs: u64) {
        for quote in &mut self.quotes {
            quote.at = quote.at.saturating_sub(secs);
        }
        if let Some(rates) = &mut self.rates {
            rates.at = rates.at.saturating_sub(secs);
        }
    }
}

/// How much newer than the stored quote an answer must be to take its
/// place in the vault. The vault is written whole: a quote a minute
/// would rewrite it sixty times an hour, for a restart that needs a
/// price, not the latest one.
pub(crate) const STORE_EVERY_SECS: u64 = 15 * 60;

/// Whether `quote`, just answered, goes in the place of the one the
/// vault keeps: always in a currency the vault has no quote in,
/// otherwise every [`STORE_EVERY_SECS`], or at once when the stored one
/// is dated after it, the clock having gone back since.
pub(crate) fn worth_storing(stored: Option<&PriceQuote>, quote: &PriceQuote) -> bool {
    match stored {
        Some(stored) if stored.currency == quote.currency => {
            quote.at < stored.at || quote.at - stored.at >= STORE_EVERY_SECS
        }
        _ => true,
    }
}

/// The wait a failure's host named, within [`MAX_RETRY_AFTER_SECS`].
fn named_wait(failure: &Failure) -> Option<u64> {
    failure
        .retry_after
        .map(|secs| secs.min(MAX_RETRY_AFTER_SECS))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    const T0: u64 = 1_800_000_000;
    const FIRST: Host = Host::Source(PriceSource::MempoolSpace);
    const SECOND: Host = Host::Source(PriceSource::MempoolEmzy);
    const EUR: FiatCurrency = FiatCurrency::Eur;
    const INR: FiatCurrency = FiatCurrency::Inr;

    fn quote(at: u64) -> PriceQuote {
        PriceQuote {
            rate: 84_000.0,
            currency: EUR,
            source: PriceSource::MempoolSpace,
            at,
        }
    }

    fn failure(kind: TroubleKind, retry_after: Option<u64>) -> Failure {
        Failure {
            kind,
            retry_after,
            detail: String::new(),
        }
    }

    /// A round the first source answered, in euros.
    fn answered(at: u64) -> Round {
        Round {
            quote: Some(quote(at)),
            ..Round::default()
        }
    }

    /// A round where every host of `hosts` failed the same way.
    fn failed(hosts: &[Host], kind: TroubleKind, retry_after: Option<u64>) -> Round {
        Round {
            failures: hosts
                .iter()
                .map(|&host| (host, failure(kind, retry_after)))
                .collect(),
            ..Round::default()
        }
    }

    /// A round no source answered.
    fn silence() -> Round {
        failed(&[FIRST, SECOND], TroubleKind::Unreachable, None)
    }

    /// A round for a converted currency: bitcoin at 90,000 dollars.
    fn dollars(at: u64, rates: Option<DollarRates>) -> Round {
        Round {
            quote: Some(PriceQuote {
                rate: 90_000.0,
                currency: FiatCurrency::Usd,
                source: PriceSource::MempoolSpace,
                at,
            }),
            rates,
            failures: Vec::new(),
        }
    }

    /// 93 rupees to the dollar.
    fn rupees(at: u64) -> DollarRates {
        DollarRates {
            at,
            rates: BTreeMap::from([(INR, 93.0)]),
        }
    }

    /// What a first chart in euros has to ask for.
    const PRICES: ChartNeeds = ChartNeeds {
        prices: true,
        rates: false,
    };
    /// The same in rupees.
    const BOTH: ChartNeeds = ChartNeeds {
        prices: true,
        rates: true,
    };

    fn asks(sources: &[Host], rates: RatesNeed) -> Plan {
        Plan::Ask {
            sources: sources
                .iter()
                .map(|host| match host {
                    Host::Source(source) => *source,
                    Host::Rates => unreachable!("not a source"),
                })
                .collect(),
            rates,
        }
    }

    fn sends_nothing(keeper: &PriceKeeper, now: u64, forced: bool) -> bool {
        matches!(keeper.plan(EUR, now, forced), Plan::Answer(_))
    }

    fn trouble(reading: &PriceReading) -> &PriceTrouble {
        match reading {
            PriceReading::Kept { trouble, .. } | PriceReading::Missing { trouble } => trouble,
            PriceReading::Fresh { .. } => panic!("no trouble in {reading:?}"),
        }
    }

    /// One failed round after a good one: the quote stays, with its age,
    /// and the failure is quiet.
    #[test]
    fn one_failure_keeps_the_last_quote_quietly() {
        let mut keeper = PriceKeeper::default();
        keeper.settle(EUR, answered(T0), T0);
        let reading = keeper.settle(EUR, silence(), T0 + 60);
        let PriceReading::Kept {
            quote: kept,
            trouble,
        } = reading
        else {
            panic!("{reading:?}");
        };
        assert_eq!(kept, quote(T0));
        assert!(!trouble.lasting);
        assert_eq!(trouble.since, T0 + 60);
    }

    /// A second round in a row without a price is trouble the screens
    /// say.
    #[test]
    fn a_second_failure_in_a_row_is_said() {
        let mut keeper = PriceKeeper::default();
        let first = keeper.settle(EUR, silence(), T0);
        assert!(matches!(first, PriceReading::Missing { ref trouble } if !trouble.lasting));
        let second = keeper.settle(EUR, silence(), T0 + 60);
        let PriceReading::Missing { trouble } = second else {
            panic!("{second:?}");
        };
        assert!(trouble.lasting);
        assert_eq!(
            trouble.since, T0,
            "the trouble dates from the first failure"
        );
    }

    /// Tor missing is said at once: waiting does not bring it.
    #[test]
    fn tor_missing_is_said_at_once() {
        let mut keeper = PriceKeeper::default();
        let round = Round::without_tor(&PriceSource::ALL, String::new());
        let reading = keeper.settle(EUR, round, T0);
        let PriceReading::Missing { trouble } = reading else {
            panic!("{reading:?}");
        };
        assert_eq!(trouble.kind, TroubleKind::Tor);
        assert!(trouble.lasting);
        assert_eq!(trouble.next_try, T0 + REFRESH_SECS);
    }

    /// Past [`KEEP_SECS`] the quote no longer stands in.
    #[test]
    fn a_quote_too_old_stands_in_no_longer() {
        let mut keeper = PriceKeeper::default();
        keeper.settle(EUR, answered(T0), T0);
        let kept = keeper.settle(EUR, silence(), T0 + KEEP_SECS);
        assert!(matches!(kept, PriceReading::Kept { .. }), "{kept:?}");
        let gone = keeper.settle(EUR, silence(), T0 + KEEP_SECS + 1);
        assert!(matches!(gone, PriceReading::Missing { .. }), "{gone:?}");
    }

    /// The waits double from the cadence and stop at the cap.
    #[test]
    fn the_waits_double_up_to_the_cap() {
        let waits: Vec<u64> = (1..=8).map(backoff_secs).collect();
        assert_eq!(waits, [60, 120, 240, 480, 960, 1800, 1800, 1800]);
        assert_eq!(backoff_secs(u32::MAX), MAX_BACKOFF_SECS);
    }

    /// Until the wait is over, an ask is answered without a request;
    /// after it, both sources are asked, in their order.
    #[test]
    fn nothing_is_asked_before_the_wait_is_over() {
        let mut keeper = PriceKeeper::default();
        assert_eq!(
            keeper.plan(EUR, T0, false),
            asks(&[FIRST, SECOND], RatesNeed::Nothing)
        );
        keeper.settle(EUR, silence(), T0);
        assert!(sends_nothing(&keeper, T0 + 59, false));
        assert_eq!(
            keeper.plan(EUR, T0 + 60, false),
            asks(&[FIRST, SECOND], RatesNeed::Nothing)
        );
        keeper.settle(EUR, silence(), T0 + 60);
        assert!(sends_nothing(&keeper, T0 + 179, false));
        assert!(!sends_nothing(&keeper, T0 + 180, false));
    }

    /// The second source stands in for the first: the price is fresh,
    /// nothing is said, and the first is left alone for its wait, then
    /// comes first again.
    #[test]
    fn the_second_source_stands_in_without_a_word() {
        let mut keeper = PriceKeeper::default();
        let from_second = |at| Round {
            quote: Some(PriceQuote {
                source: PriceSource::MempoolEmzy,
                ..quote(at)
            }),
            ..failed(&[FIRST], TroubleKind::RateLimited, Some(600))
        };
        let reading = keeper.settle(EUR, from_second(T0), T0);
        assert!(
            matches!(&reading, PriceReading::Fresh { quote } if quote.source == PriceSource::MempoolEmzy),
            "{reading:?}"
        );
        assert_eq!(
            keeper.plan(EUR, T0 + 60, false),
            asks(&[SECOND], RatesNeed::Nothing)
        );
        assert_eq!(
            keeper.plan(EUR, T0 + 60, true),
            asks(&[SECOND], RatesNeed::Nothing)
        );
        assert_eq!(
            keeper.plan(EUR, T0 + 600, false),
            asks(&[FIRST, SECOND], RatesNeed::Nothing)
        );

        // The second then fails too: that is the first round without a
        // price, however long the first has been failing.
        let reading = keeper.settle(
            EUR,
            failed(&[SECOND], TroubleKind::Unreachable, None),
            T0 + 60,
        );
        assert!(!trouble(&reading).lasting);
        assert_eq!(trouble(&reading).since, T0 + 60);
        // Asked again as soon as one of the two may be.
        assert_eq!(trouble(&reading).next_try, T0 + 120);
        assert_eq!(trouble(&reading).kind, TroubleKind::Unreachable);
        let reading = keeper.settle(
            EUR,
            failed(&[SECOND], TroubleKind::Unreachable, None),
            T0 + 120,
        );
        assert!(trouble(&reading).lasting);
    }

    /// A `Retry-After` longer than the backoff is the wait, up to an
    /// hour; a "Try again" does not cut it short.
    #[test]
    fn a_named_wait_is_followed() {
        let limited = |secs| failed(&[FIRST, SECOND], TroubleKind::RateLimited, Some(secs));
        let mut keeper = PriceKeeper::default();
        let reading = keeper.settle(EUR, limited(600), T0);
        assert_eq!(trouble(&reading).next_try, T0 + 600);
        assert!(sends_nothing(&keeper, T0 + 599, true));
        assert!(!sends_nothing(&keeper, T0 + 600, false));
        assert_eq!(keeper.sources_for_a_chart(PRICES, T0 + 10), Err(T0 + 600));

        let mut keeper = PriceKeeper::default();
        let reading = keeper.settle(EUR, limited(86_400), T0);
        assert_eq!(trouble(&reading).next_try, T0 + MAX_RETRY_AFTER_SECS);
    }

    /// A 429 without a named wait holds for the backoff, and a person
    /// cannot cut it short either.
    #[test]
    fn a_rate_limit_holds_even_a_try_again() {
        let mut keeper = PriceKeeper::default();
        keeper.settle(
            EUR,
            failed(&[FIRST, SECOND], TroubleKind::RateLimited, None),
            T0,
        );
        assert!(sends_nothing(&keeper, T0 + 5, true));
        assert_eq!(keeper.sources_for_a_chart(PRICES, T0 + 5), Err(T0 + 60));
    }

    /// A source that did not answer may be tried again at once by a
    /// person: nothing asked it to wait. A chart asks it after the other.
    #[test]
    fn try_again_goes_out_when_nothing_asked_to_wait() {
        let mut keeper = PriceKeeper::default();
        keeper.settle(EUR, silence(), T0);
        assert_eq!(
            keeper.plan(EUR, T0 + 5, true),
            asks(&[FIRST, SECOND], RatesNeed::Nothing)
        );
        let mut keeper = PriceKeeper::default();
        keeper.settle(EUR, failed(&[FIRST], TroubleKind::Unreachable, None), T0);
        assert_eq!(
            keeper.sources_for_a_chart(PRICES, T0 + 5),
            Ok(vec![PriceSource::MempoolEmzy, PriceSource::MempoolSpace])
        );
    }

    /// An answer ends the trouble: the next failure is a first one.
    #[test]
    fn an_answer_ends_the_trouble() {
        let mut keeper = PriceKeeper::default();
        keeper.settle(EUR, silence(), T0);
        keeper.settle(EUR, silence(), T0 + 60);
        keeper.settle(EUR, answered(T0 + 180), T0 + 180);
        let reading = keeper.settle(
            EUR,
            failed(&[FIRST], TroubleKind::Unreachable, None),
            T0 + 240,
        );
        assert!(!trouble(&reading).lasting);
        assert_eq!(
            keeper.waiting(FIRST, T0 + 240, false).unwrap().next_try,
            T0 + 240 + REFRESH_SECS
        );
    }

    /// A quote seconds old answers a second ask; after that the sources
    /// are asked. A quote in one currency answers for no other.
    #[test]
    fn a_quote_seconds_old_answers_again() {
        let mut keeper = PriceKeeper::default();
        keeper.settle(EUR, answered(T0), T0);
        assert_eq!(
            keeper.plan(EUR, T0 + 29, false),
            Plan::Answer(PriceReading::Fresh { quote: quote(T0) })
        );
        assert!(!sends_nothing(&keeper, T0 + 30, false));
        assert_eq!(
            keeper.plan(FiatCurrency::Usd, T0 + 1, false),
            asks(&[FIRST, SECOND], RatesNeed::Nothing)
        );
    }

    /// A clock set back by a day neither freezes the price on a quote
    /// "from the future" nor holds a source for the day.
    #[test]
    fn a_clock_set_back_freezes_nothing() {
        let day = 86_400;
        let mut keeper = PriceKeeper::default();
        keeper.settle(EUR, answered(T0), T0);
        assert!(
            !sends_nothing(&keeper, T0 - day, false),
            "a quote from the future is not reused"
        );
        assert_eq!(keeper.latest(EUR, T0 - day), None);

        keeper.settle(
            EUR,
            failed(&[FIRST, SECOND], TroubleKind::RateLimited, Some(600)),
            T0 + 60,
        );
        assert!(!sends_nothing(&keeper, T0 - day, true));
        assert!(keeper.sources_for_a_chart(PRICES, T0 - day).is_ok());
        // Within the hold, it holds.
        assert!(sends_nothing(&keeper, T0 + 65, true));
    }

    /// A rate limit met by a chart holds the price for the wait it
    /// named, without counting as a round without a price: the next one
    /// is still quiet.
    #[test]
    fn a_charts_rate_limit_holds_the_price_quietly() {
        let limited = failure(TroubleKind::RateLimited, Some(300));
        let mut keeper = PriceKeeper::default();
        keeper.settle(EUR, answered(T0), T0);
        keeper.note_wait(FIRST, &limited, T0 + 60);
        assert_eq!(
            keeper.plan(EUR, T0 + 61, true),
            asks(&[SECOND], RatesNeed::Nothing)
        );
        keeper.note_wait(SECOND, &limited, T0 + 60);
        assert_eq!(keeper.sources_for_a_chart(PRICES, T0 + 61), Err(T0 + 360));
        let Plan::Answer(held) = keeper.plan(EUR, T0 + 61, true) else {
            panic!("asked all the same");
        };
        assert!(!trouble(&held).lasting);
        assert!(matches!(held, PriceReading::Kept { .. }), "{held:?}");

        let first = keeper.settle(EUR, silence(), T0 + 360);
        assert!(!trouble(&first).lasting, "the first round without a price");

        // A wait shorter than the one in place does not shorten it.
        let mut keeper = PriceKeeper::default();
        keeper.note_wait(FIRST, &failure(TroubleKind::RateLimited, Some(600)), T0);
        keeper.note_wait(FIRST, &failure(TroubleKind::RateLimited, None), T0 + 10);
        assert_eq!(
            keeper.waiting(FIRST, T0 + 10, true).unwrap().next_try,
            T0 + 600
        );
    }

    /// A converted currency is the price in dollars at the day's rate.
    /// The rates serve half a day, are then asked beside the price, and
    /// the last ones stand in while that fails.
    #[test]
    fn a_converted_price_takes_the_rate_of_the_day() {
        let mut keeper = PriceKeeper::default();
        assert_eq!(
            keeper.plan(INR, T0, false),
            asks(&[FIRST, SECOND], RatesNeed::Awaited)
        );
        let reading = keeper.settle(INR, dollars(T0, Some(rupees(T0))), T0);
        let expected = PriceQuote {
            rate: 8_370_000.0,
            currency: INR,
            source: PriceSource::MempoolSpace,
            at: T0,
        };
        assert_eq!(reading, PriceReading::Fresh { quote: expected });
        assert_eq!(
            keeper.plan(INR, T0 + 60, false),
            asks(&[FIRST, SECOND], RatesNeed::Nothing)
        );

        let later = T0 + 12 * 3600;
        assert_eq!(
            keeper.plan(INR, later, false),
            asks(&[FIRST, SECOND], RatesNeed::Newer)
        );
        let without_rates = Round {
            failures: vec![(Host::Rates, failure(TroubleKind::Unreachable, None))],
            ..dollars(later, None)
        };
        let reading = keeper.settle(INR, without_rates, later);
        assert!(matches!(reading, PriceReading::Fresh { .. }), "{reading:?}");
        // The rates wait on their own, the price does not.
        assert_eq!(
            keeper.plan(INR, later + 30, false),
            asks(&[FIRST, SECOND], RatesNeed::Nothing)
        );
        assert_eq!(
            keeper.plan(INR, later + 60, false),
            asks(&[FIRST, SECOND], RatesNeed::Newer)
        );
        // Three days without newer ones: the price waits for them, well
        // before those in hand run out.
        assert_eq!(
            keeper.plan(INR, T0 + 3 * 86_400, false),
            asks(&[FIRST, SECOND], RatesNeed::Awaited)
        );
    }

    /// With no rate to convert by, a price in dollars is none: the
    /// trouble is the rates', and no source is asked while they wait.
    /// The euro, which needs no rate, is priced all along.
    #[test]
    fn without_a_rate_a_converted_currency_has_no_price() {
        let mut keeper = PriceKeeper::default();
        let refused = |at| Round {
            failures: vec![(Host::Rates, failure(TroubleKind::RateLimited, Some(300)))],
            ..dollars(at, None)
        };
        let reading = keeper.settle(INR, refused(T0), T0);
        assert!(
            matches!(reading, PriceReading::Missing { .. }),
            "{reading:?}"
        );
        assert_eq!(trouble(&reading).kind, TroubleKind::RateLimited);
        assert_eq!(trouble(&reading).lacks, Lacking::ExchangeRate);
        assert!(!trouble(&reading).retry, "the rates asked for their wait");
        assert_eq!(trouble(&reading).next_try, T0 + 300);
        assert_eq!(
            keeper.plan(INR, T0 + 60, true),
            Plan::Answer(reading.clone())
        );
        assert_eq!(keeper.sources_for_a_chart(BOTH, T0 + 60), Err(T0 + 300));

        assert_eq!(
            keeper.plan(EUR, T0 + 60, false),
            asks(&[FIRST, SECOND], RatesNeed::Nothing)
        );
        assert!(keeper.sources_for_a_chart(PRICES, T0 + 60).is_ok());
    }

    /// Both sources failed at the same time, and only the first asked for
    /// its wait: a person may still reach the second, so that is what is
    /// said. When both asked, nothing is left to try.
    #[test]
    fn a_wait_one_source_asked_for_leaves_the_other_to_try() {
        let mixed = |second| Round {
            failures: vec![
                (FIRST, failure(TroubleKind::RateLimited, None)),
                (SECOND, failure(second, None)),
            ],
            ..Round::default()
        };
        let mut keeper = PriceKeeper::default();
        let reading = keeper.settle(EUR, mixed(TroubleKind::Unreachable), T0);
        assert_eq!(trouble(&reading).kind, TroubleKind::Unreachable);
        assert!(trouble(&reading).retry);
        assert_eq!(
            keeper.plan(EUR, T0 + 5, true),
            asks(&[SECOND], RatesNeed::Nothing)
        );

        let mut keeper = PriceKeeper::default();
        let reading = keeper.settle(EUR, mixed(TroubleKind::RateLimited), T0);
        assert!(!trouble(&reading).retry);
    }

    /// A server error that names its wait is held to it: a "Try again"
    /// would send nothing, and the reading says so.
    #[test]
    fn a_named_wait_leaves_nothing_to_try() {
        let mut keeper = PriceKeeper::default();
        let down = |wait| failed(&[FIRST, SECOND], TroubleKind::Unreachable, wait);
        assert!(!trouble(&keeper.settle(EUR, down(Some(1800)), T0)).retry);
        assert!(sends_nothing(&keeper, T0 + 5, true));

        let mut keeper = PriceKeeper::default();
        assert!(trouble(&keeper.settle(EUR, down(None), T0)).retry);
    }

    /// Nobody answers: the price is what is missing, whatever the rates
    /// do, and it waits for both.
    #[test]
    fn with_nobody_there_the_price_is_what_is_missing() {
        let mut keeper = PriceKeeper::default();
        let round = failed(
            &[FIRST, SECOND, Host::Rates],
            TroubleKind::Unreachable,
            None,
        );
        assert_eq!(
            trouble(&keeper.settle(INR, round, T0)).lacks,
            Lacking::Price
        );
    }

    /// The first source was left out of a round that lasted past the end
    /// of its wait: nobody waits then, and it is still a price that is
    /// missing, for the reason the second source gave. The rates that
    /// failed beside it had others in hand to stand in for them.
    #[test]
    fn a_wait_that_ends_during_a_round_does_not_blame_the_rates() {
        for currency in [EUR, INR] {
            let mut keeper = PriceKeeper {
                rates: Some(rupees(T0 - 86_400)),
                ..PriceKeeper::default()
            };
            keeper.settle(
                currency,
                failed(&[FIRST], TroubleKind::Unreachable, None),
                T0,
            );
            let slow = Round {
                failures: vec![
                    (SECOND, failure(TroubleKind::Refused, None)),
                    (Host::Rates, failure(TroubleKind::RateLimited, Some(600))),
                ],
                ..Round::default()
            };
            let reading = keeper.settle(currency, slow, T0 + 65);
            let trouble = trouble(&reading);
            assert_eq!(trouble.lacks, Lacking::Price, "{currency:?}");
            assert_eq!(trouble.kind, TroubleKind::Refused, "{currency:?}");
        }
    }

    /// What a chart has in memory no wait holds back.
    #[test]
    fn a_chart_waits_only_for_what_it_asks() {
        let mut keeper = PriceKeeper::default();
        let hosts = [FIRST, SECOND, Host::Rates];
        keeper.settle(INR, failed(&hosts, TroubleKind::RateLimited, Some(600)), T0);
        assert_eq!(keeper.sources_for_a_chart(BOTH, T0 + 5), Err(T0 + 600));
        let nothing = ChartNeeds {
            prices: false,
            rates: false,
        };
        assert!(keeper.sources_for_a_chart(nothing, T0 + 5).is_ok());
        let rates = ChartNeeds {
            rates: true,
            ..nothing
        };
        assert_eq!(keeper.sources_for_a_chart(rates, T0 + 5), Err(T0 + 600));
    }

    /// The vault takes an answer every quarter of an hour, at once in a
    /// currency it has no quote in, and at once when its own is dated
    /// after the answer, the clock having gone back.
    #[test]
    fn the_vault_takes_a_quote_every_quarter_of_an_hour() {
        let stored = quote(T0);
        assert!(worth_storing(None, &quote(T0)));
        assert!(!worth_storing(Some(&stored), &quote(T0)));
        assert!(!worth_storing(
            Some(&stored),
            &quote(T0 + STORE_EVERY_SECS - 1)
        ));
        assert!(worth_storing(Some(&stored), &quote(T0 + STORE_EVERY_SECS)));
        assert!(worth_storing(Some(&stored), &quote(T0 - 1)));
        let dollars = PriceQuote {
            currency: FiatCurrency::Usd,
            ..quote(T0 + 1)
        };
        assert!(
            worth_storing(Some(&stored), &dollars),
            "in another currency"
        );
        let other_source = PriceQuote {
            source: PriceSource::MempoolEmzy,
            ..quote(T0 + 1)
        };
        assert!(
            !worth_storing(Some(&stored), &other_source),
            "sources that take turns do not rewrite the vault"
        );
    }

    /// A quote from an earlier run stands in like any other, under the
    /// same six hours, and never over a quote of this run.
    #[test]
    fn a_restored_quote_stands_in_until_this_run_has_one() {
        let mut keeper = PriceKeeper::default();
        keeper.restore(Some(quote(T0)), Some(rupees(T0)));
        let kept = keeper.settle(EUR, silence(), T0 + 3600);
        assert!(
            matches!(&kept, PriceReading::Kept { quote, trouble } if quote.at == T0 && !trouble.lasting),
            "{kept:?}"
        );
        assert_eq!(keeper.dollar_rate(INR, T0 + 3600), Some(93.0));

        keeper.settle(EUR, answered(T0 + 7200), T0 + 7200);
        keeper.restore(Some(quote(T0)), None);
        assert_eq!(keeper.latest(EUR, T0 + 7200), Some(quote(T0 + 7200)));

        let mut stale = PriceKeeper::default();
        stale.restore(Some(quote(T0)), None);
        let missing = stale.settle(EUR, silence(), T0 + KEEP_SECS + 1);
        assert!(
            matches!(missing, PriceReading::Missing { .. }),
            "{missing:?}"
        );
    }
}
