//! Fiat price quotes for display.
//!
//! One shared implementation so mobile and desktop show the same figure
//! from the same source. Quotes are informative display data: failures
//! degrade the UI to amounts without fiat, never block anything.
//!
//! The requests go out through [`crate::WalletManager::fetch_price`]
//! and [`crate::WalletManager::fetch_price_history`] and nowhere else,
//! because they have to take the route the syncs take. A price asked
//! every minute beside the Tor circuits of an onion backend would show
//! the source this device's address, timed next to them: with an onion
//! backend configured the request goes through the same Tor proxy, and
//! when Tor cannot be had it does not go at all. Through Tor, a source
//! is asked at its onion alone: the site of mempool.space leaves most
//! exit relays without an answer.
//!
//! Two operators of the same software give the price, one after the
//! other, in seven currencies. The others are converted from the dollar
//! at the day's exchange rate ([`rates`]). None of them asks for a key,
//! or for its name beside the figures.

use serde::{Deserialize, Serialize};

use crate::chain::public::{EMZY_ONION, MEMPOOL_ONION};
use crate::error::{CoreError, CoreResult};
use crate::now_secs;

mod keeper;
mod rates;

pub(crate) use keeper::{Failure, Plan, PriceKeeper, worth_storing};
pub use keeper::{
    KEEP_SECS, Lacking, MAX_BACKOFF_SECS, MAX_RETRY_AFTER_SECS, PriceReading, PriceTrouble,
    TroubleKind, backoff_secs,
};
pub(crate) use rates::DollarRates;

/// Where each source and the exchange rates answer. The public hosts,
/// except in tests, which put a server of their own in their place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Endpoints {
    pub mempool: Instance,
    pub emzy: Instance,
    /// Base of the exchange rates' API, up to `/v2`.
    pub rates: String,
}

/// The two addresses of one mempool instance, each up to `/api/v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Instance {
    pub site: String,
    pub onion: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Endpoints {
            mempool: Instance {
                site: "https://mempool.space/api/v1".to_owned(),
                onion: format!("{MEMPOOL_ONION}/v1"),
            },
            emzy: Instance {
                site: "https://mempool.emzy.de/api/v1".to_owned(),
                onion: format!("{EMZY_ONION}/v1"),
            },
            rates: rates::RATES_BASE.to_owned(),
        }
    }
}

impl Endpoints {
    /// Where `source` is asked by this route: its onion through a Tor
    /// `proxy`, its site without one. Never one after the other.
    fn base(&self, source: PriceSource, proxy: Option<&str>) -> &str {
        let instance = match source {
            PriceSource::MempoolSpace => &self.mempool,
            PriceSource::MempoolEmzy => &self.emzy,
        };
        match proxy {
            Some(_) => &instance.onion,
            None => &instance.site,
        }
    }
}

/// Who quoted a price. Both run mempool, the same software with the same
/// answers, and both are among the operators the syncs of the automatic
/// backend may already reach.
///
/// CoinGecko was a source, and Kraken before it. The first asks for its
/// name beside every figure, the second for a written consent. A quote
/// of theirs that a vault still holds does not read, and is let go: it
/// could not be shown without the credit it came with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriceSource {
    MempoolSpace,
    MempoolEmzy,
}

impl PriceSource {
    /// The order they are asked in: the second only when the first gave
    /// no price.
    pub const ALL: [PriceSource; 2] = [PriceSource::MempoolSpace, PriceSource::MempoolEmzy];

    pub fn label(self) -> &'static str {
        match self {
            PriceSource::MempoolSpace => "mempool.space",
            PriceSource::MempoolEmzy => "mempool.emzy.de",
        }
    }
}

/// Whoever is asked for something a price needs. Each fails on its own,
/// and is left alone on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Host {
    Source(PriceSource),
    /// The exchange rates.
    Rates,
}

/// Time span of a price chart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriceRange {
    Day,
    Week,
    Month,
    Year,
    Max,
}

impl PriceRange {
    pub const ALL: [PriceRange; 5] = [
        PriceRange::Day,
        PriceRange::Week,
        PriceRange::Month,
        PriceRange::Year,
        PriceRange::Max,
    ];

    /// Seconds of history covered; `None` means everything the source has.
    fn cutoff_secs(self) -> Option<u64> {
        match self {
            PriceRange::Day => Some(86_400),
            PriceRange::Week => Some(7 * 86_400),
            PriceRange::Month => Some(30 * 86_400),
            PriceRange::Year => Some(365 * 86_400),
            PriceRange::Max => None,
        }
    }
}

/// The one table behind [`FiatCurrency`]: variant, ISO 4217 code,
/// English name, and whether the sources quote it or it is converted.
/// Order is display order.
macro_rules! fiat_currencies {
    ($($variant:ident, $code:literal, $name:literal, $converted:literal;)+) => {
        /// Display currencies offered in the settings.
        ///
        /// The price sources quote the first seven. The rest are the
        /// currencies of the most populous countries and of the places
        /// where Bitcoin is most used: their price is the one in dollars
        /// at the day's exchange rate.
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
        )]
        #[serde(rename_all = "snake_case")]
        pub enum FiatCurrency {
            $($variant,)+
        }

        impl FiatCurrency {
            /// Every currency, in display order.
            pub const ALL: &'static [FiatCurrency] = &[$(FiatCurrency::$variant,)+];

            /// ISO 4217 code, uppercase.
            pub fn code(self) -> &'static str {
                match self {
                    $(FiatCurrency::$variant => $code,)+
                }
            }

            /// Its English name, to read beside the code: a list of
            /// thirty codes is not a list anyone can read.
            pub fn name(self) -> &'static str {
                match self {
                    $(FiatCurrency::$variant => $name,)+
                }
            }

            /// Whether its price is converted from the dollar, no price
            /// source quoting it.
            pub fn is_converted(self) -> bool {
                match self {
                    $(FiatCurrency::$variant => $converted,)+
                }
            }

            /// The currency the sources are asked for: itself, or the
            /// dollar it is converted from.
            fn quoted_in(self) -> FiatCurrency {
                if self.is_converted() {
                    FiatCurrency::Usd
                } else {
                    self
                }
            }
        }
    };
}

fiat_currencies! {
    Eur, "EUR", "Euro", false;
    Usd, "USD", "US dollar", false;
    Gbp, "GBP", "Pound sterling", false;
    Chf, "CHF", "Swiss franc", false;
    Jpy, "JPY", "Japanese yen", false;
    Cad, "CAD", "Canadian dollar", false;
    Aud, "AUD", "Australian dollar", false;
    Inr, "INR", "Indian rupee", true;
    Cny, "CNY", "Chinese yuan", true;
    Brl, "BRL", "Brazilian real", true;
    Ngn, "NGN", "Nigerian naira", true;
    Idr, "IDR", "Indonesian rupiah", true;
    Pkr, "PKR", "Pakistani rupee", true;
    Bdt, "BDT", "Bangladeshi taka", true;
    Rub, "RUB", "Russian ruble", true;
    Mxn, "MXN", "Mexican peso", true;
    Php, "PHP", "Philippine peso", true;
    Vnd, "VND", "Vietnamese dong", true;
    Try, "TRY", "Turkish lira", true;
    Ars, "ARS", "Argentine peso", true;
    Krw, "KRW", "South Korean won", true;
    Zar, "ZAR", "South African rand", true;
    Thb, "THB", "Thai baht", true;
    Uah, "UAH", "Ukrainian hryvnia", true;
    Pln, "PLN", "Polish zloty", true;
    Sek, "SEK", "Swedish krona", true;
    Sgd, "SGD", "Singapore dollar", true;
    Hkd, "HKD", "Hong Kong dollar", true;
    Aed, "AED", "UAE dirham", true;
    Nzd, "NZD", "New Zealand dollar", true;
}

/// How often the price is asked while the fiat value is on, and how
/// long a failure waits for the next try: often enough that no amount
/// is priced at the rate of an hour ago, seldom enough for an endpoint
/// that asks for no key.
pub const REFRESH_SECS: u64 = 60;

/// What the settings offer for the fiat value, where its price comes
/// from and how often it is asked: one table for both apps, which offer
/// what it lists, in its order, and nothing it does not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceTable {
    /// Every currency on offer, in display order: the ones the sources
    /// quote first.
    pub currencies: Vec<CurrencyEntry>,
    /// Who gives the price, in the order they are asked: the next one
    /// only when those before it gave none.
    pub sources: Vec<SourceEntry>,
    /// Who gives the exchange rate of a converted currency, by name.
    pub rates_label: String,
    /// Seconds from one price to the next while the fiat value is on:
    /// [`REFRESH_SECS`]. A source that fails is asked less often than
    /// that, whatever the apps ask ([`PriceReading`]).
    pub refresh_secs: u64,
    /// Seconds a price stands in while no source gives one
    /// ([`KEEP_SECS`]).
    pub keep_secs: u64,
}

/// One currency of the [`PriceTable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrencyEntry {
    pub currency: FiatCurrency,
    /// ISO 4217 code: the identifier, in capitals.
    pub code: String,
    /// Its English name.
    pub name: String,
    /// Whether its price is the one in dollars at the day's exchange
    /// rate ([`PriceTable::rates_label`]).
    pub converted: bool,
}

/// One source of the [`PriceTable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceEntry {
    pub source: PriceSource,
    /// Its name, as it writes it.
    pub label: String,
}

/// The currencies on offer, who prices them, and how often a price is
/// asked.
pub fn price_table() -> PriceTable {
    PriceTable {
        currencies: FiatCurrency::ALL
            .iter()
            .map(|&currency| CurrencyEntry {
                currency,
                code: currency.code().to_owned(),
                name: currency.name().to_owned(),
                converted: currency.is_converted(),
            })
            .collect(),
        sources: PriceSource::ALL
            .into_iter()
            .map(|source| SourceEntry {
                source,
                label: source.label().to_owned(),
            })
            .collect(),
        rates_label: rates::RATES_LABEL.to_owned(),
        refresh_secs: REFRESH_SECS,
        keep_secs: KEEP_SECS,
    }
}

/// One BTC priced in a fiat currency, at a point in time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PriceQuote {
    /// Price of 1 BTC in the currency.
    pub rate: f64,
    pub currency: FiatCurrency,
    /// Who quoted it, in dollars for a converted currency.
    pub source: PriceSource,
    /// Unix timestamp, seconds, when the quote was fetched.
    pub at: u64,
}

/// An HTTP client, optionally through a SOCKS proxy.
///
/// `socks5h` and not `socks5`: the proxy resolves the name, so a
/// `.onion` host never reaches this machine's DNS resolver.
///
/// Through Tor, a connection may take the minute the built-in client
/// spends on two circuits: the answer, a history of some hundred kB
/// included, has a minute of its own past it.
pub(crate) fn client_through(proxy: Option<&str>) -> CoreResult<reqwest::Client> {
    use std::time::Duration;
    let builder = crate::chain::http_client()
        .user_agent("gerfaut")
        .redirect(crate::chain::redirects());
    let builder = match proxy {
        Some(_) => builder
            .connect_timeout(Duration::from_secs(60))
            .timeout(Duration::from_secs(120)),
        None => builder.timeout(Duration::from_secs(15)),
    };
    crate::chain::route(builder, proxy)
        .map_err(|e| CoreError::Internal(format!("tor proxy: {e}")))?
        .build()
        .map_err(|e| CoreError::Internal(format!("http client: {e}")))
}

/// One GET for a JSON answer of `max` bytes at most, through `proxy`
/// when there is one. A failure says what kind it is, which is what
/// decides how long the source is left alone.
async fn get_json(
    url: &str,
    proxy: Option<&str>,
    max: usize,
) -> Result<serde_json::Value, Failure> {
    Ok(get_dated_json(url, proxy, max).await?.0)
}

/// The same, with the Unix time the host says it answered at. That is
/// the clock to hold a time in the answer against: the one of this
/// machine may be hours off. It stands in when the host gives none.
async fn get_dated_json(
    url: &str,
    proxy: Option<&str>,
    max: usize,
) -> Result<(serde_json::Value, u64), Failure> {
    let client = client_through(proxy).map_err(|e| refused(e.to_string()))?;
    let mut response = client.get(url).send().await.map_err(unreachable)?;
    let status = response.status();
    if !status.is_success() {
        let retry_after =
            crate::chain::esplora::retry_after(response.headers()).map(|wait| wait.as_secs());
        let kind = if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            TroubleKind::RateLimited
        } else if status.is_server_error() {
            TroubleKind::Unreachable
        } else {
            TroubleKind::Refused
        };
        return Err(Failure {
            kind,
            retry_after,
            detail: format!("http {status}"),
        });
    }
    let answered_at = response
        .headers()
        .get(reqwest::header::DATE)
        .and_then(|date| httpdate::parse_http_date(date.to_str().ok()?).ok())
        .and_then(|date| date.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or_else(now_secs, |since| since.as_secs());
    // Read a chunk at a time, once decompressed: a small gzip of a huge
    // body is cut off, not held whole.
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(unreachable)? {
        if body.len() + chunk.len() > max {
            return Err(refused("the answer is far too large".to_owned()));
        }
        body.extend_from_slice(&chunk);
    }
    let value = serde_json::from_slice(&body).map_err(|e| refused(e.to_string()))?;
    Ok((value, answered_at))
}

/// No answer: no connection, or none in time.
fn unreachable(error: reqwest::Error) -> Failure {
    Failure {
        kind: TroubleKind::Unreachable,
        retry_after: None,
        detail: error.to_string(),
    }
}

/// An answer that is no price.
fn refused(detail: String) -> Failure {
    Failure {
        kind: TroubleKind::Refused,
        retry_after: None,
        detail,
    }
}

impl From<Failure> for CoreError {
    fn from(failure: Failure) -> Self {
        price_error(failure.detail)
    }
}

/// Largest answer read for a price: a few hundred bytes, every currency
/// a source serves included.
const SPOT_MAX: usize = 64 << 10;
/// Largest answer read for a history: the whole of mempool.space's in
/// one currency, about 1.5 MiB late in 2026 and growing by some 400 KiB
/// a year, fits five times over.
const HISTORY_MAX: usize = 8 << 20;
/// Largest answer read for a series of exchange rates, under 100 KiB
/// late in 2026.
const RATE_SERIES_MAX: usize = 1 << 20;

/// Past this age, in seconds, a price is one its source stopped
/// updating. Both sources renew theirs several times an hour.
const STALE_SECS: u64 = 2 * 60 * 60;

/// Whether a figure can be a price or an exchange rate: whatever a host
/// answers, two of them multiplied are still a number, and no zero.
fn plausible(rate: f64) -> bool {
    (1e-6..=1e12).contains(&rate)
}

fn price_error(detail: String) -> CoreError {
    CoreError::Sync {
        backend: "price".to_owned(),
        detail,
    }
}

/// A request not sent: whoever it needs asked to be left alone `secs`
/// more.
pub(crate) fn waiting_error(secs: u64) -> CoreError {
    price_error(format!("asked to wait {secs} s more: nothing sent"))
}

/// How long a source may keep silent before the next one is asked for the
/// price, in seconds, in the clear then through Tor, where a first
/// circuit that leads nowhere takes a quarter of a minute to give up on.
const TURN_SECS: (u64, u64) = (8, 20);

/// The same for a whole series, a megabyte and a half to read. The
/// exchange rates have as long: nobody stands in for them, and the price
/// waits for their answer.
const LONG_TURN_SECS: (u64, u64) = (15, 45);

/// How long a price already here waits for newer exchange rates, when
/// the ones in hand convert it.
const GRACE_SECS: (u64, u64) = (2, 5);

/// The seconds of `turn` on the route taken.
fn turn_secs(turn: (u64, u64), proxy: Option<&str>) -> u64 {
    if proxy.is_some() { turn.1 } else { turn.0 }
}

/// What `asking` brings within `secs`, or a host that did not answer.
async fn within<T>(
    secs: u64,
    asking: impl Future<Output = Result<T, Failure>>,
) -> Result<T, Failure> {
    tokio::time::timeout(std::time::Duration::from_secs(secs), asking)
        .await
        .unwrap_or_else(|_| {
            Err(Failure {
                kind: TroubleKind::Unreachable,
                retry_after: None,
                detail: format!("no answer within {secs} s"),
            })
        })
}

/// `asking` and what `side` brings meanwhile, or at most `grace` seconds
/// after it.
async fn beside<A, B>(
    asking: impl Future<Output = A>,
    side: impl Future<Output = Result<B, Failure>>,
    grace: u64,
) -> (A, Result<B, Failure>) {
    let (mut asking, mut side) = (std::pin::pin!(asking), std::pin::pin!(side));
    tokio::select! {
        answer = &mut asking => (answer, within(grace, side).await),
        brought = &mut side => (asking.await, brought),
    }
}

/// Asks `sources` in turn until one answers, with whoever failed before
/// it. One that keeps silent past `secs` leaves its place to the next;
/// the last has the whole time of a request.
async fn first_answer<T, F>(
    sources: &[PriceSource],
    secs: u64,
    ask: impl Fn(PriceSource) -> F,
) -> (Vec<(Host, Failure)>, Option<T>)
where
    F: Future<Output = Result<T, Failure>>,
{
    let mut failures = Vec::new();
    for (index, &source) in sources.iter().enumerate() {
        let answer = if index + 1 == sources.len() {
            ask(source).await
        } else {
            within(secs, ask(source)).await
        };
        match answer {
            Ok(given) => return (failures, Some(given)),
            Err(failure) => failures.push((Host::Source(source), failure)),
        }
    }
    (failures, None)
}

/// What a price calls for beside the sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RatesNeed {
    /// No exchange rate, or one that is recent.
    Nothing,
    /// Newer ones: those in hand still convert it, so it does not wait
    /// for them past [`GRACE_SECS`].
    Newer,
    /// Ones the price waits for: nothing in hand converts it, or not for
    /// much longer.
    Awaited,
}

/// What one round of asks brought.
#[derive(Debug, Default)]
pub(crate) struct Round {
    /// Whoever failed, in the order asked. A price may have come all the
    /// same, from the next source.
    pub failures: Vec<(Host, Failure)>,
    /// The price, in the currency the sources were asked for.
    pub quote: Option<PriceQuote>,
    /// The rates of the day, when they were asked for.
    pub rates: Option<DollarRates>,
}

impl Round {
    /// A round that sent nothing: Tor is needed and cannot be had.
    pub fn without_tor(sources: &[PriceSource], detail: String) -> Self {
        let failure = Failure {
            kind: TroubleKind::Tor,
            retry_after: None,
            detail,
        };
        Round {
            failures: sources
                .iter()
                .map(|&source| (Host::Source(source), failure.clone()))
                .collect(),
            ..Round::default()
        }
    }
}

/// Asks for the current BTC price in `currency`, through `proxy` when
/// the manager resolved one: `sources` in turn until one gives it, and
/// at the same time the rates of the day, as `rates` says.
pub(crate) async fn ask(
    currency: FiatCurrency,
    sources: &[PriceSource],
    rates: RatesNeed,
    proxy: Option<&str>,
    endpoints: &Endpoints,
) -> Round {
    let quoting = first_answer(sources, turn_secs(TURN_SECS, proxy), |source| {
        quote_from(source, currency.quoted_in(), proxy, endpoints)
    });
    let rating = within(
        turn_secs(LONG_TURN_SECS, proxy),
        rates_of_the_day(currency, proxy, endpoints),
    );
    let ((mut failures, quote), rated) = match rates {
        RatesNeed::Nothing => (quoting.await, None),
        RatesNeed::Newer => {
            let (quoted, rated) = beside(quoting, rating, turn_secs(GRACE_SECS, proxy)).await;
            (quoted, Some(rated))
        }
        RatesNeed::Awaited => {
            let (quoted, rated) = tokio::join!(quoting, rating);
            (quoted, Some(rated))
        }
    };
    let rates = match rated {
        Some(Err(failure)) => {
            failures.push((Host::Rates, failure));
            None
        }
        Some(Ok(rates)) => Some(rates),
        None => None,
    };
    Round {
        failures,
        quote,
        rates,
    }
}

/// The price `source` gives in `currency`, one it quotes. One it
/// stopped updating is refused, so the next source is asked.
async fn quote_from(
    source: PriceSource,
    currency: FiatCurrency,
    proxy: Option<&str>,
    endpoints: &Endpoints,
) -> Result<PriceQuote, Failure> {
    let base = endpoints.base(source, proxy);
    let (value, answered_at) = get_dated_json(&format!("{base}/prices"), proxy, SPOT_MAX).await?;
    let age = value["time"]
        .as_u64()
        .map_or(0, |time| answered_at.saturating_sub(time));
    if age > STALE_SECS {
        return Err(refused(format!("a price {age} s old")));
    }
    let rate = value[currency.code()].as_f64().ok_or_else(misshapen)?;
    if !plausible(rate) {
        return Err(refused(format!("implausible rate {rate}")));
    }
    Ok(PriceQuote {
        rate,
        currency,
        source,
        at: now_secs(),
    })
}

/// The exchange rates of the day, `currency`'s among them: an answer
/// without it is none, and the rates had before stand in.
async fn rates_of_the_day(
    currency: FiatCurrency,
    proxy: Option<&str>,
    endpoints: &Endpoints,
) -> Result<DollarRates, Failure> {
    let value = get_json(&rates::latest_url(&endpoints.rates), proxy, SPOT_MAX).await?;
    rates::parse_latest(&value, now_secs())
        .filter(|rates| rates.rates.contains_key(&currency))
        .ok_or_else(misshapen)
}

fn misshapen() -> Failure {
    refused("unexpected response shape".to_owned())
}

// --- history -----------------------------------------------------------

/// One point of a price series.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PricePoint {
    /// Unix timestamp, seconds.
    pub t: u64,
    /// Price of 1 BTC in the currency at that time.
    pub rate: f64,
}

/// A BTC price series in a fiat currency, oldest point first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PriceHistory {
    pub points: Vec<PricePoint>,
    pub currency: FiatCurrency,
    pub range: PriceRange,
    /// Unix timestamp, seconds, when the series was fetched.
    pub at: u64,
}

/// Enough for a chart at any width; series are thinned above this.
const MAX_POINTS: usize = 480;

/// Asks for a BTC price series, through `proxy` when the manager
/// resolved one: `sources` in turn until one gives it, and the series of
/// the rates at the same time for a converted currency. `closing`, the
/// last quote in the currency, ends the hourly series (see
/// [`closed_by`]). Whoever failed on the way comes beside the outcome.
pub(crate) async fn ask_history(
    currency: FiatCurrency,
    range: PriceRange,
    sources: &[PriceSource],
    closing: Option<&PriceQuote>,
    proxy: Option<&str>,
    endpoints: &Endpoints,
    archive: &Archive,
) -> (Vec<(Host, Failure)>, Result<PriceHistory, Failure>) {
    let pricing = first_answer(sources, turn_secs(LONG_TURN_SECS, proxy), |source| {
        price_series(source, currency.quoted_in(), proxy, endpoints, archive)
    });
    let rating = async {
        if currency.is_converted() {
            Some(rate_series(currency, range, proxy, endpoints, archive).await)
        } else {
            None
        }
    };
    let ((mut failures, prices), rated) = tokio::join!(pricing, rating);
    let points = match (prices, rated) {
        (Some(prices), None) => prices.to_vec(),
        (Some(prices), Some(Ok(rates))) => rates::converted(&prices, &rates),
        (_, rated) => {
            if let Some(Err(failure)) = rated {
                failures.push((Host::Rates, failure));
            }
            let last = failures.last().map(|(_, failure)| failure.clone());
            return (failures, Err(last.unwrap_or_else(misshapen)));
        }
    };
    let history = charted(closed_by(points, closing), currency, range);
    (failures, history)
}

/// The points of `range`, thinned to what a chart shows.
fn charted(
    mut points: Vec<PricePoint>,
    currency: FiatCurrency,
    range: PriceRange,
) -> Result<PriceHistory, Failure> {
    points.sort_by_key(|p| p.t);
    points.dedup_by_key(|p| p.t);
    let now = now_secs();
    if let Some(cutoff) = range.cutoff_secs() {
        let oldest = now.saturating_sub(cutoff);
        points.retain(|p| p.t >= oldest);
    }
    let points = thin_series(points, MAX_POINTS);
    if points.len() < 2 {
        return Err(refused("not enough points for a chart".to_owned()));
    }
    Ok(PriceHistory {
        points,
        currency,
        range,
        at: now,
    })
}

/// How long a whole series of prices is kept: it gains a point an hour,
/// and its API has no parameter that bounds the period, so a day or a
/// week of it would otherwise cost the whole series, near 1.5 MB, at
/// each ask.
const PRICE_SERIES_SECS: u64 = 3600;

/// A whole series, shared between the archive and its readers.
type Series = std::sync::Arc<Vec<PricePoint>>;

/// What a kept series is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kept {
    /// Prices in a quoted currency, whoever gave them.
    Prices(FiatCurrency),
    /// Rates of a converted one.
    Rates(FiatCurrency, rates::Span),
}

impl Kept {
    /// How long the series serves before it is asked again.
    fn secs(self) -> u64 {
        match self {
            Kept::Prices(_) => PRICE_SERIES_SECS,
            Kept::Rates(..) => rates::RATES_REFRESH_SECS,
        }
    }
}

/// The series last read, each with when it was read. In memory only:
/// what a public endpoint answers everyone.
#[derive(Debug, Default)]
pub(crate) struct Archive(std::sync::Mutex<Vec<(Kept, u64, Series)>>);

/// What a chart has to ask for: the rest is in the [`Archive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChartNeeds {
    pub prices: bool,
    /// Never for a currency the sources quote.
    pub rates: bool,
}

impl Archive {
    /// What a chart of `currency` over `range` has to ask for at `now`.
    pub fn needs(&self, currency: FiatCurrency, range: PriceRange, now: u64) -> ChartNeeds {
        let rates = Kept::Rates(currency, rates::Span::of(range));
        ChartNeeds {
            prices: self
                .fresh(Kept::Prices(currency.quoted_in()), now)
                .is_none(),
            rates: currency.is_converted() && self.fresh(rates, now).is_none(),
        }
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Vec<(Kept, u64, Series)>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The series of `what`, if read less than the time it is kept
    /// before `now`.
    fn fresh(&self, what: Kept, now: u64) -> Option<Series> {
        self.held()
            .iter()
            .find(|(kept, at, _)| *kept == what && now.saturating_sub(*at) < what.secs())
            .map(|(_, _, series)| series.clone())
    }

    fn keep(&self, what: Kept, now: u64, series: Series) {
        let mut held = self.held();
        held.retain(|(kept, _, _)| *kept != what);
        held.push((what, now, series));
    }
}

/// The whole series of prices in `currency`, one `source` quotes, from
/// the archive while it holds, else asked and kept.
async fn price_series(
    source: PriceSource,
    currency: FiatCurrency,
    proxy: Option<&str>,
    endpoints: &Endpoints,
    archive: &Archive,
) -> Result<Series, Failure> {
    let (what, now) = (Kept::Prices(currency), now_secs());
    if let Some(series) = archive.fresh(what, now) {
        return Ok(series);
    }
    let url = history_url(endpoints.base(source, proxy), currency);
    let value = get_json(&url, proxy, HISTORY_MAX).await?;
    let series = parse_history(&value, currency, now).ok_or_else(misshapen)?;
    let series = std::sync::Arc::new(series);
    archive.keep(what, now, series.clone());
    Ok(series)
}

/// The rates of a converted currency over what `range` needs, from the
/// archive while it holds, else asked and kept.
async fn rate_series(
    currency: FiatCurrency,
    range: PriceRange,
    proxy: Option<&str>,
    endpoints: &Endpoints,
    archive: &Archive,
) -> Result<Series, Failure> {
    let span = rates::Span::of(range);
    let (what, now) = (Kept::Rates(currency, span), now_secs());
    if let Some(series) = archive.fresh(what, now) {
        return Ok(series);
    }
    let url = rates::series_url(&endpoints.rates, currency, span, now);
    let value = get_json(&url, proxy, RATE_SERIES_MAX).await?;
    let series = std::sync::Arc::new(rates::parse_series(&value).ok_or_else(misshapen)?);
    archive.keep(what, now, series.clone());
    Ok(series)
}

/// The series with the last quote as its last point: the hourly series
/// ends up to an hour before the price shown beside the chart. With no
/// quote kept, the series stays as it is.
fn closed_by(mut points: Vec<PricePoint>, now: Option<&PriceQuote>) -> Vec<PricePoint> {
    if let Some(now) = now {
        points.push(PricePoint {
            t: now.at,
            rate: now.rate,
        });
    }
    points
}

/// The whole history in one currency. With no `currency`, a documented
/// parameter, a source answers every currency it serves; with one, that
/// currency and the dollar.
fn history_url(base: &str, currency: FiatCurrency) -> String {
    format!("{base}/historical-price?currency={}", currency.code())
}

/// A source's historical prices: `{"prices": [{"time": s, "USD": n, ...}]}`,
/// with -1 where it has none. A point dated after `now`, or worth what no
/// price can be, is left out.
fn parse_history(
    value: &serde_json::Value,
    currency: FiatCurrency,
    now: u64,
) -> Option<Vec<PricePoint>> {
    let points: Vec<PricePoint> = value["prices"]
        .as_array()?
        .iter()
        .filter_map(|row| {
            let t = row["time"].as_u64().filter(|t| *t <= now)?;
            let rate = row[currency.code()]
                .as_f64()
                .filter(|rate| plausible(*rate))?;
            Some(PricePoint { t, rate })
        })
        .collect();
    (!points.is_empty()).then_some(points)
}

/// Thins a sorted series to at most `max` points, keeping both ends.
fn thin_series(points: Vec<PricePoint>, max: usize) -> Vec<PricePoint> {
    if points.len() <= max || max < 2 {
        return points;
    }
    let last = points.len() - 1;
    let mut thinned: Vec<PricePoint> = (0..max - 1).map(|i| points[i * last / (max - 1)]).collect();
    thinned.push(points[last]);
    thinned
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer of 100 KiB is far more than a price and well within a
    /// history: read as the second, refused as the first.
    #[tokio::test]
    async fn an_answer_is_held_to_what_was_asked() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let body = format!(r#"{{"EUR": 1, "pad": "{}"}}"#, "x".repeat(100 << 10));
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut asked = [0u8; 4096];
                let _ = stream.read(&mut asked).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
            }
        });
        let url = format!("http://{address}/prices");
        let spot = get_json(&url, None, SPOT_MAX).await.unwrap_err();
        assert_eq!(spot.kind, TroubleKind::Refused);
        assert_eq!(spot.detail, "the answer is far too large");
        let history = get_json(&url, None, HISTORY_MAX).await.unwrap();
        assert_eq!(history["EUR"], 1);
    }

    /// The price goes out straight, or through the Tor proxy, and never
    /// through a proxy the environment names.
    #[test]
    fn a_price_takes_no_proxy_but_tor() {
        assert!(!crate::chain::takes_a_proxy(&client_through(None).unwrap()));
        assert!(crate::chain::takes_a_proxy(
            &client_through(Some("127.0.0.1:9050")).unwrap()
        ));
    }

    #[test]
    fn serde_spellings_are_stable() {
        assert_eq!(
            serde_json::to_string(&PriceSource::MempoolSpace).unwrap(),
            "\"mempool_space\""
        );
        assert_eq!(
            serde_json::to_string(&FiatCurrency::Eur).unwrap(),
            "\"eur\""
        );
        assert_eq!(serde_json::to_string(&PriceRange::Max).unwrap(), "\"max\"");
        assert_eq!(serde_json::to_string(&PriceRange::Day).unwrap(), "\"day\"");
    }

    /// CoinGecko and Kraken left the sources: neither reads as one.
    #[test]
    fn a_source_that_left_reads_as_none() {
        for gone in ["\"coingecko\"", "\"kraken\""] {
            assert!(serde_json::from_str::<PriceSource>(gone).is_err(), "{gone}");
        }
    }

    #[test]
    fn currency_codes_are_unique_iso_4217() {
        let codes: std::collections::BTreeSet<&str> =
            FiatCurrency::ALL.iter().map(|c| c.code()).collect();
        assert_eq!(codes.len(), FiatCurrency::ALL.len());
        for currency in FiatCurrency::ALL {
            let code = currency.code();
            assert_eq!(code.len(), 3, "{code}");
            assert!(code.chars().all(|c| c.is_ascii_uppercase()), "{code}");
        }
    }

    /// The apps write a code as the identifier in capitals, the way the
    /// table spells it: the two never part.
    #[test]
    fn a_code_is_its_identifier_in_capitals() {
        for currency in FiatCurrency::ALL {
            let id = serde_json::to_value(currency).unwrap();
            assert_eq!(id.as_str().unwrap().to_uppercase(), currency.code());
        }
    }

    /// The table lists every currency in display order, the quoted ones
    /// first, and who prices them in the order they are asked.
    #[test]
    fn the_table_is_the_one_behind_the_types() {
        let table = price_table();
        assert_eq!(table.refresh_secs, 60);
        assert_eq!(table.keep_secs, 6 * 3600);
        let currencies: Vec<FiatCurrency> = table
            .currencies
            .iter()
            .map(|entry| entry.currency)
            .collect();
        assert_eq!(currencies, FiatCurrency::ALL);
        let quoted: Vec<&str> = table
            .currencies
            .iter()
            .take_while(|entry| !entry.converted)
            .map(|entry| entry.code.as_str())
            .collect();
        assert_eq!(quoted, ["EUR", "USD", "GBP", "CHF", "JPY", "CAD", "AUD"]);
        assert!(table.currencies[7..].iter().all(|entry| entry.converted));
        assert_eq!(
            serde_json::to_value(&table.sources).unwrap(),
            serde_json::json!([
                {"source": "mempool_space", "label": "mempool.space"},
                {"source": "mempool_emzy", "label": "mempool.emzy.de"},
            ])
        );
        assert_eq!(table.rates_label, "Frankfurter");
        assert_eq!(
            serde_json::to_value(&table.currencies[7]).unwrap(),
            serde_json::json!({
                "currency": "inr",
                "code": "INR",
                "name": "Indian rupee",
                "converted": true,
            })
        );
    }

    /// A series of prices is kept an hour, one of rates half a day, each
    /// apart from the others.
    #[test]
    fn a_series_is_kept_for_its_time() {
        let archive = Archive::default();
        let series = std::sync::Arc::new(vec![PricePoint { t: 1, rate: 2.0 }]);
        let euros = Kept::Prices(FiatCurrency::Eur);
        archive.keep(euros, 1_000, series.clone());
        assert_eq!(archive.fresh(euros, 1_000 + 3_599), Some(series.clone()));
        assert_eq!(archive.fresh(euros, 1_000 + 3_600), None);
        assert_eq!(archive.fresh(Kept::Prices(FiatCurrency::Usd), 1_000), None);

        let year = Kept::Rates(FiatCurrency::Inr, rates::Span::Year);
        archive.keep(year, 1_000, series.clone());
        assert_eq!(archive.fresh(year, 1_000 + 12 * 3_600 - 1), Some(series));
        let whole = Kept::Rates(FiatCurrency::Inr, rates::Span::Whole);
        assert_eq!(archive.fresh(whole, 1_000), None);

        // Kept again, the new one stands alone.
        let newer = std::sync::Arc::new(vec![PricePoint { t: 2, rate: 3.0 }]);
        archive.keep(euros, 5_000, newer.clone());
        assert_eq!(archive.fresh(euros, 5_001), Some(newer));
        assert_eq!(archive.held().len(), 2);
    }

    /// The price now closes the series, after its last hourly point.
    #[test]
    fn the_price_now_closes_the_series() {
        let series = vec![PricePoint {
            t: 7_200,
            rate: 2.0,
        }];
        let now = PriceQuote {
            rate: 2.5,
            currency: FiatCurrency::Eur,
            source: PriceSource::MempoolSpace,
            at: 9_000,
        };
        let closed = closed_by(series.clone(), Some(&now));
        assert_eq!(
            closed.last(),
            Some(&PricePoint {
                t: 9_000,
                rate: 2.5
            })
        );
        assert_eq!(closed.len(), 2);
        assert_eq!(closed_by(series.clone(), None), series);
    }

    /// The history is asked in the currency on screen alone.
    #[test]
    fn a_history_asks_for_one_currency() {
        assert_eq!(
            history_url(&Endpoints::default().mempool.site, FiatCurrency::Eur),
            "https://mempool.space/api/v1/historical-price?currency=EUR"
        );
    }

    /// A point without the currency, which a source writes -1, is none.
    #[test]
    fn a_history_reads_the_requested_currency() {
        let value = serde_json::json!({
            "prices": [
                {"time": 1700086400, "USD": 35500.0, "EUR": 32400.0},
                {"time": 1279497600, "USD": 0.08, "EUR": -1}
            ],
            "exchangeRates": {}
        });
        let points = parse_history(&value, FiatCurrency::Eur, now_secs()).unwrap();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].rate, 32400.0);
        let usd = parse_history(&value, FiatCurrency::Usd, now_secs()).unwrap();
        assert_eq!(usd.len(), 2);
        assert_eq!(parse_history(&value, FiatCurrency::Jpy, now_secs()), None);
    }

    #[test]
    fn thinning_keeps_both_ends_and_the_cap() {
        let points: Vec<PricePoint> = (0..2000)
            .map(|i| PricePoint {
                t: i,
                rate: 1.0 + i as f64,
            })
            .collect();
        let thinned = thin_series(points.clone(), 480);
        assert_eq!(thinned.len(), 480);
        assert_eq!(thinned[0].t, 0);
        assert_eq!(thinned[479].t, 1999);
        // Short series pass through untouched.
        assert_eq!(thin_series(points[..10].to_vec(), 480).len(), 10);
    }

    /// Both sources and the rates answer today, in every currency on
    /// offer, and the two sources agree.
    #[tokio::test]
    #[ignore = "talks to public price APIs"]
    async fn every_listed_currency_is_really_priced() {
        let endpoints = Endpoints::default();
        for quoted in FiatCurrency::ALL.iter().filter(|c| !c.is_converted()) {
            let mut given = Vec::new();
            for source in PriceSource::ALL {
                let quote = quote_from(source, *quoted, None, &endpoints).await;
                given.push(quote.unwrap_or_else(|e| panic!("{source:?} {quoted:?}: {e:?}")));
            }
            let apart = (given[0].rate - given[1].rate).abs() / given[0].rate;
            assert!(apart < 0.03, "{quoted:?}: {given:?}");
        }
        let rates = rates_of_the_day(FiatCurrency::Inr, None, &endpoints)
            .await
            .unwrap();
        for converted in FiatCurrency::ALL.iter().filter(|c| c.is_converted()) {
            assert!(
                rates.rate(*converted, now_secs()).is_some(),
                "{} has no rate",
                converted.code()
            );
        }
    }

    /// Every range answers, in a quoted currency from each source and in
    /// a converted one.
    #[tokio::test]
    #[ignore = "talks to public price APIs"]
    async fn histories_answer_with_plausible_series() {
        let endpoints = Endpoints::default();
        let asks = [
            (FiatCurrency::Eur, PriceSource::MempoolSpace),
            (FiatCurrency::Eur, PriceSource::MempoolEmzy),
            (FiatCurrency::Ars, PriceSource::MempoolSpace),
        ];
        for (currency, source) in asks {
            let archive = Archive::default();
            for range in PriceRange::ALL {
                let (_, history) =
                    ask_history(currency, range, &[source], None, None, &endpoints, &archive).await;
                let points = history
                    .unwrap_or_else(|e| panic!("{currency:?} {source:?} {range:?}: {e:?}"))
                    .points;
                assert!((2..=MAX_POINTS).contains(&points.len()), "{range:?}");
                assert!(points.windows(2).all(|w| w[0].t < w[1].t), "{range:?}");
            }
        }
    }
}
