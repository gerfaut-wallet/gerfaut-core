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
//! when Tor cannot be had it does not go at all. Through Tor,
//! mempool.space is asked at its onion alone: its site leaves most exit
//! relays without an answer.

use serde::{Deserialize, Serialize};

use crate::chain::public::MEMPOOL_ONION;
use crate::error::{CoreError, CoreResult};
use crate::now_secs;

mod keeper;

pub(crate) use keeper::{Failure, PriceKeeper, worth_storing};
pub use keeper::{
    KEEP_SECS, MAX_BACKOFF_SECS, MAX_RETRY_AFTER_SECS, PriceReading, PriceTrouble, TroubleKind,
    backoff_secs,
};

/// Where each source answers. The public hosts, except in tests, which
/// put a server of their own in their place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Endpoints {
    /// Base of CoinGecko's API, up to `/api/v3`.
    pub coingecko: String,
    /// Base of mempool.space's API, up to `/api/v1`.
    pub mempool: String,
    /// The same API at mempool.space's onion.
    pub mempool_onion: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Endpoints {
            coingecko: "https://api.coingecko.com/api/v3".to_owned(),
            mempool: "https://mempool.space/api/v1".to_owned(),
            mempool_onion: format!("{MEMPOOL_ONION}/v1"),
        }
    }
}

impl Endpoints {
    /// Where mempool.space is asked by this route: its onion through a
    /// Tor `proxy`, its site without one. Never one after the other.
    fn mempool_by(&self, proxy: Option<&str>) -> &str {
        match proxy {
            Some(_) => &self.mempool_onion,
            None => &self.mempool,
        }
    }
}

/// Where the quote comes from. All endpoints are public and keyless.
///
/// Kraken was a source until its terms were read again: they forbid a
/// third-party application that reads their data without their written
/// consent. A vault that stored it reads it as mempool.space, which
/// quotes the same seven currencies, so its other preferences stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriceSource {
    Coingecko,
    #[serde(alias = "kraken")]
    MempoolSpace,
}

impl PriceSource {
    /// Display order: the default first.
    pub const ALL: [PriceSource; 2] = [PriceSource::MempoolSpace, PriceSource::Coingecko];

    pub fn label(self) -> &'static str {
        match self {
            PriceSource::Coingecko => "CoinGecko",
            PriceSource::MempoolSpace => "mempool.space",
        }
    }

    /// The credit the source's terms ask for wherever its data is on
    /// screen; `None` when they ask for none.
    ///
    /// CoinGecko's API terms ask for "Powered by CoinGecko", shown
    /// prominently in a legible font; its attribution guide puts it
    /// close to the data, above or below it, as a link to its site.
    /// mempool.space asks for nothing.
    pub fn credit(self) -> Option<Credit> {
        match self {
            PriceSource::Coingecko => Some(Credit {
                text: "Powered by CoinGecko".to_owned(),
                url: "https://www.coingecko.com".to_owned(),
            }),
            PriceSource::MempoolSpace => None,
        }
    }

    /// Whether this source quotes a currency without an API key.
    ///
    /// mempool.space publishes seven; CoinGecko publishes them all.
    pub fn supports_currency(self, currency: FiatCurrency) -> bool {
        match self {
            PriceSource::Coingecko => true,
            PriceSource::MempoolSpace => currency.reach() == CurrencyReach::Every,
        }
    }

    /// Chart ranges this source can serve without an API key.
    ///
    /// CoinGecko caps keyless history at 365 days. mempool.space serves
    /// its whole history, a point an hour over the last years and a day
    /// before: as fine for a day as for a lifetime.
    pub fn supports(self, range: PriceRange) -> bool {
        match self {
            PriceSource::Coingecko => range != PriceRange::Max,
            PriceSource::MempoolSpace => true,
        }
    }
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

/// How many price sources quote a currency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CurrencyReach {
    /// Every source quotes it: the seven mempool.space publishes.
    Every,
    /// CoinGecko alone quotes it.
    CoingeckoOnly,
}

/// The one table behind [`FiatCurrency`]: variant, ISO 4217 code,
/// English name, and which sources quote it. Order is display order.
macro_rules! fiat_currencies {
    ($($variant:ident, $code:literal, $name:literal, $reach:ident;)+) => {
        /// Display currencies offered in the settings.
        ///
        /// The first seven are quoted by every source. The rest are the
        /// currencies of the most populous countries and of the places
        /// where Bitcoin is most used; CoinGecko is the only keyless
        /// source that publishes them.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

            /// Which sources quote this currency.
            pub fn reach(self) -> CurrencyReach {
                match self {
                    $(FiatCurrency::$variant => CurrencyReach::$reach,)+
                }
            }
        }
    };
}

fiat_currencies! {
    Eur, "EUR", "Euro", Every;
    Usd, "USD", "US dollar", Every;
    Gbp, "GBP", "Pound sterling", Every;
    Chf, "CHF", "Swiss franc", Every;
    Jpy, "JPY", "Japanese yen", Every;
    Cad, "CAD", "Canadian dollar", Every;
    Aud, "AUD", "Australian dollar", Every;
    Inr, "INR", "Indian rupee", CoingeckoOnly;
    Cny, "CNY", "Chinese yuan", CoingeckoOnly;
    Brl, "BRL", "Brazilian real", CoingeckoOnly;
    Ngn, "NGN", "Nigerian naira", CoingeckoOnly;
    Idr, "IDR", "Indonesian rupiah", CoingeckoOnly;
    Pkr, "PKR", "Pakistani rupee", CoingeckoOnly;
    Bdt, "BDT", "Bangladeshi taka", CoingeckoOnly;
    Rub, "RUB", "Russian ruble", CoingeckoOnly;
    Mxn, "MXN", "Mexican peso", CoingeckoOnly;
    Php, "PHP", "Philippine peso", CoingeckoOnly;
    Vnd, "VND", "Vietnamese dong", CoingeckoOnly;
    Try, "TRY", "Turkish lira", CoingeckoOnly;
    Ars, "ARS", "Argentine peso", CoingeckoOnly;
    Krw, "KRW", "South Korean won", CoingeckoOnly;
    Zar, "ZAR", "South African rand", CoingeckoOnly;
    Thb, "THB", "Thai baht", CoingeckoOnly;
    Uah, "UAH", "Ukrainian hryvnia", CoingeckoOnly;
    Pln, "PLN", "Polish zloty", CoingeckoOnly;
    Sek, "SEK", "Swedish krona", CoingeckoOnly;
    Sgd, "SGD", "Singapore dollar", CoingeckoOnly;
    Hkd, "HKD", "Hong Kong dollar", CoingeckoOnly;
    Aed, "AED", "UAE dirham", CoingeckoOnly;
    Nzd, "NZD", "New Zealand dollar", CoingeckoOnly;
}

/// How often the price is asked while the fiat value is on, and how
/// long a failure waits for the next try: often enough that no amount
/// is priced at the rate of an hour ago, seldom enough for an endpoint
/// that asks for no key.
pub const REFRESH_SECS: u64 = 60;

/// What the settings offer for the fiat value, and how often its price
/// is asked: one table for both apps, which offer what it lists, in its
/// order, and nothing it does not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceTable {
    /// Every currency on offer, in display order: the ones every source
    /// quotes first.
    pub currencies: Vec<CurrencyEntry>,
    /// Every source, in display order.
    pub sources: Vec<SourceEntry>,
    /// Seconds from one price to the next while the fiat value is on:
    /// [`REFRESH_SECS`]. A source that fails is asked less often than
    /// that, whatever the apps ask ([`PriceReading`]).
    pub refresh_secs: u64,
    /// Seconds a price stands in while its source fails
    /// ([`KEEP_SECS`]): a chart an app keeps after a failed refresh is
    /// held no longer either.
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
    /// How many sources quote it, which is how the settings group it.
    pub reach: CurrencyReach,
    /// The sources that quote it, in display order: the ones a settings
    /// screen lets the user pick with it.
    pub sources: Vec<PriceSource>,
}

/// One source of the [`PriceTable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceEntry {
    pub source: PriceSource,
    /// Its name, as it writes it.
    pub label: String,
    /// The chart ranges it serves without a key, shortest first.
    pub ranges: Vec<PriceRange>,
    /// What its terms ask to be shown with its data
    /// ([`PriceSource::credit`]): each screen that shows a price or an
    /// amount it priced shows the credit once, under the data. `None`,
    /// nothing is shown.
    pub credit: Option<Credit>,
}

/// The credit a price source asks for beside its data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credit {
    /// Word for word, as its terms write it.
    pub text: String,
    /// The page the words link to, opened in the browser.
    pub url: String,
}

/// The currencies and sources on offer, and how often a price is asked.
pub fn price_table() -> PriceTable {
    PriceTable {
        currencies: FiatCurrency::ALL
            .iter()
            .map(|&currency| CurrencyEntry {
                currency,
                code: currency.code().to_owned(),
                name: currency.name().to_owned(),
                reach: currency.reach(),
                sources: PriceSource::ALL
                    .into_iter()
                    .filter(|source| source.supports_currency(currency))
                    .collect(),
            })
            .collect(),
        sources: PriceSource::ALL
            .into_iter()
            .map(|source| SourceEntry {
                source,
                label: source.label().to_owned(),
                ranges: PriceRange::ALL
                    .into_iter()
                    .filter(|&range| source.supports(range))
                    .collect(),
                credit: source.credit(),
            })
            .collect(),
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
    // Read a chunk at a time, once decompressed: a small gzip of a huge
    // body is cut off, not held whole.
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(unreachable)? {
        if body.len() + chunk.len() > max {
            return Err(refused("the answer is far too large".to_owned()));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|e| refused(e.to_string()))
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
/// a year, fits five times over; CoinGecko's year is some 40 KiB.
const HISTORY_MAX: usize = 8 << 20;

fn price_error(detail: String) -> CoreError {
    CoreError::Sync {
        backend: "price".to_owned(),
        detail,
    }
}

/// A request not sent: the source asked to be left alone `secs` more.
pub(crate) fn waiting_error(source: PriceSource, secs: u64) -> CoreError {
    price_error(format!(
        "{} asked to wait {secs} s more: nothing sent",
        source.label()
    ))
}

/// Refuses a currency the source does not quote, before anything is
/// sent or any route resolved.
pub(crate) fn check_quote(source: PriceSource, currency: FiatCurrency) -> CoreResult<()> {
    if !source.supports_currency(currency) {
        return Err(price_error(format!(
            "{} does not quote {}",
            source.label(),
            currency.code()
        )));
    }
    Ok(())
}

/// Refuses a range or a currency the source cannot serve, before
/// anything is sent or any route resolved.
pub(crate) fn check_history(
    source: PriceSource,
    currency: FiatCurrency,
    range: PriceRange,
) -> CoreResult<()> {
    if !source.supports(range) {
        return Err(price_error(format!(
            "{} cannot serve this range",
            source.label()
        )));
    }
    check_quote(source, currency)
}

/// Fetches the current BTC price from one source, through `proxy` when
/// the manager resolved one. The source must quote the currency
/// ([`PriceSource::supports_currency`]); the preferences never hold a
/// pair that does not.
pub(crate) async fn fetch_price(
    source: PriceSource,
    currency: FiatCurrency,
    proxy: Option<&str>,
    endpoints: &Endpoints,
) -> Result<PriceQuote, Failure> {
    check_quote(source, currency).map_err(|e| refused(e.to_string()))?;
    let shape = || refused("unexpected response shape".to_owned());
    let rate = match source {
        PriceSource::Coingecko => {
            let code = currency.code().to_lowercase();
            let value = get_json(
                &format!(
                    "{}/simple/price?ids=bitcoin&vs_currencies={code}",
                    endpoints.coingecko
                ),
                proxy,
                SPOT_MAX,
            )
            .await?;
            value["bitcoin"][&code].as_f64().ok_or_else(shape)?
        }
        PriceSource::MempoolSpace => {
            let base = endpoints.mempool_by(proxy);
            let value = get_json(&format!("{base}/prices"), proxy, SPOT_MAX).await?;
            value[currency.code()].as_f64().ok_or_else(shape)?
        }
    };
    if !rate.is_finite() || rate <= 0.0 {
        return Err(refused(format!("implausible rate {rate}")));
    }
    Ok(PriceQuote {
        rate,
        currency,
        source,
        at: now_secs(),
    })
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
    pub source: PriceSource,
    pub range: PriceRange,
    /// Unix timestamp, seconds, when the series was fetched.
    pub at: u64,
}

/// Enough for a chart at any width; series are thinned above this.
const MAX_POINTS: usize = 480;

/// Fetches a BTC price series from one source, through `proxy` when
/// the manager resolved one. The source must support the range
/// (`PriceSource::supports`); callers hide unsupported ranges.
/// `closing`, the last quote of the pair, closes mempool.space's hourly
/// series (see [`closed_by`]).
pub(crate) async fn fetch_price_history(
    source: PriceSource,
    currency: FiatCurrency,
    range: PriceRange,
    proxy: Option<&str>,
    endpoints: &Endpoints,
    closing: Option<&PriceQuote>,
) -> Result<PriceHistory, Failure> {
    check_history(source, currency, range).map_err(|e| refused(e.to_string()))?;
    let mut points = match source {
        PriceSource::Coingecko => {
            let days = match range {
                PriceRange::Day => "1",
                PriceRange::Week => "7",
                PriceRange::Month => "30",
                PriceRange::Year | PriceRange::Max => "365",
            };
            let code = currency.code().to_lowercase();
            let value = get_json(
                &format!(
                    "{}/coins/bitcoin/market_chart?vs_currency={code}&days={days}",
                    endpoints.coingecko
                ),
                proxy,
                HISTORY_MAX,
            )
            .await?;
            parse_coingecko_history(&value).map_err(|e| refused(e.to_string()))?
        }
        PriceSource::MempoolSpace => {
            let series = mempool_series(currency, proxy, endpoints).await?;
            closed_by(&series, closing)
        }
    };
    points.retain(|p| p.rate.is_finite() && p.rate > 0.0);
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
        source,
        range,
        at: now,
    })
}

/// CoinGecko market_chart: `{"prices": [[ms, price], ...]}`.
fn parse_coingecko_history(value: &serde_json::Value) -> CoreResult<Vec<PricePoint>> {
    let rows = value["prices"]
        .as_array()
        .ok_or_else(|| price_error("unexpected response shape".to_owned()))?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            let ms = row.get(0)?.as_f64()?;
            let rate = row.get(1)?.as_f64()?;
            Some(PricePoint {
                t: (ms / 1000.0) as u64,
                rate,
            })
        })
        .collect())
}

/// How long mempool.space's whole series of a currency is kept: it gains
/// a point an hour, and its API has no parameter that bounds the period,
/// so a day or a week of it would otherwise cost the whole series, near
/// 1.5 MB, at each ask.
const MEMPOOL_SERIES_SECS: u64 = 3600;

/// The series last read of each currency, with when it was read. In
/// memory only: what a public endpoint answers everyone.
static MEMPOOL_SERIES: SeriesCache = SeriesCache::new();

/// A whole series, shared between the cache and its readers.
type Series = std::sync::Arc<Vec<PricePoint>>;

/// A series per currency, kept [`MEMPOOL_SERIES_SECS`].
struct SeriesCache(std::sync::Mutex<Vec<(FiatCurrency, u64, Series)>>);

impl SeriesCache {
    const fn new() -> Self {
        SeriesCache(std::sync::Mutex::new(Vec::new()))
    }

    /// The series of `currency`, if read less than the time it is kept
    /// before `now`.
    fn fresh(&self, currency: FiatCurrency, now: u64) -> Option<Series> {
        let held = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        held.iter()
            .find(|(kept, at, _)| {
                *kept == currency && now.saturating_sub(*at) < MEMPOOL_SERIES_SECS
            })
            .map(|(_, _, series)| series.clone())
    }

    fn keep(&self, currency: FiatCurrency, now: u64, series: Series) {
        let mut held = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        held.retain(|(kept, _, _)| *kept != currency);
        held.push((currency, now, series));
    }
}

/// mempool.space's whole series in `currency`, from the cache while it
/// holds, else asked and kept.
async fn mempool_series(
    currency: FiatCurrency,
    proxy: Option<&str>,
    endpoints: &Endpoints,
) -> Result<Series, Failure> {
    let now = now_secs();
    if let Some(series) = MEMPOOL_SERIES.fresh(currency, now) {
        return Ok(series);
    }
    let value = get_json(
        &mempool_history_url(endpoints.mempool_by(proxy), currency),
        proxy,
        HISTORY_MAX,
    )
    .await?;
    let series = std::sync::Arc::new(
        parse_mempool_history(&value, currency).map_err(|e| refused(e.to_string()))?,
    );
    MEMPOOL_SERIES.keep(currency, now, series.clone());
    Ok(series)
}

/// The series with the last quote as its last point: mempool.space's
/// hourly series ends up to an hour before the price shown beside the
/// chart. With no quote kept, the series stays as it is.
fn closed_by(series: &[PricePoint], now: Option<&PriceQuote>) -> Vec<PricePoint> {
    let mut points = series.to_vec();
    if let Some(now) = now {
        points.push(PricePoint {
            t: now.at,
            rate: now.rate,
        });
    }
    points
}

/// mempool.space's whole history in the one currency on screen. With no
/// `currency`, a documented parameter, it answers every currency it
/// serves; with one, that currency and the dollar.
fn mempool_history_url(base: &str, currency: FiatCurrency) -> String {
    format!("{base}/historical-price?currency={}", currency.code())
}

/// mempool.space historical prices: `{"prices": [{"time": s, "USD": n, ...}]}`.
fn parse_mempool_history(
    value: &serde_json::Value,
    currency: FiatCurrency,
) -> CoreResult<Vec<PricePoint>> {
    let rows = value["prices"]
        .as_array()
        .ok_or_else(|| price_error("unexpected response shape".to_owned()))?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            let t = row["time"].as_u64()?;
            let rate = row[currency.code()].as_f64()?;
            Some(PricePoint { t, rate })
        })
        .collect())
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

    /// CoinGecko's terms ask for its credit beside its data, word for
    /// word, linked to its site; mempool.space asks for none. The table
    /// carries it with each source.
    #[test]
    fn a_source_gives_the_credit_its_terms_ask_for() {
        let credit = PriceSource::Coingecko.credit().unwrap();
        assert_eq!(credit.text, "Powered by CoinGecko");
        assert_eq!(credit.url, "https://www.coingecko.com");
        assert_eq!(PriceSource::MempoolSpace.credit(), None);
        for entry in price_table().sources {
            assert_eq!(entry.credit, entry.source.credit());
        }
        assert_eq!(
            serde_json::to_value(price_table().sources[1].credit.clone()).unwrap(),
            serde_json::json!({"text": "Powered by CoinGecko", "url": "https://www.coingecko.com"})
        );
    }

    /// Kraken left the sources: a vault or an app that still spells it
    /// reads mempool.space, which quotes the same seven currencies, and
    /// nothing writes it again.
    #[test]
    fn kraken_reads_as_mempool_space() {
        assert_eq!(
            serde_json::from_str::<PriceSource>("\"kraken\"").unwrap(),
            PriceSource::MempoolSpace
        );
        assert_eq!(
            serde_json::to_string(&PriceSource::MempoolSpace).unwrap(),
            "\"mempool_space\""
        );
        assert!(serde_json::from_str::<PriceSource>("\"bitstamp\"").is_err());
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

    /// The table lists every currency and every source in display
    /// order, each currency with the sources that quote it and each
    /// source with the ranges it serves.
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
        for entry in &table.currencies {
            assert_eq!(entry.code, entry.currency.code());
            assert!(!entry.name.is_empty());
            assert_eq!(entry.reach, entry.currency.reach());
            for source in PriceSource::ALL {
                assert_eq!(
                    entry.sources.contains(&source),
                    source.supports_currency(entry.currency),
                    "{} from {source:?}",
                    entry.code
                );
            }
        }
        let sources: Vec<PriceSource> = table.sources.iter().map(|entry| entry.source).collect();
        assert_eq!(sources, PriceSource::ALL);
        let mempool = &table.sources[0];
        assert_eq!(mempool.label, "mempool.space");
        assert_eq!(mempool.ranges, PriceRange::ALL);
        assert_eq!(
            serde_json::to_value(&table.currencies[0]).unwrap(),
            serde_json::json!({
                "currency": "eur",
                "code": "EUR",
                "name": "Euro",
                "reach": "every",
                "sources": ["mempool_space", "coingecko"],
            })
        );
    }

    #[test]
    fn every_source_quotes_the_seven_shared_currencies() {
        let shared: Vec<&FiatCurrency> = FiatCurrency::ALL
            .iter()
            .filter(|c| c.reach() == CurrencyReach::Every)
            .collect();
        assert_eq!(shared.len(), 7);
        for currency in &shared {
            for source in PriceSource::ALL {
                assert!(
                    source.supports_currency(**currency),
                    "{source:?} misses {}",
                    currency.code()
                );
            }
        }
        // The shared seven come first: the settings list them before the
        // ones only one source can serve.
        assert!(
            FiatCurrency::ALL[..7]
                .iter()
                .all(|c| c.reach() == CurrencyReach::Every)
        );
    }

    #[test]
    fn the_wider_list_is_coingecko_alone() {
        let wide: Vec<&FiatCurrency> = FiatCurrency::ALL
            .iter()
            .filter(|c| c.reach() == CurrencyReach::CoingeckoOnly)
            .collect();
        assert!(wide.len() >= 20, "the wider list is too thin");
        for currency in wide {
            assert!(PriceSource::Coingecko.supports_currency(*currency));
            assert!(!PriceSource::MempoolSpace.supports_currency(*currency));
        }
    }

    #[tokio::test]
    async fn a_source_refuses_a_currency_it_does_not_quote() {
        // Refused before any request goes out.
        let public = Endpoints::default();
        let error = fetch_price(PriceSource::MempoolSpace, FiatCurrency::Inr, None, &public)
            .await
            .unwrap_err()
            .detail;
        assert!(error.contains("INR"), "{error}");
        assert!(
            fetch_price_history(
                PriceSource::MempoolSpace,
                FiatCurrency::Ngn,
                PriceRange::Year,
                None,
                &public,
                None,
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn range_support_matches_keyless_capabilities() {
        // Every range has a source.
        for range in PriceRange::ALL {
            assert!(
                PriceSource::ALL
                    .into_iter()
                    .any(|source| source.supports(range))
            );
        }
        assert!(PriceSource::Coingecko.supports(PriceRange::Day));
        assert!(!PriceSource::Coingecko.supports(PriceRange::Max));
        for range in PriceRange::ALL {
            assert!(PriceSource::MempoolSpace.supports(range), "{range:?}");
        }
    }

    #[test]
    fn coingecko_history_parses() {
        let value = serde_json::json!({
            "prices": [[1700000000000.0_f64, 35000.5], [1700003600000.0_f64, 35100.0]],
            "market_caps": [], "total_volumes": []
        });
        let points = parse_coingecko_history(&value).unwrap();
        assert_eq!(points.len(), 2);
        assert_eq!(points[0].t, 1_700_000_000);
        assert_eq!(points[0].rate, 35000.5);
    }

    /// A currency's series is kept an hour, then asked again; another
    /// currency's is its own.
    #[test]
    fn a_series_is_kept_an_hour() {
        let cache = SeriesCache::new();
        let series = std::sync::Arc::new(vec![PricePoint { t: 1, rate: 2.0 }]);
        cache.keep(FiatCurrency::Eur, 1_000, series.clone());
        assert_eq!(cache.fresh(FiatCurrency::Eur, 1_000 + 3_599), Some(series));
        assert_eq!(cache.fresh(FiatCurrency::Eur, 1_000 + 3_600), None);
        assert_eq!(cache.fresh(FiatCurrency::Usd, 1_000), None);
        // Kept again, the new one stands alone.
        let newer = std::sync::Arc::new(vec![PricePoint { t: 2, rate: 3.0 }]);
        cache.keep(FiatCurrency::Eur, 5_000, newer.clone());
        assert_eq!(cache.fresh(FiatCurrency::Eur, 5_001), Some(newer));
        assert_eq!(cache.0.lock().unwrap().len(), 1);
    }

    /// The price now closes the series, after its last hourly point.
    #[test]
    fn the_price_now_closes_the_series() {
        let series = [
            PricePoint {
                t: 3_600,
                rate: 1.0,
            },
            PricePoint {
                t: 7_200,
                rate: 2.0,
            },
        ];
        let now = PriceQuote {
            rate: 2.5,
            currency: FiatCurrency::Eur,
            source: PriceSource::MempoolSpace,
            at: 9_000,
        };
        let closed = closed_by(&series, Some(&now));
        assert_eq!(
            closed.last(),
            Some(&PricePoint {
                t: 9_000,
                rate: 2.5
            })
        );
        assert_eq!(closed.len(), 3);
        assert_eq!(closed_by(&series, None), series);
    }

    /// The history is asked in the currency on screen alone.
    #[test]
    fn mempool_history_asks_for_one_currency() {
        let base = Endpoints::default().mempool;
        assert_eq!(
            mempool_history_url(&base, FiatCurrency::Eur),
            "https://mempool.space/api/v1/historical-price?currency=EUR"
        );
        for currency in FiatCurrency::ALL {
            if PriceSource::MempoolSpace.supports_currency(*currency) {
                assert!(mempool_history_url(&base, *currency).ends_with(currency.code()));
            }
        }
    }

    #[test]
    fn mempool_history_reads_the_requested_currency() {
        let value = serde_json::json!({
            "prices": [
                {"time": 1700000000, "USD": 35000.0, "EUR": 32000.0},
                {"time": 1700086400, "USD": 35500.0, "EUR": 32400.0}
            ],
            "exchangeRates": {}
        });
        let points = parse_mempool_history(&value, FiatCurrency::Eur).unwrap();
        assert_eq!(points.len(), 2);
        assert_eq!(points[0].rate, 32000.0);
        let usd = parse_mempool_history(&value, FiatCurrency::Usd).unwrap();
        assert_eq!(usd[1].rate, 35500.0);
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

    #[tokio::test]
    #[ignore = "talks to public price APIs"]
    async fn sources_answer_with_plausible_rates() {
        // Some networks block individual providers; require that every
        // reachable source gives a plausible rate and at least one is
        // reachable at all.
        let mut reachable = 0;
        for source in PriceSource::ALL {
            match fetch_price(source, FiatCurrency::Eur, None, &Endpoints::default()).await {
                Ok(quote) => {
                    reachable += 1;
                    assert!(quote.rate > 1_000.0, "{source:?} gave {}", quote.rate);
                }
                Err(error) => eprintln!("{source:?} unreachable: {error:?}"),
            }
        }
        assert!(reachable >= 1, "no price source reachable");
    }

    /// Cross-checks the table against the live APIs: every currency
    /// listed must actually come back with a rate.
    ///
    /// One request per source, never one per currency: the keyless
    /// CoinGecko endpoint rate-limits a burst within seconds, and
    /// sweeping thirty codes one by one would test the limiter instead
    /// of the table.
    #[tokio::test]
    #[ignore = "talks to public price APIs"]
    async fn every_listed_currency_is_really_quoted() {
        let codes: Vec<String> = FiatCurrency::ALL
            .iter()
            .map(|c| c.code().to_lowercase())
            .collect();
        let value = get_json(
            &format!(
                "https://api.coingecko.com/api/v3/simple/price?ids=bitcoin&vs_currencies={}",
                codes.join(",")
            ),
            None,
            SPOT_MAX,
        )
        .await
        .expect("CoinGecko unreachable");
        for code in &codes {
            let rate = value["bitcoin"][code].as_f64();
            assert!(rate.is_some_and(|r| r > 100.0), "CoinGecko misses {code}");
        }

        // The seven shared ones, from mempool.space.
        let mempool = get_json("https://mempool.space/api/v1/prices", None, SPOT_MAX)
            .await
            .expect("mempool.space unreachable");
        for currency in FiatCurrency::ALL {
            if currency.reach() != CurrencyReach::Every {
                continue;
            }
            assert!(
                mempool[currency.code()].as_f64().is_some_and(|r| r > 100.0),
                "mempool.space misses {}",
                currency.code()
            );
        }
    }

    #[tokio::test]
    #[ignore = "talks to public price APIs"]
    async fn histories_answer_with_plausible_series() {
        let mut reachable = 0;
        for source in PriceSource::ALL {
            for range in PriceRange::ALL {
                if !source.supports(range) {
                    continue;
                }
                match fetch_price_history(
                    source,
                    FiatCurrency::Usd,
                    range,
                    None,
                    &Endpoints::default(),
                    None,
                )
                .await
                {
                    Ok(history) => {
                        reachable += 1;
                        assert!(history.points.len() >= 2, "{source:?} {range:?} too short");
                        assert!(history.points.len() <= MAX_POINTS);
                        assert!(
                            history.points.windows(2).all(|w| w[0].t < w[1].t),
                            "{source:?} {range:?} not sorted"
                        );
                    }
                    Err(error) => eprintln!("{source:?} {range:?} unreachable: {error:?}"),
                }
            }
        }
        assert!(reachable >= 1, "no history source reachable");
    }
}
