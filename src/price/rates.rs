//! What a dollar is worth in the currencies no price source quotes.
//!
//! mempool.space quotes bitcoin in seven currencies. The price in any
//! other is its price in dollars times the day's exchange rate, from
//! Frankfurter, which blends what central banks publish. It takes no
//! key and asks for no credit, and invites whoever reads it to keep the
//! rates: one answer serves half a day, and stands in for a week while
//! it cannot be asked again.
//!
//! The rates of the day are asked for every converted currency at once,
//! so the request says nothing of the one on screen. A series names its
//! currency: only a price chart asks for one.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{FiatCurrency, PricePoint, PriceRange, plausible};
use crate::format::{civil_date, days_from_civil};

/// How long the rates of the day serve before they are asked again:
/// they are published once or a few times a day.
pub(crate) const RATES_REFRESH_SECS: u64 = 12 * 3600;

/// How long a price goes without waiting for newer rates that do not
/// come. Past it, it leaves them the time a slow answer takes, rather
/// than let the ones in hand run out.
const RATES_LATE_SECS: u64 = 3 * 86_400;

/// How long rates stand in while newer ones cannot be had. A currency
/// moves little in a week, where a price of last week misleads.
pub(crate) const RATES_KEEP_SECS: u64 = 7 * 86_400;

/// Who publishes the rates, by the name it goes by.
pub(crate) const RATES_LABEL: &str = "Frankfurter";

/// Where the public rates answer.
pub(crate) const RATES_BASE: &str = "https://api.frankfurter.dev/v2";

/// First day of the longest series: the prices of mempool.space start
/// this month.
const SERIES_START: &str = "2010-07-01";

/// The rates of a day: how much of each currency one dollar buys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct DollarRates {
    /// Unix timestamp, seconds, when they were fetched.
    pub at: u64,
    pub rates: BTreeMap<FiatCurrency, f64>,
}

impl DollarRates {
    /// The rate of `currency`, while it may still convert a price:
    /// [`RATES_KEEP_SECS`] either side of `now`, so a clock that went
    /// back does not keep rates for ever.
    pub fn rate(&self, currency: FiatCurrency, now: u64) -> Option<f64> {
        (self.at.abs_diff(now) <= RATES_KEEP_SECS)
            .then(|| self.rates.get(&currency).copied())
            .flatten()
    }

    /// Whether newer rates are not due yet.
    pub fn is_recent(&self, now: u64) -> bool {
        self.at <= now && now - self.at < RATES_REFRESH_SECS
    }

    /// Whether newer rates have been due for so long that the price waits
    /// for them.
    pub fn is_late(&self, now: u64) -> bool {
        self.at.abs_diff(now) >= RATES_LATE_SECS
    }

    /// Whether every rate can price something: what the vault gives back
    /// is held to what an answer is.
    pub fn is_sound(&self) -> bool {
        self.rates.values().copied().all(plausible)
    }
}

/// The rates of the day in every converted currency, whichever is on
/// screen: the same request for everyone.
pub(super) fn latest_url(base: &str) -> String {
    let codes: Vec<&str> = FiatCurrency::ALL
        .iter()
        .filter(|currency| currency.is_converted())
        .map(|currency| currency.code())
        .collect();
    format!("{base}/rates?base=USD&quotes={}", codes.join(","))
}

/// The rates in an answer to [`latest_url`]:
/// `[{"date": "2026-12-29", "base": "USD", "quote": "INR", "rate": n}, ...]`.
/// A currency it leaves out is left out here; none at all is no answer.
pub(super) fn parse_latest(value: &serde_json::Value, at: u64) -> Option<DollarRates> {
    let rates: BTreeMap<FiatCurrency, f64> = value
        .as_array()?
        .iter()
        .filter_map(|row| {
            let code = row["quote"].as_str()?;
            let currency = *FiatCurrency::ALL
                .iter()
                .find(|currency| currency.is_converted() && currency.code() == code)?;
            let rate = row["rate"].as_f64().filter(|rate| plausible(*rate))?;
            Some((currency, rate))
        })
        .collect();
    (!rates.is_empty()).then_some(DollarRates { at, rates })
}

/// The span of a series: a year, a point a day, serves every range up
/// to it; everything there is comes a point a week.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Span {
    Year,
    Whole,
}

impl Span {
    pub fn of(range: PriceRange) -> Self {
        match range {
            PriceRange::Max => Span::Whole,
            PriceRange::Day | PriceRange::Week | PriceRange::Month | PriceRange::Year => Span::Year,
        }
    }
}

/// The rates of one currency over `span`, up to `now`.
pub(super) fn series_url(base: &str, currency: FiatCurrency, span: Span, now: u64) -> String {
    let code = currency.code();
    match span {
        Span::Year => {
            // A few days past the year: the first point of the chart has
            // a rate before it even over a holiday.
            let (year, month, day) = civil_date(now.saturating_sub(372 * 86_400));
            format!("{base}/rates?base=USD&quotes={code}&from={year:04}-{month:02}-{day:02}")
        }
        Span::Whole => {
            format!("{base}/rates?base=USD&quotes={code}&from={SERIES_START}&group=week")
        }
    }
}

/// The series in an answer to [`series_url`], oldest first, each rate at
/// the start of its day.
pub(super) fn parse_series(value: &serde_json::Value) -> Option<Vec<PricePoint>> {
    let mut points: Vec<PricePoint> = value
        .as_array()?
        .iter()
        .filter_map(|row| {
            let rate = row["rate"].as_f64().filter(|rate| plausible(*rate))?;
            Some(PricePoint {
                t: day_start(row["date"].as_str()?)?,
                rate,
            })
        })
        .collect();
    points.sort_by_key(|point| point.t);
    (!points.is_empty()).then_some(points)
}

/// The unix time a day written `2026-12-29` starts at, in UTC.
fn day_start(date: &str) -> Option<u64> {
    let mut parts = date.splitn(3, '-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    u64::try_from(days_from_civil(year, month, day) * 86_400).ok()
}

/// A series in dollars, each point at the rate of its own day: the last
/// one published by then. A point older than every rate is left out.
/// `rates` is oldest first.
pub(super) fn converted(dollars: &[PricePoint], rates: &[PricePoint]) -> Vec<PricePoint> {
    dollars
        .iter()
        .filter_map(|point| {
            let published = rates.partition_point(|rate| rate.t <= point.t);
            let rate = rates.get(published.checked_sub(1)?)?;
            Some(PricePoint {
                t: point.t,
                rate: point.rate * rate.rate,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_798_588_800; // 2026-12-30, 00:00 UTC

    /// The request for the day's rates is the same whatever currency is
    /// on screen: it names them all, and no quoted one.
    #[test]
    fn the_days_rates_are_asked_for_every_converted_currency() {
        let url = latest_url(RATES_BASE);
        let asked = url
            .strip_prefix("https://api.frankfurter.dev/v2/rates?base=USD&quotes=")
            .unwrap();
        let codes: Vec<&str> = asked.split(',').collect();
        assert_eq!(codes.len(), 23);
        assert!(codes.contains(&"INR") && codes.contains(&"NZD"));
        assert!(!codes.contains(&"EUR"), "mempool.space quotes the euro");
    }

    #[test]
    fn the_days_rates_are_read() {
        let answer = serde_json::json!([
            {"date": "2026-12-29", "base": "USD", "quote": "INR", "rate": 93.43},
            {"date": "2026-12-28", "base": "USD", "quote": "NGN", "rate": 1400.28},
            {"date": "2026-12-29", "base": "USD", "quote": "VND", "rate": 0},
            {"date": "2026-12-29", "base": "USD", "quote": "ARS", "rate": 1e308},
            {"date": "2026-12-29", "base": "USD", "quote": "XAU", "rate": 0.0002},
        ]);
        let rates = parse_latest(&answer, NOW).unwrap();
        assert_eq!(rates.rate(FiatCurrency::Inr, NOW), Some(93.43));
        assert_eq!(rates.rate(FiatCurrency::Ngn, NOW), Some(1400.28));
        assert_eq!(rates.rates.len(), 2, "a rate that is none is left out");

        for empty in [
            serde_json::json!([]),
            serde_json::json!({"status": 429, "message": "rate limited"}),
        ] {
            assert_eq!(parse_latest(&empty, NOW), None, "{empty}");
        }
    }

    /// Rates serve half a day, then a week while newer ones cannot be
    /// had, on either side of a clock that moved.
    #[test]
    fn rates_serve_half_a_day_and_stand_in_a_week() {
        let rates = DollarRates {
            at: NOW,
            rates: BTreeMap::from([(FiatCurrency::Inr, 93.0)]),
        };
        assert!(rates.is_recent(NOW + 12 * 3600 - 1));
        assert!(!rates.is_recent(NOW + 12 * 3600));
        assert!(
            !rates.is_recent(NOW - 1),
            "rates from the future are asked again"
        );
        let week = 7 * 86_400;
        assert_eq!(rates.rate(FiatCurrency::Inr, NOW + week), Some(93.0));
        assert_eq!(rates.rate(FiatCurrency::Inr, NOW + week + 1), None);
        assert_eq!(rates.rate(FiatCurrency::Inr, NOW - week - 1), None);
    }

    /// A year a day at a time, everything a week at a time.
    #[test]
    fn a_series_is_asked_from_its_first_day() {
        assert_eq!(
            series_url(
                "http://rates",
                FiatCurrency::Inr,
                Span::of(PriceRange::Month),
                NOW
            ),
            "http://rates/rates?base=USD&quotes=INR&from=2025-12-23"
        );
        assert_eq!(
            series_url(
                "http://rates",
                FiatCurrency::Ars,
                Span::of(PriceRange::Max),
                NOW
            ),
            "http://rates/rates?base=USD&quotes=ARS&from=2010-07-01&group=week"
        );
    }

    /// Each point of a price takes the rate of its own day, so a
    /// currency that fell is not charted at today's rate; a day without
    /// a rate takes the last one before it.
    #[test]
    fn a_series_is_converted_at_the_rate_of_each_day() {
        let day = 86_400;
        let rates = parse_series(&serde_json::json!([
            {"date": "2026-12-30", "base": "USD", "quote": "ARS", "rate": 1600.0},
            {"date": "2026-12-27", "base": "USD", "quote": "ARS", "rate": 1000.0},
            {"date": "not a day", "base": "USD", "quote": "ARS", "rate": 5.0},
        ]))
        .unwrap();
        assert_eq!(rates[1].t, NOW);
        let dollars = [
            PricePoint {
                t: NOW - 4 * day,
                rate: 2.0,
            },
            PricePoint {
                t: NOW - 3 * day,
                rate: 2.0,
            },
            PricePoint {
                t: NOW - 1,
                rate: 3.0,
            },
            PricePoint { t: NOW, rate: 3.0 },
        ];
        let points: Vec<(u64, f64)> = converted(&dollars, &rates)
            .iter()
            .map(|point| (point.t, point.rate))
            .collect();
        assert_eq!(
            points,
            [(NOW - 3 * day, 2000.0), (NOW - 1, 3000.0), (NOW, 4800.0)]
        );
    }
}
