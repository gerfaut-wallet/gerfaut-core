//! The price against a vault on disk, a stand-in for a system Tor, and
//! hosts of its own in place of the public ones. Nothing here leaves
//! this machine: the proxy writes down the host it was asked for and
//! refuses to connect.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::chain::tor::{TorUse, socks};
use crate::error::{CoreError, CoreResult};
use crate::manager::WalletManager;
use crate::manager::tests::support::{
    StallingTor, behind_tor, closed_port, manager, onion_behind, socks_request, tor_not_there,
    until,
};
use crate::network::Network;
use crate::now_secs;
use crate::prefs::PreferencesChange;
use crate::price::{
    FiatCurrency, KEEP_SECS, PriceHistory, PriceQuote, PriceRange, PriceReading, PriceSource,
    PriceTrouble, TroubleKind,
};

/// The onions the two sources publish, spelled out: a wrong one is a
/// stranger who sets the price.
const MEMPOOL_ONION: &str = "mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion";
const EMZY_ONION: &str = "mempool4t6mypeemozyterviq3i5de4kpoua65r3qkn5i3kknu5l2cad.onion";
/// Where the exchange rates are asked, by their name through Tor too.
const RATES: &str = "api.frankfurter.dev";

/// A system Tor that answers the probe, writes down every host a
/// request names, and refuses to connect: what was asked of it is all
/// there is to see, and nothing leaves this machine.
async fn refusing_tor() -> (String, Arc<Mutex<Vec<(String, u16)>>>) {
    let asked: Arc<Mutex<Vec<(String, u16)>>> = Arc::default();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy = listener.local_addr().unwrap().to_string();
    let seen = asked.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                socks_request(&mut client, &seen).await?;
                // Connection refused.
                client
                    .write_all(&[socks::VERSION, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .ok()?;
                Some(())
            });
        }
    });
    (proxy, asked)
}

/// A manager whose mainnet backend is an onion, while the network on
/// screen is signet, and whose Tor is the system one at `proxy`.
async fn onion_manager(dir: &std::path::Path, proxy: String) -> crate::WalletManager {
    let manager = manager(dir).await;
    onion_behind(&manager, proxy).await;
    manager.set_active_network(Network::Signet).await.unwrap();
    manager
}

fn is_price_failure(error: &CoreError) -> bool {
    matches!(error, CoreError::Sync { backend, .. } if backend == "price")
}

/// What a reading says went wrong, when it is not a price.
fn trouble(reading: &PriceReading) -> Option<&PriceTrouble> {
    match reading {
        PriceReading::Kept { trouble, .. } | PriceReading::Missing { trouble } => Some(trouble),
        PriceReading::Fresh { .. } => None,
    }
}

/// Sources that could not be reached: no quote, and the reason.
fn unreached(reading: &PriceReading) -> bool {
    matches!(reading, PriceReading::Missing { trouble } if trouble.kind == TroubleKind::Unreachable)
}

/// With clearnet backends only, nothing goes through Tor and nothing
/// probes for it, even with a system Tor set that is not there.
#[tokio::test]
async fn without_an_onion_backend_the_price_goes_straight() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    tor_not_there(&manager).await;
    assert!(!manager.uses_tor().await);
    assert_eq!(
        manager.beside_syncs_proxy(TorUse::Price).await.unwrap(),
        None
    );
}

/// Prices in `currency`, the one preference a price follows.
async fn price_in(manager: &crate::WalletManager, currency: FiatCurrency) {
    manager
        .set_preferences(PreferencesChange {
            fiat_currency: Some(currency),
            ..PreferencesChange::default()
        })
        .await
        .unwrap();
}

/// The hosts a proxy was asked for since the last look, in order.
fn hosts(asked: &Mutex<Vec<(String, u16)>>) -> Vec<(String, u16)> {
    std::mem::take(&mut asked.lock().unwrap())
}

/// An onion backend on any network, even one that is not on screen,
/// sends every price request through the Tor proxy, by name: each source
/// at its onion, one after the other, and the exchange rates.
#[tokio::test]
async fn with_an_onion_backend_the_price_goes_through_tor() {
    let (proxy, asked) = refusing_tor().await;
    let dir = tempfile::tempdir().unwrap();
    let manager = onion_manager(dir.path(), proxy).await;
    assert!(manager.uses_tor().await);
    let mempool = (MEMPOOL_ONION.to_owned(), 80);
    let emzy = (EMZY_ONION.to_owned(), 80);
    let rates = (RATES.to_owned(), 443);

    price_in(&manager, FiatCurrency::Usd).await;
    let reading = manager.fetch_price().await.unwrap();
    assert!(unreached(&reading), "{reading:?}");
    assert_eq!(hosts(&asked), [mempool.clone(), emzy.clone()]);

    let error = manager
        .fetch_price_history(PriceRange::Year)
        .await
        .unwrap_err();
    assert!(is_price_failure(&error), "{error}");
    assert_eq!(hosts(&asked), [mempool.clone(), emzy.clone()]);

    // A converted currency asks for the rates beside the price.
    price_in(&manager, FiatCurrency::Ngn).await;
    assert!(unreached(&manager.retry_price().await.unwrap()));
    let mut price = hosts(&asked);
    price.sort();
    let mut every = vec![mempool, emzy, rates];
    every.sort();
    assert_eq!(price, every);
    manager
        .fetch_price_history(PriceRange::Week)
        .await
        .unwrap_err();
    let mut history = hosts(&asked);
    history.sort();
    assert_eq!(history, every);
}

/// Through Tor, the onions are the only place the price and its history
/// are asked at: when they fail, no site is asked instead, neither
/// through the proxy nor around it. Without Tor it is the site, and
/// never the onion.
#[tokio::test]
async fn a_source_is_asked_at_its_onion_through_tor_and_nowhere_else() {
    let site = fake_host(vec![priced(now_secs(), r#""USD":50000,"AUD":70000"#)]).await;

    let (proxy, asked) = refusing_tor().await;
    let dir = tempfile::tempdir().unwrap();
    let tor = onion_manager(dir.path(), proxy).await;
    play(&tor, &site.base, &site.base, &site.base);
    price_in(&tor, FiatCurrency::Aud).await;
    assert!(unreached(&tor.fetch_price().await.unwrap()));
    let error = tor.fetch_price_history(PriceRange::Max).await.unwrap_err();
    assert!(is_price_failure(&error), "{error}");
    assert!(
        hosts(&asked)
            .iter()
            .all(|(host, _)| host.ends_with(".onion"))
    );
    assert_eq!(site.requests(), 0, "the site was asked beside Tor");

    let dir = tempfile::tempdir().unwrap();
    let clear = manager(dir.path()).await;
    play(&clear, &site.base, &site.base, &site.base);
    price_in(&clear, FiatCurrency::Aud).await;
    let reading = clear.fetch_price().await.unwrap();
    assert!(matches!(reading, PriceReading::Fresh { .. }), "{reading:?}");
    assert_eq!(site.requests(), 1);
}

/// Tor is needed and is not there: a Tor error, before any request.
#[tokio::test]
async fn without_the_tor_it_needs_no_price_goes() {
    let dir = tempfile::tempdir().unwrap();
    let manager = onion_manager(dir.path(), closed_port()).await;

    let started = Instant::now();
    let reading = manager.fetch_price().await.unwrap();
    assert!(
        matches!(&reading, PriceReading::Missing { trouble } if trouble.kind == TroubleKind::Tor && trouble.lasting),
        "{reading:?}"
    );
    let refused = manager
        .fetch_price_history(PriceRange::Week)
        .await
        .unwrap_err();
    assert!(matches!(refused, CoreError::Tor(_)), "{refused}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "no price source is contacted, let alone looked up"
    );
}

// --- hosts of our own ---------------------------------------------------

/// One scripted answer of [`FakeHost`].
#[derive(Clone)]
enum Answer {
    /// A status line, headers and a body.
    Http(&'static str, &'static str, String),
    /// The connection is taken and never answered.
    Silence,
}

fn ok(body: impl Into<String>) -> Answer {
    Answer::Http("200 OK", "", body.into())
}

/// The prices of a source that last updated them at `time`.
fn priced(time: u64, prices: &str) -> Answer {
    ok(format!(r#"{{"time":{time},{prices}}}"#))
}

/// What a source answers when asked for its prices.
fn price() -> Answer {
    priced(now_secs(), r#""USD":90000,"EUR":84000.5"#)
}

/// What the exchange rates answer, in part.
fn rates() -> Answer {
    ok(r#"[{"date":"2026-12-29","base":"USD","quote":"INR","rate":93.5}]"#)
}

/// A stand-in for a price source, or for the exchange rates, on this
/// machine: it answers each request with the next scripted answer, the
/// last one again once the script runs out, and counts the requests it
/// got.
struct FakeHost {
    base: String,
    requests: Arc<Mutex<usize>>,
}

async fn fake_host(script: Vec<Answer>) -> FakeHost {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}/api/v1", listener.local_addr().unwrap());
    let requests: Arc<Mutex<usize>> = Arc::default();
    let counted = requests.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let answer = {
                let mut count = counted.lock().unwrap();
                *count += 1;
                script[(*count - 1).min(script.len() - 1)].clone()
            };
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if client.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                match answer {
                    Answer::Http(status, headers, body) => {
                        let reply = format!(
                            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n{headers}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = client.write_all(reply.as_bytes()).await;
                    }
                    Answer::Silence => {
                        let _ = tokio::time::sleep(Duration::from_secs(3600)).await;
                    }
                }
            });
        }
    });
    FakeHost { base, requests }
}

impl FakeHost {
    fn requests(&self) -> usize {
        *self.requests.lock().unwrap()
    }
}

/// Puts hosts of the test's own in place of the two sites and of the
/// exchange rates.
fn play(manager: &crate::WalletManager, first: &str, second: &str, rates: &str) {
    manager.prices.point(|endpoints| {
        endpoints.mempool.site = first.to_owned();
        endpoints.emzy.site = second.to_owned();
        endpoints.rates = rates.to_owned();
    });
}

/// An address nothing listens at.
fn nowhere() -> String {
    format!("http://{}/api/v1", closed_port())
}

/// No network: nobody answers.
fn cut_off(manager: &crate::WalletManager) {
    play(manager, &nowhere(), &nowhere(), &nowhere());
}

/// A manager with clearnet backends that prices in euros, both sources
/// played by `source`: a round without a price asks it twice.
async fn priced_by(dir: &std::path::Path, source: &FakeHost) -> crate::WalletManager {
    let manager = manager(dir).await;
    play(&manager, &source.base, &source.base, &nowhere());
    manager
}

/// A first source that refuses, limits or fails costs nothing on screen:
/// the second gives the price in the same breath, and the first is left
/// alone for its wait.
#[tokio::test]
async fn the_second_source_gives_the_price_the_first_did_not() {
    for (status, headers) in [
        ("403 Forbidden", ""),
        ("429 Too Many Requests", "retry-after: 120\r\n"),
        ("503 Service Unavailable", ""),
    ] {
        let first = fake_host(vec![Answer::Http(status, headers, "{}".to_owned())]).await;
        let second = fake_host(vec![price()]).await;
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path()).await;
        play(&manager, &first.base, &second.base, &nowhere());

        for asked in 1..=2 {
            let reading = manager.fetch_price().await.unwrap();
            assert!(
                matches!(&reading, PriceReading::Fresh { quote }
                    if quote.rate == 84_000.5 && quote.source == PriceSource::MempoolEmzy),
                "{status}: {reading:?}"
            );
            assert_eq!(
                (first.requests(), second.requests()),
                (1, asked),
                "{status}"
            );
            manager.prices.age_by(60);
        }
    }
}

/// A first source that answers with a price it stopped updating leaves
/// its turn to the second. The answer's own date tells the age, so a
/// machine whose clock is years off still gets a price.
#[tokio::test]
async fn a_price_its_source_stopped_updating_is_not_shown() {
    let given_by = async |first: Answer| {
        let first = fake_host(vec![first]).await;
        let second = fake_host(vec![price()]).await;
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path()).await;
        play(&manager, &first.base, &second.base, &nowhere());
        match manager.fetch_price().await.unwrap() {
            PriceReading::Fresh { quote } => quote.source,
            other => panic!("{other:?}"),
        }
    };
    let euros = r#""EUR":70000"#;
    assert_eq!(
        given_by(priced(now_secs() - 24 * 3600, euros)).await,
        PriceSource::MempoolEmzy
    );
    assert_eq!(
        given_by(priced(now_secs() - 3600, euros)).await,
        PriceSource::MempoolSpace
    );

    // Midnight on 1 January 2022, a minute after the price.
    let dated = |time: u64| {
        let body = format!(r#"{{"time":{time},{euros}}}"#);
        Answer::Http("200 OK", "date: Sat, 01 Jan 2022 00:00:00 GMT\r\n", body)
    };
    assert_eq!(
        given_by(dated(1_640_995_140)).await,
        PriceSource::MempoolSpace
    );
    assert_eq!(
        given_by(dated(1_640_995_200 - 24 * 3600)).await,
        PriceSource::MempoolEmzy
    );
}

/// A first source that takes the connection and never answers leaves its
/// turn to the second.
#[tokio::test(start_paused = true)]
async fn a_silent_source_leaves_its_turn() {
    let first = fake_host(vec![Answer::Silence]).await;
    let second = fake_host(vec![price()]).await;
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    play(&manager, &first.base, &second.base, &nowhere());
    let started = tokio::time::Instant::now();
    let reading = manager.fetch_price().await.unwrap();
    assert!(matches!(reading, PriceReading::Fresh { .. }), "{reading:?}");
    assert_eq!(first.requests(), 1);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the price waited {:?}",
        started.elapsed()
    );
}

/// A currency no source quotes is priced from the dollar at the rate of
/// the day, asked once for the day's prices. Both are kept for the next
/// run, which prices with the same rate while the rates do not answer.
#[tokio::test]
async fn a_converted_currency_is_priced_from_the_dollar() {
    let source = fake_host(vec![price()]).await;
    let frankfurter = fake_host(vec![rates()]).await;
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    price_in(&manager, FiatCurrency::Inr).await;
    play(&manager, &source.base, &nowhere(), &frankfurter.base);

    for _ in 0..2 {
        let reading = manager.fetch_price().await.unwrap();
        assert!(
            matches!(&reading, PriceReading::Fresh { quote }
                if quote.rate == 8_415_000.0 && quote.currency == FiatCurrency::Inr),
            "{reading:?}"
        );
        manager.prices.age_by(60);
    }
    assert_eq!((source.requests(), frankfurter.requests()), (2, 1));
    drop(manager);

    let reopened = crate::manager::tests::support::manager(dir.path()).await;
    let dearer = fake_host(vec![priced(now_secs(), r#""USD":100000,"EUR":90000"#)]).await;
    play(&reopened, &dearer.base, &nowhere(), &nowhere());
    reopened.fetch_price().await.unwrap();
    reopened.prices.age_by(24 * 3600);
    let reading = reopened.fetch_price().await.unwrap();
    assert!(
        matches!(&reading, PriceReading::Fresh { quote } if quote.rate == 9_350_000.0),
        "{reading:?}"
    );
}

/// Rates due for a renewal that does not come: those in hand convert the
/// price, which does not wait out their whole turn.
#[tokio::test]
async fn silent_rates_do_not_hold_the_price_back() {
    let source = fake_host(vec![price()]).await;
    let frankfurter = fake_host(vec![rates(), Answer::Silence]).await;
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    price_in(&manager, FiatCurrency::Inr).await;
    play(&manager, &source.base, &nowhere(), &frankfurter.base);
    manager.fetch_price().await.unwrap();
    manager.prices.age_by(24 * 3600);

    let started = Instant::now();
    let reading = manager.fetch_price().await.unwrap();
    assert!(
        matches!(&reading, PriceReading::Fresh { quote } if quote.rate == 8_415_000.0),
        "{reading:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(frankfurter.requests(), 2);
}

/// The rates do not come, or come without the currency, and none is
/// known: a price in dollars is not shown as rupees, and the rates are
/// left alone for a while. The euro, which needs none, does not ask for
/// them.
#[tokio::test]
async fn without_a_rate_no_price_is_made_up() {
    let down = Answer::Http("503 Service Unavailable", "", String::new());
    let without_the_rupee = ok(r#"[{"quote":"NGN","rate":1400.0}]"#);
    let source = fake_host(vec![price()]).await;
    let frankfurter = fake_host(vec![down, without_the_rupee]).await;
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    play(&manager, &source.base, &source.base, &frankfurter.base);
    price_in(&manager, FiatCurrency::Inr).await;
    let reading = manager.fetch_price().await.unwrap();
    assert!(unreached(&reading), "{reading:?}");
    let reading = manager.retry_price().await.unwrap();
    assert!(
        matches!(&reading, PriceReading::Missing { trouble } if trouble.kind == TroubleKind::Refused),
        "{reading:?}"
    );
    assert_eq!(manager.fetch_price().await.unwrap(), reading);
    assert_eq!(frankfurter.requests(), 2);

    price_in(&manager, FiatCurrency::Eur).await;
    let reading = manager.fetch_price().await.unwrap();
    assert!(matches!(reading, PriceReading::Fresh { .. }), "{reading:?}");
    assert_eq!(frankfurter.requests(), 2);
}

/// A point dated after now, or worth what no price can be, is left out:
/// the chart still ends on the price, and measures from a real one.
#[tokio::test]
async fn a_chart_leaves_out_what_no_price_can_be() {
    let hour = now_secs() / 3600 * 3600;
    let source = fake_host(vec![
        price(),
        ok(format!(
            r#"{{"prices":[{{"time":4000000000,"EUR":5}},{{"time":{},"EUR":80000}},{{"time":{},"EUR":1e-300}}]}}"#,
            hour - 3600,
            hour - 7200
        )),
    ])
    .await;
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    price_in(&manager, FiatCurrency::Eur).await;
    play(&manager, &source.base, &nowhere(), &nowhere());
    manager.fetch_price().await.unwrap();

    let history = manager.fetch_price_history(PriceRange::Day).await.unwrap();
    let rates: Vec<f64> = history.points.iter().map(|point| point.rate).collect();
    assert_eq!(rates, [80_000.0, 84_000.5]);
}

/// A series with nothing to draw is a source that did not answer: the
/// next one gives the chart, and no empty series is kept in its place.
#[tokio::test]
async fn a_series_of_impossible_points_leaves_its_place_to_the_next_source() {
    let hour = now_secs() / 3600 * 3600;
    let first = fake_host(vec![ok(
        r#"{"prices":[{"time":4000000000,"EUR":80000},{"time":4000003600,"EUR":81000}]}"#,
    )])
    .await;
    let second = fake_host(vec![ok(format!(
        r#"{{"prices":[{{"time":{},"EUR":80000}},{{"time":{},"EUR":79000}}]}}"#,
        hour - 3600,
        hour - 7200
    ))])
    .await;
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    price_in(&manager, FiatCurrency::Eur).await;
    play(&manager, &first.base, &second.base, &nowhere());

    let history = manager.fetch_price_history(PriceRange::Day).await.unwrap();
    let rates: Vec<f64> = history.points.iter().map(|point| point.rate).collect();
    assert_eq!(rates, [79_000.0, 80_000.0]);
}

/// A chart in a converted currency takes the rate of each day, closes on
/// the price beside it, and is drawn again without a request.
#[tokio::test]
async fn a_converted_chart_takes_the_rate_of_each_day() {
    let day = 86_400;
    let today = now_secs() / day * day;
    let date = |t: u64| {
        let (year, month, day) = crate::format::civil_date(t);
        format!("{year:04}-{month:02}-{day:02}")
    };
    let source = fake_host(vec![
        price(),
        ok(format!(
            r#"{{"prices":[{{"time":{},"USD":80000}},{{"time":{},"USD":85000}}]}}"#,
            today - day,
            today - 2 * day
        )),
    ])
    .await;
    let frankfurter = fake_host(vec![
        rates(),
        ok(format!(
            r#"[{{"date":"{}","quote":"INR","rate":90.0}},{{"date":"{}","quote":"INR","rate":92.0}}]"#,
            date(today - 2 * day),
            date(today - day)
        )),
    ])
    .await;
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    price_in(&manager, FiatCurrency::Inr).await;
    play(&manager, &source.base, &nowhere(), &frankfurter.base);
    manager.fetch_price().await.unwrap();

    for range in [PriceRange::Week, PriceRange::Month] {
        let history = manager.fetch_price_history(range).await.unwrap();
        let rates: Vec<f64> = history.points.iter().map(|point| point.rate).collect();
        assert_eq!(rates, [7_650_000.0, 7_360_000.0, 8_415_000.0], "{range:?}");
        assert_eq!(history.currency, FiatCurrency::Inr);
    }
    assert_eq!((source.requests(), frankfurter.requests()), (2, 2));
}

/// A price on screen, then sources that both rate-limit. The quote
/// stays, the failure is quiet at first, the named wait is kept, and no
/// ask in between reaches them.
#[tokio::test]
async fn a_rate_limit_keeps_the_price_and_its_wait() {
    let source = fake_host(vec![
        price(),
        Answer::Http(
            "429 Too Many Requests",
            "retry-after: 120\r\n",
            "{}".to_owned(),
        ),
    ])
    .await;
    let dir = tempfile::tempdir().unwrap();
    let manager = priced_by(dir.path(), &source).await;

    let first = manager.fetch_price().await.unwrap();
    assert!(
        matches!(&first, PriceReading::Fresh { quote } if quote.rate == 84_000.5),
        "{first:?}"
    );
    manager.prices.age_by(60);

    let limited = manager.fetch_price().await.unwrap();
    let PriceReading::Kept { quote, trouble } = &limited else {
        panic!("{limited:?}");
    };
    assert_eq!(quote.rate, 84_000.5, "the last price stays");
    assert_eq!(trouble.kind, TroubleKind::RateLimited);
    assert!(!trouble.lasting, "one failure is not said");
    assert_eq!(trouble.next_try - trouble.since, 120, "the named wait");
    assert_eq!(source.requests(), 3);

    // The screens ask again, and a person presses "Try again": both
    // asked to wait, so nothing reaches them.
    for _ in 0..5 {
        assert_eq!(manager.fetch_price().await.unwrap(), limited);
    }
    assert_eq!(manager.retry_price().await.unwrap(), limited);
    assert_eq!(source.requests(), 3, "no burst against a rate limit");

    // A chart waits too, without a request.
    let error = manager
        .fetch_price_history(PriceRange::Week)
        .await
        .unwrap_err();
    assert!(is_price_failure(&error), "{error}");
    assert_eq!(source.requests(), 3);
}

/// A server error is a source that does not answer: the last price
/// stays, a second round in a row without a price is said, and "Try
/// again" asks at once, since nothing asked to wait.
#[tokio::test]
async fn a_server_error_is_said_on_the_second_try_and_try_again_asks() {
    let source = fake_host(vec![
        price(),
        Answer::Http(
            "503 Service Unavailable",
            "",
            "<html>down</html>".to_owned(),
        ),
    ])
    .await;
    let dir = tempfile::tempdir().unwrap();
    let manager = priced_by(dir.path(), &source).await;
    manager.fetch_price().await.unwrap();
    manager.prices.age_by(60);

    let first = manager.fetch_price().await.unwrap();
    let quiet = trouble(&first).expect("a trouble");
    assert_eq!(quiet.kind, TroubleKind::Unreachable);
    assert!(!quiet.lasting);

    let second = manager.retry_price().await.unwrap();
    let PriceReading::Kept { trouble, .. } = &second else {
        panic!("{second:?}");
    };
    assert!(trouble.lasting, "a second failure in a row is said");
    assert_eq!(trouble.since, quiet.since);
    assert_eq!(source.requests(), 5);
}

/// Sources that refuse (a 403, as a Tor exit often gets) are said as a
/// refusal, not as silence.
#[tokio::test]
async fn a_refusal_is_told_from_silence() {
    let source = fake_host(vec![Answer::Http(
        "403 Forbidden",
        "",
        "<html>blocked</html>".to_owned(),
    )])
    .await;
    let dir = tempfile::tempdir().unwrap();
    let manager = priced_by(dir.path(), &source).await;
    let reading = manager.fetch_price().await.unwrap();
    assert!(
        matches!(&reading, PriceReading::Missing { trouble } if trouble.kind == TroubleKind::Refused),
        "{reading:?}"
    );
}

/// Sources that take the connection and never answer fail within the
/// time of a request each, as sources that did not answer.
#[tokio::test(start_paused = true)]
async fn silent_sources_time_out_as_unreachable() {
    let source = fake_host(vec![Answer::Silence]).await;
    let dir = tempfile::tempdir().unwrap();
    let manager = priced_by(dir.path(), &source).await;
    let reading = manager.fetch_price().await.unwrap();
    assert!(unreached(&reading), "{reading:?}");
    assert_eq!(source.requests(), 2, "each source was asked, once");
}

/// No source at all, closed ports: the same.
#[tokio::test]
async fn a_closed_port_is_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    cut_off(&manager);
    assert!(unreached(&manager.fetch_price().await.unwrap()));
}

/// Screens that ask together share one request, and a quote seconds
/// old answers the next ask.
#[tokio::test]
async fn asks_that_come_together_share_one_request() {
    let source = fake_host(vec![price()]).await;
    let dir = tempfile::tempdir().unwrap();
    let manager = priced_by(dir.path(), &source).await;
    let (a, b, c) = tokio::join!(
        manager.fetch_price(),
        manager.fetch_price(),
        manager.fetch_price()
    );
    assert_eq!(a.unwrap(), b.unwrap());
    assert!(matches!(c.unwrap(), PriceReading::Fresh { .. }));
    assert_eq!(source.requests(), 1);
}

/// Tor turned on, reached another way, then turned off, each while a
/// price is asked for: the request under way is given up each time, and
/// goes again on the new way. Nothing ends on an old one.
#[tokio::test]
async fn a_price_asked_for_follows_the_way_as_it_changes() {
    for history in [false, true] {
        let source = fake_host(vec![Answer::Silence, price()]).await;
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path()).await;
        play(&manager, &source.base, &nowhere(), &nowhere());
        let (first, second) = (StallingTor::start().await, StallingTor::start().await);
        first.take(&manager).await;

        let asking = async {
            if history {
                // The answer below is a price, not a history: what it is
                // read as is not the point here.
                let _ = manager.fetch_price_history(PriceRange::Week).await;
            } else {
                let reading = manager.fetch_price().await.unwrap();
                assert!(
                    matches!(&reading, PriceReading::Fresh { quote } if quote.rate == 84_000.5),
                    "{reading:?}"
                );
            }
        };
        let changing = async {
            until(|| source.requests() == 1, "asked in the clear").await;
            behind_tor(&manager, true).await;
            until(|| first.asked() == 1, "asked through Tor").await;
            second.take(&manager).await;
            until(|| second.asked() == 1, "asked through the other Tor").await;
            until(|| first.left() == 1, "the first Tor left").await;
            behind_tor(&manager, false).await;
            until(|| second.left() == 1, "the second Tor left").await;
        };
        tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(asking, changing)
        })
        .await
        .expect("the price ends on the last way");
        assert_eq!(source.requests(), 2, "history: {history}");
        assert_eq!((first.asked(), second.asked()), (1, 1));
    }
}

// --- the price across a restart ----------------------------------------

/// What the vault keeps of the price.
async fn stored_price(manager: &crate::WalletManager) -> Option<PriceQuote> {
    manager.state.lock().await.payload.price.clone()
}

/// Puts `quote` in the vault as the last price, as an earlier run
/// would have.
async fn store_price(manager: &crate::WalletManager, quote: PriceQuote) {
    manager
        .state
        .lock()
        .await
        .commit(|payload| {
            payload.price = Some(quote);
            Ok(())
        })
        .unwrap();
}

/// The user's case: a price had, the app closed, then opened again an
/// hour later without network. The last price is on screen at once,
/// with its time, and the failure is quiet.
#[tokio::test]
async fn a_restart_without_network_shows_the_last_price() {
    let source = fake_host(vec![price()]).await;
    let dir = tempfile::tempdir().unwrap();
    let manager = priced_by(dir.path(), &source).await;
    let PriceReading::Fresh { quote: answered } = manager.fetch_price().await.unwrap() else {
        panic!("no price");
    };
    assert_eq!(stored_price(&manager).await.as_ref(), Some(&answered));
    let had = PriceQuote {
        at: answered.at - 3600,
        ..answered
    };
    store_price(&manager, had.clone()).await;
    drop(manager);

    let reopened = crate::manager::tests::support::manager(dir.path()).await;
    cut_off(&reopened);
    let reading = reopened.fetch_price().await.unwrap();
    let PriceReading::Kept { quote, trouble } = &reading else {
        panic!("{reading:?}");
    };
    assert_eq!(quote, &had, "rate, currency, source and time");
    assert_eq!(trouble.kind, TroubleKind::Unreachable);
    assert!(!trouble.lasting, "one failure is not said");
}

/// A stored price older than the six hours any kept price has is not
/// shown after a restart: no fiat beats a fiat that misleads.
#[tokio::test]
async fn a_stored_price_past_six_hours_is_not_shown() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let old = PriceQuote {
        rate: 84_000.5,
        currency: FiatCurrency::Eur,
        source: PriceSource::MempoolSpace,
        at: now_secs() - KEEP_SECS - 60,
    };
    store_price(&manager, old).await;
    drop(manager);

    let reopened = crate::manager::tests::support::manager(dir.path()).await;
    cut_off(&reopened);
    let reading = reopened.fetch_price().await.unwrap();
    assert!(
        matches!(reading, PriceReading::Missing { .. }),
        "{reading:?}"
    );
}

/// A vault that cannot be written costs the next restart its price,
/// never the price on screen now.
#[tokio::test]
async fn a_vault_that_refuses_the_price_still_shows_it() {
    let source = fake_host(vec![price()]).await;
    let dir = tempfile::tempdir().unwrap();
    let manager = priced_by(dir.path(), &source).await;
    manager.state.lock().await.vault.fail_saves(true);
    let reading = manager.fetch_price().await.unwrap();
    assert!(
        matches!(&reading, PriceReading::Fresh { quote } if quote.rate == 84_000.5),
        "{reading:?}"
    );
    assert_eq!(stored_price(&manager).await, None);
}

/// The apps ask from a pool of threads, which takes only a future any of
/// them can carry on. One that is not builds here all the same, and
/// fails the build of the desktop.
#[test]
fn the_apps_can_ask_from_any_thread() {
    fn price(manager: &WalletManager) -> impl Future<Output = CoreResult<PriceReading>> + Send {
        manager.fetch_price()
    }
    fn history(manager: &WalletManager) -> impl Future<Output = CoreResult<PriceHistory>> + Send {
        manager.fetch_price_history(PriceRange::Month)
    }
    let _ = (price, history);
}
