//! Two attempts at a connection through the embedded client, the second
//! beside the first.
//!
//! A new circuit now and then ends at a relay that fails, or that never
//! answers, on the way to a host that is up: measured, about 4 in 100 to
//! a site and 17 in 100 to an onion service, while a circuit already in
//! use almost never fails. The Tor daemon tries another circuit by
//! itself; arti hands the failure back. arti also gives a rendezvous
//! point that never answers longer than the minute a client of the core
//! waits for its connection (arti issue #2482), and a stream to a
//! service, with the isolation of a stream already on its way there,
//! joins that attempt instead of starting one: asking again through the
//! same client waits on the same rendezvous point. So once the first
//! attempt fails, or [`TRY`] has passed, the embedded client starts a
//! second one through a client of an isolation of its own, which arti
//! starts from nothing, with an exit or a rendezvous point of its own. A
//! silent first attempt goes on meanwhile, and whichever connects first
//! is used.
//!
//! [`Routes`] keeps, for each host, the client its streams go through:
//! the one that last connected to it, so that later streams go where the
//! host answered rather than back to a circuit that hangs.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::sync::Mutex;
use std::time::Duration;

/// How long an attempt runs alone: past it, most of those that would
/// connect have, an onion service included. A slow one goes on beside
/// the second.
pub(super) const TRY: Duration = Duration::from_secs(15);

/// How long the two get together: the minute the clients of the core
/// give a connection through Tor.
const WHOLE: Duration = Duration::from_secs(60);

/// Connects with `first`, given `alone`; once it fails or that has
/// passed, with `second()` as well, until `whole` has. The stream of
/// whichever connects first. When one fails, the other is waited for;
/// when neither connects, the error is the last failure, or a timeout
/// when both were silent.
pub(super) async fn two<S, F, G>(
    first: F,
    second: impl FnOnce() -> G,
    alone: Duration,
    whole: Duration,
) -> io::Result<S>
where
    F: Future<Output = io::Result<S>>,
    G: Future<Output = io::Result<S>>,
{
    let end = tokio::time::Instant::now() + whole;
    let mut first = std::pin::pin!(first);
    let mut failed = match tokio::time::timeout(alone, first.as_mut()).await {
        Ok(Ok(stream)) => return Ok(stream),
        Ok(Err(error)) => Some(error),
        Err(_) => None,
    };
    let mut second = std::pin::pin!(second());
    let both = async {
        let (mut first_done, mut second_done) = (failed.is_some(), false);
        while !(first_done && second_done) {
            let outcome = tokio::select! {
                connected = first.as_mut(), if !first_done => {
                    first_done = true;
                    connected
                }
                connected = second.as_mut(), if !second_done => {
                    second_done = true;
                    connected
                }
            };
            match outcome {
                Ok(stream) => return Some(stream),
                Err(error) => failed = Some(error),
            }
        }
        None
    };
    let connected = tokio::time::timeout_at(end, both).await;
    match connected {
        Ok(Some(stream)) => Ok(stream),
        // A failure is worth more than the silence of the other attempt.
        _ => Err(failed.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("no answer within {} s", whole.as_secs()),
            )
        })),
    }
}

/// A Tor client as [`Routes`] handles it: one of a new isolation can be
/// made from it, and two handles tell whether they are the same client.
pub(super) trait Isolate: Clone {
    fn isolated(&self) -> Self;
    fn same(&self, other: &Self) -> bool;
}

/// The client each host is reached through. A host starts on the client
/// the routes were made with. A second attempt that connects puts its
/// client in that place for that host alone; so does a new isolation,
/// when neither attempt connected. Each use of Tor has routes of its own
/// ([`super::circuits::Circuits`]), so none of this brings two uses
/// together. The streams to one host that wait on the same client share
/// one second client, so that they build one new way to it rather than
/// one each. One entry per host the use reached: a few.
pub(super) struct Routes<C> {
    base: C,
    hosts: Mutex<HashMap<String, Route<C>>>,
}

struct Route<C> {
    current: C,
    next: Option<C>,
    /// `current` was put in place because nothing connected, and gives
    /// way to the first client that does.
    untried: bool,
}

impl<C: Clone> Route<C> {
    fn on(base: &C) -> Self {
        Route {
            current: base.clone(),
            next: None,
            untried: false,
        }
    }
}

impl<C: Isolate> Routes<C> {
    pub(super) fn new(base: C) -> Self {
        Routes {
            base,
            hosts: Mutex::new(HashMap::new()),
        }
    }

    fn hosts(&self) -> std::sync::MutexGuard<'_, HashMap<String, Route<C>>> {
        self.hosts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The client a stream to `host` goes through first.
    fn first(&self, host: &str) -> C {
        self.hosts()
            .get(host)
            .map_or_else(|| self.base.clone(), |route| route.current.clone())
    }

    /// The client of a second attempt beside one made through `first`:
    /// the one another stream put in its place meanwhile, if one did,
    /// else the one the second attempts beside `first` share.
    fn second(&self, host: &str, first: &C) -> C {
        let mut hosts = self.hosts();
        let route = hosts
            .entry(host.to_owned())
            .or_insert_with(|| Route::on(&self.base));
        if !route.current.same(first) {
            return route.current.clone();
        }
        route.next.get_or_insert_with(|| first.isolated()).clone()
    }

    /// After a second attempt beside `first`, unless another stream
    /// moved the service on already: the client that connected, or one
    /// of a new isolation when none did, in the place of `first`. The
    /// next stream then never waits again on what hung. A client that
    /// connected also replaces one put in place because nothing had: a
    /// stream that gave up a moment before another connected through
    /// the same second client does not send the service elsewhere.
    fn settle(&self, host: &str, first: &C, used: Option<&C>) {
        let mut hosts = self.hosts();
        let route = hosts
            .entry(host.to_owned())
            .or_insert_with(|| Route::on(&self.base));
        if route.current.same(first) || (route.untried && used.is_some()) {
            route.current = used.map_or_else(|| first.isolated(), C::clone);
            route.untried = used.is_none();
            route.next = None;
        }
    }

    /// A stream to `host`, in two attempts ([`two`]) opened by `open`,
    /// each through its client.
    pub(super) async fn connect<S, F, O>(&self, host: String, port: u16, open: O) -> io::Result<S>
    where
        O: Fn(C, String, u16) -> F,
        F: Future<Output = io::Result<S>>,
    {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        let first = self.first(&key);
        let seconded = std::sync::atomic::AtomicBool::new(false);
        // A stream given up once its second attempt has begun (its client
        // gone, a test cancelled) settles the route as one where neither
        // connected: the next stream must not wait again on what hung.
        let mut given_up = GivenUp {
            routes: self,
            key: &key,
            first: &first,
            seconded: &seconded,
            settled: false,
        };
        let through = |client: C, host: String| {
            let opened = open(client.clone(), host, port);
            async move { opened.await.map(|stream| (stream, client)) }
        };
        let connected = two(
            through(first.clone(), host.clone()),
            || {
                seconded.store(true, std::sync::atomic::Ordering::Relaxed);
                through(self.second(&key, &first), host)
            },
            TRY,
            WHOLE,
        )
        .await;
        given_up.settled = true;
        if seconded.load(std::sync::atomic::Ordering::Relaxed) {
            let used = connected.as_ref().ok().map(|(_, used)| used);
            self.settle(&key, &first, used);
        }
        connected.map(|(stream, _)| stream)
    }
}

/// [`Routes::connect`] dropped before it settled the route it moved.
struct GivenUp<'a, C: Isolate> {
    routes: &'a Routes<C>,
    key: &'a str,
    first: &'a C,
    seconded: &'a std::sync::atomic::AtomicBool,
    settled: bool,
}

impl<C: Isolate> Drop for GivenUp<'_, C> {
    fn drop(&mut self) {
        if !self.settled && self.seconded.load(std::sync::atomic::Ordering::Relaxed) {
            self.routes.settle(self.key, self.first, None);
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    const TRY_FOR: Duration = Duration::from_secs(30);
    const MINUTE: Duration = Duration::from_secs(60);

    /// An attempt that connects, or fails, after `after`.
    async fn attempt(
        after: Duration,
        outcome: Result<&'static str, &'static str>,
    ) -> io::Result<&'static str> {
        tokio::time::sleep(after).await;
        outcome.map_err(io::Error::other)
    }

    fn never() -> impl Future<Output = io::Result<&'static str>> {
        std::future::pending()
    }

    /// The second attempt, which says when it was started.
    fn second(
        started: &Arc<AtomicBool>,
        after: Duration,
        outcome: Result<&'static str, &'static str>,
    ) -> impl FnOnce() -> std::pin::Pin<Box<dyn Future<Output = io::Result<&'static str>>>> {
        let started = started.clone();
        move || {
            started.store(true, Ordering::SeqCst);
            Box::pin(attempt(after, outcome))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_attempt_in_time_is_the_only_one() {
        let started = Arc::new(AtomicBool::new(false));
        let begun = tokio::time::Instant::now();
        let stream = two(
            attempt(Duration::from_secs(29), Ok("first")),
            second(&started, Duration::ZERO, Ok("second")),
            TRY_FOR,
            MINUTE,
        )
        .await
        .unwrap();
        assert_eq!(stream, "first");
        assert_eq!(begun.elapsed(), Duration::from_secs(29));
        assert!(!started.load(Ordering::SeqCst));
    }

    /// A first attempt that fails gives way to the second at once, and
    /// a second one as unlucky ends it there: a host that is down is told
    /// without waiting for the minute.
    #[tokio::test(start_paused = true)]
    async fn a_first_attempt_that_fails_gets_a_second_one_at_once() {
        let started = Arc::new(AtomicBool::new(false));
        let begun = tokio::time::Instant::now();
        let stream = two(
            attempt(Duration::from_secs(5), Err("not found")),
            second(&started, Duration::from_secs(2), Ok("second")),
            TRY_FOR,
            MINUTE,
        )
        .await
        .unwrap();
        assert_eq!(stream, "second");
        assert_eq!(begun.elapsed(), Duration::from_secs(7));

        let begun = tokio::time::Instant::now();
        let error = two(
            attempt(Duration::from_secs(5), Err("not found")),
            second(&started, Duration::from_secs(3), Err("still not")),
            TRY_FOR,
            MINUTE,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "still not");
        assert_eq!(begun.elapsed(), Duration::from_secs(8));
    }

    /// A second attempt that follows a failure has what is left of the
    /// minute, and its silence does not hide the failure.
    #[tokio::test(start_paused = true)]
    async fn a_second_attempt_after_a_failure_ends_with_the_minute() {
        let started = Arc::new(AtomicBool::new(false));
        let begun = tokio::time::Instant::now();
        let error = two(
            attempt(Duration::from_secs(10), Err("exit timeout")),
            second(&started, Duration::from_secs(300), Ok("late")),
            TRY_FOR,
            MINUTE,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "exit timeout");
        assert_eq!(begun.elapsed(), MINUTE);
    }

    /// The case of arti issue #2482: a rendezvous point that never
    /// answers, and a second one that does.
    #[tokio::test(start_paused = true)]
    async fn a_silent_first_attempt_gets_a_second_one_once_alone_is_over() {
        let started = Arc::new(AtomicBool::new(false));
        let begun = tokio::time::Instant::now();
        let stream = two(
            never(),
            second(&started, Duration::from_secs(8), Ok("second")),
            TRY_FOR,
            MINUTE,
        )
        .await
        .unwrap();
        assert_eq!(stream, "second");
        assert_eq!(begun.elapsed(), Duration::from_secs(38));
    }

    /// The first attempt is still heard once the second has started.
    #[tokio::test(start_paused = true)]
    async fn a_late_first_attempt_still_counts() {
        let started = Arc::new(AtomicBool::new(false));
        let begun = tokio::time::Instant::now();
        let stream = two(
            attempt(Duration::from_secs(35), Ok("first")),
            second(&started, Duration::from_secs(20), Ok("second")),
            TRY_FOR,
            MINUTE,
        )
        .await
        .unwrap();
        assert_eq!(stream, "first");
        assert_eq!(begun.elapsed(), Duration::from_secs(35));
        assert!(started.load(Ordering::SeqCst));
    }

    /// One attempt failing leaves the other to finish, and both failing
    /// gives the error that came last.
    #[tokio::test(start_paused = true)]
    async fn a_failed_attempt_waits_for_the_other() {
        let started = Arc::new(AtomicBool::new(false));
        let stream = two(
            attempt(Duration::from_secs(40), Err("first failed")),
            second(&started, Duration::from_secs(20), Ok("second")),
            TRY_FOR,
            MINUTE,
        )
        .await
        .unwrap();
        assert_eq!(stream, "second");

        let stream = two(
            attempt(Duration::from_secs(50), Ok("first")),
            second(&started, Duration::from_secs(1), Err("second failed")),
            TRY_FOR,
            MINUTE,
        )
        .await
        .unwrap();
        assert_eq!(stream, "first");

        let error = two(
            attempt(Duration::from_secs(40), Err("first failed")),
            second(&started, Duration::from_secs(15), Err("second failed")),
            TRY_FOR,
            MINUTE,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "second failed");
    }

    /// A failure is told, rather than the silence of the other attempt.
    #[tokio::test(start_paused = true)]
    async fn a_failure_beside_a_silent_attempt_is_told() {
        let started = Arc::new(AtomicBool::new(false));
        let begun = tokio::time::Instant::now();
        let error = two(
            attempt(Duration::from_secs(40), Err("descriptor not found")),
            second(&started, Duration::from_secs(300), Ok("late")),
            TRY_FOR,
            MINUTE,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "descriptor not found");
        assert_eq!(begun.elapsed(), Duration::from_secs(60));
    }

    /// Neither attempt in time: the connection fails at the minute, when
    /// the clients give up anyway.
    #[tokio::test(start_paused = true)]
    async fn two_silent_attempts_fail_at_the_minute() {
        let started = Arc::new(AtomicBool::new(false));
        let begun = tokio::time::Instant::now();
        let error = two(
            never(),
            second(&started, Duration::from_secs(31), Ok("late")),
            TRY_FOR,
            MINUTE,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(begun.elapsed(), Duration::from_secs(60));
        assert!(started.load(Ordering::SeqCst));
    }

    /// A client of the tests: its number, and the count of clients made.
    #[derive(Clone)]
    pub(in super::super) struct Fake {
        pub(in super::super) id: usize,
        pub(in super::super) made: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Isolate for Fake {
        fn isolated(&self) -> Self {
            Fake {
                id: self.made.fetch_add(1, Ordering::SeqCst) + 1,
                made: self.made.clone(),
            }
        }

        fn same(&self, other: &Self) -> bool {
            self.id == other.id
        }
    }

    fn routes() -> Routes<Fake> {
        Routes::new(Fake {
            id: 0,
            made: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    /// A stream to `host`: the number of the client it went through.
    async fn stream(
        routes: &Routes<Fake>,
        host: &str,
        behave: impl Fn(usize, &str) -> Option<(Duration, bool)>,
    ) -> io::Result<usize> {
        routes
            .connect(host.to_owned(), 80, |client: Fake, host, _| {
                let outcome = behave(client.id, &host);
                async move {
                    match outcome {
                        Some((after, true)) => {
                            tokio::time::sleep(after).await;
                            Ok(client.id)
                        }
                        Some((after, false)) => {
                            tokio::time::sleep(after).await;
                            Err(io::Error::other(format!("refused by {}", client.id)))
                        }
                        None => std::future::pending().await,
                    }
                }
            })
            .await
    }

    /// The bootstrapped client hangs on the service, any other answers.
    fn first_hangs(id: usize, _: &str) -> Option<(Duration, bool)> {
        (id != 0).then_some((Duration::from_secs(5), true))
    }

    /// Streams that wait together on a hung service share one second
    /// client, and the streams after them go straight through it; the
    /// other services stay where they were.
    #[tokio::test(start_paused = true)]
    async fn streams_that_hang_together_share_one_second_route() {
        let routes = routes();
        let host = "x.onion";
        let begun = tokio::time::Instant::now();
        let (a, b, c, d) = tokio::join!(
            stream(&routes, host, first_hangs),
            stream(&routes, host, first_hangs),
            stream(&routes, host, first_hangs),
            stream(&routes, host, first_hangs),
        );
        assert_eq!([a.unwrap(), b.unwrap(), c.unwrap(), d.unwrap()], [1; 4]);
        // Fifteen seconds on the client that hangs, five on the next.
        assert_eq!(begun.elapsed(), Duration::from_secs(20));
        assert_eq!(routes.base.made.load(Ordering::SeqCst), 1);

        let begun = tokio::time::Instant::now();
        assert_eq!(stream(&routes, "X.ONION.", first_hangs).await.unwrap(), 1);
        assert_eq!(begun.elapsed(), Duration::from_secs(5));

        let answers = |_: usize, _: &str| Some((Duration::from_secs(1), true));
        assert_eq!(stream(&routes, "y.onion", answers).await.unwrap(), 0);
        assert_eq!(routes.base.made.load(Ordering::SeqCst), 1);
    }

    /// Neither attempt connected: the next stream starts on a client of
    /// a new isolation, rather than wait again on what hung.
    #[tokio::test(start_paused = true)]
    async fn a_service_silent_twice_is_tried_next_on_a_new_route() {
        let routes = routes();
        let silent = |_: usize, _: &str| None;
        let error = stream(&routes, "x.onion", silent).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let answers_third =
            |id: usize, _: &str| (id == 2).then_some((Duration::from_secs(1), true));
        let begun = tokio::time::Instant::now();
        assert_eq!(stream(&routes, "x.onion", answers_third).await.unwrap(), 2);
        assert_eq!(begun.elapsed(), Duration::from_secs(1));
    }

    /// A stream given up while both attempts hang, as a client that
    /// stops waiting does, still sends the service to a new route: the
    /// next stream does not wait again on the rendezvous that hung.
    #[tokio::test(start_paused = true)]
    async fn a_stream_given_up_on_two_hangs_moves_the_route() {
        let routes = routes();
        let silent = |_: usize, _: &str| None;
        let gone =
            tokio::time::timeout(Duration::from_secs(45), stream(&routes, "x.onion", silent));
        assert!(gone.await.is_err(), "both attempts hang");
        let answers_third =
            |id: usize, _: &str| (id == 2).then_some((Duration::from_secs(1), true));
        let begun = tokio::time::Instant::now();
        assert_eq!(stream(&routes, "x.onion", answers_third).await.unwrap(), 2);
        assert_eq!(begun.elapsed(), Duration::from_secs(1));
    }

    /// A circuit that fails moves its host to the one that connected, a
    /// site as an onion service, and the next stream goes straight there.
    #[tokio::test(start_paused = true)]
    async fn a_failed_circuit_moves_its_host_to_another() {
        let routes = routes();
        let first_fails = |id: usize, _: &str| Some((Duration::from_secs(1), id != 0));
        for (host, client) in [("x.onion", 1), ("example.org", 2)] {
            let begun = tokio::time::Instant::now();
            assert_eq!(stream(&routes, host, first_fails).await.unwrap(), client);
            assert_eq!(begun.elapsed(), Duration::from_secs(2));
            assert_eq!(stream(&routes, host, first_fails).await.unwrap(), client);
            assert_eq!(begun.elapsed(), Duration::from_secs(3));
        }
    }

    /// A host that refuses every circuit is asked twice for a stream, no
    /// more, and the next stream starts on a new one.
    #[tokio::test(start_paused = true)]
    async fn a_host_that_refuses_is_asked_twice() {
        let routes = routes();
        let asked = std::cell::Cell::new(0);
        let refuses = |_: usize, _: &str| {
            asked.set(asked.get() + 1);
            Some((Duration::from_secs(2), false))
        };
        let error = stream(&routes, "x.onion", refuses).await.unwrap_err();
        assert_eq!(error.to_string(), "refused by 1");
        assert_eq!(asked.get(), 2);
        assert_eq!(routes.first("x.onion").id, 2);
    }

    /// The first attempt winning after the second started keeps the
    /// service on it, and the next hang gets a second client of its own
    /// rather than the one left behind.
    #[tokio::test(start_paused = true)]
    async fn a_late_first_keeps_its_route() {
        let routes = routes();
        let late = |id: usize, _: &str| match id {
            0 => Some((Duration::from_secs(35), true)),
            _ => None,
        };
        assert_eq!(stream(&routes, "x.onion", late).await.unwrap(), 0);
        assert_eq!(routes.first("x.onion").id, 0);
        assert_eq!(stream(&routes, "x.onion", first_hangs).await.unwrap(), 2);
    }

    /// A stream that gives up just before the shared second client
    /// connects leaves the service on that client, once another stream
    /// connected through it.
    #[tokio::test(start_paused = true)]
    async fn a_success_right_after_a_give_up_still_counts() {
        let routes = routes();
        let begun = tokio::time::Instant::now();
        // The second client connects at 62 s, whoever asks it.
        let at_62 = |id: usize, _: &str| {
            (id == 1).then(|| {
                let at = begun + Duration::from_secs(62);
                (
                    at.saturating_duration_since(tokio::time::Instant::now()),
                    true,
                )
            })
        };
        let late = async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            stream(&routes, "x.onion", at_62).await
        };
        let (a, b) = tokio::join!(stream(&routes, "x.onion", at_62), late);
        assert_eq!(a.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(b.unwrap(), 1);
        assert_eq!(routes.first("x.onion").id, 1);
    }
}
