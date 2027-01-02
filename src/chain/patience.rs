//! How long one attempt to sync a descriptor wallet may take.
//!
//! Each request has a timeout of its own, which a server answering just
//! fast enough stays under: something must bound their sum. One length
//! for every wallet cuts the large ones off on a slow line, minutes from
//! the end, each time they start over. So an attempt has the time of a
//! scan whatever the server does, and goes on after it only while the
//! answers keep coming ([`FLOOR`] in each [`WINDOW`]), up to a ceiling no
//! server can push back.

use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::time::{Instant, timeout_at};

use super::{Endpoint, Fault, scan_deadline};

/// The ceiling of an attempt, in times the deadline of a scan: an hour,
/// two through Tor. At the dozen answers a second a line of 300 ms gives
/// four requests at a time, an hour reads a wallet of ten thousand
/// transactions.
const CEILING: u32 = 6;
/// How far back an attempt past the deadline of a scan is judged: longer
/// than the longest wait a server that limits the rate of requests is
/// granted, a minute and a fifth.
const WINDOW: Duration = Duration::from_secs(120);
/// The fewest answers a [`WINDOW`] holds for the attempt to go on: one a
/// second, what four requests at a time get from a server four seconds
/// away.
const FLOOR: u64 = 120;
/// How much of a large answer counts as one more, so that a slow line is
/// not held against the size of what it carries.
const PART: usize = 4 << 10;

/// What a server answered so far to what a sync asked it: the answers
/// that hold what was asked, and neither a refusal, nor an error, nor
/// "not found", which bring a sync no nearer to its end. It tells a
/// sync that advances from one that does not, and nothing of the
/// server's good faith: the ceiling is what bounds a server that lies.
#[derive(Debug, Default)]
pub(crate) struct Progress(AtomicU64);

impl Progress {
    /// One more answer.
    pub(crate) fn answered(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    /// `bytes` of an answer, on top of it: see [`PART`].
    pub(crate) fn weighed(&self, bytes: usize) {
        self.0.fetch_add((bytes / PART) as u64, Ordering::Relaxed);
    }

    pub(crate) fn count(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// How long an attempt may take: see the module.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Patience {
    /// What it has whatever the server does.
    sure: Duration,
    /// What it never goes past.
    ceiling: Duration,
    window: Duration,
    floor: u64,
}

/// That long and no longer, whatever the server does.
impl From<Duration> for Patience {
    fn from(deadline: Duration) -> Self {
        Patience {
            sure: deadline,
            ceiling: deadline,
            window: Duration::ZERO,
            floor: 0,
        }
    }
}

impl Patience {
    pub(crate) fn with(endpoint: &Endpoint) -> Self {
        let sure = scan_deadline(endpoint);
        Patience {
            sure,
            ceiling: sure * CEILING,
            window: WINDOW,
            floor: FLOOR,
        }
    }

    /// `work`, which counts what it is answered in `progress`, given up
    /// once it runs out of time.
    pub(crate) async fn hold<T>(
        self,
        progress: &Progress,
        work: impl Future<Output = Result<T, Fault>>,
    ) -> Result<T, Fault> {
        let started = Instant::now();
        let mut work = pin!(work);
        // The last window of the time it has in any case is the first
        // one it is judged on.
        let mut spent = self.sure.saturating_sub(self.window);
        if let Ok(done) = timeout_at(started + spent, &mut work).await {
            return done;
        }
        loop {
            let before = progress.count();
            spent = (spent + self.window).max(self.sure).min(self.ceiling);
            if let Ok(done) = timeout_at(started + spent, &mut work).await {
                return done;
            }
            if spent >= self.ceiling || progress.count() - before < self.floor {
                let secs = spent.as_secs();
                return Err(Fault::other(if spent > self.sure {
                    format!("the sync was not over after {secs} s")
                } else {
                    format!("no answer within {secs} s")
                }));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    fn clearnet() -> Patience {
        Patience::with(&Endpoint::Esplora("https://esplora.example".to_owned()))
    }

    /// A sync that is answered once every `every`, `answers` times, then
    /// done; what came of it, and how long it took.
    async fn answered_every(every: Duration, answers: u64) -> (Result<(), Fault>, Duration) {
        let started = Instant::now();
        let progress = Progress::default();
        let work = async {
            for _ in 0..answers {
                tokio::time::sleep(every).await;
                progress.answered();
            }
            Ok(())
        };
        let outcome = clearnet().hold(&progress, work).await;
        (outcome, started.elapsed())
    }

    /// The first sync of a large wallet on a slow line, a dozen answers a
    /// second for eleven minutes, is read to its end.
    #[tokio::test(start_paused = true)]
    async fn a_sync_that_advances_outlives_the_deadline_of_a_scan() {
        let (outcome, took) = answered_every(Duration::from_millis(84), 7_700).await;
        assert_eq!(outcome, Ok(()));
        assert!(took > 10 * MINUTE, "{took:?}");
    }

    /// Under the time it has in any case, a sync is not judged: the
    /// slowest line has the ten minutes it always had.
    #[tokio::test(start_paused = true)]
    async fn a_slow_sync_keeps_the_time_of_a_scan() {
        let (outcome, took) = answered_every(Duration::from_secs(50), 11).await;
        assert_eq!(outcome, Ok(()));
        assert!(took > 9 * MINUTE, "{took:?}");
    }

    /// A server that answers each request just before its timeout, or one
    /// that falls silent, holds a sync no longer than it ever did.
    #[tokio::test(start_paused = true)]
    async fn a_server_that_drips_gains_no_time() {
        for (every, answers) in [(14, u64::MAX), (3_600, 1)] {
            let (outcome, took) = answered_every(Duration::from_secs(every), answers).await;
            let error = outcome.unwrap_err();
            assert_eq!(error.detail(), "no answer within 600 s");
            assert_eq!(took.as_secs(), 600);
        }
    }

    /// One that answers well, then drips, is given up on within two
    /// windows.
    #[tokio::test(start_paused = true)]
    async fn a_server_that_slows_down_is_given_up_on() {
        let started = Instant::now();
        let progress = Progress::default();
        let work = async {
            loop {
                let quick = started.elapsed() < 20 * MINUTE;
                let wait = if quick { 100 } else { 14_000 };
                tokio::time::sleep(Duration::from_millis(wait)).await;
                progress.answered();
            }
        };
        let outcome: Result<(), Fault> = clearnet().hold(&progress, work).await;
        assert!(outcome.is_err());
        let took = started.elapsed();
        assert!(took <= 20 * MINUTE + 2 * WINDOW, "{took:?}");
    }

    /// However well it answers, a server that never comes to an end has an
    /// hour, two through Tor.
    #[tokio::test(start_paused = true)]
    async fn no_server_goes_past_the_ceiling() {
        let (outcome, took) = answered_every(Duration::from_millis(500), u64::MAX).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.detail(), "the sync was not over after 3600 s");
        assert_eq!(took, 60 * MINUTE);
        let onion = Endpoint::Esplora(format!("http://{}.onion", "a".repeat(56)));
        assert_eq!(Patience::with(&onion).ceiling, 120 * MINUTE);
    }

    /// A large answer counts for its size: eight seconds each on a slow
    /// line, they are still progress.
    #[tokio::test(start_paused = true)]
    async fn a_large_answer_counts_for_its_size() {
        let progress = Progress::default();
        let work = async {
            for _ in 0..100 {
                tokio::time::sleep(Duration::from_secs(8)).await;
                progress.answered();
                progress.weighed(1 << 20);
            }
            Ok(())
        };
        assert_eq!(clearnet().hold(&progress, work).await, Ok(()));
    }
}
