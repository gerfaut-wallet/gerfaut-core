//! The circuits of the built-in client, kept apart by identity
//! ([`super::uses`]).
//!
//! One arti client is bootstrapped, and each identity goes out on an
//! [`isolated`](Isolate::isolated) handle of it: the guards, the directory
//! and the bootstrap stay shared, only the circuits are not.

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};

use super::attempts::{Isolate, Routes};

/// How many identities [`Circuits`] remembers. The lasting uses are a
/// handful; previews, broadcasts and their follow-up add one or more for
/// each transaction. One forgotten and seen again takes new circuits,
/// never those of another.
const REMEMBERED: usize = 32;

/// The circuits of the built-in client, by identity: each has a handle of
/// its own on the one bootstrapped client, and the routes to the onion
/// services it reached ([`Routes`]), a second attempt included.
pub(super) struct Circuits<C> {
    bootstrapped: C,
    /// The most recently used last.
    known: Mutex<Vec<(String, Arc<Own<C>>)>>,
}

/// What one identity goes out on.
struct Own<C> {
    client: C,
    onion: Routes<C>,
}

impl<C: Isolate> Circuits<C> {
    pub(super) fn new(bootstrapped: C) -> Self {
        Circuits {
            bootstrapped,
            known: Mutex::new(Vec::new()),
        }
    }

    fn of(&self, identity: &str) -> Arc<Own<C>> {
        let mut known = self
            .known
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let own = match known.iter().position(|(seen, _)| seen == identity) {
            Some(at) => known.remove(at).1,
            None => {
                if known.len() == REMEMBERED {
                    known.remove(0);
                }
                let client = self.bootstrapped.isolated();
                Arc::new(Own {
                    onion: Routes::new(client.clone()),
                    client,
                })
            }
        };
        known.push((identity.to_owned(), own.clone()));
        own
    }

    /// The upstream side of a `CONNECT` made under `identity`, opened by
    /// `open`: a host in the clear in one attempt, an onion service in two
    /// ([`super::attempts`]).
    pub(super) async fn connect<S, F, O>(
        &self,
        identity: &str,
        host: String,
        port: u16,
        open: O,
    ) -> io::Result<S>
    where
        O: Fn(C, String, u16) -> F,
        F: Future<Output = io::Result<S>>,
    {
        let own = self.of(identity);
        if crate::chain::is_onion_host(&host) {
            own.onion.connect(host, port, open).await
        } else {
            open(own.client.clone(), host, port).await
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    /// A client of the tests: its number, and the count of clients made.
    #[derive(Clone)]
    struct Fake {
        id: usize,
        made: Arc<AtomicUsize>,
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

    /// The number of the bootstrapped client, which carries no stream.
    const BOOTSTRAPPED: usize = 0;
    const ONION: &str = "gerfautexample000000000000000000000000000000000000000.onion";

    fn circuits() -> Circuits<Fake> {
        Circuits::new(Fake {
            id: BOOTSTRAPPED,
            made: Arc::default(),
        })
    }

    /// The number of the client a stream goes out on. The clients in
    /// `hung` never connect.
    async fn client_of(
        circuits: &Circuits<Fake>,
        identity: &str,
        host: &str,
        hung: &[usize],
    ) -> usize {
        circuits
            .connect(identity, host.to_owned(), 80, |client: Fake, _, _| {
                let hangs = hung.contains(&client.id);
                async move {
                    if hangs {
                        std::future::pending::<()>().await;
                    }
                    Ok(client.id)
                }
            })
            .await
            .unwrap()
    }

    /// Onion or not, each identity has a client of its own and keeps it;
    /// the bootstrapped one, which every identity could fall back to,
    /// carries nothing.
    #[tokio::test]
    async fn each_identity_goes_out_on_a_client_of_its_own() {
        let circuits = circuits();
        let mut seen = HashSet::from([BOOTSTRAPPED]);
        for identity in ["a", "b", "c"] {
            let client = client_of(&circuits, identity, "example.org", &[]).await;
            assert!(seen.insert(client), "{identity} shares {client}");
            assert_eq!(client_of(&circuits, identity, ONION, &[]).await, client);
        }
        assert_eq!(client_of(&circuits, "a", "example.org", &[]).await, 1);
    }

    /// An onion service that hangs moves the identity that waited on it to
    /// a second client, which is neither that of another identity nor
    /// taken by one.
    #[tokio::test(start_paused = true)]
    async fn a_second_attempt_stays_within_its_identity() {
        let circuits = circuits();
        let a = client_of(&circuits, "a", ONION, &[]).await;
        let b = client_of(&circuits, "b", ONION, &[]).await;
        let second = client_of(&circuits, "a", ONION, &[a]).await;
        assert!(![BOOTSTRAPPED, a, b].contains(&second), "{second}");
        // It stays there, and the other stays where it was.
        assert_eq!(client_of(&circuits, "a", ONION, &[]).await, second);
        assert_eq!(client_of(&circuits, "b", ONION, &[]).await, b);
        // One hang on each side: still no client in common.
        let other = client_of(&circuits, "b", ONION, &[b]).await;
        assert!(![BOOTSTRAPPED, a, b, second].contains(&other), "{other}");
    }

    /// The least recently used is forgotten first, and comes back on new
    /// circuits; one asked for again meanwhile stays.
    #[tokio::test]
    async fn a_forgotten_identity_takes_new_circuits() {
        let circuits = circuits();
        let live = client_of(&circuits, "live", ONION, &[]).await;
        let old = client_of(&circuits, "old", ONION, &[]).await;
        let mut seen = HashSet::from([BOOTSTRAPPED, live, old]);
        for n in 0..REMEMBERED {
            let client = client_of(&circuits, &format!("tx{n}"), ONION, &[]).await;
            assert!(seen.insert(client));
            assert_eq!(client_of(&circuits, "live", ONION, &[]).await, live);
        }
        assert!(seen.insert(client_of(&circuits, "old", ONION, &[]).await));
        assert_eq!(circuits.known.lock().unwrap().len(), REMEMBERED);
    }

    /// A service slow to answer does not hold the other identities.
    #[tokio::test(start_paused = true)]
    async fn a_hung_identity_holds_nobody() {
        let circuits = circuits();
        let a = client_of(&circuits, "a", ONION, &[]).await;
        let hangs = [a];
        let hung = client_of(&circuits, "a", ONION, &hangs);
        let begun = tokio::time::Instant::now();
        let other = async {
            client_of(&circuits, "b", ONION, &[]).await;
            begun.elapsed()
        };
        let (_, waited) = tokio::join!(hung, other);
        assert!(waited < Duration::from_secs(1), "{waited:?}");
    }
}
