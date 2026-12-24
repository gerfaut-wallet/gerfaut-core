//! The one connection a `sync_all` keeps from a wallet to the next.
//!
//! Opening a connection costs a round trip for each layer, TCP, TLS and
//! the protocol, and through Tor a round trip takes a second or so: five
//! wallets on one server paid it five times. `sync_all` makes a
//! [`Spare`], and it goes with it. A lone sync has one of its own, empty,
//! and closes what it opened as it ends.
//!
//! The server then knows that the wallets are one person's, where
//! connections one after the other from the same address, or over the
//! same circuit, let it guess. Where the network, the server, its
//! accepted certificate or the Tor circuit differs, the next wallet gets
//! a connection of its own.
//!
//! A sync takes the connection out and gives it back only once it read
//! everything it asked for. One that fails, that lies, that is dropped
//! or that runs out of time takes the connection down with it, and an
//! answer that comes late has no one to be read by.

use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use bdk_wallet::bitcoin::block::Header;

use super::rpc::Connection;
use super::{Target, is_onion, parse, reads};
use crate::chain::Fault;
use crate::network::Network;

/// How long the first answer of a connection that waited is given. A
/// server that hung up meanwhile without a word, or a circuit that died,
/// is found out in this rather than in the timeout of an answer.
const FIRST_ANSWER: Duration = Duration::from_secs(5);
const TOR_FIRST_ANSWER: Duration = Duration::from_secs(15);

/// Requests past which a connection is not kept: ElectrumX slows a
/// session down for what it asked in all, then cuts it off.
const REQUESTS_MAX: u64 = 500;

/// Everything two syncs must share to share a connection: the network,
/// the server with its accepted certificate, and the proxy, which holds
/// the Tor identity.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Way {
    network: Network,
    target: Target,
    proxy: Option<String>,
}

#[derive(Default)]
enum State {
    #[default]
    Empty,
    Waiting(Way, Connection),
}

#[derive(Default)]
struct Held {
    state: State,
    /// How many times [`Spare::close`] was called.
    closed: u64,
}

#[derive(Default)]
pub(crate) struct Spare(Mutex<Held>);

/// A connection on loan to one sync, and the tip its server announced on
/// it just now.
pub(crate) struct Loan {
    way: Way,
    /// [`Held::closed`] as the loan began.
    since: u64,
    pub connection: Connection,
    pub announced: (u32, Header),
}

impl Spare {
    /// A connection to `target`, the one that waits when it leads there
    /// the same way, a new one otherwise. A connection that waited may
    /// have died of it, which says nothing against the server: one that
    /// does not answer its first request is replaced, once.
    pub(crate) async fn borrow(
        &self,
        network: Network,
        target: &Target,
        proxy: Option<&str>,
    ) -> Result<Loan, Fault> {
        let way = Way {
            network,
            target: target.clone(),
            proxy: proxy.map(str::to_owned),
        };
        let (waiting, since) = {
            let mut held = self.held();
            (std::mem::take(&mut held.state), held.closed)
        };
        if let State::Waiting(led, mut connection) = waiting
            && led == way
        {
            connection.renew();
            let onion = parse(&target.url).is_ok_and(|(_, host, _)| is_onion(target, &host));
            let patience = if onion {
                TOR_FIRST_ANSWER
            } else {
                FIRST_ANSWER
            };
            let first = reads::announced_tip(&mut connection);
            if let Ok(Ok(announced)) = tokio::time::timeout(patience, first).await {
                return Ok(Loan {
                    way,
                    since,
                    connection,
                    announced,
                });
            }
        }
        let mut connection = Connection::open(target, proxy).await?;
        let announced = reads::announced_tip(&mut connection).await?;
        Ok(Loan {
            way,
            since,
            connection,
            announced,
        })
    }

    /// Takes back the connection of a sync that read all it asked for.
    pub(crate) fn give_back(&self, loan: Loan) {
        let connection = loan.connection;
        let mut held = self.held();
        if held.closed == loan.since && connection.owed() == 0 && connection.asked() < REQUESTS_MAX
        {
            held.state = State::Waiting(loan.way, connection);
        }
    }

    /// Closes the connection that waits, if one does, and the one on loan
    /// as it comes back.
    pub(crate) fn close(&self) {
        let mut held = self.held();
        held.state = State::Empty;
        held.closed += 1;
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::chain::electrum::rpc::CallError;
    use crate::testkit::FakeElectrum;

    fn at(server: &FakeElectrum) -> Target {
        Target::new(format!("tcp://{}", server.address), None)
    }

    /// The connections opened to `server`, told by the call each starts
    /// with.
    fn opened(server: &FakeElectrum) -> usize {
        let state = server.state.lock().unwrap();
        let version = |method: &&String| *method == "server.version";
        state.asked.iter().filter(version).count()
    }

    /// The network, the server, its accepted certificate and the
    /// credentials that pick the Tor circuit: a connection is shared by
    /// two syncs alike in all four, and one that differs in any opens its
    /// own.
    #[tokio::test]
    async fn only_the_same_way_shares_a_connection() {
        let server = FakeElectrum::start().await;
        let other = FakeElectrum::start().await;
        let vouched = |print: &str| Target::new(at(&server).url, Some(print.to_owned()));
        let sync = Some("user:sync@127.0.0.1:9050");
        let live = Some("user:live@127.0.0.1:9050");
        let ways = [
            (Network::Signet, at(&server), None),
            (Network::Mainnet, at(&server), None),
            (Network::Signet, at(&other), None),
            (Network::Signet, vouched("aa"), None),
            (Network::Signet, vouched("bb"), None),
            (Network::Signet, at(&server), sync),
            (Network::Signet, at(&server), live),
        ];
        let (mut count, spare) = (0, Spare::default());
        for (network, target, proxy) in &ways {
            for _ in 0..2 {
                let loan = spare.borrow(*network, target, *proxy).await.unwrap();
                spare.give_back(loan);
            }
            count += 1;
            let connections = opened(&server) + opened(&other);
            assert_eq!(connections, count, "{network:?} {target:?} {proxy:?}");
        }
    }

    /// The way to the servers may change while a sync has the connection:
    /// it is closed as it comes back.
    #[tokio::test]
    async fn a_connection_closed_while_on_loan_does_not_come_back() {
        let server = FakeElectrum::start().await;
        let spare = Spare::default();
        for connections in [1, 2] {
            let loan = spare
                .borrow(Network::Signet, &at(&server), None)
                .await
                .unwrap();
            assert_eq!(opened(&server), connections);
            spare.close();
            spare.give_back(loan);
        }
    }

    /// A connection whose server still owes an answer is not given to
    /// another sync, whatever became of the one that asked.
    #[tokio::test]
    async fn a_connection_with_an_answer_to_come_is_not_kept() {
        let server = FakeElectrum::start().await;
        let spare = Spare::default();
        let mut loan = spare
            .borrow(Network::Signet, &at(&server), None)
            .await
            .unwrap();
        let heights = (0..3).map(|height| json!([height])).collect();
        loan.connection
            .batch::<String>("blockchain.block.header", heights, |_, _| {
                Err(CallError::TooLong)
            })
            .await
            .unwrap_err();
        spare.give_back(loan);
        spare
            .borrow(Network::Signet, &at(&server), None)
            .await
            .unwrap();
        assert_eq!(opened(&server), 2);
    }

    /// A connection that asked for as much as a server bears of one is
    /// not kept.
    #[tokio::test]
    async fn a_connection_that_asked_for_much_is_not_kept() {
        let server = FakeElectrum::start().await;
        let spare = Spare::default();
        for (requests, connections) in [(400, 1), (100, 1), (0, 2)] {
            let mut loan = spare
                .borrow(Network::Signet, &at(&server), None)
                .await
                .unwrap();
            assert_eq!(opened(&server), connections);
            let genesis = vec![json!([0]); requests];
            loan.connection
                .each::<String, _>("blockchain.block.header", genesis, |_, answer| answer)
                .await
                .unwrap();
            spare.give_back(loan);
        }
    }
}
