//! The way to the servers of a network: which ones, under which accepted
//! certificate, and through which Tor. A sync, or what is asked of a
//! transaction, reads it once, as it starts, and may then run for a
//! minute; settings changed meanwhile must not leave it on the old way,
//! in the clear when the person just asked for Tor. A broadcast alone is
//! not dropped halfway: it reads the way again before each other server.
//! What goes out beside the syncs, the price and the update check, has a
//! way of its own, through Tor or not, and follows it the same.

use crate::chain::tor::TorSettings;
use crate::chain::{self, Endpoint};
use crate::network::Network;
use crate::store::Settings;

use super::{ManagerState, WalletManager, settings};

/// The servers of a network, each with the certificate accepted for it,
/// and the Tor settings when one of them is reached through Tor.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Route {
    /// None when the backend cannot be read or the network has none: a
    /// sync connects to nothing.
    endpoints: Vec<Endpoint>,
    tor: Option<TorSettings>,
}

impl Route {
    fn of(settings: &Settings, network: Network) -> Self {
        let endpoints = chain::endpoints(
            &settings.backend_for(network),
            network,
            &settings.electrum_certs,
        )
        .unwrap_or_default();
        let tor = chain::needs_tor(&endpoints).then(|| settings.tor.clone());
        Route { endpoints, tor }
    }
}

/// The way of what is not a sync ([`WalletManager::beside_syncs_proxy`]):
/// the Tor settings when it goes through Tor, nothing when it goes
/// straight.
#[derive(Debug, PartialEq, Eq)]
struct SideRoute(Option<TorSettings>);

impl SideRoute {
    fn of(settings: &Settings) -> Self {
        SideRoute(settings::uses_tor(settings).then(|| settings.tor.clone()))
    }
}

/// Whether two states of the settings may lead to the servers of some
/// network by different ways.
pub(super) fn may_differ(before: &Settings, after: &Settings) -> bool {
    before.backends != after.backends
        || before.electrum_certs != after.electrum_certs
        || before.tor != after.tor
}

impl WalletManager {
    /// The way to the servers of `network`, as the settings give it now.
    pub(super) async fn current_route(&self, network: Network) -> Route {
        self.state.lock().await.route(network)
    }

    /// Runs `reading`, which connects to the servers of `network`, on the
    /// way the settings give. The moment they give another, what is under
    /// way is dropped, its connections closed with it, and `reading` runs
    /// again from the start on the new way. A change that leaves the way
    /// to this network as it was, another network's backend among them,
    /// disturbs nothing.
    pub(super) async fn on_current_route<T, F>(
        &self,
        network: Network,
        reading: impl Fn() -> F,
    ) -> T
    where
        F: Future<Output = T>,
    {
        self.while_unmoved(|settings| Route::of(settings, network), reading)
            .await
    }

    /// The same for `asking`, a request that is not a sync, on the way
    /// [`Self::beside_syncs_proxy`] gives: Tor turned on, off or reached
    /// another way drops it, and it is sent again on the new way.
    pub(super) async fn on_current_side_route<T, F>(&self, asking: impl Fn() -> F) -> T
    where
        F: Future<Output = T>,
    {
        self.while_unmoved(SideRoute::of, asking).await
    }

    /// Runs `reading` for as long as `way` reads the same off the
    /// settings, and from the start each time it no longer does.
    async fn while_unmoved<R, T, F>(
        &self,
        way: impl Fn(&Settings) -> R,
        reading: impl Fn() -> F,
    ) -> T
    where
        R: PartialEq,
        F: Future<Output = T>,
    {
        loop {
            // Together, under the lock a change is made under: none falls
            // between the way read and the wait for the next one.
            let (route, mut moved) = {
                let state = self.state.lock().await;
                (way(&state.payload.settings), state.route_moved.subscribe())
            };
            let left = async {
                while moved.changed().await.is_ok() {
                    if way(&self.state.lock().await.payload.settings) != route {
                        return;
                    }
                }
                std::future::pending::<()>().await;
            };
            tokio::select! {
                biased;
                () = left => {}
                done = reading() => return done,
            }
        }
    }
}

impl ManagerState {
    fn route(&self, network: Network) -> Route {
        Route::of(&self.payload.settings, network)
    }
}
