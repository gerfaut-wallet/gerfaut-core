//! The settings: the backend of each network and the certificates
//! accepted for it, the gap limit, the preferences, and Tor. A
//! sync, a broadcast, the update check and the price ask here whether
//! they go through Tor, and by which proxy.

use std::path::PathBuf;

use crate::chain::tor::{self, TorActivity, TorRoute, TorSettings, TorStatus, TorUse};
use crate::chain::{
    self, BackendCheck, BackendConfig, BackendProblem, CertificateReport, CertificateStatus,
    Endpoint,
};
use crate::error::{CoreError, CoreResult};
use crate::network::Network;
use crate::prefs::{Preferences, PreferencesChange};
use crate::store::Settings;
use crate::wallet::meta::{MAX_GAP_LIMIT, MIN_GAP_LIMIT};

use super::WalletManager;

impl WalletManager {
    // --- settings ------------------------------------------------------

    /// The settings as the apps may see them: the lock's hash stays in
    /// the vault, the apps only need to know a lock exists and its kind,
    /// and each network whose chosen public server this build no longer
    /// offers names it ([`Settings::retired_servers`]).
    pub async fn settings(&self) -> Settings {
        let mut settings = self
            .state
            .lock()
            .await
            .payload
            .settings
            .clone()
            .with_retired_servers();
        if let Some(lock) = &mut settings.app_lock {
            lock.secret = None;
        }
        settings
    }

    pub async fn set_active_network(&self, network: Network) -> CoreResult<()> {
        let result: CoreResult<()> = async {
            self.state.lock().await.commit(|payload| {
                payload.settings.active_network = network;
                Ok(())
            })
        }
        .await;
        self.live_refresh().await;
        result
    }

    /// Remembers the backend of a network. A custom address is stored
    /// in the form a scan reads it into, the host in lower case and an
    /// IPv6 literal in brackets, and refused with the reason when the
    /// parser the sync reads with cannot read it: stored as typed, an
    /// address that parser gives up on has no host to be an onion, and
    /// the sync would hand it to the resolver in the clear. One already
    /// in that form is stored byte for byte, and the certificate
    /// accepted for it stays keyed to it.
    pub async fn set_backend(&self, network: Network, config: BackendConfig) -> CoreResult<()> {
        let result: CoreResult<()> = async {
            let config = config.canonical_on(network)?;
            self.state.lock().await.commit(|payload| {
                payload.settings.backends.insert(network, config);
                Ok(())
            })
        }
        .await;
        self.live_refresh().await;
        result
    }

    /// Tests the backend stored for `network` the way a sync will reach
    /// it: the certificates accepted, the Tor route for an onion. A Tor
    /// that cannot be had is the answer, not an error: the screen says
    /// so beside the other failures. Reads only.
    ///
    /// One test runs for each network: a newer one, or
    /// [`Self::cancel_backend_check`], stops it, and it answers
    /// [`BackendCheck::Cancelled`] at once. Its connections are closed
    /// as it stops, and the backend stays saved, untested. The test
    /// takes its place when it is asked for, not when it is first
    /// awaited: tests stop in the order they were asked, and a cancel
    /// sent right after reaches it. Settings that change the way to the
    /// backend meanwhile, or the backend, start it again on the new one
    /// ([`Self::on_current_route`]).
    pub fn check_backend(
        &self,
        network: Network,
    ) -> impl Future<Output = CoreResult<BackendCheck>> + Send + '_ {
        let (slot, stopped) = BackendSlot::take(self, network);
        async move {
            let outcome = tokio::select! {
                biased;
                _ = stopped => Ok(BackendCheck::Cancelled),
                checked = self.on_current_route(network, || self.run_backend_check(network)) => {
                    checked
                }
            };
            drop(slot);
            outcome
        }
    }

    /// Stops the test of `network`'s backend under way, if one is:
    /// whether one was.
    pub fn cancel_backend_check(&self, network: Network) -> bool {
        self.backend_checks().running.remove(&network).is_some()
    }

    /// Held for a few instructions, never across an await: a test that
    /// panicked there left nothing half done.
    fn backend_checks(&self) -> std::sync::MutexGuard<'_, BackendChecks> {
        self.backend_checks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn run_backend_check(&self, network: Network) -> CoreResult<BackendCheck> {
        let (config, certs) = self.state.lock().await.chain_setup(network);
        let endpoints = chain::endpoints(&config, network, &certs)?;
        let proxy = match self.tor_proxy_for(&endpoints, TorUse::BackendCheck).await {
            Ok(proxy) => proxy,
            Err(error) => {
                return Ok(BackendCheck::Failed {
                    host: endpoints
                        .iter()
                        .find(|endpoint| endpoint.is_onion())
                        .map(Endpoint::label_with_port)
                        .unwrap_or_default(),
                    problem: BackendProblem::Tor,
                    // The screen says it is Tor: its words, without the
                    // code a failure of the bridge carries.
                    detail: match error {
                        CoreError::Tor(words) => words,
                        other => other.to_string(),
                    },
                    server_network: None,
                    tor: true,
                });
            }
        };
        Ok(chain::check::check(&endpoints, network, proxy.as_deref()).await)
    }

    // --- Electrum certificates ------------------------------------------

    /// What this server's certificate amounts to right now, and the
    /// fingerprint to show when the user has to decide. Reads only: the
    /// settings screen asks, the user answers.
    pub async fn inspect_certificate(&self, url: &str) -> CoreResult<CertificateReport> {
        // The address comes from the form before it is saved: a key or
        // an address typed as its host is not looked up.
        chain::connect::refuse_wallet_material(url)?;
        // Nor is it reported on, quoted, when it may be a broken key.
        if !chain::connect::quotable(url) && chain::electrum::parse(url).is_err() {
            return Err(CoreError::InvalidInput {
                kind: "server",
                detail: "this is not the address of an Electrum server".to_owned(),
            });
        }
        let host = chain::electrum::certificate_key(url);
        let pin = self
            .state
            .lock()
            .await
            .payload
            .settings
            .electrum_certs
            .get(&host)
            .cloned();
        let status = match chain::inspect_certificate(url.to_owned(), pin.clone()).await {
            Ok(chain::electrum::Inspection::NotTls) => CertificateStatus::NotTls,
            Ok(chain::electrum::Inspection::Tor) => CertificateStatus::Tor,
            Ok(chain::electrum::Inspection::Tls(verdict)) => match verdict {
                chain::tls::Verdict::Trusted => CertificateStatus::Trusted,
                chain::tls::Verdict::Pinned => CertificateStatus::Pinned {
                    fingerprint: pin.unwrap_or_default(),
                },
                chain::tls::Verdict::Unknown {
                    fingerprint,
                    reason,
                    subject,
                    expires,
                } => CertificateStatus::Unknown {
                    fingerprint,
                    reason,
                    subject,
                    expires,
                },
                chain::tls::Verdict::Changed { stored, presented } => {
                    CertificateStatus::Changed { stored, presented }
                }
            },
            Err(detail) => CertificateStatus::Unreachable { detail },
        };
        Ok(CertificateReport { host, status })
    }

    /// Pins a certificate for a server, alone, as a test sets the vault
    /// up. The apps accept one through [`Self::set_backend_trusting`],
    /// with the backend it is for: a pin on its own, tied to no report
    /// the user was shown and no server they saved, is no step of
    /// theirs, so it is no call of the public interface either.
    #[cfg(test)]
    pub(crate) async fn trust_certificate(&self, url: &str, fingerprint: &str) -> CoreResult<()> {
        let result: CoreResult<()> = async {
            let host = chain::electrum::certificate_key(url);
            self.state.lock().await.commit(|payload| {
                payload
                    .settings
                    .electrum_certs
                    .insert(host, fingerprint.to_ascii_uppercase());
                Ok(())
            })
        }
        .await;
        self.live_refresh().await;
        result
    }

    /// Remembers the backend of a network and the certificate the user
    /// accepted for its Electrum server, in one write: both or neither.
    /// Taken one after the other (a pin, then [`Self::set_backend`]),
    /// a backend refused after its certificate
    /// left that certificate trusted for a server the user never saved,
    /// and an app had to take it back by hand, which the vault may
    /// refuse too. The checks are those two calls' own: a fingerprint of
    /// 32 hexadecimal bytes, a configuration [`BackendConfig::canonical`]
    /// can read. `url` must be the Electrum server of that configuration
    /// (the custom one, or the public one it picks), compared under the
    /// key the certificate is stored by: a certificate for anything else
    /// is refused, and nothing is written.
    pub async fn set_backend_trusting(
        &self,
        network: Network,
        config: BackendConfig,
        url: &str,
        fingerprint: &str,
    ) -> CoreResult<()> {
        let result: CoreResult<()> = async {
            if !chain::tls::is_fingerprint(fingerprint) {
                return Err(CoreError::InvalidInput {
                    kind: "certificate fingerprint",
                    detail: "expected 32 hexadecimal bytes separated by colons".to_owned(),
                });
            }
            let config = config.canonical()?;
            let server = match &config {
                BackendConfig::CustomElectrum { url: server, .. } => Some(server.as_str()),
                BackendConfig::Public {
                    server: Some(id), ..
                } => chain::public::find(network, id)
                    .filter(|entry| entry.protocol() == chain::public::ServerProtocol::Electrum)
                    .map(|entry| entry.url()),
                _ => None,
            };
            let host = chain::electrum::certificate_key(url);
            if server.map(chain::electrum::certificate_key).as_deref() != Some(host.as_str()) {
                return Err(CoreError::InvalidInput {
                    kind: "certificate",
                    detail: "the certificate is not for the Electrum server of this backend"
                        .to_owned(),
                });
            }
            self.state.lock().await.commit(|payload| {
                payload
                    .settings
                    .electrum_certs
                    .insert(host, fingerprint.to_ascii_uppercase());
                payload.settings.backends.insert(network, config);
                Ok(())
            })
        }
        .await;
        self.live_refresh().await;
        result
    }

    /// Drops an accepted certificate: the next connection to that host
    /// asks again.
    pub async fn forget_certificate(&self, host: &str) -> CoreResult<()> {
        let result: CoreResult<()> = async {
            self.state.lock().await.commit(|payload| {
                payload.settings.electrum_certs.remove(host);
                Ok(())
            })
        }
        .await;
        self.live_refresh().await;
        result
    }

    /// Sets the gap limit shared by every wallet. Takes effect on the
    /// next sync; a raised limit widens the scan, a lowered one only
    /// narrows future scans (revealed addresses stay watched).
    pub async fn set_gap_limit(&self, gap_limit: u32) -> CoreResult<()> {
        let result: CoreResult<()> = async {
            if !(MIN_GAP_LIMIT..=MAX_GAP_LIMIT).contains(&gap_limit) {
                return Err(CoreError::InvalidInput {
                    kind: "gap limit",
                    detail: format!("must be between {MIN_GAP_LIMIT} and {MAX_GAP_LIMIT}"),
                });
            }
            self.state.lock().await.commit(|payload| {
                payload.settings.gap_limit = gap_limit;
                Ok(())
            })
        }
        .await;
        self.live_refresh().await;
        result
    }

    /// Stores one small preference of an app (theme, sidebar, ...) in
    /// the encrypted vault. A key the shared preferences were once kept
    /// under is refused: written there, nothing would read it, and the
    /// app that wrote it would not know. Those go through
    /// [`Self::set_preferences`].
    pub async fn set_app_pref(&self, key: String, value: String) -> CoreResult<()> {
        if crate::prefs::LEGACY_KEYS.contains(&key.as_str()) {
            return Err(CoreError::InvalidInput {
                kind: "app preference",
                detail: format!("`{key}` is one of the shared preferences"),
            });
        }
        self.state.lock().await.commit(|payload| {
            payload.settings.app_prefs.insert(key, value);
            Ok(())
        })
    }

    /// The preferences both apps keep: see [`crate::prefs`].
    pub async fn preferences(&self) -> Preferences {
        self.state.lock().await.payload.settings.preferences
    }

    /// Changes some of the preferences both apps keep, and answers them
    /// all as stored. The currency wins and the source follows: a pair
    /// that no source quotes is never stored (see
    /// [`Preferences::change`]).
    pub async fn set_preferences(&self, change: PreferencesChange) -> CoreResult<Preferences> {
        self.state.lock().await.commit(|payload| {
            let preferences = &mut payload.settings.preferences;
            *preferences = preferences.change(&change);
            Ok(*preferences)
        })
    }

    // --- tor -----------------------------------------------------------

    /// Where Tor stands: the mode, the proxy in effect, and how far the
    /// embedded client got. Reads only; nothing is probed or started.
    pub async fn tor_status(&self) -> TorStatus {
        let settings = self.state.lock().await.payload.settings.tor.clone();
        tor::status(&settings).await
    }

    /// Whether the connections of the active network go through Tor at
    /// this instant, for an indicator: off when its backend is reached
    /// directly, then what the transport says. Starts nothing; with
    /// System Tor in use, one probe of its proxy.
    pub async fn tor_activity(&self) -> TorActivity {
        let needed = self.backend_needs_tor().await;
        let settings = self.state.lock().await.payload.settings.tor.clone();
        tor::activity(&settings, needed).await
    }

    /// Persists how `.onion` hosts are reached. A proxy address is
    /// `host:port`, checked here so a typo fails at the settings screen
    /// and not at the next sync; blank means the default.
    pub async fn set_tor_settings(&self, settings: TorSettings) -> CoreResult<()> {
        let result: CoreResult<()> = async {
            let socks_proxy = settings
                .socks_proxy
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(tor::parse_socks_address)
                .transpose()?;
            self.state.lock().await.commit(|payload| {
                payload.settings.tor = TorSettings {
                    mode: settings.mode,
                    socks_proxy,
                };
                Ok(())
            })
        }
        .await;
        self.live_refresh().await;
        result
    }

    /// Reaches Tor now, the way the settings say, so a settings screen
    /// can show the outcome before any wallet needs it. With the
    /// embedded client this is its bootstrap: up to about 90 seconds on
    /// a first run, a few on later ones. A mode that leads to a system
    /// proxy costs one probe.
    pub async fn tor_connect(&self) -> CoreResult<TorRoute> {
        let (settings, data_dir) = self.tor_setup().await;
        tor::resolve(&settings, &data_dir).await
    }

    /// The proxy to hand the chain layer for these endpoints, on the
    /// circuits of `asked`: a Tor route when at least one host is an
    /// onion, nothing otherwise. A clearnet-only list never probes for
    /// Tor, let alone starts it. The lock is released before resolving: a
    /// first bootstrap takes a while, and reads must not wait on it.
    pub(super) async fn tor_proxy_for(
        &self,
        endpoints: &[Endpoint],
        asked: TorUse,
    ) -> CoreResult<Option<String>> {
        if !chain::needs_tor(endpoints) {
            return Ok(None);
        }
        Ok(Some(self.resolved_tor().await?.proxy(asked)))
    }

    /// Tor, the way the settings say, on a task of its own: a test that
    /// is cancelled, or a sync or a price whose route changes, while the
    /// built-in Tor starts lets it finish starting, instead of leaving it
    /// half started. That Tor is the app's, and the next sync takes it.
    async fn resolved_tor(&self) -> CoreResult<TorRoute> {
        let (settings, data_dir) = self.tor_setup().await;
        tokio::spawn(async move { tor::resolve(&settings, &data_dir).await })
            .await
            .map_err(|_| CoreError::Tor("Tor stopped before it started".to_owned()))?
    }

    /// What resolving a route needs from the state, copied out.
    pub(super) async fn tor_setup(&self) -> (TorSettings, PathBuf) {
        let state = self.state.lock().await;
        (state.payload.settings.tor.clone(), state.data_dir.clone())
    }

    /// Whether this user reaches a backend through Tor: the active
    /// network's, or the one configured for any other network. It
    /// decides the route of what is not a sync and must not give away
    /// more than one, the update check first: someone who set an onion
    /// backend anywhere is not someone whose address the site should see.
    /// For the apps, the reason a check is paused while Tor is down.
    pub async fn uses_tor(&self) -> bool {
        uses_tor(&self.state.lock().await.payload.settings)
    }

    /// The proxy for a request that is not a sync, the update check and
    /// the price among them: the Tor route a sync would resolve when
    /// [`Self::uses_tor`] says so, nothing otherwise. When Tor is
    /// needed and cannot be had this fails with [`CoreError::Tor`],
    /// before any request exists.
    pub(super) async fn beside_syncs_proxy(&self, asked: TorUse) -> CoreResult<Option<String>> {
        if !self.uses_tor().await {
            return Ok(None);
        }
        Ok(Some(self.resolved_tor().await?.proxy(asked)))
    }

    /// [`Self::beside_syncs_proxy`] without starting Tor: a Tor that
    /// already runs, or [`CoreError::Tor`]. For a request the app makes
    /// on its own and that can wait for a sync or the live watch to
    /// bring Tor up, the update check of a session: Android asks again
    /// at every return to the screen and the desktop every hour, and
    /// neither starts the built-in client for a check.
    pub(super) async fn running_beside_syncs_proxy(
        &self,
        asked: TorUse,
    ) -> CoreResult<Option<String>> {
        if !self.uses_tor().await {
            return Ok(None);
        }
        let settings = self.state.lock().await.payload.settings.tor.clone();
        let route = tor::resolve_running(&settings).await?;
        Ok(Some(route.proxy(asked)))
    }

    async fn backend_needs_tor(&self) -> bool {
        backend_needs_tor(&self.state.lock().await.payload.settings)
    }
}

/// Whether the backend of the active network is reached through Tor:
/// the same question a sync asks, over the same endpoints.
fn backend_needs_tor(settings: &Settings) -> bool {
    let network = settings.active_network;
    chain::endpoints(
        &settings.backend_for(network),
        network,
        &settings.electrum_certs,
    )
    .is_ok_and(|endpoints| chain::needs_tor(&endpoints))
}

/// [`WalletManager::uses_tor`], read off the settings.
pub(super) fn uses_tor(settings: &Settings) -> bool {
    backend_needs_tor(settings)
        || settings
            .backends
            .iter()
            .any(|(network, config)| meant_through_tor(config, *network))
}

#[cfg(test)]
mod tests;

/// The tests of a backend under way, by network, each with what stops
/// it: dropping its sender, by a cancel or a newer test, ends it.
#[derive(Default)]
pub(crate) struct BackendChecks {
    running: std::collections::HashMap<Network, (u64, tokio::sync::oneshot::Sender<()>)>,
    issued: u64,
}

/// One test's place among [`BackendChecks`], given back when the test
/// ends however it ends, unless a newer test took it.
struct BackendSlot<'a> {
    manager: &'a WalletManager,
    network: Network,
    id: u64,
}

/// Whether `config` leads to the servers of `network` through Tor, or
/// was meant to. Which certificate is accepted changes nothing to it.
pub(super) fn meant_through_tor(config: &BackendConfig, network: Network) -> bool {
    match chain::endpoints(config, network, &chain::TrustedCerts::new()) {
        Ok(endpoints) => chain::needs_tor(&endpoints),
        // An address kept from before addresses were checked, which no
        // sync will connect to: if it so much as names an onion, its
        // owner meant Tor.
        Err(_) => match config {
            BackendConfig::CustomEsplora { url, .. }
            | BackendConfig::CustomElectrum { url, .. } => {
                url.to_ascii_lowercase().contains(".onion")
            }
            BackendConfig::Public { tor, .. } => *tor,
        },
    }
}

impl<'a> BackendSlot<'a> {
    fn take(
        manager: &'a WalletManager,
        network: Network,
    ) -> (Self, tokio::sync::oneshot::Receiver<()>) {
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let mut checks = manager.backend_checks();
        checks.issued += 1;
        let id = checks.issued;
        // The test before this one, if any, stops here.
        checks.running.insert(network, (id, stop));
        drop(checks);
        (
            BackendSlot {
                manager,
                network,
                id,
            },
            stopped,
        )
    }
}

impl Drop for BackendSlot<'_> {
    fn drop(&mut self) {
        let mut checks = self.manager.backend_checks();
        if checks
            .running
            .get(&self.network)
            .is_some_and(|(id, _)| *id == self.id)
        {
            checks.running.remove(&self.network);
        }
    }
}
