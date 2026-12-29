//! Tor for `.onion` backends: the Tor already running on the device when
//! there is one, the client built into this library when there is not.
//!
//! Both chain backends only ever need a SOCKS5 proxy that resolves names
//! itself; whether it is a system daemon or the embedded client makes no
//! difference to them. So the choice is made here, once per operation
//! that touches an onion host, and the proxy address is handed down.
//! Clearnet-only operations never come through here at all.
//!
//! The embedded client is arti, the Tor Project's Rust implementation,
//! started lazily and kept for the life of the process behind a loopback
//! SOCKS5 listener ([`socks`]) on a port the system picks, guarded by a
//! password drawn for the process: loopback is shared by every app on
//! Android, and this proxy carries this wallet's traffic only.
//!
//! Through either, each use of Tor has circuits of its own ([`uses`]), as
//! long as the proxy takes credentials and isolates by them, as Tor does.

// Built and tested in every configuration, like `socks`.
#[cfg_attr(
    not(feature = "embedded-tor"),
    allow(
        dead_code,
        reason = "only the embedded client uses it, yet it is built and tested in every configuration"
    )
)]
mod attempts;
#[cfg_attr(
    not(feature = "embedded-tor"),
    allow(
        dead_code,
        reason = "only the embedded client uses it, yet it is built and tested in every configuration"
    )
)]
mod circuits;
#[cfg(feature = "embedded-tor")]
mod embedded;
mod owner;
// Only the embedded client runs the server; it is built and tested in
// every configuration so the feature never drifts from what CI sees.
#[cfg_attr(
    not(feature = "embedded-tor"),
    allow(
        dead_code,
        reason = "only the embedded client runs the server, yet it is built and tested in every configuration"
    )
)]
pub(crate) mod socks;
pub(crate) mod uses;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::{CoreError, CoreResult};

pub use owner::LoopbackOwner;
use uses::Identity;
pub(crate) use uses::TorUse;

/// Where a Tor daemon, Orbot and the Tor Browser expert bundle listen
/// by default.
pub const DEFAULT_SYSTEM_SOCKS: &str = "127.0.0.1:9050";

/// Whether this build carries the embedded client.
pub const EMBEDDED_AVAILABLE: bool = cfg!(feature = "embedded-tor");

/// Whether a proxy answering on loopback may be taken for the system's
/// Tor without being asked for. On a desktop, it may when this account
/// or the system holds it ([`LoopbackOwner`]): a proxy of either knows
/// nothing the app does not. Another account of the same computer can
/// open 127.0.0.1:9050 while no Tor runs, so a proxy held by anyone else,
/// or by someone the core cannot name, is passed over. On Android every
/// app holding the INTERNET permission can bind that port and answer the
/// greeting, so nothing found there is trusted on its own: `Auto` goes
/// straight to the built-in client, and the system proxy carries traffic
/// only when the user chose it by name in the settings.
pub const TRUST_LOOPBACK_SOCKS: bool = !cfg!(target_os = "android");

/// How long the system proxy gets to answer the greeting. A proxy on
/// loopback answers within a millisecond; the budget only bounds what
/// a dead port costs, once per onion operation. The proxies of the tests
/// share a busy machine with the rest of the suite, and get longer.
const PROBE_BUDGET: Duration = Duration::from_millis(if cfg!(test) { 2_000 } else { 300 });

/// How long it then gets to answer a username and a password. Wider: it
/// has just answered a greeting, and silence here may cost the separation
/// of the uses, not the route.
const LOGIN_BUDGET: Duration = Duration::from_secs(2);

/// How `.onion` hosts are reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TorMode {
    /// The system proxy when it answers, the embedded client otherwise.
    /// Users who run their own Tor keep their own guards and circuits;
    /// everyone else gets Tor without installing anything. A proxy on
    /// loopback is taken only when this account or the system holds it.
    /// Where loopback is shared ([`TRUST_LOOPBACK_SOCKS`] is false) the
    /// system proxy is not even looked for, and this is the embedded
    /// client.
    #[default]
    Auto,
    /// The system proxy only; the embedded client is never started.
    System,
    /// The embedded client only; the system proxy is never looked for.
    Embedded,
}

/// The Tor part of the settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TorSettings {
    #[serde(default)]
    pub mode: TorMode,
    /// The system proxy, `host:port`. `None` is [`DEFAULT_SYSTEM_SOCKS`].
    #[serde(default)]
    pub socks_proxy: Option<String>,
}

impl TorSettings {
    /// The system proxy address in effect.
    pub fn system_socks(&self) -> &str {
        self.socks_proxy.as_deref().unwrap_or(DEFAULT_SYSTEM_SOCKS)
    }
}

/// Which Tor a route goes through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TorVia {
    System,
    Embedded,
}

/// A SOCKS5 proxy ready to carry onion traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorRoute {
    /// `host:port` of the proxy: what a settings screen may show.
    pub socks: String,
    pub via: TorVia,
    /// Kept out of the serialized form, so the apps never see or show
    /// it; the chain layer gets it through [`TorRoute::proxy`].
    #[serde(skip)]
    login: Login,
}

/// What a proxy takes for a username and a password.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
enum Login {
    /// None: every use goes the same way.
    #[default]
    None,
    /// Any: a Tor daemon, which reads in them which streams may share a
    /// circuit.
    Any,
    /// Any username, and this password: the embedded client.
    Password(socks::Password),
}

impl TorRoute {
    /// A route that asks no credentials, built by a test.
    #[cfg(test)]
    pub(crate) fn without_credentials(socks: &str, via: TorVia) -> Self {
        TorRoute {
            socks: socks.to_owned(),
            via,
            login: Login::None,
        }
    }

    /// The proxy as the chain layer takes it, for `asked` and nothing
    /// else: `user:password@host:port`, the username that of the use, or
    /// `host:port` when the proxy takes no credentials. Never for
    /// display; [`Self::socks`] is.
    pub(crate) fn proxy(&self, asked: TorUse) -> String {
        let identity = asked.identity();
        let password = match &self.login {
            Login::None => return self.socks.clone(),
            Login::Any => identity.as_str(),
            Login::Password(password) => password.as_str(),
        };
        format!("{}:{password}@{}", identity.as_str(), self.socks)
    }

    /// Finds out what a system proxy takes for credentials, once it was
    /// chosen. The embedded client's is known.
    async fn logged_in(mut self) -> Self {
        if self.via == TorVia::System {
            let answer = takes_credentials(&self.socks).await;
            if note_login(&self.socks, answer) {
                self.login = Login::Any;
            }
        }
        self
    }
}

/// Splits a proxy string the chain layer was handed into its
/// credentials, if any, and its `host:port`. The inverse of
/// [`TorRoute::proxy`], for the client that takes them apart rather than
/// as a URL.
pub(crate) fn split_proxy(proxy: &str) -> (Option<(&str, &str)>, &str) {
    match proxy.rsplit_once('@') {
        Some((userinfo, address)) => match userinfo.split_once(':') {
            Some((username, password)) => (Some((username, password)), address),
            None => (Some((userinfo, "")), address),
        },
        None => (None, proxy),
    }
}

/// What a settings screen shows about Tor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorStatus {
    pub mode: TorMode,
    /// The system proxy address in effect.
    pub socks_proxy: String,
    /// The Tor the last onion operation went through, if any yet.
    pub via: Option<TorVia>,
    /// The proxy address that operation used.
    pub socks: Option<String>,
    /// The embedded client has been started in this process.
    pub running: bool,
    /// The embedded client has reached the network.
    pub bootstrapped: bool,
    pub bootstrap_percent: u8,
    /// Why the embedded client's last start failed, until the next one.
    pub error: Option<String>,
    pub embedded_available: bool,
    /// Whether `Auto` may use a proxy found on loopback
    /// ([`TRUST_LOOPBACK_SOCKS`]). False on Android, where the System
    /// option is worth a word of caution: any app can answer there.
    pub system_socks_trusted: bool,
    /// Who holds the proxy that answered at [`Self::socks_proxy`] the
    /// last time it was probed, when it is on loopback. `None` until a
    /// proxy there answers, after one stops answering, for an address
    /// away from loopback, and on Android. In `Auto`, `other_account` and
    /// `unknown` mean that proxy was passed over for the built-in client;
    /// in `System`, `other_account` means another account carries the
    /// traffic.
    pub system_socks_owner: Option<LoopbackOwner>,
}

/// Whether the app's connections go through Tor at this instant, for an
/// indicator. Read from the transport, never from the settings alone: a
/// setting says what was asked for, not what happens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TorActivity {
    /// Nothing the app reaches needs Tor: connections go out directly.
    Off,
    /// Tor is needed, and nothing has tried it yet under these settings.
    Standby,
    /// Tor is being reached: the built-in client bootstrapping, with
    /// arti's estimate, or a route being resolved.
    Connecting { percent: Option<u8> },
    /// The last route was reached and still holds: the built-in client
    /// is up, or the system proxy answers right now.
    On { via: TorVia },
    /// The last attempt to reach Tor failed, and why.
    Failed { error: String },
}

/// How the last attempt to reach Tor ended, under the settings it was
/// made with: an outcome under other settings says nothing of these.
#[derive(Debug, Clone)]
struct Outcome {
    settings: TorSettings,
    result: Result<TorVia, String>,
}

static LAST_OUTCOME: Mutex<Option<Outcome>> = Mutex::new(None);

/// How many resolutions are under way in this process.
static RESOLVING: AtomicUsize = AtomicUsize::new(0);

/// Counts a resolution for as long as it lives, a cancelled one too.
struct Resolving;

impl Resolving {
    fn start() -> Self {
        RESOLVING.fetch_add(1, Ordering::SeqCst);
        Resolving
    }
}

impl Drop for Resolving {
    fn drop(&mut self) {
        RESOLVING.fetch_sub(1, Ordering::SeqCst);
    }
}

fn note_outcome(settings: &TorSettings, result: Result<TorVia, String>) {
    if let Ok(mut last) = LAST_OUTCOME.lock() {
        *last = Some(Outcome {
            settings: settings.clone(),
            result,
        });
    }
}

/// The words of a Tor failure, without the prefix of the error type.
fn failure_words(error: &CoreError) -> String {
    match error {
        CoreError::Tor(words) => words.clone(),
        other => other.to_string(),
    }
}

/// The last route taken, for the settings screen to name. Process-wide,
/// like the embedded client.
static LAST_ROUTE: Mutex<Option<TorRoute>> = Mutex::new(None);

/// Who held the proxy at each system address the last time one answered
/// there on loopback: a settings screen names the one of the address in
/// effect.
static SYSTEM_SOCKS_OWNERS: Mutex<BTreeMap<String, LoopbackOwner>> = Mutex::new(BTreeMap::new());

/// Keeps what a resolution saw of the system proxy at `address`.
fn note_system_owner(address: &str, owner: Option<LoopbackOwner>) {
    if let Ok(mut seen) = SYSTEM_SOCKS_OWNERS.lock() {
        match owner {
            Some(owner) => seen.insert(address.to_owned(), owner),
            None => seen.remove(address),
        };
    }
}

/// Where the embedded client stands in this process. One value, so
/// the settings screen never reads a percentage left by a start that
/// failed, or by one that finished.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum EmbeddedTor {
    /// Never started in this process.
    #[default]
    Idle,
    /// Bootstrapping; `percent` is arti's estimate, below 100.
    Starting { percent: u8 },
    /// Reached the network, its proxy listening.
    Ready,
    /// The last start gave up, and why, until the next one.
    Failed { error: String },
}

static EMBEDDED: Mutex<EmbeddedTor> = Mutex::new(EmbeddedTor::Idle);

#[cfg_attr(
    not(feature = "embedded-tor"),
    allow(dead_code, reason = "only the embedded client moves it")
)]
impl EmbeddedTor {
    /// A start begins: whatever an earlier one left is dropped.
    fn begin(&mut self) {
        *self = EmbeddedTor::Starting { percent: 0 };
    }

    /// arti's estimate moved. Read only while starting, where the shown
    /// percentage never goes back and stays below 100 until the start
    /// returns; one that arrives once the start settled is dropped.
    fn advance(&mut self, estimate: u8) {
        if let EmbeddedTor::Starting { percent } = self {
            *percent = (*percent).max(estimate.min(99));
        }
    }

    /// The bootstrap returned and the proxy listens.
    fn finish(&mut self) {
        *self = EmbeddedTor::Ready;
    }

    /// The start failed, and says why until the next one.
    fn fail(&mut self, error: String) {
        *self = EmbeddedTor::Failed { error };
    }
}

fn embedded_tor() -> EmbeddedTor {
    EMBEDDED
        .lock()
        .map(|embedded| embedded.clone())
        .unwrap_or_default()
}

#[cfg(feature = "embedded-tor")]
fn update(change: impl FnOnce(&mut EmbeddedTor)) {
    if let Ok(mut embedded) = EMBEDDED.lock() {
        change(&mut embedded);
    }
}

/// The proxy to reach onion hosts through, per the settings.
///
/// `System` probes the system proxy and refuses when nothing answers.
/// `Auto` probes it too where loopback is trusted
/// ([`TRUST_LOOPBACK_SOCKS`]), takes it when it is away from loopback or
/// held by this account or the system, and falls back to the embedded
/// client otherwise; where loopback is not trusted, `Auto` is the
/// embedded client. `Embedded` never
/// probes and starts the client if it is not running: up to about 90
/// seconds on a first run, a few on later ones. Call it only when an
/// onion host is about to be reached.
pub async fn resolve(settings: &TorSettings, data_dir: &Path) -> CoreResult<TorRoute> {
    #[cfg(feature = "embedded-tor")]
    let embedded = Some(async || embedded::socks_access(data_dir).await);
    #[cfg(not(feature = "embedded-tor"))]
    let embedded = {
        let _ = data_dir;
        None::<NoEmbedded>
    };
    let _resolving = Resolving::start();
    let route = resolve_with(
        settings,
        TRUST_LOOPBACK_SOCKS,
        probe,
        async |candidates: &[SocketAddr]| owner::of(candidates.to_vec()).await,
        |seen| note_system_owner(settings.system_socks(), seen),
        embedded,
    )
    .await;
    note_outcome(
        settings,
        route.as_ref().map(|route| route.via).map_err(failure_words),
    );
    let route = route?.logged_in().await;
    if let Ok(mut last) = LAST_ROUTE.lock() {
        *last = Some(route.clone());
    }
    Ok(route)
}

/// [`resolve`] without starting anything: the system proxy where the
/// settings let it be probed and it answers, the embedded client only
/// once something else brought it up. For a request the app makes on
/// its own, which waits for a sync or the live watch to start Tor
/// rather than start it for itself: a bootstrap takes up to a minute
/// and a half, and the client then runs for the life of the process.
pub async fn resolve_running(settings: &TorSettings) -> CoreResult<TorRoute> {
    #[cfg(feature = "embedded-tor")]
    let embedded = {
        let running = embedded::running_access();
        Some(async move || already_running(running))
    };
    #[cfg(not(feature = "embedded-tor"))]
    let embedded = None::<NoEmbedded>;
    let route = resolve_with(
        settings,
        TRUST_LOOPBACK_SOCKS,
        probe,
        async |candidates: &[SocketAddr]| owner::of(candidates.to_vec()).await,
        |seen| note_system_owner(settings.system_socks(), seen),
        embedded,
    )
    .await?
    .logged_in()
    .await;
    // Only a success is an outcome: this starts nothing, so a built-in
    // client not running yet is no failure of Tor, and a system proxy
    // gone silent is seen by the indicator's own probe.
    note_outcome(settings, Ok(route.via));
    if let Ok(mut last) = LAST_ROUTE.lock() {
        *last = Some(route.clone());
    }
    Ok(route)
}

/// What a starter that starts nothing hands back: the proxy of the
/// embedded client when it runs, a Tor error when it does not.
#[cfg_attr(
    not(feature = "embedded-tor"),
    allow(
        dead_code,
        reason = "only the build with the embedded client calls it outside tests"
    )
)]
fn already_running(access: Option<socks::Access>) -> CoreResult<socks::Access> {
    access.ok_or_else(|| CoreError::Tor("the built-in Tor is not running yet".to_owned()))
}

/// What a resolution found at the system address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SystemProxy {
    /// Nothing answers there.
    Silent,
    /// A proxy answers away from loopback: an address the person typed,
    /// believed as typed.
    Elsewhere,
    /// A proxy answers on loopback, held by this owner.
    Loopback(LoopbackOwner),
}

/// The type of a starter this build does not have.
#[cfg(not(feature = "embedded-tor"))]
type NoEmbedded = fn() -> std::future::Ready<CoreResult<socks::Access>>;

/// The policy on its own: `trust_loopback_socks` says whether `Auto` may
/// take a proxy found on loopback for Tor, `probe` says whether a proxy
/// answers at an address, `owner_of` who holds the loopback addresses a
/// connection to it may land on ([`owner::loopback_addresses`]), `note`
/// is told what was seen of the system proxy each time it is probed
/// where loopback is trusted (who holds it when it answers on loopback,
/// `None` otherwise), and `embedded` starts the built-in client and
/// returns how to reach its proxy, or is `None` in a build without one.
async fn resolve_with(
    settings: &TorSettings,
    trust_loopback_socks: bool,
    probe: impl AsyncFn(&str) -> bool,
    owner_of: impl AsyncFn(&[SocketAddr]) -> LoopbackOwner,
    mut note: impl FnMut(Option<LoopbackOwner>),
    embedded: Option<impl AsyncFnOnce() -> CoreResult<socks::Access>>,
) -> CoreResult<TorRoute> {
    let system = settings.system_socks();
    let named = shown(system);
    let via_system = || TorRoute {
        socks: system.to_owned(),
        via: TorVia::System,
        login: Login::None,
    };
    let via_embedded = |access: socks::Access| TorRoute {
        socks: access.address,
        via: TorVia::Embedded,
        login: Login::Password(access.password),
    };
    // What answers at the system address, and who holds it when that is
    // on loopback. Asked only where loopback is trusted: on Android
    // nobody is, and nothing there is looked into.
    let mut look = async || {
        let found = if !probe(system).await {
            SystemProxy::Silent
        } else {
            match owner::loopback_addresses(system).await {
                None => SystemProxy::Elsewhere,
                Some(candidates) => SystemProxy::Loopback(owner_of(&candidates).await),
            }
        };
        note(match found {
            SystemProxy::Loopback(owner) => Some(owner),
            SystemProxy::Silent | SystemProxy::Elsewhere => None,
        });
        found
    };
    match settings.mode {
        TorMode::System => {
            // Chosen by name, the proxy is used whoever holds it: the
            // person vouches for it. Who that is is still noted.
            let answers = if trust_loopback_socks {
                !matches!(look().await, SystemProxy::Silent)
            } else {
                probe(system).await
            };
            if answers {
                Ok(via_system())
            } else {
                Err(CoreError::Tor(format!(
                    "no Tor proxy answers at {named}; start Tor, or let Gerfaut use its \
                     built-in one"
                )))
            }
        }
        TorMode::Auto => {
            // Where loopback is shared, a proxy found there is anyone's:
            // it is not probed, let alone used, unless chosen by name.
            let found = if trust_loopback_socks {
                look().await
            } else {
                SystemProxy::Silent
            };
            match found {
                SystemProxy::Elsewhere => return Ok(via_system()),
                SystemProxy::Loopback(owner) if owner.is_trusted() => return Ok(via_system()),
                SystemProxy::Loopback(_) | SystemProxy::Silent => {}
            }
            match (embedded, found) {
                (Some(start), _) => start().await.map(via_embedded),
                (None, SystemProxy::Loopback(LoopbackOwner::OtherAccount)) => {
                    Err(CoreError::Tor(format!(
                        "another account on this computer runs the proxy at {named}, and this \
                         build has no built-in Tor; if that proxy is yours, choose System Tor"
                    )))
                }
                (None, SystemProxy::Loopback(_)) => Err(CoreError::Tor(format!(
                    "Gerfaut can't tell which account runs the proxy at {named}, and this \
                     build has no built-in Tor; if that proxy is yours, choose System Tor"
                ))),
                (None, _) if trust_loopback_socks => Err(CoreError::Tor(format!(
                    "Tor is not running on this device ({named} does not answer) and this \
                     build has no built-in Tor"
                ))),
                (None, _) => Err(CoreError::Tor(format!(
                    "this build has no built-in Tor; to use a Tor app running on this device, \
                     choose it in the settings ({named})"
                ))),
            }
        }
        TorMode::Embedded => match embedded {
            Some(start) => start().await.map(via_embedded),
            None => Err(CoreError::Tor(
                "this build has no built-in Tor; use the Tor running on this device instead"
                    .to_owned(),
            )),
        },
    }
}

/// Whether a SOCKS5 proxy answers at `address`: connect, offer "no
/// authentication", expect it accepted. Anything else, silence past the
/// budget included, is a no. So is an onion or a Bitcoin address, a seed phrase, or what looks like a key, kept from before [`parse_socks_address`] refused one, without a
/// look at it: the connection would ask the system resolver for its name.
pub(crate) async fn probe(address: &str) -> bool {
    if names_an_onion(address)
        || names_a_key(address)
        || super::connect::refuse_typed_secret(address, "tor proxy").is_err()
        || names_in(address).any(|name| super::connect::wallet_material(name).is_some())
    {
        return false;
    }
    let greeting = async {
        let mut stream = TcpStream::connect(address).await.ok()?;
        stream
            .write_all(&[socks::VERSION, 1, socks::NO_AUTH])
            .await
            .ok()?;
        let mut answer = [0u8; 2];
        stream.read_exact(&mut answer).await.ok()?;
        Some(answer == [socks::VERSION, socks::NO_AUTH])
    };
    matches!(
        tokio::time::timeout(PROBE_BUDGET, greeting).await,
        Ok(Some(true))
    )
}

/// The system proxies that let any credentials in, by address.
static OPEN_PROXIES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Whether to send the proxy at `address` credentials, after it gave
/// `answer`. One that gave none is taken at its last word: a Tor busy or
/// restarting for a moment does not put every use back on one circuit.
fn note_login(address: &str, answer: Option<bool>) -> bool {
    let Ok(mut open) = OPEN_PROXIES.lock() else {
        return answer.unwrap_or(false);
    };
    match answer {
        Some(true) => open.insert(address.to_owned()),
        Some(false) => open.remove(address),
        None => false,
    };
    open.contains(address)
}

/// Whether the SOCKS5 proxy at `address` lets a client in under a
/// username and a password it never heard of, which is what a Tor daemon
/// does. Hanging up is a no: that is how `ssh -D` answers a greeting
/// without a method it knows, and [`probe`] has just heard it say yes to
/// another. `None` when it is not there, or silent past the budget, which
/// refuses nothing.
///
/// Asked before any is sent for good: the HTTP client offers nothing else
/// once it holds credentials, so a proxy without them (`ssh -D`), or with
/// accounts of its own, would turn away what it carries well without.
/// Such a proxy goes on as it did, every use on the same way: it is still
/// the proxy, never a connection around it.
async fn takes_credentials(address: &str) -> Option<bool> {
    let login = async {
        let mut stream = TcpStream::connect(address).await.ok()?;
        Some(lets_anyone_in(&mut stream).await.unwrap_or(false))
    };
    tokio::time::timeout(LOGIN_BUDGET, login).await.ok()?
}

/// The exchange of [`takes_credentials`]. An error is the proxy hanging up.
async fn lets_anyone_in(stream: &mut TcpStream) -> std::io::Result<bool> {
    stream
        .write_all(&[socks::VERSION, 1, socks::USER_PASS])
        .await?;
    let mut answer = [0u8; 2];
    stream.read_exact(&mut answer).await?;
    if answer != [socks::VERSION, socks::USER_PASS] {
        return Ok(false);
    }
    let nobody = Identity::unique();
    stream
        .write_all(&socks::login(nobody.as_str(), nobody.as_str()))
        .await?;
    stream.read_exact(&mut answer).await?;
    Ok(answer == [socks::AUTH_VERSION, socks::AUTH_SUCCEEDED])
}

/// Where Tor stands, for a settings screen. Reads only: nothing is
/// probed or started.
pub async fn status(settings: &TorSettings) -> TorStatus {
    status_with(settings, embedded_tor())
}

fn status_with(settings: &TorSettings, embedded: EmbeddedTor) -> TorStatus {
    let last = LAST_ROUTE.lock().ok().and_then(|route| route.clone());
    let (running, bootstrapped, bootstrap_percent, error) = match embedded {
        EmbeddedTor::Idle => (false, false, 0, None),
        EmbeddedTor::Starting { percent } => (true, false, percent, None),
        EmbeddedTor::Ready => (true, true, 100, None),
        EmbeddedTor::Failed { error } => (false, false, 0, Some(error)),
    };
    TorStatus {
        mode: settings.mode,
        socks_proxy: settings.system_socks().to_owned(),
        via: last.as_ref().map(|route| route.via),
        socks: last.map(|route| route.socks),
        running,
        bootstrapped,
        bootstrap_percent,
        error,
        embedded_available: EMBEDDED_AVAILABLE,
        system_socks_trusted: TRUST_LOOPBACK_SOCKS,
        system_socks_owner: system_socks_owner(settings.system_socks()),
    }
}

/// Whether connections go through Tor now. `needed` says whether what
/// the app reaches needs Tor at all. Starts nothing; probes the system
/// proxy, once, only when the last route went through it.
pub async fn activity(settings: &TorSettings, needed: bool) -> TorActivity {
    let last = LAST_OUTCOME.lock().ok().and_then(|last| last.clone());
    let outcome = outcome_under(last, settings);
    activity_with(
        settings,
        needed,
        embedded_tor(),
        RESOLVING.load(Ordering::SeqCst) > 0,
        outcome,
        probe,
    )
    .await
}

/// The last outcome, if it was reached under `settings`.
fn outcome_under(last: Option<Outcome>, settings: &TorSettings) -> Option<Result<TorVia, String>> {
    last.filter(|last| &last.settings == settings)
        .map(|last| last.result)
}

/// The rule on its own: what the built-in client is doing, whether a
/// resolution is under way, how the last one under these settings
/// ended, and `probe`, which says whether a proxy answers at an address.
async fn activity_with(
    settings: &TorSettings,
    needed: bool,
    embedded: EmbeddedTor,
    resolving: bool,
    outcome: Option<Result<TorVia, String>>,
    probe: impl AsyncFnOnce(&str) -> bool,
) -> TorActivity {
    if !needed {
        return TorActivity::Off;
    }
    // System Tor never starts the built-in client: one still starting
    // from before a change of mode carries nothing of these settings.
    if settings.mode != TorMode::System
        && let EmbeddedTor::Starting { percent } = embedded
    {
        return TorActivity::Connecting {
            percent: Some(percent),
        };
    }
    let system = settings.system_socks();
    // A route that holds stays on while the next sync resolves it again.
    let lost = match outcome {
        Some(Ok(TorVia::Embedded)) => match embedded {
            EmbeddedTor::Ready => {
                return TorActivity::On {
                    via: TorVia::Embedded,
                };
            }
            EmbeddedTor::Failed { error } => Some(error),
            EmbeddedTor::Idle | EmbeddedTor::Starting { .. } => None,
        },
        Some(Ok(TorVia::System)) => {
            if probe(system).await {
                return TorActivity::On {
                    via: TorVia::System,
                };
            }
            Some(format!("no Tor proxy answers at {}", shown(system)))
        }
        Some(Err(error)) => Some(error),
        None => None,
    };
    if resolving {
        return TorActivity::Connecting { percent: None };
    }
    match lost {
        Some(error) => TorActivity::Failed { error },
        None => TorActivity::Standby,
    }
}

/// Who held the proxy at `address` when it last answered on loopback.
fn system_socks_owner(address: &str) -> Option<LoopbackOwner> {
    SYSTEM_SOCKS_OWNERS
        .lock()
        .ok()
        .and_then(|seen| seen.get(address).copied())
}

/// The names a text typed as an address may hold, whatever is around
/// them: a scheme, a port, a path, brackets.
fn names_in(address: &str) -> impl Iterator<Item = &str> {
    address
        .split([':', '/', '\\', '@', '[', ']'])
        .map(str::trim)
}

/// Whether an address holds what is as long as a key, in any place.
fn names_a_key(address: &str) -> bool {
    super::connect::host_is_key_long(address) || names_in(address).any(super::connect::key_long)
}

/// The proxy's address as an error says it: not a key or a seed phrase,
/// broken or whole, kept from before [`parse_socks_address`] refused one.
fn shown(address: &str) -> &str {
    if super::connect::quotable(address)
        && super::connect::refuse_typed_secret(address, "tor proxy").is_ok()
    {
        address
    } else {
        "the address in the settings"
    }
}

/// Whether an address holds the name of a hidden service, in any place.
fn names_an_onion(address: &str) -> bool {
    names_in(address).any(super::is_onion_host)
}

/// Checks a proxy address the user typed, `host:port` with the port in
/// range, and returns it trimmed. A typo fails here, at the settings
/// screen, not at the next sync. A private key or a seed phrase typed
/// in its place is refused as private material, as in a server address,
/// and a space unquoted: stored, the words would go to the resolver. So
/// would an onion address, a Bitcoin address, an extended key or what is
/// as long as a private one, refused for what they are: a proxy is reached before there is any Tor. An
/// IPv6 address typed without its brackets is read as a connection reads
/// it, the port after the last colon, and stored between brackets, the
/// one form every client of the core reads the same way.
pub fn parse_socks_address(value: &str) -> CoreResult<String> {
    let invalid = |detail: &str| CoreError::InvalidInput {
        kind: "tor proxy",
        detail: detail.to_owned(),
    };
    super::connect::refuse_typed_secret(value, "tor proxy")?;
    let value = value.trim();
    if names_an_onion(value) {
        return Err(invalid(
            "an onion address is a server, not a Tor proxy; enter it as your backend instead",
        ));
    }
    if let Some(what) = names_in(value).find_map(super::connect::wallet_material) {
        return Err(invalid(&format!(
            "the host is {what}, not the address of a proxy"
        )));
    }
    if names_a_key(value) {
        return Err(invalid(
            "the host looks like a key, not the address of a proxy",
        ));
    }
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| invalid("expected host:port"))?;
    if host.trim_matches(['[', ']']).is_empty() {
        return Err(invalid("the address has no host"));
    }
    let port = match port.parse::<u16>() {
        Ok(port) if port > 0 => port,
        _ => return Err(invalid("the port must be between 1 and 65535")),
    };
    let bracketed = host.starts_with('[') || host.ends_with(']');
    if bracketed && !(host.starts_with('[') && host.ends_with(']')) {
        return Err(invalid("a bracket of the address is not closed"));
    }
    if !bracketed && host.contains(':') {
        return match host.parse::<std::net::Ipv6Addr>() {
            Ok(_) => Ok(format!("[{host}]:{port}")),
            Err(_) => Err(invalid(
                "an IPv6 address goes between brackets, as in [::1]:9050",
            )),
        };
    }
    if !bracketed && super::canonical_host(host).is_err() {
        return Err(invalid("the host is not the name of a machine"));
    }
    Ok(value.to_owned())
}

/// What a backend reports when handed an onion host and no proxy. The
/// manager resolves a route before any onion operation, so this is a
/// bug when it shows; it must still never turn into a lookup of the
/// onion name.
pub(crate) fn no_route(url: &str) -> String {
    let host = super::host_of(url).unwrap_or_else(|| url.to_owned());
    CoreError::Tor(format!("no Tor proxy to reach {host} through")).to_string()
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::future::Ready;
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use tokio::net::TcpListener;

    use super::*;
    use crate::manager::tests::support::closed_port;

    /// A server that answers the SOCKS5 greeting the way Tor does.
    async fn fake_tor() -> String {
        fake_tor_on(Ipv4Addr::LOCALHOST.into()).await.unwrap()
    }

    /// [`fake_tor`] at `ip`, when it can be bound there.
    async fn fake_tor_on(ip: std::net::IpAddr) -> Option<String> {
        let listener = TcpListener::bind((ip, 0)).await.ok()?;
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut greeting = [0u8; 3];
                if stream.read_exact(&mut greeting).await.is_ok() {
                    let _ = stream.write_all(&[socks::VERSION, socks::NO_AUTH]).await;
                }
            }
        });
        Some(address)
    }

    fn settings(mode: TorMode, socks_proxy: Option<&str>) -> TorSettings {
        TorSettings {
            mode,
            socks_proxy: socks_proxy.map(str::to_owned),
        }
    }

    /// A starter that records being called and hands out a fixed
    /// address; the real one is never run by these tests.
    fn starter(called: &Cell<bool>) -> Option<impl AsyncFnOnce() -> CoreResult<socks::Access>> {
        Some(async || {
            called.set(true);
            Ok(socks::Access {
                address: "127.0.0.1:1".to_owned(),
                password: socks::Password::new("pass"),
            })
        })
    }

    const NO_STARTER: Option<fn() -> Ready<CoreResult<socks::Access>>> = None;

    /// A proxy this account opened, wherever it is asked about.
    async fn this_account(_: &[SocketAddr]) -> LoopbackOwner {
        LoopbackOwner::ThisAccount
    }

    /// A test that does not look at what was noted.
    fn unseen(_: Option<LoopbackOwner>) {}

    /// Auto, a proxy answering on loopback held by `owner`, the default
    /// address: the route, the error, what was noted, and whether the
    /// built-in client was asked for.
    async fn auto_with_owner(
        owner: LoopbackOwner,
        with_embedded: bool,
    ) -> (CoreResult<TorRoute>, Vec<Option<LoopbackOwner>>, bool) {
        let called = Cell::new(false);
        let mut noted = Vec::new();
        let starter = starter(&called).filter(|_| with_embedded);
        let route = resolve_with(
            &settings(TorMode::Auto, None),
            true,
            async |_: &str| true,
            async |_: &[SocketAddr]| owner,
            |seen| noted.push(seen),
            starter,
        )
        .await;
        (route, noted, called.get())
    }

    /// Another account of this computer can open 127.0.0.1:9050 while no
    /// Tor runs: `Auto` does not hand it the wallet's onion traffic.
    #[tokio::test]
    async fn auto_passes_over_a_proxy_another_account_holds() {
        let (route, noted, called) = auto_with_owner(LoopbackOwner::OtherAccount, true).await;
        assert_eq!(route.unwrap().via, TorVia::Embedded);
        assert!(called);
        assert_eq!(noted, vec![Some(LoopbackOwner::OtherAccount)]);
    }

    /// Where the core cannot tell who holds the proxy, it does not
    /// believe it either.
    #[tokio::test]
    async fn auto_passes_over_a_proxy_nobody_can_name() {
        let (route, noted, called) = auto_with_owner(LoopbackOwner::Unknown, true).await;
        assert_eq!(route.unwrap().via, TorVia::Embedded);
        assert!(called);
        assert_eq!(noted, vec![Some(LoopbackOwner::Unknown)]);
    }

    #[tokio::test]
    async fn auto_takes_a_proxy_this_account_or_the_system_holds() {
        for owner in [LoopbackOwner::ThisAccount, LoopbackOwner::System] {
            let (route, noted, called) = auto_with_owner(owner, true).await;
            let route = route.unwrap();
            assert_eq!(route.via, TorVia::System, "{owner:?}");
            assert_eq!(route.socks, DEFAULT_SYSTEM_SOCKS);
            assert!(!called, "{owner:?}");
            assert_eq!(noted, vec![Some(owner)]);
        }
    }

    /// An address away from loopback was typed by the person: it is
    /// believed as typed, and nobody is asked who holds it.
    #[tokio::test]
    async fn auto_believes_a_proxy_away_from_loopback() {
        let asked = Cell::new(false);
        let called = Cell::new(false);
        let mut noted = Vec::new();
        let route = resolve_with(
            &settings(TorMode::Auto, Some("192.168.1.10:9050")),
            true,
            async |_: &str| true,
            async |_: &[SocketAddr]| {
                asked.set(true);
                LoopbackOwner::OtherAccount
            },
            |seen| noted.push(seen),
            starter(&called),
        )
        .await
        .unwrap();
        assert_eq!(route.via, TorVia::System);
        assert_eq!(route.socks, "192.168.1.10:9050");
        assert!(!asked.get());
        assert!(!called.get());
        assert_eq!(noted, vec![None]);
    }

    /// `System` chosen by name: the person vouches for the proxy, which
    /// is used whoever holds it, and who that is is noted for the screen.
    #[tokio::test]
    async fn system_uses_a_proxy_another_account_holds_and_notes_it() {
        let called = Cell::new(false);
        let mut noted = Vec::new();
        let route = resolve_with(
            &settings(TorMode::System, None),
            true,
            async |_: &str| true,
            async |_: &[SocketAddr]| LoopbackOwner::OtherAccount,
            |seen| noted.push(seen),
            starter(&called),
        )
        .await
        .unwrap();
        assert_eq!(route.via, TorVia::System);
        assert_eq!(route.socks, DEFAULT_SYSTEM_SOCKS);
        assert!(!called.get());
        assert_eq!(noted, vec![Some(LoopbackOwner::OtherAccount)]);
    }

    /// Without a built-in client, a proxy passed over leaves no route,
    /// and the error says why it was not taken.
    #[tokio::test]
    async fn auto_without_an_embedded_client_says_why_the_proxy_was_passed_over() {
        let (route, _, _) = auto_with_owner(LoopbackOwner::OtherAccount, false).await;
        match route.unwrap_err() {
            CoreError::Tor(detail) => {
                assert!(detail.contains(DEFAULT_SYSTEM_SOCKS), "{detail}");
                assert!(detail.contains("another account"), "{detail}");
                assert!(detail.contains("System Tor"), "{detail}");
            }
            other => panic!("expected a tor error, got {other:?}"),
        }
        let (route, _, _) = auto_with_owner(LoopbackOwner::Unknown, false).await;
        match route.unwrap_err() {
            CoreError::Tor(detail) => {
                assert!(detail.contains("can't tell which account"), "{detail}");
                assert!(detail.contains("System Tor"), "{detail}");
            }
            other => panic!("expected a tor error, got {other:?}"),
        }
    }

    /// A proxy that stops answering forgets who held it.
    #[tokio::test]
    async fn a_silent_proxy_is_noted_as_nobody() {
        let mut noted = Vec::new();
        let called = Cell::new(false);
        resolve_with(
            &settings(TorMode::Auto, None),
            true,
            async |_: &str| false,
            this_account,
            |seen| noted.push(seen),
            starter(&called),
        )
        .await
        .unwrap();
        assert_eq!(noted, vec![None]);
    }

    /// Every way of writing an address that a connection takes to
    /// loopback is loopback: the IPv6 one without brackets, the short and
    /// numeric spellings of IPv4, and the names the system resolves there
    /// (`ip6-localhost`, `localhost.localdomain`, the machine's own name,
    /// which Debian puts at 127.0.1.1). A proxy held by another account
    /// there is passed over, not believed as typed.
    #[tokio::test]
    async fn auto_asks_who_holds_every_writing_of_loopback() {
        use std::net::{IpAddr, Ipv6Addr};
        let mut writings: Vec<String> = Vec::new();
        let v4 = fake_tor().await;
        let (_, port) = v4.rsplit_once(':').unwrap();
        for host in ["127.1", "2130706433", "0x7f000001"] {
            writings.push(format!("{host}:{port}"));
        }
        if let Some(v6) = fake_tor_on(IpAddr::V6(Ipv6Addr::LOCALHOST)).await {
            let (_, port) = v6.rsplit_once(':').unwrap();
            writings.push(format!("::1:{port}"));
        }
        #[cfg_attr(
            not(unix),
            allow(unused_mut, reason = "only Unix adds the machine's own name")
        )]
        let mut names = vec![
            "ip6-localhost".to_owned(),
            "localhost.localdomain".to_owned(),
        ];
        #[cfg(unix)]
        {
            let mut buffer = [0u8; 256];
            // SAFETY: the buffer is writable for its whole length, which
            // is what the call is given.
            if unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) } == 0 {
                let end = buffer.iter().position(|byte| *byte == 0).unwrap_or(0);
                names.extend(std::str::from_utf8(&buffer[..end]).ok().map(str::to_owned));
            }
        }
        for name in names {
            // Where the system puts the name on loopback, a proxy there.
            let Ok(resolved) = tokio::net::lookup_host((name.as_str(), 9)).await else {
                continue;
            };
            let Some(ip) = resolved.map(|at| at.ip()).find(IpAddr::is_loopback) else {
                continue;
            };
            if let Some(tor) = fake_tor_on(ip).await {
                let (_, port) = tor.rsplit_once(':').unwrap();
                writings.push(format!("{name}:{port}"));
            }
        }
        for written in &writings {
            let called = Cell::new(false);
            let route = resolve_with(
                &settings(TorMode::Auto, Some(written)),
                true,
                probe,
                async |_: &[SocketAddr]| LoopbackOwner::OtherAccount,
                unseen,
                starter(&called),
            )
            .await
            .unwrap();
            assert_eq!(route.via, TorVia::Embedded, "{written}");
            assert!(called.get(), "{written}");
        }
        assert!(writings.len() >= 3, "{writings:?}");
    }

    /// The screen names the holder only for the address still in effect.
    #[test]
    fn the_status_names_the_holder_of_the_proxy_in_effect() {
        note_system_owner("127.0.0.1:19050", Some(LoopbackOwner::OtherAccount));
        let status = status_with(
            &settings(TorMode::Auto, Some("127.0.0.1:19050")),
            EmbeddedTor::Idle,
        );
        assert_eq!(status.system_socks_owner, Some(LoopbackOwner::OtherAccount));
        let elsewhere = status_with(
            &settings(TorMode::Auto, Some("127.0.0.1:19150")),
            EmbeddedTor::Idle,
        );
        assert_eq!(elsewhere.system_socks_owner, None);
        note_system_owner("127.0.0.1:19050", None);
        let status = status_with(
            &settings(TorMode::Auto, Some("127.0.0.1:19050")),
            EmbeddedTor::Idle,
        );
        assert_eq!(status.system_socks_owner, None);
    }

    #[tokio::test]
    async fn the_probe_says_no_quickly_on_a_closed_port() {
        let address = closed_port();
        let started = Instant::now();
        assert!(!probe(&address).await);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn the_probe_says_yes_to_a_socks5_greeting_only() {
        assert!(probe(&fake_tor().await).await);

        // Something listening that speaks no SOCKS is not a proxy.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.write_all(b"HTTP/1.1 400 Bad Request").await;
            }
        });
        assert!(!probe(&address).await);
    }

    #[tokio::test]
    async fn auto_takes_the_system_proxy_when_it_answers() {
        let called = Cell::new(false);
        let route = resolve_with(
            &settings(TorMode::Auto, Some("127.0.0.1:9150")),
            true,
            async |address: &str| address == "127.0.0.1:9150",
            this_account,
            unseen,
            starter(&called),
        )
        .await
        .unwrap();
        assert_eq!(
            route,
            TorRoute {
                socks: "127.0.0.1:9150".to_owned(),
                via: TorVia::System,
                login: Login::None,
            }
        );
        // Until it is known to take credentials, the string is the address.
        assert_eq!(route.proxy(TorUse::Sync), "127.0.0.1:9150");
        assert!(!called.get(), "the embedded client stays off");
    }

    /// A proxy refuses credentials by its answer or by hanging up; one
    /// that is not there, or says nothing, refuses nothing.
    #[tokio::test]
    async fn only_a_proxy_that_is_there_refuses_credentials() {
        // What the proxy sends after the greeting, then after the login,
        // before it hangs up.
        let refused = [socks::AUTH_VERSION, 1];
        for (method, verdict, expected) in [
            (Some(socks::USER_PASS), Some([1, 0]), Some(true)),
            (Some(socks::USER_PASS), Some(refused), Some(false)),
            (Some(socks::NO_AUTH), None, Some(false)),
            (Some(0xff), None, Some(false)),
            (Some(socks::USER_PASS), None, Some(false)),
            (None, None, Some(false)),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap().to_string();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.read_exact(&mut [0u8; 3]).await.unwrap();
                let Some(method) = method else { return };
                let _ = stream.write_all(&[socks::VERSION, method]).await;
                let Some(verdict) = verdict else { return };
                let login = socks::login(&"0".repeat(64), &"0".repeat(64));
                stream
                    .read_exact(&mut vec![0u8; login.len()])
                    .await
                    .unwrap();
                let _ = stream.write_all(&verdict).await;
            });
            assert_eq!(
                takes_credentials(&address).await,
                expected,
                "{method:?} {verdict:?}"
            );
        }
        assert_eq!(takes_credentials(&closed_port()).await, None);
        // It takes connections, and nobody ever reads them.
        let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = silent.local_addr().unwrap().to_string();
        assert_eq!(takes_credentials(&address).await, None);
    }

    /// A proxy keeps its last word through a silence, and loses it by
    /// refusing: a Tor stopped for another proxy at the same address.
    #[test]
    fn a_silent_proxy_is_taken_at_its_last_word() {
        let address = "198.51.100.7:9050";
        assert!(!note_login(address, None));
        assert!(note_login(address, Some(true)));
        assert!(note_login(address, None));
        assert!(!note_login(address, Some(false)));
        assert!(!note_login(address, None));
    }

    #[tokio::test]
    async fn auto_falls_back_to_the_embedded_client() {
        let called = Cell::new(false);
        let route = resolve_with(
            &settings(TorMode::Auto, None),
            true,
            async |_: &str| false,
            this_account,
            unseen,
            starter(&called),
        )
        .await
        .unwrap();
        assert_eq!(route.via, TorVia::Embedded);
        assert_eq!(route.socks, "127.0.0.1:1");
        assert!(called.get());
    }

    /// The embedded proxy's password reaches the chain layer and
    /// nothing else: not the serialized route the apps receive, not a
    /// debug print, not the address shown in the settings.
    #[tokio::test]
    async fn the_embedded_password_never_leaves_the_process() {
        let called = Cell::new(false);
        let route = resolve_with(
            &settings(TorMode::Embedded, None),
            true,
            async |_: &str| false,
            this_account,
            unseen,
            starter(&called),
        )
        .await
        .unwrap();
        let sync = TorUse::Sync.identity();
        let proxy = route.proxy(TorUse::Sync);
        assert_eq!(proxy, format!("{}:pass@127.0.0.1:1", sync.as_str()));
        assert_eq!(route.socks, "127.0.0.1:1");
        let json = serde_json::to_string(&route).unwrap();
        assert_eq!(json, r#"{"socks":"127.0.0.1:1","via":"embedded"}"#);
        let shown = format!("{route:?}");
        assert!(!shown.contains("pass"), "{shown}");
        // What the apps send back reads without the field.
        let back: TorRoute = serde_json::from_str(&json).unwrap();
        assert_eq!(back.socks, route.socks);
        assert_eq!(back.proxy(TorUse::Sync), "127.0.0.1:1");

        // And the chain layer takes the string apart again.
        assert_eq!(
            split_proxy(&proxy),
            (Some((sync.as_str(), "pass")), "127.0.0.1:1")
        );
        assert_eq!(split_proxy("127.0.0.1:9050"), (None, "127.0.0.1:9050"));
        assert_eq!(split_proxy("[::1]:9050"), (None, "[::1]:9050"));
    }

    #[tokio::test]
    async fn auto_without_an_embedded_client_says_what_is_missing() {
        let error = resolve_with(
            &settings(TorMode::Auto, None),
            true,
            async |_: &str| false,
            this_account,
            unseen,
            NO_STARTER,
        )
        .await
        .unwrap_err();
        match error {
            CoreError::Tor(detail) => {
                assert!(detail.contains(DEFAULT_SYSTEM_SOCKS), "{detail}");
                assert!(detail.contains("no built-in Tor"), "{detail}");
            }
            other => panic!("expected a tor error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn system_never_starts_the_embedded_client() {
        let called = Cell::new(false);
        let error = resolve_with(
            &settings(TorMode::System, Some("localhost:9050")),
            true,
            async |_: &str| false,
            this_account,
            unseen,
            starter(&called),
        )
        .await
        .unwrap_err();
        assert!(matches!(&error, CoreError::Tor(detail) if detail.contains("localhost:9050")));
        assert!(!called.get());
    }

    /// Android: loopback is every app's. `Auto` does not ask what is
    /// listening there, and goes straight to the built-in client.
    #[tokio::test]
    async fn auto_on_a_shared_loopback_never_probes() {
        let probed = Cell::new(false);
        let called = Cell::new(false);
        let route = resolve_with(
            &settings(TorMode::Auto, None),
            false,
            async |_: &str| {
                probed.set(true);
                true
            },
            this_account,
            unseen,
            starter(&called),
        )
        .await
        .unwrap();
        assert_eq!(route.via, TorVia::Embedded);
        assert!(!probed.get(), "whatever answers on loopback is not asked");
        assert!(called.get());

        // Without a built-in client there is no automatic route at all;
        // the error points at the explicit choice.
        let error = resolve_with(
            &settings(TorMode::Auto, None),
            false,
            async |_: &str| {
                probed.set(true);
                true
            },
            this_account,
            unseen,
            NO_STARTER,
        )
        .await
        .unwrap_err();
        match error {
            CoreError::Tor(detail) => {
                assert!(detail.contains("settings"), "{detail}");
                assert!(detail.contains("no built-in Tor"), "{detail}");
            }
            other => panic!("expected a tor error, got {other:?}"),
        }
        assert!(!probed.get());
    }

    /// The explicit choice stands wherever it is made: `System` probes
    /// the proxy the user named, shared loopback or not.
    #[tokio::test]
    async fn system_still_probes_on_a_shared_loopback() {
        let probed = Cell::new(false);
        let called = Cell::new(false);
        let route = resolve_with(
            &settings(TorMode::System, Some("127.0.0.1:9050")),
            false,
            async |address: &str| {
                probed.set(true);
                address == "127.0.0.1:9050"
            },
            this_account,
            unseen,
            starter(&called),
        )
        .await
        .unwrap();
        assert_eq!(route.via, TorVia::System);
        assert!(probed.get());
        assert!(!called.get());
    }

    #[test]
    fn loopback_is_trusted_everywhere_but_android() {
        assert_eq!(TRUST_LOOPBACK_SOCKS, !cfg!(target_os = "android"));
    }

    #[tokio::test]
    async fn embedded_never_probes() {
        let probed = Cell::new(false);
        let called = Cell::new(false);
        let route = resolve_with(
            &settings(TorMode::Embedded, None),
            true,
            async |_: &str| {
                probed.set(true);
                true
            },
            this_account,
            unseen,
            starter(&called),
        )
        .await
        .unwrap();
        assert_eq!(route.via, TorVia::Embedded);
        assert!(!probed.get());
        assert!(called.get());

        let error = resolve_with(
            &settings(TorMode::Embedded, None),
            true,
            async |_: &str| true,
            this_account,
            unseen,
            NO_STARTER,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, CoreError::Tor(_)));
        assert!(!probed.get());
    }

    #[test]
    fn a_proxy_address_is_host_and_port() {
        assert_eq!(
            parse_socks_address(" 127.0.0.1:9150 ").unwrap(),
            "127.0.0.1:9150"
        );
        assert_eq!(parse_socks_address("[::1]:9050").unwrap(), "[::1]:9050");
        assert_eq!(parse_socks_address("orbot:9050").unwrap(), "orbot:9050");
        // An IPv6 address without its brackets, read as a connection
        // reads it, the port last, is stored with them.
        assert_eq!(parse_socks_address("::1:9050").unwrap(), "[::1]:9050");
        assert_eq!(
            parse_socks_address("fe80::1:9150").unwrap(),
            "[fe80::1]:9150"
        );
        for wrong in [
            "",
            "9050",
            "::1",
            "tor:lan:9050",
            "[::1:9050",
            ":9050",
            "[]:9050",
            "host:",
            "host:0",
            "host:65536",
            "host:tor",
            "127.0.0.1 :9050",
            "or|bot:9050",
        ] {
            assert!(
                matches!(
                    parse_socks_address(wrong),
                    Err(CoreError::InvalidInput {
                        kind: "tor proxy",
                        ..
                    })
                ),
                "{wrong:?} must be refused"
            );
        }
    }

    /// An onion address, a Bitcoin address or an extended key typed into
    /// the proxy field would go to the system resolver at the next probe:
    /// refused, whatever is typed around it.
    #[test]
    fn a_name_the_resolver_must_not_hear_is_no_proxy() {
        let onion = format!("{}.onion", "a".repeat(56));
        for text in [
            onion.clone(),
            format!("{onion}:9050"),
            format!("{onion}.:9050"),
            format!("{}:9050", onion.to_uppercase()),
            format!("{onion}:50001:9050"),
            format!("socks5h://{onion}:9050"),
            format!("http://{onion}/api:9050"),
        ] {
            let error = parse_socks_address(&text).unwrap_err().to_string();
            assert!(error.contains("an onion address is a server"), "{error}");
        }
        for text in [
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:9050",
            "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2:9050",
        ] {
            let error = parse_socks_address(text).unwrap_err().to_string();
            assert!(error.contains("a Bitcoin address"), "{error}");
        }
        // The word alone makes no onion.
        assert!(parse_socks_address("onion:9050").is_ok());
        assert!(parse_socks_address("tor.onions.lan:9050").is_ok());
    }

    /// One kept from before the field refused it is not looked up either:
    /// a proxy answers under that name here, and it is not asked.
    #[tokio::test]
    async fn an_onion_kept_as_a_proxy_is_never_probed() {
        let proxy = fake_tor().await;
        assert!(probe(&proxy).await);
        // Answered on the first look: a name to resolve takes a wait.
        let onion = format!("{}.onion:9050", "a".repeat(56));
        let at_once = tokio::time::timeout(Duration::ZERO, probe(&onion)).await;
        assert_eq!(at_once, Ok(false), "the onion was looked up");
        assert!(names_an_onion("x.onion:9050") && !names_an_onion(&proxy));
        // Nor is a key, kept from before its length gave it away.
        let key = format!("{}:9050", "K".repeat(52));
        let at_once = tokio::time::timeout(Duration::ZERO, probe(&key)).await;
        assert_eq!(at_once, Ok(false), "the key was looked up");
        // Nor a seed phrase with dots between its words.
        let seed = ["abandon"; 11].join(".") + ".about:9050";
        let at_once = tokio::time::timeout(Duration::ZERO, probe(&seed)).await;
        assert_eq!(at_once, Ok(false), "the seed was looked up");
        // Nor a Bitcoin address, stored by the same versions.
        let coin = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:9050";
        let at_once = tokio::time::timeout(Duration::ZERO, probe(coin)).await;
        assert_eq!(at_once, Ok(false), "the address was looked up");
    }

    /// The words that say no proxy answers name its address, which a
    /// vault from before the check may hold a key in: they leave it out.
    #[tokio::test]
    async fn a_key_kept_as_a_proxy_is_not_quoted() {
        let key = format!("{}:9050", "0123456789abcdef".repeat(4));
        let broken = format!("{0}|{0}:9050", "0123456789abcdef".repeat(2));
        let seed = ["abandon"; 11].join(".") + ".about:9050";
        for (key, mode, trusted) in [
            (&key, TorMode::System, true),
            (&key, TorMode::Auto, true),
            (&key, TorMode::Auto, false),
            (&broken, TorMode::System, true),
            (&seed, TorMode::System, true),
        ] {
            let error = resolve_with(
                &settings(mode, Some(key)),
                trusted,
                probe,
                this_account,
                unseen,
                NO_STARTER,
            )
            .await
            .unwrap_err()
            .to_string();
            assert!(error.contains("the address in the settings"), "{error}");
            assert!(!error.contains(&key[..16]), "{error}");
        }
        let lost = activity_with(
            &settings(TorMode::System, Some(&key)),
            true,
            EmbeddedTor::Idle,
            false,
            Some(Ok(TorVia::System)),
            probe,
        )
        .await;
        assert_eq!(
            lost,
            TorActivity::Failed {
                error: "no Tor proxy answers at the address in the settings".to_owned()
            }
        );
    }

    /// A seed phrase or a private key typed into the proxy field, port
    /// and all, is refused as private material, and none is quoted.
    #[test]
    fn a_secret_typed_as_a_proxy_is_refused_unquoted() {
        let seed = ["abandon"; 11].join(" ") + " about";
        let tprv = "tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L";
        let wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
        for text in [
            format!("{seed}:9050"),
            format!("[{seed}]:9050"),
            format!("socks5h://{seed}:9050"),
            format!("{}:9050", seed.replace(' ', "%20")),
            format!("{}:9050", seed.replace(' ', "-")),
            format!("A{}:9050", seed[1..].replace(' ', ".")),
            format!("{tprv}:9050"),
            format!("{wif}:9150"),
        ] {
            let error = parse_socks_address(&text).unwrap_err();
            assert!(
                matches!(error, CoreError::PrivateMaterialRejected),
                "{text}: {error}"
            );
        }
        // With a typo or in hex, a key is told by its length.
        let hex = "0123456789abcdef".repeat(4);
        for text in [
            format!("{hex}:9050"),
            hex.clone(),
            format!("{}.:9050", hex.to_uppercase()),
            format!("[{hex}]:9050"),
            format!("socks5h://{hex}:9050"),
            format!("{hex}@127.0.0.1:9050"),
            format!("{}:9150", &wif[1..]),
        ] {
            assert_eq!(
                parse_socks_address(&text).unwrap_err().to_string(),
                "invalid tor proxy: the host looks like a key, not the address of a proxy",
                "{text}"
            );
        }
        let long = format!("{}.lan:9050", "a".repeat(63));
        assert_eq!(parse_socks_address(&long).unwrap(), long);
        let near = format!("{}:9050", ["abandon"; 11].join(" "));
        let error = parse_socks_address(&near).unwrap_err().to_string();
        assert!(error.contains("has a space in it"), "{error}");
        assert!(!error.contains("abandon"), "{error}");
    }

    #[test]
    fn settings_read_and_write_as_snake_case() {
        let stored: TorSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(stored, TorSettings::default());
        assert_eq!(stored.mode, TorMode::Auto);
        assert_eq!(stored.system_socks(), DEFAULT_SYSTEM_SOCKS);

        let chosen = TorSettings {
            mode: TorMode::Embedded,
            socks_proxy: Some("127.0.0.1:9150".to_owned()),
        };
        let json = serde_json::to_string(&chosen).unwrap();
        assert_eq!(
            json,
            r#"{"mode":"embedded","socks_proxy":"127.0.0.1:9150"}"#
        );
        assert_eq!(serde_json::from_str::<TorSettings>(&json).unwrap(), chosen);
    }

    /// What starts nothing takes the embedded client only once it runs,
    /// in every mode that would otherwise start it, and still takes a
    /// system proxy that answers where the settings let it be probed.
    #[tokio::test]
    async fn a_route_that_starts_nothing_takes_a_running_tor_only() {
        let access = || socks::Access {
            address: "127.0.0.1:1".to_owned(),
            password: socks::Password::new("pass"),
        };
        for (mode, trusted) in [
            (TorMode::Auto, false),
            (TorMode::Auto, true),
            (TorMode::Embedded, false),
            (TorMode::Embedded, true),
        ] {
            let refused = resolve_with(
                &settings(mode, None),
                trusted,
                async |_: &str| false,
                this_account,
                unseen,
                Some(async || already_running(None)),
            )
            .await
            .unwrap_err();
            assert!(matches!(refused, CoreError::Tor(_)), "{mode:?}: {refused}");
            let route = resolve_with(
                &settings(mode, None),
                trusted,
                async |_: &str| false,
                this_account,
                unseen,
                Some(async || already_running(Some(access()))),
            )
            .await
            .unwrap();
            assert_eq!(route.via, TorVia::Embedded, "{mode:?}");
            assert_eq!(route.socks, "127.0.0.1:1");
        }
        let system = resolve_with(
            &settings(TorMode::Auto, Some("127.0.0.1:9150")),
            true,
            async |address: &str| address == "127.0.0.1:9150",
            this_account,
            unseen,
            Some(async || already_running(None)),
        )
        .await
        .unwrap();
        assert_eq!(system.via, TorVia::System);
    }

    #[tokio::test]
    async fn status_reads_without_touching_anything() {
        let status = status(&settings(TorMode::System, Some("127.0.0.1:9150"))).await;
        assert_eq!(status.mode, TorMode::System);
        assert_eq!(status.socks_proxy, "127.0.0.1:9150");
        assert_eq!(status.embedded_available, cfg!(feature = "embedded-tor"));
        assert_eq!(status.system_socks_trusted, TRUST_LOOPBACK_SOCKS);
        assert!(!status.bootstrapped);
    }

    /// A start that fails partway leaves nothing of its progress: the
    /// four fields say "failed", and nothing else.
    #[test]
    fn a_failed_start_shows_no_progress() {
        let mut embedded = EmbeddedTor::default();
        embedded.begin();
        embedded.advance(40);
        embedded.fail("Tor did not reach the network within 90 seconds".to_owned());
        let status = status_with(&settings(TorMode::Embedded, None), embedded);
        assert!(!status.running);
        assert!(!status.bootstrapped);
        assert_eq!(status.bootstrap_percent, 0);
        assert_eq!(
            status.error.as_deref(),
            Some("Tor did not reach the network within 90 seconds")
        );
    }

    /// A late estimate from arti, after the start settled, moves
    /// nothing.
    #[test]
    fn an_estimate_after_the_start_settled_is_dropped() {
        let mut failed = EmbeddedTor::default();
        failed.begin();
        failed.fail("Tor could not start".to_owned());
        failed.advance(60);
        let status = status_with(&settings(TorMode::Embedded, None), failed);
        assert_eq!(status.bootstrap_percent, 0);

        let mut ready = EmbeddedTor::default();
        ready.begin();
        ready.finish();
        ready.advance(60);
        let status = status_with(&settings(TorMode::Embedded, None), ready);
        assert!(status.running && status.bootstrapped);
        assert_eq!(status.bootstrap_percent, 100);
        assert_eq!(status.error, None);
    }

    /// While starting, the percentage only climbs, stops short of 100,
    /// and a new start forgets the last failure.
    #[test]
    fn a_start_climbs_below_100_and_forgets_the_last_failure() {
        let mut embedded = EmbeddedTor::default();
        embedded.begin();
        embedded.fail("Tor could not start".to_owned());
        embedded.begin();
        embedded.advance(50);
        embedded.advance(30);
        let status = status_with(&settings(TorMode::Embedded, None), embedded.clone());
        assert!(status.running && !status.bootstrapped);
        assert_eq!(status.bootstrap_percent, 50);
        assert_eq!(status.error, None);
        embedded.advance(100);
        assert_eq!(embedded, EmbeddedTor::Starting { percent: 99 });
    }

    #[test]
    fn a_missing_route_is_a_tor_error_naming_the_host() {
        let detail = no_route("http://abc.onion/api");
        assert!(detail.starts_with("tor: "), "{detail}");
        assert!(detail.contains("abc.onion"), "{detail}");
    }

    /// The indicator, one case per line: needed or not, what the built-in
    /// client does, a resolution under way, the last outcome, and whether
    /// the system proxy answers now.
    #[tokio::test]
    async fn the_indicator_follows_the_transport_not_the_settings() {
        use TorActivity::*;
        let auto = settings(TorMode::Auto, None);
        let system = settings(TorMode::System, Some("127.0.0.1:9150"));
        let embedded_ok = Some(Ok(TorVia::Embedded));
        let system_ok = Some(Ok(TorVia::System));
        let refused = Some(Err("could not reach the Tor network".to_owned()));
        let starting = EmbeddedTor::Starting { percent: 40 };
        let failed = EmbeddedTor::Failed {
            error: "Tor did not reach the network within 90 seconds".to_owned(),
        };
        let answers = async |_: &str| true;
        let silent = async |_: &str| false;
        let cases: Vec<(&str, TorActivity, TorActivity)> = vec![
            (
                "a clearnet backend is off, whatever runs",
                activity_with(
                    &auto,
                    false,
                    EmbeddedTor::Ready,
                    true,
                    embedded_ok.clone(),
                    answers,
                )
                .await,
                Off,
            ),
            (
                "needed, never tried",
                activity_with(&auto, true, EmbeddedTor::Idle, false, None, answers).await,
                Standby,
            ),
            (
                "the built-in client bootstrapping",
                activity_with(&auto, true, starting.clone(), true, None, answers).await,
                Connecting { percent: Some(40) },
            ),
            (
                "a resolution under way, nothing yet",
                activity_with(&system, true, EmbeddedTor::Idle, true, None, answers).await,
                Connecting { percent: None },
            ),
            (
                "the built-in client up",
                activity_with(
                    &auto,
                    true,
                    EmbeddedTor::Ready,
                    false,
                    embedded_ok.clone(),
                    silent,
                )
                .await,
                On {
                    via: TorVia::Embedded,
                },
            ),
            (
                "a route that holds stays on while a sync resolves it again",
                activity_with(
                    &auto,
                    true,
                    EmbeddedTor::Ready,
                    true,
                    embedded_ok.clone(),
                    silent,
                )
                .await,
                On {
                    via: TorVia::Embedded,
                },
            ),
            (
                "the system proxy still answering",
                activity_with(
                    &system,
                    true,
                    EmbeddedTor::Idle,
                    false,
                    system_ok.clone(),
                    answers,
                )
                .await,
                On {
                    via: TorVia::System,
                },
            ),
            (
                "the system proxy gone silent since",
                activity_with(
                    &system,
                    true,
                    EmbeddedTor::Idle,
                    false,
                    system_ok.clone(),
                    silent,
                )
                .await,
                Failed {
                    error: "no Tor proxy answers at 127.0.0.1:9150".to_owned(),
                },
            ),
            (
                "the last attempt refused",
                activity_with(
                    &system,
                    true,
                    EmbeddedTor::Idle,
                    false,
                    refused.clone(),
                    answers,
                )
                .await,
                Failed {
                    error: "could not reach the Tor network".to_owned(),
                },
            ),
            (
                "the built-in client failed after it was up",
                activity_with(
                    &auto,
                    true,
                    failed.clone(),
                    false,
                    embedded_ok.clone(),
                    answers,
                )
                .await,
                Failed {
                    error: "Tor did not reach the network within 90 seconds".to_owned(),
                },
            ),
            (
                "a failure tried again",
                activity_with(
                    &system,
                    true,
                    EmbeddedTor::Idle,
                    true,
                    refused.clone(),
                    answers,
                )
                .await,
                Connecting { percent: None },
            ),
            (
                "System Tor ignores a built-in client left starting",
                activity_with(&system, true, starting, false, None, answers).await,
                Standby,
            ),
        ];
        for (case, got, want) in cases {
            assert_eq!(got, want, "{case}");
        }
    }

    /// The outcome kept speaks only for the settings it was reached
    /// under: a change of mode or of proxy starts the indicator over.
    #[test]
    fn an_outcome_speaks_only_for_its_settings() {
        let chosen = settings(TorMode::System, Some("127.0.0.1:9150"));
        let last = Some(Outcome {
            settings: chosen.clone(),
            result: Ok(TorVia::System),
        });
        assert_eq!(
            outcome_under(last.clone(), &chosen),
            Some(Ok(TorVia::System))
        );
        assert_eq!(
            outcome_under(
                last.clone(),
                &settings(TorMode::System, Some("127.0.0.1:9050"))
            ),
            None
        );
        assert_eq!(
            outcome_under(last, &settings(TorMode::Embedded, Some("127.0.0.1:9150"))),
            None
        );
    }

    /// Live. Bootstraps the embedded client for real and reads the tip
    /// height of a public onion Esplora through its proxy, the way a
    /// sync would. Ignored: it needs the network, and a first bootstrap
    /// takes up to a minute.
    #[cfg(feature = "embedded-tor")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "bootstraps Tor and talks to an onion service"]
    async fn the_embedded_client_reaches_an_onion_esplora() {
        const MEMPOOL_ONION: &str =
            "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/api";
        let dir = tempfile::tempdir().unwrap();
        let settings = settings(TorMode::Embedded, None);
        let route = resolve(&settings, dir.path())
            .await
            .expect("the embedded client bootstraps");
        assert_eq!(route.via, TorVia::Embedded);
        assert!(route.socks.starts_with("127.0.0.1:"));

        let client =
            crate::chain::esplora::client(MEMPOOL_ONION, Some(&route.proxy(TorUse::Sync))).unwrap();
        let height = client
            .height()
            .await
            .expect("the onion Esplora answers over Tor");
        assert!(height > 900_000, "{height}");

        let after = status(&settings).await;
        assert!(after.running && after.bootstrapped);
        assert_eq!(after.bootstrap_percent, 100);
        assert_eq!(after.via, Some(TorVia::Embedded));
        assert_eq!(after.socks, Some(route.socks.clone()));
        assert!(std::fs::read_dir(dir.path().join("tor").join("cache")).is_ok());

        // A second resolution reuses the running client.
        assert_eq!(resolve(&settings, dir.path()).await.unwrap(), route);
    }
}
