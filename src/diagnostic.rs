//! What "Copy diagnostics" copies: a short text the person pastes into
//! a report, the same words on both apps.
//!
//! Gerfaut keeps no log. A failure of the core can quote an address, a
//! descriptor or a server, and a log would keep those where the disk, a
//! backup of the device or a bug-report tool can read them, in a file
//! nobody reads before it leaves. The diagnostics are built when asked,
//! shown whole before they are copied, and leave nothing behind.
//!
//! Every line is made of closed values: a network, a kind of server, a
//! script type, a code. The few strings that come from outside (the
//! app's version, the system's language, the system's name) pass a
//! filter of their own before they reach a line. Nothing else does: no
//! name, label, key, address, amount, server, path or message.
//!
//! The recent failures are kept here, in memory only, by their code:
//! [`note`] is called by each bridge on the failures it hands over, and
//! by the syncs that fail. They go with the process.

use std::collections::VecDeque;
use std::fmt::{self, Display, Write as _};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::chain::BackendConfig;
use crate::chain::tor::{TorActivity, TorMode, TorVia};
use crate::error::ErrorCode;
use crate::input::ScriptKind;
use crate::manager::{WalletManager, WalletSyncState};
use crate::network::Network;
use crate::now_secs;
use crate::wallet::meta::WalletKind;
use crate::wallet::policy::{self, PolicyKind};

/// What only the app knows. Each string is filtered before it reaches
/// a line: a value that does not pass reads `unknown`. Which app asks
/// is not one of them: the system this build runs on says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticContext {
    /// The app's version, `0.1.1` or `0.1.1-rc.1`.
    pub app_version: String,
    /// The system's language, `fr-FR` or `fr_FR.UTF-8`: only its
    /// language subtag is kept.
    pub language: String,
}

/// Which app this is, from the system it was built for.
fn platform() -> &'static str {
    match std::env::consts::OS {
        "android" => "android",
        _ => "desktop",
    }
}

/// The text to show and to copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub text: String,
}

// --- recent failures ----------------------------------------------------

/// How many failures are kept.
const RECENT_KEPT: usize = 8;

/// The last failures, newest first, by code alone. The same code twice
/// in a row is one failure, made younger.
#[derive(Debug)]
struct Recent {
    noted: VecDeque<(ErrorCode, Instant)>,
}

impl Recent {
    const fn new() -> Self {
        Recent {
            noted: VecDeque::new(),
        }
    }

    fn note(&mut self, code: ErrorCode, at: Instant) {
        if let Some(newest) = self.noted.front_mut()
            && newest.0 == code
        {
            newest.1 = at;
            return;
        }
        self.noted.push_front((code, at));
        self.noted.truncate(RECENT_KEPT);
    }

    fn read(&self, now: Instant) -> Vec<(ErrorCode, Age)> {
        self.noted
            .iter()
            .map(|(code, at)| (*code, Age(now.saturating_duration_since(*at))))
            .collect()
    }
}

static RECENT: Mutex<Recent> = Mutex::new(Recent::new());

fn recent() -> std::sync::MutexGuard<'static, Recent> {
    // A thread that panicked holding it left a list of codes, still whole.
    RECENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Keeps the code of a failure for the diagnostics, in memory only. The
/// message is never kept: it can quote an address or a server. A private
/// key refused is not kept at all: it tells nothing about a fault, and
/// tells whoever reads the report that a key was typed into the app.
pub fn note(code: ErrorCode) {
    if code != ErrorCode::PrivateMaterial {
        recent().note(code, Instant::now());
    }
}

/// The family of a code, the word before it in the diagnostics.
pub fn category(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::UnrecognizedInput
        | ErrorCode::PrivateMaterial
        | ErrorCode::InvalidInput
        | ErrorCode::TooManyParts
        | ErrorCode::NetworkMismatch
        | ErrorCode::Descriptor => "input",
        ErrorCode::WalletNotFound | ErrorCode::DuplicateWallet => "wallet",
        ErrorCode::WrongKey | ErrorCode::VaultInUse | ErrorCode::Vault => "vault",
        ErrorCode::UnreadableBackup | ErrorCode::NewerFormat => "backup",
        ErrorCode::Sync | ErrorCode::FalseProof | ErrorCode::BackendUnavailable => "chain",
        ErrorCode::Broadcast | ErrorCode::BroadcastUnanswered | ErrorCode::BroadcastUnsent => {
            "broadcast"
        }
        ErrorCode::Tor => "tor",
        ErrorCode::Internal => "internal",
    }
}

// --- the closed values ----------------------------------------------------

/// A string from outside that passed its filter. Only the filters below
/// make one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Filtered(String);

impl Filtered {
    const UNKNOWN: &'static str = "unknown";

    fn unknown() -> Self {
        Filtered(Self::UNKNOWN.to_owned())
    }

    /// A version: `major.minor.patch`, then a pre-release, a build or
    /// both, of letters, digits, dots and dashes, 16 characters at most
    /// each.
    fn version(raw: &str) -> Self {
        let raw = raw.trim();
        let (rest, build) = match raw.split_once('+') {
            Some((rest, build)) => (rest, Some(build)),
            None => (raw, None),
        };
        let (core, pre) = match rest.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (rest, None),
        };
        let numbers: Vec<&str> = core.split('.').collect();
        let numbers_ok = numbers.len() == 3
            && numbers
                .iter()
                .all(|n| (1..=5).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()));
        let tag_ok = |tag: Option<&str>| {
            tag.is_none_or(|tag| {
                (1..=16).contains(&tag.len())
                    && tag
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            })
        };
        if numbers_ok && tag_ok(pre) && tag_ok(build) {
            Filtered(raw.to_owned())
        } else {
            Self::unknown()
        }
    }

    /// A language: the subtag before any region or encoding, two or
    /// three letters, in lower case.
    fn language(raw: &str) -> Self {
        let subtag = raw.trim().split(['-', '_', '.', '@']).next().unwrap_or("");
        if (2..=3).contains(&subtag.len()) && subtag.bytes().all(|b| b.is_ascii_alphabetic()) {
            Filtered(subtag.to_ascii_lowercase())
        } else {
            Self::unknown()
        }
    }

    /// A system's version number: one to three groups of one to four
    /// digits, `24.04`, `15.1`, `14`. A word, a build of one's own or a
    /// date in one piece (`20261120`) does not pass; a dotted one reads as
    /// the version it is written as.
    fn version_number(raw: &str) -> Option<String> {
        let raw = raw.trim();
        let groups: Vec<&str> = raw.split('.').collect();
        let ok = (1..=3).contains(&groups.len())
            && groups
                .iter()
                .all(|g| (1..=4).contains(&g.len()) && g.bytes().all(|b| b.is_ascii_digit()));
        ok.then(|| raw.to_owned())
    }
}

/// How long ago, said by the hour at the finest: an age to the minute,
/// beside the time an issue was posted, would give the time of a sync
/// back to whoever saw it reach their server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Age(Duration);

impl Age {
    fn since_unix(at: u64, now: u64) -> Self {
        Age(Duration::from_secs(now.saturating_sub(at)))
    }
}

impl Display for Age {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.0.as_secs();
        let (hours, days) = (secs / 3600, secs / 86_400);
        match () {
            _ if hours == 0 => f.write_str("under an hour"),
            _ if hours < 48 => write!(f, "{hours} h"),
            _ => write!(f, "{days} days"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Connection {
    Public,
    CustomElectrum,
    CustomEsplora,
    OwnElectrum,
    OwnEsplora,
}

impl Connection {
    fn of(config: &BackendConfig) -> Self {
        match config {
            BackendConfig::Public { .. } => Connection::Public,
            BackendConfig::CustomElectrum {
                own_node: false, ..
            } => Connection::CustomElectrum,
            BackendConfig::CustomElectrum { own_node: true, .. } => Connection::OwnElectrum,
            BackendConfig::CustomEsplora {
                own_node: false, ..
            } => Connection::CustomEsplora,
            BackendConfig::CustomEsplora { own_node: true, .. } => Connection::OwnEsplora,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Connection::Public => "public server",
            Connection::CustomElectrum => "custom Electrum server",
            Connection::CustomEsplora => "custom Esplora server",
            Connection::OwnElectrum => "own node (Electrum)",
            Connection::OwnEsplora => "own node (Esplora)",
        }
    }
}

/// Where Tor stands, without the reason of a failure: it can quote a
/// proxy.
fn tor_word(activity: &TorActivity) -> &'static str {
    match activity {
        TorActivity::Off => "off",
        TorActivity::Standby => "not started",
        TorActivity::Connecting { .. } => "connecting",
        TorActivity::On {
            via: TorVia::Embedded,
        } => "on (built-in)",
        TorActivity::On {
            via: TorVia::System,
        } => "on (system)",
        TorActivity::Failed { .. } => "failed",
    }
}

fn tor_mode_word(mode: TorMode) -> &'static str {
    match mode {
        TorMode::Auto => "auto",
        TorMode::System => "system",
        TorMode::Embedded => "built-in",
    }
}

fn script_word(kind: &WalletKind) -> &'static str {
    match kind {
        WalletKind::SingleAddress { .. } => "single address",
        WalletKind::Descriptors { script, .. } => match script {
            ScriptKind::Legacy => "legacy",
            ScriptKind::NestedSegwit => "nested segwit",
            ScriptKind::Segwit => "segwit",
            ScriptKind::Taproot => "taproot",
            ScriptKind::WitnessScript => "witness script",
            ScriptKind::LegacyScript => "legacy script",
            ScriptKind::Bare => "bare",
        },
    }
}

fn shape_word(kind: &WalletKind) -> &'static str {
    let shape = match kind {
        WalletKind::SingleAddress { .. } => Some(PolicyKind::Address),
        WalletKind::Descriptors { external, .. } => policy::policy_kind(external),
    };
    match shape {
        Some(PolicyKind::SingleKey) => "single key",
        Some(PolicyKind::Multisig) => "multisig",
        Some(PolicyKind::Miniscript) => "miniscript",
        Some(PolicyKind::Address) => "address",
        None => "unreadable",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncWord {
    Syncing,
    Never,
    Synced(Age),
    Failed {
        code: ErrorCode,
        last_good: Option<Age>,
    },
}

impl Display for SyncWord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyncWord::Syncing => f.write_str("syncing"),
            SyncWord::Never => f.write_str("never synced"),
            SyncWord::Synced(age) => write!(f, "synced {age} ago"),
            SyncWord::Failed { code, last_good } => {
                write!(f, "sync failed ({code}), ")?;
                match last_good {
                    Some(age) => write!(f, "last synced {age} ago"),
                    None => f.write_str("never synced"),
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WalletFacts {
    script: &'static str,
    shape: &'static str,
    sync: SyncWord,
}

/// Everything the text says, each field a closed value or a filtered
/// one. A field added here is a line added below, and a line the test
/// of the templates does not know fails it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Facts {
    app_version: Filtered,
    platform: &'static str,
    system: Filtered,
    arch: &'static str,
    language: Filtered,
    network: Network,
    connection: Connection,
    tor: &'static str,
    tor_mode: &'static str,
    wallets: Vec<WalletFacts>,
    errors: Vec<(ErrorCode, Age)>,
}

const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

impl Facts {
    fn render(&self) -> String {
        let mut text = String::new();
        // Writing to a String cannot fail.
        let mut line = |args: fmt::Arguments<'_>| {
            let _ = text.write_fmt(args);
            text.push('\n');
        };
        line(format_args!("Gerfaut diagnostics"));
        line(format_args!(
            "App: {} ({})",
            self.app_version.0, self.platform
        ));
        line(format_args!("Core: {CORE_VERSION}"));
        line(format_args!("System: {}", self.system.0));
        line(format_args!("Architecture: {}", self.arch));
        line(format_args!("Language: {}", self.language.0));
        line(format_args!("Network: {}", self.network.as_str()));
        line(format_args!("Connection: {}", self.connection.as_str()));
        line(format_args!("Tor: {}, mode {}", self.tor, self.tor_mode));
        line(format_args!("Wallets: {}", self.wallets.len()));
        for (n, wallet) in self.wallets.iter().enumerate() {
            line(format_args!(
                "Wallet {}: {}, {}, {}",
                n + 1,
                wallet.script,
                wallet.shape,
                wallet.sync
            ));
        }
        if self.errors.is_empty() {
            line(format_args!("Recent errors: none"));
        } else {
            line(format_args!("Recent errors: {}", self.errors.len()));
        }
        for (n, (code, age)) in self.errors.iter().enumerate() {
            line(format_args!(
                "Error {}: {}/{code}, {age} ago",
                n + 1,
                category(*code)
            ));
        }
        text.pop();
        text
    }
}

// --- the system -----------------------------------------------------------

/// The architecture this build was made for.
fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        "arm" => "arm",
        "x86" => "x86",
        _ => "other",
    }
}

/// The system and its version, never the kernel's own string (it can
/// carry a machine's name or a build of one's own), nor a device model.
fn system() -> Filtered {
    Filtered(system_line())
}

/// A system's name, then what was read of its version after `joint`.
#[cfg_attr(
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        windows
    )),
    allow(dead_code, reason = "no version is read on the other systems")
)]
fn named(name: &str, joint: &str, version: Option<String>) -> String {
    match version {
        Some(version) => format!("{name}{joint}{version}"),
        None => name.to_owned(),
    }
}

/// `Linux, Ubuntu 24.04`: what follows is a distribution, from its `ID`
/// and `VERSION_ID`, not a version of Linux.
#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn system_line() -> String {
    let release = std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .ok();
    named("Linux", ", ", release.as_deref().and_then(os_release))
}

/// The distributions named, by the `ID` of their `os-release`. Any other
/// is not named: an image of one's own, a company's, can carry its name.
const DISTRIBUTIONS: &[(&str, &str)] = &[
    ("almalinux", "AlmaLinux"),
    ("alpine", "Alpine"),
    ("arch", "Arch Linux"),
    ("centos", "CentOS"),
    ("debian", "Debian"),
    ("elementary", "elementary OS"),
    ("endeavouros", "EndeavourOS"),
    ("fedora", "Fedora"),
    ("gentoo", "Gentoo"),
    ("linuxmint", "Linux Mint"),
    ("manjaro", "Manjaro"),
    ("nixos", "NixOS"),
    ("opensuse-leap", "openSUSE Leap"),
    ("opensuse-tumbleweed", "openSUSE Tumbleweed"),
    ("pop", "Pop OS"),
    ("rhel", "RHEL"),
    ("rocky", "Rocky Linux"),
    ("ubuntu", "Ubuntu"),
    ("void", "Void"),
    ("zorin", "Zorin OS"),
];

/// The distribution of an `os-release` file, `Ubuntu 24.04`: its name
/// from the closed list, then its version number if it reads as one;
/// `None` for a distribution off the list.
#[cfg_attr(
    not(all(target_os = "linux", not(target_os = "android"))),
    allow(dead_code, reason = "read on Linux, tested everywhere")
)]
fn os_release(release: &str) -> Option<String> {
    let field = |key: &str| {
        release.lines().find_map(|line| {
            let value = line.trim().strip_prefix(key)?.strip_prefix('=')?;
            Some(value.trim().trim_matches(['"', '\'']))
        })
    };
    let id = field("ID")?;
    let (_, name) = DISTRIBUTIONS.iter().find(|(known, _)| *known == id)?;
    Some(named(
        name,
        " ",
        field("VERSION_ID").and_then(Filtered::version_number),
    ))
}

/// `macOS 15.1`, from the system's version file.
#[cfg(target_os = "macos")]
fn system_line() -> String {
    fn version() -> Option<String> {
        let plist =
            std::fs::read_to_string("/System/Library/CoreServices/SystemVersion.plist").ok()?;
        let after = plist.split("<key>ProductVersion</key>").nth(1)?;
        let value = after.split("<string>").nth(1)?.split("</string>").next()?;
        Filtered::version_number(value)
    }
    named("macOS", " ", version())
}

/// `Windows 10.0 (build 26100)`, from the kernel's own record:
/// `GetVersionEx` answers by the app's manifest, not by the system.
#[cfg(windows)]
fn system_line() -> String {
    use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
    use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;

    // SAFETY: a zeroed OSVERSIONINFOW with its size set is the argument
    // RtlGetVersion documents; it only writes into it.
    let mut info: OSVERSIONINFOW = unsafe { std::mem::zeroed() };
    info.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOW>() as u32;
    // SAFETY: `info` lives for the call and has its size set.
    let version = (unsafe { RtlGetVersion(&mut info) } == 0).then(|| {
        format!(
            "{}.{} (build {})",
            info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber
        )
    });
    named("Windows", " ", version)
}

/// `Android 14 (API 34)`, from the system properties every app may read.
#[cfg(target_os = "android")]
fn system_line() -> String {
    named("Android", " ", android_version())
}

#[cfg(target_os = "android")]
fn android_version() -> Option<String> {
    fn property(name: &std::ffi::CStr) -> Option<String> {
        // PROP_VALUE_MAX, the most a property's value holds.
        let mut value = [0 as std::ffi::c_char; 92];
        // SAFETY: a NUL-terminated name and a buffer of PROP_VALUE_MAX
        // bytes, the size bionic writes at most, terminator included.
        let length = unsafe { libc::__system_property_get(name.as_ptr(), value.as_mut_ptr()) };
        if length <= 0 {
            return None;
        }
        // SAFETY: bionic wrote a NUL-terminated value into the buffer.
        let value = unsafe { std::ffi::CStr::from_ptr(value.as_ptr()) };
        Some(value.to_str().ok()?.to_owned())
    }
    let release = property(c"ro.build.version.release").and_then(|v| Filtered::version_number(&v));
    let sdk = property(c"ro.build.version.sdk")
        .filter(|sdk| (1..=3).contains(&sdk.len()) && sdk.bytes().all(|b| b.is_ascii_digit()));
    match (release, sdk) {
        (Some(release), Some(sdk)) => Some(format!("{release} (API {sdk})")),
        (Some(release), None) => Some(release),
        (None, Some(sdk)) => Some(format!("(API {sdk})")),
        (None, None) => None,
    }
}

/// Any other system: no name.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
)))]
fn system_line() -> String {
    "other".to_owned()
}

// --- the facade -----------------------------------------------------------

impl WalletManager {
    /// The diagnostics: what the app is, what the network displayed is
    /// reached through, where its wallets stand and the last failures,
    /// in words that name nothing of the person's. Sends none of it,
    /// starts nothing; with the system's Tor, one SOCKS greeting to the
    /// proxy the person set, as the Tor indicator sends.
    pub async fn diagnostic(&self, context: &DiagnosticContext) -> Diagnostic {
        // Tor and the syncs are asked first, each under its own lock;
        // the network, its server and its wallets are then read in one
        // go. A network switched in between leaves the Tor line one step
        // behind the rest, which the next press of the button mends.
        let tor = self.tor_activity().await;
        let syncing: std::collections::HashSet<String> = self
            .sync_states(None)
            .await
            .into_iter()
            .filter(|sync| sync.state == WalletSyncState::Syncing)
            .map(|sync| sync.wallet_id)
            .collect();
        let now = now_secs();
        let state = self.state.lock().await;
        let settings = &state.payload.settings;
        let network = settings.active_network;
        let wallets = state
            .payload
            .wallets
            .iter()
            .filter(|record| record.meta.network == network)
            .map(|record| {
                let meta = &record.meta;
                let last_good = meta
                    .last_sync
                    .as_ref()
                    .map(|stamp| Age::since_unix(stamp.at, now));
                let sync = match (&meta.last_failure, last_good) {
                    _ if syncing.contains(&meta.id) => SyncWord::Syncing,
                    (Some(failure), last_good) => SyncWord::Failed {
                        code: failure.kind,
                        last_good,
                    },
                    (None, Some(age)) => SyncWord::Synced(age),
                    (None, None) => SyncWord::Never,
                };
                WalletFacts {
                    script: script_word(&meta.kind),
                    shape: shape_word(&meta.kind),
                    sync,
                }
            })
            .collect();
        let facts = Facts {
            app_version: Filtered::version(&context.app_version),
            platform: platform(),
            system: system(),
            arch: arch(),
            language: Filtered::language(&context.language),
            network,
            connection: Connection::of(&settings.backend_for(network)),
            tor: tor_word(&tor),
            tor_mode: tor_mode_word(settings.tor.mode),
            wallets,
            errors: recent().read(Instant::now()),
        };
        Diagnostic {
            text: facts.render(),
        }
    }
}

#[cfg(test)]
mod tests;
