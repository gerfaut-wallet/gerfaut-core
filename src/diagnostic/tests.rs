//! The diagnostics name nothing of the person's: every line is one the
//! templates below know, and none of what a vault holds gets through.

use super::*;
use crate::chain::tor::TorSettings;
use crate::error::CoreError;
use crate::input::parse_input;
use crate::manager::tests::support::{MULTIPATH, closed_port, manager};
use crate::wallet::meta::{SyncFailureStamp, SyncStamp};

const XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
const XPUB_B: &str = "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw";
const XPUB_C: &str = "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ";
const ADDRESS: &str = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
const TXID: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";
/// An onion host of the right length, every letter of it a secret.
const ONION: &str = "qzv6lrdk2mnyh4wecbt7jxpsfa5gu3oiqzv6lrdk2mnyh4wecbt7jxps.onion";
const PORT: &str = "50002";

fn context() -> DiagnosticContext {
    DiagnosticContext {
        app_version: "0.1.1".to_owned(),
        language: "fr-FR".to_owned(),
    }
}

// --- the templates --------------------------------------------------------

/// The System line, one closed shape per system: a name, then numbers
/// only. A host name, a kernel string or a device model has no place
/// in any of them.
fn known_system(value: &str) -> bool {
    let digits = |v: &str| (1..=5).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit());
    let number = |v: &str| {
        let groups: Vec<&str> = v.split('.').collect();
        (1..=3).contains(&groups.len()) && groups.iter().all(|g| g.len() <= 4 && digits(g))
    };
    let api = |v: &str| {
        v.strip_prefix("(API ")
            .and_then(|v| v.strip_suffix(')'))
            .is_some_and(digits)
    };
    let distribution = |v: &str| {
        DISTRIBUTIONS.iter().any(|(_, name)| {
            v == *name
                || v.strip_prefix(name)
                    .and_then(|v| v.strip_prefix(' '))
                    .is_some_and(number)
        })
    };
    if ["Linux", "macOS", "Windows", "Android", "other"].contains(&value) {
        return true;
    }
    if let Some(rest) = value.strip_prefix("Linux, ") {
        return distribution(rest);
    }
    if let Some(rest) = value.strip_prefix("macOS ") {
        return number(rest);
    }
    if let Some(rest) = value.strip_prefix("Windows ") {
        return rest.split_once(" (build ").is_some_and(|(version, build)| {
            number(version) && build.strip_suffix(')').is_some_and(digits)
        });
    }
    if let Some(rest) = value.strip_prefix("Android ") {
        return api(rest)
            || number(rest)
            || rest
                .split_once(' ')
                .is_some_and(|(release, sdk)| number(release) && api(sdk));
    }
    false
}

#[test]
fn the_system_template_takes_no_free_word() {
    for known in [
        "Linux",
        "Linux, Ubuntu 26.04",
        "Linux, openSUSE Tumbleweed",
        "macOS 15.1",
        "Windows 10.0 (build 26100)",
        "Android 16 (API 36)",
        "Android (API 36)",
    ] {
        assert!(known_system(known), "{known}");
    }
    for unknown in [
        "Linux, Ubuntu 26.04 someone-pc",
        "Linux 7.0.0-44-generic",
        "Linux, Acme 3",
        "Android 16 (API 36) Pixel 8 Pro",
        "Windows 10.0 (build 26100) DESKTOP-AB12",
        "macOS 15.1 (MacBook)",
    ] {
        assert!(!known_system(unknown), "{unknown}");
    }
}

/// The list every line of the diagnostics is held to. A line the core
/// starts writing must be added here, value by value, or this fails.
fn known_line(line: &str) -> bool {
    let words = |value: &str, allowed: &[&str]| allowed.contains(&value);
    let number = |value: &str| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
    let age = |value: &str| {
        value == "under an hour"
            || ["h", "days"]
                .iter()
                .any(|unit| value.strip_suffix(&format!(" {unit}")).is_some_and(number))
    };
    let code = |value: &str| ErrorCode::ALL.iter().any(|c| c.as_str() == value);
    let sync = |value: &str| {
        if words(value, &["syncing", "never synced"]) {
            return true;
        }
        if let Some(age_ago) = value
            .strip_prefix("synced ")
            .and_then(|v| v.strip_suffix(" ago"))
        {
            return age(age_ago);
        }
        let Some(rest) = value.strip_prefix("sync failed (") else {
            return false;
        };
        let Some((failed, last)) = rest.split_once("), ") else {
            return false;
        };
        code(failed)
            && (last == "never synced"
                || last
                    .strip_prefix("last synced ")
                    .and_then(|v| v.strip_suffix(" ago"))
                    .is_some_and(age))
    };

    if line == "Gerfaut diagnostics" {
        return true;
    }
    let Some((key, value)) = line.split_once(": ") else {
        return false;
    };
    match key {
        // Written apart from the filter, so loosening it fails here: a
        // release, or one of its release candidates, alphas or betas.
        "App" => value.split_once(" (").is_some_and(|(version, platform)| {
            let (release, pre) = version.split_once('-').unwrap_or((version, ""));
            let release_ok = release.split('.').count() == 3 && release.split('.').all(number);
            let pre_ok = pre.is_empty()
                || ["rc.", "alpha.", "beta."]
                    .iter()
                    .any(|tag| pre.strip_prefix(tag).is_some_and(number));
            (version == "unknown" || (release_ok && pre_ok))
                && words(platform, &["desktop)", "android)"])
        }),
        "Core" => value == env!("CARGO_PKG_VERSION"),
        "System" => known_system(value),
        "Architecture" => words(value, &["x86_64", "aarch64", "arm", "x86", "other"]),
        "Language" => {
            value == "unknown"
                || ((2..=3).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_lowercase()))
        }
        "Network" => words(value, &["mainnet", "signet", "testnet4", "regtest"]),
        "Connection" => words(
            value,
            &[
                "public server",
                "custom Electrum server",
                "custom Esplora server",
                "own node (Electrum)",
                "own node (Esplora)",
            ],
        ),
        "Tor" => value.split_once(", mode ").is_some_and(|(state, mode)| {
            words(
                state,
                &[
                    "off",
                    "not started",
                    "connecting",
                    "on (built-in)",
                    "on (system)",
                    "failed",
                ],
            ) && words(mode, &["auto", "system", "built-in"])
        }),
        "Wallets" => number(value),
        "Recent errors" => value == "none" || number(value),
        _ => {
            if let Some(n) = key.strip_prefix("Wallet ") {
                let parts: Vec<&str> = value.splitn(3, ", ").collect();
                return number(n)
                    && parts.len() == 3
                    && words(
                        parts[0],
                        &[
                            "single address",
                            "legacy",
                            "nested segwit",
                            "segwit",
                            "taproot",
                            "witness script",
                            "legacy script",
                            "bare",
                        ],
                    )
                    && words(
                        parts[1],
                        &[
                            "single key",
                            "multisig",
                            "miniscript",
                            "address",
                            "unreadable",
                        ],
                    )
                    && sync(parts[2]);
            }
            if let Some(n) = key.strip_prefix("Error ") {
                return number(n)
                    && value.split_once(", ").is_some_and(|(failure, ago)| {
                        failure.split_once('/').is_some_and(|(family, failed)| {
                            words(
                                family,
                                &[
                                    "input",
                                    "wallet",
                                    "vault",
                                    "backup",
                                    "chain",
                                    "broadcast",
                                    "tor",
                                    "internal",
                                ],
                            ) && code(failed)
                        }) && ago.strip_suffix(" ago").is_some_and(age)
                    });
            }
            false
        }
    }
}

fn assert_known(text: &str) {
    for line in text.lines() {
        assert!(
            known_line(line),
            "a line no template knows: {line:?}\n{text}"
        );
    }
}

// --- a vault full of secrets ----------------------------------------------

/// What a vault holds that must never reach the diagnostics.
struct Secrets {
    strings: Vec<String>,
}

impl Secrets {
    /// Fails when the text holds any of them, or any eight characters in
    /// a row of one: a truncated key is still a key.
    fn assert_absent(&self, text: &str) {
        for secret in &self.strings {
            let chars: Vec<char> = secret.chars().collect();
            let width = chars.len().min(8);
            for window in chars.windows(width) {
                let piece: String = window.iter().collect();
                assert!(
                    !text.contains(&piece),
                    "{piece:?}, from {secret:?}, is in the diagnostics:\n{text}"
                );
            }
        }
    }
}

/// A manager on mainnet watching a single-key wallet, a multisig and an
/// address, plus a wallet on signet; an onion node of one's own, a
/// system Tor at an address nothing answers, labels, failures that
/// quote all of it.
async fn vault_of_secrets(dir: &std::path::Path) -> (WalletManager, Secrets) {
    let manager = manager(dir).await;
    manager.set_active_network(Network::Mainnet).await.unwrap();
    let single = format!("wpkh({XPUB}/<0;1>/*)");
    let multisig = format!("wsh(sortedmulti(2,{XPUB}/0/*,{XPUB_B}/0/*,{XPUB_C}/0/*))");
    let names = [
        "Grandma's stash",
        "Qx7 cold storage vault",
        "Rent from Bobby",
        "Zeta signet toy",
    ];
    let mut wallets = Vec::new();
    for (name, input, network) in [
        (names[0], single.as_str(), Network::Mainnet),
        (names[1], multisig.as_str(), Network::Mainnet),
        (names[2], ADDRESS, Network::Mainnet),
        (names[3], MULTIPATH, Network::Signet),
    ] {
        let parsed = parse_input(input).unwrap();
        wallets.push(manager.add_wallet(name, &parsed, network).await.unwrap());
    }
    let proxy = closed_port().await;
    manager
        .set_tor_settings(TorSettings {
            mode: TorMode::System,
            socks_proxy: Some(proxy.clone()),
        })
        .await
        .unwrap();
    let server = format!("ssl://{ONION}:{PORT}");
    manager
        .set_backend(
            Network::Mainnet,
            BackendConfig::CustomElectrum {
                url: server.clone(),
                own_node: true,
            },
        )
        .await
        .unwrap();

    // Failures that quote what they were about, as the core's do.
    let failures = [
        CoreError::Sync {
            backend: server.clone(),
            detail: format!("{ADDRESS} {TXID} unknown to {ONION}"),
        },
        CoreError::Tor(format!("no proxy answers at {proxy}")),
        CoreError::DuplicateWallet(names[0].to_owned()),
        CoreError::InvalidInput {
            kind: "descriptor",
            detail: format!("{multisig} is not {single}"),
        },
        CoreError::Broadcast {
            backend: ONION.to_owned(),
            detail: format!("{TXID} pays 21000000 sats to {ADDRESS}"),
        },
    ];
    for failure in &failures {
        note(failure.code());
    }
    // A sync that fails for real, through the path every sync takes.
    let _ = manager.sync_wallet(&wallets[0].id).await;
    {
        let mut state = manager.state.lock().await;
        let records = &mut state.payload.wallets;
        records[0]
            .meta
            .labels
            .insert(ADDRESS.to_owned(), "Paid by Mallory".to_owned());
        records[1].meta.last_sync = Some(SyncStamp {
            at: now_secs() - 300,
            tip_height: 901_234,
            backend: ONION.to_owned(),
            server: Some(server.clone()),
        });
        records[1].meta.last_failure = Some(SyncFailureStamp {
            at: now_secs() - 60,
            message: failures[0].to_string(),
            kind: failures[0].code(),
        });
        records[2].meta.last_sync = Some(SyncStamp {
            at: now_secs() - 7_200,
            tip_height: 901_200,
            backend: ONION.to_owned(),
            server: Some(server.clone()),
        });
    }

    let mut strings: Vec<String> = vec![
        XPUB.into(),
        XPUB_B.into(),
        XPUB_C.into(),
        single,
        multisig,
        MULTIPATH.into(),
        "9a6a2580".into(),
        ADDRESS.into(),
        TXID.into(),
        ONION.into(),
        format!(":{PORT}"),
        server,
        proxy,
        "Paid by Mallory".into(),
        "21000000".into(),
        "901234".into(),
        dir.display().to_string(),
    ];
    strings.extend(names.iter().map(|name| name.to_string()));
    strings.extend(wallets.iter().map(|wallet| wallet.id.clone()));
    // The messages are made of the secrets above and of words the
    // templates share ("sync failed"): their own words are checked.
    strings.extend(
        [
            "unknown to",
            "no proxy answers",
            "already exists",
            "is not wpkh",
            "refused the",
        ]
        .map(str::to_owned),
    );
    if let Some(user) = std::env::var("USER").ok().filter(|user| user.len() >= 4) {
        strings.push(user);
    }
    // The machine's name and its kernel's own string, where the system
    // says them.
    for file in ["/proc/sys/kernel/hostname", "/proc/sys/kernel/osrelease"] {
        if let Ok(value) = std::fs::read_to_string(file) {
            strings.push(value.trim().to_owned());
        }
    }
    if let Ok(name) = std::env::var("COMPUTERNAME") {
        strings.push(name);
    }
    strings.retain(|s| s.len() >= 4);
    (manager, Secrets { strings })
}

#[tokio::test]
async fn nothing_of_the_person_reaches_the_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, secrets) = vault_of_secrets(dir.path()).await;

    let text = manager.diagnostic(&context()).await.text;

    secrets.assert_absent(&text);
    assert_known(&text);
}

#[tokio::test]
async fn the_wallets_of_the_network_shown_read_by_their_shape_and_sync() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _) = vault_of_secrets(dir.path()).await;

    let text = manager.diagnostic(&context()).await.text;
    let lines: Vec<&str> = text.lines().collect();

    assert!(lines.contains(&"Network: mainnet"), "{text}");
    assert!(lines.contains(&"Connection: own node (Electrum)"), "{text}");
    assert!(lines.contains(&"Language: fr"), "{text}");
    assert!(lines.contains(&"App: 0.1.1 (desktop)"), "{text}");
    // The signet wallet is not on the network shown.
    assert!(lines.contains(&"Wallets: 3"), "{text}");
    assert!(
        lines[lines.iter().position(|l| *l == "Wallets: 3").unwrap() + 1]
            .starts_with("Wallet 1: segwit, single key, "),
        "{text}"
    );
    assert!(
        lines.contains(
            &"Wallet 2: witness script, multisig, sync failed (sync), last synced under an hour ago"
        ),
        "{text}"
    );
    assert!(
        lines.contains(&"Wallet 3: single address, address, synced 2 h ago"),
        "{text}"
    );
    assert!(!lines.iter().any(|l| l.starts_with("Wallet 4")), "{text}");
}

#[tokio::test]
async fn no_wallet_is_a_count_of_zero_and_no_wallet_line() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;

    let text = manager.diagnostic(&context()).await.text;

    assert!(text.lines().any(|l| l == "Wallets: 0"), "{text}");
    assert!(!text.lines().any(|l| l.starts_with("Wallet ")), "{text}");
    assert!(
        text.lines().any(|l| l == "Connection: public server"),
        "{text}"
    );
    assert_known(&text);
}

#[tokio::test]
async fn a_failed_sync_is_kept_by_its_code() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let wallet = manager
        .add_wallet("Cold", &parse_input(MULTIPATH).unwrap(), Network::Signet)
        .await
        .unwrap();
    manager
        .set_tor_settings(TorSettings {
            mode: TorMode::System,
            socks_proxy: Some(closed_port().await),
        })
        .await
        .unwrap();
    manager
        .set_backend(
            Network::Signet,
            BackendConfig::CustomElectrum {
                url: format!("tcp://{ONION}:{PORT}"),
                own_node: false,
            },
        )
        .await
        .unwrap();
    let before = Instant::now();

    // Nothing in the app notes this one: the sync itself does.
    let failed = manager.sync_wallet(&wallet.id).await.unwrap_err().code();

    // Other tests of this process note failures too, so the list is
    // read for this code noted since, wherever it stands.
    assert!(
        recent()
            .noted
            .iter()
            .any(|(code, at)| *code == failed && *at >= before),
        "{failed} was not noted"
    );
}

// --- the values -------------------------------------------------------------

#[test]
fn a_version_passes_only_as_a_version() {
    for kept in [
        "0.1.1",
        "1.20.300",
        "0.1.1-rc.1",
        "0.2.0+7",
        "0.2.0-rc.1+abc123",
    ] {
        assert_eq!(Filtered::version(kept).0, kept);
    }
    for refused in [
        "",
        "0.1",
        "0.1.1.1",
        "0.1.1-",
        "v0.1.1",
        "0.1.1 (abc)",
        "0.1.1-bc1qar0srrr7xfkvy5l643lyd",
        XPUB,
        "1.2.3/home/someone",
    ] {
        assert_eq!(Filtered::version(refused).0, "unknown", "{refused}");
    }
}

#[test]
fn a_language_keeps_its_subtag_alone() {
    for (raw, kept) in [
        ("fr-FR", "fr"),
        ("fr_FR.UTF-8", "fr"),
        ("EN", "en"),
        ("gsw-CH", "gsw"),
        ("de@euro", "de"),
    ] {
        assert_eq!(Filtered::language(raw).0, kept, "{raw}");
    }
    for refused in ["", "C", "english", "f1", "POSIX"] {
        assert_eq!(Filtered::language(refused).0, "unknown", "{refused}");
    }
}

#[test]
fn a_distribution_is_its_name_and_version() {
    let ubuntu =
        "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\n";
    assert_eq!(os_release(ubuntu).as_deref(), Some("Ubuntu 24.04"));
    assert_eq!(
        os_release("NAME=\"Arch Linux\"\nID=arch\nID_LIKE=x\n").as_deref(),
        Some("Arch Linux")
    );
    // A snapshot's date is not a version: it says when the machine was
    // last updated.
    let tumbleweed =
        "NAME=\"openSUSE Tumbleweed\"\nID=\"opensuse-tumbleweed\"\nVERSION_ID=\"20261120\"\n";
    assert_eq!(
        os_release(tumbleweed).as_deref(),
        Some("openSUSE Tumbleweed")
    );
    // A distribution off the list goes unnamed, whatever its NAME says.
    let own = "NAME=\"Acme Corp Linux\"\nID=acme\nVERSION_ID=\"3.1\"\n";
    assert_eq!(os_release(own), None);
    // Nor one that says by itself what its user is up to.
    for telling in ["ID=tails\nVERSION_ID=\"7.2\"\n", "ID=kali\n"] {
        assert_eq!(os_release(telling), None, "{telling}");
    }
    let odd = "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"built on someone-pc\"\n";
    assert_eq!(os_release(odd).as_deref(), Some("Ubuntu"));
    assert_eq!(os_release(""), None);
}

#[test]
fn a_system_version_is_a_number() {
    for kept in ["14", "24.04", "15.1.2", "8.1.0"] {
        assert_eq!(Filtered::version_number(kept).as_deref(), Some(kept));
    }
    for refused in [
        "",
        "20261120",
        "Baklava",
        "1.2.3.4",
        "24.04 LTS",
        "1..2",
        "11-x",
    ] {
        assert_eq!(Filtered::version_number(refused), None, "{refused}");
    }
}

#[test]
fn an_age_is_coarse() {
    let age = |secs: u64| Age(Duration::from_secs(secs)).to_string();
    // Never to the minute.
    assert_eq!(age(0), "under an hour");
    assert_eq!(age(240), "under an hour");
    assert_eq!(age(3_599), "under an hour");
    assert_eq!(age(3_600), "1 h");
    assert_eq!(age(47 * 3_600 + 3_599), "47 h");
    assert_eq!(age(48 * 3_600), "2 days");
    assert_eq!(age(40 * 86_400), "40 days");
}

#[test]
fn a_tor_failure_reads_without_its_reason() {
    let failed = TorActivity::Failed {
        error: format!("no proxy answers at 127.0.0.1:9150 for {ONION}"),
    };
    assert_eq!(tor_word(&failed), "failed");
    assert_eq!(
        tor_word(&TorActivity::Connecting { percent: Some(40) }),
        "connecting"
    );
    assert_eq!(tor_word(&TorActivity::Standby), "not started");
}

#[test]
fn every_code_has_a_family() {
    for code in ErrorCode::ALL {
        let line = format!("Error 1: {}/{code}, under an hour ago", category(*code));
        assert!(known_line(&line), "{line}");
    }
}

/// A private key typed into the app and refused leaves no trace in a
/// report meant for someone else.
#[test]
fn a_private_key_refused_is_not_kept() {
    note(ErrorCode::PrivateMaterial);
    let kept = recent().read(Instant::now());
    assert!(
        kept.iter()
            .all(|(code, _)| *code != ErrorCode::PrivateMaterial),
        "{kept:?}"
    );
}

#[test]
fn the_recent_failures_are_few_and_newest_first() {
    let start = Instant::now();
    let mut recent = Recent::new();
    for (n, code) in ErrorCode::ALL.iter().enumerate() {
        recent.note(*code, start + Duration::from_secs(n as u64));
    }
    let now = start + Duration::from_secs(600);
    let read = recent.read(now);
    assert_eq!(read.len(), RECENT_KEPT);
    let newest = ErrorCode::ALL[ErrorCode::ALL.len() - 1];
    assert_eq!(read[0].0, newest);

    // The same failure again is one failure, made younger.
    recent.note(newest, now);
    let again = recent.read(now);
    assert_eq!(again.len(), RECENT_KEPT);
    assert_eq!(again[0], (newest, Age(Duration::ZERO)));
    assert_ne!(again[1].0, newest);
}

#[test]
fn every_value_of_a_full_text_has_its_template() {
    let facts = Facts {
        app_version: Filtered::version("0.1.1-rc.1"),
        platform: "android",
        system: Filtered("Android 14 (API 34)".to_owned()),
        arch: "aarch64",
        language: Filtered::language("pt-BR"),
        network: Network::Testnet4,
        connection: Connection::CustomEsplora,
        tor: tor_word(&TorActivity::On {
            via: TorVia::Embedded,
        }),
        tor_mode: tor_mode_word(TorMode::Embedded),
        wallets: vec![
            WalletFacts {
                script: "taproot",
                shape: "miniscript",
                sync: SyncWord::Syncing,
            },
            WalletFacts {
                script: "legacy",
                shape: "unreadable",
                sync: SyncWord::Failed {
                    code: ErrorCode::FalseProof,
                    last_good: None,
                },
            },
            WalletFacts {
                script: "nested segwit",
                shape: "single key",
                sync: SyncWord::Never,
            },
        ],
        errors: vec![(ErrorCode::Tor, Age(Duration::from_secs(200_000)))],
    };

    let text = facts.render();

    assert_known(&text);
    assert!(text.contains("Wallet 2: legacy, unreadable, sync failed (false_proof), never synced"));
    assert!(text.ends_with("Error 1: tor/tor, 2 days ago"), "{text}");
}

#[test]
fn the_system_line_names_this_system() {
    let system = system().0;
    assert!(known_line(&format!("System: {system}")), "{system}");
}
