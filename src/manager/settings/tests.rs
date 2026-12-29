//! Settings, certificates and Tor, against a vault on disk.

use std::time::Instant;

use super::*;
use crate::backup::{BackupOptions, ImportChoices};
use crate::chain::tor::TorMode;
use crate::input::parse_input;
use crate::manager::ensure_engine;
use crate::manager::tests::support::{
    BACKUP_PASSWORD, MULTIPATH, StallingTor, key, manager, seeded, tor_not_there, until,
};

/// The refusal names both ends of the range, in the words a user reads.
#[tokio::test]
async fn a_gap_limit_out_of_range_is_refused_with_the_range() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    for outside in [0, 501] {
        let refusal = manager.set_gap_limit(outside).await.unwrap_err();
        assert_eq!(
            refusal.to_string(),
            "invalid gap limit: must be between 1 and 500"
        );
    }
    manager.set_gap_limit(1).await.unwrap();
    manager.set_gap_limit(500).await.unwrap();
}

#[tokio::test]
async fn gap_limit_is_global_and_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let parsed = parse_input(MULTIPATH).unwrap();
    let meta = manager
        .add_wallet("Signet cold", &parsed, Network::Signet)
        .await
        .unwrap();
    assert_eq!(meta.gap_limit, 20, "default follows the setting");
    assert_eq!(manager.settings().await.gap_limit, 20);

    manager.set_gap_limit(50).await.unwrap();
    // Every surface presents the new effective value.
    assert_eq!(manager.settings().await.gap_limit, 50);
    assert_eq!(manager.list_wallets(None).await[0].gap_limit, 50);
    assert_eq!(
        manager
            .wallet_snapshot(&meta.id)
            .await
            .unwrap()
            .meta
            .gap_limit,
        50
    );
    // Bounds are enforced.
    assert!(manager.set_gap_limit(0).await.is_err());
    assert!(manager.set_gap_limit(501).await.is_err());

    // A fresh manager reloads the value from the vault.
    drop(manager);
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    assert_eq!(manager.settings().await.gap_limit, 50);
}

#[tokio::test]
async fn settings_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    manager.set_active_network(Network::Signet).await.unwrap();
    manager
        .set_backend(
            Network::Signet,
            BackendConfig::CustomEsplora {
                url: "https://esplora.example.org/api".to_owned(),
                own_node: false,
            },
        )
        .await
        .unwrap();
    manager
        .set_app_pref("theme".to_owned(), "dark".to_owned())
        .await
        .unwrap();

    drop(manager);
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    let settings = manager.settings().await;
    assert_eq!(settings.active_network, Network::Signet);
    assert_eq!(
        settings.backend_for(Network::Signet),
        BackendConfig::CustomEsplora {
            url: "https://esplora.example.org/api".to_owned(),
            own_node: false,
        }
    );
    assert_eq!(settings.app_prefs.get("theme").unwrap(), "dark");
}

/// A custom address is stored the way a scan reads it, and refused
/// when the parser cannot read it: stored as typed, the sync would
/// see no onion in `tcp://x.onion:50001:extra` and hand it to the
/// resolver in the clear. A refusal leaves the setting as it was.
#[tokio::test]
async fn a_custom_backend_is_stored_canonical_or_refused() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let electrum = |url: &str| BackendConfig::CustomElectrum {
        url: url.to_owned(),
        own_node: false,
    };
    let esplora = |url: &str| BackendConfig::CustomEsplora {
        url: url.to_owned(),
        own_node: false,
    };

    manager
        .set_backend(Network::Signet, electrum("ssl://node.example.org:50002"))
        .await
        .unwrap();
    for (config, problem) in [
        (electrum("tcp://x.onion:50001:extra"), "more than one colon"),
        (
            electrum("ssl://x.onion:99999"),
            "99999 is not a port number",
        ),
        (esplora("ssl://x.onion:50002"), "http:// or https://"),
    ] {
        let refused = manager
            .set_backend(Network::Signet, config.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(&refused, CoreError::InvalidInput { kind: "server", detail } if detail.contains(problem)),
            "{config:?}: {refused}"
        );
    }
    assert_eq!(
        manager.settings().await.backend_for(Network::Signet),
        electrum("ssl://node.example.org:50002"),
        "a refused address leaves the setting as it was"
    );

    manager
        .set_backend(Network::Signet, electrum("SSL://Node.Example.ORG.:50002"))
        .await
        .unwrap();
    assert_eq!(
        manager.settings().await.backend_for(Network::Signet),
        electrum("ssl://node.example.org:50002")
    );
    manager
        .set_backend(
            Network::Signet,
            esplora("HTTPS://Esplora.Example.ORG./api/"),
        )
        .await
        .unwrap();
    assert_eq!(
        manager.settings().await.backend_for(Network::Signet),
        esplora("https://esplora.example.org/api")
    );
    // Already in that form: byte for byte, the key of an accepted
    // certificate among what stays the same.
    for config in [
        electrum("tcp://x.onion:50001"),
        electrum("ssl://[2001:db8::1]:50002"),
        esplora("https://esplora.example.org/api"),
    ] {
        manager
            .set_backend(Network::Signet, config.clone())
            .await
            .unwrap();
        assert_eq!(
            manager.settings().await.backend_for(Network::Signet),
            config
        );
    }
}

/// The backend and the certificate accepted for its server are written
/// together or not at all: a backend refused after its certificate used
/// to leave the certificate trusted for a server nobody saved.
#[tokio::test]
async fn a_backend_and_its_certificate_are_stored_together_or_not_at_all() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let electrum = |url: &str| BackendConfig::CustomElectrum {
        url: url.to_owned(),
        own_node: false,
    };
    let fingerprint = |byte: &str| vec![byte; 32].join(":");
    let before = BackendConfig::CustomEsplora {
        url: "https://esplora.example.org/api".to_owned(),
        own_node: false,
    };
    manager
        .set_backend(Network::Signet, before.clone())
        .await
        .unwrap();
    manager
        .trust_certificate("ssl://other.example.org:50002", &fingerprint("AA"))
        .await
        .unwrap();
    let untouched = |settings: crate::store::Settings| {
        assert_eq!(settings.backend_for(Network::Signet), before);
        assert_eq!(
            settings.electrum_certs.into_iter().collect::<Vec<_>>(),
            vec![("other.example.org:50002".to_owned(), fingerprint("AA"))],
        );
    };

    // Refused, each for its own reason, and nothing written.
    for (config, url, print, problem) in [
        (
            electrum("ssl://node.example.org:50002"),
            "ssl://node.example.org:50002",
            "not a fingerprint".to_owned(),
            "32 hexadecimal bytes",
        ),
        (
            electrum("ssl://node.example.org:50002"),
            "ssl://elsewhere.example.org:50002",
            fingerprint("BB"),
            "not for the Electrum server of this backend",
        ),
        (
            electrum("ssl://node.example.org:50002"),
            "ssl://node.example.org:50003",
            fingerprint("BB"),
            "not for the Electrum server of this backend",
        ),
        (
            electrum("ssl://x.onion:99999"),
            "ssl://x.onion:99999",
            fingerprint("BB"),
            "99999 is not a port number",
        ),
        (
            BackendConfig::CustomEsplora {
                url: "https://node.example.org/api".to_owned(),
                own_node: false,
            },
            "ssl://node.example.org:50002",
            fingerprint("BB"),
            "not for the Electrum server of this backend",
        ),
        (
            BackendConfig::Public {
                server: Some("mempool.space".to_owned()),
                tor: false,
            },
            "ssl://mempool.space:60602",
            fingerprint("BB"),
            "not for the Electrum server of this backend",
        ),
        // No server named, or one the catalogue does not hold: no
        // rotation to fall back on here, there is nothing to pin.
        (
            BackendConfig::Public {
                server: Some("electrum:nowhere".to_owned()),
                tor: false,
            },
            "ssl://mempool.space:60602",
            fingerprint("BB"),
            "not for the Electrum server of this backend",
        ),
        (
            BackendConfig::Public {
                server: None,
                tor: false,
            },
            "ssl://mempool.space:60602",
            fingerprint("BB"),
            "not for the Electrum server of this backend",
        ),
    ] {
        let refused = manager
            .set_backend_trusting(Network::Signet, config.clone(), url, &print)
            .await
            .unwrap_err();
        assert!(
            matches!(&refused, CoreError::InvalidInput { detail, .. } if detail.contains(problem)),
            "{config:?} {url}: {refused}"
        );
        untouched(manager.settings().await);
    }
    // Nor on disk.
    drop(manager);
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    untouched(manager.settings().await);

    // Accepted: both at once, in their stored forms, "This is my node"
    // kept, and both on disk.
    manager
        .set_backend_trusting(
            Network::Signet,
            BackendConfig::CustomElectrum {
                url: "SSL://Node.Example.ORG.:50002".to_owned(),
                own_node: true,
            },
            "ssl://node.example.org:50002",
            &fingerprint("bb"),
        )
        .await
        .unwrap();
    drop(manager);
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    let settings = manager.settings().await;
    assert_eq!(
        settings.backend_for(Network::Signet),
        BackendConfig::CustomElectrum {
            url: "ssl://node.example.org:50002".to_owned(),
            own_node: true,
        }
    );
    assert_eq!(
        settings.electrum_certs.get("node.example.org:50002"),
        Some(&fingerprint("BB"))
    );
    assert_eq!(
        settings.electrum_certs.get("other.example.org:50002"),
        Some(&fingerprint("AA")),
        "another server's certificate stays"
    );

    // A public Electrum server picked by its identifier: its own address.
    manager
        .set_backend_trusting(
            Network::Signet,
            BackendConfig::Public {
                server: Some("electrum:mempool.space".to_owned()),
                tor: false,
            },
            "ssl://mempool.space:60602",
            &fingerprint("CC"),
        )
        .await
        .unwrap();
    let settings = manager.settings().await;
    assert_eq!(
        settings.backend_for(Network::Signet),
        BackendConfig::Public {
            server: Some("electrum:mempool.space".to_owned()),
            tor: false,
        }
    );
    assert_eq!(
        settings.electrum_certs.get("mempool.space:60602"),
        Some(&fingerprint("CC"))
    );
}

/// A save the vault refuses, as on a full disk, takes neither the
/// backend nor its certificate: the one write fails whole, and the
/// settings stay those held before, in memory and on disk.
#[tokio::test]
async fn a_backend_the_vault_refuses_leaves_no_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    manager.state.lock().await.vault.fail_saves(true);
    let refused = manager
        .set_backend_trusting(
            Network::Signet,
            BackendConfig::CustomElectrum {
                url: "ssl://node.example.org:50002".to_owned(),
                own_node: false,
            },
            "ssl://node.example.org:50002",
            &vec!["BB"; 32].join(":"),
        )
        .await;
    assert!(matches!(refused, Err(CoreError::Vault(_))), "{refused:?}");
    let unchanged = |settings: crate::store::Settings| {
        assert!(settings.electrum_certs.is_empty());
        assert_eq!(
            settings.backend_for(Network::Signet),
            BackendConfig::default()
        );
    };
    unchanged(manager.settings().await);
    drop(manager);
    unchanged(
        WalletManager::open(dir.path(), key())
            .unwrap()
            .settings()
            .await,
    );
}

/// "This is my node" is stored with the backend, in its canonical
/// form, lifts what the live watch lists of a wallet, and travels in
/// a backup with the rest of the node settings.
#[tokio::test]
async fn the_own_node_switch_lifts_the_list_and_travels_in_a_backup() {
    let source_dir = tempfile::tempdir().unwrap();
    let (source, cold, _) = seeded(source_dir.path()).await;
    {
        let mut state = source.state.lock().await;
        let engine = ensure_engine(&mut state, &cold.id).unwrap();
        let _ = engine
            .reveal_addresses_to(bdk_wallet::KeychainKind::External, 999)
            .count();
    }
    let listed = async |manager: &WalletManager| {
        manager
            .watch_list(Network::Signet)
            .await
            .into_iter()
            .find(|wallet| wallet.wallet_id == cold.id)
            .map(|wallet| (wallet.scripts.len(), wallet.unlisted))
            .unwrap()
    };
    assert_eq!(
        listed(&source).await,
        (crate::watch::MAX_SCRIPTS_PER_WALLET, 840)
    );

    source
        .set_backend(
            Network::Signet,
            BackendConfig::CustomElectrum {
                url: "Node.Example.ORG.:50002".to_owned(),
                own_node: true,
            },
        )
        .await
        .unwrap();
    let own = BackendConfig::CustomElectrum {
        url: "ssl://node.example.org:50002".to_owned(),
        own_node: true,
    };
    assert_eq!(source.settings().await.backend_for(Network::Signet), own);
    // Every revealed receive address, and a gap limit past the last
    // one on each keychain.
    assert_eq!(listed(&source).await, (1_000 + 2 * 20, 0));

    let options = BackupOptions {
        wallet_ids: None,
        include_settings: true,
    };
    let bundle = source
        .export_backup(&options, BACKUP_PASSWORD)
        .await
        .unwrap();
    let target_dir = tempfile::tempdir().unwrap();
    let target = manager(target_dir.path()).await;
    let choices = ImportChoices {
        indexes: None,
        apply_settings: true,
    };
    target
        .import_backup(&bundle.data, BACKUP_PASSWORD, &choices)
        .await
        .unwrap();
    assert_eq!(target.settings().await.backend_for(Network::Signet), own);
}

#[tokio::test]
async fn tor_settings_are_checked_and_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    assert_eq!(manager.settings().await.tor, TorSettings::default());

    manager
        .set_tor_settings(TorSettings {
            mode: TorMode::Embedded,
            socks_proxy: Some(" 127.0.0.1:9150 ".to_owned()),
        })
        .await
        .unwrap();
    let status = manager.tor_status().await;
    assert_eq!(status.mode, TorMode::Embedded);
    assert_eq!(status.socks_proxy, "127.0.0.1:9150");
    assert_eq!(status.embedded_available, cfg!(feature = "embedded-tor"));
    assert_eq!(status.system_socks_trusted, tor::TRUST_LOOPBACK_SOCKS);

    // Blank means the default.
    manager
        .set_tor_settings(TorSettings {
            mode: TorMode::System,
            socks_proxy: Some("  ".to_owned()),
        })
        .await
        .unwrap();
    assert_eq!(manager.settings().await.tor.socks_proxy, None);

    // A typo is refused before it is stored.
    let error = manager
        .set_tor_settings(TorSettings {
            mode: TorMode::Auto,
            socks_proxy: Some("nonsense".to_owned()),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        CoreError::InvalidInput {
            kind: "tor proxy",
            ..
        }
    ));

    // So is a seed phrase typed in its place, as private material.
    let error = manager
        .set_tor_settings(TorSettings {
            mode: TorMode::System,
            socks_proxy: Some(format!("{} about:9050", ["abandon"; 11].join(" "))),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(error, CoreError::PrivateMaterialRejected),
        "{error}"
    );

    drop(manager);
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    assert_eq!(
        manager.settings().await.tor,
        TorSettings {
            mode: TorMode::System,
            socks_proxy: None
        }
    );
}

/// The automatic backend through Tor with no Tor to go through: the
/// sync fails as Tor's, and the rotation in the clear is never asked,
/// whatever it would have answered. What is not a sync goes through
/// Tor too.
#[tokio::test]
async fn the_automatic_backend_through_tor_never_falls_back_to_the_clear() {
    let clear = crate::testkit::FakeMempool::start(false, 0).await;
    let _stand_in = crate::chain::public::stand_in(&[format!("http://{}/api", clear.address)], &[]);
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let parsed = parse_input(MULTIPATH).unwrap();
    let meta = manager
        .add_wallet("Over Tor", &parsed, Network::Signet)
        .await
        .unwrap();
    manager
        .set_backend(
            Network::Signet,
            BackendConfig::Public {
                server: None,
                tor: true,
            },
        )
        .await
        .unwrap();
    tor_not_there(&manager).await;

    let error = manager.sync_wallet(&meta.id).await.unwrap_err();
    assert!(matches!(error, CoreError::Tor(_)), "{error}");
    assert!(manager.uses_tor().await);
    assert!(
        clear.state.lock().unwrap().paths.is_empty(),
        "the clear rotation was asked"
    );
}

/// The automatic backend through Tor is turned on only where an
/// operator publishes an onion, and says what it reaches by its onion
/// host, never a host in the clear.
#[tokio::test]
async fn the_automatic_backend_through_tor_exists_only_with_an_onion() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let over_tor = BackendConfig::Public {
        server: None,
        tor: true,
    };
    let refusal = manager
        .set_backend(Network::Regtest, over_tor.clone())
        .await
        .unwrap_err();
    assert_eq!(
        refusal.to_string(),
        "invalid backend: no public server over Tor on regtest"
    );
    assert!(
        !manager
            .settings()
            .await
            .backends
            .contains_key(&Network::Regtest)
    );

    manager
        .set_backend(Network::Mainnet, over_tor.clone())
        .await
        .unwrap();
    assert_eq!(
        manager.settings().await.backends[&Network::Mainnet],
        over_tor
    );
    let label = over_tor.label(Network::Mainnet);
    assert!(
        crate::chain::is_onion(&format!("http://{label}/")),
        "{label}"
    );
}

#[tokio::test]
async fn an_onion_backend_without_tor_fails_before_any_connection() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let parsed = parse_input(MULTIPATH).unwrap();
    let meta = manager
        .add_wallet("Over Tor", &parsed, Network::Signet)
        .await
        .unwrap();
    manager
        .set_backend(
            Network::Signet,
            BackendConfig::CustomEsplora {
                url: "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/signet/api"
                    .to_owned(),
                own_node: false,
            },
        )
        .await
        .unwrap();
    tor_not_there(&manager).await;

    let started = Instant::now();
    let error = manager.sync_wallet(&meta.id).await.unwrap_err();
    assert!(matches!(error, CoreError::Tor(_)), "{error}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "the onion host is never contacted, let alone looked up"
    );
    assert!(matches!(
        manager.tor_connect().await,
        Err(CoreError::Tor(_))
    ));

    // A workspace sync reports it per wallet, like any other failure.
    let report = manager.sync_all(Some(Network::Signet)).await;
    assert_eq!(report.failures.len(), 1);
    assert!(
        report.failures[0].message.starts_with("tor: "),
        "{}",
        report.failures[0].message
    );
}

/// Testing a backend reaches the stored server the way a sync does, and
/// an onion that Tor cannot carry is the answer, told as Tor's, with the
/// onion never contacted.
#[tokio::test]
async fn a_backend_is_tested_as_stored() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let server = crate::testkit::FakeElectrum::start().await;
    manager
        .set_backend(Network::Signet, server.backend())
        .await
        .unwrap();
    match manager.check_backend(Network::Signet).await.unwrap() {
        BackendCheck::Reached { height, .. } => assert_eq!(height, 100),
        failed => panic!("{failed:?}"),
    }

    manager
        .set_backend(
            Network::Signet,
            BackendConfig::CustomElectrum {
                url: "tcp://gerfautexample000000000000000000000000000000000000000.onion:50001"
                    .to_owned(),
                own_node: true,
            },
        )
        .await
        .unwrap();
    tor_not_there(&manager).await;
    let started = Instant::now();
    match manager.check_backend(Network::Signet).await.unwrap() {
        BackendCheck::Failed {
            problem,
            tor,
            host,
            detail,
            ..
        } => {
            assert_eq!(problem, BackendProblem::Tor);
            assert!(!detail.starts_with("tor:"), "{detail}");
            assert!(tor);
            assert!(host.ends_with(".onion:50001"), "{host}");
        }
        reached => panic!("{reached:?}"),
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

/// A server that takes the connection and never answers, and the
/// backend that points to it.
async fn silent_backend() -> (tokio::net::TcpListener, BackendConfig) {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("tcp://{}", silent.local_addr().unwrap());
    (
        silent,
        BackendConfig::CustomElectrum {
            url,
            own_node: true,
        },
    )
}

/// The connection a test opened to `silent`, once it is there.
async fn tested(silent: &tokio::net::TcpListener) -> tokio::net::TcpStream {
    let (socket, _) = tokio::time::timeout(std::time::Duration::from_secs(5), silent.accept())
        .await
        .expect("the test connects")
        .unwrap();
    socket
}

/// Whether the other end of `socket` closed it, what it sent before read
/// and set aside.
async fn closed(mut socket: tokio::net::TcpStream) -> bool {
    use tokio::io::AsyncReadExt;
    let mut sent = [0u8; 256];
    let reading = async {
        loop {
            match socket.read(&mut sent).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), reading)
        .await
        .is_ok()
}

/// What asks the servers of a network and may still be asking when the
/// settings change.
#[derive(Debug, Clone, Copy)]
enum Asks {
    Sync,
    OlderHistory,
    Preview,
    Standing,
}

/// The person asks for Tor while the servers of a network are asked in
/// the clear: the connection is closed at once, and what was asked is
/// asked again through Tor, never in the clear once more. A setting that
/// leaves the way to that network as it was disturbs nothing.
#[tokio::test]
async fn a_reading_under_way_leaves_the_clear_when_tor_is_asked_for() {
    use Asks::{OlderHistory, Preview, Standing, Sync};
    let short = std::time::Duration::from_millis(300);
    let hex = crate::testkit::signed(1);
    for asks in [Sync, OlderHistory, Preview, Standing] {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path()).await;
        let parsed = parse_input(crate::testkit::ADDRESS).unwrap();
        let meta = manager
            .add_wallet("Watch", &parsed, Network::Signet)
            .await
            .unwrap();
        // One older round is left to read.
        crate::manager::find_record_mut(&mut manager.state.lock().await.payload, &meta.id)
            .unwrap()
            .address_state = Some(crate::wallet::AddressWatchState {
            history_cursor: Some("ab".repeat(32)),
            truncated: true,
            ..Default::default()
        });
        tor_not_there(&manager).await;
        let (silent, backend) = silent_backend().await;
        manager.set_backend(Network::Signet, backend).await.unwrap();

        let reading = tokio::spawn({
            let (manager, hex) = (manager.clone(), hex.clone());
            async move {
                let network = Network::Signet;
                match asks {
                    Sync => manager.sync_wallet(&meta.id).await.map(|_| ()),
                    OlderHistory => manager.load_more_history(&meta.id).await.map(|_| ()),
                    Preview => manager.preview_transaction(&hex, network).await.map(|_| ()),
                    Standing => manager.transaction_status(network, &hex).await.map(|_| ()),
                }
            }
        });
        let socket = tested(&silent).await;

        // Another network's server, and a setting that is not the way.
        manager
            .set_backend(
                Network::Mainnet,
                BackendConfig::CustomElectrum {
                    url: "ssl://node.example.org:50002".to_owned(),
                    own_node: false,
                },
            )
            .await
            .unwrap();
        manager.set_gap_limit(30).await.unwrap();
        assert!(
            tokio::time::timeout(short, silent.accept()).await.is_err(),
            "{asks:?} started again for nothing"
        );
        assert!(!reading.is_finished());

        manager
            .set_backend(
                Network::Signet,
                BackendConfig::Public {
                    server: None,
                    tor: true,
                },
            )
            .await
            .unwrap();
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), reading)
            .await
            .expect("the reading in the clear goes on")
            .unwrap();
        // No Tor answers here. A preview does without the servers.
        match asks {
            Preview => assert!(ended.is_ok(), "{ended:?}"),
            _ => assert!(matches!(ended, Err(CoreError::Tor(_))), "{ended:?}"),
        }
        assert!(closed(socket).await, "{asks:?}: the clear stays open");
        assert!(
            tokio::time::timeout(short, silent.accept()).await.is_err(),
            "{asks:?} asked the server again in the clear"
        );
    }
}

/// The person asks for Tor while a transaction is being handed to a
/// server in the clear. That server may have it already: its answer is
/// waited for, and the transaction it took is said sent and kept. A
/// server that fails is followed by the servers of the new way, never by
/// one of the old, and when it hangs up with the transaction in hand, no
/// failure of the new way hides that it may have left.
#[tokio::test]
async fn a_broadcast_under_way_ends_at_its_server_then_follows_the_way() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let short = std::time::Duration::from_millis(300);
    let tx = crate::testkit::signed_tx(1);
    let txid = tx.compute_txid().to_string();
    let hex = bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx);
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Server {
        Takes,
        HangsUpBefore,
        HangsUpWithIt,
    }
    use Server::*;
    for server in [Takes, HangsUpBefore, HangsUpWithIt] {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path()).await;
        tor_not_there(&manager).await;
        let (silent, backend) = silent_backend().await;
        manager.set_backend(Network::Signet, backend).await.unwrap();
        let sending = tokio::spawn({
            let (manager, hex) = (manager.clone(), hex.clone());
            async move { manager.broadcast_transaction(Network::Signet, &hex).await }
        });
        let socket = tested(&silent).await;
        let through_tor = BackendConfig::Public {
            server: None,
            tor: true,
        };
        manager
            .set_backend(Network::Signet, through_tor)
            .await
            .unwrap();
        tokio::time::sleep(short).await;
        assert!(!sending.is_finished(), "dropped halfway");

        if server == HangsUpBefore {
            drop(socket);
        } else {
            let txid = txid.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(socket).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let asked: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let result = match asked["method"].as_str().unwrap() {
                        "blockchain.transaction.broadcast" if server == HangsUpWithIt => return,
                        "blockchain.transaction.broadcast" => {
                            serde_json::json!(txid)
                        }
                        _ => serde_json::json!(["Fake 1.0", "1.4"]),
                    };
                    let answer = serde_json::json!({
                        "jsonrpc": "2.0", "id": asked["id"], "result": result
                    });
                    let line = format!("{answer}\n");
                    lines.get_mut().write_all(line.as_bytes()).await.unwrap();
                }
            });
        }
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), sending)
            .await
            .expect("the broadcast ends")
            .unwrap();
        let kept = manager.recent_broadcasts(Network::Signet).await;
        match server {
            Takes => {
                assert_eq!(kept.len(), 1);
                assert_eq!(ended.unwrap().txid, kept[0].txid);
            }
            // No Tor answers here.
            HangsUpBefore => {
                assert!(matches!(ended, Err(CoreError::Tor(_))), "{ended:?}");
                assert!(kept.is_empty());
            }
            HangsUpWithIt => {
                assert!(
                    matches!(ended, Err(CoreError::BroadcastUnanswered { .. })),
                    "{ended:?}"
                );
                assert!(kept.is_empty());
            }
        }
        assert!(
            tokio::time::timeout(short, silent.accept()).await.is_err(),
            "asked the server again in the clear"
        );
    }
}

/// A test of a server that does not answer stops at once when it is
/// cancelled, its connection closed, and the backend stays saved.
#[tokio::test]
async fn a_backend_test_is_cancelled_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let (silent, backend) = silent_backend().await;
    manager
        .set_backend(Network::Signet, backend.clone())
        .await
        .unwrap();
    assert!(!manager.cancel_backend_check(Network::Signet));

    let testing = tokio::spawn({
        let manager = manager.clone();
        async move { manager.check_backend(Network::Signet).await }
    });
    let socket = tested(&silent).await;
    assert!(!manager.cancel_backend_check(Network::Mainnet));
    assert!(manager.cancel_backend_check(Network::Signet));
    // Half the time the server had to answer in.
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), testing)
        .await
        .expect("a cancelled test answers at once")
        .unwrap()
        .unwrap();
    assert_eq!(outcome, BackendCheck::Cancelled);
    assert!(closed(socket).await, "the test left its connection open");

    assert_eq!(
        manager.settings().await.backends.get(&Network::Signet),
        Some(&backend)
    );
    assert!(!manager.cancel_backend_check(Network::Signet));
}

/// The way to a server changed while it is tested, to Tor then back:
/// the connection under way is closed each time, and the test goes on
/// with the server and the way of the settings, the one place it ends.
#[tokio::test]
async fn a_backend_test_follows_the_way_as_it_changes() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let tor = StallingTor::start().await;
    tor.take(&manager).await;
    let (silent, backend) = silent_backend().await;
    manager.set_backend(Network::Signet, backend).await.unwrap();
    let testing = tokio::spawn({
        let manager = manager.clone();
        async move { manager.check_backend(Network::Signet).await }
    });
    let in_the_clear = tested(&silent).await;
    let through_tor = BackendConfig::Public {
        server: None,
        tor: true,
    };
    manager
        .set_backend(Network::Signet, through_tor)
        .await
        .unwrap();
    assert!(closed(in_the_clear).await, "still tested in the clear");
    until(|| tor.asked() == 1, "tested through Tor").await;
    let again = tokio::time::timeout(std::time::Duration::from_millis(200), silent.accept());
    assert!(again.await.is_err(), "asked the server again in the clear");

    let (other, backend) = silent_backend().await;
    manager.set_backend(Network::Signet, backend).await.unwrap();
    let _held = tested(&other).await;
    until(|| tor.left() == tor.asked(), "Tor left").await;
    assert!(manager.cancel_backend_check(Network::Signet));
    assert_eq!(testing.await.unwrap().unwrap(), BackendCheck::Cancelled);
}

/// A test is in its place once asked for, before anything awaits it:
/// a cancel sent at once stops it, and of two tests asked in turn, the
/// later one is the one that runs.
#[tokio::test]
async fn a_backend_test_counts_from_when_it_is_asked() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let (_silent, backend) = silent_backend().await;
    manager.set_backend(Network::Signet, backend).await.unwrap();

    let asked = manager.check_backend(Network::Signet);
    assert!(manager.cancel_backend_check(Network::Signet));
    assert_eq!(asked.await.unwrap(), BackendCheck::Cancelled);

    let first = manager.check_backend(Network::Signet);
    let second = manager.check_backend(Network::Signet);
    assert_eq!(first.await.unwrap(), BackendCheck::Cancelled);
    assert!(manager.cancel_backend_check(Network::Signet));
    assert_eq!(second.await.unwrap(), BackendCheck::Cancelled);
}

/// A newer test of a network stops the one before it, which answers
/// cancelled and closes its connection; a cancel then stops the newer.
#[tokio::test]
async fn a_newer_backend_test_replaces_the_one_before() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let (silent, backend) = silent_backend().await;
    manager.set_backend(Network::Signet, backend).await.unwrap();

    let test = || {
        let manager = manager.clone();
        tokio::spawn(async move { manager.check_backend(Network::Signet).await })
    };
    let first = test();
    let first_socket = tested(&silent).await;
    let second = test();
    let second_socket = tested(&silent).await;

    let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), first)
        .await
        .expect("the older test answers once replaced")
        .unwrap()
        .unwrap();
    assert_eq!(outcome, BackendCheck::Cancelled);
    assert!(
        closed(first_socket).await,
        "the older test left its connection open"
    );

    assert!(manager.cancel_backend_check(Network::Signet));
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), second)
        .await
        .expect("the newer test answers once cancelled")
        .unwrap()
        .unwrap();
    assert_eq!(outcome, BackendCheck::Cancelled);
    assert!(
        closed(second_socket).await,
        "the newer test left its connection open"
    );
}

/// The settings screen asks for a server's certificate before it saves
/// the address: a key or an address typed as its host is refused there
/// too, and never looked up, nor stored.
#[tokio::test]
async fn a_certificate_is_not_asked_of_wallet_material() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let tpub = "tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks";
    for url in [
        format!("ssl://{tpub}:50002"),
        "ssl://tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx:50002".to_owned(),
        "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2:50002:s".to_owned(),
    ] {
        let error = manager.inspect_certificate(&url).await.unwrap_err();
        assert!(
            error.to_string().contains("not the name of a server"),
            "{url}: {error}"
        );
        let refused = manager
            .set_backend(
                Network::Signet,
                BackendConfig::CustomElectrum {
                    url: url.clone(),
                    own_node: false,
                },
            )
            .await;
        assert!(refused.is_err(), "{url}");
    }
}

/// 0.1.1 stored a key in hex typed as a server or as the Tor proxy. Its
/// vault opens with every setting where it was, and the server is refused
/// before anything looks it up, without the key in the words.
#[tokio::test]
async fn a_key_stored_as_a_server_by_0_1_1_opens_and_goes_nowhere() {
    let dir = tempfile::tempdir().unwrap();
    let hex = "0123456789abcdef".repeat(4);
    let server = BackendConfig::CustomElectrum {
        url: format!("ssl://{hex}:50002"),
        own_node: true,
    };
    let proxy = Some(format!("{hex}:9050"));
    {
        let manager = manager(dir.path()).await;
        manager
            .state
            .lock()
            .await
            .commit(|payload| {
                payload
                    .settings
                    .backends
                    .insert(Network::Signet, server.clone());
                payload.settings.tor.socks_proxy = proxy.clone();
                Ok(())
            })
            .unwrap();
    }
    let manager = manager(dir.path()).await;
    let settings = manager.settings().await;
    assert_eq!(settings.backends[&Network::Signet], server);
    assert_eq!(settings.tor.socks_proxy, proxy);
    let error = manager
        .check_backend(Network::Signet)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("looks like a key"), "{error}");
    assert!(!error.contains(&hex), "{error}");
    // Another server takes its place as usual.
    let own = BackendConfig::CustomElectrum {
        url: "tcp://127.0.0.1:9".to_owned(),
        own_node: true,
    };
    manager
        .set_backend(Network::Signet, own.clone())
        .await
        .unwrap();
    assert_eq!(manager.settings().await.backends[&Network::Signet], own);
}

/// The form asks for a certificate with what was typed: a key broken in
/// two, or in the place of the port, is no host to report on.
#[tokio::test]
async fn a_broken_key_is_not_reported_as_a_host() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let half = "0123456789abcdef".repeat(2);
    for url in [
        format!("ssl://node.example.org:{half}{half}"),
        format!("ssl://{half}|{half}:50002"),
        format!("ssl://[{half}\u{200b}{half}]:50002"),
    ] {
        let error = manager.inspect_certificate(&url).await.unwrap_err();
        assert!(!error.to_string().contains(&half), "{url}: {error}");
    }
}

/// A seed phrase or a private key typed into the host field, port and
/// all, is refused as private material by every call the settings
/// screen makes with it, quoted by none, and stored by none.
#[tokio::test]
async fn a_secret_typed_as_a_host_is_refused_by_every_call() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let seed = ["abandon"; 11].join(" ") + " about";
    let wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
    let fingerprint = vec!["AA"; 32].join(":");
    for url in [
        format!("ssl://{seed}:50002:50002"),
        format!("ssl://[{seed}:50002]:50002"),
        format!("tcp://{seed}:50001"),
        format!("ssl://{wif}:50002:50002"),
    ] {
        let config = BackendConfig::CustomElectrum {
            url: url.clone(),
            own_node: false,
        };
        let refusals = [
            manager.inspect_certificate(&url).await.unwrap_err(),
            manager
                .set_backend(Network::Signet, config.clone())
                .await
                .unwrap_err(),
            manager
                .set_backend_trusting(Network::Signet, config, &url, &fingerprint)
                .await
                .unwrap_err(),
        ];
        for error in refusals {
            assert!(
                matches!(error, CoreError::PrivateMaterialRejected),
                "{url}: {error}"
            );
        }
    }
    let esplora = BackendConfig::CustomEsplora {
        url: format!("https://{seed}:3002/api"),
        own_node: false,
    };
    let error = manager
        .set_backend(Network::Signet, esplora)
        .await
        .unwrap_err();
    assert!(
        matches!(error, CoreError::PrivateMaterialRejected),
        "{error}"
    );

    let settings = manager.settings().await;
    assert_eq!(
        settings.backend_for(Network::Signet),
        BackendConfig::Public {
            server: None,
            tor: false,
        }
    );
    assert!(settings.electrum_certs.is_empty());
}

/// The preferences both apps keep are changed one field at a time, kept
/// across a restart, and never left on a pair no source quotes.
#[tokio::test]
async fn the_shared_preferences_are_typed_and_persisted() {
    use crate::prefs::{Preferences, PreferencesChange, Unit};
    use crate::price::{FiatCurrency, PriceSource};

    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    assert_eq!(manager.preferences().await, Preferences::default());

    let stored = manager
        .set_preferences(PreferencesChange {
            unit: Some(Unit::Sats),
            ..PreferencesChange::default()
        })
        .await
        .unwrap();
    assert_eq!(stored.unit, Unit::Sats);
    let stored = manager
        .set_preferences(PreferencesChange {
            price_source: Some(PriceSource::MempoolSpace),
            masked: Some(true),
            ..PreferencesChange::default()
        })
        .await
        .unwrap();
    // The first change stands: a change moves what it names alone.
    assert_eq!(stored.unit, Unit::Sats);
    assert!(stored.masked);

    // The currency wins, the source follows, in what is stored and in
    // what is answered.
    let stored = manager
        .set_preferences(PreferencesChange {
            fiat_currency: Some(FiatCurrency::Brl),
            ..PreferencesChange::default()
        })
        .await
        .unwrap();
    assert_eq!(stored.fiat_currency, FiatCurrency::Brl);
    assert_eq!(stored.price_source, PriceSource::Coingecko);
    assert_eq!(manager.preferences().await, stored);
    assert_eq!(manager.settings().await.preferences, stored);

    drop(manager);
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    assert_eq!(manager.preferences().await, stored);
}

/// A key the shared preferences were once kept under is no app
/// preference: written there, nothing would read it.
#[tokio::test]
async fn a_shared_preference_is_not_an_app_preference() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    for key in crate::prefs::LEGACY_KEYS {
        let refused = manager
            .set_app_pref(key.to_owned(), "1".to_owned())
            .await
            .unwrap_err();
        assert!(
            matches!(refused, CoreError::InvalidInput { .. }),
            "{key}: {refused}"
        );
    }
    assert!(manager.settings().await.app_prefs.is_empty());
    manager
        .set_app_pref("desktop.theme".to_owned(), "dark".to_owned())
        .await
        .unwrap();
}

/// A backup carries none of the preferences, settings included: a
/// restore leaves the ones of the device it lands on as they were.
#[tokio::test]
async fn a_backup_carries_no_preference() {
    use crate::prefs::{Preferences, PreferencesChange, Unit};

    let source_dir = tempfile::tempdir().unwrap();
    let (source, _, _) = seeded(source_dir.path()).await;
    source
        .set_preferences(PreferencesChange {
            unit: Some(Unit::Sats),
            masked: Some(true),
            fiat: Some(true),
            ..PreferencesChange::default()
        })
        .await
        .unwrap();
    let bundle = source
        .export_backup(
            &BackupOptions {
                wallet_ids: None,
                include_settings: true,
            },
            BACKUP_PASSWORD,
        )
        .await
        .unwrap();

    let target_dir = tempfile::tempdir().unwrap();
    let target = manager(target_dir.path()).await;
    target
        .import_backup(
            &bundle.data,
            BACKUP_PASSWORD,
            &ImportChoices {
                indexes: None,
                apply_settings: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(target.preferences().await, Preferences::default());
}

/// A public server a later build no longer offers still syncs through
/// the rotation, and the settings name it for the network that chose it
/// until another is chosen. The name is read, never stored.
#[tokio::test]
async fn the_settings_name_a_chosen_server_no_longer_offered() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let chosen = |id: &str| BackendConfig::Public {
        server: Some(id.to_owned()),
        tor: false,
    };
    manager
        .set_backend(Network::Mainnet, chosen("electrum:frigate.2140.dev"))
        .await
        .unwrap();
    manager
        .set_backend(Network::Signet, chosen("mempool.space"))
        .await
        .unwrap();
    let retired = manager.settings().await.retired_servers;
    assert_eq!(
        retired,
        std::collections::BTreeMap::from([(Network::Mainnet, "frigate.2140.dev".to_owned())])
    );

    drop(manager);
    let (_vault, payload) =
        crate::store::Vault::open_or_create(dir.path().join("gerfaut.vault"), key()).unwrap();
    assert!(
        !serde_json::to_string(&payload)
            .unwrap()
            .contains("retired_servers")
    );
    drop(_vault);

    let manager = crate::manager::tests::support::manager(dir.path()).await;
    manager
        .set_backend(Network::Mainnet, chosen("mempool.space"))
        .await
        .unwrap();
    assert!(manager.settings().await.retired_servers.is_empty());
}
