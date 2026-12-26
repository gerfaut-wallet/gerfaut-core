//! Backups end to end: sealed on one vault, read and restored on
//! another, through the file and through the animated QR.

use super::*;
use crate::chain::BackendConfig;
use crate::input::parse_input;
use crate::manager::tests::support::{ADDRESS, BACKUP_PASSWORD, key, manager, seeded};
use crate::network::Network;
use crate::wallet::meta::{WalletIcon, WalletMeta};

fn fingerprint(byte: &str) -> String {
    vec![byte; 32].join(":")
}

/// A backup handed over by someone else, settings included: what
/// "apply node settings" would put in place is named in the
/// preview, host by host, before the person agrees to it. A backup
/// without settings names nothing.
#[tokio::test]
async fn the_preview_names_what_the_settings_would_apply() {
    let wallet = BackupWallet {
        name: "Friend's wallet".to_owned(),
        network: Network::Signet,
        kind: WalletKind::Descriptors {
            external: "wpkh(tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/0/*)".to_owned(),
            internal: None,
            script: crate::input::ScriptKind::Segwit,
        },
        gap_limit: 20,
        labels: Default::default(),
        created_at: 1_755_000_000,
        live_pinned: false,
        timelock_alerts: Default::default(),
        icon: WalletIcon::default(),
        last_receive_index: None,
    };
    let with_settings = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: vec![wallet.clone()],
        backends: Some(
            [
                (
                    Network::Signet,
                    BackendConfig::CustomElectrum {
                        url: "ssl://127.0.0.1:1".to_owned(),
                        own_node: false,
                    },
                ),
                (
                    Network::Mainnet,
                    BackendConfig::CustomEsplora {
                        url: "https://user:pass@node.example.org:3002/api".to_owned(),
                        own_node: false,
                    },
                ),
            ]
            .into_iter()
            .collect(),
        ),
        electrum_certs: Some(
            [
                ("127.0.0.1:1".to_owned(), fingerprint("AA")),
                // Not a fingerprint: the import would drop it, so
                // the preview does not promise it.
                ("bogus.example:50002".to_owned(), "nope".to_owned()),
            ]
            .into_iter()
            .collect(),
        ),
        gap_limit: Some(30),
        timelock_alerts: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let text =
        data_encoding::BASE64.encode(&backup::seal(&with_settings, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert!(preview.has_settings);
    assert_eq!(
        preview.backends,
        vec![
            BackupBackendPreview {
                network: Network::Mainnet,
                backend: "node.example.org".to_owned(),
                cleartext: false,
                own_node: false,
                leaves_tor: false,
            },
            BackupBackendPreview {
                network: Network::Signet,
                backend: "127.0.0.1".to_owned(),
                cleartext: false,
                own_node: false,
                leaves_tor: false,
            },
        ]
    );
    assert_eq!(preview.electrum_hosts, vec!["127.0.0.1:1".to_owned()]);
    assert_eq!(preview.gap_limit, Some(30));
    // What the restore screen receives says it all, and never the
    // credentials a URL may carry.
    let json = serde_json::to_string(&preview).unwrap();
    assert!(
        json.contains(
            r#""backends":[{"network":"mainnet","backend":"node.example.org","cleartext":false,"own_node":false,"leaves_tor":false}"#
        ),
        "{json}"
    );
    assert!(
        json.contains(r#""electrum_hosts":["127.0.0.1:1"]"#),
        "{json}"
    );
    assert!(!json.contains("pass@"), "{json}");

    let without = BackupPayload {
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
        ..with_settings
    };
    let text = data_encoding::BASE64.encode(&backup::seal(&without, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert!(!preview.has_settings);
    assert!(preview.backends.is_empty());
    assert!(preview.electrum_hosts.is_empty());
    assert_eq!(preview.gap_limit, None);
}

/// The host alone reads the same in the clear and over TLS: the
/// preview says which servers the settings would read in the clear,
/// and the gap limit they would put in place, bounded as the restore
/// bounds it.
#[tokio::test]
async fn the_preview_says_a_server_is_in_the_clear_and_the_gap_limit_applied() {
    let payload = BackupPayload {
        gap_limit: Some(5_000),
        timelock_alerts: None,
        ..settings_only(
            vec![
                (Network::Mainnet, electrum("ssl://node.example:50002")),
                (Network::Signet, electrum("tcp://node.example:50001")),
                (
                    Network::Testnet4,
                    BackendConfig::CustomEsplora {
                        url: "http://node.example/api".to_owned(),
                        own_node: false,
                    },
                ),
            ],
            Vec::new(),
        )
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    let cleartext: Vec<(Network, &str, bool)> = preview
        .backends
        .iter()
        .map(|b| (b.network, b.backend.as_str(), b.cleartext))
        .collect();
    assert_eq!(
        cleartext,
        vec![
            (Network::Mainnet, "node.example", false),
            (Network::Signet, "node.example", true),
            (Network::Testnet4, "node.example", true),
        ]
    );
    assert_eq!(preview.gap_limit, Some(MAX_GAP_LIMIT));

    manager
        .import_backup(&text, BACKUP_PASSWORD, &APPLY)
        .await
        .unwrap();
    assert_eq!(
        manager.settings().await.gap_limit,
        MAX_GAP_LIMIT,
        "the preview showed what the restore applied"
    );
}

/// What a restore would bring back is said before it does: a wallet
/// under the name of one already watched on that network, however it is
/// capitalised, and one pinned in Live. Neither is said of a wallet the
/// restore skips.
#[tokio::test]
async fn the_preview_says_a_name_is_taken_and_a_wallet_comes_back_pinned() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let watched = parse_input(&format!("wpkh({TPUB}/0/*)")).unwrap();
    manager
        .add_wallet("Savings", &watched, Network::Signet)
        .await
        .unwrap();
    let in_backup = |name: &str, branch: u32, live_pinned: bool, network| BackupWallet {
        name: name.to_owned(),
        network,
        kind: WalletKind::Descriptors {
            external: format!("wpkh({TPUB}/{branch}/*)"),
            internal: None,
            script: crate::input::ScriptKind::Segwit,
        },
        gap_limit: 20,
        labels: Default::default(),
        created_at: 1_755_000_000,
        live_pinned,
        icon: Default::default(),
        timelock_alerts: Default::default(),
        last_receive_index: None,
    };
    let payload = BackupPayload {
        wallets: vec![
            in_backup("savings", 1, true, Network::Signet),
            in_backup("Travel", 2, false, Network::Signet),
            in_backup("Savings", 3, false, Network::Testnet4),
            in_backup("Savings", 0, true, Network::Signet),
        ],
        ..settings_only(Vec::new(), Vec::new())
    };
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    let said: Vec<(bool, bool, bool)> = preview
        .wallets
        .iter()
        .map(|wallet| {
            (
                wallet.already_watched,
                wallet.name_taken,
                wallet.live_pinned,
            )
        })
        .collect();
    assert_eq!(
        said,
        [
            (false, true, true),
            (false, false, false),
            (false, false, false),
            (true, false, false),
        ]
    );
}

/// Address 5 handed out on the device that wrote the backup is not
/// offered as new on the device that restores it: the restored wallet
/// has every receive address up to it revealed, and the first one past
/// them is the next nobody was given.
#[tokio::test]
async fn a_restored_wallet_keeps_the_addresses_handed_out_before() {
    let dir = tempfile::tempdir().unwrap();
    let writer = manager(dir.path().join("writer").as_path()).await;
    let parsed = parse_input(&format!("wpkh({TPUB}/0/*)")).unwrap();
    let meta = writer
        .add_wallet("Spending", &parsed, Network::Signet)
        .await
        .unwrap();
    writer.reveal_receive_address(&meta.id, 5).await.unwrap();
    let bundle = writer
        .export_backup(&BackupOptions::default(), BACKUP_PASSWORD)
        .await
        .unwrap();
    let opened = backup::open(
        &backup::decode_source(&bundle.data).unwrap(),
        BACKUP_PASSWORD,
    )
    .unwrap();
    assert_eq!(opened.wallets[0].last_receive_index, Some(5));
    // The name every later version reads it back by.
    assert!(
        serde_json::to_string(&opened.wallets[0])
            .unwrap()
            .contains(r#""last_receive_index":5"#)
    );

    let reader = manager(dir.path().join("reader").as_path()).await;
    let report = reader
        .import_backup(&bundle.data, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    let restored = &report.added[0].id;
    let entries = reader.receive_addresses(restored, 10).await.unwrap();
    let revealed: Vec<(u32, bool)> = entries.iter().map(|e| (e.index, e.revealed)).collect();
    assert_eq!(
        revealed.iter().find(|(_, revealed)| !revealed),
        Some(&(6, false)),
        "{revealed:?}"
    );
    assert!(revealed.contains(&(5, true)), "{revealed:?}");
    // Kept on disk, not only in the engine of this session.
    drop(reader);
    let reader = manager(dir.path().join("reader").as_path()).await;
    let entries = reader.receive_addresses(restored, 10).await.unwrap();
    assert!(
        entries.iter().any(|e| e.index == 5 && e.revealed),
        "{entries:?}"
    );
}

/// A vault that watches "Behind" (address 2 handed out) and "Ahead"
/// (address 30), and a backup from another device that holds both, with
/// "Behind" twice (4 and 9) and "Ahead" at 7, then a wallet the vault
/// does not watch, "Other", last: the backup's index 3, the one the apps
/// ask for, since they never offer a wallet already watched.
async fn watched_and_further_backup(dir: &std::path::Path) -> (WalletManager, String, String) {
    let other = manager(dir.join("other").as_path()).await;
    other
        .add_wallet(
            "Other",
            &parse_input(&format!("wpkh({TPUB}/2/*)")).unwrap(),
            Network::Signet,
        )
        .await
        .unwrap();
    let theirs = backup::open(
        &backup::decode_source(
            &other
                .export_backup(&BackupOptions::default(), BACKUP_PASSWORD)
                .await
                .unwrap()
                .data,
        )
        .unwrap(),
        BACKUP_PASSWORD,
    )
    .unwrap();

    let manager = manager(dir.join("vault").as_path()).await;
    let behind = manager
        .add_wallet(
            "Behind",
            &parse_input(&format!("wpkh({TPUB}/0/*)")).unwrap(),
            Network::Signet,
        )
        .await
        .unwrap();
    let ahead = manager
        .add_wallet(
            "Ahead",
            &parse_input(&format!("wpkh({TPUB}/1/*)")).unwrap(),
            Network::Signet,
        )
        .await
        .unwrap();
    manager.reveal_receive_address(&behind.id, 2).await.unwrap();
    manager.reveal_receive_address(&ahead.id, 30).await.unwrap();

    // The same wallets, as another device's backup of them holds them.
    let mine = backup::open(
        &backup::decode_source(
            &manager
                .export_backup(&BackupOptions::default(), BACKUP_PASSWORD)
                .await
                .unwrap()
                .data,
        )
        .unwrap(),
        BACKUP_PASSWORD,
    )
    .unwrap();
    let copy = |at: usize, last: u32| BackupWallet {
        last_receive_index: Some(last),
        ..mine.wallets[at].clone()
    };
    let payload = BackupPayload {
        wallets: vec![
            copy(0, 4),
            copy(0, 9),
            copy(1, 7),
            theirs.wallets[0].clone(),
        ],
        ..mine.clone()
    };
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    (manager, text, behind.id)
}

/// How far each wallet of `manager` handed out receive addresses, by
/// name, as its own backup says.
async fn handed_out(manager: &WalletManager) -> Vec<(String, Option<u32>)> {
    let bundle = manager
        .export_backup(&BackupOptions::default(), BACKUP_PASSWORD)
        .await
        .unwrap();
    backup::open(
        &backup::decode_source(&bundle.data).unwrap(),
        BACKUP_PASSWORD,
    )
    .unwrap()
    .wallets
    .into_iter()
    .map(|w| (w.name, w.last_receive_index))
    .collect()
}

/// The device that restores may watch a wallet of the backup already: it
/// is skipped, never offered, and still brought up to the addresses the
/// other device handed out, never back below its own. Of two copies of
/// one wallet in a backup, the one that went further counts.
#[tokio::test]
async fn a_watched_wallet_catches_up_with_the_backup_and_never_goes_back() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, text, _) = watched_and_further_backup(dir.path()).await;
    let moves = async || -> Vec<(String, Option<u32>)> {
        manager
            .preview_backup(&text, BACKUP_PASSWORD)
            .await
            .unwrap()
            .wallets
            .into_iter()
            .map(|wallet| (wallet.name, wallet.last_receive_index))
            .collect()
    };
    let behind_at = |last| [("Behind".to_owned(), last), ("Behind".to_owned(), last)];
    let others = [("Ahead".to_owned(), None), ("Other".to_owned(), None)];
    // Both copies say where the wallet will stand, not what each holds.
    assert_eq!(moves().await, [behind_at(Some(9)), others.clone()].concat());

    let only_other = ImportChoices {
        indexes: Some(vec![3]),
        ..ImportChoices::default()
    };
    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &only_other)
        .await
        .unwrap();
    assert_eq!(report.added.len(), 1);
    assert_eq!(report.skipped, 3);
    let caught_up: Vec<(&str, u32)> = report
        .caught_up
        .iter()
        .map(|wallet| (wallet.name.as_str(), wallet.last_receive_index))
        .collect();
    assert_eq!(caught_up, [("Behind", 9)], "what the preview announced");

    // Restored once more, the backup moves nothing, and says so.
    assert_eq!(moves().await, [behind_at(None), others].concat());
    let again = manager
        .import_backup(&text, BACKUP_PASSWORD, &only_other)
        .await
        .unwrap();
    assert!(again.caught_up.is_empty(), "{:?}", again.caught_up);

    // As far as each wallet went, read back from a fresh open of the vault.
    drop(manager);
    let manager = crate::manager::tests::support::manager(dir.path().join("vault").as_path()).await;
    assert_eq!(
        handed_out(&manager).await,
        vec![
            ("Behind".to_owned(), Some(9)),
            ("Ahead".to_owned(), Some(30)),
            ("Other".to_owned(), None),
        ]
    );
}

/// Asked for no wallet at all, as when every one of the backup is
/// watched already, a restore still brings them up to the backup, adds
/// none, and changes nothing else they hold here.
#[tokio::test]
async fn a_restore_of_no_wallet_still_catches_the_watched_ones_up() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, text, behind) = watched_and_further_backup(dir.path()).await;
    manager
        .rename_wallet(&behind, "Renamed here")
        .await
        .unwrap();
    let before = manager.list_wallets(None).await;
    let settings = async || serde_json::to_value(manager.settings().await).unwrap();
    let settings_before = settings().await;

    let report = manager
        .import_backup(
            &text,
            BACKUP_PASSWORD,
            &ImportChoices {
                indexes: Some(vec![]),
                ..ImportChoices::default()
            },
        )
        .await
        .unwrap();

    assert!(report.added.is_empty(), "{:?}", report.added);
    assert!(!report.settings_applied);
    let caught_up: Vec<(&str, u32)> = report
        .caught_up
        .iter()
        .map(|wallet| (wallet.name.as_str(), wallet.last_receive_index))
        .collect();
    assert_eq!(caught_up, [("Renamed here", 9)]);
    assert_eq!(manager.list_wallets(None).await, before);
    assert_eq!(settings().await, settings_before);
    assert_eq!(
        handed_out(&manager).await,
        [
            ("Renamed here".to_owned(), Some(9)),
            ("Ahead".to_owned(), Some(30)),
        ]
    );
}

/// A restore whose save fails catches nothing up: the watched wallet
/// offers the addresses it offered before, in this session and the next.
#[tokio::test]
async fn a_failed_restore_leaves_a_watched_wallet_where_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, text, behind) = watched_and_further_backup(dir.path()).await;
    manager.state.lock().await.vault.fail_saves(true);
    manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap_err();
    let first_unrevealed = |entries: Vec<crate::wallet::snapshot::AddressEntry>| {
        entries.into_iter().find(|e| !e.revealed).map(|e| e.index)
    };
    assert_eq!(
        first_unrevealed(manager.receive_addresses(&behind, 10).await.unwrap()),
        Some(3)
    );
    manager.state.lock().await.vault.fail_saves(false);
    drop(manager);
    let manager = crate::manager::tests::support::manager(dir.path().join("vault").as_path()).await;
    assert_eq!(
        first_unrevealed(manager.receive_addresses(&behind, 10).await.unwrap()),
        Some(3)
    );
}

/// A backup that says nothing of the addresses handed out, as one
/// written before the field, restores the wallet from its first
/// address; one that claims an index past any real use reveals no
/// further than the bound.
#[tokio::test]
async fn a_restore_reveals_nothing_unsaid_and_never_past_the_bound() {
    let unsaid = signet_wallet("Unsaid", 0);
    let mut huge = signet_wallet("Huge", 1);
    huge.last_receive_index = Some(u32::MAX);
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: vec![unsaid, huge],
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    let unsaid = manager
        .receive_addresses(&report.added[0].id, 1)
        .await
        .unwrap();
    assert_eq!(
        unsaid.iter().find(|e| !e.revealed).map(|e| e.index),
        Some(0),
        "{unsaid:?}"
    );
    // How far each wallet went, as a backup of this vault says it.
    let bundle = manager
        .export_backup(&BackupOptions::default(), BACKUP_PASSWORD)
        .await
        .unwrap();
    let again = backup::open(
        &backup::decode_source(&bundle.data).unwrap(),
        BACKUP_PASSWORD,
    )
    .unwrap();
    let went: Vec<(&str, Option<u32>)> = again
        .wallets
        .iter()
        .map(|w| (w.name.as_str(), w.last_receive_index))
        .collect();
    assert_eq!(
        went,
        vec![
            ("Unsaid", Some(0)),
            ("Huge", Some(MAX_RESTORED_RECEIVE_INDEX))
        ]
    );
}

/// What the backup says each wallet handed out is told before the
/// restore, within what the restore reveals: so much for one wallet, so
/// much for all of them, whatever a crafted backup claims, and the one
/// address of a descriptor that has no other.
#[tokio::test]
async fn the_preview_says_how_far_each_wallet_starts_and_all_of_them_stay_bounded() {
    let claims = |name: &str, branch: u32, last: Option<u32>| BackupWallet {
        last_receive_index: last,
        ..signet_wallet(name, branch)
    };
    let mut fixed = claims("Fixed", 0, Some(4));
    fixed.kind = WalletKind::Descriptors {
        external: format!("wpkh({TPUB}/0/7)"),
        internal: None,
        script: crate::input::ScriptKind::Segwit,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let starts = async |wallets: Vec<BackupWallet>| -> Vec<Option<u32>> {
        let payload = BackupPayload {
            version: BACKUP_VERSION,
            created_at: 1_756_000_000,
            wallets,
            backends: None,
            electrum_certs: None,
            gap_limit: None,
            timelock_alerts: None,
        };
        let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
        let preview = manager
            .preview_backup(&text, BACKUP_PASSWORD)
            .await
            .unwrap();
        preview
            .wallets
            .into_iter()
            .map(|wallet| wallet.last_receive_index)
            .collect()
    };
    let honest = vec![
        claims("Unsaid", 1, None),
        claims("Used", 2, Some(12)),
        fixed,
    ];
    assert_eq!(starts(honest).await, [None, Some(12), Some(0)]);

    let crafted: Vec<BackupWallet> = (1..=12)
        .map(|branch| claims("Huge", branch, Some(u32::MAX)))
        .collect();
    let starts = starts(crafted).await;
    let revealed: u32 = starts.iter().flatten().map(|last| last + 1).sum();
    assert_eq!(revealed, 100_000, "{starts:?}");
    assert_eq!(starts[0], Some(10_000));
    assert_eq!(starts[11], None);
}

/// Restoring settings may hand the wallets to a server the backup marks
/// as the person's own, or take a network out of Tor: the preview says
/// both before anything is applied. A network that never went through Tor
/// here leaves nothing, nor one that goes on through it.
#[tokio::test]
async fn the_preview_says_an_own_node_and_a_network_that_leaves_tor() {
    let over_tor = BackendConfig::Public {
        server: None,
        tor: true,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    for network in [Network::Mainnet, Network::Signet] {
        manager
            .set_backend(network, over_tor.clone())
            .await
            .unwrap();
    }
    let onion = "explorerzydxu5ecjrkwceayqybizmpjjznk5izmitf2modhcusuqlid.onion";
    let payload = settings_only(
        vec![
            (Network::Mainnet, electrum(&format!("tcp://{onion}:50001"))),
            (
                Network::Signet,
                BackendConfig::CustomElectrum {
                    url: "ssl://node.example:50002".to_owned(),
                    own_node: true,
                },
            ),
            (Network::Testnet4, electrum("ssl://node.example:50002")),
        ],
        Vec::new(),
    );
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    let said: Vec<(Network, bool, bool)> = preview
        .backends
        .iter()
        .map(|backend| (backend.network, backend.own_node, backend.leaves_tor))
        .collect();
    assert_eq!(
        said,
        [
            (Network::Mainnet, false, false),
            (Network::Signet, true, true),
            (Network::Testnet4, false, false),
        ]
    );
}

/// A backup carries addresses as the vault that wrote it held
/// them. One from before addresses were stored in canonical form
/// lands in that form, and one the settings screen would have
/// refused does not land at all: the preview does not promise it,
/// and the backend of that network stays as it was.
#[tokio::test]
async fn a_restored_backend_is_stored_canonical_or_left_out() {
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: Vec::new(),
        backends: Some(
            [
                (
                    Network::Mainnet,
                    BackendConfig::CustomEsplora {
                        url: "HTTPS://Esplora.Example.ORG./api/".to_owned(),
                        own_node: false,
                    },
                ),
                (
                    Network::Signet,
                    BackendConfig::CustomElectrum {
                        url: "tcp://x.onion:50001:extra".to_owned(),
                        own_node: false,
                    },
                ),
                (
                    Network::Testnet4,
                    BackendConfig::Public {
                        server: Some("mempool.emzy.de".to_owned()),
                        tor: false,
                    },
                ),
            ]
            .into_iter()
            .collect(),
        ),
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let kept = BackendConfig::CustomElectrum {
        url: "ssl://node.example.org:50002".to_owned(),
        own_node: false,
    };
    manager
        .set_backend(Network::Signet, kept.clone())
        .await
        .unwrap();
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());

    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert_eq!(
        preview.backends,
        vec![
            BackupBackendPreview {
                network: Network::Mainnet,
                backend: "esplora.example.org".to_owned(),
                cleartext: false,
                own_node: false,
                leaves_tor: false,
            },
            BackupBackendPreview {
                network: Network::Testnet4,
                backend: "mempool.emzy.de".to_owned(),
                cleartext: false,
                own_node: false,
                leaves_tor: false,
            },
        ]
    );

    let choices = ImportChoices {
        indexes: None,
        apply_settings: true,
    };
    manager
        .import_backup(&text, BACKUP_PASSWORD, &choices)
        .await
        .unwrap();
    let settings = manager.settings().await;
    assert_eq!(
        settings.backend_for(Network::Mainnet),
        BackendConfig::CustomEsplora {
            url: "https://esplora.example.org/api".to_owned(),
            own_node: false,
        }
    );
    assert_eq!(settings.backend_for(Network::Signet), kept);
    assert_eq!(
        settings.backend_for(Network::Testnet4),
        BackendConfig::Public {
            server: Some("mempool.emzy.de".to_owned()),
            tor: false,
        }
    );
}

/// The automatic public servers through Tor land where the settings
/// screen could set them, on a network whose operators publish onion
/// addresses, and nowhere else: a backup cannot store on regtest a
/// backend every sync there would fail with.
#[tokio::test]
async fn a_restored_backend_through_tor_lands_only_where_onions_exist() {
    let over_tor = BackendConfig::Public {
        server: None,
        tor: true,
    };
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: Vec::new(),
        backends: Some(
            [
                (Network::Signet, over_tor.clone()),
                (Network::Regtest, over_tor.clone()),
            ]
            .into_iter()
            .collect(),
        ),
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let choices = ImportChoices {
        indexes: None,
        apply_settings: true,
    };
    manager
        .import_backup(&text, BACKUP_PASSWORD, &choices)
        .await
        .unwrap();
    let settings = manager.settings().await;
    assert_eq!(settings.backend_for(Network::Signet), over_tor);
    assert_eq!(
        settings.backend_for(Network::Regtest),
        BackendConfig::default()
    );
}

#[tokio::test]
async fn backup_restores_wallets_in_a_fresh_vault() {
    let source_dir = tempfile::tempdir().unwrap();
    let (source, cold, watch) = seeded(source_dir.path()).await;
    source.set_gap_limit(50).await.unwrap();
    let esplora = BackendConfig::CustomEsplora {
        url: "https://esplora.example.org/api".to_owned(),
        own_node: false,
    };
    source
        .set_backend(Network::Signet, esplora.clone())
        .await
        .unwrap();
    source
        .trust_certificate("ssl://electrum.example.org:50002", &fingerprint("AB"))
        .await
        .unwrap();

    let options = BackupOptions {
        wallet_ids: None,
        include_settings: true,
    };
    let bundle = source
        .export_backup(&options, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert_eq!(bundle.wallet_count, 2);
    let file = data_encoding::BASE64
        .decode(bundle.data.as_bytes())
        .unwrap();
    assert_eq!(bundle.size_bytes as usize, file.len());
    assert!(bundle.frames.len() > 1);

    let target_dir = tempfile::tempdir().unwrap();
    let target = manager(target_dir.path()).await;
    let preview = target
        .preview_backup(&bundle.data, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert!(preview.has_settings);
    assert_eq!(preview.wallets.len(), 2);
    assert!(preview.wallets.iter().all(|w| !w.already_watched));
    assert_eq!(preview.wallets[0].name, "Cold");
    assert_eq!(preview.wallets[1].index, 1);

    // Wallets only: the settings stay as they were.
    let wallets_only = ImportChoices {
        indexes: None,
        apply_settings: false,
    };
    let report = target
        .import_backup(&bundle.data, BACKUP_PASSWORD, &wallets_only)
        .await
        .unwrap();
    assert_eq!(report.added.len(), 2);
    assert_eq!(report.skipped, 0);
    assert!(!report.settings_applied);
    let settings = target.settings().await;
    assert_eq!(settings.gap_limit, 20);
    assert_eq!(
        settings.backend_for(Network::Signet),
        BackendConfig::default()
    );

    let restored = target.list_wallets(None).await;
    let identity = |m: &WalletMeta| (m.name.clone(), m.network, m.kind.clone());
    assert_eq!(
        restored.iter().map(identity).collect::<Vec<_>>(),
        vec![identity(&cold), identity(&watch)]
    );
    assert_ne!(restored[0].id, cold.id, "a restored wallet gets its own id");
    assert_eq!(restored[0].recognized_as, RecognizedKind::DescriptorPair);
    assert_eq!(restored[1].recognized_as, RecognizedKind::Address);
    assert_eq!(
        target.receive_addresses(&restored[0].id, 0).await.unwrap()[0].address,
        source.receive_addresses(&cold.id, 0).await.unwrap()[0].address,
        "the restored engine derives the source's addresses"
    );

    // A second pass finds everything already there.
    let preview = target
        .preview_backup(&bundle.data, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert!(preview.wallets.iter().all(|w| w.already_watched));
    let report = target
        .import_backup(&bundle.data, BACKUP_PASSWORD, &wallets_only)
        .await
        .unwrap();
    assert!(report.added.is_empty());
    assert_eq!(report.skipped, 2);

    // Settings when asked; an acceptance made here is never replaced.
    target
        .trust_certificate("ssl://electrum.example.org:50002", &fingerprint("CD"))
        .await
        .unwrap();
    let with_settings = ImportChoices {
        indexes: None,
        apply_settings: true,
    };
    let report = target
        .import_backup(&bundle.data, BACKUP_PASSWORD, &with_settings)
        .await
        .unwrap();
    assert!(report.settings_applied);
    let settings = target.settings().await;
    assert_eq!(settings.gap_limit, 50);
    assert_eq!(settings.backend_for(Network::Signet), esplora);
    assert_eq!(
        settings.electrum_certs.values().collect::<Vec<_>>(),
        vec![&fingerprint("CD")]
    );

    // Everything survived on disk.
    drop(target);
    let target = WalletManager::open(target_dir.path(), key()).unwrap();
    assert_eq!(target.list_wallets(None).await.len(), 2);
    assert_eq!(target.settings().await.gap_limit, 50);
}

/// A wallet's chosen icon comes back with it on the other device; one
/// left generic stays generic.
#[tokio::test]
async fn backup_carries_the_icon_chosen() {
    let source_dir = tempfile::tempdir().unwrap();
    let (source, cold, _watch) = seeded(source_dir.path()).await;
    source
        .set_wallet_icon(&cold.id, WalletIcon::Snowflake)
        .await
        .unwrap();
    let options = BackupOptions {
        wallet_ids: None,
        include_settings: false,
    };
    let bundle = source
        .export_backup(&options, BACKUP_PASSWORD)
        .await
        .unwrap();

    let target_dir = tempfile::tempdir().unwrap();
    let target = manager(target_dir.path()).await;
    let choices = ImportChoices {
        indexes: None,
        apply_settings: false,
    };
    target
        .import_backup(&bundle.data, BACKUP_PASSWORD, &choices)
        .await
        .unwrap();
    let icons = target
        .list_wallets(None)
        .await
        .iter()
        .map(|m| (m.name.clone(), m.icon))
        .collect::<Vec<_>>();
    assert_eq!(
        icons,
        vec![
            ("Cold".to_owned(), WalletIcon::Snowflake),
            ("Watch".to_owned(), WalletIcon::Wallet),
        ]
    );
}

#[tokio::test]
async fn backup_picks_wallets_on_both_sides() {
    let source_dir = tempfile::tempdir().unwrap();
    let (source, cold, _) = seeded(source_dir.path()).await;
    let only_cold = BackupOptions {
        wallet_ids: Some(vec![cold.id.clone()]),
        include_settings: false,
    };
    let bundle = source
        .export_backup(&only_cold, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert_eq!(bundle.wallet_count, 1);
    let unknown = BackupOptions {
        wallet_ids: Some(vec!["nope".to_owned()]),
        include_settings: false,
    };
    assert!(matches!(
        source.export_backup(&unknown, BACKUP_PASSWORD).await,
        Err(CoreError::WalletNotFound(_))
    ));

    let target_dir = tempfile::tempdir().unwrap();
    let target = manager(target_dir.path()).await;
    let preview = target
        .preview_backup(&bundle.data, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert!(!preview.has_settings);
    assert_eq!(preview.wallets.len(), 1);
    assert_eq!(preview.wallets[0].name, "Cold");

    // Both wallets in, one chosen: the other counts as skipped, and
    // there are no settings to apply.
    let full = source
        .export_backup(&BackupOptions::default(), BACKUP_PASSWORD)
        .await
        .unwrap();
    let second_only = ImportChoices {
        indexes: Some(vec![1, 1]),
        apply_settings: true,
    };
    let report = target
        .import_backup(&full.data, BACKUP_PASSWORD, &second_only)
        .await
        .unwrap();
    assert_eq!(report.added.len(), 1);
    assert_eq!(report.added[0].name, "Watch");
    assert_eq!(report.skipped, 1);
    assert!(!report.settings_applied);
    let out_of_range = ImportChoices {
        indexes: Some(vec![7]),
        apply_settings: false,
    };
    let error = target
        .import_backup(&full.data, BACKUP_PASSWORD, &out_of_range)
        .await
        .unwrap_err();
    assert!(
        matches!(error, CoreError::InvalidInput { kind: "backup", .. }),
        "{error}"
    );
}

/// The whole crossing, the way it actually happens: a desktop with
/// a few wallets shows the animated code, a phone reads it frame by
/// frame, and the phone already watches one of those wallets.
///
/// The wallet already there must come back as such and be skipped,
/// never added a second time — the vault would otherwise end up
/// with two records for one descriptor, syncing the same addresses
/// twice and counting the same coins twice.
#[tokio::test]
async fn a_scanned_backup_never_doubles_a_wallet_already_watched() {
    let source_dir = tempfile::tempdir().unwrap();
    let (source, _, _) = seeded(source_dir.path()).await;
    let bundle = source
        .export_backup(&BackupOptions::default(), BACKUP_PASSWORD)
        .await
        .unwrap();
    assert_eq!(bundle.wallet_count, 2);

    // The phone already watches the address, under a name of its
    // own and with its own id.
    let target_dir = tempfile::tempdir().unwrap();
    let target = manager(target_dir.path()).await;
    let mine = target
        .add_wallet(
            "Already here",
            &parse_input(ADDRESS).unwrap(),
            Network::Signet,
        )
        .await
        .unwrap();

    // The camera reads the loop one frame at a time, joining it
    // wherever it happens to be.
    let frames = &bundle.frames;
    let mut seen: Vec<String> = Vec::new();
    let start = frames.len() / 2;
    let text = loop {
        assert!(
            seen.len() < frames.len(),
            "one turn of the loop should be enough"
        );
        seen.push(frames[(start + seen.len()) % frames.len()].clone());
        let progress = crate::input::qr::assemble(&seen).unwrap();
        assert_eq!(progress.received as usize, seen.len());
        if let Some(text) = progress.text {
            assert!(progress.complete);
            break text;
        }
    };

    let preview = target.preview_backup(&text, BACKUP_PASSWORD).await.unwrap();
    let watched: Vec<_> = preview
        .wallets
        .iter()
        .map(|w| (w.name.as_str(), w.already_watched))
        .collect();
    assert_eq!(watched, vec![("Cold", false), ("Watch", true)]);

    // Restoring everything anyway: the one already here is counted
    // as skipped, and the name it carries on this device stands.
    let report = target
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    assert_eq!(report.added.len(), 1);
    assert_eq!(report.added[0].name, "Cold");
    assert_eq!(report.skipped, 1);

    let wallets = target.list_wallets(None).await;
    assert_eq!(wallets.len(), 2);
    assert_eq!(
        wallets.iter().filter(|w| w.kind == mine.kind).count(),
        1,
        "the address is watched once, not twice"
    );
    assert!(wallets.iter().any(|w| w.name == "Already here"));

    // And a second crossing changes nothing at all.
    let again = target
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    assert!(again.added.is_empty());
    assert_eq!(again.skipped, 2);
    assert_eq!(target.list_wallets(None).await.len(), 2);
}

/// A backup is a file anyone could have written: a wallet in it whose
/// key takes a hardened step, which miniscript panics on when asked
/// for an address, or whose descriptor nests past reason, is refused
/// in words. Asked for by index, it fails the restore, which leaves the
/// vault as it was; with every wallet, it is left out and named.
#[tokio::test]
async fn a_backup_wallet_the_parser_would_refuse_is_left_out() {
    let tpub = "tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks";
    let wallet = |external: String| BackupWallet {
        name: "Handed over".to_owned(),
        network: Network::Signet,
        kind: WalletKind::Descriptors {
            external,
            internal: None,
            script: crate::input::ScriptKind::Segwit,
        },
        gap_limit: 20,
        labels: Default::default(),
        created_at: 1_755_000_000,
        live_pinned: false,
        timelock_alerts: Default::default(),
        icon: WalletIcon::default(),
        last_receive_index: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    for (external, refusal) in [
        (
            format!("wpkh([9a6a2580/84'/1'/0']{tpub}/0h/*)"),
            "key origin",
        ),
        (format!("wpkh({tpub}/0/*h)"), "key origin"),
        (
            format!("{}{tpub}/0/*{}", "sh(".repeat(150), ")".repeat(150)),
            "nests deeper",
        ),
    ] {
        let payload = BackupPayload {
            version: BACKUP_VERSION,
            created_at: 1_756_000_000,
            wallets: vec![wallet(format!("wpkh({tpub}/0/*)")), wallet(external)],
            backends: None,
            electrum_certs: None,
            gap_limit: None,
            timelock_alerts: None,
        };
        let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
        let preview = manager
            .preview_backup(&text, BACKUP_PASSWORD)
            .await
            .unwrap();
        assert_eq!(preview.wallets.len(), 2);
        assert!(
            preview.wallets[1]
                .refused
                .as_deref()
                .is_some_and(|reason| reason.contains(refusal)),
            "{:?}",
            preview.wallets[1].refused
        );
        // Asked for by index, it fails the restore.
        let only = ImportChoices {
            indexes: Some(vec![1]),
            apply_settings: false,
        };
        let error = manager
            .import_backup(&text, BACKUP_PASSWORD, &only)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, CoreError::Descriptor(detail) if detail.contains(refusal)),
            "{error}"
        );
        assert!(manager.list_wallets(None).await.is_empty());
        // With every wallet, it is left out, named, and the other comes in.
        let report = manager
            .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
            .await
            .unwrap();
        assert_eq!(report.added.len(), 1);
        assert_eq!(report.refused.len(), 1);
        assert!(report.refused[0].reason.contains(refusal));
        for wallet in manager.list_wallets(None).await {
            manager.remove_wallet(&wallet.id).await.unwrap();
        }
    }
}

/// A backup may hold an address adding refuses, one no key holds: a
/// witness program of a later version, or the keyless anchor. An earlier
/// version restored it. It is named, and the others come in.
#[tokio::test]
async fn an_address_no_key_holds_is_left_out_of_a_restore() {
    use bdk_wallet::bitcoin::{Address, ScriptBuf};
    let address = |script: &str| {
        let script = ScriptBuf::from_hex(script).unwrap();
        Address::from_script(&script, bdk_wallet::bitcoin::Network::Signet)
            .unwrap()
            .to_string()
    };
    let wallet = |name: &str, address: String| BackupWallet {
        name: name.to_owned(),
        network: Network::Signet,
        kind: WalletKind::SingleAddress { address },
        gap_limit: 20,
        labels: Default::default(),
        created_at: 1_755_000_000,
        live_pinned: false,
        timelock_alerts: Default::default(),
        icon: WalletIcon::default(),
        last_receive_index: None,
    };
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: u64::MAX,
        wallets: vec![
            wallet(
                "Later version",
                address(&format!("5220{}", "ab".repeat(32))),
            ),
            wallet("Mine", ADDRESS.to_owned()),
            wallet("Anchor", address("51024e73")),
        ],
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    let refused: Vec<bool> = preview
        .wallets
        .iter()
        .map(|wallet| {
            wallet
                .refused
                .as_deref()
                .is_some_and(|reason| reason.contains("not tied to any key"))
        })
        .collect();
    assert_eq!(refused, [true, false, true]);
    // A date no calendar holds reads as the last one it does.
    assert_eq!(preview.created_at, 253_402_300_799);

    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    let named: Vec<&str> = report.refused.iter().map(|w| w.name.as_str()).collect();
    assert_eq!(named, ["Later version", "Anchor"]);
    let added: Vec<&str> = report.added.iter().map(|w| w.name.as_str()).collect();
    assert_eq!(added, ["Mine"]);
}

/// The addresses a restore brings a watched wallet up to may have been
/// paid long before: the sync that first reads them adds those payments
/// to the wallet and announces none. One that confirmed after the last
/// sync before the restore is news, there as anywhere, and so is any
/// other once they were read.
#[tokio::test]
async fn old_payments_a_restore_brings_in_are_not_announced() {
    use crate::manager::sync::Reach;
    use crate::testkit::{FakeElectrum, nowhere, transaction};
    use bdk_wallet::bitcoin::OutPoint;
    let dir = tempfile::tempdir().unwrap();
    let (manager, text, behind) = watched_and_further_backup(dir.path()).await;
    let server = FakeElectrum::start().await;
    manager
        .set_backend(Network::Signet, server.backend())
        .await
        .unwrap();
    let script = async |index: u32| {
        let mut state = manager.state.lock().await;
        ensure_engine(&mut state, &behind)
            .unwrap()
            .peek_address(KeychainKind::External, index)
            .script_pubkey()
            .to_hex_string()
    };
    let pay = async |n: u8, index: u32, height: i64| {
        let script = script(index).await;
        let from = transaction(&[nowhere(n, 0)], &[(&script, 20_000)]);
        let tx = transaction(
            &[OutPoint::new(from.compute_txid(), 0)],
            &[(&script, 10_000)],
        );
        server.add_tx(&from);
        server.add_tx(&tx);
        server.set_history(&script, &[(tx.compute_txid(), height)]);
        tx.compute_txid().to_string()
    };
    let synced = async || {
        let report = manager.sync_wallet(&behind).await.unwrap();
        let told = manager.claim_announcements(&report).await.unwrap();
        let told: Vec<String> = told.into_iter().map(|tx| tx.txid).collect();
        (report.new_txs.len(), told)
    };
    assert_eq!(synced().await, (0, vec![]));

    // Paid while the other device handed them out: past the addresses
    // this one looks at, so no sync here saw them.
    manager.set_gap_limit(1).await.unwrap();
    pay(1, 7, 60).await;
    pay(2, 8, 100).await;
    let only_other = ImportChoices {
        indexes: Some(vec![3]),
        ..ImportChoices::default()
    };
    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &only_other)
        .await
        .unwrap();
    assert_eq!(report.caught_up.len(), 1);
    // The app may close before the sync that reads them.
    let vault = dir.path().join("vault");
    server.state.lock().unwrap().height = 101;
    let since = pay(3, 9, 101).await;
    let seventh = script(7).await;
    drop(manager);
    let manager = crate::manager::tests::support::manager(&vault).await;
    let first = manager.sync_wallet(&behind).await.unwrap();
    assert_eq!(first.new_txs.len(), 3, "all three are in the wallet");
    let told = manager.claim_announcements(&first).await.unwrap();
    let told: Vec<&str> = told.iter().map(|tx| tx.txid.as_str()).collect();
    assert_eq!(told, [since.as_str()]);

    // Read once: from then on an old payment is one a server kept back.
    // The sync the live watch asks for reads every address too, one of
    // what moved does not.
    let mark = async || {
        let state = manager.state.lock().await;
        find_record(&state.payload, &behind).unwrap().caught_up_at
    };
    assert_eq!(mark().await, None);
    let moved = Reach::Scripts(vec![
        bdk_wallet::bitcoin::ScriptBuf::from_hex(&seventh).unwrap(),
    ]);
    for (reach, left) in [(moved, Some(100)), (Reach::Checked, None)] {
        find_record_mut(&mut manager.state.lock().await.payload, &behind)
            .unwrap()
            .caught_up_at = Some(100);
        manager
            .sync_wallet_read(&behind, reach, None, &Default::default())
            .await
            .unwrap();
        assert_eq!(mark().await, left);
    }
}

#[tokio::test]
async fn backup_needs_its_password_and_scans_as_a_qr() {
    let source_dir = tempfile::tempdir().unwrap();
    let (source, _, _) = seeded(source_dir.path()).await;
    let error = source
        .export_backup(&BackupOptions::default(), "short")
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            CoreError::InvalidInput {
                kind: "backup password",
                ..
            }
        ),
        "{error}"
    );
    let bundle = source
        .export_backup(&BackupOptions::default(), BACKUP_PASSWORD)
        .await
        .unwrap();

    let target_dir = tempfile::tempdir().unwrap();
    let target = manager(target_dir.path()).await;
    let wrong = target
        .preview_backup(&bundle.data, "not the password")
        .await
        .unwrap_err();
    assert!(
        matches!(
            wrong,
            CoreError::Vault(crate::error::VaultError::WrongKeyOrCorrupted)
        ),
        "{wrong}"
    );
    assert_eq!(wrong.code(), crate::error::ErrorCode::WrongKey);
    // Too short to have sealed any backup: wrong, and said as such by
    // both calls, never as the rule a new backup's password follows.
    for short in [
        target
            .preview_backup(&bundle.data, "short")
            .await
            .unwrap_err(),
        target
            .import_backup(&bundle.data, "short", &ImportChoices::default())
            .await
            .unwrap_err(),
    ] {
        assert_eq!(short.code(), crate::error::ErrorCode::WrongKey, "{short}");
    }
    // Neither call takes a file that is not a backup for a password
    // that is wrong.
    for refused in [
        target
            .preview_backup("not a backup", BACKUP_PASSWORD)
            .await
            .unwrap_err(),
        target
            .import_backup("not a backup", BACKUP_PASSWORD, &ImportChoices::default())
            .await
            .unwrap_err(),
    ] {
        assert!(
            matches!(refused, CoreError::UnreadableBackup(_)),
            "{refused}"
        );
        assert_eq!(refused.code(), crate::error::ErrorCode::UnreadableBackup);
    }

    // The frames a camera sees assemble into the text the restore
    // accepts, and the wallet import refuses by name.
    let scanned = crate::input::qr::assemble(&bundle.frames).unwrap();
    assert!(scanned.complete);
    let text = scanned.text.unwrap();
    assert!(text.starts_with(crate::backup::BACKUP_PREFIX));
    let report = target
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    assert_eq!(report.added.len(), 2);
    assert!(matches!(
        parse_input(&text),
        Err(CoreError::InvalidInput { kind: "backup", .. })
    ));
}

/// A backup pairing the receive descriptor of one wallet with the
/// change descriptor of another, which no export makes: the policy
/// page would vouch for the first while change went to the second. The
/// preview marks it, and says why; a restore that asks for it anyway
/// refuses it, naming it, and leaves the vault as it was, while the
/// other wallets of the backup restore; the same pair handed back as a
/// parsed input is refused alike.
#[tokio::test]
async fn a_backup_pairing_two_wallets_is_not_restored() {
    const XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    const XPUB_B: &str = "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw";
    let kind = WalletKind::Descriptors {
        external: format!("wpkh({XPUB}/0/*)"),
        internal: Some(format!("wpkh({XPUB_B}/1/*)")),
        script: crate::input::ScriptKind::Segwit,
    };
    let wallet = |name: &str, kind: WalletKind| BackupWallet {
        name: name.to_owned(),
        network: Network::Mainnet,
        kind,
        gap_limit: 20,
        labels: Default::default(),
        created_at: 1_755_000_000,
        live_pinned: false,
        timelock_alerts: Default::default(),
        icon: WalletIcon::default(),
        last_receive_index: None,
    };
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: vec![
            wallet("Handed over", kind.clone()),
            wallet(
                "Own",
                WalletKind::Descriptors {
                    external: format!("wpkh({XPUB_B}/0/*)"),
                    internal: Some(format!("wpkh({XPUB_B}/1/*)")),
                    script: crate::input::ScriptKind::Segwit,
                },
            ),
        ],
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    let refused: Vec<Option<&str>> = preview
        .wallets
        .iter()
        .map(|wallet| wallet.refused.as_deref())
        .collect();
    assert!(
        matches!(refused[..], [Some(reason), None] if reason.contains("another wallet")),
        "{refused:?}"
    );

    // Asked for by index, it fails the restore, named.
    let only = ImportChoices {
        indexes: Some(vec![0]),
        apply_settings: false,
    };
    let error = manager
        .import_backup(&text, BACKUP_PASSWORD, &only)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, CoreError::Descriptor(detail)
            if detail.starts_with("\"Handed over\" cannot be restored") && detail.contains("another wallet")),
        "{error}"
    );
    assert!(manager.list_wallets(None).await.is_empty());

    // Every wallet: it is left out, named, the other restored.
    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    assert_eq!(report.added.len(), 1);
    assert_eq!(report.added[0].name, "Own");
    assert_eq!(report.skipped, 0);
    assert_eq!(report.refused.len(), 1);
    assert_eq!(
        (report.refused[0].index, report.refused[0].name.as_str()),
        (0, "Handed over")
    );
    assert!(report.refused[0].reason.contains("another wallet"));
    let restored = manager.list_wallets(None).await;
    assert_eq!(restored.len(), 1);

    // Watched already, it is that and nothing else in the preview.
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert!(preview.wallets[1].already_watched);
    assert_eq!(preview.wallets[1].refused, None);
    manager.remove_wallet(&restored[0].id).await.unwrap();

    // The same material as an input the app hands back.
    let WalletKind::Descriptors {
        external, internal, ..
    } = kind
    else {
        unreachable!()
    };
    let mut parsed = parse_input(&format!("wpkh({XPUB}/<0;1>/*)")).unwrap();
    parsed.payload = crate::input::ParsedPayload::Descriptors {
        external,
        internal,
        script: crate::input::ScriptKind::Segwit,
    };
    let error = manager
        .add_wallet("Handed over", &parsed, Network::Mainnet)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, CoreError::Descriptor(detail) if detail.contains("another wallet")),
        "{error}"
    );
    assert!(manager.list_wallets(None).await.is_empty());
}

/// The same with a change descriptor whose policy does not lift, a raw
/// hash beside a key of someone else, next to a receive descriptor that
/// does: still another wallet, refused, not let through as unreadable.
#[tokio::test]
async fn a_backup_hiding_another_wallet_in_a_raw_hash_is_not_restored() {
    const XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    const XPUB_B: &str = "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw";
    const XPUB_C: &str = "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ";
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: vec![BackupWallet {
            name: "Vault".to_owned(),
            network: Network::Mainnet,
            kind: WalletKind::Descriptors {
                external: format!("wsh(multi(2,{XPUB}/0/*,{XPUB_B}/0/*))"),
                internal: Some(format!(
                    "wsh(or_d(pk({XPUB_C}/1/*),c:expr_raw_pkh(1234567890123456789012345678901234567890)))"
                )),
                script: crate::input::ScriptKind::WitnessScript,
            },
            gap_limit: 20,
            labels: Default::default(),
            created_at: 1_755_000_000,
            live_pinned: false,
            timelock_alerts: Default::default(),
            icon: WalletIcon::default(),
            last_receive_index: None,
        }],
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert!(
        preview.wallets[0]
            .refused
            .as_deref()
            .is_some_and(|reason| reason.contains("another wallet")),
        "{:?}",
        preview.wallets[0].refused
    );
    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    assert!(report.added.is_empty());
    assert_eq!(report.refused[0].name, "Vault");
    assert!(manager.list_wallets(None).await.is_empty());
}

/// A certificate in a backup is restored only for an Electrum server the
/// settings reach without anyone typing it: one a backend of the same
/// backup names, among those the restore applies, or a public server of
/// the catalogue that signs its own certificate. A pin for any other
/// host would wait in the vault for the day that host is typed in. The
/// preview promises the same hosts the restore pins.
#[tokio::test]
async fn a_backup_pins_only_the_servers_its_backends_name() {
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: Vec::new(),
        backends: Some(
            [
                (
                    Network::Signet,
                    BackendConfig::CustomElectrum {
                        url: "ssl://Node.Example.org.:50002".to_owned(),
                        own_node: false,
                    },
                ),
                (
                    Network::Mainnet,
                    BackendConfig::CustomEsplora {
                        url: "https://esplora.example.org/api".to_owned(),
                        own_node: false,
                    },
                ),
                // An address the settings screen would refuse: the
                // restore leaves this backend out, and its pin with it.
                (
                    Network::Testnet4,
                    BackendConfig::CustomElectrum {
                        url: "tcp://bad.example.org:50001:50002".to_owned(),
                        own_node: false,
                    },
                ),
            ]
            .into_iter()
            .collect(),
        ),
        electrum_certs: Some(
            [
                ("node.example.org:50002".to_owned(), fingerprint("aa")),
                // Pinned once, its backend gone since.
                ("old.example.org:50002".to_owned(), fingerprint("BB")),
                // The host of the Esplora backend: no Electrum there.
                ("esplora.example.org:50002".to_owned(), fingerprint("CC")),
                ("bad.example.org:50001".to_owned(), fingerprint("DD")),
                ("bad.example.org:50002".to_owned(), fingerprint("DD")),
                // A server of the catalogue that signs its own
                // certificate, accepted once, its network on its default.
                ("electrum.emzy.de:50002".to_owned(), fingerprint("EE")),
            ]
            .into_iter()
            .collect(),
        ),
        gap_limit: None,
        timelock_alerts: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert_eq!(
        preview.electrum_hosts,
        vec![
            "electrum.emzy.de:50002".to_owned(),
            "node.example.org:50002".to_owned()
        ]
    );

    let choices = ImportChoices {
        indexes: None,
        apply_settings: true,
    };
    manager
        .import_backup(&text, BACKUP_PASSWORD, &choices)
        .await
        .unwrap();
    assert_eq!(
        manager.settings().await.electrum_certs,
        [
            ("electrum.emzy.de:50002".to_owned(), fingerprint("EE")),
            ("node.example.org:50002".to_owned(), fingerprint("AA"))
        ]
        .into_iter()
        .collect()
    );
}

/// A wallet without a name is refused like one whose material is: the
/// preview says so, a restore of every wallet leaves it out, named by
/// its position, and restores the others; asked for by index, it fails
/// the restore.
#[tokio::test]
async fn a_backup_wallet_without_a_name_is_left_out() {
    let tpub = "tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks";
    let wallet = |name: &str, branch: u32| BackupWallet {
        name: name.to_owned(),
        network: Network::Signet,
        kind: WalletKind::Descriptors {
            external: format!("wpkh({tpub}/{branch}/*)"),
            internal: None,
            script: crate::input::ScriptKind::Segwit,
        },
        gap_limit: 20,
        labels: Default::default(),
        created_at: 1_755_000_000,
        live_pinned: false,
        timelock_alerts: Default::default(),
        icon: WalletIcon::default(),
        last_receive_index: None,
    };
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: vec![wallet("  ", 0), wallet("Named", 1)],
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert!(
        preview.wallets[0]
            .refused
            .as_deref()
            .is_some_and(|reason| reason.contains("needs a name"))
    );
    assert_eq!(preview.wallets[1].refused, None);

    let only = ImportChoices {
        indexes: Some(vec![0]),
        apply_settings: false,
    };
    let error = manager
        .import_backup(&text, BACKUP_PASSWORD, &only)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Wallet 1 of the backup cannot be restored"),
        "{error}"
    );
    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    assert_eq!(report.added.len(), 1);
    assert_eq!(report.added[0].name, "Named");
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.refused[0].index, 0);
    assert_eq!(report.refused[0].name, "Wallet 1 of the backup");
}

/// An earlier version took a name made only of characters a name no
/// longer keeps. The wallet comes back, named by its place in the
/// backup, and the preview shows that name.
#[tokio::test]
async fn a_name_nothing_is_left_of_does_not_lose_the_wallet() {
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: vec![signet_wallet("Named", 0), signet_wallet("\u{202E}", 1)],
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert_eq!(preview.wallets[1].name, "Wallet 2");
    assert_eq!(preview.wallets[1].refused, None);

    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    let added: Vec<&str> = report.added.iter().map(|w| w.name.as_str()).collect();
    assert_eq!(added, ["Named", "Wallet 2"]);
    assert!(report.refused.is_empty());
}

/// A pair whose change branch derives the receive branch's addresses
/// under another spelling, a key origin added or the keys of a
/// `sortedmulti` in another order, reads as one wallet on two branches,
/// and only the engine refuses it, on the first address of each; a
/// change that is one receive address is refused before it. The preview
/// refuses each as the restore does, a later copy with it, in the same
/// words: nothing the person confirms is refused after.
#[tokio::test]
async fn the_preview_refuses_a_pair_the_engine_finds_the_same() {
    let pair = |name: &str, external: String, internal: String| {
        let mut wallet = signet_wallet(name, 0);
        let script = if external.starts_with("wsh(") {
            crate::input::ScriptKind::WitnessScript
        } else {
            crate::input::ScriptKind::Segwit
        };
        wallet.kind = WalletKind::Descriptors {
            external,
            internal: Some(internal),
            script,
        };
        wallet
    };
    let origin = pair(
        "Origin added",
        format!("wpkh({TPUB}/0/*)"),
        format!("wpkh([d34db33f/84h/1h/0h]{TPUB}/0/*)"),
    );
    let mut copy = origin.clone();
    copy.name = "Copy".to_owned();
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: vec![
            origin,
            pair(
                "Keys swapped",
                format!("wsh(sortedmulti(1,{TPUB}/0/*,{TPUB}/1/*))"),
                format!("wsh(sortedmulti(1,{TPUB}/1/*,{TPUB}/0/*))"),
            ),
            pair(
                "Receive address",
                format!("wpkh({TPUB}/0/*)"),
                format!("wpkh({TPUB}/0/1)"),
            ),
            signet_wallet("Fine", 3),
            copy,
        ],
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    let reasons: Vec<Option<String>> = preview.wallets.iter().map(|w| w.refused.clone()).collect();
    let same = Some(SAME_ADDRESSES.to_owned());
    let fixed = Some(RECEIVE_ADDRESS.to_owned());
    assert_eq!(
        reasons,
        vec![same.clone(), same.clone(), fixed, None, same.clone()]
    );
    assert!(preview.wallets.iter().all(|w| !w.already_watched));

    // Asked for by index beside a fine one, it fails the restore, named,
    // and nothing is restored: what was asked for is not done in part.
    let asked = ImportChoices {
        indexes: Some(vec![0, 3]),
        apply_settings: false,
    };
    let error = manager
        .import_backup(&text, BACKUP_PASSWORD, &asked)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("descriptor error: \"Origin added\" cannot be restored"),
        "{error}"
    );
    assert!(manager.list_wallets(None).await.is_empty());

    // Every wallet: the four are left out in those words, the fine one
    // restored.
    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    assert_eq!(report.added.len(), 1);
    assert_eq!(report.added[0].name, "Fine");
    assert_eq!(report.skipped, 0);
    let left_out: Vec<_> = report
        .refused
        .iter()
        .map(|r| (r.index, r.reason.clone()))
        .collect();
    let reason = SAME_ADDRESSES.to_owned();
    assert_eq!(
        left_out,
        vec![
            (0, reason.clone()),
            (1, reason.clone()),
            (2, RECEIVE_ADDRESS.to_owned()),
            (4, reason)
        ]
    );
}

/// A backup holding a key too deep to derive its addresses, written by
/// hand: the preview refuses it in words and the restore leaves it out,
/// where building its engine used to panic.
#[tokio::test]
async fn a_backup_key_too_deep_is_refused_not_a_panic() {
    let mut data = bdk_wallet::bitcoin::base58::decode_check(TPUB).unwrap();
    data[4] = 255;
    let deep = bdk_wallet::bitcoin::base58::encode_check(&data);
    let mut wallet = signet_wallet("Too deep", 0);
    wallet.kind = WalletKind::Descriptors {
        external: format!("wpkh({deep}/0/*)"),
        internal: Some(format!("wpkh({deep}/1/*)")),
        script: crate::input::ScriptKind::Segwit,
    };
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: vec![wallet, signet_wallet("Fine", 3)],
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    let reason = preview.wallets[0].refused.clone().unwrap_or_default();
    assert!(reason.contains("at depth 255"), "{reason}");
    assert_eq!(preview.wallets[1].refused, None);
    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    assert_eq!(report.added.len(), 1);
    assert_eq!(report.refused.len(), 1);
    assert!(report.refused[0].reason.contains("at depth 255"));
}

/// What a change that is the receive address at index 1 is refused with.
const RECEIVE_ADDRESS: &str = "descriptor error: the change descriptor is the receive address at \
                               index 1; change needs a path of its own";

/// What a pair the engine finds the same is refused with.
const SAME_ADDRESSES: &str = "descriptor error: the two descriptors begin with the same \
                              address; change needs a path of its own";

/// Only what is wrong with a wallet's own name or material leaves it
/// out of a restore of every wallet; anything else, an error of the
/// core or of the disk, fails the restore as it is.
#[test]
fn only_a_wallets_own_fault_leaves_it_out() {
    use super::is_refusal;
    assert!(is_refusal(&CoreError::Descriptor("unreadable".to_owned())));
    assert!(is_refusal(&CoreError::PrivateMaterialRejected));
    assert!(is_refusal(&CoreError::NetworkMismatch {
        expected: "signet".to_owned(),
        found: "mainnet".to_owned(),
    }));
    assert!(!is_refusal(&CoreError::Internal(
        "new wallet produced no initial change set".to_owned()
    )));
}

const TPUB: &str = "tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks";

fn signet_wallet(name: &str, branch: u32) -> BackupWallet {
    BackupWallet {
        name: name.to_owned(),
        network: Network::Signet,
        kind: WalletKind::Descriptors {
            external: format!("wpkh({TPUB}/{branch}/*)"),
            internal: None,
            script: crate::input::ScriptKind::Segwit,
        },
        gap_limit: 20,
        labels: Default::default(),
        created_at: 1_755_000_000,
        live_pinned: false,
        timelock_alerts: Default::default(),
        icon: WalletIcon::default(),
        last_receive_index: None,
    }
}

fn settings_only(
    backends: Vec<(Network, BackendConfig)>,
    certs: Vec<(&str, String)>,
) -> BackupPayload {
    BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: Vec::new(),
        backends: Some(backends.into_iter().collect()),
        electrum_certs: Some(
            certs
                .into_iter()
                .map(|(host, fingerprint)| (host.to_owned(), fingerprint))
                .collect(),
        ),
        gap_limit: None,
        timelock_alerts: None,
    }
}

fn electrum(url: &str) -> BackendConfig {
    BackendConfig::CustomElectrum {
        url: url.to_owned(),
        own_node: false,
    }
}

const APPLY: ImportChoices = ImportChoices {
    indexes: None,
    apply_settings: true,
};

/// Previews then restores `payload` on `manager`, settings applied, and
/// checks the preview promised exactly the pins the restore made.
async fn restore_pins(manager: &WalletManager, payload: &BackupPayload) -> Vec<String> {
    let before = manager.settings().await.electrum_certs;
    let text = data_encoding::BASE64.encode(&backup::seal(payload, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    manager
        .import_backup(&text, BACKUP_PASSWORD, &APPLY)
        .await
        .unwrap();
    let after = manager.settings().await.electrum_certs;
    let added: Vec<String> = after
        .keys()
        .filter(|host| before.get(*host) != after.get(*host))
        .cloned()
        .collect();
    assert_eq!(preview.electrum_hosts, added, "the preview promised these");
    added
}

/// A pin of the backup for the Electrum server the vault already uses,
/// on a network the restore leaves alone, is restored: that server is
/// reached without anyone typing it. Once the backup replaces that
/// network's backend, the server is no longer in service, and its pin
/// stays out.
#[tokio::test]
async fn a_backup_pins_the_server_the_vault_keeps_using() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    manager
        .set_backend(Network::Signet, electrum("ssl://mine.example.org:50002"))
        .await
        .unwrap();
    let kept = settings_only(
        vec![(Network::Mainnet, electrum("ssl://theirs.example.org:50002"))],
        vec![
            ("mine.example.org:50002", fingerprint("AA")),
            ("theirs.example.org:50002", fingerprint("BB")),
        ],
    );
    assert_eq!(
        restore_pins(&manager, &kept).await,
        vec![
            "mine.example.org:50002".to_owned(),
            "theirs.example.org:50002".to_owned()
        ]
    );

    let dir = tempfile::tempdir().unwrap();
    let manager = crate::manager::tests::support::manager(dir.path()).await;
    manager
        .set_backend(Network::Signet, electrum("ssl://mine.example.org:50002"))
        .await
        .unwrap();
    let replaced = settings_only(
        vec![(Network::Signet, electrum("ssl://theirs.example.org:50002"))],
        vec![
            ("mine.example.org:50002", fingerprint("AA")),
            ("theirs.example.org:50002", fingerprint("BB")),
        ],
    );
    assert_eq!(
        restore_pins(&manager, &replaced).await,
        vec!["theirs.example.org:50002".to_owned()]
    );
}

/// Two entries of a backup for one host under two spellings: when they
/// agree, the host is pinned once; when they do not, it is not pinned
/// at all, and the preview does not promise it.
#[tokio::test]
async fn two_spellings_of_one_host_pin_it_only_when_they_agree() {
    let backends = vec![(Network::Signet, electrum("ssl://node.example.org:50002"))];

    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let agree = settings_only(
        backends.clone(),
        vec![
            ("ssl://Node.Example.org.:50002", fingerprint("aa")),
            ("node.example.org:50002", fingerprint("AA")),
        ],
    );
    assert_eq!(
        restore_pins(&manager, &agree).await,
        vec!["node.example.org:50002".to_owned()]
    );
    assert_eq!(
        manager.settings().await.electrum_certs["node.example.org:50002"],
        fingerprint("AA")
    );

    let dir = tempfile::tempdir().unwrap();
    let manager = crate::manager::tests::support::manager(dir.path()).await;
    let disagree = settings_only(
        backends,
        vec![
            ("ssl://Node.Example.org.:50002", fingerprint("AA")),
            ("node.example.org:50002", fingerprint("BB")),
        ],
    );
    assert!(restore_pins(&manager, &disagree).await.is_empty());
    assert!(manager.settings().await.electrum_certs.is_empty());
}

/// A host the vault pins already keeps its own pin, whatever the
/// backup says, and the preview does not announce the backup's.
#[tokio::test]
async fn a_pin_already_in_the_vault_is_neither_replaced_nor_promised() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    manager
        .trust_certificate("ssl://node.example.org:50002", &fingerprint("AA"))
        .await
        .unwrap();
    let payload = settings_only(
        vec![(Network::Signet, electrum("ssl://node.example.org:50002"))],
        vec![("node.example.org:50002", fingerprint("BB"))],
    );
    assert!(restore_pins(&manager, &payload).await.is_empty());
    assert_eq!(
        manager.settings().await.electrum_certs["node.example.org:50002"],
        fingerprint("AA")
    );
}

/// A wallet is its material, however the text of it is written: a
/// backup that holds the vault's wallet with `h` for `'` and without its
/// checksum, or its address in capitals, restores no second one, and the
/// vault's wallet still catches up with the addresses that copy handed
/// out. Two copies of a new wallet written two ways restore once, as far
/// as the one that went further. A wallet that is really another, on
/// another branch, is restored. Adding a wallet the restore brought back
/// is refused as a duplicate, whichever way either was written.
#[tokio::test]
async fn a_wallet_written_another_way_is_restored_once() {
    let origin = "[9a6a2580/84'/1'/0']";
    let written = "[9a6a2580/84h/1h/0h]";
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    for input in [format!("wpkh({origin}{TPUB}/0/*)"), ADDRESS.to_owned()] {
        manager
            .add_wallet("Mine", &parse_input(&input).unwrap(), Network::Signet)
            .await
            .unwrap();
    }
    let descriptor = |name: &str, external: String, last: Option<u32>| BackupWallet {
        kind: WalletKind::Descriptors {
            external,
            internal: None,
            script: crate::input::ScriptKind::Segwit,
        },
        last_receive_index: last,
        ..signet_wallet(name, 0)
    };
    let address = BackupWallet {
        kind: WalletKind::SingleAddress {
            address: ADDRESS.to_uppercase(),
        },
        ..signet_wallet("Address in capitals", 0)
    };
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: vec![
            descriptor("Mine with h", format!("wpkh({written}{TPUB}/0/*)"), Some(6)),
            address,
            descriptor("New", format!("wpkh({origin}{TPUB}/1/*)"), None),
            descriptor("New with h", format!("wpkh({written}{TPUB}/1/*)"), Some(4)),
            descriptor("Other", format!("wpkh({written}{TPUB}/2/*)"), None),
        ],
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());

    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    let watched: Vec<_> = preview.wallets.iter().map(|w| w.already_watched).collect();
    assert_eq!(watched, vec![true, true, false, true, false]);
    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    let added: Vec<_> = report.added.iter().map(|w| w.name.as_str()).collect();
    assert_eq!(added, vec!["New", "Other"]);
    assert_eq!(report.skipped, 3);
    assert_eq!(
        handed_out(&manager).await,
        vec![
            ("Mine".to_owned(), Some(6)),
            ("Mine".to_owned(), None),
            ("New".to_owned(), Some(4)),
            ("Other".to_owned(), None),
        ]
    );

    let again = manager
        .add_wallet(
            "Again",
            &parse_input(&format!("wpkh({written}{TPUB}/1/*)")).unwrap(),
            Network::Signet,
        )
        .await;
    assert!(
        matches!(again, Err(CoreError::DuplicateWallet(ref name)) if name == "New"),
        "{again:?}"
    );
}

/// Two copies of one wallet in a backup come back as one: the preview
/// marks the second as watched, which is what the restore makes of it.
#[tokio::test]
async fn two_copies_of_a_wallet_in_a_backup_restore_once() {
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: vec![signet_wallet("First", 0), signet_wallet("Copy", 0)],
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    let watched: Vec<_> = preview.wallets.iter().map(|w| w.already_watched).collect();
    assert_eq!(watched, vec![false, true]);
    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    assert_eq!(report.added.len(), 1);
    assert_eq!(report.added[0].name, "First");
    assert_eq!(report.skipped, 1);
}

/// A wallet whose keys are of another network than the one it says
/// is refused in words that name the network its keys are for, in the
/// preview and in the restore alike; an address the same.
#[tokio::test]
async fn a_wallet_on_the_wrong_network_names_the_network_of_its_keys() {
    let mut test_keys = signet_wallet("Test keys", 0);
    test_keys.network = Network::Mainnet;
    let mut mainnet_address = signet_wallet("Mainnet address", 0);
    mainnet_address.kind = WalletKind::SingleAddress {
        address: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".to_owned(),
    };
    let mut test_address = signet_wallet("Test address", 0);
    test_address.network = Network::Mainnet;
    test_address.kind = WalletKind::SingleAddress {
        address: ADDRESS.to_owned(),
    };
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: vec![test_keys, mainnet_address, test_address],
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    let reasons: Vec<_> = preview
        .wallets
        .iter()
        .map(|w| w.refused.clone().unwrap_or_default())
        .collect();
    assert_eq!(
        reasons,
        vec![
            "network mismatch: input is for signet, testnet4 or regtest, expected mainnet",
            "network mismatch: input is for mainnet, expected signet",
            "network mismatch: input is for signet or testnet4, expected mainnet",
        ]
    );
    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    let left_out: Vec<_> = report.refused.iter().map(|r| r.reason.clone()).collect();
    assert_eq!(left_out, reasons);

    let only = ImportChoices {
        indexes: Some(vec![0]),
        apply_settings: false,
    };
    let error = manager
        .import_backup(&text, BACKUP_PASSWORD, &only)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid backup: \"Test keys\" cannot be restored: network mismatch: input is for \
         signet, testnet4 or regtest, expected mainnet"
    );
}

/// A descriptor the engine would refuse before deriving anything, two
/// branches in one or the same key twice, is refused by the preview as
/// by the restore: what the preview lets through is what the engine
/// takes.
#[tokio::test]
async fn the_preview_refuses_what_the_engine_refuses() {
    let mut multipath = signet_wallet("Both branches", 0);
    multipath.kind = WalletKind::Descriptors {
        external: format!("wpkh({TPUB}/<0;1>/*)"),
        internal: None,
        script: crate::input::ScriptKind::Segwit,
    };
    let mut repeated = signet_wallet("Same key twice", 0);
    repeated.kind = WalletKind::Descriptors {
        external: format!("wsh(multi(2,{TPUB}/0/*,{TPUB}/0/*))"),
        internal: None,
        script: crate::input::ScriptKind::WitnessScript,
    };
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: vec![multipath, repeated, signet_wallet("Fine", 3)],
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    let refused: Vec<_> = preview
        .wallets
        .iter()
        .map(|w| w.refused.is_some())
        .collect();
    assert_eq!(refused, vec![true, true, false]);
    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    assert_eq!(report.added.len(), 1);
    let left_out: Vec<_> = report.refused.iter().map(|r| r.index).collect();
    assert_eq!(left_out, vec![0, 1]);
}

/// A backup whose wallet carries a longer name than an app lets anyone
/// type restores, under the name cut short.
#[tokio::test]
async fn a_long_name_in_a_backup_restores_cut_short() {
    let long = "Savings ".repeat(40);
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at: 1_756_000_000,
        wallets: vec![BackupWallet {
            name: long.clone(),
            network: Network::Signet,
            kind: WalletKind::SingleAddress {
                address: ADDRESS.to_owned(),
            },
            gap_limit: 20,
            labels: Default::default(),
            created_at: 1_755_000_000,
            live_pinned: false,
            timelock_alerts: Default::default(),
            icon: WalletIcon::default(),
            last_receive_index: None,
        }],
        backends: None,
        electrum_certs: None,
        gap_limit: None,
        timelock_alerts: None,
    };
    let text = data_encoding::BASE64.encode(&backup::seal(&payload, BACKUP_PASSWORD).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let cut: String = long
        .chars()
        .take(crate::manager::wallets::MAX_NAME_CHARS)
        .collect();
    let preview = manager
        .preview_backup(&text, BACKUP_PASSWORD)
        .await
        .unwrap();
    assert_eq!(preview.wallets[0].name, cut.trim_end());
    let report = manager
        .import_backup(&text, BACKUP_PASSWORD, &ImportChoices::default())
        .await
        .unwrap();
    assert_eq!(report.added[0].name, cut.trim_end());
}
