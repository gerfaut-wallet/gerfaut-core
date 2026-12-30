//! What Gerfaut 0.1.1 wrote, read by this build through the calls the
//! apps make: its data directory (vault and unlock attempts), its backup
//! file and the frames of its animated backup QR. The files were written
//! by the 0.1.1 code itself, and what is expected of them is what 0.1.1
//! answered of its own vault: see `tests/fixtures/v0.1.1/README.md`.

use std::path::{Path, PathBuf};

use gerfaut_core::backup::ImportChoices;
use gerfaut_core::input::qr;
use gerfaut_core::store::VaultKey;
use gerfaut_core::wallet::meta::WalletMeta;
use gerfaut_core::{Network, WalletManager};
use serde_json::Value;

/// The password the fixture backup was sealed under.
const PASSWORD: &str = "correct horse battery staple";
/// The PIN of the app lock set in the fixture vault.
const PIN: &str = "482916";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/v0.1.1")
        .join(name)
}

fn read_fixture(name: &str) -> String {
    std::fs::read_to_string(fixture(name)).unwrap()
}

fn answered(name: &str) -> Value {
    serde_json::from_str(&read_fixture(name)).unwrap()
}

/// A copy of the data directory 0.1.1 left, opened as an app opens it:
/// the fixture itself is never written.
fn open_v0_1_1_data_dir() -> (tempfile::TempDir, WalletManager) {
    let dir = tempfile::tempdir().unwrap();
    for file in ["gerfaut.vault", "gerfaut.attempts"] {
        std::fs::copy(fixture(&format!("data/{file}")), dir.path().join(file)).unwrap();
    }
    let manager = WalletManager::open(dir.path(), VaultKey::Raw([7u8; 32])).unwrap();
    (dir, manager)
}

/// Whether `now` says all that `then` said, the same way: what a later
/// version adds beside it is no loss.
fn holds(then: &Value, now: &Value) -> bool {
    match (then, now) {
        (Value::Object(then), Value::Object(now)) => then
            .iter()
            .all(|(key, value)| now.get(key).is_some_and(|found| holds(value, found))),
        (Value::Array(then), Value::Array(now)) => {
            then.len() == now.len() && then.iter().zip(now).all(|(then, now)| holds(then, now))
        }
        _ => then == now,
    }
}

/// The settings 0.1.1 answered, but for the one that is a choice no
/// longer: the source of the price, CoinGecko in this vault.
fn settings_still_kept() -> Value {
    let mut settings = answered("settings.json");
    let preferences = settings["preferences"].as_object_mut().unwrap();
    let source = preferences.remove("price_source");
    assert_eq!(source, Some("coingecko".into()));
    settings
}

/// Every wallet and every setting as 0.1.1 answered them, the sync that
/// failed among them: nothing else dropped, nothing reset to a default.
async fn assert_v0_1_1_vault(manager: &WalletManager) {
    let wallets = serde_json::to_value(manager.list_wallets(None).await).unwrap();
    assert!(holds(&answered("wallets.json"), &wallets), "{wallets:#}");
    let settings = serde_json::to_value(manager.settings().await).unwrap();
    assert!(holds(&settings_still_kept(), &settings), "{settings:#}");
    let updates = manager.update_status("0.1.1").await;
    assert!(!updates.automatic);
    assert!(!updates.candidates, "no candidate for who never asked");
}

/// The last receive address handed out by each descriptor wallet.
async fn handed_out(manager: &WalletManager, wallets: &[WalletMeta]) -> Vec<(String, Option<u32>)> {
    let mut found = Vec::new();
    for wallet in wallets {
        let entries = manager.receive_addresses(&wallet.id, 10).await.unwrap();
        let last = entries
            .iter()
            .filter(|entry| entry.revealed)
            .map(|entry| entry.index)
            .max();
        found.push((wallet.name.clone(), last));
    }
    found
}

fn as_0_1_1_left_them() -> Vec<(String, Option<u32>)> {
    [("Savings", Some(7)), ("Vault", None), ("Cold", Some(2))]
        .map(|(name, last)| (name.to_owned(), last))
        .to_vec()
}

fn descriptor_wallets(wallets: Vec<WalletMeta>) -> Vec<WalletMeta> {
    wallets
        .into_iter()
        .filter(|wallet| wallet.name != "Donations")
        .collect()
}

/// The vault of 0.1.1 opens whole, the addresses it had handed out
/// included, and again once this build has saved it.
#[tokio::test]
async fn a_0_1_1_data_dir_opens_whole_and_again_once_saved() {
    let (dir, manager) = open_v0_1_1_data_dir();
    assert_v0_1_1_vault(&manager).await;
    let wallets = descriptor_wallets(manager.list_wallets(None).await);
    assert_eq!(handed_out(&manager, &wallets).await, as_0_1_1_left_them());

    manager.set_active_network(Network::Signet).await.unwrap();
    drop(manager);
    let manager = WalletManager::open(dir.path(), VaultKey::Raw([7u8; 32])).unwrap();
    assert_v0_1_1_vault(&manager).await;
    // The reading above showed Vault its first address, and a shown
    // address counts as handed out. The others stand where they stood.
    let mut once_shown = as_0_1_1_left_them();
    once_shown[1].1 = Some(0);
    assert_eq!(handed_out(&manager, &wallets).await, once_shown);
}

/// The PIN set in 0.1.1 still unlocks, and the wrong one it recorded
/// still counts.
#[tokio::test]
async fn a_0_1_1_app_lock_and_its_failed_attempt_carry_over() {
    let (_dir, manager) = open_v0_1_1_data_dir();
    let wrong = manager.verify_app_lock("000000").await.unwrap();
    assert!(!wrong.unlocked);
    assert_eq!(wrong.failures, 2);
    assert!(manager.verify_app_lock(PIN).await.unwrap().unlocked);
}

/// The backup of 0.1.1, by file and by animated QR, restores on a new
/// device every wallet with its name, icon, pin and the addresses handed
/// out, and the settings it carries; the preview says so first.
#[tokio::test]
async fn a_0_1_1_backup_restores_whole() {
    let file = read_fixture("backup-all-with-settings.gerfaut");
    let frames: Vec<String> = read_fixture("backup-all-with-settings.qr.txt")
        .lines()
        .map(str::to_owned)
        .collect();
    let scanned = qr::assemble(&frames).unwrap().text.unwrap();
    for source in [file, scanned] {
        let dir = tempfile::tempdir().unwrap();
        let manager = WalletManager::open(dir.path(), VaultKey::Raw([9u8; 32])).unwrap();
        let preview = manager.preview_backup(&source, PASSWORD).await.unwrap();
        let starts: Vec<(&str, Option<u32>)> = preview
            .wallets
            .iter()
            .map(|wallet| (wallet.name.as_str(), wallet.last_receive_index))
            .collect();
        assert_eq!(
            starts,
            [
                ("Savings", Some(7)),
                ("Vault", None),
                ("Cold", Some(2)),
                ("Donations", None)
            ]
        );
        assert!(
            preview
                .wallets
                .iter()
                .all(|wallet| wallet.refused.is_none())
        );

        let everything = ImportChoices {
            indexes: None,
            apply_settings: true,
        };
        let report = manager
            .import_backup(&source, PASSWORD, &everything)
            .await
            .unwrap();
        assert!(report.settings_applied && report.refused.is_empty());
        assert!(report.caught_up.is_empty());

        let then: Vec<WalletMeta> = serde_json::from_value(answered("wallets.json")).unwrap();
        let listed = manager.list_wallets(None).await;
        let kept = |wallets: &[WalletMeta]| -> Vec<_> {
            wallets
                .iter()
                .map(|wallet| {
                    (
                        wallet.name.clone(),
                        wallet.icon,
                        wallet.network,
                        wallet.kind.clone(),
                        wallet.gap_limit,
                        wallet.live_pinned,
                    )
                })
                .collect()
        };
        assert_eq!(kept(&listed), kept(&then));
        assert_eq!(
            handed_out(&manager, &descriptor_wallets(listed)).await,
            as_0_1_1_left_them()
        );

        assert!(!manager.update_status("0.1.1").await.candidates);
        let settings = serde_json::to_value(manager.settings().await).unwrap();
        for carried in ["backends", "electrum_certs", "gap_limit"] {
            assert_eq!(
                settings[carried],
                answered("settings.json")[carried],
                "{carried}"
            );
        }
    }
}
