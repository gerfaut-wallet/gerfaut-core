//! The program that wrote the files of this directory, run once in a
//! checkout of `v0.1.1` as `tests/make_v011_fixtures.rs` (see the
//! README). It compiles against the 0.1.1 API only, and is not part of
//! the test suite of later versions.

use std::path::PathBuf;

use gerfaut_core::backup::BackupOptions;
use gerfaut_core::chain::BackendConfig;
use gerfaut_core::chain::tor::{TorMode, TorSettings};
use gerfaut_core::input::parse_input;
use gerfaut_core::lock::LockKind;
use gerfaut_core::prefs::{PreferencesChange, Unit};
use gerfaut_core::price::{FiatCurrency, PriceSource};
use gerfaut_core::store::VaultKey;
use gerfaut_core::wallet::meta::WalletIcon;
use gerfaut_core::{Network, WalletManager};

const PASSWORD: &str = "correct horse battery staple";
const C: &str = "[73c5da0a/84'/1'/0']tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M";
const A: &str = "[a5c6b76e/48'/1'/0'/2']tpubDF5861hj6vR3iJr3aPjGJz4rNbqDCRujQ21mczzKT5SiedaQqNVgHC8HT9ceyxvMFRoPMx4P6HAcL3NZrUPhRUbwCyj3TKSa64bAfnE3sLh";
const B: &str = "[c477fd13/48'/1'/0'/2']tpubDFn7iPbFqGrTQ2aRACNsUK1MXQR4Z6dYfU2nD1WA9ifSaia642j3Wah4n5pBUEpERNWGJsyv3Dv5qwBabC9TLQrwSboKzukw9wmurGu7XVH";
const TPUB: &str = "tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M";
const ADDRESS: &str = "tb1qa3658sv7ndr9mkcwqy52g39snc70j5xdleavm0";
const ELECTRUM: &str = "ssl://electrum.example.org:50002";
const FINGERPRINT: &str = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";

#[test]
#[ignore = "writes the fixtures; runs once in a v0.1.1 checkout"]
fn make_v0_1_1_fixtures() {
    let out = PathBuf::from(std::env::var("GERFAUT_FIXTURES_OUT").expect("GERFAUT_FIXTURES_OUT"));
    let data = out.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let m = WalletManager::open(&data, VaultKey::Raw([7u8; 32])).unwrap();
        m.set_active_network(Network::Signet).await.unwrap();

        let two_paths = format!("wsh(or_d(pk({A}/<0;1>/*),and_v(v:pkh({B}/<0;1>/*),older(1000))))");
        let wallets: Vec<(&str, String, Network)> = vec![
            ("Savings", format!("wpkh({C}/<0;1>/*)"), Network::Signet),
            ("Vault", two_paths, Network::Signet),
            ("Cold", TPUB.to_owned(), Network::Testnet4),
            ("Donations", ADDRESS.to_owned(), Network::Signet),
        ];
        let mut ids = Vec::new();
        for (name, input, network) in &wallets {
            let parsed = parse_input(input).unwrap_or_else(|e| panic!("{name}: {e}"));
            let meta = m
                .add_wallet(name, &parsed, *network)
                .await
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            ids.push(meta.id);
        }

        // Addresses handed out, which a 0.1.1 backup carries.
        m.reveal_receive_address(&ids[0], 7).await.unwrap();
        m.reveal_receive_address(&ids[2], 2).await.unwrap();

        // A sync that failed, which a 0.1.1 vault remembers.
        m.set_backend(
            Network::Signet,
            BackendConfig::CustomElectrum { url: "tcp://127.0.0.1:1".to_owned(), own_node: false },
        )
        .await
        .unwrap();
        m.sync_wallet(&ids[3]).await.unwrap_err();

        m.set_wallet_icon(&ids[0], WalletIcon::PiggyBank).await.unwrap();
        m.set_wallet_icon(&ids[1], WalletIcon::Shield).await.unwrap();
        m.set_wallet_live_pinned(&ids[0], true).await.unwrap();

        m.set_backend_trusting(
            Network::Signet,
            BackendConfig::CustomElectrum { url: ELECTRUM.to_owned(), own_node: true },
            ELECTRUM,
            FINGERPRINT,
        )
        .await
        .unwrap();
        m.set_backend(Network::Mainnet, BackendConfig::Public { server: None, tor: true })
            .await
            .unwrap();
        m.set_backend(
            Network::Testnet4,
            BackendConfig::CustomEsplora { url: "https://esplora.example.org/api".to_owned(), own_node: false },
        )
        .await
        .unwrap();
        m.set_gap_limit(35).await.unwrap();
        m.set_tor_settings(TorSettings { mode: TorMode::System, socks_proxy: Some("127.0.0.1:9150".to_owned()) })
            .await
            .unwrap();
        m.set_preferences(PreferencesChange {
            unit: Some(Unit::Sats),
            masked: Some(true),
            fiat: Some(true),
            fiat_currency: Some(FiatCurrency::Usd),
            price_source: Some(PriceSource::Coingecko),
            notify_new_tx: Some(true),
            explorer_ack: Some(true),
        })
        .await
        .unwrap();
        m.set_app_pref("desktop.theme".to_owned(), "dark".to_owned()).await.unwrap();
        m.set_update_automatic(false).await.unwrap();
        m.set_app_lock(LockKind::Pin, "482916", None).await.unwrap();
        // One wrong PIN, so the attempts file is written.
        m.verify_app_lock("000000").await.unwrap();

        let all = m
            .export_backup(&BackupOptions { wallet_ids: None, include_settings: true }, PASSWORD)
            .await
            .unwrap();
        std::fs::write(out.join("backup-all-with-settings.gerfaut"), &all.data).unwrap();
        std::fs::write(out.join("backup-all-with-settings.qr.txt"), all.frames.join("\n") + "\n").unwrap();

        // What 0.1.1 answers of its own vault, which the test expects.
        let listed = m.list_wallets(None).await;
        std::fs::write(out.join("wallets.json"), serde_json::to_string_pretty(&listed).unwrap() + "\n").unwrap();
        let settings = m.settings().await;
        std::fs::write(out.join("settings.json"), serde_json::to_string_pretty(&settings).unwrap() + "\n").unwrap();
    });
}
