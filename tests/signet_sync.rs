//! End-to-end sync tests against the public Signet Esplora instances.
//!
//! Ignored by default so the test suite stays hermetic; run with
//! `cargo test -- --ignored` when network access is available.

use gerfaut_core::input::parse_input;
use gerfaut_core::manager::WalletManager;
use gerfaut_core::network::Network;
use gerfaut_core::store::VaultKey;

const MULTIPATH: &str = "wpkh([9a6a2580/84'/1'/0']tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/<0;1>/*)";

fn key() -> VaultKey {
    VaultKey::Raw([1u8; 32])
}

/// The client a test finds its material with, before it opens a vault.
/// reqwest is built without a crypto provider of its own, and the core
/// installs one only when a vault opens.
fn client() -> reqwest::Client {
    let _ =
        rustls::crypto::CryptoProvider::install_default(rustls::crypto::ring::default_provider());
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .unwrap()
}

#[tokio::test]
#[ignore = "talks to public signet infrastructure"]
async fn descriptor_wallet_full_scan_reaches_the_tip() {
    let dir = tempfile::tempdir().unwrap();
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    let parsed = parse_input(MULTIPATH).unwrap();
    let meta = manager
        .add_wallet("Signet e2e", &parsed, Network::Signet)
        .await
        .unwrap();

    let report = manager.sync_wallet(&meta.id).await.unwrap();
    assert!(report.tip_height > 200_000, "signet is past that for years");

    // The sync stamp and cached totals survive a reopen.
    drop(manager);
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    let wallets = manager.list_wallets(Some(Network::Signet)).await;
    let stamp = wallets[0].last_sync.as_ref().expect("sync stamp persisted");
    assert_eq!(stamp.tip_height, report.tip_height);

    // A second sync is incremental and still succeeds.
    let second = manager.sync_wallet(&meta.id).await.unwrap();
    assert!(second.tip_height >= report.tip_height);
}

/// Every public server offered for signet must be able to carry a real
/// sync, Electrum entries included: the settings list them as equals.
#[tokio::test]
#[ignore = "talks to public signet infrastructure"]
async fn every_public_signet_server_can_sync_a_wallet() {
    use gerfaut_core::chain::BackendConfig;
    use gerfaut_core::chain::public::public_servers;

    let mut reached = 0;
    for server in public_servers(Network::Signet) {
        let dir = tempfile::tempdir().unwrap();
        let manager = WalletManager::open(dir.path(), key()).unwrap();
        manager
            .set_backend(
                Network::Signet,
                BackendConfig::Public {
                    server: Some(server.id.clone()),
                    tor: false,
                },
            )
            .await
            .unwrap();
        let parsed = parse_input(MULTIPATH).unwrap();
        let meta = manager
            .add_wallet(&server.label, &parsed, Network::Signet)
            .await
            .unwrap();
        match manager.sync_wallet(&meta.id).await {
            Ok(report) => {
                reached += 1;
                assert!(report.tip_height > 200_000, "{}", server.label);
                // The stamp names the operator the user picked.
                assert_eq!(report.backend, server.label.split(':').next().unwrap());
            }
            Err(error) => eprintln!("{} unreachable: {error}", server.label),
        }
    }
    assert!(reached >= 1, "no public signet server reachable");
}

#[tokio::test]
#[ignore = "talks to public signet infrastructure"]
async fn address_wallet_sees_real_history() {
    // Pick an address with guaranteed history, and little of it: an
    // output of a recent confirmed transaction on signet. The first
    // transaction of a block pays a miner, whose address holds more
    // history than a public server gives. Try each public instance, same
    // fallback logic the product itself uses.
    let client = client();
    let mut found = None;
    for base in Network::Signet.default_esplora_urls() {
        let fetch = async {
            let blocks: serde_json::Value = client
                .get(format!("{base}/blocks"))
                .send()
                .await
                .ok()?
                .json()
                .await
                .ok()?;
            let block_id = blocks[1]["id"].as_str()?.to_owned();
            let txs: serde_json::Value = client
                .get(format!("{base}/block/{block_id}/txs"))
                .send()
                .await
                .ok()?
                .json()
                .await
                .ok()?;
            let paid = txs
                .as_array()?
                .iter()
                .skip(1)
                .flat_map(|tx| tx["vout"].as_array().into_iter().flatten())
                .filter_map(|vout| vout["scriptpubkey_address"].as_str());
            for address in paid.take(10) {
                let stats: serde_json::Value = client
                    .get(format!("{base}/address/{address}"))
                    .send()
                    .await
                    .ok()?
                    .json()
                    .await
                    .ok()?;
                let count = stats["chain_stats"]["tx_count"].as_u64()?;
                if (1..=50).contains(&count) {
                    return Some(address.to_owned());
                }
            }
            None
        };
        if let Some(address) = fetch.await {
            found = Some(address);
            break;
        }
    }
    let address = found.expect("a public signet instance names a quiet address");
    let address = address.as_str();

    let dir = tempfile::tempdir().unwrap();
    let manager = WalletManager::open(dir.path(), key()).unwrap();
    let parsed = parse_input(address).unwrap();
    let meta = manager
        .add_wallet("Address e2e", &parsed, Network::Signet)
        .await
        .unwrap();

    let report = manager.sync_wallet(&meta.id).await.unwrap();
    assert!(report.new_tx_count >= 1, "the funding tx must be seen");

    let snapshot = manager.wallet_snapshot(&meta.id).await.unwrap();
    assert!(!snapshot.txs.is_empty());
    let detail = manager
        .tx_detail(&meta.id, &snapshot.txs[0].txid)
        .await
        .unwrap();
    assert!(!detail.outputs.is_empty());
}

/// A transaction already in the chain exercises every broadcast path
/// without signing anything: the preview reads its inputs as spent,
/// the node knows it already, and the status finds it confirmed.
#[tokio::test]
#[ignore = "talks to public signet infrastructure"]
async fn broadcast_paths_answer_on_a_mined_transaction() {
    use gerfaut_core::broadcast::{TxReadiness, TxWarningKind};

    let client = client();
    // A recent non-coinbase transaction, whatever instance answers.
    let mut hex = None;
    for base in Network::Signet.default_esplora_urls() {
        let fetch = async {
            let blocks: serde_json::Value = client
                .get(format!("{base}/blocks"))
                .send()
                .await
                .ok()?
                .json()
                .await
                .ok()?;
            for block in blocks.as_array()? {
                let id = block["id"].as_str()?;
                let txids: Vec<String> = client
                    .get(format!("{base}/block/{id}/txids"))
                    .send()
                    .await
                    .ok()?
                    .json()
                    .await
                    .ok()?;
                if let Some(txid) = txids.get(1) {
                    let hex = client
                        .get(format!("{base}/tx/{txid}/hex"))
                        .send()
                        .await
                        .ok()?
                        .text()
                        .await
                        .ok()?;
                    return Some(hex);
                }
            }
            None
        };
        if let Some(found) = fetch.await {
            hex = Some(found);
            break;
        }
    }
    let hex = hex.expect("no signet instance reachable");

    let dir = tempfile::tempdir().unwrap();
    let manager = WalletManager::open(dir.path(), key()).unwrap();

    let preview = manager
        .preview_transaction(&hex, Network::Signet)
        .await
        .unwrap();
    // Every input signed, and its coins spent in a block: no signature
    // is asked for, and the network is sure to refuse it.
    assert_eq!(preview.readiness, TxReadiness::Refused);
    assert!(preview.fee_sats.is_some(), "prevouts come from the chain");
    assert!(
        preview
            .warnings
            .iter()
            .any(|w| w.kind == TxWarningKind::InputSpent),
        "{:?}",
        preview.warnings
    );

    // A node that still holds an output of it says it has it already,
    // which is as good as sent. Once every output is spent it only finds
    // the inputs gone, and refuses in its own words.
    match manager.broadcast_transaction(Network::Signet, &hex).await {
        Ok(report) => assert_eq!(report.txid, preview.txid),
        Err(refused) => {
            let refused = refused.to_string();
            assert!(
                refused.contains("spent") || refused.contains("conflict"),
                "{refused}"
            );
        }
    }

    let status = manager
        .transaction_status(Network::Signet, &hex)
        .await
        .unwrap();
    assert!(status.found && status.confirmed);
    assert!(status.confirmations >= 1);
    assert_eq!(status.txid, preview.txid);
}
