//! What the proxy of a system Tor sees of an app at work: which streams
//! come with the same credentials, and so may share a circuit, and that
//! nothing goes around it. Every call that reaches the network through
//! Tor is played against a server and a proxy of the tests.

use std::collections::{BTreeMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::support::{closed_port, seeded};
use crate::chain::BackendConfig;
use crate::chain::check::BackendCheck;
use crate::chain::tor::{TorMode, TorSettings, socks};
use crate::error::CoreError;
use crate::manager::WalletManager;
use crate::network::Network;
use crate::testkit::{FakeElectrum, nowhere, script, transaction};
use crate::updates::ReleaseFeed;

const ONION: &str = "gerfautexample000000000000000000000000000000000000000.onion";
const SITE: &str = "http://releases.test";

/// How a proxy treats a username and a password it never heard of.
#[derive(Clone, Copy, PartialEq)]
enum Accounts {
    /// As a Tor daemon does: anyone is let in.
    Anyone,
    /// As `ssh -D` does: it hangs up on a greeting without "no
    /// authentication".
    NoSuchMethod,
    /// It has accounts of its own, and this is none of them.
    Strangers,
}

/// One `CONNECT`: the username it came with, if any, and the host.
type Asked = (Option<String>, String);

/// A system Tor: it carries the onion to `server`, and refuses any other
/// host once it wrote down who asked.
struct FakeTor {
    address: String,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl FakeTor {
    async fn start(accounts: Accounts, server: &FakeElectrum) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let asked: Arc<Mutex<Vec<Asked>>> = Arc::default();
        let (seen, server) = (asked.clone(), server.address);
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                tokio::spawn(Self::serve(client, accounts, server, seen.clone()));
            }
        });
        FakeTor { address, asked }
    }

    async fn serve(
        mut client: TcpStream,
        accounts: Accounts,
        server: std::net::SocketAddr,
        seen: Arc<Mutex<Vec<Asked>>>,
    ) -> Option<()> {
        let mut greeting = [0u8; 2];
        client.read_exact(&mut greeting).await.ok()?;
        let mut methods = vec![0u8; usize::from(greeting[1])];
        client.read_exact(&mut methods).await.ok()?;
        let named = methods.contains(&socks::USER_PASS) && accounts != Accounts::NoSuchMethod;
        let method = match named {
            true => socks::USER_PASS,
            false if methods.contains(&socks::NO_AUTH) => socks::NO_AUTH,
            false => return None,
        };
        client.write_all(&[socks::VERSION, method]).await.ok()?;
        let mut username = None;
        if named {
            let mut head = [0u8; 2];
            client.read_exact(&mut head).await.ok()?;
            let mut name = vec![0u8; usize::from(head[1]) + 1];
            client.read_exact(&mut name).await.ok()?;
            let password = name.pop()?;
            client
                .read_exact(&mut vec![0u8; usize::from(password)])
                .await
                .ok()?;
            let refused = u8::from(accounts == Accounts::Strangers);
            client
                .write_all(&[socks::AUTH_VERSION, refused])
                .await
                .ok()?;
            username = Some(String::from_utf8(name).ok()?);
        }
        let mut head = [0u8; 5];
        client.read_exact(&mut head).await.ok()?;
        let mut host = vec![0u8; usize::from(head[4]) + 2];
        client.read_exact(&mut host).await.ok()?;
        host.truncate(host.len() - 2);
        let host = String::from_utf8(host).ok()?;
        seen.lock().unwrap().push((username, host.clone()));
        let reply = if host == ONION { 0 } else { 5 };
        client
            .write_all(&[socks::VERSION, reply, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .ok()?;
        if reply == 0 {
            let mut upstream = TcpStream::connect(server).await.ok()?;
            tokio::io::copy_bidirectional(&mut client, &mut upstream)
                .await
                .ok()?;
        }
        Some(())
    }

    /// What was asked since the last call, at least once.
    fn take(&self, what: &str) -> Vec<Asked> {
        let asked = std::mem::take(&mut *self.asked.lock().unwrap());
        assert!(!asked.is_empty(), "{what} did not go through the proxy");
        asked
    }
}

/// Two wallets on signet, whose server is an onion reached through the
/// system Tor at `proxy`.
async fn through(dir: &std::path::Path, proxy: &str) -> (WalletManager, [String; 2]) {
    let (manager, cold, watch) = seeded(dir).await;
    manager
        .set_backend(
            Network::Signet,
            BackendConfig::CustomElectrum {
                url: format!("tcp://{ONION}:50001"),
                own_node: false,
            },
        )
        .await
        .unwrap();
    manager.set_active_network(Network::Signet).await.unwrap();
    manager
        .set_tor_settings(TorSettings {
            mode: TorMode::System,
            socks_proxy: Some(proxy.to_owned()),
        })
        .await
        .unwrap();
    (manager, [cold.id, watch.id])
}

/// A signed transaction no wallet of the tests has a part in.
fn signed(n: u8) -> String {
    let mut tx = transaction(&[nowhere(n, 0)], &[(&script(n), 50_000)]);
    tx.input[0].witness.push([0x30; 71]);
    tx.input[0].witness.push([0x02; 33]);
    bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx)
}

/// Every use of Tor, one after the other: what the proxy was asked for
/// each, by the name of the use and of the transaction it is about.
async fn play(manager: &WalletManager, wallets: &[String; 2], tor: &FakeTor) -> Seen {
    let mut seen = Seen::new();
    let mut note = |what: &str| {
        let asked = tor.take(what);
        seen.entry(what.to_owned()).or_default().push(asked);
    };
    for wallet in [&wallets[0], &wallets[1], &wallets[0]] {
        manager.sync_wallet(wallet).await.unwrap();
        note("sync");
    }
    for n in [1, 2, 1] {
        let hex = signed(n);
        manager
            .preview_transaction(&hex, Network::Signet)
            .await
            .unwrap();
        note(&format!("preview {n}"));
        manager
            .broadcast_transaction(Network::Signet, &hex)
            .await
            .unwrap();
        note(&format!("broadcast {n}"));
        manager
            .transaction_status(Network::Signet, &hex)
            .await
            .unwrap();
        note(&format!("standing {n}"));
    }
    for _ in 0..2 {
        let checked = manager.check_backend(Network::Signet).await.unwrap();
        assert!(
            matches!(checked, BackendCheck::Reached { .. }),
            "{checked:?}"
        );
        note("backend check");
        // The proxy refuses these hosts: who asked is all that matters.
        let _ = manager.retry_price().await.unwrap();
        note("price");
        let update = manager.check_update_at(SITE, ReleaseFeed::Desktop, "0.1.0");
        assert!(update.await.is_err());
        note("update check");
    }
    for _ in 0..2 {
        let _events = manager.live_start().await.unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while tor.asked.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the live watch connects");
        manager.live_stop().await;
        note("live");
    }
    seen
}

/// For each use, what the proxy was asked, a list for each time.
type Seen = BTreeMap<String, Vec<Vec<Asked>>>;

/// Through a Tor that takes credentials, no two uses come with the same
/// ones, a use keeps its own from one time to the next, and a broadcast
/// takes new ones each time, the same transaction sent again included.
#[tokio::test]
async fn each_use_of_tor_has_credentials_of_its_own() {
    let server = FakeElectrum::start().await;
    let tor = FakeTor::start(Accounts::Anyone, &server).await;
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallets) = through(dir.path(), &tor.address).await;

    let mut taken = HashSet::new();
    for (what, times) in play(&manager, &wallets, &tor).await {
        let mut own = HashSet::new();
        for asked in &times {
            let names: HashSet<_> = asked.iter().map(|(name, _)| name.clone()).collect();
            assert_eq!(names.len(), 1, "{what} is one use: {asked:?}");
            own.insert(names.into_iter().next().flatten().expect("credentials"));
        }
        let expected = if what.starts_with("broadcast") {
            times.len()
        } else {
            1
        };
        assert_eq!(own.len(), expected, "{what}");
        for name in own {
            assert!(taken.insert(name), "{what} comes as another use does");
        }
    }
}

/// A proxy that takes no credentials, or none but those of its accounts,
/// still carries everything, as it did before the uses were told apart:
/// without credentials, and without a connection around it.
#[tokio::test]
async fn a_proxy_without_credentials_still_carries_every_use() {
    for accounts in [Accounts::NoSuchMethod, Accounts::Strangers] {
        let server = FakeElectrum::start().await;
        let tor = FakeTor::start(accounts, &server).await;
        let dir = tempfile::tempdir().unwrap();
        let (manager, wallets) = through(dir.path(), &tor.address).await;
        let seen = play(&manager, &wallets, &tor).await;
        assert_eq!(seen.len(), 11, "{:?}", seen.keys());
        for (what, times) in seen {
            for (name, _) in times.concat() {
                assert_eq!(name, None, "{what}");
            }
        }
    }
}

/// With no Tor to go through, every use fails as Tor's failure, and the
/// one whose server is in reach without Tor does not go there.
#[tokio::test]
async fn without_tor_no_use_goes_in_the_clear() {
    let site = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let in_reach = format!("http://{}", site.local_addr().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let (manager, wallets) = through(dir.path(), &closed_port().await).await;
    let hex = signed(1);

    let of_tor = |error: CoreError| assert!(matches!(error, CoreError::Tor(_)), "{error}");
    of_tor(manager.sync_wallet(&wallets[0]).await.unwrap_err());
    of_tor(
        manager
            .broadcast_transaction(Network::Signet, &hex)
            .await
            .unwrap_err(),
    );
    of_tor(
        manager
            .transaction_status(Network::Signet, &hex)
            .await
            .unwrap_err(),
    );
    of_tor(
        manager
            .check_update_at(&in_reach, ReleaseFeed::Desktop, "0.1.0")
            .await
            .unwrap_err(),
    );
    // A preview goes on without the chain, and says so of the coin.
    let preview = manager
        .preview_transaction(&hex, Network::Signet)
        .await
        .unwrap();
    let preview = serde_json::to_value(&preview).unwrap();
    assert_eq!(preview["warnings"][0]["kind"], "input_unknown", "{preview}");
    let price = serde_json::to_value(manager.retry_price().await.unwrap()).unwrap();
    assert_eq!(price["trouble"]["kind"], "tor", "{price}");
    match manager.check_backend(Network::Signet).await.unwrap() {
        BackendCheck::Failed { tor, .. } => assert!(tor),
        reached => panic!("{reached:?}"),
    }
    let reached = tokio::time::timeout(Duration::from_millis(200), site.accept());
    assert!(reached.await.is_err(), "the update check went around Tor");
}
