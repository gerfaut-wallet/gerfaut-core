//! What the tests of the facade share: a manager on a vault of its
//! own, the wallets it watches, and a system Tor that goes nowhere.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::chain::BackendConfig;
use crate::chain::tor::{TorMode, TorSettings, socks};
use crate::input::parse_input;
use crate::manager::WalletManager;
use crate::network::Network;
use crate::store::VaultKey;
use crate::wallet::meta::WalletMeta;

pub(crate) const MULTIPATH: &str = "wpkh([9a6a2580/84'/1'/0']tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/<0;1>/*)";

pub(crate) fn key() -> VaultKey {
    VaultKey::Raw([9u8; 32])
}

pub(crate) async fn manager(dir: &std::path::Path) -> WalletManager {
    WalletManager::open(dir, key()).unwrap()
}

pub(crate) const BACKUP_PASSWORD: &str = "correct horse battery staple";
pub(crate) const ADDRESS: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";

/// A manager watching a descriptor wallet and a single address.
pub(crate) async fn seeded(dir: &std::path::Path) -> (WalletManager, WalletMeta, WalletMeta) {
    let manager = manager(dir).await;
    let cold = manager
        .add_wallet("Cold", &parse_input(MULTIPATH).unwrap(), Network::Signet)
        .await
        .unwrap();
    let watch = manager
        .add_wallet("Watch", &parse_input(ADDRESS).unwrap(), Network::Signet)
        .await
        .unwrap();
    (manager, cold, watch)
}

/// A loopback port nothing listens on: a system Tor that is not
/// there, without depending on what runs on this machine.
pub(crate) fn closed_port() -> String {
    crate::testkit::closed_port().to_string()
}

/// A system Tor on `manager` that is not there: see [`closed_port`].
pub(crate) async fn tor_not_there(manager: &WalletManager) {
    system_tor(manager, closed_port()).await;
}

/// The system Tor of `manager` is the one at `proxy`, from now on.
async fn system_tor(manager: &WalletManager, proxy: String) {
    manager
        .set_tor_settings(TorSettings {
            mode: TorMode::System,
            socks_proxy: Some(proxy),
        })
        .await
        .unwrap();
}

/// An onion backend on mainnet, and a system Tor at `proxy`.
pub(crate) async fn onion_behind(manager: &WalletManager, proxy: String) {
    let backend = BackendConfig::CustomElectrum {
        url: "tcp://gerfautexample000000000000000000000000000000000000000.onion:50001".to_owned(),
        own_node: false,
    };
    manager
        .set_backend(Network::Mainnet, backend)
        .await
        .unwrap();
    system_tor(manager, proxy).await;
}

/// Takes the greeting of `client` and what it asks for, the way a system
/// Tor does: the host it names and the port, written down in `asked`. A
/// probe hangs up before it asks, and gives `None`.
pub(crate) async fn socks_request(
    client: &mut tokio::net::TcpStream,
    asked: &Mutex<Vec<(String, u16)>>,
) -> Option<()> {
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting).await.ok()?;
    let mut methods = vec![0u8; usize::from(greeting[1])];
    client.read_exact(&mut methods).await.ok()?;
    client
        .write_all(&[socks::VERSION, socks::NO_AUTH])
        .await
        .ok()?;
    let mut head = [0u8; 5];
    client.read_exact(&mut head).await.ok()?;
    let mut name = vec![0u8; usize::from(head[4]) + 2];
    client.read_exact(&mut name).await.ok()?;
    let port = u16::from_be_bytes([name[name.len() - 2], name[name.len() - 1]]);
    name.truncate(name.len() - 2);
    asked
        .lock()
        .unwrap()
        .push((String::from_utf8_lossy(&name).into_owned(), port));
    Some(())
}

/// A system Tor on loopback that answers a probe, then holds what is
/// asked through it without a word: a request in flight for as long as a
/// test wants one.
pub(crate) struct StallingTor {
    pub proxy: String,
    asked: Arc<AtomicUsize>,
    left: Arc<AtomicUsize>,
}

impl StallingTor {
    pub(crate) async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let tor = StallingTor {
            proxy: listener.local_addr().unwrap().to_string(),
            asked: Arc::default(),
            left: Arc::default(),
        };
        let (asked, left) = (tor.asked.clone(), tor.left.clone());
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let (asked, left) = (asked.clone(), left.clone());
                tokio::spawn(async move {
                    let mut greeting = [0u8; 2];
                    client.read_exact(&mut greeting).await.ok()?;
                    let mut methods = vec![0u8; usize::from(greeting[1])];
                    client.read_exact(&mut methods).await.ok()?;
                    client
                        .write_all(&[socks::VERSION, socks::NO_AUTH])
                        .await
                        .ok()?;
                    // A probe hangs up here; a request goes on.
                    client.read_u8().await.ok()?;
                    asked.fetch_add(1, Ordering::SeqCst);
                    let mut rest = [0u8; 256];
                    while client.read(&mut rest).await.is_ok_and(|read| read > 0) {}
                    left.fetch_add(1, Ordering::SeqCst);
                    Some(())
                });
            }
        });
        tor
    }

    /// The requests it was handed so far.
    pub(crate) fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    /// Those of them given up since.
    pub(crate) fn left(&self) -> usize {
        self.left.load(Ordering::SeqCst)
    }

    /// The system Tor of `manager`, from now on.
    pub(crate) async fn take(&self, manager: &WalletManager) {
        system_tor(manager, self.proxy.clone()).await;
    }
}

/// Puts the mainnet backend behind Tor, or back on its default, reached
/// without it: what sends everything through Tor, or nothing.
pub(crate) async fn behind_tor(manager: &WalletManager, on: bool) {
    let backend = if on {
        BackendConfig::Public {
            server: None,
            tor: true,
        }
    } else {
        BackendConfig::default()
    };
    manager
        .set_backend(Network::Mainnet, backend)
        .await
        .unwrap();
    assert_eq!(manager.uses_tor().await, on);
}

/// Waits for `what` to come true, five seconds at most.
pub(crate) async fn until(what: impl Fn() -> bool, said: &str) {
    for _ in 0..500 {
        if what() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("not within five seconds: {said}");
}
