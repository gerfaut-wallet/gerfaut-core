//! The public servers Gerfaut proposes, per network.
//!
//! Two families sit side by side. The Esplora instances are the ones
//! Gerfaut has always used and the only ones that can serve a
//! single-address wallet; they are what the automatic mode rotates
//! through. The Electrum servers are the list Sparrow Wallet ships for
//! the same networks, kept so a user who already trusts one of them can
//! point Gerfaut at it without typing a URL. Its Silent Payments server
//! is left out: it hands every other request to an Electrum server
//! behind it, and a watch-only wallet has no use for the rest.
//!
//! Several of those Electrum servers sign their own certificate, which
//! nothing public vouches for. They are listed all the same, marked, and
//! the settings screen shows their fingerprint for an explicit
//! acceptance before the first connection — the trust-on-first-use of
//! `chain::tls`. What is never done is connecting to them with
//! verification turned off: that would be an unauthenticated connection
//! under a trusted-looking name.
//!
//! Every entry is a keyless, free, publicly documented endpoint. The
//! identifiers are stable: they are what the settings store, so a host
//! keeps its id even when its URL changes.

use serde::{Deserialize, Serialize};

use crate::network::Network;

/// Protocol a public server speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerProtocol {
    Esplora,
    Electrum,
}

/// One public server offered in the settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicServer {
    /// Stable key stored in the settings.
    pub id: String,
    /// What the settings show: the host, nothing else.
    pub label: String,
    pub protocol: ServerProtocol,
    /// Endpoint Gerfaut talks to.
    pub url: String,
    /// Whether this server signs its own certificate, so the settings
    /// screen can say it before the user picks it rather than after.
    pub self_signed: bool,
}

pub(crate) struct Entry {
    id: &'static str,
    label: &'static str,
    protocol: ServerProtocol,
    url: &'static str,
    self_signed: bool,
}

use ServerProtocol::{Electrum, Esplora};

/// Mainnet: the three Esplora instances first, then the public Electrum
/// servers Sparrow Wallet ships.
const MAINNET: &[Entry] = &[
    Entry {
        id: "mempool.space",
        label: "mempool.space",
        protocol: Esplora,
        url: "https://mempool.space/api",
        self_signed: false,
    },
    Entry {
        id: "blockstream.info",
        label: "blockstream.info",
        protocol: Esplora,
        url: "https://blockstream.info/api",
        self_signed: false,
    },
    Entry {
        id: "mempool.emzy.de",
        label: "mempool.emzy.de",
        protocol: Esplora,
        url: "https://mempool.emzy.de/api",
        self_signed: false,
    },
    Entry {
        id: "electrum:blockstream.info",
        label: "blockstream.info:700",
        protocol: Electrum,
        url: "ssl://blockstream.info:700",
        self_signed: false,
    },
    Entry {
        id: "electrum:electrum.blockstream.info",
        label: "electrum.blockstream.info:50002",
        protocol: Electrum,
        url: "ssl://electrum.blockstream.info:50002",
        self_signed: false,
    },
    Entry {
        id: "electrum:electrum.diynodes.com",
        label: "electrum.diynodes.com:50022",
        protocol: Electrum,
        url: "ssl://electrum.diynodes.com:50022",
        self_signed: false,
    },
    // The rest of Sparrow's list. These sign their own certificate:
    // picking one asks for its fingerprint before anything connects.
    Entry {
        id: "electrum:bitcoin.lu.ke",
        label: "bitcoin.lu.ke:50002",
        protocol: Electrum,
        url: "ssl://bitcoin.lu.ke:50002",
        self_signed: true,
    },
    Entry {
        id: "electrum:electrum.emzy.de",
        label: "electrum.emzy.de:50002",
        protocol: Electrum,
        url: "ssl://electrum.emzy.de:50002",
        self_signed: true,
    },
    Entry {
        id: "electrum:electrum.bitaroo.net",
        label: "electrum.bitaroo.net:50002",
        protocol: Electrum,
        url: "ssl://electrum.bitaroo.net:50002",
        self_signed: true,
    },
    Entry {
        id: "electrum:fulcrum.sethforprivacy.com",
        label: "fulcrum.sethforprivacy.com:50002",
        protocol: Electrum,
        url: "ssl://fulcrum.sethforprivacy.com:50002",
        self_signed: true,
    },
];

const SIGNET: &[Entry] = &[
    Entry {
        id: "mempool.space",
        label: "mempool.space",
        protocol: Esplora,
        url: "https://mempool.space/signet/api",
        self_signed: false,
    },
    Entry {
        id: "blockstream.info",
        label: "blockstream.info",
        protocol: Esplora,
        url: "https://blockstream.info/signet/api",
        self_signed: false,
    },
    Entry {
        id: "mempool.emzy.de",
        label: "mempool.emzy.de",
        protocol: Esplora,
        url: "https://mempool.emzy.de/signet/api",
        self_signed: false,
    },
    Entry {
        id: "electrum:mempool.space",
        label: "mempool.space:60602",
        protocol: Electrum,
        url: "ssl://mempool.space:60602",
        self_signed: false,
    },
];

const TESTNET4: &[Entry] = &[
    Entry {
        id: "mempool.space",
        label: "mempool.space",
        protocol: Esplora,
        url: "https://mempool.space/testnet4/api",
        self_signed: false,
    },
    Entry {
        id: "mempool.emzy.de",
        label: "mempool.emzy.de",
        protocol: Esplora,
        url: "https://mempool.emzy.de/testnet4/api",
        self_signed: false,
    },
    Entry {
        id: "electrum:mempool.space",
        label: "mempool.space:40002",
        protocol: Electrum,
        url: "ssl://mempool.space:40002",
        self_signed: false,
    },
    Entry {
        id: "electrum:blackie.c3-soft.com",
        label: "blackie.c3-soft.com:57010",
        protocol: Electrum,
        url: "ssl://blackie.c3-soft.com:57010",
        self_signed: false,
    },
];

#[cfg(test)]
thread_local! {
    /// The servers a test of this thread puts in place of the public
    /// ones: see [`stand_in`].
    static STAND_IN: std::cell::Cell<Option<&'static [Entry]>> =
        const { std::cell::Cell::new(None) };
}

fn entries(network: Network) -> &'static [Entry] {
    #[cfg(test)]
    if let Some(entries) = STAND_IN.get() {
        return entries;
    }
    match network {
        Network::Mainnet => MAINNET,
        Network::Signet => SIGNET,
        Network::Testnet4 => TESTNET4,
        // A local chain has no public server, by definition.
        Network::Regtest => &[],
    }
}

/// Public servers offered for a network, in the order the settings list
/// them. Empty on regtest.
pub fn public_servers(network: Network) -> Vec<PublicServer> {
    entries(network)
        .iter()
        .map(|entry| PublicServer {
            id: entry.id.to_owned(),
            label: entry.label.to_owned(),
            protocol: entry.protocol,
            url: entry.url.to_owned(),
            self_signed: entry.self_signed,
        })
        .collect()
}

/// The Esplora instances the automatic backend rotates through, in the
/// order it tries them.
pub(crate) fn rotation(network: Network) -> Vec<&'static str> {
    #[cfg(test)]
    if let Some(entries) = STAND_IN.get() {
        return entries
            .iter()
            .filter(|entry| entry.protocol == Esplora)
            .map(|entry| entry.url)
            .collect();
    }
    network.default_esplora_urls().to_vec()
}

/// Puts local servers in place of the public ones of every network, for
/// the tests of this thread, until the guard is dropped: the automatic
/// backend then rotates through `esplora`, and the live watch finds
/// `electrum` in the catalogue, each in its order. Each is the address
/// a fake server of `crate::testkit` gives, all on one host, which
/// stands for one operator.
#[cfg(test)]
pub(crate) fn stand_in(esplora: &[String], electrum: &[String]) -> StandIn {
    let leak = |text: String| -> &'static str { Box::leak(text.into_boxed_str()) };
    let entry = |protocol: ServerProtocol, url: &String| {
        let label = crate::chain::host_and_port(url)
            .map(|(host, port)| format!("{host}:{}", port.unwrap_or_default()))
            .unwrap_or_default();
        Entry {
            id: leak(format!("{protocol:?}:{label}").to_lowercase()),
            label: leak(label),
            protocol,
            url: leak(url.clone()),
            self_signed: false,
        }
    };
    let entries: Vec<Entry> = esplora
        .iter()
        .map(|url| entry(Esplora, url))
        .chain(electrum.iter().map(|url| entry(Electrum, url)))
        .collect();
    STAND_IN.set(Some(Box::leak(entries.into_boxed_slice())));
    StandIn
}

/// Puts the public servers back when dropped: see [`stand_in`].
#[cfg(test)]
pub(crate) struct StandIn;

#[cfg(test)]
impl Drop for StandIn {
    fn drop(&mut self) {
        STAND_IN.set(None);
    }
}

/// Looks up one server by the identifier stored in the settings.
pub(crate) fn find(network: Network, id: &str) -> Option<&'static Entry> {
    entries(network).iter().find(|entry| entry.id == id)
}

impl Entry {
    pub(crate) fn url(&self) -> &'static str {
        self.url
    }

    pub(crate) fn label(&self) -> &'static str {
        self.label
    }

    pub(crate) fn protocol(&self) -> ServerProtocol {
        self.protocol
    }
}

/// An onion service an operator of the automatic rotation publishes for
/// its own servers. Apart from the entries above: none is offered on
/// its own, and none is reached but through Tor, for the automatic
/// backend set to go through it.
///
/// An onion address is a key, not a name: nothing tells whom it
/// belongs to, and a wrong one is a stranger who sees the wallet's
/// addresses. Each is the operator's own, and is tied to the operator
/// by the identifier of its Esplora entry in the clear, never by a
/// host.
pub(crate) struct Onion {
    operator: &'static str,
    protocol: ServerProtocol,
    url: &'static str,
}

/// mempool.space's onion on mainnet, the address its site and its source
/// name. Its price is asked there too when it goes through Tor
/// ([`crate::price`]).
pub(crate) const MEMPOOL_ONION: &str =
    "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/api";

/// The onion of mempool.emzy.de, which its site names. The price goes
/// there when mempool.space gives none.
pub(crate) const EMZY_ONION: &str =
    "http://mempool4t6mypeemozyterviq3i5de4kpoua65r3qkn5i3kknu5l2cad.onion/api";

/// Mainnet: the Esplora instances in the order of the rotation, then
/// the Electrum servers of Blockstream, the one Blockstream Green
/// connects to first.
const ONION_MAINNET: &[Onion] = &[
    Onion {
        operator: "mempool.space",
        protocol: Esplora,
        url: MEMPOOL_ONION,
    },
    Onion {
        operator: "blockstream.info",
        protocol: Esplora,
        url: "http://explorerzydxu5ecjrkwceayqybizmpjjznk5izmitf2modhcusuqlid.onion/api",
    },
    Onion {
        operator: "mempool.emzy.de",
        protocol: Esplora,
        url: EMZY_ONION,
    },
    Onion {
        operator: "blockstream.info",
        protocol: Electrum,
        url: "tcp://btcmxqzlrigojf2sdp6ekwjibucdqifpw34yidjez3x7ecdtbkuzavid.onion:50001",
    },
    Onion {
        operator: "blockstream.info",
        protocol: Electrum,
        url: "tcp://explorerzydxu5ecjrkwceayqybizmpjjznk5izmitf2modhcusuqlid.onion:110",
    },
];

/// Signet and testnet4: mempool.space alone publishes an onion for
/// them, and no Electrum server answers at one.
const ONION_SIGNET: &[Onion] = &[Onion {
    operator: "mempool.space",
    protocol: Esplora,
    url: "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/signet/api",
}];

const ONION_TESTNET4: &[Onion] = &[Onion {
    operator: "mempool.space",
    protocol: Esplora,
    url: "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/testnet4/api",
}];

fn onions(network: Network) -> &'static [Onion] {
    match network {
        Network::Mainnet => ONION_MAINNET,
        Network::Signet => ONION_SIGNET,
        Network::Testnet4 => ONION_TESTNET4,
        Network::Regtest => &[],
    }
}

/// The onion Esplora instances the automatic backend through Tor
/// rotates through, in the order it tries them. Empty where no operator
/// publishes one: that network has no automatic backend through Tor.
pub(crate) fn onion_rotation(network: Network) -> Vec<&'static str> {
    onions(network)
        .iter()
        .filter(|onion| onion.protocol == Esplora)
        .map(|onion| onion.url)
        .collect()
}

/// The onion Electrum servers the live watch of the automatic backend
/// through Tor tries before the rotation: every one of the first
/// operator of the rotation that runs one, in their order, the same
/// rule as in the clear.
pub(crate) fn onion_pushing(network: Network) -> Vec<&'static str> {
    let rotating: Vec<&str> = onions(network)
        .iter()
        .filter(|onion| onion.protocol == Esplora)
        .map(|onion| onion.operator)
        .collect();
    let pushing: Vec<&Onion> = onions(network)
        .iter()
        .filter(|onion| onion.protocol == Electrum && rotating.contains(&onion.operator))
        .collect();
    let first = rotating
        .iter()
        .find(|operator| pushing.iter().any(|onion| onion.operator == **operator))
        .copied();
    pushing
        .into_iter()
        .filter(|onion| Some(onion.operator) == first)
        .map(|onion| onion.url)
        .collect()
}

/// The operator of an onion host of the catalogue, on any network: the
/// identifier of its Esplora entry in the clear. `None` for any other
/// host, a user's own onion among them.
pub(crate) fn onion_operator(host: &str) -> Option<&'static str> {
    Network::ALL
        .into_iter()
        .flat_map(onions)
        .find(|onion| {
            crate::chain::host_of(onion.url).is_some_and(|ours| ours.eq_ignore_ascii_case(host))
        })
        .map(|onion| onion.operator)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_network_lists_its_own_servers() {
        for network in Network::ALL {
            let servers = public_servers(network);
            if network == Network::Regtest {
                assert!(servers.is_empty());
                continue;
            }
            assert!(servers.len() >= 3, "{network} is too thin");
            // The automatic mode rotates over the Esplora entries, so at
            // least two independent operators must speak Esplora.
            let esplora = servers
                .iter()
                .filter(|s| s.protocol == ServerProtocol::Esplora)
                .count();
            assert!(esplora >= 2, "{network} needs a second Esplora");
            assert!(
                servers
                    .iter()
                    .any(|s| s.protocol == ServerProtocol::Electrum),
                "{network} lists no Electrum server"
            );
        }
    }

    #[test]
    fn identifiers_are_unique_and_resolvable() {
        for network in Network::ALL {
            let servers = public_servers(network);
            let ids: std::collections::BTreeSet<&str> =
                servers.iter().map(|s| s.id.as_str()).collect();
            assert_eq!(ids.len(), servers.len(), "{network} repeats an id");
            for server in &servers {
                let found = find(network, &server.id).expect("id resolves");
                assert_eq!(found.url(), server.url);
            }
            assert!(find(network, "nope.example.org").is_none());
        }
    }

    #[test]
    fn urls_match_their_protocol_and_network() {
        for network in Network::ALL {
            for server in public_servers(network) {
                match server.protocol {
                    ServerProtocol::Esplora => {
                        assert!(server.url.starts_with("https://"), "{}", server.url);
                        assert!(server.url.ends_with("/api"), "{}", server.url);
                        let path = match network {
                            Network::Mainnet => "",
                            other => other.as_str(),
                        };
                        assert!(server.url.contains(path), "{} on {network}", server.url);
                    }
                    ServerProtocol::Electrum => {
                        assert!(server.url.starts_with("ssl://"), "{}", server.url);
                        assert!(server.id.starts_with("electrum:"), "{}", server.id);
                    }
                }
            }
        }
    }

    /// The Esplora entries must stay in step with the fallback list the
    /// automatic mode rotates through: a server added to one and not the
    /// other would be either unreachable or unlistable.
    #[test]
    fn esplora_entries_are_the_automatic_rotation() {
        for network in Network::ALL {
            let listed: Vec<String> = public_servers(network)
                .into_iter()
                .filter(|s| s.protocol == ServerProtocol::Esplora)
                .map(|s| s.url)
                .collect();
            let rotation: Vec<String> = network
                .default_esplora_urls()
                .iter()
                .map(|url| (*url).to_owned())
                .collect();
            assert_eq!(listed, rotation, "{network}");
        }
    }

    /// Every onion address, as its operator publishes it. An onion
    /// address is the identity of the server: one wrong character is
    /// someone else, who would see every address of the wallets.
    #[test]
    fn every_onion_is_the_one_its_operator_publishes() {
        let listed = |network| -> Vec<(&str, ServerProtocol, &str)> {
            onions(network)
                .iter()
                .map(|onion| (onion.operator, onion.protocol, onion.url))
                .collect()
        };
        assert_eq!(
            listed(Network::Mainnet),
            [
                (
                    "mempool.space",
                    Esplora,
                    "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/api"
                ),
                (
                    "blockstream.info",
                    Esplora,
                    "http://explorerzydxu5ecjrkwceayqybizmpjjznk5izmitf2modhcusuqlid.onion/api"
                ),
                (
                    "mempool.emzy.de",
                    Esplora,
                    "http://mempool4t6mypeemozyterviq3i5de4kpoua65r3qkn5i3kknu5l2cad.onion/api"
                ),
                (
                    "blockstream.info",
                    Electrum,
                    "tcp://btcmxqzlrigojf2sdp6ekwjibucdqifpw34yidjez3x7ecdtbkuzavid.onion:50001"
                ),
                (
                    "blockstream.info",
                    Electrum,
                    "tcp://explorerzydxu5ecjrkwceayqybizmpjjznk5izmitf2modhcusuqlid.onion:110"
                ),
            ]
        );
        assert_eq!(
            listed(Network::Signet),
            [(
                "mempool.space",
                Esplora,
                "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/signet/api"
            )]
        );
        assert_eq!(
            listed(Network::Testnet4),
            [(
                "mempool.space",
                Esplora,
                "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/testnet4/api"
            )]
        );
        assert!(listed(Network::Regtest).is_empty());
    }

    /// The onion rotation goes to the operators of the rotation in the
    /// clear, in their order, and to no other: turning Tor on changes
    /// the road, never who sees the addresses. Every onion Electrum
    /// server is run by an operator of the onion rotation, which is how
    /// the live watch and the syncs stay with one operator.
    #[test]
    fn the_onions_follow_the_operators_of_the_rotation() {
        for network in Network::ALL {
            let clear: Vec<&str> = rotation(network)
                .into_iter()
                .map(|url| {
                    entries(network)
                        .iter()
                        .find(|entry| entry.url == url)
                        .expect("the rotation is in the catalogue")
                        .id
                })
                .collect();
            let onion: Vec<&str> = onions(network)
                .iter()
                .filter(|onion| onion.protocol == Esplora)
                .map(|onion| onion.operator)
                .collect();
            let mut following = clear.iter();
            for operator in &onion {
                assert!(
                    following.any(|clear| clear == operator),
                    "{operator} out of the order of the rotation on {network}"
                );
            }
            if network == Network::Mainnet {
                assert_eq!(onion, clear, "every operator publishes an onion");
            }
            for server in onions(network) {
                assert!(crate::chain::is_onion(server.url), "{}", server.url);
                assert!(onion.contains(&server.operator), "{}", server.url);
                assert_eq!(
                    onion_operator(&crate::chain::host_of(server.url).unwrap()),
                    Some(server.operator)
                );
            }
        }
    }

    /// Reaches every onion of the catalogue through the built-in Tor,
    /// the way a test of the backend does: an Esplora instance its
    /// genesis block and the height of its tip, an Electrum server its
    /// version, genesis block and tip header, each of its own network.
    /// Each gets a second try. Run on a machine before a release, never
    /// in CI: an onion that stays silent leaves the catalogue. One that
    /// answers HTTP 429 was reached all the same, the address being its
    /// own proof of who answers: it is listed as busy, which the
    /// rotation already handles by moving on.
    #[cfg(feature = "embedded-tor")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "bootstraps Tor and talks to every onion of the catalogue"]
    async fn every_onion_answers_through_tor() {
        use crate::chain::{BackendCheck, Endpoint, electrum::Target};
        let dir = tempfile::tempdir().unwrap();
        let settings = crate::chain::tor::TorSettings {
            mode: crate::chain::tor::TorMode::Embedded,
            socks_proxy: None,
        };
        let proxy = crate::chain::tor::resolve(&settings, dir.path())
            .await
            .unwrap()
            .proxy(crate::chain::tor::TorUse::BackendCheck);
        let mut silent = Vec::new();
        let mut busy = Vec::new();
        for network in Network::ALL {
            for onion in onions(network) {
                let endpoint = match onion.protocol {
                    Esplora => Endpoint::Esplora(onion.url.to_owned()),
                    Electrum => Endpoint::Electrum(Target::new(onion.url, None)),
                };
                let mut reached = false;
                let mut limited = false;
                for attempt in 1..=2 {
                    let checked = crate::chain::check::check(
                        std::slice::from_ref(&endpoint),
                        network,
                        Some(&proxy),
                    )
                    .await;
                    eprintln!("{network} {} (try {attempt}): {checked:?}", onion.url);
                    match checked {
                        BackendCheck::Reached { .. } => {
                            reached = true;
                            break;
                        }
                        BackendCheck::Failed { ref detail, .. }
                            if detail.starts_with("HTTP 429") =>
                        {
                            limited = true;
                        }
                        _ => {}
                    }
                }
                if !reached && limited {
                    busy.push(format!("{network} {}", onion.url));
                } else if !reached {
                    silent.push(format!("{network} {}", onion.url));
                }
            }
        }
        eprintln!("busy, reached but rate limited: {busy:?}");
        assert!(silent.is_empty(), "silent: {silent:?}");
    }

    /// Cross-checks the catalogue against the live network: every
    /// Esplora instance must serve a plausible tip height.
    #[tokio::test]
    #[ignore = "talks to the public servers"]
    async fn every_public_esplora_answers() {
        let mut reached = 0;
        for network in Network::ALL {
            for server in public_servers(network) {
                if server.protocol != ServerProtocol::Esplora {
                    continue;
                }
                let client = crate::chain::esplora::client(&server.url, None).unwrap();
                match client.height().await {
                    Ok(height) => {
                        reached += 1;
                        assert!(height > 100_000, "{} on {network}: {height}", server.label);
                    }
                    Err(error) => eprintln!("{} on {network} unreachable: {error}", server.label),
                }
            }
        }
        assert!(reached >= 1, "no public Esplora reachable at all");
    }

    /// Same for the Electrum list, through Gerfaut's own TLS: a server
    /// listed as vouched for must be vouched for, one listed as
    /// self-signed must present exactly that — a certificate nothing
    /// vouches for, which then serves once its fingerprint is accepted.
    #[test]
    #[ignore = "talks to the public servers"]
    fn every_public_electrum_answers() {
        use crate::chain::electrum::{Inspection, Target, inspect_blocking};
        use crate::chain::tls::Verdict;

        let mut reached = 0;
        for network in Network::ALL {
            for server in public_servers(network) {
                if server.protocol != ServerProtocol::Electrum {
                    continue;
                }
                let verdict = match inspect_blocking(&Target::new(&server.url, None)) {
                    Ok(Inspection::Tls(verdict)) => verdict,
                    // Kept loud rather than fatal: a public server can be
                    // down for a day without failing a build.
                    Ok(other) => panic!("{} is not a TLS server: {other:?}", server.label),
                    Err(error) => {
                        eprintln!("{} on {network} unreachable: {error}", server.label);
                        continue;
                    }
                };
                reached += 1;
                match (server.self_signed, verdict) {
                    (false, Verdict::Trusted) => {
                        eprintln!("{} on {network}: vouched for", server.label);
                    }
                    (true, Verdict::Unknown { fingerprint, .. }) => {
                        // Accepted once, it must carry a real sync.
                        let accepted = Target::new(&server.url, Some(fingerprint.clone()));
                        assert_eq!(
                            inspect_blocking(&accepted).unwrap(),
                            Inspection::Tls(Verdict::Pinned),
                            "{} refuses the fingerprint it just presented",
                            server.label
                        );
                        eprintln!("{} on {network}: self-signed, {fingerprint}", server.label);
                    }
                    (false, other) => panic!(
                        "{} is listed as vouched for but presents {other:?}",
                        server.label
                    ),
                    (true, other) => panic!(
                        "{} is listed as self-signed but presents {other:?}",
                        server.label
                    ),
                }
            }
        }
        assert!(reached >= 1, "no public Electrum reachable at all");
    }
}
