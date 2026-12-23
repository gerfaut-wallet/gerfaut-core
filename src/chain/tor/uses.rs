//! One way through Tor for each use the app makes of it.
//!
//! Streams that share a circuit can be told to come from one person by
//! whoever sits at its end, such as an exit relay that carries the price
//! and the update check. So each [`TorUse`] has an identity of its own,
//! and two identities never share a circuit.
//!
//! The identity travels as the username of the SOCKS5 request. A Tor
//! daemon keeps streams with different SOCKS credentials on different
//! circuits by default (`IsolateSOCKSAuth`); the built-in client does it
//! here ([`super::circuits`]).
//!
//! What this does not hide: the wallets of a device share the circuit of
//! the syncs, and an operator can still tell what belongs together by
//! what it is asked: the same addresses by the live watch and by a sync,
//! or a broadcast that spends the coins of a sync.

use std::fmt;
use std::sync::OnceLock;

use bdk_wallet::bitcoin::Txid;
use bdk_wallet::bitcoin::hashes::{Hash, HashEngine, Hmac, HmacEngine, sha256};
use rand::Rng;

/// What a connection through Tor is for. Asked for by
/// [`TorRoute::proxy`](super::TorRoute::proxy), the only way from a route
/// to the clients that connect, so that a new use has to be named here
/// before it can reach the network, and has its own circuit from then on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TorUse {
    /// The live watch.
    Live,
    /// The syncs of every wallet, and the older history of an address.
    Sync,
    /// What the preview of this transaction asks of the chain.
    Preview(Txid),
    /// Handing a transaction over: a new circuit every time.
    Broadcast,
    /// Where this broadcast transaction stands.
    Standing(Txid),
    /// The test of a backend.
    BackendCheck,
    /// The price of bitcoin and its history.
    Price,
    /// The check for a new release.
    UpdateCheck,
}

/// What tells the streams of one use from those of another. Opaque: a
/// proxy that logs its usernames, or a Tor whose control port lists them,
/// learns neither the use nor the transaction.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Identity(String);

impl TorUse {
    /// The identity of this use: the same for as long as the process
    /// lives, and another one in the next. That of a broadcast is new at
    /// each call.
    pub(crate) fn identity(self) -> Identity {
        match self {
            TorUse::Broadcast => Identity::unique(),
            // The name of the variant is hashed with what it carries: two
            // uses cannot be given one identity.
            kept => {
                static KEY: OnceLock<[u8; 32]> = OnceLock::new();
                kept.under(KEY.get_or_init(random))
            }
        }
    }

    fn under(self, key: &[u8; 32]) -> Identity {
        let mut engine = HmacEngine::<sha256::Hash>::new(key);
        engine.input(format!("{self:?}").as_bytes());
        Identity(Hmac::<sha256::Hash>::from_engine(engine).to_string())
    }
}

impl Identity {
    /// An identity nothing else has.
    pub(crate) fn unique() -> Self {
        Identity(sha256::Hash::hash(&random()).to_string())
    }

    /// 64 hexadecimal digits, which ride in a proxy URL and in the
    /// username of a SOCKS5 request as they are.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity(redacted)")
    }
}

fn random() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn txid(n: u8) -> Txid {
        Txid::from_byte_array([n; 32])
    }

    /// Every use, a transaction of its own where it carries one. The
    /// match has no wildcard: a use added to [`TorUse`] is added here.
    fn every_use() -> Vec<TorUse> {
        let mut uses = vec![TorUse::Live];
        loop {
            uses.push(match uses[uses.len() - 1] {
                TorUse::Live => TorUse::Sync,
                TorUse::Sync => TorUse::Preview(txid(1)),
                TorUse::Preview(_) => TorUse::Broadcast,
                TorUse::Broadcast => TorUse::Standing(txid(1)),
                TorUse::Standing(_) => TorUse::BackendCheck,
                TorUse::BackendCheck => TorUse::Price,
                TorUse::Price => TorUse::UpdateCheck,
                TorUse::UpdateCheck => return uses,
            });
        }
    }

    #[test]
    fn no_two_uses_have_one_identity() {
        let mut uses = every_use();
        assert_eq!(uses.len(), 8);
        // Two transactions are two uses.
        uses.extend([TorUse::Preview(txid(2)), TorUse::Standing(txid(2))]);
        let identities: HashSet<String> = uses
            .iter()
            .map(|asked| asked.identity().as_str().to_owned())
            .collect();
        assert_eq!(identities.len(), uses.len());
    }

    #[test]
    fn a_use_keeps_its_identity_and_a_broadcast_never_does() {
        for asked in every_use() {
            let same = asked.identity() == asked.identity();
            assert_eq!(same, asked != TorUse::Broadcast, "{asked:?}");
        }
    }

    /// What a proxy may write in its log says nothing.
    #[test]
    fn an_identity_says_nothing_of_its_use() {
        for asked in every_use() {
            let identity = asked.identity();
            assert_eq!(identity.as_str().len(), 64);
            assert!(identity.as_str().chars().all(|c| c.is_ascii_hexdigit()));
            assert!(!format!("{identity:?}").contains(identity.as_str()));
        }
        // Nor can anyone without the key of the process make it again.
        assert!(TorUse::Live.under(&[1; 32]) != TorUse::Live.under(&[2; 32]));
        assert_ne!(random(), random());
    }
}
