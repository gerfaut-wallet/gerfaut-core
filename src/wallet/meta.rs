//! Wallet identity and metadata, persisted in the vault.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::ErrorCode;
use crate::input::{RecognizedKind, ScriptKind};
use crate::network::Network;
use crate::timelock::WalletTimelockAlerts;
use crate::wallet::snapshot::BalanceSnapshot;

/// Default stop gap for full scans: number of consecutive unused
/// addresses after which scanning stops.
pub const DEFAULT_GAP_LIMIT: u32 = 20;

/// The gap limits a user may set: a setting outside them is refused, and a
/// backup that carries one is brought back inside.
pub const MIN_GAP_LIMIT: u32 = 1;
pub const MAX_GAP_LIMIT: u32 = 500;

/// What a wallet is made of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WalletKind {
    /// A descriptor wallet, driven by the BDK engine.
    Descriptors {
        /// Canonical external (receive) descriptor, checksummed.
        external: String,
        /// Canonical internal (change) descriptor, when known.
        internal: Option<String>,
        script: ScriptKind,
    },
    /// A single watched address, tracked without derivation.
    SingleAddress { address: String },
}

/// When and against what a wallet was last synchronized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStamp {
    /// Unix timestamp, seconds.
    pub at: u64,
    /// Chain tip height observed during that sync.
    pub tip_height: u32,
    /// Human-readable backend identifier (URL host).
    pub backend: String,
    /// The server that answered, told from any other one of the same
    /// host: its protocol, host and port. The next sync of the wallet
    /// tries it first. Absent from a stamp written before it existed,
    /// and then that sync tries the servers in their usual order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

/// The last sync of a wallet that failed, kept until one succeeds: a
/// wallet that cannot be read says so after a restart too, rather than
/// showing its last good sync as if nothing had gone wrong since.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncFailureStamp {
    /// Unix timestamp, seconds.
    pub at: u64,
    /// The core's words, for logs and for a failure an app has no
    /// sentence of its own for.
    pub message: String,
    /// The code of the failure, the one an app picks its sentence on.
    pub kind: ErrorCode,
}

/// Totals cached in the vault so list views render without loading
/// the full wallet state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedTotals {
    pub balance: BalanceSnapshot,
    pub tx_count: u32,
}

/// The glyph a wallet shows next to its name, chosen by the user. The
/// first names are Lucide's; the others are drawn by the apps in the
/// same grammar, each a signing device told by its shape alone. The set
/// is fixed so both apps draw the same icon for the same value. A vault
/// written before icons existed reads as the generic wallet, and so does
/// a name this build does not know: a backup from a newer build must
/// still open here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WalletIcon {
    /// A single signing key.
    Key,
    /// Several keys guarding the coins: multisig, a vault policy.
    Shield,
    /// A watched address.
    MapPin,
    /// Cold storage.
    Snowflake,
    /// A treasury, a company's coins.
    Landmark,
    /// Savings.
    PiggyBank,
    /// A slim stick with its cover swung open on a pivot.
    SwivelKey,
    /// A slim stick with a small screen.
    SlimStick,
    /// A small stick with a USB plug out of one end.
    UsbStick,
    /// A small device with a screen over two buttons.
    TwoButtonDevice,
    /// A small device that is mostly a square touchscreen.
    SquareTouchscreen,
    /// A small device with a screen and a scroll wheel.
    WheelDevice,
    /// A small device that is mostly its screen.
    PocketScreen,
    /// A long bar with a wide screen and one button.
    WideScreenBar,
    /// A thin slate whose screen wraps around one edge.
    CurvedSlate,
    /// A touchscreen slate in a thick frame.
    FramedSlate,
    /// A tall bar with a screen over a keypad.
    KeypadBar,
    /// A screen over a calculator keypad.
    Calculator,
    /// A wide device with a screen over a full keyboard.
    KeyboardDevice,
    /// A phone-like touchscreen with a home button.
    TouchPhone,
    /// A phone-like device showing a QR code.
    AirGappedPhone,
    /// A card-sized device with a screen and buttons.
    ScreenCard,
    /// A contactless card.
    NfcCard,
    /// A smart card with a contact chip.
    ChipCard,
    /// A set of cards, fanned out.
    CardSet,
    /// A small device with a card behind it.
    DeviceWithCards,
    /// A contactless disc joined to a small screen.
    NfcPaddle,
    /// A rounded pebble with a fingerprint sensor.
    FingerprintPebble,
    /// A small thick device with a screen and a camera.
    CameraStick,
    /// A self-built board with a screen, a joystick and buttons.
    JoystickBoard,
    /// A self-built touchscreen board with a scanner on top.
    ScannerBoard,
    /// The generic wallet: the default, and what any unknown name
    /// becomes (serde wants that catch-all declared last).
    #[default]
    #[serde(other)]
    Wallet,
}

impl WalletIcon {
    /// Whether this is the generic wallet, the icon nobody chose.
    pub fn is_generic(&self) -> bool {
        *self == WalletIcon::Wallet
    }
}

/// A wallet's identity as the apps read it: what the vault keeps of it
/// ([`StoredMeta`]), and the gap limit of the settings, which every
/// wallet shares. Only [`StoredMeta::presented`] makes one from a
/// stored wallet.
///
/// The `labels` map is shaped for BIP-329 interoperability: keys are
/// `"<type>:<ref>"` with the BIP-329 types (`tx`, `addr`, `output`, ...),
/// so future label sync and export map one-to-one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletMeta {
    /// Stable unique id (UUID v4).
    pub id: String,
    pub name: String,
    /// The glyph shown next to the name; the generic wallet unless the
    /// user picked another.
    #[serde(default)]
    pub icon: WalletIcon,
    pub network: Network,
    pub kind: WalletKind,
    /// What the import classifier recognized, kept for display.
    pub recognized_as: RecognizedKind,
    /// Unix timestamp, seconds.
    pub created_at: u64,
    /// The gap limit of the settings when the wallet was read.
    pub gap_limit: u32,
    /// Gap limit the last full scan actually used. When the setting is
    /// raised above it, the next sync is a full scan again: incremental
    /// syncs only watch revealed addresses and would never find funds
    /// past the old limit.
    #[serde(default = "default_scan_gap")]
    pub scan_gap: u32,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub last_sync: Option<SyncStamp>,
    /// The last sync that failed, while none has succeeded since: the
    /// wallet is then failed, whatever `last_sync` says. Left out of the
    /// stored form while there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<SyncFailureStamp>,
    /// When a sync last read every script of the wallet, Unix seconds:
    /// a full scan, or a sync that read each revealed script down to
    /// what the wallet holds. The syncs in between may read only the
    /// scripts whose counters moved; one a day reads them all again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complete_at: Option<u64>,
    #[serde(default)]
    pub cached: CachedTotals,
    /// The user asked for this wallet to be watched live before any
    /// other: an advanced setting, off unless set, and left out of the
    /// stored form while off. See
    /// [`crate::WalletManager::set_wallet_live_pinned`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub live_pinned: bool,
    /// What its timelock alerts do their own way, apart from the settings:
    /// left out while they follow them for everything. See
    /// [`crate::WalletManager::set_wallet_timelock_alerts`].
    #[serde(default, skip_serializing_if = "WalletTimelockAlerts::is_default")]
    pub timelock_alerts: WalletTimelockAlerts,
}

/// Wallets stored before scan tracking existed were scanned with the
/// default gap: only a setting above it needs a new full scan.
fn default_scan_gap() -> u32 {
    DEFAULT_GAP_LIMIT
}

/// A wallet's identity as the vault keeps it. Everything here is
/// metadata: chain state lives in the wallet record next to it. The
/// fields are those of [`WalletMeta`], documented there, but the gap
/// limit: one setting every wallet shares, which a wallet has no copy of
/// to fall behind it. A sync compares [`Self::scan_gap`] with the
/// setting itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredForm", into = "StoredForm")]
pub struct StoredMeta {
    pub id: String,
    pub name: String,
    pub icon: WalletIcon,
    pub network: Network,
    pub kind: WalletKind,
    pub recognized_as: RecognizedKind,
    pub created_at: u64,
    pub scan_gap: u32,
    pub labels: BTreeMap<String, String>,
    pub last_sync: Option<SyncStamp>,
    pub last_failure: Option<SyncFailureStamp>,
    pub complete_at: Option<u64>,
    pub cached: CachedTotals,
    pub live_pinned: bool,
    pub timelock_alerts: WalletTimelockAlerts,
}

impl StoredMeta {
    /// The wallet as the apps read it, with the gap limit of the
    /// settings: the one way a stored wallet leaves the core.
    pub fn presented(self, gap_limit: u32) -> WalletMeta {
        let StoredMeta {
            id,
            name,
            icon,
            network,
            kind,
            recognized_as,
            created_at,
            scan_gap,
            labels,
            last_sync,
            last_failure,
            complete_at,
            cached,
            live_pinned,
            timelock_alerts,
        } = self;
        WalletMeta {
            id,
            name,
            icon,
            network,
            kind,
            recognized_as,
            created_at,
            gap_limit,
            scan_gap,
            labels,
            last_sync,
            last_failure,
            complete_at,
            cached,
            live_pinned,
            timelock_alerts,
        }
    }
}

/// The stored form of a wallet: the form of [`WalletMeta`], gap limit
/// included. Every build up to this one requires the field to open a
/// vault, and writes the setting over it before any use: what is
/// written there is never read back.
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
struct StoredForm(WalletMeta);

impl From<StoredMeta> for StoredForm {
    fn from(meta: StoredMeta) -> Self {
        StoredForm(meta.presented(DEFAULT_GAP_LIMIT))
    }
}

impl From<StoredForm> for StoredMeta {
    fn from(StoredForm(meta): StoredForm) -> Self {
        meta.into()
    }
}

/// A wallet as the apps read it, as the vault keeps it: without the gap
/// limit, the setting's.
impl From<WalletMeta> for StoredMeta {
    fn from(meta: WalletMeta) -> Self {
        let WalletMeta {
            id,
            name,
            icon,
            network,
            kind,
            recognized_as,
            created_at,
            gap_limit: _,
            scan_gap,
            labels,
            last_sync,
            last_failure,
            complete_at,
            cached,
            live_pinned,
            timelock_alerts,
        } = meta;
        StoredMeta {
            id,
            name,
            icon,
            network,
            kind,
            recognized_as,
            created_at,
            scan_gap,
            labels,
            last_sync,
            last_failure,
            complete_at,
            cached,
            live_pinned,
            timelock_alerts,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORED: &str = r#"{"id":"w","name":"Cold","icon":"wallet","network":"signet","kind":{"type":"single_address","address":"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"},"recognized_as":"address","created_at":1,"gap_limit":35,"scan_gap":20,"labels":{},"last_sync":null,"cached":{"balance":{"confirmed":0,"trusted_pending":0,"untrusted_pending":0,"immature":0,"total":0},"tx_count":0}}"#;

    /// The vault keeps no gap limit of a wallet: one stored with its own
    /// reads as any other, presented with the setting's. It is written
    /// back in the form every build reads, gap limit included, which
    /// the builds that require it write the setting over.
    #[test]
    fn a_stored_wallet_takes_the_gap_limit_of_the_settings() {
        let stored: StoredMeta = serde_json::from_str(STORED).unwrap();
        assert_eq!(stored.scan_gap, 20);
        assert_eq!(stored.clone().presented(50).gap_limit, 50);

        let written = serde_json::to_value(&stored).unwrap();
        assert_eq!(written["gap_limit"], DEFAULT_GAP_LIMIT);
        assert_eq!(written["scan_gap"], 20);
        let older: WalletMeta = serde_json::from_value(written).unwrap();
        assert_eq!(StoredMeta::from(older), stored);
    }

    /// A wallet stored before pinning existed reads as not pinned and
    /// is stored back as it was; a pinned one says so.
    #[test]
    fn a_wallet_is_stored_pinned_only_when_pinned() {
        let stored = r#"{"id":"w","name":"Cold","icon":"wallet","network":"signet","kind":{"type":"single_address","address":"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"},"recognized_as":"address","created_at":1,"gap_limit":20,"scan_gap":20,"labels":{},"last_sync":null,"cached":{"balance":{"confirmed":0,"trusted_pending":0,"untrusted_pending":0,"immature":0,"total":0},"tx_count":0}}"#;
        let meta: WalletMeta = serde_json::from_str(stored).unwrap();
        assert!(!meta.live_pinned);
        let written = serde_json::to_string(&meta).unwrap();
        assert!(!written.contains("live_pinned"), "{written}");
        let pinned = WalletMeta {
            live_pinned: true,
            ..meta
        };
        let written = serde_json::to_string(&pinned).unwrap();
        assert!(written.contains(r#""live_pinned":true"#), "{written}");
        assert!(
            serde_json::from_str::<WalletMeta>(&written)
                .unwrap()
                .live_pinned
        );
    }

    #[test]
    fn icon_reads_snake_case_and_forgives_the_unknown() {
        assert_eq!(
            serde_json::to_string(&WalletIcon::PiggyBank).unwrap(),
            "\"piggy_bank\""
        );
        assert_eq!(
            serde_json::from_str::<WalletIcon>("\"map_pin\"").unwrap(),
            WalletIcon::MapPin
        );
        // A name a newer build invented, or a vault from before icons
        // existed, both read as the plain wallet rather than refusing
        // the whole vault.
        assert_eq!(
            serde_json::from_str::<WalletIcon>("\"dragon\"").unwrap(),
            WalletIcon::Wallet
        );
        let before_icons = STORED.replace("\"icon\":\"wallet\",", "");
        assert_ne!(before_icons, STORED);
        assert_eq!(
            serde_json::from_str::<StoredMeta>(&before_icons)
                .unwrap()
                .icon,
            WalletIcon::Wallet
        );
    }
}
