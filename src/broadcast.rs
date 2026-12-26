//! Broadcasting a transaction somebody else signed.
//!
//! Gerfaut never signs. What it can do is take a finished transaction,
//! whatever the container (a PSBT with every signature in it, or the
//! raw transaction itself), show what it does before anything leaves
//! the machine, hand it to the network, and follow it until it
//! confirms. The decoding here is pure: no key, no network. The
//! [`crate::WalletManager`] adds what only the chain or the watched
//! wallets know (previous outputs, ownership) and does the broadcast.
//!
//! Accepted forms, all detected from the content and never from a file
//! extension: PSBT as base64, as hex, or as the binary file (`.psbt`,
//! magic `psbt\xff`); raw transaction as hex or as the binary file
//! (`.txn`, `.tx`); either of those inside a `ur:crypto-psbt`, a
//! `ur:bytes` or a BBQr envelope pasted or scanned.

use std::collections::HashMap;

use bdk_wallet::bitcoin::consensus::encode;
use bdk_wallet::bitcoin::script::Instruction;
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::sighash::{EcdsaSighashType, TapSighashType};
use bdk_wallet::bitcoin::{OutPoint, Psbt, Script, Transaction, TxIn, TxOut, Txid, Witness};
use bdk_wallet::miniscript::psbt::PsbtExt;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::network::Network;
use crate::wallet::tx_extras::{OpReturnData, op_return_of};

mod signing;
pub(crate) mod traces;
pub use signing::{Satisfaction, SigningHints};

/// Largest input accepted, in characters: a fully signed transaction
/// with hundreds of inputs fits many times over.
const MAX_INPUT_LEN: usize = 4_000_000;

/// PSBT file magic, BIP-174.
const PSBT_MAGIC: &[u8] = b"psbt\xff";

/// Fee rate above which the preview says so, in sat/vB. Nothing on
/// the chain justifies it outside an emergency, and a wrong unit in the
/// signing software is the usual cause.
pub const HIGH_FEE_RATE_SAT_VB: f64 = 500.0;

/// Fee above this share of what the inputs bring is called out.
pub const HIGH_FEE_SHARE: f64 = 0.10;

fn tx_error(detail: impl Into<String>) -> CoreError {
    CoreError::InvalidInput {
        kind: "transaction",
        detail: detail.into(),
    }
}

/// The container the transaction came in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxSource {
    RawTransaction,
    Psbt,
}

/// The wallet a side of the transaction belongs to, when it is one of
/// the watched ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletRef {
    pub id: String,
    pub name: String,
}

/// One input of the transaction to broadcast.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TxInputPreview {
    pub txid: String,
    pub vout: u32,
    /// Value of the output being spent, when known: from a watched
    /// wallet or from the backend first, from the PSBT only when neither
    /// knows the coin. Within the PSBT, the previous transaction it
    /// carries counts before its bare witness entry: the outpoint pins
    /// the transaction's txid, and nothing pins the entry.
    pub value_sats: Option<u64>,
    /// Address of the output being spent, when known.
    pub address: Option<String>,
    /// Whether this input carries what the network needs to accept it:
    /// a final script or witness. A PSBT input with partial signatures
    /// that could be finalized counts as signed.
    pub signed: bool,
    /// The watched wallet that owns the coin, when any.
    pub wallet: Option<WalletRef>,
}

/// One output of the transaction to broadcast.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TxOutputPreview {
    pub index: u32,
    pub value_sats: u64,
    /// Address, when the script has one.
    pub address: Option<String>,
    /// Decoded OP_RETURN payload, for data-carrying outputs.
    pub op_return: Option<OpReturnData>,
    /// The watched wallet that receives this output, when any.
    pub wallet: Option<WalletRef>,
    /// Output on a watched wallet's change keychain.
    pub change: bool,
}

/// A caution the person should read before broadcasting. The
/// transaction is theirs and the preview only makes it legible: a
/// caution blocks the send only when the network is sure to refuse
/// the transaction as it stands (see [`TxWarning::blocking`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxWarningKind {
    /// Some inputs carry no signature: the network will refuse it.
    Unsigned,
    /// The fee rate is far above anything the chain asks for.
    HighFeeRate,
    /// The fee takes a large share of what the inputs bring.
    HighFeeShare,
    /// A time lock keeps the transaction out of the chain for now.
    Locked,
    /// An input was not found on this network.
    InputUnknown,
    /// An input was already spent, by this transaction or another.
    /// Blocks once the spend is in a block and the transaction that
    /// makes it was seen spending the coin; one still waiting in the
    /// mempool may be what this transaction replaces.
    InputSpent,
    /// This very transaction is already waiting in the mempool: it was
    /// broadcast before, and sending it again does no harm.
    InMempool,
    /// The PSBT declares a coin other than the one the wallet or the
    /// backend holds at that outpoint, or other than the one its own
    /// previous transaction pays: another value, another script.
    InputMismatch,
    /// The fee could not be computed: an input's value is unknown, the
    /// amounts are past all the bitcoin there will ever be, or the
    /// outputs pay more than the inputs bring. Blocks when the outputs
    /// alone are past that limit, or when they pay more than inputs
    /// whose every amount is proven.
    FeeUnknown,
    /// An output below the dust threshold.
    DustOutput,
    /// An OP_RETURN output carries an amount: no one can ever spend it.
    BurnedOutput,
    /// The transaction spends coins of a watched wallet.
    SpendsWatched,
    /// An input is signed with `SIGHASH_NONE` or `SIGHASH_SINGLE`: its
    /// signature leaves some or all of the outputs open, and whoever
    /// relays or mines the transaction can send that money elsewhere.
    UncommittedOutputs,
}

/// How loudly a caution should be read.
///
/// One question decides it, and the core answers it once so the two
/// applications cannot drift into two tables: **can the person lose
/// funds or lose privacy?** Anything else is worth reading, not worth
/// the most expensive colour of the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxSeverity {
    /// Funds or privacy are at stake.
    Alert,
    /// Worth reading; nothing is at risk.
    Info,
}

impl TxWarningKind {
    /// The tone this caution is read in.
    pub fn severity(self) -> TxSeverity {
        match self {
            // Believing a transaction went out when it cannot is how a
            // person ships goods against a payment that never lands.
            TxWarningKind::Unsigned | TxWarningKind::InputSpent => TxSeverity::Alert,
            // A fee far above what the chain asks, or eating a large
            // share of the inputs, is money gone the moment it is sent.
            TxWarningKind::HighFeeRate | TxWarningKind::HighFeeShare => TxSeverity::Alert,
            // So are sats put in an output no one can spend.
            TxWarningKind::BurnedOutput => TxSeverity::Alert,
            // A PSBT that declares a coin other than the one the chain
            // holds hides what the transaction really costs: the fee it
            // shows is whatever its author chose, and the signature is
            // valid over the real one.
            TxWarningKind::InputMismatch => TxSeverity::Alert,
            // A signature that leaves outputs open hands them to the
            // first node that relays it: the outputs shown are a
            // suggestion, not what will be paid.
            TxWarningKind::UncommittedOutputs => TxSeverity::Alert,
            // Nothing here costs anything: an input the backend has not
            // indexed, a time lock, a fee that could not be computed, an
            // output under the dust threshold, a coin of a watched
            // wallet being spent, a transaction the network already
            // holds. All of them are worth reading.
            TxWarningKind::InputUnknown
            | TxWarningKind::InMempool
            | TxWarningKind::Locked
            | TxWarningKind::FeeUnknown
            | TxWarningKind::DustOutput
            | TxWarningKind::SpendsWatched => TxSeverity::Info,
        }
    }
}

/// A caution with its human-readable text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxWarning {
    pub kind: TxWarningKind,
    pub message: String,
    /// The same caution with its amounts hidden, for a screen that hides
    /// them. `None` when `message` tells none.
    #[serde(default)]
    pub masked_message: Option<String>,
    /// The tone to read it in. Derived from `kind`; carried on the wire
    /// so a screen never has to decide, and a kind added later cannot
    /// fall through a hand-written table into an untoned panel.
    pub severity: TxSeverity,
    /// Whether the network is sure to refuse the transaction while this
    /// holds: a signature missing, a coin already spent in a block by a
    /// transaction seen spending it, outputs past all the bitcoin there
    /// will ever be, or outputs over
    /// inputs whose every amount is proven (by a watched wallet, the
    /// backend, or the previous transaction a PSBT carries). A preview
    /// with one is not ready, so neither application can send it, and
    /// neither says it is ready. Never set on a node's policy (dust), on
    /// an amount only declared, on what a backend could not say, or on a
    /// time lock read against a tip the device may not have caught up
    /// with: a send the node refuses costs a message, a send wrongly
    /// held back costs the send.
    #[serde(default)]
    pub blocking: bool,
}

/// How both applications write an amount they hide.
const HIDDEN_AMOUNT: &str = "•••••";

impl TxWarning {
    fn new(kind: TxWarningKind, message: impl Into<String>) -> Self {
        TxWarning {
            severity: kind.severity(),
            kind,
            message: message.into(),
            masked_message: None,
            blocking: false,
        }
    }

    /// Two sources that disagree on a coin, one after the other. `say`
    /// writes the sentence around what each of them says it is worth:
    /// hidden, it still tells whether the amounts are what differs.
    fn mismatch(one: &TxOut, other: &TxOut, say: impl Fn(&str, &str) -> String) -> Self {
        let sats = |coin: &TxOut| format!("{} sats", coin.value.to_sat());
        let second = if one.value == other.value {
            "the same amount"
        } else {
            "another amount"
        };
        TxWarning {
            masked_message: Some(say(HIDDEN_AMOUNT, second)),
            ..TxWarning::new(TxWarningKind::InputMismatch, say(&sats(one), &sats(other)))
        }
    }

    /// A caution the network is sure to refuse the transaction over.
    fn refused(kind: TxWarningKind, message: impl Into<String>) -> Self {
        TxWarning {
            blocking: true,
            ..TxWarning::new(kind, message)
        }
    }
}

/// Where a transaction stands before it is sent: what the readiness pill
/// of either application says, decided here once so neither screen has
/// to work it out of the cautions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxReadiness {
    /// Every input signed, and nothing the network is sure to refuse.
    Ready,
    /// The network is sure to refuse it for something a signature does
    /// not fix: a coin spent in a block, outputs past all the bitcoin
    /// there will ever be, or outputs worth more than inputs whose every
    /// amount is proven. Said before a missing signature, since signing
    /// again changes neither.
    Refused,
    /// Some inputs carry no signature, and that is all that holds it.
    Unsigned,
    /// Signed, and already waiting in the mempool: it was broadcast
    /// before. It can be sent again, which does no harm.
    InMempool,
}

impl TxReadiness {
    /// Whether a transaction that stands here can be sent: every input
    /// signed, and no caution the network is sure to refuse it for
    /// ([`TxWarning::blocking`]).
    pub fn sendable(self) -> bool {
        matches!(self, Self::Ready | Self::InMempool)
    }
}

/// What the fee rate is measured on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeeRateBasis {
    /// The transaction as it will be sent: every input signed.
    Exact,
    /// The transaction once signed, each missing signature counted at
    /// the most it can weigh: the rate it will pay, give or take a few
    /// bytes, and never more.
    Estimated,
    /// The transaction as it is, some signatures missing and their
    /// weight unknown: signatures only add weight, so the rate once
    /// signed is this one at most.
    UpperBound,
}

/// Everything shown before broadcasting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TxPreview {
    pub txid: String,
    pub source: TxSource,
    pub network: Network,
    pub inputs: Vec<TxInputPreview>,
    pub outputs: Vec<TxOutputPreview>,
    /// Fee in satoshis, when every input's value is known, no amount is
    /// past all the bitcoin there will ever be, and the outputs pay no
    /// more than the inputs bring.
    pub fee_sats: Option<u64>,
    /// The fee over the virtual size the transaction has once signed:
    /// see `fee_rate_basis` for how that size is known.
    pub fee_rate_sat_vb: Option<f64>,
    /// Whether the rate is the one paid, an estimate of it before the
    /// signatures are in, or the most it can be.
    pub fee_rate_basis: FeeRateBasis,
    /// Why there is no fee, in the words of the caution that says it:
    /// what each application repeats where the send is decided. `None`
    /// when there is a fee.
    pub fee_unknown_reason: Option<String>,
    /// Whether a value shown for an input is one nothing proves: a
    /// witness entry the PSBT declares, or a watched address's listing
    /// the backend did not back with the transaction, with no wallet
    /// engine and no previous transaction behind it. The inputs total
    /// and the fee rest on that word then, and say so.
    pub amounts_declared: bool,
    /// Whether one of those values is a watched address's listing, the
    /// server's figure, rather than the PSBT's own word: what nothing
    /// proves is then not only what the PSBT claims, and the mark on the
    /// amounts says it neutrally.
    pub amounts_listed: bool,
    /// Virtual size in vbytes, of the transaction as it is: before its
    /// signatures when some are missing.
    pub vsize: u64,
    /// Weight units.
    pub weight: u64,
    /// Serialized size in bytes.
    pub size: u64,
    pub version: i32,
    /// Absolute lock time, as the consensus integer: a block height
    /// below 500 000 000, a unix timestamp above.
    pub locktime: u32,
    /// Whether the transaction signals replaceability (BIP-125).
    pub rbf: bool,
    /// Where it stands, in the words of the readiness pill: whether it
    /// can be sent is [`TxPreview::ready`].
    pub readiness: TxReadiness,
    pub warnings: Vec<TxWarning>,
    /// The transaction as the network takes it, hex. Present only when
    /// ready: an unsigned transaction, or one the network is sure to
    /// refuse, has nothing to broadcast.
    pub hex: Option<String>,
}

impl TxPreview {
    /// Whether the transaction can be sent: what `readiness` says, and
    /// what `hex` being there says to an application.
    pub fn ready(&self) -> bool {
        self.readiness.sendable()
    }
}

/// Outcome of a broadcast.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadcastReport {
    pub txid: String,
    /// Host that accepted the transaction.
    pub backend: String,
    /// Unix timestamp, seconds.
    pub at: u64,
}

/// Where a sent transaction stands, in one word: what the status pill of
/// either application says, decided here once so neither screen has to
/// work it out of `found` and `confirmed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BroadcastStanding {
    /// The backend does not have it: not relayed yet, or dropped out of
    /// the mempool (evicted or replaced). Sending it again does no harm.
    NotSeen,
    /// The backend holds it, and no block it can prove does.
    InMempool,
    /// Proven in a block.
    Confirmed,
}

/// Where a transaction stands, as the backend sees it. Build it with
/// [`BroadcastStatus::new`], as the core does: the flat fields and
/// `standing` then tell the same story.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadcastStatus {
    pub txid: String,
    /// The one word for where it stands; the fields below say the same,
    /// flat, for an application that reads them.
    pub standing: BroadcastStanding,
    /// Whether the backend knows the transaction at all. A transaction
    /// can drop out of the mempool: evicted, replaced, or never relayed.
    pub found: bool,
    pub confirmed: bool,
    pub block_height: Option<u32>,
    /// Confirmations at the time of the check; 0 while pending.
    pub confirmations: u32,
    /// Host that answered.
    pub backend: String,
    /// Unix timestamp, seconds.
    pub at: u64,
}

impl BroadcastStatus {
    /// Where `txid` stands at `backend`: unknown to it when not `found`,
    /// in its mempool when found with no proven block, confirmed at
    /// `block_height` otherwise, counted against `tip_height`. A height
    /// for a transaction the backend does not have counts for nothing.
    pub fn new(
        txid: String,
        found: bool,
        block_height: Option<u32>,
        tip_height: u32,
        backend: String,
        at: u64,
    ) -> Self {
        let block_height = block_height.filter(|_| found);
        let standing = match (found, block_height) {
            (false, _) => BroadcastStanding::NotSeen,
            (true, None) => BroadcastStanding::InMempool,
            (true, Some(_)) => BroadcastStanding::Confirmed,
        };
        Self {
            txid,
            standing,
            found,
            confirmed: block_height.is_some(),
            block_height,
            confirmations: block_height
                .map(|height| tip_height.saturating_sub(height) + 1)
                .unwrap_or(0),
            backend,
            at,
        }
    }
}

/// How many broadcasts the vault remembers, every network together.
pub const RECENT_BROADCASTS: usize = 10;

/// A transaction this app handed to the network, kept so that where it
/// stands can be asked again after a restart: see
/// [`crate::WalletManager::recent_broadcasts`]. Nothing in it is not
/// already public once it is sent: no PSBT, nothing of a wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentBroadcast {
    pub txid: String,
    pub network: Network,
    /// The transaction as sent, hex: what a status check decodes.
    pub hex: String,
    /// Host that accepted it. Empty for one the Android app remembered
    /// before the vault did, which did not keep it.
    #[serde(default)]
    pub backend: String,
    /// Unix timestamp, seconds.
    pub at: u64,
}

impl RecentBroadcast {
    /// Whether `hex` reads as a transaction whose txid is `txid`.
    pub(crate) fn holds_together(&self) -> bool {
        encode::deserialize_hex::<Transaction>(&self.hex)
            .is_ok_and(|tx| tx.compute_txid().to_string() == self.txid)
    }
}

/// A transaction decoded from any accepted form, before the chain is
/// consulted.
#[derive(Debug, Clone)]
pub struct DecodedTx {
    pub source: TxSource,
    /// The transaction as it will be sent: extracted from the PSBT
    /// when every input could be finalized, the unsigned skeleton
    /// otherwise (for the preview only).
    pub tx: Transaction,
    /// Per input: signed, value and script of the coin spent when the
    /// container carried them.
    pub inputs: Vec<DecodedInput>,
    pub ready: bool,
}

#[derive(Debug, Clone)]
pub struct DecodedInput {
    pub signed: bool,
    /// Value and script of the coin spent, when the container carried
    /// them. A PSBT input may describe the coin twice: by the previous
    /// transaction, whose txid the outpoint pins, and by a bare witness
    /// entry nothing pins. The transaction is the one read; the entry
    /// stands in only when the transaction is absent.
    pub prevout: Option<TxOut>,
    /// Whether `prevout` is proven: read in the previous transaction,
    /// whose txid the outpoint commits to, so it is the coin as surely as
    /// a wallet's or a backend's word. A witness entry alone proves
    /// nothing.
    pub prevout_proven: bool,
    /// The witness entry, kept only when the same input also carries
    /// the previous transaction and the two disagree. Never the amount
    /// shown: what the PSBT's author declared, for the caution that
    /// names it.
    pub disputed_witness_utxo: Option<TxOut>,
    /// The signature hash type of a signature on this input that does
    /// not cover every output, `SIGHASH_NONE` or `SIGHASH_SINGLE` with
    /// or without `ANYONECANPAY`, spelled that way. `None` when every
    /// signature found covers every output.
    pub loose_sighash: Option<String>,
    /// What a PSBT input finalized on its own carries, when the rest of
    /// the PSBT is not: the transaction read is then the unsigned
    /// skeleton, which leaves it out, and the fee rate counts it back.
    pub finalized: Option<Satisfaction>,
    /// What the PSBT says about how the input will be signed, for the
    /// weight its signatures will add.
    pub hints: SigningHints,
}

/// Decodes a transaction from text: base64 PSBT, hex PSBT, hex raw
/// transaction, or a QR envelope around one of those. Binary files are
/// passed as hex by the apps.
pub fn decode_transaction(input: &str) -> CoreResult<DecodedTx> {
    let mut text = squeezed(input)?;
    if crate::input::qr::is_envelope(&text) {
        let progress = crate::input::qr::open_pasted(&text)?;
        let Some(inner) = progress.text else {
            return Err(crate::input::qr::pasted_part(&text, progress.total));
        };
        // Read the way the text around it was, whitespace taken out, so
        // that an envelope split by a space is seen for one.
        text = crate::input::qr::opened_once(squeezed(&inner)?)?;
    }
    let bytes = decode_bytes(&text)?;
    decode_bytes_as_transaction(&bytes)
}

/// The text with all its whitespace taken out, as a transaction is
/// written with none: refused when nothing is left, or too much.
fn squeezed(input: &str) -> CoreResult<String> {
    let text: String = input.split_whitespace().collect();
    if text.is_empty() {
        return Err(tx_error("empty input"));
    }
    if text.len() > MAX_INPUT_LEN {
        return Err(tx_error("input too large"));
    }
    Ok(text)
}

/// Decodes raw bytes: a PSBT file or a serialized transaction.
pub fn decode_bytes_as_transaction(bytes: &[u8]) -> CoreResult<DecodedTx> {
    if bytes.starts_with(PSBT_MAGIC) {
        let psbt = Psbt::deserialize(bytes).map_err(|e| tx_error(format!("invalid PSBT: {e}")))?;
        return decode_psbt(psbt);
    }
    let tx: Transaction = encode::deserialize(bytes).map_err(|_| {
        tx_error(
            "not a transaction: expected a PSBT (base64, hex or .psbt file) or a signed \
             transaction (hex or .txn file)",
        )
    })?;
    if tx.input.is_empty() {
        return Err(tx_error("the transaction spends nothing"));
    }
    if let Some((later, earlier)) = repeated_outpoint(&tx.input) {
        return Err(tx_error(format!(
            "input {later} spends the same coin as input {earlier}"
        )));
    }
    let inputs = tx
        .input
        .iter()
        .map(|input| DecodedInput {
            signed: !input.script_sig.is_empty() || !input.witness.is_empty(),
            prevout: None,
            prevout_proven: false,
            disputed_witness_utxo: None,
            loose_sighash: loose_sighash_in(&input.script_sig, &input.witness),
            finalized: None,
            hints: SigningHints::default(),
        })
        .collect::<Vec<_>>();
    let ready = inputs.iter().all(|input| input.signed);
    Ok(DecodedTx {
        source: TxSource::RawTransaction,
        tx,
        inputs,
        ready,
    })
}

/// Text to bytes: hex first (a hex string is unambiguous), base64 next.
fn decode_bytes(text: &str) -> CoreResult<Vec<u8>> {
    if text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return data_encoding::HEXLOWER_PERMISSIVE
            .decode(text.as_bytes())
            .map_err(|_| tx_error("invalid hex"));
    }
    let padded = match text.len() % 4 {
        0 => text.to_owned(),
        rem => format!("{text}{}", "=".repeat(4 - rem)),
    };
    data_encoding::BASE64
        .decode(padded.as_bytes())
        .or_else(|_| data_encoding::BASE64URL.decode(padded.as_bytes()))
        .map_err(|_| tx_error("not hex and not base64"))
}

/// A PSBT is ready when every input can be finalized from what it
/// carries. Finalizing turns partial signatures into the final script
/// or witness; it needs no key, only the signatures already present.
fn decode_psbt(mut psbt: Psbt) -> CoreResult<DecodedTx> {
    if psbt.unsigned_tx.input.is_empty() {
        return Err(tx_error("the PSBT spends nothing"));
    }
    if let Some((later, earlier)) = repeated_outpoint(&psbt.unsigned_tx.input) {
        return Err(tx_error(format!(
            "invalid PSBT: input {later} spends the same coin as input {earlier}"
        )));
    }
    // Checked before the finalizer runs, which reads the spent output
    // of a previous transaction by index without looking whether it
    // exists. A previous transaction that is not the one this input
    // spends describes some other coin: whatever it says about the
    // value is false by construction, and a legacy signature never
    // covers the amount to contradict it. Refused as the malformed
    // PSBT it is, rather than read for a value nothing vouches for.
    for (index, input) in psbt.inputs.iter().enumerate() {
        let Some(prev) = &input.non_witness_utxo else {
            continue;
        };
        let outpoint = psbt.unsigned_tx.input[index].previous_output;
        if prev.compute_txid() != outpoint.txid {
            return Err(tx_error(format!(
                "invalid PSBT: input {index} carries a previous transaction that is not the \
                 one it spends"
            )));
        }
        if prev.output.len() <= outpoint.vout as usize {
            return Err(tx_error(format!(
                "invalid PSBT: input {index} spends an output its previous transaction does \
                 not have"
            )));
        }
    }
    // The finalizer folds the partial signatures into the final script
    // or witness, where they are read again below; an input it cannot
    // finish keeps them only here.
    let partial_loose: Vec<Option<String>> = psbt
        .inputs
        .iter()
        .map(|input| {
            let ecdsa = input.partial_sigs.values().map(|sig| sig.sighash_type);
            let schnorr = input
                .tap_key_sig
                .iter()
                .chain(input.tap_script_sigs.values())
                .map(|sig| sig.sighash_type);
            ecdsa
                .filter_map(loose_ecdsa)
                .chain(schnorr.filter_map(loose_schnorr))
                .next()
        })
        .collect();
    let secp = Secp256k1::verification_only();
    // Inputs the finalizer could not complete are the unsigned ones;
    // the error list names them by index.
    let unfinished: Vec<usize> = match psbt.finalize_mut(&secp) {
        Ok(()) => Vec::new(),
        Err(errors) => errors
            .iter()
            .filter_map(|error| match error {
                bdk_wallet::miniscript::psbt::Error::InputError(_, index) => Some(*index),
                _ => None,
            })
            .collect(),
    };
    let mut inputs = Vec::with_capacity(psbt.inputs.len());
    for (index, input) in psbt.inputs.iter().enumerate() {
        let outpoint = psbt.unsigned_tx.input[index].previous_output;
        // Signed as a raw transaction is: a script or a witness that
        // holds something. The finalizer takes a final field for done
        // as soon as it is there, empty or not, and an empty one is
        // what the extracted transaction would carry to the network.
        let final_present = input
            .final_script_sig
            .as_ref()
            .is_some_and(|script| !script.is_empty())
            || input
                .final_script_witness
                .as_ref()
                .is_some_and(|witness| !witness.is_empty());
        // The previous transaction, checked above to be the one this
        // input spends, is the truth about the coin: its txid commits
        // to every output in it. The witness entry commits to nothing
        // and only stands in when there is no transaction to read;
        // when both are there and disagree, the entry is what the
        // PSBT's author chose to declare, and it is kept for the
        // caution that says so.
        let from_previous = input
            .non_witness_utxo
            .as_ref()
            .and_then(|prev| prev.output.get(outpoint.vout as usize).cloned());
        let disputed_witness_utxo = match (&from_previous, &input.witness_utxo) {
            (Some(known), Some(declared)) if known != declared => Some(declared.clone()),
            _ => None,
        };
        let prevout_proven = from_previous.is_some();
        let prevout = from_previous.or_else(|| input.witness_utxo.clone());
        let no_witness = Witness::new();
        let loose_sighash = loose_sighash_in(
            input.final_script_sig.as_deref().unwrap_or(Script::new()),
            input.final_script_witness.as_ref().unwrap_or(&no_witness),
        )
        .or_else(|| partial_loose[index].clone());
        let signed = final_present && !unfinished.contains(&index);
        inputs.push(DecodedInput {
            signed,
            prevout,
            prevout_proven,
            disputed_witness_utxo,
            loose_sighash,
            finalized: signed.then(|| {
                Satisfaction::of_final(
                    input.final_script_sig.as_ref(),
                    input.final_script_witness.as_ref(),
                )
            }),
            hints: SigningHints::of_psbt_input(input),
        });
    }
    let ready = inputs.iter().all(|input| input.signed);
    let tx = if ready {
        psbt.extract_tx_unchecked_fee_rate()
    } else {
        psbt.unsigned_tx.clone()
    };
    Ok(DecodedTx {
        source: TxSource::Psbt,
        tx,
        inputs,
        ready,
    })
}

/// The first signature hash type found on an input's signatures that
/// leaves outputs open, spelled the way the protocol names it.
///
/// Signatures are recognised by their shape, without the coin they
/// spend: a strict DER signature followed by its type byte, anywhere;
/// and in a witness, a 65-byte Schnorr signature, whose last byte is
/// its type. The script and the control block that end a taproot
/// script-path witness, and its annex, are set aside first, since a
/// control block can be 65 bytes long too; a 65-byte push in a legacy
/// script is an uncompressed public key, and is never read as one.
fn loose_sighash_in(script_sig: &Script, witness: &Witness) -> Option<String> {
    let mut elements: Vec<&[u8]> = witness.iter().collect();
    if elements.len() >= 2 && elements.last().is_some_and(|e| e.first() == Some(&0x50)) {
        elements.pop();
    }
    if elements.len() >= 2 && elements.last().is_some_and(|e| is_control_block(e)) {
        elements.truncate(elements.len() - 2);
    }
    let in_witness = elements.into_iter().find_map(|element| {
        match bdk_wallet::bitcoin::ecdsa::Signature::from_slice(element) {
            Ok(sig) => loose_ecdsa(sig.sighash_type),
            Err(_) if element.len() == 65 => {
                bdk_wallet::bitcoin::taproot::Signature::from_slice(element)
                    .ok()
                    .and_then(|sig| loose_schnorr(sig.sighash_type))
            }
            Err(_) => None,
        }
    });
    in_witness.or_else(|| {
        script_sig
            .instructions()
            .find_map(|instruction| match instruction {
                Ok(Instruction::PushBytes(bytes)) => {
                    bdk_wallet::bitcoin::ecdsa::Signature::from_slice(bytes.as_bytes())
                        .ok()
                        .and_then(|sig| loose_ecdsa(sig.sighash_type))
                }
                _ => None,
            })
    })
}

/// A taproot control block: a leaf version byte, the internal key, and
/// up to 128 hashes of the path.
fn is_control_block(element: &[u8]) -> bool {
    element.len() >= 33
        && (element.len() - 33).is_multiple_of(32)
        && element.len() <= 33 + 32 * 128
        && element[0] & 0xfe == 0xc0
}

fn loose_ecdsa(kind: EcdsaSighashType) -> Option<String> {
    use EcdsaSighashType as T;
    matches!(
        kind,
        T::None | T::Single | T::NonePlusAnyoneCanPay | T::SinglePlusAnyoneCanPay
    )
    .then(|| kind.to_string())
}

fn loose_schnorr(kind: TapSighashType) -> Option<String> {
    use TapSighashType as T;
    matches!(
        kind,
        T::None | T::Single | T::NonePlusAnyoneCanPay | T::SinglePlusAnyoneCanPay
    )
    .then(|| kind.to_string())
}

/// The first input that spends a coin an earlier one already spends,
/// as `(later, earlier)`. No block takes such a transaction, and a
/// preview that summed its inputs as they come would count the coin
/// twice and show a fee nothing pays.
fn repeated_outpoint(inputs: &[TxIn]) -> Option<(usize, usize)> {
    let mut seen = HashMap::with_capacity(inputs.len());
    inputs.iter().enumerate().find_map(|(index, input)| {
        seen.insert(input.previous_output, index)
            .map(|earlier| (index, earlier))
    })
}

/// True when the text looks like a transaction rather than wallet
/// material: used by the import classifier to point people at the
/// right page instead of printing "unrecognized".
pub fn looks_like_transaction(input: &str) -> bool {
    decode_transaction(input).is_ok()
}

// --- preview ------------------------------------------------------------

/// What the manager learned about an input beyond the container.
#[derive(Debug, Clone, Default)]
pub struct InputFacts {
    pub prevout: Option<TxOut>,
    pub wallet: Option<WalletRef>,
    /// Whether the backend says the coin is already spent.
    pub spent: Option<bool>,
    /// The transaction that spends it, when it is spent and the wallet
    /// or the backend named it.
    pub spent_by: Option<SpentBy>,
    /// Whether `prevout` is a watched address's listing (`listunspent`,
    /// `/utxo`): a figure the server gives and no txid backs. It is
    /// shown, but it proves nothing.
    pub listed: bool,
    /// What a watched address listed for this coin when the previous
    /// transaction the PSBT carries contradicts it: set aside with its
    /// attribution and its "unspent", said in a caution, and the coin
    /// looked up as one no wallet holds.
    pub contradicted_listing: Option<(WalletRef, TxOut)>,
    /// Whether the backend was asked and did not know the outpoint.
    pub unknown: bool,
    /// Whether nothing could be asked at all: every endpoint tried
    /// stopped answering before this coin. Different from `unknown`,
    /// which is a backend's answer; this is the absence of one, and it
    /// leaves the PSBT's own declaration unconfronted.
    pub unchecked: bool,
    /// What signing will add to this input, when the watched wallet that
    /// holds the coin says it from its descriptor: the most its policy
    /// can take.
    pub satisfaction: Option<Satisfaction>,
}

/// The transaction that already spends a coin, as a watched wallet or
/// the backend named it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpentBy {
    pub txid: Txid,
    pub place: SpentIn,
}

/// Where the transaction that spends a coin stands, and how much of it
/// is more than the backend's word. Only [`SpentIn::Block`] settles the
/// coin and holds a broadcast back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpentIn {
    /// In the mempool, whoever says so: it can be replaced, and the
    /// transaction previewed may be the replacement.
    Mempool,
    /// In a block, on the backend's word alone: it named a transaction
    /// it could not show, or one that spends something else.
    BlockUnseen,
    /// The backend showed the transaction, its txid checked and this coin
    /// among its inputs, but not that it is in the block it names.
    BlockUnproven,
    /// Seen spending the coin, and in a block: proven by the backend, or
    /// held so by a watched wallet, whose syncs proved it.
    Block,
}

/// What the manager learned about an output beyond the script.
#[derive(Debug, Clone, Default)]
pub struct OutputFacts {
    pub wallet: Option<WalletRef>,
    pub change: bool,
}

/// Builds the preview from the decoded transaction and the facts the
/// manager gathered. Pure: everything network-bound happened before.
/// `tip_height` is the height a height lock is judged against: the
/// backend's at the time of the preview when it answered, since that is
/// the node the transaction goes to.
pub fn build_preview(
    decoded: &DecodedTx,
    network: Network,
    input_facts: &[InputFacts],
    output_facts: &[OutputFacts],
    tip_height: Option<u32>,
    now_secs: u64,
) -> TxPreview {
    let tx = &decoded.tx;

    // A coin the PSBT proves, read in the previous transaction its
    // outpoint commits to, is the coin itself: nothing outweighs it,
    // least of all a server's listing. Otherwise what the wallet or the
    // backend holds at that outpoint comes first: the PSBT's own word
    // about the coin it spends is its author's, and a finalized input is
    // never checked against anything. The PSBT fills in only where
    // neither knows it.
    let spent: Vec<Option<TxOut>> = (0..tx.input.len())
        .map(|i| {
            if decoded.inputs[i].prevout_proven {
                decoded.inputs[i].prevout.clone()
            } else {
                input_facts
                    .get(i)
                    .and_then(|f| f.prevout.clone())
                    .or_else(|| decoded.inputs[i].prevout.clone())
            }
        })
        .collect();
    let inputs: Vec<TxInputPreview> = tx
        .input
        .iter()
        .zip(&spent)
        .enumerate()
        .map(|(i, (input, prevout))| TxInputPreview {
            txid: input.previous_output.txid.to_string(),
            vout: input.previous_output.vout,
            value_sats: prevout.as_ref().map(|p| p.value.to_sat()),
            address: prevout
                .as_ref()
                .and_then(|p| network.address_of(&p.script_pubkey)),
            signed: decoded.inputs[i].signed,
            wallet: input_facts.get(i).and_then(|f| f.wallet.clone()),
        })
        .collect();

    let outputs: Vec<TxOutputPreview> = tx
        .output
        .iter()
        .enumerate()
        .map(|(i, output)| {
            let facts = output_facts.get(i).cloned().unwrap_or_default();
            TxOutputPreview {
                index: i as u32,
                value_sats: output.value.to_sat(),
                address: network.address_of(&output.script_pubkey),
                op_return: op_return_of(&output.script_pubkey),
                wallet: facts.wallet,
                change: facts.change,
            }
        })
        .collect();

    // Checked: the values are the transaction's own word, and those of
    // coins nothing else vouches for are the PSBT author's. Past every
    // bitcoin there is, a sum means nothing.
    let in_total: Option<u64> = inputs
        .iter()
        .map(|i| i.value_sats)
        .try_fold(0u64, |acc, v| v.and_then(|v| acc.checked_add(v)));
    // Past every bitcoin there will ever be, an amount is no amount.
    // Outputs that add up there are a consensus refusal whatever the
    // inputs bring. Inputs that add up there can only be the PSBT's word,
    // and a wrong one.
    let out_total = crate::chain::outputs_within_max_money(tx);
    let outputs_impossible = out_total.is_none();
    let max_money = bdk_wallet::bitcoin::Amount::MAX_MONEY.to_sat();
    let values_known = inputs.iter().all(|i| i.value_sats.is_some());
    let inputs_impossible = values_known && in_total.is_none_or(|total| total > max_money);
    let fee_sats = in_total
        .zip(out_total)
        .filter(|_| !outputs_impossible && !inputs_impossible)
        .and_then(|(total, out)| total.checked_sub(out));
    let vsize = tx.vsize() as u64;
    // The rate is paid on the transaction as it will be sent. Missing
    // signatures are weight still to come: counted in when every input
    // says what it will take, and otherwise the rate on the skeleton is
    // the most it can be.
    // Past that ceiling, the least the rate can plausibly be: each input
    // whose signatures weigh what nobody can tell counted at the heaviest
    // standard signature script there is. A fee far above what the chain
    // asks for even then is one to say.
    let missing = missing_signatures(decoded, input_facts, &spent);
    let (signed_vsize, fee_rate_basis, plausible_vsize) = if decoded.ready {
        (vsize, FeeRateBasis::Exact, vsize)
    } else if missing.iter().all(Option::is_some) {
        let known: Vec<Option<Satisfaction>> = missing.into_iter().flatten().collect();
        let once_signed = signing::weight_once_signed(tx, &known).to_vbytes_ceil();
        (once_signed, FeeRateBasis::Estimated, once_signed)
    } else {
        let heaviest: Vec<Option<Satisfaction>> = missing
            .into_iter()
            .map(|need| need.unwrap_or(Some(signing::PLAUSIBLE_HEAVIEST)))
            .collect();
        let plausible = signing::weight_once_signed(tx, &heaviest).to_vbytes_ceil();
        (vsize, FeeRateBasis::UpperBound, plausible)
    };
    let fee_rate_sat_vb = fee_sats.map(|fee| fee as f64 / signed_vsize as f64);

    // Whether each value shown is proven, input by input: by a wallet
    // engine or a backend, which read it in a transaction whose txid
    // they checked, or by the previous transaction a PSBT carries, whose
    // txid the outpoint commits to. A witness entry alone proves nothing,
    // and neither does a watched address's listing.
    let proven: Vec<bool> = (0..inputs.len())
        .map(|i| {
            input_facts
                .get(i)
                .is_some_and(|f| f.prevout.is_some() && !f.listed)
                || decoded.inputs[i].prevout_proven
        })
        .collect();
    let amounts_declared = inputs
        .iter()
        .zip(&proven)
        .any(|(input, &proven)| input.value_sats.is_some() && !proven);
    // The value shown for a coin the PSBT does not prove is the wallet's
    // or the backend's first: a listing still standing is the server's.
    let amounts_listed = (0..inputs.len()).any(|i| {
        !proven[i]
            && input_facts
                .get(i)
                .is_some_and(|f| f.listed && f.prevout.is_some())
    });

    let txid = tx.compute_txid();
    let mut warnings = Vec::new();
    let mut in_mempool = false;
    let unsigned = inputs.iter().filter(|i| !i.signed).count();
    if unsigned > 0 {
        warnings.push(TxWarning::refused(
            TxWarningKind::Unsigned,
            format!(
                "{}: the network will refuse this transaction. It has to go back to the \
                 signer.",
                unsigned_count(unsigned, inputs.len())
            ),
        ));
    }
    let place = |prevout: &TxOut| {
        network
            .address_of(&prevout.script_pubkey)
            .unwrap_or_else(|| format!("script {:x}", prevout.script_pubkey))
    };
    for (i, input) in decoded.inputs.iter().enumerate() {
        if let Some(kind) = &input.loose_sighash {
            warnings.push(TxWarning::new(
                TxWarningKind::UncommittedOutputs,
                format!(
                    "Input {i} is signed with {kind}, which leaves some or all of the outputs \
                     open: whoever relays or mines this transaction can send that money \
                     elsewhere. Have it signed again over every output (SIGHASH_ALL)."
                ),
            ));
        }
        // The PSBT disagrees with itself on the coin: the previous
        // transaction it carries, which the outpoint pins, pays one
        // thing, and its witness entry declares another. The amount
        // and the fee already go by the transaction; this says why.
        if let (Some(known), Some(declared)) = (&input.prevout, &input.disputed_witness_utxo) {
            warnings.push(TxWarning::mismatch(declared, known, |one, other| {
                format!(
                    "Input {i} is not what the PSBT says: its witness entry declares {one} on {}, \
                     but the previous transaction it carries, the one this input spends, pays \
                     {other} to {}. The value shown and the fee go by that transaction; whoever \
                     built this PSBT declared a different coin.",
                    place(declared),
                    place(known)
                )
            }));
        }
    }
    for (i, facts) in input_facts.iter().enumerate() {
        // The PSBT and the chain disagree on the coin: a value or a
        // script the signer was shown that is not the one being spent.
        if let (Some(known), Some(claimed)) = (
            facts.prevout.as_ref(),
            decoded.inputs.get(i).and_then(|d| d.prevout.as_ref()),
        ) && known != claimed
        {
            let source = facts
                .wallet
                .as_ref()
                .map_or("the backend", |wallet| wallet.name.as_str());
            warnings.push(if decoded.inputs[i].prevout_proven {
                // The previous transaction proves the coin; the other
                // word is what was listed, and it is the one in doubt.
                TxWarning::mismatch(known, claimed, |one, other| {
                    format!(
                        "Input {i} is not what {source} says: {source} knows this coin as {one} on \
                         {}, but the previous transaction the PSBT carries, the one this input \
                         spends, pays {other} to {}. The value shown and the fee go by that \
                         transaction.",
                        place(known),
                        place(claimed)
                    )
                })
            } else {
                TxWarning::mismatch(claimed, known, |one, other| {
                    format!(
                        "Input {i} is not what the PSBT says: it declares {one} on {}, but \
                         {source} knows this coin as {other} on {}. The fee shown goes by \
                         {source}; whoever built this PSBT was handed a different coin.",
                        place(claimed),
                        place(known)
                    )
                })
            });
        }
        // A listing a transaction contradicts: the previous one the PSBT
        // carries, set aside before the backend was asked, or the one the
        // backend handed over when asked about the coin.
        if let (Some((wallet, listed)), Some(proof)) = (
            &facts.contradicted_listing,
            spent.get(i).and_then(Option::as_ref),
        ) {
            let source = if decoded.inputs[i].prevout_proven {
                "the previous transaction the PSBT carries"
            } else {
                "the transaction the backend holds"
            };
            warnings.push(TxWarning::mismatch(listed, proof, |one, other| {
                format!(
                    "Input {i} is not what {} lists: its server lists this coin as {one} on {}, \
                     but {source}, the one this input spends, pays {other} to {}. The value shown \
                     and the fee go by that transaction.",
                    wallet.name,
                    place(listed),
                    place(proof)
                )
            }));
        }
        if facts.unknown {
            warnings.push(TxWarning::new(
                TxWarningKind::InputUnknown,
                format!(
                    "Input {i} was not found on {network}: the transaction may belong to \
                     another network, or spend a coin this backend does not know."
                ),
            ));
        } else if facts.unchecked && proven.get(i) == Some(&true) {
            // Nothing answered, but the previous transaction the PSBT
            // carries proves the value: what is left open is the coin's
            // standing on the chain, not what it is worth.
            warnings.push(TxWarning::new(
                TxWarningKind::InputUnknown,
                format!(
                    "Input {i} could not be checked: no backend answered about this coin. \
                     Its value is proven by the previous transaction the PSBT carries, the \
                     one this input spends; whether the coin is still there to spend is not."
                ),
            ));
        } else if facts.unchecked
            && facts.listed
            && let Some(wallet) = &facts.wallet
        {
            // Nothing answered about a coin a watched address listed: the
            // value shown is that listing, as old as the last sync.
            warnings.push(TxWarning::new(
                TxWarningKind::InputUnknown,
                format!(
                    "Input {i} could not be checked: no backend answered about this coin. Its \
                     value here, and the fee, are what the server listed for {} at the last \
                     sync, not something confirmed.",
                    wallet.name
                ),
            ));
        } else if facts.unchecked {
            // Saying it "was not found" would be a claim nobody made.
            // Nothing answered, so the value shown for this coin is the
            // transaction's own word, and the fee rests on it.
            warnings.push(TxWarning::new(
                TxWarningKind::InputUnknown,
                format!(
                    "Input {i} could not be checked: no backend answered about this coin. \
                     Its value here, and the fee, are what this transaction claims, not \
                     something confirmed."
                ),
            ));
        } else if facts
            .spent_by
            .is_some_and(|by| by.txid == txid && by.place == SpentIn::Mempool)
        {
            // This very transaction, waiting: said once for the whole of
            // it below, not coin by coin.
            in_mempool = true;
        } else if facts.spent == Some(true) {
            warnings.push(spent_caution(i, txid, facts.spent_by));
        }
    }
    if in_mempool {
        // A PSBT whose transaction already waits there, signed by whoever
        // sent it: telling the reader to take it back to the signer would
        // contradict the line below. Its inputs still read unsigned, and
        // the pill says the copy pasted is not, which is true.
        if !decoded.ready {
            warnings.retain(|w| w.kind != TxWarningKind::Unsigned);
        }
        warnings.push(TxWarning::new(
            TxWarningKind::InMempool,
            if decoded.ready {
                "This transaction is already waiting in the mempool: it was broadcast before. \
                 Broadcasting it again does no harm."
            } else {
                "This transaction is already waiting in the mempool, signed: it was broadcast \
                 before, and there is nothing left to send."
            },
        ));
    }
    // Every value known, every amount possible, and still no fee: the
    // outputs pay more than the inputs bring.
    let overspends =
        values_known && !outputs_impossible && !inputs_impossible && fee_sats.is_none();
    // That is a sure refusal only on amounts proven, every one of them:
    // a witness entry alone may be wrong, and the node goes by the coin,
    // not by the word.
    let vouched = proven.iter().all(|&proven| proven);
    match (fee_sats, fee_rate_sat_vb, in_total) {
        // No block takes it, whatever the inputs bring.
        (None, _, _) if outputs_impossible => warnings.push(TxWarning::refused(
            TxWarningKind::FeeUnknown,
            "The outputs pay more than all the bitcoin there will ever be: the network will \
             refuse this transaction."
                .to_owned(),
        )),
        (None, _, _) if inputs_impossible => warnings.push(TxWarning::new(
            TxWarningKind::FeeUnknown,
            "The coins this transaction spends add up to more than all the bitcoin there \
             will ever be, as it declares them: those amounts cannot be right."
                .to_owned(),
        )),
        // No block takes it, whichever node it reaches.
        (None, _, _) if overspends && vouched => warnings.push(TxWarning::refused(
            TxWarningKind::FeeUnknown,
            "The outputs pay more than the inputs bring: the network will refuse this \
             transaction."
                .to_owned(),
        )),
        (None, _, _) if overspends => warnings.push(TxWarning::new(
            TxWarningKind::FeeUnknown,
            "The outputs pay more than the inputs bring, by amounts nothing proves: if those \
             amounts are right, the network will refuse this transaction."
                .to_owned(),
        )),
        (None, _, _) => warnings.push(TxWarning::new(
            TxWarningKind::FeeUnknown,
            "The fee is unknown: the value of at least one input could not be \
                      established."
                .to_owned(),
        )),
        (Some(fee), Some(rate), Some(total)) => {
            // A rate read on a skeleton whose signatures weigh what nobody
            // can tell is only a ceiling: the caution goes by the least it
            // can plausibly be once signed, and says so.
            let (judged, measured) = match fee_rate_basis {
                FeeRateBasis::Exact => (rate, format!("{rate:.0} sat/vB")),
                FeeRateBasis::Estimated => (rate, format!("about {rate:.0} sat/vB once signed")),
                FeeRateBasis::UpperBound => {
                    let least = fee as f64 / plausible_vsize as f64;
                    (least, format!("at least {least:.0} sat/vB once signed"))
                }
            };
            if judged > HIGH_FEE_RATE_SAT_VB {
                warnings.push(TxWarning::new(
                    TxWarningKind::HighFeeRate,
                    format!(
                        "The fee rate is {measured}, far above what the chain asks for. A wrong \
                         unit in the signing software is the usual cause."
                    ),
                ));
            }
            if total > 0 && fee as f64 / total as f64 > HIGH_FEE_SHARE {
                warnings.push(TxWarning {
                    masked_message: Some(
                        "The fee takes a large share of what the inputs bring.".to_owned(),
                    ),
                    ..TxWarning::new(
                        TxWarningKind::HighFeeShare,
                        format!(
                            "The fee takes {:.0}% of what the inputs bring.",
                            100.0 * fee as f64 / total as f64
                        ),
                    )
                });
            }
        }
        _ => {}
    }
    let locktime = tx.lock_time.to_consensus_u32();
    // A lock binds only when an input's sequence leaves it on, and a
    // height lock lets the transaction into the block after the one it
    // names: into the mempool at a tip of `locktime`, not before.
    let locked = tx.is_lock_time_enabled()
        && if tx.lock_time.is_block_height() {
            tip_height.is_some_and(|tip| locktime > tip)
        } else {
            u64::from(locktime) > now_secs
        };
    if locked {
        warnings.push(TxWarning::new(
            TxWarningKind::Locked,
            if tx.lock_time.is_block_height() {
                format!(
                    "Time-locked until block {locktime}: the network will not accept it before."
                )
            } else {
                "Time-locked until a later date: the network will not accept it before.".to_owned()
            },
        ));
    }
    // The least a node relays by default, which depends on the script an
    // output pays: nothing for an OP_RETURN, 294 sats for P2WPKH, 330 for
    // P2WSH and P2TR, 546 for P2PKH.
    let limits: Vec<u64> = tx
        .output
        .iter()
        .map(|output| (output.value, output.script_pubkey.minimal_non_dust()))
        .filter(|(value, limit)| value < limit)
        .map(|(_, limit)| limit.to_sat())
        .collect();
    let dust = limits.len();
    if let Some(first) = limits.first() {
        // One figure only when it is the limit of every output counted.
        let named = if limits.iter().all(|limit| limit == first) {
            format!("{first} sats")
        } else {
            "the dust limit".to_owned()
        };
        let below = |limit: &str| {
            format!(
                "{dust} output{} below {limit}: most nodes refuse dust.",
                if dust == 1 { "" } else { "s" }
            )
        };
        warnings.push(TxWarning {
            masked_message: Some(below("the dust limit")),
            ..TxWarning::new(TxWarningKind::DustOutput, below(&named))
        });
    }
    let burned = outputs
        .iter()
        .filter(|o| o.op_return.is_some())
        .fold(0u64, |sum, o| sum.saturating_add(o.value_sats));
    if burned > 0 {
        let lost = |amount: &str| {
            format!(
                "This transaction puts {amount} in an OP_RETURN output. No one can ever spend \
                 it again."
            )
        };
        warnings.push(TxWarning {
            masked_message: Some(lost("an amount")),
            ..TxWarning::new(TxWarningKind::BurnedOutput, lost(&format!("{burned} sats")))
        });
    }
    let watched: Vec<&str> = inputs
        .iter()
        .filter_map(|i| i.wallet.as_ref().map(|w| w.name.as_str()))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    if !watched.is_empty() {
        warnings.push(TxWarning::new(
            TxWarningKind::SpendsWatched,
            format!("Spends coins of {}.", watched.join(", ")),
        ));
    }

    let fee_unknown_reason = warnings
        .iter()
        .find(|w| w.kind == TxWarningKind::FeeUnknown)
        .map(|w| w.message.clone());
    // A transaction the network is sure to refuse is not one to call
    // ready next to the caution that says so. A refusal a signature does
    // not fix is said before a missing signature.
    let refused = warnings
        .iter()
        .any(|w| w.blocking && w.kind != TxWarningKind::Unsigned);
    // Past a refusal, the one caution left that blocks is a missing
    // signature, which is what `decoded.ready` already says.
    let readiness = if refused {
        TxReadiness::Refused
    } else if !decoded.ready {
        TxReadiness::Unsigned
    } else if in_mempool {
        TxReadiness::InMempool
    } else {
        TxReadiness::Ready
    };
    let ready = readiness.sendable();
    TxPreview {
        txid: txid.to_string(),
        source: decoded.source,
        network,
        inputs,
        outputs,
        fee_sats,
        fee_rate_sat_vb,
        fee_rate_basis,
        fee_unknown_reason,
        amounts_declared,
        amounts_listed,
        vsize,
        weight: tx.weight().to_wu(),
        size: tx.total_size() as u64,
        version: tx.version.0,
        locktime,
        rbf: tx.is_explicitly_rbf(),
        readiness,
        warnings,
        hex: ready.then(|| encode::serialize_hex(tx)),
    }
}

/// What each input still lacks before the transaction is the one the
/// network takes: `Some(None)` for an input that carries it already,
/// `None` for one whose lack cannot be told. A finalized input counts as
/// it is; a watched wallet's coin, as its descriptor allows; any other,
/// by its script and what the PSBT carries about it.
fn missing_signatures(
    decoded: &DecodedTx,
    input_facts: &[InputFacts],
    spent: &[Option<TxOut>],
) -> Vec<Option<Option<Satisfaction>>> {
    decoded
        .tx
        .input
        .iter()
        .enumerate()
        .map(|(i, input)| {
            if !input.script_sig.is_empty() || !input.witness.is_empty() {
                return Some(None);
            }
            let described = &decoded.inputs[i];
            if let Some(done) = described.finalized {
                return Some(Some(done));
            }
            if let Some(policy) = input_facts.get(i).and_then(|f| f.satisfaction) {
                return Some(Some(policy));
            }
            let coin = spent.get(i)?.as_ref()?;
            signing::estimated(&coin.script_pubkey, &described.hints).map(Some)
        })
        .collect()
}

/// How many of the inputs carry no signature, in a sentence that agrees
/// with its count.
fn unsigned_count(unsigned: usize, total: usize) -> String {
    match (unsigned, total) {
        (1, 1) => "The input carries no signature".to_owned(),
        (u, t) if u == t => format!("None of the {t} inputs carries a signature"),
        (1, t) => format!("1 of {t} inputs carries no signature"),
        (u, t) => format!("{u} of {t} inputs carry no signature"),
    }
}

/// The caution for input `index`, already spent. It blocks only once
/// the spend is proven in a block, by a transaction seen spending the
/// coin: every node then refuses another spend of it. A backend that only
/// says so, naming a transaction it cannot show or a block it cannot
/// prove, gets a caution and no say on the send. A spend still waiting in
/// the mempool may be one this transaction replaces with a higher fee;
/// the node decides. This very transaction waiting there is said apart.
fn spent_caution(index: usize, txid: Txid, spent_by: Option<SpentBy>) -> TxWarning {
    let kind = TxWarningKind::InputSpent;
    let Some(by) = spent_by else {
        return TxWarning::new(
            kind,
            format!(
                "Input {index} is already spent. Either this transaction was broadcast \
                 before, or another one took the coin."
            ),
        );
    };
    let itself = by.txid == txid;
    match by.place {
        SpentIn::BlockUnseen => TxWarning::new(
            kind,
            format!(
                "The backend says input {index} is already spent in a block, but it could not \
                 show a transaction that spends it. Broadcast stays available: if the backend \
                 is right, the network will refuse this one."
            ),
        ),
        SpentIn::BlockUnproven if itself => TxWarning::new(
            kind,
            format!(
                "The backend says input {index} is already spent by this same transaction, in \
                 a block it could not prove. Broadcast stays available: if the backend is \
                 right, there is nothing left to broadcast."
            ),
        ),
        SpentIn::BlockUnproven => TxWarning::new(
            kind,
            format!(
                "The backend says input {index} is already spent by another transaction, in a \
                 block it could not prove. Broadcast stays available: if the backend is \
                 right, the network will refuse this one."
            ),
        ),
        SpentIn::Block if itself => TxWarning::refused(
            kind,
            format!(
                "Input {index} is already spent by this same transaction, which is already \
                 in a block. There is nothing left to broadcast."
            ),
        ),
        SpentIn::Block => TxWarning::refused(
            kind,
            format!(
                "Input {index} is already spent by another transaction, which is in a \
                 block. The network will refuse this one."
            ),
        ),
        SpentIn::Mempool => TxWarning::new(
            kind,
            format!(
                "Input {index} is already spent by another transaction waiting in the \
                 mempool. The network takes this one only as a replacement paying a higher \
                 fee."
            ),
        ),
    }
}

/// Outpoints the transaction spends, in input order.
pub fn outpoints(decoded: &DecodedTx) -> Vec<OutPoint> {
    decoded.tx.input.iter().map(|i| i.previous_output).collect()
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::{Address, ScriptBuf};

    use super::*;

    /// Every kind is named here on purpose: adding one to the enum must
    /// break this test rather than fall silently into a tone. Red is a
    /// budget — it has to stay spendable the day it matters.
    #[test]
    fn every_caution_has_a_tone_and_only_seven_are_red() {
        use TxWarningKind::*;
        let table = [
            (Unsigned, TxSeverity::Alert),
            (InputSpent, TxSeverity::Alert),
            (HighFeeRate, TxSeverity::Alert),
            (HighFeeShare, TxSeverity::Alert),
            (InputMismatch, TxSeverity::Alert),
            (UncommittedOutputs, TxSeverity::Alert),
            (BurnedOutput, TxSeverity::Alert),
            (InputUnknown, TxSeverity::Info),
            (InMempool, TxSeverity::Info),
            (Locked, TxSeverity::Info),
            (FeeUnknown, TxSeverity::Info),
            (DustOutput, TxSeverity::Info),
            (SpendsWatched, TxSeverity::Info),
        ];
        for (kind, expected) in table {
            assert_eq!(kind.severity(), expected, "{kind:?}");
        }
        let red = table
            .iter()
            .filter(|(_, s)| *s == TxSeverity::Alert)
            .count();
        assert_eq!(red, 7, "red widened without a decision");
    }

    /// The tone travels with the caution: a screen reads it, never
    /// derives it.
    #[test]
    fn a_caution_carries_the_tone_of_its_kind() {
        let warning = TxWarning::new(TxWarningKind::Locked, "a time lock");
        assert_eq!(warning.severity, TxSeverity::Info);
        assert_eq!(
            TxWarning::new(TxWarningKind::Unsigned, "not signed").severity,
            TxSeverity::Alert
        );
    }
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::{
        Amount, Sequence, TxIn, Txid, WPubkeyHash, Witness, absolute, transaction,
    };

    /// A well-formed DER signature with r = s = 1, then its type byte.
    /// Only its shape matters here: nothing checks it against a key.
    fn der_signature(sighash: u8) -> Vec<u8> {
        vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, sighash]
    }

    fn spending(script_sig: ScriptBuf, witness: Vec<Vec<u8>>) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([3; 32]), 0),
                script_sig,
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&witness),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: p2wpkh(9),
            }],
        }
    }

    fn loose_of(tx: &Transaction) -> Option<String> {
        let decoded = decode_bytes_as_transaction(&encode::serialize(tx)).unwrap();
        decoded.inputs[0].loose_sighash.clone()
    }

    /// A signature over only some outputs, or none, leaves the rest to
    /// whoever relays the transaction. The preview says so, in red,
    /// whatever the kind of input carries it.
    #[test]
    fn a_signature_that_leaves_outputs_open_is_called_out() {
        let key = vec![0x02; 33];
        // P2WPKH, SIGHASH_NONE.
        let none = spending(ScriptBuf::new(), vec![der_signature(0x02), key.clone()]);
        assert_eq!(loose_of(&none).as_deref(), Some("SIGHASH_NONE"));
        let decoded = decode_bytes_as_transaction(&encode::serialize(&none)).unwrap();
        let preview = build_preview(&decoded, Network::Mainnet, &[], &[], Some(100), 0);
        let warning = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::UncommittedOutputs)
            .expect("the caution");
        assert_eq!(warning.severity, TxSeverity::Alert);
        assert!(warning.message.contains("SIGHASH_NONE"));

        // Legacy, SIGHASH_SINGLE|ANYONECANPAY, in the script.
        let legacy = ScriptBuf::builder()
            .push_slice(
                <&bdk_wallet::bitcoin::script::PushBytes>::try_from(&der_signature(0x83)[..])
                    .unwrap(),
            )
            .push_slice([0x02; 33])
            .into_script();
        assert_eq!(
            loose_of(&spending(legacy, Vec::new())).as_deref(),
            Some("SIGHASH_SINGLE|SIGHASH_ANYONECANPAY")
        );

        // Taproot key path: a 65-byte signature ends with its type.
        let mut schnorr = vec![0x11; 64];
        schnorr.push(0x03);
        assert_eq!(
            loose_of(&spending(ScriptBuf::new(), vec![schnorr])).as_deref(),
            Some("SIGHASH_SINGLE")
        );
    }

    /// Output values no transaction can carry neither panic the preview
    /// nor wrap around into a fee; and outputs worth more than known
    /// inputs are called what they are.
    #[test]
    fn preview_sums_never_overflow() {
        let mut tx = signed_tx();
        tx.output = vec![
            TxOut {
                value: Amount::from_sat(u64::MAX / 2 + 1),
                script_pubkey: p2wpkh(9),
            },
            TxOut {
                value: Amount::from_sat(u64::MAX / 2 + 1),
                script_pubkey: p2wpkh(9),
            },
        ];
        let decoded = decode_transaction(&encode::serialize_hex(&tx)).unwrap();
        let facts: Vec<InputFacts> = tx
            .input
            .iter()
            .map(|_| InputFacts {
                prevout: Some(TxOut {
                    value: Amount::from_sat(u64::MAX),
                    script_pubkey: p2wpkh(1),
                }),
                ..Default::default()
            })
            .collect();
        let preview = build_preview(&decoded, Network::Signet, &facts, &[], Some(100), 0);
        assert_eq!(preview.fee_sats, None);
        let fee = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::FeeUnknown)
            .unwrap();
        assert!(
            fee.message
                .contains("outputs pay more than all the bitcoin"),
            "{}",
            fee.message
        );
        assert!(fee.blocking, "outputs past every bitcoin are a refusal");
        assert_eq!(preview.readiness, TxReadiness::Refused);
        assert!(preview.hex.is_none());

        let mut small = signed_tx();
        small.output[0].value = Amount::from_sat(10_000_000);
        let decoded = decode_transaction(&encode::serialize_hex(&small)).unwrap();
        let facts: Vec<InputFacts> = small
            .input
            .iter()
            .map(|_| InputFacts {
                prevout: Some(TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: p2wpkh(1),
                }),
                ..Default::default()
            })
            .collect();
        let preview = build_preview(&decoded, Network::Signet, &facts, &[], Some(100), 0);
        let fee = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::FeeUnknown)
            .unwrap();
        assert!(
            fee.message.contains("pay more than the inputs bring"),
            "{}",
            fee.message
        );
    }

    /// Signatures over every output, and what only looks like a typed
    /// signature, raise nothing.
    #[test]
    fn signatures_over_every_output_raise_nothing() {
        let key = vec![0x02; 33];
        for sighash in [0x01, 0x81] {
            let tx = spending(ScriptBuf::new(), vec![der_signature(sighash), key.clone()]);
            assert_eq!(loose_of(&tx), None);
            let decoded = decode_bytes_as_transaction(&encode::serialize(&tx)).unwrap();
            let preview = build_preview(&decoded, Network::Mainnet, &[], &[], Some(100), 0);
            assert!(
                preview
                    .warnings
                    .iter()
                    .all(|w| w.kind != TxWarningKind::UncommittedOutputs)
            );
        }
        // Taproot key path, SIGHASH_DEFAULT: 64 bytes.
        assert_eq!(
            loose_of(&spending(ScriptBuf::new(), vec![vec![0x11; 64]])),
            None
        );
        // A script-path spend whose 65-byte control block happens to end
        // in 0x02: the control block is no signature.
        let mut control = vec![0xc0];
        control.extend([0x22; 63]);
        control.push(0x02);
        let script = vec![0x51];
        let path = spending(ScriptBuf::new(), vec![vec![0x11; 64], script, control]);
        assert_eq!(loose_of(&path), None);
        // A legacy spend with an uncompressed key that ends in 0x02.
        let mut uncompressed = [0x04; 65];
        uncompressed[64] = 0x02;
        let legacy = ScriptBuf::builder()
            .push_slice(
                <&bdk_wallet::bitcoin::script::PushBytes>::try_from(&der_signature(0x01)[..])
                    .unwrap(),
            )
            .push_slice(uncompressed)
            .into_script();
        assert_eq!(loose_of(&spending(legacy, Vec::new())), None);
    }

    /// A PSBT not finished yet carries its signatures apart, each with
    /// its type: those are read too.
    #[test]
    fn a_partial_signature_that_leaves_outputs_open_is_called_out() {
        use bdk_wallet::bitcoin::{PublicKey, ecdsa, secp256k1};
        let mut unsigned = spending(ScriptBuf::new(), Vec::new());
        unsigned.input[0].witness = Witness::new();
        let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
        // The public key of the BIP-32 test vector 1 master.
        let key: PublicKey = "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2"
            .parse()
            .unwrap();
        psbt.inputs[0].partial_sigs.insert(
            key,
            ecdsa::Signature {
                signature: secp256k1::ecdsa::Signature::from_der(&der_signature(0x02)[..8])
                    .unwrap(),
                sighash_type: EcdsaSighashType::None,
            },
        );
        let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        assert!(!decoded.ready);
        assert_eq!(
            decoded.inputs[0].loose_sighash.as_deref(),
            Some("SIGHASH_NONE")
        );
    }

    fn p2wpkh(byte: u8) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([byte; 20]))
    }

    /// A signed-looking transaction: one input with a witness, two
    /// outputs. The witness is not a valid signature, which is fine:
    /// readiness is about presence, validity is the network's call.
    fn signed_tx() -> Transaction {
        let mut witness = Witness::new();
        witness.push([0x30; 71]);
        witness.push([0x02; 33]);
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::all_zeros(), 1),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness,
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(90_000),
                    script_pubkey: p2wpkh(0x11),
                },
                TxOut {
                    value: Amount::from_sat(9_000),
                    script_pubkey: p2wpkh(0x22),
                },
            ],
        }
    }

    fn unsigned_tx() -> Transaction {
        let mut tx = signed_tx();
        tx.input[0].witness = Witness::new();
        tx
    }

    /// A transaction that spends one coin twice is not one the network
    /// takes, and read as it comes its input total counts the coin
    /// twice: a fee shown that nothing pays. Refused in both containers,
    /// naming the two inputs.
    #[test]
    fn a_coin_spent_twice_is_refused_in_both_containers() {
        let mut tx = unsigned_tx();
        tx.input.push(tx.input[0].clone());
        let psbt = Psbt::from_unsigned_tx(tx).unwrap();
        let error = decode_bytes_as_transaction(&psbt.serialize())
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "invalid transaction: invalid PSBT: input 1 spends the same coin as input 0"
        );

        let mut signed = signed_tx();
        signed.input.push(signed.input[0].clone());
        let error = decode_transaction(&encode::serialize_hex(&signed))
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "invalid transaction: input 1 spends the same coin as input 0"
        );

        // Two outputs of the same transaction are two coins.
        let mut tx = unsigned_tx();
        let mut other = tx.input[0].clone();
        other.previous_output.vout = 2;
        tx.input.push(other);
        let psbt = Psbt::from_unsigned_tx(tx).unwrap();
        assert!(decode_bytes_as_transaction(&psbt.serialize()).is_ok());
    }

    #[test]
    fn raw_hex_decodes_signed_and_unsigned() {
        let hex = encode::serialize_hex(&signed_tx());
        let decoded = decode_transaction(&hex).unwrap();
        assert_eq!(decoded.source, TxSource::RawTransaction);
        assert!(decoded.ready);
        // Uppercase, whitespace and line breaks are all tolerated.
        let messy = format!("  {}\n", hex.to_uppercase());
        assert!(decode_transaction(&messy).unwrap().ready);

        let unsigned = decode_transaction(&encode::serialize_hex(&unsigned_tx())).unwrap();
        assert!(!unsigned.ready);
        assert!(!unsigned.inputs[0].signed);
    }

    /// One envelope is opened, never one inside another: no wallet
    /// nests them, and every level opened would cost the stack a frame.
    #[test]
    fn an_envelope_inside_an_envelope_is_refused() {
        let wrap = |text: &str| {
            let mut cbor = Vec::new();
            ciborium::into_writer(&ciborium::Value::Bytes(text.as_bytes().to_vec()), &mut cbor)
                .unwrap();
            ur::ur::encode(&cbor, &ur::ur::Type::Bytes)
        };
        let once = wrap(&encode::serialize_hex(&signed_tx()));
        assert!(decode_transaction(&once).unwrap().ready);
        // Read as the page reads any text, whitespace taken out: an
        // envelope split by a space or a line break is one all the same.
        let split = format!("u r:{}", &once[3..]);
        let spaced = format!("{}\n{}", &once[..10], &once[10..]);
        for inner in [once.as_str(), split.as_str(), spaced.as_str()] {
            let error = decode_transaction(&wrap(inner)).unwrap_err().to_string();
            assert!(error.contains("holds another QR code"), "{inner}: {error}");
        }
    }

    #[test]
    fn psbt_base64_and_hex_decode_alike() {
        let psbt = Psbt::from_unsigned_tx(unsigned_tx()).unwrap();
        let bytes = psbt.serialize();
        let base64 = data_encoding::BASE64.encode(&bytes);
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        for text in [base64.as_str(), hex.as_str()] {
            let decoded = decode_transaction(text).unwrap();
            assert_eq!(decoded.source, TxSource::Psbt);
            assert!(!decoded.ready, "an unsigned PSBT is not ready");
            assert!(decoded.tx.input[0].witness.is_empty());
        }
        // Base64 without padding is what some tools print.
        assert!(decode_transaction(base64.trim_end_matches('=')).is_ok());
    }

    #[test]
    fn finalized_psbt_is_ready_and_carries_the_prevout() {
        let mut psbt = Psbt::from_unsigned_tx(unsigned_tx()).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: p2wpkh(0x33),
        });
        psbt.inputs[0].final_script_witness = Some(signed_tx().input[0].witness.clone());
        let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        assert!(decoded.ready);
        assert_eq!(
            decoded.inputs[0].prevout.as_ref().unwrap().value.to_sat(),
            100_000
        );
        assert!(
            !decoded.tx.input[0].witness.is_empty(),
            "extracted, not the skeleton"
        );
    }

    #[test]
    fn garbage_is_named_as_such() {
        assert!(decode_transaction("").is_err());
        assert!(decode_transaction("hello world").is_err());
        // Valid hex that is not a transaction says so; text that is
        // neither hex nor base64 says that instead.
        let error = decode_transaction("deadbeef").unwrap_err().to_string();
        assert!(error.contains("not a transaction"), "{error}");
        let error = decode_transaction("wpkh(tpubD6NzVbkrYhZ4X/0/*)")
            .unwrap_err()
            .to_string();
        assert!(error.contains("not hex and not base64"), "{error}");
        assert!(!looks_like_transaction(
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        ));
    }

    #[test]
    fn preview_computes_fee_and_warnings() {
        // A fee, so no reason for one missing.
        let signed = decode_transaction(&encode::serialize_hex(&signed_tx())).unwrap();
        let known = build_preview(
            &signed,
            Network::Signet,
            &[InputFacts {
                prevout: Some(TxOut {
                    value: Amount::from_sat(100_000),
                    script_pubkey: p2wpkh(0x33),
                }),
                spent: Some(false),
                ..Default::default()
            }],
            &[],
            Some(100),
            0,
        );
        assert_eq!(known.fee_sats, Some(1_000));
        assert_eq!(known.fee_unknown_reason, None);

        let decoded = decode_transaction(&encode::serialize_hex(&signed_tx())).unwrap();
        let facts = vec![InputFacts {
            prevout: Some(TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: p2wpkh(0x33),
            }),
            wallet: Some(WalletRef {
                id: "w1".into(),
                name: "Cold storage".into(),
            }),
            spent: Some(false),
            spent_by: None,
            listed: false,
            contradicted_listing: None,
            unknown: false,
            unchecked: false,
            satisfaction: None,
        }];
        let preview = build_preview(
            &decoded,
            Network::Signet,
            &facts,
            &[],
            Some(100),
            1_700_000_000,
        );
        assert_eq!(preview.fee_sats, Some(1_000));
        assert!(preview.fee_rate_sat_vb.unwrap() > 0.0);
        assert!(preview.ready());
        assert!(preview.rbf);
        assert!(preview.hex.is_some());
        assert!(
            preview.inputs[0]
                .address
                .as_deref()
                .unwrap()
                .starts_with("tb1q")
        );
        assert!(preview.outputs[0].address.is_some());
        let kinds: Vec<&TxWarningKind> = preview.warnings.iter().map(|w| &w.kind).collect();
        assert_eq!(kinds, vec![&TxWarningKind::SpendsWatched]);
    }

    #[test]
    fn preview_flags_what_will_go_wrong() {
        let decoded = decode_transaction(&encode::serialize_hex(&unsigned_tx())).unwrap();
        let facts = vec![InputFacts {
            prevout: Some(TxOut {
                value: Amount::from_sat(1_000_000),
                script_pubkey: p2wpkh(0x33),
            }),
            wallet: None,
            spent: Some(true),
            spent_by: None,
            listed: false,
            contradicted_listing: None,
            unknown: false,
            unchecked: false,
            satisfaction: None,
        }];
        let preview = build_preview(&decoded, Network::Mainnet, &facts, &[], Some(100), 0);
        assert!(!preview.ready());
        assert!(preview.hex.is_none());
        let kinds: Vec<TxWarningKind> = preview.warnings.into_iter().map(|w| w.kind).collect();
        assert!(kinds.contains(&TxWarningKind::Unsigned));
        assert!(kinds.contains(&TxWarningKind::InputSpent));
        // 901 000 sats of fee on a million: both fee warnings fire.
        assert!(kinds.contains(&TxWarningKind::HighFeeRate));
        assert!(kinds.contains(&TxWarningKind::HighFeeShare));

        let unknown = build_preview(
            &decoded,
            Network::Mainnet,
            &[InputFacts {
                unknown: true,
                unchecked: false,
                ..Default::default()
            }],
            &[],
            None,
            0,
        );
        let kinds: Vec<TxWarningKind> = unknown.warnings.into_iter().map(|w| w.kind).collect();
        assert!(kinds.contains(&TxWarningKind::InputUnknown));
        assert!(kinds.contains(&TxWarningKind::FeeUnknown));
    }

    /// The coin of [`signed_tx`], worth 100 000 sats, already spent by
    /// `spent_by`.
    fn spent_coin(spent_by: Option<SpentBy>) -> Vec<InputFacts> {
        vec![InputFacts {
            prevout: Some(TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: p2wpkh(0x33),
            }),
            spent: Some(true),
            spent_by,
            ..Default::default()
        }]
    }

    /// A coin spent in a block is settled: every node refuses another
    /// spend of it, so the preview cannot call the transaction ready
    /// beside the caution that says so, nor hand the apps its hex.
    #[test]
    fn a_coin_spent_in_a_block_blocks_the_send() {
        let tx = signed_tx();
        let decoded = decode_transaction(&encode::serialize_hex(&tx)).unwrap();
        let other = Txid::from_byte_array([0x77; 32]);
        for (spender, says) in [
            (other, "by another transaction, which is in a block"),
            (
                tx.compute_txid(),
                "by this same transaction, which is already in a block",
            ),
        ] {
            let facts = spent_coin(Some(SpentBy {
                txid: spender,
                place: SpentIn::Block,
            }));
            let preview = build_preview(&decoded, Network::Signet, &facts, &[], Some(100), 0);
            assert!(!preview.ready(), "{says}");
            assert_eq!(preview.readiness, TxReadiness::Refused, "{says}");
            assert!(preview.hex.is_none(), "{says}");
            let spent = preview
                .warnings
                .iter()
                .find(|w| w.kind == TxWarningKind::InputSpent)
                .expect("the spent coin is named");
            assert!(spent.blocking);
            assert_eq!(spent.severity, TxSeverity::Alert);
            assert!(spent.message.contains(says), "{}", spent.message);
        }
    }

    /// A spend still waiting in the mempool is not the last word: this
    /// transaction may replace it with a higher fee. The node decides;
    /// the caution stays, red, and Broadcast stays on. So does a spend
    /// nobody could place.
    #[test]
    fn a_coin_spent_in_the_mempool_leaves_the_send_to_the_node() {
        let tx = signed_tx();
        let decoded = decode_transaction(&encode::serialize_hex(&tx)).unwrap();
        for (spent_by, says) in [
            (
                Some(SpentBy {
                    txid: Txid::from_byte_array([0x77; 32]),
                    place: SpentIn::Mempool,
                }),
                "only as a replacement paying a higher fee",
            ),
            (None, "Either this transaction was broadcast before"),
        ] {
            let preview = build_preview(
                &decoded,
                Network::Signet,
                &spent_coin(spent_by),
                &[],
                Some(100),
                0,
            );
            assert!(preview.ready(), "{says}");
            assert_eq!(preview.readiness, TxReadiness::Ready, "{says}");
            assert!(preview.hex.is_some(), "{says}");
            let spent = preview
                .warnings
                .iter()
                .find(|w| w.kind == TxWarningKind::InputSpent)
                .expect("the spent coin is still named");
            assert!(!spent.blocking, "{says}");
            assert_eq!(spent.severity, TxSeverity::Alert);
            assert!(spent.message.contains(says), "{}", spent.message);
        }
    }

    /// This very transaction already waiting in the mempool: it was sent
    /// before, and sending it again is harmless. No red, and no "Ready"
    /// beside a caution that says it is already out: the pill says it is
    /// waiting, one amber line says why, and Broadcast stays on.
    #[test]
    fn a_transaction_already_in_the_mempool_says_so_without_red() {
        let tx = signed_tx();
        let decoded = decode_transaction(&encode::serialize_hex(&tx)).unwrap();
        let preview = build_preview(
            &decoded,
            Network::Signet,
            &spent_coin(Some(SpentBy {
                txid: tx.compute_txid(),
                place: SpentIn::Mempool,
            })),
            &[],
            Some(100),
            0,
        );
        assert_eq!(preview.readiness, TxReadiness::InMempool);
        assert!(preview.ready());
        assert!(preview.hex.is_some());
        assert!(
            preview
                .warnings
                .iter()
                .all(|w| w.severity == TxSeverity::Info && !w.blocking),
            "{:?}",
            preview.warnings
        );
        let waiting: Vec<&TxWarning> = preview
            .warnings
            .iter()
            .filter(|w| w.kind == TxWarningKind::InMempool)
            .collect();
        assert_eq!(waiting.len(), 1, "said once for the whole transaction");
        assert!(
            waiting[0].message.contains("does no harm"),
            "{}",
            waiting[0].message
        );
    }

    /// A backend that says a coin is spent in a block but cannot show the
    /// transaction that spends it, or not the block it is in, has only
    /// its word: a caution that says so, and the send stays the user's.
    /// One that proves both holds the send back.
    #[test]
    fn a_spend_in_a_block_blocks_only_once_proven() {
        let tx = signed_tx();
        let decoded = decode_transaction(&encode::serialize_hex(&tx)).unwrap();
        let other = Txid::from_byte_array([0x77; 32]);
        for (spender, place, says) in [
            (other, SpentIn::BlockUnseen, "could not show a transaction"),
            (
                other,
                SpentIn::BlockUnproven,
                "by another transaction, in a block it could not prove",
            ),
            (
                tx.compute_txid(),
                SpentIn::BlockUnproven,
                "by this same transaction, in a block it could not prove",
            ),
            (other, SpentIn::Block, "by another transaction, which is in"),
        ] {
            let verified = place == SpentIn::Block;
            let preview = build_preview(
                &decoded,
                Network::Signet,
                &spent_coin(Some(SpentBy {
                    txid: spender,
                    place,
                })),
                &[],
                Some(100),
                0,
            );
            let spent = preview
                .warnings
                .iter()
                .find(|w| w.kind == TxWarningKind::InputSpent)
                .expect("the backend's word is said either way");
            assert!(spent.message.contains(says), "{}", spent.message);
            assert_eq!(spent.blocking, verified, "{}", spent.message);
            assert_eq!(preview.ready(), !verified);
            if verified {
                assert_eq!(preview.readiness, TxReadiness::Refused);
            } else {
                assert_eq!(preview.readiness, TxReadiness::Ready);
                assert!(
                    spent.message.contains("Broadcast stays available"),
                    "{}",
                    spent.message
                );
            }
        }
    }

    /// Outputs worth more than inputs a wallet or a backend confirmed: no
    /// block takes that, whichever node it reaches.
    #[test]
    fn outputs_over_the_inputs_block_the_send() {
        let decoded = decode_transaction(&encode::serialize_hex(&signed_tx())).unwrap();
        let facts = vec![InputFacts {
            prevout: Some(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: p2wpkh(0x33),
            }),
            spent: Some(false),
            ..Default::default()
        }];
        let preview = build_preview(&decoded, Network::Signet, &facts, &[], Some(100), 0);
        assert!(!preview.ready());
        assert_eq!(preview.readiness, TxReadiness::Refused);
        assert!(preview.hex.is_none());
        let fee = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::FeeUnknown)
            .unwrap();
        assert!(fee.blocking);
        assert!(fee.message.contains("the network will refuse"));
    }

    /// A finalized PSBT that declares, in its witness entries, coins
    /// worth `declared` and pays `paid`: the coins' values are the PSBT's
    /// word and nothing else.
    fn declared_psbt(declared: &[u64], paid: &[u64]) -> DecodedTx {
        let coins: Vec<(u64, bool)> = declared.iter().map(|&sats| (sats, false)).collect();
        psbt_spending(&coins, paid)
    }

    /// A finalized PSBT spending one coin per `(sats, proven)` and paying
    /// `paid`. A proven coin comes with the previous transaction that
    /// pays it, which its outpoint names; any other with a witness entry
    /// alone, nothing behind it.
    fn psbt_spending(coins: &[(u64, bool)], paid: &[u64]) -> DecodedTx {
        let previous: Vec<Option<Transaction>> = coins
            .iter()
            .enumerate()
            .map(|(n, &(sats, proven))| {
                proven.then(|| Transaction {
                    version: transaction::Version::TWO,
                    lock_time: absolute::LockTime::ZERO,
                    input: vec![TxIn {
                        previous_output: OutPoint::new(
                            Txid::from_byte_array([0xa0 + n as u8; 32]),
                            0,
                        ),
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence::MAX,
                        witness: Witness::new(),
                    }],
                    output: vec![TxOut {
                        value: Amount::from_sat(sats),
                        script_pubkey: p2wpkh(0x33),
                    }],
                })
            })
            .collect();
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: previous
                .iter()
                .enumerate()
                .map(|(n, prev)| TxIn {
                    previous_output: match prev {
                        Some(prev) => OutPoint::new(prev.compute_txid(), 0),
                        None => OutPoint::new(Txid::from_byte_array([n as u8 + 1; 32]), 0),
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output: paid
                .iter()
                .map(|&sats| TxOut {
                    value: Amount::from_sat(sats),
                    script_pubkey: p2wpkh(0x11),
                })
                .collect(),
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        for ((input, &(sats, _)), prev) in psbt.inputs.iter_mut().zip(coins).zip(previous) {
            let mut witness = Witness::new();
            witness.push([0x30; 71]);
            witness.push([0x02; 33]);
            match prev {
                Some(prev) => input.non_witness_utxo = Some(prev),
                None => {
                    input.witness_utxo = Some(TxOut {
                        value: Amount::from_sat(sats),
                        script_pubkey: p2wpkh(0x33),
                    })
                }
            }
            input.final_script_witness = Some(witness);
        }
        decode_transaction(&data_encoding::BASE64.encode(&psbt.serialize())).unwrap()
    }

    /// No backend answered about any coin: what each is worth is what the
    /// PSBT says.
    fn nobody_answered(inputs: usize) -> Vec<InputFacts> {
        (0..inputs)
            .map(|_| InputFacts {
                unchecked: true,
                ..Default::default()
            })
            .collect()
    }

    /// Outputs over the amounts a PSBT declares for its coins, which no
    /// wallet and no backend confirmed: if the declaration is wrong, the
    /// node may well take it. Said, and left to the node.
    #[test]
    fn outputs_over_declared_amounts_leave_the_send_to_the_node() {
        let decoded = declared_psbt(&[1_000], &[90_000]);
        let preview = build_preview(
            &decoded,
            Network::Signet,
            &nobody_answered(1),
            &[],
            Some(100),
            0,
        );
        let fee = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::FeeUnknown)
            .unwrap();
        assert!(!fee.blocking, "{}", fee.message);
        assert!(
            fee.message.contains("by amounts nothing proves"),
            "{}",
            fee.message
        );
        assert!(preview.ready());
        assert_eq!(preview.readiness, TxReadiness::Ready);
        assert!(preview.hex.is_some());
        assert!(preview.amounts_declared);
        let unknown = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::InputUnknown)
            .unwrap();
        assert!(unknown.message.contains("claims"), "{}", unknown.message);
    }

    /// The previous transaction a PSBT carries proves the coin: its txid
    /// is what the outpoint names. Outputs over a coin proven so are a
    /// refusal, with no backend to ask.
    #[test]
    fn a_previous_transaction_proves_an_overspend() {
        let decoded = psbt_spending(&[(1_000, true)], &[90_000]);
        assert!(decoded.inputs[0].prevout_proven);
        let preview = build_preview(
            &decoded,
            Network::Signet,
            &nobody_answered(1),
            &[],
            Some(100),
            0,
        );
        let fee = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::FeeUnknown)
            .unwrap();
        assert!(fee.blocking, "{}", fee.message);
        assert_eq!(preview.readiness, TxReadiness::Refused);
        assert!(preview.hex.is_none());
        // No backend answered, and the value is still not the PSBT's
        // word: the caution says what is open, which is not the amount.
        assert!(!preview.amounts_declared);
        let unknown = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::InputUnknown)
            .unwrap();
        assert!(
            unknown
                .message
                .contains("proven by the previous transaction"),
            "{}",
            unknown.message
        );
        assert!(!unknown.message.contains("claims"), "{}", unknown.message);
    }

    /// A watched address lists a coin at 1 000 sats; the PSBT carries the
    /// previous transaction, which pays it 100 000. The transaction is
    /// the coin, the listing a server's word: the value and the fee go
    /// by the transaction, the disagreement is said, and nothing is
    /// refused over the listed amount.
    #[test]
    fn a_proven_value_outweighs_a_listed_one() {
        let decoded = psbt_spending(&[(100_000, true)], &[90_000]);
        let listed = vec![InputFacts {
            prevout: Some(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: p2wpkh(0x33),
            }),
            wallet: Some(WalletRef {
                id: "w2".into(),
                name: "Watch".into(),
            }),
            spent: Some(false),
            listed: true,
            ..Default::default()
        }];
        let preview = build_preview(&decoded, Network::Signet, &listed, &[], Some(100), 0);
        assert_eq!(preview.inputs[0].value_sats, Some(100_000));
        assert_eq!(preview.fee_sats, Some(10_000));
        assert_eq!(preview.readiness, TxReadiness::Ready);
        assert!(preview.hex.is_some());
        let mismatch = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::InputMismatch)
            .expect("the listing contradicts the transaction");
        assert!(!mismatch.blocking);
        assert!(
            mismatch
                .message
                .contains("Watch knows this coin as 1000 sats"),
            "{}",
            mismatch.message
        );
        assert!(
            mismatch.message.contains("go by that transaction"),
            "{}",
            mismatch.message
        );
        assert!(!preview.warnings.iter().any(|w| w.blocking));
    }

    /// A watched address lists a coin at 1 000 sats; the PSBT, with a
    /// witness entry alone, says 100 000 and pays 90 000. The listing is
    /// the server's figure, no txid behind it: it is shown, the outputs
    /// over it are said, and nothing is refused on it. The same figure
    /// read by a wallet engine or a backend, in a transaction whose txid
    /// it checked, is a proof.
    #[test]
    fn an_address_listing_proves_nothing() {
        let decoded = declared_psbt(&[100_000], &[90_000]);
        let facts = |listed: bool| {
            vec![InputFacts {
                prevout: Some(TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: p2wpkh(0x33),
                }),
                wallet: Some(WalletRef {
                    id: "w2".into(),
                    name: "Watch".into(),
                }),
                spent: Some(false),
                listed,
                ..Default::default()
            }]
        };
        let preview = build_preview(&decoded, Network::Signet, &facts(true), &[], Some(100), 0);
        assert_eq!(preview.inputs[0].value_sats, Some(1_000));
        assert!(preview.amounts_declared);
        assert!(!preview.warnings.iter().any(|w| w.blocking));
        assert_eq!(preview.readiness, TxReadiness::Ready);
        assert!(preview.hex.is_some());
        let fee = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::FeeUnknown)
            .unwrap();
        assert!(fee.message.contains("nothing proves"), "{}", fee.message);
        // Said again where the send is decided, word for word.
        assert_eq!(
            preview.fee_unknown_reason.as_deref(),
            Some(fee.message.as_str())
        );

        let checked = build_preview(&decoded, Network::Signet, &facts(false), &[], Some(100), 0);
        assert!(!checked.amounts_declared);
        assert_eq!(checked.readiness, TxReadiness::Refused);
    }

    /// One coin proven, the other only declared: the overspend rests on
    /// the declared one too, so it is said and left to the node.
    #[test]
    fn an_overspend_half_declared_is_left_to_the_node() {
        let decoded = psbt_spending(&[(1_000, true), (1_000, false)], &[90_000]);
        assert!(decoded.inputs[0].prevout_proven);
        assert!(!decoded.inputs[1].prevout_proven);
        let preview = build_preview(
            &decoded,
            Network::Signet,
            &nobody_answered(2),
            &[],
            Some(100),
            0,
        );
        let fee = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::FeeUnknown)
            .unwrap();
        assert!(!fee.blocking, "{}", fee.message);
        assert!(
            fee.message.contains("by amounts nothing proves"),
            "{}",
            fee.message
        );
        assert_eq!(preview.readiness, TxReadiness::Ready);
        assert!(preview.hex.is_some());

        // A backend that knows the declared coin settles it: then every
        // amount is proven, and the overspend is a refusal.
        let mut facts = nobody_answered(2);
        facts[1] = InputFacts {
            prevout: Some(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: p2wpkh(0x33),
            }),
            spent: Some(false),
            ..Default::default()
        };
        let settled = build_preview(&decoded, Network::Signet, &facts, &[], Some(100), 0);
        assert_eq!(settled.readiness, TxReadiness::Refused);
        assert!(settled.hex.is_none());
    }

    /// Coins declared at amounts whose sum overflows are no amounts at
    /// all: the caution says they cannot be right, and blocks nothing,
    /// since the node goes by the real coins.
    #[test]
    fn sums_past_all_bitcoin_are_impossible_not_refused() {
        let half = u64::MAX / 2 + 1;
        let declared = declared_psbt(&[half, half], &[1_000]);
        let preview = build_preview(
            &declared,
            Network::Signet,
            &nobody_answered(2),
            &[],
            Some(100),
            0,
        );
        let fee = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::FeeUnknown)
            .unwrap();
        assert!(fee.message.contains("cannot be right"), "{}", fee.message);
        assert!(!fee.blocking);
        assert_eq!(preview.readiness, TxReadiness::Ready);
        assert!(preview.hex.is_some());
    }

    /// One bitcoin past the 21 million, in one output or across several:
    /// every node refuses it, whatever the inputs bring, known or not.
    #[test]
    fn outputs_past_all_bitcoin_are_refused() {
        let max = bdk_wallet::bitcoin::Amount::MAX_MONEY.to_sat();
        for paid in [vec![max + 1], vec![max / 2 + 1, max / 2 + 1]] {
            let decoded = declared_psbt(&[1_000], &paid);
            let preview = build_preview(
                &decoded,
                Network::Signet,
                &nobody_answered(1),
                &[],
                Some(100),
                0,
            );
            let fee = preview
                .warnings
                .iter()
                .find(|w| w.kind == TxWarningKind::FeeUnknown)
                .unwrap();
            assert!(fee.blocking, "{paid:?}: {}", fee.message);
            assert!(
                fee.message
                    .contains("outputs pay more than all the bitcoin"),
                "{}",
                fee.message
            );
            assert_eq!(preview.readiness, TxReadiness::Refused, "{paid:?}");
            assert!(preview.hex.is_none());
            assert_eq!(preview.fee_sats, None);
        }
    }

    /// A status says where the transaction stands once, in `standing`,
    /// and the flat fields never say otherwise: a height the backend
    /// gives for a transaction it does not have counts for nothing.
    #[test]
    fn a_status_tells_one_story() {
        let status = |found, height| {
            BroadcastStatus::new("txid".to_owned(), found, height, 110, "host".to_owned(), 7)
        };

        let confirmed = status(true, Some(108));
        assert_eq!(confirmed.standing, BroadcastStanding::Confirmed);
        assert!(confirmed.found && confirmed.confirmed);
        assert_eq!(confirmed.block_height, Some(108));
        assert_eq!(confirmed.confirmations, 3);

        let pending = status(true, None);
        assert_eq!(pending.standing, BroadcastStanding::InMempool);
        assert!(pending.found && !pending.confirmed);
        assert_eq!(pending.confirmations, 0);

        for height in [None, Some(108)] {
            let gone = status(false, height);
            assert_eq!(gone.standing, BroadcastStanding::NotSeen);
            assert!(!gone.found && !gone.confirmed);
            assert_eq!(gone.block_height, None);
            assert_eq!(gone.confirmations, 0);
        }

        let json = serde_json::to_value(&confirmed).unwrap();
        assert_eq!(json["standing"], "confirmed");
        assert_eq!(
            serde_json::to_value(&pending).unwrap()["standing"],
            "in_mempool"
        );
        assert_eq!(
            serde_json::to_value(status(false, None)).unwrap()["standing"],
            "not_seen"
        );
    }

    /// Coins declared at more than all the bitcoin there will ever be,
    /// without any sum overflowing: the declaration is wrong, and that is
    /// all anyone can say. The node goes by the real coins.
    #[test]
    fn declared_coins_past_all_bitcoin_cannot_be_right() {
        let max = bdk_wallet::bitcoin::Amount::MAX_MONEY.to_sat();
        let decoded = declared_psbt(&[max + 1], &[1_000]);
        let preview = build_preview(
            &decoded,
            Network::Signet,
            &nobody_answered(1),
            &[],
            Some(100),
            0,
        );
        let fee = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::FeeUnknown)
            .unwrap();
        assert!(fee.message.contains("cannot be right"), "{}", fee.message);
        assert!(!fee.blocking);
        assert_eq!(preview.fee_sats, None, "no fee from amounts that cannot be");
        assert_eq!(preview.readiness, TxReadiness::Ready);
        assert!(preview.hex.is_some());
    }

    /// The pill's state is the core's: refused before unsigned, since a
    /// signature does not bring back a coin spent in a block.
    #[test]
    fn a_refusal_a_signature_does_not_fix_comes_first() {
        let spent_in_a_block = Some(SpentBy {
            txid: Txid::from_byte_array([0x77; 32]),
            place: SpentIn::Block,
        });
        let unsigned = decode_transaction(&encode::serialize_hex(&unsigned_tx())).unwrap();
        let both = build_preview(
            &unsigned,
            Network::Signet,
            &spent_coin(spent_in_a_block),
            &[],
            Some(100),
            0,
        );
        assert_eq!(both.readiness, TxReadiness::Refused);
        let only_unsigned = build_preview(&unsigned, Network::Signet, &[], &[], Some(100), 0);
        assert_eq!(only_unsigned.readiness, TxReadiness::Unsigned);
        let signed = decode_transaction(&encode::serialize_hex(&signed_tx())).unwrap();
        let ready = build_preview(&signed, Network::Signet, &[], &[], Some(100), 0);
        assert_eq!(ready.readiness, TxReadiness::Ready);
        assert!(ready.ready());
    }

    /// Sats in an OP_RETURN output are gone for good: said in red, with
    /// the amount only where amounts show, and never a refusal. One that
    /// carries none, as they all should, is said nothing of.
    #[test]
    fn sats_in_an_op_return_are_called_out() {
        let burning = |sats: u64| {
            let mut tx = signed_tx();
            tx.output.push(TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: ScriptBuf::from_hex("6a0474657374").unwrap(),
            });
            let decoded = decode_transaction(&encode::serialize_hex(&tx)).unwrap();
            build_preview(&decoded, Network::Signet, &[], &[], Some(100), 0)
        };
        let of = |preview: &TxPreview| {
            preview
                .warnings
                .iter()
                .find(|w| w.kind == TxWarningKind::BurnedOutput)
                .cloned()
        };
        assert_eq!(of(&burning(0)), None);
        let preview = burning(10_000);
        let warning = of(&preview).unwrap();
        assert!(warning.message.contains("10000 sats"), "{warning:?}");
        let masked = warning.masked_message.unwrap();
        assert!(!masked.contains("sats"), "{masked}");
        assert_eq!(warning.severity, TxSeverity::Alert);
        assert!(!warning.blocking);
        assert_eq!(preview.readiness, TxReadiness::Ready);
    }

    /// What a node relays depends on the kind of output: the thresholds
    /// of Bitcoin Core at its default `-dustrelayfee`
    /// (`GetDustThreshold`, policy.cpp).
    #[test]
    fn the_dust_limit_is_the_one_of_each_output() {
        let taproot = || ScriptBuf::from_bytes([vec![0x51, 0x20], vec![7; 32]].concat());
        let script_hash = || ScriptBuf::from_bytes([vec![0x00, 0x20], vec![7; 32]].concat());
        let legacy = || {
            ScriptBuf::from_bytes([vec![0x76, 0xa9, 0x14], vec![7; 20], vec![0x88, 0xac]].concat())
        };
        let nested = || ScriptBuf::from_bytes([vec![0xa9, 0x14], vec![7; 20], vec![0x87]].concat());
        let said = |outputs: Vec<(ScriptBuf, u64)>| {
            let mut tx = signed_tx();
            for (script_pubkey, sats) in outputs {
                tx.output.push(TxOut {
                    value: Amount::from_sat(sats),
                    script_pubkey,
                });
            }
            let decoded = decode_transaction(&encode::serialize_hex(&tx)).unwrap();
            build_preview(&decoded, Network::Signet, &[], &[], None, 0)
                .warnings
                .into_iter()
                .find(|warning| warning.kind == TxWarningKind::DustOutput)
                .map(|warning| warning.message)
        };
        for (script, limit) in [
            (p2wpkh(7), 294),
            (script_hash(), 330),
            (taproot(), 330),
            (nested(), 540),
            (legacy(), 546),
        ] {
            assert_eq!(said(vec![(script.clone(), limit)]), None, "{limit}");
            assert_eq!(
                said(vec![(script, limit - 1)]),
                Some(format!(
                    "1 output below {limit} sats: most nodes refuse dust."
                ))
            );
        }
        // Two limits in one transaction: neither speaks for both.
        assert_eq!(
            said(vec![(taproot(), 100), (legacy(), 400)]).as_deref(),
            Some("2 outputs below the dust limit: most nodes refuse dust.")
        );
    }

    /// Red is not a refusal. A fee that hurts, a time lock read against
    /// a tip that may lag the signer's (wallets set the lock time to the
    /// tip they saw, against fee sniping), dust some nodes relay, a coin
    /// no backend knew: worth reading, all of them, and the node is
    /// still the one to say no.
    #[test]
    fn a_caution_that_is_not_a_sure_refusal_never_blocks() {
        let mut tx = signed_tx();
        tx.lock_time = absolute::LockTime::from_height(1_000).unwrap();
        tx.output[1].value = Amount::from_sat(293);
        let decoded = decode_transaction(&encode::serialize_hex(&tx)).unwrap();
        let facts = vec![InputFacts {
            prevout: Some(TxOut {
                value: Amount::from_sat(1_000_000),
                script_pubkey: p2wpkh(0x33),
            }),
            spent: Some(false),
            ..Default::default()
        }];
        let preview = build_preview(&decoded, Network::Signet, &facts, &[], Some(900), 0);
        let kinds: Vec<TxWarningKind> = preview.warnings.iter().map(|w| w.kind).collect();
        for kind in [
            TxWarningKind::Locked,
            TxWarningKind::DustOutput,
            TxWarningKind::HighFeeRate,
            TxWarningKind::HighFeeShare,
        ] {
            assert!(kinds.contains(&kind), "{kind:?} in {kinds:?}");
        }
        // Hidden, none tells an amount, a share of one, nor the dust
        // limit, which caps what an output holds.
        for caution in &preview.warnings {
            let said = caution.masked_message.as_ref().unwrap_or(&caution.message);
            assert!(!said.contains(" sats") && !said.contains('%'), "{said}");
        }
        assert!(preview.warnings.iter().all(|w| !w.blocking), "{kinds:?}");
        assert!(preview.ready());
        assert!(preview.hex.is_some());

        let unknown = build_preview(
            &decoded,
            Network::Signet,
            &[InputFacts {
                unknown: true,
                ..Default::default()
            }],
            &[],
            Some(1_000),
            0,
        );
        assert!(unknown.ready());
        assert!(unknown.warnings.iter().all(|w| !w.blocking));
    }

    /// "1 of 1 inputs carry" read as a typo on the one transaction a
    /// person is most likely to paste: a single unsigned input.
    #[test]
    fn the_unsigned_count_agrees_with_itself() {
        assert_eq!(unsigned_count(1, 1), "The input carries no signature");
        assert_eq!(
            unsigned_count(2, 2),
            "None of the 2 inputs carries a signature"
        );
        assert_eq!(unsigned_count(1, 3), "1 of 3 inputs carries no signature");
        assert_eq!(unsigned_count(2, 3), "2 of 3 inputs carry no signature");

        let decoded = decode_transaction(&encode::serialize_hex(&unsigned_tx())).unwrap();
        let preview = build_preview(&decoded, Network::Signet, &[], &[], None, 0);
        let unsigned = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::Unsigned)
            .unwrap();
        assert!(unsigned.blocking);
        assert_eq!(
            unsigned.message,
            "The input carries no signature: the network will refuse this transaction. \
             It has to go back to the signer."
        );
    }

    #[test]
    fn locktimes_are_read_against_the_tip_and_the_clock() {
        let mut tx = signed_tx();
        tx.lock_time = absolute::LockTime::from_height(1_000).unwrap();
        let decoded = decode_transaction(&encode::serialize_hex(&tx)).unwrap();
        let locked = build_preview(&decoded, Network::Signet, &[], &[], Some(900), 0);
        assert!(
            locked
                .warnings
                .iter()
                .any(|w| w.kind == TxWarningKind::Locked)
        );
        let free = build_preview(&decoded, Network::Signet, &[], &[], Some(1_000), 0);
        assert!(
            !free
                .warnings
                .iter()
                .any(|w| w.kind == TxWarningKind::Locked)
        );
        // One block short: the mempool still refuses it.
        let almost = build_preview(&decoded, Network::Signet, &[], &[], Some(999), 0);
        assert!(
            almost
                .warnings
                .iter()
                .any(|w| w.kind == TxWarningKind::Locked)
        );
        // Every sequence final: the lock is off, whatever it says.
        let mut final_tx = tx.clone();
        for input in &mut final_tx.input {
            input.sequence = Sequence::MAX;
        }
        let decoded_final = decode_transaction(&encode::serialize_hex(&final_tx)).unwrap();
        let off = build_preview(&decoded_final, Network::Signet, &[], &[], Some(900), 0);
        assert!(!off.warnings.iter().any(|w| w.kind == TxWarningKind::Locked));

        tx.lock_time = absolute::LockTime::from_time(1_800_000_000).unwrap();
        let decoded = decode_transaction(&encode::serialize_hex(&tx)).unwrap();
        let later = build_preview(&decoded, Network::Signet, &[], &[], None, 1_700_000_000);
        assert!(
            later
                .warnings
                .iter()
                .any(|w| w.kind == TxWarningKind::Locked)
        );
    }

    // --- a PSBT that lies about the coin it spends ---------------------
    //
    // A finalized PSBT is what every signer hands a broadcaster, and a
    // finalized input never meets the interpreter: whatever it declares
    // about the coin is taken on its word. Regtest, no network, and no
    // key: the witnesses below are fixed bytes, which is enough because
    // nothing on the finalized path reads them. The coin is worth REAL,
    // the PSBT says CLAIMED.

    use bdk_wallet::bitcoin::{CompressedPublicKey, PublicKey, ecdsa};

    /// What the coin is really worth, on chain and in the watched wallet.
    const REAL: u64 = 100_000;
    /// What the hostile PSBT claims it is worth.
    const CLAIMED: u64 = 10_200;
    /// What the transaction pays out: a real fee of 90 000 sats, a
    /// claimed one of 200.
    const PAID: u64 = 10_000;

    /// The secp256k1 generator point: the public key of the number one,
    /// which everybody knows and which holds nothing. It only has to
    /// parse as a key and hash into a script; nothing here signs.
    fn fixed_pubkey() -> CompressedPublicKey {
        const G: [u8; 33] = [
            0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
            0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
            0x5b, 0x16, 0xf8, 0x17, 0x98,
        ];
        CompressedPublicKey::from_slice(&G).unwrap()
    }

    /// Bytes shaped like a signature and nothing more: strict DER, r
    /// and s in range, SIGHASH_ALL. Computed over nothing, it verifies
    /// over nothing, and no test below needs it to.
    fn fixed_signature() -> ecdsa::Signature {
        let mut bytes = vec![0x30, 0x44, 0x02, 0x20];
        bytes.extend_from_slice(&[0x11; 32]);
        bytes.extend_from_slice(&[0x02, 0x20]);
        bytes.extend_from_slice(&[0x22; 32]);
        bytes.push(0x01);
        ecdsa::Signature::from_slice(&bytes).unwrap()
    }

    /// The transaction that created the coin, with its true value.
    fn funding(spk: &ScriptBuf) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::all_zeros(), 0xffff_ffff),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(REAL),
                script_pubkey: spk.clone(),
            }],
        }
    }

    fn spend(prev: OutPoint) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: prev,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(PAID),
                script_pubkey: p2wpkh(0x11),
            }],
        }
    }

    /// What the manager fills in when a watched wallet holds the coin.
    fn wallet_facts(spk: &ScriptBuf) -> Vec<InputFacts> {
        vec![InputFacts {
            prevout: Some(TxOut {
                value: Amount::from_sat(REAL),
                script_pubkey: spk.clone(),
            }),
            wallet: Some(WalletRef {
                id: "w1".into(),
                name: "Cold storage".into(),
            }),
            spent: Some(false),
            spent_by: None,
            listed: false,
            contradicted_listing: None,
            unknown: false,
            unchecked: false,
            satisfaction: None,
        }]
    }

    /// The cautions that still tell an amount of the transaction, or a
    /// share of one, once amounts are hidden.
    fn told_while_masked(preview: &TxPreview) -> Vec<String> {
        let amounts: Vec<String> = [REAL, CLAIMED, PAID, REAL - PAID]
            .iter()
            .map(u64::to_string)
            .collect();
        preview
            .warnings
            .iter()
            .map(|w| w.masked_message.as_ref().unwrap_or(&w.message))
            .filter(|said| said.contains('%') || amounts.iter().any(|sats| said.contains(sats)))
            .cloned()
            .collect()
    }

    fn kinds(preview: &TxPreview) -> Vec<TxWarningKind> {
        preview.warnings.iter().map(|w| w.kind).collect()
    }

    /// A P2WPKH spend of the coin with its witness in place: the fixed
    /// signature and key, laid out as a signer would. A final witness
    /// that holds something is taken as signed without being checked,
    /// so these bytes are read exactly as a genuine witness would be.
    fn finalized_p2wpkh() -> (Transaction, ScriptBuf) {
        let pk = fixed_pubkey();
        let spk = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash());
        let fund = funding(&spk);
        let mut tx = spend(OutPoint::new(fund.compute_txid(), 0));
        tx.input[0].witness = Witness::p2wpkh(&fixed_signature(), &pk.0);
        (tx, spk)
    }

    fn lying_finalized_psbt() -> (Psbt, Transaction, ScriptBuf) {
        let (tx, spk) = finalized_p2wpkh();
        let mut psbt = Psbt::from_unsigned_tx(spend(tx.input[0].previous_output)).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(CLAIMED),
            script_pubkey: spk.clone(),
        });
        psbt.inputs[0].final_script_witness = Some(tx.input[0].witness.clone());
        (psbt, tx, spk)
    }

    /// The wallet's knowledge wins over the PSBT's word: the real value
    /// is shown, the real fee computed, both fee alerts fire, and the
    /// disagreement itself is the loudest caution of all. Nothing here
    /// looks at the witness, so fixed bytes prove the same thing a
    /// signature would.
    #[test]
    fn a_finalized_psbt_cannot_talk_the_preview_out_of_what_the_wallet_knows() {
        let (psbt, tx, spk) = lying_finalized_psbt();
        let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        assert!(decoded.ready, "a finalized input is accepted as signed");
        assert_eq!(
            decoded.tx, tx,
            "the extracted tx carries the witness as given"
        );

        let preview = build_preview(
            &decoded,
            Network::Regtest,
            &wallet_facts(&spk),
            &[],
            Some(100),
            0,
        );
        assert_eq!(preview.inputs[0].value_sats, Some(REAL));
        assert_eq!(
            preview.inputs[0].wallet.as_ref().unwrap().name,
            "Cold storage"
        );
        assert_eq!(
            preview.fee_sats,
            Some(REAL - PAID),
            "the real fee: 90 000 sats"
        );
        let k = kinds(&preview);
        assert!(k.contains(&TxWarningKind::InputMismatch), "{k:?}");
        assert!(k.contains(&TxWarningKind::HighFeeRate), "{k:?}");
        assert!(k.contains(&TxWarningKind::HighFeeShare), "{k:?}");
        assert!(k.contains(&TxWarningKind::SpendsWatched), "{k:?}");
        let mismatch = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::InputMismatch)
            .unwrap();
        assert_eq!(mismatch.severity, TxSeverity::Alert);
        assert!(
            mismatch.message.contains("10200 sats"),
            "{}",
            mismatch.message
        );
        assert!(
            mismatch.message.contains("100000 sats"),
            "{}",
            mismatch.message
        );
        assert!(
            mismatch
                .masked_message
                .as_ref()
                .is_some_and(|m| m.contains("Cold storage")),
            "{:?}",
            mismatch.masked_message
        );
        assert_eq!(told_while_masked(&preview), Vec::<String>::new());
        assert!(
            mismatch.message.contains("Cold storage"),
            "{}",
            mismatch.message
        );

        // The same bytes as a raw transaction read exactly the same.
        let raw = decode_bytes_as_transaction(&encode::serialize(&tx)).unwrap();
        let from_raw = build_preview(
            &raw,
            Network::Regtest,
            &wallet_facts(&spk),
            &[],
            Some(100),
            0,
        );
        assert_eq!(from_raw.fee_sats, preview.fee_sats);
        assert_eq!(from_raw.inputs[0].value_sats, preview.inputs[0].value_sats);
        assert!(!kinds(&from_raw).contains(&TxWarningKind::InputMismatch));
    }

    /// Only an unfinalized input meets the interpreter, and there a
    /// signature has to verify: the fixed one verifies over nothing, so
    /// the input stays unsigned even when the PSBT tells the truth
    /// about the coin. The very same bytes as a final witness are never
    /// looked at, and the input counts as signed. That asymmetry is why
    /// the preview cannot lean on the interpreter: no signer hands a
    /// broadcaster an unfinalized PSBT, and a finalized one is not
    /// checked. Whether a genuine signature breaks when the amount is
    /// lied about is the network's business, not proved here.
    #[test]
    fn only_an_unfinalized_input_meets_the_interpreter() {
        use bdk_wallet::miniscript::psbt::{Error, InputError};

        let (tx, spk) = finalized_p2wpkh();
        let mut psbt = Psbt::from_unsigned_tx(spend(tx.input[0].previous_output)).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(REAL),
            script_pubkey: spk.clone(),
        });
        psbt.inputs[0]
            .partial_sigs
            .insert(PublicKey::from(fixed_pubkey()), fixed_signature());

        // The interpreter is what refuses it, not a missing key: the
        // partial signature is filed under the key the script pays.
        let errors = psbt
            .clone()
            .finalize_mut(&Secp256k1::verification_only())
            .unwrap_err();
        assert!(
            matches!(
                errors[..],
                [Error::InputError(InputError::Interpreter(_), 0)]
            ),
            "{errors:?}"
        );
        let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        assert!(!decoded.ready, "the interpreter ran and refused it");
        assert!(!decoded.inputs[0].signed);

        // The same bytes, final: nobody looks.
        psbt.inputs[0].partial_sigs.clear();
        psbt.inputs[0].final_script_witness = Some(tx.input[0].witness.clone());
        let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        assert!(decoded.ready);
        assert!(decoded.inputs[0].signed);
        assert_eq!(decoded.tx, tx);
    }

    /// The word of a backend counts the same as a wallet's: a coin the
    /// vault does not hold, that the chain describes otherwise than the
    /// PSBT does, is flagged too, and a script that differs is as much
    /// of a mismatch as a value.
    #[test]
    fn the_backend_word_counts_as_much_as_the_wallets() {
        let (psbt, _, _) = lying_finalized_psbt();
        let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        let from_chain = vec![InputFacts {
            prevout: Some(TxOut {
                value: Amount::from_sat(CLAIMED),
                script_pubkey: p2wpkh(0x44),
            }),
            wallet: None,
            spent: Some(false),
            spent_by: None,
            listed: false,
            contradicted_listing: None,
            unknown: false,
            unchecked: false,
            satisfaction: None,
        }];
        let preview = build_preview(&decoded, Network::Regtest, &from_chain, &[], Some(100), 0);
        let mismatch = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::InputMismatch)
            .expect("a script that differs is a mismatch");
        assert!(
            mismatch.message.contains("the backend"),
            "{}",
            mismatch.message
        );
        assert_eq!(
            preview.inputs[0].address,
            Address::from_script(&p2wpkh(0x44), Network::Regtest.to_bitcoin())
                .ok()
                .map(|a| a.to_string())
        );
    }

    /// The honest path did not move: a PSBT whose word matches what
    /// the wallet knows previews exactly as it always did, and a coin
    /// nobody but the PSBT knows still reads its value from it. The
    /// witness is final and so never read; fixed bytes are enough.
    #[test]
    fn an_honest_psbt_previews_as_before() {
        let (tx, spk) = finalized_p2wpkh();
        let mut psbt = Psbt::from_unsigned_tx(spend(tx.input[0].previous_output)).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(REAL),
            script_pubkey: spk.clone(),
        });
        psbt.inputs[0].final_script_witness = Some(tx.input[0].witness.clone());
        let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();

        let known = build_preview(
            &decoded,
            Network::Regtest,
            &wallet_facts(&spk),
            &[],
            Some(100),
            0,
        );
        assert_eq!(known.fee_sats, Some(REAL - PAID));
        assert_eq!(
            kinds(&known),
            vec![
                TxWarningKind::HighFeeRate,
                TxWarningKind::HighFeeShare,
                TxWarningKind::SpendsWatched
            ]
        );

        let alone = build_preview(
            &decoded,
            Network::Regtest,
            &[InputFacts::default()],
            &[],
            Some(100),
            0,
        );
        assert_eq!(alone.inputs[0].value_sats, Some(REAL));
        assert_eq!(alone.fee_sats, Some(REAL - PAID));
        assert!(!kinds(&alone).contains(&TxWarningKind::InputMismatch));
    }

    /// A legacy input is described by the whole previous transaction,
    /// and a legacy signature never covers the amount: a forged one, a
    /// copy with the value changed, is a different transaction with a
    /// different txid, and nothing on this path used to compare it with
    /// the outpoint. The comparison runs before the finalizer, so the
    /// signature never comes into it: the fixed one shows the forged
    /// copy refused for the mismatch alone, whether the input still
    /// waits to be finalized or already is. The genuine one, once
    /// final, still reads as before.
    #[test]
    fn a_previous_transaction_that_is_not_the_one_spent_is_refused() {
        let pk = fixed_pubkey();
        let spk = ScriptBuf::new_p2pkh(&pk.pubkey_hash());
        let fund = funding(&spk);
        let tx = spend(OutPoint::new(fund.compute_txid(), 0));
        let mut forged = fund.clone();
        forged.output[0].value = Amount::from_sat(CLAIMED);
        assert_ne!(forged.compute_txid(), fund.compute_txid());

        let mut psbt = Psbt::from_unsigned_tx(tx.clone()).unwrap();
        psbt.inputs[0].non_witness_utxo = Some(forged);
        psbt.inputs[0]
            .partial_sigs
            .insert(PublicKey::from(pk), fixed_signature());
        let error = decode_bytes_as_transaction(&psbt.serialize())
            .unwrap_err()
            .to_string();
        assert!(error.contains("previous transaction"), "{error}");
        assert!(!looks_like_transaction(
            &data_encoding::BASE64.encode(&psbt.serialize())
        ));

        // Already final: refused all the same, before anyone could
        // take the input on its word.
        let script_sig = ScriptBuf::builder()
            .push_slice(fixed_signature().serialize())
            .push_key(&PublicKey::from(pk))
            .into_script();
        psbt.inputs[0].partial_sigs.clear();
        psbt.inputs[0].final_script_sig = Some(script_sig);
        let again = decode_bytes_as_transaction(&psbt.serialize())
            .unwrap_err()
            .to_string();
        assert_eq!(again, error);

        // The genuine previous transaction: the input is accepted, the
        // real value read from the transaction it carries, and the
        // preview agrees with the wallet.
        psbt.inputs[0].non_witness_utxo = Some(fund);
        let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        assert!(decoded.ready);
        assert_eq!(
            decoded.inputs[0].prevout.as_ref().unwrap().value.to_sat(),
            REAL
        );
        let preview = build_preview(
            &decoded,
            Network::Regtest,
            &wallet_facts(&spk),
            &[],
            Some(100),
            0,
        );
        assert_eq!(preview.fee_sats, Some(REAL - PAID));
        assert!(!kinds(&preview).contains(&TxWarningKind::InputMismatch));
    }

    /// A final field that is there but empty signs nothing: the input
    /// reads unsigned, as the transaction taken out of the PSBT reads
    /// once it is pasted as hex, and the preview sends it back to the
    /// signer instead of calling it ready. Fixed bytes, no key.
    #[test]
    fn an_empty_final_field_is_no_signature() {
        let (tx, spk) = finalized_p2wpkh();
        let empty_witness = |psbt: &mut Psbt| {
            psbt.inputs[0].final_script_witness = Some(Witness::new());
        };
        let empty_script = |psbt: &mut Psbt| {
            psbt.inputs[0].final_script_sig = Some(ScriptBuf::new());
        };
        let both_empty = |psbt: &mut Psbt| {
            empty_witness(psbt);
            empty_script(psbt);
        };
        let fills: [&dyn Fn(&mut Psbt); 3] = [&empty_witness, &empty_script, &both_empty];
        for fill in fills {
            let mut psbt = Psbt::from_unsigned_tx(spend(tx.input[0].previous_output)).unwrap();
            psbt.inputs[0].witness_utxo = Some(TxOut {
                value: Amount::from_sat(REAL),
                script_pubkey: spk.clone(),
            });
            fill(&mut psbt);
            let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
            assert!(
                !decoded.inputs[0].signed,
                "an empty final field is no signature"
            );
            assert!(decoded.inputs[0].finalized.is_none());
            assert!(!decoded.ready);

            let preview = build_preview(
                &decoded,
                Network::Regtest,
                &wallet_facts(&spk),
                &[],
                Some(100),
                0,
            );
            assert_eq!(preview.readiness, TxReadiness::Unsigned);
            assert!(!preview.ready());
            let unsigned = preview
                .warnings
                .iter()
                .find(|w| w.kind == TxWarningKind::Unsigned)
                .expect("the missing signature is named");
            assert!(unsigned.blocking);
        }
    }

    /// "Ready" means the same in a PSBT and in the transaction taken out
    /// of it: the send reads that transaction again as hex, and refuses
    /// what is not signed there.
    #[test]
    fn a_ready_psbt_holds_a_transaction_that_reads_ready() {
        let (lying, _, _) = lying_finalized_psbt();
        let (agreeing, _) = psbt_with_both_descriptions(TxOut {
            value: Amount::from_sat(REAL),
            script_pubkey: coin_script(),
        });
        let mut finalized = Psbt::from_unsigned_tx(unsigned_tx()).unwrap();
        finalized.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: p2wpkh(0x33),
        });
        finalized.inputs[0].final_script_witness = Some(signed_tx().input[0].witness.clone());
        let unsigned = Psbt::from_unsigned_tx(unsigned_tx()).unwrap();
        let mut empty = lying.clone();
        empty.inputs[0].final_script_witness = Some(Witness::new());
        for psbt in [lying, agreeing, finalized, unsigned, empty] {
            let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
            let again = decode_transaction(&encode::serialize_hex(&decoded.tx)).unwrap();
            assert_eq!(again.ready, decoded.ready);
            let signed = |d: &DecodedTx| d.inputs.iter().map(|i| i.signed).collect::<Vec<_>>();
            if decoded.ready {
                assert_eq!(signed(&again), signed(&decoded));
            }
        }
    }

    /// The script the coin pays to: what `finalized_p2wpkh` spends.
    fn coin_script() -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&fixed_pubkey().wpubkey_hash())
    }

    /// A P2WPKH spend whose PSBT describes the coin twice: by the
    /// previous transaction, the genuine one, and by a witness entry
    /// of the caller's choosing. Final, so nothing reads the witness.
    fn psbt_with_both_descriptions(witness_utxo: TxOut) -> (Psbt, ScriptBuf) {
        let (tx, spk) = finalized_p2wpkh();
        let mut psbt = Psbt::from_unsigned_tx(spend(tx.input[0].previous_output)).unwrap();
        psbt.inputs[0].non_witness_utxo = Some(funding(&spk));
        psbt.inputs[0].witness_utxo = Some(witness_utxo);
        psbt.inputs[0].final_script_witness = Some(tx.input[0].witness.clone());
        (psbt, spk)
    }

    fn mismatches(preview: &TxPreview) -> Vec<&TxWarning> {
        preview
            .warnings
            .iter()
            .filter(|w| w.kind == TxWarningKind::InputMismatch)
            .collect()
    }

    /// Two descriptions that agree are one description: the coin reads
    /// from the transaction, and nothing is disputed.
    #[test]
    fn a_witness_entry_that_agrees_with_the_previous_transaction_is_silent() {
        let (psbt, spk) = psbt_with_both_descriptions(TxOut {
            value: Amount::from_sat(REAL),
            script_pubkey: coin_script(),
        });
        let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        assert!(decoded.ready);
        let prevout = decoded.inputs[0].prevout.as_ref().unwrap();
        assert_eq!(prevout.value.to_sat(), REAL);
        assert_eq!(prevout.script_pubkey, spk);
        assert!(decoded.inputs[0].disputed_witness_utxo.is_none());

        let preview = build_preview(
            &decoded,
            Network::Regtest,
            &[InputFacts::default()],
            &[],
            Some(100),
            0,
        );
        assert_eq!(preview.inputs[0].value_sats, Some(REAL));
        assert_eq!(preview.fee_sats, Some(REAL - PAID));
        assert!(mismatches(&preview).is_empty());
    }

    /// The witness entry says the coin is worth less than the previous
    /// transaction pays: the transaction sets the value and the fee,
    /// the entry never does, and the disagreement is named on the input
    /// with both figures. A wallet that agrees with the transaction adds
    /// nothing to it.
    #[test]
    fn a_witness_entry_that_disagrees_on_the_value_never_sets_the_amount() {
        let (psbt, spk) = psbt_with_both_descriptions(TxOut {
            value: Amount::from_sat(CLAIMED),
            script_pubkey: coin_script(),
        });
        let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        assert!(decoded.ready);
        assert_eq!(
            decoded.inputs[0].prevout.as_ref().unwrap().value.to_sat(),
            REAL
        );
        assert_eq!(
            decoded.inputs[0]
                .disputed_witness_utxo
                .as_ref()
                .unwrap()
                .value
                .to_sat(),
            CLAIMED
        );

        let alone = build_preview(
            &decoded,
            Network::Regtest,
            &[InputFacts::default()],
            &[],
            Some(100),
            0,
        );
        assert_eq!(alone.inputs[0].value_sats, Some(REAL));
        assert_eq!(alone.fee_sats, Some(REAL - PAID));
        let found = mismatches(&alone);
        let [caution] = found.as_slice() else {
            panic!("one mismatch expected, got {:?}", alone.warnings);
        };
        assert_eq!(caution.severity, TxSeverity::Alert);
        assert_eq!(told_while_masked(&alone), Vec::<String>::new());
        assert!(
            caution.message.starts_with("Input 0 "),
            "{}",
            caution.message
        );
        assert!(
            caution.message.contains("10200 sats"),
            "{}",
            caution.message
        );
        assert!(
            caution.message.contains("100000 sats"),
            "{}",
            caution.message
        );
        assert!(
            caution.message.contains("previous transaction"),
            "{}",
            caution.message
        );
        assert!(kinds(&alone).contains(&TxWarningKind::HighFeeRate));

        let with_wallet = build_preview(
            &decoded,
            Network::Regtest,
            &wallet_facts(&spk),
            &[],
            Some(100),
            0,
        );
        assert_eq!(with_wallet.inputs[0].value_sats, Some(REAL));
        assert_eq!(mismatches(&with_wallet).len(), 1);
    }

    /// A different script is as much of a disagreement as a different
    /// value: the address shown is the transaction's, and the caution
    /// names the one the entry declared.
    #[test]
    fn a_witness_entry_that_disagrees_on_the_script_is_reported() {
        let elsewhere = p2wpkh(0x44);
        let (psbt, spk) = psbt_with_both_descriptions(TxOut {
            value: Amount::from_sat(REAL),
            script_pubkey: elsewhere.clone(),
        });
        let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        assert_eq!(
            decoded.inputs[0].prevout.as_ref().unwrap().script_pubkey,
            spk
        );
        let preview = build_preview(
            &decoded,
            Network::Regtest,
            &[InputFacts::default()],
            &[],
            Some(100),
            0,
        );
        let regtest = |script: &ScriptBuf| {
            Address::from_script(script, Network::Regtest.to_bitcoin())
                .unwrap()
                .to_string()
        };
        assert_eq!(preview.inputs[0].address, Some(regtest(&spk)));
        assert_eq!(preview.fee_sats, Some(REAL - PAID));
        let found = mismatches(&preview);
        let [caution] = found.as_slice() else {
            panic!("one mismatch expected, got {:?}", preview.warnings);
        };
        assert!(
            caution.message.contains(&regtest(&elsewhere)),
            "{}",
            caution.message
        );
        assert!(
            caution.message.contains(&regtest(&spk)),
            "{}",
            caution.message
        );
    }

    /// One description alone is read as it is, whichever it is: the
    /// entry when there is no transaction, the transaction when there
    /// is no entry. Neither leaves anything disputed.
    #[test]
    fn one_description_of_the_coin_is_taken_as_it_is() {
        let (tx, spk) = finalized_p2wpkh();
        let mut psbt = Psbt::from_unsigned_tx(spend(tx.input[0].previous_output)).unwrap();
        psbt.inputs[0].final_script_witness = Some(tx.input[0].witness.clone());

        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(CLAIMED),
            script_pubkey: spk.clone(),
        });
        let entry_only = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        assert_eq!(
            entry_only.inputs[0]
                .prevout
                .as_ref()
                .unwrap()
                .value
                .to_sat(),
            CLAIMED,
            "nothing better to read: the entry is the PSBT's word"
        );
        assert!(entry_only.inputs[0].disputed_witness_utxo.is_none());

        psbt.inputs[0].witness_utxo = None;
        psbt.inputs[0].non_witness_utxo = Some(funding(&spk));
        let transaction_only = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        assert_eq!(
            transaction_only.inputs[0]
                .prevout
                .as_ref()
                .unwrap()
                .value
                .to_sat(),
            REAL
        );
        assert!(transaction_only.inputs[0].disputed_witness_utxo.is_none());
        let preview = build_preview(
            &transaction_only,
            Network::Regtest,
            &[InputFacts::default()],
            &[],
            Some(100),
            0,
        );
        assert!(mismatches(&preview).is_empty());
    }

    /// The finalizer reads the spent output of a previous transaction
    /// by index without looking whether it exists: a PSBT whose input
    /// points past the end of the transaction it carries used to panic
    /// the decoder before any check ran. It is refused like any other
    /// malformed PSBT.
    #[test]
    fn a_previous_transaction_without_the_spent_output_is_refused() {
        let spk = ScriptBuf::new_p2pkh(&fixed_pubkey().pubkey_hash());
        let fund = funding(&spk);
        assert_eq!(fund.output.len(), 1);
        let tx = spend(OutPoint::new(fund.compute_txid(), 1));
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].non_witness_utxo = Some(fund);
        let error = decode_bytes_as_transaction(&psbt.serialize())
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not have"), "{error}");
        assert!(!looks_like_transaction(
            &data_encoding::BASE64.encode(&psbt.serialize())
        ));
    }

    // --- the fee rate before the signatures ---------------------------------

    /// [`unsigned_tx`] as a PSBT whose input declares a coin of 100 000
    /// sats on `spk`: 1 000 sats of fee, or 90 000 with `burn`.
    fn unsigned_psbt_on(spk: ScriptBuf, burn: bool) -> DecodedTx {
        let mut tx = unsigned_tx();
        if burn {
            tx.output.truncate(1);
            tx.output[0].value = Amount::from_sat(10_000);
        }
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: spk,
        });
        decode_bytes_as_transaction(&psbt.serialize()).unwrap()
    }

    /// An unsigned PSBT pays its fee on the transaction it becomes: the
    /// signature and the key of a P2WPKH input weigh about a third of the
    /// skeleton, and the rate is read once they are in. The fee itself is
    /// exact, signatures or not.
    #[test]
    fn an_unsigned_psbt_rates_its_fee_once_signed() {
        let decoded = unsigned_psbt_on(p2wpkh(0x33), false);
        let preview = build_preview(
            &decoded,
            Network::Signet,
            &[InputFacts::default()],
            &[],
            Some(100),
            0,
        );
        assert_eq!(preview.fee_rate_basis, FeeRateBasis::Estimated);
        assert_eq!(preview.fee_sats, Some(1_000));
        // The skeleton's own size is still what the technical facts show.
        assert_eq!(preview.vsize, unsigned_tx().vsize() as u64);
        let rate = preview.fee_rate_sat_vb.unwrap();
        let once_signed = (1_000.0 / rate).round() as u64;
        // The same transaction signed, its signature one byte short of
        // the largest: the estimate is that size, or a byte over.
        let real = signed_tx().vsize() as u64;
        assert!(
            once_signed >= real && once_signed <= real + 1,
            "{once_signed} vB estimated, {real} vB signed"
        );
        assert!(rate < 1_000.0 / preview.vsize as f64);

        // Signed, the rate is the one paid.
        let signed = decode_transaction(&encode::serialize_hex(&signed_tx())).unwrap();
        let exact = build_preview(
            &signed,
            Network::Signet,
            &spent_coin(None)
                .into_iter()
                .map(|f| InputFacts {
                    spent: Some(false),
                    ..f
                })
                .collect::<Vec<_>>(),
            &[],
            Some(100),
            0,
        );
        assert_eq!(exact.fee_rate_basis, FeeRateBasis::Exact);
        assert_eq!(exact.fee_rate_sat_vb, Some(1_000.0 / real as f64));
    }

    /// A coin behind a script hash whose script the PSBT does not carry:
    /// nothing tells what its signatures weigh. The rate on the skeleton
    /// is then the most it can be, too loose a figure to call a high fee
    /// rate on; the share of the inputs still speaks.
    #[test]
    fn a_rate_nobody_can_estimate_is_a_ceiling() {
        let p2wsh = ScriptBuf::new_p2wsh(&bdk_wallet::bitcoin::WScriptHash::from_byte_array(
            [0x55; 32],
        ));
        let decoded = unsigned_psbt_on(p2wsh.clone(), true);
        let preview = build_preview(
            &decoded,
            Network::Signet,
            &[InputFacts::default()],
            &[],
            Some(100),
            0,
        );
        assert_eq!(preview.fee_rate_basis, FeeRateBasis::UpperBound);
        assert_eq!(
            preview.fee_rate_sat_vb,
            Some(90_000.0 / preview.vsize as f64)
        );
        let kinds: Vec<TxWarningKind> = preview.warnings.iter().map(|w| w.kind).collect();
        assert!(!kinds.contains(&TxWarningKind::HighFeeRate), "{kinds:?}");
        assert!(kinds.contains(&TxWarningKind::HighFeeShare), "{kinds:?}");

        // A watched wallet that holds the coin knows its policy: the
        // most it can take to sign is counted, whatever the PSBT says.
        let policy = Satisfaction {
            weight: 200,
            witness: true,
        };
        let watched = build_preview(
            &decoded,
            Network::Signet,
            &[InputFacts {
                satisfaction: Some(policy),
                ..Default::default()
            }],
            &[],
            Some(100),
            0,
        );
        assert_eq!(watched.fee_rate_basis, FeeRateBasis::Estimated);
        let skeleton = decoded.tx.weight().to_wu();
        // Marker, flag and the empty witness count, then the policy's.
        let once_signed = (skeleton + 3 + 200).div_ceil(4);
        assert_eq!(watched.fee_rate_sat_vb, Some(90_000.0 / once_signed as f64));
        let high = watched
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::HighFeeRate)
            .expect("an estimate is close enough to say a rate is high");
        assert!(high.message.contains("once signed"), "{}", high.message);
    }

    // --- whose word an amount is ------------------------------------------

    /// What a watched address's server listed, with nothing to back it:
    /// unproven, as a PSBT's word is, but not the PSBT's. The preview says
    /// whose figure it is, and a coin nobody answered about says so too.
    #[test]
    fn a_listing_is_unproven_but_not_the_psbts_word() {
        let decoded = decode_transaction(&encode::serialize_hex(&signed_tx())).unwrap();
        let listed = InputFacts {
            prevout: Some(TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: p2wpkh(0x33),
            }),
            wallet: Some(WalletRef {
                id: "w1".into(),
                name: "Watch".into(),
            }),
            listed: true,
            unchecked: true,
            ..Default::default()
        };
        let preview = build_preview(&decoded, Network::Signet, &[listed], &[], Some(100), 0);
        assert!(preview.amounts_declared);
        assert!(preview.amounts_listed);
        let unknown = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::InputUnknown)
            .expect("nobody checked the listing");
        assert!(
            unknown.message.contains("the server listed for Watch"),
            "{}",
            unknown.message
        );
        assert!(!unknown.message.contains("claims"), "{}", unknown.message);

        // The PSBT's own word is still called that.
        let declared = unsigned_psbt_on(p2wpkh(0x33), false);
        let preview = build_preview(
            &declared,
            Network::Signet,
            &nobody_answered(1),
            &[],
            Some(100),
            0,
        );
        assert!(preview.amounts_declared);
        assert!(!preview.amounts_listed);
    }

    /// A PSBT still missing its signatures, whose transaction already
    /// waits in the mempool, signed by whoever sent it: no red line that
    /// sends it back to the signer, one amber line that says it is out,
    /// and nothing to broadcast from this copy.
    #[test]
    fn an_unsigned_copy_of_a_transaction_in_the_mempool_is_not_sent_back() {
        let mut psbt = Psbt::from_unsigned_tx(unsigned_tx()).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: p2wpkh(0x33),
        });
        let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        let preview = build_preview(
            &decoded,
            Network::Signet,
            &spent_coin(Some(SpentBy {
                txid: unsigned_tx().compute_txid(),
                place: SpentIn::Mempool,
            })),
            &[],
            Some(100),
            0,
        );
        assert_eq!(preview.readiness, TxReadiness::Unsigned);
        assert!(!preview.ready());
        assert!(preview.hex.is_none());
        let kinds: Vec<TxWarningKind> = preview.warnings.iter().map(|w| w.kind).collect();
        assert!(!kinds.contains(&TxWarningKind::Unsigned), "{kinds:?}");
        let waiting = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::InMempool)
            .expect("it is said to be out");
        assert!(waiting.message.contains("nothing left to send"));
        assert!(
            preview
                .warnings
                .iter()
                .all(|w| w.severity == TxSeverity::Info),
            "{:?}",
            preview.warnings
        );
    }

    /// A ceiling is no reason to keep quiet about a rate no signature can
    /// bring down to sense: counted at the heaviest standard signature
    /// script, the least the rate can be is still far above what the chain
    /// asks for, and the caution says so, as the least it can be.
    #[test]
    fn a_ceiling_far_above_reason_is_still_called_out() {
        let p2wsh = ScriptBuf::new_p2wsh(&bdk_wallet::bitcoin::WScriptHash::from_byte_array(
            [0x55; 32],
        ));
        let mut tx = unsigned_tx();
        tx.output.truncate(1);
        tx.output[0].value = Amount::from_sat(10_000);
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(10_000_000),
            script_pubkey: p2wsh,
        });
        let decoded = decode_bytes_as_transaction(&psbt.serialize()).unwrap();
        let preview = build_preview(
            &decoded,
            Network::Signet,
            &[InputFacts::default()],
            &[],
            Some(100),
            0,
        );
        assert_eq!(preview.fee_rate_basis, FeeRateBasis::UpperBound);
        let high = preview
            .warnings
            .iter()
            .find(|w| w.kind == TxWarningKind::HighFeeRate)
            .expect("even the least it can be is far too high");
        // A signature script, no witness: the skeleton's weight and its own.
        let skeleton = decoded.tx.weight().to_wu();
        let least =
            9_990_000.0 / ((skeleton + signing::PLAUSIBLE_HEAVIEST.weight).div_ceil(4)) as f64;
        assert!(
            high.message
                .contains(&format!("at least {least:.0} sat/vB once signed")),
            "{}",
            high.message
        );
    }
}
