//! The proof of a confirmation, against real mainnet headers and a real
//! branch, and against the forgeries each check is there for.

use std::collections::HashMap;
use std::path::Path;

use bdk_wallet::bitcoin::consensus::encode::{deserialize_hex, serialize};
use bdk_wallet::bitcoin::{Amount, BlockHash, OutPoint, ScriptBuf, Sequence, TxIn, TxOut};

use super::*;

/// The variable that has [`the_target_table`] write the table again, from
/// the `checkpoints.json` of Electrum it names.
const WRITE: &str = "GERFAUT_WRITE_TARGETS";
/// The commit of Electrum that file was read at, written in the table.
const COMMIT: &str = "GERFAUT_TARGETS_COMMIT";
/// The variable that has [`the_marks_table`] write the marks again, from
/// the file of raw headers it names.
const WRITE_MARKS: &str = "GERFAUT_WRITE_MARKS";
/// The SHA-256 of the marks: a file damaged on its way shows here.
const MARKS_SHA256: &str = "043d5488dedb671b3182e60f177829763674994503f9520323fbbb1b0e18c1fc";

/// Real mainnet headers, each the last block of its period and named by
/// the checkpoints: the first rise of the target's difficulty (period
/// 16), the steepest rise consensus allows (34, four times), the fall
/// after mining left China in 2021 (342), a block one of whose
/// transactions is below (477), and, last, the last checkpoint.
const REAL: [(u32, &str, &str); 5] = [
    (
        34_271,
        "000000005e36047e39452a7beaaa6721048ac408a3e75bb60a8b0008713653ce",
        "01000000405b203f92ee8012fffad48424cd52827504c06ca717cb7cd7aa69bc00000000a02521744962eccce06cb7187d2451f0dee624a291da2bf9c12ce786d92fa673b2a94b4b6ad8001dc0a41815",
    ),
    (
        70_559,
        "0000000000c169d181d66d242901f70d006f3e088c1ae9cacb88b94b8266e9c3",
        "01000000620655dba3eaa74581d333beab5dfb87d43a61be00bb03cfb7090101000000003208d84e309a7e3f06f66a693ddee7ba6657bf58261916259b6db41dcc7bc6706e414e4cfd68011c476d0d06",
    ),
    (
        691_487,
        "0000000000000000000b964e653343c6ae97d73db7f526cbc3187ff7829b0c42",
        "040000205b9e6a021daea4f45475af25efa728381b81fb05e7ac10000000000000000000344647d50de5ee8584ee25d4b37bee3ed61ba7cca817d919a52a620ad8a789cd7868f360ce981317b3ff321f",
    ),
    (
        963_647,
        "00000000000000000000d29ee44c13e924c37abcaa80c537609ce70b1fea1f33",
        "00000020a9936e1d318143a031b88854ea08e9ba3bd8659ca7b101000000000000000000c971243030a38ed9ad149393c4c4947a82a9622101e9a31a15710f32aeee0184f5388a6a3d35021788eedf2e",
    ),
    (
        977_759,
        "000000000000000000014c898e899640328b6cfc5df246cda690e84cedb3ddbf",
        "00a0222b68b380b8c9473836856bf560d6d333ef6d6c7246bc4301000000000000000000c6fb5e4d9aa5508e827ec48469e34d6399f9e595cc08656e25613bb3f8f604d72f12096b73160217ef39e48c",
    ),
];

/// The seven mainnet headers under block 963,647, 963,640 first:
/// with it, the latest blocks a server of the tests sends as its own.
pub(super) const BELOW_REAL: [&str; 7] = [
    "00e00020866fd623c90f9018dc2710d63edf2a548ab38118d38d01000000000000000000fe861005372174309153521a1817cf76aee6b08fe18c64ca10df7b68f48dd9f8ee2c8a6a3d350217e1417261",
    "0000003872af443cf53f1bb02fb2317c788ce926285d60b16394000000000000000000007d56618d3751912963317855dd101f1aad9b54b7bd2625fffba7d41ddb4cd183482c8a6a3d3502177a87eea3",
    "0080652089bb91fdfc445076635eec0aa545a4377b31641bc31f01000000000000000000b1d6f928ff5b4271d19ace898fc7cab57020b76c5ce5198697f62117630b95962d2e8a6a3d350217c2fc9746",
    "00e000202906fc82c9ccd7fc31f77e8f5aebbb6fc3b8f4434ceb0000000000000000000056bf1829cea467e09a0ca1ff661af5b727c21a404efffdca96cf4a4cfdaf7d8eaa2e8a6a3d3502172ac8c93a",
    "00e04c2b867bc665157ea05777bfd8bebe3f10ba722a05c7698600000000000000000000c0ce5533c3c52b375b9863768f640ef33b0b6b865b28bb94d902635e49ed0b05d12e8a6a3d35021741f11075",
    "0080102957bd0dd9507166fa8128130c385eeadfbd188b3d7fed0000000000000000000089cccdf89dcf26e90b40f2e709fabd07a9431b4748334bf25b1984cb1f456263392f8a6a3d3502175100c1fb",
    "00a02422abdb5a9593e65036a30a25af955753863f6cf3cd472a020000000000000000007597579d980730d6ff23957dfdbcfc22e3ad479ecac0c85160f1c72db5a09b03db318a6a3d350217cd6dc64a",
];

/// The seven mainnet headers under the last checkpoint, lowest first:
/// with it, the latest blocks of a server at the chain's tip. They go
/// with the last of [`REAL`], written again with the table.
const BELOW_LAST: [&str; 7] = [
    "0060d12372765ed63e002225a62c7225b1a06aa940109d88b50002000000000000000000519d3104713f2adebbba82d24b90a9434418a44b74c99fb9866b9b75f023bea38307096b731602176310a793",
    "00e01320a319813044254e122725b4ea52cff6e559e22c341b2b00000000000000000000d31964620069d92c6f25c1a4ee26b01450ec2f024ff35bb555d0e83f17fe71fa7b0d096b731602173350f7ac",
    "00a0b924029b83e1c2d9636e38e00d570ad63bb38d94e5e5310901000000000000000000b210645d48ef35fa974a6b3c5fe9d01e37460abf1a990fde91a00a753694896c440d096b73160217b5757a3d",
    "00203c280a25a5a5433eb38c35322cb6b6ff51f9615f784d9d2e010000000000000000008ce297205556500686a581dfd7c77503d123da361fc236604200accc608f965d190e096b731602176eb169a3",
    "00007a3d57c91f466389d7cf6f4cb540d0de3c17f3b9813138e401000000000000000000f7cde39c828cafdae15b90cad4935424af386dcdd3b132b1780059dc7301d8f7320f096b731602178ef18484",
    "00c0e23ad83e95e96b3b4def8f352833097e09aa110506ca294b01000000000000000000cd47d0f5e440e2b4365f1f9f8e1498621f8cab20827b6396f31759340bb431cd540f096b73160217079c899c",
    "006004202977e20194afe0154b3fe0dcacc1a83b384922fde93901000000000000000000792e3f33b3eb2148b0d81dbfe3e0f4470caa9486a383e7392f801976582b30efd410096b7316021739bb7daf",
];

/// A transaction of block 963,647, the sixth, and its branch as servers
/// send it.
pub(super) const REAL_TXID: &str =
    "5aaaa49c7fcf4dd2979ecf4dcd2fabbafc6e39f32a7dbd9fa89b05057b249921";
pub(super) const REAL_TX: &str = "02000000000101ad1b95e50eefb005f6d051bbad71fb079a39ed98fac5af33b47cb7f5e472dc140000000000ffffffff01e2ca04000000000016001437aae28423d24a5afbe1c1a4a9713368a25408ce02473044022050e43923bea910a5afceba2bdbfeaa1caebf53fd884e78fac9cf4fafd49dacc8022041ae65cdc0dda841fa583024999a28d68a8dc3d1215fc3e1b98ceb57c238d37f012103e239381ac542db94c7cc4704d428e6b9e182c670267bd2bdd8131e8e3ec2013f00000000";
/// The transaction it spends from.
pub(super) const REAL_PARENT: &str = "020000000001021c5ead87cc40976d81b3652a99dfe12c6724730c474e56d123bcfef593c377c30000000000ffffffffc3675cc667d8ee765ad9c3d75ba26f2e7b9c8036a6bf5a87bb4d0d9ea2c8bad20100000000ffffffff02e9ec04000000000016001473de7af9ada8a0372f123f98f904a0cc05f26fcf4ef902000000000016001437aae28423d24a5afbe1c1a4a9713368a25408ce0247304402203432685ba596decb19bb01cbf658fa18a5ff31fb9d0666314e5d5bc8959d277d02202ca9a9f9658f007d781925c695cf845f2bd3f6475318869a204ad451d2def75f012103e239381ac542db94c7cc4704d428e6b9e182c670267bd2bdd8131e8e3ec2013f02483045022100c98cd50e8768223ea22dfda1034eded8518e0bed10b29bb0c82f1586b8a4000f02204446ba8a2744aed8c2981c42449104690cb4755efe573c3d9199bd9b7c8131a5012103e239381ac542db94c7cc4704d428e6b9e182c670267bd2bdd8131e8e3ec2013f00000000";
pub(super) const REAL_POS: usize = 5;
pub(super) const REAL_BRANCH: [&str; 13] = [
    "dcd4838c658e6328cc35c676adb00edffb07b4e76c3c0ae782a8b8e13e4182df",
    "bbb83bb88b449c1de7591a12153b21348521697a4b0301431188997faead336d",
    "bf75a91cd4a9761fb75494cb1ce54b786bd30912f41a4557d6c36d80853126b2",
    "dbf2af1a5f16d3a76c36ffb8f8aa1fa711e37f7e182a8fe815f18aa01a39cc34",
    "a24534b2c0ca87bbfcdd21c58e092544f483f7724a9e84b9908e30feb72ca4d8",
    "e8d7d5a94930252541495be1670de3b2416497ef548200ad58ab70218d7a0a40",
    "bd9e0ff9fbc23a1c700d935b1ba570744ce9b7fd684c7f5be5f8da58c51c264b",
    "b4e2793876a20b1ca787234dc5d9c06381a7d1f6ce2d2114cb51d5b804e78152",
    "16664b2f6c885201d6fbf497badae862aff68f947db5e03f7572751c6febfbb8",
    "688e7ce241da4926f795b3d27c742e7bf833d3f478ddb8c16f1c35bd01ed498f",
    "50b9c8ccd353b2e820ddd5e4eb89acfe7713a2192a40bf21a8467bc19e6e0c48",
    "3b0759bdfa37fb832dfa1ecbb1830871a2813c4b70d4ae4d80662674cb71a2c1",
    "b4f5a93b4048a1ef481973403e458a3add170740e66622643144646ad113b4b1",
];

/// Block 702,861 of mainnet, from the full block rust-bitcoin keeps in
/// its tests (`bitcoin/tests/data/mainnet_block_000000000000000000000c835b2adcaedc20fdf6ee440009c249452c726dafae.raw`,
/// CC0): its header, its coinbase, and the branch of the coinbase,
/// computed from the 2,500 transactions of the block.
pub(super) const CB_HEIGHT: u32 = 702_861;
pub(super) const CB_HEADER: &str = "04e0ff3f5f3b2119529dc4013ff0f427a457bed706e7b5b8dec30900000000000000000022906797f7ab258c0f896c35b2d6725c0554f579af99754b241aec8c76727d4091a45561ebd00e17e3d6da41";
pub(super) const CB_HASH: &str = "000000000000000000000c835b2adcaedc20fdf6ee440009c249452c726dafae";
pub(super) const CB_TX: &str = "020000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff58038db90a0475a45561fabe6d6db43c2ece440513219decd96f67a31bf0191f9a5f2d6c952e5029005e3d30f562040000001e34c5f062696e616e63652f6672323134818226021704159799809b19f82f7807000000000000ffffffff02f53f8c25000000001600143156afc4249915008020f932783319f3e610b97d0000000000000000266a24aa21a9ed71bfcc287cd6271682f35f5fba3963861571e0f186899eb0a41a5ebc360a3faa0120000000000000000000000000000000000000000000000000000000000000000000000000";
pub(super) const CB_TXID: &str = "764b60c3d9a2c3c5bb6fe7141d9ca6e6778122df75f19366a2c5cb948d1d7d84";
pub(super) const CB_BRANCH: [&str; 12] = [
    "7bf717689b9033eafb2f3272719989b304bb7db616c2bfb5ded2e1b76d50a4f0",
    "c33efb2d2e19d7b4848b5ea50ad371c0e7e44b26034e9e39383e62db76845fa2",
    "6316efaf69d36150b9daa77087ebc1bcf2f0679f1a374425badfc20d193ed3ed",
    "fc8b390ffbf99da7447d78bdc4786b15dedc07ac5de827793eb8384b46d0b969",
    "c24465994132b18b56d4b382fe9ebb0057a5d9718bc7faa3264f5c4c15c195d9",
    "f799f0b9f12f8f5042af272b981508fa8f97388b3034aeba502acbab187be8fc",
    "281a7d421e647a489771ee986c74f8198d34e31126b1707fa91aab4456657272",
    "d4ba1f20ca766d736dc735f991022e44b0f2f94b07b0c9d7b7de7d2ae08c933d",
    "394a1cedc30fe891aed1ce4e5d293d0f6d504981fdd4e14e0d61777c6fb96661",
    "03dda320e6e7f6adeec4b8d8342400292017fa6b690da849ceaf767eb9cc4390",
    "cf8c859005920559d385c85ec148f0d349222d83f6505ae406ab181010de9fc9",
    "7ecf96ba0693eea963175dc4283422d0db37296884092b18f0d50eb8bbfa3c59",
];

/// The branch of [`CB_TX`], as the crate reads one.
pub(super) fn coinbase_branch() -> Vec<[u8; 32]> {
    branch(CB_HEIGHT, 0, &CB_BRANCH).merkle
}

/// Whether a branch proves a confirmation.
pub(super) fn proves_confirmation(
    network: Network,
    height: u32,
    header: &Header,
    txid: Txid,
    branch: &Branch,
) -> bool {
    check_confirmation(network, height, header, txid, branch) == Proof::Holds
}

pub(super) fn header(hex: &str) -> Header {
    deserialize_hex(hex).unwrap()
}

/// The header of block 963,647, which holds [`REAL_TX`]: the end of a
/// period, so a checkpoint, and the last one or not.
pub(super) fn real_block() -> Header {
    header(REAL[3].2)
}

/// The last checkpoint's height and header.
pub(super) fn last_checkpoint() -> (u32, Header) {
    let (height, _, hex) = REAL[REAL.len() - 1];
    (height, header(hex))
}

/// A branch as a server sends it: its hashes as hex, a txid's way.
pub(super) fn branch(height: u32, pos: usize, hashes: &[&str]) -> Branch {
    serde_json::from_value(serde_json::json!({
        "block_height": height, "pos": pos, "merkle": hashes,
    }))
    .unwrap()
}

fn bits(target: Target) -> u32 {
    target.to_compact_lossy().to_consensus()
}

/// The table stands as consensus would have it: the easiest target of
/// mainnet first, each period's target within four times of the one
/// before it, each `bits` in the one spelling consensus writes, and the
/// last checkpoint the last block of the period before the last. With
/// [`WRITE`] set, the table is written again instead:
///
/// ```text
/// curl -sSfLo /tmp/checkpoints.json https://raw.githubusercontent.com/spesmilo/electrum/<commit>/electrum/chains/mainnet/checkpoints.json
/// GERFAUT_WRITE_TARGETS=/tmp/checkpoints.json GERFAUT_TARGETS_COMMIT=<commit> cargo test --lib the_target_table
/// ```
#[test]
fn the_target_table() {
    if let Ok(path) = std::env::var(WRITE) {
        let commit = std::env::var(COMMIT).expect("the commit of Electrum the file was read at");
        write_table(Path::new(&path), &commit);
        return;
    }
    let params = Params::new(Network::Mainnet.to_bitcoin());
    let table = targets::MAINNET_BITS;
    assert_eq!(table[0], bits(params.max_attainable_target));
    let target = |bits: u32| Target::from_compact(CompactTarget::from_consensus(bits));
    for (period, pair) in table.windows(2).enumerate() {
        let (before, after) = (target(pair[0]), target(pair[1]));
        assert!(
            after <= before.max_transition_threshold(&params)
                && after >= before.min_transition_threshold(),
            "period {}",
            period + 1
        );
    }
    for &entry in table {
        assert_eq!(bits(target(entry)), entry, "{entry:#010x}");
    }
    let (height, hash) = targets::LAST_CHECKPOINT;
    assert_eq!(height + 1, (table.len() as u32 - 1) * RETARGET_PERIOD);
    let last = REAL[REAL.len() - 1];
    assert_eq!((height, hash), (last.0, last.1));
    let ends = targets::MAINNET_ENDS;
    assert_eq!(ends.len(), table.len() - 1);
    assert_eq!(ends.last(), Some(&hash));
    assert!(ends.iter().all(|end| end.parse::<BlockHash>().is_ok()));
    for (height, hash, _) in REAL {
        assert_eq!(ends[(height / RETARGET_PERIOD) as usize], hash, "{height}");
    }
    assert_eq!(targets::SOURCE.len(), 40);
}

/// Writes `targets.rs` from Electrum's `checkpoints.json` at `path`.
/// Entry `i` of the file names the last block of period `i` and the
/// target of period `i + 1`; period 0 had the easiest target of
/// mainnet. Each target must be one a `bits` spells exactly.
fn write_table(path: &Path, commit: &str) {
    assert!(
        commit.len() == 40 && commit.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "a full commit hash"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let entries = read_checkpoints(&text);
    assert!(entries.len() > 400, "{} checkpoints", entries.len());
    let params = Params::new(Network::Mainnet.to_bitcoin());
    let mut table = vec![bits(params.max_attainable_target)];
    for (index, (hash, digits)) in entries.iter().enumerate() {
        assert!(hash.parse::<BlockHash>().is_ok(), "entry {index}: {hash}");
        let target = decimal_target(digits).unwrap_or_else(|| panic!("entry {index}"));
        let entry = bits(target);
        assert_eq!(
            Target::from_compact(CompactTarget::from_consensus(entry)),
            target,
            "entry {index}: a target no bits spell"
        );
        table.push(entry);
    }
    let (last_hash, _) = entries.last().unwrap();
    let last_height = entries.len() as u32 * RETARGET_PERIOD - 1;
    let mut out = String::new();
    out.push_str(&format!(
        "//! The target of each retarget period of mainnet, as the `bits`
//! every header of the period carries, from period 0 to period {last}:
//! generated, never edited. A release writes it again from the latest
//! checkpoints of Electrum, as `the_target_table` in `tests.rs` says.
//!
//! Read from `electrum/chains/mainnet/checkpoints.json` of Electrum,
//! <https://github.com/spesmilo/electrum>, at the commit `SOURCE`:
//! entry `i` of that file names the last block of period `i` and the
//! target of period `i + 1`. Electrum is under the MIT License:
//!
//! > The MIT License (MIT)
//! >
//! > Copyright (c) 2011-2024 The Electrum developers
//! > Copyright (c) 2011-2024 Thomas Voegtlin
//! >
//! > Permission is hereby granted, free of charge, to any person obtaining
//! > a copy of this software and associated documentation files (the
//! > \"Software\"), to deal in the Software without restriction, including
//! > without limitation the rights to use, copy, modify, merge, publish,
//! > distribute, sublicense, and/or sell copies of the Software, and to
//! > permit persons to whom the Software is furnished to do so, subject to
//! > the following conditions:
//! >
//! > The above copyright notice and this permission notice shall be
//! > included in all copies or substantial portions of the Software.
//! >
//! > THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND,
//! > EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
//! > MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
//! > NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
//! > LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
//! > OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
//! > WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

/// The commit of Electrum the table was read at.
#[cfg(test)]
pub(super) const SOURCE: &str = \"{commit}\";

/// The last block the checkpoints name: its height, and its hash.
#[cfg(test)]
pub(super) const LAST_CHECKPOINT: (u32, &str) = (
    {last_height},
    \"{last_hash}\",
);

/// The `bits` of each period, period 0 first.
#[rustfmt::skip]
pub(super) const MAINNET_BITS: &[u32] = &[
",
        last = table.len() - 1,
    ));
    for row in table.chunks(8) {
        let row: Vec<String> = row
            .iter()
            .map(|bits| {
                let hex = format!("{bits:08x}");
                format!("0x{}_{}", &hex[..4], &hex[4..])
            })
            .collect();
        out.push_str(&format!("    {},\n", row.join(", ")));
    }
    out.push_str("];\n");
    out.push_str(
        "\n/// The hash of the last block of each period that has one in the\n\
         /// checkpoints, period 0 first: what the headers of a period chain to.\n\
         #[rustfmt::skip]\n\
         pub(super) const MAINNET_ENDS: &[&str] = &[\n",
    );
    for (hash, _) in &entries {
        out.push_str(&format!("    \"{hash}\",\n"));
    }
    out.push_str("];\n");
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/chain/proof/targets.rs");
    std::fs::write(file, out).unwrap();
}

/// The marks stand as the checkpoints would have them: thirty-two a
/// period, the last of each its checkpoint, and each the hash of a block
/// mined under the target of its period. With [`WRITE_MARKS`] set, they
/// are written again instead, from every header of mainnet up to the
/// last checkpoint, 80 bytes each, end to end:
///
/// ```text
/// GERFAUT_WRITE_MARKS=<headers> cargo test --lib the_marks_table -- --nocapture
/// ```
#[test]
fn the_marks_table() {
    use bdk_wallet::bitcoin::hashes::sha256;
    if let Ok(path) = std::env::var(WRITE_MARKS) {
        let marks = marks_of(&std::fs::read(path).unwrap());
        assert!(
            marks.starts_with(MARKS),
            "a mark once published never changes"
        );
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/chain/proof/marks.bin");
        std::fs::write(file, &marks).unwrap();
        println!(
            "{} marks, SHA-256 {}",
            marks.len() / 32,
            sha256::Hash::hash(&marks)
        );
        return;
    }
    assert_eq!(sha256::Hash::hash(MARKS).to_string(), MARKS_SHA256);
    let ends = targets::MAINNET_ENDS;
    let a_period = (RETARGET_PERIOD / MARK_STEP) as usize;
    assert_eq!(MARKS.len(), ends.len() * a_period * 32);
    for (period, marks) in MARKS.chunks(a_period * 32).enumerate() {
        let bits = CompactTarget::from_consensus(targets::MAINNET_BITS[period]);
        let hashes: Vec<BlockHash> = marks
            .chunks(32)
            .map(|hash| BlockHash::from_byte_array(hash.try_into().unwrap()))
            .collect();
        for hash in &hashes {
            assert!(Target::from_compact(bits).is_met_by(*hash), "{hash}");
        }
        assert_eq!(hashes[a_period - 1].to_string(), ends[period], "{period}");
    }
}

/// The marks of the chain whose headers, block 0 first, are in `raw`:
/// refused unless every period follows from the checkpoint before it to
/// its own, each header with the work and the `bits` of its period.
fn marks_of(raw: &[u8]) -> Vec<u8> {
    let ends = targets::MAINNET_ENDS;
    let blocks = ends.len() * RETARGET_PERIOD as usize;
    assert_eq!(
        raw.len(),
        blocks * 80,
        "headers of blocks 0 to {}",
        blocks - 1
    );
    let mut marks = Vec::with_capacity(blocks / MARK_STEP as usize * 32);
    let mut below = BlockHash::all_zeros();
    for (height, raw) in (0..).zip(raw.chunks(80)) {
        let header: Header = bdk_wallet::bitcoin::consensus::deserialize(raw).unwrap();
        assert_eq!(header.prev_blockhash, below, "{height}");
        assert!(
            has_proof_of_work(Network::Mainnet, height, &header),
            "{height}"
        );
        below = header.block_hash();
        if (height + 1) % RETARGET_PERIOD == 0 {
            let end = ends[(height / RETARGET_PERIOD) as usize];
            assert_eq!(below.to_string(), end, "{height}");
        }
        if (height + 1) % MARK_STEP == 0 {
            marks.extend_from_slice(below.as_byte_array());
        }
    }
    marks
}

/// The pairs of `checkpoints.json`, a list of `["<hash>", <target>]`,
/// the target a decimal number too large for any JSON reader of the
/// crate to keep exact: read as text.
fn read_checkpoints(text: &str) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    let mut rest = text.trim();
    assert!(rest.starts_with('[') && rest.ends_with(']'), "a list");
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let end = after.find('"').expect("a string that ends");
        let hash = after[..end].to_owned();
        let after = after[end + 1..]
            .trim_start()
            .strip_prefix(',')
            .expect("a comma after the hash")
            .trim_start();
        let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
        assert!(!digits.is_empty(), "a target after {hash}");
        rest = &after[digits.len()..];
        entries.push((hash, digits));
    }
    entries
}

/// A target written in decimal; `None` past 256 bits.
fn decimal_target(digits: &str) -> Option<Target> {
    let mut bytes = [0u8; 32];
    for digit in digits.bytes() {
        let mut carry = u32::from(digit.checked_sub(b'0').filter(|digit| *digit < 10)?);
        for byte in bytes.iter_mut().rev() {
            let value = u32::from(*byte) * 10 + carry;
            *byte = value as u8;
            carry = value >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(Target::from_be_bytes(bytes))
}

/// The genesis block and four real headers, among them the last
/// checkpoint: each is the block the checkpoints name, mined under its
/// own target, and that target is the table's for its period.
#[test]
fn real_headers_carry_the_target_of_their_period() {
    let genesis = bdk_wallet::bitcoin::constants::genesis_block(Network::Mainnet.to_bitcoin());
    let mut all = vec![(0, genesis.block_hash(), genesis.header)];
    for (height, hash, hex) in REAL {
        all.push((height, hash.parse().unwrap(), header(hex)));
    }
    for (height, hash, header) in all {
        assert_eq!(header.block_hash(), hash, "{height}");
        assert!(header.target().is_met_by(hash), "{height}");
        let period = (height / RETARGET_PERIOD) as usize;
        assert_eq!(
            header.bits.to_consensus(),
            targets::MAINNET_BITS[period],
            "{height}"
        );
        assert!(
            has_proof_of_work(Network::Mainnet, height, &header),
            "{height}"
        );
    }
    // Two of the adjustments everyone remembers, as Bitcoin Core's own
    // tests have them.
    assert_eq!(targets::MAINNET_BITS[16], 0x1d00_d86a);
    assert_eq!(targets::MAINNET_BITS[34], 0x1c01_68fd);
}

/// A header mined in 2009 has the work of 2009: claimed today, it is
/// refused, and so is one whose hash misses its own target, or whose
/// target no mainnet block has.
#[test]
fn a_header_easier_than_its_period_has_no_work() {
    let old = header(REAL[0].2);
    assert!(has_proof_of_work(Network::Mainnet, 34_271, &old));
    assert!(!has_proof_of_work(Network::Mainnet, 963_647, &old));
    assert!(!has_proof_of_work(Network::Mainnet, 980_000, &old));
    let unmined = Header {
        nonce: real_block().nonce.wrapping_add(1),
        ..real_block()
    };
    assert!(!has_proof_of_work(Network::Mainnet, 963_647, &unmined));
    let easiest = Header {
        bits: CompactTarget::from_consensus(0x207f_ffff),
        ..real_block()
    };
    assert!(!has_proof_of_work(Network::Mainnet, 963_647, &easiest));
    // Testnet4 and signet keep the check they had.
    assert!(!has_proof_of_work(Network::Testnet4, 0, &easiest));
    assert!(has_proof_of_work(Network::Signet, 963_647, &unmined));
    assert!(has_proof_of_work(Network::Regtest, 963_647, &easiest));
}

/// Every block of a mainnet period carries the `bits` of its period, so
/// within the table a header is held to those exactly: a recent header,
/// harder than any period before it, claimed in one of them is refused,
/// where its work alone let it through at any earlier height. The last
/// period of the table is held the same, and past the table the target
/// may still ease as consensus lets it.
#[test]
fn a_header_carries_the_bits_of_its_period() {
    let recent = real_block();
    assert_eq!(recent.bits.to_consensus(), targets::MAINNET_BITS[477]);
    assert!(has_proof_of_work(Network::Mainnet, 963_647, &recent));
    for height in [34_271, 702_861, 963_647 - RETARGET_PERIOD, 963_648, 965_663] {
        assert!(
            !has_proof_of_work(Network::Mainnet, height, &recent),
            "{height}"
        );
    }
    let last = (targets::MAINNET_BITS.len() as u32) * RETARGET_PERIOD;
    let held = targets::MAINNET_BITS.last().copied();
    assert_eq!(period_bits(Network::Mainnet, last - RETARGET_PERIOD), held);
    assert_eq!(period_bits(Network::Mainnet, last - 1), held);
    assert_eq!(period_bits(Network::Mainnet, last), None);
    assert!(has_proof_of_work(Network::Mainnet, last, &recent));
    assert!(has_proof_of_work(Network::Mainnet, 2_963_647, &recent));
    // Signet and testnet4 keep the check they had.
    assert!(has_proof_of_work(Network::Signet, 34_271, &recent));
    assert!(has_proof_of_work(Network::Testnet4, 34_271, &recent));
}

/// Past the table, a period's target may be four times easier than the
/// one before, as consensus lets it, for two periods: the height is the
/// server's word, and a header of difficulty one claimed two dozen
/// periods on is refused all the same.
#[test]
fn past_the_table_the_target_grows_four_times_easier_twice() {
    let table = targets::MAINNET_BITS;
    let last = (table.len() - 1) as u32;
    let first_past = (last + 1) * RETARGET_PERIOD;
    let at = |height: u32| easiest_target(Network::Mainnet, height).unwrap();
    let known = Target::from_compact(CompactTarget::from_consensus(table[last as usize]));
    assert_eq!(at(first_past - 1), known);
    let params = Params::new(Network::Mainnet.to_bitcoin());
    let once = known.max_transition_threshold(&params);
    let twice = once.max_transition_threshold(&params);
    assert_eq!(at(first_past), once);
    assert_eq!(at(first_past + RETARGET_PERIOD - 1), once);
    assert_eq!(at(first_past + RETARGET_PERIOD), twice);
    assert_eq!(at(first_past + 2 * RETARGET_PERIOD), twice);
    assert_eq!(at(u32::MAX), twice);
    // A recent header passes beyond the table; neither a header of 2009
    // nor the genesis block passes there, however far the server claims.
    assert!(has_proof_of_work(
        Network::Mainnet,
        first_past + 5_000,
        &real_block()
    ));
    let genesis = bdk_wallet::bitcoin::constants::genesis_block(Network::Mainnet.to_bitcoin());
    let old = header(REAL[0].2);
    for height in [first_past, 1_012_040, 5_000_000, u32::MAX] {
        assert!(
            !has_proof_of_work(Network::Mainnet, height, &old),
            "{height}"
        );
        assert!(
            !has_proof_of_work(Network::Mainnet, height, &genesis.header),
            "{height}"
        );
    }
}

/// A real transaction of a real block: its branch leads to the block's
/// root, the way servers spell it, and nothing else does.
#[test]
fn a_real_branch_proves_its_transaction() {
    let txid: Txid = REAL_TXID.parse().unwrap();
    let tx: Transaction = deserialize_hex(REAL_TX).unwrap();
    assert_eq!(tx.compute_txid(), txid);
    let block = real_block();
    let proven = branch(963_647, REAL_POS, &REAL_BRANCH);
    assert!(proves_confirmation(
        Network::Mainnet,
        963_647,
        &block,
        txid,
        &proven
    ));
    // At another height, in another place, through another branch, or
    // for another transaction: nothing.
    assert!(!proves_confirmation(
        Network::Mainnet,
        963_646,
        &block,
        txid,
        &proven
    ));
    let elsewhere = branch(963_647, REAL_POS + 1, &REAL_BRANCH);
    assert!(!proves_confirmation(
        Network::Mainnet,
        963_647,
        &block,
        txid,
        &elsewhere
    ));
    let mut other = REAL_BRANCH;
    other[7] = REAL_BRANCH[8];
    let other = branch(963_647, REAL_POS, &other);
    assert!(!proves_confirmation(
        Network::Mainnet,
        963_647,
        &block,
        txid,
        &other
    ));
    let another: Txid = REAL_BRANCH[0].parse().unwrap();
    assert!(!proves_confirmation(
        Network::Mainnet,
        963_647,
        &block,
        another,
        &proven
    ));
    // The same branch under a header no one mined.
    let unmined = Header {
        nonce: block.nonce.wrapping_add(1),
        ..block
    };
    assert!(!proves_confirmation(
        Network::Mainnet,
        963_647,
        &unmined,
        txid,
        &proven
    ));
}

/// A sound branch that leads to another root than the header read leads
/// to the header read again: a block that moved, and that the branch
/// proves the transaction in, is a reorganisation in between, unsure; the
/// same block again, or a branch that proves nothing in the new one, is a
/// false proof.
#[test]
fn a_branch_into_another_block_is_read_again() {
    let txid: Txid = REAL_TXID.parse().unwrap();
    let proven = branch(963_647, REAL_POS, &REAL_BRANCH);
    let real = real_block();
    // The block first read: the real one, another root in it.
    let stale = Header {
        merkle_root: TxMerkleNode::from_byte_array([9; 32]),
        ..real
    };
    assert_eq!(
        check_confirmation(Network::Signet, 963_647, &stale, txid, &proven),
        Proof::Elsewhere
    );
    assert_eq!(
        recheck(Network::Signet, 963_647, &stale, &real, txid, &proven),
        Proof::Unsure
    );
    assert_eq!(
        recheck(Network::Signet, 963_647, &stale, &stale, txid, &proven),
        Proof::False
    );
    let other = Header {
        merkle_root: TxMerkleNode::from_byte_array([8; 32]),
        ..real
    };
    assert_eq!(
        recheck(Network::Signet, 963_647, &stale, &other, txid, &proven),
        Proof::False
    );
    // On mainnet, the block read again must carry the work too.
    assert_eq!(
        recheck(Network::Mainnet, 963_647, &stale, &real, txid, &proven),
        Proof::Unsure
    );
    let unmined = Header {
        nonce: real.nonce.wrapping_add(1),
        ..real
    };
    assert_eq!(
        recheck(Network::Mainnet, 963_647, &stale, &unmined, txid, &proven),
        Proof::False
    );
}

/// The real headers under the last mark chain to it, others do not, and
/// what the session read vouches for later syncs. Past the marks there is
/// nothing to chain to.
#[test]
fn headers_chain_to_their_mark() {
    // The real headers under block 963,647 chain to it, a mark.
    let real: Vec<Header> = BELOW_REAL
        .iter()
        .map(|hex| header(hex))
        .chain([real_block()])
        .collect();
    let hashes = chain_to_mark(Network::Mainnet, 963_640, &real).unwrap();
    assert_eq!(hashes.len(), 8);
    let read = HashMap::from([(963_640, hashes)]);
    let at = |height: u32| real[(height - 963_640) as usize].block_hash();
    assert_eq!(
        chained(Network::Mainnet, 963_643, at(963_643), &read),
        Proof::Holds
    );
    assert_eq!(
        chained(Network::Mainnet, 963_643, at(963_644), &read),
        Proof::False
    );
    // One short, one out of order, one forged: no chain.
    assert_eq!(chain_to_mark(Network::Mainnet, 963_640, &real[1..]), None);
    let mut swapped = real.clone();
    swapped.swap(2, 3);
    assert_eq!(chain_to_mark(Network::Mainnet, 963_640, &swapped), None);
    let mut forged = real.clone();
    forged[7].nonce ^= 1;
    assert_eq!(chain_to_mark(Network::Mainnet, 963_640, &forged), None);
    // What the session read vouches for later syncs, below where it
    // starts it does not.
    assert_eq!(
        chained(Network::Mainnet, 963_645, at(963_645), &HashMap::new()),
        Proof::Holds
    );
    assert_eq!(
        chained(Network::Mainnet, 963_639, at(963_640), &HashMap::new()),
        Proof::Unsure
    );
    let reads = HeaderReads::of(Network::Mainnet, [963_645]);
    assert!(reads.runs.is_empty());
    assert_eq!(reads.alone, [963_645]);
    assert!(!reads.contradicts(963_645, &real[5]));
    assert!(reads.contradicts(963_645, &real[4]));
    // A block past the marks needs no run.
    assert_eq!(
        chained(
            Network::Mainnet,
            last_checkpoint().0 + 1,
            at(963_640),
            &HashMap::new()
        ),
        Proof::Holds
    );
}

/// A confirmation above the tip the server just gave: within three
/// blocks, blocks that came in since, unsure; further, a lie.
#[test]
fn a_confirmation_above_the_tip_is_weighed() {
    assert_eq!(above_the_tip(100, 100), None);
    assert_eq!(above_the_tip(99, 100), None);
    assert_eq!(above_the_tip(101, 100), Some(Proof::Unsure));
    assert_eq!(above_the_tip(103, 100), Some(Proof::Unsure));
    assert_eq!(above_the_tip(104, 100), Some(Proof::False));
    assert_eq!(above_the_tip(u32::MAX, u32::MAX - 1), Some(Proof::Unsure));
}

/// The two halves of a transaction of 64 bytes, as they are hashed: the
/// first one read as a txid, the second as its sibling.
pub(super) fn halves_of_64_bytes(first: [u8; 32]) -> (Txid, [u8; 32], Transaction) {
    // Version, one input, the 27 first bytes of the outpoint's txid: the
    // first half. The rest, chosen: the outpoint's last five bytes, its
    // index, an empty script, the sequence, one output of four bytes of
    // script, the lock time.
    assert_eq!(first[4], 1, "one input");
    let mut outpoint = [0u8; 32];
    outpoint[..27].copy_from_slice(&first[5..]);
    let tx = Transaction {
        version: bdk_wallet::bitcoin::transaction::Version::non_standard(i32::from_le_bytes(
            first[..4].try_into().unwrap(),
        )),
        lock_time: bdk_wallet::bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array(outpoint), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: bdk_wallet::bitcoin::Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51; 4]),
        }],
    };
    let bytes = serialize(&tx);
    assert_eq!(bytes.len(), 64);
    assert_eq!(bytes[..32], first);
    let mut second = [0u8; 32];
    second.copy_from_slice(&bytes[32..]);
    (Txid::from_byte_array(first), second, tx)
}

/// The node above two hashes, left then right.
pub(super) fn root_of(left: [u8; 32], right: [u8; 32]) -> TxMerkleNode {
    let mut inner = [0u8; 64];
    inner[..32].copy_from_slice(&left);
    inner[32..].copy_from_slice(&right);
    TxMerkleNode::from_byte_array(sha256d::Hash::hash(&inner).to_byte_array())
}

/// A hash as a server spells it: reversed, in hex.
pub(super) fn shown(bytes: [u8; 32]) -> String {
    let mut bytes = bytes;
    bytes.reverse();
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Branches that lead to the root and prove nothing: through the copy
/// of a node, from a position past the branch, or longer than any block,
/// each a false proof; through a transaction of 64 bytes, or for another
/// height than the one asked, an unsure one.
#[test]
fn a_branch_that_proves_nothing_is_refused() {
    let mut first = [7u8; 32];
    first[4] = 1;
    let (txid, second, _) = halves_of_64_bytes(first);
    let header = |root: TxMerkleNode| Header {
        merkle_root: root,
        ..bdk_wallet::bitcoin::constants::genesis_block(Network::Signet.to_bitcoin()).header
    };
    let at = |pos: usize, hashes: &[String]| {
        let hashes: Vec<&str> = hashes.iter().map(String::as_str).collect();
        branch(1, pos, &hashes)
    };
    let proves = |root, pos, hashes: &[String]| {
        proves_confirmation(Network::Signet, 1, &header(root), txid, &at(pos, hashes))
    };
    let verdict = |root, pos, hashes: &[String]| {
        check_confirmation(Network::Signet, 1, &header(root), txid, &at(pos, hashes))
    };
    // What hashing up the branch alone makes of it, with no other question.
    let proved = |root: TxMerkleNode, pos: usize, hashes: &[String]| {
        let branch = at(pos, hashes).merkle.into_iter().enumerate();
        let top = branch.fold(txid.to_byte_array(), |node, (level, mut sibling)| {
            sibling.reverse();
            let (left, right) = match pos >> level & 1 {
                1 => (sibling, node),
                _ => (node, sibling),
            };
            root_of(left, right).to_byte_array()
        });
        top == root.to_byte_array()
    };

    // An inner node that is a transaction of 64 bytes.
    let through_a_transaction = root_of(first, second);
    assert_eq!(
        verdict(through_a_transaction, 0, &[shown(second)]),
        Proof::Unsure
    );
    assert!(proved(through_a_transaction, 0, &[shown(second)]));
    // The same txid beside a hash that makes no transaction of them,
    // its script 171 bytes long: proven.
    let plain = [0xab; 32];
    assert!(proves(root_of(first, plain), 0, &[shown(plain)]));

    // A node paired on its left with a copy of itself.
    let txid_bytes = txid.to_byte_array();
    let copied = root_of(txid_bytes, txid_bytes);
    assert_eq!(verdict(copied, 1, &[shown(txid_bytes)]), Proof::False);
    assert!(proved(copied, 1, &[shown(txid_bytes)]));
    // On its right, the copy an odd row makes: proven.
    assert!(proves(copied, 0, &[shown(txid_bytes)]));

    // A position past what the branch holds.
    let alone = TxMerkleNode::from_byte_array(txid_bytes);
    assert!(proves(alone, 0, &[]));
    assert_eq!(verdict(alone, 1, &[]), Proof::False);
    assert!(proved(alone, 1, &[]));
    assert_eq!(
        verdict(root_of(first, plain), 2, &[shown(plain)]),
        Proof::False
    );

    // A branch the server says is for another height.
    let elsewhere = branch(2, 0, &[]);
    assert_eq!(
        check_confirmation(Network::Signet, 1, &header(alone), txid, &elsewhere),
        Proof::Unsure
    );

    // Longer than any block.
    let mut node = txid_bytes;
    let mut long = Vec::new();
    for _ in 0..=BRANCH_MAX {
        let sibling = [3u8; 32];
        long.push(shown(sibling));
        let mut inner = [0u8; 64];
        inner[..32].copy_from_slice(&node);
        inner[32..].copy_from_slice(&sibling);
        node = sha256d::Hash::hash(&inner).to_byte_array();
    }
    assert_eq!(
        verdict(TxMerkleNode::from_byte_array(node), 0, &long),
        Proof::False
    );
}

/// A coinbase whose script starts with `height` as BIP-34 writes it:
/// what anyone may write, no key in it.
pub(super) fn coinbase_writing(height: u32) -> Transaction {
    let script_sig = ScriptBuf::builder()
        .push_int(i64::from(height))
        .push_slice(b"made up")
        .into_script();
    coinbase_with(script_sig)
}

/// A coinbase whose script is `script_sig`.
fn coinbase_with(script_sig: ScriptBuf) -> Transaction {
    Transaction {
        version: bdk_wallet::bitcoin::transaction::Version::TWO,
        lock_time: bdk_wallet::bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig,
            sequence: Sequence::MAX,
            witness: bdk_wallet::bitcoin::Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(312_500_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    }
}

/// The real coinbase of block 702,861, proven by its real branch, binds
/// the block to that height and no other; at another position, for
/// another transaction, or under a branch that leads elsewhere, it
/// proves nothing. Alone in a block of its own, a transaction proves
/// its height only when it is a coinbase whose script starts with that
/// height, written the one way BIP-34 writes it. Below BIP-34, a
/// coinbase says nothing.
#[test]
fn a_coinbase_proves_the_height_of_its_block() {
    let block = header(CB_HEADER);
    assert_eq!(block.block_hash().to_string(), CB_HASH);
    assert!(has_proof_of_work(Network::Mainnet, CB_HEIGHT, &block));
    let coinbase: Transaction = deserialize_hex(CB_TX).unwrap();
    let txid: Txid = CB_TXID.parse().unwrap();
    assert_eq!(coinbase.compute_txid(), txid);
    let real = coinbase_branch();
    let proof = |height: u32, tx: &Transaction, txid: Txid, pos: usize, branch: &[[u8; 32]]| {
        height::coinbase_proof(height, &block, tx, txid, pos, branch)
    };
    assert_eq!(proof(CB_HEIGHT, &coinbase, txid, 0, &real), Proof::Holds);
    // The same block a block higher, where the bits of its period still
    // hold, and a period on.
    for height in [CB_HEIGHT + 1, CB_HEIGHT - 1, CB_HEIGHT + RETARGET_PERIOD] {
        assert_eq!(
            proof(height, &coinbase, txid, 0, &real),
            Proof::False,
            "{height}"
        );
    }
    assert_eq!(proof(CB_HEIGHT, &coinbase, txid, 1, &real), Proof::False);
    let other: Transaction = deserialize_hex(REAL_TX).unwrap();
    assert_eq!(
        proof(CB_HEIGHT, &other, other.compute_txid(), 0, &real),
        Proof::False
    );
    assert_eq!(
        proof(CB_HEIGHT, &coinbase, other.compute_txid(), 0, &real),
        Proof::False
    );
    let mut elsewhere = real.clone();
    elsewhere[3] = real[4];
    assert_eq!(
        proof(CB_HEIGHT, &coinbase, txid, 0, &elsewhere),
        Proof::Elsewhere
    );
    assert_eq!(
        proof(height::BIP34_HEIGHT - 1, &coinbase, txid, 0, &real),
        Proof::Unsure
    );

    // Alone in a block: the header's root is the transaction's txid.
    let alone = |tx: &Transaction, height: u32| {
        let root = TxMerkleNode::from_byte_array(tx.compute_txid().to_byte_array());
        let header = Header {
            merkle_root: root,
            ..real_block()
        };
        height::coinbase_proof(height, &header, tx, tx.compute_txid(), 0, &[])
    };
    let written = coinbase_writing(970_000);
    assert_eq!(alone(&written, 970_000), Proof::Holds);
    assert_eq!(alone(&written, 970_001), Proof::False);
    // The same script on a transaction that spends a coin.
    let spends = Transaction {
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([3; 32]), 0),
            ..written.input[0].clone()
        }],
        ..written.clone()
    };
    assert_eq!(alone(&spends, 970_000), Proof::False);
    // The height after something else, or written longer than it needs.
    let after = ScriptBuf::builder()
        .push_slice(b"made up")
        .push_int(970_000)
        .into_script();
    assert_eq!(alone(&coinbase_with(after), 970_000), Proof::False);
    let longer = ScriptBuf::from_bytes(vec![0x04, 0x10, 0xcd, 0x0e, 0x00]);
    assert_eq!(alone(&coinbase_with(longer), 970_000), Proof::False);
    let exact = ScriptBuf::from_bytes(vec![0x03, 0x10, 0xcd, 0x0e]);
    assert_eq!(alone(&coinbase_with(exact.clone()), 970_000), Proof::Holds);
    // The same coinbase paying an empty script: 64 bytes, the size of
    // two hashes, read as a pair of them as much as a transaction.
    let mut paired = coinbase_with(exact);
    paired.output[0].script_pubkey = ScriptBuf::new();
    assert_eq!(paired.base_size(), 64);
    assert_eq!(alone(&paired, 970_000), Proof::Unsure);
}

/// A checkpoint's height is known with no request, and the same block at
/// another height is a false proof. A height this session proved is known
/// too, but does not refuse the block elsewhere: its coinbase is read
/// again, and says. Other networks need none.
#[test]
fn a_height_is_known_from_the_checkpoints_and_the_session() {
    let end: BlockHash = REAL[3].1.parse().unwrap();
    assert_eq!(
        height::known(Network::Mainnet, 963_647, end),
        Some(Proof::Holds)
    );
    for elsewhere in [963_646, 963_647 + 2_000_000] {
        assert_eq!(
            height::known(Network::Mainnet, elsewhere, end),
            Some(Proof::False),
            "{elsewhere}"
        );
    }
    let block = BlockHash::from_byte_array([0x5c; 32]);
    assert_eq!(height::known(Network::Mainnet, 980_000, block), None);
    assert_eq!(
        height::known(Network::Signet, 980_000, block),
        Some(Proof::Holds)
    );
    height::remember(Network::Mainnet, [(980_000, block)]);
    assert_eq!(
        height::known(Network::Mainnet, 980_000, block),
        Some(Proof::Holds)
    );
    assert_eq!(height::known(Network::Mainnet, 980_001, block), None);
    // What another network proves is kept nowhere.
    let signet = BlockHash::from_byte_array([0x5d; 32]);
    height::remember(Network::Signet, [(980_000, signet)]);
    assert_eq!(height::known(Network::Mainnet, 980_000, signet), None);
}

// --- servers that prove, and servers that lie --------------------------------

mod servers {
    use std::time::Duration;

    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::{BlockHash, OutPoint, ScriptBuf, Transaction, Txid};
    use bdk_wallet::chain::{BlockId, CheckPoint};

    use super::*;
    use crate::chain::electrum::Target;
    use crate::chain::{Held, Plan, Reading, Synced};
    use crate::testkit::{
        ADDRESS as SIGNET_ADDRESS, ADDRESS_SCRIPT, FakeElectrum, header_at, nowhere, script,
        transaction,
    };

    mod marks;

    /// The script the wallet of these tests is paid to.
    fn ours() -> String {
        script(1)
    }

    /// A plan that reads [`ours`] for a wallet of `network` that holds
    /// nothing yet.
    fn plan(network: Network) -> Plan {
        let genesis = bdk_wallet::bitcoin::constants::genesis_block(network.to_bitcoin());
        Plan {
            network,
            tip: CheckPoint::new(BlockId {
                height: 0,
                hash: genesis.block_hash(),
            }),
            start_time: crate::now_secs(),
            scripts: vec![ScriptBuf::from_hex(&ours()).unwrap()],
            scans: Vec::new(),
            stop_gap: 20,
            reading: Reading::Complete,
            held: Held::default(),
            told: None,
        }
    }

    async fn electrum_sync(
        server: &FakeElectrum,
        network: Network,
    ) -> Result<Synced, crate::chain::Fault> {
        sync_plan(server, plan(network)).await
    }

    async fn sync_plan(server: &FakeElectrum, plan: Plan) -> Result<Synced, crate::chain::Fault> {
        let target = Target::new(format!("tcp://{}", server.address), None);
        crate::chain::electrum::sync(
            &target,
            plan,
            None,
            Duration::from_secs(30),
            &crate::chain::Spare::default(),
        )
        .await
    }

    /// Where each transaction of an update confirmed.
    fn anchored(synced: &Synced) -> Vec<(Txid, u32, BlockHash)> {
        synced
            .update
            .tx_update
            .anchors
            .iter()
            .map(|(anchor, txid)| (*txid, anchor.block_id.height, anchor.block_id.hash))
            .collect()
    }

    /// Whether an update shows `txid` as heard of, unconfirmed.
    fn seen(synced: &Synced, txid: Txid) -> bool {
        let mut seen_ats = synced.update.tx_update.seen_ats.iter();
        seen_ats.any(|(seen, _)| *seen == txid)
    }

    /// The error of a sync that was to fail.
    fn refusal(synced: Result<Synced, crate::chain::Fault>) -> crate::chain::Fault {
        match synced {
            Ok(synced) => panic!("confirmed {:?}", anchored(&synced)),
            Err(refused) => refused,
        }
    }

    /// A payment to [`ours`], on the server with the transaction it
    /// spends, whose raw txid satisfies `wanted`: the history lists it at
    /// `height`.
    fn pay(server: &FakeElectrum, height: i64, wanted: impl Fn(&[u8; 32]) -> bool) -> Transaction {
        let parent = transaction(&[nowhere(1, 0)], &[(&script(9), 60_000)]);
        let mut payment = transaction(
            &[OutPoint::new(parent.compute_txid(), 0)],
            &[(&ours(), 50_000)],
        );
        for lock in 0.. {
            payment.lock_time = LockTime::from_consensus(lock);
            if wanted(&payment.compute_txid().to_byte_array()) {
                break;
            }
        }
        server.add_tx(&parent);
        server.add_tx(&payment);
        server.set_history(&ours(), &[(payment.compute_txid(), height)]);
        payment
    }

    /// Serves at `height` a made-up header that commits to `root`.
    fn serve(server: &FakeElectrum, height: u32, root: TxMerkleNode) -> Header {
        let mut header: Header = deserialize_hex(&header_at(height)).unwrap();
        header.merkle_root = root;
        server.state.lock().unwrap().served.insert(height, header);
        header
    }

    /// A signet server at 100.
    async fn signet() -> FakeElectrum {
        let server = FakeElectrum::start().await;
        server.state.lock().unwrap().height = 100;
        server
    }

    /// A mainnet server whose latest blocks are block 963,647 and the
    /// seven below it, real.
    async fn mainnet() -> FakeElectrum {
        let server = FakeElectrum::start().await;
        let mut state = server.state.lock().unwrap();
        state.genesis = Some(Network::Mainnet.to_bitcoin());
        state.height = 963_647;
        for (at, hex) in (963_640..).zip(BELOW_REAL) {
            state.served.insert(at, header(hex));
        }
        state.served.insert(963_647, real_block());
        drop(state);
        server
    }

    /// A signet server proves a payment the way a block holds it: proven,
    /// and confirmed where the header says.
    #[tokio::test]
    async fn an_electrum_payment_proven_in_its_block_confirms() {
        let server = signet().await;
        let payment = pay(&server, 90, |_| true);
        let synced = electrum_sync(&server, Network::Signet).await.unwrap();
        let header = server.state.lock().unwrap().header_of(90);
        assert_eq!(
            anchored(&synced),
            [(payment.compute_txid(), 90, header.block_hash())]
        );
    }

    /// A branch that does not lead to the root of the block, one through
    /// the copy of a node, and one from a position past it: each refuses
    /// the server, where a wrong branch used to leave the payment
    /// unconfirmed in silence and the others proved it. One through a
    /// transaction of 64 bytes, which the old check proved too, proves
    /// nothing: the payment is left unconfirmed, and the server, which may
    /// only have met such a branch by chance, is not refused.
    #[tokio::test]
    async fn an_electrum_branch_that_proves_nothing_refuses_the_server() {
        // Wrong: the root is the txid, the branch leads elsewhere.
        let server = signet().await;
        let payment = pay(&server, 90, |_| true);
        let txid = payment.compute_txid();
        server
            .state
            .lock()
            .unwrap()
            .branches
            .insert(txid, (vec!["ab".repeat(32)], 0));
        let refused = refusal(electrum_sync(&server, Network::Signet).await);
        assert!(refused.is_false_proof(), "{refused}");

        // Through a transaction of 64 bytes whose first half is the txid.
        let server = signet().await;
        let payment = pay(&server, 90, |txid| txid[4] == 1);
        let (txid, second, _) = halves_of_64_bytes(payment.compute_txid().to_byte_array());
        serve(&server, 90, root_of(txid.to_byte_array(), second));
        server
            .state
            .lock()
            .unwrap()
            .branches
            .insert(txid, (vec![shown(second)], 0));
        let synced = electrum_sync(&server, Network::Signet).await.unwrap();
        assert_eq!(anchored(&synced), []);
        assert!(
            synced
                .update
                .tx_update
                .txs
                .iter()
                .any(|tx| tx.compute_txid() == txid)
        );

        // Through the copy of the payment on its left.
        let server = signet().await;
        let payment = pay(&server, 90, |_| true);
        let txid = payment.compute_txid();
        let raw = txid.to_byte_array();
        serve(&server, 90, root_of(raw, raw));
        server
            .state
            .lock()
            .unwrap()
            .branches
            .insert(txid, (vec![shown(raw)], 1));
        let refused = refusal(electrum_sync(&server, Network::Signet).await);
        assert!(refused.is_false_proof(), "{refused}");

        // Alone in its block, at a position past it.
        let server = signet().await;
        let payment = pay(&server, 90, |_| true);
        server
            .state
            .lock()
            .unwrap()
            .branches
            .insert(payment.compute_txid(), (Vec::new(), 3));
        let refused = refusal(electrum_sync(&server, Network::Signet).await);
        assert!(refused.is_false_proof(), "{refused}");
    }

    /// A block that replaced the one first read, between the header and
    /// the branch: the payment is left unconfirmed, as seen in the
    /// mempool, and the server is not refused, where it used to be taken
    /// for a liar. A branch the server refuses, as one does when the
    /// transaction is no longer in the block it listed, does the same.
    #[tokio::test]
    async fn an_electrum_reorganisation_leaves_a_payment_unsure() {
        let server = signet().await;
        let payment = pay(&server, 90, |_| true);
        let txid = payment.compute_txid();
        {
            let mut state = server.state.lock().unwrap();
            let mut stale = state.header_of(90);
            stale.merkle_root = TxMerkleNode::from_byte_array([7; 32]);
            state.stale_once.insert(90, stale);
        }
        let synced = electrum_sync(&server, Network::Signet).await.unwrap();
        assert_eq!(anchored(&synced), []);
        assert!(seen(&synced, txid));

        // The header read again refused, or the header refused at once.
        for stale in [true, false] {
            let server = signet().await;
            let payment = pay(&server, 90, |_| true);
            {
                let mut state = server.state.lock().unwrap();
                if stale {
                    let mut stale = state.header_of(90);
                    stale.merkle_root = TxMerkleNode::from_byte_array([7; 32]);
                    state.stale_once.insert(90, stale);
                }
                state.refused_headers.insert(90);
            }
            let synced = electrum_sync(&server, Network::Signet).await.unwrap();
            assert_eq!(anchored(&synced), []);
            let txid = payment.compute_txid();
            assert!(seen(&synced, txid));
        }

        let server = signet().await;
        let payment = pay(&server, 90, |_| true);
        server.state.lock().unwrap().refuse.insert(
            "blockchain.transaction.get_merkle",
            "tx not in block".to_owned(),
        );
        let synced = electrum_sync(&server, Network::Signet).await.unwrap();
        assert_eq!(anchored(&synced), []);
        let txid = payment.compute_txid();
        assert!(seen(&synced, txid));
    }

    /// A signet server that lists two payments to [`ours`], in blocks 90
    /// and 91, and their txids.
    async fn two_paid() -> (FakeElectrum, Vec<Txid>) {
        let payments: Vec<(Transaction, Transaction)> = (1..=2u8)
            .map(|n| {
                let parent = transaction(&[nowhere(n, 0)], &[(&script(9), 60_000)]);
                let payment = transaction(
                    &[OutPoint::new(parent.compute_txid(), 0)],
                    &[(&ours(), 50_000)],
                );
                (parent, payment)
            })
            .collect();
        let txids: Vec<Txid> = payments.iter().map(|(_, tx)| tx.compute_txid()).collect();
        let server = signet().await;
        for (parent, payment) in &payments {
            server.add_tx(parent);
            server.add_tx(payment);
        }
        server.set_history(&ours(), &[(txids[0], 90), (txids[1], 91)]);
        (server, txids)
    }

    /// The same with headers: a server that answers them out of order and
    /// refuses one of a batch leaves only that confirmation unsure.
    #[tokio::test]
    async fn a_header_refused_out_of_order_leaves_only_its_confirmation_unsure() {
        for refused in 0..2u32 {
            let (server, txids) = two_paid().await;
            {
                let mut state = server.state.lock().unwrap();
                state.out_of_order = Some("blockchain.block.header");
                state.refused_headers.insert(90 + refused);
            }
            let synced = electrum_sync(&server, Network::Signet).await.unwrap();
            let proven: Vec<Txid> = anchored(&synced).iter().map(|(txid, ..)| *txid).collect();
            let kept = 1 - refused as usize;
            assert_eq!(proven, [txids[kept]], "header {} refused", 90 + refused);
        }
    }

    /// A server that answers merkle branches out of order and refuses one
    /// of a batch: the refusal is met as one, each branch is asked alone,
    /// and only the refused confirmation is left unsure. Each of the two
    /// is refused in turn, so that, whatever order the batch asks them
    /// in, the refusal of the one asked second, which arrives before the
    /// answer the client waits for and reaches it as `null`, is tried.
    #[tokio::test]
    async fn a_branch_refused_out_of_order_leaves_only_its_confirmation_unsure() {
        for refused in 0..2 {
            let (server, txids) = two_paid().await;
            {
                let mut state = server.state.lock().unwrap();
                state.out_of_order = Some("blockchain.transaction.get_merkle");
                state.refused_branches.insert(txids[refused]);
            }
            let synced = electrum_sync(&server, Network::Signet).await.unwrap();
            let proven: Vec<Txid> = anchored(&synced).iter().map(|(txid, ..)| *txid).collect();
            assert_eq!(proven, [txids[1 - refused]], "branch {refused} refused");
            assert!(seen(&synced, txids[refused]));
        }
    }

    /// A confirmation claimed above the tip the server gave: a few blocks
    /// above, unsure, further, the server is refused, on every path.
    #[tokio::test]
    async fn a_confirmation_above_the_tip_is_refused() {
        // Blocks that came in while the sync read: the tip read again
        // holds the confirmation, which is proven.
        let server = signet().await;
        let payment = pay(&server, 110, |_| true);
        server.state.lock().unwrap().tip_later = Some(110);
        let synced = electrum_sync(&server, Network::Signet).await.unwrap();
        assert_eq!(anchored(&synced)[0].0, payment.compute_txid());

        // A descriptor wallet over Electrum, tip at 100.
        for (height, refused) in [(102, false), (110, true)] {
            let server = signet().await;
            let payment = pay(&server, height, |_| true);
            let synced = electrum_sync(&server, Network::Signet).await;
            match (synced, refused) {
                (Err(error), true) => assert!(error.is_false_proof(), "{error}"),
                (Ok(synced), false) => {
                    assert_eq!(anchored(&synced), []);
                    let txid = payment.compute_txid();
                    assert!(seen(&synced, txid));
                }
                (synced, _) => panic!("{height}: {:?}", synced.map(|synced| anchored(&synced))),
            }
        }
        // A watched address over Electrum.
        let server = signet().await;
        pay_address(&server, 102);
        let state = address_state(&server, SIGNET_ADDRESS, Network::Signet)
            .await
            .unwrap();
        assert_eq!(state.txs[0].height, None);
        let server = signet().await;
        pay_address(&server, 110);
        let refused = address_state(&server, SIGNET_ADDRESS, Network::Signet)
            .await
            .unwrap_err();
        assert!(refused.is_false_proof(), "{refused}");
        // A tip no chain has reached.
        let server = signet().await;
        server.state.lock().unwrap().height = 4_000_000_000;
        let refused = address_state(&server, SIGNET_ADDRESS, Network::Signet)
            .await
            .unwrap_err();
        assert!(refused.contains(crate::chain::IMPOSSIBLE_TIP), "{refused}");
    }

    /// The genesis block's own transaction, claimed confirmed at height
    /// 1,000 under the genesis header: a header of the first period, the
    /// work of difficulty one, which a server mines in seconds. Over
    /// Electrum, its block does not chain to the mark that follows it,
    /// and the server is refused, for a descriptor wallet and a watched
    /// address alike, where the header's work alone let it through.
    #[tokio::test]
    async fn an_early_electrum_confirmation_must_chain_to_its_mark() {
        let genesis = bdk_wallet::bitcoin::constants::genesis_block(Network::Mainnet.to_bitcoin());
        let coinbase = genesis.txdata[0].clone();
        let early = || async {
            let server = mainnet().await;
            server.add_tx(&coinbase);
            server
                .state
                .lock()
                .unwrap()
                .served
                .insert(1_000, genesis.header);
            server
        };
        let server = early().await;
        server.set_history(&ours(), &[(coinbase.compute_txid(), 1_000)]);
        let refused = refusal(electrum_sync(&server, Network::Mainnet).await);
        assert!(refused.is_false_proof(), "{refused}");

        let server = early().await;
        server.set_history(ADDRESS_SCRIPT, &[(coinbase.compute_txid(), 1_000)]);
        let refused = address_state(&server, MAINNET_ADDRESS, Network::Mainnet)
            .await
            .unwrap_err();
        assert!(refused.is_false_proof(), "{refused}");
    }

    /// On mainnet, a real transaction of block 963,647 is
    /// proven by its real branch; a payment in a header that commits to
    /// it and that no one mined refuses the server, where it used to
    /// confirm.
    #[tokio::test]
    async fn an_electrum_header_without_work_refuses_the_server() {
        let server = mainnet().await;
        let real: Transaction = deserialize_hex(REAL_TX).unwrap();
        let parent: Transaction = deserialize_hex(REAL_PARENT).unwrap();
        server.add_tx(&real);
        server.add_tx(&parent);
        server.set_history(&ours(), &[(real.compute_txid(), 963_647)]);
        server.state.lock().unwrap().branches.insert(
            real.compute_txid(),
            (
                REAL_BRANCH.iter().map(|hash| hash.to_string()).collect(),
                REAL_POS,
            ),
        );
        let synced = electrum_sync(&server, Network::Mainnet).await.unwrap();
        assert_eq!(
            anchored(&synced),
            [(real.compute_txid(), 963_647, real_block().block_hash())]
        );

        for height in [900_000, 963_647] {
            let server = mainnet().await;
            let payment = pay(&server, i64::from(height), |_| true);
            let root = TxMerkleNode::from_byte_array(payment.compute_txid().to_byte_array());
            let forged = if height == 963_647 {
                // The real tip's header, made to commit to the payment.
                let forged = Header {
                    merkle_root: root,
                    ..real_block()
                };
                server.state.lock().unwrap().served.insert(height, forged);
                forged
            } else {
                let mut forged = serve(&server, height, root);
                forged.bits = CompactTarget::from_consensus(targets::MAINNET_BITS[446]);
                server.state.lock().unwrap().served.insert(height, forged);
                forged
            };
            assert!(!forged.target().is_met_by(forged.block_hash()));
            let refused = refusal(electrum_sync(&server, Network::Mainnet).await);
            assert!(
                refused.is_false_proof() || refused.contains("do not chain"),
                "{height}: {refused}"
            );
        }
    }

    /// How far the servers below shift the real blocks they serve.
    const SHIFT: u32 = 2_000_000;

    /// A mainnet server that serves the real blocks 963,640 to 963,647
    /// [`SHIFT`] blocks too high, its tip at `top` shifted, the real
    /// transaction of block 963,647 with its real branch, and, for the
    /// height of its tip, the best it can do: a coinbase that writes it,
    /// beside the branch of the real transaction.
    async fn shifted(top: u32) -> FakeElectrum {
        let real: Transaction = deserialize_hex(REAL_TX).unwrap();
        let parent: Transaction = deserialize_hex(REAL_PARENT).unwrap();
        let made_up = coinbase_writing(top + SHIFT);
        let server = FakeElectrum::start().await;
        {
            let mut state = server.state.lock().unwrap();
            state.genesis = Some(Network::Mainnet.to_bitcoin());
            state.height = top + SHIFT;
            for (at, hex) in (963_640 + SHIFT..).zip(BELOW_REAL) {
                state.served.insert(at, header(hex));
            }
            state.served.insert(963_647 + SHIFT, real_block());
            let real_branch: Vec<String> =
                REAL_BRANCH.iter().map(|hash| hash.to_string()).collect();
            state
                .branches
                .insert(real.compute_txid(), (real_branch.clone(), REAL_POS));
            state
                .from_pos
                .insert(top + SHIFT, (made_up.compute_txid(), real_branch));
        }
        server.add_tx(&real);
        server.add_tx(&parent);
        server.add_tx(&made_up);
        server.set_history(
            &ours(),
            &[(real.compute_txid(), i64::from(963_647 + SHIFT))],
        );
        server
    }

    /// A server that serves the real blocks of mainnet two million blocks
    /// too high, where their work and the branch of a real transaction
    /// still hold, is refused at the first sync as a false proof: a tip
    /// that is a checkpoint claimed at another height, or one whose
    /// coinbase it cannot show at the height it claims. It used to be
    /// followed, the confirmation two million blocks deep, and every
    /// honest server after it refused as one that lags.
    #[tokio::test]
    async fn a_server_that_shifts_heights_is_refused() {
        for top in [963_647, 963_646] {
            let hostile = shifted(top).await;
            let refused = refusal(electrum_sync(&hostile, Network::Mainnet).await);
            assert!(refused.is_false_proof(), "{top}: {refused}");
        }
    }

    /// What a server that shifts heights left in a vault before it was
    /// refused for it: its latest blocks [`SHIFT`] blocks too high, and
    /// the real transaction of block 963,647 confirmed in the last of
    /// them.
    fn fooled() -> (CheckPoint, Held) {
        let genesis = bdk_wallet::bitcoin::constants::genesis_block(Network::Mainnet.to_bitcoin());
        let real: Transaction = deserialize_hex(REAL_TX).unwrap();
        let blocks: Vec<Header> = BELOW_REAL
            .iter()
            .map(|hex| header(hex))
            .chain([real_block()])
            .collect();
        let tip = CheckPoint::new(BlockId {
            height: 0,
            hash: genesis.block_hash(),
        })
        .extend(
            (963_640 + SHIFT..)
                .zip(&blocks)
                .map(|(height, header)| BlockId {
                    height,
                    hash: header.block_hash(),
                }),
        )
        .unwrap();
        let mut held = Held::default();
        let txid = real.compute_txid();
        held.anchors.insert(
            txid,
            bdk_wallet::chain::ConfirmationBlockTime {
                block_id: BlockId {
                    height: 963_647 + SHIFT,
                    hash: real_block().block_hash(),
                },
                confirmation_time: u64::from(real_block().time),
            },
        );
        held.txs.insert(txid, std::sync::Arc::new(real));
        (tip, held)
    }

    /// A vault a server fooled, its chain and a confirmation two million
    /// blocks too high, is repaired by the first honest server whose tip
    /// is fresh, an hour old by the device's clock, over Electrum and
    /// Esplora: the blocks above its tip go, the confirmation with them,
    /// and the server proves it again where it is. The honest server is
    /// at the last checkpoint, a recent block. A server whose tip is
    /// two days old lags: it is refused, not as a liar, and nothing is
    /// taken from the vault. Every honest server was refused before, as
    /// one behind a confirmation, and the vault could only be imported
    /// again.
    #[tokio::test]
    async fn a_fooled_vault_is_repaired_by_a_fresh_server() {
        let real: Transaction = deserialize_hex(REAL_TX).unwrap();
        let parent: Transaction = deserialize_hex(REAL_PARENT).unwrap();
        let txid = real.compute_txid();
        let (top, newest) = last_checkpoint();
        let mined = u64::from(newest.time);
        let repaired = [(txid, 963_647, real_block().block_hash())];
        for (age, fresh) in [(3_600, true), (2 * 24 * 3_600, false)] {
            let (tip, held) = fooled();
            let electrum = mainnet().await;
            electrum.add_tx(&real);
            electrum.add_tx(&parent);
            electrum.set_history(&ours(), &[(txid, 963_647)]);
            {
                let mut state = electrum.state.lock().unwrap();
                state.height = top;
                for (at, hex) in (top - 7..).zip(BELOW_LAST) {
                    state.served.insert(at, header(hex));
                }
                state.served.insert(top, newest);
                state.branches.insert(
                    txid,
                    (
                        REAL_BRANCH.iter().map(|hash| hash.to_string()).collect(),
                        REAL_POS,
                    ),
                );
            }
            let fooled_plan = Plan {
                tip,
                held,
                start_time: mined + age,
                ..plan(Network::Mainnet)
            };
            let synced = sync_plan(&electrum, fooled_plan).await;
            if fresh {
                let synced = synced.unwrap();
                assert_eq!(synced.drop_above, Some(top));
                assert_eq!(anchored(&synced), repaired);
                assert_eq!(synced.update.chain.unwrap().height(), top);
            } else {
                let refused = refusal(synced);
                assert!(
                    refused.contains(crate::chain::FAR_BEHIND) && !refused.is_false_proof(),
                    "{refused}"
                );
            }

            let (tip, held) = fooled();
            let esplora = mainnet_mempool(10).await;
            {
                let mut state = esplora.state.lock().unwrap();
                state.tip = top;
                for (at, hex) in (top - 7..).zip(BELOW_LAST) {
                    state.served.insert(at, header(hex));
                }
                state.served.insert(top, newest);
                state.scripts.insert(
                    FakeMempool::rest_key(&ours()),
                    vec![listed_whole(&real, 963_647)],
                );
                state.branches.insert(
                    REAL_TXID.to_owned(),
                    (
                        REAL_BRANCH.iter().map(|hash| hash.to_string()).collect(),
                        REAL_POS,
                    ),
                );
            }
            let fooled_plan = Plan {
                tip,
                held,
                start_time: mined + age,
                ..plan(Network::Mainnet)
            };
            let synced = esplora_sync(&esplora, fooled_plan).await;
            if fresh {
                let synced = synced.unwrap();
                assert_eq!(synced.drop_above, Some(top));
                assert_eq!(anchored(&synced), repaired);
            } else {
                let refused = refusal(synced);
                assert!(
                    refused.contains(crate::chain::FAR_BEHIND) && !refused.is_false_proof(),
                    "{refused}"
                );
            }
        }
    }

    /// A watched address follows no server behind what it holds, over
    /// Electrum and Esplora, as a descriptor wallet does not: one two
    /// hundred blocks below, its tip months old, whatever it lists; one
    /// two blocks below that does not list a payment the wallet holds
    /// above its tip.
    #[tokio::test]
    async fn an_address_follows_no_server_behind_it() {
        use crate::chain::{BEHIND, Endpoint, FAR_BEHIND, Spare};
        let electrum = mainnet().await;
        let esplora = mainnet_mempool(10).await;
        let servers = [
            Endpoint::Electrum(Target::new(format!("tcp://{}", electrum.address), None)),
            Endpoint::Esplora(format!("http://{}/api", esplora.address)),
        ];
        let paid = |height: u32| crate::wallet::AddressTx {
            txid: "ab".repeat(32),
            net_sats: 5_000_000,
            fee_sats: None,
            height: Some(height),
            timestamp: None,
            vsize: 140,
            inputs: Vec::new(),
            outputs: Vec::new(),
            extras: None,
        };
        for (tip_height, txs, said) in [
            (963_847, Vec::new(), Some(FAR_BEHIND)),
            (963_847, vec![paid(963_800)], Some(FAR_BEHIND)),
            (963_649, vec![paid(963_648)], Some(BEHIND)),
            (963_649, Vec::new(), None),
        ] {
            let held = crate::wallet::AddressWatchState {
                txs,
                tip_height,
                ..Default::default()
            };
            for server in &servers {
                let read = crate::chain::fetch_address_state(
                    server,
                    MAINNET_ADDRESS,
                    Network::Mainnet,
                    None,
                    &held,
                    None,
                    &Spare::default(),
                )
                .await;
                let refused = read.err().map(|fault| fault.to_string());
                assert_eq!(refused.as_deref(), said, "{tip_height}");
            }
        }
    }

    /// The real block 1 of mainnet, mined.
    const BLOCK_1: &str = "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299";

    /// A mainnet wallet whose block 1, which holds no confirmation, is
    /// none of the chain's, and whose tip is `top` when there is one.
    fn with_a_block_1_of_its_own(top: Option<u32>) -> Plan {
        let genesis = bdk_wallet::bitcoin::constants::genesis_block(Network::Mainnet.to_bitcoin());
        let ours = |height, byte| BlockId {
            height,
            hash: BlockHash::from_byte_array([byte; 32]),
        };
        let tip = CheckPoint::new(BlockId {
            height: 0,
            hash: genesis.block_hash(),
        })
        .extend(std::iter::once(ours(1, 0x11)).chain(top.map(|top| ours(top, 0x22))))
        .unwrap();
        Plan {
            tip,
            ..plan(Network::Mainnet)
        }
    }

    /// An Electrum server that replaces a block of the wallet below its
    /// latest blocks, one that holds no confirmation, is refused when its
    /// header there carries no work, the server at the wallet's tip or a
    /// few blocks behind it; with the real block, mined, the wallet takes
    /// it, as in any reorganisation.
    #[tokio::test]
    async fn an_electrum_block_replaced_below_the_latest_carries_its_work() {
        let real = header(BLOCK_1);
        for top in [None, Some(963_650)] {
            for mined in [false, true] {
                let server = mainnet().await;
                if mined {
                    server.state.lock().unwrap().served.insert(1, real);
                }
                let synced = sync_plan(&server, with_a_block_1_of_its_own(top)).await;
                if mined {
                    let synced = synced.unwrap();
                    if top.is_none() {
                        let chain = synced.update.chain.unwrap();
                        assert_eq!(chain.get(1).unwrap().hash(), real.block_hash());
                    }
                } else {
                    let refused = refusal(synced);
                    assert!(
                        refused.contains(crate::chain::UNWORKED_BLOCK),
                        "{top:?}: {refused}"
                    );
                }
            }
        }
    }

    /// An Esplora server that replaces a block of the wallet below its
    /// latest blocks, one that holds no confirmation, is refused when the
    /// header of the block it names there carries no work; with the real
    /// block, mined, the wallet takes it, as in any reorganisation.
    #[tokio::test]
    async fn an_esplora_block_replaced_below_the_latest_carries_its_work() {
        let real = header(BLOCK_1);
        for mined in [false, true] {
            let server = mainnet_mempool(10).await;
            if mined {
                server.state.lock().unwrap().served.insert(1, real);
            }
            let synced = esplora_sync(&server, with_a_block_1_of_its_own(None)).await;
            if mined {
                let chain = synced.unwrap().update.chain.unwrap();
                assert_eq!(chain.get(1).unwrap().hash(), real.block_hash());
            } else {
                let refused = refusal(synced);
                assert!(refused.contains(crate::chain::UNWORKED_BLOCK), "{refused}");
            }
        }
    }

    /// A block an Esplora server named a request before and no longer
    /// has, its header gone with a reorganisation between the two, fails
    /// the attempt as a chain that moved: an honest server is not taken
    /// for one that forges blocks.
    #[tokio::test]
    async fn an_esplora_block_gone_before_its_header_is_read_is_no_forgery() {
        let server = mainnet_mempool(10).await;
        server
            .state
            .lock()
            .unwrap()
            .height_hashes
            .insert(1, "33".repeat(32));
        let refused = refusal(esplora_sync(&server, with_a_block_1_of_its_own(None)).await);
        assert!(refused.contains(crate::chain::CHAIN_MOVED), "{refused}");
        assert!(!refused.contains(crate::chain::UNWORKED_BLOCK), "{refused}");
    }

    /// On signet, whose blocks prove no work, the block an Esplora server
    /// names below its latest blocks is taken without reading its header:
    /// that request would prove nothing.
    #[tokio::test]
    async fn an_esplora_block_replaced_where_work_proves_nothing_reads_no_header() {
        let server = mempool(Network::Signet).await;
        list(&server, Vec::new());
        let theirs = FakeMempool::header_at_height(&server.state.lock().unwrap(), 1).block_hash();
        let genesis = bdk_wallet::bitcoin::constants::genesis_block(Network::Signet.to_bitcoin());
        let tip = CheckPoint::new(BlockId {
            height: 0,
            hash: genesis.block_hash(),
        })
        .extend([BlockId {
            height: 1,
            hash: BlockHash::from_byte_array([0x11; 32]),
        }])
        .unwrap();
        let plan = Plan {
            tip,
            ..address_plan(Network::Signet, Held::default())
        };
        let synced = esplora_sync(&server, plan).await.unwrap();
        assert_eq!(synced.update.chain.unwrap().get(1).unwrap().hash(), theirs);
        assert_eq!(asked(&server, &format!("/block/{theirs}/header")), 0);
    }

    /// The tests that count what proving block 702,861 costs, one at a
    /// time: what one proves, the session keeps for the others.
    static COINBASE_BLOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A mainnet server whose tip is block 702,861, real, at `top`, with
    /// its real coinbase and branch.
    async fn at_coinbase_block(top: u32) -> FakeElectrum {
        let server = FakeElectrum::start().await;
        {
            let mut state = server.state.lock().unwrap();
            state.genesis = Some(Network::Mainnet.to_bitcoin());
            state.height = top;
            state.served.insert(top, header(CB_HEADER));
            let branch = CB_BRANCH.iter().map(|hash| hash.to_string()).collect();
            state
                .from_pos
                .insert(top, (CB_TXID.parse().unwrap(), branch));
        }
        server.add_tx(&deserialize_hex::<Transaction>(CB_TX).unwrap());
        server
    }

    /// A mainnet wallet whose block at `height`, far below the latest and
    /// holding no confirmation, is none of the chain's.
    fn with_a_block_of_its_own(height: u32) -> Plan {
        let genesis = bdk_wallet::bitcoin::constants::genesis_block(Network::Mainnet.to_bitcoin());
        let tip = CheckPoint::new(BlockId {
            height: 0,
            hash: genesis.block_hash(),
        })
        .extend([BlockId {
            height,
            hash: BlockHash::from_byte_array([0x11; 32]),
        }])
        .unwrap();
        Plan {
            tip,
            ..plan(Network::Mainnet)
        }
    }

    /// Past the marks, work and a branch do not say how high a block is:
    /// the real coinbase of block 702,861, in its real block, is refused
    /// two million blocks higher, where the coinbase itself writes another
    /// height. A server that will not send the coinbase proves nothing,
    /// and is not taken for a liar.
    #[tokio::test]
    async fn a_confirmation_past_the_marks_takes_the_height_of_its_block() {
        use crate::chain::electrum::{reads, rpc::Connection};
        let _one_at_a_time = COINBASE_BLOCK.lock().await;
        height::forget(CB_HASH.parse().unwrap());
        let height = CB_HEIGHT + SHIFT;
        let server = at_coinbase_block(height).await;
        let txid: Txid = CB_TXID.parse().unwrap();
        let branch = CB_BRANCH.iter().map(|hash| hash.to_string()).collect();
        server
            .state
            .lock()
            .unwrap()
            .branches
            .insert(txid, (branch, 0));
        let target = Target::new(format!("tcp://{}", server.address), None);
        let mut connection = Connection::open(&target, None).await.unwrap();
        let claimed = [(txid, height)];
        let headers = HashMap::from([(height, header(CB_HEADER))]);
        let refused = reads::prove(&mut connection, Network::Mainnet, &claimed, &headers)
            .await
            .unwrap_err();
        assert!(refused.is_false_proof(), "{refused}");

        server.state.lock().unwrap().from_pos.clear();
        let proven = reads::prove(&mut connection, Network::Mainnet, &claimed, &headers)
            .await
            .unwrap();
        assert!(proven.is_empty(), "{proven:?}");
    }

    /// The coinbase of the block [`CB_HASH`], shown by a web API with its
    /// place in the block at `height`.
    fn show_coinbase(state: &mut crate::testkit::MempoolState, height: u32) {
        let coinbase: Transaction = deserialize_hex(CB_TX).unwrap();
        state
            .first_txids
            .insert(CB_HASH.to_owned(), CB_TXID.to_owned());
        state.raw.insert(
            CB_TXID.to_owned(),
            bdk_wallet::bitcoin::consensus::encode::serialize(&coinbase),
        );
        state.proofs.insert(
            CB_TXID.to_owned(),
            serde_json::json!({
                "block_height": height, "merkle": CB_BRANCH, "pos": 0,
            }),
        );
    }

    /// The block a server puts in place of one of the wallet's, far below
    /// the latest, is the one of that height: the real block 702,861 is
    /// taken there, and refused a block higher, where the work of its
    /// period holds and its coinbase does not, over Electrum and Esplora.
    /// It used to stay in the wallet's chain at that height. A server that
    /// cannot show the coinbase is not followed, nor taken for a liar.
    #[tokio::test]
    async fn a_block_replaced_below_the_latest_is_the_one_of_its_height() {
        let _one_at_a_time = COINBASE_BLOCK.lock().await;
        let hash: BlockHash = CB_HASH.parse().unwrap();
        let branch: Vec<String> = CB_BRANCH.iter().map(|hash| hash.to_string()).collect();
        let coinbase: Transaction = deserialize_hex(CB_TX).unwrap();
        for (height, shows, told) in [
            (CB_HEIGHT, true, None),
            (CB_HEIGHT + 1, true, Some(FALSE_PROOF)),
            (CB_HEIGHT, false, Some(height::UNPROVEN_BLOCK)),
        ] {
            let electrum = mainnet().await;
            {
                let mut state = electrum.state.lock().unwrap();
                state.served.insert(height, header(CB_HEADER));
                if shows {
                    state
                        .from_pos
                        .insert(height, (CB_TXID.parse().unwrap(), branch.clone()));
                } else {
                    state.refuse.insert(
                        "blockchain.transaction.id_from_pos",
                        "no such block".to_owned(),
                    );
                }
            }
            electrum.add_tx(&coinbase);
            let esplora = mainnet_mempool(10).await;
            {
                let mut state = esplora.state.lock().unwrap();
                state.served.insert(height, header(CB_HEADER));
                if shows {
                    show_coinbase(&mut state, height);
                }
            }
            // Each from what it asks its own server, not from what the
            // other proved for the session.
            height::forget(hash);
            let over_electrum = sync_plan(&electrum, with_a_block_of_its_own(height)).await;
            height::forget(hash);
            let over_esplora = esplora_sync(&esplora, with_a_block_of_its_own(height)).await;
            height::forget(hash);
            for synced in [over_electrum, over_esplora] {
                match told {
                    None => {
                        let chain = synced.unwrap().update.chain.unwrap();
                        assert_eq!(chain.get(height).unwrap().hash(), hash);
                    }
                    Some(told) => {
                        let refused = refusal(synced);
                        assert!(refused.contains(told), "{height}: {refused}");
                        assert_eq!(refused.is_false_proof(), shows, "{refused}");
                    }
                }
            }
        }
    }

    /// A height the session deduced wrongly, for a block under a tip whose
    /// own coinbase said a wrong one, does not refuse the honest server
    /// that puts the block where it is, over Electrum or Esplora: its
    /// coinbase is asked for, settles it, and is asked for once.
    #[tokio::test]
    async fn a_height_wrongly_deduced_refuses_no_honest_server() {
        let _one_at_a_time = COINBASE_BLOCK.lock().await;
        let hash: BlockHash = CB_HASH.parse().unwrap();
        let branch: Vec<String> = CB_BRANCH.iter().map(|hash| hash.to_string()).collect();
        let coinbase: Transaction = deserialize_hex(CB_TX).unwrap();
        let electrum = mainnet().await;
        {
            let mut state = electrum.state.lock().unwrap();
            state.served.insert(CB_HEIGHT, header(CB_HEADER));
            state
                .from_pos
                .insert(CB_HEIGHT, (CB_TXID.parse().unwrap(), branch.clone()));
        }
        electrum.add_tx(&coinbase);
        let esplora = mainnet_mempool(10).await;
        {
            let mut state = esplora.state.lock().unwrap();
            state.served.insert(CB_HEIGHT, header(CB_HEADER));
            show_coinbase(&mut state, CB_HEIGHT);
        }
        let over_electrum = async || sync_plan(&electrum, with_a_block_of_its_own(CB_HEIGHT)).await;
        // What a sync keeps of the parent of a tip said to be 702,862.
        let deduce = || {
            height::forget(hash);
            height::remember(Network::Mainnet, [(CB_HEIGHT + 1, hash)]);
        };

        deduce();
        let (positions, _) = proving(&electrum);
        for _ in 0..2 {
            over_electrum().await.unwrap();
            assert_eq!(proving(&electrum).0, positions + 1);
        }
        deduce();
        let shown = asked(&esplora, "/txid/0");
        for _ in 0..2 {
            esplora_sync(&esplora, with_a_block_of_its_own(CB_HEIGHT))
                .await
                .unwrap();
            assert_eq!(asked(&esplora, "/txid/0"), shown + 1);
        }
        height::forget(hash);
    }

    /// A plan for a mainnet wallet whose chain holds the block of `top`
    /// at its height and one a few blocks above: the server, at `top`, is
    /// behind it, and sends no latest blocks.
    fn behind(top: u32) -> Plan {
        let genesis = bdk_wallet::bitcoin::constants::genesis_block(Network::Mainnet.to_bitcoin());
        let tip = CheckPoint::new(BlockId {
            height: 0,
            hash: genesis.block_hash(),
        })
        .extend([
            BlockId {
                height: top,
                hash: header(CB_HEADER).block_hash(),
            },
            BlockId {
                height: top + 9,
                hash: BlockHash::from_byte_array([7; 32]),
            },
        ])
        .unwrap();
        Plan {
            tip,
            ..plan(Network::Mainnet)
        }
    }

    /// How many times `server` was asked to prove a height.
    fn proving(server: &FakeElectrum) -> (usize, usize) {
        let state = server.state.lock().unwrap();
        let count = |method: &str| state.asked.iter().filter(|asked| *asked == method).count();
        (
            count("blockchain.transaction.id_from_pos"),
            count("blockchain.transaction.get"),
        )
    }

    /// The tip of an Electrum server is proven by its block's coinbase,
    /// for a descriptor wallet and a watched address: two requests, and
    /// none at the next sync of either. The same real block served a
    /// block higher refuses the server as a false proof, from its
    /// coinbase, whether or not the session proved the block. A server that
    /// will not send the coinbase is not followed, and not taken for a
    /// liar either.
    #[tokio::test]
    async fn an_electrum_tip_is_proven_by_its_coinbase() {
        let _one_at_a_time = COINBASE_BLOCK.lock().await;
        let hash: BlockHash = CB_HASH.parse().unwrap();
        height::forget(hash);
        let server = at_coinbase_block(CB_HEIGHT).await;
        let synced = sync_plan(&server, behind(CB_HEIGHT)).await.unwrap();
        assert_eq!(synced.update.chain.unwrap().height(), CB_HEIGHT + 9);
        assert_eq!(proving(&server), (1, 1));
        sync_plan(&server, behind(CB_HEIGHT)).await.unwrap();
        let state = address_state(&server, MAINNET_ADDRESS, Network::Mainnet)
            .await
            .unwrap();
        assert_eq!(state.tip_height, CB_HEIGHT);
        assert_eq!(proving(&server), (1, 1));

        // Over a watched address, the first proof is the same.
        height::forget(hash);
        let state = address_state(&server, MAINNET_ADDRESS, Network::Mainnet)
            .await
            .unwrap();
        assert_eq!(state.tip_height, CB_HEIGHT);
        assert_eq!(proving(&server), (2, 2));

        // A block higher: the bits of its period hold, its coinbase does
        // not, read each time.
        for known in [false, true] {
            height::forget(hash);
            if known {
                sync_plan(&server, behind(CB_HEIGHT)).await.unwrap();
            }
            let shifted = at_coinbase_block(CB_HEIGHT + 1).await;
            let refused = refusal(sync_plan(&shifted, behind(CB_HEIGHT + 1)).await);
            assert!(refused.is_false_proof(), "{refused}");
            let refused = address_state(&shifted, MAINNET_ADDRESS, Network::Mainnet)
                .await
                .unwrap_err();
            assert!(refused.is_false_proof(), "{refused}");
            assert_eq!(proving(&shifted).0, 2, "known {known}");
        }

        // No coinbase to be had.
        height::forget(hash);
        let silent = at_coinbase_block(CB_HEIGHT).await;
        silent.state.lock().unwrap().refuse.insert(
            "blockchain.transaction.id_from_pos",
            "no such block".to_owned(),
        );
        let refused = refusal(sync_plan(&silent, behind(CB_HEIGHT)).await);
        assert!(
            !refused.is_false_proof() && refused.contains(height::UNPROVEN_TIP),
            "{refused}"
        );
        height::forget(hash);
    }

    /// The tip a preview judges a height lock against is proven as a
    /// sync's: the real tip, over Electrum and Esplora, and a server that
    /// shifts the real blocks refused as a false proof, where its height
    /// was taken as it came.
    #[tokio::test]
    async fn the_tip_of_a_preview_is_proven() {
        use crate::chain::{Endpoint, Failure, tip_height};
        let electrum = |server: &FakeElectrum| {
            Endpoint::Electrum(Target::new(format!("tcp://{}", server.address), None))
        };
        let esplora =
            |server: &FakeMempool| Endpoint::Esplora(format!("http://{}/api", server.address));
        let false_proof = |tip: Result<u32, Failure>| match tip {
            Err(Failure::Transport(fault)) => fault.is_false_proof(),
            _ => false,
        };
        let honest = mainnet().await;
        assert_eq!(
            tip_height(&electrum(&honest), Network::Mainnet, None).await,
            Ok(963_647)
        );
        let hostile = shifted(963_647).await;
        assert!(false_proof(
            tip_height(&electrum(&hostile), Network::Mainnet, None).await
        ));
        let honest = mainnet_mempool(10).await;
        assert_eq!(
            tip_height(&esplora(&honest), Network::Mainnet, None).await,
            Ok(963_647)
        );
        let hostile = shifted_mempool().await;
        assert!(false_proof(
            tip_height(&esplora(&hostile), Network::Mainnet, None).await
        ));
        // Elsewhere, a height no chain has reached.
        let far = mempool(Network::Signet).await;
        far.state.lock().unwrap().tip = 4_000_000_000;
        let Err(Failure::Transport(refused)) =
            tip_height(&esplora(&far), Network::Signet, None).await
        else {
            panic!("a tip of four billion was taken");
        };
        assert!(refused.contains(crate::chain::IMPOSSIBLE_TIP), "{refused}");
    }

    /// The BIP-173 address of [`SIGNET_ADDRESS`], on mainnet.
    const MAINNET_ADDRESS: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

    async fn address_state(
        server: &FakeElectrum,
        address: &str,
        network: Network,
    ) -> Result<crate::wallet::AddressWatchState, crate::chain::Fault> {
        let target = Target::new(format!("tcp://{}", server.address), None);
        crate::chain::electrum::address::fetch_state(
            &target,
            address,
            network,
            None,
            &[],
            None,
            &crate::chain::Spare::default(),
        )
        .await
        .map(|read| {
            read.expect("nothing is set aside with no status heard")
                .state
        })
    }

    /// A payment to the address, with the transaction it spends, listed
    /// at `height`.
    fn pay_address(server: &FakeElectrum, height: i64) -> Transaction {
        let parent = transaction(&[nowhere(2, 0)], &[(&script(9), 60_000)]);
        let payment = transaction(
            &[OutPoint::new(parent.compute_txid(), 0)],
            &[(ADDRESS_SCRIPT, 50_000)],
        );
        server.add_tx(&parent);
        server.add_tx(&payment);
        server.set_history(ADDRESS_SCRIPT, &[(payment.compute_txid(), height)]);
        payment
    }

    /// A watched address: a confirmation proven in its block is taken,
    /// one whose branch leads elsewhere refuses the server, where it used
    /// to be taken on the server's word, proof or none.
    #[tokio::test]
    async fn an_address_confirmation_is_proven_over_electrum() {
        let server = signet().await;
        let payment = pay_address(&server, 90);
        let state = address_state(&server, SIGNET_ADDRESS, Network::Signet)
            .await
            .unwrap();
        assert_eq!(state.txs[0].height, Some(90));

        server
            .state
            .lock()
            .unwrap()
            .branches
            .insert(payment.compute_txid(), (vec!["ab".repeat(32)], 0));
        let refused = address_state(&server, SIGNET_ADDRESS, Network::Signet)
            .await
            .unwrap_err();
        assert!(refused.is_false_proof(), "{refused}");
    }

    /// A watched address: a block that replaced the one first read, and a
    /// header the server refuses for one height, leave the payment
    /// unconfirmed, the rest of the address read, where either used to
    /// fail the sync.
    #[tokio::test]
    async fn an_address_reorganisation_leaves_a_payment_unsure() {
        let server = signet().await;
        pay_address(&server, 90);
        {
            let mut state = server.state.lock().unwrap();
            let mut stale = state.header_of(90);
            stale.merkle_root = TxMerkleNode::from_byte_array([7; 32]);
            state.stale_once.insert(90, stale);
        }
        let state = address_state(&server, SIGNET_ADDRESS, Network::Signet)
            .await
            .unwrap();
        assert_eq!(state.txs[0].height, None);

        let server = signet().await;
        pay_address(&server, 90);
        server.state.lock().unwrap().refused_headers.insert(90);
        let state = address_state(&server, SIGNET_ADDRESS, Network::Signet)
            .await
            .unwrap();
        assert_eq!(state.txs[0].height, None);
    }

    /// A sync that every server failed, one of them for a false proof,
    /// says so by its code: the apps tell a lying server from one that is
    /// down.
    #[tokio::test]
    async fn a_false_proof_has_its_own_code() {
        let server = signet().await;
        let payment = pay_address(&server, 90);
        server
            .state
            .lock()
            .unwrap()
            .branches
            .insert(payment.compute_txid(), (vec!["ab".repeat(32)], 0));
        let dir = tempfile::tempdir().unwrap();
        let manager =
            crate::WalletManager::open(dir.path(), crate::store::VaultKey::Raw([7; 32])).unwrap();
        manager
            .set_backend(Network::Signet, server.backend())
            .await
            .unwrap();
        let parsed = crate::input::parse_input(SIGNET_ADDRESS).unwrap();
        let wallet = manager
            .add_wallet("Watched", &parsed, Network::Signet)
            .await
            .unwrap();
        let refused = manager.sync_wallet(&wallet.id).await.unwrap_err();
        assert_eq!(
            refused.code(),
            crate::error::ErrorCode::FalseProof,
            "{refused}"
        );
        assert!(refused.to_string().contains(FALSE_PROOF), "{refused}");
        // A sync of every wallet says it by the same code.
        let all = manager.sync_all(None).await;
        assert!(all.reports.is_empty());
        let failed = &all.failures[0];
        assert_eq!(failed.wallet_id, wallet.id);
        assert_eq!(failed.kind, crate::error::ErrorCode::FalseProof);
        assert!(failed.message.contains(FALSE_PROOF), "{}", failed.message);
    }

    /// On mainnet, a real confirmation of block 963,647 is
    /// taken, and one in a header no one mined refuses the server.
    #[tokio::test]
    async fn an_address_header_without_work_refuses_the_server() {
        let server = mainnet().await;
        let real: Transaction = deserialize_hex(REAL_TX).unwrap();
        let parent: Transaction = deserialize_hex(REAL_PARENT).unwrap();
        server.add_tx(&real);
        server.add_tx(&parent);
        server.set_history(ADDRESS_SCRIPT, &[(real.compute_txid(), 963_647)]);
        server.state.lock().unwrap().branches.insert(
            real.compute_txid(),
            (
                REAL_BRANCH.iter().map(|hash| hash.to_string()).collect(),
                REAL_POS,
            ),
        );
        let state = address_state(&server, MAINNET_ADDRESS, Network::Mainnet)
            .await
            .unwrap();
        assert_eq!(state.txs[0].height, Some(963_647));
        assert_eq!(state.txs[0].timestamp, Some(u64::from(real_block().time)));

        let server = mainnet().await;
        let payment = pay_address(&server, 900_000);
        let mut forged = serve(
            &server,
            900_000,
            TxMerkleNode::from_byte_array(payment.compute_txid().to_byte_array()),
        );
        forged.bits = CompactTarget::from_consensus(targets::MAINNET_BITS[446]);
        server.state.lock().unwrap().served.insert(900_000, forged);
        let refused = address_state(&server, MAINNET_ADDRESS, Network::Mainnet)
            .await
            .unwrap_err();
        assert!(refused.is_false_proof(), "{refused}");
    }

    /// A coin is confirmed when its transaction is, in the round: the
    /// height the server gives the coin alone does not confirm it. A coin
    /// of a transaction the history does not list is taken as unconfirmed,
    /// one listed twice counts once, and one its transaction does not pay
    /// refuses the server. Each of them used to count, confirmed, at the
    /// value the server gave.
    #[tokio::test]
    async fn an_address_coin_is_confirmed_as_its_transaction_is() {
        let server = signet().await;
        let payment = pay_address(&server, 0);
        let txid = payment.compute_txid();
        server.set_unspent(ADDRESS_SCRIPT, &[(txid, 0, 90, 50_000)]);
        let state = address_state(&server, SIGNET_ADDRESS, Network::Signet)
            .await
            .unwrap();
        assert_eq!(state.txs[0].height, None);
        assert_eq!(state.utxos[0].height, None);
        assert_eq!(crate::wallet::views::address_balance(&state).confirmed, 0);

        // Confirmed, listed twice, beside a coin of nothing the history
        // lists.
        server.set_history(ADDRESS_SCRIPT, &[(txid, 90)]);
        let nobody = nowhere(5, 0).txid;
        server.set_unspent(
            ADDRESS_SCRIPT,
            &[
                (txid, 0, 90, 50_000),
                (txid, 0, 90, 50_000),
                (nobody, 0, 80, 7_000_000),
            ],
        );
        let state = address_state(&server, SIGNET_ADDRESS, Network::Signet)
            .await
            .unwrap();
        assert_eq!(state.utxos.len(), 2);
        let balance = crate::wallet::views::address_balance(&state);
        assert_eq!(balance.confirmed, 50_000);
        assert_eq!(balance.untrusted_pending, 7_000_000);

        // More than the transaction pays, or an output it does not have.
        for (vout, value) in [(0, 60_000), (1, 50_000)] {
            server.set_unspent(ADDRESS_SCRIPT, &[(txid, vout, 90, value)]);
            let refused = address_state(&server, SIGNET_ADDRESS, Network::Signet)
                .await
                .unwrap_err();
            assert!(
                refused.is_false_proof() && refused.contains("does not pay"),
                "{vout}: {refused}"
            );
        }
    }

    // --- Esplora ---------------------------------------------------------

    use crate::testkit::{FakeMempool, esplora_payment};

    /// An instance of `network` whose tip is past the payments of
    /// [`esplora_payment`], at 500.
    async fn mempool(network: Network) -> FakeMempool {
        let server = FakeMempool::start(false, 0).await;
        {
            let mut state = server.state.lock().unwrap();
            state.tip = 600;
            state.genesis = Some(network.to_bitcoin());
        }
        server
    }

    fn esplora(server: &FakeMempool) -> crate::chain::esplora::Client {
        crate::chain::esplora::client_for_run(&format!("http://{}/api", server.address), None)
            .unwrap()
    }

    /// A plan of the script [`esplora_payment`] pays.
    fn address_plan(network: Network, held: Held) -> Plan {
        Plan {
            scripts: vec![ScriptBuf::from_hex(ADDRESS_SCRIPT).unwrap()],
            held,
            ..plan(network)
        }
    }

    /// Lists `payments` as the history of the script [`esplora_payment`]
    /// pays, for a descriptor wallet's sync.
    fn list(server: &FakeMempool, payments: Vec<serde_json::Value>) {
        server
            .state
            .lock()
            .unwrap()
            .scripts
            .insert(FakeMempool::rest_key(ADDRESS_SCRIPT), payments);
    }

    async fn esplora_sync(server: &FakeMempool, plan: Plan) -> Result<Synced, crate::chain::Fault> {
        crate::chain::esplora::sync::run(&esplora(server), plan).await
    }

    /// The requests asked for so far whose path holds `part`.
    fn asked(server: &FakeMempool, part: &str) -> usize {
        let state = server.state.lock().unwrap();
        state
            .paths
            .iter()
            .filter(|path| path.contains(part))
            .count()
    }

    /// An Esplora server at 600 behind a wallet whose block 605 holds a
    /// confirmation: one that agrees with the wallet below its tip
    /// leaves the wallet's chain as it is, one that disagrees there, and
    /// would have it lose block 605, is refused.
    #[tokio::test]
    async fn an_esplora_server_behind_a_confirmation_keeps_it() {
        use bdk_wallet::chain::ConfirmationBlockTime;
        let server = mempool(Network::Signet).await;
        list(&server, Vec::new());
        let real = FakeMempool::header_at_height(&server.state.lock().unwrap(), 480).block_hash();
        let genesis = bdk_wallet::bitcoin::constants::genesis_block(Network::Signet.to_bitcoin());
        let confirmed = BlockId {
            height: 605,
            hash: BlockHash::from_byte_array([5; 32]),
        };
        for (at_480, refused) in [(real, false), (BlockHash::from_byte_array([4; 32]), true)] {
            let tip = CheckPoint::new(BlockId {
                height: 0,
                hash: genesis.block_hash(),
            })
            .extend([
                BlockId {
                    height: 480,
                    hash: at_480,
                },
                confirmed,
            ])
            .unwrap();
            let mut held = Held::default();
            held.anchors.insert(
                Txid::from_byte_array([6; 32]),
                ConfirmationBlockTime {
                    block_id: confirmed,
                    confirmation_time: 1_700_000_000,
                },
            );
            let plan = Plan {
                tip,
                ..address_plan(Network::Signet, held)
            };
            let synced = esplora_sync(&server, plan).await;
            if refused {
                let refused = refusal(synced);
                assert!(refused.contains(crate::chain::BEHIND), "{refused}");
            } else {
                let synced = synced.unwrap();
                let chain = synced.update.chain.unwrap();
                assert_eq!(
                    chain.get(605).map(|block| block.hash()),
                    Some(confirmed.hash)
                );
            }
        }
    }

    /// Blocks that come in between the tip and the status of a sent
    /// transaction raise the tip it is given with: never under its block.
    #[tokio::test]
    async fn an_esplora_confirmation_newer_than_the_tip_raises_it() {
        let server = mempool(Network::Signet).await;
        list(&server, vec![esplora_payment(0x31, 0x41, 50_000, true)]);
        {
            let mut state = server.state.lock().unwrap();
            state.tip = 490;
            state.tip_later = Some(500);
        }
        let txid: Txid = crate::testkit::esplora_txid(0x31).parse().unwrap();
        let standing =
            crate::chain::esplora::tx_standing(&esplora(&server), Network::Signet, &txid)
                .await
                .unwrap();
        assert_eq!(
            (standing.block_height, standing.tip_height),
            (Some(500), 500)
        );
    }

    /// An Esplora server proves a confirmation with the branch of its
    /// block and the block's header: taken, at the time of the header. A
    /// branch that leads elsewhere refuses the server, where the status
    /// used to be taken on its word.
    #[tokio::test]
    async fn an_esplora_confirmation_is_proven() {
        let server = mempool(Network::Signet).await;
        list(&server, vec![esplora_payment(0x31, 0x41, 50_000, true)]);
        let synced = esplora_sync(&server, address_plan(Network::Signet, Held::default()))
            .await
            .unwrap();
        let txid: Txid = crate::testkit::esplora_txid(0x31).parse().unwrap();
        let (anchor, anchored_txid) = synced.update.tx_update.anchors.first().unwrap();
        assert_eq!(*anchored_txid, txid);
        assert_eq!(anchor.block_id.height, 500);
        assert_eq!(
            (asked(&server, "/merkle-proof"), asked(&server, "/header")),
            (1, 1)
        );

        server
            .state
            .lock()
            .unwrap()
            .branches
            .insert(txid.to_string(), (vec!["ab".repeat(32)], 0));
        let refused = esplora_sync(&server, address_plan(Network::Signet, Held::default())).await;
        assert!(refusal(refused).is_false_proof());
    }

    /// A block the server listed and has no header for, as after a
    /// reorganisation, proves nothing and refuses no one: the payment is
    /// left unconfirmed, as seen in the mempool.
    #[tokio::test]
    async fn an_esplora_block_without_its_header_is_left_unconfirmed() {
        let server = mempool(Network::Signet).await;
        list(&server, vec![esplora_payment(0x3d, 0x4d, 50_000, true)]);
        server.state.lock().unwrap().headerless = true;
        let synced = esplora_sync(&server, address_plan(Network::Signet, Held::default()))
            .await
            .unwrap();
        let txid: Txid = crate::testkit::esplora_txid(0x3d).parse().unwrap();
        assert!(synced.update.tx_update.anchors.is_empty());
        assert!(seen(&synced, txid));
    }

    /// A status that names a block a reorganisation replaced, its branch
    /// into the new one: the payment is left unconfirmed and the server is
    /// not refused, where it used to be taken for a liar.
    #[tokio::test]
    async fn an_esplora_reorganisation_leaves_a_payment_unsure() {
        let server = mempool(Network::Signet).await;
        list(&server, vec![esplora_payment(0x3e, 0x4e, 50_000, true)]);
        {
            let mut state = server.state.lock().unwrap();
            let mut stale = crate::testkit::FakeMempool::header_at_height(&state, 500);
            stale.merkle_root = TxMerkleNode::from_byte_array([7; 32]);
            state.stale.insert(500, stale);
        }
        let synced = esplora_sync(&server, address_plan(Network::Signet, Held::default()))
            .await
            .unwrap();
        let txid: Txid = crate::testkit::esplora_txid(0x3e).parse().unwrap();
        assert!(synced.update.tx_update.anchors.is_empty());
        assert!(seen(&synced, txid));
    }

    /// Over Esplora too, a confirmation a few blocks above the tip is
    /// unsure, one further above it refuses the server, and a watched
    /// address on a tip no chain has reached is refused.
    #[tokio::test]
    async fn an_esplora_confirmation_above_the_tip_is_refused() {
        for (height, refused) in [(502, false), (520, true)] {
            let server = mempool(Network::Signet).await;
            server.state.lock().unwrap().tip = 500;
            let mut payment = esplora_payment(0x3f, 0x4f, 50_000, true);
            payment["status"]["block_height"] = serde_json::json!(height);
            list(&server, vec![payment.clone()]);
            let synced =
                esplora_sync(&server, address_plan(Network::Signet, Held::default())).await;
            server.state.lock().unwrap().address_txs = vec![payment];
            let state = esplora_address(&server, Network::Signet).await;
            if refused {
                assert!(refusal(synced).is_false_proof());
                assert!(state.unwrap_err().is_false_proof());
            } else {
                assert!(synced.unwrap().update.tx_update.anchors.is_empty());
                assert_eq!(state.unwrap().txs[0].height, None);
            }
        }
        let server = mempool(Network::Signet).await;
        server.state.lock().unwrap().tip = 4_000_000_000;
        let refused = esplora_address(&server, Network::Signet).await.unwrap_err();
        assert!(refused.contains(crate::chain::IMPOSSIBLE_TIP), "{refused}");
    }

    /// A mainnet instance whose latest blocks are block 963,647 and the
    /// seven below it, real, listing `listed` blocks a request, and
    /// no more than those eight as its latest.
    async fn mainnet_mempool(listed: u32) -> FakeMempool {
        let server = mempool(Network::Mainnet).await;
        {
            let mut state = server.state.lock().unwrap();
            state.tip = 963_647;
            state.latest_listed = Some(listed.min(8));
            state.blocks_listed = Some(listed);
            for (at, hex) in (963_640..).zip(BELOW_REAL) {
                state.served.insert(at, header(hex));
            }
            state.served.insert(963_647, real_block());
        }
        server
    }

    /// A coinbase as Esplora lists it, confirmed at `height`.
    fn listed_coinbase(coinbase: &Transaction, height: u32, time: u32) -> serde_json::Value {
        serde_json::json!({
            "txid": coinbase.compute_txid().to_string(), "version": coinbase.version.0,
            "locktime": 0, "size": coinbase.total_size(), "weight": coinbase.weight().to_wu(),
            "fee": 0,
            "vin": [{
                "txid": "00".repeat(32), "vout": u32::MAX, "is_coinbase": true,
                "scriptsig": coinbase.input[0].script_sig.to_hex_string(),
                "sequence": coinbase.input[0].sequence.0, "prevout": null,
            }],
            "vout": [{
                "scriptpubkey": coinbase.output[0].script_pubkey.to_hex_string(),
                "value": coinbase.output[0].value.to_sat(),
            }],
            "status": {
                "confirmed": true, "block_height": height, "block_hash": "00".repeat(32),
                "block_time": time,
            },
        })
    }

    /// The genesis block's own transaction, claimed confirmed at height
    /// 1,000 under the genesis header: the work of difficulty one, which
    /// a server mines in seconds. Over Esplora too its block is chained
    /// to the mark that follows it, read down from it ten blocks a
    /// request, and the server is refused, for a descriptor wallet and a
    /// watched address alike, where the header's work alone let it
    /// through.
    #[tokio::test]
    async fn an_early_esplora_confirmation_must_chain_to_its_mark() {
        let genesis = bdk_wallet::bitcoin::constants::genesis_block(Network::Mainnet.to_bitcoin());
        let early = |server: &FakeMempool| {
            let mut state = server.state.lock().unwrap();
            state.served.insert(1_000, genesis.header);
            listed_coinbase(&genesis.txdata[0], 1_000, genesis.header.time)
        };
        let server = mainnet_mempool(10).await;
        let listed = early(&server);
        server.state.lock().unwrap().address_txs = vec![listed];
        let refused = esplora_address(&server, Network::Mainnet)
            .await
            .unwrap_err();
        assert!(
            refused.is_false_proof() && refused.contains(FALSE_PROOF),
            "{refused}"
        );
        // From 1,007 down to 1,000: one request of ten.
        assert_eq!(asked(&server, "/blocks/"), 1);

        let server = mainnet_mempool(10).await;
        let listed = early(&server);
        list(&server, vec![listed]);
        let refused = esplora_sync(&server, address_plan(Network::Mainnet, Held::default())).await;
        let refused = refusal(refused);
        assert!(
            refused.is_false_proof() && refused.contains(FALSE_PROOF),
            "{refused}"
        );
    }

    /// The real block 2,010 and the nine around it, the last of them the
    /// checkpoint of the first period: their headers as Esplora lists
    /// them, 2,006 first, and the coinbase of 2,010, alone in its block.
    const EARLY: [&str; 10] = [
        "0100000085aedcd5a2f8b6ae72b57ffd77a3058a5b34f06970a0c65bea39645c00000000ada15f8a2dd66cc9ef30394554c5ac7cbdfbeb580108f71433860a04bc51472e81e07e49ffff001d2750f0b3",
        "01000000cc65667f494f489c82b37e38756da9769bfaad88b2934084cacbfbbb00000000534a15012974b6c177ae6558cbe6ce24d6663ec0dfeff7596b75469c49388a1ea5e27e49ffff001d1e6ae2f8",
        "01000000f3e388d62906fa19af28f323d71489585c9bcef8a46c0f219d45289f000000009602a72be34a2eb2545af3d9b3a891e4e65f97ac3192c191dc848084669200b388e77e49ffff001d048fc9db",
        "0100000092d4423cb9d3c7753a194611cca4074bec17fe4897985f25d3221d110000000082971b255a55141c921b9f79e30e7dad8261c39872a77d771f4790ef9a44ac84aaed7e49ffff001d1904c134",
        "010000004f29a0af6afbaa60129214b1d51699ecba44914d28b9f95d3493b5d00000000096003a966e3859a6b3a7dc7c23bc4fe5424953eb289951c8e89d2870863cf31646f27e49ffff001d3309fc07",
        "010000002bdf82913a66761ba56d0f6956cf7de0328116598aac1335acdd2c61000000000ba8937b556454bcc9f5e209059cd1142ad7781a23c614ea1183661ec06ca41d68f57e49ffff001d195a72a0",
        "010000001e630b09c69476e69f1820594e99a3f6faa1fd4b8f554c57fee534cf0000000015243d994b1c93934e8f049543f4daee5f3c8cffce20b58dbb4530109873945111fb7e49ffff001d1b6b3dc7",
        "01000000b4504993fa09436d6562803aa636e6ebb9d717fc934bb7047bf2f425000000002416b927094d634f45fb5feaa1abeea6816fced1b4311505ad91da7de735d24ef1007f49ffff001d31a4bcf8",
        "010000008261d8b07aa0ffbf4043fbee2499b04cb9a06fd2ded0c39907e3f7c200000000b496cbc6d52777991345b8c72e46d803140bb030a870995036773567fe149f71ea067f49ffff001d2cfb7680",
        "01000000e25509cde707c3d02a693e4fe9e7cdd57c38a0d2c8d6341f20dae84b000000000c113df1185e162ee92d031fe21d1400ff7d705a3e9b9c860eea855313cd8ca26c087f49ffff001d30b73231",
    ];
    const EARLY_COINBASE: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0804ffff001d02d501ffffffff0100f2052a01000000434104d2da23887ad49d7118b47f2c30f55b8c96146d630066acd9c182acd45d40afb5ed3d230cecb9a167e5c16befb7c6e6c5bc570058b209d06856badb08879b9975ac00000000";

    /// A real confirmation of 2009, in block 2,010: its block chains to
    /// the checkpoint at 2,015, read four blocks a request from a server
    /// that lists no more, in two requests, and it confirms. The session
    /// keeps the chain: the next sync reads none.
    #[tokio::test]
    async fn a_real_early_esplora_confirmation_chains_to_its_checkpoint() {
        let coinbase: Transaction = deserialize_hex(EARLY_COINBASE).unwrap();
        let server = mainnet_mempool(4).await;
        {
            let mut state = server.state.lock().unwrap();
            for (at, hex) in (2_006..).zip(EARLY) {
                state.served.insert(at, header(hex));
            }
            state.address_txs = vec![listed_coinbase(&coinbase, 2_010, header(EARLY[4]).time)];
        }
        assert_eq!(
            header(EARLY[9]).block_hash(),
            targets::MAINNET_ENDS[0].parse::<BlockHash>().unwrap()
        );
        let state = esplora_address(&server, Network::Mainnet).await.unwrap();
        assert_eq!(state.txs[0].height, Some(2_010));
        assert_eq!(
            state.txs[0].timestamp,
            Some(u64::from(header(EARLY[4]).time))
        );
        assert_eq!(asked(&server, "/blocks/"), 2);

        list(&server, vec![listed_coinbase(&coinbase, 2_010, 0)]);
        let synced = esplora_sync(&server, address_plan(Network::Mainnet, Held::default()))
            .await
            .unwrap();
        assert_eq!(anchored(&synced)[0].1, 2_010);
        assert_eq!(asked(&server, "/blocks/"), 2);
    }

    /// A chain the server fails to send, a request refused halfway, is
    /// no proof either way: the confirmation is left unconfirmed and the
    /// sync goes on, where the refusal used to fail it whole. Once the
    /// server sends the whole chain, it is read again and judged: here,
    /// the genesis header claimed at height 1,000, a false proof.
    #[tokio::test]
    async fn an_early_esplora_chain_cut_short_is_unsure() {
        let genesis = bdk_wallet::bitcoin::constants::genesis_block(Network::Mainnet.to_bitcoin());
        let server = mainnet_mempool(10).await;
        {
            let mut state = server.state.lock().unwrap();
            state.served.insert(1_000, genesis.header);
            state.address_txs = vec![listed_coinbase(
                &genesis.txdata[0],
                1_000,
                genesis.header.time,
            )];
            state.blocks_refused.insert(1_007);
        }
        let state = esplora_address(&server, Network::Mainnet).await.unwrap();
        assert_eq!(state.txs[0].height, None);
        server.state.lock().unwrap().blocks_refused.clear();
        let refused = esplora_address(&server, Network::Mainnet)
            .await
            .unwrap_err();
        assert!(refused.is_false_proof(), "{refused}");
    }

    /// A confirmation whose run does not fit in what a sync may spend on
    /// them is left unconfirmed, never taken for a false proof: seven old
    /// blocks, each at the start of its run, from a server that lists one
    /// block a request. Six runs cost 378 requests, and the seventh is
    /// cut at the 404th.
    #[tokio::test]
    async fn an_early_esplora_confirmation_past_the_budget_is_unsure() {
        let _first = marks::first_blocks().await;
        let server = mainnet_mempool(1).await;
        {
            let mut state = server.state.lock().unwrap();
            for height in 0..marks::FIRST_COUNT {
                state.served.insert(height, marks::first(height));
            }
            state.address_txs = marks::COINBASES[1..]
                .iter()
                .map(|(height, hex)| {
                    let coinbase: Transaction = deserialize_hex(hex).unwrap();
                    listed_coinbase(&coinbase, *height, marks::first(*height).time)
                })
                .collect();
        }
        let state = esplora_address(&server, Network::Mainnet).await.unwrap();
        let confirmed = state.txs.iter().filter(|tx| tx.height.is_some()).count();
        assert_eq!((state.txs.len(), confirmed), (7, 6));
        assert_eq!(asked(&server, "/blocks/"), 404);
    }

    /// An older round of a watched address whose runs do not all fit in
    /// what one proving may spend: the newest are proven first, so the
    /// sync after it keeps those and stops the list above the one left
    /// out, and the next older round goes on from there, reading its run
    /// alone.
    #[tokio::test]
    async fn an_older_esplora_round_past_the_budget_goes_on_where_it_stopped() {
        use crate::chain::esplora::fetch_address_history;
        use crate::manager::keep_older_history;
        let _first = marks::first_blocks().await;
        let server = mainnet_mempool(1).await;
        let newest_first: Vec<serde_json::Value> = marks::COINBASES
            .iter()
            .rev()
            .map(|(height, hex)| {
                let coinbase: Transaction = deserialize_hex(hex).unwrap();
                listed_coinbase(&coinbase, *height, marks::first(*height).time)
            })
            .collect();
        {
            let mut state = server.state.lock().unwrap();
            for height in 0..marks::FIRST_COUNT {
                state.served.insert(height, marks::first(height));
            }
            state.address_txs = newest_first[..1].to_vec();
        }
        // The list as a sync leaves it when its round stops at the newest.
        let mut synced = esplora_address(&server, Network::Mainnet).await.unwrap();
        let newest = synced.txs[0].txid.clone();
        synced.history_cursor = Some(newest.clone());
        synced.truncated = true;
        server.state.lock().unwrap().address_txs = newest_first;

        let client = esplora(&server);
        let load = async |list: &mut crate::wallet::AddressWatchState| {
            let from = list.history_cursor.clone().unwrap();
            let before = asked(&server, "/blocks/");
            let round = fetch_address_history(&client, MAINNET_ADDRESS, Network::Mainnet, &from)
                .await
                .unwrap();
            list.txs.extend(round.txs);
            list.history_cursor = round.cursor;
            list.truncated = list.history_cursor.is_some();
            asked(&server, "/blocks/") - before
        };
        let heights = |list: &crate::wallet::AddressWatchState| -> Vec<Option<u32>> {
            list.txs.iter().map(|tx| tx.height).collect()
        };
        let proven = [441, 378, 315, 252, 189, 126, 63].map(Some);

        let mut list = synced.clone();
        assert_eq!(load(&mut list).await, 404);
        assert_eq!(heights(&list), [&proven[..], &[None]].concat());
        assert!(!list.truncated);

        let mut after = synced.clone();
        keep_older_history(&mut after, &list);
        assert_eq!(heights(&after), proven);
        assert_eq!(after.history_cursor, Some(list.txs[6].txid.clone()));
        assert!(after.truncated);

        assert_eq!(load(&mut after).await, 62);
        assert_eq!(heights(&after), [&proven[..], &[Some(1)]].concat());
        assert!(!after.truncated);
        let mut whole = synced;
        keep_older_history(&mut whole, &after);
        assert_eq!(whole.txs, after.txs);
        assert!(!whole.truncated);
    }

    /// The tip a mainnet server gives is proven by its latest blocks'
    /// work, for a watched address as for a descriptor wallet: a tip in a
    /// header no one mined, or a real one whose summary names another
    /// block, refuses the server, where a watched address took any
    /// height under the limit.
    #[tokio::test]
    async fn an_esplora_tip_without_work_is_refused() {
        let server = mainnet_mempool(10).await;
        let state = esplora_address(&server, Network::Mainnet).await.unwrap();
        assert_eq!(state.tip_height, 963_647);

        let server = mempool(Network::Mainnet).await;
        let refused = esplora_address(&server, Network::Mainnet)
            .await
            .unwrap_err();
        assert!(refused.contains("do not chain"), "{refused}");
        let refused = esplora_sync(&server, address_plan(Network::Mainnet, Held::default())).await;
        assert!(refusal(refused).contains("do not chain"));

        let server = mainnet_mempool(10).await;
        let mut forged = real_block();
        forged.nonce ^= 1;
        server.state.lock().unwrap().served.insert(963_647, forged);
        let refused = esplora_address(&server, Network::Mainnet)
            .await
            .unwrap_err();
        assert!(refused.contains("do not chain"), "{refused}");

        // The same for the tip a sent transaction is followed against.
        let txid = Txid::from_byte_array([0x5a; 32]);
        let Err(standing) =
            crate::chain::esplora::tx_standing(&esplora(&server), Network::Mainnet, &txid).await
        else {
            panic!("a tip no one mined was taken");
        };
        assert!(standing.contains("do not chain"), "{standing}");
        let server = mainnet_mempool(10).await;
        let standing =
            crate::chain::esplora::tx_standing(&esplora(&server), Network::Mainnet, &txid)
                .await
                .unwrap();
        assert_eq!(standing.tip_height, 963_647);
    }

    /// On mainnet, a confirmation in a header no one mined refuses the
    /// server, where it used to be taken.
    #[tokio::test]
    async fn an_esplora_header_without_work_refuses_the_server() {
        let server = mainnet_mempool(10).await;
        list(&server, vec![esplora_payment(0x32, 0x42, 50_000, true)]);
        let refused = esplora_sync(&server, address_plan(Network::Mainnet, Held::default())).await;
        assert!(refusal(refused).is_false_proof());
    }

    /// A mainnet instance that lists the real blocks 963,640 to 963,647
    /// [`SHIFT`] blocks too high.
    async fn shifted_mempool() -> FakeMempool {
        let server = mempool(Network::Mainnet).await;
        {
            let mut state = server.state.lock().unwrap();
            state.tip = 963_647 + SHIFT;
            state.latest_listed = Some(8);
            for (at, hex) in (963_640 + SHIFT..).zip(BELOW_REAL) {
                state.served.insert(at, header(hex));
            }
            state.served.insert(963_647 + SHIFT, real_block());
        }
        server
    }

    /// A transaction as Esplora lists it, every input and output of it,
    /// witness included, confirmed at `height`.
    fn listed_whole(tx: &Transaction, height: u32) -> serde_json::Value {
        let vin: Vec<serde_json::Value> = tx
            .input
            .iter()
            .map(|input| {
                let witness: Vec<String> = input
                    .witness
                    .iter()
                    .map(|item| item.iter().map(|byte| format!("{byte:02x}")).collect())
                    .collect();
                serde_json::json!({
                    "txid": input.previous_output.txid.to_string(),
                    "vout": input.previous_output.vout,
                    "is_coinbase": input.previous_output.is_null(),
                    "scriptsig": input.script_sig.to_hex_string(),
                    "witness": witness, "sequence": input.sequence.0, "prevout": null,
                })
            })
            .collect();
        let vout: Vec<serde_json::Value> = tx
            .output
            .iter()
            .map(|output| {
                serde_json::json!({
                    "scriptpubkey": output.script_pubkey.to_hex_string(),
                    "value": output.value.to_sat(),
                })
            })
            .collect();
        serde_json::json!({
            "txid": tx.compute_txid().to_string(), "version": tx.version.0,
            "locktime": tx.lock_time.to_consensus_u32(), "size": tx.total_size(),
            "weight": tx.weight().to_wu(), "fee": 0, "vin": vin, "vout": vout,
            "status": {
                "confirmed": true, "block_height": height, "block_hash": "00".repeat(32),
                "block_time": 0,
            },
        })
    }

    /// The real coinbase of block 702,861, paid to a wallet, listed as
    /// confirmed in that block: its branch proves it there, and the
    /// coinbase proves the block's height, three requests the first
    /// time and none after. The same block claimed a block higher,
    /// where its work and the branch still hold, refuses the server as a
    /// false proof, where the confirmation was taken there.
    #[tokio::test]
    async fn an_esplora_confirmation_is_proven_at_its_height() {
        let _one_at_a_time = COINBASE_BLOCK.lock().await;
        let hash: BlockHash = CB_HASH.parse().unwrap();
        let coinbase: Transaction = deserialize_hex(CB_TX).unwrap();
        let ours = coinbase.output[0].script_pubkey.clone();
        let listing = |claimed: u32| async move {
            let server = mainnet_mempool(10).await;
            {
                let mut state = server.state.lock().unwrap();
                state.served.insert(claimed, header(CB_HEADER));
                let branch = CB_BRANCH.iter().map(|hash| hash.to_string()).collect();
                state.branches.insert(CB_TXID.to_owned(), (branch, 0));
            }
            server
        };
        let wallet = || Plan {
            scripts: vec![ours.clone()],
            ..plan(Network::Mainnet)
        };
        let list = |server: &FakeMempool, claimed: u32| {
            server.state.lock().unwrap().scripts.insert(
                FakeMempool::rest_key(&ours.to_hex_string()),
                vec![listed_whole(&coinbase, claimed)],
            );
        };
        height::forget(hash);
        let server = listing(CB_HEIGHT).await;
        list(&server, CB_HEIGHT);
        let synced = esplora_sync(&server, wallet()).await.unwrap();
        assert_eq!(
            anchored(&synced),
            [(CB_TXID.parse().unwrap(), CB_HEIGHT, hash)]
        );
        let cost = |server: &FakeMempool| {
            (
                asked(server, "/txid/0"),
                asked(server, "/raw"),
                asked(server, "/merkle-proof"),
            )
        };
        // The branch of the confirmation, then the coinbase's: the same
        // transaction here.
        assert_eq!(cost(&server), (1, 1, 2));
        let synced = esplora_sync(&server, wallet()).await.unwrap();
        assert_eq!(anchored(&synced).len(), 1);
        assert_eq!(cost(&server), (1, 1, 3));

        height::forget(hash);
        let shifted = listing(CB_HEIGHT + 1).await;
        list(&shifted, CB_HEIGHT + 1);
        let refused = refusal(esplora_sync(&shifted, wallet()).await);
        assert!(refused.is_false_proof(), "{refused}");
        assert_eq!(asked(&shifted, "/txid/0"), 1);
        height::forget(hash);
    }

    /// A confirmation the wallet holds in the same block is not proven
    /// again: once a script moves, only what is new on it is.
    #[tokio::test]
    async fn an_esplora_confirmation_held_is_not_proven_again() {
        let server = mempool(Network::Signet).await;
        let first = esplora_payment(0x33, 0x43, 50_000, true);
        list(&server, vec![first.clone()]);
        let synced = esplora_sync(&server, address_plan(Network::Signet, Held::default()))
            .await
            .unwrap();
        let mut held = Held::default();
        for tx in &synced.update.tx_update.txs {
            held.txs.insert(tx.compute_txid(), tx.clone());
        }
        for (anchor, txid) in &synced.update.tx_update.anchors {
            held.anchors.insert(*txid, *anchor);
        }
        let mut second = esplora_payment(0x34, 0x44, 20_000, true);
        second["status"]["block_height"] = serde_json::json!(503);
        list(&server, vec![second, first]);
        let before = (asked(&server, "/merkle-proof"), asked(&server, "/header"));
        let synced = esplora_sync(&server, address_plan(Network::Signet, held))
            .await
            .unwrap();
        assert_eq!(synced.update.tx_update.anchors.len(), 2);
        let after = (asked(&server, "/merkle-proof"), asked(&server, "/header"));
        assert_eq!((after.0 - before.0, after.1 - before.1), (1, 1));
    }

    /// What proving costs the first sync of a large wallet: a hundred
    /// used scripts of five confirmations each, two confirmations a block.
    /// One branch per confirmation, one header per block, and nothing for
    /// the rest of the sync; printed with `--nocapture`.
    #[tokio::test]
    async fn what_proving_costs_a_first_esplora_sync() {
        let server = mempool(Network::Signet).await;
        server.state.lock().unwrap().tip = 900;
        let mut scripts = Vec::new();
        let mut label = 0u8;
        for n in 0..100u32 {
            let ours = format!("0014{:040x}", n + 1);
            let payments: Vec<serde_json::Value> = (0..5u32)
                .map(|k| {
                    label = label.wrapping_add(1);
                    let mut payment =
                        esplora_payment(label, (n % 250) as u8, 1_000 + u64::from(k), true);
                    payment["vout"][0]["scriptpubkey"] = serde_json::json!(ours);
                    payment["locktime"] = serde_json::json!(n * 5 + k);
                    let tx = page_tx(&payment);
                    payment["txid"] = serde_json::json!(tx.to_string());
                    payment["status"]["block_height"] = serde_json::json!(300 + (n * 5 + k) / 2);
                    payment
                })
                .collect();
            server
                .state
                .lock()
                .unwrap()
                .scripts
                .insert(FakeMempool::rest_key(&ours), payments);
            scripts.push(ScriptBuf::from_hex(&ours).unwrap());
        }
        let plan = Plan {
            scripts,
            ..plan(Network::Signet)
        };
        let synced = esplora_sync(&server, plan).await.unwrap();
        assert_eq!(synced.update.tx_update.anchors.len(), 500);
        let total = server.state.lock().unwrap().paths.len();
        let (branches, headers) = (asked(&server, "/merkle-proof"), asked(&server, "/header"));
        println!(
            "first sync of 500 confirmations in 250 blocks: {total} requests, of which {branches} \
             branches and {headers} headers, {} without proving",
            total - branches - headers
        );
        assert_eq!((branches, headers), (500, 250));
    }

    /// A payment of 40,000 to [`ADDRESS_SCRIPT`] that spends output 0 of
    /// the payment labelled `parent`, the coin said to be `value` sats
    /// paid to `script`: its txid is the hash of what it lists.
    fn spending(parent: u8, value: u64, script: &str) -> serde_json::Value {
        let mut child = esplora_payment(0x5f, 0x6f, 40_000, false);
        child["vin"][0]["txid"] = serde_json::json!(crate::testkit::esplora_txid(parent));
        child["vin"][0]["prevout"] = serde_json::json!({ "scriptpubkey": script, "value": value });
        child["txid"] = serde_json::json!(page_tx(&child).to_string());
        child
    }

    /// The coins a new transaction spends, as Esplora describes them, are
    /// what the transaction that pays them pays, when the wallet holds it
    /// or the sync read it: a coin of the wallet's said to be worth more,
    /// or said to be someone else's, refuses the server, where it used to
    /// move what the wallet shows sent, silently.
    #[tokio::test]
    async fn an_esplora_coin_spent_is_what_its_transaction_pays() {
        let ours = ADDRESS_SCRIPT;
        let server = mempool(Network::Signet).await;
        let parent = esplora_payment(0x51, 0x61, 50_000, true);
        list(&server, vec![spending(0x51, 50_000, ours), parent.clone()]);
        let synced = esplora_sync(&server, address_plan(Network::Signet, Held::default()))
            .await
            .unwrap();
        assert_eq!(synced.update.tx_update.txs.len(), 2);
        // The wallet holds the payment alone: a transaction it holds is
        // not read again, nor the coins it spends.
        let paid = page_tx(&parent);
        let mut held = Held::default();
        for tx in &synced.update.tx_update.txs {
            if tx.compute_txid() == paid {
                held.txs.insert(paid, tx.clone());
            }
        }
        assert_eq!(held.txs.len(), 1);
        for lie in [
            spending(0x51, 70_000, ours),
            spending(0x51, 50_000, &script(9)),
        ] {
            list(&server, vec![lie.clone(), parent.clone()]);
            let refused =
                esplora_sync(&server, address_plan(Network::Signet, Held::default())).await;
            let refused = refusal(refused);
            assert!(
                refused.is_false_proof() && refused.contains(COIN_NOT_PAID),
                "{refused}"
            );
            // The transaction that pays it held, not read again.
            list(&server, vec![lie]);
            let plan = address_plan(
                Network::Signet,
                Held {
                    txs: held.txs.clone(),
                    ..Held::default()
                },
            );
            let refused = refusal(esplora_sync(&server, plan).await);
            assert!(
                refused.is_false_proof() && refused.contains(COIN_NOT_PAID),
                "{refused}"
            );
        }
    }

    /// The same for a watched address: what a transaction spends of it is
    /// what the transaction that paid it pays, in the round or held, and
    /// the fee is read from the coins spent, not from the server's own
    /// figure for it.
    #[tokio::test]
    async fn an_esplora_address_spends_what_its_transaction_paid() {
        let ours = ADDRESS_SCRIPT;
        let server = mempool(Network::Signet).await;
        let parent = esplora_payment(0x53, 0x63, 50_000, true);
        let mut honest = spending(0x53, 50_000, ours);
        honest["fee"] = serde_json::json!(1);
        server.state.lock().unwrap().address_txs = vec![honest, parent.clone()];
        let state = esplora_address(&server, Network::Signet).await.unwrap();
        assert_eq!(
            (state.txs[0].net_sats, state.txs[0].fee_sats),
            (-10_000, Some(10_000))
        );
        let held = state.txs.clone();
        for lie in [
            spending(0x53, 70_000, ours),
            spending(0x53, 50_000, &script(9)),
        ] {
            server.state.lock().unwrap().address_txs = vec![lie.clone(), parent.clone()];
            let refused = esplora_address(&server, Network::Signet).await.unwrap_err();
            assert!(
                refused.is_false_proof() && refused.contains(COIN_NOT_PAID),
                "{refused}"
            );
            server.state.lock().unwrap().address_txs = vec![lie];
            let refused = crate::chain::esplora::fetch_address_state(
                &esplora(&server),
                SIGNET_ADDRESS,
                Network::Signet,
                &held,
            )
            .await
            .unwrap_err();
            assert!(
                refused.is_false_proof() && refused.contains(COIN_NOT_PAID),
                "{refused}"
            );
        }
    }

    /// A transaction of someone else's, confirmed, that pays 40,000 sats
    /// to another script and spends a coin said to be one million sats on
    /// `said`, paid by a transaction no history lists: what the coin is
    /// does not count in the txid.
    fn spending_unlisted(said: &str) -> serde_json::Value {
        let mut tx = crate::testkit::esplora_payment_to(&script(9), 0x7a, 0x7b, 40_000, true);
        let txid = page_tx(&tx);
        tx["vin"][0]["prevout"] = serde_json::json!({ "scriptpubkey": said, "value": 1_000_000 });
        assert_eq!(page_tx(&tx), txid);
        tx
    }

    /// Serves `listed` raw, though no history lists it.
    fn serve_raw(server: &FakeMempool, listed: &serde_json::Value) {
        let tx: crate::chain::esplora::page::PageTx =
            serde_json::from_value(listed.clone()).unwrap();
        let raw = bdk_wallet::bitcoin::consensus::encode::serialize(&tx.to_tx());
        server
            .state
            .lock()
            .unwrap()
            .raw
            .insert(page_tx(listed).to_string(), raw);
    }

    /// A coin a descriptor wallet's sync is told is the wallet's counts
    /// only as the transaction that paid it pays it: one that no history
    /// lists is asked for, and a server that does not have it refuses the
    /// sync, on a script the sync read or one the wallet looks ahead to.
    /// An honest server that lists the spend alone has its payer asked
    /// for, once, and what the wallet sent is what that payer paid; one
    /// that lists both is asked for nothing more.
    #[tokio::test]
    async fn a_coin_of_the_wallet_s_is_what_the_transaction_that_paid_it_pays() {
        let ours = ADDRESS_SCRIPT;
        let server = mempool(Network::Signet).await;
        list(&server, vec![spending_unlisted(ours)]);
        let refused =
            refusal(esplora_sync(&server, address_plan(Network::Signet, Held::default())).await);
        assert!(
            refused.is_false_proof() && refused.contains(COIN_NOT_PAID),
            "{refused}"
        );
        // A script past the ones walked, that the wallet looks ahead to.
        let ahead = script(4);
        list(&server, vec![spending_unlisted(&ahead)]);
        let held = Held {
            ours: [ScriptBuf::from_hex(&ahead).unwrap()].into(),
            ..Held::default()
        };
        let refused = refusal(esplora_sync(&server, address_plan(Network::Signet, held)).await);
        assert!(
            refused.is_false_proof() && refused.contains(COIN_NOT_PAID),
            "{refused}"
        );
        // Someone else's coin is the server's word still.
        list(&server, vec![spending_unlisted(&script(5))]);
        esplora_sync(&server, address_plan(Network::Signet, Held::default()))
            .await
            .unwrap();
        assert_eq!(asked(&server, "/raw"), 2);

        let server = mempool(Network::Signet).await;
        let parent = esplora_payment(0x51, 0x61, 50_000, true);
        let child = spending(0x51, 50_000, ours);
        list(&server, vec![child.clone(), parent.clone()]);
        esplora_sync(&server, address_plan(Network::Signet, Held::default()))
            .await
            .unwrap();
        assert_eq!(asked(&server, "/raw"), 0, "both listed: nothing more asked");
        list(&server, vec![child.clone()]);
        serve_raw(&server, &parent);
        let synced = esplora_sync(&server, address_plan(Network::Signet, Held::default()))
            .await
            .unwrap();
        assert_eq!(asked(&server, "/raw"), 1);
        let mut wallet = bdk_wallet::Wallet::create_single(
            "wpkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)",
        )
        .network(Network::Signet.to_bitcoin())
        .create_wallet_no_persist()
        .unwrap();
        wallet.apply_update(synced.update).unwrap();
        let spend = wallet
            .get_tx(page_tx(&child))
            .expect("the spend is the wallet's")
            .tx_node
            .tx;
        assert_eq!(
            wallet.sent_and_received(&spend),
            (
                bdk_wallet::bitcoin::Amount::from_sat(50_000),
                bdk_wallet::bitcoin::Amount::from_sat(40_000)
            )
        );
    }

    /// The same for a watched address, as it is read and as older
    /// transactions are loaded: a coin said to be the address's whose
    /// transaction the round does not hold is asked for, refused when the
    /// server does not have it, read from it when it does; a round that
    /// lists that transaction asks for nothing more.
    #[tokio::test]
    async fn a_coin_of_the_address_is_what_the_transaction_that_paid_it_pays() {
        let ours = ADDRESS_SCRIPT;
        let server = mempool(Network::Signet).await;
        server.state.lock().unwrap().address_txs = vec![spending_unlisted(ours)];
        let refused = esplora_address(&server, Network::Signet).await.unwrap_err();
        assert!(
            refused.is_false_proof() && refused.contains(COIN_NOT_PAID),
            "{refused}"
        );
        // Older transactions, past the one the list ends at.
        let newest = esplora_payment(0x54, 0x64, 30_000, true);
        server.state.lock().unwrap().address_txs = vec![newest.clone(), spending_unlisted(ours)];
        let refused = crate::chain::esplora::fetch_address_history(
            &esplora(&server),
            SIGNET_ADDRESS,
            Network::Signet,
            &page_tx(&newest).to_string(),
        )
        .await
        .unwrap_err();
        assert!(
            refused.is_false_proof() && refused.contains(COIN_NOT_PAID),
            "{refused}"
        );

        let server = mempool(Network::Signet).await;
        let parent = esplora_payment(0x53, 0x63, 50_000, true);
        let child = spending(0x53, 50_000, ours);
        server.state.lock().unwrap().address_txs = vec![child.clone(), parent.clone()];
        esplora_address(&server, Network::Signet).await.unwrap();
        assert_eq!(asked(&server, "/raw"), 0, "both listed: nothing more asked");
        server.state.lock().unwrap().address_txs = vec![child.clone()];
        serve_raw(&server, &parent);
        let state = esplora_address(&server, Network::Signet).await.unwrap();
        assert_eq!(asked(&server, "/raw"), 1);
        assert_eq!(
            (state.txs[0].net_sats, state.txs[0].fee_sats),
            (-10_000, Some(10_000))
        );
        // Held as it was read, it is not asked for again.
        let held = state.txs.clone();
        crate::chain::esplora::fetch_address_state(
            &esplora(&server),
            SIGNET_ADDRESS,
            Network::Signet,
            &held,
        )
        .await
        .unwrap();
        assert_eq!(asked(&server, "/raw"), 1);
        // The same coin, held as the address's, said to be someone else's:
        // read from the transaction that paid it, which says otherwise.
        let mut renamed = child.clone();
        renamed["vin"][0]["prevout"]["scriptpubkey"] = serde_json::json!(script(9));
        server.state.lock().unwrap().address_txs = vec![renamed];
        let refused = crate::chain::esplora::fetch_address_state(
            &esplora(&server),
            SIGNET_ADDRESS,
            Network::Signet,
            &held,
        )
        .await
        .unwrap_err();
        assert!(
            refused.is_false_proof() && refused.contains(COIN_NOT_PAID),
            "{refused}"
        );
        assert_eq!(asked(&server, "/raw"), 2);
    }

    /// The txid of a transaction as Esplora lists it.
    fn page_tx(listed: &serde_json::Value) -> Txid {
        let tx: crate::chain::esplora::page::PageTx =
            serde_json::from_value(listed.clone()).unwrap();
        tx.to_tx().compute_txid()
    }

    async fn esplora_address(
        server: &FakeMempool,
        network: Network,
    ) -> Result<crate::wallet::AddressWatchState, crate::chain::Fault> {
        let address = if network == Network::Mainnet {
            MAINNET_ADDRESS
        } else {
            SIGNET_ADDRESS
        };
        crate::chain::esplora::fetch_address_state(&esplora(server), address, network, &[])
            .await
            .map(|read| read.state)
    }

    /// A watched address over Esplora: a confirmation is proven, one in a
    /// header no one mined refuses the server, and so does a transaction
    /// that is not the one its txid names, whose confirmation, proven
    /// under that txid, would have been taken for its own.
    #[tokio::test]
    async fn an_address_confirmation_is_proven_over_esplora() {
        let server = mempool(Network::Signet).await;
        server.state.lock().unwrap().address_txs = vec![esplora_payment(0x35, 0x45, 50_000, true)];
        let state = esplora_address(&server, Network::Signet).await.unwrap();
        assert_eq!(state.txs[0].height, Some(500));
        assert_eq!(
            (asked(&server, "/merkle-proof"), asked(&server, "/header")),
            (1, 1)
        );

        let mut passed_off = esplora_payment(0x36, 0x46, 50_000, true);
        passed_off["vout"][0]["value"] = serde_json::json!(5_000_000);
        server.state.lock().unwrap().address_txs = vec![passed_off];
        let refused = esplora_address(&server, Network::Signet).await.unwrap_err();
        assert!(refused.contains("another transaction"), "{refused}");

        let server = mainnet_mempool(10).await;
        server.state.lock().unwrap().address_txs = vec![esplora_payment(0x37, 0x47, 50_000, true)];
        let refused = esplora_address(&server, Network::Mainnet)
            .await
            .unwrap_err();
        assert!(refused.is_false_proof(), "{refused}");
    }

    /// The coins of an address over Esplora are read as over Electrum.
    #[tokio::test]
    async fn an_address_coin_over_esplora_is_confirmed_as_its_transaction_is() {
        let server = mempool(Network::Signet).await;
        let payment = esplora_payment(0x38, 0x48, 50_000, true);
        let txid = crate::testkit::esplora_txid(0x38);
        let coin = |txid: &str, vout: u32, value: u64| {
            serde_json::json!({
                "txid": txid, "vout": vout, "value": value,
                "status": { "confirmed": true, "block_height": 480, "block_time": 1_700_000_000 },
            })
        };
        let nobody = "55".repeat(32);
        {
            let mut state = server.state.lock().unwrap();
            state.address_txs = vec![payment];
            state.utxos = vec![
                coin(&txid, 0, 50_000),
                coin(&txid, 0, 50_000),
                coin(&nobody, 0, 7_000_000),
            ];
        }
        let state = esplora_address(&server, Network::Signet).await.unwrap();
        assert_eq!(state.utxos.len(), 2);
        assert_eq!(state.utxos[0].height, Some(500));
        let balance = crate::wallet::views::address_balance(&state);
        assert_eq!(balance.confirmed, 50_000);
        assert_eq!(balance.untrusted_pending, 7_000_000);

        server.state.lock().unwrap().utxos = vec![coin(&txid, 0, 60_000)];
        let refused = esplora_address(&server, Network::Signet).await.unwrap_err();
        assert!(
            refused.is_false_proof() && refused.contains("does not pay"),
            "{refused}"
        );
    }

    /// A coin past the round over Esplora counts as confirmed once its
    /// transaction, read again, pays it and is proven where the server
    /// puts it, or once the wallet holds it there. Higher than the round's
    /// oldest confirmation, it is unconfirmed.
    #[tokio::test]
    async fn an_esplora_coin_past_the_round_counts_once_proven() {
        use crate::testkit::esplora_payment_to;
        // An address of this test alone: a test that removes a wallet of
        // the shared one forgets what was proven of it, on every server.
        let ours = ScriptBuf::new_p2wsh(&bdk_wallet::bitcoin::WScriptHash::from_byte_array(
            [0xc6; 32],
        ));
        let address =
            bdk_wallet::bitcoin::Address::from_script(&ours, bdk_wallet::bitcoin::Network::Signet)
                .unwrap()
                .to_string();
        let hex = ours.to_hex_string();
        let server = mempool(Network::Signet).await;
        let old = esplora_payment_to(&hex, 0x39, 0x49, 50_000, true);
        let txid = crate::testkit::esplora_txid(0x39);
        let mut newer = esplora_payment_to(&hex, 0x3a, 0x4a, 1_000, true);
        newer["status"]["block_height"] = serde_json::json!(520);
        server.state.lock().unwrap().address_txs = vec![newer, old];
        let whole = crate::chain::esplora::fetch_address_state(
            &esplora(&server),
            &address,
            Network::Signet,
            &[],
        )
        .await
        .unwrap();
        // The round of the newer one alone, older ones past it.
        let round = crate::chain::esplora::HistoryRound {
            txs: whole.txs[..1].to_vec(),
            cursor: Some(whole.txs[0].txid.clone()),
            ..Default::default()
        };
        let client = esplora(&server);
        // The block the old payment is in, as the server lists it.
        let page: Vec<serde_json::Value> = client.get_json("/address/x/txs").await.unwrap();
        let block = page
            .iter()
            .find(|tx| tx["txid"] == txid)
            .and_then(|tx| tx["status"]["block_hash"].as_str())
            .unwrap()
            .to_owned();
        let coin = |value: u64, height: u32| {
            serde_json::from_value::<crate::chain::esplora::api::Utxo>(serde_json::json!({
                "txid": txid, "vout": 0, "value": value,
                "status": {
                    "confirmed": true, "block_height": height,
                    "block_hash": block, "block_time": 1_700_000_000,
                },
            }))
            .unwrap()
        };
        let read = |coins, held: Vec<crate::wallet::AddressTx>| {
            let (client, ours, round) = (&client, &ours, &round);
            async move {
                crate::chain::esplora::coins(
                    client,
                    Network::Signet,
                    600,
                    ours,
                    coins,
                    round,
                    &held,
                )
                .await
            }
        };

        let coins = read(vec![coin(50_000, 500)], Vec::new()).await.unwrap();
        assert_eq!(coins[0].height, Some(500));
        assert_eq!(asked(&server, "/raw"), 1);
        // Proven this session: not read again.
        let again = read(vec![coin(50_000, 500)], Vec::new()).await.unwrap();
        assert_eq!(again, coins);
        assert_eq!(asked(&server, "/raw"), 1);
        // Held there, paying it: at the time the wallet holds, whatever
        // time the server gives the coin.
        let mut held = whole.txs.clone();
        held[1].timestamp = Some(1_234);
        let coins = read(vec![coin(50_000, 500)], held).await.unwrap();
        assert_eq!(coins[0].height, Some(500));
        assert_eq!(coins[0].timestamp, Some(1_234));
        assert_eq!(asked(&server, "/raw"), 1);
        // More than its transaction pays.
        let refused = read(vec![coin(5_000_000, 500)], Vec::new())
            .await
            .unwrap_err();
        assert!(
            refused.is_false_proof() && refused.contains("does not pay"),
            "{refused}"
        );
        // Higher than the round's oldest confirmation: unconfirmed.
        let coins = read(vec![coin(50_000, 530)], Vec::new()).await.unwrap();
        assert_eq!(coins[0].height, None);
    }

    /// A status that says confirmed and names no block confirms nothing,
    /// nor the coin it pays; and a transaction the wallet holds, listed
    /// again with what it pays rewritten, refuses the server. Both used
    /// to count, confirmed, at the server's word.
    #[tokio::test]
    async fn an_esplora_address_takes_no_confirmation_it_cannot_prove() {
        let server = mempool(Network::Signet).await;
        let mut nameless = esplora_payment(0x3b, 0x4b, 50_000, true);
        nameless["status"] = serde_json::json!({ "confirmed": true, "block_height": 480 });
        let txid = crate::testkit::esplora_txid(0x3b);
        {
            let mut state = server.state.lock().unwrap();
            state.address_txs = vec![nameless];
            state.utxos = vec![serde_json::json!({
                "txid": txid, "vout": 0, "value": 50_000,
                "status": { "confirmed": true, "block_height": 480 },
            })];
        }
        let state = esplora_address(&server, Network::Signet).await.unwrap();
        assert_eq!(state.txs[0].height, None);
        assert_eq!(crate::wallet::views::address_balance(&state).confirmed, 0);

        let server = mempool(Network::Signet).await;
        server.state.lock().unwrap().address_txs = vec![esplora_payment(0x3c, 0x4c, 1_000, true)];
        let held = esplora_address(&server, Network::Signet).await.unwrap().txs;
        let mut rewritten = esplora_payment(0x3c, 0x4c, 1_000, true);
        rewritten["vout"][0]["value"] = serde_json::json!(1_000_000_000u64);
        rewritten["txid"] = serde_json::json!(held[0].txid);
        server.state.lock().unwrap().address_txs = vec![rewritten];
        let refused = crate::chain::esplora::fetch_address_state(
            &esplora(&server),
            SIGNET_ADDRESS,
            Network::Signet,
            &held,
        )
        .await
        .unwrap_err();
        assert!(refused.contains("another transaction"), "{refused}");
    }
}
