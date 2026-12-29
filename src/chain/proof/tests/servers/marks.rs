//! Old blocks over Electrum, bound to their heights by the run of
//! headers up to the next mark: what a server that sends it gets, and
//! what one that lies about it does.

use tokio::sync::{Mutex, MutexGuard};

use super::*;
use crate::chain::electrum::tx_standing;

/// The headers of blocks 0 to 503 of mainnet, the first eight runs, 80
/// bytes each, end to end.
const FIRST: &[u8] = include_bytes!("../../first-headers.bin");
/// The blocks [`FIRST`] holds.
pub(super) const FIRST_COUNT: u32 = 504;

/// The coinbase of the first block past genesis, and of the block that
/// starts each of the seven runs after: each alone in its block.
pub(super) const COINBASES: [(u32, &str); 8] = [
    (
        1,
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0104ffffffff0100f2052a0100000043410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac00000000",
    ),
    (
        63,
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0804ffff001d029f00ffffffff0100f2052a01000000434104480b0d9f662fa54744f9da98a4671b89290dd30a1c4aabd9fd276417f6671770dc0c3bddca76080bfd4fc37d85cf84260f06aaa8a15b141f2f98da4215dd9b59ac00000000",
    ),
    (
        126,
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0804ffff001d02f400ffffffff0100f2052a01000000434104ddfeb7173ed20ae658efa0618fc2f0297f7e0345566bd936e6199807b3fe0560dd1a27d8f7e4b7b8a944653df5c55bc50ab563b5346ac21deffd1a1701564164ac00000000",
    ),
    (
        189,
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d010bffffffff0100f2052a0100000043410468b02e8cc3c5905dff8f831cdcf8dc47a093f820163bb62efc12bd0dd6cdd63ec6dcc7c121e4fb7795f5ae241d00167390eeb0fed7d6154e2a21da50d8f977a8ac00000000",
    ),
    (
        252,
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0804ffff001d021e01ffffffff0100f2052a01000000434104eb686f9436f4dec3ecd94fecdea9c52a3ad9fa97a572ba37cdc7778b7725df4dac6a4b3ee9589660d8dab09b3305ff0e4d5464e26cb4cc2a85cbfb2900ee31b2ac00000000",
    ),
    (
        315,
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0804ffff001d02bd00ffffffff0100f2052a01000000434104c2bc064c46daa7817e8136801305f0da508443556cea17ee3746045834be8e8be6741f17e1a729adcccf13f4306473f79ca8bf9e3c1b3028bcc3f00780fb5239ac00000000",
    ),
    (
        378,
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0804ffff001d020a02ffffffff0100f2052a01000000434104fe705dcffbb60eaea064f5698e0a98776b3129d48b4992080a4e86ce3a895d24a5789fdb44c52284558ce7c30914b264d810303d2de6330da25017e02adb30dcac00000000",
    ),
    (
        441,
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0804ffff001d027603ffffffff0100f2052a0100000043410445cc08ce5475a132287d0b3750db5faa096cd343f6310bb82d3298f78413280ff0332c19a7f81765ffdbd66a8d20e805d5083da9931e6c70b647bb968bb5a3c2ac00000000",
    ),
];

/// The session keeps the runs of the first blocks for every test of the
/// process: those that read them go one at a time, each from none.
static FIRST_BLOCKS: Mutex<()> = Mutex::const_new(());

pub(super) async fn first_blocks() -> MutexGuard<'static, ()> {
    let guard = FIRST_BLOCKS.lock().await;
    forget_runs_below(FIRST_COUNT);
    guard
}

/// The real header of one of the first blocks.
pub(super) fn first(height: u32) -> Header {
    let at = height as usize * 80;
    bdk_wallet::bitcoin::consensus::deserialize(&FIRST[at..at + 80]).unwrap()
}

/// The coinbase of [`COINBASES`] at `height`.
fn coinbase(height: u32) -> Transaction {
    let (_, hex) = COINBASES.iter().find(|(at, _)| *at == height).unwrap();
    deserialize_hex(hex).unwrap()
}

/// A mainnet server that holds the first blocks, real, and lists the
/// coinbases of `paid` to the script and to the address the tests read.
/// Like the electrs of romanz, it refuses any second parameter to
/// `blockchain.block.header`.
async fn early(paid: &[u32]) -> FakeElectrum {
    let server = mainnet().await;
    let mut history = Vec::new();
    {
        let mut state = server.state.lock().unwrap();
        state.one_param_header = true;
        for height in 0..FIRST_COUNT {
            state.served.insert(height, first(height));
        }
    }
    for height in paid {
        let coinbase = coinbase(*height);
        server.add_tx(&coinbase);
        history.push((coinbase.compute_txid(), i64::from(*height)));
    }
    server.set_history(&ours(), &history);
    server.set_history(ADDRESS_SCRIPT, &history);
    server
}

/// The two kinds of wallet read their confirmations by code of their
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Descriptor,
    Address,
}
const KINDS: [Kind; 2] = [Kind::Descriptor, Kind::Address];

/// The heights a sync of a new wallet of `kind` confirms.
async fn confirmed(server: &FakeElectrum, kind: Kind) -> Result<Vec<u32>, crate::chain::Fault> {
    let mut heights: Vec<u32> = match kind {
        Kind::Descriptor => anchored(&electrum_sync(server, Network::Mainnet).await?)
            .into_iter()
            .map(|(_, height, _)| height)
            .collect(),
        Kind::Address => address_state(server, MAINNET_ADDRESS, Network::Mainnet)
            .await?
            .txs
            .iter()
            .filter_map(|tx| tx.height)
            .collect(),
    };
    heights.sort_unstable();
    Ok(heights)
}

/// The runs of old headers `server` was asked for, start and count, the
/// latest blocks left out.
fn runs(server: &FakeElectrum) -> Vec<(u32, u32)> {
    let state = server.state.lock().unwrap();
    let mut runs: Vec<(u32, u32)> = state
        .ranges
        .iter()
        .copied()
        .filter(|(start, _)| *start < FIRST_COUNT)
        .collect();
    runs.sort_unstable();
    runs
}

/// How many times the header at `height` was asked for alone.
fn alone(server: &FakeElectrum, height: u32) -> usize {
    let state = server.state.lock().unwrap();
    let wanted = ("blockchain.block.header".to_owned(), height.to_string());
    state.calls.iter().filter(|call| **call == wanted).count()
}

/// The mark a block chains to is the first from its height up: itself
/// when it is one. None past the last checkpoint, nor on a network whose
/// work proves nothing, where no run is ever asked for.
#[test]
fn a_block_chains_to_the_first_mark_from_it() {
    for (height, mark) in [(0, 62), (62, 62), (63, 125), (125, 125), (126, 188)] {
        assert_eq!(
            mark_for(Network::Mainnet, height),
            Some((mark, first(mark).block_hash())),
            "{height}"
        );
    }
    let (top, newest) = last_checkpoint();
    let last = (top, newest.block_hash());
    assert_eq!(mark_for(Network::Mainnet, top - 62), Some(last));
    assert_eq!(mark_for(Network::Mainnet, top), Some(last));
    assert_eq!(mark_for(Network::Mainnet, top + 1), None);
    assert_eq!(mark_for(Network::Mainnet, u32::MAX), None);
    for network in [Network::Testnet4, Network::Signet, Network::Regtest] {
        assert_eq!(mark_for(network, 1), None);
        let reads = HeaderReads::of(network, [1, 62, 90]);
        assert!(reads.runs.is_empty(), "{network:?}");
        assert_eq!(reads.alone, [1, 62, 90], "{network:?}");
    }
    // Far from any block the other tests read: a run a mark, from its
    // lowest block, and the block past the table alone.
    let reads = HeaderReads::of(
        Network::Mainnet,
        [500_050, 500_031, 500_030, 500_050, top + 1],
    );
    assert_eq!(reads.runs, [(500_030, 1), (500_031, 63)]);
    assert_eq!(reads.alone, [top + 1]);
}

/// The real run of an old block confirms it: one request of 63 headers
/// at most, its own among them and not asked for apart. A block that is
/// a mark is its own run, and two blocks under one mark share theirs.
#[tokio::test]
async fn an_old_confirmation_costs_one_short_run() {
    let _first = first_blocks().await;
    for kind in KINDS {
        forget_runs_below(FIRST_COUNT);
        let server = early(&[1, 63, 126]).await;
        assert_eq!(
            confirmed(&server, kind).await.unwrap(),
            [1, 63, 126],
            "{kind:?}"
        );
        assert_eq!(runs(&server), [(1, 62), (63, 63), (126, 63)], "{kind:?}");
        for height in [1, 63, 126] {
            assert_eq!(alone(&server, height), 0, "{kind:?} {height}");
        }
    }
}

/// A run the server makes up refuses it, whatever it does right: headers
/// that follow one another from a block that holds the payment and end on
/// another block than the mark, the real ones but for one, the real ones
/// of another height.
#[tokio::test]
async fn a_run_that_is_not_the_chain_refuses_the_server() {
    let _first = first_blocks().await;
    let payment = transaction(&[nowhere(1, 0)], &[(&ours(), 50_000)]);
    let mut forged: Vec<Header> = Vec::new();
    for height in 1..=62 {
        let mut header = first(height);
        match forged.last() {
            Some(below) => header.prev_blockhash = below.block_hash(),
            None => {
                header.merkle_root =
                    TxMerkleNode::from_byte_array(payment.compute_txid().to_byte_array());
            }
        }
        forged.push(header);
    }
    let mut altered: Vec<Header> = (1..=62).map(first).collect();
    altered[30].nonce ^= 1;
    // Real work, and the real branch of the payment: only the mark tells.
    let shifted: Vec<Header> = (126..=188).map(first).collect();
    for (what, paid, headers) in [
        ("forged", (payment, 1), forged),
        ("altered", (coinbase(1), 1), altered),
        ("shifted", (coinbase(126), 63), shifted),
    ] {
        let (paid, at) = paid;
        let history = [(paid.compute_txid(), i64::from(at))];
        for kind in KINDS {
            forget_runs_below(FIRST_COUNT);
            let server = early(&[]).await;
            server.add_tx(&paid);
            server.set_history(&ours(), &history);
            server.set_history(ADDRESS_SCRIPT, &history);
            {
                let mut state = server.state.lock().unwrap();
                for (height, header) in (at..).zip(&headers) {
                    state.served.insert(height, *header);
                }
            }
            let refused = confirmed(&server, kind).await.unwrap_err();
            assert!(refused.is_false_proof(), "{what} {kind:?}: {refused}");
        }
    }
}

/// Under a mark no block is ever replaced: a branch that leads to
/// another block than the real one is false at once, the header not read
/// a second time.
#[tokio::test]
async fn a_branch_that_leads_elsewhere_under_a_mark_is_false() {
    let _first = first_blocks().await;
    let txid = coinbase(1).compute_txid();
    for kind in KINDS {
        forget_runs_below(FIRST_COUNT);
        let server = early(&[1]).await;
        let branch = (vec!["ab".repeat(32)], 0);
        server.state.lock().unwrap().branches.insert(txid, branch);
        let refused = confirmed(&server, kind).await.unwrap_err();
        assert!(refused.is_false_proof(), "{kind:?}: {refused}");
        assert_eq!(runs(&server), [(1, 62)], "{kind:?}");
        assert_eq!(alone(&server, 1), 0, "{kind:?}");
    }
}

/// A server that sends fewer headers a request than it is asked for is
/// asked for the rest. One that refuses the run proves nothing either
/// way: the payment is kept, unconfirmed.
#[tokio::test]
async fn a_run_cut_short_is_asked_again_and_a_refused_one_is_unsure() {
    let _first = first_blocks().await;
    for kind in KINDS {
        forget_runs_below(FIRST_COUNT);
        let server = early(&[1]).await;
        server.state.lock().unwrap().headers_max = Some(20);
        assert_eq!(confirmed(&server, kind).await.unwrap(), [1], "{kind:?}");
        assert_eq!(
            runs(&server),
            [(1, 62), (21, 42), (41, 22), (61, 2)],
            "{kind:?}"
        );

        forget_runs_below(FIRST_COUNT);
        let server = early(&[1, 63]).await;
        server.state.lock().unwrap().refused_headers.insert(1);
        assert_eq!(confirmed(&server, kind).await.unwrap(), [63], "{kind:?}");
    }
}

/// A block whose run the session holds is read alone for the next
/// wallet, with the one parameter every server takes, and confirms its
/// payment too. A server that then sends another block there is refused.
#[tokio::test]
async fn a_second_wallet_reads_the_header_alone() {
    let _first = first_blocks().await;
    for (one, other) in [
        (Kind::Descriptor, Kind::Address),
        (Kind::Address, Kind::Descriptor),
    ] {
        forget_runs_below(FIRST_COUNT);
        let server = early(&[63]).await;
        assert_eq!(confirmed(&server, one).await.unwrap(), [63], "{one:?}");
        assert_eq!(confirmed(&server, other).await.unwrap(), [63], "{other:?}");
        assert_eq!(runs(&server), [(63, 63)], "{other:?}");
        assert_eq!(alone(&server, 63), 1, "{other:?}");

        // A real block at another height than its own, with the payment
        // it holds: only the run the session read tells.
        let lying = early(&[]).await;
        let paid = coinbase(126);
        lying.add_tx(&paid);
        let history = [(paid.compute_txid(), 63)];
        lying.set_history(&ours(), &history);
        lying.set_history(ADDRESS_SCRIPT, &history);
        lying.state.lock().unwrap().served.insert(63, first(126));
        let refused = confirmed(&lying, other).await.unwrap_err();
        assert!(refused.is_false_proof(), "{other:?}: {refused}");
    }
}

/// Where a sent transaction stands is held to the same proof: confirmed
/// with its run, waiting when the server will not send it, and a false
/// branch refuses the server.
#[tokio::test]
async fn the_standing_of_a_transaction_takes_its_run() {
    let _first = first_blocks().await;
    let txid = coinbase(1).compute_txid();
    let standing = |server: &FakeElectrum| {
        let target = Target::new(format!("tcp://{}", server.address), None);
        let scripts = vec![ScriptBuf::from_hex(&ours()).unwrap()];
        async move { tx_standing(&target, Network::Mainnet, txid, scripts, None).await }
    };
    let server = early(&[1]).await;
    server.state.lock().unwrap().refused_headers.insert(1);
    assert_eq!(standing(&server).await.unwrap(), (true, None, 963_647));

    let server = early(&[1]).await;
    let branch = (vec!["ab".repeat(32)], 0);
    server.state.lock().unwrap().branches.insert(txid, branch);
    assert!(standing(&server).await.unwrap_err().is_false_proof());
    assert_eq!(alone(&server, 1), 0);

    forget_runs_below(FIRST_COUNT);
    let server = early(&[1]).await;
    assert_eq!(standing(&server).await.unwrap(), (true, Some(1), 963_647));
    assert_eq!(runs(&server), [(1, 62)]);
}

/// The latest blocks a server gave are the ones its run to a mark holds,
/// or it lies about one of the two.
#[tokio::test]
async fn a_run_and_the_latest_blocks_must_agree() {
    use crate::chain::electrum::{reads, rpc::Connection};
    let _first = first_blocks().await;
    let server = early(&[]).await;
    let target = Target::new(format!("tcp://{}", server.address), None);
    let mut connection = Connection::open(&target, None).await.unwrap();
    for (latest, agree) in [(first(5), true), (first(6), false)] {
        forget_runs_below(FIRST_COUNT);
        let read = HashMap::from([(5, latest)]);
        let found = reads::headers_at(&mut connection, Network::Mainnet, vec![5], &read).await;
        match found {
            Ok(found) => assert!(agree && found[&5] == first(5)),
            Err(refused) => assert!(!agree && refused.is_false_proof(), "{refused}"),
        }
    }
}

/// A server still catching up has no header past its tip, short of the
/// mark or of the whole run: it is late, not a liar, and the payment
/// stays unconfirmed.
#[tokio::test]
async fn a_server_short_of_the_mark_is_late_and_no_liar() {
    let _first = first_blocks().await;
    for kind in KINDS {
        for missing in [31..63, 1..63] {
            forget_runs_below(FIRST_COUNT);
            let server = early(&[1, 63]).await;
            server.state.lock().unwrap().headers_missing = missing.clone();
            assert_eq!(
                confirmed(&server, kind).await.unwrap(),
                [63],
                "{kind:?}, {missing:?}"
            );
        }
    }
}
