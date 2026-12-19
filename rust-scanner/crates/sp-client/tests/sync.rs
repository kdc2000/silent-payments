//! Client-against-server sync tests.
//!
//! The real service WebSocket endpoint (`sp_service::ws`) is started on a
//! local port over an in-memory tweak index, and the real client
//! (`sp_client::ws_client::run_client`) syncs against it into a temporary coin
//! store. The tests pin down that the sync path never skips a block:
//!
//! - a wallet that already holds a coin still detects a later payment after
//!   reconnecting (the server holds compact filters for every block, as the
//!   real service does; the client must not screen blocks with them);
//! - the block at the server's `min_indexed_height` is scanned;
//! - a block whose live push never arrives is fetched before the next pushed
//!   block is scanned.
//!
//! A coin detected under a wrapper is stored only with CAT lineage (CHIP-0057
//! "Accepting a CAT Output"). The real endpoint reads puzzle reveals from a
//! Chia DB, which these tests do not have, so the CAT tests run against the
//! scripted server, which answers `get_puzzle_reveal` from the spends it is
//! given.

use std::collections::HashMap;
use std::future::Future;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chia_bls::{PublicKey, SecretKey};
use chia_protocol::{Coin, CoinSpend, Program};
use chia_puzzle_types::cat::CatArgs;
use chia_puzzles::CAT_PUZZLE;
use clvm_traits::ToClvm;
use clvm_utils::{tree_hash, CurriedProgram};
use clvmr::serde::{node_from_bytes, node_to_bytes};
use clvmr::Allocator;
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;

use sp_client::coin_store::{AssetBalance, CoinStore};
use sp_client::scanner::derive_onetime_sk_from_tweak;
use sp_client::ws_client::{
    run_client, run_client_with_backoff, Backoff, DEFAULT_MAX_SCAN_WORK,
};
use sp_common::{compute_input_hash, create_silent_payment_outputs, ScalarField, Wrapper};
use sp_service::config::{Network, ServiceConfig};
use sp_service::grouping::{group_spends, GroupedBlock, SpendGroup};
use sp_service::tweak_index::{build_gcs_filter, TweakIndex};
use sp_service::types::OutputCoin;
use sp_service::ws::messages::ServerMessage;
use sp_service::ws::{serve, AppState};

fn sk(seed: u8) -> SecretKey {
    SecretKey::from_seed(&[seed; 32])
}

/// The recipient wallet: scan secret key, spend secret key.
fn wallet() -> (SecretKey, SecretKey) {
    (sk(1), sk(2))
}

fn sha256(data: &str) -> [u8; 32] {
    Sha256::digest(data.as_bytes()).into()
}

/// A block containing one single-input silent payment to the wallet, plus an
/// unrelated output. Returns the block and the payment's coin ID.
fn payment_block(height: u32) -> (GroupedBlock, [u8; 32]) {
    payment_block_from(height, sha256(&format!("input-{height}")))
}

/// [`payment_block`] whose payment is made by the coin `input_coin_id`.
fn payment_block_from(height: u32, input_coin_id: [u8; 32]) -> (GroupedBlock, [u8; 32]) {
    let (scan_sk, spend_sk) = wallet();
    let sender = SecretKey::from_seed(&sha256(&format!("sender-{height}")));

    let a_sum = ScalarField::from_bytes_raw(sender.to_bytes());
    let payment_ph = create_silent_payment_outputs(
        &a_sum,
        &[&input_coin_id],
        &[(scan_sk.public_key(), spend_sk.public_key())],
    )
    .unwrap()[0]
        .1;

    let sender_pk = sender.public_key();
    let input_hash = compute_input_hash(&[&input_coin_id], &sender_pk);
    let mut tweak_point = sender_pk;
    tweak_point.scalar_multiply(input_hash.as_bytes());

    let payment_coin_id = sha256(&format!("payment-{height}"));
    let block = GroupedBlock {
        height,
        header_hash: sha256(&format!("header-{height}")).into(),
        groups: vec![SpendGroup {
            spend_indices: vec![0],
            a_sum: sender_pk,
            tweak_point: Some(tweak_point),
            coin_ids: vec![input_coin_id.into()],
            ..Default::default()
        }],
        outputs: vec![
            OutputCoin {
                puzzle_hash: payment_ph.into(),
                coin_id: payment_coin_id.into(),
                amount: 1000 + u64::from(height),
                parent_coin_id: input_coin_id.into(),
            },
            OutputCoin {
                puzzle_hash: sha256(&format!("change-ph-{height}")).into(),
                coin_id: sha256(&format!("change-{height}")).into(),
                amount: 5,
                parent_coin_id: input_coin_id.into(),
            },
        ],
        ..Default::default()
    };
    (block, payment_coin_id)
}

/// A `cat_v2` coin of `asset_id` (its inner puzzle is an atom made from
/// `seed`) as the service would give it to a client: the coin and its puzzle
/// reveal. A coin this coin creates has CAT lineage in that asset.
fn cat_parent_spend(seed: &str, asset_id: [u8; 32]) -> CoinSpend {
    let mut a = Allocator::new();
    let inner = a.new_atom(&sha256(seed)).unwrap();
    let cat_mod = node_from_bytes(&mut a, &CAT_PUZZLE).unwrap();
    let puzzle = CurriedProgram {
        program: cat_mod,
        args: CatArgs::new(asset_id.into(), inner),
    }
    .to_clvm(&mut a)
    .unwrap();
    let coin = Coin::new(
        sha256(&format!("{seed}-parent")).into(),
        tree_hash(&a, puzzle).into(),
        2_000,
    );
    CoinSpend::new(
        coin,
        Program::from(node_to_bytes(&a, puzzle).unwrap()),
        Program::from(vec![0x80]),
    )
}

/// A coin in a bare (not CAT) puzzle, with its puzzle reveal: a parent that
/// gives no CAT lineage.
fn xch_parent_spend(seed: &str) -> CoinSpend {
    let mut a = Allocator::new();
    let puzzle = a.new_atom(&sha256(seed)).unwrap();
    let coin = Coin::new(
        sha256(&format!("{seed}-parent")).into(),
        tree_hash(&a, puzzle).into(),
        2_000,
    );
    CoinSpend::new(
        coin,
        Program::from(node_to_bytes(&a, puzzle).unwrap()),
        Program::from(vec![0x80]),
    )
}

/// A block containing one single-input silent payment to the wallet under the
/// wrapper of `asset_id`, made by the coin of `parent`: the payment output's
/// puzzle hash is `wrap(W, p)` for the one-time puzzle hash `p`, its coin ID
/// is the ID of that coin, and the block's wrapper list is `[W]`. Returns the
/// block, the payment's coin ID and the bare one-time puzzle hash `p`.
///
/// Whether the output is a CAT payment depends on `parent`: it is one when
/// `parent` is a `cat_v2` spend of `asset_id`.
fn wrapped_payment_block(
    height: u32,
    asset_id: [u8; 32],
    parent: &CoinSpend,
) -> (GroupedBlock, [u8; 32], [u8; 32]) {
    let parent_id: [u8; 32] = parent.coin.coin_id().into();
    let (mut block, synthetic_coin_id) = payment_block_from(height, parent_id);
    let wrapper = Wrapper::cat(asset_id);
    let payment = block
        .outputs
        .iter_mut()
        .find(|o| <[u8; 32]>::try_from(o.coin_id.as_ref()).unwrap() == synthetic_coin_id)
        .unwrap();
    let payment_ph: [u8; 32] = payment.puzzle_hash.as_ref().try_into().unwrap();
    payment.puzzle_hash = wrapper.wrap(&payment_ph).into();
    payment.coin_id = Coin::new(parent_id.into(), payment.puzzle_hash, payment.amount).coin_id();
    let payment_coin_id: [u8; 32] = payment.coin_id.into();
    block.wrappers = vec![wrapper];
    block.groups[0].member_wrappers = vec![Some(wrapper)];
    (block, payment_coin_id, payment_ph)
}

/// [`wrapped_payment_block`] made by a `cat_v2` coin of `asset_id`: a CAT
/// payment. Also returns the spend of that coin, the payment's parent.
fn cat_payment_block(
    height: u32,
    asset_id: [u8; 32],
) -> (GroupedBlock, [u8; 32], [u8; 32], CoinSpend) {
    let parent = cat_parent_spend(&format!("cat-input-{height}"), asset_id);
    let (block, coin_id, bare_ph) = wrapped_payment_block(height, asset_id, &parent);
    (block, coin_id, bare_ph, parent)
}

/// The scripted server's answers to `get_puzzle_reveal`: for each of
/// `spends`, spent at `height`, the message the service sends for it.
fn reveals_at(height: u32, spends: &[CoinSpend]) -> HashMap<[u8; 32], ServerMessage> {
    spends
        .iter()
        .map(|spend| {
            let coin_id: [u8; 32] = spend.coin.coin_id().into();
            (coin_id, ServerMessage::puzzle_reveal_of(spends, &coin_id, height).unwrap())
        })
        .collect()
}

/// A block with no spends and no outputs.
fn empty_block(height: u32) -> GroupedBlock {
    GroupedBlock {
        height,
        header_hash: sha256(&format!("header-{height}")).into(),
        groups: vec![],
        outputs: vec![],
        ..Default::default()
    }
}

/// Index a block the way the service does: tweak data plus a compact filter
/// over the block's output puzzle hashes.
fn index_block(index: &mut TweakIndex, block: &GroupedBlock) {
    index.store_block(block).unwrap();
    let puzzle_hashes: Vec<[u8; 32]> = block
        .outputs
        .iter()
        .map(|o| o.puzzle_hash.as_ref().try_into().unwrap())
        .collect();
    if !puzzle_hashes.is_empty() {
        let header_hash: [u8; 32] = block.header_hash.as_ref().try_into().unwrap();
        index
            .store_block_filter(
                block.height,
                &header_hash,
                &build_gcs_filter(&header_hash, &puzzle_hashes),
            )
            .unwrap();
    }
}

/// The live push the service broadcasts for an indexed block.
fn live_push(block: &GroupedBlock) -> ServerMessage {
    let tweaks: Vec<Vec<u8>> = block
        .groups
        .iter()
        .filter_map(|g| g.tweak_point.map(|t| t.to_bytes().to_vec()))
        .collect();
    ServerMessage::from_block_tweaks(block.height, &tweaks, &block.outputs, &block.wrappers)
}

/// Start the real WebSocket service over `index`. Returns its URL and state.
async fn start_server(index: TweakIndex) -> (String, Arc<AppState>) {
    let (block_tx, _) = broadcast::channel::<ServerMessage>(64);
    let config = ServiceConfig {
        network: Network::Testnet11,
        chia_db_path: std::path::PathBuf::from("/dev/null"),
        rpc_url: "https://localhost:8555".to_string(),
        rpc_cert_path: std::path::PathBuf::from("/dev/null"),
        rpc_key_path: std::path::PathBuf::from("/dev/null"),
        ws_bind: sp_service::config::DEFAULT_WS_BIND,
        ws_port: 0,
        index_db_path: std::path::PathBuf::from("/dev/null"),
        poll_interval_secs: 5,
        prune_interval_secs: 3600,
        start_height: None,
    };
    let state = Arc::new(AppState {
        tweak_index: Mutex::new(index),
        block_tx,
        tip_height: AtomicU32::new(0),
        config,
        chia_db: None,
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_state = state.clone();
    tokio::spawn(async move {
        serve(listener, server_state).await.unwrap();
    });
    (format!("ws://{addr}/ws"), state)
}

/// Run the client against `url` while `driver` runs, and stop the client when
/// the driver finishes. The client is given the scan secret key and the spend
/// PUBLIC key only. Panics if the driver takes longer than 20 seconds.
async fn with_client<F: Future>(url: &str, store: &CoinStore, driver: F) -> F::Output {
    with_client_budget(url, store, DEFAULT_MAX_SCAN_WORK, driver).await
}

/// [`with_client`] with the scan-work budget `max_scan_work`.
async fn with_client_budget<F: Future>(
    url: &str,
    store: &CoinStore,
    max_scan_work: NonZeroU64,
    driver: F,
) -> F::Output {
    let (scan_sk, spend_sk) = wallet();
    let spend_pk: PublicKey = spend_sk.public_key();
    tokio::select! {
        _ = run_client(url, store, &scan_sk, &spend_pk, 0, max_scan_work) => {
            unreachable!("run_client never returns")
        }
        out = tokio::time::timeout(Duration::from_secs(20), driver) => {
            out.expect("client did not reach the expected state in time")
        }
    }
}

/// Wait until `condition` holds, polling while the client runs.
async fn wait_until(condition: impl Fn() -> bool) {
    while !condition() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// One client session: connect, sync, and stop once `last_scanned_height`
/// has reached `height`.
async fn sync_to_height(url: &str, store: &CoinStore, height: u32) {
    with_client(url, store, wait_until(|| store.get_last_scanned_height().unwrap() >= height)).await;
}

fn detected_coin_ids(store: &CoinStore) -> Vec<[u8; 32]> {
    store
        .list_detected_coins()
        .unwrap()
        .iter()
        .map(|c| c.coin_id)
        .collect()
}

fn open_store() -> (tempfile::NamedTempFile, CoinStore) {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let store = CoinStore::open(tmp.path()).unwrap();
    (tmp, store)
}

#[tokio::test]
async fn wallet_holding_a_coin_still_detects_a_later_payment_after_reconnect() {
    // Server: empty block 5, payment #1 in block 10. Filters exist for every
    // block with outputs.
    let mut index = TweakIndex::open_in_memory().unwrap();
    index_block(&mut index, &empty_block(5));
    let (block_10, coin_10) = payment_block(10);
    index_block(&mut index, &block_10);
    let (url, state) = start_server(index).await;

    // Session 1: the wallet syncs to height 10 and now holds one unspent coin.
    let (_tmp, store) = open_store();
    sync_to_height(&url, &store, 10).await;
    assert_eq!(detected_coin_ids(&store), vec![coin_10]);
    assert_eq!(store.get_unspent_coin_ids().unwrap(), vec![coin_10]);

    // While the client is offline, the server indexes more blocks; block 20
    // pays the wallet again. Its one-time puzzle hash is new, so no compact
    // filter matches anything the wallet already knows.
    let (block_20, coin_20) = payment_block(20);
    {
        let mut index = state.tweak_index.lock().unwrap();
        for height in 11..20 {
            index_block(&mut index, &empty_block(height));
        }
        index_block(&mut index, &block_20);
        index_block(&mut index, &empty_block(21));
    }

    // Session 2: reconnect. Catch-up covers 11..=21 and must scan block 20.
    sync_to_height(&url, &store, 21).await;
    assert_eq!(
        detected_coin_ids(&store),
        vec![coin_10, coin_20],
        "the later payment must be detected by a wallet that already holds a coin"
    );
    assert_eq!(store.get_last_scanned_height().unwrap(), 21);

    // What was stored is enough for a signer holding the spend secret key.
    let (_, spend_sk) = wallet();
    for coin in store.list_detected_coins().unwrap() {
        derive_onetime_sk_from_tweak(
            &spend_sk,
            &ScalarField::from_bytes_raw(coin.tweak),
            &coin.puzzle_hash,
        )
        .unwrap();
    }
}

#[tokio::test]
async fn block_at_min_indexed_height_is_scanned() {
    // The server's index starts at height 100, and that very block pays the
    // wallet. A fresh wallet (last scanned height 0) must scan it.
    let mut index = TweakIndex::open_in_memory().unwrap();
    let (block_100, coin_100) = payment_block(100);
    index_block(&mut index, &block_100);
    index_block(&mut index, &empty_block(101));
    assert_eq!(index.get_min_indexed_height().unwrap(), Some(100));
    let (url, _state) = start_server(index).await;

    let (_tmp, store) = open_store();
    sync_to_height(&url, &store, 101).await;
    assert_eq!(detected_coin_ids(&store), vec![coin_100]);
}

#[tokio::test]
async fn only_indexed_block_at_min_height_is_scanned() {
    // Index holds a single block: min_indexed_height == indexed_height.
    let mut index = TweakIndex::open_in_memory().unwrap();
    let (block_100, coin_100) = payment_block(100);
    index_block(&mut index, &block_100);
    let (url, _state) = start_server(index).await;

    let (_tmp, store) = open_store();
    sync_to_height(&url, &store, 100).await;
    assert_eq!(detected_coin_ids(&store), vec![coin_100]);
}

#[tokio::test]
async fn wallet_already_past_min_indexed_height_is_not_moved() {
    // The wallet has scanned up to 150; the index starts at 100. Catch-up
    // resumes at 151: block 120 is not rescanned, block 160 is scanned.
    let mut index = TweakIndex::open_in_memory().unwrap();
    index_block(&mut index, &empty_block(100));
    let (block_120, _coin_120) = payment_block(120);
    index_block(&mut index, &block_120);
    let (block_160, coin_160) = payment_block(160);
    index_block(&mut index, &block_160);
    let (url, _state) = start_server(index).await;

    let (_tmp, store) = open_store();
    store.update_last_scanned_height(150).unwrap();
    sync_to_height(&url, &store, 160).await;
    assert_eq!(detected_coin_ids(&store), vec![coin_160]);
}

#[tokio::test]
async fn block_whose_live_push_was_missed_is_fetched_before_later_blocks() {
    let mut index = TweakIndex::open_in_memory().unwrap();
    index_block(&mut index, &empty_block(5));
    let (block_10, coin_10) = payment_block(10);
    index_block(&mut index, &block_10);
    let (url, state) = start_server(index).await;

    let (_tmp, store) = open_store();
    with_client(&url, &store, async {
        // Catch-up to 10, then the client subscribes.
        wait_until(|| store.get_last_scanned_height().unwrap() >= 10).await;
        wait_until(|| state.block_tx.receiver_count() >= 1).await;
        // Give the Subscribe request time to be handled by the server.
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The server indexes block 11 (a payment) and block 12, but only the
        // push for block 12 reaches the client.
        let (block_11, coin_11) = payment_block(11);
        let block_12 = empty_block(12);
        {
            let mut index = state.tweak_index.lock().unwrap();
            index_block(&mut index, &block_11);
            index_block(&mut index, &block_12);
        }
        state.block_tx.send(live_push(&block_12)).unwrap();

        wait_until(|| store.get_last_scanned_height().unwrap() >= 12).await;
        assert_eq!(
            detected_coin_ids(&store),
            vec![coin_10, coin_11],
            "block 11 must be scanned although its push never arrived"
        );

        // A normal push for the next block is processed as usual.
        let (block_13, coin_13) = payment_block(13);
        index_block(&mut state.tweak_index.lock().unwrap(), &block_13);
        state.block_tx.send(live_push(&block_13)).unwrap();
        wait_until(|| store.get_last_scanned_height().unwrap() >= 13).await;
        assert_eq!(detected_coin_ids(&store), vec![coin_10, coin_11, coin_13]);
    })
    .await;
}

/// A scripted stand-in for the service that never pushes a block and that
/// "indexes" `late_blocks` at the moment the client subscribes — after the
/// client has learned the indexed height and finished catch-up. It speaks the
/// same JSON messages as the real endpoint.
async fn start_scripted_server(blocks: Vec<GroupedBlock>, late_blocks: Vec<GroupedBlock>) -> String {
    start_scripted_server_with(blocks, late_blocks, true).await.0
}

/// [`start_scripted_server`], serving one connection. With
/// `send_wrappers == false` it speaks like a service built before wrapper
/// lists: every `block_data` message lacks the `wrappers` key. The returned
/// flag is set once the client has closed the connection.
async fn start_scripted_server_with(
    blocks: Vec<GroupedBlock>,
    late_blocks: Vec<GroupedBlock>,
    send_wrappers: bool,
) -> (String, Arc<AtomicBool>) {
    start_script(Script {
        blocks,
        late_blocks,
        omit_wrappers: !send_wrappers,
        ..Default::default()
    })
    .await
}

/// What a scripted server serves on its one connection.
#[derive(Clone, Default)]
struct Script {
    /// The blocks it holds from the start.
    blocks: Vec<GroupedBlock>,
    /// Blocks that become visible when the client subscribes.
    late_blocks: Vec<GroupedBlock>,
    /// Speak like a service built before wrapper lists.
    omit_wrappers: bool,
    /// Its answers to `get_puzzle_reveal`, by the coin asked for. A coin
    /// without an entry gets an error, as from a service without a Chia DB.
    reveals: HashMap<[u8; 32], ServerMessage>,
    /// Blocks pushed, unasked, right after the subscription is acknowledged.
    pushed_after_subscribe: Vec<GroupedBlock>,
    /// Blocks pushed, unasked, just before the first puzzle reveal is sent.
    pushed_before_first_reveal: Vec<GroupedBlock>,
}

/// Serve `script` on one connection. Returns the URL and a flag that is set
/// once the client has closed the connection.
async fn start_script(script: Script) -> (String, Arc<AtomicBool>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let closed = Arc::new(AtomicBool::new(false));
    let closed_flag = closed.clone();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _set_closed_on_exit = SetOnDrop(closed_flag);
        serve_scripted_connection(tcp, script).await;
    });
    (format!("ws://{addr}/ws"), closed)
}

/// Answer one connection as [`Script`] describes, until the client closes it
/// (or it fails).
async fn serve_scripted_connection(tcp: tokio::net::TcpStream, script: Script) {
    use futures_util::{SinkExt, StreamExt};
    use sp_service::ws::messages::ClientMessage;
    use tokio_tungstenite::tungstenite::Message;

    let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else { return };
    let mut visible = script.blocks;
    let mut late = script.late_blocks;
    let mut pushed_after_subscribe = script.pushed_after_subscribe;
    let mut pushed_before_first_reveal = script.pushed_before_first_reveal;
    while let Some(Ok(msg)) = ws.next().await {
        let Ok(text) = msg.into_text() else { continue };
        let Ok(request) = serde_json::from_str::<ClientMessage>(&text) else { continue };
        let chain_info = |visible: &[GroupedBlock]| ServerMessage::ChainInfo {
            network: "testnet11".to_string(),
            tip_height: visible.iter().map(|b| b.height).max().unwrap_or(0),
            indexed_height: visible.iter().map(|b| b.height).max().unwrap_or(0),
            min_indexed_height: visible.iter().map(|b| b.height).min(),
        };
        let replies: Vec<ServerMessage> = match request {
            ClientMessage::GetChainInfo => vec![chain_info(&visible)],
            ClientMessage::GetBlockRange { start, end } => visible
                .iter()
                .filter(|b| b.height >= start && b.height <= end)
                .map(live_push)
                .collect(),
            ClientMessage::Subscribe => {
                visible.append(&mut late);
                let mut replies = vec![chain_info(&visible)];
                replies.extend(pushed_after_subscribe.iter().map(live_push));
                visible.append(&mut pushed_after_subscribe);
                replies
            }
            ClientMessage::GetPuzzleReveal { coin_id, .. } => {
                let mut replies: Vec<ServerMessage> =
                    pushed_before_first_reveal.iter().map(live_push).collect();
                visible.append(&mut pushed_before_first_reveal);
                let asked: Option<[u8; 32]> =
                    hex::decode(&coin_id).ok().and_then(|b| b.try_into().ok());
                replies.push(asked.and_then(|id| script.reveals.get(&id).cloned()).unwrap_or(
                    ServerMessage::Error {
                        message: format!("puzzle reveal of coin {coin_id}: not available"),
                    },
                ));
                replies
            }
            _ => vec![ServerMessage::Error {
                message: "not available".to_string(),
            }],
        };
        for reply in replies {
            let mut json = serde_json::to_value(&reply).unwrap();
            if script.omit_wrappers && json["type"] == "block_data" {
                json.as_object_mut().unwrap().remove("wrappers");
            }
            if ws.send(Message::Text(json.to_string().into())).await.is_err() {
                return;
            }
        }
    }
}

/// How a [`start_counting_server`] answers each connection.
#[derive(Clone)]
enum Answer {
    /// Serve these blocks like a service built before wrapper lists, so the
    /// client refuses the first block it is sent.
    WithoutWrapperLists(Vec<GroupedBlock>),
    /// Complete the WebSocket handshake, then close the connection.
    HangUp,
}

/// A stand-in for the service that accepts any number of connections and
/// records the moment each one is accepted. Returns its URL and the record.
async fn start_counting_server(answer: Answer) -> (String, Arc<Mutex<Vec<Instant>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(Mutex::new(Vec::new()));
    let record = accepted.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            record.lock().unwrap().push(Instant::now());
            let answer = answer.clone();
            tokio::spawn(async move {
                match answer {
                    Answer::WithoutWrapperLists(blocks) => {
                        let script = Script { blocks, omit_wrappers: true, ..Default::default() };
                        serve_scripted_connection(tcp, script).await
                    }
                    Answer::HangUp => {
                        if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                            let _ = ws.close(None).await;
                        }
                    }
                }
            });
        }
    });
    (format!("ws://{addr}/ws"), accepted)
}

/// Run the client against `url` with `backoff` for `duration`, then stop it.
/// Returns the gaps between the connections the server accepted.
async fn connection_gaps(
    url: &str,
    accepted: &Mutex<Vec<Instant>>,
    store: &CoinStore,
    backoff: Backoff,
    duration: Duration,
) -> Vec<Duration> {
    let (scan_sk, spend_sk) = wallet();
    let spend_pk: PublicKey = spend_sk.public_key();
    tokio::select! {
        _ = run_client_with_backoff(
            url,
            store,
            &scan_sk,
            &spend_pk,
            0,
            DEFAULT_MAX_SCAN_WORK,
            backoff,
        ) => {
            unreachable!("run_client_with_backoff never returns")
        }
        _ = tokio::time::sleep(duration) => {}
    }
    let accepted = accepted.lock().unwrap();
    accepted.windows(2).map(|w| w[1] - w[0]).collect()
}

/// Sets the flag when dropped.
struct SetOnDrop(Arc<AtomicBool>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn blocks_indexed_between_catch_up_and_subscribe_are_scanned() {
    // The client learns the indexed height (10) first and subscribes later.
    // Blocks 11 and 12 are indexed in between: they are not in the catch-up
    // range and are never pushed. The Subscribe acknowledgment reports indexed
    // height 12, and the client must fetch 11..=12 on its own.
    let (block_10, coin_10) = payment_block(10);
    let (block_11, coin_11) = payment_block(11);
    let url = start_scripted_server(
        vec![empty_block(5), block_10],
        vec![block_11, empty_block(12)],
    )
    .await;

    let (_tmp, store) = open_store();
    sync_to_height(&url, &store, 12).await;
    assert_eq!(detected_coin_ids(&store), vec![coin_10, coin_11]);
}

#[tokio::test]
async fn test_cat_payment_is_detected_through_the_served_wrapper_list() {
    // One CAT payment: the server sends the block's wrapper list beside the
    // tweak points, the client scans every output bare and under it, asks
    // for the puzzle reveal of the payment's parent, and stores the coin
    // because that parent is a cat_v2 spend of the asset.
    let asset_id = sha256("asset-under-test");
    let (block_10, coin_10, bare_ph, parent) = cat_payment_block(10, asset_id);
    let (url, _closed) = start_script(Script {
        blocks: vec![empty_block(5), block_10, empty_block(11)],
        reveals: reveals_at(10, &[parent]),
        ..Default::default()
    })
    .await;

    let (_tmp, store) = open_store();
    sync_to_height(&url, &store, 11).await;

    let coins = store.list_detected_coins().unwrap();
    assert_eq!(
        coins.iter().map(|c| c.coin_id).collect::<Vec<_>>(),
        vec![coin_10],
        "the CAT payment is the only detection"
    );
    let coin = &coins[0];
    // The stored puzzle hash is the bare one-time puzzle hash, not wrap(W, p).
    assert_eq!(coin.puzzle_hash, bare_ph);
    assert_ne!(coin.puzzle_hash, Wrapper::cat(asset_id).wrap(&bare_ph));
    assert_eq!(coin.amount, 1010);
    // The coin is recorded with its asset, and its own puzzle hash follows.
    assert_eq!(coin.wrapper, Some(Wrapper::cat(asset_id)));
    assert_eq!(
        sp_common::wrap(coin.wrapper.as_ref(), &coin.puzzle_hash),
        Wrapper::cat(asset_id).wrap(&bare_ph)
    );

    // The stored tweak gives the one-time key for the bare puzzle hash,
    // exactly as for an XCH coin.
    let (_, spend_sk) = wallet();
    derive_onetime_sk_from_tweak(
        &spend_sk,
        &ScalarField::from_bytes_raw(coin.tweak),
        &coin.puzzle_hash,
    )
    .unwrap();

    // The CAT amount is reported on its own line, never as XCH.
    assert_eq!(
        store.get_balance_by_asset().unwrap(),
        vec![
            AssetBalance { asset_id: None, unspent: 0, spent: 0 },
            AssetBalance { asset_id: Some(asset_id), unspent: 1010, spent: 0 },
        ]
    );
    assert_eq!(store.get_balance().unwrap(), (0, 0));
}

#[tokio::test]
async fn block_data_without_a_wrapper_list_is_refused_and_records_no_progress() {
    // A service built before wrapper lists: its block_data messages have no
    // `wrappers` key. The client cannot tell such a block from one with no
    // CAT spend, so it must refuse to scan it and must not move
    // `last_scanned_height` (the one-time rescan after the coin-store
    // migration would otherwise be used up without finding a CAT payment).
    // Its index starts at 5, so not even the jump to the server's first
    // block may be recorded.
    let (block_10, _coin_10) = payment_block(10);
    let (url, closed) =
        start_scripted_server_with(vec![empty_block(5), block_10], vec![], false).await;

    let (_tmp, store) = open_store();
    with_client(
        &url,
        &store,
        wait_until(|| {
            closed.load(Ordering::SeqCst) || store.get_last_scanned_height().unwrap() > 0
        }),
    )
    .await;
    assert_eq!(
        store.get_last_scanned_height().unwrap(),
        0,
        "no progress is recorded from a server that sends no wrapper lists"
    );
    assert!(detected_coin_ids(&store).is_empty(), "nothing is scanned");
    assert!(closed.load(Ordering::SeqCst), "the client drops the connection");
}

/// Block 10 with one CAT payment to the wallet and three distinct wrappers
/// in its wrapper list (the payment is under the first). Returns the block
/// and the payment's coin ID.
fn cat_payment_block_with_three_wrappers() -> (GroupedBlock, [u8; 32], CoinSpend) {
    let (mut block, coin, _bare_ph, parent) = cat_payment_block(10, [0xca; 32]);
    block.wrappers.extend([Wrapper::cat([0x01; 32]), Wrapper::cat([0x02; 32])]);
    (block, coin, parent)
}

#[tokio::test]
async fn block_over_the_scan_work_budget_is_refused_and_records_no_progress() {
    // The client runs with max_labels 0, so its label map is {m = 0}: at each
    // k it tries the unlabeled candidate, then the change label. Block 10
    // holds one tweak point and three distinct wrappers, so each candidate
    // costs 1 + 3 = 4 units. The payment matches at k = 0 (4 units) and k = 1
    // tries both candidates (8 units) and ends the scan: 12 units.
    //
    // Session 1, budget 11: the block is refused, the connection dropped,
    // and no progress is recorded.
    let (block_10, _coin_10, _parent) = cat_payment_block_with_three_wrappers();
    let (url, closed) =
        start_scripted_server_with(vec![empty_block(5), block_10], vec![], true).await;
    let (_tmp, store) = open_store();
    with_client_budget(
        &url,
        &store,
        NonZeroU64::new(11).unwrap(),
        wait_until(|| {
            closed.load(Ordering::SeqCst) || store.get_last_scanned_height().unwrap() > 0
        }),
    )
    .await;
    assert_eq!(
        store.get_last_scanned_height().unwrap(),
        0,
        "no progress is recorded from a block over the scan-work budget"
    );
    assert!(detected_coin_ids(&store).is_empty(), "nothing is scanned");
    assert!(closed.load(Ordering::SeqCst), "the client drops the connection");

    // Session 2, budget 12, a fresh server and store with the same block: it
    // is scanned and the payment detected. Only the budget differs between
    // the sessions, so the refusal above is the budget's.
    let (block_10, coin_10, parent) = cat_payment_block_with_three_wrappers();
    let (url, _closed) = start_script(Script {
        blocks: vec![empty_block(5), block_10],
        reveals: reveals_at(10, &[parent]),
        ..Default::default()
    })
    .await;
    let (_tmp, store) = open_store();
    with_client_budget(
        &url,
        &store,
        NonZeroU64::new(12).unwrap(),
        wait_until(|| store.get_last_scanned_height().unwrap() >= 10),
    )
    .await;
    assert_eq!(detected_coin_ids(&store), vec![coin_10]);
}

/// Block `height` with `n` silent payments to the wallet from one spend
/// group, so they match at k = 0..n-1, and no wrappers. A server that knows
/// the wallet's (public) address can fabricate such a block. Returns the
/// block and the payments' coin IDs, sorted.
fn many_payments_block(height: u32, n: usize) -> (GroupedBlock, Vec<[u8; 32]>) {
    let (scan_sk, spend_sk) = wallet();
    let sender = SecretKey::from_seed(&sha256(&format!("many-sender-{height}")));
    let input_coin_id = sha256(&format!("many-input-{height}"));
    let payment_phs = create_silent_payment_outputs(
        &ScalarField::from_bytes_raw(sender.to_bytes()),
        &[&input_coin_id],
        &vec![(scan_sk.public_key(), spend_sk.public_key()); n],
    )
    .unwrap();
    let sender_pk = sender.public_key();
    let input_hash = compute_input_hash(&[&input_coin_id], &sender_pk);
    let mut tweak_point = sender_pk;
    tweak_point.scalar_multiply(input_hash.as_bytes());

    let mut coin_ids = Vec::new();
    let outputs = payment_phs
        .iter()
        .enumerate()
        .map(|(i, (_, ph))| {
            let coin_id = sha256(&format!("many-payment-{height}-{i}"));
            coin_ids.push(coin_id);
            OutputCoin {
                puzzle_hash: (*ph).into(),
                coin_id: coin_id.into(),
                amount: 1,
                parent_coin_id: input_coin_id.into(),
            }
        })
        .collect();
    coin_ids.sort();
    let block = GroupedBlock {
        height,
        header_hash: sha256(&format!("header-{height}")).into(),
        groups: vec![SpendGroup {
            spend_indices: vec![0],
            a_sum: sender_pk,
            tweak_point: Some(tweak_point),
            coin_ids: vec![input_coin_id.into()],
            ..Default::default()
        }],
        outputs,
        ..Default::default()
    };
    (block, coin_ids)
}

#[tokio::test]
async fn block_matching_at_many_k_runs_out_of_the_scan_work_budget() {
    // Block 10 pays the wallet 20 times from one group and has no wrappers,
    // so each candidate costs one unit. k = 0..19 match the unlabeled
    // candidate (20 units); k = 20 tries it and the change label (2 units):
    // 22 units. Counting only k = 0, or only wrap hashes, would put this
    // block at 2 units or none.
    //
    // Session 1, budget 21: the scan runs out of the budget at k = 20, the
    // block is refused, nothing is stored and no progress is recorded.
    let (block_10, _coins) = many_payments_block(10, 20);
    let (url, closed) =
        start_scripted_server_with(vec![empty_block(5), block_10], vec![], true).await;
    let (_tmp, store) = open_store();
    with_client_budget(
        &url,
        &store,
        NonZeroU64::new(21).unwrap(),
        wait_until(|| {
            closed.load(Ordering::SeqCst) || store.get_last_scanned_height().unwrap() > 0
        }),
    )
    .await;
    assert_eq!(
        store.get_last_scanned_height().unwrap(),
        0,
        "no progress is recorded from a block whose scan runs out of the budget"
    );
    assert!(detected_coin_ids(&store).is_empty(), "nothing is stored");
    assert!(closed.load(Ordering::SeqCst), "the client drops the connection");

    // Session 2, budget 22, a fresh server and store with the same block:
    // all 20 payments are detected.
    let (block_10, coins) = many_payments_block(10, 20);
    let (url, _closed) =
        start_scripted_server_with(vec![empty_block(5), block_10], vec![], true).await;
    let (_tmp, store) = open_store();
    with_client_budget(
        &url,
        &store,
        NonZeroU64::new(22).unwrap(),
        wait_until(|| store.get_last_scanned_height().unwrap() >= 10),
    )
    .await;
    let mut detected = detected_coin_ids(&store);
    detected.sort();
    assert_eq!(detected, coins);
}

#[tokio::test]
async fn refused_server_is_retried_at_most_once_per_backoff_interval() {
    // A service built before wrapper lists accepts every connection, and the
    // client refuses the first block it serves. Reconnecting cannot change
    // that, so after each refusal the client waits the longest delay; it
    // must not reconnect at the initial delay because the connection opened.
    let backoff = Backoff {
        initial: Duration::from_millis(10),
        max: Duration::from_millis(250),
    };
    let (block_10, _coin_10) = payment_block(10);
    let (url, accepted) =
        start_counting_server(Answer::WithoutWrapperLists(vec![empty_block(5), block_10])).await;

    let (_tmp, store) = open_store();
    let gaps = connection_gaps(&url, &accepted, &store, backoff, Duration::from_millis(1200)).await;
    assert!(!gaps.is_empty(), "the client keeps retrying");
    for (i, gap) in gaps.iter().enumerate() {
        assert!(
            *gap >= backoff.max,
            "reconnect {} came {gap:?} after the previous one, less than {:?} (all gaps: {gaps:?})",
            i + 1,
            backoff.max
        );
    }
    assert_eq!(store.get_last_scanned_height().unwrap(), 0, "nothing is recorded");
}

#[tokio::test]
async fn backoff_grows_while_sessions_make_no_progress() {
    // A server that accepts the connection and closes it at once. Opening
    // the connection is not progress, so the delay keeps doubling.
    let backoff = Backoff {
        initial: Duration::from_millis(10),
        max: Duration::from_millis(160),
    };
    let (url, accepted) = start_counting_server(Answer::HangUp).await;

    let (_tmp, store) = open_store();
    let gaps = connection_gaps(&url, &accepted, &store, backoff, Duration::from_millis(1000)).await;
    assert!(gaps.len() >= 5, "the client keeps retrying: {gaps:?}");
    for (i, gap) in gaps.iter().enumerate() {
        let expected = backoff.initial.saturating_mul(1 << i.min(16)).min(backoff.max);
        assert!(
            *gap >= expected,
            "reconnect {} came {gap:?} after the previous one, less than {expected:?} (all gaps: {gaps:?})",
            i + 1
        );
    }
}

#[tokio::test]
async fn zero_backoff_delays_do_not_reconnect_in_a_tight_loop() {
    // `Backoff` is public with public fields. A zero delay never grows by
    // doubling, and every delay is capped at `max`, so a zero `initial` or a
    // zero `max` would reconnect to a failing server with no delay at all.
    // The client raises both to `Backoff::MIN_DELAY`.
    for backoff in [
        Backoff { initial: Duration::ZERO, max: Duration::ZERO },
        Backoff { initial: Duration::from_millis(10), max: Duration::ZERO },
        Backoff { initial: Duration::ZERO, max: Duration::from_millis(40) },
    ] {
        let (url, accepted) = start_counting_server(Answer::HangUp).await;
        let (_tmp, store) = open_store();
        let gaps =
            connection_gaps(&url, &accepted, &store, backoff, Duration::from_millis(300)).await;
        assert!(gaps.len() >= 2, "the client keeps retrying with {backoff:?}: {gaps:?}");
        assert!(
            gaps.len() <= 30,
            "{} reconnects in 300 ms with {backoff:?}, more than one per {:?}",
            gaps.len(),
            Backoff::MIN_DELAY
        );
        for (i, gap) in gaps.iter().enumerate() {
            assert!(
                *gap >= Backoff::MIN_DELAY,
                "with {backoff:?}, reconnect {} came {gap:?} after the previous one, less than \
                 {:?} (all gaps: {gaps:?})",
                i + 1,
                Backoff::MIN_DELAY
            );
        }
    }
}

#[tokio::test]
async fn backoff_initial_above_max_never_waits_less_than_initial() {
    // An `initial` above `max` raises `max` to `initial`: the delay neither
    // exceeds the maximum nor drops below the initial delay afterwards.
    let backoff = Backoff {
        initial: Duration::from_millis(200),
        max: Duration::from_millis(50),
    };
    let (url, accepted) = start_counting_server(Answer::HangUp).await;
    let (_tmp, store) = open_store();
    let gaps = connection_gaps(&url, &accepted, &store, backoff, Duration::from_millis(700)).await;
    assert!(gaps.len() >= 2, "the client keeps retrying: {gaps:?}");
    for (i, gap) in gaps.iter().enumerate() {
        assert!(
            *gap >= backoff.initial,
            "reconnect {} came {gap:?} after the previous one, less than {:?} (all gaps: {gaps:?})",
            i + 1,
            backoff.initial
        );
    }
}

#[tokio::test]
async fn block_data_with_an_empty_wrapper_list_is_scanned() {
    // `"wrappers": []` is a block with no CAT spend: scanned as usual.
    let (block_10, coin_10) = payment_block(10);
    assert!(
        serde_json::to_string(&live_push(&block_10)).unwrap().contains(r#""wrappers":[]"#),
        "the block is served with an explicitly empty wrapper list"
    );
    let (url, _closed) =
        start_scripted_server_with(vec![empty_block(5), block_10], vec![], true).await;

    let (_tmp, store) = open_store();
    sync_to_height(&url, &store, 10).await;
    assert_eq!(detected_coin_ids(&store), vec![coin_10]);
}

// -------------------------------------------------------------------------
// Accepting a CAT output: the lineage check
// -------------------------------------------------------------------------

/// The recipient of the block vector file (`pure-python/block_vectors.json`):
/// its scan secret key and spend PUBLIC key, and the `counterfeit_cat_output`
/// block's coin spends.
fn counterfeit_vector() -> (SecretKey, PublicKey, Vec<CoinSpend>, serde_json::Value) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../pure-python/block_vectors.json");
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let vector = file["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "counterfeit_cat_output")
        .expect("the counterfeit_cat_output vector")
        .clone();
    let bytes = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
    let h32 = |v: &serde_json::Value| <[u8; 32]>::try_from(bytes(v)).unwrap();
    let scan_sk = SecretKey::from_bytes(&h32(&vector["recipient"]["scan_sk"])).unwrap();
    let spend_pk =
        PublicKey::from_bytes(&bytes(&vector["recipient"]["spend_pk"]).try_into().unwrap()).unwrap();
    let spends = vector["removals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            CoinSpend::new(
                Coin::new(
                    h32(&r["coin"]["parent_coin_info"]).into(),
                    h32(&r["coin"]["puzzle_hash"]).into(),
                    r["coin"]["amount"].as_u64().unwrap(),
                ),
                Program::from(bytes(&r["puzzle_reveal"])),
                Program::from(bytes(&r["solution"])),
            )
        })
        .collect();
    (scan_sk, spend_pk, spends, vector)
}

#[tokio::test]
async fn counterfeit_cat_output_is_matched_and_not_stored() {
    // The block of the block vector file's counterfeit_cat_output, grouped
    // as the service groups it and served at height 10. A CAT coin pays the
    // recipient a CAT output; an XCH coin creates a coin with puzzle hash
    // wrap(W, h) at k = 0 and an XCH output at k = 1. The client stores the
    // CAT output and the XCH output, and not the counterfeit: the scan went
    // on past it to k = 1, and its parent is not a CAT spend.
    let (scan_sk, spend_pk, spends, vector) = counterfeit_vector();
    let block_10 = group_spends(10, sha256("header-10").into(), &spends);
    let (url, _closed) = start_script(Script {
        blocks: vec![empty_block(5), block_10, empty_block(11)],
        reveals: reveals_at(10, &spends),
        ..Default::default()
    })
    .await;

    let (_tmp, store) = open_store();
    tokio::select! {
        _ = run_client(&url, &store, &scan_sk, &spend_pk, 1, DEFAULT_MAX_SCAN_WORK) => unreachable!(),
        out = tokio::time::timeout(
            Duration::from_secs(20),
            wait_until(|| store.get_last_scanned_height().unwrap() >= 11),
        ) => out.expect("client did not sync in time"),
    }

    let detections = vector["expected"]["detections"].as_array().unwrap();
    let id = |n: usize| -> [u8; 32] {
        hex::decode(detections[n]["coin_id"].as_str().unwrap()).unwrap().try_into().unwrap()
    };
    let (genuine, counterfeit, xch) = (id(0), id(1), id(2));
    assert_eq!(
        vector["expected"]["not_accepted"][0]["coin_id"],
        detections[1]["coin_id"],
        "the file's counterfeit is its second detection"
    );

    let coins = store.list_detected_coins().unwrap();
    let mut stored: Vec<([u8; 32], u32, bool)> =
        coins.iter().map(|c| (c.coin_id, c.k, c.wrapper.is_some())).collect();
    stored.sort();
    let mut expected = vec![(genuine, 0, true), (xch, 1, false)];
    expected.sort();
    assert_eq!(stored, expected, "the CAT output and the XCH output at k = 1");
    assert!(coins.iter().all(|c| c.coin_id != counterfeit), "the counterfeit is not stored");
}

#[tokio::test]
async fn wrapped_coin_created_by_a_coin_that_is_not_a_cat_is_not_stored() {
    // Block 10: a coin in a bare puzzle creates a coin with puzzle hash
    // wrap(W, p) for the wallet's one-time puzzle hash p. Block 11: an XCH
    // payment. The client scans both, stores the XCH payment, and records
    // progress: a counterfeit is not a reason to stop.
    let asset_id = sha256("asset-under-test");
    let parent = xch_parent_spend("not-a-cat");
    let (block_10, counterfeit, _bare_ph) = wrapped_payment_block(10, asset_id, &parent);
    let (block_11, coin_11) = payment_block(11);
    let (url, _closed) = start_script(Script {
        blocks: vec![empty_block(5), block_10, block_11],
        reveals: reveals_at(10, &[parent]),
        ..Default::default()
    })
    .await;

    let (_tmp, store) = open_store();
    sync_to_height(&url, &store, 11).await;
    assert_eq!(detected_coin_ids(&store), vec![coin_11]);
    assert!(!detected_coin_ids(&store).contains(&counterfeit));
}

#[tokio::test]
async fn cat_parent_of_another_asset_gives_no_lineage() {
    // The parent is a cat_v2 spend, of another asset than the wrapper the
    // coin matched under: not lineage, the coin is not stored.
    let asset_id = sha256("asset-under-test");
    let parent = cat_parent_spend("another-asset-input", sha256("another-asset"));
    let (block_10, _coin_10, _bare_ph) = wrapped_payment_block(10, asset_id, &parent);
    let (url, _closed) = start_script(Script {
        blocks: vec![empty_block(5), block_10, empty_block(11)],
        reveals: reveals_at(10, &[parent]),
        ..Default::default()
    })
    .await;

    let (_tmp, store) = open_store();
    sync_to_height(&url, &store, 11).await;
    assert!(detected_coin_ids(&store).is_empty());
}

/// Run the client against a scripted server until it drops the connection or
/// records progress. Returns the store.
async fn until_closed_or_progress(script: Script) -> (tempfile::NamedTempFile, CoinStore, bool) {
    let (url, closed) = start_script(script).await;
    let (tmp, store) = open_store();
    with_client(
        &url,
        &store,
        wait_until(|| {
            closed.load(Ordering::SeqCst) || store.get_last_scanned_height().unwrap() > 0
        }),
    )
    .await;
    let dropped = closed.load(Ordering::SeqCst);
    (tmp, store, dropped)
}

#[tokio::test]
async fn cat_detection_without_a_puzzle_reveal_is_not_stored_and_records_no_progress() {
    // The server cannot give the parent's puzzle reveal (a service without a
    // Chia DB, or one built before get_puzzle_reveal, answers with an error).
    // The client can neither accept nor reject the coin, so it stores nothing
    // of it and records no progress: the block is scanned again once a
    // server can answer.
    let (block_10, _coin_10, _bare_ph, _parent) = cat_payment_block(10, sha256("asset-under-test"));
    let (_tmp, store, dropped) = until_closed_or_progress(Script {
        blocks: vec![empty_block(5), block_10, empty_block(11)],
        ..Default::default()
    })
    .await;
    assert_eq!(store.get_last_scanned_height().unwrap(), 0, "no progress is recorded");
    assert!(detected_coin_ids(&store).is_empty(), "the unchecked CAT coin is not stored");
    assert!(dropped, "the client drops the connection");
}

#[tokio::test]
async fn puzzle_reveal_that_is_not_the_parents_puzzle_is_refused() {
    // The parent is not a CAT. The server answers the request for its puzzle
    // reveal with the parent's own coin and the puzzle reveal of a real
    // cat_v2 coin of the asset: a lie that would give the counterfeit its
    // lineage. The reveal does not hash to the parent's puzzle hash, so the
    // client refuses the block.
    let asset_id = sha256("asset-under-test");
    let parent = xch_parent_spend("not-a-cat");
    let cat = cat_parent_spend("a-real-cat", asset_id);
    let (block_10, _counterfeit, _bare_ph) = wrapped_payment_block(10, asset_id, &parent);
    let parent_id: [u8; 32] = parent.coin.coin_id().into();
    let lie = ServerMessage::PuzzleReveal {
        coin_id: hex::encode(parent_id),
        height: 10,
        parent_coin_info: hex::encode(parent.coin.parent_coin_info),
        puzzle_hash: hex::encode(parent.coin.puzzle_hash),
        amount: parent.coin.amount,
        puzzle_reveal: hex::encode(cat.puzzle_reveal.as_ref()),
    };
    let (_tmp, store, dropped) = until_closed_or_progress(Script {
        blocks: vec![empty_block(5), block_10.clone(), empty_block(11)],
        reveals: HashMap::from([(parent_id, lie)]),
        ..Default::default()
    })
    .await;
    assert_eq!(store.get_last_scanned_height().unwrap(), 0, "no progress is recorded");
    assert!(detected_coin_ids(&store).is_empty(), "nothing is stored on a false reveal");
    assert!(dropped, "the client drops the connection");

    // The other lie: the whole spend of the real CAT coin, under the
    // parent's ID. It is not the coin asked for.
    let lie = ServerMessage::PuzzleReveal {
        coin_id: hex::encode(parent_id),
        height: 10,
        parent_coin_info: hex::encode(cat.coin.parent_coin_info),
        puzzle_hash: hex::encode(cat.coin.puzzle_hash),
        amount: cat.coin.amount,
        puzzle_reveal: hex::encode(cat.puzzle_reveal.as_ref()),
    };
    let (_tmp, store, dropped) = until_closed_or_progress(Script {
        blocks: vec![empty_block(5), block_10, empty_block(11)],
        reveals: HashMap::from([(parent_id, lie)]),
        ..Default::default()
    })
    .await;
    assert_eq!(store.get_last_scanned_height().unwrap(), 0);
    assert!(detected_coin_ids(&store).is_empty());
    assert!(dropped);
}

#[tokio::test]
async fn output_named_under_a_parent_that_is_not_its_own_is_refused() {
    // The server names a real cat_v2 coin as the parent of an output whose
    // coin ID is not the ID of (that parent, puzzle hash, amount): the way to
    // lend a counterfeit the lineage of a CAT coin. The lineage check would
    // pass on the named parent, so the client checks the name first.
    let (mut block_10, coin_10, _bare_ph, parent) = cat_payment_block(10, sha256("asset-under-test"));
    let payment = block_10
        .outputs
        .iter_mut()
        .find(|o| <[u8; 32]>::from(o.coin_id) == coin_10)
        .unwrap();
    payment.coin_id = sha256("a coin of another parent").into();
    let (_tmp, store, dropped) = until_closed_or_progress(Script {
        blocks: vec![empty_block(5), block_10, empty_block(11)],
        reveals: reveals_at(10, &[parent]),
        ..Default::default()
    })
    .await;
    assert_eq!(store.get_last_scanned_height().unwrap(), 0, "no progress is recorded");
    assert!(detected_coin_ids(&store).is_empty(), "the output is not stored");
    assert!(dropped, "the client drops the connection");
}

#[tokio::test]
async fn cat_payment_in_a_pushed_block_is_checked_and_a_push_in_between_is_kept() {
    // Catch-up ends at block 11. Block 12, pushed live, holds a CAT payment;
    // while the client waits for the puzzle reveal of its parent the server
    // pushes block 13, an XCH payment. The client stores the CAT coin, then
    // scans block 13 from its queue: no push is lost to the wait.
    let asset_id = sha256("asset-under-test");
    let (block_10, coin_10) = payment_block(10);
    let (block_12, coin_12, _bare_ph, parent) = cat_payment_block(12, asset_id);
    let (block_13, coin_13) = payment_block(13);
    let (url, _closed) = start_script(Script {
        blocks: vec![empty_block(5), block_10, empty_block(11)],
        reveals: reveals_at(12, &[parent]),
        pushed_after_subscribe: vec![block_12],
        pushed_before_first_reveal: vec![block_13],
        ..Default::default()
    })
    .await;

    let (_tmp, store) = open_store();
    sync_to_height(&url, &store, 13).await;
    assert_eq!(detected_coin_ids(&store), vec![coin_10, coin_12, coin_13]);
}
