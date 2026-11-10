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

use std::future::Future;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chia_bls::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;

use sp_client::coin_store::{AssetBalance, CoinStore};
use sp_client::scanner::derive_onetime_sk_from_tweak;
use sp_client::ws_client::{
    run_client, run_client_with_backoff, Backoff, DEFAULT_MAX_SCAN_WORK,
};
use sp_common::{compute_input_hash, create_silent_payment_outputs, ScalarField, Wrapper};
use sp_service::config::{Network, ServiceConfig};
use sp_service::grouping::{GroupedBlock, SpendGroup};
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
    let (scan_sk, spend_sk) = wallet();
    let sender = SecretKey::from_seed(&sha256(&format!("sender-{height}")));
    let input_coin_id = sha256(&format!("input-{height}"));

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

/// A block containing one single-input silent payment to the wallet made in a
/// CAT: the payment output's puzzle hash is `wrap(W, p)` for the one-time
/// puzzle hash `p`, and the block's wrapper list is `[W]`. Returns the block,
/// the payment's coin ID and the bare one-time puzzle hash `p`.
fn cat_payment_block(height: u32, asset_id: [u8; 32]) -> (GroupedBlock, [u8; 32], [u8; 32]) {
    let (mut block, payment_coin_id) = payment_block(height);
    let wrapper = Wrapper::cat(asset_id);
    let payment = block
        .outputs
        .iter_mut()
        .find(|o| <[u8; 32]>::try_from(o.coin_id.as_ref()).unwrap() == payment_coin_id)
        .unwrap();
    let payment_ph: [u8; 32] = payment.puzzle_hash.as_ref().try_into().unwrap();
    payment.puzzle_hash = wrapper.wrap(&payment_ph).into();
    block.wrappers = vec![wrapper];
    block.groups[0].member_wrappers = vec![Some(wrapper)];
    (block, payment_coin_id, payment_ph)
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let closed = Arc::new(AtomicBool::new(false));
    let closed_flag = closed.clone();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _set_closed_on_exit = SetOnDrop(closed_flag);
        serve_scripted_connection(tcp, blocks, late_blocks, send_wrappers).await;
    });
    (format!("ws://{addr}/ws"), closed)
}

/// Answer one connection as [`start_scripted_server_with`] describes, until
/// the client closes it (or it fails).
async fn serve_scripted_connection(
    tcp: tokio::net::TcpStream,
    blocks: Vec<GroupedBlock>,
    late_blocks: Vec<GroupedBlock>,
    send_wrappers: bool,
) {
    use futures_util::{SinkExt, StreamExt};
    use sp_service::ws::messages::ClientMessage;
    use tokio_tungstenite::tungstenite::Message;

    let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else { return };
    let mut visible = blocks;
    let mut late = late_blocks;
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
                vec![chain_info(&visible)]
            }
            _ => vec![ServerMessage::Error {
                message: "not available".to_string(),
            }],
        };
        for reply in replies {
            let mut json = serde_json::to_value(&reply).unwrap();
            if !send_wrappers && json["type"] == "block_data" {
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
                        serve_scripted_connection(tcp, blocks, vec![], false).await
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
    // One CAT payment through the real stack: the service's tweak index
    // stores the block's wrapper list, GetBlockRange serves it beside the
    // tweak points, and the client scans every output bare and under it.
    let asset_id = sha256("asset-under-test");
    let mut index = TweakIndex::open_in_memory().unwrap();
    index_block(&mut index, &empty_block(5));
    let (block_10, coin_10, bare_ph) = cat_payment_block(10, asset_id);
    index_block(&mut index, &block_10);
    index_block(&mut index, &empty_block(11));
    let (url, _state) = start_server(index).await;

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
fn cat_payment_block_with_three_wrappers() -> (GroupedBlock, [u8; 32]) {
    let (mut block, coin, _bare_ph) = cat_payment_block(10, [0xca; 32]);
    block.wrappers.extend([Wrapper::cat([0x01; 32]), Wrapper::cat([0x02; 32])]);
    (block, coin)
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
    let (block_10, _coin_10) = cat_payment_block_with_three_wrappers();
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
    let (block_10, coin_10) = cat_payment_block_with_three_wrappers();
    let (url, _closed) =
        start_scripted_server_with(vec![empty_block(5), block_10], vec![], true).await;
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
