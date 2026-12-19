use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use tokio::sync::broadcast;
use tokio::time::{timeout, Duration};
use tokio_tungstenite::tungstenite::Message;

use sp_common::Wrapper;
use sp_service::config::{Network, ServiceConfig};
use sp_service::grouping::{GroupedBlock, SpendGroup};
use sp_service::tweak_index::TweakIndex;
use sp_service::types::OutputCoin;
use sp_service::ws::messages::{ServerMessage, WrapperInfo};
use sp_service::ws::{create_router, AppState};

/// Start a test server with an in-memory TweakIndex populated with test data.
/// Returns (socket address, shared state, broadcast sender).
async fn setup_test_server() -> (
    std::net::SocketAddr,
    Arc<AppState>,
    broadcast::Sender<ServerMessage>,
) {
    setup_test_server_with(None).await
}

/// [`setup_test_server`] over the Chia DB `chia_db`, if any.
async fn setup_test_server_with(
    chia_db: Option<Mutex<sp_service::block_reader::ChiaBlockReader>>,
) -> (
    std::net::SocketAddr,
    Arc<AppState>,
    broadcast::Sender<ServerMessage>,
) {
    let mut index = TweakIndex::open_in_memory().unwrap();

    // Block 100: one output
    let block_100 = GroupedBlock {
        height: 100,
        header_hash: [1u8; 32].into(),
        groups: vec![],
        outputs: vec![OutputCoin {
            puzzle_hash: [0xAA; 32].into(),
            coin_id: [0xBB; 32].into(),
            amount: 1_000_000,
            parent_coin_id: [0xCC; 32].into(),
        }],
        ..Default::default()
    };
    index.store_block(&block_100).unwrap();

    // Block 101: one different output
    let block_101 = GroupedBlock {
        height: 101,
        header_hash: [2u8; 32].into(),
        groups: vec![],
        outputs: vec![OutputCoin {
            puzzle_hash: [0xDD; 32].into(),
            coin_id: [0xEE; 32].into(),
            amount: 500_000,
            parent_coin_id: [0xFF; 32].into(),
        }],
        ..Default::default()
    };
    index.store_block(&block_101).unwrap();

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
        block_tx: block_tx.clone(),
        tip_height: AtomicU32::new(200),
        config,
        chia_db,
    });

    let app = create_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (addr, state, block_tx)
}

/// Connect a tokio-tungstenite WebSocket client to the test server.
async fn connect_client(
    addr: std::net::SocketAddr,
) -> tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
> {
    let url = format!("ws://{}/ws", addr);
    let (ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    ws
}

/// Read one text message from the WebSocket with a 2-second timeout.
async fn read_message(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> serde_json::Value {
    let msg = timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("timed out waiting for message")
        .expect("stream ended")
        .expect("ws error");
    let text = msg.into_text().expect("expected text message");
    serde_json::from_str(&text).expect("invalid JSON")
}

// ---- Tests ----

/// Client can connect to the WebSocket endpoint.
#[tokio::test]
async fn test_ws_connect() {
    let (addr, _state, _tx) = setup_test_server().await;
    let mut ws = connect_client(addr).await;
    // Connection succeeded -- close gracefully
    ws.close(None).await.ok();
}

/// GetBlock returns BlockData with hex-encoded tweaks and outputs.
#[tokio::test]
async fn test_get_block() {
    let (addr, _state, _tx) = setup_test_server().await;
    let mut ws = connect_client(addr).await;

    // Request existing block
    ws.send(Message::Text(
        r#"{"type":"get_block","height":100}"#.into(),
    ))
    .await
    .unwrap();

    let resp = read_message(&mut ws).await;
    assert_eq!(resp["type"], "block_data");
    assert_eq!(resp["height"], 100);

    let outputs = resp["outputs"].as_array().unwrap();
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0]["amount"], 1_000_000);

    // puzzle_hash should be hex-encoded 32 bytes = 64 hex chars
    let ph = outputs[0]["puzzle_hash"].as_str().unwrap();
    assert_eq!(ph.len(), 64);
    assert_eq!(ph, "aa".repeat(32));

    // Request non-existent block
    ws.send(Message::Text(
        r#"{"type":"get_block","height":999}"#.into(),
    ))
    .await
    .unwrap();

    let resp = read_message(&mut ws).await;
    assert_eq!(resp["type"], "error");
    assert!(resp["message"].as_str().unwrap().contains("not indexed"));

    ws.close(None).await.ok();
}

/// GetBlockRange returns one BlockData per indexed height.
#[tokio::test]
async fn test_get_block_range() {
    let (addr, _state, _tx) = setup_test_server().await;
    let mut ws = connect_client(addr).await;

    ws.send(Message::Text(
        r#"{"type":"get_block_range","start":100,"end":101}"#.into(),
    ))
    .await
    .unwrap();

    // Should receive two BlockData messages
    let resp1 = read_message(&mut ws).await;
    let resp2 = read_message(&mut ws).await;

    assert_eq!(resp1["type"], "block_data");
    assert_eq!(resp2["type"], "block_data");

    // Collect heights (order may vary based on iteration)
    let h1 = resp1["height"].as_u64().unwrap() as u32;
    let h2 = resp2["height"].as_u64().unwrap() as u32;
    let mut heights = vec![h1, h2];
    heights.sort();
    assert_eq!(heights, vec![100, 101]);

    // Verify amounts match the expected heights
    if h1 == 100 {
        assert_eq!(resp1["outputs"][0]["amount"], 1_000_000);
        assert_eq!(resp2["outputs"][0]["amount"], 500_000);
    } else {
        assert_eq!(resp1["outputs"][0]["amount"], 500_000);
        assert_eq!(resp2["outputs"][0]["amount"], 1_000_000);
    }

    ws.close(None).await.ok();
}

/// GetChainInfo returns network, tip_height, and indexed_height.
#[tokio::test]
async fn test_get_chain_info() {
    let (addr, _state, _tx) = setup_test_server().await;
    let mut ws = connect_client(addr).await;

    ws.send(Message::Text(
        r#"{"type":"get_chain_info"}"#.into(),
    ))
    .await
    .unwrap();

    let resp = read_message(&mut ws).await;
    assert_eq!(resp["type"], "chain_info");
    assert_eq!(resp["network"], "testnet11");
    assert_eq!(resp["tip_height"], 200); // AtomicU32 set in setup
    assert_eq!(resp["indexed_height"], 101); // Last stored block

    ws.close(None).await.ok();
}

/// GetBlock of a block with CAT spends serves its wrapper list, in stored
/// order, hex-encoded, with a null hidden puzzle hash for a plain CAT.
#[tokio::test]
async fn test_get_block_serves_wrapper_list() {
    let (addr, state, _tx) = setup_test_server().await;
    {
        let mut index = state.tweak_index.lock().unwrap();
        index
            .store_block(&GroupedBlock {
                height: 103,
                header_hash: [3u8; 32].into(),
                wrappers: vec![
                    Wrapper::cat([0x5a; 32]),
                    Wrapper::revocable([0x5a; 32], [0x6b; 32]),
                ],
                ..Default::default()
            })
            .unwrap();
    }
    let mut ws = connect_client(addr).await;

    ws.send(Message::Text(r#"{"type":"get_block","height":103}"#.into()))
        .await
        .unwrap();
    let resp = read_message(&mut ws).await;
    assert_eq!(resp["type"], "block_data");
    assert_eq!(resp["height"], 103);
    assert_eq!(
        resp["wrappers"],
        serde_json::json!([
            {"asset_id": "5a".repeat(32), "hidden_puzzle_hash": null},
            {"asset_id": "5a".repeat(32), "hidden_puzzle_hash": "6b".repeat(32)},
        ])
    );

    // A block with no CAT spend carries the key with an empty list.
    ws.send(Message::Text(r#"{"type":"get_block","height":100}"#.into()))
        .await
        .unwrap();
    let resp = read_message(&mut ws).await;
    assert_eq!(resp["wrappers"], serde_json::json!([]));

    ws.close(None).await.ok();
}

/// Subscribe receives initial chain_info then pushed BlockData.
#[tokio::test]
async fn test_subscribe_push() {
    let (addr, _state, block_tx) = setup_test_server().await;
    let mut ws = connect_client(addr).await;

    // Send subscribe
    ws.send(Message::Text(
        r#"{"type":"subscribe"}"#.into(),
    ))
    .await
    .unwrap();

    // Should receive chain_info acknowledgment
    let ack = read_message(&mut ws).await;
    assert_eq!(ack["type"], "chain_info");
    assert_eq!(ack["network"], "testnet11");

    // Simulate a new block via broadcast channel
    block_tx
        .send(ServerMessage::BlockData {
            height: 102,
            tweaks: vec!["aabb".to_string()],
            outputs: vec![],
            wrappers: vec![],
        })
        .unwrap();

    // Should receive the pushed block data
    let pushed = read_message(&mut ws).await;
    assert_eq!(pushed["type"], "block_data");
    assert_eq!(pushed["height"], 102);
    assert_eq!(pushed["tweaks"][0], "aabb");
    assert!(pushed["outputs"].as_array().unwrap().is_empty());

    ws.close(None).await.ok();
}

/// Error handling: invalid message returns an error response.
#[tokio::test]
async fn test_invalid_message() {
    let (addr, _state, _tx) = setup_test_server().await;
    let mut ws = connect_client(addr).await;

    ws.send(Message::Text(
        r#"{"garbage":"data"}"#.into(),
    ))
    .await
    .unwrap();

    let resp = read_message(&mut ws).await;
    assert_eq!(resp["type"], "error");
    assert!(resp["message"]
        .as_str()
        .unwrap()
        .contains("invalid message"));

    ws.close(None).await.ok();
}

/// GetBlockFilter returns stored GCS filter data.
#[tokio::test]
async fn test_get_block_filter() {
    let (addr, state, _tx) = setup_test_server().await;

    // Pre-store a GCS filter in the tweak_index
    {
        let mut index = state.tweak_index.lock().unwrap();
        let header_hash = [1u8; 32]; // matches block 100's header_hash
        let filter_data = vec![0xDE, 0xAD, 0xBE, 0xEF];
        index.store_block_filter(100, &header_hash, &filter_data).unwrap();
    }

    let mut ws = connect_client(addr).await;

    ws.send(Message::Text(
        r#"{"type":"get_block_filter","height":100}"#.into(),
    ))
    .await
    .unwrap();

    let resp = read_message(&mut ws).await;
    assert_eq!(resp["type"], "block_filter");
    assert_eq!(resp["height"], 100);
    // header_hash should be hex of [1u8; 32]
    assert_eq!(resp["header_hash"].as_str().unwrap(), "01".repeat(32));
    // filter should be hex of [0xDE, 0xAD, 0xBE, 0xEF]
    assert_eq!(resp["filter"].as_str().unwrap(), "deadbeef");

    ws.close(None).await.ok();
}

/// GetBlockFilterRange returns filters for multiple heights.
#[tokio::test]
async fn test_get_block_filter_range() {
    let (addr, state, _tx) = setup_test_server().await;

    // Pre-store GCS filters for heights 100 and 101
    {
        let mut index = state.tweak_index.lock().unwrap();
        index.store_block_filter(100, &[1u8; 32], &[0xAA, 0xBB]).unwrap();
        index.store_block_filter(101, &[2u8; 32], &[0xCC, 0xDD]).unwrap();
    }

    let mut ws = connect_client(addr).await;

    ws.send(Message::Text(
        r#"{"type":"get_block_filter_range","start":100,"end":101}"#.into(),
    ))
    .await
    .unwrap();

    let resp1 = read_message(&mut ws).await;
    let resp2 = read_message(&mut ws).await;

    assert_eq!(resp1["type"], "block_filter");
    assert_eq!(resp2["type"], "block_filter");

    let h1 = resp1["height"].as_u64().unwrap() as u32;
    let h2 = resp2["height"].as_u64().unwrap() as u32;
    let mut heights = vec![h1, h2];
    heights.sort();
    assert_eq!(heights, vec![100, 101]);

    ws.close(None).await.ok();
}

/// GetBlockRangeUtxo falls back to regular behavior when chia_db is None.
#[tokio::test]
async fn test_get_block_range_utxo_fallback() {
    let (addr, _state, _tx) = setup_test_server().await;
    let mut ws = connect_client(addr).await;

    ws.send(Message::Text(
        r#"{"type":"get_block_range_utxo","start":100,"end":101}"#.into(),
    ))
    .await
    .unwrap();

    // Should receive two BlockData messages (same as regular GetBlockRange)
    let resp1 = read_message(&mut ws).await;
    let resp2 = read_message(&mut ws).await;

    assert_eq!(resp1["type"], "block_data");
    assert_eq!(resp2["type"], "block_data");

    let h1 = resp1["height"].as_u64().unwrap() as u32;
    let h2 = resp2["height"].as_u64().unwrap() as u32;
    let mut heights = vec![h1, h2];
    heights.sort();
    assert_eq!(heights, vec![100, 101]);

    // The fallback serves the wrapper list too: the key is present, empty for
    // these XCH-only blocks.
    assert_eq!(resp1["wrappers"], serde_json::json!([]));
    assert_eq!(resp2["wrappers"], serde_json::json!([]));

    ws.close(None).await.ok();
}

/// Every block served carries the tweak points, outputs and wrapper list of
/// its own height, and a block with no CAT spend carries `"wrappers": []`
/// (the key present). Covers GetBlockRange and the UTXO-aware range without a
/// node DB.
#[tokio::test]
async fn test_every_served_block_carries_its_own_wrapper_list() {
    let (addr, state, _tx) = setup_test_server().await;

    let tweak = |seed: u8| chia_bls::SecretKey::from_seed(&[seed; 32]).public_key();
    let cat_block = |height: u32, wrappers: Vec<Wrapper>| GroupedBlock {
        height,
        header_hash: [height as u8; 32].into(),
        groups: vec![SpendGroup {
            spend_indices: vec![0],
            a_sum: tweak(height as u8),
            tweak_point: Some(tweak(height as u8)),
            coin_ids: vec![[height as u8; 32].into()],
            ..Default::default()
        }],
        outputs: vec![OutputCoin {
            puzzle_hash: [0x40 + height as u8; 32].into(),
            coin_id: [0x80 + height as u8; 32].into(),
            amount: u64::from(height),
            parent_coin_id: [height as u8; 32].into(),
        }],
        wrappers,
    };
    let list_103 = vec![Wrapper::cat([0x31; 32])];
    let list_104 = vec![
        Wrapper::cat([0x41; 32]),
        Wrapper::revocable([0x41; 32], [0x42; 32]),
        Wrapper::cat([0x43; 32]),
    ];
    {
        let mut index = state.tweak_index.lock().unwrap();
        index.store_block(&cat_block(103, list_103.clone())).unwrap();
        index.store_block(&cat_block(104, list_104.clone())).unwrap();
    }
    let json_list = |list: &[Wrapper]| -> serde_json::Value {
        serde_json::to_value(list.iter().map(WrapperInfo::from).collect::<Vec<_>>()).unwrap()
    };
    let expected = |height: u64| -> (serde_json::Value, serde_json::Value, serde_json::Value) {
        match height {
            100 => (serde_json::json!([]), serde_json::json!([]), serde_json::json!("bb".repeat(32))),
            101 => (serde_json::json!([]), serde_json::json!([]), serde_json::json!("ee".repeat(32))),
            103 | 104 => {
                let h = height as u8;
                (
                    json_list(if height == 103 { &list_103 } else { &list_104 }),
                    serde_json::json!([hex::encode(tweak(h).to_bytes())]),
                    serde_json::json!(hex::encode([0x80 + h; 32])),
                )
            }
            other => panic!("height {other} is not indexed"),
        }
    };

    let mut ws = connect_client(addr).await;
    for request in ["get_block_range", "get_block_range_utxo"] {
        ws.send(Message::Text(
            format!(r#"{{"type":"{request}","start":100,"end":104}}"#).into(),
        ))
        .await
        .unwrap();
        let mut heights = Vec::new();
        for _ in 0..4 {
            let resp = read_message(&mut ws).await;
            assert_eq!(resp["type"], "block_data", "{request}");
            let height = resp["height"].as_u64().unwrap();
            let obj = resp.as_object().unwrap();
            assert!(obj.contains_key("wrappers"), "{request} {height}: wrappers key present");
            let (wrappers, tweaks, coin_id) = expected(height);
            assert_eq!(resp["wrappers"], wrappers, "{request} {height}: wrapper list");
            assert_eq!(resp["tweaks"], tweaks, "{request} {height}: tweak points");
            assert_eq!(resp["outputs"][0]["coin_id"], coin_id, "{request} {height}: outputs");
            assert_eq!(resp["outputs"].as_array().unwrap().len(), 1);
            heights.push(height);
        }
        assert_eq!(heights, vec![100, 101, 103, 104], "{request}");
    }

    ws.close(None).await.ok();
}

/// CheckCoinStatus returns error when chia_db is unavailable.
#[tokio::test]
async fn test_check_coin_status_unavailable() {
    let (addr, _state, _tx) = setup_test_server().await;
    let mut ws = connect_client(addr).await;

    ws.send(Message::Text(
        r#"{"type":"check_coin_status","coin_ids":["aabbccdd"]}"#.into(),
    ))
    .await
    .unwrap();

    let resp = read_message(&mut ws).await;
    assert_eq!(resp["type"], "error");
    assert!(resp["message"]
        .as_str()
        .unwrap()
        .contains("coin status not available"));

    ws.close(None).await.ok();
}

/// GetBlockFilter returns error for non-existent height.
#[tokio::test]
async fn test_get_block_filter_not_found() {
    let (addr, _state, _tx) = setup_test_server().await;
    let mut ws = connect_client(addr).await;

    ws.send(Message::Text(
        r#"{"type":"get_block_filter","height":999}"#.into(),
    ))
    .await
    .unwrap();

    let resp = read_message(&mut ws).await;
    assert_eq!(resp["type"], "error");
    assert!(resp["message"]
        .as_str()
        .unwrap()
        .contains("filter not found"));

    ws.close(None).await.ok();
}

/// Network enum supports testnet11 and mainnet with correct display and prefix.
#[tokio::test]
async fn test_network_config() {
    // Testnet11
    assert_eq!(Network::Testnet11.to_string(), "testnet11");
    assert_eq!(Network::Testnet11.address_prefix(), "txch");

    // Mainnet
    assert_eq!(Network::Mainnet.to_string(), "mainnet");
    assert_eq!(Network::Mainnet.address_prefix(), "xch");

    // ServiceConfig with mainnet
    let config = ServiceConfig {
        network: Network::Mainnet,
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
    assert_eq!(config.network.to_string(), "mainnet");
}

/// GetPuzzleReveal answers with an error that names the request when the
/// service has no Chia DB to read the block from, and when the coin ID is not
/// 32 bytes of hex.
#[tokio::test]
async fn test_get_puzzle_reveal_unavailable() {
    let (addr, _state, _tx) = setup_test_server().await;
    let mut ws = connect_client(addr).await;

    let coin_id = "ab".repeat(32);
    ws.send(Message::Text(
        format!(r#"{{"type":"get_puzzle_reveal","coin_id":"{coin_id}","height":100}}"#).into(),
    ))
    .await
    .unwrap();
    let resp = read_message(&mut ws).await;
    assert_eq!(resp["type"], "error");
    let message = resp["message"].as_str().unwrap();
    assert!(message.starts_with(&format!("puzzle reveal of coin {coin_id} at height 100")), "{message}");
    assert!(message.contains("no Chia DB"), "{message}");

    ws.send(Message::Text(
        r#"{"type":"get_puzzle_reveal","coin_id":"aabb","height":100}"#.into(),
    ))
    .await
    .unwrap();
    let resp = read_message(&mut ws).await;
    assert_eq!(resp["type"], "error");
    assert!(resp["message"].as_str().unwrap().contains("not 32 bytes of hex"));

    ws.close(None).await.ok();
}

/// GetPuzzleReveal against a local Chia full node database: the service runs
/// the block's generator and answers with the coin and its puzzle reveal,
/// which check out against the coin ID (`layers::is_spend_of`); a coin the
/// block does not spend is an error. Without a database there is nothing to
/// read: the test prints a SKIP line and returns.
#[tokio::test]
async fn test_get_puzzle_reveal_from_the_chia_db() {
    use chia_protocol::{Coin, CoinSpend, Program};
    use sp_service::block_reader::ChiaBlockReader;
    use sp_service::generator::extract_coin_spends;
    use sp_service::layers::is_spend_of;

    let db_path = std::env::var_os("HOME")
        .map(|home| std::path::PathBuf::from(home).join(".chia/mainnet/db/blockchain_v2_mainnet.sqlite"));
    let Some(db_path) = db_path.filter(|path| path.exists()) else {
        eprintln!("SKIP: no Chia DB to read");
        return;
    };

    // The newest block, at least 10 below the peak, that spends a coin.
    let reader = ChiaBlockReader::open(&db_path).expect("open the Chia DB read-only");
    let peak = reader.get_peak_height().unwrap().expect("a peak");
    let (height, spends) = (0..200)
        .map(|back| peak - 10 - back)
        .find_map(|height| {
            let (_, block) = reader.read_block(height).unwrap()?;
            let spends = extract_coin_spends(&reader, &block).unwrap();
            (!spends.is_empty()).then_some((height, spends))
        })
        .expect("a transaction block among the last 200");
    let spend = &spends[spends.len() / 2];
    let coin_id: [u8; 32] = spend.coin.coin_id().into();

    let (addr, _state, _tx) = setup_test_server_with(Some(Mutex::new(reader))).await;
    let mut ws = connect_client(addr).await;
    let ask = |coin_id: [u8; 32]| {
        Message::Text(
            format!(
                r#"{{"type":"get_puzzle_reveal","coin_id":"{}","height":{height}}}"#,
                hex::encode(coin_id)
            )
            .into(),
        )
    };

    ws.send(ask(coin_id)).await.unwrap();
    let msg = timeout(Duration::from_secs(60), ws.next()).await.unwrap().unwrap().unwrap();
    let resp: serde_json::Value = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
    assert_eq!(resp["type"], "puzzle_reveal", "{resp}");
    assert_eq!(resp["coin_id"], hex::encode(coin_id));
    assert_eq!(resp["height"], height);
    let h32 = |key: &str| -> [u8; 32] {
        hex::decode(resp[key].as_str().unwrap()).unwrap().try_into().unwrap()
    };
    let served = CoinSpend::new(
        Coin::new(
            h32("parent_coin_info").into(),
            h32("puzzle_hash").into(),
            resp["amount"].as_u64().unwrap(),
        ),
        Program::from(hex::decode(resp["puzzle_reveal"].as_str().unwrap()).unwrap()),
        Program::from(vec![0x80]),
    );
    assert!(is_spend_of(&served, &coin_id), "the served reveal is the puzzle of the coin");
    assert_eq!(served.puzzle_reveal, spend.puzzle_reveal);

    // A coin the block does not spend.
    ws.send(ask([0x5a; 32])).await.unwrap();
    let msg = timeout(Duration::from_secs(60), ws.next()).await.unwrap().unwrap().unwrap();
    let resp: serde_json::Value = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
    assert_eq!(resp["type"], "error");
    assert!(resp["message"].as_str().unwrap().contains("does not spend that coin"), "{resp}");

    ws.close(None).await.ok();
}
