use serde::{Deserialize, Serialize};
use sp_common::Wrapper;

/// Messages sent from the client to the server over WebSocket.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ClientMessage {
    /// Request tweak data for a single block height.
    #[serde(rename = "get_block")]
    GetBlock { height: u32 },

    /// Request tweak data for a range of block heights (inclusive).
    #[serde(rename = "get_block_range")]
    GetBlockRange { start: u32, end: u32 },

    /// Request current chain information.
    #[serde(rename = "get_chain_info")]
    GetChainInfo,

    /// Subscribe to live block updates.
    #[serde(rename = "subscribe")]
    Subscribe,

    /// Request UTXO-aware tweak data for a range of block heights.
    #[serde(rename = "get_block_range_utxo")]
    GetBlockRangeUtxo { start: u32, end: u32 },

    /// Request GCS filter for a single block height.
    #[serde(rename = "get_block_filter")]
    GetBlockFilter { height: u32 },

    /// Request GCS filters for a range of block heights.
    #[serde(rename = "get_block_filter_range")]
    GetBlockFilterRange { start: u32, end: u32 },

    /// Check spend status of coin IDs.
    #[serde(rename = "check_coin_status")]
    CheckCoinStatus { coin_ids: Vec<String> },

    /// Request the puzzle reveal of the coin `coin_id`, spent in the block at
    /// `height`. A client asks for the spend that created a coin it detected
    /// under a wrapper, to check the coin's CAT lineage (CHIP-0057 "Accepting
    /// a CAT Output"): the parent is spent in the block that creates the coin.
    #[serde(rename = "get_puzzle_reveal")]
    GetPuzzleReveal { coin_id: String, height: u32 },
}

/// Information about a coin output, serialized with hex-encoded byte fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputInfo {
    pub puzzle_hash: String,
    pub coin_id: String,
    pub amount: u64,
    pub parent_coin_id: String,
}

/// One entry of a block's wrapper list (CHIP-0057 "Wrapper List of a Block"),
/// hex-encoded. The field names are those of the wrapper objects in the
/// CHIP-0057 test vectors JSON.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WrapperInfo {
    pub asset_id: String,
    pub hidden_puzzle_hash: Option<String>,
}

impl From<&Wrapper> for WrapperInfo {
    fn from(wrapper: &Wrapper) -> Self {
        WrapperInfo {
            asset_id: hex::encode(wrapper.asset_id),
            hidden_puzzle_hash: wrapper.hidden_puzzle_hash.map(hex::encode),
        }
    }
}

impl WrapperInfo {
    /// The wrapper this entry names, or None unless `asset_id` is exactly 32
    /// bytes of hex and `hidden_puzzle_hash` is null or exactly 32 bytes of hex.
    pub fn to_wrapper(&self) -> Option<Wrapper> {
        fn hex32(s: &str) -> Option<[u8; 32]> {
            hex::decode(s).ok()?.try_into().ok()
        }
        let asset_id = hex32(&self.asset_id)?;
        let hidden_puzzle_hash = match &self.hidden_puzzle_hash {
            None => None,
            Some(h) => Some(hex32(h)?),
        };
        Some(Wrapper {
            asset_id,
            hidden_puzzle_hash,
        })
    }
}

/// Messages sent from the server to the client over WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ServerMessage {
    /// Tweak data, outputs and wrapper list for a single block.
    ///
    /// `wrappers` is the block's wrapper list in the CHIP's order; a client
    /// tests every candidate puzzle hash bare and under each of them. It is an
    /// additive field: a client built before it ignores it, and this type
    /// parses a message without it with an empty list. sp-client does not use
    /// this type to read it: it tells a missing list (a server built before
    /// wrapper lists) from an empty one and refuses the former.
    #[serde(rename = "block_data")]
    BlockData {
        height: u32,
        tweaks: Vec<String>,
        outputs: Vec<OutputInfo>,
        #[serde(default)]
        wrappers: Vec<WrapperInfo>,
    },

    /// Current chain state information.
    #[serde(rename = "chain_info")]
    ChainInfo {
        network: String,
        tip_height: u32,
        indexed_height: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        min_indexed_height: Option<u32>,
    },

    /// Error response.
    #[serde(rename = "error")]
    Error { message: String },

    /// GCS filter for a single block.
    #[serde(rename = "block_filter")]
    BlockFilter {
        height: u32,
        header_hash: String,
        filter: String,
    },

    /// Coin spend status response.
    #[serde(rename = "coin_status")]
    CoinStatus { statuses: Vec<CoinStatusEntry> },

    /// The coin `coin_id`, spent in the block at `height`, and its puzzle
    /// reveal, hex-encoded. The receiver can check both without trusting the
    /// sender: the coin's ID is the hash of `parent_coin_info`, `puzzle_hash`
    /// and `amount`, and the reveal's tree hash is `puzzle_hash`.
    #[serde(rename = "puzzle_reveal")]
    PuzzleReveal {
        coin_id: String,
        height: u32,
        parent_coin_info: String,
        puzzle_hash: String,
        amount: u64,
        puzzle_reveal: String,
    },
}

/// Spend status of a single coin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoinStatusEntry {
    pub coin_id: String,
    pub spent: bool,
    pub spent_height: Option<u32>,
}

impl ServerMessage {
    /// The PuzzleReveal message of the spend of `coin_id` among the coin
    /// spends of the block at `height`, or None if the block spends no such
    /// coin.
    pub fn puzzle_reveal_of(
        coin_spends: &[chia_protocol::CoinSpend],
        coin_id: &[u8; 32],
        height: u32,
    ) -> Option<Self> {
        let spend = coin_spends
            .iter()
            .find(|spend| <[u8; 32]>::from(spend.coin.coin_id()) == *coin_id)?;
        Some(ServerMessage::PuzzleReveal {
            coin_id: hex::encode(coin_id),
            height,
            parent_coin_info: hex::encode(spend.coin.parent_coin_info),
            puzzle_hash: hex::encode(spend.coin.puzzle_hash),
            amount: spend.coin.amount,
            puzzle_reveal: hex::encode(spend.puzzle_reveal.as_ref()),
        })
    }

    /// Create a BlockData message from raw tweak bytes, output coins and the
    /// block's wrapper list.
    ///
    /// Handlers do not call this directly: [`crate::ws::block_data_message`]
    /// reads the wrapper list of the same height, so no route can send tweak
    /// points without it.
    pub fn from_block_tweaks(
        height: u32,
        tweaks: &[Vec<u8>],
        outputs: &[crate::types::OutputCoin],
        wrappers: &[Wrapper],
    ) -> Self {
        let tweaks_hex: Vec<String> = tweaks.iter().map(hex::encode).collect();
        let output_infos: Vec<OutputInfo> = outputs
            .iter()
            .map(|o| OutputInfo {
                puzzle_hash: hex::encode(o.puzzle_hash.as_ref()),
                coin_id: hex::encode(o.coin_id.as_ref()),
                amount: o.amount,
                parent_coin_id: hex::encode(o.parent_coin_id.as_ref()),
            })
            .collect();
        ServerMessage::BlockData {
            height,
            tweaks: tweaks_hex,
            outputs: output_infos,
            wrappers: wrappers.iter().map(WrapperInfo::from).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_message_deserialize_get_block() {
        let msg: ClientMessage =
            serde_json::from_str(r#"{"type":"get_block","height":100}"#).unwrap();
        match msg {
            ClientMessage::GetBlock { height } => assert_eq!(height, 100),
            _ => panic!("expected GetBlock"),
        }
    }

    #[test]
    fn test_client_message_deserialize_subscribe() {
        let msg: ClientMessage = serde_json::from_str(r#"{"type":"subscribe"}"#).unwrap();
        assert!(matches!(msg, ClientMessage::Subscribe));
    }

    #[test]
    fn test_server_message_serialize_block_data() {
        let msg = ServerMessage::BlockData {
            height: 42,
            tweaks: vec!["aabb".to_string()],
            outputs: vec![OutputInfo {
                puzzle_hash: "0011".to_string(),
                coin_id: "2233".to_string(),
                amount: 500,
                parent_coin_id: "4455".to_string(),
            }],
            wrappers: vec![],
        };
        let json = serde_json::to_string(&msg).unwrap();
        // The key is always present, an empty list for a block with no CAT spend.
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["wrappers"], serde_json::json!([]));
        let roundtrip: ServerMessage = serde_json::from_str(&json).unwrap();
        match roundtrip {
            ServerMessage::BlockData {
                height,
                tweaks,
                outputs,
                wrappers,
            } => {
                assert_eq!(height, 42);
                assert_eq!(tweaks, vec!["aabb"]);
                assert_eq!(outputs.len(), 1);
                assert_eq!(outputs[0].amount, 500);
                assert!(wrappers.is_empty());
            }
            _ => panic!("expected BlockData"),
        }
    }

    #[test]
    fn test_block_data_without_wrappers_parses_with_empty_list() {
        let msg: ServerMessage = serde_json::from_str(
            r#"{"type":"block_data","height":5,"tweaks":[],"outputs":[]}"#,
        )
        .unwrap();
        match msg {
            ServerMessage::BlockData {
                height, wrappers, ..
            } => {
                assert_eq!(height, 5);
                assert!(wrappers.is_empty());
            }
            _ => panic!("expected BlockData"),
        }
    }

    /// The shape of `BlockData` before the wrapper list: a client built
    /// without the field must still parse a message that carries it.
    #[derive(Deserialize)]
    #[serde(tag = "type")]
    enum OldServerMessage {
        #[serde(rename = "block_data")]
        BlockData {
            height: u32,
            tweaks: Vec<String>,
            outputs: Vec<OutputInfo>,
        },
    }

    #[test]
    fn test_block_data_wrappers_round_trip() {
        let plain = Wrapper::cat([0x5a; 32]);
        let revocable = Wrapper::revocable([0x5a; 32], [0x6b; 32]);
        let msg = ServerMessage::from_block_tweaks(7, &[], &[], &[plain, revocable]);
        let json = serde_json::to_string(&msg).unwrap();

        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value["wrappers"],
            serde_json::json!([
                {"asset_id": "5a".repeat(32), "hidden_puzzle_hash": null},
                {"asset_id": "5a".repeat(32), "hidden_puzzle_hash": "6b".repeat(32)},
            ])
        );

        match serde_json::from_str::<ServerMessage>(&json).unwrap() {
            ServerMessage::BlockData { wrappers, .. } => {
                let back: Vec<Wrapper> =
                    wrappers.iter().map(|w| w.to_wrapper().unwrap()).collect();
                assert_eq!(back, vec![plain, revocable]);
            }
            _ => panic!("expected BlockData"),
        }

        // A client without the field parses the new message.
        match serde_json::from_str::<OldServerMessage>(&json).unwrap() {
            OldServerMessage::BlockData { height, tweaks, outputs } => {
                assert_eq!(height, 7);
                assert!(tweaks.is_empty());
                assert!(outputs.is_empty());
            }
        }
    }

    #[test]
    fn test_wrapper_info_rejects_wrong_lengths() {
        let ok = |a: &str, h: Option<&str>| WrapperInfo {
            asset_id: a.to_string(),
            hidden_puzzle_hash: h.map(str::to_string),
        };
        let a32 = "5a".repeat(32);
        let h32 = "6b".repeat(32);
        assert_eq!(ok(&a32, None).to_wrapper(), Some(Wrapper::cat([0x5a; 32])));
        assert_eq!(
            ok(&a32, Some(&h32)).to_wrapper(),
            Some(Wrapper::revocable([0x5a; 32], [0x6b; 32]))
        );
        // 31- and 33-byte asset IDs, odd-length and non-hex text.
        assert_eq!(ok(&"5a".repeat(31), None).to_wrapper(), None);
        assert_eq!(ok(&"5a".repeat(33), None).to_wrapper(), None);
        assert_eq!(ok(&format!("{a32}5"), None).to_wrapper(), None);
        assert_eq!(ok(&"zz".repeat(32), None).to_wrapper(), None);
        // A hidden puzzle hash of the wrong length or not hex.
        assert_eq!(ok(&a32, Some(&"6b".repeat(31))).to_wrapper(), None);
        assert_eq!(ok(&a32, Some("")).to_wrapper(), None);
        assert_eq!(ok(&a32, Some(&"xy".repeat(32))).to_wrapper(), None);
    }

    #[test]
    fn test_server_message_serialize_error() {
        let msg = ServerMessage::Error {
            message: "something went wrong".to_string(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let roundtrip: ServerMessage = serde_json::from_str(&json).unwrap();
        match roundtrip {
            ServerMessage::Error { message } => assert_eq!(message, "something went wrong"),
            _ => panic!("expected Error"),
        }
    }

    // --- New message type tests ---

    #[test]
    fn test_client_message_deserialize_get_block_range_utxo() {
        let msg: ClientMessage =
            serde_json::from_str(r#"{"type":"get_block_range_utxo","start":100,"end":200}"#)
                .unwrap();
        match msg {
            ClientMessage::GetBlockRangeUtxo { start, end } => {
                assert_eq!(start, 100);
                assert_eq!(end, 200);
            }
            _ => panic!("expected GetBlockRangeUtxo"),
        }
    }

    #[test]
    fn test_client_message_deserialize_get_block_filter() {
        let msg: ClientMessage =
            serde_json::from_str(r#"{"type":"get_block_filter","height":500}"#).unwrap();
        match msg {
            ClientMessage::GetBlockFilter { height } => assert_eq!(height, 500),
            _ => panic!("expected GetBlockFilter"),
        }
    }

    #[test]
    fn test_client_message_deserialize_get_block_filter_range() {
        let msg: ClientMessage =
            serde_json::from_str(r#"{"type":"get_block_filter_range","start":10,"end":20}"#)
                .unwrap();
        match msg {
            ClientMessage::GetBlockFilterRange { start, end } => {
                assert_eq!(start, 10);
                assert_eq!(end, 20);
            }
            _ => panic!("expected GetBlockFilterRange"),
        }
    }

    #[test]
    fn test_client_message_deserialize_check_coin_status() {
        let msg: ClientMessage = serde_json::from_str(
            r#"{"type":"check_coin_status","coin_ids":["aabb","ccdd"]}"#,
        )
        .unwrap();
        match msg {
            ClientMessage::CheckCoinStatus { coin_ids } => {
                assert_eq!(coin_ids, vec!["aabb", "ccdd"]);
            }
            _ => panic!("expected CheckCoinStatus"),
        }
    }

    #[test]
    fn test_client_message_deserialize_get_puzzle_reveal() {
        let msg: ClientMessage = serde_json::from_str(
            r#"{"type":"get_puzzle_reveal","coin_id":"aabb","height":7}"#,
        )
        .unwrap();
        match msg {
            ClientMessage::GetPuzzleReveal { coin_id, height } => {
                assert_eq!((coin_id.as_str(), height), ("aabb", 7));
            }
            _ => panic!("expected GetPuzzleReveal"),
        }
    }

    #[test]
    fn test_puzzle_reveal_of_names_the_spend_of_the_coin() {
        use chia_protocol::{Coin, CoinSpend, Program};

        let spend = |seed: u8| {
            CoinSpend::new(
                Coin::new([seed; 32].into(), [seed + 1; 32].into(), u64::from(seed)),
                Program::from(vec![0xff, seed, 0x80]),
                Program::from(vec![0x80]),
            )
        };
        let spends = [spend(1), spend(5)];
        let coin_id: [u8; 32] = spends[1].coin.coin_id().into();

        let msg = ServerMessage::puzzle_reveal_of(&spends, &coin_id, 42).expect("spent in the block");
        let json = serde_json::to_value(&msg).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "type": "puzzle_reveal",
                "coin_id": hex::encode(coin_id),
                "height": 42,
                "parent_coin_info": hex::encode([5u8; 32]),
                "puzzle_hash": hex::encode([6u8; 32]),
                "amount": 5,
                "puzzle_reveal": "ff0580",
            })
        );
        // A coin the block does not spend has no reveal there.
        assert!(ServerMessage::puzzle_reveal_of(&spends, &[9u8; 32], 42).is_none());
    }

    #[test]
    fn test_server_message_serialize_block_filter() {
        let msg = ServerMessage::BlockFilter {
            height: 42,
            header_hash: "aabb".to_string(),
            filter: "ccdd".to_string(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let roundtrip: ServerMessage = serde_json::from_str(&json).unwrap();
        match roundtrip {
            ServerMessage::BlockFilter {
                height,
                header_hash,
                filter,
            } => {
                assert_eq!(height, 42);
                assert_eq!(header_hash, "aabb");
                assert_eq!(filter, "ccdd");
            }
            _ => panic!("expected BlockFilter"),
        }
    }

    #[test]
    fn test_server_message_serialize_coin_status() {
        let msg = ServerMessage::CoinStatus {
            statuses: vec![
                CoinStatusEntry {
                    coin_id: "aabb".to_string(),
                    spent: true,
                    spent_height: Some(500),
                },
                CoinStatusEntry {
                    coin_id: "ccdd".to_string(),
                    spent: false,
                    spent_height: None,
                },
            ],
        };
        let json = serde_json::to_string(&msg).unwrap();
        let roundtrip: ServerMessage = serde_json::from_str(&json).unwrap();
        match roundtrip {
            ServerMessage::CoinStatus { statuses } => {
                assert_eq!(statuses.len(), 2);
                assert!(statuses[0].spent);
                assert_eq!(statuses[0].spent_height, Some(500));
                assert!(!statuses[1].spent);
                assert_eq!(statuses[1].spent_height, None);
            }
            _ => panic!("expected CoinStatus"),
        }
    }

    #[test]
    fn test_server_message_serialize_chain_info() {
        let msg = ServerMessage::ChainInfo {
            network: "testnet11".to_string(),
            tip_height: 1000,
            indexed_height: 990,
            min_indexed_height: Some(100),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let roundtrip: ServerMessage = serde_json::from_str(&json).unwrap();
        match roundtrip {
            ServerMessage::ChainInfo {
                network,
                tip_height,
                indexed_height,
                ..
            } => {
                assert_eq!(network, "testnet11");
                assert_eq!(tip_height, 1000);
                assert_eq!(indexed_height, 990);
            }
            _ => panic!("expected ChainInfo"),
        }
    }
}
