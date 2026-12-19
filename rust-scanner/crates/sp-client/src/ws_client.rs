//! WebSocket client with reconnection loop, sync protocol, and block processing.
//!
//! Connects to the scanning service, syncs historical blocks via GetBlockRange,
//! subscribes to live block updates, and handles reconnection with exponential
//! backoff and gap recovery. Each block is processed through the scanner and
//! detected coins are stored in the local CoinStore. Label detection and coin
//! spend tracking are integrated into the sync loop.
//!
//! The sync path never skips a block. A silent payment's puzzle hash is not
//! known before the block's tweak points have been run through ECDH, so no
//! block can be ruled out in advance: the client fetches the tweak points and
//! outputs of every block in range and scans all of them. It does not use the
//! server's compact filters or its UTXO-aware range request.
//!
//! A coin detected under a wrapper (a CAT output) is stored only after its
//! lineage is checked (CHIP-0057 "Accepting a CAT Output"): the client asks
//! the server for the puzzle reveal of the coin's parent, checks that the
//! reveal is that coin's puzzle, and stores the coin only if the parent is a
//! `cat_v2` spend of the wrapper's asset (see [`accept_cat_outputs`]).

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use chia_bls::{PublicKey, SecretKey};
use chia_protocol::{Coin, CoinSpend, Program};
use futures_util::sink::SinkExt;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::StreamExt;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use serde::Deserialize;
use sp_common::{generate_label, sort_wrappers, WorkBudget, Wrapper};
use sp_service::layers::{cat_lineage_holds, is_spend_of};
use sp_service::ws::messages::{ClientMessage, CoinStatusEntry, OutputInfo, WrapperInfo};

use crate::coin_store::CoinStore;
use crate::scanner::{self, DetectedCoin, OutputMeta};

/// Maximum backoff duration for reconnection attempts (seconds).
const MAX_BACKOFF_SECS: u64 = 30;

/// The delays between connection attempts of [`run_client_with_backoff`].
///
/// The fields are used as [`Backoff::clamped`] returns them: a zero or very
/// short `initial` is raised to [`Backoff::MIN_DELAY`], and a `max` below
/// `initial` is raised to `initial`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    /// The first delay, and the delay after a session that made progress.
    pub initial: Duration,
    /// The longest delay, and the delay after a refused block.
    pub max: Duration,
}

impl Backoff {
    /// The shortest delay [`run_client_with_backoff`] waits between two
    /// connection attempts, whatever `initial` and `max` say: at most 100
    /// attempts a second.
    pub const MIN_DELAY: Duration = Duration::from_millis(10);

    /// The delays [`run_client_with_backoff`] uses: `initial` raised to at
    /// least [`Backoff::MIN_DELAY`], and `max` raised to at least that
    /// `initial`.
    ///
    /// A zero delay never grows by doubling, so a zero `initial` (or a zero
    /// `max`, which every delay is capped at) would reconnect in a tight loop
    /// to a server that fails every session. An `initial` above `max` would
    /// make the first delay longer than the longest one.
    pub fn clamped(self) -> Backoff {
        let initial = self.initial.max(Self::MIN_DELAY);
        Backoff {
            initial,
            max: self.max.max(initial),
        }
    }
}

impl Default for Backoff {
    /// 1 s, doubling up to 30 s.
    fn default() -> Self {
        Backoff {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(MAX_BACKOFF_SECS),
        }
    }
}

/// Maximum number of blocks to request per GetBlockRange message.
const BLOCK_RANGE_CHUNK: u32 = 1000;

/// Number of live blocks between coin spend-status checks.
const SPEND_CHECK_INTERVAL: u32 = 50;

/// The most entries a block's wrapper list can have; a served list longer
/// than this is refused (see [`process_block`]).
///
/// Every distinct wrapper of a block comes from a spend of a `cat_v2` coin
/// in that block (CHIP-0057 "Wrapper List of a Block"), and every such spend
/// runs the CAT layer. The cheapest CAT spend found, run with clvmr (an eve
/// spend whose inner puzzle is `1` and whose TAIL is `(q)`), costs 78,748; a
/// spend with a lineage proof costs about 107,000. At 50,000 per spend, below
/// both, a block of the maximum cost 11,000,000,000 holds at most 220,000 CAT
/// spends, so no valid block has a longer list. The bound is that high
/// because a lower one could refuse a valid block forever and stop the sync;
/// real blocks hold far fewer (CHIP-0057 "Omitted Wrapper Lists": at most 11
/// assets in a block in its survey).
const MAX_WRAPPERS_PER_BLOCK: usize = 220_000;

/// The most tweak points a block can have; a block served with more is
/// refused (see [`check_block_bounds`]).
///
/// A tweak point belongs to a spend group. The groups of a block are its
/// eligible spends, one group each, and its multi-input groups, which are
/// disjoint and hold at least two eligible spends each: at most 1.5 groups
/// per eligible spend. Every eligible spend runs the standard puzzle, which
/// either outputs `AGG_SIG_ME` (condition cost 1,200,000) or, on the hidden
/// path, runs `pubkey_for_exp` (operator cost 1,325,730): at least 1,200,000
/// per eligible spend. A block of the maximum cost 11,000,000,000 therefore
/// holds at most 9,166 eligible spends and 1.5 * 9,166 = 13,749 tweak points.
const MAX_TWEAK_POINTS_PER_BLOCK: usize = 13_750;

/// The largest product of a block's tweak-point count and wrapper-list
/// length; a block served with more is refused (see [`check_block_bounds`]).
///
/// The product is what the scan costs: each candidate of each tweak point is
/// wrapped once per wrapper. With E eligible spends in a block there are at
/// most T = 1.5 * E tweak points (see [`MAX_TWEAK_POINTS_PER_BLOCK`]). Every
/// distinct wrapper needs a CAT spend, at least 50,000 each (see
/// [`MAX_WRAPPERS_PER_BLOCK`]). At most E of those spends are eligible spends,
/// already counted at 1,200,000 each; the others share the cost that is left:
///
/// W <= E + (11,000,000,000 - 1,200,000 * E) / 50,000 = 220,000 - 23 * E
///
/// T * W <= 1.5 * E * (220,000 - 23 * E), which is largest at
/// E = 220,000 / 46 (about 4,783), where it is 1.5 * 220,000^2 / 92 =
/// 789,130,434.8. No valid block exceeds 790,000,000.
///
/// This refuses a server that claims more than a block can hold; it is not a
/// bound on the work of the scan. A block at the bound can still take hours
/// to scan. The work is bounded by the scan-work budget, charged as the scan
/// runs (`max_scan_work`, default [`DEFAULT_MAX_SCAN_WORK`]). The scan still
/// runs on a blocking thread, not on the async runtime, because a block
/// within the budget can take minutes (see [`ScanContext::process_block`]).
const MAX_TWEAK_WRAPPER_PRODUCT: usize = 790_000_000;

/// The default scan-work budget per block, in work units: a served block
/// whose scan runs out of it is refused (see [`run_client`]).
///
/// The budget is a bound on the work the scan does. It is charged as the
/// scan runs, at every k the scan reaches ([`WorkBudget`]): each candidate
/// puzzle hash tested costs one unit, plus one unit per wrapper of the block
/// (each candidate is wrapped under every wrapper). With L labels scanned
/// (`--max-labels` + 1, the change label included) and W wrappers:
///
/// - a tweak point that matches nothing costs (1 + L) x (1 + W) units, all
///   at k = 0;
/// - each k at which it matches costs at least 1 + W units more, and up to
///   (1 + L) x (1 + W) when only the last label matches.
///
/// So the budget shrinks as `--max-labels` grows. At the default 11 labels,
/// the most tweak points a block can hold (13,750) with the 11 assets of the
/// CHIP's busiest surveyed block cost 13,750 x 12 x 12 = 1,980,000 units
/// when nothing matches, a tenth of the default.
///
/// When the work is mostly wrap hashes (many wrappers), 20,000,000 units are
/// about 256 s, about 4 minutes, on one core at about 12.8 microseconds per
/// wrap hash (CHIP-0057 "Omitted Wrapper Lists": 12.76, 13.04 in a second
/// run). A candidate costs more than a wrap hash, since its puzzle hash takes
/// one or two G1 scalar multiplications (measured at 0.4 to 0.75 ms, against
/// 22 microseconds per wrap hash, on one machine), so a block whose work is
/// mostly candidates takes longer per unit. The budget bounds the work, and
/// the time only through it.
///
/// Unlike the three bounds above, this is a policy, not a validity bound.
/// Within those bounds a server that knows the client's (public) address can
/// serve a block whose scan takes hours, and the client cannot tell it from
/// a valid block, so a block whose scan runs out of the budget is refused.
/// A real block that does is refused too, and the operator raises
/// `--max-scan-work` (it must be at least 1; there is no unlimited value).
pub const DEFAULT_MAX_SCAN_WORK: NonZeroU64 = NonZeroU64::new(20_000_000).unwrap();

/// A served block this client refuses to scan: no valid block looks like it.
/// Reconnecting does not help, since the server serves the same block again.
#[derive(Debug)]
struct RefusedBlock(String);

impl std::fmt::Display for RefusedBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RefusedBlock {}

type WsSink = SplitSink<WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>, Message>;
type WsStream = SplitStream<WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>>;

/// The server's messages as this client reads them.
///
/// The same wire format as [`sp_service::ws::messages::ServerMessage`], with
/// one difference: a `block_data` message without the `wrappers` key reads as
/// `wrappers: None`, not as an empty list. A service built before wrapper
/// lists sends no such key, and a block it serves cannot be told from a block
/// with no CAT spend, so the client must see the difference (see
/// [`BlockRecord::from_served`]).
#[derive(Debug, Deserialize)]
#[serde(tag = "type")]
enum ServerReply {
    #[serde(rename = "block_data")]
    BlockData {
        height: u32,
        tweaks: Vec<String>,
        outputs: Vec<OutputInfo>,
        #[serde(default)]
        wrappers: Option<Vec<WrapperInfo>>,
    },
    #[serde(rename = "chain_info")]
    ChainInfo {
        network: String,
        tip_height: u32,
        indexed_height: u32,
        #[serde(default)]
        min_indexed_height: Option<u32>,
    },
    #[serde(rename = "error")]
    Error { message: String },
    /// Compact filters are not used by the client (see the module docs).
    #[serde(rename = "block_filter")]
    BlockFilter {},
    #[serde(rename = "coin_status")]
    CoinStatus { statuses: Vec<CoinStatusEntry> },
    #[serde(rename = "puzzle_reveal")]
    PuzzleReveal(ServedReveal),
}

/// A `puzzle_reveal` message: a spent coin and its puzzle reveal, in hex, as
/// the server gives them. Nothing in it is trusted before
/// [`ServedReveal::parent_spend`] has checked it.
#[derive(Debug, Deserialize)]
struct ServedReveal {
    coin_id: String,
    height: u32,
    parent_coin_info: String,
    puzzle_hash: String,
    amount: u64,
    puzzle_reveal: String,
}

/// The longest puzzle reveal, in bytes, the client reads. A block's generator
/// costs 12,000 per byte against a block cost limit of 11,000,000,000, so no
/// spend in a valid block has a puzzle reveal of 1,000,000 bytes.
const MAX_PUZZLE_REVEAL_BYTES: usize = 1_000_000;

impl ServedReveal {
    /// The spend of the coin `parent_coin_id` in the block at `height`, with
    /// an empty solution, if this message is the answer asked for and it
    /// checks out: it names that coin and height, the coin it gives has that
    /// ID, and the puzzle reveal hashes to the coin's puzzle hash
    /// ([`is_spend_of`]). Anything else is a server this client cannot use.
    fn parent_spend(&self, parent_coin_id: &[u8; 32], height: u32) -> Result<CoinSpend, RefusedBlock> {
        let refuse = |why: &str| {
            RefusedBlock(format!(
                "the server's puzzle reveal for coin {} at height {height} {why}; the CAT coins \
                 created by that coin cannot be checked, so none is stored and no progress is \
                 recorded",
                hex::encode(parent_coin_id)
            ))
        };
        fn hex32(s: &str) -> Option<[u8; 32]> {
            hex::decode(s).ok()?.try_into().ok()
        }
        if hex32(&self.coin_id) != Some(*parent_coin_id) || self.height != height {
            return Err(refuse("answers another request"));
        }
        if self.puzzle_reveal.len() > 2 * MAX_PUZZLE_REVEAL_BYTES {
            return Err(refuse("is longer than any puzzle reveal of a valid block"));
        }
        let (Some(parent_coin_info), Some(puzzle_hash), Ok(puzzle_reveal)) = (
            hex32(&self.parent_coin_info),
            hex32(&self.puzzle_hash),
            hex::decode(&self.puzzle_reveal),
        ) else {
            return Err(refuse("is not well-formed"));
        };
        let spend = CoinSpend::new(
            Coin::new(parent_coin_info.into(), puzzle_hash.into(), self.amount),
            Program::from(puzzle_reveal),
            Program::from(vec![0x80]),
        );
        if !is_spend_of(&spend, parent_coin_id) {
            return Err(refuse("is not the puzzle of that coin"));
        }
        Ok(spend)
    }
}

/// One block as the server sent it: the tweak points, outputs and wrapper
/// list of a single height. Built from every `BlockData` the client receives,
/// whether it is scanned at once or queued until earlier heights are scanned.
struct BlockRecord {
    height: u32,
    tweaks: Vec<String>,
    outputs: Vec<OutputInfo>,
    wrappers: Vec<WrapperInfo>,
}

impl BlockRecord {
    /// The block of a `block_data` message, or an error if the message has no
    /// wrapper list.
    ///
    /// A server that does not send wrapper lists (CHIP-0057 Extension to
    /// CATs) makes every CAT payment undetectable, and with it every later
    /// output of the same spend group (CHIP-0057 "Omitted Wrapper Lists").
    /// Scanning its blocks and recording progress would use up the one-time
    /// rescan after the coin-store migration without finding them, so the
    /// block is refused before anything is scanned or recorded: the sync
    /// fails, the refusal is logged as an error, and the client retries at
    /// the longest backoff delay until the service is upgraded (see
    /// [`run_client_with_backoff`]).
    /// `wrappers: []` is a block with no CAT spend and is scanned as usual.
    fn from_served(
        height: u32,
        tweaks: Vec<String>,
        outputs: Vec<OutputInfo>,
        wrappers: Option<Vec<WrapperInfo>>,
    ) -> Result<Self, RefusedBlock> {
        let Some(wrappers) = wrappers else {
            return Err(RefusedBlock(format!(
                "the server sent block {height} without a wrapper list: it does not \
                 implement the CHIP-0057 Extension to CATs, so every CAT payment (and \
                 every later output of its spend group) would be missed; nothing is \
                 scanned and no progress is recorded until the service is upgraded"
            )));
        };
        Ok(BlockRecord {
            height,
            tweaks,
            outputs,
            wrappers,
        })
    }
}

/// Build a label map from the scan secret key for label indices 0..=max_label.
///
/// The map keys are the 48-byte serialized label public keys, and values are
/// the label indices m. This is used by the scanner for forward-computation
/// label detection. An index whose label scalar is zero cannot be used as a
/// label and is left out.
fn build_label_map(scan_sk: &SecretKey, max_label: u32) -> HashMap<[u8; 48], u32> {
    let mut labels = HashMap::new();
    for m in 0..=max_label {
        if let Ok((_scalar, label_pk)) = generate_label(scan_sk, m) {
            labels.insert(label_pk.to_bytes(), m);
        }
    }
    labels
}

/// The value `last_scanned_height` must have before catch-up starts, so that
/// the first block the server can serve is scanned.
///
/// `last_scanned` is the highest height already scanned; catch-up starts at
/// the height after it. If the server's index begins above that, catch-up
/// starts AT `min_indexed_height`: that block is the first one served and must
/// be scanned, so the height before it is returned.
fn resume_height(last_scanned: u32, min_indexed_height: Option<u32>) -> u32 {
    match min_indexed_height {
        Some(min_h) if last_scanned.saturating_add(1) < min_h => min_h - 1,
        _ => last_scanned,
    }
}

/// Parse hex-encoded tweak strings and output info into scanner-compatible types.
///
/// Tweak points come from another party, so each one is checked before it is
/// ever multiplied by the scan secret key (CHIP-0057 "Tweak Points"): it must
/// be a valid element of the prime-order G1 subgroup (`PublicKey::from_bytes`
/// validates this) and must not be the identity element.
///
/// Invalid entries are skipped with a warning log. A repeated tweak point is
/// kept once, at its first position: the same point gives the same shared
/// secret and so the same candidates and detections, and scanning it again
/// would only spend the scan-work budget.
fn parse_block_for_scanning(
    tweaks_hex: &[String],
    outputs: &[OutputInfo],
) -> (Vec<PublicKey>, Vec<OutputMeta>) {
    let mut tweak_points = Vec::with_capacity(tweaks_hex.len());
    let mut seen_points: HashSet<[u8; 48]> = HashSet::with_capacity(tweaks_hex.len());
    let mut repeated = 0usize;
    for tweak_hex in tweaks_hex {
        match hex::decode(tweak_hex) {
            Ok(bytes) if bytes.len() == 48 => {
                let arr: [u8; 48] = bytes.try_into().unwrap();
                match PublicKey::from_bytes(&arr) {
                    Ok(pk) if pk.is_inf() => {
                        tracing::warn!("Skipping identity tweak point");
                    }
                    Ok(pk) if !seen_points.insert(pk.to_bytes()) => repeated += 1,
                    Ok(pk) => tweak_points.push(pk),
                    Err(e) => tracing::warn!("Invalid tweak public key: {}", e),
                }
            }
            Ok(bytes) => {
                tracing::warn!(
                    "Tweak hex wrong length: expected 96 hex chars (48 bytes), got {} bytes",
                    bytes.len()
                );
            }
            Err(e) => {
                tracing::warn!("Invalid tweak hex: {}", e);
            }
        }
    }
    if repeated > 0 {
        tracing::warn!("Skipping {} repeated tweak point(s)", repeated);
    }

    let mut output_metas = Vec::with_capacity(outputs.len());
    for output in outputs {
        let puzzle_hash = match hex::decode(&output.puzzle_hash) {
            Ok(b) if b.len() == 32 => {
                let arr: [u8; 32] = b.try_into().unwrap();
                arr
            }
            _ => {
                tracing::warn!("Invalid puzzle_hash hex in output");
                continue;
            }
        };
        let coin_id = match hex::decode(&output.coin_id) {
            Ok(b) if b.len() == 32 => {
                let arr: [u8; 32] = b.try_into().unwrap();
                arr
            }
            _ => {
                tracing::warn!("Invalid coin_id hex in output");
                continue;
            }
        };
        let parent_coin_id = match hex::decode(&output.parent_coin_id) {
            Ok(b) if b.len() == 32 => {
                let arr: [u8; 32] = b.try_into().unwrap();
                arr
            }
            _ => {
                tracing::warn!("Invalid parent_coin_id hex in output");
                continue;
            }
        };
        output_metas.push(OutputMeta {
            puzzle_hash,
            coin_id,
            amount: output.amount,
            parent_coin_id,
        });
    }

    (tweak_points, output_metas)
}

/// Parse the block's wrapper list as served: the distinct valid wrappers, in
/// the CHIP's order ([`sort_wrappers`]), so each is scanned once however
/// often the server repeats it.
///
/// An entry whose `asset_id` is not 32 bytes of hex, or whose
/// `hidden_puzzle_hash` is neither null nor 32 bytes of hex, is skipped with a
/// warning, like an invalid tweak point. The block is still scanned bare and
/// under every valid wrapper: a dropped entry can only cause a missed
/// detection (CHIP-0057 "Omitted Wrapper Lists"), never a false one.
fn parse_wrappers(wrappers: &[WrapperInfo]) -> Vec<Wrapper> {
    sort_wrappers(wrappers.iter().filter_map(|info| {
        let wrapper = info.to_wrapper();
        if wrapper.is_none() {
            tracing::warn!(
                "Skipping invalid wrapper entry (asset_id {:?}, hidden_puzzle_hash {:?})",
                info.asset_id,
                info.hidden_puzzle_hash
            );
        }
        wrapper
    }))
}

/// Refuse a served block that no valid block resembles, before any work is
/// done on it: more than [`MAX_WRAPPERS_PER_BLOCK`] wrapper entries, more
/// than [`MAX_TWEAK_POINTS_PER_BLOCK`] tweak points, or a product of the two
/// above [`MAX_TWEAK_WRAPPER_PRODUCT`]. The raw entries are counted, so
/// duplicates and invalid entries count too. The error names the block and
/// the counts.
fn check_block_bounds(block: &BlockRecord) -> Result<(), RefusedBlock> {
    let height = block.height;
    let tweaks = block.tweaks.len();
    let wrappers = block.wrappers.len();
    if wrappers > MAX_WRAPPERS_PER_BLOCK {
        return Err(RefusedBlock(format!(
            "block {height}: the server sent {wrappers} wrapper entries, more than a block \
             can hold ({MAX_WRAPPERS_PER_BLOCK}); the block is refused"
        )));
    }
    if tweaks > MAX_TWEAK_POINTS_PER_BLOCK {
        return Err(RefusedBlock(format!(
            "block {height}: the server sent {tweaks} tweak points, more than a block can \
             hold ({MAX_TWEAK_POINTS_PER_BLOCK}); the block is refused"
        )));
    }
    let product = tweaks.saturating_mul(wrappers);
    if product > MAX_TWEAK_WRAPPER_PRODUCT {
        return Err(RefusedBlock(format!(
            "block {height}: the server sent {tweaks} tweak points and {wrappers} wrapper \
             entries, more than a block can hold together ({tweaks} * {wrappers} = {product}, \
             at most {MAX_TWEAK_WRAPPER_PRODUCT}); the block is refused"
        )));
    }
    Ok(())
}

/// The scanning half of processing a block: check the block against the bounds
/// ([`check_block_bounds`]), then test each candidate puzzle hash bare and
/// under every wrapper of the block's served wrapper list, charging the work
/// to a scan-work budget of `max_scan_work` units as the scan runs
/// ([`scanner::scan_block_budgeted`]). Touches no store, so it can run on a
/// blocking thread.
///
/// The budget is charged per candidate at every k the scan reaches (see
/// [`DEFAULT_MAX_SCAN_WORK`]), so it bounds the work the scan does: a block
/// with no valid outputs or no valid tweak points costs nothing, and a
/// repeated tweak point is scanned and charged once
/// ([`parse_block_for_scanning`]). A block whose scan runs out of the budget
/// is refused with [`RefusedBlock`]; what was found before that is dropped,
/// so nothing of the block is stored and no progress is recorded.
fn scan_served_block(
    block: &BlockRecord,
    scan_sk: &SecretKey,
    spend_pk: &PublicKey,
    labels: Option<&HashMap<[u8; 48], u32>>,
    max_scan_work: NonZeroU64,
) -> Result<Vec<DetectedCoin>, RefusedBlock> {
    check_block_bounds(block)?;
    let (tweak_points, output_metas) = parse_block_for_scanning(&block.tweaks, &block.outputs);
    let wrappers = parse_wrappers(&block.wrappers);
    let budget = max_scan_work.get();
    scanner::scan_block_budgeted(
        scan_sk,
        spend_pk,
        &tweak_points,
        &output_metas,
        &wrappers,
        labels,
        &mut WorkBudget::new(budget),
    )
    .map_err(|over| {
        let (height, position, k) = (block.height, over.tweak_point, over.k);
        let (points, wrappers) = (tweak_points.len(), wrappers.len());
        RefusedBlock(format!(
            "block {height}: its scan ran out of the scan-work budget of {budget} units at \
             tweak point {position} of {points}, k = {k} ({wrappers} wrappers, so each \
             candidate costs {} units); the block is refused, nothing is stored and no \
             progress is recorded (raise --max-scan-work if this is a real block)",
            wrappers.saturating_add(1)
        ))
    })
}

/// Scan a single block and store any detected coins.
///
/// A block that no valid block resembles is refused before anything is
/// scanned ([`check_block_bounds`]), and so is a block whose scan runs out of
/// the scan-work budget `max_scan_work` ([`scan_served_block`]); the sync then
/// fails and reconnects.
///
/// Needs the scan secret key and the spend PUBLIC key only. What is stored per
/// coin is the combined tweak, never a secret key. Storing is idempotent, so a
/// block may be processed more than once.
///
/// Does not touch `last_scanned_height`; the caller records progress once it
/// knows that no lower height is still outstanding.
///
/// Returns the number of detected coins.
///
/// A test helper for the scan: it stores a coin detected under a wrapper
/// without the lineage check. A sync session never does; it goes through
/// [`ScanContext::process_block`] and [`accept_cat_outputs`].
#[cfg(test)]
fn process_block(
    block: &BlockRecord,
    store: &CoinStore,
    scan_sk: &SecretKey,
    spend_pk: &PublicKey,
    labels: Option<&HashMap<[u8; 48], u32>>,
    max_scan_work: NonZeroU64,
) -> Result<u32, Box<dyn std::error::Error>> {
    let detected = scan_served_block(block, scan_sk, spend_pk, labels, max_scan_work)?;
    store_detections(store, block.height, &detected)
}

/// The storing half of processing a block: store the coins detected in the
/// block at `height` and log each one. Returns the number of coins.
fn store_detections(
    store: &CoinStore,
    height: u32,
    detected: &[DetectedCoin],
) -> Result<u32, Box<dyn std::error::Error>> {
    for coin in detected {
        store.store_detected_coin(
            &coin.coin_id,
            &coin.puzzle_hash,
            coin.amount,
            coin.tweak.as_bytes(),
            coin.k,
            height,
            &coin.parent_coin_id,
            coin.label,
            coin.wrapper.as_ref(),
        )?;

        let label_str = match coin.label {
            Some(m) => format!(" (label m={})", m),
            None => String::new(),
        };
        let asset = match &coin.wrapper {
            Some(w) => hex::encode(w.asset_id),
            None => "XCH".to_string(),
        };
        tracing::info!(
            "Block {}: detected coin {} asset={} amount={} k={}{}",
            height,
            hex::encode(coin.coin_id),
            asset,
            coin.amount,
            coin.k,
            label_str
        );
    }

    Ok(detected.len() as u32)
}

/// Read and deserialize the next server message from the WebSocket stream.
async fn read_server_message(
    stream: &mut WsStream,
) -> Result<ServerReply, Box<dyn std::error::Error>> {
    let msg = stream
        .next()
        .await
        .ok_or("WebSocket stream closed")?
        .map_err(|e| -> Box<dyn std::error::Error> { Box::new(e) })?;

    let text = msg.into_text()?;
    let server_msg: ServerReply = serde_json::from_str(&text)?;
    Ok(server_msg)
}

async fn send_client_message(
    sink: &mut WsSink,
    msg: &ClientMessage,
) -> Result<(), Box<dyn std::error::Error>> {
    sink.send(Message::Text(serde_json::to_string(msg)?.into()))
        .await?;
    Ok(())
}

/// The keys, label set and scan-work budget a sync session scans with.
struct ScanContext<'a> {
    store: &'a CoinStore,
    scan_sk: SecretKey,
    spend_pk: PublicKey,
    labels: Arc<HashMap<[u8; 48], u32>>,
    max_scan_work: NonZeroU64,
}

impl ScanContext<'_> {
    /// Scan `block` ([`scan_served_block`]) and store the detected XCH coins
    /// ([`store_detections`]). The coins detected under a wrapper are not
    /// stored: they are appended to `unchecked` with the block's height, for
    /// [`accept_cat_outputs`].
    ///
    /// The scan runs on tokio's blocking thread pool, not on the async
    /// runtime: within the scan-work budget (`max_scan_work`) a block can
    /// still take minutes to scan, and that must not hold a runtime worker
    /// thread.
    /// Only the storing, which is short, runs here.
    async fn process_block(
        &self,
        block: BlockRecord,
        unchecked: &mut Vec<(u32, DetectedCoin)>,
    ) -> Result<u32, Box<dyn std::error::Error>> {
        let height = block.height;
        let scan_sk = self.scan_sk.clone();
        let spend_pk = self.spend_pk;
        let labels = Arc::clone(&self.labels);
        let max_scan_work = self.max_scan_work;
        let detected = tokio::task::spawn_blocking(move || {
            scan_served_block(&block, &scan_sk, &spend_pk, Some(&labels), max_scan_work)
        })
        .await??;
        let (cat, xch): (Vec<DetectedCoin>, Vec<DetectedCoin>) =
            detected.into_iter().partition(|coin| coin.wrapper.is_some());
        unchecked.extend(cat.into_iter().map(|coin| (height, coin)));
        store_detections(self.store, height, &xch)
    }
}

/// Whether the ID the server gave for a detected coin is the ID of the coin
/// with that parent, puzzle hash and amount. The lineage check is made on the
/// parent the server names, so the name has to be the coin's own.
fn coin_id_is_consistent(coin: &DetectedCoin) -> bool {
    let id = Coin::new(coin.parent_coin_id.into(), coin.coin_puzzle_hash.into(), coin.amount).coin_id();
    <[u8; 32]>::from(id) == coin.coin_id
}

/// Ask the server for the puzzle reveal of `parent_coin_id`, spent in the
/// block at `height`, and wait for the answer.
///
/// Called only when no answer to an earlier range request is outstanding, so
/// what arrives before the answer is a live push (queued in `pending`) or a
/// coin status. A server error fails the sync: the server cannot give the
/// reveal (it has no Chia DB, or it was built before `get_puzzle_reveal`), or
/// it reports dropped pushes; the caller reconnects and scans the block again.
/// An answer that does not check out refuses the block
/// ([`ServedReveal::parent_spend`]).
async fn request_parent_spend(
    sink: &mut WsSink,
    stream: &mut WsStream,
    store: &CoinStore,
    height: u32,
    parent_coin_id: &[u8; 32],
    pending: &mut VecDeque<BlockRecord>,
) -> Result<CoinSpend, Box<dyn std::error::Error>> {
    send_client_message(
        sink,
        &ClientMessage::GetPuzzleReveal {
            coin_id: hex::encode(parent_coin_id),
            height,
        },
    )
    .await?;
    loop {
        match read_server_message(stream).await? {
            ServerReply::PuzzleReveal(served) => {
                return Ok(served.parent_spend(parent_coin_id, height)?);
            }
            ServerReply::BlockData {
                height,
                tweaks,
                outputs,
                wrappers,
            } => pending.push_back(BlockRecord::from_served(height, tweaks, outputs, wrappers)?),
            ServerReply::CoinStatus { statuses } => apply_coin_statuses(store, &statuses)?,
            ServerReply::Error { message } => {
                return Err(format!(
                    "server error while waiting for the puzzle reveal of coin {} at height \
                     {height}: {message}; the CAT coins created by that coin cannot be checked, \
                     so none is stored and no progress is recorded",
                    hex::encode(parent_coin_id)
                )
                .into());
            }
            ServerReply::ChainInfo { .. } | ServerReply::BlockFilter { .. } => {}
        }
    }
}

/// Check the lineage of every coin detected under a wrapper and store the
/// ones that have it (CHIP-0057 "Accepting a CAT Output").
///
/// `unchecked` holds the coins [`ScanContext::process_block`] found under a
/// wrapper, each with its block's height. A coin's parent is spent in the
/// block that creates the coin, so its puzzle reveal is asked for at that
/// height ([`request_parent_spend`]), once per parent. A coin is stored only
/// if the parent's puzzle reveal is exactly `cat_v2` of the wrapper's asset
/// ([`cat_lineage_holds`]). A coin that fails is logged and not stored: it
/// was a match at its index k (the scan went on to k + 1), and is not a
/// payment.
///
/// The caller records progress for the coins' blocks only after this
/// returns, so a session that ends before the answers arrive scans those
/// blocks again.
async fn accept_cat_outputs(
    sink: &mut WsSink,
    stream: &mut WsStream,
    ctx: &ScanContext<'_>,
    unchecked: Vec<(u32, DetectedCoin)>,
    pending: &mut VecDeque<BlockRecord>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut parents: HashMap<(u32, [u8; 32]), CoinSpend> = HashMap::new();
    for (height, coin) in unchecked {
        let Some(wrapper) = coin.wrapper else {
            store_detections(ctx.store, height, &[coin])?;
            continue;
        };
        if !coin_id_is_consistent(&coin) {
            return Err(Box::new(RefusedBlock(format!(
                "block {height}: the server's output {} is not the coin of its parent, puzzle \
                 hash and amount, so its CAT lineage cannot be checked; nothing of it is stored \
                 and no progress is recorded",
                hex::encode(coin.coin_id)
            ))));
        }
        let parent = match parents.entry((height, coin.parent_coin_id)) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(unknown) => unknown.insert(
                request_parent_spend(sink, stream, ctx.store, height, &coin.parent_coin_id, pending)
                    .await?,
            ),
        };
        if cat_lineage_holds(&wrapper, parent) {
            store_detections(ctx.store, height, &[coin])?;
        } else {
            tracing::warn!(
                "Block {}: coin {} matched at k={} under asset {} but was not created by a CAT \
                 spend of that asset: not a payment, not stored",
                height,
                hex::encode(coin.coin_id),
                coin.k,
                hex::encode(wrapper.asset_id)
            );
        }
    }
    Ok(())
}

/// Fetch and scan EVERY block the server holds in `start..=end`.
///
/// The range is requested in chunks with plain `GetBlockRange` (tweak points
/// and outputs for each indexed block); nothing is pre-filtered. Progress
/// (`last_scanned_height`) is recorded only after a whole chunk has arrived
/// without a server error and the lineage of its CAT detections has been
/// checked ([`accept_cat_outputs`]), so an interrupted chunk is fetched again
/// in full.
/// A server error fails the sync; the caller reconnects and resumes from the
/// recorded height.
///
/// Blocks pushed by the server for heights above `end` (live updates that
/// arrive while the range is being fetched) are queued in `pending`, in
/// arrival order, to be handled after the range.
async fn sync_range(
    sink: &mut WsSink,
    stream: &mut WsStream,
    ctx: &ScanContext<'_>,
    start: u32,
    end: u32,
    pending: &mut VecDeque<BlockRecord>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut chunk_start = start;
    while chunk_start <= end {
        let chunk_end = chunk_start
            .saturating_add(BLOCK_RANGE_CHUNK - 1)
            .min(end);

        send_client_message(
            sink,
            &ClientMessage::GetBlockRange {
                start: chunk_start,
                end: chunk_end,
            },
        )
        .await?;
        // The ChainInfo reply marks the end of the range response.
        send_client_message(sink, &ClientMessage::GetChainInfo).await?;

        // Coins detected under a wrapper in this chunk; their lineage is
        // checked once the whole chunk has arrived.
        let mut unchecked: Vec<(u32, DetectedCoin)> = Vec::new();
        loop {
            match read_server_message(stream).await? {
                ServerReply::BlockData {
                    height,
                    tweaks,
                    outputs,
                    wrappers,
                } => {
                    // Refused before anything is scanned or recorded.
                    let block = BlockRecord::from_served(height, tweaks, outputs, wrappers)?;
                    if height > end {
                        pending.push_back(block);
                    } else if height >= chunk_start {
                        ctx.process_block(block, &mut unchecked).await?;
                    }
                    // Heights below chunk_start are already scanned.
                }
                ServerReply::ChainInfo { .. } => break,
                ServerReply::CoinStatus { statuses } => {
                    apply_coin_statuses(ctx.store, &statuses)?;
                }
                ServerReply::Error { message } => {
                    return Err(format!(
                        "server error while syncing blocks {}-{}: {}",
                        chunk_start, chunk_end, message
                    )
                    .into());
                }
                ServerReply::BlockFilter { .. } | ServerReply::PuzzleReveal(_) => {}
            }
        }

        accept_cat_outputs(sink, stream, ctx, unchecked, pending).await?;
        ctx.store.update_last_scanned_height(chunk_end)?;
        if chunk_end == u32::MAX {
            break;
        }
        chunk_start = chunk_end + 1;
    }
    Ok(())
}

/// Mark the coins a CoinStatus response reports as spent, and log the balance.
fn apply_coin_statuses(
    store: &CoinStore,
    statuses: &[CoinStatusEntry],
) -> Result<(), Box<dyn std::error::Error>> {
    for status in statuses {
        if !status.spent {
            continue;
        }
        let id_bytes: Option<[u8; 32]> = hex::decode(&status.coin_id)
            .ok()
            .and_then(|b| b.try_into().ok());
        if let (Some(id_bytes), Some(height)) = (id_bytes, status.spent_height) {
            store.mark_coin_spent(&id_bytes, height)?;
            tracing::info!("Coin {} spent at height {}", status.coin_id, height);
        }
    }
    let (unspent, spent) = store.get_balance()?;
    tracing::info!(
        "Balance: {} mojos unspent, {} mojos spent",
        unspent,
        spent
    );
    Ok(())
}

/// Ask the server for the spend status of all unspent coins.
///
/// Only sends the request. Returns false if there was nothing to ask about.
async fn request_coin_statuses(
    sink: &mut WsSink,
    store: &CoinStore,
) -> Result<bool, Box<dyn std::error::Error>> {
    let unspent_ids = store.get_unspent_coin_ids()?;
    if unspent_ids.is_empty() {
        return Ok(false);
    }
    let coin_ids: Vec<String> = unspent_ids.iter().map(hex::encode).collect();
    send_client_message(sink, &ClientMessage::CheckCoinStatus { coin_ids }).await?;
    Ok(true)
}

/// Check spend status of unspent coins and wait for the answer.
///
/// Must only be called while NOT subscribed to live blocks: it takes the next
/// message as the answer, which is only safe when the server cannot push a
/// block in between. Returns false if the server cannot report coin status.
async fn check_coin_spends_before_subscribe(
    sink: &mut WsSink,
    stream: &mut WsStream,
    store: &CoinStore,
) -> Result<bool, Box<dyn std::error::Error>> {
    if !request_coin_statuses(sink, store).await? {
        return Ok(true);
    }
    match read_server_message(stream).await? {
        ServerReply::CoinStatus { statuses } => {
            apply_coin_statuses(store, &statuses)?;
            Ok(true)
        }
        ServerReply::Error { message } => {
            tracing::debug!("Coin status check unavailable: {}", message);
            Ok(false)
        }
        _ => Ok(true),
    }
}

/// Run a single sync session on an established WebSocket connection.
///
/// 1. Sends GetChainInfo to learn the indexed height
/// 2. Catches up: fetches and scans every block from the last scanned height
///    (or the server's first indexed block) to the indexed height
/// 3. Checks coin spend status after catch-up
/// 4. Subscribes to live block updates, then scans whatever the server
///    indexed between step 1 and the subscription
/// 5. Processes live blocks in height order. A pushed block that is not the
///    direct successor of the last scanned height first triggers a range
///    request for the heights in between, so a missed push never skips a block.
async fn sync_loop(
    ws: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
    store: &CoinStore,
    scan_sk: &SecretKey,
    spend_pk: &PublicKey,
    max_labels: u32,
    max_scan_work: NonZeroU64,
) -> Result<(), Box<dyn std::error::Error>> {
    let (mut sink, mut stream) = ws.split();

    // Label map for indices 0..=max_labels. The scanner checks the change
    // label m = 0 whatever is passed here.
    let ctx = ScanContext {
        store,
        scan_sk: scan_sk.clone(),
        spend_pk: *spend_pk,
        labels: Arc::new(build_label_map(scan_sk, max_labels)),
        max_scan_work,
    };

    // Step 1: Get chain info
    send_client_message(&mut sink, &ClientMessage::GetChainInfo).await?;

    let chain_info = read_server_message(&mut stream).await?;
    let (indexed_height, min_indexed_height) = match chain_info {
        ServerReply::ChainInfo {
            ref network,
            indexed_height,
            tip_height,
            min_indexed_height,
            ..
        } => {
            tracing::info!(
                "Connected to {} network, tip={}, indexed={}, min={}",
                network,
                tip_height,
                indexed_height,
                min_indexed_height.map_or("0".to_string(), |h| h.to_string())
            );
            (indexed_height, min_indexed_height)
        }
        _ => {
            return Err("Expected ChainInfo response, got something else".into());
        }
    };

    // Step 2: Historical catch-up over every block in range.
    let mut last_scanned = store.get_last_scanned_height()?;

    // If the server's index starts above our position, start at its first
    // indexed block (that block included). The new position is not stored
    // here: sync_range records progress only once the server has served the
    // blocks, with their wrapper lists, so a server this client refuses
    // moves nothing.
    let resume = resume_height(last_scanned, min_indexed_height);
    if resume != last_scanned {
        tracing::info!(
            "Server index starts at height {}; resuming from there (was at {})",
            resume + 1,
            last_scanned
        );
        last_scanned = resume;
    }

    // Nothing can be pushed before we subscribe, but sync_range needs a queue.
    let mut pending: VecDeque<BlockRecord> = VecDeque::new();

    if last_scanned < indexed_height {
        tracing::info!(
            "Historical catch-up: scanning blocks {} to {}",
            last_scanned + 1,
            indexed_height
        );
        sync_range(
            &mut sink,
            &mut stream,
            &ctx,
            last_scanned + 1,
            indexed_height,
            &mut pending,
        )
        .await?;
        tracing::info!(
            "Historical catch-up complete at height {}",
            indexed_height
        );
    } else {
        tracing::info!("Already synced to indexed height {}", indexed_height);
    }

    // Step 3: Check coin spend status after catch-up
    let coin_status_available =
        match check_coin_spends_before_subscribe(&mut sink, &mut stream, store).await {
            Ok(available) => available,
            Err(e) => {
                tracing::warn!("Post-catchup coin spend check failed: {}", e);
                return Err(e);
            }
        };

    // Step 4: Subscribe to live blocks
    send_client_message(&mut sink, &ClientMessage::Subscribe).await?;

    // The acknowledgment (ChainInfo) carries the indexed height at the moment
    // of subscribing. Blocks indexed while we were catching up lie between our
    // position and that height and will not be pushed: fetch them now.
    let subscribed_at = match read_server_message(&mut stream).await? {
        ServerReply::ChainInfo { indexed_height, .. } => indexed_height,
        _ => return Err("Expected ChainInfo acknowledgment of Subscribe".into()),
    };
    tracing::info!("Subscribed to live blocks");

    let last_scanned = store.get_last_scanned_height()?;
    if last_scanned < subscribed_at {
        sync_range(
            &mut sink,
            &mut stream,
            &ctx,
            last_scanned + 1,
            subscribed_at,
            &mut pending,
        )
        .await?;
    }

    // Step 5: Process live blocks with periodic spend checking
    let mut live_block_count = 0u32;
    loop {
        let block = match pending.pop_front() {
            Some(block) => block,
            None => match read_server_message(&mut stream).await? {
                ServerReply::BlockData {
                    height,
                    tweaks,
                    outputs,
                    wrappers,
                } => BlockRecord::from_served(height, tweaks, outputs, wrappers)?,
                ServerReply::CoinStatus { statuses } => {
                    apply_coin_statuses(store, &statuses)?;
                    continue;
                }
                ServerReply::Error { message } => {
                    // Not fatal here: if the server dropped pushes, the next
                    // pushed block's height shows the gap and it is refetched.
                    tracing::warn!("Server error: {}", message);
                    continue;
                }
                _ => continue,
            },
        };

        let height = block.height;
        let last_scanned = store.get_last_scanned_height()?;
        if height <= last_scanned {
            continue; // already scanned
        }
        if height > last_scanned + 1 {
            // One or more pushes may have been missed. Fetch everything the
            // server holds below this block before scanning it.
            tracing::info!(
                "Live block {} is ahead of last scanned {}; fetching blocks in between",
                height,
                last_scanned
            );
            sync_range(
                &mut sink,
                &mut stream,
                &ctx,
                last_scanned + 1,
                height - 1,
                &mut pending,
            )
            .await?;
        }

        let mut unchecked: Vec<(u32, DetectedCoin)> = Vec::new();
        ctx.process_block(block, &mut unchecked).await?;
        accept_cat_outputs(&mut sink, &mut stream, &ctx, unchecked, &mut pending).await?;
        store.update_last_scanned_height(height)?;

        live_block_count += 1;
        if coin_status_available && live_block_count.is_multiple_of(SPEND_CHECK_INTERVAL) {
            // The answer arrives in this loop as a CoinStatus message; it is
            // not awaited here, because a pushed block could arrive first.
            if let Err(e) = request_coin_statuses(&mut sink, store).await {
                tracing::warn!("Coin spend check failed: {}", e);
            }
        }
    }
}

/// Run the WebSocket client with automatic reconnection and gap recovery.
///
/// This function never returns under normal operation. It maintains a persistent
/// connection to the scanning service, reconnecting with exponential backoff
/// (1s, 2s, 4s, ... capped at 30s, see [`run_client_with_backoff`]) after
/// a session ends.
///
/// On each (re)connection, the sync loop:
/// 1. Queries GetChainInfo for the current indexed height
/// 2. Fetches and scans every block since the last scanned height via
///    GetBlockRange (gap recovery)
/// 3. Checks coin spend status
/// 4. Subscribes for live block updates
///
/// Syncing needs the scan secret key and the spend PUBLIC key only; the spend
/// secret key is never required here.
///
/// Labels with indices 0..=max_labels are scanned for. The change label m = 0
/// is always included.
///
/// A served block whose scan runs out of the scan-work budget of
/// `max_scan_work` units (charged per candidate tested, at every k the scan
/// reaches) is refused; see [`DEFAULT_MAX_SCAN_WORK`].
pub async fn run_client(
    url: &str,
    store: &CoinStore,
    scan_sk: &SecretKey,
    spend_pk: &PublicKey,
    max_labels: u32,
    max_scan_work: NonZeroU64,
) {
    run_client_with_backoff(
        url,
        store,
        scan_sk,
        spend_pk,
        max_labels,
        max_scan_work,
        Backoff::default(),
    )
    .await
}

/// [`run_client`] with the given delays between connection attempts.
///
/// The delay starts at `backoff.initial` and doubles after every attempt, up
/// to `backoff.max`. It goes back to `backoff.initial` only after a session
/// that made progress (`last_scanned_height` moved up), not when a connection
/// opens: a server that accepts the connection and then fails every sync is
/// retried less and less often, not at the initial delay forever.
///
/// A refused block (a server that sends no wrapper lists, a block with more
/// tweak points or wrapper entries than any valid block, or a block whose scan
/// runs out of the scan-work budget `max_scan_work`, see
/// [`DEFAULT_MAX_SCAN_WORK`]) is not fixed by reconnecting, since the server
/// serves the same block again. It is logged at `error` with the reason, and
/// the next attempt waits `backoff.max` at once.
///
/// `backoff` is used as [`Backoff::clamped`] returns it, so no delay is
/// shorter than [`Backoff::MIN_DELAY`] and none is longer than its `max`.
pub async fn run_client_with_backoff(
    url: &str,
    store: &CoinStore,
    scan_sk: &SecretKey,
    spend_pk: &PublicKey,
    max_labels: u32,
    max_scan_work: NonZeroU64,
    backoff: Backoff,
) {
    let backoff = backoff.clamped();
    let mut delay = backoff.initial;
    loop {
        tracing::info!("Connecting to {}...", url);
        match tokio_tungstenite::connect_async(url).await {
            Ok((ws, _response)) => {
                tracing::info!("Connected to {}", url);
                let before = store.get_last_scanned_height().ok();
                let result = sync_loop(ws, store, scan_sk, spend_pk, max_labels, max_scan_work).await;
                let after = store.get_last_scanned_height().ok();
                if matches!((before, after), (Some(b), Some(a)) if a > b) {
                    delay = backoff.initial;
                }
                match result {
                    Ok(()) => tracing::info!("Connection closed normally"),
                    Err(e) => match e.downcast_ref::<RefusedBlock>() {
                        Some(refused) => {
                            delay = backoff.max;
                            tracing::error!(
                                "Sync refused, and reconnecting cannot fix it (retrying every \
                                 {:.1} s): {}",
                                delay.as_secs_f64(),
                                refused
                            );
                        }
                        None => tracing::warn!("Sync failed: {}", e),
                    },
                }
            }
            Err(e) => {
                tracing::warn!("Connection failed: {}", e);
            }
        }
        tracing::info!("Reconnecting in {:.1} seconds...", delay.as_secs_f64());
        tokio::time::sleep(delay).await;
        delay = delay.saturating_mul(2).min(backoff.max);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::derive_onetime_sk_from_tweak;

    // Given recipient keys and values of CHIP Test Vector 1.
    const TV1_SCAN_SK: &str = "132567e4dec19a4f50d9e9a549f16283dfb5aa4ad1ffdb6a505fcfcc56a690f6";
    const TV1_SPEND_SK: &str = "53d140b312a0e16316314274eb6398e15706d100fe8a754990540febd931b087";
    const TV1_SENDER_PK: &str = "8d9a5ed9c9b1a58476b07262007c636d775f2a33f0533737f3b3b0eaf99a8c0c51b3f2d87dc03a657e07f1828ab760fa";
    const TV1_INPUT_HASH: &str = "38a1c8379cceb0fbebfdf3016707e54a1c7e9d21afb9489b9cc58f6055cc9411";
    const TV1_PH: &str = "c634e0e39d1eac60ca7c7b04b8a91ab9f045c44f5bc5555d91f115d0861789db";
    const TV1_T0: &str = "4fe606f09d9f66e5fd01801b940f4de9ef4d1349e9852b7b0d8091e102463990";
    const TV1_ONETIME_SK: &str = "2fc9a05086a2cb00dff8ea8875d10ec5f2964047e81144c59dd4a1cddb77ea16";

    fn sk(hex_str: &str) -> SecretKey {
        let bytes: [u8; 32] = hex::decode(hex_str).unwrap().try_into().unwrap();
        SecretKey::from_bytes(&bytes).unwrap()
    }

    fn tv1_tweak_hex() -> String {
        let pk_bytes: [u8; 48] = hex::decode(TV1_SENDER_PK).unwrap().try_into().unwrap();
        let mut tweak_point = PublicKey::from_bytes(&pk_bytes).unwrap();
        tweak_point.scalar_multiply(&hex::decode(TV1_INPUT_HASH).unwrap());
        hex::encode(tweak_point.to_bytes())
    }

    fn output_info(puzzle_hash: &str, coin_tag: u8, amount: u64) -> OutputInfo {
        OutputInfo {
            puzzle_hash: puzzle_hash.to_string(),
            coin_id: hex::encode([coin_tag; 32]),
            amount,
            parent_coin_id: hex::encode([0u8; 32]),
        }
    }

    /// A compressed G1 encoding that is on the curve but outside the
    /// prime-order subgroup.
    fn off_subgroup_point_hex() -> String {
        for x in 1u8..=255 {
            let mut bytes = [0u8; 48];
            bytes[0] = 0x80;
            bytes[47] = x;
            if let Ok(p) = PublicKey::from_bytes_unchecked(&bytes) {
                if !p.is_valid() {
                    return hex::encode(bytes);
                }
            }
        }
        panic!("no off-subgroup test point found");
    }

    #[test]
    fn test_parse_rejects_identity_and_off_subgroup_tweak_points() {
        let identity_hex = format!("c0{}", "00".repeat(47));
        let off_subgroup_hex = off_subgroup_point_hex();
        let good_hex = tv1_tweak_hex();

        let tweaks = vec![
            identity_hex,
            off_subgroup_hex,
            "zz".to_string(),
            "abcd".to_string(),
            good_hex.clone(),
        ];
        let (points, _) = parse_block_for_scanning(&tweaks, &[]);
        assert_eq!(points.len(), 1, "only the valid, non-identity point is kept");
        assert_eq!(hex::encode(points[0].to_bytes()), good_hex);
    }

    #[test]
    fn test_process_block_needs_no_spend_secret_key_and_stores_tweak() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();

        let scan_sk = sk(TV1_SCAN_SK);
        // The syncing side is given the spend PUBLIC key only.
        let spend_pk = sk(TV1_SPEND_SK).public_key();

        // Two coins carry the TV1 one-time puzzle hash; a third is unrelated.
        let outputs = vec![
            output_info(TV1_PH, 0x01, 1000),
            output_info(&hex::encode([0xaa; 32]), 0x02, 5),
            output_info(TV1_PH, 0x03, 2500),
        ];
        let block = BlockRecord {
            height: 42,
            tweaks: vec![tv1_tweak_hex()],
            outputs,
            wrappers: vec![],
        };
        let count = process_block(
            &block,
            &store,
            &scan_sk,
            &spend_pk,
            None,
            DEFAULT_MAX_SCAN_WORK,
        ).unwrap();
        assert_eq!(count, 2, "both coins with the matching puzzle hash are stored");
        // Progress is recorded by the caller, not by scanning a single block.
        assert_eq!(store.get_last_scanned_height().unwrap(), 0);

        let coins = store.list_detected_coins().unwrap();
        assert_eq!(coins.len(), 2);
        assert_eq!(store.get_balance().unwrap(), (3500, 0));
        for coin in &coins {
            assert_eq!(hex::encode(coin.puzzle_hash), TV1_PH);
            assert_eq!(coin.block_height, 42);
            assert_eq!(coin.k, 0);
            assert_eq!(coin.label, None);
            // What is stored is t_0, not the one-time secret key.
            assert_eq!(hex::encode(coin.tweak), TV1_T0);
            assert_ne!(hex::encode(coin.tweak), TV1_ONETIME_SK);

            // A signer holding b_spend turns the stored tweak into the key.
            let onetime_sk = derive_onetime_sk_from_tweak(
                &sk(TV1_SPEND_SK),
                &sp_common::ScalarField::from_bytes_raw(coin.tweak),
                &coin.puzzle_hash,
            )
            .unwrap();
            assert_eq!(hex::encode(onetime_sk.to_bytes()), TV1_ONETIME_SK);
        }
    }

    /// The CHIP-0057 vectors file, read in place (no copy).
    fn chip_vector(name: &str) -> serde_json::Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../tests/data/chip-0057-test_vectors.json"
        );
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read the vectors file {path}: {e}"));
        let all: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
        all["payments"]
            .as_array()
            .and_then(|v| v.iter().find(|p| p["name"] == name))
            .unwrap_or_else(|| panic!("no vector named {name}"))
            .clone()
    }

    fn json_str(v: &serde_json::Value) -> String {
        v.as_str().expect("hex string").to_string()
    }

    fn distinct_wrapper_infos(count: usize) -> Vec<WrapperInfo> {
        (0..count)
            .map(|i| {
                let mut asset_id = [0u8; 32];
                asset_id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                WrapperInfo::from(&Wrapper::cat(asset_id))
            })
            .collect()
    }

    #[test]
    fn test_wrapper_list_over_the_bound_is_refused() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();
        let scan_sk = sk(TV1_SCAN_SK);
        let spend_pk = sk(TV1_SPEND_SK).public_key();
        let block = |wrappers: Vec<WrapperInfo>| BlockRecord {
            height: 77,
            tweaks: vec![tv1_tweak_hex()],
            outputs: vec![output_info(TV1_PH, 0x01, 1000)],
            wrappers,
        };

        let over = MAX_WRAPPERS_PER_BLOCK + 1;
        let over_block = block(distinct_wrapper_infos(over));
        let err = match process_block(
            &over_block,
            &store,
            &scan_sk,
            &spend_pk,
            None,
            DEFAULT_MAX_SCAN_WORK,
        ) {
            Ok(count) => panic!("a list of {over} wrappers must be refused, got {count} detections"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("block 77") && err.contains(&over.to_string()),
            "the error names the block and the count: {err}"
        );
        assert!(store.list_detected_coins().unwrap().is_empty(), "a refused block stores nothing");
    }

    #[test]
    fn test_wrapper_list_at_the_bound_is_scanned() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();
        // No tweak point, so the scan itself is empty; only the list is checked.
        let block = BlockRecord {
            height: 78,
            tweaks: vec![],
            outputs: vec![],
            wrappers: distinct_wrapper_infos(MAX_WRAPPERS_PER_BLOCK),
        };
        let count = process_block(
            &block,
            &store,
            &sk(TV1_SCAN_SK),
            &sk(TV1_SPEND_SK).public_key(),
            None,
            DEFAULT_MAX_SCAN_WORK,
        );
        assert_eq!(count.unwrap(), 0);
    }

    /// A block served with `tweaks` tweak-point entries and `wrappers`
    /// distinct wrapper entries, and one output. The tweak entries are not
    /// points, so a scan of the block ends at once: only the bounds are under
    /// test, and a block that is not refused is scanned with no detection.
    fn block_with_counts(tweaks: usize, wrappers: usize) -> BlockRecord {
        BlockRecord {
            height: 79,
            tweaks: vec!["zz".to_string(); tweaks],
            outputs: vec![output_info(TV1_PH, 0x01, 1000)],
            wrappers: distinct_wrapper_infos(wrappers),
        }
    }

    #[test]
    fn test_tweak_points_times_wrappers_over_the_bound_is_refused() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();
        let (scan_sk, spend_pk) = (sk(TV1_SCAN_SK), sk(TV1_SPEND_SK).public_key());

        // Each count is within its own bound; together they are not.
        let wrappers = MAX_WRAPPERS_PER_BLOCK;
        let tweaks = MAX_TWEAK_WRAPPER_PRODUCT / wrappers + 1;
        assert!(tweaks <= MAX_TWEAK_POINTS_PER_BLOCK);
        let over = block_with_counts(tweaks, wrappers);
        let err = match process_block(
            &over,
            &store,
            &scan_sk,
            &spend_pk,
            None,
            DEFAULT_MAX_SCAN_WORK,
        ) {
            Ok(count) => panic!(
                "{tweaks} tweak points with {wrappers} wrappers must be refused, got {count} detections"
            ),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("block 79") && err.contains(&(tweaks * wrappers).to_string()),
            "the error names the block and the product: {err}"
        );

        // One tweak point fewer is within the bound and is scanned.
        assert!((tweaks - 1) * wrappers <= MAX_TWEAK_WRAPPER_PRODUCT);
        let at = block_with_counts(tweaks - 1, wrappers);
        let count =
            process_block(&at, &store, &scan_sk, &spend_pk, None, DEFAULT_MAX_SCAN_WORK);
        assert_eq!(count.unwrap(), 0);
    }

    #[test]
    fn test_tweak_points_over_the_bound_are_refused() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();
        let (scan_sk, spend_pk) = (sk(TV1_SCAN_SK), sk(TV1_SPEND_SK).public_key());

        let over = MAX_TWEAK_POINTS_PER_BLOCK + 1;
        let err = match process_block(
            &block_with_counts(over, 0),
            &store,
            &scan_sk,
            &spend_pk,
            None,
            DEFAULT_MAX_SCAN_WORK,
        ) {
            Ok(count) => panic!("{over} tweak points must be refused, got {count} detections"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("block 79") && err.contains(&over.to_string()),
            "the error names the block and the count: {err}"
        );
        let at = block_with_counts(MAX_TWEAK_POINTS_PER_BLOCK, 0);
        let count =
            process_block(&at, &store, &scan_sk, &spend_pk, None, DEFAULT_MAX_SCAN_WORK);
        assert_eq!(count.unwrap(), 0);
    }

    fn budget(units: u64) -> NonZeroU64 {
        NonZeroU64::new(units).unwrap()
    }

    /// `process_block` into a fresh store: the error text of a refusal, or
    /// the number of coins stored. A refusal must store nothing.
    fn process_with_budget(block: &BlockRecord, units: u64) -> Result<u32, String> {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();
        let (scan_sk, spend_pk) = (sk(TV1_SCAN_SK), sk(TV1_SPEND_SK).public_key());
        let result = process_block(block, &store, &scan_sk, &spend_pk, None, budget(units))
            .map_err(|e| e.to_string());
        if result.is_err() {
            assert!(store.list_detected_coins().unwrap().is_empty(), "a refused block stores nothing");
            assert_eq!(store.get_last_scanned_height().unwrap(), 0);
        }
        result
    }

    fn assert_refused(result: Result<u32, String>, parts: &[&str]) {
        let err = match result {
            Ok(count) => panic!("the block must be refused, got {count} detections"),
            Err(e) => e,
        };
        for part in parts {
            assert!(err.contains(part), "the error contains {part:?}: {err}");
        }
    }

    /// Block 81: `n` outputs that pay the TV1 wallet from one spend group, so
    /// they match at k = 0..n-1, and `wrappers` distinct wrappers. The
    /// outputs are bare (XCH); the wrappers only add to the cost of each
    /// candidate. A server that knows the wallet's address (its public keys)
    /// can fabricate such a block.
    fn block_matching_at_many_k(n: usize, wrappers: usize) -> BlockRecord {
        assert!(n < 255);
        let sender = SecretKey::from_seed(&[0x5e; 32]);
        let coin_id = [0x11u8; 32];
        let recipient = (sk(TV1_SCAN_SK).public_key(), sk(TV1_SPEND_SK).public_key());
        let payments = sp_common::create_silent_payment_outputs(
            &sp_common::ScalarField::from_bytes_raw(sender.to_bytes()),
            &[&coin_id],
            &vec![recipient; n],
        )
        .unwrap();
        let input_hash = sp_common::compute_input_hash(&[&coin_id], &sender.public_key());
        let mut tweak_point = sender.public_key();
        tweak_point.scalar_multiply(input_hash.as_bytes());
        BlockRecord {
            height: 81,
            tweaks: vec![hex::encode(tweak_point.to_bytes())],
            outputs: payments
                .iter()
                .enumerate()
                .map(|(i, (_, ph))| output_info(&hex::encode(ph), i as u8 + 1, 1))
                .collect(),
            wrappers: distinct_wrapper_infos(wrappers),
        }
    }

    #[test]
    fn test_scan_work_budget_refuses_only_blocks_whose_scan_runs_out_of_it() {
        assert_eq!(DEFAULT_MAX_SCAN_WORK.get(), 20_000_000);

        // One tweak point, the change label the scanner adds (labels None)
        // and three wrappers, so each candidate costs 1 + 3 = 4 units. The
        // output matches at k = 0 (the unlabeled candidate, 4 units); k = 1
        // tries the unlabeled candidate and the change label (8 units) and
        // ends the scan: 12 units in all.
        let block = BlockRecord {
            height: 80,
            tweaks: vec![tv1_tweak_hex()],
            outputs: vec![output_info(TV1_PH, 0x01, 1000)],
            wrappers: distinct_wrapper_infos(3),
        };
        assert_refused(
            process_with_budget(&block, 11),
            &["block 80", "budget of 11", "tweak point 0 of 1, k = 1", "--max-scan-work"],
        );
        assert_eq!(process_with_budget(&block, 12), Ok(1), "a block at the budget is scanned");

        // Tweak entries that are not points cost nothing, whatever their
        // number.
        let junk = block_with_counts(MAX_TWEAK_POINTS_PER_BLOCK, 50);
        assert_eq!(process_with_budget(&junk, 1), Ok(0));
        // Nor does a block whose outputs are all invalid: no candidate is
        // computed, so none is charged.
        let no_outputs = BlockRecord {
            height: 80,
            tweaks: vec![tv1_tweak_hex()],
            outputs: vec![output_info("zz", 0x01, 1000)],
            wrappers: distinct_wrapper_infos(50),
        };
        assert_eq!(process_with_budget(&no_outputs, 1), Ok(0));
    }

    #[test]
    fn test_scan_work_is_charged_at_every_k_a_block_matches() {
        // 50 outputs match at k = 0..49 and there are two wrappers. Each of
        // those k costs the unlabeled candidate, 1 + 2 = 3 units; k = 50 costs
        // 3 + 3 for the unlabeled candidate and the change label: 50 x 3 + 6 =
        // 156 units. Counting k = 0 only would make it 1 x 2 x 2 = 4.
        let block = block_matching_at_many_k(50, 2);
        // The budget runs out mid-scan: after k = 0..32 (99 units) the
        // candidate at k = 33 does not fit in the unit that is left.
        assert_refused(process_with_budget(&block, 100), &["block 81", "k = 33"]);
        assert_refused(process_with_budget(&block, 155), &["block 81", "k = 50"]);
        assert_eq!(process_with_budget(&block, 156), Ok(50));
    }

    #[test]
    fn test_scan_work_is_charged_for_a_block_without_wrappers() {
        // No wrappers: each candidate still costs one unit. TV1 matches at
        // k = 0 (1 unit) and k = 1 tries two candidates: 3 units.
        let block = BlockRecord {
            height: 80,
            tweaks: vec![tv1_tweak_hex()],
            outputs: vec![output_info(TV1_PH, 0x01, 1000)],
            wrappers: vec![],
        };
        assert_refused(process_with_budget(&block, 2), &["block 80", "k = 1", "0 wrappers"]);
        assert_eq!(process_with_budget(&block, 3), Ok(1));

        // Matching at many k without wrappers: 50 + 2 = 52 units.
        let many = block_matching_at_many_k(50, 0);
        assert_refused(process_with_budget(&many, 51), &["block 81", "k = 50"]);
        assert_eq!(process_with_budget(&many, 52), Ok(50));
    }

    #[test]
    fn test_repeated_tweak_points_are_scanned_and_charged_once() {
        let good_hex = tv1_tweak_hex();
        let (points, _) = parse_block_for_scanning(&vec![good_hex.clone(); 3], &[]);
        assert_eq!(points.len(), 1, "a repeated tweak point is kept once");

        // Five copies of the block's tweak point cost what one does (12
        // units, see the budget test above).
        let block = BlockRecord {
            height: 80,
            tweaks: vec![good_hex; 5],
            outputs: vec![output_info(TV1_PH, 0x01, 1000)],
            wrappers: distinct_wrapper_infos(3),
        };
        assert_eq!(process_with_budget(&block, 12), Ok(1));
    }

    #[test]
    fn test_parse_wrappers_removes_duplicates() {
        let a = WrapperInfo::from(&Wrapper::cat([0x22; 32]));
        let b = WrapperInfo::from(&Wrapper::revocable([0x11; 32], [0x33; 32]));
        let c = WrapperInfo::from(&Wrapper::cat([0x11; 32]));
        let served = vec![a.clone(), b.clone(), a.clone(), c.clone(), b, a];
        assert_eq!(
            parse_wrappers(&served),
            vec![
                Wrapper::cat([0x11; 32]),
                Wrapper::revocable([0x11; 32], [0x33; 32]),
                Wrapper::cat([0x22; 32]),
            ],
            "each wrapper is scanned once, in the CHIP's order"
        );
    }

    #[test]
    fn test_parse_wrappers_skips_malformed_entries() {
        let info = |a: String, h: Option<String>| WrapperInfo {
            asset_id: a,
            hidden_puzzle_hash: h,
        };
        let plain = info("11".repeat(32), None);
        let revocable = info("22".repeat(32), Some("33".repeat(32)));
        let served = vec![
            info("44".repeat(31), None),                    // 31-byte asset ID
            plain.clone(),
            info("55".repeat(32), Some("zz".repeat(32))),   // non-hex hidden puzzle hash
            info("not hex".to_string(), None),
            revocable.clone(),
            info("66".repeat(32), Some("77".repeat(33))),   // 33-byte hidden puzzle hash
        ];
        assert_eq!(
            parse_wrappers(&served),
            vec![
                Wrapper::cat([0x11; 32]),
                Wrapper::revocable([0x22; 32], [0x33; 32]),
            ],
            "valid entries are kept (in the CHIP's order), invalid ones skipped"
        );
        assert!(parse_wrappers(&[]).is_empty());
    }

    /// Vector 9 (one CAT coin pays one unlabeled output in its asset) as the
    /// server serves it: the vector's tweak point, one output whose puzzle
    /// hash is the wrapped one, and the wrapper list as hex. One coin is
    /// stored, with the vector's bare one-time puzzle hash; without the list
    /// nothing is found.
    #[test]
    fn test_process_block_detects_cat_output_with_served_wrappers() {
        let v = chip_vector("vector_9_cat_payment");
        let out = &v["outputs"][0];
        let recipient = &out["recipient"];
        let scan_sk = sk(recipient["scan_sk"].as_str().unwrap());
        let spend_sk = sk(recipient["spend_sk"].as_str().unwrap());
        let spend_pk = spend_sk.public_key();
        let wrappers: Vec<WrapperInfo> = v["wrapper_list"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| serde_json::from_value(w.clone()).expect("vector wrapper is a WrapperInfo"))
            .collect();
        assert_eq!(wrappers.len(), 1);

        let output = OutputInfo {
            puzzle_hash: json_str(&out["wrapped_puzzle_hash"]),
            coin_id: hex::encode([0x5a; 32]),
            amount: out["amount"].as_u64().unwrap(),
            parent_coin_id: json_str(&v["inputs"][0]["coin_id"]),
        };
        let block = |wrappers: Vec<WrapperInfo>| BlockRecord {
            height: 9,
            tweaks: vec![json_str(&v["tweak_point"])],
            outputs: vec![output.clone()],
            wrappers,
        };

        let (_tmp_bare, bare_store) = {
            let tmp = tempfile::NamedTempFile::new().unwrap();
            let store = CoinStore::open(tmp.path()).unwrap();
            (tmp, store)
        };
        assert_eq!(
            process_block(
                &block(vec![]),
                &bare_store,
                &scan_sk,
                &spend_pk,
                None,
                DEFAULT_MAX_SCAN_WORK,
            ).unwrap(),
            0,
            "without the wrapper list the CAT payment is missed"
        );

        let expected_wrapper = parse_wrappers(&wrappers)[0];
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();
        let count = process_block(
            &block(wrappers),
            &store,
            &scan_sk,
            &spend_pk,
            None,
            DEFAULT_MAX_SCAN_WORK,
        ).unwrap();
        assert_eq!(count, 1);
        let coins = store.list_detected_coins().unwrap();
        assert_eq!(coins.len(), 1);
        let coin = &coins[0];
        assert_eq!(hex::encode(coin.puzzle_hash), json_str(&out["puzzle_hash"]));
        assert_eq!(coin.coin_id, [0x5a; 32]);
        assert_eq!(coin.wrapper, Some(expected_wrapper), "the coin is stored with its asset");
        assert_eq!(store.get_balance().unwrap(), (0, 0), "a CAT amount is not XCH");
        assert_eq!(coin.k, out["k"].as_u64().unwrap() as u32);
        assert_eq!(hex::encode(coin.tweak), json_str(&out["spend_tweak"]));
        let onetime_sk = derive_onetime_sk_from_tweak(
            &spend_sk,
            &sp_common::ScalarField::from_bytes_raw(coin.tweak),
            &coin.puzzle_hash,
        )
        .unwrap();
        assert_eq!(hex::encode(onetime_sk.to_bytes()), json_str(&out["onetime_sk"]));
    }

    /// The block of a served `block_data` JSON message.
    fn served_block(json: &str) -> Result<BlockRecord, Box<dyn std::error::Error>> {
        match serde_json::from_str::<ServerReply>(json)? {
            ServerReply::BlockData {
                height,
                tweaks,
                outputs,
                wrappers,
            } => Ok(BlockRecord::from_served(height, tweaks, outputs, wrappers)?),
            other => panic!("not block_data: {other:?}"),
        }
    }

    #[test]
    fn test_block_data_without_wrappers_key_is_refused() {
        let err = match served_block(r#"{"type":"block_data","height":7,"tweaks":[],"outputs":[]}"#) {
            Ok(_) => panic!("a block_data message without a wrapper list must be refused"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("block 7")
                && err.contains("Extension to CATs")
                && err.contains("upgraded"),
            "unexpected error: {err}"
        );
        // `null` is no list either.
        assert!(served_block(
            r#"{"type":"block_data","height":7,"tweaks":[],"outputs":[],"wrappers":null}"#
        )
        .is_err());
    }

    #[test]
    fn test_block_data_with_empty_wrapper_list_is_accepted() {
        let block =
            served_block(r#"{"type":"block_data","height":7,"tweaks":[],"outputs":[],"wrappers":[]}"#)
                .unwrap();
        assert_eq!(block.height, 7);
        assert!(block.wrappers.is_empty());

        let served = format!(
            r#"{{"type":"block_data","height":8,"tweaks":[],"outputs":[],"wrappers":[{{"asset_id":"{}","hidden_puzzle_hash":null}}]}}"#,
            "11".repeat(32)
        );
        assert_eq!(parse_wrappers(&served_block(&served).unwrap().wrappers), vec![Wrapper::cat([0x11; 32])]);
    }

    #[test]
    fn test_resume_height_includes_the_first_indexed_block() {
        // Fresh wallet, server index starts at 100: catch-up must start AT 100,
        // so the recorded "last scanned" height is 99.
        assert_eq!(resume_height(0, Some(100)), 99);
        // Wallet far behind the server's first block: same.
        assert_eq!(resume_height(40, Some(100)), 99);
        // Wallet directly below the first indexed block: next block is 100 already.
        assert_eq!(resume_height(99, Some(100)), 99);
        // Wallet at or past the first indexed block: unchanged, never moved back.
        assert_eq!(resume_height(100, Some(100)), 100);
        assert_eq!(resume_height(250, Some(100)), 250);
        // Empty index or index from genesis.
        assert_eq!(resume_height(7, None), 7);
        assert_eq!(resume_height(0, Some(0)), 0);
        assert_eq!(resume_height(0, Some(1)), 0);
    }

    #[test]
    fn test_label_map_always_contains_change_label() {
        let scan_sk = sk(TV1_SCAN_SK);
        let labels = build_label_map(&scan_sk, 0);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels.values().copied().collect::<Vec<_>>(), vec![0]);
        assert_eq!(build_label_map(&scan_sk, 3).len(), 4);
    }

    #[test]
    fn test_backoff_clamped_never_waits_zero_or_past_max() {
        let ms = Duration::from_millis;
        let clamp = |initial, max| Backoff { initial, max }.clamped();
        // Zero delays are raised to the floor; doubling then makes progress.
        assert_eq!(clamp(Duration::ZERO, Duration::ZERO), clamp(Backoff::MIN_DELAY, Backoff::MIN_DELAY));
        assert_eq!(clamp(Duration::ZERO, ms(100)), Backoff { initial: Backoff::MIN_DELAY, max: ms(100) });
        // A zero max is raised to initial, not left to cap every delay at zero.
        assert_eq!(clamp(ms(20), Duration::ZERO), Backoff { initial: ms(20), max: ms(20) });
        // An initial above max raises max: no delay exceeds the maximum.
        assert_eq!(clamp(ms(300), ms(50)), Backoff { initial: ms(300), max: ms(300) });
        // Sane delays, the default and the ones the sync tests use, are kept.
        assert_eq!(Backoff::default().clamped(), Backoff::default());
        assert_eq!(clamp(ms(10), ms(250)), Backoff { initial: ms(10), max: ms(250) });
        assert_eq!(clamp(ms(10), ms(160)), Backoff { initial: ms(10), max: ms(160) });
    }
    // --- The served puzzle reveal of a CAT detection's parent ---

    /// A coin whose puzzle is the 32-byte atom `[seed; 32]`, as the server
    /// would serve it at `height`: (coin ID, message).
    fn served_reveal(seed: u8, height: u32) -> ([u8; 32], ServedReveal) {
        use sha2::{Digest, Sha256};

        let atom = [seed; 32];
        // The tree hash of an atom is sha256(0x01 || atom); its serialization
        // is the length byte 0xa0 and the atom.
        let puzzle_hash: [u8; 32] = Sha256::digest([&[1u8][..], &atom[..]].concat()).into();
        let coin = Coin::new([seed; 32].into(), puzzle_hash.into(), 7);
        let coin_id: [u8; 32] = coin.coin_id().into();
        let served = ServedReveal {
            coin_id: hex::encode(coin_id),
            height,
            parent_coin_info: hex::encode(coin.parent_coin_info),
            puzzle_hash: hex::encode(puzzle_hash),
            amount: 7,
            puzzle_reveal: hex::encode([&[0xa0u8][..], &atom[..]].concat()),
        };
        (coin_id, served)
    }

    fn refusal(result: Result<CoinSpend, RefusedBlock>) -> String {
        result.expect_err("the reveal must be refused").to_string()
    }

    #[test]
    fn test_served_reveal_that_checks_out_is_the_parent_spend() {
        let (coin_id, served) = served_reveal(3, 10);
        let spend = served.parent_spend(&coin_id, 10).expect("the reveal checks out");
        assert_eq!(<[u8; 32]>::from(spend.coin.coin_id()), coin_id);
        assert_eq!(hex::encode(spend.puzzle_reveal.as_ref()), served.puzzle_reveal);
    }

    #[test]
    fn test_served_reveal_for_another_request_is_refused() {
        let (coin_id, served) = served_reveal(3, 10);
        assert!(refusal(served.parent_spend(&coin_id, 11)).contains("answers another request"));
        assert!(refusal(served.parent_spend(&[9; 32], 10)).contains("answers another request"));
    }

    #[test]
    fn test_served_reveal_must_be_the_puzzle_of_the_coin() {
        // The puzzle reveal of another coin, under this coin's fields.
        let (coin_id, mut served) = served_reveal(3, 10);
        served.puzzle_reveal = served_reveal(4, 10).1.puzzle_reveal;
        assert!(refusal(served.parent_spend(&coin_id, 10)).contains("is not the puzzle of that coin"));

        // Another coin's fields and reveal under this coin's ID.
        let (_, mut other) = served_reveal(4, 10);
        other.coin_id = hex::encode(coin_id);
        assert!(refusal(other.parent_spend(&coin_id, 10)).contains("is not the puzzle of that coin"));

        // Bytes that are not CLVM.
        let (coin_id, mut served) = served_reveal(3, 10);
        served.puzzle_reveal = "ff".to_string();
        assert!(refusal(served.parent_spend(&coin_id, 10)).contains("is not the puzzle of that coin"));
    }

    #[test]
    fn test_served_reveal_must_be_well_formed_and_bounded() {
        let (coin_id, mut served) = served_reveal(3, 10);
        served.puzzle_hash = "abcd".to_string();
        assert!(refusal(served.parent_spend(&coin_id, 10)).contains("is not well-formed"));

        let (coin_id, mut served) = served_reveal(3, 10);
        served.puzzle_reveal = "zz".to_string();
        assert!(refusal(served.parent_spend(&coin_id, 10)).contains("is not well-formed"));

        let (coin_id, mut served) = served_reveal(3, 10);
        served.puzzle_reveal = "00".repeat(MAX_PUZZLE_REVEAL_BYTES + 1);
        assert!(refusal(served.parent_spend(&coin_id, 10)).contains("is longer than any puzzle reveal"));
    }

    #[test]
    fn test_detected_coin_id_must_be_the_id_of_its_parent_puzzle_hash_and_amount() {
        let parent = [0x21; 32];
        let coin_puzzle_hash = [0x22; 32];
        let coin_id: [u8; 32] = Coin::new(parent.into(), coin_puzzle_hash.into(), 55).coin_id().into();
        let coin = DetectedCoin {
            coin_id,
            puzzle_hash: [0x23; 32],
            coin_puzzle_hash,
            wrapper: Some(Wrapper::cat([0x24; 32])),
            amount: 55,
            parent_coin_id: parent,
            k: 0,
            label: None,
            tweak: sp_common::ScalarField::from_bytes_raw([1; 32]),
        };
        assert!(coin_id_is_consistent(&coin));
        // The same coin named under another parent, as a server would name a
        // counterfeit to borrow a CAT coin's lineage.
        assert!(!coin_id_is_consistent(&DetectedCoin { parent_coin_id: [0x99; 32], ..coin.clone() }));
        assert!(!coin_id_is_consistent(&DetectedCoin { amount: 56, ..coin }));
    }
}
