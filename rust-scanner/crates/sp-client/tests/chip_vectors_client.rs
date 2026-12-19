//! The client's `scan_block` over the CHIP-0057 vectors file.
//!
//! Reads `tests/data/chip-0057-test_vectors.json` in place (the file the
//! Python suites and sp-common's `chip_vectors_json.rs` read), asserts its
//! sha256 before parsing, and for every payment and settlement payment runs
//! `scan_block` with the entry's tweak point, its output coins and its
//! wrapper list. Each recipient must find exactly its outputs, in order, with
//! the recorded k, label, wrapper, bare and coin puzzle hashes, amount and
//! spend tweak, and `derive_onetime_sk_for_detection` must give the recorded
//! one-time secret key. The same scan with an empty wrapper list must find
//! the number of coins the entry's negative control records, and every coin
//! of Vectors 1 to 7, which have no wrappers.
//!
//! The output coins are built as the reference builds them: one coin per
//! output, created by the first input coin, with the output's wrapped puzzle
//! hash (its bare one for Vectors 1 to 7) and its amount (output n of an
//! entry without amounts gets n + 1).
//!
//! Vectors 5 and 8 have no coins; sp-common's `chip_vectors_json.rs` covers
//! them. `scan_block` always adds the change label m = 0 to the labels it is
//! given, which changes no detection of these vectors.

use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

use chia_protocol::Coin;
use serde_json::Value;
use sha2::{Digest, Sha256};

use sp_client::scanner::{derive_onetime_sk_for_detection, scan_block, DetectedCoin, OutputMeta};
use sp_common::{generate_label, PublicKey, SecretKey, Wrapper};

/// The repository's vectors file, read in place.
const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../tests/data/chip-0057-test_vectors.json"
);

/// sha256 of the CHIP's vectors file, identical in all its copies.
const VECTORS_SHA256: &str = "99e489c61f995f2fcda262e3e4650cb240a3392e95e0ecd87b12d5220449a674";

fn load_vectors_from(path: &Path) -> Value {
    let bytes = std::fs::read(path)
        .unwrap_or_else(|e| panic!("cannot read vectors file {}: {e}", path.display()));
    assert!(!bytes.is_empty(), "vectors file is empty: {}", path.display());
    let digest = hex::encode(Sha256::digest(&bytes));
    assert_eq!(
        digest,
        VECTORS_SHA256,
        "vectors file is not the pinned file: {} has sha256 {digest}",
        path.display()
    );
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("vectors file {} is not JSON: {e}", path.display()))
}

fn vectors() -> &'static Value {
    static VECTORS: OnceLock<Value> = OnceLock::new();
    VECTORS.get_or_init(|| load_vectors_from(Path::new(VECTORS_PATH)))
}

/// A payment or settlement payment of the file, by name.
fn entry(name: &str) -> &'static Value {
    let v = vectors();
    v["payments"]
        .as_array()
        .expect("payments")
        .iter()
        .chain(v["settlement_payments"].as_array().expect("settlement_payments"))
        .find(|e| e["name"] == name)
        .unwrap_or_else(|| panic!("no entry {name} in the vectors file"))
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("expected a hex string, got {v}"))
}

fn h32(v: &Value) -> [u8; 32] {
    hex::decode(s(v)).expect("hex").try_into().expect("32 bytes")
}

fn sk(v: &Value) -> SecretKey {
    SecretKey::from_bytes(&h32(v)).expect("secret key")
}

fn label_of(recipient: &Value) -> Option<u32> {
    recipient["label"].as_u64().map(|m| u32::try_from(m).expect("label fits u32"))
}

fn wrapper_from_json(v: &Value) -> Option<Wrapper> {
    if v.is_null() {
        return None;
    }
    let asset_id = h32(&v["asset_id"]);
    Some(match &v["hidden_puzzle_hash"] {
        Value::Null => Wrapper::cat(asset_id),
        hidden => Wrapper::revocable(asset_id, h32(hidden)),
    })
}

fn output_wrapper(out: &Value) -> Option<Wrapper> {
    out.get("wrapper").and_then(wrapper_from_json)
}

/// The entry's wrapper list in file order; empty for entries without one.
fn json_wrapper_list(entry: &Value) -> Vec<Wrapper> {
    entry
        .get("wrapper_list")
        .map(|l| {
            l.as_array()
                .expect("wrapper_list")
                .iter()
                .map(|w| wrapper_from_json(w).expect("a wrapper list entry is a wrapper"))
                .collect()
        })
        .unwrap_or_default()
}

/// One coin per output, created by the first input coin.
fn output_coins(entry: &Value) -> Vec<OutputMeta> {
    let parent = h32(&entry["inputs"][0]["coin_id"]);
    entry["outputs"]
        .as_array()
        .expect("outputs")
        .iter()
        .enumerate()
        .map(|(n, out)| {
            let puzzle_hash = h32(out.get("wrapped_puzzle_hash").unwrap_or(&out["puzzle_hash"]));
            let amount = out.get("amount").map_or(n as u64 + 1, |a| a.as_u64().expect("amount"));
            let coin_id: [u8; 32] = Coin::new(parent.into(), puzzle_hash.into(), amount).coin_id().into();
            OutputMeta { puzzle_hash, coin_id, amount, parent_coin_id: parent }
        })
        .collect()
}

/// The distinct recipient scan secret keys, in order of first appearance,
/// each with the positions of its outputs.
fn recipients_of(entry: &Value) -> Vec<(String, Vec<usize>)> {
    let mut found: Vec<(String, Vec<usize>)> = Vec::new();
    for (n, out) in entry["outputs"].as_array().expect("outputs").iter().enumerate() {
        let scan_sk = s(&out["recipient"]["scan_sk"]).to_string();
        match found.iter_mut().find(|(k, _)| *k == scan_sk) {
            Some((_, positions)) => positions.push(n),
            None => found.push((scan_sk, vec![n])),
        }
    }
    found
}

/// Scan every recipient's coins with `wrappers`.
fn scan_recipient(
    entry: &Value,
    scan_sk: &SecretKey,
    spend_pk: &PublicKey,
    expected: &[usize],
    coins: &[OutputMeta],
    wrappers: &[Wrapper],
) -> Vec<DetectedCoin> {
    let outputs = entry["outputs"].as_array().expect("outputs");
    let labels: HashMap<[u8; 48], u32> = expected
        .iter()
        .filter_map(|&n| label_of(&outputs[n]["recipient"]))
        .map(|m| (generate_label(scan_sk, m).expect("label").1.to_bytes(), m))
        .collect();
    let tweak_point = PublicKey::from_bytes(
        &hex::decode(s(&entry["tweak_point"])).expect("hex").try_into().expect("48 bytes"),
    )
    .expect("tweak point");
    scan_block(scan_sk, spend_pk, &[tweak_point], coins, wrappers, Some(&labels))
}

/// Run `scan_block` over an entry's output coins with its wrapper list and
/// check every recipient's detections. Returns the coins found with an EMPTY
/// wrapper list, over all recipients (their number is the entry's negative
/// control).
fn check_client(entry: &Value) -> Vec<DetectedCoin> {
    let name = s(&entry["name"]);
    let outputs = entry["outputs"].as_array().expect("outputs");
    let coins = output_coins(entry);
    let wrapper_list = json_wrapper_list(entry);

    let mut without_wrapper_list = Vec::new();
    for (scan_sk_hex, expected) in recipients_of(entry) {
        let recipient = &outputs[expected[0]]["recipient"];
        let scan_sk = sk(&Value::String(scan_sk_hex));
        let spend_sk = sk(&recipient["spend_sk"]);
        let spend_pk = spend_sk.public_key();

        let found = scan_recipient(entry, &scan_sk, &spend_pk, &expected, &coins, &wrapper_list);
        assert_eq!(found.len(), expected.len(), "{name}: number of coins found");
        for (coin, &n) in found.iter().zip(&expected) {
            let out = &outputs[n];
            let meta = &coins[n];
            assert_eq!(coin.coin_id, meta.coin_id, "{name} output {n}: coin ID");
            assert_eq!(coin.parent_coin_id, meta.parent_coin_id, "{name} output {n}: parent");
            assert_eq!(coin.amount, meta.amount, "{name} output {n}: amount");
            assert_eq!(coin.k as u64, out["k"].as_u64().expect("k"), "{name} output {n}: k");
            assert_eq!(coin.label, label_of(&out["recipient"]), "{name} output {n}: label");
            assert_eq!(coin.wrapper, output_wrapper(out), "{name} output {n}: wrapper");
            assert_eq!(
                hex::encode(coin.puzzle_hash),
                s(&out["puzzle_hash"]),
                "{name} output {n}: bare puzzle hash"
            );
            assert_eq!(coin.coin_puzzle_hash, meta.puzzle_hash, "{name} output {n}: coin puzzle hash");
            assert_eq!(
                hex::encode(coin.tweak.as_bytes()),
                s(&out["spend_tweak"]),
                "{name} output {n}: spend tweak"
            );
            let onetime_sk = derive_onetime_sk_for_detection(coin, &spend_sk)
                .unwrap_or_else(|e| panic!("{name} output {n}: {e}"));
            assert_eq!(
                hex::encode(onetime_sk.to_bytes()),
                s(&out["onetime_sk"]),
                "{name} output {n}: one-time secret key"
            );
        }

        without_wrapper_list.extend(scan_recipient(entry, &scan_sk, &spend_pk, &expected, &coins, &[]));
    }
    without_wrapper_list
}

/// The number of coins a scan with an EMPTY wrapper list finds: the entry's
/// negative control "detections_without_wrapper_list" where it has one
/// (Vectors 9 to 13). The entries without wrappers (Vectors 1 to 7) have no
/// negative control: their outputs are all bare, so the empty list misses
/// none of them and every output is found.
fn expected_without_wrapper_list(entry: &Value) -> usize {
    entry.get("negative_controls").map_or_else(
        || entry["outputs"].as_array().expect("outputs").len(),
        |nc| nc["detections_without_wrapper_list"].as_u64().expect("count") as usize,
    )
}

/// Check an entry and return the coins found without the wrapper list,
/// whose number must be the entry's negative control.
fn check_vector(name: &str) -> Vec<DetectedCoin> {
    let e = entry(name);
    let without = check_client(e);
    assert_eq!(without.len(), expected_without_wrapper_list(e), "{name}: coins without the wrapper list");
    without
}

/// A payment without wrappers: the empty list misses nothing.
fn check_core_vector(name: &str) {
    let e = entry(name);
    assert!(e.get("wrapper_list").is_none(), "{name}: no wrapper list");
    let without = check_vector(name);
    assert_eq!(without.len(), e["outputs"].as_array().expect("outputs").len());
}

#[test]
fn test_vector_1_single_output() {
    check_core_vector("vector_1_single_output");
}

#[test]
fn test_vector_2_two_recipients() {
    // Two scan keys; each recipient's scan finds only its own coin.
    check_core_vector("vector_2_two_recipients");
}

#[test]
fn test_vector_3_labeled() {
    check_core_vector("vector_3_labeled");
}

#[test]
fn test_vector_4_multi_input() {
    check_core_vector("vector_4_multi_input");
}

#[test]
fn test_vector_6_two_outputs_one_recipient() {
    check_core_vector("vector_6_two_outputs_one_recipient");
}

#[test]
fn test_vector_7_change_label() {
    check_core_vector("vector_7_change_label");
}

#[test]
fn test_vector_9_cat_payment() {
    assert!(check_vector("vector_9_cat_payment").is_empty());
}

#[test]
fn test_vector_10_mixed_xch_cat_group() {
    // Without the wrapper list the CAT at k = 0 is missed, so the scan stops
    // and the XCH at k = 1 is missed too.
    assert!(check_vector("vector_10_mixed_xch_cat_group").is_empty());
}

#[test]
fn test_vector_11_revocable_cat() {
    assert!(check_vector("vector_11_revocable_cat").is_empty());
}

#[test]
fn test_vector_12_maker_silent_offer() {
    // The settled CAT payment at k = 0 is missed without the list, so the
    // XCH change at k = 1 is missed too.
    assert!(check_vector("vector_12_maker_silent_offer").is_empty());
}

#[test]
fn test_vector_13_taker_silent_offer() {
    // Without the list the settled XCH payment at k = 0 is found and the CAT
    // change at k = 1 is missed.
    let without = check_vector("vector_13_taker_silent_offer");
    assert_eq!(without.len(), 1);
    let out = &entry("vector_13_taker_silent_offer")["outputs"][0];
    assert_eq!(without[0].k, 0);
    assert_eq!(without[0].wrapper, None);
    assert_eq!(hex::encode(without[0].puzzle_hash), s(&out["puzzle_hash"]));
}

/// A wrapper list that repeats the vector's wrapper reports each coin once.
#[test]
fn test_repeated_wrapper_reports_each_coin_once() {
    let e = entry("vector_9_cat_payment");
    let out = &e["outputs"][0];
    let scan_sk = sk(&out["recipient"]["scan_sk"]);
    let spend_pk = sk(&out["recipient"]["spend_sk"]).public_key();
    let w = output_wrapper(out).expect("a CAT");
    assert_eq!(json_wrapper_list(e), [w]);
    let coins = output_coins(e);
    let found = scan_recipient(e, &scan_sk, &spend_pk, &[0], &coins, &[w, w]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].coin_id, coins[0].coin_id);
    assert_eq!(found[0].wrapper, Some(w));
    assert_eq!(found[0].k, 0);
}
