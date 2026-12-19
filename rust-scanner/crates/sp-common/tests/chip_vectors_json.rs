//! CHIP-0057 test vectors read from the repository's vectors file.
//!
//! All thirteen numbered vectors are recomputed here from
//! `tests/data/chip-0057-test_vectors.json`, the same file the Python suites
//! read. The file is read in place through a path relative to
//! `CARGO_MANIFEST_DIR` (there is no copy under `crates/`), and its sha256 is
//! asserted before it is parsed, so a regenerated, edited or truncated file
//! fails instead of being checked. A missing or empty file panics; no test
//! skips.
//!
//! What is covered, per entry of the file:
//! - every payment (Vectors 1 to 4, 6, 7, 9 to 11) and every settlement
//!   payment (Vectors 12 and 13): input keys, key sum, smallest coin ID,
//!   input hash, tweak point, sender and recipient shared secrets, `t_k`,
//!   one-time public and secret keys, bare puzzle hashes, spend tweaks, and
//!   for the Extension to CATs the ECDH point, CAT inner puzzle hash, wrapped
//!   puzzle hash, hint, wrapper list and the detections with and without the
//!   wrapper list;
//! - the `labels` section, Vector 5 (`addresses`) and Vector 8
//!   (`key_derivation`), the addresses through a bech32m encoder that lives in
//!   this test file only: the crates contain no address codec.
//!
//! What is not covered here:
//! - `address_cases`, the sixteen Required Behaviors of an address DECODER.
//!   They are not a numbered vector, and the crates contain no decoder.
//! - The sender values of Vectors 12 and 13: notarized payments, payment
//!   encodings, assertions, settlement announcements, `no_memo_announcement`
//!   and `two_payments_in_one_asset`. They belong to the offer builder; the
//!   reference implementation and chia-wallet-sdk reproduce them, not these
//!   scanning crates.
//!
//! `tests/chip_vectors.rs` keeps its hand-coded Vectors 1 to 4 and 6 to 8
//! unchanged; this file adds the JSON-driven checks beside it.

use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

use serde_json::Value;
use sha2::{Digest, Sha256};

use sp_common::{
    aggregate_sender_sks, compute_input_hash, compute_shared_secret_from_tweak,
    compute_shared_secret_sender, create_silent_payment_outputs, derive_onetime_pk,
    derive_onetime_sk, derive_output_tweak, generate_label, master_to_scan_sk,
    master_to_spend_sk, mnemonic_to_master_sk, puzzle_hash_for_pk,
    scan_for_silent_payments_wrapped, scan_tweak_point, scan_tweak_point_wrapped, sort_wrappers,
    sorted_labels, spend_tweak, wrap, DetectedOutput, OutputIndex, PublicKey, SecretKey, Wrapper,
};

/// The repository's vectors file, read in place (no copy under `crates/`).
const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../tests/data/chip-0057-test_vectors.json"
);

/// t_k = int(tagged_hash("Chia_SP/SharedSecret", serialize(S) || ser32(k))) mod r
/// as lowercase hex, written out with sha2 and num-bigint alone: no function
/// of the crates is called.
fn bare_t_k(point: &[u8], k: u32) -> String {
    let r = num_bigint::BigUint::parse_bytes(
        b"73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001",
        16,
    )
    .expect("r");
    let tag = Sha256::digest(b"Chia_SP/SharedSecret");
    let mut hasher = Sha256::new();
    hasher.update(tag);
    hasher.update(tag);
    hasher.update(point);
    hasher.update(k.to_be_bytes());
    format!("{:064x}", num_bigint::BigUint::from_bytes_be(&hasher.finalize()) % r)
}

/// sha256 of the CHIP's vectors file, identical in all its copies.
const VECTORS_SHA256: &str = "99e489c61f995f2fcda262e3e4650cb240a3392e95e0ecd87b12d5220449a674";

// -------------------------------------------------------------------------
// Loading
// -------------------------------------------------------------------------

/// Read, check and parse a vectors file. Panics, naming the file, when it is
/// missing, empty, not the pinned file, or not JSON.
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

/// The repository's vectors file, parsed once.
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

// -------------------------------------------------------------------------
// JSON helpers
// -------------------------------------------------------------------------

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("expected a hex string, got {v}"))
}

fn h32(v: &Value) -> [u8; 32] {
    hex::decode(s(v)).expect("hex").try_into().expect("32 bytes")
}

fn h48(v: &Value) -> [u8; 48] {
    hex::decode(s(v)).expect("hex").try_into().expect("48 bytes")
}

fn sk(v: &Value) -> SecretKey {
    SecretKey::from_bytes(&h32(v)).expect("secret key")
}

fn pk(v: &Value) -> PublicKey {
    PublicKey::from_bytes(&h48(v)).expect("public key")
}

fn label_of(recipient: &Value) -> Option<u32> {
    recipient["label"].as_u64().map(|m| u32::try_from(m).expect("label fits u32"))
}

fn k_of(out: &Value) -> u32 {
    u32::try_from(out["k"].as_u64().expect("k")).expect("k fits u32")
}

/// A wrapper as the file writes it: null, or {asset_id, hidden_puzzle_hash}.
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

/// The wrapper of an output: absent (Vectors 1 to 7) or null is none.
fn output_wrapper(out: &Value) -> Option<Wrapper> {
    out.get("wrapper").and_then(wrapper_from_json)
}

/// The puzzle hash of an output's coin: the wrapped puzzle hash where the
/// entry has one, else the bare one-time puzzle hash.
fn coin_puzzle_hash(out: &Value) -> [u8; 32] {
    h32(out.get("wrapped_puzzle_hash").unwrap_or(&out["puzzle_hash"]))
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

/// The wrappers of the entry's input coins (none for XCH inputs).
fn input_wrappers(entry: &Value) -> Vec<Option<Wrapper>> {
    entry["inputs"]
        .as_array()
        .expect("inputs")
        .iter()
        .map(|i| i.get("wrapper").and_then(wrapper_from_json))
        .collect()
}

fn tweak_point_of(entry: &Value) -> PublicKey {
    pk(&entry["tweak_point"])
}

/// `label_pk -> m` for the labels in `labels`.
fn label_map(scan_sk: &SecretKey, labels: &[u32]) -> HashMap<[u8; 48], u32> {
    labels
        .iter()
        .map(|&m| (generate_label(scan_sk, m).expect("label").1.to_bytes(), m))
        .collect()
}

/// The distinct recipient scan secret keys of an entry, in order of first
/// appearance, each with the positions of its outputs.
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

// -------------------------------------------------------------------------
// The generic checker
// -------------------------------------------------------------------------

/// Check one recipient's detections against its outputs, in order.
fn check_detections(
    name: &str,
    how: &str,
    detected: &[DetectedOutput],
    outputs: &[Value],
    expected: &[usize],
) {
    assert_eq!(
        detected.len(),
        expected.len(),
        "{name} ({how}): number of detections"
    );
    for (d, &n) in detected.iter().zip(expected) {
        let out = &outputs[n];
        assert_eq!(d.k, k_of(out), "{name} ({how}) output {n}: k");
        assert_eq!(d.label, label_of(&out["recipient"]), "{name} ({how}) output {n}: label");
        assert_eq!(
            hex::encode(d.puzzle_hash),
            s(&out["puzzle_hash"]),
            "{name} ({how}) output {n}: bare puzzle hash"
        );
        assert_eq!(d.wrapper, output_wrapper(out), "{name} ({how}) output {n}: wrapper");
        assert_eq!(d.output_index, n, "{name} ({how}) output {n}: coin position");
        assert_eq!(
            hex::encode(d.onetime_pk.to_bytes()),
            s(&out["onetime_pk"]),
            "{name} ({how}) output {n}: one-time public key"
        );
        assert_eq!(
            hex::encode(d.tweak.as_bytes()),
            s(&out["t_k"]),
            "{name} ({how}) output {n}: t_k"
        );
    }
}

/// Recompute every value of a payment or settlement payment entry the crates
/// can compute, and scan its output coins with the entry's wrapper list.
///
/// Each output's coin carries its wrapped puzzle hash (its bare one, for the
/// entries without wrappers). Every distinct recipient scans the coins with
/// the labels its outputs use, from the tweak point and from the group's keys,
/// and must find exactly its outputs in order.
///
/// Returns the number of detections over all recipients with an EMPTY wrapper
/// list, which the caller compares with the entry's negative control.
fn check_payment(entry: &Value) -> usize {
    let name = s(&entry["name"]);
    let inputs = entry["inputs"].as_array().expect("inputs");
    let outputs = entry["outputs"].as_array().expect("outputs");
    assert!(!inputs.is_empty(), "{name}: no inputs");
    assert!(!outputs.is_empty(), "{name}: no outputs");

    // --- The group's inputs ---
    let sender_sks: Vec<SecretKey> = inputs.iter().map(|i| sk(&i["synthetic_sk"])).collect();
    for (n, (sender_sk, i)) in sender_sks.iter().zip(inputs).enumerate() {
        assert_eq!(
            hex::encode(sender_sk.public_key().to_bytes()),
            s(&i["synthetic_pk"]),
            "{name}: synthetic_pk of input {n}"
        );
    }
    let coin_ids: Vec<[u8; 32]> = inputs.iter().map(|i| h32(&i["coin_id"])).collect();
    let coin_id_refs: Vec<&[u8; 32]> = coin_ids.iter().collect();

    let sk_refs: Vec<&SecretKey> = sender_sks.iter().collect();
    let a_sum = aggregate_sender_sks(&sk_refs);
    if let Some(a_sum_sk) = entry.get("a_sum_sk") {
        assert_eq!(hex::encode(a_sum.as_bytes()), s(a_sum_sk), "{name}: a_sum_sk");
    }
    let a_sum_pk = SecretKey::from_bytes(a_sum.as_bytes())
        .expect("a_sum is a scalar")
        .public_key();
    assert_eq!(hex::encode(a_sum_pk.to_bytes()), s(&entry["a_sum_pk"]), "{name}: a_sum_pk");
    // The sum of the inputs' public keys is the same point.
    let pk_sum = sender_sks[1..]
        .iter()
        .fold(sender_sks[0].public_key(), |acc, k| &acc + &k.public_key());
    assert_eq!(pk_sum, a_sum_pk, "{name}: sum of the input public keys");

    let coin_id_l = coin_ids.iter().min().expect("inputs");
    assert_eq!(hex::encode(coin_id_l), s(&entry["coin_id_l"]), "{name}: coin_id_l");

    let input_hash = compute_input_hash(&coin_id_refs, &a_sum_pk);
    assert_eq!(hex::encode(input_hash.as_bytes()), s(&entry["input_hash"]), "{name}: input_hash");

    let mut tweak_point = a_sum_pk;
    tweak_point.scalar_multiply(input_hash.as_bytes());
    assert_eq!(hex::encode(tweak_point.to_bytes()), s(&entry["tweak_point"]), "{name}: tweak_point");

    // --- The sender derives every output ---
    let mut recipients: Vec<(PublicKey, PublicKey)> = Vec::new();
    for (n, out) in outputs.iter().enumerate() {
        let r = &out["recipient"];
        let scan_sk = sk(&r["scan_sk"]);
        let spend_pk = sk(&r["spend_sk"]).public_key();
        assert_eq!(hex::encode(scan_sk.public_key().to_bytes()), s(&r["scan_pk"]), "{name} output {n}: scan_pk");
        assert_eq!(hex::encode(spend_pk.to_bytes()), s(&r["spend_pk"]), "{name} output {n}: spend_pk");
        // The address's second key: B_spend, or B_m = B_spend + label point
        let address_spend_pk = match label_of(r) {
            None => spend_pk,
            Some(m) => &spend_pk + &generate_label(&scan_sk, m).expect("label").1,
        };
        assert_eq!(
            hex::encode(address_spend_pk.to_bytes()),
            s(&r["address_spend_pk"]),
            "{name} output {n}: address_spend_pk"
        );
        recipients.push((scan_sk.public_key(), address_spend_pk));
    }
    let derived = create_silent_payment_outputs(&a_sum, &coin_id_refs, &recipients)
        .unwrap_or_else(|e| panic!("{name}: the sender fails: {e}"));
    assert_eq!(derived.len(), outputs.len(), "{name}: number of derived outputs");
    for (n, ((onetime_pk, puzzle_hash), out)) in derived.iter().zip(outputs).enumerate() {
        assert_eq!(hex::encode(onetime_pk.to_bytes()), s(&out["onetime_pk"]), "{name} output {n}: sender onetime_pk");
        assert_eq!(hex::encode(puzzle_hash), s(&out["puzzle_hash"]), "{name} output {n}: sender puzzle_hash");
    }

    // --- Each output's values ---
    for (n, out) in outputs.iter().enumerate() {
        let r = &out["recipient"];
        let scan_sk = sk(&r["scan_sk"]);
        let spend_sk = sk(&r["spend_sk"]);
        let label = label_of(r);
        let k = k_of(out);

        let shared_secret = compute_shared_secret_sender(&a_sum, &scan_sk.public_key(), &input_hash);
        assert_eq!(hex::encode(shared_secret), s(&out["ecdh_point"]), "{name} output {n}: serialized ECDH point (sender)");
        assert_eq!(
            compute_shared_secret_from_tweak(&scan_sk, &tweak_point),
            shared_secret,
            "{name} output {n}: shared_secret (recipient, from the tweak point)"
        );

        let t_k = derive_output_tweak(&shared_secret, k);
        assert_eq!(hex::encode(t_k.as_bytes()), s(&out["t_k"]), "{name} output {n}: t_k");
        // The same value with no function of the crates: the point goes into
        // the tagged hash as it is, and hashing it first gives another value
        assert_eq!(bare_t_k(&shared_secret, k), s(&out["t_k"]), "{name} output {n}: t_k, written out");
        assert_ne!(
            bare_t_k(&Sha256::digest(shared_secret), k),
            s(&out["t_k"]),
            "{name} output {n}: t_k is not the hash of SHA256(serialize(S))"
        );

        let onetime_pk = derive_onetime_pk(&pk(&r["address_spend_pk"]), &t_k);
        assert_eq!(hex::encode(onetime_pk.to_bytes()), s(&out["onetime_pk"]), "{name} output {n}: onetime_pk");
        let puzzle_hash = puzzle_hash_for_pk(&onetime_pk);
        assert_eq!(hex::encode(puzzle_hash), s(&out["puzzle_hash"]), "{name} output {n}: puzzle_hash");

        let tweak = spend_tweak(&scan_sk, &t_k, label);
        assert_eq!(hex::encode(tweak.as_bytes()), s(&out["spend_tweak"]), "{name} output {n}: spend_tweak");
        let onetime_sk = derive_onetime_sk(&spend_sk, &tweak);
        assert_eq!(hex::encode(onetime_sk.to_bytes()), s(&out["onetime_sk"]), "{name} output {n}: onetime_sk");
        assert_eq!(onetime_sk.public_key(), onetime_pk, "{name} output {n}: onetime_sk controls onetime_pk");

        // The values the Extension to CATs adds to an output
        if let Some(wrapper_json) = out.get("wrapper") {
            let mut ecdh_point = tweak_point;
            ecdh_point.scalar_multiply(&scan_sk.to_bytes());
            assert_eq!(hex::encode(ecdh_point.to_bytes()), s(&out["ecdh_point"]), "{name} output {n}: ecdh_point");
            assert_eq!(
                ecdh_point.to_bytes(),
                shared_secret,
                "{name} output {n}: the shared secret is the serialized ECDH point"
            );

            let wrapper = wrapper_from_json(wrapper_json);
            match &wrapper {
                None => {
                    assert!(out["cat_inner_puzzle_hash"].is_null(), "{name} output {n}: XCH has no CAT inner puzzle hash");
                    assert!(out["hint"].is_null(), "{name} output {n}: XCH has no hint");
                }
                Some(w) => {
                    assert_eq!(
                        hex::encode(w.inner_puzzle_hash(&puzzle_hash)),
                        s(&out["cat_inner_puzzle_hash"]),
                        "{name} output {n}: cat_inner_puzzle_hash"
                    );
                    assert_eq!(s(&out["hint"]), s(&out["puzzle_hash"]), "{name} output {n}: hint is the bare puzzle hash");
                }
            }
            assert_eq!(
                hex::encode(wrap(wrapper.as_ref(), &puzzle_hash)),
                s(&out["wrapped_puzzle_hash"]),
                "{name} output {n}: wrapped_puzzle_hash"
            );
            let amount = out["amount"].as_u64().expect("amount");
            assert!(amount > 0, "{name} output {n}: amount");
        }
    }

    // --- Detection of the output coins ---
    let coin_hashes: Vec<[u8; 32]> = outputs.iter().map(coin_puzzle_hash).collect();
    let index = OutputIndex::new(&coin_hashes);
    let wrapper_list = json_wrapper_list(entry);

    let mut without_wrapper_list = 0;
    for (scan_sk_hex, expected) in recipients_of(entry) {
        let recipient = &outputs[expected[0]]["recipient"];
        let scan_sk = sk(&Value::String(scan_sk_hex));
        let spend_pk = sk(&recipient["spend_sk"]).public_key();
        let used: Vec<u32> = expected.iter().filter_map(|&n| label_of(&outputs[n]["recipient"])).collect();
        let labels = label_map(&scan_sk, &used);

        let from_tweak = scan_tweak_point_wrapped(
            &scan_sk,
            &spend_pk,
            &tweak_point,
            &index,
            &wrapper_list,
            &sorted_labels(Some(&labels)),
        );
        check_detections(name, "from the tweak point", &from_tweak, outputs, &expected);

        let from_keys = scan_for_silent_payments_wrapped(
            &scan_sk,
            &spend_pk,
            &a_sum_pk,
            &coin_id_refs,
            &coin_hashes,
            &wrapper_list,
            Some(&labels),
        );
        check_detections(name, "from the keys", &from_keys, outputs, &expected);

        without_wrapper_list += scan_tweak_point_wrapped(
            &scan_sk,
            &spend_pk,
            &tweak_point,
            &index,
            &[],
            &sorted_labels(Some(&labels)),
        )
        .len();
    }
    without_wrapper_list
}

/// The negative control "detections without the wrapper list" of an entry.
fn detections_without_wrapper_list(entry: &Value) -> usize {
    let n = entry["negative_controls"]["detections_without_wrapper_list"]
        .as_u64()
        .expect("detections_without_wrapper_list");
    usize::try_from(n).expect("fits usize")
}

/// The wrapper list of a payment of the Extension to CATs: the wrappers of
/// its input coins, in the CHIP's order, equal to the file's list.
fn check_input_wrapper_list(entry: &Value) {
    let name = s(&entry["name"]);
    let from_inputs = sort_wrappers(input_wrappers(entry).into_iter().flatten());
    assert_eq!(from_inputs, json_wrapper_list(entry), "{name}: wrapper_list");
    // Every output is paid by a coin of its asset in the group.
    let coin_wrappers = input_wrappers(entry);
    for out in entry["outputs"].as_array().expect("outputs") {
        assert!(coin_wrappers.contains(&output_wrapper(out)), "{name}: output paid in an asset of the group");
    }
}

// -------------------------------------------------------------------------
// The file
// -------------------------------------------------------------------------

#[test]
fn test_vectors_file_sha256_is_the_pinned_file() {
    let bytes = std::fs::read(VECTORS_PATH).expect("vectors file");
    assert_eq!(hex::encode(Sha256::digest(&bytes)), VECTORS_SHA256);
    let v = vectors();
    assert_eq!(v["chip"], "CHIP-0057");
    assert_eq!(v["address_version"], 0);
}

// -------------------------------------------------------------------------
// Vector 9: a CAT payment
// -------------------------------------------------------------------------

#[test]
fn test_vector_9_cat_payment() {
    let e = entry("vector_9_cat_payment");
    let without = check_payment(e);
    check_input_wrapper_list(e);
    assert_eq!(without, detections_without_wrapper_list(e));
    assert_eq!(without, 0);
}

// -------------------------------------------------------------------------
// The file: order and loud failures
// -------------------------------------------------------------------------

fn names(list: &Value) -> Vec<&str> {
    list.as_array().expect("list").iter().map(|e| s(&e["name"])).collect()
}

#[test]
fn test_payment_and_settlement_names_are_in_file_order() {
    let v = vectors();
    assert_eq!(
        names(&v["payments"]),
        [
            "vector_1_single_output",
            "vector_2_two_recipients",
            "vector_3_labeled",
            "vector_4_multi_input",
            "vector_6_two_outputs_one_recipient",
            "vector_7_change_label",
            "vector_9_cat_payment",
            "vector_10_mixed_xch_cat_group",
            "vector_11_revocable_cat",
        ]
    );
    assert_eq!(
        names(&v["settlement_payments"]),
        ["vector_12_maker_silent_offer", "vector_13_taker_silent_offer"]
    );
}

/// A path under the temp directory unique to this test process.
fn temp_path(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "sp-common-chip-vectors-{tag}-{}.json",
        std::process::id()
    ))
}

/// Removes a file when dropped, also while a test panics.
struct RemoveOnDrop(std::path::PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
#[should_panic(expected = "vectors file")]
fn test_missing_vectors_file_fails_loudly() {
    let path = temp_path("missing");
    assert!(!path.exists());
    load_vectors_from(&path);
}

#[test]
#[should_panic(expected = "vectors file is empty")]
fn test_empty_vectors_file_fails_loudly() {
    let path = temp_path("empty");
    std::fs::write(&path, b"").expect("write the empty file");
    let _remove = RemoveOnDrop(path.clone());
    load_vectors_from(&path);
}

// -------------------------------------------------------------------------
// Payments of the core protocol (Vectors 1 to 4, 6, 7)
// -------------------------------------------------------------------------

/// A payment without wrappers: every value, and no wrapper list to miss.
fn check_core_payment(name: &str) {
    let e = entry(name);
    assert!(e.get("wrapper_list").is_none(), "{name}: no wrapper list");
    assert_eq!(check_payment(e), e["outputs"].as_array().expect("outputs").len());
}

#[test]
fn test_vector_1_single_output() {
    check_core_payment("vector_1_single_output");
}

#[test]
fn test_vector_2_two_recipients() {
    // Two recipients with different scan keys: check_payment scans with each
    // key and requires each to find only its own output.
    let e = entry("vector_2_two_recipients");
    let recipients = recipients_of(e);
    assert_eq!(recipients.len(), 2);
    assert_eq!(recipients[0].1, [0]);
    assert_eq!(recipients[1].1, [1]);
    check_core_payment("vector_2_two_recipients");
}

#[test]
fn test_vector_3_labeled() {
    let e = entry("vector_3_labeled");
    assert_eq!(label_of(&e["outputs"][0]["recipient"]), Some(1));
    check_core_payment("vector_3_labeled");
}

#[test]
fn test_vector_4_multi_input() {
    let e = entry("vector_4_multi_input");
    assert_eq!(e["inputs"].as_array().expect("inputs").len(), 2);
    check_core_payment("vector_4_multi_input");
}

#[test]
fn test_vector_6_two_outputs_one_recipient() {
    let e = entry("vector_6_two_outputs_one_recipient");
    let ks: Vec<u32> = e["outputs"].as_array().expect("outputs").iter().map(k_of).collect();
    assert_eq!(ks, [0, 1]);
    check_core_payment("vector_6_two_outputs_one_recipient");
}

#[test]
fn test_vector_7_change_label() {
    let e = entry("vector_7_change_label");
    assert_eq!(label_of(&e["outputs"][0]["recipient"]), Some(0));
    check_core_payment("vector_7_change_label");
}

// -------------------------------------------------------------------------
// The Extension to CATs (Vectors 10 and 11; Vector 9 above)
// -------------------------------------------------------------------------

/// The output coins' puzzle hashes of an entry.
fn coin_hashes_of(e: &Value) -> Vec<[u8; 32]> {
    e["outputs"].as_array().expect("outputs").iter().map(coin_puzzle_hash).collect()
}

/// Recipient A's scan secret key and spend public key, from an output.
fn recipient_keys(out: &Value) -> (SecretKey, PublicKey) {
    let r = &out["recipient"];
    (sk(&r["scan_sk"]), sk(&r["spend_sk"]).public_key())
}

#[test]
fn test_vector_10_mixed_xch_cat_group() {
    let e = entry("vector_10_mixed_xch_cat_group");
    let without = check_payment(e);
    check_input_wrapper_list(e);
    // The CAT at k = 0 is missed without the wrapper list, so the scan stops
    // and the XCH output at k = 1 is missed too.
    assert_eq!(without, detections_without_wrapper_list(e));
    assert_eq!(without, 0);

    let outputs = e["outputs"].as_array().expect("outputs");
    let asset = output_wrapper(&outputs[0]).expect("the k = 0 output is a CAT");
    assert_eq!(input_wrappers(e), [None, Some(asset)]);
    assert_eq!(
        outputs.iter().map(|o| (k_of(o), output_wrapper(o))).collect::<Vec<_>>(),
        [(0, Some(asset)), (1, None)]
    );
    assert_eq!(e["a_sum_pk"], entry("vector_4_multi_input")["a_sum_pk"]);

    // A scanner without the Extension to CATs sees the XCH coin alone as its
    // group: its tweak point and k = 0 candidate find nothing.
    let nc = &e["negative_controls"];
    let coin_0 = h32(&e["inputs"][0]["coin_id"]);
    let a_0 = pk(&e["inputs"][0]["synthetic_pk"]);
    let mut core_point = a_0;
    core_point.scalar_multiply(compute_input_hash(&[&coin_0], &a_0).as_bytes());
    assert_eq!(hex::encode(core_point.to_bytes()), s(&nc["core_only_tweak_point"]));
    assert_ne!(core_point, tweak_point_of(e));

    let (scan_sk, spend_pk) = recipient_keys(&outputs[0]);
    let t_0 = derive_output_tweak(&compute_shared_secret_from_tweak(&scan_sk, &core_point), 0);
    let candidate = puzzle_hash_for_pk(&derive_onetime_pk(&spend_pk, &t_0));
    assert_eq!(hex::encode(candidate), s(&nc["core_only_puzzle_hash"]));
    let coins = coin_hashes_of(e);
    assert!(!coins.contains(&candidate));
    let core = scan_tweak_point(&scan_sk, &spend_pk, &core_point, &OutputIndex::new(&coins), &[]);
    assert_eq!(core.len() as u64, nc["detections_by_core_only_scanner"].as_u64().expect("count"));
    assert!(core.is_empty());
}

#[test]
fn test_vector_11_revocable_cat() {
    let e = entry("vector_11_revocable_cat");
    let without = check_payment(e);
    check_input_wrapper_list(e);
    assert_eq!(without, detections_without_wrapper_list(e));
    assert_eq!(without, 0);

    let out = &e["outputs"][0];
    let wrapper = output_wrapper(out).expect("a revocable CAT");
    assert!(wrapper.hidden_puzzle_hash.is_some());
    let p = h32(&out["puzzle_hash"]);
    // The revocation layer sits between the CAT layer and the standard puzzle.
    assert_ne!(s(&out["cat_inner_puzzle_hash"]), s(&out["puzzle_hash"]));

    // The same output without the revocation layer is another coin, and a
    // scan under the plain CAT wrapper finds nothing.
    let nc = &e["negative_controls"];
    let plain = Wrapper::cat(wrapper.asset_id);
    assert_eq!(hex::encode(plain.wrap(&p)), s(&nc["plain_cat_wrapped_puzzle_hash"]));
    assert_ne!(s(&nc["plain_cat_wrapped_puzzle_hash"]), s(&out["wrapped_puzzle_hash"]));
    let (scan_sk, spend_pk) = recipient_keys(out);
    let under_plain = scan_tweak_point_wrapped(
        &scan_sk,
        &spend_pk,
        &tweak_point_of(e),
        &OutputIndex::new(&coin_hashes_of(e)),
        &[plain],
        &[],
    );
    assert_eq!(
        under_plain.len() as u64,
        nc["detections_with_plain_cat_wrapper"].as_u64().expect("count")
    );
    assert!(under_plain.is_empty());

    // The issuer's hidden-path spend of the input contributes no key. That is
    // a property of spends, which sp-common does not parse: sp-service's
    // layers tests build the hidden-path spend of this input
    // and show eligible_spend rejects it.
    assert_eq!(nc["hidden_path_is_eligible"], false);
}

// -------------------------------------------------------------------------
// Payments through settlement coins (Vectors 12 and 13)
// -------------------------------------------------------------------------

/// Every scanner-side value of a settlement payment.
///
/// The notarized payments, payment encodings, assertions, settlement
/// announcements and `no_memo_announcement` of these entries are SENDER
/// values: the offer builder computes them, and the reference implementation
/// and chia-wallet-sdk reproduce them. They are not recomputed here.
/// sp-service's cut-through tests run the settlement puzzle on the JSON
/// notarized payment.
fn check_settlement(name: &str, party: &str) -> usize {
    let e = entry(name);
    assert_eq!(e["party"], party, "{name}: party");
    let without = check_payment(e);

    let outputs = e["outputs"].as_array().expect("outputs");
    let settled: Vec<bool> = outputs.iter().map(|o| o["settled"].as_bool().expect("settled")).collect();
    assert_eq!(settled, [true, false], "{name}: settled flags");

    let wrapped = |keep: bool| -> Vec<&str> {
        outputs
            .iter()
            .filter(|o| o["settled"].as_bool() == Some(keep))
            .map(|o| s(&o["wrapped_puzzle_hash"]))
            .collect()
    };
    assert_eq!(names_as_hex(&e["settlement_outputs"]), wrapped(true), "{name}: settlement_outputs");
    assert_eq!(names_as_hex(&e["group_outputs"]), wrapped(false), "{name}: group_outputs");

    // Group outputs are created by a coin of their asset in the group.
    let coin_wrappers = input_wrappers(e);
    for o in outputs.iter().filter(|o| o["settled"] == false) {
        assert!(o["payment"].is_null(), "{name}: a group output has no payment");
        assert!(coin_wrappers.contains(&output_wrapper(o)), "{name}: group output asset");
    }
    for o in outputs.iter().filter(|o| o["settled"] == true) {
        assert!(o["payment"].is_string(), "{name}: a settled output has its payment");
    }

    // The block's wrapper list: the party's coins and the settlement coins of
    // its requested payments.
    let requested = outputs
        .iter()
        .filter(|o| o["settled"] == true)
        .map(output_wrapper)
        .chain(
            e["other_payments"]
                .as_array()
                .expect("other_payments")
                .iter()
                .map(|p| wrapper_from_json(&p["wrapper"])),
        );
    let wrapper_list = sort_wrappers(coin_wrappers.into_iter().chain(requested).flatten());
    assert_eq!(wrapper_list, json_wrapper_list(e), "{name}: wrapper_list");

    // The settled payment at k = 0, the change at k = 1 with label 0.
    let shape: Vec<(u32, bool, Option<u32>)> = outputs
        .iter()
        .map(|o| (k_of(o), o["settled"].as_bool().expect("settled"), label_of(&o["recipient"])))
        .collect();
    assert_eq!(shape, [(0, true, None), (1, false, Some(0))], "{name}: k, settled, label");

    assert_eq!(without, detections_without_wrapper_list(e), "{name}: detections without the list");
    without
}

/// A list of hex strings as `&str`.
fn names_as_hex(list: &Value) -> Vec<&str> {
    list.as_array().expect("list").iter().map(s).collect()
}

#[test]
fn test_vector_12_maker_silent_offer() {
    // Sender values (notarized payments, assertions, announcements,
    // no_memo_announcement) are the reference's and chia-wallet-sdk's; see
    // check_settlement.
    let without = check_settlement("vector_12_maker_silent_offer", "maker");
    // The settled CAT at k = 0 is missed without the list, so the change is too.
    assert_eq!(without, 0);
}

#[test]
fn test_vector_13_taker_silent_offer() {
    // Sender values (notarized payments, assertions, announcements,
    // no_memo_announcement, two_payments_in_one_asset) are the reference's and
    // chia-wallet-sdk's; see check_settlement.
    let without = check_settlement("vector_13_taker_silent_offer", "taker");
    // The settled XCH payment at k = 0 is found; the CAT change at k = 1 is missed.
    assert_eq!(without, 1);
}

// -------------------------------------------------------------------------
// Labels
// -------------------------------------------------------------------------

#[test]
fn test_labels() {
    let labels = vectors()["labels"].as_array().expect("labels");
    assert_eq!(labels.len(), 2);
    for l in labels {
        let m = u32::try_from(l["m"].as_u64().expect("m")).expect("m fits u32");
        let (scalar, point) = generate_label(&sk(&l["scan_sk"]), m).expect("label");
        assert_eq!(hex::encode(scalar.as_bytes()), s(&l["label_scalar"]), "label {m}: scalar");
        assert_eq!(hex::encode(point.to_bytes()), s(&l["label_pk"]), "label {m}: point");
    }
}

// -------------------------------------------------------------------------
// Addresses (Vectors 5 and 8): a bech32m encoder for these tests only
// -------------------------------------------------------------------------
//
// The crates contain no address codec, by design. This encoder lives in the
// test file so that the address rows can be reproduced; it is a port of the
// reference's bech32m_encode (BIP-350 constant, no 90-character limit).
// `address_cases`, the sixteen Required Behaviors of an address DECODER, are
// not tested here: the crates contain no decoder (they are not a numbered
// vector).

/// The address version this file's addresses carry.
const ADDRESS_VERSION: u8 = 0;

/// TEST ONLY: the bech32 data alphabet.
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// TEST ONLY: the bech32m checksum constant (BIP-350).
const BECH32M_CONST: u32 = 0x2bc830a3;

/// TEST ONLY: the bech32 checksum polynomial.
fn bech32m_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// TEST ONLY: the human-readable part, expanded for the checksum.
fn bech32m_hrp_expand(hrp: &str) -> Vec<u8> {
    hrp.bytes()
        .map(|c| c >> 5)
        .chain([0])
        .chain(hrp.bytes().map(|c| c & 31))
        .collect()
}

/// TEST ONLY: regroup 8-bit bytes into 5-bit values, padding the last one.
fn convert_bits_8_to_5(data: &[u8]) -> Vec<u8> {
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut out = Vec::with_capacity(data.len() * 8 / 5 + 1);
    for &byte in data {
        acc = ((acc << 8) | u32::from(byte)) & 0xfff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

/// TEST ONLY: bech32m-encode 5-bit values, with no length limit.
fn bech32m_encode(hrp: &str, data: &[u8]) -> String {
    let mut values = bech32m_hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0; 6]);
    let checksum = bech32m_polymod(&values) ^ BECH32M_CONST;
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for &d in data {
        out.push(char::from(BECH32_CHARSET[usize::from(d)]));
    }
    for i in 0..6 {
        out.push(char::from(BECH32_CHARSET[((checksum >> (5 * (5 - i))) & 31) as usize]));
    }
    out
}

/// TEST ONLY: a version 0 silent payment address, the version character
/// followed by serialize(B_scan) || serialize(B_spend).
fn encode_silent_payment_address(scan_pk: &[u8; 48], spend_pk: &[u8; 48], prefix: &str) -> String {
    let mut payload = Vec::with_capacity(96);
    payload.extend_from_slice(scan_pk);
    payload.extend_from_slice(spend_pk);
    let mut data = vec![ADDRESS_VERSION];
    data.extend(convert_bits_8_to_5(&payload));
    bech32m_encode(prefix, &data)
}

fn prefix_for(network: &str) -> &'static str {
    match network {
        "mainnet" => "spxch",
        "testnet" => "tspxch",
        other => panic!("unknown network {other}"),
    }
}

#[test]
fn test_vector_5_address_encoding() {
    let v = vectors();
    assert_eq!(v["address_version"], u64::from(ADDRESS_VERSION));
    let rows = v["addresses"].as_array().expect("addresses");
    assert_eq!(rows.len(), 4);
    for row in rows {
        // Both keys are valid G1 points.
        let scan_pk = pk(&row["scan_pk"]).to_bytes();
        let spend_pk = pk(&row["spend_pk"]).to_bytes();
        let prefix = prefix_for(s(&row["network"]));
        assert_eq!(
            encode_silent_payment_address(&scan_pk, &spend_pk, prefix),
            s(&row["address"]),
            "address of {} on {}",
            &s(&row["spend_pk"])[..12],
            s(&row["network"])
        );
    }
}

#[test]
fn test_vector_8_key_derivation() {
    let kd = &vectors()["key_derivation"];
    assert_eq!(kd["passphrase"], "", "mnemonic_to_master_sk uses the empty passphrase");
    let master = mnemonic_to_master_sk(s(&kd["mnemonic"]));
    assert_eq!(hex::encode(master.to_bytes()), s(&kd["master_sk"]));
    assert_eq!(hex::encode(master.public_key().to_bytes()), s(&kd["master_pk"]));

    // master_to_scan_sk and master_to_spend_sk are the hardened paths the file names.
    assert_eq!(kd["scan_path"], "m/12381n/8444n/12n/0n");
    assert_eq!(kd["spend_path"], "m/12381n/8444n/13n/0n");
    let scan_sk = master_to_scan_sk(&master);
    let spend_sk = master_to_spend_sk(&master);
    assert_eq!(hex::encode(scan_sk.to_bytes()), s(&kd["scan_sk"]));
    assert_eq!(hex::encode(scan_sk.public_key().to_bytes()), s(&kd["scan_pk"]));
    assert_eq!(hex::encode(spend_sk.to_bytes()), s(&kd["spend_sk"]));
    assert_eq!(hex::encode(spend_sk.public_key().to_bytes()), s(&kd["spend_pk"]));

    let scan_pk = scan_sk.public_key().to_bytes();
    let spend_pk = spend_sk.public_key().to_bytes();
    assert_eq!(
        encode_silent_payment_address(&scan_pk, &spend_pk, "spxch"),
        s(&kd["mainnet_address"])
    );
    assert_eq!(
        encode_silent_payment_address(&scan_pk, &spend_pk, "tspxch"),
        s(&kd["testnet_address"])
    );
}
