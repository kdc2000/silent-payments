"""
JSON-driven tests: the CHIP's machine-readable test vectors.

tests/data/chip-0057-test_vectors.json is a copy of the vectors file that
accompanies the CHIP. Every value in it is recomputed here by this
implementation: each payment (input_hash, tweak point, and each output's
shared secret, t_k, one-time public key, puzzle hash, spend tweak and
one-time secret key), the labels, every address and address case, and the
key derivation. The file itself is reproduced byte for byte by
gen_test_vectors.py.

The payments of the Extension to CATs (from vector_9_cat_payment on) carry
more values, all recomputed here as well: each input's wrapper and its
eligible_spend result, a_sum_sk, and for each output the ECDH point, the
wrapper, the CAT layer's inner puzzle hash, the wrapped puzzle hash and the
hint; the payment's wrapper list; the detections with that wrapper list
(k, label, the bare puzzle hash and the wrapper of each) and, as the
negative control, the number of detections without it.

The negative controls of Vectors 10 and 11 are recomputed too: the tweak
point and k = 0 candidate of a scanner without the Extension to CATs, which
sees only the XCH coin of the mixed group (Vector 10), and for the revocable
CAT the coin puzzle hash without the revocation layer, the scan under that
plain CAT wrapper and the issuer's hidden-path spend, which is not eligible
(Vector 11).

The settlement payments (Vectors 12 and 13, "Payments through Settlement
Coins") are recomputed with offers.derive_settlement_outputs from the
vector's inputs: every output (with its settled flag and, for a settled
output, its encoded payment), every notarized payment with its tree hash
and announcement, the settlement outputs, the assertions, the group outputs
and the wrapper list. Scanning the output coins with the tweak point and
the wrapper list finds the settled payment at k = 0 and the change at
k = 1 with label 0. The negative controls are the announcement of the
payment listed as (p, amount), without its memo list, and for Vector 13's
two requested payments in one asset the two single-payment announcements.

The entries that existed before the Extension to CATs are byte-identical:
with the new entries removed, the file hashes to OLD_FILE_SHA256.
"""

import hashlib
import json
import os
import sys

import pytest
from chia_rs import Coin, CoinSpend, G1Element, PrivateKey, Program

import gen_test_vectors
import shared
from layers import (
    CAT_MOD_HASH,
    REVOCATION_MOD_HASH,
    SETTLEMENT_PAYMENTS_HASH,
    Wrapper,
    cat_puzzle,
    eligible_spend,
    revocation_puzzle,
    revocation_puzzle_hash,
    sexp,
    sort_wrappers,
    wrap_puzzle_hash,
)
from offers import (
    derive_settlement_outputs,
    encoded_payment,
    notarized_payment,
    settlement_announcement,
    settlement_puzzle_hash,
)
from shared import (
    GROUP_ORDER,
    SP_ADDRESS_VERSION,
    aggregate_sender_pks,
    build_label_map,
    combine_spend_tweak,
    compute_input_hash,
    compute_label_scalar,
    compute_shared_secret_from_tweak_point,
    compute_tweak_point,
    decode_silent_payment_address,
    derive_onetime_pk_full,
    derive_onetime_sk_full,
    derive_output_tweak,
    derive_silent_payment_outputs,
    encode_silent_payment_address,
    generate_label,
    generate_labeled_spend_pk,
    master_sk_to_scan_sk,
    master_sk_to_spend_sk,
    mnemonic_to_master_sk,
    puzzle_hash_for_pk,
    scan_for_silent_payment,
    scan_tweak_point,
)
from tests.common import output_coin

VECTORS_PATH = os.path.join(os.path.dirname(__file__), "data", "chip-0057-test_vectors.json")

# sha256 of the vectors file, the same in every copy (the CHIPs repository, this
# implementation and the SDK). It is checked on the file's bytes before they are
# parsed, so an edited or substituted copy fails every test.
VECTORS_SHA256 = "99e489c61f995f2fcda262e3e4650cb240a3392e95e0ecd87b12d5220449a674"

with open(VECTORS_PATH, "rb") as _f:
    _VECTORS_DIGEST = hashlib.sha256(_f.read()).hexdigest()
assert _VECTORS_DIGEST == VECTORS_SHA256, (
    f"{VECTORS_PATH} has sha256 {_VECTORS_DIGEST}, not the pinned {VECTORS_SHA256}"
)
with open(VECTORS_PATH) as _f:
    VECTORS_TEXT = _f.read()
VECTORS = json.loads(VECTORS_TEXT)

PREFIXES = {"mainnet": "spxch", "testnet": "tspxch"}

# sha256 of the vectors file before the Extension to CATs (Vectors 1-8)
OLD_FILE_SHA256 = "6e6474630dd8441637c557eb8fcf51ff2a1544d7a4cb1da3276f882ddc31df7a"
# Entries and top-level sections added since; removing them gives the old file
NEW_PAYMENTS = {"vector_9_cat_payment", "vector_10_mixed_xch_cat_group", "vector_11_revocable_cat"}
NEW_SECTIONS = {"settlement_payments"}

# Payments of the Extension to CATs, in the payments list: their inputs carry a wrapper
WRAPPED_NAMES = ["vector_9_cat_payment", "vector_10_mixed_xch_cat_group", "vector_11_revocable_cat"]
# Payments through settlement coins, in the settlement_payments list
SETTLEMENT_NAMES = ["vector_12_maker_silent_offer", "vector_13_taker_silent_offer"]

# Every entry with inputs and outputs: the payments and the settlement payments
ALL_PAYMENTS = VECTORS["payments"] + VECTORS.get("settlement_payments", [])

# The key order of a settlement payment entry
SETTLEMENT_KEYS = [
    "name", "description", "party",
    "inputs", "a_sum_pk", "a_sum_sk", "coin_id_l", "input_hash", "tweak_point",
    "nonce", "outputs", "other_payments", "notarized_payments",
    "settlement_outputs", "assertions", "group_outputs", "wrapper_list", "negative_controls",
]


def by_name(name: str) -> dict:
    """A payment or settlement payment of the file, by name."""
    for entry in VECTORS["payments"] + VECTORS.get("settlement_payments", []):
        if entry["name"] == name:
            return entry
    raise KeyError(name)


def name_hash(name: str) -> bytes:
    """SHA256 of a name: the coin IDs, asset IDs, hidden puzzle hashes and nonces of the vectors."""
    return hashlib.sha256(name.encode()).digest()


def sk(hex_str: str) -> PrivateKey:
    return PrivateKey.from_bytes(bytes.fromhex(hex_str))


def pk(hex_str: str) -> G1Element:
    return G1Element.from_bytes(bytes.fromhex(hex_str))


def int_hex(value: int) -> str:
    return f"{value:064x}"


def test_vectors_file_shape():
    """The file has the expected sections and nothing is silently skipped."""
    assert list(VECTORS) == [
        "chip", "address_version", "notes", "payments", "settlement_payments",
        "labels", "addresses", "address_cases", "key_derivation",
    ]
    assert VECTORS["chip"] == "CHIP-0057"
    assert VECTORS["address_version"] == SP_ADDRESS_VERSION == 0
    assert [p["name"] for p in VECTORS["payments"]] == [
        "vector_1_single_output",
        "vector_2_two_recipients",
        "vector_3_labeled",
        "vector_4_multi_input",
        "vector_6_two_outputs_one_recipient",
        "vector_7_change_label",
        *WRAPPED_NAMES,
    ]
    assert [p["name"] for p in VECTORS["settlement_payments"]] == SETTLEMENT_NAMES
    assert len(VECTORS["labels"]) == 2
    assert len(VECTORS["addresses"]) == 4
    assert len(VECTORS["address_cases"]) == 16


@pytest.mark.parametrize("payment", ALL_PAYMENTS, ids=lambda p: p["name"])
def test_payment_inputs(payment):
    """Key sum, smallest coin ID, input_hash and tweak point of each payment."""
    sender_sks = [sk(i["synthetic_sk"]) for i in payment["inputs"]]
    coin_ids = [bytes.fromhex(i["coin_id"]) for i in payment["inputs"]]

    for sender_sk, i in zip(sender_sks, payment["inputs"]):
        assert bytes(sender_sk.get_g1()).hex() == i["synthetic_pk"]

    pk_sum = aggregate_sender_pks([s.get_g1() for s in sender_sks])
    assert bytes(pk_sum).hex() == payment["a_sum_pk"]
    assert min(coin_ids).hex() == payment["coin_id_l"]

    input_hash = compute_input_hash(coin_ids, pk_sum)
    assert int_hex(input_hash) == payment["input_hash"]
    assert bytes(compute_tweak_point(coin_ids, pk_sum)).hex() == payment["tweak_point"]


@pytest.mark.parametrize("payment", ALL_PAYMENTS, ids=lambda p: p["name"])
def test_payment_sender(payment):
    """The sender derives every output of each payment."""
    sender_sks = [sk(i["synthetic_sk"]) for i in payment["inputs"]]
    coin_ids = [bytes.fromhex(i["coin_id"]) for i in payment["inputs"]]

    recipients = []
    for out in payment["outputs"]:
        r = out["recipient"]
        scan_sk, spend_sk = sk(r["scan_sk"]), sk(r["spend_sk"])
        assert bytes(scan_sk.get_g1()).hex() == r["scan_pk"]
        assert bytes(spend_sk.get_g1()).hex() == r["spend_pk"]

        # Second key of the recipient's address: B_spend, or B_m for a label
        address_spend_pk = spend_sk.get_g1()
        if r["label"] is not None:
            _, label_pk = generate_label(scan_sk, r["label"])
            address_spend_pk = generate_labeled_spend_pk(address_spend_pk, label_pk)
        assert bytes(address_spend_pk).hex() == r["address_spend_pk"]
        recipients.append((scan_sk.get_g1(), address_spend_pk))

    derived = derive_silent_payment_outputs(sender_sks, coin_ids, recipients)
    assert len(derived) == len(payment["outputs"])
    for got, out in zip(derived, payment["outputs"]):
        assert got["k"] == out["k"]
        assert got["shared_secret"].hex() == out["ecdh_point"]
        assert int_hex(got["t_k"]) == out["t_k"]
        assert bytes(got["onetime_pk"]).hex() == out["onetime_pk"]
        assert got["puzzle_hash"].hex() == out["puzzle_hash"]


# The order r of BLS12-381's G1, written out here and not imported.
BLS12_381_R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


def bare_t_k(point: bytes, k: int) -> int:
    """t_k = int(tagged_hash("Chia_SP/SharedSecret", serialize(S) || ser32(k))) mod r,
    written out with hashlib alone: no function of this implementation is called."""
    tag = hashlib.sha256(b"Chia_SP/SharedSecret").digest()
    return int.from_bytes(hashlib.sha256(tag + tag + point + k.to_bytes(4, "big")).digest(), "big") % BLS12_381_R


@pytest.mark.parametrize("payment", ALL_PAYMENTS, ids=lambda p: p["name"])
def test_t_k_is_the_tagged_hash_of_the_point_itself(payment):
    """Every t_k of the file is the tagged hash of the 48-byte ECDH point and
    ser32(k), computed here with hashlib alone, and derive_output_tweak gives
    the same. The point goes into the tagged hash as it is: hashing it first
    (SHA256(serialize(S)) in place of serialize(S)) gives another value, and
    so does a little-endian k other than 0."""
    assert GROUP_ORDER == BLS12_381_R
    assert payment["outputs"]
    for out in payment["outputs"]:
        point, k = bytes.fromhex(out["ecdh_point"]), out["k"]
        assert len(point) == 48
        assert f"{bare_t_k(point, k):064x}" == out["t_k"]
        assert derive_output_tweak(point, k) == bare_t_k(point, k)
        assert f"{bare_t_k(hashlib.sha256(point).digest(), k):064x}" != out["t_k"]
        if k:  # ser32(0) reads the same in both byte orders
            tag = hashlib.sha256(b"Chia_SP/SharedSecret").digest()
            little_endian = hashlib.sha256(tag + tag + point + k.to_bytes(4, "little")).digest()
            assert int.from_bytes(little_endian, "big") % BLS12_381_R != int(out["t_k"], 16)


@pytest.mark.parametrize("from_tweak_point", [False, True], ids=["from_keys", "from_tweak_point"])
@pytest.mark.parametrize("payment", ALL_PAYMENTS, ids=lambda p: p["name"])
def test_payment_recipient(payment, from_tweak_point):
    """Each recipient detects exactly its outputs, with the recorded k, label,
    t_k and spend tweak, and derives the one-time secret key from the spend
    tweak. Checked both from the group's keys and from its tweak point."""
    coin_ids = [bytes.fromhex(i["coin_id"]) for i in payment["inputs"]]
    pk_sum = pk(payment["a_sum_pk"])
    all_coins = [
        output_coin(bytes.fromhex(out["puzzle_hash"]), amount=n + 1)
        for n, out in enumerate(payment["outputs"])
    ]

    recipients = {out["recipient"]["scan_sk"]: out["recipient"] for out in payment["outputs"]}
    for scan_sk_hex, r in recipients.items():
        scan_sk, spend_sk = sk(scan_sk_hex), sk(r["spend_sk"])
        expected = [o for o in payment["outputs"] if o["recipient"]["scan_sk"] == scan_sk_hex]
        used_labels = [o["recipient"]["label"] for o in expected if o["recipient"]["label"] is not None]
        labels = build_label_map(scan_sk, used_labels)

        if from_tweak_point:
            detected = scan_tweak_point(
                scan_sk, spend_sk.get_g1(), bytes.fromhex(payment["tweak_point"]),
                all_coins, labels=labels,
            )
        else:
            detected = scan_for_silent_payment(
                scan_sk, spend_sk.get_g1(), pk_sum, coin_ids, all_coins, labels=labels,
            )

        assert len(detected) == len(expected)
        for d, out in zip(detected, expected):
            assert d["k"] == out["k"]
            assert d["label"] == out["recipient"]["label"]
            assert d["puzzle_hash"].hex() == out["puzzle_hash"]
            assert bytes(d["onetime_pk"]).hex() == out["onetime_pk"]
            assert int_hex(d["t_k"]) == out["t_k"]
            assert int_hex(d["spend_tweak"]) == out["spend_tweak"]

            # spend_tweak is (t_k + label_scalar) mod r
            label_scalar = 0
            if out["recipient"]["label"] is not None:
                label_scalar = compute_label_scalar(scan_sk, out["recipient"]["label"])
            assert d["spend_tweak"] == combine_spend_tweak(d["t_k"], label_scalar)
            assert d["spend_tweak"] == (int(out["t_k"], 16) + label_scalar) % GROUP_ORDER

            # The signer needs only b_spend and the spend tweak
            onetime_sk = derive_onetime_sk_full(spend_sk, d["spend_tweak"])
            assert bytes(onetime_sk).hex() == out["onetime_sk"]
            assert bytes(onetime_sk.get_g1()).hex() == out["onetime_pk"]


def wrapper_from_json(entry) -> Wrapper | None:
    if entry is None:
        return None
    hidden = entry["hidden_puzzle_hash"]
    return Wrapper(bytes.fromhex(entry["asset_id"]), None if hidden is None else bytes.fromhex(hidden))


def test_existing_vectors_are_byte_identical():
    """Removing the new entries and sections gives the file of Vectors 1-8,
    byte for byte: new keys appear only on new entries."""
    stripped = {k: v for k, v in json.loads(VECTORS_TEXT).items() if k not in NEW_SECTIONS}
    stripped["payments"] = [p for p in stripped["payments"] if p["name"] not in NEW_PAYMENTS]
    text = gen_test_vectors.serialize(stripped)
    assert hashlib.sha256(text.encode()).hexdigest() == OLD_FILE_SHA256


def test_new_keys_only_on_new_entries():
    """The old entries carry none of the keys of the Extension to CATs."""
    for p in VECTORS["payments"]:
        if p["name"] in NEW_PAYMENTS:
            continue
        assert "wrapper" not in p["inputs"][0]
        assert "a_sum_sk" not in p and "wrapper_list" not in p
        assert all("wrapper" not in out for out in p["outputs"])


def check_extended_outputs(payment) -> None:
    """a_sum_sk and every per-output value the Extension to CATs adds:
    ECDH point, wrapper, CAT inner puzzle hash, wrapped puzzle hash, amount
    and hint, each recomputed."""
    sender_sks = [sk(i["synthetic_sk"]) for i in payment["inputs"]]
    a_sum = shared.aggregate_sender_sks(sender_sks)
    assert bytes(a_sum).hex() == payment["a_sum_sk"]
    assert bytes(a_sum.get_g1()).hex() == payment["a_sum_pk"]
    input_hash = int(payment["input_hash"], 16)

    for out in payment["outputs"]:
        scan_pk = pk(out["recipient"]["scan_pk"])
        scalar = input_hash * int.from_bytes(bytes(a_sum), "big") % GROUP_ORDER
        ecdh_point = shared.scalar_mult_g1(scalar, scan_pk)
        assert bytes(ecdh_point).hex() == out["ecdh_point"]
        assert bytes(ecdh_point).hex() == out["ecdh_point"]

        wrapper = wrapper_from_json(out["wrapper"])
        puzzle_hash = bytes.fromhex(out["puzzle_hash"])
        if wrapper is None:
            assert out["cat_inner_puzzle_hash"] is None and out["hint"] is None
        else:
            assert out["cat_inner_puzzle_hash"] == wrapper.inner_puzzle_hash(puzzle_hash).hex()
            assert out["hint"] == out["puzzle_hash"]
        assert out["wrapped_puzzle_hash"] == wrap_puzzle_hash(wrapper, puzzle_hash).hex()
        assert isinstance(out["amount"], int) and out["amount"] > 0

        # wrap(W, h) from tree hashes equals the tree hash of the full puzzle
        standard = shared.puzzle_for_pk(pk(out["onetime_pk"]))
        assert bytes(standard.get_tree_hash()) == puzzle_hash
        if wrapper is not None:
            inner = standard
            if wrapper.hidden_puzzle_hash is not None:
                inner = revocation_puzzle(wrapper.hidden_puzzle_hash, puzzle_hash)
                assert bytes(inner.get_tree_hash()).hex() == out["cat_inner_puzzle_hash"]
            full = cat_puzzle(wrapper.asset_id, inner)
            assert bytes(full.get_tree_hash()).hex() == out["wrapped_puzzle_hash"]


def scan_vector_coins(payment, wrapper_list) -> int:
    """Scan the output coins (each created by the first input coin) with the
    tweak point: with wrapper_list every output is detected with its recorded
    k, label, bare puzzle hash and wrapper. Returns the number of detections
    without a wrapper list."""
    coin_ids = [bytes.fromhex(i["coin_id"]) for i in payment["inputs"]]
    coins = [
        Coin(coin_ids[0], bytes.fromhex(out["wrapped_puzzle_hash"]), out["amount"])
        for out in payment["outputs"]
    ]
    assert coins == gen_test_vectors.vector_output_coins(payment, coin_ids[0])

    without = 0
    recipients = {out["recipient"]["scan_sk"]: out["recipient"] for out in payment["outputs"]}
    for scan_sk_hex, r in recipients.items():
        scan_sk = sk(scan_sk_hex)
        spend_pk = sk(r["spend_sk"]).get_g1()
        expected = [o for o in payment["outputs"] if o["recipient"]["scan_sk"] == scan_sk_hex]
        used_labels = [o["recipient"]["label"] for o in expected if o["recipient"]["label"] is not None]
        labels = build_label_map(scan_sk, used_labels)
        tweak_point = bytes.fromhex(payment["tweak_point"])

        detected = scan_tweak_point(scan_sk, spend_pk, tweak_point, coins, wrapper_list, labels=labels)
        assert len(detected) == len(expected)
        for d, out in zip(detected, expected):
            assert d["k"] == out["k"]
            assert d["label"] == out["recipient"]["label"]
            assert d["puzzle_hash"].hex() == out["puzzle_hash"]  # the bare one-time puzzle hash
            assert d["wrapper"] == wrapper_from_json(out["wrapper"])
            assert bytes(d["coin"].puzzle_hash).hex() == out["wrapped_puzzle_hash"]

        without += len(scan_tweak_point(scan_sk, spend_pk, tweak_point, coins, labels=labels))
    return without


@pytest.mark.parametrize("name", WRAPPED_NAMES)
def test_wrapped_payment_vectors(name):
    """Every value the Extension to CATs adds to a payment, recomputed, and
    the scan of its output coins with and without the wrapper list."""
    payment = by_name(name)
    coin_wrappers = [wrapper_from_json(i["wrapper"]) for i in payment["inputs"]]
    check_extended_outputs(payment)
    for out in payment["outputs"]:
        assert wrapper_from_json(out["wrapper"]) in coin_wrappers  # paid by a coin of its asset

    wrapper_list = sort_wrappers(coin_wrappers)
    assert [gen_test_vectors.wrapper_json(w) for w in wrapper_list] == payment["wrapper_list"]
    assert [wrapper_from_json(w) for w in payment["wrapper_list"]] == wrapper_list

    without = scan_vector_coins(payment, wrapper_list)
    assert without == payment["negative_controls"]["detections_without_wrapper_list"]


def standard_puzzle(synthetic_pk: G1Element) -> Program:
    return shared.curry(shared.MOD, bytes(synthetic_pk))


def revocable_cat_spend(synthetic_pk: G1Element, wrapper: Wrapper, hidden_path: bool) -> CoinSpend:
    """A spend of a revocable CAT coin held in the standard puzzle: on the
    holder's path (hidden flag nil) or on the issuer's hidden path (flag 1),
    revealing the standard puzzle in the revocation layer's solution."""
    standard = standard_puzzle(synthetic_pk)
    inner = revocation_puzzle(wrapper.hidden_puzzle_hash, bytes(standard.get_tree_hash()))
    puzzle = cat_puzzle(wrapper.asset_id, inner)
    coin = Coin(b"\x02" * 32, puzzle.get_tree_hash(), 1)
    solution = sexp([[1 if hidden_path else 0, standard, []]])
    return CoinSpend(coin, puzzle, solution)


@pytest.mark.parametrize("name", WRAPPED_NAMES)
def test_eligible_spend_of_vector_inputs(name):
    """A holder's spend of each input coin is eligible, with the input's
    synthetic public key and wrapper ("Eligible CAT Spends")."""
    for i in by_name(name)["inputs"]:
        synthetic_pk = pk(i["synthetic_pk"])
        wrapper = wrapper_from_json(i["wrapper"])
        if wrapper is not None and wrapper.hidden_puzzle_hash is not None:
            coin_spend = revocable_cat_spend(synthetic_pk, wrapper, hidden_path=False)
        else:
            standard = standard_puzzle(synthetic_pk)
            puzzle = standard if wrapper is None else cat_puzzle(wrapper.asset_id, standard)
            coin = Coin(b"\x02" * 32, puzzle.get_tree_hash(), 1)
            coin_spend = CoinSpend(coin, puzzle, Program.from_bytes(b"\x80"))
        assert eligible_spend(coin_spend) == (synthetic_pk, wrapper)


def test_mixed_group_vector():
    """Vector 10: an XCH coin and a CAT coin in one spend group pay the CAT at
    k = 0 and XCH at k = 1 to one recipient. Without the wrapper list the
    k = 0 candidate matches nothing, so the scan stops and the XCH output is
    missed too. A scanner without the Extension to CATs sees the XCH coin
    alone as its group, and its k = 0 candidate finds nothing."""
    v = by_name("vector_10_mixed_xch_cat_group")
    asset = Wrapper(name_hash("test-vector-10-asset"))
    assert v["a_sum_pk"] == by_name("vector_4_multi_input")["a_sum_pk"]
    assert [i["coin_id"] for i in v["inputs"]] == [
        name_hash("test-vector-10-coin-0").hex(), name_hash("test-vector-10-coin-1").hex(),
    ]
    assert [wrapper_from_json(i["wrapper"]) for i in v["inputs"]] == [None, asset]
    assert [(o["k"], wrapper_from_json(o["wrapper"]), o["amount"]) for o in v["outputs"]] == [
        (0, asset, 1000), (1, None, 2000),
    ]
    assert {o["recipient"]["scan_sk"] for o in v["outputs"]} == {gen_test_vectors.RECIPIENT_A_SCAN_SK}
    assert all(o["recipient"]["label"] is None for o in v["outputs"])

    nc = v["negative_controls"]
    assert nc["detections_without_wrapper_list"] == 0

    # The scanner without the extension: the XCH coin alone is its group
    a_scan = sk(gen_test_vectors.RECIPIENT_A_SCAN_SK)
    a_spend_pk = sk(gen_test_vectors.RECIPIENT_A_SPEND_SK).get_g1()
    coin_0 = bytes.fromhex(v["inputs"][0]["coin_id"])
    a_0 = pk(v["inputs"][0]["synthetic_pk"])
    core_tweak_point = compute_tweak_point([coin_0], a_0)
    assert bytes(core_tweak_point).hex() == nc["core_only_tweak_point"]
    assert nc["core_only_tweak_point"] != v["tweak_point"]
    t_0 = derive_output_tweak(compute_shared_secret_from_tweak_point(a_scan, core_tweak_point), 0)
    candidate = puzzle_hash_for_pk(derive_onetime_pk_full(a_spend_pk, t_0))
    assert candidate.hex() == nc["core_only_puzzle_hash"]
    coins = gen_test_vectors.vector_output_coins(v, coin_0)
    assert candidate not in {bytes(c.puzzle_hash) for c in coins}
    core = scan_tweak_point(a_scan, a_spend_pk, bytes(core_tweak_point), coins)
    assert len(core) == nc["detections_by_core_only_scanner"] == 0


def test_revocable_cat_vector():
    """Vector 11: a revocable CAT spent on the holder's path pays an output
    that keeps the revocation layer. The same output without the layer
    (plain CAT) is a different coin, and a scan under the plain CAT wrapper
    finds nothing. The issuer's hidden-path spend of the input is not
    eligible."""
    v = by_name("vector_11_revocable_cat")
    wrapper = Wrapper(name_hash("test-vector-11-asset"), name_hash("test-vector-11-hidden"))
    plain = Wrapper(wrapper.asset_id)
    assert wrapper_from_json(v["inputs"][0]["wrapper"]) == wrapper
    assert [wrapper_from_json(w) for w in v["wrapper_list"]] == [wrapper]

    out = v["outputs"][0]
    p = bytes.fromhex(out["puzzle_hash"])
    assert wrapper_from_json(out["wrapper"]) == wrapper
    assert out["cat_inner_puzzle_hash"] == revocation_puzzle_hash(wrapper.hidden_puzzle_hash, p).hex()
    assert out["wrapped_puzzle_hash"] == wrapper.wrap(p).hex()

    nc = v["negative_controls"]
    assert nc["plain_cat_wrapped_puzzle_hash"] == plain.wrap(p).hex() != out["wrapped_puzzle_hash"]
    a_scan = sk(out["recipient"]["scan_sk"])
    a_spend_pk = sk(out["recipient"]["spend_sk"]).get_g1()
    coins = gen_test_vectors.vector_output_coins(v, bytes.fromhex(v["inputs"][0]["coin_id"]))
    under_plain = scan_tweak_point(a_scan, a_spend_pk, bytes.fromhex(v["tweak_point"]), coins, [plain])
    assert len(under_plain) == nc["detections_with_plain_cat_wrapper"] == 0

    synthetic_pk = pk(v["inputs"][0]["synthetic_pk"])
    assert eligible_spend(revocable_cat_spend(synthetic_pk, wrapper, hidden_path=False)) == (synthetic_pk, wrapper)
    hidden_path = eligible_spend(revocable_cat_spend(synthetic_pk, wrapper, hidden_path=True))
    assert (hidden_path is not None) is nc["hidden_path_is_eligible"] is False


def test_module_hashes_are_the_chips():
    """The module hashes the CHIP lists, which --check also accepts."""
    assert CAT_MOD_HASH.hex() == "37bef360ee858133b69d595a906dc45d01af50379dad515eb9518abb7c1d2a7a"
    assert REVOCATION_MOD_HASH.hex() == "00848115554ea674131f89f311707a959ad3f4647482648f3fe91ba289131f51"
    assert SETTLEMENT_PAYMENTS_HASH.hex() == "cfbfdeed5c4ca2de3d0bf520b9cb4bb7743a359bd2e6a188d19ce7dffc21d3e7"


# --- Payments through settlement coins (Vectors 12 and 13) ---

def settlement_inputs(entry):
    """The arguments of derive_settlement_outputs, read from a settlement payment entry."""
    sender_sks = [sk(i["synthetic_sk"]) for i in entry["inputs"]]
    coin_ids = [bytes.fromhex(i["coin_id"]) for i in entry["inputs"]]
    coin_wrappers = [wrapper_from_json(i["wrapper"]) for i in entry["inputs"]]
    recipients = [
        (pk(o["recipient"]["scan_pk"]), pk(o["recipient"]["address_spend_pk"]),
         wrapper_from_json(o["wrapper"]), o["settled"])
        for o in entry["outputs"]
    ]
    amounts = [o["amount"] for o in entry["outputs"]]
    return sender_sks, coin_ids, coin_wrappers, recipients, amounts


def other_payments_from_json(entries):
    """other_payments as (W, payment) pairs, each payment parsed from its hex."""
    return [(wrapper_from_json(e["wrapper"]), Program.from_bytes(bytes.fromhex(e["payment"]))) for e in entries]


def check_other_payments(entries) -> None:
    for e in entries:
        wrapper = wrapper_from_json(e["wrapper"])
        q = bytes.fromhex(e["puzzle_hash"])
        assert e["payment"] == bytes(sexp(encoded_payment(q, e["amount"], wrapper))).hex()


@pytest.mark.parametrize("name", SETTLEMENT_NAMES)
def test_settlement_payment_vectors(name):
    """Every value of a settlement payment, recomputed with
    derive_settlement_outputs from the vector's inputs, and the scan of the
    settlement and group output coins with the tweak point and the wrapper
    list."""
    entry = by_name(name)
    party = {"vector_12_maker_silent_offer": "maker", "vector_13_taker_silent_offer": "taker"}[name]
    assert entry["party"] == party
    keys = list(entry)
    if name == "vector_13_taker_silent_offer":
        assert keys[-1] == "two_payments_in_one_asset"
        keys = keys[:-1]
    assert keys == SETTLEMENT_KEYS

    number = name.split("_")[1]
    nonce = bytes.fromhex(entry["nonce"])
    assert nonce == name_hash(f"test-vector-{number}-nonce")
    check_extended_outputs(entry)
    check_other_payments(entry["other_payments"])

    sender_sks, coin_ids, coin_wrappers, recipients, amounts = settlement_inputs(entry)
    other = other_payments_from_json(entry["other_payments"])
    settlement_outputs, assertions, group_outputs = derive_settlement_outputs(
        sender_sks, coin_ids, coin_wrappers, recipients, amounts, other, nonce,
    )

    # Each output: settled with its encoded payment, or a group output
    for out in entry["outputs"]:
        wrapper = wrapper_from_json(out["wrapper"])
        p = bytes.fromhex(out["puzzle_hash"])
        if out["settled"]:
            assert out["payment"] == bytes(sexp(encoded_payment(p, out["amount"], wrapper))).hex()
        else:
            assert out["payment"] is None
            assert wrapper in coin_wrappers  # created by a coin of its asset in the group

    assert entry["settlement_outputs"] == [h.hex() for h in settlement_outputs]
    assert entry["settlement_outputs"] == [o["wrapped_puzzle_hash"] for o in entry["outputs"] if o["settled"]]
    assert entry["assertions"] == [bytes(a[1]).hex() for a in assertions]
    assert all(a[0] == 63 for a in assertions)
    assert entry["group_outputs"] == [g["wrapped_puzzle_hash"].hex() for g in group_outputs]
    assert entry["group_outputs"] == [o["wrapped_puzzle_hash"] for o in entry["outputs"] if not o["settled"]]

    # The notarized payments: one per asset, settled payments then other payments
    expected = {}
    for out in entry["outputs"]:
        if out["settled"]:
            expected.setdefault(wrapper_from_json(out["wrapper"]), []).append(out["payment"])
    for e in entry["other_payments"]:
        expected.setdefault(wrapper_from_json(e["wrapper"]), []).append(e["payment"])
    assert [wrapper_from_json(n["wrapper"]) for n in entry["notarized_payments"]] == list(expected)
    for n in entry["notarized_payments"]:
        wrapper = wrapper_from_json(n["wrapper"])
        assert n["settlement_puzzle_hash"] == settlement_puzzle_hash(wrapper).hex()
        assert n["payments"] == expected[wrapper]
        payments = [Program.from_bytes(bytes.fromhex(h)) for h in n["payments"]]
        notarized = notarized_payment(nonce, payments)
        assert n["notarized_payment"] == bytes(notarized).hex()
        assert n["notarized_tree_hash"] == bytes(notarized.get_tree_hash()).hex()
        assert n["announcement"] == settlement_announcement(wrapper, nonce, payments).hex()
        assert n["announcement"] == hashlib.sha256(
            bytes.fromhex(n["settlement_puzzle_hash"]) + bytes.fromhex(n["notarized_tree_hash"])
        ).hexdigest()
    assert [n["announcement"] for n in entry["notarized_payments"]] == entry["assertions"]

    # The block's wrapper list: the party's coins and its requested payments' settlement coins
    wrapper_list = sort_wrappers(coin_wrappers + list(expected))
    assert [wrapper_from_json(w) for w in entry["wrapper_list"]] == wrapper_list

    # The scan finds the settled payment at k = 0 and the change at k = 1 with label 0
    assert [(o["k"], o["settled"], o["recipient"]["label"]) for o in entry["outputs"]] == [
        (0, True, None), (1, False, 0),
    ]
    without = scan_vector_coins(entry, wrapper_list)
    nc = entry["negative_controls"]
    assert without == nc["detections_without_wrapper_list"]
    assert without == {"maker": 0, "taker": 1}[party]

    # The payment listed as (p, amount), without its memo list, gives another announcement
    settled = entry["outputs"][0]
    no_memo = [[bytes.fromhex(settled["puzzle_hash"]), settled["amount"]]]
    no_memo_announcement = settlement_announcement(wrapper_from_json(settled["wrapper"]), nonce, no_memo)
    assert nc["no_memo_announcement"] == no_memo_announcement.hex()
    assert nc["no_memo_announcement"] not in entry["assertions"]


def test_maker_and_taker_vector_inputs():
    """The scenarios of "Maker paid silently" and "Taker paid silently"."""
    maker = by_name("vector_12_maker_silent_offer")
    cat_12 = Wrapper(name_hash("test-vector-12-asset"))
    assert [i["coin_id"] for i in maker["inputs"]] == [
        name_hash("test-vector-12-coin-0").hex(), name_hash("test-vector-12-coin-1").hex(),
    ]
    assert [wrapper_from_json(i["wrapper"]) for i in maker["inputs"]] == [None, None]
    assert [(wrapper_from_json(o["wrapper"]), o["amount"]) for o in maker["outputs"]] == [(cat_12, 1000), (None, 500)]
    assert {o["recipient"]["scan_sk"] for o in maker["outputs"]} == {gen_test_vectors.RECIPIENT_A_SCAN_SK}
    assert maker["other_payments"] == []

    taker = by_name("vector_13_taker_silent_offer")
    cat_13 = Wrapper(name_hash("test-vector-13-asset"))
    assert [i["coin_id"] for i in taker["inputs"]] == [name_hash("test-vector-13-coin").hex()]
    assert [wrapper_from_json(i["wrapper"]) for i in taker["inputs"]] == [cat_13]
    assert [(wrapper_from_json(o["wrapper"]), o["amount"]) for o in taker["outputs"]] == [(None, 1000), (cat_13, 500)]
    assert {o["recipient"]["scan_sk"] for o in taker["outputs"]} == {gen_test_vectors.RECIPIENT_B_SCAN_SK}
    assert taker["other_payments"] == []


def test_two_payments_in_one_asset():
    """Vector 13 with a second requested payment in XCH, to an address that is
    not a silent payment address: the party asserts ONE announcement, over
    the notarized payment that lists the silent payment first and the other
    payment second. The two single-payment announcements (the replaced
    grouping) differ from it."""
    entry = by_name("vector_13_taker_silent_offer")
    tp = entry["two_payments_in_one_asset"]
    assert list(tp) == [
        "other_payments", "payments", "notarized_payment", "notarized_tree_hash",
        "announcement", "per_payment_announcements",
    ]
    q = name_hash("test-vector-13-other")
    assert tp["other_payments"] == [{
        "wrapper": None, "puzzle_hash": q.hex(), "amount": 250,
        "payment": bytes(sexp([q, 250, []])).hex(),
    }]
    check_other_payments(tp["other_payments"])

    nonce = bytes.fromhex(entry["nonce"])
    sender_sks, coin_ids, coin_wrappers, recipients, amounts = settlement_inputs(entry)
    other = other_payments_from_json(tp["other_payments"])
    settlement_outputs, assertions, group_outputs = derive_settlement_outputs(
        sender_sks, coin_ids, coin_wrappers, recipients, amounts, other, nonce,
    )
    assert [h.hex() for h in settlement_outputs] == entry["settlement_outputs"]
    assert [g["wrapped_puzzle_hash"].hex() for g in group_outputs] == entry["group_outputs"]
    assert len(assertions) == 1
    assert bytes(assertions[0][1]).hex() == tp["announcement"]

    silent = entry["outputs"][0]["payment"]
    assert tp["payments"] == [silent, tp["other_payments"][0]["payment"]]  # the silent payment first
    payments = [Program.from_bytes(bytes.fromhex(h)) for h in tp["payments"]]
    notarized = notarized_payment(nonce, payments)
    assert tp["notarized_payment"] == bytes(notarized).hex()
    assert tp["notarized_tree_hash"] == bytes(notarized.get_tree_hash()).hex()
    assert tp["announcement"] == settlement_announcement(None, nonce, payments).hex()

    per_payment = [settlement_announcement(None, nonce, [p]).hex() for p in payments]
    assert tp["per_payment_announcements"] == per_payment
    assert len(per_payment) == 2 and tp["announcement"] not in per_payment
    # the first single-payment announcement is the one Vector 13 asserts without the other payment
    assert per_payment[0] == entry["assertions"][0]


@pytest.mark.parametrize("label", VECTORS["labels"], ids=lambda entry: f"m={entry['m']}")
def test_labels(label):
    label_scalar, label_pk = generate_label(sk(label["scan_sk"]), label["m"])
    assert int_hex(label_scalar) == label["label_scalar"]
    assert bytes(label_pk).hex() == label["label_pk"]


@pytest.mark.parametrize("entry", VECTORS["addresses"], ids=lambda e: e["address"][:12] + e["spend_pk"][:6])
def test_addresses(entry):
    scan_pk, spend_pk = bytes.fromhex(entry["scan_pk"]), bytes.fromhex(entry["spend_pk"])
    prefix = PREFIXES[entry["network"]]
    assert encode_silent_payment_address(scan_pk, spend_pk, prefix) == entry["address"]
    assert decode_silent_payment_address(entry["address"]) == (scan_pk, spend_pk)
    assert decode_silent_payment_address(entry["address"], expected_prefix=prefix) == (scan_pk, spend_pk)


@pytest.mark.parametrize("case", VECTORS["address_cases"], ids=lambda c: c["description"])
def test_address_cases(case):
    if case["valid"]:
        assert decode_silent_payment_address(case["address"]) == (
            bytes.fromhex(case["scan_pk"]), bytes.fromhex(case["spend_pk"])
        )
    else:
        with pytest.raises(ValueError):
            decode_silent_payment_address(case["address"])


def test_key_derivation():
    kd = VECTORS["key_derivation"]
    assert kd["passphrase"] == ""
    assert kd["scan_path"] == "m/12381n/8444n/12n/0n"
    assert kd["spend_path"] == "m/12381n/8444n/13n/0n"

    master = mnemonic_to_master_sk(kd["mnemonic"])
    assert bytes(master).hex() == kd["master_sk"]
    assert bytes(master.get_g1()).hex() == kd["master_pk"]

    scan_sk, spend_sk = master_sk_to_scan_sk(master), master_sk_to_spend_sk(master)
    assert bytes(scan_sk).hex() == kd["scan_sk"]
    assert bytes(scan_sk.get_g1()).hex() == kd["scan_pk"]
    assert bytes(spend_sk).hex() == kd["spend_sk"]
    assert bytes(spend_sk.get_g1()).hex() == kd["spend_pk"]

    scan_pk, spend_pk = bytes(scan_sk.get_g1()), bytes(spend_sk.get_g1())
    assert encode_silent_payment_address(scan_pk, spend_pk, "spxch") == kd["mainnet_address"]
    assert encode_silent_payment_address(scan_pk, spend_pk, "tspxch") == kd["testnet_address"]


# --- The generator ---

def test_generator_reproduces_file_byte_for_byte(tmp_path, monkeypatch, capsys):
    """gen_test_vectors.py regenerates the vectors file exactly."""
    assert gen_test_vectors.serialize(gen_test_vectors.build_vectors()) == VECTORS_TEXT

    out = tmp_path / "vectors.json"
    monkeypatch.setattr(sys, "argv", ["gen_test_vectors.py", str(out)])
    gen_test_vectors.main()
    assert out.read_bytes() == VECTORS_TEXT.encode()


def test_generator_check_mode(tmp_path, monkeypatch, capsys):
    """--check passes when the CHIP text prints only reproducible values, and
    fails when it prints a value this implementation does not produce: any
    backticked even-length hex of 64 or more characters, or address, that is
    not exactly one of the generated values."""
    printed = sorted(
        set(gen_test_vectors._protocol_values(VECTORS)) | gen_test_vectors.chip_only_values(VECTORS)
    )
    body = "\n".join(f"| value | `{v}` |" for v in printed)
    good = f"# CHIP\n\n## Test Cases\n\n{body}\n\n## Reference Implementation\n"
    assert gen_test_vectors.check_against_chip(VECTORS, good) == ([], [])

    bogus = "ab" * 32
    bad = good.replace("## Reference Implementation", f"`{bogus}`\n\n## Reference Implementation")
    assert gen_test_vectors.check_against_chip(VECTORS, bad) == ([], [bogus])

    def printing(value: str) -> str:
        return good.replace("## Reference Implementation", f"`{value}`\n\n## Reference Implementation")

    # Every even-length hex of 64 or more characters is checked, not only 64 and 96
    long_bogus = "cd" * 54
    assert gen_test_vectors.check_against_chip(VECTORS, printing(long_bogus)) == ([], [long_bogus])
    # An odd-length hex string is not a value
    assert gen_test_vectors.check_against_chip(VECTORS, printing("e" * 65)) == ([], [])
    # Exact-set membership: a 64-character piece of a longer generated value is not reproduced
    notarized = by_name("vector_12_maker_silent_offer")["notarized_payments"][0]["notarized_payment"]
    piece = notarized[2:66]
    known = set(gen_test_vectors._protocol_values(VECTORS)) | gen_test_vectors.chip_only_values(VECTORS)
    assert piece in VECTORS_TEXT and piece not in known
    assert gen_test_vectors.check_against_chip(VECTORS, printing(piece)) == ([], [piece])
    # The long values the CHIP will print are among the reproduced values
    assert notarized in known
    assert {CAT_MOD_HASH.hex(), REVOCATION_MOD_HASH.hex(), SETTLEMENT_PAYMENTS_HASH.hex()} <= known
    for entry in VECTORS["settlement_payments"]:
        for out in entry["outputs"]:
            assert shared.puzzle_hash_to_address(bytes.fromhex(out["puzzle_hash"]), "txch") in known

    chip = tmp_path / "chip.md"
    out = tmp_path / "vectors.json"
    monkeypatch.setattr(sys, "argv", ["gen_test_vectors.py", str(out), "--check", str(chip)])

    chip.write_text(good)
    gen_test_vectors.main()

    chip.write_text(bad)
    with pytest.raises(SystemExit) as exc:
        gen_test_vectors.main()
    assert exc.value.code == 1
    assert bogus in capsys.readouterr().out
