#!/usr/bin/env python3
"""
Generate the CHIP-0057 machine-readable test vectors (test_vectors.json).

Every value is computed by this directory's implementation (shared.py,
layers.py and offers.py): the payments of the CHIP's Test Vectors 1-4, 6
and 7 with all intermediate values, the labels, the addresses of Test
Vector 5, examples of addresses that must be accepted or rejected, the key
derivation of Test Vector 8, the payments of the Extension to CATs:

    vector_9_cat_payment          One CAT coin spent alone pays one unlabeled
                                  output in its asset (Test Vector 9).
    vector_10_mixed_xch_cat_group An XCH coin and a CAT coin in one spend group
                                  pay the CAT at k = 0 and XCH at k = 1 to one
                                  recipient (Test Vector 10).
    vector_11_revocable_cat       A revocable CAT spent on the holder's path
                                  pays an output that keeps the revocation
                                  layer (Test Vector 11).

and, in the list settlement_payments, the payments through settlement coins
("Payments through Settlement Coins"):

    vector_12_maker_silent_offer  The maker is paid a CAT silently (Test Vector 12).
    vector_13_taker_silent_offer  The taker is paid XCH silently, with a second
                                  case of two requested payments in one asset
                                  (Test Vector 13).

The coin IDs, asset IDs, the hidden puzzle hash and the nonces of the new
vectors are SHA256 of a name ("test-vector-N-coin", "-asset", "-hidden",
"-nonce"); an asset ID is not the hash of a TAIL, so any implementation can
reproduce it without CLVM.

The entries of Vectors 1-8 have exactly the keys and the key order they had
before the Extension to CATs, so that part of the file is byte-identical.
New keys appear only on the new entries:

    inputs[].wrapper               the input coin's wrapper: null for XCH, else
                                   {"asset_id", "hidden_puzzle_hash"} (hex or null)
    a_sum_sk                       a_sum, the sum of the inputs' synthetic secret keys
    outputs[].ecdh_point           S = ((input_hash * a_sum) mod r) * B_scan
    outputs[].wrapper              the asset W the output is paid in (as inputs[].wrapper)
    outputs[].amount               the amount of the output coin (an integer)
    outputs[].cat_inner_puzzle_hash  the cat_v2 layer's inner puzzle hash h' of
                                   wrap(W, puzzle_hash); null for XCH
    outputs[].wrapped_puzzle_hash  wrap(W, puzzle_hash), the output coin's puzzle hash
    outputs[].hint                 the hint memo: puzzle_hash for a CAT, null for XCH
    wrapper_list                   the block's wrapper list of the payment's coins,
                                   in the CHIP's order ("Wrapper List of a Block")
    negative_controls.detections_without_wrapper_list
                                   the detections a scan with no wrapper list finds
                                   among the output coins, each Coin(first input
                                   coin_id, wrapped_puzzle_hash, amount)

Vector 10's negative_controls add core_only_tweak_point and
core_only_puzzle_hash, the tweak point of a scanner without the Extension
to CATs (which sees the XCH coin alone as its group) and its unlabeled k = 0
candidate for the recipient, and detections_by_core_only_scanner (0).
Vector 11's add plain_cat_wrapped_puzzle_hash, the output's coin puzzle hash
without the revocation layer, detections_with_plain_cat_wrapper (0), and
hidden_path_is_eligible (false): eligible_spend of the input spent through
the issuer's hidden path.

A settlement payment entry has the keys, in this order: name, description,
party ("maker" or "taker"); inputs, a_sum_pk, a_sum_sk, coin_id_l,
input_hash and tweak_point as above; and

    nonce                          the offer's nonce for the party's requested payments
    outputs                        as above, and for each output
        settled                    true when it is paid through a settlement coin
        payment                    the serialized encoded payment of a settled output:
                                   (p, amount, ()) for XCH, (p, amount, (p)) for a CAT;
                                   null otherwise
    other_payments                 the party's requested payments to addresses that are
                                   not silent payment addresses: {wrapper, puzzle_hash,
                                   amount, payment}
    notarized_payments             one per asset of the requested payments, in the order
                                   of the assertions: {wrapper, settlement_puzzle_hash,
                                   payments (serialized), notarized_payment (serialized
                                   (nonce . payments)), notarized_tree_hash, announcement}
    settlement_outputs             wrap(W, p) of each settled output
    assertions                     the announcement of each ASSERT_PUZZLE_ANNOUNCEMENT
    group_outputs                  wrap(W, p) of each output created by the party's coins
    wrapper_list                   the wrappers of the party's coins and of the settlement
                                   coins of its requested payments, in the CHIP's order
    negative_controls              detections_without_wrapper_list, and
                                   no_memo_announcement: the announcement of the
                                   settled payment listed as (p, amount)

Vector 13 also has two_payments_in_one_asset: the same party with a second
requested payment in XCH to an address that is not a silent payment
address, with its other_payments, payments, notarized_payment,
notarized_tree_hash and announcement, and per_payment_announcements, the
two single-payment announcements (the replaced grouping).

Usage:
    python gen_test_vectors.py <output.json>
    python gen_test_vectors.py <output.json> --check <chip-0057.md>

With --check, the generated values are also compared with the text of the
CHIP. Every backticked even-length hex string of 64 or more characters and
every address printed in its "Test Cases" section must be exactly one of the
generated values (a value of the file or of chip_only_values; a piece of a
longer value does not count), or the exit status is 1. The number of
generated values that the CHIP does not print is reported.
"""

import argparse
import hashlib
import json
import re
import sys

from chia_rs import Coin, CoinSpend, PrivateKey

import shared
from layers import (
    CAT_MOD_HASH,
    REVOCATION_MOD_HASH,
    SETTLEMENT_PAYMENTS_HASH,
    Wrapper,
    cat_puzzle,
    eligible_spend,
    revocation_puzzle,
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

# The BLS12-381 base field modulus, used only to build an off-curve address case
FIELD_MODULUS = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB

MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

# Recipient keys of Test Vectors 1-7. The CHIP treats them as given values.
RECIPIENT_A_SCAN_SK = "132567e4dec19a4f50d9e9a549f16283dfb5aa4ad1ffdb6a505fcfcc56a690f6"
RECIPIENT_A_SPEND_SK = "53d140b312a0e16316314274eb6398e15706d100fe8a754990540febd931b087"
RECIPIENT_B_SCAN_SK = "56a3762ba1200ab5a796d3a2af85261f745ee9620e927d0232c18b710cbf22d2"
RECIPIENT_B_SPEND_SK = "70fbad8c37b92e585f890bcef5730727d4100584fc9df4bbc9f5e533691d20bf"


def hx(value) -> str:
    """Hex of a key, point or byte string."""
    return bytes(value).hex()


def int_hex(value: int) -> str:
    """A scalar as 32-byte big-endian hex."""
    return f"{value:064x}"


def secret_key(hex_str: str) -> PrivateKey:
    return PrivateKey.from_bytes(bytes.fromhex(hex_str))


def test_coin_id(name: str) -> bytes:
    """The coin IDs of the vectors are SHA256 of a name."""
    return hashlib.sha256(name.encode()).digest()


def test_hash(name: str) -> bytes:
    """Asset IDs, hidden puzzle hashes and nonces of the vectors: SHA256 of a name."""
    return hashlib.sha256(name.encode()).digest()


def wrapper_json(wrapper: Wrapper | None):
    """A wrapper as JSON: null for XCH, else its asset ID and hidden puzzle hash."""
    if wrapper is None:
        return None
    hidden = wrapper.hidden_puzzle_hash
    return {"asset_id": hx(wrapper.asset_id), "hidden_puzzle_hash": None if hidden is None else hx(hidden)}


def payment(name, description, sender_sks, coin_ids, recipients, *,
            coin_wrappers=None, output_wrappers=None, amounts=None) -> dict:
    """One payment with all intermediate values.

    recipients: list of (scan_sk, spend_sk, label m or None), in sender order.

    Without coin_wrappers (Vectors 1-4, 6 and 7) the entry has exactly the
    keys it always had. With them (the Extension to CATs, from Vector 9 on),
    coin_wrappers gives the wrapper of each input coin (None for XCH),
    output_wrappers the asset W of each recipient entry and amounts its
    amount, and the entry carries the extra fields listed in the module
    docstring.
    """
    extended = coin_wrappers is not None
    if extended:
        # Fail step of SendSilentPayment: an output must be created by a coin
        # of the same asset in the spend group.
        assert all(w in coin_wrappers for w in output_wrappers)

    vector, entries = _payment_values(
        name, description, sender_sks, coin_ids, recipients,
        coin_wrappers=coin_wrappers, output_wrappers=output_wrappers, amounts=amounts,
    )
    if extended:
        wrapper_list = sort_wrappers(coin_wrappers)
        vector["wrapper_list"] = [wrapper_json(w) for w in wrapper_list]
        vector["negative_controls"] = {
            "detections_without_wrapper_list": _detections_without_wrappers(
                vector, entries, wrapper_list, coin_ids[0],
            ),
        }
    return vector


def _payment_values(name, description, sender_sks, coin_ids, recipients, *,
                    coin_wrappers=None, output_wrappers=None, amounts=None) -> tuple[dict, list]:
    """The keys of a payment up to its outputs, and its recipient entries
    (scan_sk, spend_sk, m, label_scalar, address_spend_pk)."""
    extended = coin_wrappers is not None
    if extended:
        assert len(coin_wrappers) == len(coin_ids)
        assert len(output_wrappers) == len(amounts) == len(recipients)

    entries = []
    for scan_sk, spend_sk, m in recipients:
        label_scalar, address_spend_pk = 0, spend_sk.get_g1()
        if m is not None:
            label_scalar, label_pk = shared.generate_label(scan_sk, m)
            address_spend_pk = shared.generate_labeled_spend_pk(address_spend_pk, label_pk)
        entries.append((scan_sk, spend_sk, m, label_scalar, address_spend_pk))

    derived = shared.derive_silent_payment_outputs(
        sender_sks, coin_ids, [(e[0].get_g1(), e[4]) for e in entries]
    )

    pk_sum = shared.aggregate_sender_pks([sk.get_g1() for sk in sender_sks])
    input_hash = shared.compute_input_hash(coin_ids, pk_sum)
    a_sum = shared.aggregate_sender_sks(sender_sks)
    outputs = []
    for n, ((scan_sk, spend_sk, m, label_scalar, address_spend_pk), out) in enumerate(zip(entries, derived)):
        spend_tweak = shared.combine_spend_tweak(out["t_k"], label_scalar)
        onetime_sk = shared.derive_onetime_sk_full(spend_sk, spend_tweak)
        assert onetime_sk.get_g1() == out["onetime_pk"]
        output = {
            "recipient": {
                "scan_sk": hx(scan_sk), "scan_pk": hx(scan_sk.get_g1()),
                "spend_sk": hx(spend_sk), "spend_pk": hx(spend_sk.get_g1()),
                "label": m, "address_spend_pk": hx(address_spend_pk),
            },
            "k": out["k"],
            "shared_secret": hx(out["shared_secret"]),
            "t_k": int_hex(out["t_k"]),
            "onetime_pk": hx(out["onetime_pk"]),
            "puzzle_hash": hx(out["puzzle_hash"]),
            "spend_tweak": int_hex(spend_tweak),
            "onetime_sk": hx(onetime_sk),
        }
        if extended:
            wrapper = output_wrappers[n]
            puzzle_hash = bytes(out["puzzle_hash"])
            # S = ((input_hash * a_sum) mod r) * B_scan, whose hash is the shared secret
            scalar = input_hash * int.from_bytes(bytes(a_sum), "big") % shared.GROUP_ORDER
            ecdh_point = shared.scalar_mult_g1(scalar, scan_sk.get_g1())
            assert hashlib.sha256(bytes(ecdh_point)).digest() == bytes(out["shared_secret"])
            output.update({
                "ecdh_point": hx(ecdh_point),
                "wrapper": wrapper_json(wrapper),
                "amount": amounts[n],
                "cat_inner_puzzle_hash": None if wrapper is None else hx(wrapper.inner_puzzle_hash(puzzle_hash)),
                "wrapped_puzzle_hash": hx(wrap_puzzle_hash(wrapper, puzzle_hash)),
                "hint": None if wrapper is None else hx(puzzle_hash),
            })
        outputs.append(output)

    inputs = []
    for i, (sk, coin_id) in enumerate(zip(sender_sks, coin_ids)):
        entry = {"synthetic_sk": hx(sk), "synthetic_pk": hx(sk.get_g1()), "coin_id": hx(coin_id)}
        if extended:
            entry["wrapper"] = wrapper_json(coin_wrappers[i])
        inputs.append(entry)

    vector = {
        "name": name,
        "description": description,
        "inputs": inputs,
        "a_sum_pk": hx(pk_sum),
    }
    if extended:
        vector["a_sum_sk"] = hx(a_sum)
    vector.update({
        "coin_id_l": hx(min(coin_ids)),
        "input_hash": int_hex(input_hash),
        "tweak_point": hx(shared.compute_tweak_point(coin_ids, pk_sum)),
        "outputs": outputs,
    })
    return vector, entries


def payment_hex(payment) -> str:
    """A payment (nested list) or other CLVM value, serialized, as hex."""
    return hx(sexp(payment))


def other_payment_json(wrapper: Wrapper | None, puzzle_hash: bytes, amount: int) -> dict:
    """A requested payment to an address that is not a silent payment address,
    listed as encoded_payment lists a payment: (q, amount, ()) for XCH."""
    return {
        "wrapper": wrapper_json(wrapper), "puzzle_hash": hx(puzzle_hash), "amount": amount,
        "payment": payment_hex(encoded_payment(puzzle_hash, amount, wrapper)),
    }


def _requested_payments(outputs: list[dict], other_payments: list[tuple]) -> dict:
    """The party's requested payments by asset, in the order derive_settlement_outputs
    lists them: the settled outputs' payments, then other_payments, assets in
    order of first appearance. other_payments: (W, puzzle_hash, amount)."""
    requested: dict = {}
    for out in outputs:
        if out["settled"]:
            wrapper = wrapper_from_json(out["wrapper"])
            requested.setdefault(wrapper, []).append(
                encoded_payment(bytes.fromhex(out["puzzle_hash"]), out["amount"], wrapper)
            )
    for wrapper, puzzle_hash, amount in other_payments:
        requested.setdefault(wrapper, []).append(encoded_payment(puzzle_hash, amount, wrapper))
    return requested


def wrapper_from_json(entry) -> Wrapper | None:
    if entry is None:
        return None
    hidden = entry["hidden_puzzle_hash"]
    return Wrapper(bytes.fromhex(entry["asset_id"]), None if hidden is None else bytes.fromhex(hidden))


def _notarized_json(wrapper: Wrapper | None, nonce: bytes, payments: list) -> dict:
    notarized = notarized_payment(nonce, payments)
    return {
        "wrapper": wrapper_json(wrapper),
        "settlement_puzzle_hash": hx(settlement_puzzle_hash(wrapper)),
        "payments": [payment_hex(p) for p in payments],
        "notarized_payment": hx(notarized),
        "notarized_tree_hash": hx(notarized.get_tree_hash()),
        "announcement": hx(settlement_announcement(wrapper, nonce, payments)),
    }


def settlement_payment(name, description, party, sender_sks, coin_ids, coin_wrappers,
                       recipients, amounts, nonce, *, other_payments=(),
                       two_payments_other=None) -> dict:
    """One party to an offer paid at a silent payment address, with all values.

    recipients: (scan_sk, spend_sk, label m or None, W, settled) entries, the
    party's requested payments (settled True) and its own outputs (settled
    False), in its order. other_payments and two_payments_other: (W,
    puzzle_hash, amount) requested payments to addresses that are not silent
    payment addresses; two_payments_other gives the case
    two_payments_in_one_asset (Vector 13).
    """
    output_wrappers = [r[3] for r in recipients]
    settled = [r[4] for r in recipients]
    # The Fail step for an asset no coin of the group holds applies to unsettled entries only
    assert all(w in coin_wrappers for w, s in zip(output_wrappers, settled) if not s)
    base, entries = _payment_values(
        name, description, sender_sks, coin_ids, [r[:3] for r in recipients],
        coin_wrappers=coin_wrappers, output_wrappers=output_wrappers, amounts=amounts,
    )
    for out, is_settled in zip(base["outputs"], settled):
        wrapper = wrapper_from_json(out["wrapper"])
        out["settled"] = is_settled
        out["payment"] = (
            payment_hex(encoded_payment(bytes.fromhex(out["puzzle_hash"]), out["amount"], wrapper))
            if is_settled else None
        )

    def derive(others):
        derive_recipients = [
            (e[0].get_g1(), e[4], w, s) for e, w, s in zip(entries, output_wrappers, settled)
        ]
        return derive_settlement_outputs(
            sender_sks, coin_ids, coin_wrappers, derive_recipients, amounts,
            [(w, encoded_payment(q, amount, w)) for w, q, amount in others], nonce,
        )

    settlement_outputs, assertions, group_outputs = derive(other_payments)
    # derive_settlement_outputs derives the same one-time puzzle hashes as the payment
    assert [hx(h) for h in settlement_outputs] == [o["wrapped_puzzle_hash"] for o in base["outputs"] if o["settled"]]
    assert [hx(g["wrapped_puzzle_hash"]) for g in group_outputs] == [
        o["wrapped_puzzle_hash"] for o in base["outputs"] if not o["settled"]
    ]
    requested = _requested_payments(base["outputs"], other_payments)
    notarized = [_notarized_json(w, nonce, payments) for w, payments in requested.items()]
    assert [n["announcement"] for n in notarized] == [hx(a[1]) for a in assertions]

    wrapper_list = sort_wrappers(list(coin_wrappers) + list(requested))
    vector = {"name": name, "description": description, "party": party}
    vector.update({k: v for k, v in base.items() if k not in ("name", "description", "outputs")})
    vector.update({
        "nonce": hx(nonce),
        "outputs": base["outputs"],
        "other_payments": [other_payment_json(*o) for o in other_payments],
        "notarized_payments": notarized,
        "settlement_outputs": [hx(h) for h in settlement_outputs],
        "assertions": [hx(a[1]) for a in assertions],
        "group_outputs": [hx(g["wrapped_puzzle_hash"]) for g in group_outputs],
        "wrapper_list": [wrapper_json(w) for w in wrapper_list],
    })

    # The settled payment listed as (p, amount), without its memo list
    first = next(o for o in base["outputs"] if o["settled"])
    no_memo = [[bytes.fromhex(first["puzzle_hash"]), first["amount"]]]
    vector["negative_controls"] = {
        "detections_without_wrapper_list": _detections_without_wrappers(
            vector, entries, wrapper_list, coin_ids[0],
        ),
        "no_memo_announcement": hx(
            settlement_announcement(wrapper_from_json(first["wrapper"]), nonce, no_memo)
        ),
    }

    if two_payments_other is not None:
        others = [two_payments_other]
        _, two_assertions, _ = derive(others)
        assert len(two_assertions) == 1  # one announcement over both payments of the asset
        wrapper = two_payments_other[0]
        payments = _requested_payments(base["outputs"], others)[wrapper]
        assert len(payments) == 2
        entry = _notarized_json(wrapper, nonce, payments)
        assert entry["announcement"] == hx(two_assertions[0][1])
        vector["two_payments_in_one_asset"] = {
            "other_payments": [other_payment_json(*o) for o in others],
            "payments": entry["payments"],
            "notarized_payment": entry["notarized_payment"],
            "notarized_tree_hash": entry["notarized_tree_hash"],
            "announcement": entry["announcement"],
            "per_payment_announcements": [
                hx(settlement_announcement(wrapper, nonce, [p])) for p in payments
            ],
        }
    return vector


def core_only_controls(vector: dict, scan_sk, spend_sk) -> dict:
    """Vector 10's negative controls: a scanner without the Extension to CATs
    sees only the XCH coin (the first input) as eligible, so that coin alone
    is its group; its tweak point, its unlabeled k = 0 candidate for the
    recipient, and what that candidate finds among the output coins."""
    first = vector["inputs"][0]
    assert first["wrapper"] is None
    coin_id = bytes.fromhex(first["coin_id"])
    tweak_point = shared.compute_tweak_point([coin_id], shared.parse_g1_point(bytes.fromhex(first["synthetic_pk"])))
    t_0 = shared.derive_output_tweak(shared.compute_shared_secret_from_tweak_point(scan_sk, tweak_point), 0)
    candidate = shared.puzzle_hash_for_pk(shared.derive_onetime_pk_full(spend_sk.get_g1(), t_0))
    coins = vector_output_coins(vector, coin_id)
    found = shared.scan_tweak_point(scan_sk, spend_sk.get_g1(), bytes(tweak_point), coins)
    return {
        "core_only_tweak_point": hx(tweak_point),
        "core_only_puzzle_hash": hx(candidate),
        "detections_by_core_only_scanner": len(found),
    }


def revocable_controls(vector: dict, scan_sk, spend_sk) -> dict:
    """Vector 11's negative controls: the output's coin puzzle hash without
    the revocation layer and what a scan under that plain CAT wrapper finds,
    and whether the input spent through the issuer's hidden path is eligible."""
    out = vector["outputs"][0]
    wrapper = wrapper_from_json(out["wrapper"])
    plain = Wrapper(wrapper.asset_id)
    p = bytes.fromhex(out["puzzle_hash"])
    coin_id = bytes.fromhex(vector["inputs"][0]["coin_id"])
    coins = vector_output_coins(vector, coin_id)
    under_plain = shared.scan_tweak_point(
        scan_sk, spend_sk.get_g1(), bytes.fromhex(vector["tweak_point"]), coins, [plain],
    )

    synthetic_pk = shared.parse_g1_point(bytes.fromhex(vector["inputs"][0]["synthetic_pk"]))
    standard = shared.curry(shared.MOD, bytes(synthetic_pk))
    inner = revocation_puzzle(wrapper.hidden_puzzle_hash, bytes(standard.get_tree_hash()))
    puzzle = cat_puzzle(wrapper.asset_id, inner)
    coin = Coin(coin_id, puzzle.get_tree_hash(), out["amount"])

    def spend(hidden_flag: int) -> CoinSpend:
        # CAT solution whose inner solution is (hidden_flag, revealed standard puzzle, ())
        return CoinSpend(coin, puzzle, sexp([[hidden_flag, standard, []]]))

    assert eligible_spend(spend(0)) == (synthetic_pk, wrapper)  # the holder's path
    hidden_path = eligible_spend(spend(1))
    return {
        "plain_cat_wrapped_puzzle_hash": hx(plain.wrap(p)),
        "detections_with_plain_cat_wrapper": len(under_plain),
        "hidden_path_is_eligible": hidden_path is not None,
    }


def vector_output_coins(vector: dict, parent: bytes) -> list[Coin]:
    """The output coins of an extended payment: Coin(parent, wrapped_puzzle_hash, amount)."""
    return [
        Coin(parent, bytes.fromhex(out["wrapped_puzzle_hash"]), out["amount"])
        for out in vector["outputs"]
    ]


def _detections_without_wrappers(vector, entries, wrapper_list, parent) -> int:
    """How many outputs each recipient detects with no wrapper list.

    The scan with the payment's wrapper list must find every output; the
    count without it is the vector's negative control.
    """
    coins = vector_output_coins(vector, parent)
    tweak_point = bytes.fromhex(vector["tweak_point"])
    without = 0
    found = 0
    seen = set()
    for scan_sk, spend_sk, _m, _ls, _apk in entries:
        if bytes(scan_sk) in seen:
            continue
        seen.add(bytes(scan_sk))
        used = [e[2] for e in entries if bytes(e[0]) == bytes(scan_sk) and e[2] is not None]
        labels = shared.build_label_map(scan_sk, used)
        spend_pk = spend_sk.get_g1()
        found += len(shared.scan_tweak_point(scan_sk, spend_pk, tweak_point, coins, wrapper_list, labels=labels))
        without += len(shared.scan_tweak_point(scan_sk, spend_pk, tweak_point, coins, labels=labels))
    assert found == len(coins)
    return without


def raw_address(prefix: str, version: int, payload: bytes) -> str:
    """Encode any version and payload, valid or not, for the address cases."""
    return shared.bech32m_encode(prefix, [version] + shared._convertbits(payload, 8, 5))


def build_vectors() -> dict:
    master = shared.mnemonic_to_master_sk(MNEMONIC)
    # Sender keys: the mnemonic's standard wallet keys at indices 0 and 1
    sender = [
        shared.calculate_synthetic_secret_key(shared.master_sk_to_wallet_sk(master, i))
        for i in (0, 1)
    ]
    a_scan, a_spend = secret_key(RECIPIENT_A_SCAN_SK), secret_key(RECIPIENT_A_SPEND_SK)
    b_scan, b_spend = secret_key(RECIPIENT_B_SCAN_SK), secret_key(RECIPIENT_B_SPEND_SK)
    vector_9_asset = Wrapper(test_hash("test-vector-9-asset"))
    vector_10_asset = Wrapper(test_hash("test-vector-10-asset"))
    vector_11_asset = Wrapper(test_hash("test-vector-11-asset"), test_hash("test-vector-11-hidden"))

    payments = [
        payment(
            "vector_1_single_output", "One input, one unlabeled output.",
            [sender[0]], [test_coin_id("test-vector-1-coin")],
            [(a_scan, a_spend, None)],
        ),
        payment(
            "vector_2_two_recipients", "One input, two recipients with different scan keys.",
            [sender[0]], [test_coin_id("test-vector-2-coin")],
            [(a_scan, a_spend, None), (b_scan, b_spend, None)],
        ),
        payment(
            "vector_3_labeled", "One input, one output to a labeled address (m = 1).",
            [sender[0]], [test_coin_id("test-vector-3-coin")],
            [(a_scan, a_spend, 1)],
        ),
        payment(
            "vector_4_multi_input",
            "Two inputs bound by a 2-cycle of ASSERT_CONCURRENT_SPEND conditions.",
            [sender[0], sender[1]],
            [test_coin_id("test-vector-4-coin-0"), test_coin_id("test-vector-4-coin-1")],
            [(a_scan, a_spend, None)],
        ),
        payment(
            "vector_6_two_outputs_one_recipient",
            "The transaction of vector 1 with the same recipient listed twice (k = 0, 1).",
            [sender[0]], [test_coin_id("test-vector-1-coin")],
            [(a_scan, a_spend, None), (a_scan, a_spend, None)],
        ),
        payment(
            "vector_7_change_label",
            "One input, one change output to the recipient's own label m = 0.",
            [sender[0]], [test_coin_id("test-vector-7-coin")],
            [(a_scan, a_spend, 0)],
        ),
        payment(
            "vector_9_cat_payment",
            "One CAT coin spent alone pays one unlabeled output in its asset.",
            [sender[0]], [test_coin_id("test-vector-9-coin")],
            [(a_scan, a_spend, None)],
            coin_wrappers=[vector_9_asset], output_wrappers=[vector_9_asset], amounts=[1000],
        ),
        payment(
            "vector_10_mixed_xch_cat_group",
            "An XCH coin and a CAT coin bound by a 2-cycle of ASSERT_CONCURRENT_SPEND conditions "
            "form one spend group; one output in the CAT (k = 0) and one in XCH (k = 1) to one recipient.",
            [sender[0], sender[1]],
            [test_coin_id("test-vector-10-coin-0"), test_coin_id("test-vector-10-coin-1")],
            [(a_scan, a_spend, None), (a_scan, a_spend, None)],
            coin_wrappers=[None, vector_10_asset], output_wrappers=[vector_10_asset, None],
            amounts=[1000, 2000],
        ),
        payment(
            "vector_11_revocable_cat",
            "One revocable CAT coin (CHIP-0038) spent on the holder's path pays one output "
            "that keeps the revocation layer.",
            [sender[0]], [test_coin_id("test-vector-11-coin")],
            [(a_scan, a_spend, None)],
            coin_wrappers=[vector_11_asset], output_wrappers=[vector_11_asset], amounts=[1000],
        ),
    ]
    by_name = {p["name"]: p for p in payments}
    by_name["vector_10_mixed_xch_cat_group"]["negative_controls"].update(
        core_only_controls(by_name["vector_10_mixed_xch_cat_group"], a_scan, a_spend)
    )
    by_name["vector_11_revocable_cat"]["negative_controls"].update(
        revocable_controls(by_name["vector_11_revocable_cat"], a_scan, a_spend)
    )

    vector_12_asset = Wrapper(test_hash("test-vector-12-asset"))
    vector_13_asset = Wrapper(test_hash("test-vector-13-asset"))
    settlement_payments = [
        settlement_payment(
            "vector_12_maker_silent_offer",
            "The maker offers XCH from two coins bound in a cycle and requests a CAT; the CAT "
            "payment is derived at k = 0 and paid through the CAT settlement coin, the XCH change "
            "at k = 1 with label 0.",
            "maker",
            [sender[0], sender[1]],
            [test_coin_id("test-vector-12-coin-0"), test_coin_id("test-vector-12-coin-1")],
            [None, None],
            [(a_scan, a_spend, None, vector_12_asset, True), (a_scan, a_spend, 0, None, False)],
            [1000, 500],
            test_hash("test-vector-12-nonce"),
        ),
        settlement_payment(
            "vector_13_taker_silent_offer",
            "The taker gives a CAT from one coin and is paid XCH at k = 0 through the XCH "
            "settlement coin; its CAT change is at k = 1 with label 0.",
            "taker",
            [sender[0]],
            [test_coin_id("test-vector-13-coin")],
            [vector_13_asset],
            [(b_scan, b_spend, None, None, True), (b_scan, b_spend, 0, vector_13_asset, False)],
            [1000, 500],
            test_hash("test-vector-13-nonce"),
            two_payments_other=(None, test_hash("test-vector-13-other"), 250),
        ),
    ]

    labels = []
    for m in (0, 1):
        label_scalar, label_pk = shared.generate_label(a_scan, m)
        labels.append({
            "scan_sk": hx(a_scan), "m": m,
            "label_scalar": int_hex(label_scalar), "label_pk": hx(label_pk),
        })

    # Addresses (Test Vector 5): the unlabeled address and the label m = 1 address
    scan_pk, spend_pk = bytes(a_scan.get_g1()), bytes(a_spend.get_g1())
    _, label_pk_1 = shared.generate_label(a_scan, 1)
    labeled_pk = bytes(shared.generate_labeled_spend_pk(a_spend.get_g1(), label_pk_1))
    addresses = [
        {
            "scan_pk": hx(scan_pk), "spend_pk": hx(second_key), "network": network,
            "address": shared.encode_silent_payment_address(scan_pk, second_key, prefix),
        }
        for second_key in (spend_pk, labeled_pk)
        for network, prefix in (("mainnet", "spxch"), ("testnet", "tspxch"))
    ]

    # Addresses that exercise the versioning and point validation rules
    payload = scan_pk + spend_pk
    identity = bytes([0xC0]) + bytes(47)
    # x = 4 is on the curve but outside the prime-order subgroup
    outside_subgroup = bytes([0x80]) + bytes(46) + b"\x04"
    # the smallest x for which x^3 + 4 is not a square mod p, so no point has it
    off_curve_x = next(
        x for x in range(1, 100)
        if pow((x ** 3 + 4) % FIELD_MODULUS, (FIELD_MODULUS - 1) // 2, FIELD_MODULUS) != 1
    )
    off_curve = bytes([0x80]) + off_curve_x.to_bytes(48, "big")[1:]
    valid_mainnet = shared.encode_silent_payment_address(scan_pk, spend_pk, "spxch")
    # version 0 data with the two padding bits of the last payload group set
    nonzero_padding = [0] + shared._convertbits(payload, 8, 5)
    nonzero_padding[-1] |= 0b11
    address_cases = [
        {
            "description": "version 1 with 4 extra payload bytes: valid, the first 96 bytes are the keys",
            "address": raw_address("spxch", 1, payload + bytes([1, 2, 3, 4])),
            "valid": True, "scan_pk": hx(scan_pk), "spend_pk": hx(spend_pk),
        },
        {
            "description": "version 31: invalid",
            "address": raw_address("spxch", 31, payload), "valid": False,
        },
        {
            "description": "version 0 with a 95-byte payload: invalid",
            "address": raw_address("spxch", 0, payload[:95]), "valid": False,
        },
        {
            "description": "version 0 with a 97-byte payload: invalid",
            "address": raw_address("spxch", 0, payload + b"\x00"), "valid": False,
        },
        {
            "description": "version 1 with a 95-byte payload: invalid",
            "address": raw_address("spxch", 1, payload[:95]), "valid": False,
        },
        {
            "description": "scan key is the identity element: invalid",
            "address": raw_address("spxch", 0, identity + spend_pk), "valid": False,
        },
        {
            "description": "spend key is the identity element: invalid",
            "address": raw_address("spxch", 0, scan_pk + identity), "valid": False,
        },
        {
            "description": "scan key is on the curve but outside the prime-order subgroup: invalid",
            "address": raw_address("spxch", 0, outside_subgroup + spend_pk), "valid": False,
        },
        {
            "description": "scan key is not on the curve: invalid",
            "address": raw_address("spxch", 0, off_curve + spend_pk), "valid": False,
        },
        {
            "description": "non-zero padding bits after the payload: invalid",
            "address": shared.bech32m_encode("spxch", nonzero_padding), "valid": False,
        },
        {
            "description": "all upper case: valid",
            "address": valid_mainnet.upper(),
            "valid": True, "scan_pk": hx(scan_pk), "spend_pk": hx(spend_pk),
        },
        {
            "description": "mixed case: invalid",
            "address": valid_mainnet[:10] + valid_mainnet[10:20].upper() + valid_mainnet[20:],
            "valid": False,
        },
        {
            "description": "wrong checksum: invalid",
            "address": valid_mainnet[:-1] + ("q" if valid_mainnet[-1] != "q" else "p"), "valid": False,
        },
        {
            "description": "longer than 1,023 characters: invalid",
            "address": raw_address("spxch", 1, payload + bytes(550)), "valid": False,
        },
        {
            "description": "version 1 at exactly 1,023 characters: valid, the first 96 bytes are the keys",
            "address": raw_address("spxch", 1, payload + bytes(535)),
            "valid": True, "scan_pk": hx(scan_pk), "spend_pk": hx(spend_pk),
        },
        {
            "description": "not a silent payment prefix: invalid",
            "address": raw_address("xch", 0, payload), "valid": False,
        },
    ]

    # Key derivation (Test Vector 8): hardened at every level
    scan_sk = shared.master_sk_to_scan_sk(master)
    spend_sk = shared.master_sk_to_spend_sk(master)
    derived_scan_pk, derived_spend_pk = bytes(scan_sk.get_g1()), bytes(spend_sk.get_g1())
    key_derivation = {
        "mnemonic": MNEMONIC, "passphrase": "",
        "master_sk": hx(master), "master_pk": hx(master.get_g1()),
        "scan_path": "m/12381n/8444n/12n/0n",
        "scan_sk": hx(scan_sk), "scan_pk": hx(derived_scan_pk),
        "spend_path": "m/12381n/8444n/13n/0n",
        "spend_sk": hx(spend_sk), "spend_pk": hx(derived_spend_pk),
        "mainnet_address": shared.encode_silent_payment_address(derived_scan_pk, derived_spend_pk, "spxch"),
        "testnet_address": shared.encode_silent_payment_address(derived_scan_pk, derived_spend_pk, "tspxch"),
    }

    return {
        "chip": "CHIP-0057",
        "address_version": shared.SP_ADDRESS_VERSION,
        "notes": "All integers are 32-byte big-endian hex. Points are 48-byte compressed G1. "
                 "spend_tweak is (t_k + label_scalar) mod r.",
        "payments": payments,
        "settlement_payments": settlement_payments,
        "labels": labels,
        "addresses": addresses,
        "address_cases": address_cases,
        "key_derivation": key_derivation,
    }


def serialize(vectors: dict) -> str:
    """The exact text of the vectors file."""
    return json.dumps(vectors, indent=2) + "\n"


def _protocol_values(node):
    """Yield every hex value (32 bytes or longer) and every address in the vectors."""
    if isinstance(node, dict):
        for value in node.values():
            yield from _protocol_values(value)
    elif isinstance(node, list):
        for value in node:
            yield from _protocol_values(value)
    elif isinstance(node, str):
        is_hex = len(node) >= 64 and all(ch in "0123456789abcdef" for ch in node)
        if is_hex or "spxch1" in node:
            yield node


def chip_only_values(vectors: dict) -> set[str]:
    """Values the CHIP prints in its Test Cases that the vectors file does not
    carry: intermediate values of single steps, and the one-time addresses."""
    master = shared.mnemonic_to_master_sk(MNEMONIC)
    wallet_sks = [shared.master_sk_to_wallet_sk(master, i) for i in (0, 1)]
    sender = [shared.calculate_synthetic_secret_key(sk) for sk in wallet_sks]
    a_scan, a_spend = secret_key(RECIPIENT_A_SCAN_SK), secret_key(RECIPIENT_A_SPEND_SK)
    by_name = {p["name"]: p for p in vectors["payments"]}

    values = {hx(wallet_sks[0])}  # sender wallet SK (vector 1)

    # Aggregated secret key and ECDH point S = (input_hash * a_sum) * B_scan (vectors 1 and 4)
    for name, sender_sks in (("vector_1_single_output", sender[:1]), ("vector_4_multi_input", sender)):
        a_sum = shared.aggregate_sender_sks(sender_sks)
        scalar = int(by_name[name]["input_hash"], 16) * int.from_bytes(bytes(a_sum), "big")
        values.add(hx(a_sum))
        values.add(hx(shared.scalar_mult_g1(scalar % shared.GROUP_ORDER, a_scan.get_g1())))

    # Base one-time SK (b_spend + t_0) of the labeled payment (vector 3)
    t_0 = int(by_name["vector_3_labeled"]["outputs"][0]["t_k"], 16)
    values.add(hx(shared.derive_onetime_sk_full(a_spend, t_0)))

    # Unlabeled candidate puzzle hash of the change payment (vector 7)
    t_0 = int(by_name["vector_7_change_label"]["outputs"][0]["t_k"], 16)
    values.add(hx(shared.puzzle_hash_for_pk(shared.derive_onetime_pk_full(a_spend.get_g1(), t_0))))

    # One-time addresses of all outputs, settlement payments included
    for p in vectors["payments"] + vectors["settlement_payments"]:
        for out in p["outputs"]:
            values.add(shared.puzzle_hash_to_address(bytes.fromhex(out["puzzle_hash"]), "txch"))

    # The module hashes of the Extension to CATs and of the settlement puzzle
    values.update(hx(h) for h in (CAT_MOD_HASH, REVOCATION_MOD_HASH, SETTLEMENT_PAYMENTS_HASH))
    return values


# A value printed in the CHIP's Test Cases: backticked even-length hex of 64
# or more characters (keys, scalars, points, hashes and serialized CLVM such
# as a notarized payment), or an address.
PRINTED_VALUE = re.compile(r"`((?:[0-9a-f]{2}){32,}|t?spxch1[a-z0-9]+|t?xch1[a-z0-9]+)`")


def check_against_chip(vectors: dict, chip_text: str) -> tuple[list[str], list[str]]:
    """Compare the vectors with the text of the CHIP.

    Returns (not_printed, not_reproduced):
      not_printed    - values of the file that the CHIP does not print.
                       Expected to be non-empty: the file holds more than the
                       CHIP shows (tweak points, spend tweaks, address cases).
      not_reproduced - values printed in the CHIP's "Test Cases" section
                       (PRINTED_VALUE: even-length hex of 64 or more
                       characters, and addresses) that are not exactly one of
                       the generated values: a value of the file or of
                       chip_only_values. A printed value that occurs only
                       inside a longer generated value is not reproduced.
                       Must be empty.
    """
    values = set(_protocol_values(vectors))
    not_printed = sorted(v for v in values if v not in chip_text)

    start = chip_text.index("## Test Cases")
    end = chip_text.index("## Reference Implementation")
    printed = set(PRINTED_VALUE.findall(chip_text[start:end]))
    known = values | chip_only_values(vectors)
    not_reproduced = sorted(printed - known)
    return not_printed, not_reproduced


def main():
    parser = argparse.ArgumentParser(description="Generate the CHIP-0057 test vectors")
    parser.add_argument("output", help="Path of the JSON file to write")
    parser.add_argument("--check", metavar="CHIP_MD",
                        help="Also compare the values with the text of the CHIP")
    args = parser.parse_args()

    vectors = build_vectors()
    with open(args.output, "w") as f:
        f.write(serialize(vectors))
    print(f"wrote {args.output}")

    if args.check:
        with open(args.check) as f:
            chip_text = f.read()
        not_printed, not_reproduced = check_against_chip(vectors, chip_text)
        total = len(set(_protocol_values(vectors)))
        print(f"values in the file: {total}; printed in the CHIP: {total - len(not_printed)}; "
              f"not printed in the CHIP: {len(not_printed)}")
        print(f"values in the CHIP's Test Cases not reproduced: {len(not_reproduced)}")
        for value in not_reproduced:
            print("  ", value)
        if not_reproduced:
            sys.exit(1)


if __name__ == "__main__":
    main()
