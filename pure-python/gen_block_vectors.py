#!/usr/bin/env python3
"""
Generate the CHIP-0057 block-level test vectors (block_vectors.json).

test_vectors.json (gen_test_vectors.py) gives the intermediate values of a
payment: keys, hashes, tweaks. This file gives whole blocks: the coin spends
a block hands a scanner, with their puzzle reveals and solutions, the coins
those spends create, a recipient's keys, and what a scanner must find:

    - which removals are eligible spends, with their key and wrapper
      ("Recognizing an Eligible Spend", "Eligible CAT Spends");
    - the block's wrapper list, in order ("Wrapper List of a Block");
    - the edges of the concurrent-spend graph and the spend groups
      ("Inputs for Shared Secret Derivation", "Spend Groups across Assets");
    - each group's A_sum, coin_id_L, input_hash and tweak point
      ("Tweak Points"), or why it has none;
    - the detections ("Scanning a Block", "Matching Outputs under Wrappers");
    - the detections a wallet does not accept ("Accepting a CAT Output").

Every expected value is computed by this directory's implementation
(layers.py, groups.py, scanner.py, shared.py) from the block itself; none is
written by hand. The blocks are built with the builders of send_payment.py
and offers.py. gen_test_vectors.py and its output are not touched.

Keys. The senders' coins are held by the standard wallet keys of the BIP-39
test mnemonic ("abandon" x 11, "about") at m/12381/8444/2/<index>, as in
test_vectors.json. The recipient is the recipient of its Vectors 1, 3, 4, 6
and 7 (scan and spend keys given, not derived), with label 1 registered.

Names. A coin's parent ID, an asset ID or a hidden puzzle hash that stands
for something outside the block is SHA256("block-vector/<vector>/<what>").
An asset ID is not the hash of a TAIL.

What a block here is, and is not. Each vector is a list of coin spends and
the coins they create, which is all a scanner reads. It carries no
signature, and the coins spent do not exist on any chain. Every spend runs
(its puzzle reveal with its solution outputs conditions) except in the two
vectors whose description says otherwise: a revocable CAT whose revealed
holder puzzle is not the one the layer holds, and a CAT inside a CAT. Their
puzzles raise, so consensus would not accept such a spend; they test the
recognizer alone.

The file. A JSON object with "description", "format", "height" and "vectors".
"height" is the mainnet height whose consensus rules every block of the file is
evaluated under (CHIP-0057 takes a spend's conditions under the rules in force
at the block's height). Each vector has, in this order:

    name, description
    recipient          scan_sk, scan_pk, spend_pk, labels (the registered
                       label indices; the change label 0 is always scanned for)
    removals           the block's coin spends, in block order, each
                       {coin: {parent_coin_info, puzzle_hash, amount},
                        coin_id, puzzle_reveal, solution}
    additions          the coins created by those spends, in the order the
                       spends output them, each {parent_coin_info,
                       puzzle_hash, amount, coin_id}
    expected
        spends         one per removal, in order: coin_id, runs, eligible,
                       key (A, or null), wrapper (W of an eligible spend,
                       else null) and cat_wrapper (the wrapper the spend
                       adds to the block's wrapper list, or null)
        wrapper_list   the block's wrapper list, in the CHIP's order
        edges          the distinct edges [X, Y] of the concurrent-spend graph
        groups         every spend group: the single-input groups in block
                       order, then the multi-input groups. Each has coin_ids
                       (in block order), a_sum, coin_id_l, input_hash and
                       tweak_point; input_hash and tweak_point are null and
                       no_tweak_point says why ("key_sum_is_identity") for
                       a group that is skipped
        tweak_points   the block's tweak points: those of groups, in order
        detections     each {coin_id, k, label, wrapper, puzzle_hash (the
                       bare one-time puzzle hash), spend_tweak, group (the
                       index in groups of the group that paid it)}
        detections_without_wrapper_list
                       the coin IDs found from the same tweak points with an
                       empty wrapper list
        not_detected   coins that a scanner with a named mistake would
                       report and a correct one does not: {coin_id, mistake}
        not_accepted   detections that a wallet does not accept as received:
                       {coin_id, reason}. The reason "no_cat_lineage" is a
                       detection under a wrapper whose coin was not created
                       by a cat_v2 spend of the wrapper's asset

Hex strings carry no 0x prefix. Scalars and hashes are 32 bytes, points 48
bytes; a wrapper is {asset_id, hidden_puzzle_hash} or null, as in
test_vectors.json; k, label, amounts and group indices are JSON numbers.

Usage:
    python gen_block_vectors.py [output.json]          write the file
    python gen_block_vectors.py --check [file.json]    exit 1 unless the file
                                                       is what would be written

The default path is block_vectors.json beside this script.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from chia_rs import Coin, CoinSpend, G1Element, PrivateKey, Program

from check import check_bundle
from groups import block_wrappers, children
from layers import (
    MAX_COST,
    Wrapper,
    cat_puzzle,
    cat_puzzle_hash,
    coin_wrapper,
    eligible_spend,
    revocation_puzzle,
    revocation_puzzle_hash,
    sexp,
)
from offers import Party, build_trade, silent_destinations
from scanner import (
    block_tweak_points,
    cat_lineage_holds,
    concurrent_spend_edges,
    scan_block,
    scan_block_tweak_points,
    spend_groups,
)
from send_payment import (
    ASSERT_CONCURRENT_SPEND,
    CREATE_COIN,
    CatSpend,
    LineageProof,
    OwnedCoin,
    Payment,
    build_send,
    cat_ring,
    concurrent_spend_cycle,
    spend_owned_coins,
    standard_solution,
)
from shared import (
    MOD,
    TESTNET11_GENESIS,
    build_label_map,
    calculate_synthetic_public_key,
    calculate_synthetic_secret_key,
    compute_input_hash,
    curry,
    derive_output_tweak,
    derive_onetime_pk_full,
    derive_silent_payment_outputs,
    generate_label,
    generate_labeled_spend_pk,
    master_sk_to_wallet_sk,
    mnemonic_to_master_sk,
    negate_g1,
    puzzle_for_pk,
    puzzle_hash_for_pk,
)

DEFAULT_PATH = Path(__file__).resolve().parent / "block_vectors.json"

MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

# The recipient of Vectors 1, 3, 4, 6 and 7 of test_vectors.json (given keys).
RECIPIENT_SCAN_SK = "132567e4dec19a4f50d9e9a549f16283dfb5aa4ad1ffdb6a505fcfcc56a690f6"
RECIPIENT_SPEND_SK = "53d140b312a0e16316314274eb6398e15706d100fe8a754990540febd931b087"
REGISTERED_LABELS = [1]

SCAN_SK = PrivateKey.from_bytes(bytes.fromhex(RECIPIENT_SCAN_SK))
SCAN_PK = SCAN_SK.get_g1()
SPEND_PK = PrivateKey.from_bytes(bytes.fromhex(RECIPIENT_SPEND_SK)).get_g1()
RECIPIENT = (SCAN_PK, SPEND_PK)
LABEL_MAP = build_label_map(SCAN_SK, REGISTERED_LABELS)

_MASTER = mnemonic_to_master_sk(MNEMONIC)
WALLET_SKS = [master_sk_to_wallet_sk(_MASTER, i) for i in range(6)]
SYNTHETIC_SKS = [calculate_synthetic_secret_key(sk) for sk in WALLET_SKS]
# Where a sender's ordinary change goes: the standard puzzle of wallet key 0.
CHANGE_PH = puzzle_hash_for_pk(WALLET_SKS[0].get_g1())

# The builders sign; a block carries no signature, so the network is immaterial.
AGG_SIG_DATA = TESTNET11_GENESIS


# --- Values ---

def named(vector: str, what: str) -> bytes:
    """SHA256("block-vector/<vector>/<what>"): a parent ID, asset ID or hidden puzzle hash."""
    return hashlib.sha256(f"block-vector/{vector}/{what}".encode()).digest()


def hx(value) -> str:
    return bytes(value).hex()


def int_hex(value: int) -> str:
    return f"{value:064x}"


def wrapper_json(wrapper: Wrapper | None):
    if wrapper is None:
        return None
    hidden = wrapper.hidden_puzzle_hash
    return {"asset_id": wrapper.asset_id.hex(), "hidden_puzzle_hash": None if hidden is None else hidden.hex()}


def labeled_recipient(m: int) -> tuple[G1Element, G1Element]:
    """(B_scan, B_m): what a sender takes from the recipient's address with label m."""
    _, label_pk = generate_label(SCAN_SK, m)
    return SCAN_PK, generate_labeled_spend_pk(SPEND_PK, label_pk)


# --- Coins ---

def xch_coin(vector: str, what: str, index: int, amount: int) -> OwnedCoin:
    """An XCH coin in the standard puzzle of wallet key `index`."""
    coin = Coin(named(vector, what), puzzle_hash_for_pk(WALLET_SKS[index].get_g1()), amount)
    return OwnedCoin(coin, WALLET_SKS[index])


def cat_lineage(vector: str, what: str, asset_id: bytes) -> tuple[LineageProof, bytes]:
    """A lineage proof of named values and the ID of the parent coin it proves."""
    lineage = LineageProof(named(vector, f"{what}/grandparent"), named(vector, f"{what}/parent-inner"), 9_999)
    parent = Coin(
        lineage.parent_parent_id,
        cat_puzzle_hash(asset_id, lineage.parent_inner_puzzle_hash),
        lineage.parent_amount,
    ).name()
    return lineage, bytes(parent)


def cat_coin(vector: str, what: str, index: int, wrapper: Wrapper, amount: int) -> OwnedCoin:
    """A CAT coin (revocable when the wrapper says so) in the standard puzzle
    of wallet key `index`, whose parent is the coin its lineage proof names."""
    lineage, parent = cat_lineage(vector, what, wrapper.asset_id)
    coin = Coin(parent, wrapper.wrap(puzzle_hash_for_pk(WALLET_SKS[index].get_g1())), amount)
    return OwnedCoin(coin, WALLET_SKS[index], wrapper, lineage)


def raw_cat_spend(vector: str, what: str, asset_id: bytes, inner_puzzle: Program, inner_solution: Program,
                  amount: int) -> CoinSpend:
    """A CAT spend written out, for an inner puzzle that does not run
    (send_payment.cat_ring runs the inner puzzle to balance its ring)."""
    lineage, parent = cat_lineage(vector, what, asset_id)
    inner_hash = bytes(inner_puzzle.get_tree_hash())
    coin = Coin(parent, cat_puzzle_hash(asset_id, inner_hash), amount)
    info = [bytes(coin.parent_coin_info), bytes(coin.puzzle_hash), coin.amount]
    solution = sexp([
        inner_solution, lineage.to_list(), bytes(coin.name()), info,
        [bytes(coin.parent_coin_info), inner_hash, coin.amount], 0, 0,
    ])
    return CoinSpend(coin, cat_puzzle(asset_id, inner_puzzle), solution)


def ids(coins: list[OwnedCoin]) -> list[bytes]:
    return [c.coin_id for c in coins]


def sks(coins: list[OwnedCoin]) -> list[PrivateKey]:
    return [c.synthetic_sk for c in coins]


def runs(coin_spend: CoinSpend) -> bool:
    try:
        coin_spend.puzzle_reveal.run_rust(MAX_COST, 0, coin_spend.solution)
    except Exception:
        return False
    return True


# --- A vector from a block ---

def block_vector(name: str, description: str, spends: list[CoinSpend], *, not_detected=(), signed=None) -> dict:
    """The vector of a block: its removals and additions, and everything the
    reference computes from them for the recipient.

    `signed` is the spend bundle the block was built as, when it was built
    as one: it must then pass the local check (check.check_bundle).
    """
    if signed is not None:
        problems, _ = check_bundle(signed, AGG_SIG_DATA)
        assert problems == [], (name, problems)
        assert [bytes(cs.coin.name()) for cs in signed.coin_spends] == [bytes(cs.coin.name()) for cs in spends]
    for coin_spend in spends:
        assert bytes(coin_spend.puzzle_reveal.get_tree_hash()) == bytes(coin_spend.coin.puzzle_hash), name
    assert len({bytes(cs.coin.name()) for cs in spends}) == len(spends), name

    additions = [coin for coin_spend in spends for coin in children(coin_spend)]

    spend_entries = []
    for coin_spend in spends:
        match = eligible_spend(coin_spend)
        spend_entries.append({
            "coin_id": hx(coin_spend.coin.name()),
            "runs": runs(coin_spend),
            "eligible": match is not None,
            "key": None if match is None else hx(match[0]),
            "wrapper": None if match is None else wrapper_json(match[1]),
            "cat_wrapper": wrapper_json(coin_wrapper(coin_spend)),
        })

    wrappers = block_wrappers(spends)
    groups = spend_groups(spends)
    group_entries = []
    for group in groups:
        a_sum = group.pk_sum
        tweak_point = group.tweak_point
        if tweak_point is not None:
            reason = None
        elif a_sum == G1Element():
            reason = "key_sum_is_identity"
        else:
            reason = "input_hash_is_zero"
        group_entries.append({
            "coin_ids": [c.hex() for c in group.coin_ids],
            "a_sum": hx(a_sum),
            "coin_id_l": min(group.coin_ids).hex(),
            "input_hash": None if tweak_point is None else int_hex(compute_input_hash(group.coin_ids, a_sum)),
            "tweak_point": None if tweak_point is None else hx(tweak_point),
            "no_tweak_point": reason,
        })
    tweak_points = [bytes(t) for t in block_tweak_points(spends)]
    assert tweak_points == [bytes.fromhex(g["tweak_point"]) for g in group_entries if g["tweak_point"]], name

    detections = scan_block(SCAN_SK, SPEND_PK, spends, additions, labels=LABEL_MAP)
    group_index = {tuple(group.coin_ids): i for i, group in enumerate(groups)}
    detection_entries = [{
        "coin_id": d["coin_id"].hex(),
        "k": d["k"],
        "label": d["label"],
        "wrapper": wrapper_json(d["wrapper"]),
        "puzzle_hash": d["puzzle_hash"].hex(),
        "spend_tweak": int_hex(d["spend_tweak"]),
        "group": group_index[tuple(d["group_coin_ids"])],
    } for d in detections]

    # The same detections from the tweak points and the wrapper list alone.
    from_tweak_points = scan_block_tweak_points(SCAN_SK, SPEND_PK, tweak_points, additions, wrappers, labels=LABEL_MAP)
    key = lambda d: (d["coin_id"], d["k"], d["label"], d["wrapper"], d["puzzle_hash"], d["spend_tweak"])  # noqa: E731
    assert [key(d) for d in from_tweak_points] == [key(d) for d in detections], name
    without_list = scan_block_tweak_points(SCAN_SK, SPEND_PK, tweak_points, additions, [], labels=LABEL_MAP)

    detected_ids = {d["coin_id"] for d in detections}
    addition_ids = {bytes(coin.name()) for coin in additions}
    not_detected_entries = []
    for coin, mistake in not_detected:
        coin_id = bytes(coin.name())
        assert coin_id in addition_ids and coin_id not in detected_ids, (name, mistake)
        not_detected_entries.append({"coin_id": coin_id.hex(), "mistake": mistake})

    # "Accepting a CAT Output": a detection under a wrapper is a payment only
    # if a cat_v2 spend of the wrapper's asset created the coin.
    not_accepted_entries = [
        {"coin_id": d["coin_id"].hex(), "reason": "no_cat_lineage"}
        for d in detections if not cat_lineage_holds(d, spends)
    ]

    return {
        "name": name,
        "description": description,
        "recipient": {
            "scan_sk": RECIPIENT_SCAN_SK,
            "scan_pk": hx(SCAN_PK),
            "spend_pk": hx(SPEND_PK),
            "labels": list(REGISTERED_LABELS),
        },
        "removals": [{
            "coin": {
                "parent_coin_info": hx(cs.coin.parent_coin_info),
                "puzzle_hash": hx(cs.coin.puzzle_hash),
                "amount": cs.coin.amount,
            },
            "coin_id": hx(cs.coin.name()),
            "puzzle_reveal": hx(cs.puzzle_reveal),
            "solution": hx(cs.solution),
        } for cs in spends],
        "additions": [{
            "parent_coin_info": hx(coin.parent_coin_info),
            "puzzle_hash": hx(coin.puzzle_hash),
            "amount": coin.amount,
            "coin_id": hx(coin.name()),
        } for coin in additions],
        "expected": {
            "spends": spend_entries,
            "wrapper_list": [wrapper_json(w) for w in wrappers],
            "edges": [[x.hex(), y.hex()] for x, y in concurrent_spend_edges(spends)],
            "groups": group_entries,
            "tweak_points": [t.hex() for t in tweak_points],
            "detections": detection_entries,
            "detections_without_wrapper_list": [d["coin_id"].hex() for d in without_list],
            "not_detected": not_detected_entries,
            "not_accepted": not_accepted_entries,
        },
    }


def found(vector: dict) -> list[tuple]:
    """(k, label, wrapper, group size) of each detection, for the builders' own checks."""
    groups = vector["expected"]["groups"]
    return [
        (d["k"], d["label"], d["wrapper"], len(groups[d["group"]]["coin_ids"]))
        for d in vector["expected"]["detections"]
    ]


def group_sizes(vector: dict) -> list[int]:
    return [len(g["coin_ids"]) for g in vector["expected"]["groups"]]


def eligibility(vector: dict) -> list[bool]:
    return [s["eligible"] for s in vector["expected"]["spends"]]


def coin_of(spend: CoinSpend, puzzle_hash: bytes, amount: int) -> Coin:
    return Coin(spend.coin.name(), puzzle_hash, amount)


# --- The vectors ---

def single_xch_spend() -> dict:
    v = "single-xch-spend"
    coin = xch_coin(v, "coin", 0, 1_000_000)
    bundle, _ = build_send([coin], [Payment(*RECIPIENT, 400_000)], CHANGE_PH, fee=1_000, agg_sig_data=AGG_SIG_DATA)
    vector = block_vector(
        "single_xch_spend",
        "One XCH coin in the standard puzzle, spent alone, pays the recipient one unlabeled output "
        "and returns ordinary change to its wallet. One eligible spend, one single-input group, "
        "no wrapper, one detection at k = 0.",
        list(bundle.coin_spends), signed=bundle,
    )
    assert found(vector) == [(0, None, None, 1)] and group_sizes(vector) == [1]
    return vector


def two_coin_cycle() -> dict:
    v = "two-coin-cycle"
    coins = [xch_coin(v, "coin-0", 0, 600_000), xch_coin(v, "coin-1", 1, 500_000)]
    bundle, _ = build_send(
        coins, [Payment(*RECIPIENT, 300_000), Payment(*labeled_recipient(1), 200_000)],
        CHANGE_PH, fee=1_000, agg_sig_data=AGG_SIG_DATA,
    )
    vector = block_vector(
        "two_coin_cycle",
        "Two XCH coins bound by a 2-cycle of ASSERT_CONCURRENT_SPEND pay the recipient twice: "
        "unlabeled at k = 0 and at its label 1 address at k = 1. Each coin is a single-input group "
        "and the two together are a multi-input group; both outputs are found from the multi-input "
        "group and from neither coin alone.",
        list(bundle.coin_spends), signed=bundle,
    )
    assert found(vector) == [(0, None, None, 2), (1, 1, None, 2)] and group_sizes(vector) == [1, 1, 2]
    assert len(vector["expected"]["edges"]) == 2
    return vector


def two_coins_one_key_cycle() -> dict:
    v = "two-coins-one-key-cycle"
    # Both coins are held by wallet key 0.
    coins = [xch_coin(v, "coin-0", 0, 600_000), xch_coin(v, "coin-1", 0, 500_000)]
    bundle, _ = build_send(coins, [Payment(*RECIPIENT, 300_000)], CHANGE_PH, fee=1_000, agg_sig_data=AGG_SIG_DATA)
    vector = block_vector(
        "two_coins_one_key_cycle",
        "Two XCH coins held by the same key assert each other. A_sum has one term per coin: it is "
        "A + A, not A. The payment is found from the multi-input group.",
        list(bundle.coin_spends), signed=bundle,
    )
    spends, groups = vector["expected"]["spends"], vector["expected"]["groups"]
    assert spends[0]["key"] == spends[1]["key"] == groups[0]["a_sum"] == groups[1]["a_sum"] != groups[2]["a_sum"]
    assert found(vector) == [(0, None, None, 2)]
    return vector


def one_way_assertion() -> dict:
    v = "one-way-assertion"
    coins = [xch_coin(v, "coin-0", 0, 600_000), xch_coin(v, "coin-1", 1, 500_000)]
    third = xch_coin(v, "third-party", 3, 50_000)
    (output,) = derive_silent_payment_outputs(sks(coins), ids(coins), [RECIPIENT])
    conditions = concurrent_spend_cycle(coins)
    conditions[coins[0].coin_id] += [
        [CREATE_COIN, output["puzzle_hash"], 700_000], [CREATE_COIN, CHANGE_PH, 399_000],
    ]
    # The third party asserts both members; neither asserts it back.
    conditions[third.coin_id] = [
        [ASSERT_CONCURRENT_SPEND, coins[0].coin_id], [ASSERT_CONCURRENT_SPEND, coins[1].coin_id],
        [CREATE_COIN, puzzle_hash_for_pk(WALLET_SKS[3].get_g1()), 49_000],
    ]
    bundle = spend_owned_coins(coins + [third], conditions, AGG_SIG_DATA)
    vector = block_vector(
        "one_way_assertion",
        "A two-coin cycle pays the recipient, and a third party's coin in the same block asserts "
        "both members with ASSERT_CONCURRENT_SPEND without being asserted back. The one-way edges "
        "do not put the third coin in the strongly connected component: the multi-input group is "
        "the two coins, and the payment is found.",
        list(bundle.coin_spends), signed=bundle,
    )
    assert found(vector) == [(0, None, None, 2)] and group_sizes(vector) == [1, 1, 1, 2]
    assert len(vector["expected"]["edges"]) == 4
    return vector


def ineligible_spend_on_cycle() -> dict:
    v = "ineligible-spend-on-cycle"
    coin_a, coin_b = xch_coin(v, "coin-a", 0, 600_000), xch_coin(v, "coin-b", 1, 500_000)
    # N is a coin of the puzzle (q . conditions): not the standard puzzle.
    puzzle_n = sexp((1, [[ASSERT_CONCURRENT_SPEND, coin_b.coin_id]]))
    spend_n = CoinSpend(Coin(named(v, "coin-n"), puzzle_n.get_tree_hash(), 5), puzzle_n, sexp([]))

    (alone,) = derive_silent_payment_outputs(sks([coin_a]), ids([coin_a]), [RECIPIENT])
    (both,) = derive_silent_payment_outputs(sks([coin_a, coin_b]), ids([coin_a, coin_b]), [RECIPIENT])
    # The assertions run A -> N -> B -> A: a cycle only if N were a vertex.
    conditions = {
        coin_a.coin_id: [
            [ASSERT_CONCURRENT_SPEND, bytes(spend_n.coin.name())],
            [CREATE_COIN, alone["puzzle_hash"], 100_000], [CREATE_COIN, both["puzzle_hash"], 200_000],
            [CREATE_COIN, CHANGE_PH, 299_000],
        ],
        coin_b.coin_id: [[ASSERT_CONCURRENT_SPEND, coin_a.coin_id], [CREATE_COIN, CHANGE_PH, 500_000]],
    }
    spend_a, spend_b = spend_owned_coins([coin_a, coin_b], conditions, AGG_SIG_DATA).coin_spends
    vector = block_vector(
        "ineligible_spend_on_cycle",
        "ASSERT_CONCURRENT_SPEND conditions run A -> N -> B -> A, where A and B are XCH coins in the "
        "standard puzzle and N is a coin of another puzzle. N is not an eligible spend: it adds no "
        "vertex and no edge, so the only edge is B -> A and A and B are each a single-input group. "
        "A creates one output derived from A alone, which is found, and one derived from A and B "
        "together, which is not.",
        [spend_a, spend_n, spend_b],
        not_detected=[(coin_of(spend_a, both["puzzle_hash"], 200_000),
                       "letting a spend that is not eligible bind the eligible coins on either side of it")],
    )
    assert eligibility(vector) == [True, False, True] and group_sizes(vector) == [1, 1]
    assert found(vector) == [(0, None, None, 1)]
    assert vector["expected"]["edges"] == [[coin_b.coin_id.hex(), coin_a.coin_id.hex()]]
    return vector


def ephemeral_coin_in_cycle() -> dict:
    v = "ephemeral-coin-in-cycle"
    # A exists before the block and creates E, which is spent in the same
    # block. A's parent is the first named value for which E has the smaller
    # coin ID, so that leaving E out would also change coin_id_L.
    for n in range(200):
        coin_a = xch_coin(v, f"coin-a/{n}", 0, 1_000_000)
        coin_e = OwnedCoin(
            Coin(coin_a.coin.name(), puzzle_hash_for_pk(WALLET_SKS[1].get_g1()), 600_000), WALLET_SKS[1]
        )
        if coin_e.coin_id < coin_a.coin_id:
            break
    assert coin_e.coin_id < coin_a.coin_id
    coins = [coin_a, coin_e]
    (output,) = derive_silent_payment_outputs(sks(coins), ids(coins), [RECIPIENT])
    conditions = concurrent_spend_cycle(coins)
    conditions[coin_a.coin_id] += [
        [CREATE_COIN, bytes(coin_e.coin.puzzle_hash), coin_e.coin.amount], [CREATE_COIN, CHANGE_PH, 399_000],
    ]
    conditions[coin_e.coin_id] += [[CREATE_COIN, output["puzzle_hash"], 500_000], [CREATE_COIN, CHANGE_PH, 100_000]]
    bundle = spend_owned_coins(coins, conditions, AGG_SIG_DATA)
    vector = block_vector(
        "ephemeral_coin_in_cycle",
        "Coin A creates coin E, which is spent in the same block (an intermediate, or ephemeral, "
        "coin), and A and E assert each other. E is an eligible spend and part of the cycle, so the "
        "multi-input group is {A, E}: E's key is a term of A_sum and E's coin ID, the smaller of "
        "the two, is coin_id_L. E creates the payment. E is both an addition and a removal.",
        list(bundle.coin_spends), signed=bundle,
    )
    assert found(vector) == [(0, None, None, 2)] and group_sizes(vector) == [1, 1, 2]
    assert vector["expected"]["groups"][2]["coin_id_l"] == coin_e.coin_id.hex()
    assert coin_e.coin_id.hex() in [a["coin_id"] for a in vector["additions"]]
    return vector


def cat_spent_alone() -> dict:
    v = "cat-spent-alone"
    cat = Wrapper(named(v, "asset"))
    coin = cat_coin(v, "coin", 2, cat, 2_000)
    bundle, _ = build_send([coin], [Payment(*RECIPIENT, 400, cat)], CHANGE_PH, agg_sig_data=AGG_SIG_DATA)
    vector = block_vector(
        "cat_spent_alone",
        "One CAT coin (cat_v2 around the standard puzzle), spent alone, pays the recipient a CAT "
        "output. The spend is eligible with wrapper (asset_id, none), the wrapper list has that one "
        "entry, and the output coin has puzzle hash wrap(W, one-time puzzle hash). With an empty "
        "wrapper list the output is missed.",
        list(bundle.coin_spends), signed=bundle,
    )
    assert found(vector) == [(0, None, wrapper_json(cat), 1)]
    assert vector["expected"]["wrapper_list"] == [wrapper_json(cat)]
    assert vector["expected"]["detections_without_wrapper_list"] == []
    return vector


def xch_and_cat_cycle() -> dict:
    v = "xch-and-cat-cycle"
    cat = Wrapper(named(v, "asset"))
    coins = [xch_coin(v, "xch-coin", 0, 5_000), cat_coin(v, "cat-coin", 1, cat, 2_000)]
    bundle, _ = build_send(
        coins, [Payment(*RECIPIENT, 400, cat), Payment(*RECIPIENT, 100)],
        CHANGE_PH, fee=50, agg_sig_data=AGG_SIG_DATA,
    )
    vector = block_vector(
        "xch_and_cat_cycle",
        "An XCH coin and a CAT coin assert each other and form one spend group across assets, with "
        "one key sum and one k sequence: the CAT output is at k = 0 and the XCH output at k = 1. "
        "With an empty wrapper list the CAT output at k = 0 is missed, and with it the XCH output "
        "at k = 1.",
        list(bundle.coin_spends), signed=bundle,
    )
    assert found(vector) == [(0, None, wrapper_json(cat), 2), (1, None, None, 2)]
    assert vector["expected"]["detections_without_wrapper_list"] == []
    return vector


def revocable_cat_holder_path() -> dict:
    v = "revocable-cat-holder-path"
    rcat = Wrapper(named(v, "asset"), named(v, "hidden-puzzle-hash"))
    coin = cat_coin(v, "coin", 3, rcat, 2_000)
    bundle, outputs = build_send([coin], [Payment(*RECIPIENT, 400, rcat)], CHANGE_PH, agg_sig_data=AGG_SIG_DATA)
    plain = Wrapper(rcat.asset_id)
    vector = block_vector(
        "revocable_cat_holder_path",
        "A revocable CAT coin (cat_v2 around the CHIP-0038 revocation layer) spent on the holder's "
        "path: hidden_flag is nil and the revealed holder puzzle is the standard puzzle whose hash "
        "the layer holds. The spend is eligible, its key read from the revealed puzzle, with wrapper "
        "(asset_id, hidden_ph). The output keeps the revocation layer: its puzzle hash is "
        "wrap((asset_id, hidden_ph), p), not wrap((asset_id, none), p).",
        list(bundle.coin_spends), signed=bundle,
    )
    assert found(vector) == [(0, None, wrapper_json(rcat), 1)]
    p = outputs[0]["puzzle_hash"]
    assert [a["puzzle_hash"] for a in vector["additions"]][0] == rcat.wrap(p).hex() != plain.wrap(p).hex()
    return vector


def revocable_cat_hidden_path() -> dict:
    v = "revocable-cat-hidden-path"
    asset_id = named(v, "asset")
    # The issuer holds its own coin: the hidden puzzle and the holder puzzle
    # are the same standard puzzle (wallet key 5). The puzzle revealed on the
    # hidden path then carries a key AND has the tree hash the layer holds
    # for the holder (hidden_ph == inner_ph), so only hidden_flag tells the
    # issuer's path from the holder's.
    issuer_puzzle = puzzle_for_pk(WALLET_SKS[5].get_g1())
    hidden_ph = bytes(issuer_puzzle.get_tree_hash())
    rcat = Wrapper(asset_id, hidden_ph)
    holder_ph = hidden_ph
    layer = revocation_puzzle(hidden_ph, holder_ph)
    lineage, parent = cat_lineage(v, "coin", asset_id)
    coin = Coin(parent, rcat.wrap(holder_ph), 2_000)

    # What a scanner that took the issuer's key as the spend's key would
    # look for, created under the coin's own wrapper. (The hidden path does
    # not wrap what it creates, so the issuer's puzzle names the puzzle hash
    # of the revocation layer itself.)
    (wrong,) = derive_silent_payment_outputs([SYNTHETIC_SKS[5]], [bytes(coin.name())], [RECIPIENT])
    _, issuer_solution = standard_solution([
        [CREATE_COIN, revocation_puzzle_hash(hidden_ph, wrong["puzzle_hash"]), 2_000, [wrong["puzzle_hash"]]],
    ])
    (spend,) = cat_ring([CatSpend(coin, asset_id, layer, sexp([1, issuer_puzzle, issuer_solution]), lineage)])
    vector = block_vector(
        "revocable_cat_hidden_path",
        "A revocable CAT coin spent through the issuer's hidden path: hidden_flag is not nil. The "
        "issuer holds the coin itself, so the hidden puzzle and the holder puzzle are the same "
        "standard puzzle (hidden_ph == inner_ph): the revealed puzzle carries a key and its tree "
        "hash equals inner_ph, and only hidden_flag makes the spend not eligible. The block has no "
        "eligible spend, no spend group and no tweak point. The spend's wrapper (asset_id, "
        "hidden_ph) is in the wrapper list. The coin it creates is what a scanner that ignored "
        "hidden_flag would detect; it is not a silent payment.",
        [spend],
        not_detected=[(coin_of(spend, rcat.wrap(wrong["puzzle_hash"]), 2_000),
                       "treating a spend through the issuer's hidden path as the holder's spend")],
    )
    assert eligibility(vector) == [False] and vector["expected"]["spends"][0]["runs"]
    assert vector["expected"]["wrapper_list"] == [wrapper_json(rcat)]
    assert vector["expected"]["groups"] == [] and vector["expected"]["detections"] == []
    return vector


def revocable_cat_revealed_puzzle_mismatch() -> dict:
    v = "revocable-cat-revealed-puzzle-mismatch"
    asset_id, hidden_ph = named(v, "asset"), named(v, "hidden-puzzle-hash")
    # The layer holds the hash of wallet key 1's puzzle; wallet key 0's is revealed.
    layer = revocation_puzzle(hidden_ph, puzzle_hash_for_pk(WALLET_SKS[1].get_g1()))
    revealed = puzzle_for_pk(WALLET_SKS[0].get_g1())
    _, p2_solution = standard_solution([[CREATE_COIN, CHANGE_PH, 2_000, [CHANGE_PH]]])
    spend = raw_cat_spend(v, "coin", asset_id, layer, sexp([[], revealed, p2_solution]), 2_000)
    vector = block_vector(
        "revocable_cat_revealed_puzzle_mismatch",
        "A revocable CAT spend on the holder's path (hidden_flag nil) whose revealed puzzle is a "
        "standard puzzle, but not the one whose hash the revocation layer holds. It is not eligible "
        "(tree_hash(revealed) != inner_ph), and its wrapper is in the wrapper list. THIS SPEND DOES "
        "NOT RUN: the revocation layer raises, so consensus would not accept it. The vector tests "
        "the recognizer, which reads the puzzle reveal and the solution without running them.",
        [spend],
    )
    assert eligibility(vector) == [False] and not vector["expected"]["spends"][0]["runs"]
    assert vector["expected"]["wrapper_list"] == [wrapper_json(Wrapper(asset_id, hidden_ph))]
    return vector


def cat_inside_cat() -> dict:
    v = "cat-inside-cat"
    outer_asset, inner_asset = named(v, "outer-asset"), named(v, "inner-asset")
    p2 = puzzle_for_pk(WALLET_SKS[0].get_g1())
    inner_cat = cat_puzzle(inner_asset, p2)
    _, p2_solution = standard_solution([[CREATE_COIN, CHANGE_PH, 2_000, [CHANGE_PH]]])
    # The inner CAT layer is solved as a CAT coin of its own would be.
    inner = raw_cat_spend(v, "inner", inner_asset, p2, p2_solution, 2_000)
    spend = raw_cat_spend(v, "coin", outer_asset, inner_cat, inner.solution, 2_000)
    vector = block_vector(
        "cat_inside_cat",
        "cat_v2 around cat_v2 around the standard puzzle. The spend is not eligible: the inner "
        "puzzle of the outer cat_v2 is neither the standard puzzle nor the revocation layer. The "
        "outer layer is exactly cat_v2, so the wrapper list holds (outer asset_id, none) and "
        "nothing for the inner asset. THIS SPEND DOES NOT RUN: the puzzle raises, so consensus "
        "would not accept it. The vector tests the recognizer, which reads the puzzle reveal "
        "without running it.",
        [spend],
    )
    assert eligibility(vector) == [False] and not vector["expected"]["spends"][0]["runs"]
    assert vector["expected"]["wrapper_list"] == [wrapper_json(Wrapper(outer_asset))]
    return vector


def wrapper_list_order() -> dict:
    v = "wrapper-list-order"
    asset_x, asset_y = sorted([named(v, "asset-1"), named(v, "asset-2")], reverse=True)  # asset_y < asset_x
    hidden_low, hidden_high = sorted([named(v, "hidden-puzzle-hash-1"), named(v, "hidden-puzzle-hash-2")])
    # Block order: (X, high), (X), (X, low), (Y). The CHIP's order: (Y), (X), (X, low), (X, high).
    kinds = [Wrapper(asset_x, hidden_high), Wrapper(asset_x), Wrapper(asset_x, hidden_low), Wrapper(asset_y)]
    spends, bundles = [], []
    for n, wrapper in enumerate(kinds):
        coin = cat_coin(v, f"coin-{n}", n, wrapper, 2_000)
        # The coin of (X, low) pays the recipient; the others only move.
        payments = [Payment(*RECIPIENT, 400, wrapper)] if n == 2 else []
        bundle, _ = build_send([coin], payments, CHANGE_PH, agg_sig_data=AGG_SIG_DATA)
        problems, _ = check_bundle(bundle, AGG_SIG_DATA)
        assert problems == []
        spends.extend(bundle.coin_spends)
    vector = block_vector(
        "wrapper_list_order",
        "Four CAT coins, each spent alone, whose wrappers in block order are (X, high), (X, none), "
        "(X, low) and (Y, none), with Y < X as bytes and low < high as bytes. The wrapper list is "
        "ordered by asset_id, and for one asset ID the wrapper without a hidden puzzle hash first, "
        "then by hidden_ph: (Y, none), (X, none), (X, low), (X, high). The (X, low) coin pays the "
        "recipient, and the output is reported under (X, low) only.",
        spends,
    )
    expected = [wrapper_json(kinds[3]), wrapper_json(kinds[1]), wrapper_json(kinds[2]), wrapper_json(kinds[0])]
    assert vector["expected"]["wrapper_list"] == expected
    assert [s["cat_wrapper"] for s in vector["expected"]["spends"]] == [wrapper_json(w) for w in kinds]
    assert found(vector) == [(0, None, wrapper_json(kinds[2]), 1)]
    return vector


def counterfeit_cat_output() -> dict:
    v = "counterfeit-cat-output"
    cat = Wrapper(named(v, "asset"))
    # A CAT coin of the asset pays the recipient: a CAT output with lineage,
    # and the reason the asset's wrapper is in the block's wrapper list.
    cat_bundle, _ = build_send(
        [cat_coin(v, "cat-coin", 2, cat, 2_000)], [Payment(*RECIPIENT, 400, cat)], CHANGE_PH,
        agg_sig_data=AGG_SIG_DATA,
    )
    # An XCH coin, spent alone, creates a coin whose puzzle hash is wrap(W, h)
    # for its own one-time puzzle hash h at k = 0, and an XCH output at k = 1.
    coin = xch_coin(v, "xch-coin", 0, 1_000_000)
    first, second = derive_silent_payment_outputs(sks([coin]), ids([coin]), [RECIPIENT, RECIPIENT])
    counterfeit_ph = cat.wrap(first["puzzle_hash"])
    conditions = {coin.coin_id: [
        [CREATE_COIN, counterfeit_ph, 400], [CREATE_COIN, second["puzzle_hash"], 300_000],
        [CREATE_COIN, CHANGE_PH, 698_600],
    ]}
    xch_bundle = spend_owned_coins([coin], conditions, AGG_SIG_DATA)
    for bundle in (cat_bundle, xch_bundle):
        problems, _ = check_bundle(bundle, AGG_SIG_DATA)
        assert problems == []
    xch_spend = xch_bundle.coin_spends[0]
    counterfeit = coin_of(xch_spend, counterfeit_ph, 400)
    vector = block_vector(
        "counterfeit_cat_output",
        "A CAT coin, spent alone, pays the recipient a CAT output at k = 0. In the same block an XCH "
        "coin, spent alone, creates a coin with puzzle hash wrap(W, h), where W is that asset's "
        "wrapper and h is the one-time puzzle hash of the XCH coin's own group at k = 0, and an XCH "
        "output at k = 1. The coin created by the XCH coin is not a CAT: no cat_v2 spend created "
        "it. A scanner matches it at k = 0 under W and goes on to k = 1, where it finds the XCH "
        "output; a wallet does not accept it as received (not_accepted). The CAT output of the CAT "
        "coin is accepted. With an empty wrapper list nothing is found.",
        list(cat_bundle.coin_spends) + list(xch_bundle.coin_spends),
    )
    assert found(vector) == [(0, None, wrapper_json(cat), 1), (0, None, wrapper_json(cat), 1), (1, None, None, 1)]
    detections = vector["expected"]["detections"]
    assert [d["group"] for d in detections] == [0, 1, 1]
    assert detections[1]["coin_id"] == hx(counterfeit.name())
    assert vector["expected"]["not_accepted"] == [{"coin_id": hx(counterfeit.name()), "reason": "no_cat_lineage"}]
    assert vector["expected"]["detections_without_wrapper_list"] == []
    return vector


def two_additions_one_puzzle_hash() -> dict:
    v = "two-additions-one-puzzle-hash"
    coin = xch_coin(v, "coin", 0, 1_000_000)
    (output,) = derive_silent_payment_outputs(sks([coin]), ids([coin]), [RECIPIENT])
    conditions = {coin.coin_id: [
        [CREATE_COIN, output["puzzle_hash"], 100_000], [CREATE_COIN, output["puzzle_hash"], 200_000],
        [CREATE_COIN, CHANGE_PH, 699_000],
    ]}
    bundle = spend_owned_coins([coin], conditions, AGG_SIG_DATA)
    vector = block_vector(
        "two_additions_one_puzzle_hash",
        "One XCH coin creates two coins of different amounts with the same one-time puzzle hash "
        "(k = 0). Both are detections, with the same k and the same spend tweak, and the scan goes "
        "on to k = 1, where it finds nothing.",
        list(bundle.coin_spends), signed=bundle,
    )
    assert found(vector) == [(0, None, None, 1), (0, None, None, 1)]
    assert len({d["coin_id"] for d in vector["expected"]["detections"]}) == 2
    return vector


def identity_key_sum() -> dict:
    v = "identity-key-sum"
    coin_a = xch_coin(v, "coin-a", 0, 1_000_000)
    # N's standard puzzle is curried with -A, the negation of A's synthetic key.
    key_a = calculate_synthetic_public_key(WALLET_SKS[0].get_g1())
    puzzle_n = curry(MOD, bytes(negate_g1(key_a)))
    coin_n = Coin(named(v, "coin-n"), puzzle_n.get_tree_hash(), 1_000_000)

    # With A_sum = O the shared secret would be serialize(O), the
    # same for every recipient; this is the k = 0 output it would give.
    shared_secret = bytes(G1Element())
    predictable = puzzle_hash_for_pk(derive_onetime_pk_full(SPEND_PK, derive_output_tweak(shared_secret, 0)))
    (spend_a,) = spend_owned_coins([coin_a], {coin_a.coin_id: [
        [ASSERT_CONCURRENT_SPEND, bytes(coin_n.name())],
        [CREATE_COIN, predictable, 1_000], [CREATE_COIN, CHANGE_PH, 998_000],
    ]}, AGG_SIG_DATA).coin_spends
    _, solution_n = standard_solution([[ASSERT_CONCURRENT_SPEND, coin_a.coin_id], [CREATE_COIN, CHANGE_PH, 1_000_000]])
    spend_n = CoinSpend(coin_n, puzzle_n, solution_n)
    vector = block_vector(
        "identity_key_sum",
        "Two XCH coins in the standard puzzle assert each other, and their keys are A and -A, so "
        "the multi-input group's A_sum is the identity element. The group is skipped: it has no "
        "input_hash and no tweak point, and the block's tweak points are those of the two "
        "single-input groups. Coin A creates the output that the predictable shared secret "
        "serialize(O) would give; it is not reported.",
        [spend_a, spend_n],
        not_detected=[(coin_of(spend_a, predictable, 1_000), "scanning a spend group whose key sum is the identity")],
    )
    groups = vector["expected"]["groups"]
    assert group_sizes(vector) == [1, 1, 2] and groups[2]["a_sum"] == hx(G1Element())
    assert groups[2]["tweak_point"] is None and groups[2]["no_tweak_point"] == "key_sum_is_identity"
    assert len(vector["expected"]["tweak_points"]) == 2 and vector["expected"]["detections"] == []
    return vector


def offer_maker_paid_through_settlement_coin() -> dict:
    v = "offer-maker-paid-through-settlement-coin"
    cat = Wrapper(named(v, "asset"))
    maker_coins = [xch_coin(v, "maker-coin-0", 0, 800), xch_coin(v, "maker-coin-1", 1, 700)]
    proceeds, change = silent_destinations(maker_coins, SCAN_SK, SPEND_PK)
    maker = Party(maker_coins, 1_000, proceeds, change)
    taker_ph = puzzle_hash_for_pk(WALLET_SKS[3].get_g1())
    taker = Party([cat_coin(v, "taker-coin", 2, cat, 2_000)], 300, taker_ph, taker_ph)
    bundle, created = build_trade(maker, taker, AGG_SIG_DATA)
    vector = block_vector(
        "offer_maker_paid_through_settlement_coin",
        "A settled offer. The maker gives 1000 mojos of XCH from two coins bound in a cycle and "
        "requests 300 of a CAT at its own silent payment address; the taker gives the CAT from one "
        "coin and is paid at an ordinary puzzle hash. The removals are the maker's two coins, the "
        "taker's coin, and the XCH and CAT settlement coins, which are created and spent in the "
        "block. Neither settlement coin is an eligible spend; the CAT settlement coin adds its "
        "wrapper to the wrapper list. The maker's CAT payment (k = 0) is created by the CAT "
        "settlement coin, which is in no spend group, and is matched because every group is "
        "checked against all additions; its XCH change (k = 1, label 0) is created by its own coin.",
        list(bundle.coin_spends), signed=bundle,
    )
    assert eligibility(vector) == [True, True, True, False, False]
    assert vector["expected"]["wrapper_list"] == [wrapper_json(cat)]
    assert found(vector) == [(0, None, wrapper_json(cat), 2), (1, 0, None, 2)]
    detected = [d["coin_id"] for d in vector["expected"]["detections"]]
    assert detected == [hx(created["maker_proceeds"].name()), hx(created["maker_change"].name())]
    group = vector["expected"]["groups"][vector["expected"]["detections"][0]["group"]]
    assert hx(created["maker_proceeds"].parent_coin_info) not in group["coin_ids"]
    return vector


def farming_reward_coin_spend() -> dict:
    v = "farming-reward-coin-spend"
    # A farmer reward coin's parent ID is the last 16 bytes of the genesis
    # challenge, then the height as 16 bytes (here testnet11, height 1,000,000).
    parent = TESTNET11_GENESIS[16:] + (1_000_000).to_bytes(16, "big")
    coin = OwnedCoin(Coin(parent, puzzle_hash_for_pk(WALLET_SKS[0].get_g1()), 250_000_000_000), WALLET_SKS[0])
    bundle, _ = build_send([coin], [Payment(*RECIPIENT, 1_000_000)], CHANGE_PH, fee=1_000, agg_sig_data=AGG_SIG_DATA)
    vector = block_vector(
        "farming_reward_coin_spend",
        "A coin with the parent ID of a farmer reward coin, held in the standard puzzle, is spent "
        "and pays the recipient. Where a coin came from does not matter: the spend is an eligible "
        "spend like any other. (The reward coins a block creates are not among its additions; a "
        "reward coin that is spent is a removal.)",
        list(bundle.coin_spends), signed=bundle,
    )
    assert eligibility(vector) == [True] and found(vector) == [(0, None, None, 1)]
    return vector


def condition_code_with_leading_zero() -> dict:
    v = "condition-code-with-leading-zero"
    coin_a, coin_b = xch_coin(v, "coin-a", 0, 600_000), xch_coin(v, "coin-b", 1, 500_000)
    (alone,) = derive_silent_payment_outputs(sks([coin_a]), ids([coin_a]), [RECIPIENT])
    (both,) = derive_silent_payment_outputs(sks([coin_a, coin_b]), ids([coin_a, coin_b]), [RECIPIENT])
    conditions = {
        # 0x0040: the number 64 with a leading zero byte, not condition code 64.
        coin_a.coin_id: [
            [b"\x00\x40", coin_b.coin_id],
            [CREATE_COIN, alone["puzzle_hash"], 100_000], [CREATE_COIN, both["puzzle_hash"], 200_000],
            [CREATE_COIN, CHANGE_PH, 299_000],
        ],
        coin_b.coin_id: [[ASSERT_CONCURRENT_SPEND, coin_a.coin_id], [CREATE_COIN, CHANGE_PH, 500_000]],
    }
    bundle = spend_owned_coins([coin_a, coin_b], conditions, AGG_SIG_DATA)
    spend_a = bundle.coin_spends[0]
    vector = block_vector(
        "condition_code_with_leading_zero",
        "Coin B outputs ASSERT_CONCURRENT_SPEND naming coin A. Coin A outputs a condition naming "
        "coin B whose condition code is the two-byte atom 0x0040: the number 64 with a leading zero "
        "byte. Consensus does not treat it as ASSERT_CONCURRENT_SPEND (it is an unknown condition, "
        "which a block may carry), so it adds no edge: the only edge is B -> A, and A and B are "
        "each a single-input group. A creates one output derived from A alone, which is found, and "
        "one derived from A and B together, which is not.",
        list(bundle.coin_spends), signed=bundle,
        not_detected=[(coin_of(spend_a, both["puzzle_hash"], 200_000),
                       "accepting an encoding of condition code 64 that consensus does not")],
    )
    assert group_sizes(vector) == [1, 1] and found(vector) == [(0, None, None, 1)]
    assert vector["expected"]["edges"] == [[coin_b.coin_id.hex(), coin_a.coin_id.hex()]]
    return vector


BUILDERS = [
    single_xch_spend,
    two_coin_cycle,
    two_coins_one_key_cycle,
    one_way_assertion,
    ineligible_spend_on_cycle,
    ephemeral_coin_in_cycle,
    cat_spent_alone,
    xch_and_cat_cycle,
    revocable_cat_holder_path,
    revocable_cat_hidden_path,
    revocable_cat_revealed_puzzle_mismatch,
    cat_inside_cat,
    wrapper_list_order,
    counterfeit_cat_output,
    two_additions_one_puzzle_hash,
    identity_key_sum,
    offer_maker_paid_through_settlement_coin,
    farming_reward_coin_spend,
    condition_code_with_leading_zero,
]


# The mainnet height whose consensus rules the blocks are evaluated under: a
# height already farmed, after the soft forks at 8,655,000 and before any
# height set for hard fork 2.
HEIGHT = 9_500_000


def build_vectors() -> dict:
    vectors = [builder() for builder in BUILDERS]
    assert len({v["name"] for v in vectors}) == len(vectors)
    return {
        "description": (
            "CHIP-0057 block-level test vectors. Each vector is a block as a scanner reads it: "
            "removals (coin spends with puzzle reveal and solution), additions (the coins those "
            "spends create), a recipient's scan secret key, spend public key and registered labels, "
            "and the expected eligible spends, wrapper list, concurrent-spend edges, spend groups, "
            "tweak points and detections. Generated by gen_block_vectors.py from the pure-Python "
            "reference implementation."
        ),
        "format": 1,
        "height": HEIGHT,
        "vectors": vectors,
    }


def serialize(vectors: dict) -> str:
    """The exact text of the block vector file."""
    return json.dumps(vectors, indent=2) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Generate the CHIP-0057 block-level test vectors")
    parser.add_argument("path", nargs="?", default=str(DEFAULT_PATH),
                        help="Path of the JSON file (default: block_vectors.json beside this script)")
    parser.add_argument("--check", action="store_true",
                        help="Write nothing; exit 1 unless the file is exactly what would be written")
    args = parser.parse_args()

    text = serialize(build_vectors())
    digest = hashlib.sha256(text.encode()).hexdigest()
    if args.check:
        try:
            with open(args.path, "rb") as f:
                current = f.read()
        except OSError as e:
            print(f"cannot read {args.path}: {e}")
            sys.exit(1)
        if current != text.encode():
            print(f"{args.path} is not the generated file (generated sha256 {digest})")
            sys.exit(1)
        print(f"{args.path} is the generated file (sha256 {digest})")
        return

    with open(args.path, "w") as f:
        f.write(text)
    print(f"wrote {args.path} (sha256 {digest})")


if __name__ == "__main__":
    main()
