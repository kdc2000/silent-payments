"""The new test vectors against chia-blockchain's own offer and CAT code.

tests/data/chip-0057-test_vectors.json is computed by this directory's
implementation. Here chia-blockchain is the reference for the values that an
offer or a CAT wallet also computes:

- Every notarized payment of Vectors 12 and 13, and of Vector 13's two
  requested payments in one asset: chia-blockchain's maker
  (Offer.calculate_announcements over the payments parsed from the file)
  gives exactly the file's announcement, asserted on the settlement puzzle
  hash; and the settlement puzzle (OFFER_MOD), run on the solution a
  chia-blockchain taker rebuilds (NotarizedPayment.from_condition_and_nonce,
  then as_condition_args, grouped by nonce), creates that announcement.
- The negative controls: the announcement of the payment listed as
  (p, amount) and the two single-payment announcements of Vector 13's
  two-payment case are not among the announcements the settlement coin
  creates, neither from the vector's solution nor, for (p, amount), from
  the solution a taker rebuilds from a payment listed that way.
- Every wrapped puzzle hash of Vectors 9 to 13 (and the plain CAT control of
  Vector 11) equals chia-blockchain's: curry_and_treehash over the cat_v2
  module hash and the asset ID, around the bare one-time puzzle hash or
  around create_revocation_layer(hidden, p) for a revocable CAT.

Nothing runs a node or touches the network; the puzzles run in memory.
"""

import hashlib
import json
import os

import pytest
from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD
from chia.wallet.puzzle_drivers import PuzzleInfo
from chia.wallet.trading.offer import OFFER_MOD, OFFER_MOD_HASH, NotarizedPayment, Offer
from chia.wallet.util.curry_and_treehash import calculate_hash_of_quoted_mod_hash, curry_and_treehash, shatree_atom
from chia.wallet.vc_wallet.vc_drivers import create_revocation_layer
from chia_rs.sized_bytes import bytes32

from layers import SETTLEMENT_PAYMENTS_HASH

VECTORS_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "chip-0057-test_vectors.json")
with open(VECTORS_PATH) as _f:
    VECTORS = json.load(_f)

CREATE_PUZZLE_ANNOUNCEMENT = 62
CHIA_CAT_MOD_HASH = bytes32(CAT_MOD.get_tree_hash())

NEW_PAYMENT_NAMES = ["vector_9_cat_payment", "vector_10_mixed_xch_cat_group", "vector_11_revocable_cat"]
SETTLEMENT_NAMES = ["vector_12_maker_silent_offer", "vector_13_taker_silent_offer"]


def entry(name: str) -> dict:
    for e in VECTORS["payments"] + VECTORS.get("settlement_payments", []):
        if e["name"] == name:
            return e
    raise KeyError(name)


def asset_of(wrapper_json) -> bytes32 | None:
    return None if wrapper_json is None else bytes32.fromhex(wrapper_json["asset_id"])


def chia_wrap(wrapper_json, puzzle_hash: bytes32) -> bytes32:
    """The coin puzzle hash chia-blockchain gives a CAT coin (and a revocable
    CAT coin) whose inner standard puzzle hash is puzzle_hash."""
    if wrapper_json is None:
        return puzzle_hash
    inner = puzzle_hash
    if wrapper_json["hidden_puzzle_hash"] is not None:
        hidden = bytes32.fromhex(wrapper_json["hidden_puzzle_hash"])
        inner = bytes32(create_revocation_layer(hidden, puzzle_hash).get_tree_hash())
    return bytes32(curry_and_treehash(
        calculate_hash_of_quoted_mod_hash(CHIA_CAT_MOD_HASH),
        shatree_atom(CHIA_CAT_MOD_HASH), shatree_atom(asset_of(wrapper_json)), inner,
    ))


def driver_dict(asset: bytes32 | None) -> dict:
    return {} if asset is None else {asset: PuzzleInfo({"type": "CAT", "tail": "0x" + asset.hex()})}


def parse(payments: list[Program], nonce: bytes32) -> list[NotarizedPayment]:
    """The requested payments as chia-blockchain reads them from an offer."""
    return [NotarizedPayment.from_condition_and_nonce(p, nonce) for p in payments]


def created_announcements(settlement_ph: bytes32, payments: list[Program], nonce: bytes32) -> set[bytes32]:
    """The puzzle announcements the settlement coin creates when a
    chia-blockchain taker spends it (Offer.to_valid_spend's rebuilt solution)."""
    rebuilt = parse(payments, nonce)
    solution = []
    for n in dict.fromkeys(p.nonce for p in rebuilt):  # group by nonce, keeping order
        solution.append((n, [p.as_condition_args() for p in rebuilt if p.nonce == n]))
    conditions = OFFER_MOD.run(Program.to(solution))
    return {
        bytes32(hashlib.sha256(settlement_ph + cond.rest().first().as_atom()).digest())
        for cond in conditions.as_iter()
        if cond.first().as_int() == CREATE_PUZZLE_ANNOUNCEMENT
    }


def notarized_cases(case: str):
    """(wrapper, settlement puzzle hash, nonce, payment hexes, announcement, controls) of
    each notarized payment of a settlement vector, or of Vector 13's two-payment case."""
    if case == "vector_13_two_payments_in_one_asset":
        e = entry("vector_13_taker_silent_offer")
        tp = e["two_payments_in_one_asset"]
        return [(None, e["notarized_payments"][0]["settlement_puzzle_hash"], e["nonce"],
                 tp["payments"], tp["announcement"], tp["per_payment_announcements"])]
    e = entry(case)
    settled_asset = asset_of(e["outputs"][0]["wrapper"])
    cases = []
    for n in e["notarized_payments"]:
        controls = [e["negative_controls"]["no_memo_announcement"]] if asset_of(n["wrapper"]) == settled_asset else []
        cases.append((n["wrapper"], n["settlement_puzzle_hash"], e["nonce"], n["payments"], n["announcement"], controls))
    return cases


@pytest.mark.parametrize("case", SETTLEMENT_NAMES + ["vector_13_two_payments_in_one_asset"])
def test_announcements_match_chia_maker_and_settlement_puzzle(case):
    cases = notarized_cases(case)
    assert cases
    for wrapper_json, settlement_ph, nonce, payment_hexes, announcement, controls in cases:
        asset = asset_of(wrapper_json)
        nonce = bytes32.fromhex(nonce)
        settlement_ph = bytes32.fromhex(settlement_ph)
        payments = [Program.from_bytes(bytes.fromhex(h)) for h in payment_hexes]

        # chia-blockchain's maker asserts exactly this announcement, on the settlement puzzle hash
        anns = Offer.calculate_announcements({asset: parse(payments, nonce)}, driver_dict(asset))
        assert len(anns) == 1
        assert anns[0].asserted_ph == settlement_ph == chia_wrap(wrapper_json, bytes32(OFFER_MOD_HASH))
        assert bytes32(anns[0].msg_calc).hex() == announcement

        # and the settlement coin creates it from a chia-blockchain taker's rebuilt solution
        created = created_announcements(settlement_ph, payments, nonce)
        assert bytes32.fromhex(announcement) in created

        # The negative controls are never created
        assert controls
        for control in controls:
            assert control != announcement
            assert bytes32.fromhex(control) not in created


@pytest.mark.parametrize("name", SETTLEMENT_NAMES)
def test_no_memo_payment_is_rebuilt_with_a_memo_list(name):
    """A payment listed as (p, amount) is rebuilt by a taker with a memo list,
    so the settlement coin never creates the announcement over (p, amount)."""
    e = entry(name)
    settled = e["outputs"][0]
    nonce = bytes32.fromhex(e["nonce"])
    settlement_ph = bytes32.fromhex(e["notarized_payments"][0]["settlement_puzzle_hash"])
    no_memo = [Program.to([bytes32.fromhex(settled["puzzle_hash"]), settled["amount"]])]
    created = created_announcements(settlement_ph, no_memo, nonce)
    assert bytes32.fromhex(e["negative_controls"]["no_memo_announcement"]) not in created


def wrapped_outputs(name: str):
    """(wrapper, bare puzzle hash, wrapped puzzle hash) of every output of a new vector that has a
    wrapper, and for Vector 11 also of its plain CAT control."""
    e = entry(name)
    out = [(o["wrapper"], o["puzzle_hash"], o["wrapped_puzzle_hash"]) for o in e["outputs"] if o["wrapper"] is not None]
    if name == "vector_11_revocable_cat":
        o = e["outputs"][0]
        plain = {"asset_id": o["wrapper"]["asset_id"], "hidden_puzzle_hash": None}
        out.append((plain, o["puzzle_hash"], e["negative_controls"]["plain_cat_wrapped_puzzle_hash"]))
    return out


@pytest.mark.parametrize("name", NEW_PAYMENT_NAMES + SETTLEMENT_NAMES)
def test_wrapped_puzzle_hashes_match_chia(name):
    outputs = wrapped_outputs(name)
    assert outputs  # every new vector has an output with a wrapper
    for wrapper_json, puzzle_hash, wrapped in outputs:
        assert chia_wrap(wrapper_json, bytes32.fromhex(puzzle_hash)).hex() == wrapped


def test_settlement_module_hash_matches_chia():
    assert bytes(OFFER_MOD_HASH) == SETTLEMENT_PAYMENTS_HASH
