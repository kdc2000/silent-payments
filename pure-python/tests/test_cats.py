"""Offline tests of the Extension to CATs: eligible spends, spend groups and the block scan.

Covers these sections of CHIP-0057:

- "Eligible CAT Spends": the closed list of eligible spends (bare standard
  puzzle, cat_v2 around it, cat_v2 and the CHIP-0038 revocation layer on the
  holder's path) and the module hashes the CHIP prints.
- "Wrapper List of a Block": the distinct wrappers of every exact cat_v2
  spend, in the CHIP's total order, also when one asset ID appears with and
  without a hidden puzzle hash.
- "Spend Groups across Assets": scanner.find_eligible_spends and the
  SpendGroup view over scanner.form_spend_groups.
- "Output Matching Scope" and "Matching Outputs under Wrappers": every group
  is checked against all additions of the block, bare and under every wrapper.
- "Tweak Points": an invalid tweak point is skipped, not raised, by the
  block-level scan.

Nothing here imports chia-blockchain; spends are built in memory.
"""

import hashlib
import re
from pathlib import Path

import pytest
from chia_rs import Coin, CoinSpend, PrivateKey, Program

import scanner
import shared
from layers import (
    CAT_MOD_HASH,
    REVOCATION_MOD_HASH,
    SETTLEMENT_MOD,
    SETTLEMENT_PAYMENTS_HASH,
    Wrapper,
    cat_puzzle,
    coin_wrapper,
    eligible_spend,
    revocation_puzzle,
    sexp,
)
from shared import (
    build_label_map,
    calculate_synthetic_public_key,
    derive_silent_payment_outputs,
    puzzle_for_pk,
    scan_for_silent_payment,
    scan_tweak_point,
)
from tests.common import conditions_puzzle_spend, created_coins, standard_spend
from tests.test_required_behaviors import (
    IDENTITY,
    NOT_IN_SUBGROUP,
    NOT_ON_CURVE,
    RECIPIENT,
    SCAN_SK,
    SPEND_PK,
    SYNTHETIC_SKS,
    WALLET_SKS,
    _mixed_block,
    sender_coin,
)

ASSET = bytes([0x10]) * 32
ASSET_B = bytes([0x20]) * 32  # ASSET < ASSET_B as bytes
HIDDEN = bytes([7]) * 32
HIDDEN_LOW = bytes([3]) * 32  # HIDDEN_LOW < HIDDEN as bytes

P2 = puzzle_for_pk(WALLET_SKS[0].get_g1())
P2_HASH = bytes(P2.get_tree_hash())
SYNTHETIC_PK = calculate_synthetic_public_key(WALLET_SKS[0].get_g1())

PURE_PYTHON = Path(__file__).resolve().parent.parent


def _spend(puzzle: Program, solution=None, parent: bytes = bytes(32), amount: int = 1) -> CoinSpend:
    coin = Coin(parent, puzzle.get_tree_hash(), amount)
    return CoinSpend(coin, puzzle, sexp(solution if solution is not None else []))


def _holder_path(revealed: Program = P2) -> list:
    """A CAT solution whose inner (revocation layer) solution is (nil revealed solution)."""
    return [[[], revealed, []]]


def _revocable_spend(parent: bytes = bytes(32), hidden: bytes = HIDDEN, asset: bytes = ASSET) -> CoinSpend:
    return _spend(cat_puzzle(asset, revocation_puzzle(hidden, P2_HASH)), _holder_path(), parent)


def _settlement_cat_spend(asset: bytes = ASSET, parent: bytes = b"\x5e" * 32) -> CoinSpend:
    """A CAT settlement coin: in the wrapper list, never an eligible spend."""
    return _spend(cat_puzzle(asset, SETTLEMENT_MOD), parent=parent)


# =====================================================================
# Eligible CAT Spends
# =====================================================================

def test_module_hashes_are_the_values_the_chip_prints():
    assert CAT_MOD_HASH.hex() == "37bef360ee858133b69d595a906dc45d01af50379dad515eb9518abb7c1d2a7a"
    assert REVOCATION_MOD_HASH.hex() == "00848115554ea674131f89f311707a959ad3f4647482648f3fe91ba289131f51"
    assert SETTLEMENT_PAYMENTS_HASH.hex() == "cfbfdeed5c4ca2de3d0bf520b9cb4bb7743a359bd2e6a188d19ce7dffc21d3e7"


def test_eligible_spend_closed_list():
    """The three eligible shapes give (A, W); every other shape gives None."""
    assert eligible_spend(_spend(P2)) == (SYNTHETIC_PK, None)
    assert eligible_spend(_spend(cat_puzzle(ASSET, P2))) == (SYNTHETIC_PK, Wrapper(ASSET))
    assert eligible_spend(_revocable_spend()) == (SYNTHETIC_PK, Wrapper(ASSET, HIDDEN))

    layer = revocation_puzzle(HIDDEN, P2_HASH)
    # the issuer's hidden path (hidden_flag not nil) is not the holder's spend
    assert eligible_spend(_spend(cat_puzzle(ASSET, layer), [[1, P2, []]])) is None
    # a revealed puzzle that is not the one the layer commits to (another key)
    other = puzzle_for_pk(WALLET_SKS[1].get_g1())
    assert eligible_spend(_spend(cat_puzzle(ASSET, layer), _holder_path(other))) is None
    # a solution without the holder-path shape
    assert eligible_spend(_spend(cat_puzzle(ASSET, layer), [])) is None
    # a CAT inside a CAT
    assert eligible_spend(_spend(cat_puzzle(ASSET, cat_puzzle(ASSET, P2)))) is None
    # a CAT around the settlement puzzle: not eligible, but it has a wrapper
    settlement = _settlement_cat_spend()
    assert eligible_spend(settlement) is None
    assert coin_wrapper(settlement) == Wrapper(ASSET)
    # a revocable CAT on the hidden path still adds its wrapper
    assert coin_wrapper(_spend(cat_puzzle(ASSET, layer), [[1, P2, []]])) == Wrapper(ASSET, HIDDEN)


def test_find_eligible_spends_recognizes_bare_cat_and_revocable_cat_spends():
    """scanner.find_eligible_spends goes through eligible_spend and keeps its
    (CoinSpend, G1Element) pairs; spends that are not eligible are left out."""
    xch = _spend(P2, parent=b"\x01" * 32)
    cat = _spend(cat_puzzle(ASSET, P2), parent=b"\x02" * 32)
    rcat = _revocable_spend(parent=b"\x03" * 32)
    hidden_path = _spend(cat_puzzle(ASSET, revocation_puzzle(HIDDEN, P2_HASH)), [[1, P2, []]], b"\x04" * 32)
    settlement = _settlement_cat_spend()
    cat_in_cat = _spend(cat_puzzle(ASSET, cat_puzzle(ASSET, P2)), parent=b"\x06" * 32)

    eligible = scanner.find_eligible_spends([xch, cat, hidden_path, rcat, settlement, cat_in_cat, cat])
    assert [coin_spend for coin_spend, _ in eligible] == [xch, cat, rcat]  # de-duplicated by coin ID
    assert all(pk == SYNTHETIC_PK for _, pk in eligible)


def test_spend_groups_is_a_view_of_form_spend_groups():
    """scanner.spend_groups gives the groups of form_spend_groups, in the same
    order, each member an Eligible carrying its wrapper."""
    spends, group_ids = _mixed_block()
    cat = _spend(cat_puzzle(ASSET, puzzle_for_pk(WALLET_SKS[1].get_g1())), parent=b"\x33" * 32)
    spends = spends + [cat, _settlement_cat_spend()]

    plain = scanner.form_spend_groups(spends)
    view = scanner.spend_groups(spends)
    assert [g.coin_ids for g in view] == [[bytes(cs.coin.name()) for cs, _ in g] for g in plain]
    assert [len(g.members) for g in view] == [1, 1, 1, 1, 1, 1, 3]
    assert view[6].coin_ids == group_ids
    assert view[5].members[0].wrapper == Wrapper(ASSET)
    assert view[5].wrappers == {Wrapper(ASSET)}
    assert all(g.wrappers == set() for g in view[:5])
    assert [g.tweak_point for g in view] == scanner.block_tweak_points(spends)


# =====================================================================
# Wrapper List of a Block
# =====================================================================

def test_block_wrappers_in_the_chip_order_with_and_without_hidden_puzzle_hash():
    """By asset ID as bytes; for one asset ID the wrapper without a hidden
    puzzle hash first, then by hidden puzzle hash. No exception when one asset
    ID appears both with and without a hidden puzzle hash."""
    from groups import block_wrappers

    spends = [
        _revocable_spend(parent=b"\x01" * 32),                          # (A, H)
        _spend(cat_puzzle(ASSET_B, P2), parent=b"\x02" * 32),           # (B)
        _settlement_cat_spend(ASSET),                                   # (A), not eligible
        _spend(P2, parent=b"\x03" * 32),                                # XCH: no wrapper
        _revocable_spend(parent=b"\x04" * 32, hidden=HIDDEN_LOW),       # (A, H_low)
        _spend(cat_puzzle(ASSET_B, P2), parent=b"\x05" * 32),           # (B) again
    ]
    assert block_wrappers(spends) == [
        Wrapper(ASSET), Wrapper(ASSET, HIDDEN_LOW), Wrapper(ASSET, HIDDEN), Wrapper(ASSET_B),
    ]
    assert block_wrappers(spends[:3]) == [Wrapper(ASSET), Wrapper(ASSET, HIDDEN), Wrapper(ASSET_B)]


def test_block_wrappers_of_a_block_without_cat_spends_is_empty():
    from groups import block_wrappers

    spends, _ = _mixed_block()
    assert block_wrappers(spends) == []
    assert block_wrappers([]) == []


# =====================================================================
# ScanBlock: all additions, every wrapper
# =====================================================================

def test_scan_block_of_an_xch_only_block_is_the_scan_without_wrappers():
    """With no CAT spend the wrapper list is empty, and ScanBlock gives
    exactly the detections of the XCH-only scan, detection for detection."""
    spends, _ = _mixed_block()
    additions = created_coins(spends)
    labels = build_label_map(SCAN_SK)

    expected, seen = [], set()
    for group in scanner.form_spend_groups(spends):
        coin_ids = [bytes(cs.coin.name()) for cs, _ in group]
        pk_sum = shared.aggregate_sender_pks([pk for _, pk in group])
        for d in scan_for_silent_payment(SCAN_SK, SPEND_PK, pk_sum, coin_ids, additions, [], labels):
            if d["coin_id"] not in seen:
                seen.add(d["coin_id"])
                expected.append({**d, "group_coin_ids": coin_ids})

    detected = scanner.scan_block(SCAN_SK, SPEND_PK, spends, additions)
    assert detected == expected
    assert sorted(d["coin"].amount for d in detected) == [111, 222, 333]
    assert all(d["wrapper"] is None for d in detected)


def test_all_additions_scope_finds_a_payment_created_outside_the_group():
    """Output Matching Scope: a payment derived from a group's coin but
    created by a spend that is neither eligible nor in the group (as a
    settlement coin creates an offer's payment) is found."""
    coin_a = sender_coin(0, 0xD1)
    (out,) = derive_silent_payment_outputs([SYNTHETIC_SKS[0]], [bytes(coin_a.name())], [RECIPIENT])
    spends = [
        standard_spend(coin_a, WALLET_SKS[0], [[51, b"\x97" * 32, 5]]),
        conditions_puzzle_spend(b"\xc7" * 32, 7, [[51, out["puzzle_hash"], 7]]),
    ]
    additions = created_coins(spends)

    (d,) = scanner.scan_block(SCAN_SK, SPEND_PK, spends, additions)
    assert d["puzzle_hash"] == out["puzzle_hash"] and d["k"] == 0 and d["wrapper"] is None
    assert d["coin"].parent_coin_info == spends[1].coin.name()
    assert d["group_coin_ids"] == [bytes(coin_a.name())]


def test_scan_block_finds_a_cat_output_under_the_block_wrapper_list():
    """A coin wrap(W, p) is found when W is in the block's wrapper list, and
    the detection records W; puzzle_hash stays the bare one-time hash."""
    coin_a = sender_coin(0, 0xD2)
    (out,) = derive_silent_payment_outputs([SYNTHETIC_SKS[0]], [bytes(coin_a.name())], [RECIPIENT])
    settlement = _settlement_cat_spend(ASSET)
    spends = [standard_spend(coin_a, WALLET_SKS[0], [[51, b"\x96" * 32, 5]]), settlement]
    cat_output = Coin(settlement.coin.name(), Wrapper(ASSET).wrap(out["puzzle_hash"]), 40)
    additions = [Coin(coin_a.name(), b"\x96" * 32, 5), cat_output]

    (d,) = scanner.scan_block(SCAN_SK, SPEND_PK, spends, additions)
    assert d["coin"] == cat_output and d["wrapper"] == Wrapper(ASSET)
    assert d["puzzle_hash"] == out["puzzle_hash"]
    assert not any(isinstance(v, PrivateKey) for v in d.values())


def test_two_coins_with_one_puzzle_hash_bare_and_wrapped_are_both_reported():
    """Outputs Sharing a Puzzle Hash across assets: a bare coin and a wrapped
    coin for one one-time puzzle hash are both recorded at the same k."""
    coin_a = sender_coin(0, 0xD3)
    (out,) = derive_silent_payment_outputs([SYNTHETIC_SKS[0]], [bytes(coin_a.name())], [RECIPIENT])
    p = out["puzzle_hash"]
    settlement = _settlement_cat_spend(ASSET)
    spends = [standard_spend(coin_a, WALLET_SKS[0], [[51, p, 1]]), settlement]
    bare = Coin(coin_a.name(), p, 1)
    wrapped = Coin(settlement.coin.name(), Wrapper(ASSET).wrap(p), 2)

    detected = scanner.scan_block(SCAN_SK, SPEND_PK, spends, [bare, wrapped])
    assert {(d["coin"], d["wrapper"]) for d in detected} == {(bare, None), (wrapped, Wrapper(ASSET))}
    assert {d["k"] for d in detected} == {0}
    assert {d["puzzle_hash"] for d in detected} == {p}


def test_process_block_reports_the_wrapper(monkeypatch):
    coin_a = sender_coin(0, 0xD4)
    out0, out1 = derive_silent_payment_outputs([SYNTHETIC_SKS[0]], [bytes(coin_a.name())], [RECIPIENT] * 2)
    settlement = _settlement_cat_spend(ASSET)
    spends = [standard_spend(coin_a, WALLET_SKS[0], [[51, out0["puzzle_hash"], 3]]), settlement]
    additions = [
        Coin(coin_a.name(), out0["puzzle_hash"], 3),
        Coin(settlement.coin.name(), Wrapper(ASSET).wrap(out1["puzzle_hash"]), 4),
    ]
    monkeypatch.setattr(scanner, "fetch_block", lambda height: (spends, additions))

    results = scanner.process_block(9, SCAN_SK, SPEND_PK)
    by_k = {r["k"]: r for r in results}
    assert by_k[0]["wrapper"] is None
    assert by_k[1]["wrapper"] == {"asset_id": ASSET.hex(), "hidden_puzzle_hash": None}
    assert by_k[1]["puzzle_hash"] == out1["puzzle_hash"].hex()


# =====================================================================
# Tweak points with a wrapper list
# =====================================================================

@pytest.mark.parametrize("bad_point", [
    IDENTITY, NOT_ON_CURVE, NOT_IN_SUBGROUP, bytes(48), bytes(47),
], ids=["identity", "not_on_curve", "not_in_subgroup", "bad_encoding", "short"])
def test_block_tweak_point_scan_skips_an_invalid_point(bad_point, monkeypatch):
    """Tweak Points: "MUST skip any tweak point that fails this check". The
    bad point is never multiplied, and a valid point in the same list is
    still scanned."""
    spends, _ = _mixed_block()
    additions = created_coins(spends)
    good = [bytes(t) for t in scanner.block_tweak_points(spends)]

    multiply = shared.scalar_mult_g1

    def only_valid_points(scalar, point):
        assert bytes(point) in good, "an unvalidated point reached scalar multiplication"
        return multiply(scalar, point)

    monkeypatch.setattr(shared, "scalar_mult_g1", only_valid_points)
    detected = scanner.scan_block_tweak_points(SCAN_SK, SPEND_PK, [bad_point, *good], additions, [])
    assert sorted(d["coin"].amount for d in detected) == [111, 222, 333]
    assert scanner.scan_block_tweak_points(SCAN_SK, SPEND_PK, [bad_point], additions, []) == []
    with pytest.raises(ValueError):
        scan_tweak_point(SCAN_SK, SPEND_PK, bad_point, additions)


def test_block_tweak_point_scan_uses_the_wrapper_list():
    coin_a = sender_coin(0, 0xD5)
    (out,) = derive_silent_payment_outputs([SYNTHETIC_SKS[0]], [bytes(coin_a.name())], [RECIPIENT])
    spends = [standard_spend(coin_a, WALLET_SKS[0], [[51, b"\x95" * 32, 5]])]
    cat_output = Coin(b"\x5e" * 32, Wrapper(ASSET, HIDDEN).wrap(out["puzzle_hash"]), 12)
    additions = [Coin(coin_a.name(), b"\x95" * 32, 5), cat_output]
    tweak_points = [bytes(t) for t in scanner.block_tweak_points(spends)]

    assert scanner.scan_block_tweak_points(SCAN_SK, SPEND_PK, tweak_points, additions) == []
    (d,) = scanner.scan_block_tweak_points(
        SCAN_SK, SPEND_PK, tweak_points, additions, [Wrapper(ASSET), Wrapper(ASSET, HIDDEN)]
    )
    assert d["coin"] == cat_output and d["wrapper"] == Wrapper(ASSET, HIDDEN) and d["k"] == 0


# =====================================================================
# Module boundaries
# =====================================================================

def test_library_modules_import_neither_chia_blockchain_nor_the_wallet_sdk():
    pattern = re.compile(r"^\s*(import|from)\s+(chia|chia_wallet_sdk)(\.|\s)", re.MULTILINE)
    offenders = [p.name for p in sorted(PURE_PYTHON.glob("*.py")) if pattern.search(p.read_text())]
    assert offenders == []


def test_groups_does_not_import_scanner():
    source = (PURE_PYTHON / "groups.py").read_text()
    assert not re.search(r"^\s*(from|import)\s+scanner\b", source, re.MULTILINE)
