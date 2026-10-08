"""The layer helpers against real puzzles, and against chia-blockchain's own constructors."""

from chia.wallet.cat_wallet.cat_utils import CAT_MOD as CHIA_CAT_MOD, construct_cat_puzzle
from chia.wallet.vc_wallet.vc_drivers import create_revocation_layer
from chia.types.blockchain_format.program import Program as ChiaProgram
from chia_rs import CoinSpend, Coin, Program

from layers import (
    CAT_MOD_HASH, SETTLEMENT_MOD, SETTLEMENT_PAYMENTS_HASH, Wrapper, cat_puzzle, cat_puzzle_hash,
    coin_wrapper, eligible_spend, revocation_puzzle, revocation_puzzle_hash, sexp,
)
from shared import calculate_synthetic_public_key, puzzle_for_pk

from .harness import asset_id, key

ASSET = asset_id(1)
HIDDEN = bytes([7]) * 32
P2 = puzzle_for_pk(key(1).get_g1())
P2_HASH = bytes(P2.get_tree_hash())


def test_cat_puzzle_matches_chia_wallet():
    ours = cat_puzzle(ASSET, P2)
    theirs = construct_cat_puzzle(CHIA_CAT_MOD, ASSET, ChiaProgram.from_bytes(bytes(P2)))
    assert bytes(ours.get_tree_hash()) == bytes(theirs.get_tree_hash())
    assert cat_puzzle_hash(ASSET, P2_HASH) == bytes(theirs.get_tree_hash())
    assert CAT_MOD_HASH.hex() == "37bef360ee858133b69d595a906dc45d01af50379dad515eb9518abb7c1d2a7a"
    assert SETTLEMENT_PAYMENTS_HASH.hex() == "cfbfdeed5c4ca2de3d0bf520b9cb4bb7743a359bd2e6a188d19ce7dffc21d3e7"


def test_revocation_puzzle_matches_chia_wallet():
    ours = revocation_puzzle(HIDDEN, P2_HASH)
    theirs = create_revocation_layer(HIDDEN, P2_HASH)
    assert bytes(ours.get_tree_hash()) == bytes(theirs.get_tree_hash())
    assert revocation_puzzle_hash(HIDDEN, P2_HASH) == bytes(theirs.get_tree_hash())


def test_wrapper_hashes():
    assert Wrapper(ASSET).wrap(P2_HASH) == bytes(cat_puzzle(ASSET, P2).get_tree_hash())
    revocable = Wrapper(ASSET, HIDDEN)
    assert revocable.wrap(P2_HASH) == bytes(cat_puzzle(ASSET, revocation_puzzle(HIDDEN, P2_HASH)).get_tree_hash())


def _spend(puzzle: Program, solution=None) -> CoinSpend:
    coin = Coin(bytes(32), puzzle.get_tree_hash(), 1)
    return CoinSpend(coin, puzzle, sexp(solution if solution is not None else []))


def test_eligible_spend():
    synthetic = calculate_synthetic_public_key(key(1).get_g1())

    assert eligible_spend(_spend(P2)) == (synthetic, None)

    assert eligible_spend(_spend(cat_puzzle(ASSET, P2))) == (synthetic, Wrapper(ASSET))

    layer = revocation_puzzle(HIDDEN, P2_HASH)
    holder_path = [[[], P2, []]]  # CAT solution: (inner_solution ...); inner: (hidden puzzle solution)
    assert eligible_spend(_spend(cat_puzzle(ASSET, layer), holder_path)) == (synthetic, Wrapper(ASSET, HIDDEN))

    # the issuer's hidden path is not the holder's spend
    assert eligible_spend(_spend(cat_puzzle(ASSET, layer), [[1, P2, []]])) is None
    # a revealed puzzle that is not the one the layer commits to
    other = puzzle_for_pk(key(2).get_g1())
    assert eligible_spend(_spend(cat_puzzle(ASSET, layer), [[[], other, []]])) is None
    # a CAT around something else (an offer's settlement coin) is not eligible, but has a wrapper
    settlement = _spend(cat_puzzle(ASSET, SETTLEMENT_MOD))
    assert eligible_spend(settlement) is None and coin_wrapper(settlement) == Wrapper(ASSET)
    # a CAT inside a CAT is not eligible
    assert eligible_spend(_spend(cat_puzzle(ASSET, cat_puzzle(ASSET, P2)))) is None
