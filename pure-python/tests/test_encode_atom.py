"""The CLVM atom serializer at every size prefix, and the block path on a large atom.

An atom of 8,192 bytes or more is valid on chain. The reference re-serializes
CLVM trees of its own (layers.node_bytes, for the module of every curried
puzzle, the inner puzzle of a cat_v2 and the revealed puzzle of a revocable
CAT), so shared._encode_atom must produce the serialization chia_rs produces
at every size prefix the format allows, or one valid spend stops the block
path of the scanner.

Nothing here imports chia-blockchain; spends are built in memory and never run.
"""

from chia_rs import Coin, CoinSpend, Program

import groups
import layers
import scanner
from layers import Wrapper, cat_puzzle, coin_wrapper, eligible_spend, revocation_puzzle, sexp
from shared import _encode_atom
from tests.test_cats import ASSET, HIDDEN, P2, SYNTHETIC_PK


def _spend(puzzle: Program, solution=None, parent: bytes = bytes(32)) -> CoinSpend:
    coin = Coin(parent, puzzle.get_tree_hash(), 1)
    return CoinSpend(coin, puzzle, sexp(solution if solution is not None else []))


def test_encode_atom_matches_chia_rs_at_every_size_prefix():
    """Sizes around each boundary of the one- to four-byte size prefixes, and
    the one-byte atoms that are their own serialization or not."""
    for size in (0, 1, 0x3F, 0x40, 0x1FFF, 0x2000, 9_000, 0xFFFFF, 0x100000, 0x100005):
        atom = b"\xab" * size
        assert _encode_atom(atom) == bytes(Program.to(atom)), size
    for atom in (b"\x00", b"\x7f", b"\x80", b"\xff"):
        assert _encode_atom(atom) == bytes(Program.to(atom)), atom.hex()
    # the re-serialization of a tree holding large atoms round-trips
    tree = Program.to([b"\xcd" * 9_000, [1, b"\xef" * 0x100000]])
    assert layers.node_bytes(layers.root_node(tree)) == bytes(tree)


def test_atom_of_8_kib_or_more_does_not_stop_the_block_path():
    """The matchers re-serialize the module of every curried puzzle, the inner
    puzzle of a cat_v2 and the revealed puzzle of a revocable CAT; none of them
    may raise on a 9,000-byte atom, and each spend gets its normal result."""
    big = b"\x5a" * 9_000
    # (r (q BIG)): returns nil, so a spend of it makes no condition
    nil_with_big = Program.to([6, [1, big]])
    # (c (q 51 PAYEE 1000) (r (q BIG))): pays 1000 to PAYEE, with BIG in the puzzle
    payee = b"\x46" * 32
    pays_with_big = Program.to([4, (1, [51, payee, 1000]), [6, [1, big]]])

    # 1. the module of a non-CAT curried puzzle: not a CAT, not eligible
    curried = _spend(layers.curry_program(nil_with_big, b"\x01"), parent=b"\x06" * 32)
    assert coin_wrapper(curried) is None
    assert eligible_spend(curried) is None

    # 2. a cat_v2 inner puzzle: in the wrapper list, not eligible
    cat = _spend(cat_puzzle(ASSET, pays_with_big), parent=b"\x07" * 32)
    assert coin_wrapper(cat) == Wrapper(ASSET, None)
    assert eligible_spend(cat) is None

    # 3. the revealed puzzle of a revocable CAT's solution, on the holder's path
    layer = revocation_puzzle(HIDDEN, bytes(pays_with_big.get_tree_hash()))
    revocable = _spend(cat_puzzle(ASSET, layer), [[[], pays_with_big, []]], parent=b"\x08" * 32)
    assert coin_wrapper(revocable) == Wrapper(ASSET, HIDDEN)
    assert eligible_spend(revocable) is None

    # all three in one block, beside an eligible standard spend that is still found
    standard = _spend(P2, parent=b"\x09" * 32)
    eligible = scanner.find_eligible_spends([curried, cat, revocable, standard])
    assert [(coin_spend, pk) for coin_spend, pk in eligible] == [(standard, SYNTHETIC_PK)]
    assert groups.block_wrappers([curried, cat, revocable, standard]) == [Wrapper(ASSET, None), Wrapper(ASSET, HIDDEN)]
