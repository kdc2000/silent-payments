"""The Extension to CATs of CHIP-0057: wrappers and eligible CAT spends.

Implements these sections of the CHIP's "Extension to CATs":

- "Wrappers": a CAT coin held in the standard puzzle has a wrapper W =
  (asset_id, hidden_ph), the layers around its standard puzzle. XCH has no
  wrapper (W = none). wrap(W, h) is the puzzle hash of a coin with wrapper W
  whose inner standard puzzle has tree hash h (wrap_puzzle_hash).
- "Eligible CAT Spends": the procedure eligible_spend, which returns the pair
  (A, W) of a spend's key and its wrapper, or None. A spend is eligible when
  its puzzle is the standard puzzle, either bare, inside cat_v2, or inside
  cat_v2 and the revocation layer of CHIP-0038 spent on the holder's path:

      standard puzzle                                (XCH)
      cat_v2 -> standard puzzle                      (CAT)
      cat_v2 -> revocation layer -> standard puzzle  (revocable CAT, CHIP-0038)

- "Wrapper List of a Block": coin_wrapper gives the wrapper of any exact
  cat_v2 spend, whatever its innermost puzzle, and sort_wrappers puts the
  distinct wrappers of a block in the CHIP's total order.
- "Payments through Settlement Coins": the settlement puzzle's tree hash
  SETTLEMENT_PAYMENTS_HASH.

The module hashes CAT_MOD_HASH, REVOCATION_MOD_HASH and
SETTLEMENT_PAYMENTS_HASH are computed from chia_puzzles_py and equal the
values the CHIP lists.

This module may import shared; shared never imports it (the scan in shared
calls W.wrap(h) on the wrappers it is given). It depends only on chia_rs,
chia_puzzles_py and shared.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from chia_rs import CoinSpend, G1Element, Program
from chia_puzzles_py.programs import CAT_PUZZLE, REVOCATION_LAYER, SETTLEMENT_PAYMENT

from shared import _encode_atom, extract_synthetic_pk

MAX_COST = 11_000_000_000

CAT_MOD = Program.from_bytes(CAT_PUZZLE)
CAT_MOD_HASH = bytes(CAT_MOD.get_tree_hash())
REVOCATION_MOD = Program.from_bytes(REVOCATION_LAYER)
REVOCATION_MOD_HASH = bytes(REVOCATION_MOD.get_tree_hash())
SETTLEMENT_MOD = Program.from_bytes(SETTLEMENT_PAYMENT)
SETTLEMENT_PAYMENTS_HASH = bytes(SETTLEMENT_MOD.get_tree_hash())


# --- CLVM helpers ---

def node_bytes(node) -> bytes:
    """Serialize a chia_rs LazyNode (iteratively; puzzles are deep lists)."""
    out = []
    stack = [node]
    while stack:
        n = stack.pop()
        pair = n.pair
        if pair is None:
            out.append(_encode_atom(bytes(n.atom)))
        else:
            out.append(b"\xff")
            stack.append(pair[1])
            stack.append(pair[0])
    return b"".join(out)


def node_program(node) -> Program:
    return Program.from_bytes_unchecked(node_bytes(node))


def root_node(program: Program):
    """The tree of a Program as a LazyNode (running the path 1 returns the argument)."""
    _, node = Program.from_bytes(b"\x01").run_rust(MAX_COST, 0, program)
    return node


def list_items(node) -> list:
    """The elements of a proper or improper list node (the tail is dropped)."""
    items = []
    while node.pair is not None:
        first, node = node.pair
        items.append(first)
    return items


def uncurry(puzzle: Program) -> tuple[Program, list] | None:
    """Split a curried puzzle into its module and its curried arguments (as nodes)."""
    try:
        mod_node, args_node = puzzle.uncurry_rust()
    except Exception:
        return None
    return node_program(mod_node), list_items(args_node)


def curry_program(mod: Program, *args: "bytes | Program") -> Program:
    """Curry atoms (bytes) and trees (Program) into `mod`.

    Builds (2 (1 . MOD) (4 (1 . arg_1) (4 (1 . arg_2) ... 1))), the form the
    Chia wallet produces.
    """
    args_clvm = b"\x01"
    for arg in reversed(args):
        encoded = bytes(arg) if isinstance(arg, Program) else _encode_atom(arg)
        args_clvm = b"\xff\x04\xff\xff\x01" + encoded + b"\xff" + args_clvm + b"\x80"
    return Program.from_bytes_unchecked(b"\xff\x02\xff\xff\x01" + bytes(mod) + b"\xff" + args_clvm + b"\x80")


def int_atom(value: int) -> bytes:
    """A CLVM integer: minimal big-endian two's complement, zero being the empty atom.

    The length is that of the magnitude bits plus a sign bit: for a negative
    value the magnitude is ~value (-value - 1), so -128 is 80 and -129 is ff7f,
    as chia_rs encodes them.
    """
    if value == 0:
        return b""
    magnitude = value if value > 0 else ~value
    return value.to_bytes((magnitude.bit_length() + 8) // 8, "big", signed=True)


def sexp_bytes(obj) -> bytes:
    """Serialize a nested Python value as CLVM.

    int and bytes are atoms, a list is a proper list, a 2-tuple is a cons
    pair, and a Program is embedded as the tree it is. (chia_rs's Program.to
    would turn a nested Program into an atom holding its serialization.)
    """
    if isinstance(obj, Program):
        return bytes(obj)
    if isinstance(obj, bool):
        return _encode_atom(b"\x01" if obj else b"")
    if isinstance(obj, int):
        return _encode_atom(int_atom(obj))
    if isinstance(obj, (bytes, bytearray)):
        return _encode_atom(bytes(obj))
    if isinstance(obj, tuple):
        if len(obj) != 2:
            raise ValueError("a tuple is a cons pair of two items")
        return b"\xff" + sexp_bytes(obj[0]) + sexp_bytes(obj[1])
    if isinstance(obj, list):
        return b"".join(b"\xff" + sexp_bytes(item) for item in obj) + b"\x80"
    raise TypeError(f"cannot serialize {type(obj).__name__} as CLVM")


def sexp(obj) -> Program:
    return Program.from_bytes_unchecked(sexp_bytes(obj))


def atom_hash(atom: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + atom).digest()


def pair_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x02" + left + right).digest()


_NIL, _ONE, _OP_A, _OP_C = atom_hash(b""), atom_hash(b"\x01"), atom_hash(b"\x02"), atom_hash(b"\x04")


def curry_tree_hash(mod_hash: bytes, *arg_hashes: bytes) -> bytes:
    """Tree hash of `mod` curried with arguments, from the tree hashes alone."""
    tree = _ONE
    for arg_hash in reversed(arg_hashes):
        tree = pair_hash(_OP_C, pair_hash(pair_hash(_ONE, arg_hash), pair_hash(tree, _NIL)))
    return pair_hash(_OP_A, pair_hash(pair_hash(_ONE, mod_hash), pair_hash(tree, _NIL)))


# --- Layers ---

def cat_puzzle(asset_id: bytes, inner_puzzle: Program) -> Program:
    """cat_v2 curried with (CAT_MOD_HASH, asset_id, inner puzzle)."""
    return curry_program(CAT_MOD, CAT_MOD_HASH, asset_id, inner_puzzle)


def cat_puzzle_hash(asset_id: bytes, inner_puzzle_hash: bytes) -> bytes:
    """Tree hash of cat_puzzle(asset_id, inner) from the inner puzzle's tree hash alone."""
    return curry_tree_hash(CAT_MOD_HASH, atom_hash(CAT_MOD_HASH), atom_hash(asset_id), inner_puzzle_hash)


def revocation_puzzle(hidden_puzzle_hash: bytes, inner_puzzle_hash: bytes) -> Program:
    """The revocation layer curried with (REVOCATION_MOD_HASH, hidden_ph, inner_ph), all atoms."""
    return curry_program(REVOCATION_MOD, REVOCATION_MOD_HASH, hidden_puzzle_hash, inner_puzzle_hash)


def revocation_puzzle_hash(hidden_puzzle_hash: bytes, inner_puzzle_hash: bytes) -> bytes:
    """Tree hash of revocation_puzzle(hidden_ph, inner_ph)."""
    return curry_tree_hash(
        REVOCATION_MOD_HASH,
        atom_hash(REVOCATION_MOD_HASH), atom_hash(hidden_puzzle_hash), atom_hash(inner_puzzle_hash),
    )


@dataclass(frozen=True)
class Wrapper:
    """A wrapper W = (asset_id, hidden_ph) ("Wrappers").

    The layers around the standard puzzle of a CAT coin: asset_id is the
    32-byte asset ID of the CAT in the cat_v2 layer, and hidden_puzzle_hash
    is, for a revocable CAT, the 32-byte hidden puzzle hash of the CHIP-0038
    revocation layer, or None otherwise. An XCH coin has no wrapper (None).

    Two wrappers are equal when both fields are equal as bytes, and None
    equals only None. Wrappers have no ordering: the order of a block's
    wrapper list is the CHIP's, given by sort_wrappers.
    """

    asset_id: bytes
    hidden_puzzle_hash: bytes | None = None  # set for a revocable CAT

    def inner_puzzle_hash(self, p2_puzzle_hash: bytes) -> bytes:
        """h' of wrap(W, h): the tree hash of the cat_v2 layer's inner puzzle.

        h itself without a hidden puzzle hash, else the tree hash of the
        revocation layer curried with (REVOCATION_MOD_HASH, hidden_ph, h).
        """
        if self.hidden_puzzle_hash is None:
            return p2_puzzle_hash
        return revocation_puzzle_hash(self.hidden_puzzle_hash, p2_puzzle_hash)

    def wrap(self, p2_puzzle_hash: bytes) -> bytes:
        """wrap(W, h): the coin puzzle hash for an inner standard puzzle hash h."""
        return cat_puzzle_hash(self.asset_id, self.inner_puzzle_hash(p2_puzzle_hash))


def wrap_puzzle_hash(wrapper: Wrapper | None, p2_puzzle_hash: bytes) -> bytes:
    """wrap(W, h) ("Wrappers"): h itself for W = none, else W.wrap(h)."""
    return p2_puzzle_hash if wrapper is None else wrapper.wrap(p2_puzzle_hash)


def sort_wrappers(wrappers) -> list[Wrapper]:
    """The distinct wrappers of `wrappers` (None dropped) in the CHIP's order.

    "Wrapper List of a Block": "The list is given in a fixed, total order: by
    *asset_id* as bytes, and for one asset ID the wrapper without a hidden
    puzzle hash first, then by *hidden_ph* as bytes."
    """
    distinct = {w for w in wrappers if w is not None}
    return sorted(
        distinct,
        key=lambda w: (w.asset_id, w.hidden_puzzle_hash is not None, w.hidden_puzzle_hash or b""),
    )


# --- Recognising layers in a coin spend ---

def _match_cat(puzzle: Program) -> tuple[bytes, Program] | None:
    """(asset_id, inner puzzle) when `puzzle` is exactly cat_v2.

    Its uncurried module has tree hash CAT_MOD_HASH; it has exactly three
    curried arguments, the first equal to CAT_MOD_HASH, the second a 32-byte
    atom asset_id and the third a puzzle inner; and its tree hash equals
    wrap((asset_id, none), tree_hash(inner)).
    """
    parts = uncurry(puzzle)
    if parts is None:
        return None
    mod, args = parts
    if bytes(mod.get_tree_hash()) != CAT_MOD_HASH or len(args) != 3:
        return None
    if args[0].atom is None or bytes(args[0].atom) != CAT_MOD_HASH:
        return None
    if args[1].atom is None or len(args[1].atom) != 32:
        return None
    asset_id = bytes(args[1].atom)
    inner = node_program(args[2])
    # The whole puzzle must be the known module with exactly these arguments.
    if cat_puzzle_hash(asset_id, bytes(inner.get_tree_hash())) != bytes(puzzle.get_tree_hash()):
        return None
    return asset_id, inner


def _match_revocation(puzzle: Program) -> tuple[bytes, bytes] | None:
    """(hidden_ph, inner_ph) when `puzzle` is exactly the revocation layer.

    Its uncurried module has tree hash REVOCATION_MOD_HASH; it has exactly
    three curried arguments, each a 32-byte atom, the first equal to
    REVOCATION_MOD_HASH; and its tree hash equals the tree hash of the
    revocation layer curried with those three atoms.
    """
    parts = uncurry(puzzle)
    if parts is None:
        return None
    mod, args = parts
    if bytes(mod.get_tree_hash()) != REVOCATION_MOD_HASH or len(args) != 3:
        return None
    if any(a.atom is None or len(a.atom) != 32 for a in args):
        return None
    if bytes(args[0].atom) != REVOCATION_MOD_HASH:
        return None
    hidden, inner = bytes(args[1].atom), bytes(args[2].atom)
    if revocation_puzzle_hash(hidden, inner) != bytes(puzzle.get_tree_hash()):
        return None
    return hidden, inner


def coin_wrapper(coin_spend: CoinSpend) -> Wrapper | None:
    """The wrapper a CAT coin spend adds to its block's wrapper list, or None.

    "Wrapper List of a Block": every coin spend whose puzzle reveal is
    exactly cat_v2, as matched in eligible_spend, adds its wrapper, whatever
    its innermost puzzle (a settlement coin, a revocable CAT spent through the
    issuer's hidden path and any other CAT spend that is not eligible all
    count). The wrapper is (asset_id, hidden_ph) when the cat_v2 inner puzzle
    is exactly the revocation layer, and (asset_id, none) otherwise.
    """
    cat = _match_cat(coin_spend.puzzle_reveal)
    if cat is None:
        return None
    asset_id, inner = cat
    revocation = _match_revocation(inner)
    return Wrapper(asset_id, revocation[0] if revocation else None)


@dataclass(frozen=True)
class Eligible:
    """An eligible spend: the coin spend, its key A and its wrapper W."""

    coin_spend: CoinSpend
    pk: G1Element
    wrapper: Wrapper | None

    @property
    def coin_id(self) -> bytes:
        return bytes(self.coin_spend.coin.name())


def eligible_spend(coin_spend: CoinSpend) -> tuple[G1Element, Wrapper | None] | None:
    """Procedure eligible_spend (Eligible CAT Spends), which replaces the
    procedure of Recognizing an Eligible Spend.

    Returns the pair (A, W) of the spend's key and its wrapper, or None. A is
    the synthetic public key of the standard puzzle; W is None for XCH. The
    steps are the CHIP's, in its order:

    1. The puzzle reveal is the standard puzzle: (its key, None).
    2. Unless the puzzle reveal is exactly cat_v2 (module hash, three curried
       arguments, whole-layer tree hash): None.
    3. The CAT's inner puzzle is the standard puzzle: (its key, (asset_id, none)).
    4. Unless the inner puzzle is exactly the revocation layer: None.
    5. hidden_ph and inner_ph are its second and third curried arguments.
    6. hidden_flag and revealed are the first two elements of the CAT layer's
       inner solution (the first element of the solution); another shape: None.
    7. hidden_flag is not nil (the issuer's hidden path): None.
    8. tree_hash(revealed) != inner_ph: None.
    9. revealed is the standard puzzle: (its key, (asset_id, hidden_ph)).
    10. Otherwise None.
    """
    puzzle = coin_spend.puzzle_reveal
    pk = extract_synthetic_pk(puzzle)
    if pk is not None:
        return pk, None

    cat = _match_cat(puzzle)
    if cat is None:
        return None
    asset_id, inner = cat
    pk = extract_synthetic_pk(inner)
    if pk is not None:
        return pk, Wrapper(asset_id)

    revocation = _match_revocation(inner)
    if revocation is None:
        return None
    hidden_puzzle_hash, inner_puzzle_hash = revocation
    try:
        # CAT solution: (inner_solution ...); revocation solution: (hidden_flag revealed solution)
        inner_solution = list_items(root_node(coin_spend.solution))[0]
        hidden_flag, revealed = list_items(inner_solution)[:2]
    except Exception:
        return None
    if hidden_flag.atom is None or len(hidden_flag.atom) != 0:
        return None  # the issuer's hidden path is not the holder's spend
    revealed_puzzle = node_program(revealed)
    if bytes(revealed_puzzle.get_tree_hash()) != inner_puzzle_hash:
        return None
    pk = extract_synthetic_pk(revealed_puzzle)
    if pk is None:
        return None
    return pk, Wrapper(asset_id, hidden_puzzle_hash)
