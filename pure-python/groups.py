"""Spend groups across assets, the wrapper list of a block, and the outputs of a group.

Implements these parts of CHIP-0057's "Extension to CATs" and "Payments
through Settlement Coins":

- "Spend Groups across Assets": SpendGroup, a view of a spend group whose
  members are the eligible spends (layers.Eligible) of every asset, with the
  group's coin IDs, key sum (one term per coin), tweak point and wrappers.
  The grouping itself is scanner.form_spend_groups; scanner.spend_groups
  gives the same groups as SpendGroup values. This module does not group.
- "Wrapper List of a Block": block_wrappers.
- The conditions a spend outputs (its full puzzle reveal run with its
  solution, as consensus does) and the coins it creates: conditions and
  children, which a local check (check.py) and a light-wallet server use.
- group_outputs: the outputs of a group for light-wallet cut-through
  (Appendix A).

Dependency direction: shared <- layers <- groups <- scanner, send_payment.
This module never imports scanner.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from chia_rs import Coin, CoinSpend, G1Element

from layers import MAX_COST, Eligible, Wrapper, coin_wrapper, list_items, sort_wrappers
from shared import aggregate_sender_pks, compute_tweak_point

# Condition codes as consensus parses them: one-byte atoms.
CREATE_COIN = b"\x33"                 # 51
CREATE_PUZZLE_ANNOUNCEMENT = b"\x3e"  # 62
ASSERT_PUZZLE_ANNOUNCEMENT = b"\x3f"  # 63


def conditions(coin_spend: CoinSpend) -> list[tuple[bytes, list[bytes | None]]]:
    """The conditions a spend outputs: (opcode, arguments), a non-atom argument being None.

    The whole puzzle reveal is run with the solution, so for a CAT these are
    the conditions consensus sees (CREATE_COIN puzzle hashes already wrapped
    by the CAT layer, and by the revocation layer for a revocable CAT). A
    spend whose puzzle fails outputs no conditions: [].
    """
    try:
        _, output = coin_spend.puzzle_reveal.run_rust(MAX_COST, 0, coin_spend.solution)
    except Exception:
        return []
    result = []
    for cond in list_items(output):
        if cond.pair is None:
            continue
        op, args = cond.pair
        if op.atom is None:
            continue
        result.append((bytes(op.atom), [None if a.atom is None else bytes(a.atom) for a in list_items(args)]))
    return result


def _amount(atom: bytes) -> int:
    """A CLVM integer atom as a Python int (big-endian two's complement)."""
    return int.from_bytes(atom, "big", signed=True)


def children(coin_spend: CoinSpend) -> list[Coin]:
    """The coins a spend creates: one per CREATE_COIN with a 32-byte puzzle hash
    and a non-negative amount, in the order the spend outputs them."""
    parent = coin_spend.coin.name()
    coins = []
    for op, args in conditions(coin_spend):
        if op != CREATE_COIN or len(args) < 2:
            continue
        puzzle_hash, amount_atom = args[0], args[1]
        if puzzle_hash is None or len(puzzle_hash) != 32 or amount_atom is None:
            continue
        amount = _amount(amount_atom)
        if amount >= 0:
            coins.append(Coin(parent, puzzle_hash, amount))
    return coins


@dataclass(frozen=True)
class SpendGroup:
    """A spend group ("Spend Groups across Assets"): its eligible spends of every asset.

    members are layers.Eligible values (coin spend, key A, wrapper W), in the
    order of the block's eligible spends.
    """

    members: tuple[Eligible, ...]

    @property
    def coin_ids(self) -> list[bytes]:
        return [m.coin_id for m in self.members]

    @property
    def pk_sum(self) -> G1Element:
        """A_sum: the sum of the members' keys, one term per coin."""
        return aggregate_sender_pks([m.pk for m in self.members])

    @property
    def tweak_point(self) -> G1Element | None:
        """T = input_hash * A_sum, or None for a group that has none (zero key sum, zero input_hash)."""
        return compute_tweak_point(self.coin_ids, self.pk_sum)

    @property
    def wrappers(self) -> set[Wrapper]:
        """The wrappers of the group's CAT coins (XCH coins have none)."""
        return {m.wrapper for m in self.members if m.wrapper is not None}


def block_wrappers(coin_spends: list[CoinSpend]) -> list[Wrapper]:
    """The wrapper list of a block ("Wrapper List of a Block").

    The distinct wrappers of every CAT coin spent in the block, whatever its
    innermost puzzle: every coin spend whose puzzle reveal is exactly cat_v2
    adds its wrapper (layers.coin_wrapper), so a settlement coin of an offer,
    a revocable CAT spent through the issuer's hidden path and any other CAT
    spend that is not eligible all count.

    "The list is given in a fixed, total order: by *asset_id* as bytes, and
    for one asset ID the wrapper without a hidden puzzle hash first, then by
    *hidden_ph* as bytes." (layers.sort_wrappers). A block with no CAT spend
    has an empty list. A scanner tests every candidate bare and under every
    wrapper of this list; a light-wallet server sends it with the block's
    tweak points.
    """
    return sort_wrappers(coin_wrapper(coin_spend) for coin_spend in coin_spends)


def group_outputs(group: SpendGroup, coin_spends: list[CoinSpend]) -> list[Coin]:
    """The coins that count as a group's outputs for light-wallet cut-through.

    The children of the group's coins, plus the children of every spend of
    the block whose puzzle announcement (SHA256(puzzle_hash || message)) a
    coin of the group asserts with ASSERT_PUZZLE_ANNOUNCEMENT, leaving out
    the group's own spends. When several spends make the same announcement
    (two settlement coins paying the same notarized payment, for example),
    all of them count: anyone can fund such a coin, so keeping only one
    would let a third party push the party's real payment out of the set. The second part ties an offer's payment to the party
    that asked for it: the payment is created by a settlement coin, and a
    coin of the party's group asserts the settlement coin's puzzle
    announcement (Payments through Settlement Coins). Coin announcements are
    not followed: ordinary wallets use them to bind their own coins.

    This is the cut-through association of Appendix A (Light Client Support),
    as a light-wallet server would compute it; the normative definition
    belongs to the companion light-wallet CHIP.
    """
    announced: dict[bytes, list[CoinSpend]] = {}
    for coin_spend in coin_spends:
        puzzle_hash = bytes(coin_spend.coin.puzzle_hash)
        for op, args in conditions(coin_spend):
            if op == CREATE_PUZZLE_ANNOUNCEMENT and args and args[0] is not None:
                announced.setdefault(hashlib.sha256(puzzle_hash + args[0]).digest(), []).append(coin_spend)

    member_ids = set(group.coin_ids)
    outputs: dict[bytes, Coin] = {}
    for member in group.members:
        for coin in children(member.coin_spend):
            outputs[bytes(coin.name())] = coin
        for op, args in conditions(member.coin_spend):
            if op != ASSERT_PUZZLE_ANNOUNCEMENT or not args or args[0] not in announced:
                continue
            for asserted in announced[args[0]]:
                if bytes(asserted.coin.name()) in member_ids:
                    continue
                for coin in children(asserted):
                    outputs[bytes(coin.name())] = coin
    return list(outputs.values())
