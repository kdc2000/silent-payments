"""A local check of a spend bundle before it is sent to a node.

This is a local check, not consensus: it catches the mistakes a hand-built
transaction can have (a puzzle that fails, a missing signature, an
assertion nothing in the bundle satisfies, a coin that does not exist, money
created) without a node. A bundle that passes can still be rejected by a
node, for example for a lineage proof that does not match the chain.
"""

from __future__ import annotations

import hashlib
from typing import Callable

from chia_rs import AugSchemeMPL, G1Element, SpendBundle

from groups import children, conditions

AGG_SIG_UNSAFE, AGG_SIG_ME = b"\x31", b"\x32"
RESERVE_FEE = b"\x34"
CREATE_COIN_ANNOUNCEMENT, ASSERT_COIN_ANNOUNCEMENT = b"\x3c", b"\x3d"
CREATE_PUZZLE_ANNOUNCEMENT, ASSERT_PUZZLE_ANNOUNCEMENT = b"\x3e", b"\x3f"
ASSERT_CONCURRENT_SPEND = b"\x40"


def check_bundle(
    bundle: SpendBundle, agg_sig_data: bytes, is_unspent: Callable[[bytes], bool] | None = None
) -> tuple[list[str], int]:
    """Returns (problems, fee) of a spend bundle; no problems is an empty list.

    `agg_sig_data` is the network's AGG_SIG_ME additional data.
    `is_unspent(coin_id)`, when given, says whether a coin exists unspent on
    chain; coins created and spent within the bundle are not asked about.
    A malformed condition (a non-atom argument, an AGG_SIG key that is not a
    G1 point) is reported as a problem, never raised.
    """
    problems: list[str] = []
    spent = {bytes(cs.coin.name()): cs for cs in bundle.coin_spends}
    if len(spent) != len(bundle.coin_spends):
        problems.append("a coin is spent twice")

    created: dict[bytes, int] = {}
    announced: set[bytes] = set()
    asserted: list[tuple[bytes, bytes]] = []
    concurrent: list[tuple[bytes, bytes]] = []
    pks, msgs = [], []
    reserved = 0
    for coin_id, cs in spent.items():
        if bytes(cs.puzzle_reveal.get_tree_hash()) != bytes(cs.coin.puzzle_hash):
            problems.append(f"{coin_id.hex()[:12]}: puzzle reveal does not match the coin")
        conds = conditions(cs)
        if not conds:
            problems.append(f"{coin_id.hex()[:12]}: the puzzle fails or outputs nothing")
        for coin in children(cs):
            if bytes(coin.name()) in created:
                problems.append(f"{coin_id.hex()[:12]}: creates the same coin twice")
            created[bytes(coin.name())] = coin.amount
        for op, args in conds:
            if op in (AGG_SIG_ME, AGG_SIG_UNSAFE) and len(args) >= 2:
                if args[0] is None or args[1] is None:
                    problems.append(f"{coin_id.hex()[:12]}: malformed AGG_SIG condition")
                    continue
                try:
                    pk = G1Element.from_bytes(args[0])
                except (ValueError, TypeError):
                    problems.append(f"{coin_id.hex()[:12]}: AGG_SIG key is not a G1 point")
                    continue
                pks.append(pk)
                msgs.append(args[1] + (coin_id + agg_sig_data if op == AGG_SIG_ME else b""))
            elif op == RESERVE_FEE and args:
                if args[0] is None:
                    problems.append(f"{coin_id.hex()[:12]}: malformed RESERVE_FEE condition")
                    continue
                reserved += int.from_bytes(args[0], "big", signed=True)
            elif op in (CREATE_COIN_ANNOUNCEMENT, CREATE_PUZZLE_ANNOUNCEMENT) and args and args[0] is None:
                problems.append(f"{coin_id.hex()[:12]}: malformed announcement condition")
            elif op == CREATE_COIN_ANNOUNCEMENT and args:
                announced.add(hashlib.sha256(coin_id + args[0]).digest())
            elif op == CREATE_PUZZLE_ANNOUNCEMENT and args:
                announced.add(hashlib.sha256(bytes(cs.coin.puzzle_hash) + args[0]).digest())
            elif op in (ASSERT_COIN_ANNOUNCEMENT, ASSERT_PUZZLE_ANNOUNCEMENT) and args:
                asserted.append((coin_id, args[0]))
            elif op == ASSERT_CONCURRENT_SPEND and args:
                concurrent.append((coin_id, args[0]))

    for coin_id, announcement in asserted:
        if announcement not in announced:
            problems.append(f"{coin_id.hex()[:12]}: asserts an announcement nothing in the bundle makes")
    for coin_id, other in concurrent:
        if other not in spent:
            problems.append(f"{coin_id.hex()[:12]}: asserts the spend of a coin that is not in the bundle")
    if not AugSchemeMPL.aggregate_verify(pks, msgs, bundle.aggregated_signature):
        problems.append("the aggregated signature does not verify")

    for coin_id in spent:
        if coin_id in created:
            continue  # created and spent in this bundle
        if is_unspent is not None and not is_unspent(coin_id):
            problems.append(f"{coin_id.hex()[:12]}: not an unspent coin on chain")

    fee = sum(cs.coin.amount for cs in spent.values()) - sum(created.values())
    if fee < 0:
        problems.append("creates more than it spends")
    if fee < reserved:
        problems.append(f"reserves a fee of {reserved} but leaves {fee}")
    return problems, fee
