"""A scanner without the Extension to CATs, for the Compatibility tests.

It models the published reference before CATs were added: only the bare
standard puzzle is an eligible spend, spend groups form over those spends
alone, and each group is checked only against the children of its own
coins, bare (no wrapper list). It is a test helper built from the
reference's own primitives, not a frozen copy of the old code.

The Compatibility cases of Required Behaviors use it: such a scanner finds
nothing from a group that holds a CAT coin, nothing paid through a
settlement coin, and, for an XCH-only transaction, the same groups, tweak
points and detections as the reference.
"""

from __future__ import annotations

from chia_rs import Coin, CoinSpend, G1Element, PrivateKey

from scanner import asserted_concurrent_spends, tarjan_scc
from shared import (
    aggregate_sender_pks, build_label_map, compute_tweak_point, extract_synthetic_pk,
    scan_for_silent_payment,
)


def find_eligible_spends(coin_spends: list[CoinSpend]) -> list[tuple[CoinSpend, G1Element]]:
    """Spends whose puzzle reveal is the bare standard puzzle, with their synthetic public key."""
    eligible = []
    seen: set[bytes] = set()
    for coin_spend in coin_spends:
        coin_id = bytes(coin_spend.coin.name())
        if coin_id in seen:
            continue
        pk = extract_synthetic_pk(coin_spend.puzzle_reveal)
        if pk is None:
            continue
        seen.add(coin_id)
        eligible.append((coin_spend, pk))
    return eligible


def form_spend_groups(coin_spends: list[CoinSpend]) -> list[list[tuple[CoinSpend, G1Element]]]:
    """Every single-input group, then every strongly connected component of size
    two or more of the concurrent-spend graph over the bare-standard spends."""
    eligible = find_eligible_spends(coin_spends)
    groups = [[entry] for entry in eligible]

    graph: dict[bytes, list[bytes]] = {bytes(cs.coin.name()): [] for cs, _ in eligible}
    for coin_spend, _ in eligible:
        coin_id = bytes(coin_spend.coin.name())
        for asserted in asserted_concurrent_spends(coin_spend):
            if asserted in graph:
                graph[coin_id].append(asserted)

    for scc in tarjan_scc(graph):
        if len(scc) < 2:
            continue
        members = set(scc)
        groups.append([entry for entry in eligible if bytes(entry[0].coin.name()) in members])
    return groups


def block_tweak_points(coin_spends: list[CoinSpend]) -> list[G1Element]:
    """One tweak point per group of form_spend_groups that has one."""
    points = []
    for group in form_spend_groups(coin_spends):
        coin_ids = [bytes(cs.coin.name()) for cs, _ in group]
        point = compute_tweak_point(coin_ids, aggregate_sender_pks([pk for _, pk in group]))
        if point is not None:
            points.append(point)
    return points


def scan_block(
    scan_sk: PrivateKey,
    spend_pk: G1Element,
    coin_spends: list[CoinSpend],
    additions: list[Coin],
    labels: dict[bytes, int] | None = None,
) -> list[dict]:
    """Each group checked only against the children of its own coins, bare, with
    no wrapper list. A coin is reported once."""
    if labels is None or 0 not in labels.values():
        labels = {**build_label_map(scan_sk), **(labels or {})}

    by_parent: dict[bytes, list[Coin]] = {}
    for coin in additions:
        by_parent.setdefault(bytes(coin.parent_coin_info), []).append(coin)

    detected = []
    seen: set[bytes] = set()
    for group in form_spend_groups(coin_spends):
        coin_ids = [bytes(cs.coin.name()) for cs, _ in group]
        outputs = [coin for coin_id in coin_ids for coin in by_parent.get(coin_id, [])]
        if not outputs:
            continue
        pk_sum = aggregate_sender_pks([pk for _, pk in group])
        for d in scan_for_silent_payment(scan_sk, spend_pk, pk_sum, coin_ids, outputs, (), labels=labels):
            if d["coin_id"] in seen:
                continue
            seen.add(d["coin_id"])
            detected.append({**d, "group_coin_ids": coin_ids})
    return detected
