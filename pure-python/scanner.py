#!/usr/bin/env python3
"""Scan testnet11 blocks for silent payments addressed to a recipient.

The scanner needs only the scan SECRET key and the spend PUBLIC key. It can
be run from a mnemonic (both keys are derived) or watch-only, from the two
keys themselves. It never derives or prints a one-time secret key: each
detection carries the spend tweak, which a signer holding the spend secret
key turns into the one-time key (see spend_coin.py).

Usage:
    python scanner.py -s <start_height> [-e <end_height>] -f keyfile.txt
    python scanner.py <silent_payment_address> -s <start_height> -f keyfile.txt
    python scanner.py -s <start_height> --scan-key <hex> --spend-pubkey <hex>
    python scanner.py -s <start_height> -f keyfile.txt --labels 1,2,3

The block-level logic (spend groups, tweak points, ScanBlock) is in pure
functions that take coin spends and coins, so it can be used and tested
without a node.

CATs and revocable CATs take part as the CHIP's Extension to CATs requires:
their holders' spends are eligible spends (layers.eligible_spend), one
ASSERT_CONCURRENT_SPEND cycle over XCH and CAT coins is one spend group, and
every group is checked against all additions of the block, bare and under
every wrapper of the block's wrapper list (groups.block_wrappers). A
detection reports the wrapper its coin matched under.
"""

import sys
import json
import subprocess
import argparse
from typing import Callable

from chia_rs import Coin, CoinSpend, G1Element, PrivateKey, Program
from groups import SpendGroup, block_wrappers
from layers import Eligible, Wrapper, _match_cat, eligible_spend
from shared import (
    parse_g1_point,
    scan_for_silent_payment,
    scan_tweak_point,
    compute_tweak_point,
    build_label_map,
    puzzle_hash_to_address,
    load_scan_keys,
    decode_silent_payment_address,
    aggregate_sender_pks,
)


COINSET_BASE_ARGS: list[str] = ["-t"]  # default: testnet

# CLVM execution constants for extracting a spend's output conditions (the
# consensus block-cost ceiling). Used by `Program.run_rust(max_cost, flags, args)`.
MAX_COST = 11_000_000_000
RUN_FLAGS = 0

# ASSERT_CONCURRENT_SPEND as consensus parses it: the condition code is the
# ONE-byte atom 0x40. Any other encoding of the number 64 (0x0040, for
# example) is not this condition and must not be accepted.
ASSERT_CONCURRENT_SPEND = b"\x40"


def tarjan_scc(graph: dict[bytes, list[bytes]]) -> list[list[bytes]]:
    """Iterative Tarjan's strongly connected components.

    Args:
        graph: adjacency map. Keys are ALL graph nodes (even isolated ones).
            `graph[v]` is the list of v's directed-edge successors.

    Returns:
        List of SCCs. Each SCC is a list of node IDs (bytes). Size-1 SCCs
        (isolated nodes and self-loops) are included; callers should filter
        to len(scc) >= 2 for Pass 2.

    Iterative variant — does not hit Python's default recursion limit of 1000
    on adversarial blocks. Reference:
    https://en.wikipedia.org/wiki/Tarjan%27s_strongly_connected_components_algorithm
    """
    index_counter = 0
    stack: list[bytes] = []
    on_stack: set[bytes] = set()
    indices: dict[bytes, int] = {}
    lowlinks: dict[bytes, int] = {}
    result: list[list[bytes]] = []

    for start in list(graph):
        if start in indices:
            continue
        # Iterative DFS. work_stack holds (node, iterator_over_successors).
        work_stack: list = []
        indices[start] = index_counter
        lowlinks[start] = index_counter
        index_counter += 1
        stack.append(start)
        on_stack.add(start)
        work_stack.append((start, iter(graph.get(start, ()))))

        while work_stack:
            v, it = work_stack[-1]
            try:
                w = next(it)
            except StopIteration:
                # Post-order: finalize SCC if v is a root
                if lowlinks[v] == indices[v]:
                    scc: list[bytes] = []
                    while True:
                        x = stack.pop()
                        on_stack.discard(x)
                        scc.append(x)
                        if x == v:
                            break
                    result.append(scc)
                work_stack.pop()
                if work_stack:
                    parent, _ = work_stack[-1]
                    lowlinks[parent] = min(lowlinks[parent], lowlinks[v])
                continue
            if w not in indices:
                indices[w] = index_counter
                lowlinks[w] = index_counter
                index_counter += 1
                stack.append(w)
                on_stack.add(w)
                work_stack.append((w, iter(graph.get(w, ()))))
            elif w in on_stack:
                lowlinks[v] = min(lowlinks[v], indices[w])

    return result


# --- Spend groups ("Inputs for Shared Secret Derivation") ---

def _eligible_entries(coin_spends: list[CoinSpend]) -> list[Eligible]:
    """The block's eligible spends as layers.Eligible (spend, key A, wrapper W),
    de-duplicated by coin ID, in block order."""
    eligible = []
    seen: set[bytes] = set()
    for coin_spend in coin_spends:
        coin_id = bytes(coin_spend.coin.name())
        if coin_id in seen:
            continue
        result = eligible_spend(coin_spend)
        if result is None:
            continue
        pk, wrapper = result
        seen.add(coin_id)
        eligible.append(Eligible(coin_spend, pk, wrapper))
    return eligible


def find_eligible_spends(coin_spends: list[CoinSpend]) -> list[tuple[CoinSpend, G1Element]]:
    """The block's eligible spends, each paired with its key A.

    An eligible spend is a coin spend for which layers.eligible_spend returns
    a key ("Eligible CAT Spends"): its puzzle is the standard puzzle, either
    bare, inside cat_v2, or inside cat_v2 and the CHIP-0038 revocation layer
    spent on the holder's path. The key is the synthetic public key of that
    standard puzzle. The kind of coin does not matter (a spent farming reward
    coin held in the standard puzzle is eligible). Every other spend is
    ignored from here on: it contributes no key, no coin ID and no edge.
    """
    return [(entry.coin_spend, entry.pk) for entry in _eligible_entries(coin_spends)]


def asserted_concurrent_spends(coin_spend: CoinSpend) -> list[bytes]:
    """Coin IDs named by the ASSERT_CONCURRENT_SPEND conditions a spend outputs.

    Runs the puzzle with its solution and walks the output conditions. Only
    what consensus treats as ASSERT_CONCURRENT_SPEND counts: a one-byte
    condition code 64 whose first argument is a 32-byte atom.
    """
    try:
        # NOTE: chia_rs Program exposes run_rust(max_cost, flags, args), NOT
        # a plain run(args).
        _, output = coin_spend.puzzle_reveal.run_rust(
            MAX_COST, RUN_FLAGS, coin_spend.solution
        )
    except Exception:
        return []  # a spend that cannot be run outputs no conditions

    asserted = []
    node = output
    while node.pair:
        cond, node = node.pair
        if not cond.pair:
            continue
        op_node, args_node = cond.pair
        if op_node.atom != ASSERT_CONCURRENT_SPEND:
            continue
        if not args_node.pair:
            continue
        a1, _ = args_node.pair
        if a1.atom is None or len(a1.atom) != 32:
            continue
        asserted.append(bytes(a1.atom))
    return asserted


def concurrent_spend_edges(coin_spends: list[CoinSpend]) -> list[tuple[bytes, bytes]]:
    """The edges of a block's concurrent-spend graph ("Inputs for Shared
    Secret Derivation"), as distinct (asserting coin ID, asserted coin ID)
    pairs.

    There is an edge X -> Y when eligible spend X outputs
    ASSERT_CONCURRENT_SPEND naming eligible spend Y. Conditions output by
    spends that are not eligible, and conditions naming a coin that is not an
    eligible spend in this block, add no edge. The edges come in the block
    order of X and, for one X, in the order X outputs its conditions.
    """
    eligible = find_eligible_spends(coin_spends)
    vertices = {bytes(coin_spend.coin.name()) for coin_spend, _ in eligible}
    edges: list[tuple[bytes, bytes]] = []
    seen: set[tuple[bytes, bytes]] = set()
    for coin_spend, _ in eligible:
        coin_id = bytes(coin_spend.coin.name())
        for asserted_coin_id in asserted_concurrent_spends(coin_spend):
            edge = (coin_id, asserted_coin_id)
            if asserted_coin_id in vertices and edge not in seen:
                seen.add(edge)
                edges.append(edge)
    return edges


def form_spend_groups(coin_spends: list[CoinSpend]) -> list[list[tuple[CoinSpend, G1Element]]]:
    """All spend groups of a block.

    Returns every single-input group first (one per eligible spend, Pass 1),
    then every multi-input group (Pass 2): the strongly connected components
    of size two or more of the concurrent-spend graph. The vertices of that
    graph are the eligible spends only; there is an edge X -> Y when eligible
    spend X outputs ASSERT_CONCURRENT_SPEND naming eligible spend Y
    (concurrent_spend_edges).

    Strongly connected components (not weakly connected ones) keep a third
    party out: a spend that asserts a group member's coin ID without being
    asserted back only adds a one-way edge.
    """
    eligible = find_eligible_spends(coin_spends)

    # Pass 1: every eligible spend on its own
    groups = [[entry] for entry in eligible]

    # Pass 2: concurrent-spend graph over the eligible spends
    graph: dict[bytes, list[bytes]] = {
        bytes(coin_spend.coin.name()): [] for coin_spend, _ in eligible
    }
    for coin_id, asserted_coin_id in concurrent_spend_edges(coin_spends):
        graph[coin_id].append(asserted_coin_id)

    for scc in tarjan_scc(graph):
        if len(scc) < 2:
            continue
        members = set(scc)
        groups.append([
            entry for entry in eligible if bytes(entry[0].coin.name()) in members
        ])

    return groups


def spend_groups(coin_spends: list[CoinSpend]) -> list[SpendGroup]:
    """The groups of form_spend_groups, in the same order, as groups.SpendGroup.

    Each member is a layers.Eligible carrying the wrapper eligible_spend
    gave it ("Spend Groups across Assets"). This is a view of
    form_spend_groups, not a second grouping.
    """
    by_coin_id = {entry.coin_id: entry for entry in _eligible_entries(coin_spends)}
    return [
        SpendGroup(tuple(by_coin_id[bytes(coin_spend.coin.name())] for coin_spend, _ in group))
        for group in form_spend_groups(coin_spends)
    ]


def block_tweak_points(coin_spends: list[CoinSpend]) -> list[G1Element]:
    """The tweak points of a block ("Tweak Points").

    One T = input_hash * A_sum for each spend group — every single-input
    group and every multi-input group — leaving out groups whose key sum is
    the identity element or whose input_hash is zero.
    """
    tweak_points = []
    for group in form_spend_groups(coin_spends):
        coin_ids = [bytes(coin_spend.coin.name()) for coin_spend, _ in group]
        pk_sum = aggregate_sender_pks([pk for _, pk in group])  # one term per coin
        tweak_point = compute_tweak_point(coin_ids, pk_sum)
        if tweak_point is not None:
            tweak_points.append(tweak_point)
    return tweak_points


def scan_block(
    scan_sk: PrivateKey,
    spend_pk: G1Element,
    coin_spends: list[CoinSpend],
    additions: list[Coin],
    labels: dict[bytes, int] | None = None,
    output_filter: Callable[[Coin], bool] | None = None,
) -> list[dict]:
    """Procedure ScanBlock ("Scanning a Block"), with the changes of
    Changes to the Procedures (Extension to CATs).

    Args:
        scan_sk: Recipient's scan secret key.
        spend_pk: Recipient's spend public key.
        coin_spends: All coin spends in the block.
        additions: All new coins in the block that were created by a coin
            spend. Reward coins, which have no parent spend, must be left out
            by the caller (fetch_block does).
        labels: Optional dict mapping bytes(label_pk) -> m (the change label
            m = 0 is always checked).
        output_filter: Optional wallet policy, see scan_for_silent_payment.

    The spend groups form over the eligible spends of every asset
    (form_spend_groups), and the block's wrapper list is computed from the
    coin spends (groups.block_wrappers). Every group is checked against all
    of `additions`, bare and under every wrapper of that list. Output
    Matching Scope: "A scanner MUST check each spend group against all
    additions of the block that were created by a coin spend, not only
    against the children of the group's own coins". A payment to a party to
    an offer is created by a settlement coin, which is not in the party's
    group.

    Returns the detections of scan_for_silent_payment (each with its
    "wrapper"), each with one more key, group_coin_ids: the coin IDs of the
    spend group that paid it. A coin is reported once.
    """
    if labels is None or 0 not in labels.values():
        labels = {**build_label_map(scan_sk), **(labels or {})}

    wrappers = block_wrappers(coin_spends)

    detected = []
    detected_coin_ids: set[bytes] = set()
    for group in form_spend_groups(coin_spends):
        coin_ids = [bytes(coin_spend.coin.name()) for coin_spend, _ in group]
        pk_sum = aggregate_sender_pks([pk for _, pk in group])  # one term per coin
        results = scan_for_silent_payment(
            scan_sk, spend_pk, pk_sum, coin_ids, additions, wrappers,
            labels=labels, output_filter=output_filter,
        )
        for d in results:
            if d["coin_id"] in detected_coin_ids:
                continue
            detected_coin_ids.add(d["coin_id"])
            detected.append({**d, "group_coin_ids": coin_ids})
    return detected


def scan_block_tweak_points(
    scan_sk: PrivateKey,
    spend_pk: G1Element,
    tweak_points: list[bytes],
    additions: list[Coin],
    wrappers: list[Wrapper] = (),
    labels: dict[bytes, int] | None = None,
    output_filter: Callable[[Coin], bool] | None = None,
) -> list[dict]:
    """Scan a block from tweak points supplied by another party ("Tweak Points"),
    with the changes of Changes to the Procedures (Extension to CATs).

    Args:
        tweak_points: The block's tweak points, 48 bytes each.
        additions: All additions of the block that were created by a coin
            spend. Reward coins must be left out by the caller.
        wrappers: The block's wrapper list ("Wrapper List of a Block"),
            which tweak points do not carry; it comes with them from the same
            party. Every candidate is tested bare and under every wrapper.

    Every tweak point is validated before it is multiplied by the scan
    secret key (shared.parse_g1_point), and one that is not a valid,
    non-identity element of the prime-order subgroup is skipped: the CHIP's
    scanner "MUST skip any tweak point that fails this check", so one bad
    point cannot hide the block's other payments. Each point is checked
    against all of `additions`, because a tweak point carries no parent
    information.
    """
    if labels is None or 0 not in labels.values():
        labels = {**build_label_map(scan_sk), **(labels or {})}

    detected = []
    detected_coin_ids: set[bytes] = set()
    for tweak_point in tweak_points:
        try:
            parse_g1_point(bytes(tweak_point), "tweak point")
        except ValueError:
            continue  # skipped before any multiplication
        results = scan_tweak_point(
            scan_sk, spend_pk, bytes(tweak_point), additions, wrappers,
            labels=labels, output_filter=output_filter,
        )
        for d in results:
            if d["coin_id"] in detected_coin_ids:
                continue
            detected_coin_ids.add(d["coin_id"])
            detected.append(d)
    return detected


def cat_lineage_holds(detection: dict, coin_spends: list[CoinSpend]) -> bool:
    """Whether a wallet may treat a detection as received ("Accepting a CAT Output").

    A detection under a wrapper W = (asset_id, hidden_ph) is a payment only
    if the coin spend that created the coin has a puzzle reveal that is
    exactly cat_v2 with the same asset_id. Anyone can create a coin with
    puzzle hash wrap(W, h), for example from an XCH coin; such a coin is
    still a match at its index k (the scan goes on to k + 1) and is not a
    payment. A detection without a wrapper (XCH) has no lineage to check.

    `coin_spends` must hold the spend of the coin's parent: the coin spends
    of the block that created it. ValueError if it is not there, because
    the check cannot be made without it.
    """
    wrapper = detection["wrapper"]
    if wrapper is None:
        return True
    parent_id = bytes(detection["coin"].parent_coin_info)
    parent = next((cs for cs in coin_spends if bytes(cs.coin.name()) == parent_id), None)
    if parent is None:
        raise ValueError(f"the spend of parent {parent_id.hex()} is not in coin_spends")
    matched = _match_cat(parent.puzzle_reveal)
    return matched is not None and matched[0] == wrapper.asset_id


# --- Chain access (coinset CLI) ---

def coinset_json(command: str, *args: str) -> dict:
    cmd = ["coinset"] + COINSET_BASE_ARGS + ["-r", command] + list(args)
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"coinset error: {result.stderr.strip()}")
    return json.loads(result.stdout)


def get_tip_height() -> int:
    state = coinset_json("get_blockchain_state")
    return state["blockchain_state"]["peak"]["height"]


def get_tx_block_heights(start: int, end: int) -> list[int]:
    """Transaction block heights in [start, end) — blocks with non-None timestamp."""
    records = coinset_json("get_block_records", str(start), str(end))
    tx_heights = [
        br["height"]
        for br in records.get("block_records", [])
        if br.get("timestamp") is not None
    ]
    return sorted(tx_heights)


def strip_0x(h: str) -> str:
    return h[2:] if h.startswith("0x") else h


def _coin_from_json(coin: dict) -> Coin:
    return Coin(
        bytes.fromhex(strip_0x(coin["parent_coin_info"])),
        bytes.fromhex(strip_0x(coin["puzzle_hash"])),
        coin["amount"],
    )


def fetch_block(height: int) -> tuple[list[CoinSpend], list[Coin]]:
    """Fetch a block's coin spends and its additions created by a coin spend.

    Every removal's spend is needed: a missing spend can drop the block's
    wrapper for a CAT (and with it every CAT output of that asset, "Omitted
    Wrapper Lists") or break a spend group, so the block would be scanned
    incompletely. A spend that cannot be fetched raises RuntimeError naming
    the block and the coin; it is never skipped.
    """
    data = coinset_json("get_additions_and_removals", str(height))

    coin_spends = []
    for removal in data.get("removals", []):
        # Reward coins are spends like any other: no removal is skipped here.
        coin = _coin_from_json(removal["coin"])
        coin_id = bytes(coin.name()).hex()
        try:
            spend_data = coinset_json("get_puzzle_and_solution", "0x" + coin_id)
            coin_solution = spend_data.get("coin_solution") or spend_data.get("coin_spend")
            if not coin_solution or "puzzle_reveal" not in coin_solution:
                raise KeyError("no puzzle reveal in the response")
            puzzle = Program.from_bytes(
                bytes.fromhex(strip_0x(coin_solution["puzzle_reveal"]))
            )
            solution = Program.from_bytes(
                bytes.fromhex(strip_0x(coin_solution.get("solution", "0x80")))
            )
        except (RuntimeError, KeyError, ValueError) as e:
            raise RuntimeError(
                f"block {height}: the spend of {coin_id} is unavailable ({e}); "
                "the block cannot be scanned completely"
            ) from e
        coin_spends.append(CoinSpend(coin, puzzle, solution))

    # Reward coins have no parent spend and cannot be silent payment outputs.
    additions = [
        _coin_from_json(a["coin"])
        for a in data.get("additions", [])
        if not a.get("coinbase", False)
    ]
    return coin_spends, additions


def wrapper_json(wrapper: Wrapper | None) -> dict | None:
    """A detection's wrapper as JSON: None for XCH, else asset ID and hidden puzzle hash in hex."""
    if wrapper is None:
        return None
    hidden = wrapper.hidden_puzzle_hash
    return {"asset_id": wrapper.asset_id.hex(), "hidden_puzzle_hash": None if hidden is None else hidden.hex()}


def asset_description(wrapper: dict | None) -> str:
    """The asset of a detection: "XCH", or the CAT's asset ID in hex, with the
    hidden puzzle hash of a revocable CAT."""
    if wrapper is None:
        return "XCH"
    text = wrapper["asset_id"]
    if wrapper["hidden_puzzle_hash"] is not None:
        text += f" (revocable, hidden puzzle hash {wrapper['hidden_puzzle_hash']})"
    return text


def process_block(
    height: int,
    scan_sk: PrivateKey,
    spend_pk: G1Element,
    labels: dict | None = None,
    min_amount: int = 0,
) -> list[dict]:
    """Process a single transaction block for silent payment detections.

    `min_amount` is a wallet policy: smaller outputs are not reported. They
    still count as matches while scanning, so a dust output never hides the
    outputs that follow it.

    A coin matched under a wrapper is reported only with CAT lineage
    ("Accepting a CAT Output", cat_lineage_holds): the spend that created
    it, which is one of this block's spends, is a cat_v2 spend of the same
    asset. A coin without it (anyone can create a coin with puzzle hash
    wrap(W, h)) is still a match of the scan, is named in a note on stderr,
    and is not returned.

    Returns one dict per received coin with keys coin_id, parent_coin_info,
    puzzle_hash (the bare one-time puzzle hash), coin_puzzle_hash (the coin's
    own puzzle hash: wrap(W, puzzle_hash), equal to puzzle_hash for XCH),
    spend_tweak (hex), amount, block_height, k, label, inputs and wrapper:
    None for an XCH coin, else {"asset_id": hex, "hidden_puzzle_hash": hex or None}.
    """
    coin_spends, additions = fetch_block(height)
    output_filter = (lambda coin: coin.amount >= min_amount) if min_amount > 0 else None

    detected = []
    for d in scan_block(scan_sk, spend_pk, coin_spends, additions, labels, output_filter):
        coin = d["coin"]
        try:
            accepted = cat_lineage_holds(d, coin_spends)
        except ValueError as e:
            # The parent of a coin created in this block is spent in this
            # block; without its spend the block was not fetched whole.
            raise RuntimeError(f"block {height}: {e}") from e
        if not accepted:
            print(
                f"Block {height}: coin {d['coin_id'].hex()} matches under asset "
                f"{d['wrapper'].asset_id.hex()} and has no CAT lineage (its parent "
                f"{bytes(coin.parent_coin_info).hex()} is not a CAT spend of that asset). "
                "It is not a payment and is not reported.",
                file=sys.stderr,
            )
            continue
        detected.append({
            "coin_id": d["coin_id"].hex(),
            "parent_coin_info": bytes(coin.parent_coin_info).hex(),
            "amount": coin.amount,
            "block_height": height,
            "puzzle_hash": d["puzzle_hash"].hex(),
            "coin_puzzle_hash": bytes(coin.puzzle_hash).hex(),
            "k": d["k"],
            "label": d["label"],
            "spend_tweak": f"{d['spend_tweak']:064x}",
            "inputs": len(d["group_coin_ids"]),
            "wrapper": wrapper_json(d["wrapper"]),
        })
    return detected


class ScanIncomplete(RuntimeError):
    """A range scan stopped at a block it could not scan.

    `height` is the first block not scanned (resume with -s height),
    `detections` what the blocks before it found, `reason` the error.
    """

    def __init__(self, height: int, detections: list[dict], reason: str):
        super().__init__(f"stopped at block {height}: {reason}")
        self.height = height
        self.detections = detections
        self.reason = reason


def scan_blocks(
    scan_sk: PrivateKey,
    spend_pk: G1Element,
    start_height: int,
    end_height: int | None = None,
    labels: dict | None = None,
    batch_size: int = 50,
    min_amount: int = 0,
) -> list[dict]:
    """Scan a range of testnet11 blocks for silent payments.

    A block that cannot be scanned (fetch_block raises, or coinset fails)
    stops the scan with ScanIncomplete, which carries the detections of the
    blocks before it and the height to resume from.
    """
    if end_height is None:
        end_height = get_tip_height()

    all_detected = []

    batch_start = start_height
    while batch_start <= end_height:
        batch_end = min(batch_start + batch_size, end_height + 1)

        # Find transaction blocks in this batch
        try:
            tx_heights = get_tx_block_heights(batch_start, batch_end)
        except RuntimeError as e:
            raise ScanIncomplete(batch_start, all_detected, str(e)) from e

        # Process each transaction block
        for h in tx_heights:
            try:
                results = process_block(h, scan_sk, spend_pk, labels, min_amount)
            except RuntimeError as e:
                raise ScanIncomplete(h, all_detected, str(e)) from e
            all_detected.extend(results)

        print(
            f"Scanning blocks {batch_start}-{batch_end - 1}... "
            f"({len(all_detected)} found so far)",
            file=sys.stderr,
        )

        batch_start = batch_end

    return all_detected


def detect_coin(
    coin_id_hex: str,
    scan_sk: PrivateKey,
    spend_pk: G1Element,
    labels: dict | None = None,
) -> tuple[dict, dict | None]:
    """Check one coin: scan the block that created it and look for the coin.

    Returns (coin_record, detection); detection is None when the coin is not
    a silent payment to these keys, which includes a coin that matches under
    a wrapper without CAT lineage (process_block). Scanning the whole block
    is what forms the spend groups, so single-input and multi-input payments
    are both found.
    """
    coin_id_hex = strip_0x(coin_id_hex)
    result = coinset_json("get_coin_record_by_name", "0x" + coin_id_hex)
    if not result.get("success"):
        raise RuntimeError(f"Could not find coin: {result}")
    coin_record = result["coin_record"]
    height = coin_record["confirmed_block_index"]
    for d in process_block(height, scan_sk, spend_pk, labels):
        if d["coin_id"] == coin_id_hex:
            return coin_record, d
    return coin_record, None


def parse_label_indices(text: str | None) -> list[int]:
    """Parse a comma-separated list of label indices (e.g. "1,2,3")."""
    if not text:
        return []
    return [int(x.strip()) for x in text.split(",") if x.strip()]


def print_detections(detections: list[dict], scope: str = "") -> None:
    """Print scan_blocks detections: a count on stderr, then one entry per coin on stdout."""
    print(file=sys.stderr)
    print(f"Found {len(detections)} silent payment(s){' ' + scope if scope else ''}:", file=sys.stderr)
    print(file=sys.stderr)

    for d in detections:
        if d["label"] is None:
            label_str = "none"
        elif d["label"] == 0:
            label_str = "0 (change)"
        else:
            label_str = str(d["label"])
        is_xch = d["wrapper"] is None
        print(f"  Coin ID:      {d['coin_id']}")
        print(f"  Asset:        {asset_description(d['wrapper'])}")
        print(f"  Amount:       {d['amount']} {'mojos' if is_xch else 'CAT mojos'}")
        print(f"  Block Height: {d['block_height']}")
        print(f"  Puzzle hash:  {d['coin_puzzle_hash']}")
        if is_xch:
            print(f"  Address:      {puzzle_hash_to_address(bytes.fromhex(d['puzzle_hash']))}")
        else:
            # The address of the one-time puzzle hash inside the CAT layers
            # (a CAT wallet's receive address), not of the coin's puzzle hash.
            print(f"  Inner address: {puzzle_hash_to_address(bytes.fromhex(d['puzzle_hash']))}")
        print(f"  Output index: {d['k']}")
        print(f"  Label:        {label_str}")
        print(f"  Spend tweak:  {d['spend_tweak']}")
        print()



def main():
    """CLI entry point for the blockchain scanner."""
    parser = argparse.ArgumentParser(
        description="Scan testnet11 blocks for silent payments addressed to a recipient."
    )
    parser.add_argument(
        "words",
        nargs="*",
        metavar="address_or_mnemonic_word",
        help="Optional unlabeled silent payment address (tspxch1...) to check "
             "the keys against, then the mnemonic words (if not using -f or "
             "--scan-key)",
    )
    parser.add_argument(
        "-s", "--start",
        type=int,
        required=True,
        help="Start block height (inclusive)",
    )
    parser.add_argument(
        "-e", "--end",
        type=int,
        default=None,
        help="End block height (inclusive, default=chain tip)",
    )
    parser.add_argument(
        "-f", "--mnemonic-file",
        metavar="FILE",
        help="Mnemonic file path",
    )
    parser.add_argument(
        "--scan-key",
        help="Scan SECRET key hex (watch-only mode, with --spend-pubkey)",
    )
    parser.add_argument(
        "--spend-pubkey", "--spend-key",
        dest="spend_pubkey",
        help="Spend PUBLIC key hex (watch-only mode, with --scan-key)",
    )
    parser.add_argument(
        "--labels",
        help="Comma-separated label indices to scan for (e.g., 1,2,3). "
             "The change label 0 is always scanned for.",
    )
    parser.add_argument(
        "--min-amount",
        type=int,
        default=0,
        help="Do not report outputs smaller than this many mojos (default: 0)",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=50,
        help="Blocks per batch for block record queries (default: 50)",
    )
    parser.add_argument(
        "--node",
        help="Full node API host for coinset (e.g., https://mynode:8555)",
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help="Use local full node instead of hosted API",
    )

    args = parser.parse_args()

    if args.node:
        COINSET_BASE_ARGS.clear()
        COINSET_BASE_ARGS.extend(["--api", args.node])
    elif args.local:
        COINSET_BASE_ARGS.clear()
        COINSET_BASE_ARGS.append("--local")

    # A leading positional that looks like a silent payment address is the
    # address; everything else is the mnemonic.
    address = None
    mnemonic_words = list(args.words)
    if mnemonic_words and mnemonic_words[0].lower().startswith(("spxch1", "tspxch1")):
        address = mnemonic_words.pop(0)

    # Scan secret key + spend public key: given directly, or from a mnemonic
    try:
        scan_sk, spend_pk = load_scan_keys(
            args.scan_key, args.spend_pubkey, args.mnemonic_file, mnemonic_words
        )
    except ValueError as e:
        parser.error(str(e))

    # If an address is provided, check that it belongs to these keys
    if address:
        addr_scan_pk, addr_spend_pk = decode_silent_payment_address(address)
        if addr_scan_pk != bytes(scan_sk.get_g1()) or addr_spend_pk != bytes(spend_pk):
            print(
                "Warning: the address does not match the scan and spend keys "
                "(a labeled address differs in its second key)",
                file=sys.stderr,
            )

    # Label map: the requested labels plus the change label m = 0
    label_map = build_label_map(scan_sk, parse_label_indices(args.labels))

    # Determine end height
    end_height = args.end

    print("=== Silent Payment Scanner ===", file=sys.stderr)
    print(
        f"Scanning blocks {args.start} to {end_height or 'tip'}...",
        file=sys.stderr,
    )
    print(file=sys.stderr)

    # Run the scan
    try:
        detections = scan_blocks(
            scan_sk, spend_pk,
            start_height=args.start,
            end_height=end_height,
            labels=label_map,
            batch_size=args.batch_size,
            min_amount=args.min_amount,
        )
    except ScanIncomplete as e:
        # Keep what the blocks before the failing one found, then say where to resume.
        print_detections(e.detections, f"before block {e.height}")
        print(f"Error: {e.reason}", file=sys.stderr)
        print(f"The scan stopped at block {e.height}; resume with -s {e.height}.", file=sys.stderr)
        sys.exit(1)
    print_detections(detections)


if __name__ == "__main__":
    main()
