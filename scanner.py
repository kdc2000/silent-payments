#!/usr/bin/env python3
"""Scan testnet11 blocks for silent payments addressed to a recipient.

Built on the SDK block path: each transaction block is detected via the SDK's
``tweak_data_from_block_spends`` + ``scan_from_tweaks`` (through ``sdk_adapter``),
which form the block's spend groups as in CHIP-0057 "Scanning a Block" — Pass 1:
every standard-puzzle spend on its own; Pass 2: every strongly connected component
of two or more standard-puzzle spends in the opcode-64 ASSERT_CONCURRENT_SPEND
graph (the directed SCC is the concurrent-spend pollution defense) — INTERNALLY in
Rust. This script owns ONLY coinset I/O (through ``coinset.py``), per-block
marshaling (through ``sdk_adapter`` marshalers), and the result print/UX. ZERO
crypto, ZERO direct ``chia_wallet_sdk`` import, ZERO inline coinset subprocess.

A block is scanned whole or not at all. Each transaction block is fetched with
``coinset.get_block_spends`` (every spend with its puzzle reveal and solution, in
one call) and checked against the block's removals. A block that cannot be
fetched completely (after a bounded number of retries) or cannot be processed
STOPS the scan: the detections found so far are already printed, the script
names the height, says how to resume (``-s <height>``) and exits 1. A failed
lookup is never reported as "no payments", and spend groups are never formed
from part of a block's spends. The scan ends ``--confirmations`` blocks below
the peak (default 6) so a block a reorg may still replace is not scanned.

Scanning needs the scan SECRET key and the spend PUBLIC key only (CHIP-0057
"Scanning a Spend Group"). They come either from a mnemonic (hardened derivation)
or, for a WATCH-ONLY scanner that never holds a spend secret, from
``--scan-key-file <file with the scan secret key hex> --spend-key <spend public
key hex>``. (``--scan-key <hex>`` and mnemonic words on the command line still
work but print a warning: command-line arguments are visible in the process list
and shell history. Use ``-f FILE``, the prompt, or ``--scan-key-file``.)
``--legacy-keys`` derives the mnemonic's keys with the unhardened paths instead;
it applies ONLY to coins paid to an address generated before the CHIP's
hardened-derivation revision and must never be used for a new address.

Each detection record carries the output index ``k``, the ``label`` (``None``
unlabeled, 0 change, m >= 1 labeled) and the ``tweak`` ((t_k + label_scalar) mod
r). No one-time SECRET key is derived, printed or stored here: spend_coin.py
derives it from the tweak and the spend secret key. The change label m = 0 is
always checked by the SDK, whatever ``--labels`` says.
"""

import sys
import time
import argparse

import shared
from shared import load_mnemonic, puzzle_hash_to_address

import sdk_adapter
import coinset

# The scan stops this many blocks below the peak unless --confirmations says
# otherwise. A block near the peak can still be replaced by a reorg; a payment
# reported from a block that is later replaced never existed, and the block that
# replaces it would not be scanned by a later run that resumes above it. Six
# blocks is about two minutes on testnet11. 0 scans up to the peak.
DEFAULT_CONFIRMATIONS = 6

# A failed block lookup is retried this many times (so DEFAULT_RETRIES + 1
# attempts) before the scan stops. The wait before retry n is n * RETRY_DELAY_S.
DEFAULT_RETRIES = 2
RETRY_DELAY_S = 2.0

# The scripts are a testnet11 prototype (addresses are printed as txch1...).
EXPECTED_NETWORK = "testnet11"


class BlockScanError(RuntimeError):
    """A block (or block range) could not be fetched or processed completely.

    ``height`` is the first height that was NOT scanned: every height below it
    in the requested range was scanned completely, so a scan resumes with
    ``-s <height>``. ``detections`` holds the records found below ``height``
    (filled in by ``scan_blocks``; ``[]`` when raised by ``process_block``).
    """

    def __init__(self, height, reason):
        super().__init__(f"block {height}: {reason}")
        self.height = height
        self.reason = reason
        self.detections = []


def _retrying(what, height, retries, fetch):
    """Run ``fetch()``; on failure retry up to ``retries`` times, then raise
    ``BlockScanError(height, ...)``. Never returns a partial or default value.

    A missing ``coinset`` executable (``OSError``) is not retried.
    """
    attempt = 0
    while True:
        try:
            return fetch()
        except OSError as exc:
            raise BlockScanError(height, f"{what} failed: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - every failure ends in BlockScanError
            if attempt >= retries:
                raise BlockScanError(
                    height, f"{what} failed after {attempt + 1} attempt(s): {exc}"
                ) from exc
            attempt += 1
            print(
                f"block {height}: {what} failed ({exc}); retry {attempt} of {retries}",
                file=sys.stderr,
            )
            time.sleep(RETRY_DELAY_S * attempt)


def _fetch_block(height):
    """Every coin spend of the block and its non-coinbase additions, or raise.

    Two coinset calls for the whole block: ``get_block_spends`` (each spend with
    its puzzle reveal and solution) and ``get_additions_and_removals``. The set
    of spent coins must equal the block's set of removals; if it does not, or a
    spend lacks its puzzle reveal or solution, the block is incomplete and this
    raises ``RuntimeError``. Spend groups are never formed from part of a block.

    Coin ids are computed by the SDK (``Coin.coin_id()``), never here.
    """
    spends = coinset.get_block_spends(height)
    data = coinset.get_additions_and_removals(height)
    if not isinstance(spends, list):
        raise RuntimeError("get_block_spends returned no list of spends")

    coin_spends = []
    spent_ids = set()
    for spend in spends:
        if (
            not isinstance(spend, dict)
            or not isinstance(spend.get("puzzle_reveal"), str)
            or not isinstance(spend.get("solution"), str)
            or "coin" not in spend
        ):
            raise RuntimeError("a spend has no coin, puzzle reveal or solution")
        try:
            coin_spend = sdk_adapter.coin_spend_from_record(
                spend["coin"], spend["puzzle_reveal"], spend["solution"]
            )
            spent_ids.add(bytes(sdk_adapter.coin_from_addition(spend["coin"]).coin_id()))
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise RuntimeError(f"a spend record is malformed: {exc!r}") from exc
        coin_spends.append(coin_spend)

    try:
        removal_ids = {
            bytes(sdk_adapter.coin_from_addition(r).coin_id()) for r in data["removals"]
        }
        # A coinbase addition is a reward coin created by the block itself, not
        # by a spend: it cannot be a payment output. (A reward coin that is
        # SPENT in this block is a removal and is scanned like any other spend.)
        addition_coins = [
            sdk_adapter.coin_from_addition(a)
            for a in data["additions"]
            if not a.get("coinbase", False)
        ]
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise RuntimeError(f"an addition or removal record is malformed: {exc!r}") from exc

    if spent_ids != removal_ids or len(coin_spends) != len(removal_ids):
        raise RuntimeError(
            f"incomplete block: {len(coin_spends)} spend(s) returned for "
            f"{len(removal_ids)} removed coin(s)"
        )
    return coin_spends, addition_coins


def process_block(height, scan_sk, spend_pk, labels, retries=DEFAULT_RETRIES):
    """Detect silent payments in a single transaction block via the SDK block path.

    ``scan_sk`` is the scan SECRET key, ``spend_pk`` the spend PUBLIC key — the
    spend secret key is never needed to scan. Returns the
    ``sdk_adapter.detections_to_records`` dicts (``coin_id`` / ``parent_coin_id`` /
    ``puzzle_hash`` (bare one-time) / ``coin_puzzle_hash`` (on chain) / ``amount`` /
    ``block_height`` / ``k`` / ``label`` / ``tweak`` / ``wrapper``). ``wrapper`` is
    ``None`` for XCH and names the asset of a payment in a CAT (CHIP-0057
    "Extension to CATs"); the SDK takes the block's wrapper list from its CAT
    spends.

    The block is fetched whole (``_fetch_block``: all spends in one call, checked
    against the block's removals) and handed to ``tweak_data_from_block_spends`` +
    ``scan_from_tweaks``. The SDK owns ALL grouping (per-spend single-input groups
    plus the concurrent-spend SCC over the opcode-64 directed graph), ECDH,
    puzzle-hash derivation, and the concurrent-spend pollution defense; no Python
    grouping, no manual de-dup. Two coins that share a one-time puzzle hash are
    BOTH reported (CHIP-0057 "Outputs Sharing a Puzzle Hash").

    A returned list (``[]`` included) means the WHOLE block was scanned. A block
    that cannot be fetched completely (after ``retries`` retries) or that the SDK
    cannot process raises ``BlockScanError``; it is never reported as a block
    without payments, and no spend is ever left out of the grouping.
    """
    coin_spends, addition_coins = _retrying(
        "block lookup", height, retries, lambda: _fetch_block(height)
    )
    try:
        td = sdk_adapter.tweak_data_from_block_spends(coin_spends, addition_coins)
        dets = sdk_adapter.scan_from_tweaks(
            scan_sk, spend_pk, td, labels, shared.K_MAX
        )
        return sdk_adapter.detections_to_records(dets, block_height=height)
    except Exception as exc:  # noqa: BLE001 - reported with the height, never swallowed
        raise BlockScanError(height, f"the block could not be processed: {exc}") from exc


def _tx_block_heights(start, end):
    """Transaction block heights in [start, end) — blocks with a non-None timestamp.

    Heights pass through ``coinset.get_block_records`` VERBATIM (no 0x prefix).
    Raises ``RuntimeError`` unless the answer has a record for every
    height of the range: a short answer would leave heights unscanned.
    """
    records = coinset.get_block_records(start, end)
    heights = {br.get("height") for br in records if isinstance(br, dict)}
    missing = [h for h in range(start, end) if h not in heights]
    if missing:
        raise RuntimeError(
            f"no block record for height {missing[0]}"
            + (f" (and {len(missing) - 1} more)" if len(missing) > 1 else "")
            + "; is the range above the peak?"
        )
    return sorted(
        br["height"]
        for br in records
        if start <= br["height"] < end and br.get("timestamp") is not None
    )


def peak_height():
    """The node's peak height (raises on a failed or malformed answer)."""
    state = coinset.get_blockchain_state()
    try:
        height = state["blockchain_state"]["peak"]["height"]
    except (KeyError, TypeError) as exc:
        raise RuntimeError(f"get_blockchain_state returned no peak height: {state}") from exc
    if not isinstance(height, int):
        raise RuntimeError(f"get_blockchain_state returned no peak height: {state}")
    return height


def scan_blocks(
    scan_sk,
    spend_pk,
    start_height,
    end_height=None,
    labels=None,
    batch_size=50,
    confirmations=DEFAULT_CONFIRMATIONS,
    retries=DEFAULT_RETRIES,
    on_detection=None,
):
    """Scan a range of testnet11 blocks for silent payments via the SDK block path.

    ``scan_sk`` is the scan SECRET key and ``spend_pk`` the spend PUBLIC key (no
    spend secret key). ``labels`` is an SDK ``LabelRegistry`` (built by
    ``sdk_adapter.label_registry``) or ``None`` — when ``None``, an empty registry
    is built inside (unlabeled + change outputs; the SDK always checks the change
    label). ``end_height`` is inclusive and is scanned as given; when ``None`` the
    scan ends ``confirmations`` blocks below the peak. ``on_detection`` is called
    with each record as soon as its block has been scanned.

    Returns the records of the WHOLE range. If any block of the range cannot be
    fetched or processed, nothing is returned: ``BlockScanError`` is raised with
    ``height`` (the first unscanned height — resume there) and ``detections``
    (the records found below it).
    """
    if labels is None:
        labels = sdk_adapter.label_registry(scan_sk, [])

    all_detected = []
    batch_start = start_height
    try:
        if end_height is None:
            end_height = _retrying("peak lookup", start_height, retries, peak_height) - confirmations

        while batch_start <= end_height:
            batch_end = min(batch_start + batch_size, end_height + 1)

            # Find transaction blocks in this batch
            tx_heights = _retrying(
                "block record lookup",
                batch_start,
                retries,
                lambda: _tx_block_heights(batch_start, batch_end),
            )

            # Process each transaction block
            for h in tx_heights:
                results = process_block(h, scan_sk, spend_pk, labels, retries=retries)
                all_detected.extend(results)
                if on_detection is not None:
                    for record in results:
                        on_detection(record)

            print(
                f"Scanned blocks {batch_start}-{batch_end - 1} "
                f"({len(all_detected)} found so far)",
                file=sys.stderr,
            )

            batch_start = batch_end
    except BlockScanError as exc:
        exc.detections = list(all_detected)
        raise

    return all_detected


def print_detection(d):
    """Print one detection record (stdout). No secret key is in a record."""
    address = puzzle_hash_to_address(bytes.fromhex(d["puzzle_hash"]))
    if d["label"] is None:
        label_str = "none"
    elif d["label"] == 0:
        label_str = "0 (change)"
    else:
        label_str = str(d["label"])
    print(f"  Coin ID:      {d['coin_id']}")
    print(f"  Amount:       {d['amount']} mojos")
    print(f"  Block Height: {d['block_height']}")
    print(f"  Address:      {address}")
    print(f"  Asset:        {shared.asset_description(d['wrapper'])}")
    print(f"  Output k:     {d['k']}")
    print(f"  Label:        {label_str}")
    # (t_k + label_scalar) mod r — the spend handoff; not a secret key.
    print(f"  Tweak:        {d['tweak']}")
    print(flush=True)


def _read_scan_key_file(path):
    """The scan secret key hex from a file (surrounding whitespace ignored)."""
    try:
        with open(path, "r") as f:
            return f.read().strip()
    except OSError as exc:
        raise ValueError(f"cannot read --scan-key-file: {exc}") from exc


def _select_endpoint(args):
    """Point coinset at the endpoint the arguments name and say which it is.

    Default: the hosted coinset API for testnet11 (``coinset -t``). ``--node`` /
    ``--local`` replace the ``-t`` flag (they name the endpoint themselves), so
    the network is whatever that node serves: it is asked, printed, and the scan
    is refused unless it is testnet11. Nothing switches network silently.
    """
    if args.node:
        coinset.BASE_ARGS.clear()
        coinset.BASE_ARGS.extend(["--api", args.node])
        endpoint = f"full node API {args.node}"
    elif args.local:
        coinset.BASE_ARGS.clear()
        coinset.BASE_ARGS.append("--local")
        endpoint = "local full node (coinset --local)"
    else:
        print(
            f"Network:  {EXPECTED_NETWORK} (hosted coinset API, coinset -t)",
            file=sys.stderr,
        )
        return

    try:
        network = coinset.get_network_info().get("network_name")
    except Exception as exc:  # noqa: BLE001
        print(
            f"ERROR: could not ask the {endpoint} which network it serves: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)
    print(f"Network:  {network} ({endpoint})", file=sys.stderr)
    if network != EXPECTED_NETWORK:
        print(
            f"ERROR: this scanner is for {EXPECTED_NETWORK}; the {endpoint} serves "
            f"{network!r}. Nothing was scanned.",
            file=sys.stderr,
        )
        sys.exit(1)


def main():
    """CLI entry point for the blockchain scanner."""
    parser = argparse.ArgumentParser(
        description="Scan testnet11 blocks for silent payments addressed to a recipient.",
        epilog="Keep secrets off the command line: give the mnemonic with -f FILE or "
        "at the prompt, and a watch-only scan key with --scan-key-file FILE.",
    )
    parser.add_argument(
        "address",
        nargs="?",
        help="Silent payment address (tspxch1...) to scan for",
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
        help="End block height (inclusive; default and upper limit: the peak "
        "minus --confirmations)",
    )
    parser.add_argument(
        "--confirmations",
        type=int,
        default=DEFAULT_CONFIRMATIONS,
        metavar="N",
        help="Stop N blocks below the peak, so a block that a reorg may still "
        f"replace is not scanned (default: {DEFAULT_CONFIRMATIONS}; 0 scans up "
        "to the peak)",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=DEFAULT_RETRIES,
        metavar="N",
        help="Retries of a failed block lookup before the scan stops "
        f"(default: {DEFAULT_RETRIES})",
    )
    parser.add_argument(
        "-f",
        metavar="FILE",
        help="Mnemonic file path",
    )
    parser.add_argument(
        "--scan-key-file",
        metavar="FILE",
        help="Watch-only: file holding the scan SECRET key hex (use with "
        "--spend-key, instead of a mnemonic)",
    )
    parser.add_argument(
        "--scan-key",
        help="Watch-only: scan SECRET key hex on the command line (visible in the "
        "process list and shell history; prefer --scan-key-file)",
    )
    parser.add_argument(
        "--spend-key",
        help="Watch-only: spend PUBLIC key hex (use with --scan-key-file, instead "
        "of a mnemonic)",
    )
    parser.add_argument(
        "--legacy-keys",
        action="store_true",
        help="Derive the recipient keys from the mnemonic with the UNHARDENED "
        "paths (m/12381/8444/12/0, m/12381/8444/13/0). Only for coins paid to an "
        "address generated before CHIP-0057 required hardened derivation; never "
        "use it for a new address",
    )
    parser.add_argument(
        "--labels",
        help="Comma-separated label indices (e.g., 1,2,3)",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=50,
        help="Blocks per batch for block record queries (default: 50)",
    )
    parser.add_argument(
        "--node",
        help="Full node API host for coinset (e.g., https://mynode:8555) instead "
        "of the hosted testnet11 API; the node must serve testnet11",
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help="Use the local full node instead of the hosted testnet11 API; the "
        "node must serve testnet11",
    )
    parser.add_argument(
        "mnemonic_words",
        nargs="*",
        help="Mnemonic words on the command line (visible in the process list "
        "and shell history; prefer -f FILE or the prompt)",
    )

    args = parser.parse_args()

    if args.start < 0:
        parser.error("--start must not be negative")
    if args.confirmations < 0:
        parser.error("--confirmations must not be negative")
    if args.retries < 0:
        parser.error("--retries must not be negative")
    if args.batch_size < 1:
        parser.error("--batch-size must be at least 1")
    if args.node and args.local:
        parser.error("--node and --local are two different endpoints: give one")

    # Scanning needs the scan SECRET key and the spend PUBLIC key only. Two ways
    # to supply them (all key handling goes through the adapter — no direct SDK
    # import, no shared scan-crypto):
    #   * watch-only: --scan-key-file (or --scan-key) + --spend-key (no spend
    #     secret key anywhere);
    #   * mnemonic:   -f FILE / prompt / words (hardened, or --legacy-keys).
    if args.scan_key or args.scan_key_file or args.spend_key:
        if args.scan_key and args.scan_key_file:
            parser.error("give the scan key once: --scan-key-file or --scan-key")
        if not ((args.scan_key or args.scan_key_file) and args.spend_key):
            parser.error(
                "watch-only scanning needs BOTH a scan key (--scan-key-file or "
                "--scan-key) and --spend-key"
            )
        if args.f or args.mnemonic_words or args.legacy_keys:
            parser.error(
                "--scan-key-file/--scan-key/--spend-key replace the mnemonic: do "
                "not combine them with -f, mnemonic words or --legacy-keys"
            )
        try:
            if args.scan_key_file:
                scan_key_hex = _read_scan_key_file(args.scan_key_file)
            else:
                shared.warn_secret_on_argv("the scan secret key", "--scan-key-file FILE")
                scan_key_hex = args.scan_key
            scan_sk, spend_pk = sdk_adapter.watch_only_keys(scan_key_hex, args.spend_key)
        except ValueError as exc:
            parser.error(f"invalid scan key or --spend-key: {exc}")
    else:
        mnemonic_args = []
        if args.f:
            mnemonic_args = ["-f", args.f]
        elif args.mnemonic_words:
            shared.warn_secret_on_argv("the mnemonic", "-f FILE or the interactive prompt")
            mnemonic_args = args.mnemonic_words

        mnemonic = load_mnemonic(mnemonic_args, prompt="Enter recipient mnemonic: ")
        if args.legacy_keys:
            print(sdk_adapter.LEGACY_KEYS_WARNING, file=sys.stderr)
            keys = sdk_adapter.legacy_unhardened_keys_from_mnemonic(mnemonic)
        else:
            keys = sdk_adapter.keys_from_mnemonic(mnemonic)
        scan_sk, spend_pk = keys.scan_sk(), keys.spend_pk()

    # If address provided, validate it matches the scanning keys.
    if args.address:
        try:
            _addr_scan_pk, addr_spend_pk = sdk_adapter.decode_silent_payment_address(args.address)
        except ValueError as exc:
            parser.error(f"invalid silent payment address: {exc}")
        if spend_pk.to_bytes() != addr_spend_pk.to_bytes():
            print(
                "Warning: spend key does not match address spend key",
                file=sys.stderr,
            )

    # Build label registry if requested (m>=1 registered). The change label m=0
    # needs no registration: the SDK always checks it and reports it as label 0.
    if args.labels:
        try:
            label_indices = [int(x.strip()) for x in args.labels.split(",")]
        except ValueError:
            parser.error("--labels takes comma-separated integers (e.g. 1,2,3)")
        labels = sdk_adapter.label_registry(scan_sk, label_indices)
    else:
        labels = sdk_adapter.label_registry(scan_sk, [])

    print("=== Silent Payment Scanner ===", file=sys.stderr)

    # Route --node/--local through coinset.py's BASE_ARGS; coinset.py owns ALL
    # coinset subprocess calls. Prints the network and endpoint being scanned.
    _select_endpoint(args)

    # The last height to scan: at most the peak minus --confirmations.
    try:
        peak = _retrying("peak lookup", args.start, args.retries, peak_height)
    except BlockScanError as exc:
        print(f"ERROR: {exc.reason}. Nothing was scanned.", file=sys.stderr)
        sys.exit(1)
    confirmed = peak - args.confirmations
    end_height = confirmed if args.end is None else min(args.end, confirmed)
    print(
        f"Peak:     {peak}; scanning stops at {confirmed} "
        f"({args.confirmations} confirmation(s))",
        file=sys.stderr,
    )
    if args.end is not None and args.end > confirmed:
        print(
            f"Note: --end {args.end} is above {confirmed}; blocks "
            f"{confirmed + 1}-{args.end} are NOT scanned in this run "
            "(lower --confirmations to scan closer to the peak).",
            file=sys.stderr,
        )
    if end_height < args.start:
        print(
            f"Nothing to scan: start height {args.start} is above {end_height}. "
            f"Resume later with: -s {args.start}",
            file=sys.stderr,
        )
        return

    print(f"Scanning blocks {args.start} to {end_height}...", file=sys.stderr)
    print(file=sys.stderr)

    # Run the scan. Each detection is printed as soon as its block is scanned, so
    # what was found is on stdout even if a later block stops the scan.
    try:
        detections = scan_blocks(
            scan_sk,
            spend_pk,
            start_height=args.start,
            end_height=end_height,
            labels=labels,
            batch_size=args.batch_size,
            retries=args.retries,
            on_detection=print_detection,
        )
    except BlockScanError as exc:
        print(file=sys.stderr)
        print(f"ERROR: scan stopped at block {exc.height}: {exc.reason}", file=sys.stderr)
        if exc.height > args.start:
            print(
                f"Blocks {args.start}-{exc.height - 1} were scanned completely: "
                f"{len(exc.detections)} silent payment(s) found (printed above).",
                file=sys.stderr,
            )
        print(
            f"Blocks {exc.height}-{end_height} were NOT scanned. Resume with: -s {exc.height}",
            file=sys.stderr,
        )
        sys.exit(1)

    print(file=sys.stderr)
    print(
        f"Found {len(detections)} silent payment(s): blocks {args.start}-{end_height} "
        "scanned completely.",
        file=sys.stderr,
    )
    print(f"Continue later with: -s {end_height + 1}", file=sys.stderr)


if __name__ == "__main__":
    main()
