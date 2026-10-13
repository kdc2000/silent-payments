"""The CHIP-0057 reference scanner over one block's tweak list and wrapper list.

Run ONLY in its own interpreter, isolated:

    <project venv python> -I scripts/ref_scan_runner.py <block.json> <keyfile>

What it runs: the pure-Python reference of CHIP-0057 (``$SP_REFERENCE_ROOT``,
default: the ``pure-python`` directory of this repository). It computes the block's tweak
points (``scanner.block_tweak_points``) and wrapper list
(``groups.block_wrappers``) from the block's coin spends, then scans the block's
additions from those two lists alone (``scanner.scan_block_tweak_points``), as a
light wallet given them by a server would.

Why a separate process: the reference has its own ``shared.py`` and
``scanner.py``, the same module names as this repository's. ``-I`` keeps the
working directory, the script's directory and every PYTHON* variable off
``sys.path``; the reference directory is put first, so ``import scanner`` and
``import shared`` here are the reference's. This file imports nothing from this
repository, calls no coinset and writes no bytecode into the reference checkout.

Input: ``block.json`` is ``{"height", "block_spends": [{"coin", "puzzle_reveal",
"solution"}], "additions": [{"coin", "coinbase"}]}`` (coinset's shapes, as
``scripts/sage_silent_offer.py`` fetches them); coinbase additions are left out.
The keyfile is read by path (the reference's ``load_scan_keys``, hardened
keys); no key is printed.

Output, one JSON object per line: first
``{"summary": {"tweak_points": n, "wrappers": [{"asset_id", "hidden_puzzle_hash"}]}}``,
then one line per detection ``{"coin_id", "parent_coin_id", "k", "label",
"amount", "asset_id" (null for XCH), "tweak"}``, the tweak as 64 hex digits
(the caller compares it and does not record it). Exit 2 when the reference is
not found.
"""

import json
import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # the reference checkout is read only

REFERENCE_ENV = "SP_REFERENCE_ROOT"
REFERENCE_DEFAULT = str(Path(__file__).resolve().parents[1] / "pure-python")


def _bytes(value: str) -> bytes:
    return bytes.fromhex(value[2:] if value.startswith("0x") else value)


def main(argv) -> int:
    if len(argv) != 2:
        print("usage: python -I scripts/ref_scan_runner.py <block.json> <keyfile>", file=sys.stderr)
        return 2
    block_path, keyfile = argv
    reference = os.environ.get(REFERENCE_ENV) or REFERENCE_DEFAULT
    if not os.path.isfile(os.path.join(reference, "scanner.py")):
        print(f"reference not found at {reference} (set {REFERENCE_ENV})", file=sys.stderr)
        return 2
    sys.path.insert(0, reference)

    from chia_rs import Coin, CoinSpend, Program

    import groups
    import scanner
    from shared import load_scan_keys  # the reference's shared.py

    with open(block_path) as f:
        block = json.load(f)

    def coin(c: dict) -> Coin:
        return Coin(_bytes(c["parent_coin_info"]), _bytes(c["puzzle_hash"]), int(c["amount"]))

    spends = [
        CoinSpend(coin(s["coin"]), Program.from_bytes(_bytes(s["puzzle_reveal"])),
                  Program.from_bytes(_bytes(s["solution"])))
        for s in block["block_spends"]
    ]
    additions = [coin(a["coin"]) for a in block["additions"] if not a.get("coinbase")]

    scan_sk, spend_pk = load_scan_keys(None, None, keyfile, [])
    tweak_points = scanner.block_tweak_points(spends)
    wrappers = groups.block_wrappers(spends)

    def hex_or_none(value):
        return None if value is None else bytes(value).hex()

    print(json.dumps({"summary": {
        "tweak_points": len(tweak_points),
        "wrappers": [
            {"asset_id": bytes(w.asset_id).hex(), "hidden_puzzle_hash": hex_or_none(w.hidden_puzzle_hash)}
            for w in wrappers
        ],
    }}))
    detections = scanner.scan_block_tweak_points(
        scan_sk, spend_pk, [bytes(t) for t in tweak_points], additions, wrappers
    )
    for d in detections:
        print(json.dumps({
            "coin_id": bytes(d["coin_id"]).hex(),
            "parent_coin_id": bytes(d["coin"].parent_coin_info).hex(),
            "k": d["k"],
            "label": d["label"],
            "amount": d["coin"].amount,
            "asset_id": None if d["wrapper"] is None else bytes(d["wrapper"].asset_id).hex(),
            "tweak": f"{d['spend_tweak']:064x}",
        }))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
