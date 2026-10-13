"""Print the cost a full node charges for a spend bundle file.

Runs ONLY in the chia-blockchain venv, never in the project venv, and never
imports chia_wallet_sdk. It reads the bytes of a SpendBundle (what
``sdk_adapter.bundle_bytes`` writes), wraps the bundle in the simple block
generator a node builds, runs it with ``run_block_generator2`` at the hard-fork
flags without validating the signature, and prints the integer cost: CLVM
execution, conditions and bytes, as a node counts them.

A full node on the same machine keeps its data under ~/.chia, so CHIA_ROOT and
CHIA_KEYS_ROOT must point at fresh temporary directories. With SP_CHIA_PYTHON
set to the python of a chia-blockchain virtualenv:

    CHIA_ROOT=$(mktemp -d) CHIA_KEYS_ROOT=$(mktemp -d) \\
        "$SP_CHIA_PYTHON" -I scripts/node_cost.py bundle.bin

scripts/sage_silent_offer.py runs it this way (its ``node_cost``). On an error the
message goes to stderr and the exit status is 1.
"""

import sys


def main() -> None:
    if len(sys.argv) != 2:
        print("usage: node_cost.py <spend bundle bytes file>", file=sys.stderr)
        sys.exit(1)
    try:
        from chia.consensus.default_constants import DEFAULT_CONSTANTS
        from chia.full_node.bundle_tools import simple_solution_generator
        from chia_rs import (
            DONT_VALIDATE_SIGNATURE,
            G2Element,
            SpendBundle,
            get_flags_for_height_and_constants,
            run_block_generator2,
        )

        with open(sys.argv[1], "rb") as f:
            bundle = SpendBundle.from_bytes(f.read())
        flags = get_flags_for_height_and_constants(DEFAULT_CONSTANTS.HARD_FORK_HEIGHT, DEFAULT_CONSTANTS)
        err, _, conds = run_block_generator2(
            bytes(simple_solution_generator(bundle).program),
            [],
            DEFAULT_CONSTANTS.MAX_BLOCK_COST_CLVM,
            flags | DONT_VALIDATE_SIGNATURE,
            G2Element(),
            None,
            DEFAULT_CONSTANTS,
        )
        if err is not None or conds is None:
            raise RuntimeError(f"the bundle does not run: error {err}")
    except Exception as exc:  # report and fail: the caller treats exit 1 as no cost
        print(f"node_cost: {exc}", file=sys.stderr)
        sys.exit(1)
    print(int(conds.cost))


if __name__ == "__main__":
    main()
