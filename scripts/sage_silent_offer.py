"""A maker-silent offer taken in Sage on testnet11.

t1 (the maker, keyfile through -f) offers XCH and requests the test CAT, paid to
its own silent payment address; t2 takes the offer in Sage (by hand, or over
Sage's RPC at the user's request); this script never takes it. The offer file is
built with the chia-wallet-sdk wheel through sdk_adapter.py.

Steps, in order:

    offer                  build the offer file from one t1 coin (offer.txt, run.json)
    preflight              check the file against CHIP-0057's settlement rule, the
                           maker's signature and the chain (maker coin unspent)
    scan                   wait for the take, then find the maker's CAT payment
                           (k = 0) and silent change (k = 1, label 0) in its block
    sweep  [--broadcast]   spend both back to t1's ordinary puzzle hash, the fee
                           (6 mojos per unit of cost) taken from the change
    report                 what an observer of the chain can and cannot tell

Without --broadcast nothing is sent; only `sweep --broadcast` pushes a
transaction, once you have approved its dry run. Every step builds what it
needs, checks it locally and prints a summary. The take is made in Sage, once
you have decided to hand the offer over, by hand or over Sage's RPC at the
user's request; never by this script.

Progress is kept in <run dir>/run.json: coin IDs, puzzle hashes, amounts,
heights, scanner results; never a key, never a tweak. `offer` creates a fresh
docs/measurements/<date>-testnet11-sage-silent-offer unless --run-dir is given;
every later step needs --run-dir (a committed record is never written by default).

Run from the repository root with the project venv:
    ./venv/bin/python scripts/sage_silent_offer.py -f t1_wallet offer
"""

import argparse
import datetime
import hashlib
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import coinset  # noqa: E402  (the repository root is put on sys.path first)
import scanner  # noqa: E402  (this repository's scanner.py: the cross-check)
import sdk_adapter  # noqa: E402
import shared  # noqa: E402
from shared import load_mnemonic  # noqa: E402

TEST_CAT_ASSET_ID = "a553bf61b5013687b68bff1389da6a916d2586329277de1fbf560744d400a506"
DEFAULT_OFFERED_MOJOS = 1_000_000      # XCH the maker offers
DEFAULT_REQUESTED_CAT_MOJOS = 10_000   # CAT mojos the maker requests (10 CAT units in Sage)
MIN_CHANGE_MOJOS = 500_000_000         # the silent change pays the sweep fee (about 250 million)
FEE_PER_COST = 6                       # mojos per unit of cost; a full mempool refuses anything under 5
MIN_FEE_PER_COST = 5
TAKE_TIMEOUT_S = 3600                  # the take is made in Sage, outside this script
SWEEP_TIMEOUT_S = 1800
POLL_S = 20
CHIA_PYTHON_ENV = "SP_CHIA_PYTHON"   # the python of a chia-blockchain virtualenv; no default
RUN_DIR_SUFFIX = "-testnet11-sage-silent-offer"
MEASUREMENTS = REPO / "docs" / "measurements"
RUN_FILE = "run.json"
OFFER_FILE = "offer.txt"
NODE_COST = REPO / "scripts" / "node_cost.py"
REF_RUNNER = REPO / "scripts" / "ref_scan_runner.py"
OP_RESERVE_FEE = 52
OP_CREATE_PUZZLE_ANNOUNCEMENT = 62
OP_ASSERT_PUZZLE_ANNOUNCEMENT = 63
OP_ASSERT_CONCURRENT_SPEND = 64
SCANNER_PY_NOTE = ("scanner.py fetches the block's spends in one call and scans the whole block; a block "
                   "it cannot fetch or process raises BlockScanError and is never scanned in part")
SCANNER_PY_COULD_NOT_RUN = "scanner.py cross-check could not run"


# --- run state ---

class Run:
    """The run directory and its run.json (written atomically after every step)."""

    def __init__(self, run_dir):
        self.dir = Path(run_dir)
        self.path = self.dir / RUN_FILE
        self.data = json.loads(self.path.read_text()) if self.path.exists() else {}

    @classmethod
    def load(cls, run_dir) -> "Run":
        return cls(run_dir)

    def save(self) -> None:
        """Write run.json.tmp, then replace run.json: an interrupt never leaves half a record."""
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.dir / (RUN_FILE + ".tmp")
        tmp.write_text(json.dumps(self.data, indent=2) + "\n")
        os.replace(tmp, self.path)


def resolve_run_dir(arg, creating: bool) -> Path:
    """The --run-dir value. Without it only `offer` has a default, a fresh
    docs/measurements/<today UTC>-testnet11-sage-silent-offer (refused when it
    exists already); every other step needs --run-dir, so an existing run, such
    as a committed record, is never picked and written by default."""
    if arg:
        return Path(arg)
    if not creating:
        found = sorted(p.parent.name for p in MEASUREMENTS.glob(f"*{RUN_DIR_SUFFIX}/{RUN_FILE}"))
        sys.exit("pass --run-dir: only `offer` has a default run directory"
                 + (f" (runs under {MEASUREMENTS}: {', '.join(found)})" if found else ""))
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    path = MEASUREMENTS / f"{today}{RUN_DIR_SUFFIX}"
    if path.exists():
        sys.exit(f"{path} exists already: pass --run-dir for a new run")
    return path


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _strip(h: str) -> str:
    return h[2:] if h.startswith("0x") else h


def coin_json(coin: dict) -> dict:
    """A coinset coin dict (bare or {"coin": ...}) as {"id", "parent", "puzzle_hash", "amount"}."""
    coin = coin.get("coin", coin)
    return {
        # The SDK's coin ID: shared.compute_coin_id is wrong for a zero amount
        # (the CAT settlement coin of a take is one).
        "id": sdk_adapter.coin_id_hex(coin),
        "parent": _strip(coin["parent_coin_info"]).lower(),
        "puzzle_hash": _strip(coin["puzzle_hash"]).lower(),
        "amount": coin["amount"],
    }


def coinset_coin(cj: dict) -> dict:
    """A coin_json dict back in coinset's shape, for the adapter's marshalers."""
    return {"parent_coin_info": cj["parent"], "puzzle_hash": cj["puzzle_hash"], "amount": cj["amount"]}


def record_coin(record: dict) -> dict:
    """The coin_json of a detection record (its coin as on chain, wrapped for a CAT)."""
    return coin_json({
        "parent_coin_info": record["parent_coin_id"],
        "puzzle_hash": record["coin_puzzle_hash"],
        "amount": record["amount"],
    })


def _txch(mojos: int) -> str:
    return f"{mojos / 10**12:.12f} TXCH"


def _cat_units(mojos: int) -> str:
    return f"{mojos / 1000:g} CAT units"


# --- chain ---

def fetch_block(height: int) -> dict:
    """The block's coin spends (one get_block_spends call) and its non-coinbase additions."""
    spends = coinset.get_block_spends(height)
    additions = [a for a in coinset.get_additions_and_removals(height)["additions"] if not a.get("coinbase")]
    return {"height": height, "block_spends": spends, "additions": additions}


def sdk_detections(keys, block: dict) -> list:
    """The SDK scan of a whole block for these keys -> detections_to_records dicts.

    The records carry the tweak; they stay in memory (public_detection drops it).
    """
    coin_spends = [
        sdk_adapter.coin_spend_from_record(s["coin"], s["puzzle_reveal"], s["solution"])
        for s in block["block_spends"]
    ]
    additions = [sdk_adapter.coin_from_addition(a) for a in block["additions"]]
    tweak_data = sdk_adapter.tweak_data_from_block_spends(coin_spends, additions)
    scan_sk = keys.scan_sk()
    detections = sdk_adapter.scan_from_tweaks(
        scan_sk, keys.spend_pk(), tweak_data, sdk_adapter.label_registry(scan_sk, []), shared.K_MAX
    )
    return sdk_adapter.detections_to_records(detections, block_height=block["height"])


def public_detection(record: dict) -> dict:
    """A detection as recorded: no tweak."""
    return {
        "coin_id": record["coin_id"],
        "parent_coin_id": record["parent_coin_id"],
        "k": record["k"],
        "label": record["label"],
        "amount": record["amount"],
        "asset_id": None if record["wrapper"] is None else record["wrapper"]["asset_id"],
    }


def by_k(detections: list) -> list:
    """Detections in a fixed order (k, then coin ID), so equal sets compare equal."""
    return sorted(detections, key=lambda d: (d["k"], d["coin_id"]))


def reference_detections(block: dict, keyfile) -> tuple:
    """The CHIP-0057 reference scan of a block, from its tweak list and wrapper list.

    Runs scripts/ref_scan_runner.py in its own isolated interpreter
    (``sys.executable -I``; the reference's shared.py and scanner.py share names
    with this repository's). The block goes through a temporary file, never the
    run directory (a testnet block is about 1.5 MB); the runner gets the keyfile's
    path, never a key. SP_REFERENCE_ROOT passes through the environment.

    Returns ``(summary, detections)``: ``{"tweak_points", "wrappers"}`` and the
    runner's detection dicts, which carry the tweak (kept in memory, compared,
    never recorded). Exits 1 with the runner's message when it fails.
    """
    with tempfile.TemporaryDirectory(prefix="sp-ref-block-") as tmp:
        path = Path(tmp) / "block.json"
        path.write_text(json.dumps(block))
        result = subprocess.run(
            [sys.executable, "-I", str(REF_RUNNER), str(path), str(Path(keyfile).resolve())],
            capture_output=True, text=True, check=False,
        )
    if result.returncode != 0:
        sys.exit(f"the reference scanner failed: {result.stderr.strip()}")
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    if not lines:
        sys.exit("the reference scanner printed nothing")
    summary = json.loads(lines[0])["summary"]
    return summary, [json.loads(line) for line in lines[1:]]


def _with_tweak(record: dict) -> dict:
    return {**public_detection(record), "tweak": record["tweak"]}


def compare_detections(reference: list, sdk: list) -> dict:
    """Compare the reference's detections with the SDK records of the same block.

    ``agree``: the same coins with the same (coin ID, k, label, asset ID, amount);
    ``tweaks_agree``: every coin found by both has the same tweak. The two
    ``only_*`` lists hold the public form (no tweak) of what one found alone.
    """
    sdk = [_with_tweak(r) for r in sdk]

    def key(d):
        return (d["coin_id"], d["k"], d["label"], d["asset_id"], d["amount"])

    ref_keys, sdk_keys = {key(d) for d in reference}, {key(d) for d in sdk}
    ref_tweaks = {d["coin_id"]: d["tweak"] for d in reference}
    sdk_tweaks = {d["coin_id"]: d["tweak"] for d in sdk}
    common = set(ref_tweaks) & set(sdk_tweaks)

    def public(d):
        return {k: v for k, v in d.items() if k != "tweak"}

    return {
        "agree": ref_keys == sdk_keys and len(reference) == len(sdk),
        "tweaks_agree": all(ref_tweaks[c] == sdk_tweaks[c] for c in common),
        "only_reference": by_k([public(d) for d in reference if key(d) not in sdk_keys]),
        "only_sdk": by_k([public(d) for d in sdk if key(d) not in ref_keys]),
    }


def _announcement_ids(entry: dict, conditions: list) -> set:
    """The IDs of the puzzle announcements a spend makes: sha256(puzzle hash || message)."""
    puzzle_hash = bytes.fromhex(_strip(entry["coin"]["puzzle_hash"]))
    return {
        hashlib.sha256(puzzle_hash + bytes.fromhex(c["args"][0])).hexdigest()
        for c in conditions if c["opcode"] == OP_CREATE_PUZZLE_ANNOUNCEMENT and c["args"]
    }


def trade_spends(block: dict, maker_coin_id: str, asset_id: str) -> list:
    """The spends of a block that belong to the trade of the maker coin, in block order.

    Starting from the maker coin's spend, repeat until nothing is added: a
    settlement coin (bare, or under the asset's CAT layer) whose parent is in the
    set or whose puzzle announcement a spend of the set asserts; the spent parent
    of a settlement coin of the set; every spend whose ASSERT_CONCURRENT_SPEND
    names a coin of the set, and every spend such a condition of the set names.
    Only settlement coins linked to the trade count: another offer settled in the
    same block is left out.
    """
    entries = block["block_spends"]
    ids = [coin_json(s["coin"])["id"] for s in entries]
    by_id = dict(zip(ids, entries))
    settlement = {sdk_adapter.settlement_puzzle_hash().hex(), sdk_adapter.settlement_puzzle_hash(asset_id).hex()}

    conditions = {}
    for coin_id, entry in by_id.items():
        try:
            conditions[coin_id] = sdk_adapter.spend_conditions(entry)
        except ValueError:  # a spend that does not run: it can link nothing
            conditions[coin_id] = []

    def is_settlement(coin_id):
        return _strip(by_id[coin_id]["coin"]["puzzle_hash"]).lower() in settlement

    def parent(coin_id):
        return _strip(by_id[coin_id]["coin"]["parent_coin_info"]).lower()

    def args_of(coin_id, opcode):
        return {c["args"][0] for c in conditions[coin_id] if c["opcode"] == opcode and c["args"]}

    announces = {c: _announcement_ids(by_id[c], conditions[c]) for c in ids if is_settlement(c)}
    chosen = {maker_coin_id} & set(by_id)
    while True:
        asserted = set().union(*(args_of(c, OP_ASSERT_PUZZLE_ANNOUNCEMENT) for c in chosen)) if chosen else set()
        named = set().union(*(args_of(c, OP_ASSERT_CONCURRENT_SPEND) for c in chosen)) if chosen else set()
        added = set()
        for coin_id in ids:
            if coin_id in chosen:
                if is_settlement(coin_id) and parent(coin_id) in by_id:
                    added.add(parent(coin_id))
                continue
            if is_settlement(coin_id) and (parent(coin_id) in chosen or announces[coin_id] & asserted):
                added.add(coin_id)
            elif coin_id in named or args_of(coin_id, OP_ASSERT_CONCURRENT_SPEND) & chosen:
                added.add(coin_id)
        added -= chosen
        if not added:
            break
        chosen |= added
    return [entry for coin_id, entry in zip(ids, entries) if coin_id in chosen]


def trade_additions(block: dict, spends: list) -> list:
    """The block's additions created by a spend of ``spends``."""
    spent = {coin_json(s["coin"])["id"] for s in spends}
    return [a for a in block["additions"] if coin_json(a)["parent"] in spent]


def write_fixture(path, block: dict, spends: list, expected: list) -> None:
    """A trimmed fixture of the trade: its own spends and additions, and the
    maker's expected detections (public form, no tweak)."""
    data = {
        "source": f"testnet11 block {block['height']}, the trade's own spends "
                  "(scripts/sage_silent_offer.py scan --fixture)",
        "height": block["height"],
        "block_spends": spends,
        "additions": trade_additions(block, spends),
        "expected": expected,
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")


def wait_spent(coin_id: str, timeout: float, poll: float) -> int:
    """Poll coinset until the coin is spent in a block; return that height."""
    deadline = time.monotonic() + timeout
    while True:
        rec = coinset.get_coin_record(coin_id, optional=True)
        if rec and rec.get("spent") and (rec.get("spent_block_index") or 0) > 0:
            return rec["spent_block_index"]
        if time.monotonic() >= deadline:
            sys.exit(f"timed out after {timeout:g} s: coin {coin_id} is not spent yet (run the step again to wait more)")
        print(f"  waiting for coin {coin_id[:16]}... to be spent", flush=True)
        time.sleep(poll)


def wait_confirmed(coin_ids: list, timeout: float, poll: float) -> dict:
    """Poll coinset until every coin has a confirmed_block_index; return {id: height}."""
    deadline = time.monotonic() + timeout
    confirmed = {}
    while True:
        for coin_id in coin_ids:
            if coin_id in confirmed:
                continue
            rec = coinset.get_coin_record(coin_id, optional=True)
            if rec and (rec.get("confirmed_block_index") or 0) > 0:
                confirmed[coin_id] = rec["confirmed_block_index"]
        waiting = [c for c in coin_ids if c not in confirmed]
        if not waiting:
            return {c: confirmed[c] for c in coin_ids}
        if time.monotonic() >= deadline:
            sys.exit(f"timed out after {timeout:g} s waiting for confirmation of: {', '.join(waiting)} "
                     "(run the step again to wait more)")
        print(f"  waiting for {len(waiting)} coin(s) to be confirmed", flush=True)
        time.sleep(poll)


def node_cost(bundle) -> int:
    """The node-exact cost of a bundle: scripts/node_cost.py in the chia venv.

    CHIA_ROOT and CHIA_KEYS_ROOT point at fresh temporary directories (a full
    node's own ~/.chia is never touched), and the environment holds only PATH
    besides them. The interpreter is $SP_CHIA_PYTHON; there is no default.
    """
    python = os.environ.get(CHIA_PYTHON_ENV)
    if not python:
        sys.exit(f"{CHIA_PYTHON_ENV} is not set: the node-exact cost runner needs the python of a "
                 "chia-blockchain virtualenv")
    if not Path(python).exists():
        sys.exit(f"the chia venv interpreter {python} is missing: set {CHIA_PYTHON_ENV} to a chia-blockchain python")
    roots = [tempfile.mkdtemp(prefix="sp-chia-root-"), tempfile.mkdtemp(prefix="sp-chia-keys-")]
    try:
        with tempfile.TemporaryDirectory(prefix="sp-bundle-") as tmp:
            path = Path(tmp) / "bundle.bin"
            path.write_bytes(sdk_adapter.bundle_bytes(bundle))
            env = {"PATH": os.environ.get("PATH", ""), "CHIA_ROOT": roots[0], "CHIA_KEYS_ROOT": roots[1]}
            result = subprocess.run(
                [python, "-I", str(NODE_COST), str(path)],
                capture_output=True, text=True, env=env, check=False,
            )
    finally:
        for root in roots:
            shutil.rmtree(root, ignore_errors=True)
    if result.returncode != 0:
        sys.exit(f"the cost runner failed ({CHIA_PYTHON_ENV}={python}): {result.stderr.strip()}")
    return int(result.stdout.strip())


# --- steps ---

def cmd_offer(run: Run, args, mnemonic: str) -> None:
    """Build the maker-silent offer from one t1 coin; write offer.txt and run.json."""
    if "offer" in run.data:
        sys.exit(f"this run already made an offer (maker coin {run.data['offer']['maker_coin']['id']}); "
                 "start a new --run-dir")
    maker_ph = sdk_adapter.wallet_puzzle_hash(mnemonic, 0)
    minimum = args.xch + MIN_CHANGE_MOJOS
    if args.coin:
        coin_id = _strip(args.coin).lower()
    else:
        records = coinset.get_coin_records_by_puzzle_hash(maker_ph.hex()) or []
        candidates = [r for r in records if not r.get("spent") and r["coin"]["amount"] >= minimum]
        if not candidates:
            sys.exit(f"no unspent coin of at least {minimum} mojos at the index-0 puzzle hash {maker_ph.hex()}")
        coin_id = coin_json(min(candidates, key=lambda r: r["coin"]["amount"])["coin"])["id"]

    rec = coinset.get_coin_record(coin_id)
    if rec.get("spent"):
        sys.exit(f"the maker coin {coin_id} is spent")
    maker_coin = coin_json(rec["coin"])
    if maker_coin["id"] != coin_id:
        sys.exit(f"coinset returned coin {maker_coin['id']} for {coin_id}")
    if maker_coin["amount"] < minimum:
        sys.exit(f"the maker coin holds {maker_coin['amount']} mojos; at least {minimum} are needed "
                 f"(the offered {args.xch} plus {MIN_CHANGE_MOJOS} of change for the sweep fee)")
    try:
        built = sdk_adapter.build_maker_silent_offer(mnemonic, rec["coin"], args.asset_id, args.xch, args.cat)
    except ValueError as exc:
        sys.exit(f"cannot build the offer: {exc}")

    run.dir.mkdir(parents=True, exist_ok=True)
    offer_bytes = (built["offer"] + "\n").encode()
    tmp = run.dir / (OFFER_FILE + ".tmp")
    tmp.write_bytes(offer_bytes)
    os.replace(tmp, run.dir / OFFER_FILE)
    run.data["run"] = {
        "script": "scripts/sage_silent_offer.py",
        "sdk_wheel": sdk_adapter.sdk_wheel_version(),
        "network": "testnet11",
        # The maker's static silent payment address (public): every later step
        # refuses a -f keyfile that does not reproduce it (check_keyfile).
        "maker_address": built["requested_address"],
    }
    run.data["offer"] = {
        "built_at": _now(),
        "maker_coin": maker_coin,
        "offered": built["offered"],
        "requested": built["requested"],
        "asset_id": built["asset_id"],
        "nonce": built["nonce"],
        "change": built["change"],
        "requested_address": built["requested_address"],
        "offer_sha256": hashlib.sha256(offer_bytes).hexdigest(),
        "offer_text": built["offer"],
        "offer_chars": len(built["offer"]),
    }
    run.save()

    print("Maker-silent offer built with the SDK (a plain SDK offer, not one Sage made)")
    print(f"  maker coin:   {maker_coin['id']} ({maker_coin['amount']} mojos)")
    print(f"  offered:      {built['offered']} mojos of XCH ({_txch(built['offered'])})")
    print(f"  requested:    {built['requested']} mojos of CAT {built['asset_id']} "
          f"({_cat_units(built['requested'])} in Sage)")
    print(f"  paid to:      {built['requested_address']} (k = 0)")
    print(f"  change:       {built['change']} mojos to the maker's change address (k = 1, label 0)")
    print(f"  nonce:        {built['nonce']}")
    print(f"  run dir:      {run.dir}")
    print(f"  offer file:   {run.dir / OFFER_FILE} ({len(built['offer'])} characters, "
          f"sha256 {run.data['offer']['offer_sha256']})")
    print()
    print("Do not import this offer anywhere before you have decided to hand it over.")
    print(built["offer"])


SAGE_NOTE = (
    "a plain SDK offer, not one Sage made: its XCH side is the maker's own coin, it carries no "
    "ASSERT_BEFORE_SECONDS_ABSOLUTE condition, the maker's change goes to an unhinted one-time "
    "puzzle hash; its CAT request is encoded as Sage encodes one (p amount (p))"
)


def cmd_preflight(run: Run, args, mnemonic: str) -> None:
    """Check offer.txt as it is on disk: unchanged, CHIP-0057's rule, the signature, the chain.

    Never prints the offer text: handing it over is your decision, taken after this step.
    """
    offer = run.data.get("offer")
    if not offer:
        sys.exit("this run has no offer: run `offer` first")
    path = run.dir / OFFER_FILE
    if not path.exists():
        sys.exit(f"{path} is missing")
    data = path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    if sha != offer["offer_sha256"]:
        sys.exit(f"offer.txt changed since it was built (sha256 {sha}, built {offer['offer_sha256']})")
    maker = offer["maker_coin"]
    rec = coinset.get_coin_record(maker["id"])
    if rec.get("spent"):
        sys.exit(f"the maker coin is spent: the offer is taken or cancelled (coin {maker['id']})")
    try:
        checks = sdk_adapter.check_maker_offer(
            data.decode().strip(), mnemonic, coinset_coin(maker), offer["asset_id"], offer["offered"],
            offer["requested"],
        )
    except Exception as exc:  # check_maker_offer does not raise; if it ever does, record it as a failure
        checks = [{"name": "the offer checks run", "ok": False, "detail": f"{type(exc).__name__}: {exc}"}]
    state = (coinset.get_blockchain_state() or {}).get("blockchain_state", {})
    mempool = {k: state[k] for k in ("mempool_cost", "mempool_max_total_cost", "mempool_size") if k in state}
    if mempool.get("mempool_cost") is not None and mempool.get("mempool_max_total_cost"):
        mempool["fill_percent"] = round(100 * mempool["mempool_cost"] / mempool["mempool_max_total_cost"], 1)
    run.data["preflight"] = {
        "checked_at": _now(),
        "offer_sha256": sha,
        "checks": [{"name": c["name"], "ok": c["ok"]} for c in checks],
        "maker_coin_unspent": True,
        "mempool": mempool,
        "sage_made": False,
        "note": SAGE_NOTE,
    }
    run.save()

    print(f"Pre-flight of {path} (sha256 {sha}, unchanged since it was built)")
    for c in checks:
        line = f"  {'PASS' if c['ok'] else 'FAIL'}  {c['name']}"
        print(line if c["ok"] or not c["detail"] else f"{line}: {c['detail']}")
    print(f"  maker coin:  {maker['id']} ({maker['amount']} mojos), unspent on coinset")
    print(f"  offered:     {offer['offered']} mojos of XCH ({_txch(offer['offered'])} in Sage)")
    print(f"  requested:   {offer['requested']} mojos of CAT {offer['asset_id']} "
          f"({_cat_units(offer['requested'])} in Sage)")
    print(f"  change:      {offer['change']} mojos, silent (k = 1, label 0)")
    if "fill_percent" in mempool:
        print(f"  mempool:     {mempool['fill_percent']}% full: the taker sets a fee of about 6 mojos per unit of cost")
    print(f"  kind:        {SAGE_NOTE}")
    print(f"  run dir:     {run.dir}")
    if not all(c["ok"] for c in checks):
        sys.exit("pre-flight failed: do not hand this offer over")
    print("Pre-flight passed. The offer text is in offer.txt; hand it over only once you have decided to.")


def cmd_scan(run: Run, args, mnemonic: str) -> None:
    """Find the trade block (the maker coin's spend) and the maker's two outputs in it."""
    offer = run.data.get("offer")
    if not offer:
        sys.exit("this run has no offer: run `offer` first")
    keys = sdk_adapter.keys_from_mnemonic(mnemonic)
    maker_id = offer["maker_coin"]["id"]
    if args.height is None:
        maker_spent = wait_spent(maker_id, args.timeout, args.poll)
        height = maker_spent
    else:
        height = args.height
        rec = coinset.get_coin_record(maker_id, optional=True)
        maker_spent = (rec or {}).get("spent_block_index") or None

    block = fetch_block(height)
    records = sdk_detections(keys, block)
    found = by_k([public_detection(r) for r in records])

    # The detector is the CHIP-0057 reference, from the block's tweak list and
    # wrapper list; the SDK path and scanner.py are cross-checks.
    ref_summary, reference = reference_detections(block, args.mnemonic_file)
    comparison = compare_detections(reference, records)
    ref_public = by_k([{k: v for k, v in d.items() if k != "tweak"} for d in reference])
    # The recorded summary names the count of the reference's block_tweak_points
    # "points": the record is audited for the word "tweak" (only tweaks_agree may carry it).
    ref_recorded = {"points": ref_summary["tweak_points"], "wrappers": ref_summary["wrappers"]}
    # A trade already agreed and confirmed is never replaced by a re-scan that
    # disagrees or finds other coins: that result goes under trade.rescan.
    existing = run.data.get("trade") or {}
    confirmed_trade = existing.get("agree") is True and "height" in existing and bool(existing.get("confirmed"))
    if not (comparison["agree"] and comparison["tweaks_agree"]):
        disagreement = {
            "scanned_height": height,
            "agree": comparison["agree"],
            "tweaks_agree": comparison["tweaks_agree"],
            "detections": {"reference": ref_public, "sdk": found},
            "reference_summary": ref_recorded,
        }
        if confirmed_trade:
            run.data["trade"] = {**existing, "rescan": disagreement}
        else:
            run.data["trade"] = disagreement
        run.save()
        print(f"block {height}: the reference scanner and the SDK disagree")
        print(f"  reference: {json.dumps(ref_public)}")
        print(f"  sdk:       {json.dumps(found)}")
        if not comparison["tweaks_agree"]:
            print("  the tweaks of a coin both found differ")
        sys.exit("the reference and the SDK do not agree: the trade is not recorded as detected")

    previous = ((run.data.get("trade") or {}).get("detections") or {}).get("scanner_py")
    if args.skip_scanner_py:
        scanner_py = previous if previous and not previous.get("skipped") else {"skipped": True}
    else:
        try:
            cli = by_k([public_detection(r) for r in scanner.process_block(
                height, keys.scan_sk(), keys.spend_pk(), sdk_adapter.label_registry(keys.scan_sk(), [])
            )])
        except scanner.BlockScanError as e:
            # The block could not be fetched or processed: the cross-check did
            # not run. Inconclusive, and no verdict on the reference's result.
            scanner_py = {"detections": [], "inconclusive": True, "note": SCANNER_PY_NOTE,
                          "error": f"{SCANNER_PY_COULD_NOT_RUN}: {e}"}
        else:
            scanner_py = {"detections": cli, "inconclusive": len(cli) == 0, "note": SCANNER_PY_NOTE}

    cat_payment = [
        r for r in records
        if r["k"] == 0 and r["label"] is None and r["wrapper"] is not None
        and r["wrapper"]["asset_id"] == offer["asset_id"] and r["amount"] == offer["requested"]
    ]
    change = [
        r for r in records
        if r["k"] == 1 and r["label"] == 0 and r["wrapper"] is None
        and r["amount"] == offer["change"] and r["parent_coin_id"] == maker_id
    ]
    if len(cat_payment) != 1 or len(change) != 1:
        print(f"block {height}: the maker's scan found {len(found)} output(s):")
        for d in found:
            print(f"  {json.dumps(d)}")
        sys.exit("expected exactly one CAT payment at k = 0 and one silent change at k = 1 (label 0)")
    cat_payment, change = cat_payment[0], change[0]
    change_coin, cat_coin = record_coin(change), record_coin(cat_payment)

    offered = [
        coin_json(a) for a in block["additions"]
        if coin_json(a)["parent"] == maker_id and coin_json(a)["amount"] == offer["offered"]
        and coin_json(a)["id"] != change_coin["id"]
    ]
    if len(offered) != 1:
        sys.exit(f"block {height}: expected one offered XCH coin from the maker coin, found {len(offered)}")
    coins = [offered[0], change_coin, cat_coin]
    confirmed = wait_confirmed([c["id"] for c in coins], args.timeout, args.poll)
    late = {c: h for c, h in confirmed.items() if h != height}
    if late:
        sys.exit(f"coins confirmed outside the trade block {height}: {late}")

    trade = {
        "height": height,
        "maker_coin_spent_height": maker_spent,
        "coins": coins,
        "confirmed": confirmed,
        "cat_payment_coin_id": cat_payment["coin_id"],
        "change_coin_id": change["coin_id"],
        "cat_parent_coin_id": cat_payment["parent_coin_id"],
        "agree": True,
        "tweaks_agree": True,
        "detections": {"reference": ref_public, "sdk": found, "scanner_py": scanner_py},
        "reference_summary": ref_recorded,
        "block": {"spends": len(block["block_spends"]), "additions": len(block["additions"])},
    }
    claimed = ("height", "coins", "confirmed", "cat_payment_coin_id", "change_coin_id", "cat_parent_coin_id")
    if confirmed_trade and any(trade[k] != existing.get(k) for k in claimed):
        run.data["trade"] = {**existing, "rescan": {
            "scanned_height": height, "agree": True, "tweaks_agree": True, "differs_from_the_recorded_trade": True,
            **{k: trade[k] for k in claimed}, "detections": trade["detections"],
        }}
        run.save()
        sys.exit(f"block {height}: this scan finds other coins than the recorded trade (height {existing['height']}); "
                 "the recorded trade is kept and this result is under trade.rescan")
    if "rescan" in existing:
        trade["rescan"] = existing["rescan"]
    run.data["trade"] = trade
    run.save()
    if args.fixture:
        write_fixture(args.fixture, block, trade_spends(block, maker_id, offer["asset_id"]), found)

    print(f"Trade block {height}: {len(block['block_spends'])} spends, {len(block['additions'])} additions")
    print(f"  reference scanner: {ref_summary['tweak_points']} tweak point(s), "
          f"{len(ref_summary['wrappers'])} wrapper(s), {len(ref_public)} detection(s); "
          "the SDK agrees, tweaks equal")
    if scanner_py.get("skipped"):
        print("  scanner.py: skipped")
    elif scanner_py.get("error"):
        print(f"  {scanner_py['error']} (inconclusive)")
    else:
        verdict = "inconclusive (found nothing)" if scanner_py["inconclusive"] else (
            "agrees" if scanner_py["detections"] == found else "DIFFERS (recorded)")
        print(f"  scanner.py: {len(scanner_py['detections'])} detection(s), {verdict}")
    if args.fixture:
        print(f"  fixture: {args.fixture}")
    print(f"  CAT payment:  {cat_payment['coin_id']} k = 0, {cat_payment['amount']} mojos of CAT "
          f"{offer['asset_id']}, parent {cat_payment['parent_coin_id']} (CAT settlement coin)")
    print(f"  change:       {change['coin_id']} k = 1, label 0, {change['amount']} mojos of XCH")
    print(f"  offered XCH:  {offered[0]['id']} ({offered[0]['amount']} mojos at the settlement puzzle hash)")
    print(f"  confirmed at height {height}")


def sweep_outcome(spent_ids: list, expected: list) -> str:
    """What coinset shows of a pushed sweep: "unspent", "confirmed" or "spent_elsewhere".

    * "unspent": no swept coin is spent.
    * "confirmed": a swept coin is spent and every expected new coin exists (the
      sweep creates its coins in the block that spends the swept coins).
    * "spent_elsewhere": a swept coin (one or both) is spent but the sweep's new
      coins do not exist: another transaction spent it, and the sweep can never
      confirm.

    The swept coins exist on chain, so a failed read of one is an error, never
    taken for "unspent" (which could record a sweep as dropped); a failed read
    of a new coin is an error too, never taken for "does not exist" (which would
    report the proceeds as gone).
    """
    try:
        states = [coinset.get_coin_record(coin_id) for coin_id in spent_ids]
    except RuntimeError as exc:
        sys.exit(f"could not read the swept coins from coinset ({exc}); run the step again (nothing pushed)")
    if not any(s and s.get("spent") for s in states):
        return "unspent"
    try:
        present = [coinset.get_coin_record_or_missing(c["id"]) is not None for c in expected]
    except RuntimeError as exc:
        sys.exit(f"could not read the sweep's new coins from coinset ({exc}); run the step again (nothing pushed)")
    if all(present):
        return "confirmed"
    return "spent_elsewhere"


def wait_sweep(spent_ids: list, expected: list, timeout: float, poll: float) -> str:
    """Poll ``sweep_outcome`` until it is not "unspent" or ``timeout`` passes; return it."""
    deadline = time.monotonic() + timeout
    while True:
        outcome = sweep_outcome(spent_ids, expected)
        if outcome != "unspent" or time.monotonic() >= deadline:
            return outcome
        print("  waiting for the sweep to be spent in a block", flush=True)
        time.sleep(poll)


def in_mempool(bundle_id: str) -> bool:
    """True when coinset's mempool holds the bundle (raises RuntimeError when unreadable)."""
    return _strip(bundle_id).lower() in {_strip(t).lower() for t in coinset.get_all_mempool_tx_ids()}


def resume_sweep(run: Run, args, sweep: dict) -> None:
    """A push was attempted already: never push again.

    * A swept coin is spent and the expected new coins exist: wait for their
      confirmation and record the height.
    * A swept coin (one or both) is spent but the expected coins do not exist:
      another transaction spent it; exit 1 at once.
    * The coins are unspent and push_tx accepted the push (``push_result``): the
      sweep is pending; wait for it up to ``--timeout``. Then, if the bundle is
      still in coinset's mempool, ask for another wait; if it is not (and the
      coins are still unspent), it was dropped: record
      ``push_result.dropped_at`` and exit 1 asking for a new dry run, which must
      be approved again. A recorded drop exits 1 at once on a re-run.
    * The coins are unspent and the push was rejected or raised: exit 1; pushing
      again needs a newly approved dry run.
    * The coins are unspent and no result was recorded (interrupted during the
      push): exit 1 saying the outcome is unknown.
    """
    plan = run.data.get("sweep_plan") or {}
    spent_ids = sweep.get("spent") or plan.get("spent") or []
    expected = sweep.get("expected") or plan.get("expected") or []
    attempted = sweep["push_attempted_at"]
    if not spent_ids or not expected:
        sys.exit(f"a push was attempted at {attempted}, but run.json names no swept or expected coins")
    result = sweep.get("push_result") or {}
    spent_elsewhere = (f"a swept coin is spent, but the sweep's new coins do not exist: it was spent by another "
                       f"transaction, not by the push attempted at {attempted}; the proceeds are gone or elsewhere "
                       "and this sweep can never confirm (nothing pushed)")

    def dropped(at):
        return (f"the push accepted at {attempted} was dropped: it is no longer in the mempool (found so at {at}) "
                "and the swept coins are unspent, so it will not confirm. Nothing was pushed again. To sweep, "
                "run a new dry run (sweep without --broadcast), approve it again, then remove "
                "sweep.push_attempted_at from run.json and run sweep --broadcast")

    outcome = sweep_outcome(spent_ids, expected)
    if outcome == "spent_elsewhere":
        sys.exit(spent_elsewhere)
    if outcome == "confirmed":
        print(f"A push was attempted at {attempted} and the swept coins are spent: "
              "waiting for the new coins (no new push)")
    elif result.get("dropped_at"):
        sys.exit(dropped(result["dropped_at"]))
    elif result.get("success") is True:
        print(f"The push at {attempted} was accepted ({result.get('status')}) and the swept coins are not "
              "spent yet: the sweep is pending; waiting for it (no new push)")
        outcome = wait_sweep(spent_ids, expected, args.timeout, args.poll)
        if outcome == "unspent":
            bundle_id = sweep.get("bundle_id") or plan.get("bundle_id")
            if not bundle_id:
                sys.exit(f"timed out after {args.timeout:g} s: the sweep is not in a block, and run.json names no "
                         "bundle ID to look for in the mempool (nothing pushed)")
            try:
                pending = in_mempool(bundle_id)
            except RuntimeError as exc:
                sys.exit(f"timed out after {args.timeout:g} s: the sweep is not in a block, and the mempool could "
                         f"not be read ({exc}); run the step again (nothing pushed)")
            if pending:
                sys.exit(f"timed out after {args.timeout:g} s: the sweep is still in the mempool, not in a block "
                         "yet (run the step again to wait more)")
            # A bundle also leaves the mempool when it is farmed: look at the coins again.
            outcome = sweep_outcome(spent_ids, expected)
            if outcome == "unspent":
                at = _now()
                run.data["sweep"]["push_result"] = {**result, "dropped_at": at}
                run.save()
                sys.exit(dropped(at))
        if outcome == "spent_elsewhere":
            sys.exit(spent_elsewhere)
    elif result.get("success") is False or "error" in sweep:
        error = result.get("error") or sweep.get("error")
        sys.exit(f"a push was attempted at {attempted} and rejected ({error}), and the coins are unspent; "
                 "run and approve a new dry run, then remove sweep.push_attempted_at from run.json to push again")
    else:
        sys.exit(f"a push was attempted at {attempted}, its result was not recorded (interrupted), and the coins "
                 "are unspent: it may still be pending, or it was rejected or dropped. Run the step again later; "
                 "if they stay unspent, run and approve a new dry run, then remove sweep.push_attempted_at from run.json "
                 "to push again")
    confirmed = wait_confirmed([c["id"] for c in expected], args.timeout, args.poll)
    height = max(confirmed.values())
    run.data["sweep"] = {
        **sweep,
        "height": height,
        "coins": expected,
        "confirmed": confirmed,
        "spent": spent_ids,
        "fee": plan.get("fee"),
        "cost": plan.get("cost"),
        "final_cost": plan.get("final_cost"),
    }
    run.save()
    print(f"  confirmed at height {height}")


def _coin_key(coin: dict) -> tuple:
    return (coin["id"], coin["parent"], coin["puzzle_hash"], coin["amount"])


def verify_sweep(bundle, records: list, expected: list, dest_ph: bytes, fee: int) -> list:
    """Check, from the bundle itself, that a sweep pays exactly ``expected`` to t1.

    Reads the coins the bundle spends and creates (``sdk_adapter.bundle_coin_flows``,
    every spend's puzzle run on its solution) and requires:

    * it spends exactly the detected coins of ``records``;
    * it creates exactly the coins of ``expected`` (ID, parent, puzzle hash, amount);
    * every XCH coin of ``expected`` is at ``dest_ph`` and every CAT coin at the
      asset's CAT puzzle hash around ``dest_ph``, each a child of a swept coin of
      the same asset;
    * per asset, what is spent equals what is created, plus ``fee`` for XCH, and
      in total the inputs equal the outputs plus ``fee``.

    Returns the XCH destination puzzle hashes (hex) as read from the bundle.
    Raises ``ValueError`` naming the first difference.
    """
    flows = sdk_adapter.bundle_coin_flows(bundle)
    asset_of_record = {r["coin_id"]: None if r["wrapper"] is None else r["wrapper"]["asset_id"] for r in records}
    spent_ids = sorted(c["id"] for c in flows["spent"])
    if spent_ids != sorted(asset_of_record):
        raise ValueError(f"the bundle spends {spent_ids}, not the detected coins {sorted(asset_of_record)}")
    if sorted(map(_coin_key, flows["created"])) != sorted(map(_coin_key, expected)):
        raise ValueError(f"the bundle creates {[_coin_key(c) for c in flows['created']]}, "
                         f"not the expected coins {[_coin_key(c) for c in expected]}")
    xch_dest = dest_ph.hex()
    totals = {}
    for c in expected:
        asset = c["asset_id"]
        want = xch_dest if asset is None else sdk_adapter.cat_puzzle_hash(asset, dest_ph).hex()
        if c["puzzle_hash"] != want:
            raise ValueError(f"the sweep pays coin {c['id']} to puzzle hash {c['puzzle_hash']}, "
                             "not to t1's index-0 puzzle hash")
        if asset_of_record.get(c["parent"], "absent") != asset:
            raise ValueError(f"coin {c['id']} is not the child of a swept coin of its asset (parent {c['parent']})")
        totals[asset] = totals.get(asset, 0) - c["amount"]
    for c in flows["spent"]:
        asset = asset_of_record[c["id"]]
        totals[asset] = totals.get(asset, 0) + c["amount"]
    if totals.get(None, 0) != fee or any(v != 0 for a, v in totals.items() if a is not None):
        raise ValueError(f"spent minus created, per asset, is {totals}: the XCH difference must be the fee {fee} "
                         "and every CAT's zero")
    spent_total = sum(c["amount"] for c in flows["spent"])
    created_total = sum(c["amount"] for c in flows["created"])
    if spent_total != created_total + fee:
        raise ValueError(f"the inputs ({spent_total} mojos) do not equal the outputs ({created_total}) plus the fee {fee}")
    return sorted({c["puzzle_hash"] for c in flows["created"] if c["puzzle_hash"] == xch_dest})


def cmd_sweep(run: Run, args, mnemonic: str) -> None:
    """Spend the CAT payment and the silent change to t1's index-0 puzzle hash."""
    trade = run.data.get("trade")
    if not trade or trade.get("agree") is not True or "height" not in trade:
        sys.exit("this run has no detected trade: run `scan` first")
    sweep = run.data.get("sweep") or {}
    if sweep.get("height"):
        sys.exit(f"already swept at {sweep['height']}")
    if args.broadcast and sweep.get("push_attempted_at"):
        resume_sweep(run, args, sweep)
        return
    keys = sdk_adapter.keys_from_mnemonic(mnemonic)
    block = fetch_block(trade["height"])
    wanted = {trade["cat_payment_coin_id"], trade["change_coin_id"]}
    records = [r for r in sdk_detections(keys, block) if r["coin_id"] in wanted]
    if {r["coin_id"] for r in records} != wanted:
        sys.exit(f"block {trade['height']} no longer shows both recorded maker outputs")
    for record in records:
        rec = coinset.get_coin_record(record["coin_id"])
        if rec.get("spent"):
            sys.exit(f"coin {record['coin_id']} is already spent")
    cat_parents = {
        coin_json(s["coin"])["id"]: s for s in block["block_spends"]
        if coin_json(s["coin"])["id"] == trade["cat_parent_coin_id"]
    }
    dest_ph = sdk_adapter.wallet_puzzle_hash(mnemonic, 0)

    def build(fee):
        try:
            return sdk_adapter.build_detected_sweep(keys.spend_sk(), records, cat_parents, dest_ph, fee)
        except ValueError as exc:
            sys.exit(f"cannot build the sweep: {exc}")

    cost = node_cost(build(1)["bundle"])
    fee = math.ceil(FEE_PER_COST * cost)
    swept = build(fee)
    # What the bundle pays, and to whom, is read from the bundle, not from the builder.
    try:
        destinations = verify_sweep(swept["bundle"], records, swept["expected"], dest_ph, fee)
    except ValueError as exc:
        sys.exit(f"the sweep bundle does not pay what it should: {exc}")
    final_cost = node_cost(swept["bundle"])
    if fee < MIN_FEE_PER_COST * final_cost:
        sys.exit(f"the fee {fee} is under {MIN_FEE_PER_COST} mojos per unit of the bundle's cost {final_cost}")
    swept_coins = [coinset_coin(record_coin(r)) for r in records]
    try:
        sdk_adapter.check_bundle_in_simulator(swept["bundle"], swept_coins)
    except ValueError as exc:
        sys.exit(f"local check failed: {exc}")
    bid = sdk_adapter.bundle_id(swept["bundle"])
    plan = {
        "fee": fee,
        "cost": cost,
        "final_cost": final_cost,
        "fee_per_cost": round(fee / final_cost, 3),
        "wheel_cost": sdk_adapter.wheel_spend_bundle_cost(swept["bundle"]),
        "bundle_id": bid,
        "spent": swept["spent"],
        "expected": swept["expected"],
        "local_check": "accepted",
    }

    print(f"Sweep: {len(swept['spent'])} coins spent, fee {fee} mojos ({_txch(fee)}), "
          f"cost {final_cost} (fee set from cost {cost} at {FEE_PER_COST} mojos per unit), "
          "local check: accepted")
    for coin_id in swept["spent"]:
        print(f"  spends   {coin_id}")
    for coin in swept["expected"]:
        asset = "XCH" if coin["asset_id"] is None else f"CAT {coin['asset_id']}"
        print(f"  creates  {coin['id']} {coin['amount']} mojos of {asset} at puzzle hash {coin['puzzle_hash']} "
              f"(parent {coin['parent']})")
    for ph in destinations:
        print(f"  to:      {shared.puzzle_hash_to_address(bytes.fromhex(ph))} (read from the bundle's XCH output; "
              "t1's index-0 puzzle hash, the CAT coin under the CAT around it)")
    print(f"  checked: the bundle spends the {len(records)} detected coins and creates exactly these coins; "
          f"inputs = outputs + fee {fee}")

    if not args.broadcast:
        run.data["sweep_plan"] = plan
        run.save()
        print("  dry run: not sent (add --broadcast once you have approved this dry run)")
        return

    approved = run.data.get("sweep_plan")
    if not approved:
        sys.exit("no approved dry run: run the dry run, approve it, then add --broadcast")
    try:
        verify_sweep(swept["bundle"], records, approved.get("expected") or [], dest_ph, approved.get("fee"))
    except ValueError as exc:
        sys.exit(f"the sweep differs from the dry run that was approved ({exc}); run the dry run again")
    if approved.get("bundle_id") != bid:
        sys.exit("the sweep differs from the dry run that was approved; run the dry run again")
    pushed_at = _now()
    # Saved before the push: whatever happens next, this run never pushes again.
    run.data["sweep"] = {"push_attempted_at": pushed_at, "bundle_id": bid,
                         "spent": swept["spent"], "expected": swept["expected"]}
    run.save()
    # The push's result is saved the moment push_tx returns or raises, so a re-run
    # can tell a pending (accepted) sweep from a rejected one.
    try:
        resp = coinset.push_tx(sdk_adapter.sdk_bundle_to_wire_dict(swept["bundle"]))
    except Exception as exc:  # coinset raises RuntimeError on a non-zero exit
        error = f"{type(exc).__name__}: {exc}"
        run.data["sweep"]["push_result"] = {"success": False, "status": None, "error": error}
        run.data["sweep"]["error"] = error
        run.save()
        sys.exit(f"push_tx failed: {error}")
    accepted = isinstance(resp, dict) and resp.get("success") is True
    if accepted:
        push_result = {"success": True, "status": resp.get("status", "SUCCESS"), "error": None}
    else:
        error = (resp.get("error") or resp.get("structuredError") or resp) if isinstance(resp, dict) else resp
        push_result = {"success": False, "status": resp.get("status") if isinstance(resp, dict) else None,
                       "error": error}
        run.data["sweep"]["error"] = error
    run.data["sweep"]["push_result"] = push_result
    run.save()
    if not accepted:
        sys.exit(f"push_tx rejected the sweep: {push_result['error']}")
    print(f"  pushed: {push_result['status']} (recorded; a re-run waits for it and never pushes again)")
    confirmed = wait_confirmed([c["id"] for c in swept["expected"]], args.timeout, args.poll)
    height = max(confirmed.values())
    run.data["sweep"] = {
        "height": height,
        "coins": swept["expected"],
        "confirmed": confirmed,
        "spent": swept["spent"],
        "fee": fee,
        "cost": cost,
        "final_cost": final_cost,
        "bundle_id": bid,
        "push_attempted_at": pushed_at,
        "push_result": push_result,
    }
    run.save()
    print(f"  confirmed at height {height}")


REPORT_FILE = "report.md"
REPORT_TITLE = "# A silent offer taken in Sage on testnet11: what the chain shows"
WHO_TOOK_IT = ("The offer was made by this repository's script with the chia-wallet-sdk and taken in Sage, "
               "a wallet the project does not control.")
PLAIN_SDK_OFFER = ("It is a plain SDK offer; this record does not present it as indistinguishable "
                   "from an offer Sage makes.")
NOT_HIDDEN = [
    "The trade itself. The maker's proceeds and change are created in the transaction that spends "
    "the maker coin, so they are tied to that coin, as in any offer. If the maker coin is already "
    "tied to a person, so are the proceeds.",
    "Amounts, the asset, and the time.",
    "The taker knows which coins it paid and which it received.",
    "The offer file showed both one-time destinations (the requested payment's puzzle hash and the "
    "maker's change in its spend) before the trade settled. Anyone who saw the file can recognize "
    "them on chain.",
    "For a party paying itself, a silent destination is no more private on chain than a fresh "
    "address of its own wallet. What it adds is that the wallet needs only its silent payment keys "
    "to find the coins again.",
]
ROLE_ORDER = ["maker proceeds", "maker change", "settlement coin", "taker proceeds", "taker proceeds and change",
              "taker change"]


def trade_role(coin: dict, trade: dict, settlement_hashes, xch_settlements, offered: int, cat: bool) -> str:
    """The role of a coin the trade created, for report.md section 1.

    A child of the XCH settlement coin is the taker's proceeds; when it holds more
    XCH than was offered it also carries the taker's own XCH change, which the
    taker's wallet routed through the settlement coin's payment (Sage does), and
    is labeled "taker proceeds and change".
    """
    if coin["id"] == trade["cat_payment_coin_id"]:
        return "maker proceeds"
    if coin["id"] == trade["change_coin_id"]:
        return "maker change"
    if coin["puzzle_hash"] in settlement_hashes:
        return "settlement coin"
    if coin["parent"] in xch_settlements:
        return "taker proceeds and change" if not cat and coin["amount"] > offered else "taker proceeds"
    return "taker change"


def routed_change_note(amount: int, offered: int) -> str:
    """report.md's note on a "taker proceeds and change" coin."""
    return (f"The taker's XCH coin of {amount} mojos, a child of the XCH settlement coin, holds the "
            f"{offered} mojos offered plus the taker's own XCH change ({amount - offered} mojos), "
            "routed through the settlement coin's payment.")
OP_ASSERT_BEFORE_SECONDS_ABSOLUTE = 85
OP_CREATE_COIN = 51


def _clvm_int(atom_hex: str) -> int:
    """A CLVM integer atom (signed big-endian; empty is 0)."""
    return int.from_bytes(bytes.fromhex(atom_hex), "big", signed=True) if atom_hex else 0


def _run_files(run_dir) -> list:
    return sorted(p for p in Path(run_dir).rglob("*") if p.is_file())


def secrets_check(run_dir, mnemonic: str, keys, records: list) -> list:
    """The files of the run directory that hold a secret; returns their names only.

    Secrets: the mnemonic and every run of 3 consecutive words of it, and as hex
    the scan and spend secret keys, the index-0 wallet and synthetic secret keys,
    and each detection's tweak and one-time secret key. Every regular file is
    searched (case and whitespace folded); the secrets themselves stay in memory.
    """
    words = mnemonic.lower().split()
    secrets = {" ".join(words)} | {" ".join(words[i:i + 3]) for i in range(len(words) - 2)}
    _wallet_pk, wallet_sk, synthetic_sk = sdk_adapter.wallet_keys(mnemonic, 0)
    for sk in (keys.scan_sk(), keys.spend_sk(), wallet_sk, synthetic_sk):
        secrets.add(bytes(sk.to_bytes()).hex())
    for record in records:
        secrets.add(record["tweak"].lower())
        secrets.add(bytes(sdk_adapter.derive_onetime_sk(keys.spend_sk(), record["tweak"]).to_bytes()).hex())
    found = []
    for path in _run_files(run_dir):
        text = " ".join(path.read_bytes().decode("utf-8", errors="replace").lower().split())
        if any(secret in text for secret in secrets):
            found.append(str(path.relative_to(run_dir)))
    return found


def cmd_report(run: Run, args, mnemonic: str) -> None:
    """Write report.md: what an observer of the chain can and cannot tell; then the secrets check."""
    trade = run.data.get("trade")
    if not trade or trade.get("agree") is not True or "height" not in trade:
        sys.exit("this run has no detected trade: run `scan` first")
    offer = run.data["offer"]
    keys = sdk_adapter.keys_from_mnemonic(mnemonic)
    height, asset_id, maker_id = trade["height"], offer["asset_id"], offer["maker_coin"]["id"]
    block = fetch_block(height)
    spends = trade_spends(block, maker_id, asset_id)
    additions = trade_additions(block, spends)
    records = sdk_detections(keys, block)  # in memory only: they carry the tweak
    mine = {trade["cat_payment_coin_id"], trade["change_coin_id"]}

    settle_bare = sdk_adapter.settlement_puzzle_hash().hex()
    settle_cat = sdk_adapter.settlement_puzzle_hash(asset_id).hex()
    spend_by_id = {coin_json(s["coin"])["id"]: s for s in spends}
    conditions = {}
    for coin_id, entry in spend_by_id.items():
        try:
            conditions[coin_id] = sdk_adapter.spend_conditions(entry)
        except ValueError:
            conditions[coin_id] = []
    xch_settlements = {c for c, s in spend_by_id.items() if coin_json(s["coin"])["puzzle_hash"] == settle_bare}
    asset_bytes = bytes.fromhex(asset_id)

    def in_cat(coin: dict) -> bool:
        # The CAT layer curries the asset ID: a child of a spend whose puzzle reveal
        # carries it is a coin of the CAT.
        parent = spend_by_id.get(coin["parent"])
        return parent is not None and asset_bytes in bytes.fromhex(_strip(parent["puzzle_reveal"]))

    rows = []
    for addition in additions:
        coin = coin_json(addition)
        cat = in_cat(coin)
        role = trade_role(coin, trade, {settle_bare, settle_cat}, xch_settlements, offer["offered"], cat)
        rows.append((ROLE_ORDER.index(role), role, coin, cat, coin["id"] in mine))
    rows.sort(key=lambda row: (row[0], row[2]["id"]))

    lines = []
    out = lines.append
    out(REPORT_TITLE + "\n")
    out(f"Test CAT asset ID `{asset_id}`. The maker (t1) offered {offer['offered']} mojos of XCH "
        f"({_txch(offer['offered'])}) for {offer['requested']} mojos of the CAT "
        f"({_cat_units(offer['requested'])} in Sage); the trade settled in block {height}. {WHO_TOOK_IT}\n")
    out("This file holds coin IDs, puzzle hashes, amounts and counts only: no key and no tweak.\n")

    out("## 1. Where the coins went\n")
    out("| Role | Amount | Puzzle hash | Paid silently |")
    out("|---|---|---|---|")
    for _order, role, coin, cat, silent in rows:
        asset = "the CAT" if cat else "XCH"
        out(f"| {role} | {coin['amount']} mojos of {asset} | `{coin['puzzle_hash'][:24]}…` | "
            f"{'yes' if silent else 'no'} |")
    silent_records = [r for r in records if r["coin_id"] in mine]
    destinations = {r["coin_puzzle_hash"] for r in silent_records} | {r["puzzle_hash"] for r in silent_records}
    known = {sdk_adapter.wallet_puzzle_hash(mnemonic, i).hex() for i in range(50)}
    known |= {sdk_adapter.cat_puzzle_hash(asset_id, ph).hex() for ph in set(known)}
    out(f"\n- Silent destinations: {sum(1 for row in rows if row[4])}.")
    out("- None is an ordinary puzzle hash of t1 (first 50 indices, bare or as the test CAT): "
        f"**{not (destinations & known)}**.")
    for _order, role, coin, _cat, _silent in rows:
        if role == "taker proceeds and change":
            out(f"- {routed_change_note(coin['amount'], offer['offered'])}")
    out("")

    out("## 2. Do t1's silent payment keys appear in the trade?\n")
    haystacks = [
        bytes.fromhex(_strip(s["puzzle_reveal"])) + bytes.fromhex(_strip(s["solution"]))
        for s in block["block_spends"]
    ]
    total = len(haystacks)
    for name, pk in (("scan public key", keys.scan_pk()), ("spend public key", keys.spend_pk())):
        needle = bytes(pk.to_bytes())
        hits = sum(1 for hay in haystacks if needle in hay)
        out(f"- t1's {name}: in **{hits or 'none'}** of the block's {total} spends "
            "(puzzle reveals and solutions).")
    out("")

    out("## 3. Who else finds the coins\n")
    out(f"| Keys | Scanner | Coins found in block {height} |")
    out("|---|---|---|")
    detections = trade["detections"]
    out(f"| t1 (the maker) | CHIP-0057 reference (tweak list and wrapper list) | {len(detections['reference'])} |")
    out(f"| t1 (the maker) | SDK | {len(records)} |")
    scanner_py = detections.get("scanner_py") or {"skipped": True}
    if scanner_py.get("skipped"):
        cell = "skipped"
    elif scanner_py.get("error"):
        cell = "could not run (inconclusive)"
    elif scanner_py["inconclusive"]:
        cell = "0 (inconclusive)"
    else:
        cell = str(len(scanner_py["detections"]))
    out(f"| t1 (the maker) | scanner.py | {cell} |")
    if args.other_keyfile:
        other_keys = sdk_adapter.keys_from_mnemonic(load_mnemonic(["-f", args.other_keyfile]))
        out(f"| another wallet (`{Path(args.other_keyfile).name}`) | SDK | "
            f"{len(sdk_detections(other_keys, block))} |")
    out(f"\n- t1's scan finds exactly the two recorded coins: **{ {r['coin_id'] for r in records} == mine }**.")
    if not args.other_keyfile:
        out("- Another wallet's scan: not run (no --other-keyfile).")
    out("")

    out("## 4. What kind of offer this was\n")
    info = sdk_adapter.inspect_offer(offer["offer_text"])
    maker_coins = [s for s in info["coin_spends"] if s["parent"] != "00" * 32]
    maker_conditions = conditions.get(maker_id, [])
    expiry = any(c["opcode"] == OP_ASSERT_BEFORE_SECONDS_ABSOLUTE for c in maker_conditions)
    change_coin = next(c for c in trade["coins"] if c["id"] == trade["change_coin_id"])
    change_creates = [
        c for c in maker_conditions
        if c["opcode"] == OP_CREATE_COIN and c["args"][0] == change_coin["puzzle_hash"]
        and _clvm_int(c["args"][1]) == change_coin["amount"]
    ]
    change_memo = "none" if change_creates and all(len(c["args"]) == 2 for c in change_creates) else "present"
    payments = [p for np in info["requested_cats"].get(asset_id, []) for p in np["payments"]]
    memo_ok = len(payments) == 1 and payments[0]["memos"] == [payments[0]["puzzle_hash"]]
    out(f"- Maker coins in the offer file: **{len(maker_coins)}**.")
    out(f"- XCH requested: **{'none' if not info['requested_xch'] else len(info['requested_xch'])}**.")
    out(f"- ASSERT_BEFORE_SECONDS_ABSOLUTE (an expiry) in the maker spend: **{'yes' if expiry else 'no'}**.")
    out(f"- Memo on the maker's change: **{change_memo}**.")
    out(f"- The requested CAT payment in the offer file: {len(payments)} payment, "
        f"memos equal to (p0), its puzzle hash: **{memo_ok}**.")
    note = (run.data.get("preflight") or {}).get("note", SAGE_NOTE)
    out(f"\nThe pre-flight recorded the file as {note}.\n")
    out(PLAIN_SDK_OFFER + "\n")

    out("## 5. The crowd\n")
    in_trade = set(spend_by_id)
    block_settlements = [
        coin_json(s["coin"])["id"] for s in block["block_spends"]
        if coin_json(s["coin"])["puzzle_hash"] in (settle_bare, settle_cat)
    ]
    wrappers = trade.get("reference_summary", {}).get("wrappers", [])
    out(f"- Spends in block {height}: {len(block['block_spends'])}; new coins: {len(block['additions'])}.")
    out(f"- Spends of settlement coins in the block (bare or under the test CAT): {len(block_settlements)}, "
        f"of which {sum(1 for c in block_settlements if c not in in_trade)} outside this trade.")
    out("- The block's wrapper list (reference scanner): "
        + (", ".join(f"`{w['asset_id']}`" + ("" if w["hidden_puzzle_hash"] is None else
                                             f" (hidden puzzle hash `{w['hidden_puzzle_hash']}`)")
                     for w in wrappers) or "empty") + ".")
    out(f"- Spends of this trade: {len(spends)}; coins it created: {len(additions)}.\n")

    out("## 6. Fees\n")
    reserved = sum(_clvm_int(c["args"][0]) for cs in conditions.values() for c in cs
                   if c["opcode"] == OP_RESERVE_FEE and c["args"])
    value_in = sum(coin_json(s["coin"])["amount"] for s in spends)
    value_out = sum(coin_json(a)["amount"] for a in additions)
    out(f"- RESERVE_FEE of the trade's spends (the taker's fee; the offer carries no maker fee): "
        f"{reserved} mojos ({_txch(reserved)}).")
    out(f"- Value in minus value out over the trade's spends: {value_in - value_out} mojos.")
    sweep = run.data.get("sweep") or {}
    if sweep.get("height"):
        out(f"- Sweep: fee {sweep['fee']} mojos ({_txch(sweep['fee'])}) for cost {sweep['final_cost']} "
            f"({sweep['fee'] / sweep['final_cost']:.2f} mojos per unit of cost), set from cost {sweep['cost']} "
            f"at {FEE_PER_COST} mojos per unit; confirmed at height {sweep['height']}.\n")
    else:
        out("- Sweep: not made yet.\n")

    out("## 7. What is not hidden\n")
    for item in NOT_HIDDEN:
        out(f"- {item}")

    path = run.dir / REPORT_FILE
    tmp = run.dir / (REPORT_FILE + ".tmp")
    tmp.write_text("\n".join(lines) + "\n")
    os.replace(tmp, path)

    found = secrets_check(run.dir, mnemonic, keys, records)
    files = len(_run_files(run.dir))
    if found:
        sys.exit(f"secrets check FAILED: a secret is written in {', '.join(found)} "
                 "(the secret is not shown; remove it before anything is committed)")
    run.data["report"] = {"written_at": _now(), "secrets_check": "passed", "files_checked": files}
    run.save()
    print(f"Report written: {path}")
    print(f"  secrets check passed over {files} file(s) of {run.dir}")


def check_keyfile(run: Run, mnemonic: str) -> None:
    """Exit 1 unless the -f keyfile is this run's maker.

    The keyfile's silent payment address must equal ``run.maker_address`` (or, in
    a run recorded before that field, ``offer.requested_address``, the same
    address), and its index-0 puzzle hash must equal the maker coin's. Only public
    values are compared and nothing derived from the keyfile is printed.
    """
    offer = run.data.get("offer")
    if not offer:
        return
    recorded = (run.data.get("run") or {}).get("maker_address") or offer.get("requested_address")
    if recorded is not None:
        address = sdk_adapter.encode_silent_payment_address(sdk_adapter.keys_from_mnemonic(mnemonic))
        if address != recorded:
            sys.exit("the -f keyfile is not this run's maker: its silent payment address is not the run's "
                     f"({recorded})")
    if sdk_adapter.wallet_puzzle_hash(mnemonic, 0).hex() != offer["maker_coin"]["puzzle_hash"]:
        sys.exit("the -f keyfile is not this run's maker: its index-0 puzzle hash is not the maker coin's "
                 f"({offer['maker_coin']['puzzle_hash']})")


COMMANDS = {
    "offer": cmd_offer,
    "preflight": cmd_preflight,
    "scan": cmd_scan,
    "sweep": cmd_sweep,
    "report": cmd_report,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sage_silent_offer.py", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-f", "--mnemonic-file", required=True,
                        help="file holding the maker's mnemonic (the only way it is read)")
    parser.add_argument("--run-dir", help="run directory; required by every step but `offer`, whose "
                        f"default is a fresh docs/measurements/<date>{RUN_DIR_SUFFIX}")
    sub = parser.add_subparsers(dest="command", required=True)

    offer = sub.add_parser("offer", help="build the offer file")
    offer.add_argument("--coin", help="maker coin ID (default: the smallest unspent index-0 coin "
                       "that leaves enough change)")
    offer.add_argument("--xch", type=int, default=DEFAULT_OFFERED_MOJOS, help="XCH mojos offered")
    offer.add_argument("--cat", type=int, default=DEFAULT_REQUESTED_CAT_MOJOS, help="CAT mojos requested")
    offer.add_argument("--asset-id", default=TEST_CAT_ASSET_ID, help="asset ID of the requested CAT")

    sub.add_parser("preflight", help="check the offer file before it is handed over")

    scan = sub.add_parser("scan", help="find the maker's outputs in the trade block")
    scan.add_argument("--height", type=int, help="the trade block (default: wait for the maker coin's spend)")
    scan.add_argument("--timeout", type=float, default=TAKE_TIMEOUT_S, help="seconds to wait")
    scan.add_argument("--poll", type=float, default=POLL_S, help="seconds between coinset polls")
    scan.add_argument("--fixture", help="also write the trade's own spends, additions and expected "
                      "detections (no tweak) to this JSON file")
    scan.add_argument("--skip-scanner-py", action="store_true",
                      help="skip the scanner.py cross-check (it fetches the block again, in one "
                      "coinset call; an earlier result is kept)")

    sweep = sub.add_parser("sweep", help="spend the maker's outputs back to its wallet")
    sweep.add_argument("--broadcast", action="store_true",
                       help="push the sweep (only once you have approved its dry run)")
    sweep.add_argument("--timeout", type=float, default=SWEEP_TIMEOUT_S, help="seconds to wait")
    sweep.add_argument("--poll", type=float, default=POLL_S, help="seconds between coinset polls")

    report = sub.add_parser("report", help="write report.md: what an observer of the chain can tell")
    report.add_argument("--other-keyfile", help="another wallet's mnemonic file: its scan of the block "
                        "is reported (expected to find nothing); read only to scan")
    return parser


def main(argv=None) -> None:
    args = build_parser().parse_args(argv)
    run = Run.load(resolve_run_dir(args.run_dir, creating=args.command == "offer"))
    mnemonic = load_mnemonic(["-f", args.mnemonic_file])
    if args.command != "offer":  # offer refuses a run that has one; it records the maker
        check_keyfile(run, mnemonic)
    COMMANDS[args.command](run, args, mnemonic)


if __name__ == "__main__":
    main()
