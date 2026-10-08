"""Silent offers on testnet11, with two test wallets, t1 and t2.

t1 gives XCH and t2 gives a test CAT, in three trades:

    A   t1 (maker) is paid silently, t2 (taker) at its ordinary address
    B   t1 at its ordinary address, t2 silently
    C   both silently; t1 gives from two coins bound in a cycle

Steps, in order:

    status                 the wallets and what has been done so far
    split  [--broadcast]   t1 makes the XCH coins the trades give from
    mint   [--broadcast]   t2 mints the test CAT (two transactions)
    offer A|B|C [--broadcast]
    scan                   both wallets scan the trade blocks with their scan keys
    report                 what an observer of the chain can and cannot tell
    sweep  [--broadcast]   both wallets move what they received to their ordinary addresses

The wallets' mnemonic files, t1_wallet and t2_wallet, are read from the
directory given with --wallets; they are never copied. Without --broadcast
a step builds its transaction, checks it locally and prints a summary;
nothing is sent. Every --broadcast sends a real testnet11 transaction.
Progress is kept in runs/<name>.json beside this module, which holds coin
IDs and heights only, never a key.

Run from pure-python/ with an interpreter that has chia_rs and
chia_puzzles_py, and with the coinset CLI on PATH:
    python -m tests.sim.testnet.demo --wallets <dir> status
The steps that set a fee from the transaction's cost (split, offer, sweep)
also need chia-blockchain in that interpreter.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Callable

from chia_rs import AugSchemeMPL, Coin, SpendBundle

from check import check_bundle
from groups import block_wrappers, conditions
from layers import SETTLEMENT_PAYMENTS_HASH, Wrapper, cat_puzzle_hash, coin_wrapper, sexp, uncurry
from offers import Party, build_trade, silent_destinations
from scanner import scan_block, spend_groups
from send_payment import (
    CatSpend,
    LineageProof,
    OwnedCoin,
    cat_ring,
    concurrent_spend_cycle,
    owned_from_detection,
    sign_standard,
    spend_owned_coins,
    standard_solution,
)

from . import chain
from .chain import AGG_SIG_DATA, Wallet

RUNS = Path(__file__).resolve().parent / "runs"
WALLET_DIR: Path | None = None  # set by --wallets; holds t1_wallet and t2_wallet

FEE_PER_COST = 6           # mojos per unit of cost; a full mempool refuses anything under 5
SPLIT_COIN = 2_000_000_001 # each trade gives from a coin this size, which also pays its fee
TAIL_N = 57                # the test CAT's TAIL is (i (q . 57) () ()): anyone may mint it
CAT_MINTED = 100_000
XCH_GIVEN = 1_000_000
CAT_GIVEN = 10_000
CASES = {"A": (True, False), "B": (False, True), "C": (True, True)}


def tail():
    return sexp([3, (1, TAIL_N), [], []])


ASSET_ID = bytes(tail().get_tree_hash())
ASSET = Wrapper(ASSET_ID)


# --- state ---

def coin_json(coin: Coin) -> dict:
    return {
        "id": bytes(coin.name()).hex(),
        "parent": bytes(coin.parent_coin_info).hex(),
        "puzzle_hash": bytes(coin.puzzle_hash).hex(),
        "amount": coin.amount,
    }


def coin_of(d: dict) -> Coin:
    return Coin(bytes.fromhex(d["parent"]), bytes.fromhex(d["puzzle_hash"]), d["amount"])


class State:
    def __init__(self, name: str):
        self.path = RUNS / f"{name}.json"
        self.data = json.loads(self.path.read_text()) if self.path.exists() else {}

    def save(self) -> None:
        RUNS.mkdir(exist_ok=True)
        self.path.write_text(json.dumps(self.data, indent=2) + "\n")


def wallets() -> tuple[Wallet, Wallet]:
    """The two test wallets, from the mnemonic files t1_wallet and t2_wallet in WALLET_DIR."""
    if WALLET_DIR is None:
        sys.exit("no wallet directory: give --wallets DIR, a directory that holds t1_wallet and t2_wallet")
    return Wallet.load(WALLET_DIR / "t1_wallet"), Wallet.load(WALLET_DIR / "t2_wallet")


# --- sending ---

def bundle_cost(bundle: SpendBundle) -> int:
    """The cost a node charges for `bundle` (CLVM execution, conditions and bytes)."""
    try:
        from chia.consensus.default_constants import DEFAULT_CONSTANTS
        from chia.full_node.bundle_tools import simple_solution_generator
        from chia_rs import DONT_VALIDATE_SIGNATURE, G2Element, get_flags_for_height_and_constants, run_block_generator2
    except ImportError:
        sys.exit("fees are set from the transaction's cost, which needs chia-blockchain: run this step with\n"
                 "  CHIA_ROOT=$(mktemp -d) <python with chia-blockchain> -m tests.sim.testnet.demo --wallets <dir> ...")
    flags = get_flags_for_height_and_constants(DEFAULT_CONSTANTS.HARD_FORK_HEIGHT, DEFAULT_CONSTANTS)
    _, _, conds = run_block_generator2(
        bytes(simple_solution_generator(bundle).program), [], DEFAULT_CONSTANTS.MAX_BLOCK_COST_CLVM,
        flags | DONT_VALIDATE_SIGNATURE, G2Element(), None, DEFAULT_CONSTANTS,
    )
    if conds is None:
        sys.exit("the transaction does not run")
    return int(conds.cost)


def with_fee(build: Callable[[int], SpendBundle]) -> tuple[SpendBundle, int]:
    """Build a transaction whose fee is FEE_PER_COST times its cost."""
    fee = math.ceil(FEE_PER_COST * bundle_cost(build(1)))
    return build(fee), fee


def submit(
    label: str, bundle: SpendBundle, expect: list[Coin], broadcast: bool, planned: frozenset[bytes] = frozenset()
) -> int | None:
    """Check `bundle` locally, print a summary, and with `broadcast` send it and wait for `expect`."""
    def exists(coin_id: bytes) -> bool:
        return coin_id in planned or chain.is_unspent(coin_id)

    problems, fee = check_bundle(bundle, AGG_SIG_DATA, exists)
    print(f"{label}: {len(bundle.coin_spends)} spends, fee {fee} mojos, local check: {'ok' if not problems else problems}")
    if problems:
        sys.exit(1)
    if not broadcast:
        print("  dry run: not sent (add --broadcast)")
        return None
    result = chain.push(bundle)
    print(f"  pushed: {result.get('status', result)}")
    height = chain.wait_confirmed(expect)
    print(f"  confirmed at height {height}")
    return height


def pick(coins: list[Coin], at_least: int) -> Coin:
    """The smallest coin of at least `at_least` mojos."""
    candidates = sorted((c for c in coins if c.amount >= at_least), key=lambda c: c.amount)
    if not candidates:
        sys.exit(f"no coin of at least {at_least} mojos")
    return candidates[0]


# --- steps ---

def cmd_status(state: State, args) -> None:
    t1, t2 = wallets()
    print(f"testnet11 peak {chain.peak_height()}")
    for w in (t1, t2):
        coins = sorted(c.amount for c in chain.unspent_coins(w.puzzle_hash(0)))
        print(f"{w.name}: ordinary address index 0 holds {coins}")
        print(f"  silent payment address {w.address}")
    print(f"test CAT asset ID {ASSET_ID.hex()}")
    for step in ("split", "mint"):
        print(f"{step}: {'done at height ' + str(state.data[step]['height']) if step in state.data else 'not done'}")
    for case in CASES:
        done = state.data.get("offers", {}).get(case)
        print(f"offer {case}: {'done at height ' + str(done['height']) if done else 'not done'}")


def cmd_split(state: State, args) -> None:
    """t1: one coin into four, each enough to give from in a trade and to pay that trade's fee."""
    t1, _ = wallets()
    if state.data.get("offers"):
        sys.exit("trades have been made from the current split")
    ph = t1.puzzle_hash(0)
    amounts = [SPLIT_COIN + i for i in range(4)]  # distinct, so the coins differ
    source = pick(chain.unspent_coins(ph), 2 * sum(amounts))
    owned = OwnedCoin(source, t1.wallet_sk(0))

    def build(fee: int) -> SpendBundle:
        change = source.amount - sum(amounts) - fee
        conditions = [[51, ph, a] for a in amounts] + [[51, ph, change], [52, fee]]
        return spend_owned_coins([owned], {owned.coin_id: conditions}, AGG_SIG_DATA)

    bundle, _ = with_fee(build)
    coins = [Coin(source.name(), ph, a) for a in amounts]
    height = submit("split", bundle, coins, args.broadcast)
    if height:
        if "split" in state.data:  # an earlier split whose coins turned out too small for the fees
            state.data.setdefault("earlier_splits", []).append(state.data["split"])
        state.data["split"] = {"height": height, "coins": [coin_json(c) for c in coins]}
        state.save()


def cmd_mint(state: State, args) -> None:
    """t2: an XCH coin creates the eve CAT coin; the eve coin is spent with the TAIL revealed."""
    _, t2 = wallets()
    if "mint" in state.data:
        sys.exit("already done")
    sk = t2.wallet_sk(0)
    ph = t2.puzzle_hash(0)
    fee_coin_amount = 20_000_001
    FEE = 5_000_000  # fixed: fine while the mempool is not full (as it was when this ran on testnet11)

    # transaction 1: the eve coin, and an XCH coin that will pay transaction 2's fee
    source = pick(chain.unspent_coins(ph), CAT_MINTED + fee_coin_amount + FEE + 1)
    eve = Coin(source.name(), cat_puzzle_hash(ASSET_ID, ph), CAT_MINTED)
    fee_coin = Coin(source.name(), ph, fee_coin_amount)
    change = source.amount - CAT_MINTED - fee_coin_amount - FEE
    owned = OwnedCoin(source, sk)
    tx1 = spend_owned_coins(
        [owned],
        {owned.coin_id: [[51, eve.puzzle_hash, CAT_MINTED], [51, ph, fee_coin_amount], [51, ph, change], [52, FEE]]},
        AGG_SIG_DATA,
    )

    # transaction 2: the eve coin makes four CAT coins and reveals the TAIL; the XCH coin pays the fee
    amounts = [30_001, 30_002, 30_003]
    amounts.append(CAT_MINTED - sum(amounts))
    fee_owned = OwnedCoin(fee_coin, sk)
    delegated, solution = standard_solution(
        [[64, fee_owned.coin_id]]
        + [[51, ph, a, [ph]] for a in amounts]
        + [[51, [], -113, tail(), []]]
    )
    eve_spend = cat_ring([CatSpend(eve, ASSET_ID, fee_owned.p2_puzzle, solution, None)])
    eve_signature = sign_standard(fee_owned.synthetic_sk, delegated, bytes(eve.name()), AGG_SIG_DATA)
    fee_bundle = spend_owned_coins(
        [fee_owned],
        {fee_owned.coin_id: [[64, bytes(eve.name())], [51, ph, fee_coin_amount - FEE], [52, FEE]]},
        AGG_SIG_DATA,
    )
    tx2 = SpendBundle.aggregate([SpendBundle(eve_spend, eve_signature), fee_bundle])
    cats = [Coin(eve.name(), ASSET.wrap(ph), a) for a in amounts]

    h1 = submit("mint 1/2 (eve coin)", tx1, [eve, fee_coin], args.broadcast)
    h2 = submit("mint 2/2 (TAIL reveal)", tx2, cats, args.broadcast,
                planned=frozenset({bytes(eve.name()), bytes(fee_coin.name())}))
    if h2:
        state.data["mint"] = {
            "height": h2, "eve_height": h1, "asset_id": ASSET_ID.hex(),
            "cats": [coin_json(c) for c in cats],
            "lineage": {"parent_parent": bytes(eve.parent_coin_info).hex(), "inner": ph.hex(), "amount": eve.amount},
        }
        state.save()


def parties(state: State, case: str, fee: int) -> tuple[Party, Party]:
    t1, t2 = wallets()
    maker_silent, taker_silent = CASES[case]
    split = [coin_of(c) for c in state.data["split"]["coins"]]
    mint = state.data["mint"]
    index = "ABC".index(case)
    maker_coins = [OwnedCoin(c, t1.wallet_sk(0)) for c in (split[2:4] if case == "C" else [split[index]])]
    lineage = LineageProof(bytes.fromhex(mint["lineage"]["parent_parent"]), bytes.fromhex(mint["lineage"]["inner"]),
                           mint["lineage"]["amount"])
    taker_coins = [OwnedCoin(coin_of(mint["cats"][index]), t2.wallet_sk(0), ASSET, lineage)]

    def party(wallet: Wallet, coins, gives, silent, fee=0) -> Party:
        if silent:
            proceeds, change = silent_destinations(coins, wallet.scan_sk, wallet.spend_sk.get_g1())
        else:
            proceeds = change = wallet.puzzle_hash(0)
        return Party(coins, gives, proceeds, change, fee)

    return (party(t1, maker_coins, XCH_GIVEN, maker_silent, fee),
            party(t2, taker_coins, CAT_GIVEN, taker_silent))


def cmd_offer(state: State, args) -> None:
    case = args.case
    if "split" not in state.data or "mint" not in state.data:
        sys.exit("run split and mint first")
    if case in state.data.get("offers", {}):
        sys.exit("already done")
    maker_silent, taker_silent = CASES[case]
    _, fee = with_fee(lambda f: build_trade(*parties(state, case, f), AGG_SIG_DATA)[0])
    maker, taker = parties(state, case, fee)
    bundle, created = build_trade(maker, taker, AGG_SIG_DATA)
    print(f"offer {case}: maker t1 {'silent' if maker_silent else 'ordinary'}, taker t2 {'silent' if taker_silent else 'ordinary'}; "
          f"{XCH_GIVEN} mojos XCH for {CAT_GIVEN} of the test CAT")
    height = submit(f"offer {case}", bundle, [c for c in created.values() if c is not None], args.broadcast)
    if height:
        state.data.setdefault("offers", {})[case] = {
            "height": height, "maker_silent": maker_silent, "taker_silent": taker_silent,
            "maker_coins": [c.coin_id.hex() for c in maker.coins],
            "taker_coins": [c.coin_id.hex() for c in taker.coins],
            "created": {k: coin_json(v) for k, v in created.items() if v is not None},
        }
        state.save()


def describe(d: dict) -> str:
    asset = "XCH" if d["wrapper"] is None else "test CAT" if d["wrapper"] == ASSET else "CAT " + d["wrapper"].asset_id.hex()[:8]
    label = "" if d["label"] is None else " (change)" if d["label"] == 0 else f" (label {d['label']})"
    return f"{d['coin'].amount} {asset}, k={d['k']}{label}, coin {d['coin_id'].hex()[:16]}"


def scan_case(state: State, case: str, wallet: Wallet, cache: dict) -> tuple[list[dict], list]:
    height = state.data["offers"][case]["height"]
    if height not in cache:
        cache[height] = chain.fetch_block(height)
    coin_spends, additions = cache[height]
    return scan_block(wallet.scan_sk, wallet.spend_sk.get_g1(), coin_spends, additions), coin_spends


def cmd_scan(state: State, args) -> None:
    cache: dict = {}
    for case, done in sorted(state.data.get("offers", {}).items()):
        coin_spends, additions = cache.setdefault(done["height"], chain.fetch_block(done["height"]))
        print(f"offer {case}, block {done['height']}: {len(coin_spends)} spends, {len(additions)} new coins, "
              f"{len(spend_groups(coin_spends))} spend groups, CAT assets {len(block_wrappers(coin_spends))}")
        for wallet, role in zip(wallets(), ("maker", "taker")):
            found, _ = scan_case(state, case, wallet, cache)
            expected = {done["created"][k]["id"] for k in (f"{role}_proceeds", f"{role}_change")
                        if done[f"{role}_silent"] and k in done["created"]}
            ok = {d["coin_id"].hex() for d in found} == expected
            print(f"  {wallet.name} ({role}, {'silent' if done[f'{role}_silent'] else 'ordinary'}): "
                  f"found {len(found)}, as expected: {ok}")
            for d in found:
                print(f"    {describe(d)}")


def cmd_sweep(state: State, args) -> None:
    """Each wallet spends everything it was paid silently to its ordinary address."""
    cache: dict = {}
    for wallet in wallets():
        if wallet.name in state.data.get("sweeps", {}):
            print(f"{wallet.name}: already swept")
            continue
        owned: list[OwnedCoin] = []
        for case in sorted(state.data.get("offers", {})):
            found, coin_spends = scan_case(state, case, wallet, cache)
            owned += [owned_from_detection(d, coin_spends, wallet.spend_sk) for d in found
                      if chain.is_unspent(d["coin_id"])]
        if not owned:
            print(f"{wallet.name}: nothing to sweep")
            continue
        ph = wallet.puzzle_hash(0)

        def build(coins: list[OwnedCoin], fee: int) -> tuple[SpendBundle, list[Coin]]:
            xch = sum(c.coin.amount for c in coins if c.wrapper is None)
            conditions = concurrent_spend_cycle(coins)
            first_xch = next(c for c in coins if c.wrapper is None)
            conditions[first_xch.coin_id] += [[51, ph, xch - fee], [52, fee]]
            expect = [Coin(first_xch.coin.name(), ph, xch - fee)]
            cats = [c for c in coins if c.wrapper is not None]
            if cats:
                total = sum(c.coin.amount for c in cats)
                conditions[cats[0].coin_id].append([51, ph, total, [ph]])
                expect.append(Coin(cats[0].coin.name(), ASSET.wrap(ph), total))
            return spend_owned_coins(coins, conditions, AGG_SIG_DATA), expect

        def fee_for(coins: list[OwnedCoin]) -> int:
            return math.ceil(FEE_PER_COST * bundle_cost(build(coins, 1)[0]))

        # The fee comes out of the XCH being swept. If that is not enough (or there is
        # none), an ordinary coin of the wallet is added to pay it.
        xch = sum(c.coin.amount for c in owned if c.wrapper is None)
        ordinary = chain.unspent_coins(ph)
        with_any = owned + [OwnedCoin(pick(ordinary, 2), wallet.wallet_sk(0))]
        if xch < 2 or xch <= fee_for(owned):
            owned.append(OwnedCoin(pick(ordinary, 2 * fee_for(with_any)), wallet.wallet_sk(0)))
        bundle, expect = build(owned, fee_for(owned))
        height = submit(f"sweep {wallet.name} ({len(owned)} coins)", bundle, expect, args.broadcast)
        if height:
            state.data.setdefault("sweeps", {})[wallet.name] = {
                "height": height, "coins": [coin_json(c) for c in expect],
            }
            state.save()


# --- the observer's view ---

def fingerprint(coin_spend) -> list:
    """The shape of a spend: its puzzle module and, per condition, the opcode and argument lengths."""
    parts = uncurry(coin_spend.puzzle_reveal)
    module = bytes(parts[0].get_tree_hash()).hex()[:12] if parts else "?"
    return [module] + [(op.hex(), [None if a is None else len(a) for a in args]) for op, args in conditions(coin_spend)]


def is_settlement(coin_spend) -> bool:
    """Whether a spend is of an offer's settlement coin, in XCH or in a CAT."""
    puzzle_hash = bytes(coin_spend.coin.puzzle_hash)
    wrapper = coin_wrapper(coin_spend)
    return puzzle_hash == SETTLEMENT_PAYMENTS_HASH or (
        wrapper is not None and puzzle_hash == wrapper.wrap(SETTLEMENT_PAYMENTS_HASH)
    )


def cmd_report(state: State, args) -> None:
    t1, t2 = wallets()
    offers = state.data.get("offers", {})
    cache: dict = {}
    lines: list[str] = []
    out = lines.append

    out("# Silent offers on testnet11: what the chain shows\n")
    out(f"Test CAT asset ID `{ASSET_ID.hex()}`. Each trade is {XCH_GIVEN} mojos of XCH for {CAT_GIVEN} of the test CAT.\n")
    out("| Trade | Block | t1 (maker, gives XCH) | t2 (taker, gives CAT) |")
    out("|---|---|---|---|")
    for case, done in sorted(offers.items()):
        out(f"| {case} | {done['height']} | {'silent' if done['maker_silent'] else 'ordinary address'} "
            f"| {'silent' if done['taker_silent'] else 'ordinary address'} |")

    # 1. the destinations
    out("\n## 1. Where the coins went\n")
    out("| Trade | Coin | Amount | Puzzle hash | Paid silently |")
    out("|---|---|---|---|---|")
    silent_hashes: list[bytes] = []
    for case, done in sorted(offers.items()):
        for name, c in done["created"].items():
            silent = done[f"{name.split('_')[0]}_silent"]
            if silent:
                silent_hashes.append(bytes.fromhex(c["puzzle_hash"]))
            out(f"| {case} | {name.replace('_', ' ')} | {c['amount']} | `{c['puzzle_hash'][:24]}…` | {'yes' if silent else 'no'} |")
    known = {w.puzzle_hash(i) for w in (t1, t2) for i in range(50)}
    known |= {ASSET.wrap(ph) for ph in set(known)}
    out(f"\n- Silent destinations: {len(silent_hashes)}. All different from each other: "
        f"**{len(set(silent_hashes)) == len(silent_hashes)}**.")
    out(f"- None is an ordinary address of either wallet (first 50 indices, bare or as the test CAT): "
        f"**{not (set(silent_hashes) & known)}**.")

    # 2. do the address keys appear on chain?
    out("\n## 2. Do the silent payment addresses appear in the transactions?\n")
    needles = {}
    for w in (t1, t2):
        needles[f"{w.name} scan public key"] = bytes(w.scan_sk.get_g1())
        needles[f"{w.name} spend public key"] = bytes(w.spend_sk.get_g1())
    haystacks = {}
    ours_by_case = {}
    for case, done in sorted(offers.items()):
        coin_spends, additions = cache.setdefault(done["height"], chain.fetch_block(done["height"]))
        ids = set(done["maker_coins"]) | set(done["taker_coins"]) | {c["parent"] for c in done["created"].values()}
        ours = [cs for cs in coin_spends if bytes(cs.coin.name()).hex() in ids]
        ours_by_case[case] = ours
        haystacks[case] = b"".join(bytes(cs.puzzle_reveal) + bytes(cs.solution) for cs in ours)
    for label, needle in needles.items():
        hits = [case for case, hay in haystacks.items() if needle in hay]
        out(f"- {label}: found in the spends of trades **{hits or 'none'}**.")

    # 3. is a silent trade shaped differently?
    out("\n## 3. Is a silent trade shaped differently from an ordinary one?\n")
    out("The shape of a spend is its puzzle and, for each condition it outputs, the opcode and the lengths of the arguments.\n")

    def party_shapes(case: str, role: str) -> list:
        ids = set(offers[case][f"{role}_coins"])
        return [fingerprint(cs) for cs in ours_by_case[case] if bytes(cs.coin.name()).hex() in ids]

    if "A" in offers and "B" in offers:
        out(f"- t1 paid silently (trade A) against t1 paid at its ordinary address (trade B): "
            f"same shape **{party_shapes('A', 'maker') == party_shapes('B', 'maker')}**.")
        out(f"- t2 paid silently (trade B) against t2 paid at its ordinary address (trade A): "
            f"same shape **{party_shapes('B', 'taker') == party_shapes('A', 'taker')}**.")

    # 4. who can find the coins?
    out("\n## 4. Who can find the coins?\n")
    out("| Trade | With t1's scan key | With t2's scan key | With a stranger's scan key and t1's spend public key |")
    out("|---|---|---|---|")
    stranger = AugSchemeMPL.key_gen(bytes([0x5A]) * 32)
    for case, done in sorted(offers.items()):
        coin_spends, additions = cache[done["height"]]
        row = [len(scan_block(w.scan_sk, w.spend_sk.get_g1(), coin_spends, additions)) for w in (t1, t2)]
        row.append(len(scan_block(stranger, t1.spend_sk.get_g1(), coin_spends, additions)))
        out(f"| {case} | {row[0]} coins | {row[1]} coins | {row[2]} coins |")

    # 5. the crowd
    out("\n## 5. What else was in those blocks?\n")
    out("| Trade | Block | Spends | Spend groups | New coins | Other settlement-coin spends | CAT assets |")
    out("|---|---|---|---|---|---|---|")
    for case, done in sorted(offers.items()):
        coin_spends, additions = cache[done["height"]]
        ours = {bytes(cs.coin.name()) for cs in ours_by_case[case]}
        settlements = sum(1 for cs in coin_spends if bytes(cs.coin.name()) not in ours and is_settlement(cs))
        out(f"| {case} | {done['height']} | {len(coin_spends)} | {len(spend_groups(coin_spends))} | {len(additions)} "
            f"| {settlements} | {len(block_wrappers(coin_spends))} |")

    text = "\n".join(lines) + "\n"
    path = RUNS / f"{args.name}-report.md"
    RUNS.mkdir(exist_ok=True)
    path.write_text(text)
    print(text)
    print(f"written to {path}")


def main() -> None:
    global WALLET_DIR
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--wallets", metavar="DIR", type=Path,
                        help="directory that holds the mnemonic files t1_wallet and t2_wallet")
    parser.add_argument("--name", default="demo", help="name of the run (state file)")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("status", "scan", "report"):
        sub.add_parser(name)
    for name in ("split", "mint", "sweep"):
        sub.add_parser(name).add_argument("--broadcast", action="store_true")
    offer = sub.add_parser("offer")
    offer.add_argument("case", choices=sorted(CASES))
    offer.add_argument("--broadcast", action="store_true")
    args = parser.parse_args()
    WALLET_DIR = args.wallets
    state = State(args.name)
    {"status": cmd_status, "split": cmd_split, "mint": cmd_mint, "offer": cmd_offer,
     "scan": cmd_scan, "report": cmd_report, "sweep": cmd_sweep}[args.command](state, args)


if __name__ == "__main__":
    main()
