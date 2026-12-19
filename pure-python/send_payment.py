#!/usr/bin/env python3
"""
Send a silent payment on Chia testnet11.

Takes the recipient's silent payment address (tspxch1...) plus the sender's
mnemonic (or Sage wallet via --sage), and derives the one-time address from
the coins that will be spent. The recipient detects the payment from the
synthetic public keys in the puzzle reveals of those coins.

The one-time address depends on the exact set of coins spent (the spend
group), so this script builds the transaction itself when --amount is given:
every silent payment output is created by a coin of the group, and when more
than one coin is needed, the coins are bound into a single cycle of
ASSERT_CONCURRENT_SPEND conditions over exactly the coins whose keys are
summed. Without --amount only the address is derived and printed; it is valid
only for a transaction that spends the listed coin, and no other coin bound
to it, and creates the output from that coin.

Usage:
    python send_payment.py <silent_payment_address> -f keyfile.txt
    python send_payment.py <silent_payment_address> [sender_mnemonic]
    python send_payment.py <silent_payment_address> -f keyfile.txt --amount 1000
    python send_payment.py <silent_payment_address> --sage --amount 1000
    python send_payment.py <silent_payment_address> --sage --amount 1000 --fee 50

The script pays XCH. The library section "Sending across assets (Extension
to CATs)" below builds a payment that spends and pays XCH, CATs and
revocable CATs from one spend group (build_send).
"""

import sys
import argparse
from dataclasses import dataclass

from chia_rs import G1Element, G2Element, PrivateKey, Coin, CoinSpend, SpendBundle, AugSchemeMPL, Program
import json
import subprocess

from layers import (
    MAX_COST, Wrapper, _match_cat, cat_puzzle, list_items, revocation_puzzle, sexp, wrap_puzzle_hash,
)
from shared import (
    mnemonic_to_master_sk, master_sk_to_wallet_sk,
    calculate_synthetic_secret_key,
    derive_onetime_sk_full,
    derive_silent_payment_outputs,
    puzzle_for_pk, puzzle_hash_for_pk, puzzle_hash_to_address,
    decode_silent_payment_address,
    load_mnemonic,
    compute_coin_id,
    TESTNET11_GENESIS,
)

# This script transacts on testnet11 only, so it accepts testnet addresses only.
NETWORK_ADDRESS_PREFIX = "tspxch"


def build_coin_spend_conditions(
    coin_index: int,
    sage_coins: list,
    primary_outputs: list,
) -> list:
    """Build the conditions list emitted by the i-th input coin.

    For coin_index == 0: ``primary_outputs`` + (if N >= 2) one opcode-64
    condition pointing at ``sage_coins[N - 1]["coin_id"]`` (closes the cycle).
    For coin_index > 0: ``[]`` + (if N >= 2) one opcode-64 condition pointing
    at ``sage_coins[coin_index - 1]["coin_id"]``.

    This is the single cycle that "Inputs for Shared Secret Derivation"
    requires of a sender: with the coins ordered c_0 ... c_{N-1}, every coin
    c_i emits exactly one ASSERT_CONCURRENT_SPEND naming c_{(i-1) mod N}. It
    is the same pattern chia-wallet-sdk emits for ordinary multi-coin spends.
    ``sage_coins`` must be exactly the coins whose keys are summed.

    This helper is intentionally pure (no I/O, no subprocess) so the
    emission can be unit-tested without mocking Sage RPC; see
    tests/test_send_payment.py.
    """
    N = len(sage_coins)
    conditions = list(primary_outputs) if coin_index == 0 else []
    if N >= 2:
        if coin_index == 0:
            prev_coin_id = sage_coins[N - 1]["coin_id"]
        else:
            prev_coin_id = sage_coins[coin_index - 1]["coin_id"]
        conditions.append([64, prev_coin_id])  # ASSERT_CONCURRENT_SPEND
    return conditions


def build_silent_payment_spend(
    coins: list[dict],
    wallet_sks: list[PrivateKey],
    recipients: list[tuple[G1Element, G1Element, int]],
    change_puzzle_hash: bytes,
    fee: int = 0,
    agg_sig_data: bytes = TESTNET11_GENESIS,
) -> tuple[SpendBundle, list[dict]]:
    """Build a complete silent payment transaction from exactly `coins`.

    Args:
        coins: The coins to spend; together they are the spend group. Each is
            a dict with coin_id, parent_coin_info, puzzle_hash (bytes) and
            amount. Every coin must be a standard-puzzle coin of `wallet_sks`.
        wallet_sks: The wallet secret key of each coin, in the same order.
        recipients: (B_scan, B_m, amount) per output, as decoded from the
            recipients' addresses.
        change_puzzle_hash: Where the remainder goes, if there is one.
        fee: Transaction fee in mojos.
        agg_sig_data: AGG_SIG_ME additional data of the network.

    Returns (spend_bundle, outputs), outputs being the result of
    shared.derive_silent_payment_outputs in recipient order.

    The outputs are derived here, from the final set of coins, so they can
    never be stale. All of them are created by coin 0 of the group, and the
    conditions of every coin are a quoted list signed by that coin's key.
    Pure function: nothing is fetched or submitted.
    """
    if len(coins) != len(wallet_sks):
        raise ValueError("need one wallet key per coin")
    for ci, wallet_sk in zip(coins, wallet_sks):
        if compute_coin_id(ci["parent_coin_info"], ci["puzzle_hash"], ci["amount"]) != ci["coin_id"]:
            raise ValueError("coin ID does not match the coin")
        # Only standard-puzzle coins that we hold the key of can be in a spend group.
        if puzzle_hash_for_pk(wallet_sk.get_g1()) != ci["puzzle_hash"]:
            raise ValueError(f"coin {ci['coin_id'].hex()} is not a standard-puzzle coin of the given key")

    payment_total = sum(amount for _, _, amount in recipients)
    total_value = sum(ci["amount"] for ci in coins)
    change_amount = total_value - payment_total - fee
    if change_amount < 0:
        raise ValueError(
            f"Insufficient funds: have {total_value} mojos, need {payment_total + fee}."
        )

    # One synthetic secret key and one coin ID per coin of the spend group.
    sender_sks = [calculate_synthetic_secret_key(wsk) for wsk in wallet_sks]
    coin_ids = [ci["coin_id"] for ci in coins]
    outputs = derive_silent_payment_outputs(
        sender_sks, coin_ids, [(scan_pk, spend_pk) for scan_pk, spend_pk, _ in recipients]
    )

    # Coin 0 carries every CREATE_COIN (all derived outputs, then change) and the fee.
    primary_outputs = [
        [51, o["puzzle_hash"], amount]  # CREATE_COIN
        for o, (_, _, amount) in zip(outputs, recipients)
    ]
    if change_amount > 0:
        primary_outputs.append([51, change_puzzle_hash, change_amount])
    if fee > 0:
        primary_outputs.append([52, fee])  # RESERVE_FEE

    coin_spends = []
    sigs = []
    for i, ci in enumerate(coins):
        coin_obj = Coin(ci["parent_coin_info"], ci["puzzle_hash"], ci["amount"])
        coin_puzzle = puzzle_for_pk(wallet_sks[i].get_g1())

        conditions = build_coin_spend_conditions(i, coins, primary_outputs)

        delegated_puzzle = Program.to((1, conditions))
        dp_bytes = bytes(delegated_puzzle)
        solution = Program.from_bytes_unchecked(
            b'\xff\x80\xff' + dp_bytes + b'\xff\x80\x80'
        )

        msg = delegated_puzzle.get_tree_hash() + coin_obj.name() + agg_sig_data
        sig = AugSchemeMPL.sign(sender_sks[i], msg)

        coin_spends.append(CoinSpend(coin_obj, coin_puzzle, solution))
        sigs.append(sig)

    return SpendBundle(coin_spends, AugSchemeMPL.aggregate(sigs)), outputs


# --- Sending across assets (Extension to CATs) ---
#
# A library for a payment that spends, and pays, XCH and CATs together. All
# coins given to build_send form ONE spend group: one ASSERT_CONCURRENT_SPEND
# cycle over every coin, whatever its asset, one key sum, one k counter per
# recipient scan key across assets. An output in an asset is created by a
# coin of that asset in the group. Pure functions: nothing is fetched or
# submitted. The command-line script above stays XCH-only.

ASSERT_CONCURRENT_SPEND = 64
CREATE_COIN = 51
RESERVE_FEE = 52


@dataclass(frozen=True)
class LineageProof:
    """What a CAT coin proves about its parent: (parent's parent ID, parent's
    inner puzzle hash, parent's amount), as the cat_v2 layer takes it."""

    parent_parent_id: bytes
    parent_inner_puzzle_hash: bytes
    parent_amount: int

    def to_list(self) -> list:
        return [self.parent_parent_id, self.parent_inner_puzzle_hash, self.parent_amount]


@dataclass(frozen=True)
class OwnedCoin:
    """A coin the sender can spend: a standard-puzzle coin, bare (XCH) or under
    a wrapper (a CAT or a revocable CAT)."""

    coin: Coin
    wallet_sk: PrivateKey  # the standard puzzle is puzzle_for_pk(wallet_sk.get_g1())
    wrapper: Wrapper | None = None
    lineage: LineageProof | None = None  # required for a CAT

    @property
    def coin_id(self) -> bytes:
        return bytes(self.coin.name())

    @property
    def p2_puzzle(self) -> Program:
        return puzzle_for_pk(self.wallet_sk.get_g1())

    @property
    def synthetic_sk(self) -> PrivateKey:
        return calculate_synthetic_secret_key(self.wallet_sk)


@dataclass(frozen=True)
class Payment:
    """One output: (B_scan, B_m) from the recipient's address, an amount, and
    the asset W it is paid in (None pays XCH)."""

    scan_pk: G1Element
    spend_pk: G1Element
    amount: int
    wrapper: Wrapper | None = None


def lineage_for_child(parent: CoinSpend) -> LineageProof:
    """The lineage proof that a child of the CAT spend `parent` uses."""
    matched = _match_cat(parent.puzzle_reveal)
    if matched is None:
        raise ValueError("the parent is not a CAT")
    _, inner = matched
    return LineageProof(bytes(parent.coin.parent_coin_info), bytes(inner.get_tree_hash()), parent.coin.amount)


def owned_from_detection(detection: dict, coin_spends: list[CoinSpend], spend_sk: PrivateKey) -> OwnedCoin:
    """What the recipient needs to spend a detected coin, XCH or CAT.

    `detection` is a detection of scanner.scan_block (coin, spend_tweak,
    wrapper). The one-time key is (b_spend + spend_tweak) mod r, the only
    step that needs the spend secret key. A CAT coin also needs its lineage,
    read from the spend of its parent in the block that created it
    (`coin_spends`); ValueError if that spend is not there, or if it is not
    a cat_v2 spend of the wrapper's asset ("Accepting a CAT Output": such a
    coin matched, and is not a payment).
    """
    onetime_sk = derive_onetime_sk_full(spend_sk, detection["spend_tweak"])
    lineage = None
    if detection["wrapper"] is not None:
        parent_id = bytes(detection["coin"].parent_coin_info)
        parent = next((cs for cs in coin_spends if bytes(cs.coin.name()) == parent_id), None)
        if parent is None:
            raise ValueError(f"the spend of parent {parent_id.hex()} is not in coin_spends")
        matched = _match_cat(parent.puzzle_reveal)
        if matched is None or matched[0] != detection["wrapper"].asset_id:
            raise ValueError(
                f"coin {bytes(detection['coin'].name()).hex()} has no CAT lineage: its parent is not "
                "a cat_v2 spend of the wrapper's asset"
            )
        lineage = lineage_for_child(parent)
    return OwnedCoin(detection["coin"], onetime_sk, detection["wrapper"], lineage)


def standard_solution(conditions: list) -> tuple[Program, Program]:
    """(delegated puzzle, solution) for the standard puzzle's delegated-puzzle path."""
    delegated_puzzle = sexp((1, conditions))
    solution = sexp([[], delegated_puzzle, []])
    return delegated_puzzle, solution


def sign_standard(synthetic_sk: PrivateKey, delegated_puzzle: Program, coin_id: bytes, agg_sig_data: bytes) -> G2Element:
    """The AGG_SIG_ME signature of the standard puzzle: over message || coin_id || additional data."""
    return AugSchemeMPL.sign(synthetic_sk, bytes(delegated_puzzle.get_tree_hash()) + coin_id + agg_sig_data)


@dataclass(frozen=True)
class CatSpend:
    """One CAT coin to spend: its inner puzzle (what the CAT layer wraps) and that puzzle's solution."""

    coin: Coin
    asset_id: bytes
    inner_puzzle: Program
    inner_solution: Program
    lineage: LineageProof | None  # None only for a coin whose parent is not a CAT


def _created_total(inner_puzzle: Program, inner_solution: Program) -> int:
    """Sum of the amounts the inner puzzle creates (the CAT layer's -113 marker is not an output)."""
    _, output = inner_puzzle.run_rust(MAX_COST, 0, inner_solution)
    total = 0
    for cond in list_items(output):
        items = list_items(cond)
        if len(items) >= 3 and items[0].atom is not None and bytes(items[0].atom) == bytes([CREATE_COIN]):
            amount = int.from_bytes(bytes(items[2].atom), "big", signed=True)
            if amount != -113:
                total += amount
    return total


def cat_ring(spends: list[CatSpend]) -> list[CoinSpend]:
    """Coin spends for CAT coins of ONE asset, linked in the ring the CAT layer requires.

    Follows the ring and subtotal convention of chia-blockchain's CAT wallet
    (unsigned_spend_bundle_for_spendable_cats): each coin's delta is its
    amount minus what it creates, the deltas sum to zero, the subtotals are
    the running sums of the deltas shifted so that the smallest is zero, and
    each solution names the previous and the next coin of the ring.
    """
    if len({s.asset_id for s in spends}) != 1:
        raise ValueError("a CAT ring holds coins of one asset")
    deltas = [s.coin.amount - _created_total(s.inner_puzzle, s.inner_solution) for s in spends]
    if sum(deltas) != 0:
        raise ValueError("CAT input and output amounts do not match")
    subtotals, running = [], 0
    for delta in deltas:
        subtotals.append(running)
        running += delta
    offset = min(subtotals)
    subtotals = [s - offset for s in subtotals]

    n = len(spends)
    coin_spends = []
    for i, s in enumerate(spends):
        prev_coin = spends[(i - 1) % n].coin
        nxt = spends[(i + 1) % n]
        solution = sexp([
            s.inner_solution,
            s.lineage.to_list() if s.lineage is not None else [],
            bytes(prev_coin.name()),
            [bytes(s.coin.parent_coin_info), bytes(s.coin.puzzle_hash), s.coin.amount],
            [bytes(nxt.coin.parent_coin_info), bytes(nxt.inner_puzzle.get_tree_hash()), nxt.coin.amount],
            subtotals[i],
            0,
        ])
        coin_spends.append(CoinSpend(s.coin, cat_puzzle(s.asset_id, s.inner_puzzle), solution))
    return coin_spends


def owned_cat_spend(owned: OwnedCoin, p2_solution: Program) -> CatSpend:
    """The CatSpend of an owned CAT coin whose standard puzzle is solved by `p2_solution`."""
    if owned.wrapper is None:
        raise ValueError("an XCH coin is not a CAT spend")
    p2_puzzle = owned.p2_puzzle
    if owned.wrapper.hidden_puzzle_hash is None:
        return CatSpend(owned.coin, owned.wrapper.asset_id, p2_puzzle, p2_solution, owned.lineage)
    # Revocable CAT: the revocation layer holds the standard puzzle's hash and
    # takes the puzzle itself in its solution (hidden_flag nil: the holder's path).
    layer = revocation_puzzle(owned.wrapper.hidden_puzzle_hash, bytes(p2_puzzle.get_tree_hash()))
    return CatSpend(owned.coin, owned.wrapper.asset_id, layer, sexp([[], p2_puzzle, p2_solution]), owned.lineage)


def spend_owned_coins(
    coins: list[OwnedCoin],
    conditions: dict[bytes, list],
    agg_sig_data: bytes,
) -> SpendBundle:
    """Spend `coins`, each outputting `conditions[coin_id]` from its standard
    puzzle, signed. CAT coins are ringed per asset (cat_ring)."""
    for owned in coins:
        expected = wrap_puzzle_hash(owned.wrapper, bytes(owned.p2_puzzle.get_tree_hash()))
        if expected != bytes(owned.coin.puzzle_hash):
            raise ValueError(f"coin {owned.coin_id.hex()} is not a standard-puzzle coin of the given key and wrapper")
        if owned.wrapper is not None and owned.lineage is None:
            raise ValueError(f"CAT coin {owned.coin_id.hex()} needs a lineage proof")

    coin_spends: list[CoinSpend] = []
    signatures = []
    by_asset: dict[bytes, list[CatSpend]] = {}
    for owned in coins:
        delegated_puzzle, solution = standard_solution(conditions.get(owned.coin_id, []))
        signatures.append(sign_standard(owned.synthetic_sk, delegated_puzzle, owned.coin_id, agg_sig_data))
        if owned.wrapper is None:
            coin_spends.append(CoinSpend(owned.coin, owned.p2_puzzle, solution))
        else:
            by_asset.setdefault(owned.wrapper.asset_id, []).append(owned_cat_spend(owned, solution))
    for spends in by_asset.values():
        coin_spends.extend(cat_ring(spends))
    return SpendBundle(coin_spends, AugSchemeMPL.aggregate(signatures))


def concurrent_spend_cycle(coins: list[OwnedCoin]) -> dict[bytes, list]:
    """One ASSERT_CONCURRENT_SPEND cycle over all coins: coin i names coin (i - 1) mod n.

    The single cycle "Inputs for Shared Secret Derivation" requires of a
    sender, over exactly the coins whose keys are summed, whatever their
    asset ("Spend Groups across Assets"). A group of one coin has none.
    """
    conditions: dict[bytes, list] = {c.coin_id: [] for c in coins}
    if len(coins) >= 2:
        for i, coin in enumerate(coins):
            conditions[coin.coin_id].append([ASSERT_CONCURRENT_SPEND, coins[i - 1].coin_id])
    return conditions


def build_send(
    coins: list[OwnedCoin],
    payments: list[Payment],
    change_puzzle_hash: bytes,
    fee: int = 0,
    *,
    agg_sig_data: bytes,
) -> tuple[SpendBundle, list[dict]]:
    """Procedure SendSilentPayment ("Sending") with the changes of Changes to
    the Procedures (Extension to CATs), building the transaction from exactly
    `coins`, which form one spend group.

    - One key sum and one k counter across assets: the derivation runs once
      over every coin of the group (one synthetic secret key and one coin ID
      per coin, whatever its asset) and every payment, so outputs to one scan
      key get k = 0, 1, ... in payment order, also in different assets.
    - Each output is created by a coin of its asset in the group: an XCH
      output is CREATE_COIN(p, amount) with no memo; a CAT output is
      CREATE_COIN(p, amount, (p)) from a CAT coin of that wrapper, hinted with
      the bare one-time puzzle hash, which the layers wrap to wrap(W, p)
      ("Outputs in CATs").
    - Fails (ValueError) with no coins, for a payment in an asset no coin of
      the group holds ("an output must be created by a coin of the same asset
      in the spend group"), and for a fee without an XCH coin.

    The remainder of each asset goes to `change_puzzle_hash` (a standard
    puzzle hash; for a CAT it is the inner puzzle hash, hinted). The fee comes
    out of the XCH.

    Returns (spend_bundle, outputs): outputs are those of
    shared.derive_silent_payment_outputs in payment order, each with the
    additional keys wrapper and wrapped_puzzle_hash (wrap(W, puzzle_hash),
    the puzzle hash of the coin created).
    """
    if not coins:
        raise ValueError("a spend group has at least one coin")
    by_wrapper: dict[Wrapper | None, list[OwnedCoin]] = {}
    for owned in coins:
        by_wrapper.setdefault(owned.wrapper, []).append(owned)
    for payment in payments:
        if payment.wrapper not in by_wrapper:
            raise ValueError("an output must be created by a coin of the same asset in the spend group")
    if fee and None not in by_wrapper:
        raise ValueError("a fee needs an XCH coin in the group")

    # One synthetic secret key and one coin ID per coin of the group, of every asset.
    outputs = derive_silent_payment_outputs(
        [c.synthetic_sk for c in coins], [c.coin_id for c in coins],
        [(p.scan_pk, p.spend_pk) for p in payments],
    )
    for output, payment in zip(outputs, payments):
        output["wrapper"] = payment.wrapper
        output["wrapped_puzzle_hash"] = wrap_puzzle_hash(payment.wrapper, output["puzzle_hash"])

    conditions = concurrent_spend_cycle(coins)
    for wrapper, owned_coins in by_wrapper.items():
        first = conditions[owned_coins[0].coin_id]
        spent = sum(c.coin.amount for c in owned_coins)
        paid = 0
        for output, payment in zip(outputs, payments):
            if payment.wrapper != wrapper:
                continue
            paid += payment.amount
            p2_puzzle_hash = output["puzzle_hash"]
            if wrapper is None:
                first.append([CREATE_COIN, p2_puzzle_hash, payment.amount])
            else:
                # The standard puzzle names the one-time puzzle hash; the layers
                # around it (the revocation layer, if any, then the CAT layer)
                # wrap it. The hint is the one-time puzzle hash.
                first.append([CREATE_COIN, p2_puzzle_hash, payment.amount, [p2_puzzle_hash]])
        change = spent - paid - (fee if wrapper is None else 0)
        if change < 0:
            raise ValueError("insufficient funds")
        if change > 0:
            if wrapper is None:
                first.append([CREATE_COIN, change_puzzle_hash, change])
            else:
                first.append([CREATE_COIN, change_puzzle_hash, change, [change_puzzle_hash]])
        if wrapper is None and fee > 0:
            first.append([RESERVE_FEE, fee])

    return spend_owned_coins(coins, conditions, agg_sig_data), outputs


parser = argparse.ArgumentParser(description="Send a silent payment (or derive its one-time address)")
parser.add_argument("address", help="Recipient silent payment address (tspxch1...)")
parser.add_argument("mnemonic_words", nargs="*", help="Sender mnemonic words")
parser.add_argument("-f", "--mnemonic-file", help="File containing sender mnemonic")
parser.add_argument("--sage", action="store_true", help="Use Sage wallet RPC for sender key and coins")
parser.add_argument("--sage-url", help="Sage RPC URL (default: https://127.0.0.1:9257)")
parser.add_argument("--sage-cert", help="Path to Sage TLS client certificate")
parser.add_argument("--sage-key", help="Path to Sage TLS client key")
parser.add_argument("--fingerprint", type=int, help="Sage wallet fingerprint (auto-detects if only one wallet)")
parser.add_argument("--amount", type=int, help="Amount in mojos to send; builds and submits the transaction")
parser.add_argument("--fee", type=int, default=0, help="Transaction fee in mojos (default: 0)")


def strip_0x(h: str) -> str:
    return h[2:] if h.startswith("0x") else h


def main():
    args = parser.parse_args()

    # Parse and validate the recipient's keys before touching the wallet.
    try:
        scan_pk_bytes, spend_pk_bytes = decode_silent_payment_address(
            args.address, expected_prefix=NETWORK_ADDRESS_PREFIX
        )
    except ValueError as e:
        print(f"Invalid silent payment address: {e}", file=sys.stderr)
        sys.exit(1)
    scan_pk = G1Element.from_bytes(scan_pk_bytes)
    spend_pk = G1Element.from_bytes(spend_pk_bytes)

    sage = None
    if args.sage:
        # --- Sage RPC flow (supports multi-input) ---
        from sage_rpc import SageRPC

        sage = SageRPC(
            url=args.sage_url,
            cert_path=args.sage_cert,
            key_path=args.sage_key,
        )

        # Get wallet keys and select fingerprint
        keys_resp = sage.get_keys()
        keys = keys_resp.get("keys", [])
        if not keys:
            print("No wallets found in Sage.", file=sys.stderr)
            sys.exit(1)

        fingerprint = args.fingerprint
        if fingerprint is None:
            if len(keys) == 1:
                fingerprint = keys[0]["fingerprint"]
            else:
                print("Multiple wallets found. Use --fingerprint to select:", file=sys.stderr)
                for k in keys:
                    print(f"  {k['fingerprint']}: {k.get('name', 'unnamed')}", file=sys.stderr)
                sys.exit(1)

        # Login and get secret key
        sage.login(fingerprint)
        secret_resp = sage.get_secret_key(fingerprint)
        mnemonic = secret_resp["secrets"]["mnemonic"]
        master_sk = mnemonic_to_master_sk(mnemonic)

        # Build derivation index -> puzzle hash lookup (try indices 0..99)
        MAX_DERIVATION = 100
        ph_to_index = {}
        for i in range(MAX_DERIVATION):
            wsk = master_sk_to_wallet_sk(master_sk, index=i)
            ph = puzzle_hash_for_pk(wsk.get_g1())
            ph_to_index[ph] = i

        # Get spendable coins (sorted by amount descending)
        coins_resp = sage.get_coins(limit=50)
        coins = coins_resp.get("coins", [])
        if not coins:
            print("No spendable coins in Sage wallet.", file=sys.stderr)
            sys.exit(1)

        # Look up full coin records for all available coins
        all_coin_infos = []
        for sage_coin in coins:
            cid_hex = strip_0x(sage_coin["coin_id"])
            result = subprocess.run(
                ["coinset", "-t", "-r", "get_coin_record_by_name",
                 "0x" + cid_hex],
                capture_output=True, text=True,
            )
            if result.returncode != 0:
                continue
            resp = json.loads(result.stdout)
            if not resp.get("success"):
                continue
            coin_data = resp["coin_record"]["coin"]
            parent = bytes.fromhex(strip_0x(coin_data["parent_coin_info"]))
            ph = bytes.fromhex(strip_0x(coin_data["puzzle_hash"]))
            amt = coin_data["amount"]
            cid = bytes.fromhex(cid_hex)
            deriv_idx = ph_to_index.get(ph)
            if deriv_idx is None:
                continue  # skip coins we can't derive keys for
            all_coin_infos.append({
                "coin_id": cid,
                "parent_coin_info": parent,
                "puzzle_hash": ph,
                "amount": amt,
                "derivation_index": deriv_idx,
            })

        if not all_coin_infos:
            print("No spendable coins with known derivation index.", file=sys.stderr)
            sys.exit(1)

        # Select coins, largest first, until the amount and fee are covered.
        # The coins may sit at different derivation indices: the scanner
        # groups them by their ASSERT_CONCURRENT_SPEND cycle, not by key.
        # If no --amount, just use the first coin for address derivation.
        needed = (args.amount or 0) + args.fee
        selected = []
        total_selected = 0
        for ci in all_coin_infos:
            selected.append(ci)
            total_selected += ci["amount"]
            if not args.amount or total_selected >= needed:
                break
        if args.amount and total_selected < needed:
            print(f"Insufficient funds: have {total_selected} mojos across "
                  f"{len(all_coin_infos)} coins, need {needed}.", file=sys.stderr)
            sys.exit(1)
    else:
        # --- Mnemonic flow (single-input only) ---
        if args.mnemonic_file:
            mnemonic = load_mnemonic(["-f", args.mnemonic_file], prompt="Enter sender mnemonic: ")
        elif args.mnemonic_words:
            mnemonic = " ".join(args.mnemonic_words)
        else:
            mnemonic = load_mnemonic([], prompt="Enter sender mnemonic: ")

        master_sk = mnemonic_to_master_sk(mnemonic)
        wallet_sk = master_sk_to_wallet_sk(master_sk, index=0)

        sender_puzzle_hash = puzzle_hash_for_pk(wallet_sk.get_g1())
        result = subprocess.run(
            ["coinset", "-t", "-r", "get_coin_records_by_puzzle_hash",
             "0x" + sender_puzzle_hash.hex()],
            capture_output=True, text=True,
        )
        if result.returncode == 0:
            coin_records = json.loads(result.stdout).get("coin_records", [])
            unspent = [cr for cr in coin_records if not cr.get("spent", False)]
        else:
            unspent = []

        if len(unspent) == 1:
            cr = unspent[0]["coin"]
            parent = bytes.fromhex(strip_0x(cr["parent_coin_info"]))
            ph = bytes.fromhex(strip_0x(cr["puzzle_hash"]))
            amount = cr["amount"]
            coin_id = compute_coin_id(parent, ph, amount)
            print(f"Using coin: {coin_id.hex()} ({amount} mojos)", file=sys.stderr)
        elif len(unspent) > 1:
            print(f"Multiple unspent coins ({len(unspent)}) at derivation index 0.", file=sys.stderr)
            print("Use --sage for multi-input wallets.", file=sys.stderr)
            sys.exit(1)
        else:
            print("No unspent coins found at derivation index 0.", file=sys.stderr)
            print("Use --sage or fund the wallet first.", file=sys.stderr)
            sys.exit(1)

        selected = [{
            "coin_id": coin_id,
            "parent_coin_info": parent,
            "puzzle_hash": ph,
            "amount": amount,
            "derivation_index": 0,
        }]

    # The spend group is exactly `selected`: one key and one coin ID per coin.
    wallet_sks = [
        master_sk_to_wallet_sk(master_sk, index=ci["derivation_index"]) for ci in selected
    ]
    multi_input = len(selected) > 1
    change_ph = puzzle_hash_for_pk(wallet_sks[0].get_g1())

    try:
        if args.amount:
            spend_bundle, outputs = build_silent_payment_spend(
                selected, wallet_sks, [(scan_pk, spend_pk, args.amount)],
                change_ph, fee=args.fee,
            )
        else:
            spend_bundle = None
            outputs = derive_silent_payment_outputs(
                [calculate_synthetic_secret_key(wsk) for wsk in wallet_sks],
                [ci["coin_id"] for ci in selected],
                [(scan_pk, spend_pk)],
            )
    except ValueError as e:
        print(f"Cannot build the silent payment: {e}", file=sys.stderr)
        sys.exit(1)

    onetime_puzzle_hash = outputs[0]["puzzle_hash"]
    address = puzzle_hash_to_address(onetime_puzzle_hash)

    print()
    print("=== Silent Payment Address ===")
    print(f"Send to:     {address}")
    print(f"Puzzle hash: {onetime_puzzle_hash.hex()}")
    if multi_input:
        print(f"Mode:        multi-input ({len(selected)} coins)")
    print()
    for i, ci in enumerate(selected):
        print(f"  Coin {i}: {ci['coin_id'].hex()} ({ci['amount']} mojos, "
              f"index {ci['derivation_index']})")
    print()

    if spend_bundle is None:
        print("This address is valid ONLY for a transaction that spends the coin")
        print("above, bound to no other coin, and creates the payment from it.")
        print("Use --amount N to let this script build and submit that transaction.")
        return

    payment_amount = args.amount
    change_amount = sum(ci["amount"] for ci in selected) - payment_amount - args.fee

    if sage is not None:
        sage.submit_transaction(spend_bundle.to_json_dict())
        print("Transaction submitted via Sage!")
    else:
        result = subprocess.run(
            ["coinset", "-t", "-r", "push_tx", json.dumps(spend_bundle.to_json_dict())],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            print(f"coinset push_tx error: {result.stderr.strip()}", file=sys.stderr)
            sys.exit(1)
        response = json.loads(result.stdout)
        if not response.get("success"):
            print(f"FAILED: {response}", file=sys.stderr)
            sys.exit(1)
        print("Transaction submitted!")
    print(f"Sent {payment_amount} mojos to {address}")
    if multi_input:
        print(f"Inputs: {len(selected)} coins (multi-input silent payment)")
    if change_amount > 0:
        print(f"Change: {change_amount} mojos returned to sender")


if __name__ == "__main__":
    main()
