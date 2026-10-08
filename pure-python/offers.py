"""Payments through Settlement Coins (CHIP-0057): what a party to an offer
needs to be paid at a silent payment address.

In an offer, a party's requested payment is created by a settlement coin, not
by a coin of the party. The party derives the payment's one-time puzzle hash
from ITS OWN spend group (to its own address, or to anyone's), and a coin of
its group asserts the settlement coin's puzzle announcement of the notarized
payment that lists it, so the party's spends are valid only in a block in
which the payment is made. The counterparty needs no silent payment support.

- encoded_payment, notarized_payment, settlement_puzzle_hash,
  settlement_announcement and payment_assertion: the payment encoding
  (p, amount, ()) for XCH and (p, amount, (p)) for a CAT, the notarized
  payment (nonce . payments), and the announcement
  SHA256(wrap(W, SETTLEMENT_PAYMENTS_HASH) || tree_hash(notarized)).
- derive_settlement_outputs: the procedure DeriveSettlementOutputs.
- offer_nonce, settle_xch, settle_cat, Party and build_trade: a complete
  two-party trade, built offline, with the nonce chia-blockchain's wallet
  uses (Offer.notarize_payments).

Dependency direction: shared <- layers <- send_payment <- offers.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from chia_rs import Coin, CoinSpend, G2Element, Program, SpendBundle

from layers import SETTLEMENT_MOD, SETTLEMENT_PAYMENTS_HASH, Wrapper, sexp, wrap_puzzle_hash
from send_payment import (
    CREATE_COIN,
    RESERVE_FEE,
    CatSpend,
    LineageProof,
    OwnedCoin,
    cat_ring,
    concurrent_spend_cycle,
    spend_owned_coins,
)
from shared import derive_silent_payment_outputs, own_change_recipient

ASSERT_PUZZLE_ANNOUNCEMENT = 63


def offer_nonce(coins: list[Coin]) -> bytes:
    """The nonce of a party's requested payments, as chia-blockchain's wallet makes it.

    Offer.notarize_payments: the tree hash of the list of the party's coins
    as (parent_coin_info, puzzle_hash, amount), sorted by coin ID. The
    settlement puzzle accepts any nonce; this one gives the same notarized
    payment, and so the same announcement, as an offer made by the Chia
    reference wallet from the same coins.
    """
    ordered = sorted(coins, key=lambda c: bytes(c.name()))
    return bytes(sexp([[bytes(c.parent_coin_info), bytes(c.puzzle_hash), c.amount] for c in ordered]).get_tree_hash())


# --- The payment, its notarized form and its announcement ---

def encoded_payment(puzzle_hash: bytes, amount: int, wrapper: Wrapper | None) -> list:
    """A requested payment as an offer lists it, as a nested list for layers.sexp.

    DeriveSettlementOutputs: "Let *payment* = (*p*, *amount*, ()) if *W* is
    none, else (*p*, *amount*, (*p*))": the third element is the memo list,
    empty for XCH and holding the hint of a CAT payment. (p, amount) and
    (p, amount, ()) have different tree hashes.
    """
    return [puzzle_hash, amount, []] if wrapper is None else [puzzle_hash, amount, [puzzle_hash]]


def notarized_payment(nonce: bytes, payments: list) -> Program:
    """The notarized payment (nonce . payments) as CLVM."""
    return sexp((nonce, list(payments)))


def settlement_puzzle_hash(wrapper: Wrapper | None) -> bytes:
    """wrap(W, SETTLEMENT_PAYMENTS_HASH): the puzzle hash of the settlement coin of asset W."""
    return wrap_puzzle_hash(wrapper, SETTLEMENT_PAYMENTS_HASH)


def settlement_announcement(wrapper: Wrapper | None, nonce: bytes, payments: list) -> bytes:
    """SHA256(wrap(W, SETTLEMENT_PAYMENTS_HASH) || tree_hash((nonce . payments))).

    The puzzle announcement the settlement coin of asset W makes for the
    notarized payment (nonce . payments) its solution lists.
    """
    tree = bytes(notarized_payment(nonce, payments).get_tree_hash())
    return hashlib.sha256(settlement_puzzle_hash(wrapper) + tree).digest()


def payment_assertion(announcement: bytes) -> list:
    """The condition ASSERT_PUZZLE_ANNOUNCEMENT(announcement), code 63."""
    return [ASSERT_PUZZLE_ANNOUNCEMENT, announcement]


# --- DeriveSettlementOutputs ---

def derive_settlement_outputs(
    sender_sks: list,
    coin_ids: list[bytes],
    coin_wrappers: list[Wrapper | None],
    recipients: list[tuple],
    amounts: list[int],
    other_payments: list[tuple],
    nonce: bytes,
) -> tuple[list[bytes], list[list], list[dict]]:
    """Procedure DeriveSettlementOutputs ("Payments through Settlement Coins").

    Inputs, as the CHIP names them:
        sender_sks, coin_ids, coin_wrappers: the party's spend group, one
            synthetic secret key, coin ID and wrapper (None for XCH) per coin.
        recipients: (B_scan, B_m, W, settled) entries: the party's requested
            payments to silent payment addresses (settled True: paid through
            the settlement coin of asset W) and its own outputs, such as its
            change (settled False: created by a coin of the group).
        amounts: the amount paid to each entry, in the order of recipients.
        other_payments: (W, payment) pairs: the party's requested payments
            to addresses that are not silent payment addresses, each as the
            party lists it in its offer (a nested list, for example
            [q, amount, []]); usually empty.
        nonce: the offer's nonce for the party's requested payments.

    Steps:
    - The derivation of SendSilentPayment runs ONCE over the (B_scan, B_m)
      of every entry (shared.derive_silent_payment_outputs), so there is one
      k sequence per scan key, covering settled entries and the party's own
      outputs alike. The Fail step for an asset no coin of the group holds
      applies to entries whose settled flag is false only.
    - settlement_outputs: wrap(W, p) of each settled entry, in recipients
      order: the puzzle hash of the coin the settlement coin of asset W must
      create.
    - assertions: one [63, announcement] per asset of the party's requested
      payments, assets taken in order of first appearance (settled entries,
      then other_payments). Within one asset the payments are the settled
      entries' payments in recipients order, then the other_payments in that
      asset in list order: this is how this implementation reads the CHIP's
      "the *payment* of each settled entry paid in *W*, and each payment of
      *other_payments* in *W*", the order the party lists them in its offer.
      A party's offer must list them in the same order.
    - group_outputs: one dict per entry whose settled flag is false, with
      k, wrapper, puzzle_hash (the bare one-time puzzle hash), amount,
      wrapped_puzzle_hash (wrap(W, puzzle_hash)) and condition, the
      CREATE_COIN a coin of the group of asset W outputs: [51, p, amount]
      for XCH, [51, p, amount, [p]] for a CAT.

    Returns (settlement_outputs, assertions, group_outputs). Raises
    ValueError as SendSilentPayment fails.
    """
    if len(coin_wrappers) != len(coin_ids):
        raise ValueError("need one wrapper per coin in the spend group")
    if len(amounts) != len(recipients):
        raise ValueError("need one amount per recipient entry")
    held = set(coin_wrappers)
    for _, _, wrapper, settled in recipients:
        if not settled and wrapper not in held:
            raise ValueError("an output must be created by a coin of the same asset in the spend group")

    derived = derive_silent_payment_outputs(
        sender_sks, coin_ids, [(scan_pk, spend_pk) for scan_pk, spend_pk, _, _ in recipients]
    )

    settlement_outputs: list[bytes] = []
    requested: dict[Wrapper | None, list] = {}  # insertion order: first appearance
    group_outputs: list[dict] = []
    for (_, _, wrapper, settled), amount, output in zip(recipients, amounts, derived):
        p = output["puzzle_hash"]
        if settled:
            requested.setdefault(wrapper, []).append(encoded_payment(p, amount, wrapper))
            settlement_outputs.append(wrap_puzzle_hash(wrapper, p))
        else:
            condition = [CREATE_COIN, p, amount] if wrapper is None else [CREATE_COIN, p, amount, [p]]
            group_outputs.append({
                "k": output["k"], "wrapper": wrapper, "puzzle_hash": p, "amount": amount,
                "wrapped_puzzle_hash": wrap_puzzle_hash(wrapper, p), "condition": condition,
            })
    for wrapper, payment in other_payments:
        requested.setdefault(wrapper, []).append(payment)

    assertions = [
        payment_assertion(settlement_announcement(wrapper, nonce, payments))
        for wrapper, payments in requested.items()
    ]
    return settlement_outputs, assertions, group_outputs


# --- Settlement coins ---

def settle_xch(coin: Coin, notarized_payments: list[Program]) -> CoinSpend:
    """Spend an XCH settlement coin, making the payments of `notarized_payments`
    (each (nonce . payments)). Anyone can; no signature."""
    return CoinSpend(coin, SETTLEMENT_MOD, sexp(notarized_payments))


def settle_cat(coin: Coin, asset_id: bytes, lineage: LineageProof, notarized_payments: list[Program]) -> CoinSpend:
    """Spend a CAT settlement coin, making the payments of `notarized_payments`
    (each puzzle hash is wrapped by the CAT layer)."""
    return cat_ring([CatSpend(coin, asset_id, SETTLEMENT_MOD, sexp(notarized_payments), lineage)])[0]


# --- A complete two-party trade ---

def silent_destinations(coins: list[OwnedCoin], scan_sk, spend_pk) -> tuple[bytes, bytes]:
    """Where a party's proceeds and change go when it is paid silently at its OWN address.

    Both are derived from the party's whole spend group (`coins`) and its own
    address: the proceeds at k = 0, the change at k = 1 under the change
    label m = 0. Returns (proceeds, change) as bare one-time puzzle hashes.
    These are the puzzle hashes derive_settlement_outputs gives for the
    entries [(B_scan, B_spend, W, True), (B_scan, B_0, W', False)] of the
    same group.
    """
    outputs = derive_silent_payment_outputs(
        [c.synthetic_sk for c in coins], [c.coin_id for c in coins],
        [(scan_sk.get_g1(), spend_pk), own_change_recipient(scan_sk, spend_pk)],
    )
    return outputs[0]["puzzle_hash"], outputs[1]["puzzle_hash"]


@dataclass
class Party:
    """One side of a trade: the coins it gives from (one asset), and where its coins go."""

    coins: list[OwnedCoin]
    gives: int                    # how much of its asset goes to the other party
    proceeds_puzzle_hash: bytes   # bare standard puzzle hash for what it receives
    change_puzzle_hash: bytes     # bare standard puzzle hash for the rest of its coins
    fee: int = 0                  # only a party that gives XCH can pay one
    extra_conditions: list = field(default_factory=list)

    @property
    def wrapper(self) -> Wrapper | None:
        """The asset the party gives. Revocable CATs are refused here: the rule
        covers them, but this trade builder does not."""
        wrappers = {c.wrapper for c in self.coins}
        if len(wrappers) != 1:
            raise ValueError("a party gives from coins of one asset")
        wrapper = next(iter(wrappers))
        if wrapper is not None and wrapper.hidden_puzzle_hash is not None:
            raise ValueError("revocable CATs are not handled in trades here")
        return wrapper

    @property
    def asset_id(self) -> bytes | None:
        return None if self.wrapper is None else self.wrapper.asset_id


def _party_bundle(party: Party, assertion: list, agg_sig_data: bytes) -> SpendBundle:
    """The party's own spends: its coins in one cycle, the first one paying the
    settlement coin of its asset and asserting the announcement of its
    requested payment."""
    conditions = concurrent_spend_cycle(party.coins)
    first = conditions[party.coins[0].coin_id]
    is_cat = party.wrapper is not None
    if is_cat and party.fee:
        raise ValueError("a fee needs an XCH coin in the group")
    total = sum(c.coin.amount for c in party.coins)
    change = total - party.gives - party.fee
    if change < 0:
        raise ValueError("insufficient funds")
    # The CAT layer wraps the settlement puzzle hash for a CAT party.
    first.append([CREATE_COIN, SETTLEMENT_PAYMENTS_HASH, party.gives])
    if change > 0:
        hint = [[party.change_puzzle_hash]] if is_cat else []
        first.append([CREATE_COIN, party.change_puzzle_hash, change, *hint])
    if party.fee:
        first.append([RESERVE_FEE, party.fee])
    first.append(assertion)
    first.extend(party.extra_conditions)
    return spend_owned_coins(party.coins, conditions, agg_sig_data)


def build_trade(maker: Party, taker: Party, agg_sig_data: bytes) -> tuple[SpendBundle, dict]:
    """A settled offer: each party gives its asset through a settlement coin and is paid by the other's.

    Each party's requested payment is encoded_payment(proceeds, amount, W of
    the asset it receives), in the settlement spend's solution and in the
    announcement the party asserts alike, under the nonce of the party's own
    coins. Each party's first coin outputs
    payment_assertion(settlement_announcement(giver's wrapper, receiver's
    nonce, [payment])).

    Returns (spend bundle, coins): `coins` names the coins the trade creates
    for each party (maker_proceeds, maker_change, taker_proceeds,
    taker_change; a change coin is None when there is no remainder).
    """
    def requested(receiver: Party, giver: Party) -> tuple[bytes, list]:
        nonce = offer_nonce([c.coin for c in receiver.coins])
        return nonce, encoded_payment(receiver.proceeds_puzzle_hash, giver.gives, giver.wrapper)

    wants = {"maker": requested(maker, taker), "taker": requested(taker, maker)}
    bundles = []
    for receiver, giver, receiver_name in ((maker, taker, "maker"), (taker, maker, "taker")):
        nonce, payment = wants[receiver_name]
        assertion = payment_assertion(settlement_announcement(giver.wrapper, nonce, [payment]))
        bundles.append(_party_bundle(receiver, assertion, agg_sig_data))

    created = {}
    settlements = []
    for giver, receiver, giver_name, receiver_name in ((maker, taker, "maker", "taker"), (taker, maker, "taker", "maker")):
        nonce, payment = wants[receiver_name]
        notarized = notarized_payment(nonce, [payment])
        first = giver.coins[0]
        coin = Coin(first.coin.name(), settlement_puzzle_hash(giver.wrapper), giver.gives)
        if giver.wrapper is None:
            settlements.append(settle_xch(coin, [notarized]))
        else:
            p2_hash = bytes(first.p2_puzzle.get_tree_hash())
            lineage = LineageProof(bytes(first.coin.parent_coin_info), p2_hash, first.coin.amount)
            settlements.append(settle_cat(coin, giver.wrapper.asset_id, lineage, [notarized]))
        created[f"{receiver_name}_proceeds"] = Coin(
            coin.name(), wrap_puzzle_hash(giver.wrapper, receiver.proceeds_puzzle_hash), giver.gives
        )

        change = sum(c.coin.amount for c in giver.coins) - giver.gives - giver.fee
        created[f"{giver_name}_change"] = None if change == 0 else Coin(
            first.coin.name(), wrap_puzzle_hash(giver.wrapper, giver.change_puzzle_hash), change
        )
    bundles.append(SpendBundle(settlements, G2Element()))  # settlement coins need no signature
    return SpendBundle.aggregate(bundles), created
