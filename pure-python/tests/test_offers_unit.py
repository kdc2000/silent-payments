"""Offline tests of Payments through Settlement Coins (CHIP-0057).

- The payment encoding: (p, amount, ()) for XCH and (p, amount, (p)) for a
  CAT, the notarized payment (nonce . payments) and the announcement
  SHA256(wrap(W, SETTLEMENT_PAYMENTS_HASH) || tree_hash(notarized)), pinned
  to the values cross-checked against chia-blockchain's maker and taker in
  tests/sim/test_vectors_vs_chia.py; the (p, amount) encoding of an XCH
  payment is the failing control.
- DeriveSettlementOutputs: one k sequence over all of a party's entries,
  one announcement per asset over all of its requested payments in that
  asset, and the outputs its own group creates.
- A two-party trade built offline: the announcement each party asserts is
  the one the settlement coin makes, and the silently paid party finds its
  payment by scanning the block.

Nothing here imports chia-blockchain; the simulator tests are in tests/sim.
"""

import hashlib

import pytest
from chia_rs import Coin, CoinSpend, Program

import scanner
import send_payment
from groups import ASSERT_PUZZLE_ANNOUNCEMENT, CREATE_PUZZLE_ANNOUNCEMENT, conditions, group_outputs
from layers import SETTLEMENT_PAYMENTS_HASH, Wrapper, sexp
from shared import (
    TESTNET11_GENESIS,
    derive_silent_payment_outputs,
    own_change_recipient,
    puzzle_hash_for_pk,
)
from tests.common import RECIPIENT_B_SCAN_SK, RECIPIENT_B_SPEND_SK, conditions_puzzle_spend, standard_spend
from tests.test_required_behaviors import SCAN_SK, SPEND_PK, SYNTHETIC_SKS, WALLET_SKS, sender_coin
from tests.test_send_cats import cat_coin, xch_coin


def h(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


NONCE = h("nonce")
P1 = h("p1")
Q = h("q")
W = Wrapper(h("asset"))
RCAT = Wrapper(h("asset"), bytes([7]) * 32)

SCAN_PK = SCAN_SK.get_g1()
OWN_CHANGE = own_change_recipient(SCAN_SK, SPEND_PK)
B = (RECIPIENT_B_SCAN_SK.get_g1(), RECIPIENT_B_SPEND_SK.get_g1())

XCH_ANNOUNCEMENT = "db5b363ea63e03ae82aa0e473ca5400ea4a810fa083b5409e48718a7bc657ad5"
CAT_ANNOUNCEMENT = "c4f69ffa51346c55a74aa4672a9180efcd30e0078089b7b8b70e145bf7d77417"
XCH_WITHOUT_MEMO_LIST = "b7cc4090216101f80906b85f1769b45f1657b4348ca230e382b393e401de6913"


def announcement_over(wrapper, payments) -> bytes:
    """SHA256(wrap(W, SETTLEMENT_PAYMENTS_HASH) || tree_hash((NONCE . payments))), written out."""
    settlement_ph = SETTLEMENT_PAYMENTS_HASH if wrapper is None else wrapper.wrap(SETTLEMENT_PAYMENTS_HASH)
    return hashlib.sha256(settlement_ph + bytes(sexp((NONCE, payments)).get_tree_hash())).digest()


# =====================================================================
# The encoding (pinned values)
# =====================================================================

def test_xch_payment_encoding_and_announcement():
    from offers import encoded_payment, notarized_payment, settlement_announcement

    payment = encoded_payment(P1, 1000, None)
    assert payment == [P1, 1000, []]
    tree = bytes(notarized_payment(NONCE, [payment]).get_tree_hash())
    assert tree.hex() == "e01b09425a0f6573f45e282e8ca728eaa756e48a6d400db0709f6499eaf71634"
    assert settlement_announcement(None, NONCE, [payment]).hex() == XCH_ANNOUNCEMENT


def test_cat_payment_encoding_and_announcement():
    from offers import encoded_payment, notarized_payment, settlement_announcement

    payment = encoded_payment(P1, 1000, W)
    assert payment == [P1, 1000, [P1]]
    tree = bytes(notarized_payment(NONCE, [payment]).get_tree_hash())
    assert tree.hex() == "45d6dde24e9f7fcb236136bcdbdaf73bf2a92ac583f9fecedfa275faa8df99d5"
    assert settlement_announcement(W, NONCE, [payment]).hex() == CAT_ANNOUNCEMENT


def test_xch_payment_without_its_memo_list_gives_another_announcement():
    """The failing control: (p, amount) is not (p, amount, ())."""
    from offers import notarized_payment, settlement_announcement

    tree = bytes(notarized_payment(NONCE, [[P1, 1000]]).get_tree_hash())
    assert tree.hex() == "afa5ebccf34352d042c75c3023e131c62765f86af3a022b364ef9429eb37b692"
    wrong = settlement_announcement(None, NONCE, [[P1, 1000]])
    assert wrong.hex() == XCH_WITHOUT_MEMO_LIST
    assert wrong.hex() != XCH_ANNOUNCEMENT


def test_settlement_puzzle_hash_and_assertion():
    from offers import ASSERT_PUZZLE_ANNOUNCEMENT as CODE, payment_assertion, settlement_puzzle_hash

    assert settlement_puzzle_hash(None) == SETTLEMENT_PAYMENTS_HASH
    assert settlement_puzzle_hash(W) == W.wrap(SETTLEMENT_PAYMENTS_HASH)
    assert settlement_puzzle_hash(RCAT) == RCAT.wrap(SETTLEMENT_PAYMENTS_HASH)
    assert CODE == 63
    assert payment_assertion(b"\x01" * 32) == [63, b"\x01" * 32]


def test_offer_nonce_is_chia_blockchains_nonce_over_the_sorted_coins():
    """Offer.notarize_payments: tree_hash([(parent, puzzle_hash, amount) ...])
    over the coins sorted by coin ID, written out with chia_rs (the simulator
    suite compares with chia-blockchain itself)."""
    from offers import offer_nonce

    coins = [Coin(bytes([i]) * 32, bytes([0x40 + i]) * 32, amount) for i, amount in ((3, 1), (1, 128), (2, 2**40))]
    ordered = sorted(coins, key=lambda c: c.name())
    expected = Program.to([[c.parent_coin_info, c.puzzle_hash, c.amount] for c in ordered]).get_tree_hash()
    assert offer_nonce(coins) == bytes(expected)
    assert offer_nonce(list(reversed(coins))) == bytes(expected)
    assert offer_nonce(coins) != bytes(Program.to(sorted(bytes(c.name()) for c in coins)).get_tree_hash())


# =====================================================================
# DeriveSettlementOutputs
# =====================================================================

def _maker_group():
    coins = [sender_coin(0, 0xA1), sender_coin(1, 0xA2)]
    return SYNTHETIC_SKS[:2], [bytes(c.name()) for c in coins]


def test_maker_paid_silently_in_a_cat_from_xch_coins():
    """A settled CAT entry at k = 0 in an asset the group does not hold, and
    the XCH change at k = 1 with label 0 created by the group."""
    from offers import derive_settlement_outputs

    sks, ids = _maker_group()
    settlement_outputs, assertions, outputs = derive_settlement_outputs(
        sks, ids, [None, None], [(SCAN_PK, SPEND_PK, W, True), (*OWN_CHANGE, None, False)],
        [1000, 500], [], NONCE,
    )
    p0, p1 = (o["puzzle_hash"] for o in derive_silent_payment_outputs(sks, ids, [(SCAN_PK, SPEND_PK), OWN_CHANGE]))
    assert settlement_outputs == [W.wrap(p0)]
    assert assertions == [[63, announcement_over(W, [[p0, 1000, [p0]]])]]
    (change,) = outputs
    assert change["k"] == 1 and change["wrapper"] is None
    assert change["puzzle_hash"] == p1 and change["wrapped_puzzle_hash"] == p1 and change["amount"] == 500
    assert change["condition"] == [51, p1, 500]


def test_taker_paid_silently_in_xch_from_a_cat_coin():
    from offers import derive_settlement_outputs

    taker = cat_coin(2, W, 0xA3)
    sks, ids = [taker.synthetic_sk], [taker.coin_id]
    settlement_outputs, assertions, outputs = derive_settlement_outputs(
        sks, ids, [W], [(SCAN_PK, SPEND_PK, None, True), (*OWN_CHANGE, W, False)], [2000, 300], [], NONCE,
    )
    p0, p1 = (o["puzzle_hash"] for o in derive_silent_payment_outputs(sks, ids, [(SCAN_PK, SPEND_PK), OWN_CHANGE]))
    assert settlement_outputs == [p0]
    assert assertions == [[63, announcement_over(None, [[p0, 2000, []]])]]
    (change,) = outputs
    assert change["k"] == 1 and change["wrapper"] == W and change["wrapped_puzzle_hash"] == W.wrap(p1)
    assert change["condition"] == [51, p1, 300, [p1]]


def test_a_non_settled_entry_in_an_asset_the_group_does_not_hold_fails():
    from offers import derive_settlement_outputs

    sks, ids = _maker_group()
    with pytest.raises(ValueError, match="an output must be created by a coin of the same asset in the spend group"):
        derive_settlement_outputs(sks, ids, [None, None], [(SCAN_PK, SPEND_PK, W, False)], [1], [], NONCE)


def test_two_requested_payments_in_one_asset_give_one_assertion_over_both():
    """Adjacency in the notarized payment: settled entries in recipients order, then
    other_payments in list order, in one notarized payment per asset."""
    from offers import derive_settlement_outputs, settlement_announcement

    sks, ids = _maker_group()
    settlement_outputs, assertions, outputs = derive_settlement_outputs(
        sks, ids, [None, None], [(SCAN_PK, SPEND_PK, None, True), (*B, None, True)],
        [1000, 700], [(None, [Q, 250, []])], NONCE,
    )
    p0, pb = (o["puzzle_hash"] for o in derive_silent_payment_outputs(sks, ids, [(SCAN_PK, SPEND_PK), B]))
    assert settlement_outputs == [p0, pb]
    both = [[p0, 1000, []], [pb, 700, []], [Q, 250, []]]
    assert assertions == [[63, announcement_over(None, both)]]
    assert assertions[0][1] == settlement_announcement(None, NONCE, both)
    for single in ([[p0, 1000, []]], [[pb, 700, []]], [[Q, 250, []]]):
        assert assertions[0][1] != announcement_over(None, single)
    assert outputs == []


def test_one_settled_entry_and_one_other_payment_in_xch():
    from offers import derive_settlement_outputs

    sks, ids = _maker_group()
    _, assertions, _ = derive_settlement_outputs(
        sks, ids, [None, None], [(SCAN_PK, SPEND_PK, None, True)], [1000], [(None, [Q, 250, []])], NONCE,
    )
    (p0,) = (o["puzzle_hash"] for o in derive_silent_payment_outputs(sks, ids, [(SCAN_PK, SPEND_PK)]))
    assert assertions == [[63, announcement_over(None, [[p0, 1000, []], [Q, 250, []]])]]
    assert assertions[0][1] not in (
        announcement_over(None, [[p0, 1000, []]]), announcement_over(None, [[Q, 250, []]]),
    )


def test_assertions_are_one_per_asset_in_order_of_first_appearance():
    from offers import derive_settlement_outputs

    sks, ids = _maker_group()
    _, assertions, _ = derive_settlement_outputs(
        sks, ids, [None, None], [(SCAN_PK, SPEND_PK, W, True)], [40],
        [(None, [Q, 250, []]), (W, [Q, 5, [Q]])], NONCE,
    )
    (p0,) = (o["puzzle_hash"] for o in derive_silent_payment_outputs(sks, ids, [(SCAN_PK, SPEND_PK)]))
    assert assertions == [
        [63, announcement_over(W, [[p0, 40, [p0]], [Q, 5, [Q]]])],
        [63, announcement_over(None, [[Q, 250, []]])],
    ]


def test_no_settled_entry_and_no_other_payment():
    """The empty edge: no settlement output, no assertion, every entry in group_outputs."""
    from offers import derive_settlement_outputs

    sks, ids = _maker_group()
    settlement_outputs, assertions, outputs = derive_settlement_outputs(
        sks, ids, [None, None], [(SCAN_PK, SPEND_PK, None, False), (*OWN_CHANGE, None, False)], [10, 20], [], NONCE,
    )
    assert settlement_outputs == [] and assertions == []
    assert [(o["k"], o["amount"]) for o in outputs] == [(0, 10), (1, 20)]


def test_a_revocable_cat_payment_uses_its_own_settlement_puzzle_hash():
    from offers import derive_settlement_outputs

    sks, ids = _maker_group()
    settlement_outputs, assertions, _ = derive_settlement_outputs(
        sks, ids, [None, None], [(SCAN_PK, SPEND_PK, RCAT, True)], [60], [], NONCE,
    )
    (p0,) = (o["puzzle_hash"] for o in derive_silent_payment_outputs(sks, ids, [(SCAN_PK, SPEND_PK)]))
    assert settlement_outputs == [RCAT.wrap(p0)]
    notarized = sexp((NONCE, [[p0, 60, [p0]]]))
    expected = hashlib.sha256(RCAT.wrap(SETTLEMENT_PAYMENTS_HASH) + bytes(notarized.get_tree_hash())).digest()
    assert assertions == [[63, expected]]
    assert expected != announcement_over(W, [[p0, 60, [p0]]])


def test_silent_destinations_are_the_derived_settlement_outputs():
    from offers import derive_settlement_outputs, silent_destinations

    coins = [xch_coin(0, 0xA4), xch_coin(1, 0xA5)]
    proceeds, change = silent_destinations(coins, SCAN_SK, SPEND_PK)
    settlement_outputs, _, (change_output,) = derive_settlement_outputs(
        [c.synthetic_sk for c in coins], [c.coin_id for c in coins], [None, None],
        [(SCAN_PK, SPEND_PK, W, True), (*OWN_CHANGE, None, False)], [1, 1], [], NONCE,
    )
    assert settlement_outputs == [W.wrap(proceeds)]
    assert change_output["puzzle_hash"] == change


# =====================================================================
# The outputs of a group (cut-through)
# =====================================================================

def test_group_outputs_follow_puzzle_announcements_and_not_coin_announcements():
    coin_a = sender_coin(0, 0xA6)
    msg = b"pay"
    announcer = conditions_puzzle_spend(b"\xa7" * 32, 9, [[51, b"\x91" * 32, 9], [62, msg], [60, msg]])
    announcer_ph = bytes(announcer.coin.puzzle_hash)
    puzzle_ann = hashlib.sha256(announcer_ph + msg).digest()
    coin_ann = hashlib.sha256(bytes(announcer.coin.name()) + msg).digest()

    def group_of(spend):
        (group,) = [g for g in scanner.spend_groups([spend, announcer]) if g.coin_ids == [bytes(coin_a.name())]]
        return group

    own_child = Coin(coin_a.name(), b"\x92" * 32, 1)
    via_puzzle = standard_spend(coin_a, WALLET_SKS[0], [[51, b"\x92" * 32, 1], [63, puzzle_ann]])
    assert set(group_outputs(group_of(via_puzzle), [via_puzzle, announcer])) == {
        own_child, Coin(announcer.coin.name(), b"\x91" * 32, 9),
    }
    via_coin = standard_spend(coin_a, WALLET_SKS[0], [[51, b"\x92" * 32, 1], [61, coin_ann]])
    assert group_outputs(group_of(via_coin), [via_coin, announcer]) == [own_child]


def test_group_outputs_keep_every_settlement_coin_making_the_asserted_announcement():
    """Two XCH settlement coins (one puzzle hash) settle the same notarized
    payment, so both make the announcement the group asserts. Anyone can
    fund such a coin: the children of both count, whichever comes last."""
    from offers import encoded_payment, notarized_payment, settle_xch, settlement_announcement

    coin_a = sender_coin(0, 0xA8)
    payments = [encoded_payment(P1, 100, None)]
    settlements = [
        settle_xch(Coin(bytes([parent]) * 32, SETTLEMENT_PAYMENTS_HASH, 100), [notarized_payment(NONCE, payments)])
        for parent in (0xB1, 0xB2)
    ]
    assertion = [63, settlement_announcement(None, NONCE, payments)]
    spend_a = standard_spend(coin_a, WALLET_SKS[0], [[51, b"\x92" * 32, 1], assertion])
    block = [spend_a, *settlements]
    (group,) = [g for g in scanner.spend_groups(block) if g.coin_ids == [bytes(coin_a.name())]]

    expected = {Coin(coin_a.name(), b"\x92" * 32, 1)} | {Coin(s.coin.name(), P1, 100) for s in settlements}
    assert set(group_outputs(group, block)) == expected
    assert set(group_outputs(group, [spend_a, *reversed(settlements)])) == expected


# =====================================================================
# A trade
# =====================================================================

def _trade():
    """XCH for a CAT: the maker gives 1000 XCH from two coins and is paid
    300 CAT silently at its own address; the taker gives the CAT from one
    coin and is paid at an ordinary puzzle hash."""
    from offers import Party, build_trade, silent_destinations

    maker_coins = [xch_coin(0, 0xB1, 800), xch_coin(1, 0xB2, 700)]
    proceeds, change = silent_destinations(maker_coins, SCAN_SK, SPEND_PK)
    maker = Party(maker_coins, 1000, proceeds, change)
    taker_ph = puzzle_hash_for_pk(WALLET_SKS[3].get_g1())
    taker = Party([cat_coin(2, W, 0xB3, 2_000)], 300, taker_ph, taker_ph)
    bundle, created = build_trade(maker, taker, TESTNET11_GENESIS)
    return maker, taker, bundle, created


def _first_coin_assertion(bundle, party) -> bytes:
    (spend,) = [cs for cs in bundle.coin_spends if bytes(cs.coin.name()) == party.coins[0].coin_id]
    (announcement,) = [args[0] for op, args in conditions(spend) if op == ASSERT_PUZZLE_ANNOUNCEMENT]
    return announcement


def _settlement_announcements(bundle, settlement_ph: bytes) -> set[bytes]:
    found = set()
    for cs in bundle.coin_spends:
        if bytes(cs.coin.puzzle_hash) != settlement_ph:
            continue
        for op, args in conditions(cs):
            if op == CREATE_PUZZLE_ANNOUNCEMENT:
                found.add(hashlib.sha256(settlement_ph + args[0]).digest())
    return found


def test_trade_announcements_are_the_ones_the_settlement_coins_make():
    from check import check_bundle
    from offers import encoded_payment, offer_nonce, settlement_announcement, settlement_puzzle_hash

    maker, taker, bundle, created = _trade()
    assert check_bundle(bundle, TESTNET11_GENESIS) == ([], 0)

    for receiver, giver in ((maker, taker), (taker, maker)):
        asserted = _first_coin_assertion(bundle, receiver)
        assert asserted in _settlement_announcements(bundle, settlement_puzzle_hash(giver.wrapper))
        nonce = offer_nonce([c.coin for c in receiver.coins])
        payment = encoded_payment(receiver.proceeds_puzzle_hash, giver.gives, giver.wrapper)
        assert asserted == settlement_announcement(giver.wrapper, nonce, [payment])

    assert created["maker_proceeds"].puzzle_hash == W.wrap(maker.proceeds_puzzle_hash)
    assert created["taker_proceeds"].puzzle_hash == taker.proceeds_puzzle_hash


def test_maker_derives_the_trade_with_derive_settlement_outputs_and_finds_its_payment():
    from offers import derive_settlement_outputs, offer_nonce

    maker, taker, bundle, created = _trade()
    sks, ids = [c.synthetic_sk for c in maker.coins], [c.coin_id for c in maker.coins]
    settlement_outputs, assertions, (change,) = derive_settlement_outputs(
        sks, ids, [None, None], [(SCAN_PK, SPEND_PK, W, True), (*OWN_CHANGE, None, False)],
        [300, 500], [], offer_nonce([c.coin for c in maker.coins]),
    )
    assert settlement_outputs == [created["maker_proceeds"].puzzle_hash]
    assert assertions == [[63, _first_coin_assertion(bundle, maker)]]
    assert change["puzzle_hash"] == created["maker_change"].puzzle_hash

    spends = list(bundle.coin_spends)
    from groups import children

    additions = [coin for cs in spends for coin in children(cs)]
    detected = scanner.scan_block(SCAN_SK, SPEND_PK, spends, additions)
    assert [(d["coin"], d["k"], d["label"], d["wrapper"]) for d in detected] == [
        (created["maker_proceeds"], 0, None, W), (created["maker_change"], 1, 0, None),
    ]
    assert all(sorted(d["group_coin_ids"]) == sorted(ids) for d in detected)

    (group,) = [g for g in scanner.spend_groups(spends) if sorted(g.coin_ids) == sorted(ids)]
    outputs = group_outputs(group, spends)
    assert created["maker_proceeds"] in outputs and created["maker_change"] in outputs


def test_a_party_with_revocable_cats_is_refused_in_a_trade():
    from offers import Party

    party = Party([cat_coin(2, RCAT, 0xB4)], 1, b"\x00" * 32, b"\x00" * 32)
    with pytest.raises(ValueError, match="revocable"):
        party.wrapper
