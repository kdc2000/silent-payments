"""Checks on the reference itself: the simulator really validates, and XCH-only payments are unchanged."""

from chia_rs import Coin, G2Element, SpendBundle

from check import check_bundle
from layers import SETTLEMENT_PAYMENTS_HASH, Wrapper
from offers import (
    encoded_payment, notarized_payment, offer_nonce, payment_assertion, settle_xch, settlement_announcement,
)
from scanner import block_tweak_points, scan_block, spend_groups
from send_payment import Payment, build_send, spend_owned_coins

from . import compat
from .harness import AGG_SIG_DATA, Chain, asset_id, run
from .test_mixed_send import SCAN_PK, SCAN_SK, SENDER, SENDER_PH, SPEND_PK


def test_simulator_rejects_a_missing_signature():
    async def body(chain: Chain):
        xch = (await chain.fund(SENDER))[0]
        cat, xch = await chain.mint_cat(xch, 100, n=1)
        bundle, _ = build_send(
            [xch, cat], [Payment(SCAN_PK, SPEND_PK, 5, Wrapper(asset_id(1)))], SENDER_PH, agg_sig_data=AGG_SIG_DATA
        )
        assert check_bundle(bundle, AGG_SIG_DATA) == ([], 0)
        unsigned = SpendBundle(bundle.coin_spends, G2Element())
        assert check_bundle(unsigned, AGG_SIG_DATA)[0] == ["the aggregated signature does not verify"]
        await chain.rejected(unsigned)

    run(body)


def test_offer_nonce_is_chia_blockchains():
    """offers.offer_nonce gives the nonce chia-blockchain's Offer.notarize_payments
    puts in a notarized payment, for the same coins in any order."""
    from chia_rs.sized_bytes import bytes32
    from chia_rs.sized_ints import uint64
    from chia.wallet.conditions import CreateCoin
    from chia.wallet.trading.offer import Offer

    coins = [
        Coin(bytes([i]) * 32, bytes([0x40 + i]) * 32, amount)
        for i, amount in ((3, 1), (1, 128), (2, 2**40), (4, 0xFFFF))
    ]
    request = {None: [CreateCoin(bytes32(SENDER_PH), uint64(100))]}
    (notarized,) = Offer.notarize_payments(request, coins)[None]
    assert offer_nonce(coins) == bytes(notarized.nonce)
    assert offer_nonce(list(reversed(coins))) == bytes(notarized.nonce)


def test_simulator_rejects_a_payment_that_is_not_the_one_asserted():
    """A party's coin asserts the notarized payment; a settlement spend that pays something else fails."""
    async def body(chain: Chain):
        xch = (await chain.fund(SENDER))[0]
        nonce = offer_nonce([xch.coin])
        wanted_payment = encoded_payment(SENDER_PH, 100, None)  # (p, 100, ())
        wanted = notarized_payment(nonce, [wanted_payment])
        short = notarized_payment(nonce, [encoded_payment(SENDER_PH, 99, None)])
        party = spend_owned_coins(
            [xch],
            {xch.coin_id: [[51, SETTLEMENT_PAYMENTS_HASH, 100], [51, SENDER_PH, xch.coin.amount - 100],
                           payment_assertion(settlement_announcement(None, nonce, [wanted_payment]))]},
            AGG_SIG_DATA,
        )
        settlement_coin = Coin(xch.coin.name(), SETTLEMENT_PAYMENTS_HASH, 100)

        def with_settlement(payment):
            return SpendBundle.aggregate([party, SpendBundle([settle_xch(settlement_coin, [payment])], G2Element())])

        problems, _ = check_bundle(with_settlement(short), AGG_SIG_DATA)
        assert len(problems) == 1 and "asserts an announcement" in problems[0]
        assert check_bundle(with_settlement(wanted), AGG_SIG_DATA)[0] == []
        await chain.rejected(with_settlement(short))
        await chain.push(with_settlement(wanted))

    run(body)


def test_xch_only_payment_is_unchanged():
    """With only XCH coins, the groups, tweak points and detections equal those of a
    scanner without the Extension to CATs."""
    async def body(chain: Chain):
        coins = await chain.fund(SENDER)
        assert len(coins) == 2
        bundle, _ = build_send(
            coins, [Payment(SCAN_PK, SPEND_PK, 123), Payment(SCAN_PK, SPEND_PK, 456)], SENDER_PH,
            agg_sig_data=AGG_SIG_DATA,
        )
        await chain.push(bundle)
        block = await chain.farm()

        assert [g.coin_ids for g in spend_groups(block.coin_spends)] == [
            [bytes(cs.coin.name()) for cs, _ in g] for g in compat.form_spend_groups(block.coin_spends)
        ]
        ours = scan_block(SCAN_SK, SPEND_PK, block.coin_spends, block.additions)
        old = compat.scan_block(SCAN_SK, SPEND_PK, block.coin_spends, block.additions)
        assert [(d["coin_id"], d["k"], d["spend_tweak"]) for d in ours] == [
            (d["coin_id"], d["k"], d["spend_tweak"]) for d in old
        ]
        assert len(ours) == 2
        assert sorted(bytes(t) for t in block_tweak_points(block.coin_spends)) == sorted(
            bytes(t) for t in compat.block_tweak_points(block.coin_spends)
        )

    run(body)
