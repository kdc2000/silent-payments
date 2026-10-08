"""Offers in which one side, or both, is paid at a silent payment address.

The trade: the maker gives XCH and asks for a CAT; the taker gives the CAT
and takes the XCH. Each side that is "silent" derives where its proceeds go
from its own coins and its own silent payment address.
"""

import pytest

from check import check_bundle
from groups import block_wrappers, group_outputs
from layers import Wrapper
from offers import Party, build_trade, silent_destinations
from scanner import block_tweak_points, scan_block, scan_block_tweak_points, spend_groups
from shared import puzzle_hash_for_pk

from . import compat
from .harness import AGG_SIG_DATA, Chain, asset_id, key, run
from .test_mixed_send import owned_from_detection, spend_all

MAKER, TAKER = key(1), key(2)
MAKER_SCAN, MAKER_SPEND = key(10), key(11)
TAKER_SCAN, TAKER_SPEND = key(20), key(21)
MAKER_PLAIN_PH = puzzle_hash_for_pk(key(30).get_g1())
TAKER_PLAIN_PH = puzzle_hash_for_pk(key(31).get_g1())

XCH_OFFERED, CAT_REQUESTED = 1_000, 40


async def trade(chain: Chain, maker_silent: bool, taker_silent: bool):
    """Build and settle the offer. Returns (block, maker's XCH coins, taker's CAT coin, asset wrapper)."""
    maker_coins = await chain.fund(MAKER)           # two XCH coins, bound in a cycle
    taker_xch = (await chain.fund(TAKER))[0]
    taker_cat, _ = await chain.mint_cat(taker_xch, 100, n=1)

    def party(coins, gives, scan_sk, spend_sk, silent, plain_ph, fee=0) -> Party:
        if silent:
            proceeds, change = silent_destinations(coins, scan_sk, spend_sk.get_g1())
        else:
            proceeds = change = plain_ph
        return Party(coins, gives, proceeds, change, fee)

    maker = party(maker_coins, XCH_OFFERED, MAKER_SCAN, MAKER_SPEND, maker_silent, MAKER_PLAIN_PH, fee=5)
    taker = party([taker_cat], CAT_REQUESTED, TAKER_SCAN, TAKER_SPEND, taker_silent, TAKER_PLAIN_PH)
    bundle, created = build_trade(maker, taker, AGG_SIG_DATA)

    problems, fee = check_bundle(bundle, AGG_SIG_DATA)
    assert problems == [] and fee == 5

    await chain.push(bundle)
    block = await chain.farm()
    for coin in created.values():
        assert coin in block.additions
    return block, maker_coins, taker_cat, Wrapper(asset_id(1))


@pytest.mark.parametrize("maker_silent,taker_silent", [(True, True), (True, False), (False, True)])
def test_silent_offer(maker_silent, taker_silent):
    async def body(chain: Chain):
        block, maker_coins, taker_cat, asset = await trade(chain, maker_silent, taker_silent)

        maker_found = scan_block(MAKER_SCAN, MAKER_SPEND.get_g1(), block.coin_spends, block.additions)
        taker_found = scan_block(TAKER_SCAN, TAKER_SPEND.get_g1(), block.coin_spends, block.additions)

        if maker_silent:
            # the CAT it asked for (created by the settlement coin), then its XCH change
            assert [(d["k"], d["coin"].amount, d["wrapper"], d["label"]) for d in maker_found] == [
                (0, CAT_REQUESTED, asset, None),
                (1, sum(c.coin.amount for c in maker_coins) - XCH_OFFERED - 5, None, 0),
            ]
            assert set(maker_found[0]["group_coin_ids"]) == {c.coin_id for c in maker_coins}
            # the payment is not a child of the maker's coins ...
            assert bytes(maker_found[0]["coin"].parent_coin_info) not in {c.coin_id for c in maker_coins}
            # ... so a scanner without the Extension to CATs, which checks only the group's
            # children, finds nothing, not even the change at k = 1
            assert compat.scan_block(MAKER_SCAN, MAKER_SPEND.get_g1(), block.coin_spends, block.additions) == []
            await spend_all(chain, [owned_from_detection(d, block, MAKER_SPEND) for d in maker_found])
        else:
            assert maker_found == []

        if taker_silent:
            assert [(d["k"], d["coin"].amount, d["wrapper"], d["label"]) for d in taker_found] == [
                (0, XCH_OFFERED, None, None),
                (1, taker_cat.coin.amount - CAT_REQUESTED, asset, 0),
            ]
            assert taker_found[0]["group_coin_ids"] == [taker_cat.coin_id]
            await spend_all(chain, [owned_from_detection(d, block, TAKER_SPEND) for d in taker_found])
        else:
            assert taker_found == []

    run(body)


def test_offer_payment_counts_as_an_output_of_the_group():
    """Light-wallet cut-through: the payment an offer makes to a party belongs to that party's group."""
    async def body(chain: Chain):
        block, maker_coins, taker_cat, _ = await trade(chain, True, True)
        maker_found = scan_block(MAKER_SCAN, MAKER_SPEND.get_g1(), block.coin_spends, block.additions)
        taker_found = scan_block(TAKER_SCAN, TAKER_SPEND.get_g1(), block.coin_spends, block.additions)

        groups = spend_groups(block.coin_spends)
        maker_group = next(g for g in groups if set(g.coin_ids) == {c.coin_id for c in maker_coins})
        taker_group = next(g for g in groups if g.coin_ids == [taker_cat.coin_id])

        for group, found in ((maker_group, maker_found), (taker_group, taker_found)):
            children_only = {bytes(c.name()) for m in group.members for c in block.additions
                             if bytes(c.parent_coin_info) == m.coin_id}
            with_announcements = {bytes(c.name()) for c in group_outputs(group, block.coin_spends)}
            payment, change = found[0]["coin_id"], found[1]["coin_id"]
            assert payment not in children_only and change in children_only
            assert {payment, change} <= with_announcements

    run(body)


def test_light_wallet_view_of_an_offer():
    """From the block's tweak list and its wrapper list alone, both parties find what a full scan finds."""
    async def body(chain: Chain):
        block, _, _, asset = await trade(chain, True, True)

        # what a server would send for the block: sorted, deduplicated tweak points and the wrappers
        tweak_list = sorted({bytes(t) for t in block_tweak_points(block.coin_spends)})
        wrappers = block_wrappers(block.coin_spends)
        assert wrappers == [asset]

        for scan_sk, spend_sk in ((MAKER_SCAN, MAKER_SPEND), (TAKER_SCAN, TAKER_SPEND)):
            full = scan_block(scan_sk, spend_sk.get_g1(), block.coin_spends, block.additions)
            light = scan_block_tweak_points(scan_sk, spend_sk.get_g1(), tweak_list, block.additions, wrappers)
            assert len(full) == 2
            assert {(d["coin_id"], d["k"], d["spend_tweak"]) for d in light} == {
                (d["coin_id"], d["k"], d["spend_tweak"]) for d in full
            }
            # without the wrapper list the CAT coin is not found
            blind = scan_block_tweak_points(scan_sk, spend_sk.get_g1(), tweak_list, block.additions, [])
            assert all(d["wrapper"] is None for d in blind) and len(blind) < 2

    run(body)
