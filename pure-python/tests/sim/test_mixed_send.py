"""XCH and CATs paid to one silent payment address in one transaction, on the simulator."""

import send_payment
from groups import block_wrappers
from layers import Wrapper, sort_wrappers
from scanner import block_tweak_points, scan_block, spend_groups
from send_payment import OwnedCoin, Payment, build_send, concurrent_spend_cycle, spend_owned_coins
from shared import (
    build_label_map, generate_label, generate_labeled_spend_pk, puzzle_hash_for_pk,
)

from . import compat
from .harness import AGG_SIG_DATA, Chain, asset_id, key, run

SENDER = key(1)
SCAN_SK, SPEND_SK = key(10), key(11)
SCAN_PK, SPEND_PK = SCAN_SK.get_g1(), SPEND_SK.get_g1()
OTHER_SCAN_SK, OTHER_SPEND_SK = key(20), key(21)
SENDER_PH = puzzle_hash_for_pk(SENDER.get_g1())
SINK_PH = puzzle_hash_for_pk(key(99).get_g1())


def owned_from_detection(d: dict, block, spend_sk=SPEND_SK) -> OwnedCoin:
    return send_payment.owned_from_detection(d, block.coin_spends, spend_sk)


async def spend_all(chain: Chain, coins: list[OwnedCoin]) -> None:
    """Spend each coin in full to SINK_PH, in one transaction."""
    conditions = concurrent_spend_cycle(coins)
    for coin in coins:
        conditions[coin.coin_id].append([51, SINK_PH, coin.coin.amount, [SINK_PH]])
    await chain.push(spend_owned_coins(coins, conditions, AGG_SIG_DATA))
    await chain.farm()


def test_xch_and_cat_in_one_group():
    async def body(chain: Chain):
        xch = (await chain.fund(SENDER))[0]
        cat, xch = await chain.mint_cat(xch, 10_000, n=1)
        asset = Wrapper(asset_id(1))

        bundle, outputs = build_send(
            [xch, cat],
            [Payment(SCAN_PK, SPEND_PK, 1_000), Payment(SCAN_PK, SPEND_PK, 300, asset)],
            SENDER_PH, fee=10, agg_sig_data=AGG_SIG_DATA,
        )
        assert [o["k"] for o in outputs] == [0, 1]  # one counter across assets
        await chain.push(bundle)
        block = await chain.farm()

        # one multi-input group holding the XCH coin and the CAT coin
        groups = spend_groups(block.coin_spends)
        assert sorted(len(g.members) for g in groups) == [1, 1, 2]
        mixed = next(g for g in groups if len(g.members) == 2)
        assert {m.wrapper for m in mixed.members} == {None, asset}
        assert len(block_tweak_points(block.coin_spends)) == 3
        assert block_wrappers(block.coin_spends) == [asset]

        detected = scan_block(SCAN_SK, SPEND_PK, block.coin_spends, block.additions)
        assert [(d["k"], d["coin"].amount, d["wrapper"], d["label"]) for d in detected] == [
            (0, 1_000, None, None), (1, 300, asset, None),
        ]
        for d, o in zip(detected, outputs):
            assert d["puzzle_hash"] == o["puzzle_hash"]
            assert bytes(d["coin"].puzzle_hash) == o["wrapped_puzzle_hash"]
            assert set(d["group_coin_ids"]) == {xch.coin_id, cat.coin_id}

        # the CAT output is hinted with its one-time puzzle hash, like any CAT payment,
        # so a node's hint index finds it for a wallet that knows the puzzle hash
        hinted = await chain.client.get_coin_records_by_hint(outputs[1]["puzzle_hash"])
        assert [r.coin for r in hinted] == [detected[1]["coin"]]

        # someone else's keys find nothing
        assert scan_block(OTHER_SCAN_SK, OTHER_SPEND_SK.get_g1(), block.coin_spends, block.additions) == []

        # A scanner without the Extension to CATs cannot find this payment: it does
        # not count the CAT coin's key, so it derives the XCH output from a different group.
        assert compat.scan_block(SCAN_SK, SPEND_PK, block.coin_spends, block.additions) == []

        # the recipient can spend both coins
        await spend_all(chain, [owned_from_detection(d, block) for d in detected])
        for d in detected:
            assert not await chain.is_unspent(d["coin"])

    run(body)


def test_cat_only_group():
    """A payment funded by a CAT coin alone: the group is that one coin."""
    async def body(chain: Chain):
        xch = (await chain.fund(SENDER))[0]
        cat, _ = await chain.mint_cat(xch, 500, n=2)
        asset = Wrapper(asset_id(2))

        bundle, _ = build_send([cat], [Payment(SCAN_PK, SPEND_PK, 500, asset)], SENDER_PH, agg_sig_data=AGG_SIG_DATA)
        await chain.push(bundle)
        block = await chain.farm()

        detected = scan_block(SCAN_SK, SPEND_PK, block.coin_spends, block.additions)
        assert [(d["k"], d["coin"].amount, d["wrapper"]) for d in detected] == [(0, 500, asset)]
        assert detected[0]["group_coin_ids"] == [cat.coin_id]
        await spend_all(chain, [owned_from_detection(detected[0], block)])

    run(body)


def test_two_assets_two_recipients_and_a_label():
    async def body(chain: Chain):
        xch = (await chain.fund(SENDER))[0]
        cat_a, xch = await chain.mint_cat(xch, 1_000, n=1)
        cat_b, xch = await chain.mint_cat(xch, 2_000, n=2)
        a, b = Wrapper(asset_id(1)), Wrapper(asset_id(2))

        _, label_pk = generate_label(SCAN_SK, 5)
        labeled_spend_pk = generate_labeled_spend_pk(SPEND_PK, label_pk)
        other = (OTHER_SCAN_SK.get_g1(), OTHER_SPEND_SK.get_g1())

        bundle, outputs = build_send(
            [cat_b, xch, cat_a],
            [
                Payment(SCAN_PK, SPEND_PK, 100, a),
                Payment(*other, 7, b),
                Payment(SCAN_PK, labeled_spend_pk, 200, b),   # labeled address, m = 5
                Payment(SCAN_PK, SPEND_PK, 50),
                Payment(*other, 60),
            ],
            SENDER_PH, agg_sig_data=AGG_SIG_DATA,
        )
        assert [o["k"] for o in outputs] == [0, 0, 1, 2, 1]
        await chain.push(bundle)
        block = await chain.farm()
        assert block_wrappers(block.coin_spends) == sort_wrappers([a, b])

        labels = build_label_map(SCAN_SK, [5])
        mine = scan_block(SCAN_SK, SPEND_PK, block.coin_spends, block.additions, labels)
        assert [(d["k"], d["coin"].amount, d["wrapper"], d["label"]) for d in mine] == [
            (0, 100, a, None), (1, 200, b, 5), (2, 50, None, None),
        ]
        theirs = scan_block(OTHER_SCAN_SK, OTHER_SPEND_SK.get_g1(), block.coin_spends, block.additions)
        assert [(d["k"], d["coin"].amount, d["wrapper"]) for d in theirs] == [(0, 7, b), (1, 60, None)]

        await spend_all(chain, [owned_from_detection(d, block) for d in mine])
        await spend_all(chain, [owned_from_detection(d, block, OTHER_SPEND_SK) for d in theirs])

    run(body)


def test_output_needs_a_coin_of_its_asset():
    async def body(chain: Chain):
        xch = (await chain.fund(SENDER))[0]
        try:
            build_send([xch], [Payment(SCAN_PK, SPEND_PK, 1, Wrapper(asset_id(1)))], SENDER_PH, agg_sig_data=AGG_SIG_DATA)
        except ValueError as e:
            assert "same asset" in str(e)
        else:
            raise AssertionError("expected a ValueError")

    run(body)
