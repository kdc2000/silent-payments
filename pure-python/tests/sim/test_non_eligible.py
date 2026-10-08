"""A coin that is not eligible, inside the transaction's concurrent-spend cycle.

The reference follows the October 2026 text here: such a coin adds no vertex
and no edge, so a cycle that passes through it binds nothing, and every
eligible coin of the transaction is a group on its own. The transaction is
built exactly as a wallet builds it, one cycle over all its coins; only the
derivation differs.
"""

from chia_rs import Coin, CoinSpend, G2Element, SpendBundle

from layers import sexp
from scanner import scan_block, spend_groups
from send_payment import spend_owned_coins
from shared import derive_silent_payment_outputs

from .harness import AGG_SIG_DATA, Chain, run
from .test_mixed_send import SCAN_PK, SCAN_SK, SENDER, SENDER_PH, SPEND_PK

# Stands in for an NFT or any other coin the wallet spends that is not
# eligible: a puzzle that outputs its solution as conditions.
OTHER_PUZZLE = sexp(1)
OTHER_PH = bytes(OTHER_PUZZLE.get_tree_hash())


async def build(chain: Chain, derive_from_both: bool):
    xch1, xch2 = await chain.fund(SENDER)
    await chain.sim.farm_block(OTHER_PH)
    other: Coin = (await chain.client.get_coin_records_by_puzzle_hash(OTHER_PH, include_spent_coins=False))[0].coin

    group = [xch1, xch2] if derive_from_both else [xch1]
    output = derive_silent_payment_outputs(
        [c.synthetic_sk for c in group], [c.coin_id for c in group], [(SCAN_PK, SPEND_PK)]
    )[0]

    # one cycle over the wallet's three coins: xch1 -> xch2 -> other -> xch1
    wallet = spend_owned_coins(
        [xch1, xch2],
        {
            xch1.coin_id: [[64, xch2.coin_id], [51, output["puzzle_hash"], 777],
                           [51, SENDER_PH, xch1.coin.amount - 777]],
            xch2.coin_id: [[64, bytes(other.name())], [51, SENDER_PH, xch2.coin.amount]],
        },
        AGG_SIG_DATA,
    )
    other_spend = CoinSpend(other, OTHER_PUZZLE, sexp([[64, xch1.coin_id], [51, SENDER_PH, other.amount]]))
    await chain.push(SpendBundle.aggregate([wallet, SpendBundle([other_spend], G2Element())]))
    return await chain.farm(), xch1


def test_cycle_through_another_coin_leaves_each_eligible_coin_alone():
    async def body(chain: Chain):
        block, xch1 = await build(chain, derive_from_both=False)
        assert all(len(g.members) == 1 for g in spend_groups(block.coin_spends))
        detected = scan_block(SCAN_SK, SPEND_PK, block.coin_spends, block.additions)
        assert [(d["coin"].amount, d["group_coin_ids"]) for d in detected] == [(777, [xch1.coin_id])]

    run(body)


def test_deriving_from_both_coins_is_not_found():
    """The sender's mistake this rule invites: treating the two XCH coins as bound."""
    async def body(chain: Chain):
        block, _ = await build(chain, derive_from_both=True)
        assert scan_block(SCAN_SK, SPEND_PK, block.coin_spends, block.additions) == []

    run(body)
