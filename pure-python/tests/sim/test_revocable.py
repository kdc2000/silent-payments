"""Revocable CATs (CHIP-0038): the holder's key is in the solution, and outputs keep the revocation layer."""

from groups import block_wrappers
from layers import Wrapper
from scanner import scan_block, spend_groups
from send_payment import Payment, build_send
from shared import calculate_synthetic_public_key, puzzle_hash_for_pk

from .harness import AGG_SIG_DATA, Chain, asset_id, key, run
from .test_mixed_send import SCAN_PK, SCAN_SK, SENDER, SENDER_PH, SPEND_PK, owned_from_detection, spend_all

ISSUER_HIDDEN_PH = puzzle_hash_for_pk(key(50).get_g1())


def test_revocable_cat_with_xch():
    async def body(chain: Chain):
        xch = (await chain.fund(SENDER))[0]
        rcat, xch = await chain.mint_cat(xch, 800, n=3, hidden_puzzle_hash=ISSUER_HIDDEN_PH)
        asset = Wrapper(asset_id(3), ISSUER_HIDDEN_PH)
        assert rcat.wrapper == asset

        bundle, outputs = build_send(
            [rcat, xch],
            [Payment(SCAN_PK, SPEND_PK, 250, asset), Payment(SCAN_PK, SPEND_PK, 9)],
            SENDER_PH, agg_sig_data=AGG_SIG_DATA,
        )
        await chain.push(bundle)
        block = await chain.farm()

        # the revocable coin's key was found in its solution
        mixed = next(g for g in spend_groups(block.coin_spends) if len(g.members) == 2)
        assert {m.wrapper for m in mixed.members} == {None, asset}
        assert all(m.pk == calculate_synthetic_public_key(SENDER.get_g1()) for m in mixed.members)
        assert block_wrappers(block.coin_spends) == [asset]

        detected = scan_block(SCAN_SK, SPEND_PK, block.coin_spends, block.additions)
        assert [(d["k"], d["coin"].amount, d["wrapper"]) for d in detected] == [(0, 250, asset), (1, 9, None)]
        # the output is still revocable: the coin's puzzle hash carries the revocation layer
        assert bytes(detected[0]["coin"].puzzle_hash) == asset.wrap(outputs[0]["puzzle_hash"])
        assert bytes(detected[0]["coin"].puzzle_hash) != Wrapper(asset_id(3)).wrap(outputs[0]["puzzle_hash"])

        await spend_all(chain, [owned_from_detection(d, block) for d in detected])

    run(body)
