"""Test harness: chia-blockchain's in-process SpendSim (no node, no network).

SpendSim runs the real mempool and block validation, so a transaction that
is accepted here has valid CLVM, signatures, announcements, CAT accounting
and lineage. Needs a Python environment with chia-blockchain installed.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass

from chia._tests.util.spend_sim import sim_and_client
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia_rs import AugSchemeMPL, Coin, CoinSpend, PrivateKey, Program, SpendBundle

from layers import Wrapper, cat_puzzle_hash, sexp
from send_payment import (
    CatSpend,
    LineageProof,
    OwnedCoin,
    cat_ring,
    sign_standard,
    spend_owned_coins,
    standard_solution,
)
from shared import puzzle_for_pk, puzzle_hash_for_pk

AGG_SIG_DATA = bytes(DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA)


def key(seed: int) -> PrivateKey:
    return AugSchemeMPL.key_gen(bytes([seed]) * 32)


def tail(n: int) -> Program:
    """A TAIL that allows anything: (i (q . n) () ()). Each n is a different asset."""
    return sexp([3, (1, n), [], []])


def asset_id(n: int) -> bytes:
    return bytes(tail(n).get_tree_hash())


@dataclass
class Block:
    coin_spends: list[CoinSpend]
    additions: list[Coin]  # coins created by the block's spends (no reward coins)

    def spend_of(self, coin_id: bytes) -> CoinSpend:
        return next(cs for cs in self.coin_spends if bytes(cs.coin.name()) == bytes(coin_id))


class Chain:
    def __init__(self, sim, client):
        self.sim, self.client = sim, client

    async def fund(self, wallet_sk: PrivateKey) -> list[OwnedCoin]:
        """Farm a block to the key's standard puzzle hash; returns its unspent XCH coins."""
        puzzle_hash = puzzle_hash_for_pk(wallet_sk.get_g1())
        await self.sim.farm_block(puzzle_hash)
        records = await self.client.get_coin_records_by_puzzle_hash(puzzle_hash, include_spent_coins=False)
        return [OwnedCoin(r.coin, wallet_sk) for r in records]

    async def push(self, bundle: SpendBundle) -> None:
        status, error = await self.client.push_tx(bundle)
        assert status == MempoolInclusionStatus.SUCCESS, f"rejected: {error}"

    async def rejected(self, bundle: SpendBundle):
        status, error = await self.client.push_tx(bundle)
        assert status != MempoolInclusionStatus.SUCCESS
        return error

    async def farm(self) -> Block:
        additions, removals = await self.sim.farm_block()
        height = self.sim.block_height
        coin_spends = [await self.client.get_puzzle_and_solution(c.name(), height) for c in removals]
        return Block(coin_spends, list(additions))

    async def is_unspent(self, coin: Coin) -> bool:
        record = await self.client.get_coin_record_by_name(coin.name())
        return record is not None and not record.spent

    async def mint_cat(
        self, funding: OwnedCoin, amount: int, n: int = 1, hidden_puzzle_hash: bytes | None = None
    ) -> tuple[OwnedCoin, OwnedCoin]:
        """Mint `amount` of asset n to the funding coin's key. Returns (CAT coin, XCH change coin).

        Two transactions: the XCH coin creates an eve CAT coin, and the eve
        coin is spent with the TAIL revealed. With `hidden_puzzle_hash` the
        result is a revocable CAT (the eve spend adds the revocation layer).
        """
        sk = funding.wallet_sk
        p2_puzzle = puzzle_for_pk(sk.get_g1())
        p2_hash = bytes(p2_puzzle.get_tree_hash())
        asset = asset_id(n)
        wrapper = Wrapper(asset, hidden_puzzle_hash)

        eve = Coin(funding.coin.name(), cat_puzzle_hash(asset, p2_hash), amount)
        change = Coin(funding.coin.name(), p2_hash, funding.coin.amount - amount)
        await self.push(spend_owned_coins(
            [funding],
            {funding.coin_id: [[51, eve.puzzle_hash, amount], [51, p2_hash, change.amount]]},
            AGG_SIG_DATA,
        ))
        await self.farm()

        child_inner = wrapper.inner_puzzle_hash(p2_hash)
        delegated, solution = standard_solution([
            [51, child_inner, amount, [p2_hash]],
            [51, [], -113, tail(n), []],
        ])
        eve_spend = cat_ring([CatSpend(eve, asset, p2_puzzle, solution, None)])
        signature = sign_standard(funding.synthetic_sk, delegated, bytes(eve.name()), AGG_SIG_DATA)
        await self.push(SpendBundle(eve_spend, signature))
        await self.farm()

        cat_coin = Coin(eve.name(), wrapper.wrap(p2_hash), amount)
        assert await self.is_unspent(cat_coin)
        lineage = LineageProof(bytes(eve.parent_coin_info), p2_hash, amount)
        return OwnedCoin(cat_coin, sk, wrapper, lineage), OwnedCoin(change, sk)


@asynccontextmanager
async def chain():
    async with sim_and_client() as (sim, client):
        yield Chain(sim, client)


def run(coro_fn):
    """Run an async test body with a fresh chain."""
    async def body():
        async with chain() as c:
            await coro_fn(c)
    asyncio.run(body())
