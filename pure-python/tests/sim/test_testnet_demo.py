"""The testnet11 demo's whole sequence, run against the simulator instead of testnet.

The demo's steps are the same code; only chain access (the coinset CLI) and
the two wallets are replaced. Every push is followed by a farmed block.
"""

import asyncio
from argparse import Namespace

from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia_rs import Coin

from tests.sim.testnet import chain, demo
from tests.sim.testnet.chain import Wallet

from .harness import AGG_SIG_DATA, key
from chia._tests.util.spend_sim import sim_and_client


class SimChain:
    """The functions of tests.sim.testnet.chain, backed by a SpendSim driven on its own event loop."""

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.context = sim_and_client()
        self.sim, self.client = self.loop.run_until_complete(self.context.__aenter__())
        self.blocks: dict[int, tuple] = {}

    def close(self):
        self.loop.run_until_complete(self.context.__aexit__(None, None, None))
        self.loop.close()

    def run(self, coro):
        return self.loop.run_until_complete(coro)

    def fund(self, puzzle_hash: bytes):
        self.run(self.sim.farm_block(puzzle_hash))

    def peak_height(self) -> int:
        return self.sim.block_height

    def coin_record(self, coin_id: bytes):
        record = self.run(self.client.get_coin_record_by_name(coin_id))
        if record is None:
            return None
        return {"spent": record.spent, "confirmed_block_index": record.confirmed_block_index}

    def is_unspent(self, coin_id: bytes) -> bool:
        record = self.coin_record(coin_id)
        return record is not None and not record["spent"]

    def unspent_coins(self, puzzle_hash: bytes) -> list[Coin]:
        records = self.run(self.client.get_coin_records_by_puzzle_hash(puzzle_hash, include_spent_coins=False))
        return [r.coin for r in records]

    def push(self, bundle) -> dict:
        status, error = self.run(self.client.push_tx(bundle))
        assert status == MempoolInclusionStatus.SUCCESS, f"rejected: {error}"
        additions, removals = self.run(self.sim.farm_block())
        height = self.sim.block_height
        spends = [self.run(self.client.get_puzzle_and_solution(c.name(), height)) for c in removals]
        self.blocks[height] = (spends, list(additions))
        return {"status": "SUCCESS"}

    def wait_confirmed(self, coins: list[Coin], timeout: int = 0, poll: int = 0) -> int:
        records = [self.coin_record(c.name()) for c in coins]
        assert all(r is not None for r in records), "an expected coin was not created"
        return max(r["confirmed_block_index"] for r in records)

    def fetch_block(self, height: int):
        return self.blocks[height]


def test_demo_sequence(tmp_path, monkeypatch, capsys):
    sim = SimChain()
    try:
        t1, t2 = Wallet("t1_wallet", key(1)), Wallet("t2_wallet", key(2))
        for name in ("peak_height", "coin_record", "is_unspent", "unspent_coins", "push", "wait_confirmed", "fetch_block"):
            monkeypatch.setattr(chain, name, getattr(sim, name))
        monkeypatch.setattr(demo, "wallets", lambda: (t1, t2))
        monkeypatch.setattr(demo, "AGG_SIG_DATA", AGG_SIG_DATA)
        monkeypatch.setattr(demo, "RUNS", tmp_path)
        sim.fund(t1.puzzle_hash(0))
        sim.fund(t2.puzzle_hash(0))

        state = demo.State("sim")
        go = Namespace(broadcast=True, name="sim")
        demo.cmd_split(state, go)
        demo.cmd_mint(state, go)
        for case in "ABC":
            demo.cmd_offer(state, Namespace(broadcast=True, case=case))
        assert sorted(state.data["offers"]) == ["A", "B", "C"]

        demo.cmd_scan(state, go)
        scan_output = capsys.readouterr().out
        assert scan_output.count("as expected: True") == 6 and "as expected: False" not in scan_output

        demo.cmd_report(state, go)
        report = (tmp_path / "sim-report.md").read_text()
        assert "All different from each other: **True**" in report
        assert "None is an ordinary address of either wallet" in report and "**False**" not in report
        assert report.count("found in the spends of trades **none**") == 4
        assert report.count("same shape **True**") == 2
        # t1 finds 2 coins in A and C, t2 in B and C; a stranger with t1's spend public key finds none
        assert "| A | 2 coins | 0 coins | 0 coins |" in report
        assert "| B | 0 coins | 2 coins | 0 coins |" in report
        assert "| C | 2 coins | 2 coins | 0 coins |" in report

        demo.cmd_sweep(state, go)
        for wallet in (t1, t2):
            swept = state.data["sweeps"][wallet.name]["coins"]
            assert all(sim.is_unspent(bytes.fromhex(c["id"])) for c in swept)
            # everything paid silently is spent now
        for done in state.data["offers"].values():
            for name, c in done["created"].items():
                if done[f"{name.split('_')[0]}_silent"]:
                    assert not sim.is_unspent(bytes.fromhex(c["id"]))
        # the CAT ended at the wallets' ordinary addresses: t1 holds 2 x CAT_GIVEN from A and C
        t1_cat = [c for c in state.data["sweeps"]["t1_wallet"]["coins"]
                  if c["puzzle_hash"] == demo.ASSET.wrap(t1.puzzle_hash(0)).hex()]
        assert [c["amount"] for c in t1_cat] == [2 * demo.CAT_GIVEN]
    finally:
        sim.close()
