"""testnet11 through the coinset CLI, and wallet keys from a mnemonic keyfile.

Nothing here prints a mnemonic or a secret key.
"""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from chia_rs import Coin, CoinSpend, PrivateKey, Program, SpendBundle

from shared import (
    TESTNET11_GENESIS,
    encode_silent_payment_address,
    master_sk_to_scan_sk,
    master_sk_to_spend_sk,
    master_sk_to_wallet_sk,
    mnemonic_to_master_sk,
    puzzle_hash_for_pk,
)

AGG_SIG_DATA = TESTNET11_GENESIS


def cs(command: str, *args: str) -> dict:
    result = subprocess.run(["coinset", "-t", "-r", command, *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"coinset {command}: {result.stderr.strip() or result.stdout.strip()}")
    return json.loads(result.stdout)


def _hex(b: bytes) -> str:
    return "0x" + bytes(b).hex()


def _unhex(s: str) -> bytes:
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def _coin(d: dict) -> Coin:
    return Coin(_unhex(d["parent_coin_info"]), _unhex(d["puzzle_hash"]), d["amount"])


def peak_height() -> int:
    return cs("get_blockchain_state")["blockchain_state"]["peak"]["height"]


def coin_record(coin_id: bytes) -> dict | None:
    try:
        data = cs("get_coin_record_by_name", _hex(coin_id))
    except RuntimeError:
        return None
    return data.get("coin_record")


def is_unspent(coin_id: bytes) -> bool:
    record = coin_record(coin_id)
    return record is not None and not record["spent"]


def unspent_coins(puzzle_hash: bytes) -> list[Coin]:
    records = cs("get_coin_records_by_puzzle_hash", _hex(puzzle_hash)).get("coin_records", [])
    return [_coin(r["coin"]) for r in records if not r["spent"]]


def push(bundle: SpendBundle) -> dict:
    """Send a spend bundle to the mempool. Raises unless the node accepted it."""
    result = cs("push_tx", json.dumps(bundle.to_json_dict()))
    if not result.get("success"):
        raise RuntimeError(f"push_tx was not accepted: {result.get('error', result)}")
    return result


def wait_confirmed(coins: list[Coin], timeout: int = 1800, poll: int = 20) -> int:
    """Wait until every coin exists on chain; returns the height the last one was confirmed at."""
    deadline = time.time() + timeout
    while True:
        records = [coin_record(c.name()) for c in coins]
        if all(r is not None for r in records):
            return max(r["confirmed_block_index"] for r in records)
        if time.time() > deadline:
            raise TimeoutError("not confirmed in time; the transaction may still be in the mempool")
        time.sleep(poll)


def fetch_block(height: int) -> tuple[list[CoinSpend], list[Coin]]:
    """A block's coin spends, and the coins those spends created (no reward coins)."""
    spends = cs("get_block_spends", str(height)).get("block_spends") or []
    coin_spends = [
        CoinSpend(
            _coin(s["coin"]),
            Program.from_bytes(_unhex(s["puzzle_reveal"])),
            Program.from_bytes(_unhex(s["solution"])),
        )
        for s in spends
    ]
    data = cs("get_additions_and_removals", str(height))
    additions = [_coin(a["coin"]) for a in data.get("additions", []) if not a.get("coinbase", False)]
    return coin_spends, additions


@dataclass
class Wallet:
    """Keys of one test wallet: standard wallet keys and the silent payment keys."""

    name: str
    master: PrivateKey

    @classmethod
    def load(cls, keyfile: Path) -> "Wallet":
        return cls(keyfile.name, mnemonic_to_master_sk(keyfile.read_text().strip()))

    def wallet_sk(self, index: int = 0) -> PrivateKey:
        return master_sk_to_wallet_sk(self.master, index)

    def puzzle_hash(self, index: int = 0) -> bytes:
        return puzzle_hash_for_pk(self.wallet_sk(index).get_g1())

    @property
    def scan_sk(self) -> PrivateKey:
        return master_sk_to_scan_sk(self.master)

    @property
    def spend_sk(self) -> PrivateKey:
        return master_sk_to_spend_sk(self.master)

    @property
    def address(self) -> str:
        return encode_silent_payment_address(
            bytes(self.scan_sk.get_g1()), bytes(self.spend_sk.get_g1()), "tspxch"
        )
