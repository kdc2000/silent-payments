"""The maker-silent offer demo, offline in the SDK Simulator.

``scripts/sage_silent_offer.py`` builds a maker-silent offer file through
``sdk_adapter.build_maker_silent_offer``; here a STAND-IN TAKER takes it with
the SDK's ordinary take flow, the calls Sage's ``take_offer.rs`` makes
(``decode_offer``, ``Offer.from_spend_bundle``, ``add_offered_coins``,
``requested_payments().actions()``, ``Offer.take``), and the SDK
``Simulator`` validates every transaction for real (CLVM, conditions and
AGG_SIG_ME with testnet11 data, so the manual signer is checked too).

The script's ``main()`` runs with ``coinset.subprocess.run`` answered from the
simulator (``_sim_coinset``, which extends
``tests.test_recipient_flow._coinset_backed_by`` with ``get_block_spends``,
coin records by puzzle hash, and the confirmed/spent heights of a coin record).
Nothing leaves the process; ``push_tx`` farms the bundle into the simulator.
The node-exact cost runner (``scripts/node_cost.py``, chia venv) is replaced by
the wheel's ``spend_bundle_cost`` in these flow tests.
"""

import contextlib
import hashlib
import importlib.util
import json
import math
import os
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

import chia_wallet_sdk as sdk

import coinset
import sdk_adapter
import shared
from tests.test_cat_adapter import _wallet, issue_cat
from tests.test_recipient_flow import RECIPIENT, SENDER, _coin_json, _coinset_backed_by, _hex, _is_spent

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "sage_silent_offer.py"
RUNNER = REPO / "scripts" / "ref_scan_runner.py"

# The CHIP-0057 reference: this repository's pure-python directory, or SP_REFERENCE_ROOT.
REFERENCE_ENV = "SP_REFERENCE_ROOT"
REFERENCE_DEFAULT = REPO / "pure-python"

# mock.patch("coinset.subprocess.run") replaces run on the subprocess MODULE, so
# every subprocess the script starts goes through _sim_coinset; commands other
# than coinset (the reference runner, the cost runner) run for real.
_REAL_SUBPROCESS_RUN = subprocess.run

MAKER_COIN_MOJOS = 2_000_000_000
OFFERED = 1_000_000          # the script's default XCH offered
REQUESTED = 10_000           # the script's default CAT mojos requested
CHANGE = MAKER_COIN_MOJOS - OFFERED
TAKER_CAT_MOJOS = 40_000
TAKER_INDEX = 1              # the stand-in taker is SENDER's wallet index 1


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _load_script():
    """Import scripts/sage_silent_offer.py (scripts/ is not a package)."""
    spec = importlib.util.spec_from_file_location("sage_silent_offer", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _reply(body: dict):
    return mock.Mock(returncode=0, stdout=json.dumps(body), stderr="")


def mock_coinset_response(stdout_dict, returncode=0):
    """A ``subprocess.run`` result with JSON stdout (tests/test_spend_migration.py's shape)."""
    return mock.MagicMock(
        returncode=returncode,
        stdout=json.dumps(stdout_dict),
        stderr="" if returncode == 0 else "some error",
    )


def _coin_record(state) -> dict:
    """A coinset coin record for a simulator ``CoinState``, with its heights."""
    return {
        "coin": _coin_json(state.coin),
        "spent": state.spent_height is not None,
        "coinbase": False,
        "confirmed_block_index": state.created_height or 0,
        "spent_block_index": state.spent_height or 0,
    }


def _stand_in_reference(cmd) -> subprocess.CompletedProcess:
    """A stand-in for scripts/ref_scan_runner.py, computed with the SDK.

    Takes the runner's argv (``<python> -I <runner> <block.json> <keyfile>``) and
    answers in the runner's output format: a summary line, then one detection per
    line with its tweak. For the tests of the broadcast gate, the re-run rules and
    the secret hygiene, which do not test the reference itself and so must run
    without the CHIP-0057 reference checkout; the tests of the reference call
    ``_require_reference()`` and run the real runner.
    """
    assert cmd[1] == "-I" and cmd[2] == str(RUNNER), cmd[:3]
    block = json.loads(Path(cmd[3]).read_text())
    keys = sdk_adapter.keys_from_mnemonic(shared.load_mnemonic(["-f", cmd[4]]))
    records = _load_script().sdk_detections(keys, block)
    wrappers = sorted({r["wrapper"]["asset_id"] for r in records if r["wrapper"] is not None})
    lines = [json.dumps({"summary": {
        "tweak_points": len(block["block_spends"]),
        "wrappers": [{"asset_id": a, "hidden_puzzle_hash": None} for a in wrappers],
    }})]
    for r in records:
        lines.append(json.dumps({
            "coin_id": r["coin_id"], "parent_coin_id": r["parent_coin_id"], "k": r["k"], "label": r["label"],
            "amount": r["amount"], "asset_id": None if r["wrapper"] is None else r["wrapper"]["asset_id"],
            "tweak": r["tweak"],
        }))
    return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(lines) + "\n", stderr="")


def _sim_coinset(sim, pushed: list, spawned: list = None, stand_in_reference: bool = False, mempool=None):
    """``_coinset_backed_by`` plus get_block_spends, records by puzzle hash and heights.

    A command that is not coinset runs for real; its argv (and env, when given)
    is appended to ``spawned`` when a list is passed. With ``stand_in_reference``
    the reference runner is answered by ``_stand_in_reference`` instead. With
    ``mempool`` (a list of bundle IDs, hex) get_all_mempool_tx_ids answers it, as
    the node does, 0x-prefixed; without it that command is unexpected (the
    simulator has no mempool: an accepted bundle is farmed or gone).
    """
    base = _coinset_backed_by(sim, pushed)

    def dispatch(cmd, **kwargs):
        if cmd[0] != "coinset":
            if spawned is not None:
                spawned.append({"argv": list(cmd), "env": kwargs.get("env")})
            if stand_in_reference and str(RUNNER) in cmd:
                return _stand_in_reference(cmd)
            return _REAL_SUBPROCESS_RUN(cmd, **kwargs)
        at = cmd.index("-r")
        command, args = cmd[at + 1], cmd[at + 2:]
        if command == "get_block_spends":
            height = int(args[0])
            return _reply({"success": True, "block_spends": [
                {
                    "coin": _coin_json(cs.coin),
                    "puzzle_reveal": _hex(cs.puzzle_reveal),
                    "solution": _hex(cs.solution),
                }
                for cs in sim.block_spends(height)
            ]})
        if command == "get_coin_records_by_puzzle_hash":
            puzzle_hash = bytes.fromhex(args[0][2:])
            return _reply({"success": True, "coin_records": [
                _coin_record(state) for state in sim.lookup_puzzle_hashes([puzzle_hash], False)
            ]})
        if command == "get_coin_record_by_name":
            state = sim.coin_state(bytes.fromhex(args[0][2:]))
            if state is None:
                return _reply({"success": False, "error": "not found"})
            return _reply({"success": True, "coin_record": _coin_record(state)})
        if command == "get_all_mempool_tx_ids" and mempool is not None:
            return _reply({"success": True, "tx_ids": ["0x" + tx_id for tx_id in mempool]})
        return base(cmd, **kwargs)

    return dispatch


def _run(module, argv, sim, pushed, spawned=None, stand_in_reference=False, mempool=None):
    """Run the script's main() with argv and coinset answered from the simulator
    (and the reference runner by ``_stand_in_reference`` when asked; the mempool's
    bundle IDs from ``mempool`` when given)."""
    with mock.patch("coinset.subprocess.run",
                    side_effect=_sim_coinset(sim, pushed, spawned, stand_in_reference, mempool)), \
            mock.patch.object(coinset, "BASE_ARGS", ["-t"]), \
            mock.patch.object(sys, "argv", ["sage_silent_offer.py", *argv]):
        module.main()


@contextlib.contextmanager
def _chain(sim, pushed=None):
    """coinset answered from the simulator, for calling the script's helpers directly."""
    with mock.patch("coinset.subprocess.run", side_effect=_sim_coinset(sim, [] if pushed is None else pushed)), \
            mock.patch.object(coinset, "BASE_ARGS", ["-t"]):
        yield


def _require_reference() -> Path:
    """The reference's pure-python directory; skips, naming SP_REFERENCE_ROOT, when absent."""
    root = Path(os.environ.get(REFERENCE_ENV) or REFERENCE_DEFAULT)
    if not (root / "scanner.py").is_file():
        pytest.skip(f"{REFERENCE_ENV}={root}: the CHIP-0057 reference checkout is not found "
                    f"(set {REFERENCE_ENV} to its pure-python directory)")
    return root


def _take(sim, offer_text: str, taker_cat, taker_index: int = TAKER_INDEX) -> int:
    """Take the offer with the SDK's ordinary flow; return the height of the take.

    One ``Clvm`` for the parsed offer and everything derived from it (an object
    holding CLVM used with another allocator panics in Rust).
    """
    wallet_pk, _wallet_sk, synthetic_sk, taker_ph = _wallet(taker_index)
    clvm = sdk.Clvm()
    offer = sdk.Offer.from_spend_bundle(clvm, sdk.decode_offer(offer_text))
    spends = sdk.Spends(clvm, taker_ph)
    spends.add_offered_coins(offer)
    spends.add_cat(taker_cat)
    deltas = spends.apply(offer.requested_payments().actions())
    finished = spends.prepare(deltas, sdk.Relation.AssertConcurrent)
    for pending in finished.pending_spends():
        assert bytes(pending.p2_puzzle_hash()) == taker_ph
        finished.insert(
            pending.coin().coin_id(),
            clvm.standard_spend(wallet_pk.derive_synthetic(), clvm.delegated_spend(pending.conditions())),
        )
    finished.spend()
    coin_spends = clvm.coin_spends()
    taker_bundle = sdk.SpendBundle(coin_spends, sdk_adapter.sign_coin_spends(coin_spends, [synthetic_sk]))
    height = sim.height()
    sim.new_transaction(offer.take(taker_bundle))
    return height


def _simulated_offer(tmp_path, module):
    """The maker's offer through the script, not taken yet.

    Returns ``(sim, run_dir, keyfile, asset_id hex, taker cat)``. The maker is
    RECIPIENT (keyfile ``maker_wallet``) with one 2,000,000,000-mojo coin at its
    index-0 puzzle hash; the taker holds 40,000 mojos of a CAT issued to SENDER's
    wallet index 1, which the offer requests.
    """
    sim = sdk.Simulator()
    keyfile = tmp_path / "maker_wallet"
    keyfile.write_text(RECIPIENT + "\n")
    run_dir = tmp_path / "run"
    sim.new_coin(sdk_adapter.wallet_puzzle_hash(RECIPIENT, 0), MAKER_COIN_MOJOS)
    cat = issue_cat(sim, TAKER_CAT_MOJOS, TAKER_INDEX)
    asset_id = bytes(cat.info.asset_id).hex()
    pushed = []
    _run(module, ["-f", str(keyfile), "--run-dir", str(run_dir), "offer", "--asset-id", asset_id],
         sim, pushed)
    assert pushed == []
    return sim, run_dir, keyfile, asset_id, cat


def _simulated_trade(tmp_path, module):
    """The maker's offer through the script, then the stand-in take.

    Returns ``(sim, run_dir, keyfile, asset_id hex, taker cat, take height)``
    (see ``_simulated_offer`` for the two wallets).
    """
    sim, run_dir, keyfile, asset_id, cat = _simulated_offer(tmp_path, module)
    offer_text = (run_dir / "offer.txt").read_text().strip()
    height = _take(sim, offer_text, cat)
    return sim, run_dir, keyfile, asset_id, cat, height


def _has_key(value, name: str) -> bool:
    """True when a key named exactly ``name`` appears anywhere in parsed JSON."""
    if isinstance(value, dict):
        return any(k == name or _has_key(v, name) for k, v in value.items())
    if isinstance(value, list):
        return any(_has_key(v, name) for v in value)
    return False


def _read_run(run_dir) -> dict:
    return json.loads((run_dir / "run.json").read_text())


# --------------------------------------------------------------------------
# the tracer: offer, stand-in take, scan, sweep
# --------------------------------------------------------------------------

def test_tracer_offer_take_and_scan_then_sweep_in_the_simulator(tmp_path, capsys):
    """One command sequence: the script's offer, a stand-in take the simulator
    accepts, the script's scan finding the CAT payment (k 0) and the silent change
    (k 1, label 0) in the take's block, a dry-run sweep that sends nothing, and a
    broadcast sweep of both coins to the maker's ordinary puzzle hash."""
    _require_reference()  # scan runs the reference scanner
    module = _load_script()
    sim, run_dir, keyfile, asset_id, _cat, take_height = _simulated_trade(tmp_path, module)
    base = ["-f", str(keyfile), "--run-dir", str(run_dir)]

    offer_lines = (run_dir / "offer.txt").read_text().splitlines()
    assert len(offer_lines) == 1 and offer_lines[0].startswith("offer1")
    run = _read_run(run_dir)
    maker_coin_id = run["offer"]["maker_coin"]["id"]
    assert run["offer"]["change"] == CHANGE
    assert run["offer"]["offered"] == OFFERED and run["offer"]["requested"] == REQUESTED

    # scan: exactly the two maker outputs, confirmed at the take's height
    pushed = []
    _run(module, base + ["scan", "--poll", "0"], sim, pushed)
    assert pushed == []
    run = _read_run(run_dir)
    trade = run["trade"]
    assert trade["height"] == take_height
    detections = trade["detections"]["sdk"]
    assert len(detections) == 2
    by_k = {d["k"]: d for d in detections}
    assert by_k[0]["label"] is None
    assert by_k[0]["asset_id"] == asset_id and by_k[0]["amount"] == REQUESTED
    assert by_k[1]["label"] == 0
    assert by_k[1]["asset_id"] is None and by_k[1]["amount"] == CHANGE
    assert by_k[1]["parent_coin_id"] == maker_coin_id
    # the CAT payment's parent is the taker-funded CAT settlement coin
    assert by_k[0]["parent_coin_id"] == trade["cat_parent_coin_id"]
    settlement = sim.coin_state(bytes.fromhex(trade["cat_parent_coin_id"])).coin
    assert bytes(settlement.puzzle_hash) == sdk.cat_puzzle_hash(
        bytes.fromhex(asset_id), sdk.Constants.settlement_payment_hash()
    )
    for d in detections:
        assert trade["confirmed"][d["coin_id"]] == take_height
    assert not _has_key(run, "tweak")

    # sweep without --broadcast: a dry run that pushes nothing
    with mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost):
        _run(module, base + ["sweep", "--poll", "0"], sim, pushed)
    assert pushed == []
    assert "dry run: not sent" in capsys.readouterr().out
    plan = _read_run(run_dir)["sweep_plan"]
    assert plan["local_check"] == "accepted"
    assert plan["fee"] == math.ceil(6 * plan["cost"])
    assert sorted(plan["spent"]) == sorted(d["coin_id"] for d in detections)
    assert not _is_spent(sim, by_k[0]["coin_id"]) and not _is_spent(sim, by_k[1]["coin_id"])

    # sweep --broadcast: one push, accepted, both coins spent to the maker's wallet
    with mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost):
        _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
    assert len(pushed) == 1
    assert _is_spent(sim, by_k[0]["coin_id"]) and _is_spent(sim, by_k[1]["coin_id"])

    run = _read_run(run_dir)
    sweep = run["sweep"]
    fee, cost = sweep["fee"], sweep["cost"]
    assert fee == math.ceil(6 * cost) and fee >= 5 * cost
    dest = sdk_adapter.wallet_puzzle_hash(RECIPIENT, 0)
    by_asset = {c["asset_id"]: c for c in sweep["coins"]}
    assert set(by_asset) == {asset_id, None}
    cat_coin, xch_coin = by_asset[asset_id], by_asset[None]
    assert cat_coin["amount"] == REQUESTED
    assert bytes.fromhex(cat_coin["puzzle_hash"]) == sdk.cat_puzzle_hash(bytes.fromhex(asset_id), dest)
    assert bytes.fromhex(cat_coin["id"]) in [bytes(h) for h in sim.hinted_coins(dest)]
    assert xch_coin["amount"] == CHANGE - fee
    assert bytes.fromhex(xch_coin["puzzle_hash"]) == dest
    for coin in sweep["coins"]:
        assert sim.coin_state(bytes.fromhex(coin["id"])).created_height == sweep["height"]
    assert sweep["height"] > take_height
    assert not _has_key(run, "tweak")


# --------------------------------------------------------------------------
# the adapter's offer builder refuses what it cannot build
# --------------------------------------------------------------------------

def _maker_coin(amount=MAKER_COIN_MOJOS, puzzle_hash=None) -> dict:
    puzzle_hash = sdk_adapter.wallet_puzzle_hash(RECIPIENT, 0) if puzzle_hash is None else puzzle_hash
    return {"parent_coin_info": "0x" + "11" * 32, "puzzle_hash": "0x" + puzzle_hash.hex(), "amount": amount}


def test_build_maker_silent_offer_rejects_bad_inputs():
    """The builder makes an offer1 text with the change named, and raises ValueError
    for a coin not at the maker's index-0 puzzle hash, an offered amount not below
    the coin's, and an asset ID that is not 32 bytes."""
    asset_id = bytes(range(32))
    built = sdk_adapter.build_maker_silent_offer(RECIPIENT, _maker_coin(), asset_id, OFFERED, REQUESTED)
    assert built["offer"].startswith("offer1")
    assert built["change"] == CHANGE
    assert built["requested_address"].startswith("tspxch1")

    other_ph = sdk_adapter.wallet_puzzle_hash(RECIPIENT, 1)
    with pytest.raises(ValueError, match="puzzle hash"):
        sdk_adapter.build_maker_silent_offer(RECIPIENT, _maker_coin(puzzle_hash=other_ph), asset_id,
                                             OFFERED, REQUESTED)
    with pytest.raises(ValueError, match="offered"):
        sdk_adapter.build_maker_silent_offer(RECIPIENT, _maker_coin(), asset_id, MAKER_COIN_MOJOS, REQUESTED)
    with pytest.raises(ValueError, match="32 bytes"):
        sdk_adapter.build_maker_silent_offer(RECIPIENT, _maker_coin(), asset_id[:31], OFFERED, REQUESTED)


# --------------------------------------------------------------------------
# coinset.get_block_spends
# --------------------------------------------------------------------------

def test_get_block_spends_plucks_block_spends():
    """One call returns the block's coin spends; the height is passed verbatim
    (never 0x-prefixed); success:false raises, or gives None when optional."""
    spends = [{"coin": {"parent_coin_info": "0x" + "00" * 32, "puzzle_hash": "0x" + "11" * 32, "amount": 1},
               "puzzle_reveal": "0x80", "solution": "0x80"}]
    with mock.patch("coinset.subprocess.run",
                    return_value=mock_coinset_response({"success": True, "block_spends": spends})) as run, \
            mock.patch.object(coinset, "BASE_ARGS", ["-t"]):
        assert coinset.get_block_spends(4781772) == spends
    assert run.call_args.args[0] == ["coinset", "-t", "-r", "get_block_spends", "4781772"]

    with mock.patch("coinset.subprocess.run",
                    return_value=mock_coinset_response({"success": False, "error": "no block"})), \
            mock.patch.object(coinset, "BASE_ARGS", ["-t"]):
        with pytest.raises(RuntimeError):
            coinset.get_block_spends(4781772)
        assert coinset.get_block_spends(4781772, optional=True) is None


def test_get_all_mempool_tx_ids_returns_the_ids():
    """One call returns the IDs of the bundles in the mempool; a failure raises
    (an unreadable mempool is never taken for one without the sweep)."""
    ids = ["0x" + "ab" * 32, "0x" + "cd" * 32]
    with mock.patch("coinset.subprocess.run",
                    return_value=mock_coinset_response({"success": True, "tx_ids": ids})) as run, \
            mock.patch.object(coinset, "BASE_ARGS", ["-t"]):
        assert coinset.get_all_mempool_tx_ids() == ids
    assert run.call_args.args[0] == ["coinset", "-t", "-r", "get_all_mempool_tx_ids"]
    for reply in (mock_coinset_response({"success": False, "error": "busy"}), mock_coinset_response({}, 1)):
        with mock.patch("coinset.subprocess.run", return_value=reply), \
                mock.patch.object(coinset, "BASE_ARGS", ["-t"]):
            with pytest.raises(RuntimeError):
                coinset.get_all_mempool_tx_ids()


# --------------------------------------------------------------------------
# pre-flight: the offer file against CHIP-0057's settlement rule
# --------------------------------------------------------------------------

ASSET = bytes(range(32))
OTHER_ASSET = bytes(range(1, 33))


def _built(requested=REQUESTED, asset_id=ASSET, coin=None) -> dict:
    return sdk_adapter.build_maker_silent_offer(
        RECIPIENT, _maker_coin() if coin is None else coin, asset_id, OFFERED, requested
    )


def _checks(offer_text, coin=None, asset_id=ASSET, requested=REQUESTED) -> dict:
    checks = sdk_adapter.check_maker_offer(
        offer_text, RECIPIENT, _maker_coin() if coin is None else coin, asset_id, OFFERED, requested
    )
    return {c["name"]: c["ok"] for c in checks}


def _maker_coin_id(coin=None) -> bytes:
    coin = _maker_coin() if coin is None else coin
    return sdk.Coin(bytes.fromhex(coin["parent_coin_info"][2:]), bytes.fromhex(coin["puzzle_hash"][2:]),
                    coin["amount"]).coin_id()


def test_offer_round_trip_through_the_offer_text():
    """The offer1 text parses back to the CHIP's maker-silent layout: no XCH
    request, one CAT notarized payment with the maker coin's nonce and the payment
    (p0, requested, (p0)), one offered XCH coin at the settlement payment hash for
    the offered amount, and no hidden puzzle hash for the asset."""
    info = sdk_adapter.inspect_offer(_built()["offer"])
    assert info["requested_xch"] == []
    assert list(info["requested_cats"]) == [ASSET.hex()]
    (notarized,) = info["requested_cats"][ASSET.hex()]
    assert notarized["nonce"] == bytes(sdk.Offer.nonce([_maker_coin_id()])).hex()
    (payment,) = notarized["payments"]
    assert payment["amount"] == REQUESTED
    assert payment["memos"] == [payment["puzzle_hash"]]
    (offered,) = info["offered_xch"]
    assert offered["puzzle_hash"] == bytes(sdk.Constants.settlement_payment_hash()).hex()
    assert offered["amount"] == OFFERED
    assert offered["parent"] == _maker_coin_id().hex()
    assert info["cat_hidden_puzzle_hashes"][ASSET.hex()] is None
    maker_spend = [s for s in info["coin_spends"] if s["id"] == _maker_coin_id().hex()]
    assert len(maker_spend) == 1 and maker_spend[0]["conditions"]


def test_preflight_passes_on_the_built_offer():
    """Every pre-flight check passes for the offer as built."""
    checks = sdk_adapter.check_maker_offer(_built()["offer"], RECIPIENT, _maker_coin(), ASSET, OFFERED, REQUESTED)
    assert len(checks) >= 10
    assert [c for c in checks if not c["ok"]] == []
    assert all(set(c) == {"name", "ok", "detail"} for c in checks)


@pytest.mark.parametrize("tamper", ["amount", "asset", "maker_coin", "text"])
def test_preflight_fails_on_a_tampered_offer(tamper):
    """An offer built with other terms than the ones checked fails a named check;
    nothing raises."""
    if tamper == "amount":
        checks = _checks(_built(requested=REQUESTED - 1)["offer"])
        assert not checks["the payment is (p0, requested, (p0)) and wrapping p0 gives the derived settlement output"]
        assert not checks["the maker coin spend asserts exactly one puzzle announcement, equal to the derived one"]
    elif tamper == "asset":
        checks = _checks(_built(asset_id=OTHER_ASSET)["offer"])
        assert not checks["exactly one CAT notarized payment, in the asset"]
    elif tamper == "maker_coin":
        other = dict(_maker_coin(), parent_coin_info="0x" + "22" * 32)
        checks = _checks(_built(coin=other)["offer"])
        assert not checks["its nonce is Offer.nonce of the maker coin"]
        assert not checks["exactly one offered XCH coin, at the settlement payment hash, "
                          "for the offered amount, child of the maker coin"]
    else:
        text = _built()["offer"]
        at = len(text) // 2
        changed = text[:at] + ("q" if text[at] != "q" else "p") + text[at + 1:]
        checks = _checks(changed)
        assert checks == {"offer text decodes as an SDK offer": False}
    assert not all(checks.values())


def test_maker_signature_is_over_the_augmented_message():
    """The maker's signature verifies over message || coin_id || testnet11 genesis
    and not over the bare AGG_SIG_ME messages (a node silently drops such a bundle)."""
    text = _built()["offer"]
    info = sdk_adapter.inspect_offer(text)
    pks, augmented, bare = [], [], []
    for spend in info["coin_spends"]:
        for condition in spend["conditions"] or []:
            if condition["opcode"] == 50:
                pk, message = condition["args"]
                pks.append(sdk.PublicKey.from_bytes(bytes.fromhex(pk)))
                bare.append(bytes.fromhex(message))
                augmented.append(bytes.fromhex(message) + bytes.fromhex(spend["id"]) + shared.TESTNET11_GENESIS)
    assert len(pks) == 1
    signature = sdk.decode_offer(text).aggregated_signature
    assert sdk.PublicKey.aggregate_verify(pks, augmented, signature)
    assert not sdk.PublicKey.aggregate_verify(pks, bare, signature)
    checks = _checks(text)
    assert checks["the aggregated signature verifies under the maker's synthetic key over message || coin_id || "
                  "testnet11 genesis"]
    assert checks["the same signature does not verify over the bare messages"]


MAKER_BINDING_CHECKS = [
    "the maker spend's puzzle reveal hashes to the maker coin's puzzle hash",
    "the maker spend's puzzle is the standard puzzle of the maker's index-0 synthetic key",
    "every AGG_SIG_ME in the offer names the maker's index-0 synthetic key",
    "the aggregated signature verifies under the maker's synthetic key over message || coin_id || "
    "testnet11 genesis",
]


def _resigned_by_another_key(text: str) -> str:
    """The offer with the maker coin's puzzle reveal swapped for the standard
    puzzle of another wallet's synthetic key (SENDER, index 0), the same solution
    (so the same conditions), and re-signed by that key: a file consistent with
    itself whose puzzle is not the maker coin's and whose signer is not the maker."""
    bundle = sdk.decode_offer(text)
    maker_id = bytes(_maker_coin_id())
    other_pk, _other_sk, other_synthetic_sk = sdk_adapter.wallet_keys(SENDER, 0)
    clvm = sdk.Clvm()
    reveal = bytes(clvm.standard_spend(other_pk.derive_synthetic(), clvm.delegated_spend([])).puzzle.serialize())
    spends, resigned = [], None
    for cs in bundle.coin_spends:
        if bytes(cs.coin.coin_id()) == maker_id:
            cs = resigned = sdk.CoinSpend(cs.coin, reveal, bytes(cs.solution))
        spends.append(cs)
    signature = sdk_adapter.sign_coin_spends([resigned], [other_synthetic_sk])
    return sdk.encode_offer(sdk.SpendBundle(spends, signature))


def test_preflight_binds_the_offer_to_the_maker_key():
    """The maker spend's puzzle reveal must hash to the maker coin's puzzle hash
    and be the standard puzzle of the maker's own synthetic key, every AGG_SIG_ME
    must name that key, and the signature is verified under it. An offer whose
    maker spend is re-signed by another wallet over the same conditions is
    refused where it is parsed: its puzzle reveal does not hash to the maker
    coin's puzzle hash, which the SDK's offer parse checks, so pre-flight fails
    at its first check and passes none."""
    built = _built()["offer"]
    assert all(_checks(built)[name] for name in MAKER_BINDING_CHECKS)

    checks = sdk_adapter.check_maker_offer(
        _resigned_by_another_key(built), RECIPIENT, _maker_coin(), ASSET, OFFERED, REQUESTED
    )
    assert [c["name"] for c in checks] == ["offer text decodes as an SDK offer"]
    assert checks[0]["ok"] is False
    assert "puzzle hash mismatch" in checks[0]["detail"]


def _with_maker_conditions(text: str, coin: dict, conditions) -> str:
    """The offer text with the maker coin's standard spend given a delegated
    puzzle that returns ``conditions(clvm)`` (a list of condition Programs) as
    they are, with the original signature: a malformed offer that still decodes
    and parses. The puzzle reveal is left as it is, because the SDK's offer
    parse refuses a spend whose reveal does not hash to its coin's puzzle hash."""
    bundle = sdk.decode_offer(text)
    maker_id = bytes(_maker_coin_id(coin))
    clvm = sdk.Clvm()
    delegated_puzzle = clvm.pair(clvm.int(1), clvm.list(conditions(clvm)))
    # The standard puzzle's solution: (original_public_key delegated_puzzle solution).
    solution = clvm.list([clvm.nil(), delegated_puzzle, clvm.nil()])
    spends = [
        sdk.CoinSpend(cs.coin, bytes(cs.puzzle_reveal), bytes(solution.serialize()))
        if bytes(cs.coin.coin_id()) == maker_id else cs
        for cs in bundle.coin_spends
    ]
    return sdk.encode_offer(sdk.SpendBundle(spends, bundle.aggregated_signature))


_SETTLEMENT = bytes(sdk.Constants.settlement_payment_hash())
MALFORMED_MAKER_CONDITIONS = {
    "agg_sig_me_bad_public_key": lambda c: [
        c.list([c.int(50), c.atom(b"\x01" * 48), c.atom(b"message")]),
        c.list([c.int(51), c.atom(_SETTLEMENT), c.int(OFFERED)]),
    ],
    "agg_sig_me_extra_argument": lambda c: [
        c.list([c.int(50), c.atom(bytes(sdk_adapter.wallet_keys(RECIPIENT, 0)[0].derive_synthetic().to_bytes())),
                c.atom(b"message"), c.atom(b"extra")]),
        c.list([c.int(51), c.atom(_SETTLEMENT), c.int(OFFERED)]),
    ],
    "create_coin_without_amount": lambda c: [c.list([c.int(51), c.atom(_SETTLEMENT)])],
    "create_coin_amount_is_a_list": lambda c: [c.list([c.int(51), c.atom(_SETTLEMENT), c.list([c.int(1)])])],
}


@pytest.mark.parametrize("tamper", sorted(MALFORMED_MAKER_CONDITIONS))
def test_preflight_names_a_failing_check_for_malformed_conditions(tamper):
    """A maker spend whose conditions do not parse as the checks expect (an
    AGG_SIG_ME with an invalid public key or an extra argument, a CREATE_COIN
    without an amount or with a list for one) is a failing named check, never an
    exception (check_maker_offer's contract)."""
    text = _with_maker_conditions(_built()["offer"], _maker_coin(), MALFORMED_MAKER_CONDITIONS[tamper])
    checks = sdk_adapter.check_maker_offer(text, RECIPIENT, _maker_coin(), ASSET, OFFERED, REQUESTED)
    by_name = {c["name"]: c for c in checks}
    assert by_name["offer text decodes as an SDK offer"]["ok"] is True
    assert by_name["the offer's conditions parse"]["ok"] is False
    assert by_name["the offer's conditions parse"]["detail"]
    assert not all(c["ok"] for c in checks)


NAMES_MAKER_KEY, SIGNATURE_VERIFIES = MAKER_BINDING_CHECKS[2], MAKER_BINDING_CHECKS[3]
NOT_OVER_BARE_MESSAGES = "the same signature does not verify over the bare messages"


def _signed(text: str, secret_key, augmented: bool = True) -> str:
    """The offer with its aggregated signature replaced by ``secret_key``'s over
    every AGG_SIG_ME message of the file: the consensus message (message ||
    coin_id || testnet11 genesis), or the bare message with ``augmented=False``."""
    signatures = []
    for spend in sdk_adapter.inspect_offer(text)["coin_spends"]:
        for condition in spend["conditions"] or []:
            if condition["opcode"] == 50:
                message = bytes.fromhex(condition["args"][1])
                if augmented:
                    message += bytes.fromhex(spend["id"]) + shared.TESTNET11_GENESIS
                signatures.append(secret_key.sign(message))
    assert signatures
    return sdk.encode_offer(sdk.SpendBundle(sdk.decode_offer(text).coin_spends, sdk.Signature.aggregate(signatures)))


def _failing(text: str) -> list:
    checks = sdk_adapter.check_maker_offer(text, RECIPIENT, _maker_coin(), ASSET, OFFERED, REQUESTED)
    return [c["name"] for c in checks if not c["ok"]]


def _maker_conditions_and(extra):
    """For _with_maker_conditions: the maker spend's own conditions, after the
    conditions ``extra(clvm)`` returns."""
    maker_id = bytes(_maker_coin_id())
    (spend,) = [cs for cs in sdk.decode_offer(_built()["offer"]).coin_spends if bytes(cs.coin.coin_id()) == maker_id]

    def conditions(clvm):
        _key, delegated_puzzle, _solution = clvm.deserialize(bytes(spend.solution)).to_list()
        assert delegated_puzzle.first().to_int() == 1      # (q . conditions)
        return extra(clvm) + delegated_puzzle.rest().to_list()

    return conditions


def test_preflight_refuses_an_agg_sig_me_that_names_another_key():
    """An AGG_SIG_ME naming a key that is not the maker's fails its own check,
    and no other: the maker signs every message of the file, and the signature
    is verified under the maker's key, never under the key the file names."""
    _maker_pk, _maker_sk, maker_synthetic_sk = sdk_adapter.wallet_keys(RECIPIENT, 0)
    other_pk = sdk_adapter.wallet_keys(SENDER, 0)[0].derive_synthetic()
    built = _built()["offer"]
    assert _failing(_signed(built, maker_synthetic_sk)) == []      # _signed signs as the adapter does

    text = _with_maker_conditions(built, _maker_coin(), _maker_conditions_and(
        lambda c: [c.list([c.int(50), c.atom(bytes(other_pk.to_bytes())), c.atom(b"message")])]
    ))
    assert _failing(_signed(text, maker_synthetic_sk)) == [NAMES_MAKER_KEY]


def test_preflight_refuses_a_signature_by_another_key():
    """The spends as built, signed by another wallet's key over the consensus
    messages: the signature check fails, and no other."""
    other_synthetic_sk = sdk_adapter.wallet_keys(SENDER, 0)[2]
    assert _failing(_signed(_built()["offer"], other_synthetic_sk)) == [SIGNATURE_VERIFIES]


def test_preflight_refuses_a_signature_over_the_bare_messages():
    """The maker's signature over the bare AGG_SIG_ME messages, which a node
    drops: it does not verify over the consensus messages, and the check that
    it must not verify over the bare ones fails too."""
    maker_synthetic_sk = sdk_adapter.wallet_keys(RECIPIENT, 0)[2]
    text = _signed(_built()["offer"], maker_synthetic_sk, augmented=False)
    assert _failing(text) == [SIGNATURE_VERIFIES, NOT_OVER_BARE_MESSAGES]


def test_preflight_script_records_a_malformed_offer(tmp_path):
    """preflight on an offer whose maker spend has an invalid AGG_SIG_ME public key
    records the failing check in run.json and exits 1, without a traceback."""
    module = _load_script()
    sim, run_dir, keyfile, _asset_id, _cat = _simulated_offer(tmp_path, module)
    run = _read_run(run_dir)
    maker = run["offer"]["maker_coin"]
    coin = {"parent_coin_info": "0x" + maker["parent"], "puzzle_hash": "0x" + maker["puzzle_hash"],
            "amount": maker["amount"]}
    text = _with_maker_conditions((run_dir / "offer.txt").read_text().strip(), coin,
                                  MALFORMED_MAKER_CONDITIONS["agg_sig_me_bad_public_key"])
    data = (text + "\n").encode()
    (run_dir / "offer.txt").write_bytes(data)
    run["offer"]["offer_sha256"] = hashlib.sha256(data).hexdigest()
    (run_dir / "run.json").write_text(json.dumps(run, indent=2) + "\n")
    pushed = []
    with pytest.raises(SystemExit) as exc:
        _run(module, ["-f", str(keyfile), "--run-dir", str(run_dir), "preflight"], sim, pushed)
    assert "pre-flight failed" in str(exc.value.code)
    checks = {c["name"]: c["ok"] for c in _read_run(run_dir)["preflight"]["checks"]}
    assert checks["the offer's conditions parse"] is False
    assert pushed == []


def test_preflight_script_refuses_an_edited_offer_file(tmp_path, capsys):
    """preflight passes on the offer as built and records that it is a plain SDK
    offer; after offer.txt is edited it exits 1 and pushes nothing."""
    module = _load_script()
    sim, run_dir, keyfile, _asset_id, _cat = _simulated_offer(tmp_path, module)
    base = ["-f", str(keyfile), "--run-dir", str(run_dir)]
    pushed = []
    capsys.readouterr()  # the offer step prints the text; preflight must not
    _run(module, base + ["preflight"], sim, pushed)
    preflight = _read_run(run_dir)["preflight"]
    assert preflight["checks"] and all(c["ok"] for c in preflight["checks"])
    assert preflight["maker_coin_unspent"] is True
    assert preflight["sage_made"] is False
    assert "not one Sage made" in preflight["note"]
    out = capsys.readouterr().out
    assert "FAIL" not in out and "offer1" not in out

    offer_file = run_dir / "offer.txt"
    text = offer_file.read_text()
    offer_file.write_text(text[:-2] + ("q" if text[-2] != "q" else "p") + "\n")
    with pytest.raises(SystemExit) as exc:
        _run(module, base + ["preflight"], sim, pushed)
    assert exc.value.code not in (0, None)
    assert "offer.txt changed" in str(exc.value.code)
    assert pushed == []


def test_preflight_script_refuses_a_spent_maker_coin(tmp_path):
    """Once the maker coin is spent (the stand-in take), preflight exits 1."""
    module = _load_script()
    sim, run_dir, keyfile, _asset_id, _cat, _height = _simulated_trade(tmp_path, module)
    pushed = []
    with pytest.raises(SystemExit) as exc:
        _run(module, ["-f", str(keyfile), "--run-dir", str(run_dir), "preflight"], sim, pushed)
    assert exc.value.code not in (0, None)
    assert "maker coin is spent" in str(exc.value.code)
    assert pushed == []


# --------------------------------------------------------------------------
# the reference scanner on the trade block, the scanner.py cross-check,
# and the trimmed trade fixture
# --------------------------------------------------------------------------

def _keys():
    return sdk_adapter.keys_from_mnemonic(RECIPIENT)


def _by_k(detections: list) -> list:
    return sorted(detections, key=lambda d: (d["k"], d["coin_id"]))


def _asset_of(record: dict):
    return None if record["wrapper"] is None else record["wrapper"]["asset_id"]


def _without_tweak(detections: list) -> list:
    return _by_k([{k: v for k, v in d.items() if k != "tweak"} for d in detections])


def _block(module, sim, height: int) -> dict:
    with _chain(sim):
        return module.fetch_block(height)


def _spend_ids(spends: list) -> list:
    return sorted(sdk_adapter.coin_id_hex(s["coin"]) for s in spends)


def test_reference_agrees_with_the_sdk_on_the_trade_block(tmp_path):
    """The reference scanner, in its own -I interpreter, finds from the take
    block's tweak list and wrapper list the same two maker coins as the SDK
    (coin ID, parent, k, label, amount, asset) with equal tweaks; scan records
    both lists without any tweak, agree and tweaks_agree true, and the reference's
    summary (tweak point count, wrapper list)."""
    _require_reference()
    module = _load_script()
    sim, run_dir, keyfile, asset_id, _cat, height = _simulated_trade(tmp_path, module)
    block = _block(module, sim, height)

    summary, reference = module.reference_detections(block, str(keyfile))
    assert summary["tweak_points"] >= 1
    assert summary["wrappers"] == [{"asset_id": asset_id, "hidden_puzzle_hash": None}]
    records = {r["coin_id"]: r for r in module.sdk_detections(_keys(), block)}
    assert len(reference) == 2 and {d["coin_id"] for d in reference} == set(records)
    for d in reference:
        r = records[d["coin_id"]]
        assert (d["parent_coin_id"], d["k"], d["label"], d["amount"], d["asset_id"]) == (
            r["parent_coin_id"], r["k"], r["label"], r["amount"], _asset_of(r))
        assert d["tweak"] == r["tweak"]

    pushed = []
    _run(module, ["-f", str(keyfile), "--run-dir", str(run_dir), "scan", "--poll", "0"], sim, pushed)
    run = _read_run(run_dir)
    trade = run["trade"]
    assert trade["agree"] is True and trade["tweaks_agree"] is True
    assert trade["detections"]["reference"] == trade["detections"]["sdk"]
    assert trade["detections"]["reference"] == _without_tweak(reference)
    assert trade["reference_summary"] == {"points": summary["tweak_points"], "wrappers": summary["wrappers"]}
    assert "tweak" not in json.dumps(trade["reference_summary"])
    assert not _has_key(run, "tweak")
    assert pushed == []


def test_scan_fails_when_the_scanners_disagree(tmp_path):
    """A reference result that differs from the SDK's (here one k) makes scan exit
    1 with trade.agree false and no claim of the trade (no height, no swept
    coins); nothing is pushed and no tweak is written."""
    module = _load_script()
    sim, run_dir, keyfile, _asset_id, _cat, _height = _simulated_trade(tmp_path, module)

    def disagreeing(block, _keyfile):
        out = [{**module.public_detection(r), "tweak": r["tweak"]} for r in module.sdk_detections(_keys(), block)]
        out[0]["k"] += 1
        return {"tweak_points": 1, "wrappers": []}, out

    pushed = []
    with mock.patch.object(module, "reference_detections", disagreeing):
        with pytest.raises(SystemExit) as exc:
            _run(module, ["-f", str(keyfile), "--run-dir", str(run_dir), "scan", "--poll", "0"], sim, pushed)
    assert exc.value.code not in (0, None)
    run = _read_run(run_dir)
    trade = run["trade"]
    assert trade["agree"] is False
    assert "height" not in trade and "cat_payment_coin_id" not in trade and "change_coin_id" not in trade
    assert not _has_key(run, "tweak")
    assert pushed == []


def test_scan_records_the_scanner_py_cross_check(tmp_path):
    """scan runs this repo's scanner.process_block over the take's height and
    records its detections (equal to the SDK's in the simulator, not
    inconclusive); a re-scan with --skip-scanner-py keeps that result, and a run
    scanned only with --skip-scanner-py records that it was skipped."""
    _require_reference()
    module = _load_script()
    sim, run_dir, keyfile, _asset_id, _cat, _height = _simulated_trade(tmp_path, module)
    base = ["-f", str(keyfile), "--run-dir", str(run_dir)]
    pushed = []
    _run(module, base + ["scan", "--poll", "0"], sim, pushed)
    trade = _read_run(run_dir)["trade"]
    scanner_py = trade["detections"]["scanner_py"]
    assert scanner_py["inconclusive"] is False
    assert scanner_py["detections"] == trade["detections"]["sdk"]
    assert len(scanner_py["detections"]) == 2

    _run(module, base + ["scan", "--poll", "0", "--skip-scanner-py"], sim, pushed)
    assert _read_run(run_dir)["trade"]["detections"]["scanner_py"] == scanner_py

    run = _read_run(run_dir)
    del run["trade"]
    (run_dir / "run.json").write_text(json.dumps(run, indent=2) + "\n")
    _run(module, base + ["scan", "--poll", "0", "--skip-scanner-py"], sim, pushed)
    assert _read_run(run_dir)["trade"]["detections"]["scanner_py"] == {"skipped": True}
    assert pushed == []


def test_scan_reports_a_scanner_py_cross_check_that_could_not_run(tmp_path, capsys):
    """scanner.process_block raises BlockScanError for a block it cannot fetch
    or process. scan then records that the cross-check could not run
    (inconclusive, no detections) and still records the trade the reference and
    the SDK agree on; the report says so too."""
    module = _load_script()
    sim, run_dir, keyfile, _asset_id, _cat, height = _simulated_trade(tmp_path, module)
    base = ["-f", str(keyfile), "--run-dir", str(run_dir)]
    pushed = []
    failure = module.scanner.BlockScanError(height, "get_block_spends failed")
    with mock.patch.object(module.scanner, "process_block", side_effect=failure) as process_block:
        _run(module, base + ["scan", "--poll", "0"], sim, pushed, stand_in_reference=True)
    assert process_block.call_count == 1
    out = capsys.readouterr().out
    assert f"  scanner.py cross-check could not run: block {height}: get_block_spends failed (inconclusive)" in out

    trade = _read_run(run_dir)["trade"]
    assert trade["agree"] is True and trade["height"] == height
    assert len(trade["detections"]["sdk"]) == 2 and trade["detections"]["reference"] == trade["detections"]["sdk"]
    scanner_py = trade["detections"]["scanner_py"]
    assert scanner_py == {
        "detections": [], "inconclusive": True, "note": module.SCANNER_PY_NOTE,
        "error": f"scanner.py cross-check could not run: block {height}: get_block_spends failed",
    }
    # The note describes what scanner.py does now.
    assert "one call" in module.SCANNER_PY_NOTE and "skips" not in module.SCANNER_PY_NOTE

    # Any other error is not swallowed.
    with mock.patch.object(module.scanner, "process_block", side_effect=ValueError("a bug")):
        with pytest.raises(ValueError, match="a bug"):
            _run(module, base + ["scan", "--poll", "0"], sim, pushed, stand_in_reference=True)

    # A later scan that can run replaces the inconclusive result.
    _run(module, base + ["scan", "--poll", "0"], sim, pushed, stand_in_reference=True)
    rerun = _read_run(run_dir)["trade"]["detections"]["scanner_py"]
    assert rerun["inconclusive"] is False and rerun["detections"] == trade["detections"]["sdk"]
    assert "error" not in rerun
    assert pushed == []


def test_trade_spends_keeps_only_the_trade(tmp_path):
    """trade_spends over the take block merged with another block's spends and an
    unrelated settlement-coin spend returns exactly the take's spends, and
    trade_additions exactly the take's additions."""
    module = _load_script()
    sim, run_dir, _keyfile, asset_id, _cat, height = _simulated_trade(tmp_path, module)
    block = _block(module, sim, height)
    earlier = [h for h in range(height) if sim.block_spends(h)]
    assert earlier
    other = _block(module, sim, earlier[-1])
    unrelated_settlement = {
        "coin": {"parent_coin_info": "0x" + "33" * 32,
                 "puzzle_hash": "0x" + sdk_adapter.settlement_puzzle_hash().hex(), "amount": 7},
        "puzzle_reveal": "0x01", "solution": "0x80",
    }
    merged = {
        "height": height,
        "block_spends": other["block_spends"] + [unrelated_settlement] + block["block_spends"],
        "additions": other["additions"] + block["additions"],
    }
    maker_coin_id = _read_run(run_dir)["offer"]["maker_coin"]["id"]
    kept = module.trade_spends(merged, maker_coin_id, asset_id)
    assert _spend_ids(kept) == _spend_ids(block["block_spends"])
    additions = module.trade_additions(merged, kept)
    assert _spend_ids(additions) == _spend_ids(block["additions"])


def test_fixture_written_by_scan_still_detects(tmp_path):
    """scan --fixture writes the trade's own spends and additions with the
    expected maker detections and no tweak; the SDK and the reference both find
    exactly those two coins in the fixture."""
    _require_reference()
    module = _load_script()
    sim, run_dir, keyfile, _asset_id, _cat, height = _simulated_trade(tmp_path, module)
    fixture = tmp_path / "fixture" / "trade.json"
    pushed = []
    _run(module, ["-f", str(keyfile), "--run-dir", str(run_dir), "scan", "--poll", "0",
                  "--fixture", str(fixture)], sim, pushed)
    text = fixture.read_text()
    assert text.endswith("\n")
    data = json.loads(text)
    assert not _has_key(data, "tweak")
    assert "testnet11 block" in data["source"] and "scan --fixture" in data["source"]
    trade = _read_run(run_dir)["trade"]
    assert data["height"] == height == trade["height"]
    assert data["expected"] == trade["detections"]["sdk"]
    assert len(data["expected"]) == 2
    assert _spend_ids(data["block_spends"]) == _spend_ids(_block(module, sim, height)["block_spends"])

    sdk_found = _by_k([module.public_detection(r) for r in module.sdk_detections(_keys(), data)])
    assert sdk_found == data["expected"]
    _summary, reference = module.reference_detections(data, str(keyfile))
    assert _without_tweak(reference) == data["expected"]


def test_ref_scan_runner_names_a_missing_reference(tmp_path, monkeypatch):
    """With SP_REFERENCE_ROOT naming a missing directory the runner exits 2 naming
    the variable and prints nothing on stdout, and scan exits 1 quoting it."""
    absent = tmp_path / "absent"
    block_file = tmp_path / "block.json"
    block_file.write_text(json.dumps({"height": 1, "block_spends": [], "additions": []}))
    keyfile = tmp_path / "key"
    keyfile.write_text(RECIPIENT + "\n")
    result = subprocess.run(
        [sys.executable, "-I", str(RUNNER), str(block_file), str(keyfile)],
        capture_output=True, text=True, env={**os.environ, REFERENCE_ENV: str(absent)}, check=False,
    )
    assert result.returncode == 2
    assert REFERENCE_ENV in result.stderr and str(absent) in result.stderr
    assert result.stdout == ""

    module = _load_script()
    sim, run_dir, maker_keyfile, _asset_id, _cat, _height = _simulated_trade(tmp_path, module)
    monkeypatch.setenv(REFERENCE_ENV, str(absent))
    with pytest.raises(SystemExit) as exc:
        _run(module, ["-f", str(maker_keyfile), "--run-dir", str(run_dir), "scan", "--poll", "0"], sim, [])
    assert REFERENCE_ENV in str(exc.value.code)
    assert "trade" not in _read_run(run_dir)


# --------------------------------------------------------------------------
# report.md: what an observer of the chain can and cannot tell
# --------------------------------------------------------------------------

REPORT_HEADINGS = [
    "## 1. Where the coins went",
    "## 2. Do t1's silent payment keys appear in the trade?",
    "## 3. Who else finds the coins",
    "## 4. What kind of offer this was",
    "## 5. The crowd",
    "## 6. Fees",
    "## 7. What is not hidden",
]


def _section(text: str, heading: str) -> str:
    start = text.index(heading)
    following = [text.index(h) for h in REPORT_HEADINGS if h in text and text.index(h) > start]
    return text[start:min(following) if following else len(text)]


def _swept_run(tmp_path, module):
    """Offer, stand-in take, scan and a broadcast sweep in the simulator."""
    sim, run_dir, keyfile, asset_id, cat, height = _simulated_trade(tmp_path, module)
    base = ["-f", str(keyfile), "--run-dir", str(run_dir)]
    pushed = []
    _run(module, base + ["scan", "--poll", "0"], sim, pushed)
    with mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost):
        _run(module, base + ["sweep", "--poll", "0"], sim, pushed)
        _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
    assert len(pushed) == 1
    return sim, run_dir, keyfile, asset_id, height, base


def test_report_describes_the_trade_for_an_observer(tmp_path):
    """report writes report.md with the seven sections: where every coin of the
    trade went (2 silent destinations, none an ordinary t1 puzzle hash), t1's
    scan and spend public keys in no spend of the block, another wallet's scan
    finding nothing, the computed facts of the offer's kind and the statement that
    it is a plain SDK offer taken in a wallet the project does not control."""
    _require_reference()
    module = _load_script()
    sim, run_dir, _keyfile, asset_id, height, base = _swept_run(tmp_path, module)
    other = tmp_path / "other_wallet"
    other.write_text(SENDER + "\n")
    pushed = []
    _run(module, base + ["report", "--other-keyfile", str(other)], sim, pushed)
    assert pushed == []

    text = (run_dir / "report.md").read_text()
    assert text.startswith("# A silent offer taken in Sage on testnet11: what the chain shows\n")
    for heading in REPORT_HEADINGS:
        assert heading in text, heading
    assert asset_id in text and str(height) in text
    assert ("The offer was made by this repository's script with the chia-wallet-sdk and taken in Sage, "
            "a wallet the project does not control.") in text

    where = _section(text, REPORT_HEADINGS[0])
    assert "| Role | Amount | Puzzle hash | Paid silently |" in where
    assert where.count("| yes |") == 2
    assert "maker proceeds" in where and "maker change" in where and "settlement coin" in where
    assert "Silent destinations: 2." in where
    assert "None is an ordinary puzzle hash of t1 (first 50 indices, bare or as the test CAT): **True**." in where

    keys = _section(text, REPORT_HEADINGS[1])
    assert "t1's scan public key: in **none** of the block's" in keys
    assert "t1's spend public key: in **none** of the block's" in keys

    who = _section(text, REPORT_HEADINGS[2])
    assert "| another wallet (`other_wallet`) | SDK | 0 |" in who
    assert "t1's scan finds exactly the two recorded coins: **True**." in who

    kind = _section(text, REPORT_HEADINGS[3])
    assert "Maker coins in the offer file: **1**." in kind
    assert "ASSERT_BEFORE_SECONDS_ABSOLUTE (an expiry) in the maker spend: **no**." in kind
    assert "Memo on the maker's change: **none**." in kind
    assert "memos equal to (p0), its puzzle hash: **True**." in kind
    assert ("It is a plain SDK offer; this record does not present it as indistinguishable "
            "from an offer Sage makes.") in kind

    crowd = _section(text, REPORT_HEADINGS[4])
    assert f"Spends in block {height}:" in crowd
    fees = _section(text, REPORT_HEADINGS[5])
    assert "RESERVE_FEE" in fees and "Sweep:" in fees
    assert "The trade itself" in _section(text, REPORT_HEADINGS[6])

    assert "tweak" not in text.lower() or "no tweak" in text.lower()
    run = _read_run(run_dir)
    assert run["report"]["secrets_check"] == "passed"
    assert run["report"]["files_checked"] >= 3
    assert not _has_key(run, "tweak")


def test_report_role_separates_taker_change_routed_through_the_settlement():
    """A child of the XCH settlement coin that holds more than the offered amount
    is the taker's proceeds and its own XCH change (Sage routes its change through
    the settlement payment), labeled so, with a note giving the change; a child
    holding exactly the offered amount is the taker's proceeds."""
    module = _load_script()
    trade = {"cat_payment_coin_id": "aa" * 32, "change_coin_id": "bb" * 32}
    settle = {"cc" * 32}
    xch_settlements = {"dd" * 32}

    def role(amount, cat=False, parent="dd" * 32, coin_id="ee" * 32, puzzle_hash="ff" * 32):
        coin = {"id": coin_id, "parent": parent, "puzzle_hash": puzzle_hash, "amount": amount}
        return module.trade_role(coin, trade, settle, xch_settlements, OFFERED, cat)

    assert role(OFFERED) == "taker proceeds"
    assert role(OFFERED + 440_054_747) == "taker proceeds and change"
    assert role(OFFERED + 1, cat=True) == "taker proceeds"
    assert role(5, parent="11" * 32) == "taker change"
    assert role(1, coin_id="aa" * 32) == "maker proceeds"
    assert role(1, coin_id="bb" * 32) == "maker change"
    assert role(1, puzzle_hash="cc" * 32) == "settlement coin"
    assert "taker proceeds and change" in module.ROLE_ORDER
    note = module.routed_change_note(441_054_747, 1_000_000)
    assert "440054747 mojos" in note and "1000000 mojos offered" in note and "settlement coin" in note


def test_recorded_report_labels_the_taker_change():
    """The recorded report.md labels the 441,054,747-mojo XCH coin as the taker's
    proceeds and change, with the generator's note (edited to match)."""
    report = REPO / "docs" / "measurements" / "2026-10-11-testnet11-sage-silent-offer" / "report.md"
    if not report.is_file():
        pytest.skip("the recorded testnet11 trade is not in this checkout")
    text = report.read_text()
    module = _load_script()
    assert "| taker proceeds and change | 441054747 mojos of XCH |" in text
    assert "| taker proceeds |" not in text
    assert f"- {module.routed_change_note(441_054_747, 1_000_000)}" in text


def test_recorded_readme_says_report_was_edited_by_hand():
    """The record's README says report.md was written by the script and its taker
    row relabelled by hand, not that it is the script's output alone."""
    readme = REPO / "docs" / "measurements" / "2026-10-11-testnet11-sage-silent-offer" / "README.md"
    if not readme.is_file():
        pytest.skip("the recorded testnet11 trade is not in this checkout")
    text = " ".join(readme.read_text().split())
    assert "was then edited by hand" in text
    assert "relabelled \"taker proceeds and change\"" in text
    (row,) = [line for line in readme.read_text().splitlines() if line.startswith("| `report.md` |")]
    assert "relabelled" in row and "by hand" in row


def test_report_secrets_check_names_the_file_not_the_secret(tmp_path, capsys):
    """The secrets check passes on the simulated run directory; a tweak written
    into run.json makes report exit 1 naming run.json without printing the tweak;
    secrets_check finds a one-time secret key and a three-word run of the
    mnemonic in any file of the run directory."""
    _require_reference()
    module = _load_script()
    sim, run_dir, keyfile, _asset_id, _cat, height = _simulated_trade(tmp_path, module)
    base = ["-f", str(keyfile), "--run-dir", str(run_dir)]
    pushed = []
    _run(module, base + ["scan", "--poll", "0"], sim, pushed)
    _run(module, base + ["report"], sim, pushed)
    assert _read_run(run_dir)["report"]["secrets_check"] == "passed"

    keys = _keys()
    records = module.sdk_detections(keys, _block(module, sim, height))
    assert module.secrets_check(run_dir, RECIPIENT, keys, records) == []

    tweak = records[0]["tweak"]
    run = _read_run(run_dir)
    run["trade"]["leaked"] = tweak
    (run_dir / "run.json").write_text(json.dumps(run, indent=2) + "\n")
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc:
        _run(module, base + ["report"], sim, pushed)
    message = str(exc.value.code)
    out = capsys.readouterr()
    assert exc.value.code not in (0, None)
    assert "run.json" in message
    assert tweak not in message and tweak not in out.out and tweak not in out.err

    onetime = bytes(sdk_adapter.derive_onetime_sk(keys.spend_sk(), records[1]["tweak"]).to_bytes()).hex()
    (run_dir / "notes.txt").write_text(f"key {onetime.upper()}\n")
    (run_dir / "words.md").write_text("say " + " ".join(RECIPIENT.split()[9:12]) + " here\n")
    found = module.secrets_check(run_dir, RECIPIENT, keys, records)
    assert sorted(found) == ["notes.txt", "run.json", "words.md"]
    assert pushed == []


# --------------------------------------------------------------------------
# the broadcast gate, the re-run rules, the poller, the cost runner and the
# secret hygiene of argv, stdout and files (and the concurrency edge)
# --------------------------------------------------------------------------

CHIA_PYTHON_ENV = "SP_CHIA_PYTHON"   # the python of a chia-blockchain virtualenv; no default
NON_SWEEP_STEPS = [["offer"], ["preflight"], ["scan"], ["report"]]


def _chia_python():
    """The chia venv interpreter named by SP_CHIA_PYTHON, if it is set and exists; else None."""
    python = os.environ.get(CHIA_PYTHON_ENV)
    if python and Path(python).exists():
        return Path(python)
    return None


def _secret_strings(mnemonic: str, records: list) -> set:
    """The test's own list of secrets (independent of the script's secrets_check)."""
    words = mnemonic.lower().split()
    secrets = {" ".join(words)} | {" ".join(words[i:i + 3]) for i in range(len(words) - 2)}
    keys = sdk_adapter.keys_from_mnemonic(mnemonic)
    _pk, wallet_sk, synthetic_sk = sdk_adapter.wallet_keys(mnemonic, 0)
    for sk in (keys.scan_sk(), keys.spend_sk(), wallet_sk, synthetic_sk):
        secrets.add(bytes(sk.to_bytes()).hex())
    for record in records:
        secrets.add(record["tweak"])
        secrets.add(bytes(sdk_adapter.derive_onetime_sk(keys.spend_sk(), record["tweak"]).to_bytes()).hex())
    assert len(records) == 2 and len(secrets) >= 1 + 4 + 2 * len(records)
    return secrets


def _leaks(text: str, secrets: set) -> list:
    folded = " ".join(text.lower().split())
    return sorted(s[:6] + "..." for s in secrets if s in folded)


def _full_run(tmp_path, module, capsys=None, spawned=None, real_cost=False):
    """offer, preflight, stand-in take, scan, sweep (dry), sweep --broadcast, report.

    The reference runner is answered by ``_stand_in_reference`` (its argv is still
    recorded in ``spawned``), so this needs no reference checkout.
    Returns ``(sim, run_dir, keyfile, take height, pushed, outputs)``; outputs are
    the captured stdout/stderr of every step when ``capsys`` is given.
    """
    outputs = []
    sim, run_dir, keyfile, _asset_id, cat = _simulated_offer(tmp_path, module)
    if capsys is not None:
        outputs.append(capsys.readouterr())
    base = ["-f", str(keyfile), "--run-dir", str(run_dir)]
    pushed = []

    def step(argv):
        _run(module, base + argv, sim, pushed, spawned, stand_in_reference=True)
        if capsys is not None:
            outputs.append(capsys.readouterr())

    step(["preflight"])
    height = _take(sim, (run_dir / "offer.txt").read_text().strip(), cat)
    step(["scan", "--poll", "0"])
    cost = contextlib.nullcontext() if real_cost else \
        mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost)
    with cost:
        step(["sweep", "--poll", "0"])
        step(["sweep", "--broadcast", "--poll", "0"])
    step(["report"])
    return sim, run_dir, keyfile, height, pushed, outputs


def _scanned_trade(tmp_path, module):
    """A simulated trade scanned by the script (the reference runner answered by
    ``_stand_in_reference``); returns (sim, run_dir, base, pushed)."""
    sim, run_dir, keyfile, _asset_id, _cat, _height = _simulated_trade(tmp_path, module)
    base = ["-f", str(keyfile), "--run-dir", str(run_dir)]
    pushed = []
    _run(module, base + ["scan", "--poll", "0"], sim, pushed, stand_in_reference=True)
    return sim, run_dir, base, pushed


def test_static_broadcast_flag_exists_only_on_sweep():
    """argparse rejects --broadcast on offer, preflight, scan and report and
    accepts it on sweep."""
    parser = _load_script().build_parser()
    for argv in NON_SWEEP_STEPS:
        with pytest.raises(SystemExit) as exc:
            parser.parse_args(["-f", "keyfile", *argv, "--broadcast"])
        assert exc.value.code == 2, argv
    assert parser.parse_args(["-f", "keyfile", "sweep", "--broadcast"]).broadcast is True
    assert parser.parse_args(["-f", "keyfile", "sweep"]).broadcast is False


def test_static_mnemonic_only_through_a_keyfile():
    """No positional argument can carry mnemonic words, -f is required, and the
    script reads a mnemonic only as load_mnemonic(["-f", path])."""
    module = _load_script()
    parser = module.build_parser()
    subparsers = [a for a in parser._actions if a.__class__.__name__ == "_SubParsersAction"]
    assert len(subparsers) == 1
    every = [parser] + list(subparsers[0].choices.values())
    positional = [a.dest for p in every for a in p._actions
                  if not a.option_strings and a.__class__.__name__ != "_SubParsersAction"]
    assert positional == []
    for argv in (["offer"], ["scan"], ["sweep", "--broadcast"]):
        with pytest.raises(SystemExit) as exc:
            parser.parse_args(argv)
        assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["-f", "keyfile", "offer", "abandon", "about"])
    assert exc.value.code == 2
    source = SCRIPT.read_text()
    assert source.count("load_mnemonic(") == source.count('load_mnemonic(["-f", ') >= 2
    assert "getpass" not in source and "input(" not in source


def test_static_reference_runs_only_isolated():
    """Nothing in scripts/ shadows this repository's modules; the reference runner
    imports nothing from this repository and is started only with -I; only the two
    runners import chia_rs, each in its own interpreter."""
    scripts = REPO / "scripts"
    names = {p.stem for p in scripts.glob("*.py")}
    assert not names & {"scanner", "shared", "coinset", "sdk_adapter", "groups", "layers"}
    runner = RUNNER.read_text()
    for own in ("sdk_adapter", "coinset", "send_payment", "scan_coin", "spend_coin"):
        assert f"import {own}" not in runner
    assert "sys.dont_write_bytecode = True" in runner
    chia_rs_users = sorted(p.name for p in scripts.glob("*.py")
                           if "from chia_rs import" in p.read_text() or "import chia_rs" in p.read_text())
    assert chia_rs_users == ["node_cost.py", "ref_scan_runner.py"]
    script = SCRIPT.read_text()
    assert '[sys.executable, "-I", str(REF_RUNNER)' in script
    assert '[python, "-I", str(NODE_COST)' in script


def test_broadcast_only_sweep_pushes(tmp_path):
    """With coinset.push_tx spied, offer, preflight, scan, report and a dry-run
    sweep make no push; sweep --broadcast makes exactly one."""
    module = _load_script()
    with mock.patch.object(coinset, "push_tx", wraps=coinset.push_tx) as push:
        sim, run_dir, keyfile, _asset_id, cat = _simulated_offer(tmp_path, module)
        base = ["-f", str(keyfile), "--run-dir", str(run_dir)]
        pushed = []
        _run(module, base + ["preflight"], sim, pushed)
        _take(sim, (run_dir / "offer.txt").read_text().strip(), cat)
        _run(module, base + ["scan", "--poll", "0"], sim, pushed, stand_in_reference=True)
        _run(module, base + ["report"], sim, pushed)
        with mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost):
            _run(module, base + ["sweep", "--poll", "0"], sim, pushed)
            assert push.call_count == 0 and pushed == []
            _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
    assert push.call_count == 1 and len(pushed) == 1
    assert _read_run(run_dir)["sweep"]["height"]


def _rejecting_push(captured: list):
    def push(wire):
        captured.append(wire)
        return {"success": False, "error": "INVALID_FEE_TOO_CLOSE_TO_ZERO"}
    return push


def test_broadcast_rejected_push_exits_nonzero(tmp_path):
    """A push reply with success false makes sweep --broadcast exit 1 with the
    error saved under run.json sweep, the attempt recorded and no sweep height."""
    module = _load_script()
    sim, run_dir, base, pushed = _scanned_trade(tmp_path, module)
    captured = []
    with mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost):
        _run(module, base + ["sweep", "--poll", "0"], sim, pushed)
        with mock.patch.object(coinset, "push_tx", side_effect=_rejecting_push(captured)):
            with pytest.raises(SystemExit) as exc:
                _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
    assert exc.value.code not in (0, None)
    assert "INVALID_FEE_TOO_CLOSE_TO_ZERO" in str(exc.value.code)
    assert len(captured) == 1 and pushed == []
    sweep = _read_run(run_dir)["sweep"]
    assert sweep["error"] == "INVALID_FEE_TOO_CLOSE_TO_ZERO"
    assert sweep["push_attempted_at"] and "height" not in sweep
    assert sweep["bundle_id"] == _read_run(run_dir)["sweep_plan"]["bundle_id"]


def test_broadcast_requires_the_approved_dry_run(tmp_path):
    """sweep --broadcast without a dry run, or with a dry run whose bundle_id
    differs from the rebuilt bundle, exits 1 and pushes nothing."""
    module = _load_script()
    sim, run_dir, base, pushed = _scanned_trade(tmp_path, module)
    with mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost), \
            mock.patch.object(coinset, "push_tx", wraps=coinset.push_tx) as push:
        with pytest.raises(SystemExit) as exc:
            _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
        assert "dry run" in str(exc.value.code)
        _run(module, base + ["sweep", "--poll", "0"], sim, pushed)
        run = _read_run(run_dir)
        run["sweep_plan"]["bundle_id"] = "00" * 32
        (run_dir / "run.json").write_text(json.dumps(run, indent=2) + "\n")
        with pytest.raises(SystemExit) as exc:
            _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
        assert "dry run" in str(exc.value.code)
    assert push.call_count == 0 and pushed == []
    assert "sweep" not in _read_run(run_dir)


def _misdirecting(real, report_the_right_coins: bool):
    """A build_detected_sweep that sends the sweep to a stranger (SENDER's index-0
    puzzle hash); with ``report_the_right_coins`` it still reports the coins the
    right build would create, as a builder with wrong change routing might."""
    stranger = sdk_adapter.wallet_puzzle_hash(SENDER, 0)

    def build(spend_sk, records, cat_parent_spends, dest_puzzle_hash, fee):
        wrong = real(spend_sk, records, cat_parent_spends, stranger, fee)
        if not report_the_right_coins:
            return wrong
        right = real(spend_sk, records, cat_parent_spends, dest_puzzle_hash, fee)
        return {**wrong, "spent": right["spent"], "expected": right["expected"]}

    return build


@pytest.mark.parametrize("report_the_right_coins", [False, True])
def test_sweep_refuses_a_bundle_that_pays_elsewhere(tmp_path, report_the_right_coins):
    """What the sweep pays, and to whom, is read from the bundle: a bundle that
    pays a stranger is refused at the dry run (no plan recorded) and at
    --broadcast after an approved dry run (nothing pushed), also when the builder
    reports the right coins."""
    module = _load_script()
    sim, run_dir, base, pushed = _scanned_trade(tmp_path, module)
    misdirecting = _misdirecting(sdk_adapter.build_detected_sweep, report_the_right_coins)
    with mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost), \
            mock.patch.object(coinset, "push_tx", wraps=coinset.push_tx) as push:
        with mock.patch.object(sdk_adapter, "build_detected_sweep", misdirecting):
            with pytest.raises(SystemExit) as exc:
                _run(module, base + ["sweep", "--poll", "0"], sim, pushed)
        assert "does not pay what it should" in str(exc.value.code)
        assert "sweep_plan" not in _read_run(run_dir)

        _run(module, base + ["sweep", "--poll", "0"], sim, pushed)  # the right bundle, approved
        with mock.patch.object(sdk_adapter, "build_detected_sweep", misdirecting):
            with pytest.raises(SystemExit) as exc:
                _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
        assert "does not pay what it should" in str(exc.value.code)
    assert push.call_count == 0 and pushed == []
    assert "sweep" not in _read_run(run_dir)


@pytest.mark.parametrize("field", ["puzzle_hash", "amount", "parent"])
def test_broadcast_checks_the_bundle_against_the_approved_coins(tmp_path, capsys, field):
    """The dry run prints each new coin's puzzle hash and parent and the
    destination read from the bundle; --broadcast compares the rebuilt bundle's
    new coins with the approved sweep_plan's expected list and pushes nothing
    when one differs (here one field of one coin edited in run.json)."""
    module = _load_script()
    sim, run_dir, base, pushed = _scanned_trade(tmp_path, module)
    dest = sdk_adapter.wallet_puzzle_hash(RECIPIENT, 0)
    with mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost), \
            mock.patch.object(coinset, "push_tx", wraps=coinset.push_tx) as push:
        capsys.readouterr()
        _run(module, base + ["sweep", "--poll", "0"], sim, pushed)
        out = capsys.readouterr().out
        plan = _read_run(run_dir)["sweep_plan"]
        for coin in plan["expected"]:
            assert f"at puzzle hash {coin['puzzle_hash']} (parent {coin['parent']})" in out
        assert f"to:      {shared.puzzle_hash_to_address(dest)} (read from the bundle's XCH output" in out

        run = _read_run(run_dir)
        coin = run["sweep_plan"]["expected"][0]
        coin[field] = coin[field] + 1 if field == "amount" else "ab" * 32
        (run_dir / "run.json").write_text(json.dumps(run, indent=2) + "\n")
        with pytest.raises(SystemExit) as exc:
            _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
        assert "differs from the dry run" in str(exc.value.code)
    assert push.call_count == 0 and pushed == []
    assert "sweep" not in _read_run(run_dir)


def test_verify_sweep_requires_inputs_to_equal_outputs_plus_fee(tmp_path):
    """verify_sweep refuses a fee that is not the bundle's XCH difference."""
    module = _load_script()
    sim, run_dir, _base, _pushed = _scanned_trade(tmp_path, module)
    trade = _read_run(run_dir)["trade"]
    block = _block(module, sim, trade["height"])
    records = [r for r in module.sdk_detections(_keys(), block)
               if r["coin_id"] in {trade["cat_payment_coin_id"], trade["change_coin_id"]}]
    parents = {s_id: s for s in block["block_spends"]
               if (s_id := sdk_adapter.coin_id_hex(s["coin"])) == trade["cat_parent_coin_id"]}
    dest = sdk_adapter.wallet_puzzle_hash(RECIPIENT, 0)
    swept = sdk_adapter.build_detected_sweep(_keys().spend_sk(), records, parents, dest, 1000)
    assert module.verify_sweep(swept["bundle"], records, swept["expected"], dest, 1000) == [dest.hex()]
    with pytest.raises(ValueError, match="fee"):
        module.verify_sweep(swept["bundle"], records, swept["expected"], dest, 999)
    with pytest.raises(ValueError, match="detected coins"):
        module.verify_sweep(swept["bundle"], records[:1], swept["expected"], dest, 1000)


def test_rerun_sweep_never_pushes_twice(tmp_path):
    """After a recorded push attempt, sweep --broadcast never pushes again: it
    exits 1 while the swept coins are unspent, and once they are spent (here the
    rejected bundle is farmed by hand) it polls and records the height."""
    import chia_rs

    module = _load_script()
    sim, run_dir, base, pushed = _scanned_trade(tmp_path, module)
    captured = []
    with mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost):
        _run(module, base + ["sweep", "--poll", "0"], sim, pushed)
        with mock.patch.object(coinset, "push_tx", side_effect=_rejecting_push(captured)):
            with pytest.raises(SystemExit):
                _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
        attempted = _read_run(run_dir)["sweep"]["push_attempted_at"]

        with mock.patch.object(coinset, "push_tx", wraps=coinset.push_tx) as push:
            with pytest.raises(SystemExit) as exc:
                _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
            message = str(exc.value.code)
            assert "a push was attempted at " + attempted in message
            assert "remove sweep.push_attempted_at" in message
            assert push.call_count == 0
            assert "height" not in _read_run(run_dir)["sweep"]

            (wire,) = captured
            sim.new_transaction(sdk.SpendBundle.from_bytes(bytes(chia_rs.SpendBundle.from_json_dict(wire))))
            _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
            assert push.call_count == 0
    assert pushed == []
    sweep = _read_run(run_dir)["sweep"]
    assert sweep["height"] == sim.height() - 1
    assert sweep["push_attempted_at"] == attempted
    assert sorted(c["id"] for c in sweep["coins"]) == sorted(sweep["confirmed"])
    with pytest.raises(SystemExit) as exc:
        _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
    assert "already swept" in str(exc.value.code)


def _accepting_push_without_farming(captured: list):
    """push_tx that accepts the bundle and leaves it pending (the simulator does not farm it)."""
    def push(wire):
        captured.append(wire)
        return {"success": True, "status": "SUCCESS"}
    return push


def _farm(sim, wire) -> None:
    import chia_rs

    sim.new_transaction(sdk.SpendBundle.from_bytes(bytes(chia_rs.SpendBundle.from_json_dict(wire))))


def test_resume_after_an_accepted_push_waits_and_never_suggests_pushing_again(tmp_path):
    """push_tx's result is recorded as soon as it returns. A push that was
    accepted but not confirmed before the timeout is pending: a re-run of
    sweep --broadcast pushes nothing, waits again, never suggests pushing again,
    and records the height once the bundle is in a block."""
    module = _load_script()
    sim, run_dir, base, pushed = _scanned_trade(tmp_path, module)
    captured = []
    with mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost):
        _run(module, base + ["sweep", "--poll", "0"], sim, pushed)
        with mock.patch.object(coinset, "push_tx", side_effect=_accepting_push_without_farming(captured)):
            with pytest.raises(SystemExit) as exc:
                _run(module, base + ["sweep", "--broadcast", "--poll", "0", "--timeout", "0"], sim, pushed)
        assert "timed out" in str(exc.value.code) and "run the step again to wait more" in str(exc.value.code)
        sweep = _read_run(run_dir)["sweep"]
        assert sweep["push_result"] == {"success": True, "status": "SUCCESS", "error": None}
        assert "error" not in sweep and "height" not in sweep

        with mock.patch.object(coinset, "push_tx", wraps=coinset.push_tx) as push:
            with pytest.raises(SystemExit) as exc:
                _run(module, base + ["sweep", "--broadcast", "--poll", "0", "--timeout", "0"], sim, pushed,
                     mempool=[sweep["bundle_id"]])
            message = str(exc.value.code)
            assert "still in the mempool" in message and "run the step again to wait more" in message
            assert "remove sweep.push_attempted_at" not in message and "rejected" not in message
            assert push.call_count == 0
            assert "dropped_at" not in _read_run(run_dir)["sweep"]["push_result"]

            (wire,) = captured
            _farm(sim, wire)
            _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
            assert push.call_count == 0
    assert pushed == []
    sweep = _read_run(run_dir)["sweep"]
    assert sweep["height"] == sim.height() - 1
    assert sweep["push_result"]["success"] is True


def test_broadcast_push_that_raises_is_recorded(tmp_path):
    """A push_tx that raises (coinset's non-zero exit) is recorded under
    sweep.push_result and sweep.error, the step exits 1, and a re-run reports it
    rejected without pushing."""
    module = _load_script()
    sim, run_dir, base, pushed = _scanned_trade(tmp_path, module)
    with mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost):
        _run(module, base + ["sweep", "--poll", "0"], sim, pushed)
        with mock.patch.object(coinset, "push_tx", side_effect=RuntimeError("coinset exited 1: connection reset")):
            with pytest.raises(SystemExit) as exc:
                _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
        assert "connection reset" in str(exc.value.code)
        sweep = _read_run(run_dir)["sweep"]
        assert sweep["push_result"]["success"] is False
        assert "connection reset" in sweep["push_result"]["error"] and "connection reset" in sweep["error"]
        with mock.patch.object(coinset, "push_tx", wraps=coinset.push_tx) as push:
            with pytest.raises(SystemExit) as exc:
                _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
            assert "rejected" in str(exc.value.code) and "remove sweep.push_attempted_at" in str(exc.value.code)
            assert push.call_count == 0
    assert pushed == []


def test_resume_when_the_swept_coins_were_spent_by_another_transaction(tmp_path):
    """After a rejected push, a different transaction spends the swept coins: the
    re-run exits 1 saying so at once, instead of waiting for coins that will
    never exist, and pushes nothing."""
    module = _load_script()
    sim, run_dir, base, pushed = _scanned_trade(tmp_path, module)
    with mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost):
        _run(module, base + ["sweep", "--poll", "0"], sim, pushed)
        with mock.patch.object(coinset, "push_tx", side_effect=_rejecting_push([])):
            with pytest.raises(SystemExit):
                _run(module, base + ["sweep", "--broadcast", "--poll", "0"], sim, pushed)
    trade = _read_run(run_dir)["trade"]
    block = _block(module, sim, trade["height"])
    records = [r for r in module.sdk_detections(_keys(), block)
               if r["coin_id"] in {trade["cat_payment_coin_id"], trade["change_coin_id"]}]
    parents = {s_id: s for s in block["block_spends"]
               if (s_id := sdk_adapter.coin_id_hex(s["coin"])) == trade["cat_parent_coin_id"]}
    other = sdk_adapter.build_detected_sweep(_keys().spend_sk(), records, parents,
                                             sdk_adapter.wallet_puzzle_hash(RECIPIENT, 1), 12345)
    sim.new_transaction(other["bundle"])
    with mock.patch.object(coinset, "push_tx", wraps=coinset.push_tx) as push:
        with pytest.raises(SystemExit) as exc:
            _run(module, base + ["sweep", "--broadcast", "--poll", "0", "--timeout", "2"], sim, pushed)
        assert "spent by another transaction" in str(exc.value.code)
        assert push.call_count == 0
    assert pushed == []
    assert "height" not in _read_run(run_dir)["sweep"]


def _accepted_and_pending(tmp_path, module):
    """A sweep whose push was accepted and never farmed (the first wait timed out).

    Returns ``(sim, run_dir, base, pushed, wire, bundle_id)``; ``wire`` is the
    accepted bundle, not in any block.
    """
    sim, run_dir, base, pushed = _scanned_trade(tmp_path, module)
    captured = []
    with mock.patch.object(module, "node_cost", sdk_adapter.wheel_spend_bundle_cost):
        _run(module, base + ["sweep", "--poll", "0"], sim, pushed)
        with mock.patch.object(coinset, "push_tx", side_effect=_accepting_push_without_farming(captured)):
            with pytest.raises(SystemExit):
                _run(module, base + ["sweep", "--broadcast", "--poll", "0", "--timeout", "0"], sim, pushed)
    (wire,) = captured
    sweep = _read_run(run_dir)["sweep"]
    assert sweep["push_result"]["success"] is True and "height" not in sweep
    return sim, run_dir, base, pushed, wire, sweep["bundle_id"]


def test_resume_waits_while_the_accepted_push_is_in_the_mempool(tmp_path):
    """An accepted push still in the mempool is pending: the re-run polls within
    --timeout, pushes nothing and never asks the mempool while it waits; once the
    bundle is farmed (here during the wait) it records the height."""
    module = _load_script()
    sim, run_dir, base, pushed, wire, bundle_id = _accepted_and_pending(tmp_path, module)
    slept = []

    def farm_while_waiting(seconds):
        slept.append(seconds)
        if len(slept) == 2:
            _farm(sim, wire)

    with mock.patch.object(coinset, "push_tx", wraps=coinset.push_tx) as push, \
            mock.patch.object(module.time, "sleep", side_effect=farm_while_waiting):
        _run(module, base + ["sweep", "--broadcast", "--poll", "0", "--timeout", "600"], sim, pushed,
             mempool=[bundle_id])
        assert push.call_count == 0
    assert len(slept) == 2 and pushed == []
    sweep = _read_run(run_dir)["sweep"]
    assert sweep["height"] == sim.height() - 1
    assert "dropped_at" not in sweep["push_result"]


def test_resume_reports_an_accepted_push_dropped_from_the_mempool(tmp_path):
    """The accepted push is not in the mempool after --timeout and the swept coins
    are unspent: the re-run records sweep.push_result.dropped_at, exits 1 asking
    for a new, newly approved dry run, and never pushes. Run again, it says the
    same at once (dropped_at unchanged). An unreadable mempool decides nothing."""
    module = _load_script()
    sim, run_dir, base, pushed, _wire, bundle_id = _accepted_and_pending(tmp_path, module)
    argv = base + ["sweep", "--broadcast", "--poll", "0", "--timeout", "0"]
    with mock.patch.object(coinset, "push_tx", wraps=coinset.push_tx) as push:
        with mock.patch.object(coinset, "get_all_mempool_tx_ids", side_effect=RuntimeError("coinset error: 502")):
            with pytest.raises(SystemExit) as exc:
                _run(module, argv, sim, pushed)
        assert exc.value.code not in (0, None) and "502" in str(exc.value.code)
        assert "dropped_at" not in _read_run(run_dir)["sweep"]["push_result"]

        with pytest.raises(SystemExit) as exc:
            _run(module, argv, sim, pushed, mempool=["ee" * 32])
        message = str(exc.value.code)
        assert exc.value.code not in (0, None)
        assert "dropped" in message and "no longer in the mempool" in message
        assert "new dry run" in message and "approve" in message
        assert "remove sweep.push_attempted_at" in message
        sweep = _read_run(run_dir)["sweep"]
        dropped_at = sweep["push_result"]["dropped_at"]
        assert dropped_at and "height" not in sweep and sweep["push_result"]["success"] is True

        with pytest.raises(SystemExit) as exc:
            _run(module, argv, sim, pushed)   # no mempool query is needed: it is recorded
        assert "dropped" in str(exc.value.code) and "approve" in str(exc.value.code)
        assert _read_run(run_dir)["sweep"]["push_result"]["dropped_at"] == dropped_at
        assert push.call_count == 0
    assert pushed == []


def test_resume_when_the_accepted_push_left_the_mempool_for_a_block(tmp_path):
    """A bundle leaves the mempool when it is farmed: absent from the mempool but
    in a block between the last poll and the mempool query is confirmed, not
    dropped."""
    module = _load_script()
    sim, run_dir, base, pushed, wire, _bundle_id = _accepted_and_pending(tmp_path, module)

    def farmed_meanwhile():
        _farm(sim, wire)
        return []

    with mock.patch.object(coinset, "push_tx", wraps=coinset.push_tx) as push, \
            mock.patch.object(coinset, "get_all_mempool_tx_ids", side_effect=farmed_meanwhile):
        _run(module, base + ["sweep", "--broadcast", "--poll", "0", "--timeout", "0"], sim, pushed)
        assert push.call_count == 0
    sweep = _read_run(run_dir)["sweep"]
    assert sweep["height"] == sim.height() - 1
    assert "dropped_at" not in sweep["push_result"]


def test_resume_when_one_swept_coin_was_spent_elsewhere_after_an_accepted_push(tmp_path):
    """After an accepted push, another transaction spends one of the two swept
    coins (the change) and leaves the other unspent: the sweep can never
    confirm. The re-run exits 1 at once saying the coin was spent by another
    transaction, pushes nothing and needs no mempool query."""
    module = _load_script()
    sim, run_dir, base, pushed, _wire, _bundle_id = _accepted_and_pending(tmp_path, module)
    trade = _read_run(run_dir)["trade"]
    block = _block(module, sim, trade["height"])
    (change,) = [r for r in module.sdk_detections(_keys(), block) if r["coin_id"] == trade["change_coin_id"]]
    other = sdk_adapter.build_detected_sweep(_keys().spend_sk(), [change], {},
                                             sdk_adapter.wallet_puzzle_hash(RECIPIENT, 1), 12345)
    sim.new_transaction(other["bundle"])
    with _chain(sim):
        assert coinset.get_coin_record(trade["change_coin_id"])["spent"] is True
        assert coinset.get_coin_record(trade["cat_payment_coin_id"])["spent"] is False
    run_bytes = (run_dir / "run.json").read_bytes()
    with mock.patch.object(coinset, "push_tx", wraps=coinset.push_tx) as push:
        with pytest.raises(SystemExit) as exc:
            _run(module, base + ["sweep", "--broadcast", "--poll", "0", "--timeout", "600"], sim, pushed)
        message = str(exc.value.code)
        assert "spent by another transaction" in message and "the proceeds are gone or elsewhere" in message
        assert push.call_count == 0
    assert pushed == []
    assert (run_dir / "run.json").read_bytes() == run_bytes


def test_rerun_offer_refuses_a_second_offer(tmp_path):
    """A second offer in one run directory exits 1 and leaves run.json and
    offer.txt byte for byte unchanged."""
    module = _load_script()
    sim, run_dir, keyfile, asset_id, _cat = _simulated_offer(tmp_path, module)
    run_bytes = (run_dir / "run.json").read_bytes()
    offer_bytes = (run_dir / "offer.txt").read_bytes()
    with pytest.raises(SystemExit) as exc:
        _run(module, ["-f", str(keyfile), "--run-dir", str(run_dir), "offer", "--asset-id", asset_id], sim, [])
    assert exc.value.code not in (0, None)
    assert "already made an offer" in str(exc.value.code)
    assert (run_dir / "run.json").read_bytes() == run_bytes
    assert (run_dir / "offer.txt").read_bytes() == offer_bytes


def test_rerun_scan_is_idempotent(tmp_path):
    """scan run twice leaves an identical trade record, and run.json is replaced
    atomically (written to run.json.tmp, then os.replace)."""
    module = _load_script()
    sim, run_dir, base, pushed = _scanned_trade(tmp_path, module)
    first = _read_run(run_dir)["trade"]
    replaced = []
    real_replace = os.replace

    def spy(src, dst):
        replaced.append((Path(src).name, Path(dst).name))
        return real_replace(src, dst)

    with mock.patch.object(module.os, "replace", side_effect=spy):
        _run(module, base + ["scan", "--poll", "0"], sim, pushed, stand_in_reference=True)
    assert _read_run(run_dir)["trade"] == first
    assert ("run.json.tmp", "run.json") in replaced
    assert not (run_dir / "run.json.tmp").exists()
    assert pushed == []


def _disagreeing_reference(module):
    def disagreeing(block, _keyfile):
        out = [{**module.public_detection(r), "tweak": r["tweak"]} for r in module.sdk_detections(_keys(), block)]
        if out:
            out[0]["k"] += 1
        return {"tweak_points": 1, "wrappers": []}, out
    return disagreeing


def test_rescan_never_overwrites_a_confirmed_trade(tmp_path):
    """Once trade is agree: true with confirmed heights, a re-scan whose scanners
    disagree exits 1 and records its result under trade.rescan, leaving every
    recorded field of the trade as it was; a re-scan of another block that fails
    leaves the trade unchanged too."""
    module = _load_script()
    sim, run_dir, base, pushed = _scanned_trade(tmp_path, module)
    first = _read_run(run_dir)["trade"]
    assert first["agree"] is True and first["confirmed"]

    with mock.patch.object(module, "reference_detections", _disagreeing_reference(module)):
        with pytest.raises(SystemExit) as exc:
            _run(module, base + ["scan", "--poll", "0"], sim, pushed)
    assert "do not agree" in str(exc.value.code)
    run = _read_run(run_dir)
    trade = run["trade"]
    assert {k: v for k, v in trade.items() if k != "rescan"} == first
    assert trade["rescan"]["agree"] is False and trade["rescan"]["scanned_height"] == first["height"]
    assert not _has_key(run, "tweak")

    with pytest.raises(SystemExit):
        _run(module, base + ["scan", "--poll", "0", "--height", str(first["height"] - 1)], sim, pushed,
             stand_in_reference=True)
    assert {k: v for k, v in _read_run(run_dir)["trade"].items() if k != "rescan"} == first
    assert pushed == []


def test_run_dir_is_never_the_committed_record_by_default(tmp_path, monkeypatch):
    """Without --run-dir, steps after `offer` refuse to pick a run directory
    (the committed record is never written by default), and `offer` picks a fresh
    dated directory, refusing one that exists already."""
    module = _load_script()
    record = REPO / "docs" / "measurements" / "2026-10-11-testnet11-sage-silent-offer" / "run.json"
    before = record.read_bytes() if record.exists() else None
    keyfile = tmp_path / "maker_wallet"
    keyfile.write_text(RECIPIENT + "\n")

    def no_network(cmd, **_kwargs):
        raise AssertionError(f"a step without --run-dir started a subprocess: {cmd[:3]}")

    def no_save(_self):
        raise AssertionError("a step without --run-dir wrote a run.json")

    # Guarded so that a regression fails here, never reads the chain or writes the record.
    with mock.patch("coinset.subprocess.run", side_effect=no_network), \
            mock.patch.object(module.Run, "save", no_save):
        for step in (["scan"], ["sweep"], ["report"], ["preflight"]):
            with pytest.raises(SystemExit) as exc:
                module.main(["-f", str(keyfile), *step])
            assert "--run-dir" in str(exc.value.code), step
    if before is not None:
        assert record.read_bytes() == before

    measurements = tmp_path / "measurements"
    monkeypatch.setattr(module, "MEASUREMENTS", measurements)
    older = measurements / ("2000-01-01" + module.RUN_DIR_SUFFIX)  # an earlier run, the only one
    older.mkdir(parents=True)
    (older / "run.json").write_text("{}\n")
    fresh = module.resolve_run_dir(None, creating=True)
    assert fresh.parent == measurements and fresh.name.endswith(module.RUN_DIR_SUFFIX)
    assert fresh != older and not fresh.exists()
    with pytest.raises(SystemExit) as exc:
        module.resolve_run_dir(None, creating=False)
    assert "--run-dir" in str(exc.value.code)
    fresh.mkdir()
    with pytest.raises(SystemExit) as exc:
        module.resolve_run_dir(None, creating=True)
    assert "--run-dir" in str(exc.value.code)
    assert module.resolve_run_dir(str(fresh), creating=False) == fresh


WRONG_MAKER = "not this run's maker"


def test_steps_refuse_a_keyfile_that_is_not_the_runs_maker(tmp_path, capsys):
    """offer records the maker's silent payment address; preflight, scan, sweep
    and report refuse a -f keyfile that does not reproduce it (here the
    other wallet's, as when -f and --other-keyfile are swapped) before reading the
    chain, leave run.json byte for byte unchanged and print no key."""
    module = _load_script()
    sim, run_dir, keyfile, _asset_id, cat = _simulated_offer(tmp_path, module)
    run = _read_run(run_dir)
    assert run["run"]["maker_address"] == run["offer"]["requested_address"]
    assert run["run"]["maker_address"] == sdk_adapter.encode_silent_payment_address(_keys())
    _take(sim, (run_dir / "offer.txt").read_text().strip(), cat)
    other = tmp_path / "other_wallet"
    other.write_text(SENDER + "\n")
    before = (run_dir / "run.json").read_bytes()
    capsys.readouterr()
    pushed = []
    for step in (["preflight"], ["scan", "--poll", "0"], ["sweep"], ["sweep", "--broadcast"],
                 ["report", "--other-keyfile", str(keyfile)]):
        with pytest.raises(SystemExit) as exc:
            _run(module, ["-f", str(other), "--run-dir", str(run_dir), *step], sim, pushed)
        assert WRONG_MAKER in str(exc.value.code), step
    assert (run_dir / "run.json").read_bytes() == before
    out = capsys.readouterr()
    assert _leaks(out.out + out.err, _secret_strings(SENDER, [{"tweak": "00" * 32}] * 2)) == []
    assert pushed == []


@pytest.mark.parametrize("recorded", ["maker_address", "requested_address", "maker_coin_only"])
def test_keyfile_check_on_a_record_without_the_maker_address(tmp_path, recorded):
    """A run recorded before run.maker_address existed (the committed record) is
    tied to its keyfile by offer.requested_address and, without that, by the maker
    coin's puzzle hash (the keyfile's index-0 puzzle hash must equal it)."""
    module = _load_script()
    maker_ph = sdk_adapter.wallet_puzzle_hash(RECIPIENT, 0).hex()
    offer = {"maker_coin": {"id": "11" * 32, "parent": "22" * 32, "puzzle_hash": maker_ph, "amount": 2}}
    data = {"run": {"network": "testnet11"}, "offer": offer}
    if recorded == "maker_address":
        data["run"]["maker_address"] = sdk_adapter.encode_silent_payment_address(_keys())
    elif recorded == "requested_address":
        offer["requested_address"] = sdk_adapter.encode_silent_payment_address(_keys())
    run = module.Run(tmp_path)
    run.data = data
    module.check_keyfile(run, RECIPIENT)  # the maker's keyfile passes
    with pytest.raises(SystemExit) as exc:
        module.check_keyfile(run, SENDER)
    assert WRONG_MAKER in str(exc.value.code)
    message = str(exc.value.code)
    assert ("puzzle hash" in message) == (recorded == "maker_coin_only")


def test_keyfile_check_refuses_another_wallet_on_the_committed_record(tmp_path):
    """On a copy of the committed run.json (which has no run.maker_address), a
    keyfile other than t1's is refused before anything runs."""
    record = REPO / "docs" / "measurements" / "2026-10-11-testnet11-sage-silent-offer" / "run.json"
    if not record.is_file():
        pytest.skip("the recorded testnet11 trade is not in this checkout")
    module = _load_script()
    (tmp_path / "run.json").write_bytes(record.read_bytes())
    run = module.Run(tmp_path)
    assert "maker_address" not in run.data["run"]
    with pytest.raises(SystemExit) as exc:
        module.check_keyfile(run, SENDER)
    assert WRONG_MAKER in str(exc.value.code)
    if T1_WALLET.is_file():
        module.check_keyfile(run, shared.load_mnemonic(["-f", str(T1_WALLET)]))


def test_poll_reaches_spent_and_confirmed():
    """wait_spent and wait_confirmed return the heights after the records move
    from absent to unconfirmed to confirmed; the sleeps are the poll interval and
    nothing really sleeps."""
    module = _load_script()
    spent = iter([None, {"spent": False, "spent_block_index": 0}, {"spent": True, "spent_block_index": 77}])
    with mock.patch.object(coinset, "get_coin_record", side_effect=lambda _c, optional=False: next(spent)), \
            mock.patch.object(module, "time") as clock:
        clock.monotonic.return_value = 0.0
        assert module.wait_spent("aa" * 32, timeout=60, poll=20) == 77
    assert [c.args for c in clock.sleep.call_args_list] == [(20,), (20,)]

    a, b = "aa" * 32, "bb" * 32
    states = {
        a: iter([None, {"confirmed_block_index": 0}, {"confirmed_block_index": 80}]),
        b: iter([{"confirmed_block_index": 0}, {"confirmed_block_index": 81}]),
    }
    with mock.patch.object(coinset, "get_coin_record", side_effect=lambda c, optional=False: next(states[c])), \
            mock.patch.object(module, "time") as clock:
        clock.monotonic.return_value = 0.0
        assert module.wait_confirmed([a, b], timeout=60, poll=5) == {a: 80, b: 81}
    assert clock.sleep.call_count == 2


def test_poll_times_out_naming_the_coins():
    """On timeout both pollers exit naming the coins still awaited, and only those."""
    import itertools

    module = _load_script()
    a, b = "aa" * 32, "bb" * 32
    with mock.patch.object(coinset, "get_coin_record", return_value={"spent": False}), \
            mock.patch.object(module, "time") as clock:
        clock.monotonic.side_effect = itertools.count(0, 7)
        with pytest.raises(SystemExit) as exc:
            module.wait_spent(a, timeout=10, poll=1)
    assert a in str(exc.value.code) and "timed out" in str(exc.value.code)

    records = {a: {"confirmed_block_index": 90}, b: None}
    with mock.patch.object(coinset, "get_coin_record", side_effect=lambda c, optional=False: records[c]), \
            mock.patch.object(module, "time") as clock:
        clock.monotonic.side_effect = itertools.count(0, 7)
        with pytest.raises(SystemExit) as exc:
            module.wait_confirmed([a, b], timeout=10, poll=1)
    message = str(exc.value.code)
    assert b in message and a not in message and "timed out" in message


def test_node_cost_runner_agrees_with_the_wheel(tmp_path):
    """The dry-run sweep's cost from scripts/node_cost.py in the chia venv is within
    1% of the wheel's spend_bundle_cost; the runner's environment has CHIA_ROOT and
    CHIA_KEYS_ROOT under the system temporary directory, never under ~/.chia, and
    both are removed afterwards."""
    import tempfile

    if _chia_python() is None:
        pytest.skip(f"{CHIA_PYTHON_ENV} is not set to an existing chia-blockchain venv python "
                    f"(the node-exact cost runner needs one)")
    module = _load_script()
    sim, run_dir, base, pushed = _scanned_trade(tmp_path, module)
    spawned = []
    _run(module, base + ["sweep", "--poll", "0"], sim, pushed, spawned)
    runs = [s for s in spawned if str(module.NODE_COST) in s["argv"]]
    assert len(runs) == 2
    temp = Path(tempfile.gettempdir()).resolve()
    chia_home = (Path.home() / ".chia").resolve()
    for s in runs:
        assert s["argv"][1] == "-I"
        env = s["env"]
        assert set(env) == {"PATH", "CHIA_ROOT", "CHIA_KEYS_ROOT"}
        for name in ("CHIA_ROOT", "CHIA_KEYS_ROOT"):
            root = Path(env[name]).resolve()
            assert root.is_relative_to(temp), (name, root)
            assert not root.is_relative_to(chia_home) and not root.is_relative_to(Path.home() / ".chia")
            assert not root.exists()
    plan = _read_run(run_dir)["sweep_plan"]
    assert abs(plan["final_cost"] - plan["wheel_cost"]) <= 0.01 * plan["wheel_cost"]
    assert plan["final_cost"] >= plan["wheel_cost"]
    assert pushed == []


def test_static_subprocess_argv_carries_no_secret(tmp_path):
    """Every subprocess the script starts in a simulated run (the reference
    runner, the cost runner) gets an argv without the mnemonic, a word run of it,
    a secret key, a tweak or a one-time key; the reference gets the keyfile path."""
    module = _load_script()
    spawned = []
    sim, _run_dir, keyfile, height, pushed, _out = _full_run(
        tmp_path, module, spawned=spawned, real_cost=_chia_python() is not None)
    assert len(pushed) == 1
    records = module.sdk_detections(_keys(), _block(module, sim, height))
    secrets = _secret_strings(RECIPIENT, records)
    references = [s for s in spawned if str(RUNNER) in s["argv"]]
    assert references and all(s["argv"][1] == "-I" for s in references)
    assert all(str(keyfile.resolve()) in s["argv"] for s in references)
    for s in spawned:
        assert _leaks(" ".join(s["argv"]), secrets) == [], s["argv"][:3]


def test_no_secrets_in_the_run_directory(tmp_path, capsys):
    """After offer, preflight, take, scan, sweep and report, no file of the run
    directory and no captured output of any step holds a secret (searched with
    the test's own list, independent of secrets_check)."""
    module = _load_script()
    sim, run_dir, _keyfile, height, pushed, outputs = _full_run(tmp_path, module, capsys=capsys)
    assert len(pushed) == 1 and len(outputs) == 6  # offer, preflight, scan, sweep x2, report
    records = module.sdk_detections(_keys(), _block(module, sim, height))
    secrets = _secret_strings(RECIPIENT, records)
    files = sorted(p.name for p in run_dir.iterdir())
    assert {"offer.txt", "run.json", "report.md"} <= set(files)
    for path in run_dir.iterdir():
        assert _leaks(path.read_text(), secrets) == [], path.name
    for captured in outputs:
        assert _leaks(captured.out + captured.err, secrets) == []
    assert any("offer1" in c.out for c in outputs)  # the offer text is printed, by design


# --------------------------------------------------------------------------
# the recorded testnet11 trade as a regression fixture
# --------------------------------------------------------------------------

TRADE_FIXTURE = REPO / "tests" / "data" / "sage_offer_trade_block_4814854.json"
T1_WALLET = REPO / "t1_wallet"
T1_WALLET_SKIP = "t1_wallet (the maker's keyfile, untracked by design) is not at the repository root"
RECORDED_RUNS = sorted((REPO / "docs" / "measurements").glob("*-testnet11-sage-silent-offer"))


def _trade_fixture() -> dict:
    assert TRADE_FIXTURE.is_file(), f"the recorded trade fixture {TRADE_FIXTURE.relative_to(REPO)} is missing"
    return json.loads(TRADE_FIXTURE.read_text())


def _t1_keyfile() -> Path:
    """The maker's keyfile, used by path only; skips naming it when it is absent."""
    if not T1_WALLET.is_file():
        pytest.skip(T1_WALLET_SKIP)
    return T1_WALLET


def _recorded_trade() -> dict:
    """The recorded run.json; skips, like the other record tests, when the record is absent."""
    if not RECORDED_RUNS:
        pytest.skip("the recorded testnet11 trade is not in this checkout")
    assert len(RECORDED_RUNS) == 1, RECORDED_RUNS
    return _read_run(RECORDED_RUNS[0])


def test_recorded_trade_both_scanners_find_the_maker_coins():
    """With t1's keys, the SDK and the reference each find exactly the two expected
    maker coins in the recorded trade block, and their tweaks agree (compared in
    memory, never written)."""
    _require_reference()
    keyfile = _t1_keyfile()
    module = _load_script()
    data = _trade_fixture()
    keys = sdk_adapter.keys_from_mnemonic(shared.load_mnemonic(["-f", str(keyfile)]))
    records = module.sdk_detections(keys, data)
    assert _by_k([module.public_detection(r) for r in records]) == data["expected"]
    assert len(records) == 2
    _summary, reference = module.reference_detections(data, str(keyfile))
    assert _without_tweak(reference) == data["expected"]
    assert {d["coin_id"]: d["tweak"] for d in reference} == {r["coin_id"]: r["tweak"] for r in records}
    assert [(d["k"], d["label"]) for d in _by_k(data["expected"])] == [(0, None), (1, 0)]


def test_recorded_trade_stranger_finds_nothing(tmp_path):
    """A stranger's keys (SENDER) find nothing in the recorded trade with either scanner."""
    _require_reference()
    module = _load_script()
    data = _trade_fixture()
    stranger = tmp_path / "stranger_wallet"
    stranger.write_text(SENDER + "\n")
    assert module.sdk_detections(sdk_adapter.keys_from_mnemonic(SENDER), data) == []
    summary, reference = module.reference_detections(data, str(stranger))
    assert reference == []
    assert summary["tweak_points"] >= 1  # the trade's spends do carry tweak points


def test_recorded_trade_fixture_holds_no_secret(tmp_path):
    """The fixture has no "tweak" key and, when t1_wallet is present, none of the
    strings secrets_check searches for (mnemonic runs, secret keys, tweaks,
    one-time keys)."""
    module = _load_script()
    data = _trade_fixture()
    text = TRADE_FIXTURE.read_text()
    assert not _has_key(data, "tweak")
    assert "tweak" not in text
    assert all(set(d) == {"coin_id", "parent_coin_id", "k", "label", "amount", "asset_id"}
               for d in data["expected"])
    if not T1_WALLET.is_file():
        return
    mnemonic = shared.load_mnemonic(["-f", str(T1_WALLET)])
    keys = sdk_adapter.keys_from_mnemonic(mnemonic)
    records = module.sdk_detections(keys, data)
    copy_dir = tmp_path / "fixture_copy"
    copy_dir.mkdir()
    (copy_dir / TRADE_FIXTURE.name).write_text(text)
    assert module.secrets_check(copy_dir, mnemonic, keys, records) == []
    assert _leaks(text, _secret_strings(mnemonic, records)) == []


def test_recorded_trade_fixture_matches_the_record():
    """The fixture's expected detections equal the committed run.json's
    trade.detections.sdk, and its block_spends hold the maker coin spend and both
    settlement coin spends (the XCH one and the CAT one)."""
    module = _load_script()
    data = _trade_fixture()
    run = _recorded_trade()
    trade, offer = run["trade"], run["offer"]
    assert trade["agree"] is True and trade["tweaks_agree"] is True
    assert data["height"] == trade["height"]
    assert data["expected"] == trade["detections"]["sdk"] == trade["detections"]["reference"]
    assert len(data["expected"]) == 2
    assert [(d["k"], d["label"], d["asset_id"], d["amount"]) for d in _by_k(data["expected"])] == [
        (0, None, offer["asset_id"], offer["requested"]),
        (1, 0, None, offer["change"]),
    ]
    spend_ids = set(_spend_ids(data["block_spends"]))
    assert offer["maker_coin"]["id"] in spend_ids
    assert trade["cat_parent_coin_id"] in spend_ids  # the CAT settlement coin
    offered = [c for c in trade["coins"] if c["amount"] == offer["offered"]]
    assert len(offered) == 1 and offered[0]["id"] in spend_ids  # the XCH settlement coin
    addition_ids = {module.coin_json(a)["id"] for a in data["additions"]}
    assert {c["id"] for c in trade["coins"]} <= addition_ids


def test_sweep_outcome_treats_a_failed_read_of_a_new_coin_as_an_error(monkeypatch):
    """A coinset failure while reading the sweep's new coins must not look like
    'spent elsewhere' (which tells the user the proceeds are gone)."""
    module = _load_script()
    spent = {"0x" + "11" * 32: {"spent": True}}

    def record(coin_id, optional=False):
        return spent[coin_id]

    def failing(coin_id):
        raise RuntimeError("coinset error: connection refused")

    monkeypatch.setattr(module.coinset, "get_coin_record", record)
    monkeypatch.setattr(module.coinset, "get_coin_record_or_missing", failing)
    with pytest.raises(SystemExit) as exc:
        module.sweep_outcome(list(spent), [{"id": "0x" + "22" * 32}])
    assert "could not read the sweep's new coins" in str(exc.value)
    assert "nothing pushed" in str(exc.value)


def test_get_coin_record_or_missing_tells_missing_from_failure(monkeypatch):
    import coinset as cs

    replies = {}
    monkeypatch.setattr(cs, "call", lambda command, *args, optional=False: replies[args[0]])
    cid = "0x" + "33" * 32
    replies[cid] = {"success": True, "coin_record": {"spent": False}}
    assert cs.get_coin_record_or_missing(cid) == {"spent": False}
    replies[cid] = {"success": False, "error": f"Coin record {cid} not found",
                    "structuredError": {"code": "COIN_RECORD_NOT_FOUND"}}
    assert cs.get_coin_record_or_missing(cid) is None
    replies[cid] = {"success": False, "error": "internal error"}
    with pytest.raises(RuntimeError):
        cs.get_coin_record_or_missing(cid)
