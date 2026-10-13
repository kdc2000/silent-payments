"""Silent payments in CATs through the adapter (CHIP-0057 "Extension to CATs").

OFFLINE, against the SDK's in-process ``Simulator`` (real CLVM execution and
real AGG_SIG_ME signature validation; no chain, no ``coinset`` process):

* a CAT detection cannot reach the XCH-only spend builder:
  ``sdk_adapter.build_spend_to_address`` raises ``ValueError`` for a detection
  that carries a wrapper, and ``spend_coin.py`` refuses a CAT output before it
  derives any key (``spend_coin.refuse_cat_output``);
* CAT coins as send inputs (``sdk_adapter.cat_from_parent_spend`` and
  ``build_silent_payment_send(..., asset_id=...)``), alone or with XCH coins in
  one spend group, detected again through the adapter with their wrapper.

The CAT itself is issued with the SDK in the test (issuance is not part of the
adapter). The scripts' ``main()`` run with ``coinset.subprocess.run`` answered
from the simulator (``tests.test_recipient_flow._coinset_backed_by``).
"""

import json
from unittest import mock

import pytest

import chia_wallet_sdk as sdk

import sdk_adapter
import shared
import spend_coin
from tests.test_recipient_flow import RECIPIENT, SENDER, _is_spent, _run_main


# --------------------------------------------------------------------------
# helpers: a sender wallet, a CAT issued to it, a CAT silent payment
# --------------------------------------------------------------------------

def _wallet(index: int = 0):
    """(wallet_pk, wallet_sk, synthetic_sk, puzzle_hash) of the sender's wallet index."""
    wallet_pk, wallet_sk, synthetic_sk = sdk_adapter.wallet_keys(SENDER, index)
    return wallet_pk, wallet_sk, synthetic_sk, sdk_adapter.wallet_puzzle_hash(SENDER, index)


def _standard_spend_pending(clvm, finished, wallet_pk):
    for pending in finished.pending_spends():
        finished.insert(
            pending.coin().coin_id(),
            clvm.standard_spend(
                wallet_pk.derive_synthetic(), clvm.delegated_spend(pending.conditions())
            ),
        )
    return finished.spend()


def issue_cat(sim, amount: int, index: int = 0):
    """Issue a CAT of ``amount`` to the sender's wallet ``index`` (SDK, in the test).

    Returns the SDK ``Cat`` of the issued coin; its inner puzzle hash is the
    wallet's standard puzzle hash.
    """
    wallet_pk, _wallet_sk, synthetic_sk, puzzle_hash = _wallet(index)
    xch = sim.new_coin(puzzle_hash, amount)
    clvm = sdk.Clvm()
    spends = sdk.Spends(clvm, puzzle_hash)
    spends.add_xch(xch)
    deltas = spends.apply([sdk.Action.single_issue_cat(None, amount)])
    outputs = _standard_spend_pending(clvm, spends.prepare(deltas, None), wallet_pk)
    sim.spend_coins(clvm.coin_spends(), [synthetic_sk])
    (cat,) = outputs.cat(outputs.cats()[0])
    assert bytes(cat.info.p2_puzzle_hash) == puzzle_hash
    return cat


def sdk_cat_payment(sim, cat, address: str, amount: int, index: int = 0) -> int:
    """Pay ``amount`` of ``cat`` to a silent payment address with the SDK directly.

    The CAT coin alone is the spend group; the change is a standard CAT of the
    sender. Returns the height of the block that holds the payment.
    """
    wallet_pk, wallet_sk, synthetic_sk, puzzle_hash = _wallet(index)
    clvm = sdk.Clvm()
    spends = sdk.Spends(clvm, puzzle_hash)
    spends.add_cat(cat)
    spends.with_silent_payment_keys(
        [sdk.SilentPaymentRegisteredKey(puzzle_hash, wallet_pk)],
        [sdk.SilentPaymentRegisteredSecretKey(puzzle_hash, wallet_sk)],
    )
    deltas = spends.apply([
        sdk.Action.silent_payment_send_asset(
            sdk.Id.existing(cat.info.asset_id), sdk.SilentPaymentAddress.decode(address), amount
        )
    ])
    _standard_spend_pending(clvm, spends.prepare(deltas, sdk.Relation.AssertConcurrent), wallet_pk)
    height = sim.height()
    sim.spend_coins(clvm.coin_spends(), [synthetic_sk])
    return height


def _recipient():
    keys = sdk_adapter.keys_from_mnemonic(RECIPIENT)
    return keys, sdk_adapter.encode_silent_payment_address(keys)


def _block_detections(sim, keys, height):
    tweak_data = sdk_adapter.tweak_data_from_block_spends(
        sim.block_spends(height), sim.block_outputs(height)
    )
    return sdk_adapter.scan_from_tweaks(
        keys.scan_sk(), keys.spend_pk(), tweak_data, sdk_adapter.label_registry(keys.scan_sk(), [])
    )


def _cat_paid(sim, amount=600, issued=1_000):
    """A CAT silent payment to RECIPIENT in ``sim``: (keys, cat, detection)."""
    keys, address = _recipient()
    cat = issue_cat(sim, issued)
    height = sdk_cat_payment(sim, cat, address, amount)
    (detection,) = _block_detections(sim, keys, height)
    assert detection.wrapper is not None
    return keys, cat, detection


# --------------------------------------------------------------------------
# a CAT detection never reaches the XCH spend builder
# --------------------------------------------------------------------------

def test_build_spend_to_address_refuses_a_cat_detection():
    """The XCH-only spend builder raises for a detection with a wrapper, naming the
    asset, before it builds anything."""
    sim = sdk.Simulator()
    keys, cat, detection = _cat_paid(sim)
    onetime_sk = sdk_adapter.derive_onetime_sk(keys.spend_sk(), detection.tweak)
    dest_ph = sdk_adapter.wallet_puzzle_hash(RECIPIENT, 0)
    asset_hex = bytes(cat.info.asset_id).hex()
    with pytest.raises(ValueError, match=asset_hex):
        sdk_adapter.build_spend_to_address(onetime_sk, detection, dest_ph, detection.amount)


def test_refuse_cat_output():
    """spend_coin.refuse_cat_output lets an XCH record through and exits 1 on a CAT
    record, printing its asset."""
    asset = "a031232e72df4aa270c253a530b9b0d782d46ac7b5dad63c2aa37690bbb37f6d"
    assert spend_coin.refuse_cat_output({"wrapper": None}) is None
    with pytest.raises(SystemExit) as exc:
        spend_coin.refuse_cat_output({"wrapper": {"asset_id": asset, "hidden_puzzle_hash": None}})
    assert exc.value.code == 1


def test_spend_coin_script_refuses_a_cat_output(capsys):
    """spend_coin.py detects a CAT output, reports its asset and exits 1 before it
    derives a key or builds a spend; nothing is pushed and the coin stays unspent."""
    sim = sdk.Simulator()
    _keys, cat, detection = _cat_paid(sim)
    coin_id = bytes(detection.coin_id).hex()

    pushed = []
    with mock.patch.object(
        sdk_adapter, "derive_onetime_sk", side_effect=AssertionError("key derived")
    ), pytest.raises(SystemExit) as exc:
        _run_main(spend_coin, [coin_id, *RECIPIENT.split()], sim, pushed)
    assert exc.value.code == 1
    out = capsys.readouterr().out
    assert "CAT " + bytes(cat.info.asset_id).hex() in out
    assert "not implemented" in out
    assert "Building spend" not in out
    assert pushed == []
    assert not _is_spent(sim, coin_id)


# --------------------------------------------------------------------------
# CAT coins as send inputs through the adapter
# --------------------------------------------------------------------------

def _cat_input(sim, cat, index: int = 0) -> dict:
    """An adapter input dict for a CAT coin held at the sender's wallet ``index``.

    The Cat is rebuilt from chain data (its parent's spend in the simulator) with
    ``sdk_adapter.cat_from_parent_spend``, as a wallet reading coinset would.
    """
    wallet_pk, wallet_sk, synthetic_sk, puzzle_hash = _wallet(index)
    parent_spend = sim.coin_spend(cat.coin.parent_coin_info)
    assert parent_spend is not None
    rebuilt = sdk_adapter.cat_from_parent_spend(parent_spend, cat.coin)
    return {
        "cat": rebuilt,
        "puzzle_hash": puzzle_hash,  # the inner (standard) puzzle hash
        "parent_coin_info": cat.coin.parent_coin_info,
        "amount": cat.coin.amount,
        "wallet_pk": wallet_pk,
        "wallet_sk": wallet_sk,
        "synthetic_sk": synthetic_sk,
    }


def _xch_input(sim, amount: int, index: int) -> dict:
    wallet_pk, wallet_sk, synthetic_sk, puzzle_hash = _wallet(index)
    coin = sim.new_coin(puzzle_hash, amount)
    return {
        "parent_coin_info": coin.parent_coin_info,
        "puzzle_hash": puzzle_hash,
        "amount": amount,
        "wallet_pk": wallet_pk,
        "wallet_sk": wallet_sk,
        "synthetic_sk": synthetic_sk,
    }


def _adapter_send(sim, address, inputs, amount, asset_id=None) -> int:
    """Build, sign and farm a payment through the adapter; return its block height."""
    change_ph = sdk_adapter.default_change_puzzle_hash(SENDER)
    coin_spends = sdk_adapter.build_silent_payment_send(
        address, inputs, change_ph, amount, asset_id=asset_id
    )
    bundle = sdk_adapter.build_signed_spend_bundle(
        coin_spends, [inp["synthetic_sk"] for inp in inputs]
    )
    height = sim.height()
    sim.new_transaction(bundle)  # validates the signatures and the CAT layer
    return height


def test_cat_from_parent_spend_returns_the_child():
    """The SDK rebuilds a CAT coin from its parent's spend; a coin that is not a CAT
    child of that spend is refused."""
    sim = sdk.Simulator()
    cat = issue_cat(sim, 1_000)
    parent_spend = sim.coin_spend(cat.coin.parent_coin_info)

    rebuilt = sdk_adapter.cat_from_parent_spend(parent_spend, cat.coin)
    assert bytes(rebuilt.coin.coin_id()) == bytes(cat.coin.coin_id())
    assert bytes(rebuilt.info.asset_id) == bytes(cat.info.asset_id)
    assert bytes(rebuilt.info.p2_puzzle_hash) == bytes(cat.info.p2_puzzle_hash)
    assert rebuilt.info.hidden_puzzle_hash is None
    assert rebuilt.lineage_proof is not None

    # A coinset-style record of the coin works as well as an SDK Coin.
    record = {"coin": {
        "parent_coin_info": "0x" + bytes(cat.coin.parent_coin_info).hex(),
        "puzzle_hash": "0x" + bytes(cat.coin.puzzle_hash).hex(),
        "amount": cat.coin.amount,
    }}
    assert bytes(sdk_adapter.cat_from_parent_spend(parent_spend, record).coin.coin_id()) == bytes(
        cat.coin.coin_id()
    )

    # A coin that is not a child of that spend.
    stranger = sdk.Coin(cat.coin.parent_coin_info, cat.coin.puzzle_hash, cat.coin.amount + 1)
    with pytest.raises(ValueError, match="not a CAT child"):
        sdk_adapter.cat_from_parent_spend(parent_spend, stranger)

    # A parent that is not a CAT spend (a plain XCH spend).
    xch = _xch_input(sim, 50, 2)
    clvm = sdk.Clvm()
    wallet_pk, _wsk, synthetic_sk, puzzle_hash = _wallet(2)
    coin = sdk.Coin(xch["parent_coin_info"], puzzle_hash, 50)
    clvm.spend_coin(coin, clvm.standard_spend(
        wallet_pk.derive_synthetic(), clvm.delegated_spend([clvm.create_coin(puzzle_hash, 50, None)])
    ))
    sim.spend_coins(clvm.coin_spends(), [synthetic_sk])
    child = sdk.Coin(coin.coin_id(), puzzle_hash, 50)
    with pytest.raises(ValueError, match="not a CAT child"):
        sdk_adapter.cat_from_parent_spend(sim.coin_spend(coin.coin_id()), child)


def test_cat_payment_through_the_adapter_is_detected():
    """A CAT coin given to build_silent_payment_send with asset_id pays the
    recipient in that CAT: the signed bundle is accepted by the simulator, the CAT
    change goes back to the sender's standard CAT, and the adapter's scan reports
    the payment with the CAT's wrapper; its tweak opens the coin."""
    sim = sdk.Simulator()
    keys, address = _recipient()
    cat = issue_cat(sim, 1_000)
    asset_id = bytes(cat.info.asset_id)

    height = _adapter_send(sim, address, [_cat_input(sim, cat)], 600, asset_id=asset_id)

    (record,) = sdk_adapter.detections_to_records(_block_detections(sim, keys, height), height)
    assert record["wrapper"] == {"asset_id": asset_id.hex(), "hidden_puzzle_hash": None}
    assert (record["amount"], record["k"], record["label"]) == (600, 0, None)
    state = sim.coin_state(bytes.fromhex(record["coin_id"]))
    assert state is not None and state.spent_height is None
    assert bytes(state.coin.puzzle_hash).hex() == record["coin_puzzle_hash"]
    assert record["coin_puzzle_hash"] != record["puzzle_hash"]
    assert bytes(cat.coin.coin_id()).hex() != record["coin_id"]
    assert sim.coin_state(cat.coin.coin_id()).spent_height is not None

    # The tweak and the spend secret key give the key of the one-time puzzle hash.
    onetime_sk = sdk_adapter.derive_onetime_sk(keys.spend_sk(), record["tweak"])
    assert bytes(
        sdk.standard_puzzle_hash(onetime_sk.derive_synthetic().public_key())
    ).hex() == record["puzzle_hash"]
    assert onetime_sk.to_bytes().hex() not in json.dumps(record)

    # The change (400) is a CAT at the sender's standard puzzle hash.
    change_ph = sdk_adapter.default_change_puzzle_hash(SENDER)
    wrapped_change = sdk.SilentPaymentWrapper(asset_id, None).wrap(change_ph)
    assert [c.amount for c in sim.unspent_coins(wrapped_change, False)] == [400]


@pytest.mark.parametrize("with_xch", [False, True], ids=["cat-only", "xch-and-cat"])
def test_recipient_one_time_puzzle_hash_of_a_cat_payment_is_bare(with_xch):
    """``recipient_one_time_puzzle_hash`` reports the BARE one-time puzzle hash of a
    CAT payment the adapter builds: not the wrapped puzzle hash of the coin the CAT
    layer creates, and never the sender's CAT change (at ``wrap(W, change_ph)``),
    for a CAT coin alone and with an XCH coin in the group. The payment is signed,
    farmed and detected, and the hash is the detection's ``puzzle_hash``."""
    sim = sdk.Simulator()
    keys, address = _recipient()
    cat = issue_cat(sim, 1_000)
    asset_id = bytes(cat.info.asset_id)
    wrapper = sdk.SilentPaymentWrapper(asset_id, None)
    change_ph = sdk_adapter.default_change_puzzle_hash(SENDER)
    inputs = [_cat_input(sim, cat)]
    if with_xch:
        inputs.insert(0, _xch_input(sim, 300, index=1))

    coin_spends = sdk_adapter.build_silent_payment_send(
        address, inputs, change_ph, 600, asset_id=asset_id
    )
    reported = sdk_adapter.recipient_one_time_puzzle_hash(coin_spends, change_ph)

    bundle = sdk_adapter.build_signed_spend_bundle(
        coin_spends, [inp["synthetic_sk"] for inp in inputs]
    )
    height = sim.height()
    sim.new_transaction(bundle)
    (record,) = sdk_adapter.detections_to_records(_block_detections(sim, keys, height), height)

    assert reported is not None
    assert bytes(reported).hex() == record["puzzle_hash"]
    assert bytes(reported).hex() != record["coin_puzzle_hash"]
    assert bytes(reported) != bytes(wrapper.wrap(change_ph))
    assert bytes(wrapper.wrap(reported)).hex() == record["coin_puzzle_hash"]


def test_xch_and_cat_inputs_form_one_group_through_the_adapter():
    """An XCH coin and a CAT coin given together pay the CAT as ONE spend group:
    the tweak point over both coins (their ids and key sum) is the one the payment
    is found from, and neither coin alone finds it."""
    sim = sdk.Simulator()
    keys, address = _recipient()
    cat = issue_cat(sim, 1_000, index=0)
    asset_id = bytes(cat.info.asset_id)
    xch_input = _xch_input(sim, 300, index=1)
    cat_input = _cat_input(sim, cat, index=0)
    xch_coin = sdk.Coin(xch_input["parent_coin_info"], xch_input["puzzle_hash"], 300)

    height = _adapter_send(sim, address, [xch_input, cat_input], 600, asset_id=asset_id)

    tweak_data = sdk_adapter.tweak_data_from_block_spends(
        sim.block_spends(height), sim.block_outputs(height)
    )
    detections = sdk_adapter.scan_from_tweaks(
        keys.scan_sk(), keys.spend_pk(), tweak_data, sdk_adapter.label_registry(keys.scan_sk(), [])
    )
    (record,) = sdk_adapter.detections_to_records(detections, height)
    assert record["wrapper"] == {"asset_id": asset_id.hex(), "hidden_puzzle_hash": None}
    assert record["amount"] == 600 and record["k"] == 0

    def tweak_point(coins, inputs):
        return sdk.SilentPayments.compute_tweak_point(
            [c.coin_id() for c in coins],
            sdk_adapter.aggregate_sender_pks([i["synthetic_sk"].public_key() for i in inputs]),
        )

    def found(points):
        data = sdk.TweakData.with_wrappers(points, tweak_data.outputs, tweak_data.wrappers)
        return sdk_adapter.scan_from_tweaks(
            keys.scan_sk(), keys.spend_pk(), data, sdk_adapter.label_registry(keys.scan_sk(), [])
        )

    group = tweak_point([xch_coin, cat.coin], [xch_input, cat_input])
    assert group.to_bytes() in [p.to_bytes() for p in tweak_data.tweak_points]
    assert [bytes(d.coin_id).hex() for d in found([group])] == [record["coin_id"]]
    assert found([tweak_point([xch_coin], [xch_input])]) == []
    assert found([tweak_point([cat.coin], [cat_input])]) == []


def test_payment_in_an_asset_no_input_holds_is_refused():
    """Paying a CAT that no input holds raises ValueError with the SDK's message
    (SilentPaymentAssetNotInGroup)."""
    sim = sdk.Simulator()
    _keys, address = _recipient()
    change_ph = sdk_adapter.default_change_puzzle_hash(SENDER)
    with pytest.raises(ValueError, match="created by a coin of its asset in the spend group"):
        sdk_adapter.build_silent_payment_send(
            address, [_xch_input(sim, 1_000, 0)], change_ph, 600, asset_id=bytes([0x42] * 32)
        )


def test_cat_input_must_carry_its_inner_puzzle_hash():
    """A CAT input whose puzzle_hash is not its inner (standard) puzzle hash is
    refused before the SDK is driven: the keys would be registered under the
    wrong puzzle hash."""
    sim = sdk.Simulator()
    _keys, address = _recipient()
    cat = issue_cat(sim, 1_000)
    cat_input = _cat_input(sim, cat)
    cat_input["puzzle_hash"] = bytes(cat.coin.puzzle_hash)  # the outer (CAT) puzzle hash
    with pytest.raises(ValueError, match="inner puzzle hash"):
        sdk_adapter.build_silent_payment_send(
            address, [cat_input], sdk_adapter.default_change_puzzle_hash(SENDER), 600,
            asset_id=bytes(cat.info.asset_id),
        )
