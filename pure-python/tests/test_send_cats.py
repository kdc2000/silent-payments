"""Offline tests of sending across assets (Extension to CATs).

send_payment.build_send builds one transaction whose coins (XCH, CATs and
revocable CATs) form one spend group: one ASSERT_CONCURRENT_SPEND cycle, one
key sum, one k counter per scan key across assets. Each output is created
by a coin of its asset: CREATE_COIN(p, amount) with no memo for XCH, and
CREATE_COIN(p, amount, (p)) for a CAT, which the layers wrap to wrap(W, p)
("Outputs in CATs", "Changes to the Procedures": SendSilentPayment).

The built spends are run offline (groups.children) and scanned with
scanner.scan_block; check.check_bundle is the local pre-send check. Nothing
here imports chia-blockchain; the simulator tests are in tests/sim.
"""

import sys
from unittest.mock import patch

import pytest
from chia_rs import Coin, PrivateKey, Program

import scanner
import send_payment
from groups import children
from layers import (
    Wrapper,
    cat_puzzle_hash,
    eligible_spend,
    int_atom,
    list_items,
    node_program,
    revocation_puzzle_hash,
    root_node,
    wrap_puzzle_hash,
)
from shared import (
    TESTNET11_GENESIS,
    build_label_map,
    calculate_synthetic_public_key,
    derive_onetime_sk_full,
    generate_label,
    generate_labeled_spend_pk,
    puzzle_hash_for_pk,
)
from tests.common import (
    RECIPIENT_B_SCAN_SK, RECIPIENT_B_SPEND_SK, TEST_MNEMONIC, conditions_puzzle_spend, mock_coinset,
)
from tests.test_required_behaviors import (
    SCAN_SK,
    SPEND_PK,
    SPEND_SK,
    WALLET_SKS,
    _MNEMONIC_SCAN_SK,
    _MNEMONIC_SPEND_SK,
    sender_coin,
)

ASSET = bytes([0x10]) * 32
ASSET_B = bytes([0x20]) * 32
HIDDEN = bytes([7]) * 32
CAT = Wrapper(ASSET)
CAT_B = Wrapper(ASSET_B)
RCAT = Wrapper(ASSET, HIDDEN)

SCAN_PK = SCAN_SK.get_g1()
B_SCAN_PK = RECIPIENT_B_SCAN_SK.get_g1()
B_SPEND_PK = RECIPIENT_B_SPEND_SK.get_g1()
CHANGE_PH = puzzle_hash_for_pk(WALLET_SKS[0].get_g1())


def xch_coin(index: int, tag: int, amount: int = 5_000):
    return send_payment.OwnedCoin(sender_coin(index, tag, amount), WALLET_SKS[index])


def cat_coin(index: int, wrapper: Wrapper, tag: int, amount: int = 2_000):
    """A CAT coin of wallet key `index` with a lineage proof of fixed bytes,
    whose parent coin ID is the one the lineage proof names."""
    lineage = send_payment.LineageProof(bytes([tag]) * 32, bytes([tag ^ 0xFF]) * 32, 9_999)
    parent = Coin(
        lineage.parent_parent_id,
        cat_puzzle_hash(wrapper.asset_id, lineage.parent_inner_puzzle_hash),
        lineage.parent_amount,
    ).name()
    coin = Coin(parent, wrapper.wrap(puzzle_hash_for_pk(WALLET_SKS[index].get_g1())), amount)
    return send_payment.OwnedCoin(coin, WALLET_SKS[index], wrapper, lineage)


def payment(amount: int, wrapper: Wrapper | None = None, recipient=(SCAN_PK, SPEND_PK)):
    return send_payment.Payment(recipient[0], recipient[1], amount, wrapper)


def to_py(node):
    """A CLVM tree as nested Python lists of bytes."""
    if node.pair is None:
        return bytes(node.atom)
    return [to_py(item) for item in list_items(node)]


def delegated_conditions(coin_spend) -> list:
    """The conditions of the delegated puzzle that the coin's standard puzzle runs."""
    solution = list_items(root_node(coin_spend.solution))
    match = eligible_spend(coin_spend)
    assert match is not None
    _, wrapper = match
    if wrapper is None:
        p2_solution = solution                                   # (() delegated ())
    elif wrapper.hidden_puzzle_hash is None:
        p2_solution = list_items(solution[0])                    # CAT: (inner_solution ...)
    else:
        p2_solution = list_items(list_items(solution[0])[2])     # (() revealed p2_solution)
    _, output = node_program(p2_solution[1]).run_rust(11_000_000_000, 0, Program.to(0))
    return [to_py(c) for c in list_items(output)]


def spend_of(bundle, owned):
    (coin_spend,) = [cs for cs in bundle.coin_spends if bytes(cs.coin.name()) == owned.coin_id]
    return coin_spend


def additions_of(bundle) -> list[Coin]:
    return [coin for cs in bundle.coin_spends for coin in children(cs)]


def assert_checked(bundle):
    from check import check_bundle

    problems, fee = check_bundle(bundle, TESTNET11_GENESIS)
    assert problems == []
    return fee


# =====================================================================
# One group over XCH and a CAT
# =====================================================================

def test_mixed_group_pays_a_cat_and_xch_output_with_one_k_sequence():
    xch, cat = xch_coin(0, 0xE1), cat_coin(1, CAT, 0xE2)
    bundle, outputs = send_payment.build_send(
        [xch, cat], [payment(300, CAT), payment(1000)], CHANGE_PH, agg_sig_data=TESTNET11_GENESIS
    )
    assert [o["k"] for o in outputs] == [0, 1]
    p0, p1 = outputs[0]["puzzle_hash"], outputs[1]["puzzle_hash"]
    assert outputs[0]["wrapper"] == CAT and outputs[1]["wrapper"] is None
    assert outputs[0]["wrapped_puzzle_hash"] == CAT.wrap(p0)
    assert outputs[1]["wrapped_puzzle_hash"] == p1

    cat_conditions = delegated_conditions(spend_of(bundle, cat))
    xch_conditions = delegated_conditions(spend_of(bundle, xch))
    assert [b"\x33", p0, int_atom(300), [p0]] in cat_conditions        # CAT output with its hint
    assert [b"\x33", p1, int_atom(1000)] in xch_conditions             # XCH output, no memo
    assert not any(c[0] == b"\x33" and c[1] == p1 for c in cat_conditions)
    # one cycle: every coin asserts the concurrent spend of the previous one
    assert [b"\x40", cat.coin_id] in xch_conditions
    assert [b"\x40", xch.coin_id] in cat_conditions

    # the coins created
    created = additions_of(bundle)
    assert Coin(cat.coin.name(), CAT.wrap(p0), 300) in created
    assert Coin(xch.coin.name(), p1, 1000) in created
    assert assert_checked(bundle) == 0


def test_mixed_group_outputs_are_found_by_the_scanner_under_their_wrappers():
    xch, cat = xch_coin(0, 0xE3), cat_coin(1, CAT, 0xE4)
    bundle, outputs = send_payment.build_send(
        [xch, cat], [payment(300, CAT), payment(1000)], CHANGE_PH, agg_sig_data=TESTNET11_GENESIS
    )
    spends = list(bundle.coin_spends)
    groups = scanner.spend_groups(spends)
    assert [sorted(g.coin_ids) for g in groups if len(g.members) == 2] == [sorted([xch.coin_id, cat.coin_id])]

    detected = scanner.scan_block(SCAN_SK, SPEND_PK, spends, additions_of(bundle))
    assert [(d["k"], d["wrapper"], d["coin"].amount) for d in detected] == [(0, CAT, 300), (1, None, 1000)]
    assert all(sorted(d["group_coin_ids"]) == sorted([xch.coin_id, cat.coin_id]) for d in detected)
    assert [d["puzzle_hash"] for d in detected] == [o["puzzle_hash"] for o in outputs]
    assert not any(isinstance(v, PrivateKey) for d in detected for v in d.values())


def test_a_single_cat_coin_is_a_single_input_group_whose_output_is_found():
    cat = cat_coin(2, CAT, 0xE5)
    bundle, (output,) = send_payment.build_send(
        [cat], [payment(700, CAT)], CHANGE_PH, agg_sig_data=TESTNET11_GENESIS
    )
    spends = list(bundle.coin_spends)
    assert [g.coin_ids for g in scanner.spend_groups(spends)] == [[cat.coin_id]]
    (d,) = scanner.scan_block(SCAN_SK, SPEND_PK, spends, additions_of(bundle))
    assert (d["k"], d["wrapper"], d["coin"].amount) == (0, CAT, 700)
    assert d["coin"].puzzle_hash == CAT.wrap(output["puzzle_hash"])
    assert d["group_coin_ids"] == [cat.coin_id]
    # the CAT change goes back to the change puzzle hash, wrapped
    assert Coin(cat.coin.name(), CAT.wrap(CHANGE_PH), 1_300) in additions_of(bundle)
    assert_checked(bundle)


def test_a_revocable_cat_keeps_the_revocation_layer_on_its_output():
    rcat, xch = cat_coin(3, RCAT, 0xE6), xch_coin(0, 0xE7)
    bundle, outputs = send_payment.build_send(
        [rcat, xch], [payment(400, RCAT), payment(100)], CHANGE_PH, fee=50, agg_sig_data=TESTNET11_GENESIS
    )
    p0 = outputs[0]["puzzle_hash"]
    assert outputs[0]["wrapped_puzzle_hash"] == RCAT.wrap(p0)
    assert RCAT.wrap(p0) == cat_puzzle_hash(ASSET, revocation_puzzle_hash(HIDDEN, p0))
    assert Coin(rcat.coin.name(), RCAT.wrap(p0), 400) in additions_of(bundle)

    synthetic_pk = calculate_synthetic_public_key(WALLET_SKS[3].get_g1())
    assert eligible_spend(spend_of(bundle, rcat)) == (synthetic_pk, RCAT)

    detected = scanner.scan_block(SCAN_SK, SPEND_PK, list(bundle.coin_spends), additions_of(bundle))
    assert [(d["k"], d["wrapper"]) for d in detected] == [(0, RCAT), (1, None)]
    assert assert_checked(bundle) == 50


def test_two_recipients_one_labeled_in_two_assets_are_all_found():
    """Recipient A unlabeled in two assets and recipient B at its labeled
    address (m = 1) in XCH, from one group of an XCH coin and two CAT coins."""
    label_scalar, label_pk = generate_label(RECIPIENT_B_SCAN_SK, 1)
    b_labeled = (B_SCAN_PK, generate_labeled_spend_pk(B_SPEND_PK, label_pk))
    coins = [xch_coin(0, 0xE8), cat_coin(1, CAT, 0xE9), cat_coin(2, CAT_B, 0xEA)]
    payments = [payment(100, CAT), payment(200, None, b_labeled), payment(300, CAT_B), payment(400)]
    bundle, outputs = send_payment.build_send(coins, payments, CHANGE_PH, agg_sig_data=TESTNET11_GENESIS)
    assert [o["k"] for o in outputs] == [0, 0, 1, 2]  # one k sequence per scan key, across assets
    assert_checked(bundle)

    spends, additions = list(bundle.coin_spends), additions_of(bundle)
    found_a = scanner.scan_block(SCAN_SK, SPEND_PK, spends, additions)
    assert [(d["k"], d["wrapper"], d["coin"].amount, d["label"]) for d in found_a] == [
        (0, CAT, 100, None), (1, CAT_B, 300, None), (2, None, 400, None),
    ]
    labels = build_label_map(RECIPIENT_B_SCAN_SK, [1])
    (found_b,) = scanner.scan_block(RECIPIENT_B_SCAN_SK, B_SPEND_PK, spends, additions, labels)
    assert (found_b["k"], found_b["wrapper"], found_b["coin"].amount, found_b["label"]) == (0, None, 200, 1)
    onetime_sk = derive_onetime_sk_full(RECIPIENT_B_SPEND_SK, found_b["spend_tweak"])
    assert puzzle_hash_for_pk(onetime_sk.get_g1()) == outputs[1]["puzzle_hash"]


# =====================================================================
# Failures
# =====================================================================

def test_build_send_rejects_an_empty_group():
    with pytest.raises(ValueError, match="a spend group has at least one coin"):
        send_payment.build_send([], [payment(1)], CHANGE_PH, agg_sig_data=TESTNET11_GENESIS)


def test_build_send_rejects_a_payment_in_an_asset_the_group_does_not_hold():
    with pytest.raises(ValueError, match="an output must be created by a coin of the same asset in the spend group"):
        send_payment.build_send(
            [xch_coin(0, 0xEB)], [payment(1, CAT)], CHANGE_PH, agg_sig_data=TESTNET11_GENESIS
        )
    with pytest.raises(ValueError, match="an output must be created by a coin of the same asset in the spend group"):
        send_payment.build_send(
            [cat_coin(1, CAT, 0xEC)], [payment(1, RCAT)], CHANGE_PH, agg_sig_data=TESTNET11_GENESIS
        )


def test_build_send_rejects_a_fee_without_an_xch_coin():
    with pytest.raises(ValueError, match="a fee needs an XCH coin in the group"):
        send_payment.build_send(
            [cat_coin(1, CAT, 0xED)], [payment(1, CAT)], CHANGE_PH, fee=1, agg_sig_data=TESTNET11_GENESIS
        )


def test_build_send_rejects_a_coin_that_is_not_of_its_key_and_wrapper():
    owned = cat_coin(1, CAT, 0xEE)
    wrong = send_payment.OwnedCoin(owned.coin, WALLET_SKS[2], CAT, owned.lineage)
    with pytest.raises(ValueError, match="not a standard-puzzle coin"):
        send_payment.build_send([wrong], [payment(1, CAT)], CHANGE_PH, agg_sig_data=TESTNET11_GENESIS)


def test_owned_from_detection_derives_the_one_time_key_and_lineage():
    """The recipient spends a detected CAT output with owned_from_detection
    and spend_owned_coins: the one-time key is (b_spend + spend_tweak) mod r."""
    cat = cat_coin(1, CAT, 0xEF)
    bundle, _ = send_payment.build_send([cat], [payment(600, CAT)], CHANGE_PH, agg_sig_data=TESTNET11_GENESIS)
    spends = list(bundle.coin_spends)
    (d,) = scanner.scan_block(SCAN_SK, SPEND_PK, spends, additions_of(bundle))

    owned = send_payment.owned_from_detection(d, spends, SPEND_SK)
    assert owned.wrapper == CAT and owned.coin == d["coin"]
    assert owned.wallet_sk.get_g1() == d["onetime_pk"]
    assert owned.lineage == send_payment.lineage_for_child(spend_of(bundle, cat))
    respend = send_payment.spend_owned_coins(
        [owned], {owned.coin_id: [[51, CHANGE_PH, 600, [CHANGE_PH]]]}, TESTNET11_GENESIS
    )
    assert additions_of(respend) == [Coin(owned.coin.name(), CAT.wrap(CHANGE_PH), 600)]
    assert_checked(respend)


def test_owned_from_detection_without_the_parent_spend_raises_value_error():
    """A CAT detection with coin_spends that are not the creating block's is
    a ValueError naming the parent, not a bare StopIteration (which map() or
    a generator would swallow, silently dropping the coin)."""
    cat = cat_coin(1, CAT, 0xF0)
    bundle, _ = send_payment.build_send([cat], [payment(600, CAT)], CHANGE_PH, agg_sig_data=TESTNET11_GENESIS)
    (d,) = scanner.scan_block(SCAN_SK, SPEND_PK, list(bundle.coin_spends), additions_of(bundle))

    parent = bytes(d["coin"].parent_coin_info).hex()
    with pytest.raises(ValueError, match=f"the spend of parent {parent} is not in coin_spends"):
        send_payment.owned_from_detection(d, [], SPEND_SK)
    with pytest.raises(ValueError):
        list(map(lambda det: send_payment.owned_from_detection(det, [], SPEND_SK), [d]))


# =====================================================================
# The scripts report a CAT detection
# =====================================================================

def _cat_paid_block():
    """Block 77: a CAT coin pays the recipient whose keys are derived from TEST_MNEMONIC."""
    cat = cat_coin(1, CAT, 0xF1)
    recipient = (_MNEMONIC_SCAN_SK.get_g1(), _MNEMONIC_SPEND_SK.get_g1())
    bundle, (output,) = send_payment.build_send(
        [cat], [payment(800, CAT, recipient)], CHANGE_PH, agg_sig_data=TESTNET11_GENESIS
    )
    coin = Coin(cat.coin.name(), CAT.wrap(output["puzzle_hash"]), 800)
    return {77: list(bundle.coin_spends)}, coin


def test_scan_coin_reports_the_asset_of_a_cat_output(monkeypatch, capsys):
    import scan_coin
    blocks, coin = _cat_paid_block()
    monkeypatch.setattr(sys, "argv", ["scan_coin.py", coin.name().hex()] + TEST_MNEMONIC.split())
    with patch("scanner.subprocess.run", side_effect=mock_coinset(blocks)):
        scan_coin.main()
    out = capsys.readouterr().out
    assert "MATCH! This coin belongs to you." in out
    assert f"Asset:                 {ASSET.hex()}\n" in out


def test_scanner_cli_reports_a_cat_output_as_a_cat(monkeypatch, capsys):
    """The block-range scanner names the asset, gives the amount in CAT units
    and prints the coin's own (wrapped) puzzle hash, never the bare one-time
    puzzle hash as if it were an XCH address."""
    import scanner
    from shared import puzzle_hash_to_address
    blocks, coin = _cat_paid_block()
    monkeypatch.setattr(sys, "argv", ["scanner.py", "-s", "77", "-e", "77"] + TEST_MNEMONIC.split())
    with patch("scanner.subprocess.run", side_effect=mock_coinset(blocks)):
        scanner.main()
    out = capsys.readouterr().out
    assert f"  Coin ID:      {coin.name().hex()}\n" in out
    assert f"  Asset:        {ASSET.hex()}\n" in out
    assert "  Amount:       800 CAT mojos\n" in out
    assert f"  Puzzle hash:  {coin.puzzle_hash.hex()}\n" in out
    assert "  Address:" not in out
    (inner,) = [line for line in out.splitlines() if line.startswith("  Inner address: ")]
    assert inner.split()[-1] != puzzle_hash_to_address(coin.puzzle_hash)


@pytest.mark.parametrize("response", [{"success": False}, {"success": True, "coin_solution": {}}],
                         ids=["not_found", "no_puzzle_reveal"])
def test_process_block_raises_when_a_spend_is_unavailable(response):
    """A removal whose spend cannot be fetched is never skipped: skipping the
    CAT spend would drop the block's wrapper and miss its CAT output while
    reporting "found 0"."""
    import json
    from unittest.mock import MagicMock

    blocks, _ = _cat_paid_block()
    (cat_spend,) = blocks[77]
    missing = cat_spend.coin.name().hex()
    serve = mock_coinset(blocks)

    def run(cmd, **kwargs):
        if "get_puzzle_and_solution" in cmd and cmd[-1].removeprefix("0x") == missing:
            return MagicMock(returncode=0, stdout=json.dumps(response), stderr="")
        return serve(cmd, **kwargs)

    with patch("scanner.subprocess.run", side_effect=run):
        with pytest.raises(RuntimeError, match=f"block 77: the spend of {missing} is unavailable"):
            scanner.process_block(77, _MNEMONIC_SCAN_SK, _MNEMONIC_SPEND_SK.get_g1())


def test_scanner_cli_keeps_the_detections_before_an_unavailable_spend(monkeypatch, capsys):
    """A block that cannot be scanned stops a range scan, but the detections
    of the blocks before it are still printed, with the block to resume from,
    and the exit status is non-zero."""
    import json
    from unittest.mock import MagicMock

    blocks, coin = _cat_paid_block()
    other = conditions_puzzle_spend(b"\xcd" * 32, 10, [])
    blocks[78] = [other]
    missing = other.coin.name().hex()
    serve = mock_coinset(blocks)

    def run(cmd, **kwargs):
        if "get_puzzle_and_solution" in cmd and cmd[-1].removeprefix("0x") == missing:
            return MagicMock(returncode=1, stdout="", stderr="503 Service Unavailable")
        return serve(cmd, **kwargs)

    monkeypatch.setattr(sys, "argv", ["scanner.py", "-s", "77", "-e", "78"] + TEST_MNEMONIC.split())
    with patch("scanner.subprocess.run", side_effect=run):
        with pytest.raises(SystemExit) as exc:
            scanner.main()
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert f"  Coin ID:      {coin.name().hex()}\n" in captured.out
    assert "Found 1 silent payment(s) before block 78:" in captured.err
    assert f"block 78: the spend of {missing} is unavailable" in captured.err
    assert "resume with -s 78." in captured.err


def test_spend_coin_refuses_a_cat_output(monkeypatch, capsys):
    import spend_coin
    blocks, coin = _cat_paid_block()
    pushed = []
    monkeypatch.setattr(sys, "argv", ["spend_coin.py", coin.name().hex()] + TEST_MNEMONIC.split())
    with patch("scanner.subprocess.run", side_effect=mock_coinset(blocks, pushed)):
        with pytest.raises(SystemExit) as exc:
            spend_coin.main()
    assert exc.value.code == 1
    out = capsys.readouterr().out
    assert f"This coin is a CAT output (asset {ASSET.hex()})." in out
    assert "send_payment.owned_from_detection and send_payment.spend_owned_coins" in out
    assert "Building spend" not in out
    assert pushed == []


# =====================================================================
# check_bundle reports a malformed condition instead of raising
# =====================================================================

@pytest.mark.parametrize("condition, problem, fee", [
    ([50, [1], b"message"], "malformed AGG_SIG condition", 10),
    ([49, b"\x01" * 48, [1]], "malformed AGG_SIG condition", 10),
    ([50, b"\x01" * 48, b"message"], "AGG_SIG key is not a G1 point", 10),
    ([50, b"\x80" * 47, b"message"], "AGG_SIG key is not a G1 point", 10),
    ([52, [1]], "malformed RESERVE_FEE condition", 10),
    ([60, [1]], "malformed announcement condition", 10),
    ([62, [1]], "malformed announcement condition", 10),
    # consensus rejects these four; the 5 mojos of the first are not counted as fee
    ([51, b"\x01" * 31, 5], "malformed CREATE_COIN condition", 5),
    ([51, b"\x01" * 32, [1]], "malformed CREATE_COIN condition", 10),
    ([51, b"\x01" * 32, -5], "malformed CREATE_COIN condition", 10),
    ([50, b"\xab" * 48], "malformed AGG_SIG condition", 10),
], ids=["agg_sig_me_pair_key", "agg_sig_unsafe_pair_message", "non_point_key", "short_key",
        "reserve_fee_pair", "coin_announcement_pair", "puzzle_announcement_pair",
        "create_coin_short_puzzle_hash", "create_coin_pair_amount", "create_coin_negative_amount",
        "agg_sig_me_one_argument"])
def test_check_bundle_reports_a_malformed_condition(condition, problem, fee):
    from chia_rs import G2Element, SpendBundle
    from check import check_bundle

    spend = conditions_puzzle_spend(b"\xab" * 32, 10, [condition])
    problems, got_fee = check_bundle(SpendBundle([spend], G2Element()), TESTNET11_GENESIS)
    assert f"{bytes(spend.coin.name()).hex()[:12]}: {problem}" in problems
    assert got_fee == fee


# =====================================================================
# The CLVM integer encoding matches chia_rs
# =====================================================================

_INT_VALUES = sorted(
    {v for n in (8, 16, 24, 32, 64) for v in (2**(n - 1) - 1, 2**(n - 1), -2**(n - 1), -2**(n - 1) - 1)}
    | set(range(-300, 301)) | {-113, 2**64, -2**64}
)


def test_int_atom_and_sexp_match_chia_rs():
    """int_atom is minimal, including the negative powers of two (-128 is 80,
    not ff80), so layers.sexp gives chia_rs's serialization and tree hash."""
    from layers import sexp

    for value in _INT_VALUES:
        expected = Program.to(value)
        assert bytes(sexp(value)) == bytes(expected), value
        assert sexp(value).get_tree_hash() == expected.get_tree_hash(), value
        assert bytes(Program.to(int_atom(value))) == bytes(expected), value
