"""Unit tests for send_payment.py: the coin selection (`select_coins`) and
static guards on the module.

The cyclic ASSERT_CONCURRENT_SPEND binding of a multi-input send is emitted by
the SDK (``sdk_adapter.build_silent_payment_send`` -> ``Relation.AssertConcurrent``)
and is tested where it is built and consumed: tests/test_recipient_flow.py
(``test_multi_input_send_is_bound_detected_and_spent``) and the sender->scanner
round trip in tests/test_scanner.py. send_payment.py used to carry a Python copy
of that topology (``build_coin_spend_conditions``) that no script called; it is
gone.
"""
import pytest

from send_payment import select_coins


def test_imports_no_announcement_symbols():
    """Sender module exposes no announcement-binding helper names."""
    import send_payment
    assert not hasattr(send_payment, "bind_msg")
    assert not hasattr(send_payment, "ann_id")
    # The unused Python copy of the SDK's binding topology is gone too.
    assert not hasattr(send_payment, "build_coin_spend_conditions")


# --------------------------------------------------------------------------
# select_coins: largest first, deterministic, derivation index ignored
# --------------------------------------------------------------------------

def _coin(tag: int, amount: int, index: int = 0) -> dict:
    return {"coin_id": bytes([tag]) * 32, "amount": amount, "derivation_index": index}


def test_select_coins_single_coin_covers():
    """One coin is enough: the largest coin alone is selected."""
    coins = [_coin(1, 300), _coin(2, 1_000), _coin(3, 500)]
    assert select_coins(coins, 800) == [_coin(2, 1_000)]
    assert select_coins(coins, 1_000) == [_coin(2, 1_000)]  # exact cover


def test_select_coins_largest_first_until_covered():
    """Coins are added largest first and selection stops as soon as the total
    covers the need; smaller coins are left alone."""
    coins = [_coin(1, 300), _coin(2, 1_000), _coin(3, 500), _coin(4, 50)]
    assert select_coins(coins, 1_001) == [_coin(2, 1_000), _coin(3, 500)]
    assert select_coins(coins, 1_800) == [_coin(2, 1_000), _coin(3, 500), _coin(1, 300)]
    assert select_coins(coins, 1_850) == [
        _coin(2, 1_000), _coin(3, 500), _coin(1, 300), _coin(4, 50)
    ]


def test_select_coins_is_independent_of_input_order():
    """Equal amounts are ordered by coin ID, so the result does not depend on the
    order the wallet lists its coins in."""
    coins = [_coin(9, 400), _coin(2, 400), _coin(5, 400), _coin(7, 100)]
    expected = [_coin(2, 400), _coin(5, 400)]
    assert select_coins(coins, 800) == expected
    assert select_coins(list(reversed(coins)), 800) == expected


def test_select_coins_ignores_derivation_index():
    """A larger coin at another derivation index is preferred over several
    smaller coins at one index, and a selection may span indices."""
    coins = [_coin(1, 400, index=0), _coin(2, 400, index=0), _coin(3, 700, index=5)]
    assert select_coins(coins, 700) == [_coin(3, 700, index=5)]
    spanning = select_coins(coins, 1_000)
    assert spanning == [_coin(3, 700, index=5), _coin(1, 400, index=0)]
    assert {c["derivation_index"] for c in spanning} == {0, 5}


def test_select_coins_insufficient_funds_and_edge_cases():
    """All coins together not covering the need -> None. A need of 0 selects the
    single largest coin; no coins at all -> None. The input list is not mutated."""
    coins = [_coin(1, 300), _coin(2, 1_000)]
    snapshot = list(coins)
    assert select_coins(coins, 1_301) is None
    assert select_coins(coins, 1_300) == [_coin(2, 1_000), _coin(1, 300)]
    assert select_coins(coins, 0) == [_coin(2, 1_000)]
    assert select_coins([], 0) is None
    assert select_coins([], 1) is None
    assert coins == snapshot


def test_send_payment_has_no_same_index_warning():
    """The sender does not warn that a multi-input payment spanning derivation
    indices might be missed: such a payment is bound by the ASSERT_CONCURRENT_SPEND
    cycle and detected (tests/test_recipient_flow.py::
    test_selected_mixed_index_coins_are_detected_and_spent)."""
    import inspect

    import send_payment
    source = inspect.getsource(send_payment)
    assert "may not detect" not in source
    assert "span multiple derivation indices" not in source
