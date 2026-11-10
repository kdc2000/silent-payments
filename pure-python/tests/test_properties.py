"""Property tests of the reference implementation (randomized, with hypothesis).

Each test draws its inputs at random and compares the implementation with a
small model written here, independently of the code under test:

- send -> scan round trips at the level of the procedures (shared.py) and of
  whole blocks (send_payment.build_send -> scanner.scan_block), over random
  recipient keys, sender key sets of one to four coins, labels (the change
  label 0 included), output counts and orders per scan key, and XCH, CAT and
  revocable CAT outputs;
- what must NOT be found: by other keys, after an output is left out, without
  a wrapper of the block's wrapper list, without a registered label, from a
  different input set;
- addresses: round trip, and rejection of mutated addresses;
- points supplied by another party (tweak points, address keys);
- spend groups: random ASSERT_CONCURRENT_SPEND graphs against strongly
  connected components computed by transitive closure.

Profiles. The default profile ("ci") is small and derandomized, so a run is
repeatable and takes a few seconds. For a deeper, randomized run:

    SP_PROPERTY_PROFILE=deep python -m pytest tests/test_properties.py

Nothing here talks to a node or needs chia-blockchain.
"""

import hashlib
import os
from dataclasses import dataclass

import pytest

hypothesis = pytest.importorskip(
    "hypothesis", reason="the property tests need hypothesis (pip install -r requirements.txt)"
)

from chia_rs import Coin, G1Element, PrivateKey  # noqa: E402
from hypothesis import HealthCheck, assume, given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

import shared  # noqa: E402
from check import check_bundle  # noqa: E402
from groups import block_wrappers, children  # noqa: E402
from layers import Wrapper, cat_puzzle_hash, sort_wrappers, wrap_puzzle_hash  # noqa: E402
from scanner import (  # noqa: E402
    block_tweak_points,
    find_eligible_spends,
    form_spend_groups,
    scan_block,
    scan_block_tweak_points,
    spend_groups,
    tarjan_scc,
)
from send_payment import (  # noqa: E402
    LineageProof,
    OwnedCoin,
    Payment,
    build_send,
    owned_from_detection,
    spend_owned_coins,
)
from shared import (  # noqa: E402
    GROUP_ORDER,
    SP_ADDRESS_MAX_LENGTH,
    TESTNET11_GENESIS,
    aggregate_sender_pks,
    bech32m_encode,
    build_label_map,
    combine_spend_tweak,
    compute_label_scalar,
    compute_tweak_point,
    decode_silent_payment_address,
    derive_onetime_sk_full,
    derive_silent_payment_outputs,
    encode_silent_payment_address,
    generate_label,
    generate_labeled_address,
    generate_labeled_spend_pk,
    master_sk_to_wallet_sk,
    negate_g1,
    parse_g1_point,
    puzzle_hash_for_pk,
    scan_for_silent_payment,
    scan_tweak_point,
)
from tests.common import conditions_puzzle_spend, standard_coin, standard_spend  # noqa: E402

# --- Profiles ---

_COMMON = dict(
    deadline=None,   # one example runs many group operations; no per-example deadline
    database=None,   # no .hypothesis directory in the tree
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large, HealthCheck.filter_too_much],
)
settings.register_profile("ci", max_examples=25, derandomize=True, **_COMMON)
settings.register_profile("deep", max_examples=400, **_COMMON)
settings.load_profile(os.environ.get("SP_PROPERTY_PROFILE", "ci"))

BASE = settings().max_examples


def examples(factor: float):
    """Settings for a test that is cheaper (factor > 1) or dearer (< 1) than the base."""
    return settings(max_examples=max(5, int(BASE * factor)))


# --- Values ---

# The base field of BLS12-381 (y^2 = x^3 + 4), for building points by hand.
FIELD_P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
IDENTITY = bytes(G1Element())

ASSET_A, ASSET_B = bytes([0x10]) * 32, bytes([0x20]) * 32
CAT_A, CAT_B = Wrapper(ASSET_A), Wrapper(ASSET_B)
RCAT_A, RCAT_A2 = Wrapper(ASSET_A, bytes([7]) * 32), Wrapper(ASSET_A, bytes([8]) * 32)
WRAPPER_POOL = [CAT_A, CAT_B, RCAT_A, RCAT_A2]

REGISTERED_LABELS = (1, 2, 3)  # the labels every scanner here registers; 0 is always scanned for

_SENDER_MASTER = PrivateKey.from_seed(bytes([7] * 32))
WALLET_SKS = [master_sk_to_wallet_sk(_SENDER_MASTER, i) for i in range(5)]
OUTSIDER_SK = master_sk_to_wallet_sk(_SENDER_MASTER, 9)
CHANGE_PH = puzzle_hash_for_pk(WALLET_SKS[0].get_g1())


def secret_key(value: int) -> PrivateKey:
    return PrivateKey.from_bytes(value.to_bytes(32, "big"))


def named(name: str, index: int = 0) -> bytes:
    return hashlib.sha256(f"{name}/{index}".encode()).digest()


scalars = st.integers(min_value=1, max_value=GROUP_ORDER - 1)
hash32 = st.binary(min_size=32, max_size=32)
labels = st.sampled_from([None, None, 0, 1, 2, 3])
prefixes = st.sampled_from(["spxch", "tspxch"])


@dataclass(frozen=True)
class Recipient:
    scan_sk: PrivateKey
    spend_sk: PrivateKey

    @property
    def scan_pk(self) -> G1Element:
        return self.scan_sk.get_g1()

    @property
    def spend_pk(self) -> G1Element:
        return self.spend_sk.get_g1()

    def address_keys(self, label: int | None) -> tuple[G1Element, G1Element]:
        """(B_scan, B_m): what a sender takes from the (labeled) address."""
        if label is None:
            return self.scan_pk, self.spend_pk
        _, label_pk = generate_label(self.scan_sk, label)
        return self.scan_pk, generate_labeled_spend_pk(self.spend_pk, label_pk)

    def label_map(self, indices=REGISTERED_LABELS) -> dict[bytes, int]:
        return build_label_map(self.scan_sk, indices)


@st.composite
def recipient_lists(draw, min_size=1, max_size=3):
    """Recipients with pairwise distinct keys."""
    count = draw(st.integers(min_size, max_size))
    keys = draw(st.lists(scalars, min_size=2 * count, max_size=2 * count, unique=True))
    return [Recipient(secret_key(keys[2 * i]), secret_key(keys[2 * i + 1])) for i in range(count)]


# =====================================================================
# Send -> scan at the level of the procedures
# =====================================================================

@dataclass
class Case:
    """One spend group paying a list of entries (recipient, label, wrapper)."""

    recipients: list
    sender_sks: list           # synthetic secret keys, one per coin
    coin_ids: list
    entries: list              # (recipient index, label or None, wrapper or None)
    outputs: list              # derive_silent_payment_outputs, one per entry
    entry_coins: list          # the coins created for each entry (one or two)
    block_coins: list          # every coin of the "block": the entries' coins and decoys, shuffled
    wrappers: list             # the wrapper list handed to the scanner

    @property
    def pk_sum(self) -> G1Element:
        return aggregate_sender_pks([sk.get_g1() for sk in self.sender_sks])

    @property
    def tweak_point(self) -> bytes:
        return bytes(compute_tweak_point(self.coin_ids, self.pk_sum))

    def expected(self, j: int, stop=lambda label, wrapper: False) -> dict:
        """The model: coin id -> (k, label, wrapper, entry index) for recipient j.

        k counts the entries of that recipient's scan key in list order. `stop`
        says which entry the scanner cannot see; it and every later entry of
        the recipient are then not found.
        """
        found, k = {}, 0
        for i, (recipient, label, wrapper) in enumerate(self.entries):
            if recipient != j:
                continue
            if stop(label, wrapper):
                break
            for coin in self.entry_coins[i]:
                found[bytes(coin.name())] = (k, label, wrapper, i)
            k += 1
        return found

    def scan(self, j: int, coins=None, wrappers=None, label_indices=REGISTERED_LABELS) -> list[dict]:
        recipient = self.recipients[j]
        return scan_for_silent_payment(
            recipient.scan_sk, recipient.spend_pk, self.pk_sum, self.coin_ids,
            self.block_coins if coins is None else coins,
            self.wrappers if wrappers is None else wrappers,
            labels=recipient.label_map(label_indices),
        )


@st.composite
def cases(draw, min_inputs=1, min_entries=0):
    recipients = draw(recipient_lists())
    n = draw(st.integers(min_inputs, 4))
    # Two coins may share a key: the sum has one term per coin.
    sender_sks = [secret_key(s) for s in draw(st.lists(scalars, min_size=n, max_size=n))]
    assume(sum(shared._scalar(sk) for sk in sender_sks) % GROUP_ORDER != 0)
    coin_ids = draw(st.lists(hash32, min_size=n, max_size=n, unique=True))
    entries = draw(st.lists(
        st.tuples(st.integers(0, len(recipients) - 1), labels, st.sampled_from([None, None, *WRAPPER_POOL])),
        min_size=min_entries, max_size=7,
    ))
    outputs = derive_silent_payment_outputs(
        sender_sks, coin_ids, [recipients[j].address_keys(label) for j, label, _ in entries]
    )

    entry_coins, serial = [], 0
    for (_, _, wrapper), output in zip(entries, outputs):
        coins = []
        # One coin per entry, sometimes two that share the one-time puzzle hash.
        for _ in range(draw(st.sampled_from([1, 1, 1, 2]))):
            amount = draw(st.integers(0, 2**40))
            coins.append(Coin(named("parent", serial), wrap_puzzle_hash(wrapper, output["puzzle_hash"]), amount))
            serial += 1
        entry_coins.append(coins)
    decoys = [
        Coin(named("decoy", i), puzzle_hash, 1)
        for i, puzzle_hash in enumerate(draw(st.lists(hash32, max_size=3)))
    ]
    block_coins = draw(st.permutations([coin for coins in entry_coins for coin in coins] + decoys))
    used = {wrapper for _, _, wrapper in entries if wrapper is not None}
    wrappers = sort_wrappers(used | set(draw(st.lists(st.sampled_from(WRAPPER_POOL), max_size=2))))
    return Case(recipients, sender_sks, coin_ids, entries, outputs, entry_coins, list(block_coins), wrappers)


def assert_detections(case: Case, j: int, detections: list[dict], expected: dict) -> None:
    """`detections` are exactly `expected`, each with the right k, label,
    wrapper and tweak, and a spend tweak that gives the one-time key."""
    recipient = case.recipients[j]
    assert len(detections) == len({d["coin_id"] for d in detections}), "a coin is reported twice"
    assert {d["coin_id"] for d in detections} == set(expected)
    for d in detections:
        k, label, wrapper, i = expected[d["coin_id"]]
        output = case.outputs[i]
        assert (d["k"], d["label"], d["wrapper"]) == (k, label, wrapper)
        assert output["k"] == k
        assert d["t_k"] == output["t_k"]
        assert d["puzzle_hash"] == output["puzzle_hash"]
        assert d["onetime_pk"] == output["onetime_pk"]
        label_scalar = 0 if label is None else compute_label_scalar(recipient.scan_sk, label)
        assert d["spend_tweak"] == combine_spend_tweak(output["t_k"], label_scalar)
        # derive-one-time-secret-key * G is the one-time public key, and the
        # coin is the standard puzzle of that key under the detection's wrapper.
        onetime_sk = derive_onetime_sk_full(recipient.spend_sk, d["spend_tweak"])
        assert onetime_sk.get_g1() == output["onetime_pk"]
        assert bytes(d["coin"].puzzle_hash) == wrap_puzzle_hash(wrapper, puzzle_hash_for_pk(onetime_sk.get_g1()))


@examples(2)
@given(case=cases())
def test_scan_finds_exactly_the_outputs_created(case):
    """Every recipient finds its own outputs and nothing else, from the group's
    keys and coin IDs and from the group's tweak point alone."""
    for j, recipient in enumerate(case.recipients):
        expected = case.expected(j)
        assert_detections(case, j, case.scan(j), expected)
        from_tweak_point = scan_tweak_point(
            recipient.scan_sk, recipient.spend_pk, case.tweak_point, case.block_coins,
            case.wrappers, labels=recipient.label_map(),
        )
        assert_detections(case, j, from_tweak_point, expected)


@examples(1)
@given(case=cases(min_entries=1), order=st.randoms(use_true_random=False))
def test_scan_does_not_depend_on_the_order_of_inputs_or_coins(case, order):
    """The same detections whatever the order of the group's coins, of the
    block's coins and of the label map."""
    pairs = list(zip(case.sender_sks, case.coin_ids))
    order.shuffle(pairs)
    coins = list(case.block_coins)
    order.shuffle(coins)
    for j, recipient in enumerate(case.recipients):
        label_items = list(recipient.label_map().items())
        order.shuffle(label_items)
        detections = scan_for_silent_payment(
            recipient.scan_sk, recipient.spend_pk,
            aggregate_sender_pks([sk.get_g1() for sk, _ in pairs]), [coin_id for _, coin_id in pairs],
            coins, case.wrappers, labels=dict(label_items),
        )
        assert_detections(case, j, detections, case.expected(j))


@examples(1)
@given(case=cases(min_entries=1), others=recipient_lists(min_size=1, max_size=1))
def test_other_keys_find_nothing(case, others):
    """A recipient with different keys finds nothing; nor does a scanner that
    has only one of a recipient's two keys right."""
    stranger = others[0]
    assume(all(stranger.scan_sk != r.scan_sk and stranger.spend_sk != r.spend_sk for r in case.recipients))
    scan = lambda scan_sk, spend_pk: scan_for_silent_payment(  # noqa: E731
        scan_sk, spend_pk, case.pk_sum, case.coin_ids, case.block_coins, case.wrappers,
        labels=build_label_map(scan_sk, REGISTERED_LABELS),
    )
    assert scan(stranger.scan_sk, stranger.spend_pk) == []
    for recipient in case.recipients:
        assert scan(stranger.scan_sk, recipient.spend_pk) == []
        assert scan(recipient.scan_sk, stranger.spend_pk) == []


@examples(1)
@given(case=cases(min_entries=1), data=st.data())
def test_leaving_out_output_k_hides_every_later_output(case, data):
    """"If the output for index i is omitted, the recipient will not find any
    output with a higher index" (Sending). Outputs to other scan keys are
    not affected."""
    i = data.draw(st.integers(0, len(case.entries) - 1), label="omitted entry")
    j = case.entries[i][0]
    omitted_k = case.outputs[i]["k"]
    omitted = {bytes(coin.name()) for coin in case.entry_coins[i]}
    coins = [coin for coin in case.block_coins if bytes(coin.name()) not in omitted]

    full = case.expected(j)
    expected = {coin_id: v for coin_id, v in full.items() if v[0] < omitted_k}
    assert_detections(case, j, case.scan(j, coins=coins), expected)
    for other in range(len(case.recipients)):
        if other != j:
            assert_detections(case, other, case.scan(other, coins=coins), case.expected(other))


@examples(1)
@given(case=cases(min_entries=1), data=st.data())
def test_without_a_wrapper_of_the_list_its_outputs_and_later_ones_are_missed(case, data):
    """"Without the block's wrapper list a CAT output is missed, and with it
    every later output of the same spend group to that scan key" (Required
    Behaviors), for any one wrapper left out of the list."""
    used = sorted({w for _, _, w in case.entries if w is not None}, key=WRAPPER_POOL.index)
    assume(used)
    left_out = data.draw(st.sampled_from(used), label="wrapper left out")
    wrappers = [w for w in case.wrappers if w != left_out]
    for j in range(len(case.recipients)):
        expected = case.expected(j, stop=lambda label, wrapper: wrapper == left_out)
        assert_detections(case, j, case.scan(j, wrappers=wrappers), expected)
    # With no wrapper list at all only the leading XCH outputs are found.
    for j in range(len(case.recipients)):
        expected = case.expected(j, stop=lambda label, wrapper: wrapper is not None)
        assert_detections(case, j, case.scan(j, wrappers=[]), expected)


@examples(1)
@given(case=cases(min_entries=1), data=st.data())
def test_an_unregistered_label_hides_its_output_and_later_ones(case, data):
    """A scanner finds a labeled output only for a label it scans for; the
    change label 0 is found without being registered."""
    unregistered = data.draw(st.sampled_from(REGISTERED_LABELS), label="label not registered")
    registered = [m for m in REGISTERED_LABELS if m != unregistered]
    for j in range(len(case.recipients)):
        expected = case.expected(j, stop=lambda label, wrapper: label == unregistered)
        assert_detections(case, j, case.scan(j, label_indices=registered), expected)
    # No label registered: unlabeled outputs and change (label 0) up to the first other label.
    for j in range(len(case.recipients)):
        expected = case.expected(j, stop=lambda label, wrapper: label in REGISTERED_LABELS)
        assert_detections(case, j, case.scan(j, label_indices=()), expected)


@examples(1)
@given(case=cases(min_inputs=2, min_entries=1), data=st.data())
def test_a_different_input_set_finds_nothing(case, data):
    """The outputs are bound to the whole spend group: a scanner that leaves
    one coin out, or takes one coin on its own, finds nothing."""
    drop = data.draw(st.integers(0, len(case.coin_ids) - 1), label="coin left out")
    rest_sks = case.sender_sks[:drop] + case.sender_sks[drop + 1:]
    rest_ids = case.coin_ids[:drop] + case.coin_ids[drop + 1:]
    for recipient in case.recipients:
        for sks, ids in ((rest_sks, rest_ids), ([case.sender_sks[drop]], [case.coin_ids[drop]])):
            assert scan_for_silent_payment(
                recipient.scan_sk, recipient.spend_pk,
                aggregate_sender_pks([sk.get_g1() for sk in sks]), ids,
                case.block_coins, case.wrappers, labels=recipient.label_map(),
            ) == []


@examples(1)
@given(case=cases(min_entries=2))
def test_one_time_puzzle_hashes_are_distinct_and_k_counts_per_scan_key(case):
    """No two entries share a one-time puzzle hash, and the entries of one
    scan key are numbered 0, 1, ... in list order, across labels and assets."""
    assert len({o["puzzle_hash"] for o in case.outputs}) == len(case.outputs)
    counters: dict[int, int] = {}
    for (j, _, _), output in zip(case.entries, case.outputs):
        assert output["k"] == counters.get(j, 0)
        counters[j] = output["k"] + 1


@examples(1)
@given(a=scalars, extra=st.lists(scalars, max_size=2), coin_ids=st.lists(hash32, min_size=4, max_size=4, unique=True),
       recipients=recipient_lists(max_size=1))
def test_a_key_sum_of_zero_fails_the_sender_and_is_skipped_by_the_scanner(a, extra, coin_ids, recipients):
    """"Identity Element (Zero-Sum Prevention)", for keys that cancel."""
    total = (a + sum(extra)) % GROUP_ORDER
    assume(total != 0)
    values = [a, *extra, GROUP_ORDER - total]
    sender_sks = [secret_key(v) for v in values]
    ids = coin_ids[:len(values)]
    recipient = recipients[0]
    with pytest.raises(ValueError):
        derive_silent_payment_outputs(sender_sks, ids, [recipient.address_keys(None)])
    pk_sum = aggregate_sender_pks([sk.get_g1() for sk in sender_sks])
    assert pk_sum == G1Element()
    assert compute_tweak_point(ids, pk_sum) is None
    coins = [Coin(named("parent"), puzzle_hash, 1) for puzzle_hash in ids]
    assert scan_for_silent_payment(recipient.scan_sk, recipient.spend_pk, pk_sum, ids, coins) == []


# =====================================================================
# Send -> scan -> spend on whole blocks (XCH, CATs and revocable CATs)
# =====================================================================

def owned_xch(index: int, serial: int, amount: int = 5_000) -> OwnedCoin:
    return OwnedCoin(standard_coin(WALLET_SKS[index], named("xch parent", serial), amount), WALLET_SKS[index])


def owned_cat(index: int, wrapper: Wrapper, serial: int, amount: int = 2_000) -> OwnedCoin:
    """A CAT coin of wallet key `index` whose parent is the coin its lineage proof names."""
    lineage = LineageProof(named("cat grandparent", serial), named("cat parent inner", serial), 9_999)
    parent = Coin(
        lineage.parent_parent_id,
        cat_puzzle_hash(wrapper.asset_id, lineage.parent_inner_puzzle_hash),
        lineage.parent_amount,
    ).name()
    coin = Coin(parent, wrapper.wrap(puzzle_hash_for_pk(WALLET_SKS[index].get_g1())), amount)
    return OwnedCoin(coin, WALLET_SKS[index], wrapper, lineage)


def owned_coin(index: int, wrapper: Wrapper | None, serial: int) -> OwnedCoin:
    return owned_xch(index, serial) if wrapper is None else owned_cat(index, wrapper, serial)


COIN_KINDS = [None, None, CAT_A, CAT_B, RCAT_A]


@st.composite
def owned_coin_lists(draw, min_size=1, max_size=4):
    kinds = draw(st.lists(st.sampled_from(COIN_KINDS), min_size=min_size, max_size=max_size))
    indices = draw(st.lists(st.integers(0, len(WALLET_SKS) - 1), min_size=len(kinds), max_size=len(kinds)))
    return [owned_coin(index, kind, serial) for serial, (index, kind) in enumerate(zip(indices, kinds))]


@dataclass
class Block:
    recipients: list
    coins: list            # the sender's OwnedCoins: one spend group
    entries: list          # (recipient index, label, wrapper, amount)
    outputs: list          # build_send's outputs, one per entry
    spends: list           # the block's coin spends, shuffled
    additions: list        # every coin the block's spends create


@st.composite
def blocks(draw):
    recipients = draw(recipient_lists(min_size=1, max_size=2))
    coins = draw(owned_coin_lists())
    held = sorted({c.wrapper for c in coins}, key=lambda w: -1 if w is None else WRAPPER_POOL.index(w))
    entries = draw(st.lists(
        st.tuples(st.integers(0, len(recipients) - 1), labels, st.sampled_from(held), st.integers(1, 100)),
        min_size=draw(st.sampled_from([0, 1, 1, 1])), max_size=5,
    ))
    fee = draw(st.sampled_from([0, 7])) if None in held else 0
    payments = [
        Payment(*recipients[j].address_keys(label), amount, wrapper) for j, label, wrapper, amount in entries
    ]
    bundle, outputs = build_send(coins, payments, CHANGE_PH, fee, agg_sig_data=TESTNET11_GENESIS)
    problems, _ = check_bundle(bundle, TESTNET11_GENESIS)
    assert problems == []

    spends = list(bundle.coin_spends)
    # Two bystanders in the same block. An eligible spend that asserts one of
    # the sender's coins without being asserted back, and a spend that is not
    # eligible and asserts all of them.
    target = draw(st.sampled_from(coins))
    spends.append(standard_spend(
        standard_coin(OUTSIDER_SK, named("outsider"), 10), OUTSIDER_SK,
        [[64, target.coin_id], [51, draw(hash32), 10]],
    ))
    if draw(st.booleans()):
        spends.append(conditions_puzzle_spend(
            named("not eligible"), 3, [[64, c.coin_id] for c in coins] + [[51, draw(hash32), 3]]
        ))
    spends = list(draw(st.permutations(spends)))
    additions = [coin for coin_spend in spends for coin in children(coin_spend)]
    return Block(recipients, coins, entries, outputs, spends, additions)


def block_expected(block: Block, j: int) -> dict:
    """coin id -> (k, label, wrapper, amount, entry index) for recipient j."""
    found, k = {}, 0
    for i, (recipient, label, wrapper, amount) in enumerate(block.entries):
        if recipient != j:
            continue
        created = [c for c in block.additions if bytes(c.puzzle_hash) == block.outputs[i]["wrapped_puzzle_hash"]]
        assert len(created) == 1, "the sender creates one coin per entry"
        assert created[0].amount == amount
        found[bytes(created[0].name())] = (k, label, wrapper, amount, i)
        k += 1
    return found


def assert_block_detections(block: Block, j: int, detections: list[dict]) -> None:
    expected = block_expected(block, j)
    assert sorted(d["coin_id"] for d in detections) == sorted(expected)
    for d in detections:
        k, label, wrapper, amount, i = expected[d["coin_id"]]
        assert (d["k"], d["label"], d["wrapper"]) == (k, label, wrapper)
        assert d["t_k"] == block.outputs[i]["t_k"]
        assert d["puzzle_hash"] == block.outputs[i]["puzzle_hash"]
        assert d["coin"].amount == amount


@examples(1)
@given(block=blocks())
def test_block_round_trip_send_scan_spend(block):
    """A payment built from one spend group of XCH, CAT and revocable CAT
    coins is found in its block by each recipient (and by nobody else), from
    the full block and from its tweak points and wrapper list; every coin
    found is spendable with (b_spend + spend tweak)."""
    group_ids = {c.coin_id for c in block.coins}
    for j, recipient in enumerate(block.recipients):
        detections = scan_block(
            recipient.scan_sk, recipient.spend_pk, block.spends, block.additions, labels=recipient.label_map()
        )
        assert_block_detections(block, j, detections)
        for d in detections:
            # The whole group paid it: the bystanders are not in it.
            assert set(d["group_coin_ids"]) == group_ids

        served = scan_block_tweak_points(
            recipient.scan_sk, recipient.spend_pk,
            [bytes(t) for t in block_tweak_points(block.spends)], block.additions,
            block_wrappers(block.spends), labels=recipient.label_map(),
        )
        assert_block_detections(block, j, served)

        if not detections:
            continue
        # Spend: the one-time key is (b_spend + spend tweak) mod r. Each coin
        # sends its whole amount on, so every CAT ring balances.
        owned = [owned_from_detection(d, block.spends, recipient.spend_sk) for d in detections]
        conditions = {
            o.coin_id: [[51, CHANGE_PH, o.coin.amount] + ([[CHANGE_PH]] if o.wrapper is not None else [])]
            for o in owned if o.coin.amount > 0
        }
        owned = [o for o in owned if o.coin.amount > 0]
        bundle = spend_owned_coins(owned, conditions, TESTNET11_GENESIS)
        problems, fee = check_bundle(bundle, TESTNET11_GENESIS)
        assert problems == [] and fee == 0


@examples(0.5)
@given(block=blocks(), others=recipient_lists(min_size=1, max_size=1))
def test_block_scan_by_other_keys_finds_nothing(block, others):
    stranger = others[0]
    assume(all(stranger.scan_sk != r.scan_sk for r in block.recipients))
    assert scan_block(
        stranger.scan_sk, stranger.spend_pk, block.spends, block.additions, labels=stranger.label_map()
    ) == []


# =====================================================================
# Addresses
# =====================================================================

def raw_address(prefix: str, groups: list[int]) -> str:
    """A bech32m string with a valid checksum over any 5-bit groups."""
    return bech32m_encode(prefix, groups)


def payload_groups(version: int, payload: bytes) -> list[int]:
    return [version] + shared._convertbits(payload, 8, 5)


@examples(2)
@given(recipients=recipient_lists(max_size=1), prefix=prefixes, label=st.sampled_from([None, 1, 2, 2**32 - 1]))
def test_address_round_trip(recipients, prefix, label):
    recipient = recipients[0]
    scan_pk, second_key = recipient.address_keys(label)
    if label is None:
        address = encode_silent_payment_address(bytes(scan_pk), bytes(second_key), prefix)
    else:
        address = generate_labeled_address(recipient.scan_sk, recipient.spend_pk, label, prefix)
    assert address.startswith(prefix + "1q") and len(address) == len(prefix) + 162
    keys = (bytes(scan_pk), bytes(second_key))
    assert decode_silent_payment_address(address) == keys
    assert decode_silent_payment_address(address, expected_prefix=prefix) == keys
    assert decode_silent_payment_address(address.upper()) == keys
    # Mixed case is invalid, wherever the case changes.
    data_start = len(prefix) + 1
    for mixed in (
        address[:data_start].upper() + address[data_start:],
        address[:data_start] + address[data_start:].upper(),
        address[:-1] + address[-1].upper() if address[-1].isalpha() else address[:1].upper() + address[1:],
    ):
        with pytest.raises(ValueError):
            decode_silent_payment_address(mixed)
    other = "spxch" if prefix == "tspxch" else "tspxch"
    with pytest.raises(ValueError):
        decode_silent_payment_address(address, expected_prefix=other)


@examples(4)
@given(recipients=recipient_lists(max_size=1), prefix=prefixes, data=st.data())
def test_an_address_with_up_to_three_changed_characters_is_rejected(recipients, prefix, data):
    """The bech32m checksum detects any three substituted characters in a
    string of up to 1,023 characters; one changed character anywhere else
    (the prefix, the separator, the case of a letter) is rejected too."""
    recipient = recipients[0]
    address = encode_silent_payment_address(bytes(recipient.scan_pk), bytes(recipient.spend_pk), prefix)
    start = len(prefix) + 1
    positions = data.draw(st.lists(st.integers(start, len(address) - 1), min_size=1, max_size=3, unique=True))
    mutated = list(address)
    for position in positions:
        mutated[position] = data.draw(st.sampled_from(sorted(set(shared.BECH32_CHARSET) - {address[position]})))
    with pytest.raises(ValueError):
        decode_silent_payment_address("".join(mutated))

    position = data.draw(st.integers(0, len(address) - 1))
    replacement = data.draw(st.characters(min_codepoint=33, max_codepoint=126).filter(lambda c: c != address[position]))
    with pytest.raises(ValueError):
        decode_silent_payment_address(address[:position] + replacement + address[position + 1:])


@examples(2)
@given(recipients=recipient_lists(max_size=1), hrp=st.sampled_from(["xch", "txch", "sp", "tsp", "spxc", "bc"]))
def test_an_address_with_another_prefix_is_rejected(recipients, hrp):
    """A wrong human-readable part is rejected even with a valid checksum."""
    recipient = recipients[0]
    payload = bytes(recipient.scan_pk) + bytes(recipient.spend_pk)
    with pytest.raises(ValueError):
        decode_silent_payment_address(raw_address(hrp, payload_groups(0, payload)))
    # ... and a prefix swapped without a new checksum fails the checksum.
    address = raw_address("spxch", payload_groups(0, payload))
    with pytest.raises(ValueError):
        decode_silent_payment_address("t" + address)


@examples(6)
@given(recipients=recipient_lists(max_size=1), prefix=prefixes, bit=st.integers(0, 767))
def test_a_flipped_payload_bit_is_rejected_or_negates_a_key(recipients, prefix, bit):
    """One payload bit flipped under a valid checksum. The address is
    rejected (the key is no longer a point of the subgroup), except for the
    sign bit of a compressed point, which gives the negated key: a valid
    address of somebody else, which no decoder can tell from an intended one."""
    recipient = recipients[0]
    payload = bytearray(bytes(recipient.scan_pk) + bytes(recipient.spend_pk))
    payload[bit // 8] ^= 0x80 >> (bit % 8)
    address = raw_address(prefix, payload_groups(0, bytes(payload)))
    if bit in (2, 48 * 8 + 2):  # the sign flag of the scan key, of the spend key
        scan_pk, spend_pk = decode_silent_payment_address(address)
        negated_scan, negated_spend = bytes(negate_g1(recipient.scan_pk)), bytes(negate_g1(recipient.spend_pk))
        assert (scan_pk, spend_pk) in (
            (negated_scan, bytes(recipient.spend_pk)), (bytes(recipient.scan_pk), negated_spend)
        )
    else:
        with pytest.raises(ValueError):
            decode_silent_payment_address(address)


def decoding_model(address: str, version: int, groups: list[int], keys: bytes) -> bytes | None:
    """What "Silent Payment Address" and "Address Versioning" say about a
    string with a valid checksum, version `version` and payload `groups`
    (5-bit values) that starts with the valid keys `keys`: the 96 bytes to
    return, or None to reject."""
    if len(address) > SP_ADDRESS_MAX_LENGTH or version == 31:
        return None
    bits = "".join(f"{g:05b}" for g in groups)
    whole, leftover = len(bits) // 8, len(bits) % 8
    if leftover > 4 or "1" in bits[whole * 8:]:
        return None  # more than four padding bits, or padding that is not zero
    payload = int(bits[:whole * 8] or "0", 2).to_bytes(whole, "big")
    if (version == 0 and whole != 96) or whole < 96 or payload[:96] != keys:
        return None
    return keys


@examples(6)
@given(
    recipients=recipient_lists(max_size=1), prefix=prefixes,
    version=st.sampled_from([0, 0, 0, 1, 2, 17, 30, 31]),
    extra=st.one_of(st.just(b""), st.just(b""), st.binary(max_size=12), st.binary(min_size=500, max_size=560)),
    damage=st.sampled_from(["none", "none", "none", "cut", "append", "padding"]),
    cut=st.integers(1, 3), appended=st.lists(st.integers(0, 31), min_size=1, max_size=2),
    pad_bits=st.integers(1, 15),
)
def test_decoding_follows_the_version_length_and_padding_rules(
    recipients, prefix, version, extra, damage, cut, appended, pad_bits
):
    """Version 0 with exactly 96 bytes; versions 1-30 with at least 96 bytes,
    using the first 96; version 31 never; at most four padding bits, all
    zero; at most 1,023 characters. The payload is well formed, or cut short,
    or has 5-bit groups appended, or has the low bits of its last group (the
    padding, and for some lengths data bits too) changed."""
    recipient = recipients[0]
    keys = bytes(recipient.scan_pk) + bytes(recipient.spend_pk)
    groups = shared._convertbits(keys + extra, 8, 5)
    if damage == "cut":
        groups = groups[:len(groups) - cut]
    elif damage == "append":
        groups = groups + appended
    elif damage == "padding":
        groups[-1] ^= pad_bits
    address = raw_address(prefix, [version] + groups)
    expected = decoding_model(address, version, groups, keys)
    if expected is None:
        with pytest.raises(ValueError):
            decode_silent_payment_address(address)
    else:
        assert decode_silent_payment_address(address) == (keys[:48], keys[48:])


# --- Points that are not valid keys ---

def compressed(x: int, sign: bool) -> bytes:
    """The compressed encoding with x-coordinate `x` (whether or not a point has it)."""
    return (x | (1 << 383) | (int(sign) << 381)).to_bytes(48, "big")


def on_curve(x: int) -> bool:
    rhs = (pow(x, 3, FIELD_P) + 4) % FIELD_P
    return rhs == 0 or pow(rhs, (FIELD_P - 1) // 2, FIELD_P) == 1


@st.composite
def curve_points_outside_the_subgroup(draw):
    """A point of the curve that is not in the prime-order subgroup: a random
    point of the curve is in it with probability 2^-126 (the cofactor). x = 0
    is left out: chia_rs refuses its all-zero encoding before any curve check."""
    x = draw(st.integers(1, FIELD_P - 1))
    while x == 0 or not on_curve(x):
        x = (x + 1) % FIELD_P
    return compressed(x, draw(st.booleans()))


@st.composite
def encodings_not_on_the_curve(draw):
    x = draw(st.integers(0, FIELD_P - 1))
    while on_curve(x):
        x = (x + 1) % FIELD_P
    return compressed(x, draw(st.booleans()))


invalid_points = st.one_of(
    st.just(IDENTITY),
    curve_points_outside_the_subgroup(),
    encodings_not_on_the_curve(),
    st.binary(min_size=48, max_size=48).filter(lambda b: not _is_valid_point(b)),
    st.integers(FIELD_P, 2**381 - 1).map(lambda x: compressed(x, False)),  # x not below p
)
wrong_length_points = st.binary(max_size=96).filter(lambda b: len(b) != 48)


def _is_valid_point(data: bytes) -> bool:
    try:
        G1Element.from_bytes(data)
    except ValueError:
        return False
    return True


@examples(2)
@given(point=curve_points_outside_the_subgroup())
def test_generated_points_are_on_the_curve_but_outside_the_subgroup(point):
    """The generator gives what it says: the unchecked parser takes the point
    (it is on the curve), the checked one refuses it (the subgroup check)."""
    assert bytes(G1Element.from_bytes_unchecked(point)) == point
    with pytest.raises(ValueError):
        G1Element.from_bytes(point)


@examples(4)
@given(bad=invalid_points, recipients=recipient_lists(max_size=1), prefix=prefixes, version=st.sampled_from([0, 1, 30]))
def test_an_address_with_an_invalid_key_is_rejected(bad, recipients, prefix, version):
    """Identity, off the curve, outside the subgroup: rejected as the scan key
    and as the spend key, and never encoded."""
    good = bytes(recipients[0].scan_pk)
    with pytest.raises(ValueError):
        parse_g1_point(bad)
    for payload in (bad + good, good + bad):
        with pytest.raises(ValueError):
            decode_silent_payment_address(raw_address(prefix, payload_groups(version, payload)))
        with pytest.raises(ValueError):
            encode_silent_payment_address(payload[:48], payload[48:], prefix)


# =====================================================================
# Tweak points supplied by another party
# =====================================================================

@examples(2)
@given(case=cases(min_entries=1), bad=st.one_of(invalid_points, wrong_length_points))
def test_a_malformed_tweak_point_is_refused_before_any_multiplication(case, bad):
    recipient = case.recipients[case.entries[0][0]]
    with pytest.raises(ValueError):
        scan_tweak_point(
            recipient.scan_sk, recipient.spend_pk, bad, case.block_coins, case.wrappers,
            labels=recipient.label_map(),
        )


@examples(1)
@given(
    case=cases(min_entries=1),
    bad=st.lists(st.one_of(invalid_points, wrong_length_points), min_size=1, max_size=4),
    unrelated=st.lists(scalars, max_size=2),
    order=st.randoms(use_true_random=False),
)
def test_bad_tweak_points_in_a_block_are_skipped_and_hide_nothing(case, bad, unrelated, order):
    """"MUST skip any tweak point that fails this check": the block's other
    payments are still found, among invalid points, valid points of other
    groups and a repeated point."""
    points = [case.tweak_point, case.tweak_point, *bad, *(bytes(secret_key(s).get_g1()) for s in unrelated)]
    order.shuffle(points)
    for j, recipient in enumerate(case.recipients):
        detections = scan_block_tweak_points(
            recipient.scan_sk, recipient.spend_pk, points, case.block_coins, case.wrappers,
            labels=recipient.label_map(),
        )
        assert_detections(case, j, detections, case.expected(j))


# =====================================================================
# Spend groups
# =====================================================================

def model_components(n: int, edges: set[tuple[int, int]]) -> set[frozenset]:
    """Strongly connected components by transitive closure (Floyd-Warshall)."""
    reach = [[i == j for j in range(n)] for i in range(n)]
    for u, v in edges:
        reach[u][v] = True
    for k in range(n):
        for i in range(n):
            if reach[i][k]:
                for j in range(n):
                    if reach[k][j]:
                        reach[i][j] = True
    return {frozenset(j for j in range(n) if reach[i][j] and reach[j][i]) for i in range(n)}


@examples(8)
@given(n=st.integers(0, 12), data=st.data())
def test_tarjan_gives_the_strongly_connected_components(n, data):
    edges = data.draw(st.sets(st.tuples(st.integers(0, max(n - 1, 0)), st.integers(0, max(n - 1, 0))),
                              max_size=3 * n)) if n else set()
    names = [named("vertex", i) for i in range(n)]
    graph = {name: [] for name in data.draw(st.permutations(names))}
    for u, v in sorted(edges):
        graph[names[u]].append(names[v])
    components = tarjan_scc(graph)
    assert sorted(v for c in components for v in c) == sorted(names)  # a partition of the vertices
    assert {frozenset(names.index(v) for v in c) for c in components} == model_components(n, edges)


@dataclass
class AssertGraph:
    coins: list            # eligible coins (OwnedCoin), the vertices
    edges: set             # (u, v): eligible u asserts eligible v
    spends: list           # the block: eligible spends and spends that are not eligible, shuffled


@st.composite
def assert_graphs(draw):
    """A block whose eligible spends (XCH, CAT, revocable CAT) output random
    ASSERT_CONCURRENT_SPEND conditions: naming each other, themselves, spends
    that are not eligible and a coin that is not in the block. The spends that
    are not eligible assert eligible coins back, so that cycles pass through
    them."""
    coins = draw(owned_coin_lists(min_size=draw(st.sampled_from([1, 2, 4, 5])), max_size=6))
    n = len(coins)
    ids = [c.coin_id for c in coins]

    # Cycles as a sender builds them (coin i of a run asserts coin i - 1) over
    # a random split of the coins into runs.
    order = draw(st.permutations(range(n)))
    starts = [0] + sorted(draw(st.sets(st.integers(1, n - 1), max_size=n - 1))) if n > 1 else [0]
    edges: set[tuple[int, int]] = set()   # (eligible u, index into targets)
    bridge_targets: list[list[int]] = []  # per spend that is not eligible: the coins it asserts
    for start, end in zip(starts, starts[1:] + [n]):
        run = order[start:end]
        if len(run) < 2:
            continue
        cycle = [(run[i], run[i - 1]) for i in range(len(run))]
        fate = draw(st.sampled_from(["closed", "closed", "open", "bridged"]))
        if fate != "closed":
            # One link is left out ("open"), or goes through a spend that is
            # not eligible ("bridged"): u asserts the bridge, the bridge
            # asserts v. Either way the run is a path, not a cycle.
            u, v = cycle.pop(draw(st.integers(0, len(cycle) - 1)))
            if fate == "bridged":
                edges.add((u, n + len(bridge_targets)))
                bridge_targets.append([v])
        edges |= set(cycle)
    # ... and bystanders that are not eligible and assert any of the coins.
    for _ in range(draw(st.integers(0, 1))):
        bridge_targets.append(sorted(draw(st.sets(st.integers(0, n - 1), max_size=n))))
    bridges = [
        conditions_puzzle_spend(named("bridge", b), 1, [[64, ids[t]] for t in asserted])
        for b, asserted in enumerate(bridge_targets)
    ]
    targets = ids + [bytes(b.coin.name()) for b in bridges] + [named("coin not in the block")]
    # Random further conditions, which may join or extend the runs.
    edges |= draw(st.sets(st.tuples(st.integers(0, n - 1), st.integers(0, len(targets) - 1)), max_size=n))
    conditions: dict[bytes, list] = {coin_id: [] for coin_id in ids}
    for u, v in sorted(edges):
        conditions[ids[u]].append([64, targets[v]])
    for coin in coins:  # each coin sends its amount on, so every CAT ring balances
        hint = [[CHANGE_PH]] if coin.wrapper is not None else []
        conditions[coin.coin_id].append([51, CHANGE_PH, coin.coin.amount] + hint)
    bundle = spend_owned_coins(coins, conditions, TESTNET11_GENESIS)
    spends = list(draw(st.permutations(list(bundle.coin_spends) + bridges)))
    return AssertGraph(coins, {(u, v) for u, v in edges if v < n}, spends)


def group_sets(spends) -> list[frozenset]:
    return sorted(
        (frozenset(bytes(cs.coin.name()) for cs, _ in group) for group in form_spend_groups(spends)),
        key=sorted,
    )


def model_groups(graph: AssertGraph) -> list[frozenset]:
    ids = [c.coin_id for c in graph.coins]
    multi = [c for c in model_components(len(ids), graph.edges) if len(c) >= 2]
    return sorted(
        [frozenset([coin_id]) for coin_id in ids] + [frozenset(ids[i] for i in c) for c in multi],
        key=sorted,
    )


@examples(2)
@given(graph=assert_graphs())
def test_spend_groups_are_the_singletons_and_the_components_of_two_or_more(graph):
    """"Every eligible spend on its own is a spend group ... Every strongly
    connected component of size two or more in the concurrent-spend graph is
    also a spend group", over eligible spends of every asset; spends that are
    not eligible add no vertex and no edge."""
    assert len(find_eligible_spends(graph.spends)) == len(graph.coins)
    assert group_sets(graph.spends) == model_groups(graph)

    by_id = {c.coin_id: c for c in graph.coins}
    views = spend_groups(graph.spends)
    assert sorted((frozenset(g.coin_ids) for g in views), key=sorted) == model_groups(graph)
    for group in views:
        # One key per coin (the coin's synthetic key) and the coin's own wrapper.
        for member in group.members:
            owned = by_id[member.coin_id]
            assert member.pk == owned.synthetic_sk.get_g1() and member.wrapper == owned.wrapper
    # One tweak point per group (no key sum here is zero).
    points = block_tweak_points(graph.spends)
    assert sorted(bytes(p) for p in points) == sorted(bytes(g.tweak_point) for g in views)


@examples(2)
@given(graph=assert_graphs(), data=st.data())
def test_an_outsider_that_asserts_without_being_asserted_back_never_joins(graph, data):
    """"A third party spending an unrelated coin in the same block can output
    a condition asserting a victim's coin ID ... That spend is not in the
    victim's strongly connected component"."""
    ids = [c.coin_id for c in graph.coins]
    victims = data.draw(st.lists(st.sampled_from(ids), min_size=1, max_size=len(ids), unique=True))
    coin = standard_coin(OUTSIDER_SK, named("outsider"), 10)
    outsider = standard_spend(coin, OUTSIDER_SK, [[64, victim] for victim in victims])
    position = data.draw(st.integers(0, len(graph.spends)))
    with_outsider = graph.spends[:position] + [outsider] + graph.spends[position:]

    before, after = group_sets(graph.spends), group_sets(with_outsider)
    assert after == sorted(before + [frozenset([bytes(coin.name())])], key=sorted)
    # The victims' tweak points are unchanged; the outsider adds its own.
    points_before = sorted(bytes(p) for p in block_tweak_points(graph.spends))
    points_after = sorted(bytes(p) for p in block_tweak_points(with_outsider))
    own = bytes(compute_tweak_point([bytes(coin.name())], shared.calculate_synthetic_public_key(OUTSIDER_SK.get_g1())))
    assert points_after == sorted(points_before + [own])
