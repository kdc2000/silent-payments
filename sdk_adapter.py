"""Silent-payment SDK adapter — the SOLE importer of ``chia_wallet_sdk``.

Every ``chia_wallet_sdk`` symbol the example code touches enters through this
module. Root scripts import the adapter, never the SDK directly; a static test
enforces this — only ``sdk_adapter.py`` may carry an ``import chia_wallet_sdk``
at the repo root.

Design rules:

* Crypto is DELEGATED to the SDK and never re-implemented in Python on SDK
  bytes. Chia computes the synthetic offset from a SIGNED big-endian integer
  (``int_from_bytes``); a Python re-derivation that reads it as unsigned yields a
  different key for some inputs, so the offset and all BLS scalar math stay in
  the SDK. The adapter's only net-new logic is (a) the ``chia_rs`` serialization
  bridge, (b) the aggregation guards, and (c) the manual-signing seam — the SDK
  pyo3 wheel exports NO transaction signer (``sign_transaction`` lives only in the
  chia-sdk-test crate), so ``sign_coin_spends`` reconstructs nothing: it signs
  exactly the ``AGG_SIG_ME`` the SDK already emitted.
* The wire-bridge ``sdk_bundle_to_wire_dict`` is PURE serialization — no signing,
  no chain I/O. The SDK ``SpendBundle`` has no JSON method, so we rebuild
  ``chia_rs`` objects field-by-field and call the proven ``to_json_dict()`` (the
  exact wire format live testnet11 coinset/Sage accept).
* Scan side: keys, address encode/decode, one-time puzzle-hash derive,
  tweak-extract/scan, the wire-bridge, and the guarded aggregates.
* Recipient keys use the HARDENED derivation CHIP-0057 requires
  (``keys_from_mnemonic``). The unhardened derivation that addresses generated
  before the CHIP's hardened-derivation revision used survives only as
  ``legacy_unhardened_keys_from_mnemonic``, to find and spend coins already paid
  to such addresses. Scanning needs the scan secret key and the spend PUBLIC key
  only; a detection carries a tweak, and the one-time secret key is derived from
  it with the spend secret key (``derive_onetime_sk``) only when a coin is spent.
  The SDK owns the versioned address codec, including point validation.
* CHIP-0057 "Extension to CATs": detection records carry the asset of an output
  (``wrapper``, and ``coin_puzzle_hash`` beside the bare one-time
  ``puzzle_hash``); ``build_silent_payment_send`` takes CAT coins as inputs
  (``cat_from_parent_spend``) and pays XCH or a CAT (``asset_id``), the SDK
  forming one spend group across assets and doing all wrapping;
  ``build_spend_to_address`` refuses an output in a CAT.
* Send side: the send-build pipeline (``build_silent_payment_send`` — single +
  multi-input) and the manual-signing seam (``sign_coin_spends`` /
  ``build_signed_spend_bundle``). The test suite covers everything up to
  broadcast; nothing in it touches the chain.
"""

import importlib.metadata
from typing import NoReturn

import chia_rs
from chia_wallet_sdk import (
    Action,                   # send-build pipeline
    Address,                  # wallet address (txch1...) -> puzzle hash, for spend_coin.py --dest
    Clvm,
    Coin,
    CoinSpend,                # re-exported for callers/typing
    ConsensusConstants,       # the network whose rules spend_bundle_cost applies
    Constants,                # the settlement payment puzzle hash (offers)
    Id,                       # the asset of a CAT payment (Id.existing)
    LabelRegistry,            # labeled/change detection registry
    Mnemonic,                 # phrase -> Mnemonic happens inside the adapter
    Offer,                    # maker-silent offer build / parse
    Program,                  # parse SDK-emitted AGG_SIG_ME (manual sign)
    PublicKey,
    Relation,                 # cyclic opcode-64 binding (N>=2)
    ScalarField,              # a detection's tweak (hex/bytes -> SDK scalar)
    SecretKey,                # re-exported for callers/typing
    Signature,                # aggregate the per-coin signatures
    SilentPaymentAddress,
    SilentPaymentGroupCoin,            # a group coin for DeriveSettlementOutputs
    SilentPaymentKeys,
    SilentPaymentNetwork,
    SilentPaymentSecretKey,            # per-input RAW sk, passed to prepare
    SilentPaymentSettlementRecipient,  # a recipient for DeriveSettlementOutputs
    SilentPaymentWrapper,              # the CAT a settled payment is requested in
    SilentPayments,
    Simulator,                # local acceptance check of a built sweep
    SpendBundle,              # signed-bundle assembly
    Spends,
    cat_puzzle_hash as _wheel_cat_puzzle_hash,  # a CAT coin's puzzle hash (report, trade set)
    decode_offer,             # offer1... text -> SpendBundle
    encode_offer,             # SpendBundle -> offer1... text
    spend_bundle_cost,        # the wheel's cost of a bundle (sanity check)
)

import shared  # retained glue: K_MAX (the value scan_from_tweaks must use)

# The message of the CHIP-0057 "Sending" procedure for a zero key sum (em-dash
# U+2014). The SDK raises the same condition with an ASCII hyphen.
ZERO_KEY_SUM_MESSAGE = "aggregated sender key sum is zero — invalid for ECDH"
_SDK_ZERO_KEY_SUM = "key sum is zero"


# ---------------------------------------------------------------------------
# Wire-bridge
# ---------------------------------------------------------------------------
def sdk_bundle_to_wire_dict(sdk_bundle) -> dict:
    """Bridge an SDK ``SpendBundle`` to the coinset/Sage wire-dict.

    The SDK ``SpendBundle`` exposes only ``to_bytes()``/``from_bytes()``/``hash()``
    — there is NO ``to_json_dict()`` on it. So we rebuild ``chia_rs`` objects
    field-by-field from the SDK bundle and call the proven ``to_json_dict()``.
    This does NOT rely on SDK<->chia_rs byte-serialization compatibility
    (unverified cross-crate compat).

    The result is byte-equal to the live ``chia_rs.SpendBundle(...).to_json_dict()``
    the existing scripts already broadcast — the format testnet11 accepts.
    """
    cs = []
    for s in sdk_bundle.coin_spends:                          # SDK CoinSpend
        coin = chia_rs.Coin(
            s.coin.parent_coin_info,                          # SDK Coin.parent_coin_info: bytes
            s.coin.puzzle_hash,                               # SDK Coin.puzzle_hash: bytes
            s.coin.amount,                                    # SDK Coin.amount: int
        )
        cs.append(chia_rs.CoinSpend(
            coin,
            chia_rs.Program.from_bytes(s.puzzle_reveal),      # SDK puzzle_reveal: bytes
            chia_rs.Program.from_bytes(s.solution),           # SDK solution: bytes
        ))
    sig = chia_rs.G2Element.from_bytes(
        sdk_bundle.aggregated_signature.to_bytes()            # SDK Signature.to_bytes()
    )
    return chia_rs.SpendBundle(cs, sig).to_json_dict()


# ---------------------------------------------------------------------------
# Zero-sum / identity guards
#
# The SDK sk aggregate raises on a zero sum itself; the wrapper only normalizes
# the message to the CHIP wording. ``PublicKey.aggregate`` returns the
# identity/infinity point silently, so that wrapper is the enforcement point —
# call the native SDK aggregate and add ONLY the guard (never re-sum in Python).
# ---------------------------------------------------------------------------
def _raise_zero_key_sum(exc) -> NoReturn:
    """Re-raise an SDK zero-key-sum error with the CHIP-0057 message; else re-raise."""
    if _SDK_ZERO_KEY_SUM in str(exc):
        raise ValueError(ZERO_KEY_SUM_MESSAGE) from exc
    raise exc


def aggregate_sender_sks(sks):
    """Aggregate sender synthetic secret keys (one per coin of the spend group).

    Returns the sum mod r as an SDK ``SecretKey`` — the value
    ``derive_one_time_puzzle_hash`` takes as ``aggregated_sender_sk``. The SDK
    raises when the sum is zero (invalid for ECDH); that error is re-raised as a
    ``ValueError`` carrying the verbatim CHIP-0057 message
    (``ZERO_KEY_SUM_MESSAGE``, em-dash U+2014).
    """
    try:
        return SilentPayments.aggregate_sender_sks(sks)
    except ValueError as exc:
        _raise_zero_key_sum(exc)


def aggregate_sender_pks(pks):
    """Aggregate sender synthetic public keys, guarding the identity-point case.

    Returns the SDK ``PublicKey`` sum. Raises an analogous ``ValueError`` if the
    aggregate is the identity/infinity point — unspendable for ECDH.
    """
    agg = PublicKey.aggregate(pks)   # -> PublicKey; infinity on the identity case
    if agg.is_infinity():
        raise ValueError("aggregated sender public key is the identity point — invalid for ECDH")
    return agg


# ---------------------------------------------------------------------------
# Keys / address / one-time puzzle-hash / input-hash / tweak-scan surface
#
# Thin pass-throughs to the SDK symbols. Crypto is delegated to the SDK — never
# re-implemented here.
# ---------------------------------------------------------------------------
def keys_from_mnemonic(phrase: str):
    """Derive SP scan/spend keys from a BIP-39 mnemonic PHRASE (CHIP-0057 paths).

    ``SilentPaymentKeys.from_mnemonic`` uses EIP-2333 HARDENED derivation at every
    level: scan key ``m/12381n/8444n/12n/0n``, spend key ``m/12381n/8444n/13n/0n``
    (CHIP-0057 "Key Derivation"). This is the only derivation new addresses may
    use. The adapter owns ``Mnemonic`` construction so root scripts never import
    ``chia_wallet_sdk`` to build it. The caller uses ``.scan_sk()`` /
    ``.spend_sk()`` / ``.scan_pk()`` / ``.spend_pk()`` /
    ``.unlabeled_address(...)`` on the returned ``SilentPaymentKeys``.
    """
    return SilentPaymentKeys.from_mnemonic(Mnemonic(phrase))


# The legacy derivation: Chia's UNHARDENED derivation, which silent payment
# addresses used before CHIP-0057 was revised to require hardened derivation. The
# CHIP forbids it for silent payment keys (an unhardened child secret key plus the
# parent public key reveals the parent secret key).
_LEGACY_UNHARDENED_SCAN_PATH = [12381, 8444, 12, 0]
_LEGACY_UNHARDENED_SPEND_PATH = [12381, 8444, 13, 0]

LEGACY_KEYS_WARNING = (
    "WARNING: --legacy-keys uses the UNHARDENED key derivation "
    "(m/12381/8444/12/0, m/12381/8444/13/0) of addresses generated before "
    "CHIP-0057 required hardened derivation; it is unsafe for new addresses — "
    "use it only to find or spend coins already paid to such an address."
)


def legacy_unhardened_keys_from_mnemonic(phrase: str):
    """LEGACY ONLY: derive SP keys with the UNHARDENED paths.

    Scan key ``m/12381/8444/12/0`` and spend key ``m/12381/8444/13/0``, derived
    unhardened, then wrapped with ``SilentPaymentKeys.from_secret_keys``.

    This applies ONLY to addresses generated before CHIP-0057 was revised to
    require hardened derivation ("Key Derivation"). Coins paid to such an address
    can be found and spent only with these keys, which is the sole reason this
    helper exists (``--legacy-keys`` on scan_coin.py / scanner.py /
    spend_coin.py). The CHIP forbids this derivation: it must NEVER be used for a
    new address, and generate_address.py does not offer it.
    """
    master = SecretKey.from_seed(Mnemonic(phrase).to_seed(""))
    return SilentPaymentKeys.from_secret_keys(
        master.derive_unhardened_path(_LEGACY_UNHARDENED_SCAN_PATH),
        master.derive_unhardened_path(_LEGACY_UNHARDENED_SPEND_PATH),
    )


def watch_only_keys(scan_sk_hex: str, spend_pk_hex: str):
    """Parse a watch-only key pair: scan SECRET key hex + spend PUBLIC key hex.

    Returns ``(scan_sk, spend_pk)`` as SDK ``SecretKey`` / ``PublicKey`` — all a
    scanner needs (CHIP-0057 "Scanning a Spend Group"). Raises ``ValueError`` on
    malformed hex, a wrong length, a scan key that is zero or not below the group
    order, a spend key that is not a valid G1 element, or a spend key that is the
    identity element.
    """
    scan_sk_bytes = bytes.fromhex(_strip(scan_sk_hex))
    spend_pk_bytes = bytes.fromhex(_strip(spend_pk_hex))
    if len(scan_sk_bytes) != 32:
        raise ValueError(f"scan secret key must be 32 bytes, got {len(scan_sk_bytes)}")
    if scan_sk_bytes == bytes(32):
        raise ValueError("scan secret key must not be zero")
    if len(spend_pk_bytes) != 48:
        raise ValueError(f"spend public key must be 48 bytes, got {len(spend_pk_bytes)}")
    scan_sk = SecretKey.from_bytes(scan_sk_bytes)
    spend_pk = PublicKey.from_bytes(spend_pk_bytes)
    if spend_pk.is_infinity() or not spend_pk.is_valid():
        raise ValueError("spend public key is not a valid non-identity G1 element")
    return scan_sk, spend_pk


def _network(testnet: bool = True):
    return SilentPaymentNetwork.Testnet if testnet else SilentPaymentNetwork.Mainnet


def encode_silent_payment_address(keys, network=SilentPaymentNetwork.Testnet):
    """Encode the canonical (unlabeled) SP address via the SDK encoder.

    ``SilentPaymentKeys.unlabeled_address(network).encode()`` — a CHIP-0057 v0
    address (version character ``q``).
    """
    return keys.unlabeled_address(network).encode()


def labeled_address(keys, m: int, network=SilentPaymentNetwork.Testnet) -> str:
    """Encode the LABELED (m>=1) SP address via the SDK.

    m=0 is reserved for change; the SDK raises on the reserved label (use
    ``change_address``). Recover the labeled spend pk (B_m) for display via
    ``decode_silent_payment_address(addr)[1]``.
    """
    return keys.labeled_address(network, m).encode()


def change_address(keys, network=SilentPaymentNetwork.Testnet) -> str:
    """Encode the wallet's own CHANGE address (reserved label m = 0) via the SDK.

    CHIP-0057 "Change Detection": a wallet MUST NOT hand this address out. The
    scanner always checks the change label and reports a match as label 0.
    """
    return keys.change_address(network).encode()


def encode_silent_payment_address_from_bytes(
    scan_pk: bytes, spend_pk: bytes, testnet: bool = True
) -> str:
    """Encode two 48-byte public keys as a CHIP-0057 v0 address via the SDK.

    The SDK validates both keys: a key that is not a valid element of the G1
    subgroup, or is the identity element, raises ``ValueError``.
    """
    return SilentPaymentAddress(
        PublicKey.from_bytes(bytes(scan_pk)),
        PublicKey.from_bytes(bytes(spend_pk)),
        _network(testnet),
    ).encode()


def decode_silent_payment_address(address):
    """Decode an SP address via the SDK decoder, returning (scan_pk, spend_pk).

    The SDK implements the CHIP-0057 versioned format: v0 needs exactly 96 payload
    bytes, v1-30 use the first 96 bytes, v31 is rejected, and both keys must be
    valid non-identity elements of the G1 subgroup. Raises ``ValueError`` on any
    invalid address.
    """
    decoded = SilentPaymentAddress.decode(address)
    return decoded.scan_pk, decoded.spend_pk


def silent_payment_address_is_testnet(address) -> bool:
    """Decode (and so validate) an SP address; True for ``tspxch``, False for ``spxch``."""
    return SilentPaymentAddress.decode(address).network == SilentPaymentNetwork.Testnet


def generate_label(scan_sk, m: int):
    """Label ``m`` of a scan key via the SDK: ``(label_scalar, label_pk)``.

    ``label_scalar`` is an SDK ``ScalarField`` and ``label_pk`` a ``PublicKey``
    (CHIP-0057 "Label Generation"). m = 0 is the reserved change label.
    """
    label = SilentPayments.generate_label(scan_sk, m)
    return label.scalar, label.public_key


# ---------------------------------------------------------------------------
# Sender wallet-key derivation (keep send_payment.py SDK-free)
#
# send_payment.py gets the wallet's BIP-39 mnemonic + a per-coin wallet
# derivation index; it must NOT import chia_wallet_sdk to turn those into key
# objects. These helpers derive the wallet keys ENTIRELY through the SDK along
# the standard unhardened path m/12381/8444/2/<index>, so the script stays
# SDK-free and all BLS math stays on the SDK side of the FFI: never re-derive a
# synthetic offset in Python.
# ---------------------------------------------------------------------------
_WALLET_PATH = (12381, 8444, 2)  # m/12381/8444/2/<index> (unhardened)


def _wallet_secret_key(mnemonic: str, index: int):
    """Derive the unhardened wallet ``SecretKey`` at m/12381/8444/2/<index>.

    Seed via ``Mnemonic(mnemonic).to_seed("")`` -> ``SecretKey.from_seed(seed)``,
    then the standard path through ``derive_unhardened``.
    """
    sk = SecretKey.from_seed(Mnemonic(mnemonic).to_seed(""))
    for step in _WALLET_PATH:
        sk = sk.derive_unhardened(step)
    return sk.derive_unhardened(index)


def wallet_keys(mnemonic: str, index: int):
    """Derive the sender's wallet keys for a mnemonic + wallet index via the SDK.

    Returns ``(wallet_pk, wallet_sk, synthetic_sk)`` as SDK key objects:

    * ``wallet_sk``  — the RAW (un-synthesized) wallet ``SecretKey`` at
      m/12381/8444/2/<index>.
    * ``wallet_pk``  — ``wallet_sk.public_key()`` (the RAW wallet ``PublicKey``).
    * ``synthetic_sk`` — ``wallet_sk.derive_synthetic()`` (the SIGNING key).

    The caller (send_payment.py) feeds the RAW ``wallet_pk`` / ``wallet_sk`` into
    ``build_silent_payment_send``'s ``inputs`` (the build helper handles the
    raw-vs-synthetic split internally) and the ``synthetic_sk`` list into
    ``build_signed_spend_bundle`` for signing — so the script never calls
    ``.derive_synthetic()`` on a raw SDK object itself.
    """
    wallet_sk = _wallet_secret_key(mnemonic, index)
    return wallet_sk.public_key(), wallet_sk, wallet_sk.derive_synthetic()


def wallet_puzzle_hash(mnemonic: str, index: int) -> bytes:
    """Return the standard p2 puzzle hash for a wallet mnemonic + index via the SDK.

    Builds the standard p2 puzzle for the SYNTHETIC wallet pk at index and returns
    its tree hash (the standard puzzle synthesizes the offset internally). Lets
    send_payment.py build its derivation-index -> puzzle-hash lookup without
    importing the SDK or send-side crypto.
    """
    wallet_pk, _wallet_sk, _synthetic_sk = wallet_keys(mnemonic, index)
    clvm = Clvm()
    spend = clvm.standard_spend(wallet_pk.derive_synthetic(), clvm.delegated_spend([]))
    return bytes(spend.puzzle.tree_hash())


def wallet_address_puzzle_hash(address: str, testnet: bool = True) -> bytes:
    """Decode a standard wallet address (``txch1...`` / ``xch1...``) to its puzzle hash.

    The SDK's ``Address.decode`` checks the bech32m encoding and checksum. Raises
    ``ValueError`` on an undecodable address, on a prefix other than the network's
    (``txch`` for testnet, ``xch`` for mainnet — a silent payment address
    ``tspxch1...`` is not a wallet address), and on a payload that is not 32 bytes.
    """
    expected = "txch" if testnet else "xch"
    decoded = Address.decode(address)  # ValueError on a bad encoding / checksum
    if decoded.prefix != expected:
        raise ValueError(
            f"expected a {expected}1... wallet address, got prefix {decoded.prefix!r}"
        )
    puzzle_hash = bytes(decoded.puzzle_hash)
    if len(puzzle_hash) != 32:
        raise ValueError(f"address payload is {len(puzzle_hash)} bytes, expected 32")
    return puzzle_hash


def default_change_puzzle_hash(mnemonic: str) -> bytes:
    """Return the index-0 wallet p2 puzzle hash — the change destination.

    The standard p2 puzzle hash for the index-0 wallet synthetic key.
    """
    return wallet_puzzle_hash(mnemonic, 0)


def derive_one_time_puzzle_hash(scan_pk, spend_pk, aggregated_sender_sk, input_hash, k=0):
    """Derive the one-time puzzle hash for a silent-payment output (send primitive).

    ``SilentPayments.derive_one_time_puzzle_hash``. ``k`` defaults to 0 (the first
    output for this scan key). ``aggregated_sender_sk`` is the ``SecretKey``
    returned by ``aggregate_sender_sks``; ``spend_pk`` is the second key of the
    recipient's address (B_spend, or B_m for a labeled or change address).
    """
    return SilentPayments.derive_one_time_puzzle_hash(
        scan_pk, spend_pk, aggregated_sender_sk, input_hash, k
    )


def compute_input_hash(coin_ids, aggregated_sender_pk):
    """Compute the CHIP-0057 input hash via the SDK -> ``ScalarField``."""
    return SilentPayments.compute_input_hash(coin_ids, aggregated_sender_pk)


def tweak_data_from_block_spends(coin_spends, additions):
    """Extract tweak data from block spends via the SDK -> ``TweakData``.

    Preserves the parent-coin asymmetry: ``coin_spends`` are the SPENT (parent)
    coins, ``additions`` are the output coins.
    """
    return SilentPayments.tweak_data_from_block_spends(coin_spends, additions)


def scan_from_tweaks(scan_sk, spend_pk, data, labels, k_max=shared.K_MAX):
    """Scan tweak data for the recipient's coins via the SDK.

    Needs the scan SECRET key and the spend PUBLIC key only (CHIP-0057 "Scanning a
    Spend Group") — it runs on a watch-only device. Each returned ``DetectedSilentPaymentCoin``
    carries ``k``, ``label`` and ``tweak`` (the combined ``(t_k + label_scalar)
    mod r``), not a spendable key; ``derive_onetime_sk`` turns the tweak into the
    one-time secret key once the spend secret key is at hand.

    ``k_max`` defaults to ``shared.K_MAX`` (the CHIP's K_max, 2400); the SDK caps a
    larger value at 2400. ``labels`` is a ``LabelRegistry`` (``label_registry``).
    The change label m = 0 is ALWAYS checked, registered or not, and a match is
    reported as label 0. Several detections can share one puzzle hash: every coin
    that carries a matching one-time puzzle hash is reported.
    """
    return SilentPayments.scan_from_tweaks(scan_sk, spend_pk, data, labels, k_max)


def derive_onetime_sk(spend_sk, tweak):
    """The one-time secret key of a detected coin: ``(spend_sk + tweak) mod r``.

    The only step of receiving a silent payment that needs the spend SECRET key
    (CHIP-0057 "Spending"). ``tweak`` is a detection's combined tweak: an SDK
    ``ScalarField`` (``DetectedSilentPaymentCoin.tweak``), or its 32-byte / hex form as
    stored in a ``detections_to_records`` record. The coin is spent with the
    SYNTHETIC key of the result (``build_spend_to_address``).
    """
    if isinstance(tweak, str):
        tweak = bytes.fromhex(_strip(tweak))
    if isinstance(tweak, (bytes, bytearray)):
        if len(tweak) != 32:
            raise ValueError(f"tweak must be 32 bytes, got {len(tweak)}")
        tweak = ScalarField.from_bytes(bytes(tweak))
    return SilentPayments.derive_onetime_sk(spend_sk, tweak)


# ---------------------------------------------------------------------------
# Scan-side marshalers
#
# Pure data-shuffling around the existing scan primitives — ZERO crypto, ZERO
# chain I/O. These keep the SDK types (Coin / CoinSpend / LabelRegistry /
# DetectedSilentPaymentCoin) behind the chokepoint: the root scripts
# (scan_coin.py / scanner.py) pass plain coinset dicts + hex in and receive
# plain dicts out, never touching a chia_wallet_sdk type. The SDK owns every
# grouping/ECDH/derivation decision (tweak_data_from_block_spends /
# scan_from_tweaks above); these helpers only translate the coinset wire shapes
# into the SDK's typed inputs and the DetectedSilentPaymentCoin results back into dicts.
# ---------------------------------------------------------------------------
def _strip(h):
    """Strip a leading ``0x`` from a coinset hex field (no-op on non-str/bare hex).

    coinset records carry ``0x``-prefixed hex (``"0x" + parent.hex()``); the
    scripts normalize with ``h[2:] if h.startswith("0x")``. This mirrors that
    exactly so ``bytes.fromhex`` accepts the value.
    """
    return h[2:] if isinstance(h, str) and h.startswith("0x") else h


def coin_spend_from_record(coin_record, puzzle_reveal_hex, solution_hex):
    """Marshal a coinset coin record + its puzzle/solution hex into an SDK ``CoinSpend``.

    ``coin_record`` is either a bare coin dict
    ``{"parent_coin_info","puzzle_hash","amount"}`` or a ``{"coin": <coin dict>}``
    removal/addition wrapper (both shapes appear across coinset getters); it is
    normalized to the inner coin dict. Builds ``Coin(parent, ph, amount)`` and
    wraps it with the puzzle reveal + solution bytes into a ``CoinSpend``.

    The coin id is NOT pre-computed here — the SDK derives it from
    ``Coin(...).coin_id()`` (double-computing the id invites an
    amount-serialization boundary mismatch). Coin/CoinSpend stay behind the
    adapter chokepoint; the caller feeds the SPENT (parent) coin as the CoinSpend
    so the parent-coin input-hash asymmetry is preserved by
    tweak_data_from_block_spends.
    """
    coin = coin_record.get("coin", coin_record)
    sdk_coin = Coin(
        bytes.fromhex(_strip(coin["parent_coin_info"])),
        bytes.fromhex(_strip(coin["puzzle_hash"])),
        coin["amount"],
    )
    return CoinSpend(
        sdk_coin,
        bytes.fromhex(_strip(puzzle_reveal_hex)),
        bytes.fromhex(_strip(solution_hex)),
    )


def coin_from_addition(addition):
    """Marshal a coinset addition record into an SDK ``Coin`` (output coin).

    ``addition`` is either a bare coin dict or a ``{"coin": <coin dict>}`` wrapper;
    it is normalized to the inner coin dict. Builds ``Coin(parent, ph, amount)``
    for the CREATED/output coin fed to ``tweak_data_from_block_spends`` as an
    addition. The coin id is delegated to the SDK (``Coin(...).coin_id()``);
    nothing is pre-computed or attached here. The SDK Coin type stays behind the
    chokepoint.
    """
    coin = addition.get("coin", addition)
    return Coin(
        bytes.fromhex(_strip(coin["parent_coin_info"])),
        bytes.fromhex(_strip(coin["puzzle_hash"])),
        coin["amount"],
    )


def cat_from_parent_spend(parent_coin_spend, coin):
    """The SDK ``Cat`` of a CAT coin, rebuilt from its parent's spend.

    ``parent_coin_spend`` is the SDK ``CoinSpend`` of the coin's parent (for
    example ``coin_spend_from_record`` over the parent's coinset record, puzzle
    reveal and solution); ``coin`` is the CAT coin, an SDK ``Coin`` or a coinset
    record (bare or ``{"coin": ...}``). The SDK parses the parent's puzzle and
    solution (``Puzzle.parse_child_cats``) and gives every CAT child with its
    asset id, inner puzzle hash, hidden puzzle hash and lineage proof; the child
    whose coin id is ``coin``'s is returned — the value ``build_silent_payment_send``
    takes as an input's ``"cat"``.

    Raises ``ValueError`` if ``coin`` is not a CAT child of that spend (the parent
    is not a CAT spend, or none of its children is ``coin``).
    """
    if isinstance(coin, dict):
        coin = coin_from_addition(coin)
    want = bytes(coin.coin_id())
    clvm = Clvm()
    try:
        puzzle = clvm.deserialize(bytes(parent_coin_spend.puzzle_reveal))
        solution = clvm.deserialize(bytes(parent_coin_spend.solution))
        children = puzzle.puzzle().parse_child_cats(parent_coin_spend.coin, solution)
    except Exception as exc:  # a malformed parent: not a CAT parent of this coin
        raise ValueError(
            f"coin {want.hex()} is not a CAT child of the given parent spend: {exc}"
        ) from exc
    for child in children or []:
        if bytes(child.coin.coin_id()) == want:
            return child
    raise ValueError(f"coin {want.hex()} is not a CAT child of the given parent spend")


def label_registry(scan_sk, label_indices):
    """Build an SDK ``LabelRegistry`` registering each label index m >= 1.

    Registers a label point for every requested custom label m (>= 1) via
    ``register(scan_sk, m)``. The change label m = 0 is not registered here because
    the SDK scanner always checks it on its own and reports a match as label 0
    (CHIP-0057: "labels SHOULD always contain the change label"). Pass an empty
    ``label_indices`` (``[]``) to scan for unlabeled and change outputs only — the
    returned registry is ``.is_empty()``.

    The registry is bound to ``scan_sk``: the SDK refuses to register a label
    with another scan key, or to scan with a registry of another one.

    The LabelRegistry SDK type stays behind the chokepoint: the caller passes plain
    int indices and feeds the result straight to ``scan_from_tweaks``.
    """
    reg = LabelRegistry(scan_sk)
    for m in label_indices:
        if m >= 1:
            reg.register(scan_sk, m)
    return reg


def wrapper_to_record(wrapper):
    """Plain-dict form of an SDK ``SilentPaymentWrapper`` (``None`` for XCH).

    ``{"asset_id": hex, "hidden_puzzle_hash": hex or None}``: the asset of a CAT
    output (CHIP-0057 "Extension to CATs"), with the hidden puzzle hash of a
    revocable CAT (CHIP-0038). Pure data shuffling; the wrap itself is the SDK's.
    """
    if wrapper is None:
        return None
    hidden = wrapper.hidden_puzzle_hash
    return {
        "asset_id": bytes(wrapper.asset_id).hex(),
        "hidden_puzzle_hash": None if hidden is None else bytes(hidden).hex(),
    }


def detections_to_records(detections, block_height=None):
    """Normalize SDK ``DetectedSilentPaymentCoin`` results into plain dicts (no SDK types out).

    Maps each ``DetectedSilentPaymentCoin`` to
    ``{"coin_id", "parent_coin_id", "puzzle_hash", "coin_puzzle_hash", "amount",
    "block_height", "k", "label", "tweak", "wrapper"}`` with all bytes fields
    hex-encoded — so scan_coin.py / scanner.py report detections without ever
    touching a chia_wallet_sdk type. ``k`` is the output index; ``label`` is
    ``None`` for an unlabeled output, 0 for change, or the int m for a labeled
    hit. ``tweak`` (hex) is the combined ``(t_k + label_scalar) mod r`` — the
    spend handoff. A record holds NO secret key:
    ``derive_onetime_sk(spend_sk, record["tweak"])`` yields the one-time key when
    the coin is spent. (The tweak is still private data: together with the address
    it links the coin to its recipient.)

    ``wrapper`` is ``None`` for an XCH output and
    ``{"asset_id": hex, "hidden_puzzle_hash": hex or None}`` for an output in a
    CAT (``wrapper_to_record``). ``puzzle_hash`` is always the BARE one-time
    puzzle hash (the CAT's inner puzzle hash, which a wallet shows as the
    address); ``coin_puzzle_hash`` is the puzzle hash of the coin on chain, read
    from the SDK's ``DetectedSilentPaymentCoin.coin()`` (the wrapped one for a CAT, equal to
    ``puzzle_hash`` for XCH). No wrapping is computed here.
    """
    return [
        {
            "coin_id": bytes(d.coin_id).hex(),
            "parent_coin_id": bytes(d.parent_coin_id).hex(),
            "puzzle_hash": bytes(d.puzzle_hash).hex(),
            "coin_puzzle_hash": bytes(d.coin().puzzle_hash).hex(),
            "amount": d.amount,
            "block_height": block_height,
            "k": d.k,
            "label": d.label,
            "tweak": bytes(d.tweak.to_bytes()).hex(),
            "wrapper": wrapper_to_record(d.wrapper),
        }
        for d in detections
    ]


# ---------------------------------------------------------------------------
# Send-build pipeline
#
# Drives the SDK Spends/Action.silent_payment_send pipeline end-to-end and returns the UNSIGNED
# CoinSpends. The SDK emits the one-time CREATE_COIN, change, fee, synthetic-key
# derivation, multi-input ECDH aggregation, and the cyclic opcode-64
# ASSERT_CONCURRENT_SPEND binding INTERNALLY at finish time — Python only selects
# coins (the caller), registers keys, applies the action, and standard-spends each
# pending coin. Crypto stays on the SDK side of the FFI: never re-derive a
# tweak/offset in Python.
#
# Canonical sequence: the SDK's pyo3/tests/test_silent_payments.py
# (test_unlabeled_e2e single, test_multi_input_e2e multi).
# ---------------------------------------------------------------------------
def build_silent_payment_send(
    sp_address, inputs, change_puzzle_hash, amount, fee=0, testnet=True, *, asset_id=None
):
    """Run the SDK ``Spends``/``Action.silent_payment_send`` pipeline -> UNSIGNED ``CoinSpend``s.

    Inputs may be XCH coins and CAT coins (CHIP-0057 "Extension to CATs"); they
    form ONE spend group across assets (one key sum, one tweak point, one ``k``
    counter), which the SDK binds and derives. ``asset_id`` selects what the
    recipient is paid in: ``None`` pays XCH (``Action.silent_payment_send`` with
    ``Id.xch()``), the 32-byte asset id of a CAT pays that CAT (the same action
    with ``Id.existing(asset_id)``), whose output the SDK layers under
    the CAT puzzle and hints with the one-time puzzle hash. The CAT must be held
    by an input. CAT change goes to the sender's standard CAT at
    ``change_puzzle_hash``.

    Handles a single input (no binding condition is emitted) and multiple inputs
    (two or more coins: ALL input keys registered + the cyclic opcode-64
    ``ASSERT_CONCURRENT_SPEND`` binding the SDK builds internally).
    ``Relation.AssertConcurrent`` is ALWAYS passed to ``prepare``: the SDK requires
    it whenever the transaction spends two or more XCH coins, counting an
    intermediate coin it may itself create (and then includes in the key sum), and
    it emits nothing when only one coin is spent.

    Raises ``ValueError`` if the address is invalid, if it is for the other
    network (CHIP-0057: a sender SHOULD reject an address whose human-readable
    part does not match the network it transacts on), if a CAT input's
    ``puzzle_hash`` is not its inner puzzle hash, or if the SDK rejects the send
    (zero key sum, missing or non-synthetic key, an asset no input holds, ...),
    with the SDK's message.

    Args:
        sp_address: the recipient's silent-payment address (``tspxch1…`` on
            testnet).
        inputs: list of per-input dicts, each carrying ``parent_coin_info``
            (bytes), ``puzzle_hash`` (bytes, the input coin's p2 puzzle hash),
            ``amount`` (int), and the RAW (un-synthesized) SDK keys ``wallet_pk``
            (``PublicKey``) and ``wallet_sk`` (``SecretKey``). A CAT input also
            carries ``"cat"``: the SDK ``Cat`` (``cat_from_parent_spend``); its
            coin is the one spent, and its ``puzzle_hash`` is the INNER standard
            puzzle hash, under which the keys are registered as for XCH.
        change_puzzle_hash: the sender's change p2 puzzle hash (bytes).
        amount: the send amount (int), in mojos of the paid asset.
        fee: optional network fee (int); ``Action.fee`` is appended only when > 0.
        testnet: the network being transacted on (default True — the scripts are
            testnet11-only); the address must be for that network.
        asset_id: keyword-only; ``None`` (default) pays XCH, a 32-byte CAT asset
            id pays that CAT.

    Returns:
        list of UNSIGNED SDK ``CoinSpend`` objects (sign via ``sign_coin_spends``
        / ``build_signed_spend_bundle``).

    Key-role split:
        pass the RAW wallet secret key of each input to
        ``prepare_with_silent_payment_keys`` (``SilentPaymentSecretKey``) — the
        SDK synthesizes the synthetic key INTERNALLY (``derive_synthetic``,
        default hidden puzzle) and derives the public key from it, so the ECDH
        runs on the synthetic sender key that matches the coin's standard
        puzzle; a runtime guard refuses a key whose synthetic public key is not
        the one curried into the coin's puzzle. The SDK does not keep the keys:
        they are given for this one call. SEPARATELY, the
        standard-spend/signing role still passes the SYNTHETIC pk
        (``wallet_pk.derive_synthetic()``) to ``clvm.standard_spend`` because the
        input coins sit at a synthetic-key p2 puzzle hash, which synthesizes
        inside ``puzzle_for_pk``.
    """
    recipient = SilentPaymentAddress.decode(sp_address)  # validates version + both keys
    if recipient.network != _network(testnet):
        raise ValueError(
            "silent payment address is for the wrong network "
            f"(expected a {'tspxch' if testnet else 'spxch'} address)"
        )

    clvm = Clvm()
    spends = Spends(clvm, change_puzzle_hash)
    for inp in inputs:
        cat = inp.get("cat")
        if cat is None:
            spends.add_xch(Coin(inp["parent_coin_info"], inp["puzzle_hash"], inp["amount"]))
            continue
        # A CAT coin: the SDK spends it under its CAT layer (finished.spend());
        # the keys are registered under, and the pending spend found by, its
        # inner standard puzzle hash.
        if bytes(cat.info.p2_puzzle_hash) != bytes(inp["puzzle_hash"]):
            raise ValueError(
                "a CAT input's puzzle_hash must be its inner puzzle hash "
                f"{bytes(cat.info.p2_puzzle_hash).hex()}"
            )
        spends.add_cat(cat)

    paid_in = Id.xch() if asset_id is None else Id.existing(bytes(asset_id))
    actions = [Action.silent_payment_send(paid_in, recipient, amount, None)]
    if fee > 0:
        actions.append(Action.fee(fee))

    # The RAW wallet secret key of every input, by its p2 puzzle hash. The SDK
    # takes them for the prepare call only and synthesizes the synthetic key
    # itself (derive_synthetic, default hidden puzzle); passing already-synthetic
    # keys here would double-synthesize. The SDK checks that each key's synthetic
    # public key is the one curried into the coin's puzzle, so a mismatched key
    # fails loud rather than producing an unspendable coin.
    silent_payment_keys = [
        SilentPaymentSecretKey(inp["puzzle_hash"], inp["wallet_sk"]) for inp in inputs
    ]

    # Bind the inputs: Relation.AssertConcurrent makes every spent coin assert
    # its predecessor (a closed opcode-64 cycle), which is how a scanner
    # reconstructs the spend group. The SDK refuses a silent-payment send that
    # spends two or more XCH coins without it, and it counts intermediate coins
    # (created and spent inside the transaction), which the caller cannot predict —
    # so it is passed unconditionally. With a single spent coin no condition is
    # emitted. Optional arguments must be passed explicitly in this wheel.
    #
    # The SDK aggregates the group's SYNTHETIC secret keys itself (intermediate
    # coins included) and fails on a zero sum, so no separate guard runs here; its
    # zero-sum error is re-raised with the CHIP-0057 message.
    try:
        deltas = spends.apply(actions)
        finished = spends.prepare_with_silent_payment_keys(
            deltas, Relation.AssertConcurrent, silent_payment_keys
        )
    except ValueError as exc:
        _raise_zero_key_sum(exc)
    except Exception as exc:  # any other SDK error: surface its message as ValueError
        raise ValueError(str(exc)) from exc

    # Standard-spend each pending coin with the SYNTHETIC pk.
    # A CAT coin's pending spend is its inner standard spend, found by its inner
    # puzzle hash; the SDK wraps it in the CAT layer at finished.spend().
    pk_by_ph = {inp["puzzle_hash"]: inp["wallet_pk"] for inp in inputs}
    for pending in finished.pending_spends():
        wallet_pk = pk_by_ph[pending.p2_puzzle_hash()]
        finished.insert(
            pending.coin().coin_id(),
            clvm.standard_spend(
                wallet_pk.derive_synthetic(),
                clvm.delegated_spend(pending.conditions()),
            ),
        )

    finished.spend()
    return clvm.coin_spends()


def recipient_one_time_puzzle_hash(coin_spends, change_puzzle_hash):
    """Parse the recipient one-time CREATE_COIN puzzle hash from built CoinSpends.

    Runs each CoinSpend's STANDARD (p2) spend (one shared ``Clvm`` allocator —
    see ``sign_coin_spends`` for why), walks the emitted conditions, and returns
    the first CREATE_COIN puzzle hash that is NOT the sender's change puzzle
    hash. This is the bare one-time puzzle hash the SDK derived via ECDH — so
    send_payment.py can display the matching ``tspxch``/``txch`` address without
    re-deriving any crypto.

    A CAT coin spend is not run as a whole: its full puzzle creates every coin
    at ``wrap(W, inner_puzzle_hash)``, so the payment would come out wrapped and
    the sender's CAT change (at ``wrap(W, change_puzzle_hash)``) would not match
    ``change_puzzle_hash``. The SDK parses the CAT layer
    (``Puzzle.parse_cat``) and only its inner standard spend is run, whose
    CREATE_COINs name the bare one-time puzzle hash and the bare change puzzle
    hash, as for an XCH coin.

    Returns ``bytes`` (the one-time puzzle hash) or ``None`` if no recipient
    CREATE_COIN is found (the caller falls back gracefully).
    """
    clvm = Clvm()
    for cs in coin_spends:
        puzzle = clvm.deserialize(bytes(cs.puzzle_reveal))
        solution = clvm.deserialize(bytes(cs.solution))
        cat = puzzle.puzzle().parse_cat(cs.coin, solution)
        if cat is not None:
            puzzle, solution = cat.p2_puzzle.program, cat.p2_solution
        output = puzzle.run(solution, _MAX_COST, False)
        for condition in output.value.to_list():
            create_coin = condition.parse_create_coin()
            if create_coin is None:
                continue
            if create_coin.puzzle_hash != change_puzzle_hash:
                return create_coin.puzzle_hash
    return None


# ---------------------------------------------------------------------------
# Spend-build helper — standard-spend a DETECTED one-time coin.
#
# This is the OPPOSITE of
# ``build_silent_payment_send`` (which DRIVES the ``Spends``/``Action.silent_payment_send``
# pipeline to CREATE a silent payment). Here we already hold a detected one-time
# coin (a ``DetectedSilentPaymentCoin`` from ``scan_from_tweaks``) and its one-time secret
# key (``derive_onetime_sk(spend_sk, detection.tweak)``), and spend it with a plain
# standard spend + a single CREATE_COIN to a known destination puzzle hash — the
# ``clvm.standard_spend`` + ``clvm.spend_coin`` recipe, NOT ``Spends``/``Action``.
#
# Canonical source: the SDK's pyo3/tests/test_silent_payments.py
# (test_unlabeled_e2e) — detect -> onetime_sk(spend_sk) -> derive_synthetic ->
# create_coin -> delegated_spend -> standard_spend(synthetic_pk, …) -> spend_coin
# -> coin_spends.
#
# Allocator discipline: ONE ``Clvm`` for the whole build; do NOT share it with the
# signer — ``coin_spends()`` serializes to bytes and ``sign_coin_spends``
# re-deserializes into its OWN allocator.
#
# Rules this helper follows: the synthetic offset is never re-derived in Python
# (always ``derive_synthetic``; see the design rules at the top of this file);
# the ``(nil dp nil)`` solution blob is never hand-built (``clvm.delegated_spend``
# emits the exact tree); the coin id is never pre-computed (the SDK ``Coin`` owns
# it); and the ``Coin`` is built INSIDE the adapter from plain bytes/int, never by
# the caller.
# ---------------------------------------------------------------------------
def build_spend_to_address(onetime_sk, coin, dest_puzzle_hash, amount, fee=0):
    """Standard-spend a detected one-time coin to ``dest_puzzle_hash`` -> UNSIGNED CoinSpends.

    Args:
        onetime_sk: the one-time SDK ``SecretKey`` of the coin, from
            ``derive_onetime_sk(spend_sk, detection.tweak)`` — the detection itself
            carries only the tweak. Synthesized internally via
            ``derive_synthetic()`` — the curried/signing key is the SYNTHETIC pk,
            never the raw one-time sk.
        coin: the one-time coin to spend — either a ``DetectedSilentPaymentCoin``-like object
            exposing ``.parent_coin_id`` / ``.puzzle_hash`` / ``.amount``, OR a
            plain ``(parent_id, puzzle_hash, amount)`` tuple. The SDK ``Coin`` is
            built INSIDE this helper (kept behind the chokepoint); its coin id is
            delegated to the SDK, never pre-computed.
            A detection that carries a ``wrapper`` (an output in a CAT) is
            refused with ``ValueError``: this builder makes a bare standard spend,
            which is not how a CAT coin is spent.
        dest_puzzle_hash: the destination p2 puzzle hash (bytes) — typically the
            recipient's STANDARD wallet ``m/.../2/0`` (``wallet_puzzle_hash``); the
            single CREATE_COIN pays it.
        amount: the CREATE_COIN amount (int) — the full coin amount when ``fee=0``.
        fee: optional network fee (int, default 0). With ``fee=0`` the CREATE_COIN
            pays the full ``amount`` and NO ``reserve_fee`` is emitted. With
            ``fee>0`` the CREATE_COIN amount is reduced by the fee and a
            ``reserve_fee(fee)`` condition is appended (never emit the full amount +
            a reserve_fee).

    Returns:
        list of UNSIGNED SDK ``CoinSpend`` objects. Signing is done SEPARATELY by
        ``build_signed_spend_bundle([onetime_sk.derive_synthetic()])`` /
        ``sign_coin_spends`` (the signer re-deserializes into its OWN ``Clvm``).

    Raises:
        ValueError: ``coin`` is a detection of an output in a CAT (its
            ``wrapper`` is set). Nothing is built.
    """
    # A CAT output is a coin under the CAT layer: a bare standard spend of the
    # one-time puzzle would not match the coin on chain. Refuse it before building.
    wrapper = getattr(coin, "wrapper", None)
    if wrapper is not None:
        raise ValueError(
            "spending a silent payment output in a CAT is not supported by this "
            f"builder: {shared.asset_description(wrapper_to_record(wrapper))}"
        )

    # Normalize the coin to (parent_id, puzzle_hash, amount) without leaking the
    # SDK Coin type to the caller — accept a DetectedSilentPaymentCoin-like object or a tuple.
    if hasattr(coin, "parent_coin_id"):
        parent_id = bytes(coin.parent_coin_id)
        coin_ph = bytes(coin.puzzle_hash)
        coin_amount = coin.amount
    else:
        parent_id, coin_ph, coin_amount = coin
        parent_id = bytes(parent_id)
        coin_ph = bytes(coin_ph)

    # Build the SDK Coin INSIDE the chokepoint; coin id delegated to the SDK.
    sdk_coin = Coin(parent_id, coin_ph, coin_amount)

    # The curried/signing key is the SYNTHETIC pk (the one-time coin's p2 ph
    # synthesizes inside puzzle_for_pk), so the built reveal tree hash == coin ph.
    synthetic_pk = onetime_sk.derive_synthetic().public_key()

    # ONE Clvm for the whole build (do NOT share with the signer).
    clvm = Clvm()
    create_amount = amount - fee if fee > 0 else amount
    conditions = [clvm.create_coin(bytes(dest_puzzle_hash), create_amount, None)]
    if fee > 0:
        conditions.append(clvm.reserve_fee(fee))

    delegated = clvm.delegated_spend(conditions)
    standard = clvm.standard_spend(synthetic_pk, delegated)
    clvm.spend_coin(sdk_coin, standard)
    return clvm.coin_spends()


# ---------------------------------------------------------------------------
# Manual-signing seam
#
# The SDK pyo3 wheel exports NO transaction signer: `sign_transaction` lives only
# in the chia-sdk-test crate (simulator-only), unreachable from the wheel. The
# exported surface is SecretKey.sign(message) + Signature.aggregate([...]). So we
# re-implement the Rust signer in Python.
#
# Sign what the SDK actually emits (robust to any extra signed conditions): run
# each CoinSpend's puzzle against its solution, walk the emitted conditions, and
# for every AGG_SIG_ME(public_key, message) sign the CONSENSUS message with the
# matching synthetic SK and aggregate.
#
# CONSENSUS AUGMENTATION: Chia validates an AGG_SIG_ME signature over
# `message || coin_id || agg_sig_me_additional_data`, NOT over the bare `message`
# the condition carries. `parse_agg_sig_me().message` is only the first segment
# (the 32-byte delegated-puzzle hash for the standard puzzle); signing it verbatim
# yields a signature the full node ACCEPTS into the mempool but silently DROPS at
# validation (never block-included). So we append `cs.coin.coin_id()`
# (per-CoinSpend) and `shared.TESTNET11_GENESIS` (the testnet11
# agg_sig_me_additional_data, byte-identical to the node's
# get_aggsig_additional_data 37a90eb5…) before signing. The standard puzzle emits
# one AGG_SIG_ME per coin signed by the SYNTHETIC pk.
# ---------------------------------------------------------------------------
_MAX_COST = 11_000_000_000  # CLVM cost ceiling for Program.run (matches scanner.py)


def sign_coin_spends(coin_spends, synthetic_secret_keys):
    """Manually sign the SDK-emitted ``AGG_SIG_ME`` conditions -> aggregated ``Signature``.

    Args:
        coin_spends: list of SDK ``CoinSpend`` (typically from
            ``build_silent_payment_send``).
        synthetic_secret_keys: list of SDK ``SecretKey`` already in SYNTHETIC
            form (the caller passes ``wallet_sk.derive_synthetic()``). The SIGNING
            key is the synthetic sk, NOT the raw wallet sk.

    Returns:
        the aggregated SDK ``Signature`` over every emitted ``AGG_SIG_ME``.

    Raises:
        ValueError: if an emitted ``AGG_SIG_ME`` public_key has no matching
            synthetic SK — a signing-key mismatch fails loudly (never silently
            drops a signature, which would yield an invalid bundle).
    """
    sk_by_pk = {sk.public_key().to_bytes(): sk for sk in synthetic_secret_keys}

    # Deserialize SDK CoinSpend bytes into SDK Programs via Clvm.deserialize.
    # NOTE: do NOT use Program.from_bytes — chia_rs and chia_wallet_sdk BOTH bind
    # methods onto the same `builtins.Program` class (pyo3 class collision), so
    # Program.from_bytes is unreliable across import orders and rejects the SDK's
    # own bytes type ("Argument 'bytes' has incorrect type"). Clvm.deserialize is
    # the SDK's own, collision-proof deserializer.
    clvm = Clvm()
    sigs = []
    for cs in coin_spends:
        # Per-CoinSpend coin id: the AGG_SIG_ME message is augmented with the id of
        # the coin being spent (consensus rule), so it MUST be recomputed per spend.
        coin_id = bytes(cs.coin.coin_id())
        puzzle = clvm.deserialize(bytes(cs.puzzle_reveal))
        solution = clvm.deserialize(bytes(cs.solution))
        output = puzzle.run(solution, _MAX_COST, False)
        for condition in output.value.to_list():
            agg_sig_me = condition.parse_agg_sig_me()
            if agg_sig_me is None:
                continue
            pk_bytes = agg_sig_me.public_key.to_bytes()
            sk = sk_by_pk.get(pk_bytes)
            if sk is None:
                raise ValueError(
                    "no synthetic secret key matches an emitted AGG_SIG_ME public key "
                    "— refusing to produce a partially-signed (invalid) bundle"
                )
            # Consensus message = condition message || coin_id || additional_data.
            message = bytes(agg_sig_me.message) + coin_id + shared.TESTNET11_GENESIS
            sigs.append(sk.sign(message))

    return Signature.aggregate(sigs)


def build_signed_spend_bundle(coin_spends, synthetic_secret_keys):
    """Compose a signed SDK ``SpendBundle`` from unsigned CoinSpends + synthetic SKs.

    ``SpendBundle(coin_spends, sign_coin_spends(coin_spends, synthetic_secret_keys))``.
    Feed the result to ``sdk_bundle_to_wire_dict`` for broadcast (wired to
    ``coinset.push_tx`` / Sage). The aggregated signature is a REAL (non-infinity)
    G2 the wire bridge serializes byte-equally.
    """
    return SpendBundle(
        coin_spends, sign_coin_spends(coin_spends, synthetic_secret_keys)
    )


# ---------------------------------------------------------------------------
# Maker-silent offers and settled-payment sweeps
#
# A maker-silent offer (CHIP-0057 "Payments through Settlement Coins"): the maker
# spends its own coin, offers XCH at the settlement payment puzzle hash, REQUESTS
# a CAT payment to its own silent payment address (``Action.silent_payment_requested``:
# the maker derives the one-time puzzle hash p0 from its own spend group, k = 0,
# lists the notarized payment ``(p0 amount (p0))`` for the taker to settle, and
# asserts the settlement coin's announcement), and sends its change silently to
# its change address (k = 1, label 0). ``Offer.from_input_spend_bundle`` adds the
# listing of the requested payment; ``encode_offer`` gives the ``offer1...`` text.
#
# Allocator rule: every SDK object that holds CLVM
# (``Offer``, ``RequestedPayments``, ``AssetInfo``, the actions of
# ``requested_payments()``) belongs to the ``Clvm`` it was made in; using it with
# another ``Clvm`` panics in Rust (``PanicException``, a ``BaseException`` that
# ``except Exception`` does not catch). So each helper below makes ONE ``Clvm``
# for its offer/spend object graph, and no SDK offer object leaves a helper: the
# helpers take and return text, bytes, plain dicts and SDK ``SpendBundle`` values
# (bytes-backed, safe to pass on). Helpers that sign or rebuild a ``Cat`` call
# ``sign_coin_spends`` / ``cat_from_parent_spend``, which work on serialized
# bytes in their own allocator.
# ---------------------------------------------------------------------------
def _bytes32(value, what: str) -> bytes:
    """A 32-byte value from hex (``0x`` optional) or bytes; ``ValueError`` otherwise."""
    if isinstance(value, str):
        try:
            value = bytes.fromhex(_strip(value))
        except ValueError as exc:
            raise ValueError(f"{what} is not hex: {value!r}") from exc
    value = bytes(value)
    if len(value) != 32:
        raise ValueError(f"{what} must be 32 bytes, got {len(value)}")
    return value


def build_maker_silent_offer(mnemonic, maker_coin, asset_id, offered, requested, *, wallet_index=0):
    """Build a maker-silent offer that gives XCH for a CAT paid to the maker silently.

    The maker spends ONE XCH coin of its standard wallet: ``offered`` mojos go to
    the settlement payment puzzle hash (the offered coin), ``requested`` mojos of
    the CAT ``asset_id`` are requested at the maker's own unlabeled silent payment
    address (k = 0 of the maker's spend group: the CHIP's ``(p0 amount (p0))``
    notarized payment, nonce ``Offer.nonce([maker coin ID])``, asserted by the
    maker's spend), and the rest of the coin goes silently to the maker's change
    address (k = 1, label 0) — the layout of CHIP-0057 Test Vector 12. No maker
    fee. The offer is signed for testnet11 (``sign_coin_spends``).

    Args:
        mnemonic: the maker's BIP-39 phrase. Its HARDENED silent payment keys
            (``keys_from_mnemonic``) receive the payment and the change; its
            standard wallet keys at m/12381/8444/2/<wallet_index> own the coin.
        maker_coin: a coinset coin dict (bare or ``{"coin": ...}``) at the
            standard puzzle hash of ``wallet_index``.
        asset_id: the requested CAT's 32-byte asset ID (hex or bytes).
        offered: XCH mojos offered, above 0 and below the coin's amount.
        requested: CAT mojos requested, above 0.
        wallet_index: keyword-only, the coin's wallet index (default 0).

    Keys: the RAW wallet sk goes to ``prepare_with_silent_payment_keys`` (the SDK
    synthesizes it for the ECDH); the SYNTHETIC pk is curried into the
    standard spend and the SYNTHETIC sk signs.

    Returns ``{"offer": "offer1...", "nonce", "maker_coin_id", "asset_id" (hex),
    "offered", "requested", "change", "requested_address" (tspxch...)}``.

    Raises ``ValueError`` for an asset ID that is not 32 bytes, a coin that is not
    at the wallet index's standard puzzle hash, an offered amount not strictly
    between 0 and the coin's amount, a requested amount not above 0, or an SDK
    rejection (with its message).
    """
    asset_id = _bytes32(asset_id, "asset_id")
    coin = coin_from_addition(maker_coin)
    maker_ph = wallet_puzzle_hash(mnemonic, wallet_index)
    if bytes(coin.puzzle_hash) != maker_ph:
        raise ValueError(
            f"the maker coin's puzzle hash {bytes(coin.puzzle_hash).hex()} is not the standard "
            f"puzzle hash of wallet index {wallet_index} ({maker_ph.hex()})"
        )
    if not 0 < offered < coin.amount:
        raise ValueError(
            f"offered must be above 0 and below the maker coin's amount {coin.amount}, got {offered}"
        )
    if requested <= 0:
        raise ValueError(f"requested must be above 0, got {requested}")

    keys = keys_from_mnemonic(mnemonic)
    wallet_pk, wallet_sk, synthetic_sk = wallet_keys(mnemonic, wallet_index)
    change = coin.amount - offered
    nonce = bytes(Offer.nonce([coin.coin_id()]))
    requested_address = keys.unlabeled_address(SilentPaymentNetwork.Testnet)

    clvm = Clvm()
    spends = Spends(clvm, maker_ph)
    spends.add_xch(coin)
    silent_payment_keys = [SilentPaymentSecretKey(maker_ph, wallet_sk)]  # the RAW key
    # This order puts the CAT payment at k = 0 and the change at k = 1 (label 0).
    actions = [
        Action.send(Id.xch(), Constants.settlement_payment_hash(), offered, None),
        Action.silent_payment_requested(Id.existing(asset_id), requested_address, requested, nonce),
        Action.silent_payment_send(
            Id.xch(), keys.change_address(SilentPaymentNetwork.Testnet), change, None
        ),
    ]
    try:
        deltas = spends.apply(actions)
        finished = spends.prepare_with_silent_payment_keys(
            deltas, Relation.AssertConcurrent, silent_payment_keys
        )
    except ValueError as exc:
        _raise_zero_key_sum(exc)
    except Exception as exc:  # any other SDK error: surface its message as ValueError
        raise ValueError(str(exc)) from exc
    for pending in finished.pending_spends():
        finished.insert(
            pending.coin().coin_id(),
            clvm.standard_spend(wallet_pk.derive_synthetic(), clvm.delegated_spend(pending.conditions())),
        )
    outputs = finished.spend()
    bundle = build_signed_spend_bundle(clvm.coin_spends(), [synthetic_sk])
    # The SAME clvm: the requested payments and asset info belong to it. The
    # maker's spend already asserts the settlement announcement, so no
    # RequestedPayments.assertions are added again.
    offer = Offer.from_input_spend_bundle(
        clvm, bundle, outputs.silent_payment_requests(), outputs.silent_payment_asset_info()
    )
    return {
        "offer": encode_offer(offer.to_spend_bundle()),
        "nonce": nonce.hex(),
        "maker_coin_id": bytes(coin.coin_id()).hex(),
        "asset_id": asset_id.hex(),
        "offered": offered,
        "requested": requested,
        "change": change,
        "requested_address": requested_address.encode(),
    }


def build_detected_sweep(spend_sk, records, cat_parent_spends, dest_puzzle_hash, fee):
    """Spend detected silent payment outputs, XCH and CAT, to one standard puzzle hash.

    One transaction (``Spends``) over every detected coin: the CAT outputs go back
    to the wallet's ordinary CAT at ``dest_puzzle_hash`` (wrapped, hinted with the
    memo ``(dest_puzzle_hash)`` so a wallet finds it), the XCH outputs less the fee
    to ``dest_puzzle_hash``. A CAT cannot pay an XCH fee, so a fee needs an XCH
    record in the sweep (the maker's silent change, in the demo). The coins are
    bound with ``Relation.AssertConcurrent``.

    Args:
        spend_sk: the recipient's spend SECRET key (``keys.spend_sk()``). Each
            coin's one-time key is ``derive_onetime_sk(spend_sk, record["tweak"])``
            and its SYNTHETIC form is curried into the standard spend and signs.
        records: ``detections_to_records`` dicts WITH their ``"tweak"`` (in memory
            only; the tweak never needs to be stored).
        cat_parent_spends: maps a CAT record's ``parent_coin_id`` (hex) to that
            parent's block spend ``{coin, puzzle_reveal, solution}`` (a
            ``coinset.get_block_spends`` entry); the ``Cat`` and its lineage proof
            are rebuilt from it (``cat_from_parent_spend``).
        dest_puzzle_hash: the destination standard puzzle hash (32 bytes or hex).
        fee: the network fee in mojos (``Action.fee`` when above 0).

    Returns ``{"bundle": the signed SDK SpendBundle (opaque to the caller),
    "spent": [coin ID hex], "expected": [{"id", "parent", "puzzle_hash", "amount",
    "asset_id" (hex or None)}], "fee": fee}``, ``expected`` being the new coins.

    Raises ``ValueError`` when there is nothing to sweep, when the fee is negative,
    when fee > 0 and no record is XCH ("a CAT cannot pay an XCH fee"), when the
    fee is not below the XCH total, when a CAT record has no parent entry or its
    rebuilt CAT does not match the record, or when the SDK rejects the build.
    """
    dest = _bytes32(dest_puzzle_hash, "dest_puzzle_hash")
    if not records:
        raise ValueError("nothing to sweep: no detection records")
    if fee < 0:
        raise ValueError(f"fee must not be negative, got {fee}")
    xch_total = sum(r["amount"] for r in records if r["wrapper"] is None)
    if fee > 0 and xch_total == 0:
        raise ValueError("a CAT cannot pay an XCH fee: add an XCH detection to the sweep")
    if fee > 0 and fee >= xch_total:
        raise ValueError(f"the fee {fee} is not below the XCH swept ({xch_total} mojos)")
    parents = {_strip(k).lower(): v for k, v in cat_parent_spends.items()}

    clvm = Clvm()
    spends = Spends(clvm, dest)
    pk_by_ph = {}
    synthetic_sks = []
    spent = []
    for record in records:
        onetime_synthetic_sk = derive_onetime_sk(spend_sk, record["tweak"]).derive_synthetic()
        bare_ph = _bytes32(record["puzzle_hash"], "a record's puzzle_hash")
        coin = Coin(
            _bytes32(record["parent_coin_id"], "a record's parent_coin_id"),
            _bytes32(record["coin_puzzle_hash"], "a record's coin_puzzle_hash"),
            record["amount"],
        )
        if record["wrapper"] is None:
            if bytes(coin.puzzle_hash) != bare_ph:
                raise ValueError(f"XCH record {record['coin_id']}: coin puzzle hash is not its puzzle hash")
            spends.add_xch(coin)
        else:
            entry = parents.get(_strip(record["parent_coin_id"]).lower())
            if entry is None:
                raise ValueError(
                    f"CAT record {record['coin_id']} has no parent spend "
                    f"(parent {record['parent_coin_id']}) to rebuild its lineage from"
                )
            parent_spend = coin_spend_from_record(entry["coin"], entry["puzzle_reveal"], entry["solution"])
            cat = cat_from_parent_spend(parent_spend, coin)
            if bytes(cat.info.p2_puzzle_hash) != bare_ph:
                raise ValueError(f"CAT record {record['coin_id']}: the CAT's inner puzzle hash is not its puzzle hash")
            if bytes(cat.info.asset_id).hex() != record["wrapper"]["asset_id"]:
                raise ValueError(f"CAT record {record['coin_id']}: the CAT is not in the record's asset")
            spends.add_cat(cat)
        pk_by_ph[bare_ph] = onetime_synthetic_sk.public_key()
        synthetic_sks.append(onetime_synthetic_sk)
        spent.append(bytes(coin.coin_id()).hex())

    try:
        deltas = spends.apply([Action.fee(fee)] if fee > 0 else [])
        finished = spends.prepare(deltas, Relation.AssertConcurrent)
    except Exception as exc:  # an SDK error: surface its message as ValueError
        raise ValueError(str(exc)) from exc
    for pending in finished.pending_spends():
        synthetic_pk = pk_by_ph.get(bytes(pending.p2_puzzle_hash()))
        if synthetic_pk is None:
            raise ValueError(f"no one-time key for pending spend at {bytes(pending.p2_puzzle_hash()).hex()}")
        finished.insert(
            pending.coin().coin_id(),
            clvm.standard_spend(synthetic_pk, clvm.delegated_spend(pending.conditions())),
        )
    outputs = finished.spend()
    bundle = build_signed_spend_bundle(clvm.coin_spends(), synthetic_sks)

    def _coin(c, asset):
        return {
            "id": bytes(c.coin_id()).hex(),
            "parent": bytes(c.parent_coin_info).hex(),
            "puzzle_hash": bytes(c.puzzle_hash).hex(),
            "amount": c.amount,
            "asset_id": asset,
        }

    expected = [_coin(c, None) for c in outputs.xch()]
    for asset in outputs.cats():
        asset_hex = bytes(asset.as_existing()).hex()
        expected.extend(_coin(cat.coin, asset_hex) for cat in outputs.cat(asset))
    return {"bundle": bundle, "spent": spent, "expected": expected, "fee": fee}


def coin_id_hex(coin) -> str:
    """The coin ID (hex) of a coinset coin dict (bare or ``{"coin": ...}``), from the SDK.

    ``shared.compute_coin_id`` encodes an amount of 0 as one zero byte instead of
    Chia's empty atom (a divergence pinned in tests/test_sdk_parity.py), so it
    gives a wrong ID for a zero-amount coin, such as the CAT settlement coin of a
    take. The SDK's ``Coin.coin_id()`` is right for every amount.
    """
    return bytes(coin_from_addition(coin).coin_id()).hex()


_OP_AGG_SIG_ME = 50
_OP_CREATE_COIN = 51
_OP_RESERVE_FEE = 52
_OP_ASSERT_PUZZLE_ANNOUNCEMENT = 63


def _program_hex(program) -> str:
    """An atom as hex; a list (e.g. a memo list) in CLVM text (``unparse``)."""
    atom = program.to_atom()
    return bytes(atom).hex() if atom is not None else program.unparse()


def _memos_record(memos):
    """A payment's memos as a list of hex atoms (``None`` without a memo list).

    Never ``str(memos)``: the SDK's ``Program.__str__`` does not return a string.
    """
    if memos is None:
        return None
    items = memos.to_list()
    if items is None:
        return memos.unparse()
    return [_program_hex(item) for item in items]


def _coin_record(coin) -> dict:
    return {
        "id": bytes(coin.coin_id()).hex(),
        "parent": bytes(coin.parent_coin_info).hex(),
        "puzzle_hash": bytes(coin.puzzle_hash).hex(),
        "amount": coin.amount,
    }


def _run_conditions(clvm, puzzle_reveal: bytes, solution: bytes) -> list:
    """The conditions of a spend: its puzzle reveal run on its solution, as consensus does.

    ``[{"opcode": int, "args": [hex atom or CLVM text]}]``. Raises ``ValueError``
    when the puzzle does not run (for example a CAT listing spend of an offer,
    which runs only inside a CAT ring).
    """
    output = clvm.deserialize(puzzle_reveal).run(clvm.deserialize(solution), _MAX_COST, False)
    return [
        {"opcode": items[0].to_int(), "args": [_program_hex(arg) for arg in items[1:]]}
        for items in (condition.to_list() for condition in output.value.to_list())
    ]


def spend_conditions(block_spend) -> list:
    """The conditions of one ``get_block_spends`` entry (``{"coin", "puzzle_reveal", "solution"}``).

    The same reader ``inspect_offer`` uses, in one ``Clvm`` per call:
    ``[{"opcode": int, "args": [hex atom or CLVM text]}]``. Raises ``ValueError``
    when the spend's puzzle does not run on its solution.
    """
    return _run_conditions(
        Clvm(), bytes.fromhex(_strip(block_spend["puzzle_reveal"])), bytes.fromhex(_strip(block_spend["solution"]))
    )


def cat_puzzle_hash(asset_id, inner_puzzle_hash) -> bytes:
    """The puzzle hash of a CAT coin of ``asset_id`` around ``inner_puzzle_hash`` (the wheel's).

    Both arguments are 32 bytes, as hex (``0x`` optional) or bytes.
    """
    return bytes(_wheel_cat_puzzle_hash(_bytes32(asset_id, "asset ID"), _bytes32(inner_puzzle_hash, "inner puzzle hash")))


def settlement_puzzle_hash(asset_id=None) -> bytes:
    """The settlement payment puzzle hash of offers (``Constants.settlement_payment_hash()``).

    With ``asset_id``, the puzzle hash of the settlement coin of that CAT (the
    settlement puzzle under the CAT layer).
    """
    bare = bytes(Constants.settlement_payment_hash())
    return bare if asset_id is None else cat_puzzle_hash(asset_id, bare)


def inspect_offer(offer_text) -> dict:
    """Parse an ``offer1...`` text with the SDK's offer parser into plain data.

    The same parse a taker makes (``decode_offer`` + ``Offer.from_spend_bundle``,
    what Sage's take does), in one ``Clvm``. Returns:

    * ``"requested_xch"``: ``[{"nonce", "payments": [{"puzzle_hash", "amount",
      "memos": [hex, ...] or None}]}]``
    * ``"requested_cats"``: ``{asset hex: [notarized payment as above]}``
    * ``"cat_hidden_puzzle_hashes"``: ``{asset hex: hex or None}`` (asset info)
    * ``"offered_xch"``: ``[{"id", "parent", "puzzle_hash", "amount"}]``
    * ``"coin_spends"``: ``[{"id", "parent", "puzzle_hash", "amount",
      "puzzle_reveal_hash", "standard_synthetic_pk",
      "conditions": [{"opcode": int, "args": [hex or CLVM text]}] or None}]``:
      the tree hash of the spend's puzzle reveal (consensus requires it to equal
      the coin's puzzle hash), the synthetic public key curried into the reveal
      when it is the standard puzzle (hex, else ``None``), and the conditions
      from running each spend's puzzle on its solution (``None`` for a spend
      that does not run on its own, such as the listing of a requested CAT
      payment, which runs only inside a CAT ring)
    * ``"aggregated_signature"``: hex

    Raises ``ValueError`` for a text that does not decode as an offer.
    """
    try:
        bundle = decode_offer(str(offer_text).strip())
    except Exception as exc:  # the SDK raises ValueError for a bad text
        raise ValueError(f"not an SDK offer text: {exc}") from exc
    clvm = Clvm()
    try:
        offer = Offer.from_spend_bundle(clvm, bundle)
    except Exception as exc:
        raise ValueError(f"the offer does not parse: {exc}") from exc
    requested = offer.requested_payments()

    def notarized(np):
        return {
            "nonce": bytes(np.nonce).hex(),
            "payments": [
                {"puzzle_hash": bytes(p.puzzle_hash).hex(), "amount": p.amount, "memos": _memos_record(p.memos)}
                for p in np.payments
            ],
        }

    asset_info = offer.asset_info()
    cat_ids = [bytes(a) for a in requested.cat_asset_ids()]
    cat_ids += [bytes(a) for a in asset_info.cat_asset_ids() if bytes(a) not in cat_ids]
    hidden = {}
    for asset in cat_ids:
        cat_info = asset_info.cat(asset)
        value = None if cat_info is None else cat_info.hidden_puzzle_hash
        hidden[asset.hex()] = None if value is None else bytes(value).hex()

    coin_spends = []
    for cs in bundle.coin_spends:
        record = _coin_record(cs.coin)
        puzzle = clvm.deserialize(bytes(cs.puzzle_reveal))
        record["puzzle_reveal_hash"] = bytes(puzzle.tree_hash()).hex()
        record["standard_synthetic_pk"] = _standard_synthetic_pk(clvm, puzzle)
        try:
            record["conditions"] = _run_conditions(clvm, bytes(cs.puzzle_reveal), bytes(cs.solution))
        except ValueError:  # does not run on its own (a CAT listing spend)
            record["conditions"] = None
        coin_spends.append(record)

    return {
        "requested_xch": [notarized(np) for np in requested.xch()],
        "requested_cats": {
            bytes(asset).hex(): [notarized(np) for np in requested.cats(asset)]
            for asset in requested.cat_asset_ids()
        },
        "cat_hidden_puzzle_hashes": hidden,
        "offered_xch": [_coin_record(c) for c in offer.offered_xch()],
        "coin_spends": coin_spends,
        "aggregated_signature": bytes(bundle.aggregated_signature.to_bytes()).hex(),
    }


def _standard_synthetic_pk(clvm, puzzle):
    """The synthetic public key (hex) curried into a standard-puzzle reveal, else ``None``.

    The standard puzzle (``p2_delegated_puzzle_or_hidden_puzzle``) curries one
    argument, the synthetic public key. The module is recognized by its tree hash,
    taken from the SDK's own standard puzzle.
    """
    curried = puzzle.uncurry()
    if curried is None or len(curried.args) != 1:
        return None
    reference = clvm.standard_spend(PublicKey.infinity(), clvm.delegated_spend([])).puzzle.uncurry()
    if bytes(curried.program.tree_hash()) != bytes(reference.program.tree_hash()):
        return None
    atom = curried.args[0].to_atom()
    return None if atom is None or len(bytes(atom)) != 48 else bytes(atom).hex()


def _clvm_int(atom_hex: str) -> int:
    """A CLVM integer atom (signed big-endian; empty is 0)."""
    return int.from_bytes(bytes.fromhex(atom_hex), "big", signed=True) if atom_hex else 0


def check_maker_offer(offer_text, mnemonic, maker_coin, asset_id, offered, requested, *, wallet_index=0):
    """Check a maker-silent offer text against CHIP-0057's settlement rule.

    Recomputes **DeriveSettlementOutputs** for the maker's one-coin spend group
    (``SilentPayments.derive_settlement_outputs``: the CAT payment at k = 0 to
    the maker's unlabeled address, settled; the change at k = 1 to its change
    address, label 0, not settled; nonce ``Offer.nonce([maker coin ID])``) and
    compares the offer file with it, then checks the maker's signature over the
    consensus message ``message || coin_id || testnet11 genesis``.

    The maker spend is bound to the maker: its puzzle reveal must hash to the
    maker coin's puzzle hash and be the standard puzzle of the maker's own
    synthetic key (derived from ``mnemonic`` at ``wallet_index``), every
    AGG_SIG_ME must name that key, and the signature is verified under that key,
    never under keys the file names.

    Args as ``build_maker_silent_offer``: the group coin is built with the
    SYNTHETIC wallet sk (``SilentPaymentGroupCoin.from_coin`` refuses a raw key).

    Returns ``[{"name", "ok", "detail"}]``, never raising for a bad offer: a text
    that does not decode is the failing check "offer text decodes as an SDK
    offer" and the other checks are then skipped; conditions that do not parse
    as the checks read them (a short CREATE_COIN, an AGG_SIG_ME with an extra
    argument or an invalid public key, ...) are the failing check "the offer's
    conditions parse", after the checks made before the error.
    """
    checks = []

    def check(name, ok, detail=""):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        return bool(ok)

    try:
        info = inspect_offer(offer_text)
    except Exception as exc:  # inspect_offer raises ValueError; anything else fails the same check
        check("offer text decodes as an SDK offer", False, str(exc))
        return checks
    check("offer text decodes as an SDK offer", True)

    asset = _bytes32(asset_id, "asset_id")
    coin = coin_from_addition(maker_coin)
    maker_id = bytes(coin.coin_id())
    keys = keys_from_mnemonic(mnemonic)
    _wallet_pk, _wallet_sk, synthetic_sk = wallet_keys(mnemonic, wallet_index)
    maker_pk = synthetic_sk.public_key()             # the maker's SYNTHETIC public key
    maker_synthetic_pk = bytes(maker_pk.to_bytes())
    wrapper = SilentPaymentWrapper(asset, None)
    nonce = bytes(Offer.nonce([maker_id]))
    change = coin.amount - offered
    settlement_ph = bytes(Constants.settlement_payment_hash())
    try:
        derived = SilentPayments.derive_settlement_outputs(
            [SilentPaymentGroupCoin.from_coin(coin, synthetic_sk, None)],       # SYNTHETIC sk
            [
                SilentPaymentSettlementRecipient(
                    keys.scan_pk(), keys.unlabeled_address(SilentPaymentNetwork.Testnet).spend_pk,
                    wrapper, True, requested,
                ),
                SilentPaymentSettlementRecipient(
                    keys.scan_pk(), keys.change_address(SilentPaymentNetwork.Testnet).spend_pk,
                    None, False, change,
                ),
            ],
            [],
            nonce,
        )
        settlement_output = bytes(derived.settlement_outputs[0])
        announcement = bytes(derived.announcements[0])
        (change_output,) = derived.group_outputs
    except Exception as exc:  # e.g. a change amount that is not positive
        check("the CHIP-0057 settlement outputs derive for the maker's group", False, str(exc))
        return checks

    # Everything below reads the offer's own conditions: a malformed one (a
    # CREATE_COIN without an amount, an AGG_SIG_ME with an extra argument or an
    # invalid public key) is the failing check "the offer's conditions parse".
    try:
        # The request.
        check("no XCH is requested", info["requested_xch"] == [], f"{len(info['requested_xch'])} XCH request(s)")
        cats = info["requested_cats"]
        one_cat = check(
            "exactly one CAT notarized payment, in the asset",
            list(cats) == [asset.hex()] and len(cats[asset.hex()]) == 1,
            f"requested assets {sorted(cats)}",
        )
        notarized = cats[asset.hex()][0] if one_cat else None
        check(
            "its nonce is Offer.nonce of the maker coin",
            notarized is not None and notarized["nonce"] == nonce.hex(),
            "" if notarized is None else f"nonce {notarized['nonce']}",
        )
        payment_ok, detail = False, "no single CAT notarized payment"
        if notarized is not None and len(notarized["payments"]) == 1:
            payment = notarized["payments"][0]
            p0 = payment["puzzle_hash"]
            payment_ok = (
                payment["amount"] == requested
                and payment["memos"] == [p0]
                and bytes(wrapper.wrap(bytes.fromhex(p0))) == settlement_output
            )
            detail = f"({p0}, {payment['amount']}, {payment['memos']}); derived wrap(W, p0) {settlement_output.hex()}"
        check("the payment is (p0, requested, (p0)) and wrapping p0 gives the derived settlement output",
              payment_ok, detail)
        check("the asset has no hidden puzzle hash", info["cat_hidden_puzzle_hashes"].get(asset.hex()) is None)

        # The offered coin.
        offered_coins = info["offered_xch"]
        check(
            "exactly one offered XCH coin, at the settlement payment hash, for the offered amount, "
            "child of the maker coin",
            len(offered_coins) == 1
            and offered_coins[0]["puzzle_hash"] == settlement_ph.hex()
            and offered_coins[0]["amount"] == offered
            and offered_coins[0]["parent"] == maker_id.hex(),
            f"{offered_coins}",
        )

        # The maker coin's spend.
        maker_spends = [s for s in info["coin_spends"] if s["id"] == maker_id.hex()]
        maker_spend = maker_spends[0] if len(maker_spends) == 1 else None
        coin_ph = bytes(coin.puzzle_hash).hex()
        check(
            "the maker spend's puzzle reveal hashes to the maker coin's puzzle hash",
            maker_spend is not None and maker_spend["puzzle_reveal_hash"] == coin_ph,
            f"{len(maker_spends)} maker spend(s)" if maker_spend is None
            else f"reveal {maker_spend['puzzle_reveal_hash']}; coin {coin_ph}",
        )
        check(
            f"the maker spend's puzzle is the standard puzzle of the maker's index-{wallet_index} synthetic key",
            maker_spend is not None and maker_spend["standard_synthetic_pk"] == maker_synthetic_pk.hex(),
            "" if maker_spend is None else f"curried key {maker_spend['standard_synthetic_pk']}",
        )
        conditions = maker_spend["conditions"] if maker_spend is not None else None
        conditions = conditions or []
        asserted = [c["args"][0] for c in conditions if c["opcode"] == _OP_ASSERT_PUZZLE_ANNOUNCEMENT]
        check(
            "the maker coin spend asserts exactly one puzzle announcement, equal to the derived one",
            asserted == [announcement.hex()],
            f"asserted {asserted}; derived {announcement.hex()}",
        )
        created = [(c["args"][0], _clvm_int(c["args"][1])) for c in conditions if c["opcode"] == _OP_CREATE_COIN]
        change_coin = (bytes(change_output.puzzle_hash).hex(), change)
        check(
            "the maker coin spend creates the change at the derived k = 1 puzzle hash, for the coin amount "
            "less the offered amount",
            change_output.k == 1 and change_output.wrapper is None and change_coin in created
            and change_output.amount == change,
            f"derived k {change_output.k} {change_coin[0]}; created {created}",
        )
        check(
            "the maker coin spend creates no other coin",
            len(maker_spends) == 1 and sorted(created) == sorted([change_coin, (settlement_ph.hex(), offered)]),
            f"created {created}",
        )
        others = [s for s in info["coin_spends"] if s["id"] != maker_id.hex()]
        listing_hashes = {settlement_ph.hex(), bytes(wrapper.wrap(settlement_ph)).hex()}
        check(
            "the bundle holds the maker coin spend and only zero-amount settlement listing spends besides",
            len(maker_spends) == 1
            and all(s["amount"] == 0 and s["puzzle_hash"] in listing_hashes for s in others),
            f"{len(maker_spends)} maker spend(s), others {[(s['puzzle_hash'], s['amount']) for s in others]}",
        )

        # The signature, over the consensus message (message || coin id ||
        # additional data), under the maker's own synthetic key: the keys the file
        # names are only compared with it.
        named, augmented, bare = [], [], []
        for spend in info["coin_spends"]:
            for condition in spend["conditions"] or []:
                if condition["opcode"] == _OP_AGG_SIG_ME:
                    pk_hex, message_hex = condition["args"]
                    named.append(bytes(PublicKey.from_bytes(bytes.fromhex(pk_hex)).to_bytes()))
                    bare.append(bytes.fromhex(message_hex))
                    augmented.append(bytes.fromhex(message_hex) + bytes.fromhex(spend["id"]) + shared.TESTNET11_GENESIS)
        check(
            f"every AGG_SIG_ME in the offer names the maker's index-{wallet_index} synthetic key",
            bool(named) and all(pk == maker_synthetic_pk for pk in named),
            f"{len(named)} AGG_SIG_ME condition(s), "
            f"{sum(1 for pk in named if pk != maker_synthetic_pk)} naming another key",
        )
        signature = Signature.from_bytes(bytes.fromhex(info["aggregated_signature"]))
        maker_pks = [maker_pk] * len(augmented)
        check(
            "the aggregated signature verifies under the maker's synthetic key over message || coin_id || "
            "testnet11 genesis",
            bool(augmented) and PublicKey.aggregate_verify(maker_pks, augmented, signature),
            f"{len(augmented)} AGG_SIG_ME condition(s)",
        )
        check(
            "the same signature does not verify over the bare messages",
            bool(bare) and not PublicKey.aggregate_verify(maker_pks, bare, signature),
        )
    except Exception as exc:  # any parse error of the offer's conditions
        check("the offer's conditions parse", False, f"{type(exc).__name__}: {exc}")
        return checks
    check("the offer's conditions parse", True)
    return checks


def bundle_coin_flows(bundle) -> dict:
    """What a signed SDK ``SpendBundle`` spends and creates, read from the bundle itself.

    Runs every coin spend's puzzle reveal on its solution (as consensus does; a
    CAT spend's CREATE_COINs come out under the CAT layer). Returns
    ``{"spent": [coin], "created": [coin], "reserve_fee": mojos}``, each coin
    ``{"id", "parent", "puzzle_hash", "amount"}``; a created coin's parent is the
    coin whose spend made it. Raises ``ValueError`` when a spend does not run or a
    CREATE_COIN does not parse.
    """
    clvm = Clvm()
    spent, created, reserve_fee = [], [], 0
    for cs in bundle.coin_spends:
        coin = cs.coin
        spent.append(_coin_record(coin))
        for condition in _run_conditions(clvm, bytes(cs.puzzle_reveal), bytes(cs.solution)):
            args = condition["args"]
            if condition["opcode"] == _OP_CREATE_COIN:
                if len(args) < 2:
                    raise ValueError(f"a CREATE_COIN of coin {bytes(coin.coin_id()).hex()} has no amount")
                child = Coin(coin.coin_id(), _bytes32(args[0], "a CREATE_COIN puzzle hash"), _clvm_int(args[1]))
                created.append(_coin_record(child))
            elif condition["opcode"] == _OP_RESERVE_FEE and args:
                reserve_fee += _clvm_int(args[0])
    return {"spent": spent, "created": created, "reserve_fee": reserve_fee}


def bundle_bytes(bundle) -> bytes:
    """The serialized SDK ``SpendBundle`` (what ``scripts/node_cost.py`` reads)."""
    return bytes(bundle.to_bytes())


def bundle_id(bundle) -> str:
    """The spend bundle's ID: the hex of ``SpendBundle.hash()``."""
    return bytes(bundle.hash()).hex()


def wheel_spend_bundle_cost(bundle) -> int:
    """The wheel's cost of a bundle (``spend_bundle_cost``): a sanity check only.

    A node charges slightly more (the block generator's own bytes); the fee uses
    the node-exact cost from ``scripts/node_cost.py``.

    The cost is taken under testnet11's constants with no height, for which the
    SDK returns the larger of the costs before and after hard fork 2.
    """
    return int(spend_bundle_cost(bundle.coin_spends, ConsensusConstants.testnet11(), None))


def check_bundle_in_simulator(bundle, coins) -> None:
    """Check that a bundle is accepted: a fresh SDK ``Simulator`` holding ``coins``.

    ``coins`` are coinset coin dicts (bare or ``{"coin": ...}``) of the coins the
    bundle spends. The simulator runs the CLVM, checks the conditions and validates
    AGG_SIG_ME with testnet11 data, so a bare-message signature (one not over the
    consensus message) is caught.
    Raises ``ValueError`` with the simulator's message on a rejection.
    """
    sim = Simulator()
    for coin in coins:
        sim.insert_coin(coin_from_addition(coin))
    try:
        sim.new_transaction(bundle)
    except Exception as exc:  # the simulator's rejection
        raise ValueError(f"the simulator rejects the bundle: {exc}") from exc


def sdk_wheel_version() -> str:
    """The installed chia_wallet_sdk wheel's version (e.g. ``0.36.0+g9abcf704``)."""
    return importlib.metadata.version("chia_wallet_sdk")
