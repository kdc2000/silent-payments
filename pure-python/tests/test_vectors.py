"""
Test vectors for CHIP Silent Payments specification.

These tests generate and verify the intermediate cryptographic values
published in the CHIP's Test Cases section. Running these tests confirms
that the CHIP's test vectors are reproducible from the stated inputs
using the reference implementation.

Test Vectors 1 through 7 treat the recipients' scan and spend secret keys as
given values, so they are taken from hex constants (tests/common.py).
Test Vector 8 covers the hardened derivation of those keys from a mnemonic.
"""
import hashlib

from chia_rs import PrivateKey

from shared import (
    GROUP_ORDER,
    aggregate_sender_pks,
    aggregate_sender_sks,
    calculate_synthetic_secret_key,
    combine_spend_tweak,
    compute_input_hash,
    compute_shared_secret_full,
    create_silent_payment_outputs,
    decode_silent_payment_address,
    derive_onetime_pk_full,
    derive_onetime_sk_full,
    derive_output_tweak,
    derive_silent_payment_outputs,
    encode_silent_payment_address,
    generate_label,
    generate_labeled_address,
    generate_labeled_spend_pk,
    master_sk_to_scan_sk,
    master_sk_to_spend_sk,
    master_sk_to_wallet_sk,
    mnemonic_to_master_sk,
    own_change_recipient,
    puzzle_hash_for_pk,
    puzzle_hash_to_address,
    scalar_mult_g1,
    scan_for_silent_payment,
)
from tests.common import (
    RECIPIENT_A_SCAN_SK,
    RECIPIENT_A_SPEND_SK,
    RECIPIENT_B_SCAN_SK,
    RECIPIENT_B_SPEND_SK,
    TEST_MNEMONIC as TEST_MNEMONIC_1,
    output_coin,
)


def test_vector_1_single_output():
    """Test Vector 1: Single output payment with all intermediate values.

    Sender uses TEST_MNEMONIC_1 (wallet path); the recipient keys are given.
    Coin ID is SHA256("test-vector-1-coin").
    """
    # --- Key Derivation ---
    sender_master = mnemonic_to_master_sk(TEST_MNEMONIC_1)
    sender_wallet_sk = master_sk_to_wallet_sk(sender_master, 0)
    sender_syn_sk = calculate_synthetic_secret_key(sender_wallet_sk)
    sender_syn_pk = sender_syn_sk.get_g1()

    scan_sk = RECIPIENT_A_SCAN_SK
    scan_pk = scan_sk.get_g1()
    spend_sk = RECIPIENT_A_SPEND_SK
    spend_pk = spend_sk.get_g1()

    # Assert key derivation intermediate values
    assert bytes(sender_wallet_sk).hex() == "6c8d1a9f97413f8d8e8c158f5bc875b58b498de05c9109b4dc240280d32e2a31"
    assert bytes(sender_syn_sk).hex() == "5002eaf015c1c3a9694cc054e96273279732f4f963616ff89b6d4addcd678c7a"
    assert bytes(sender_syn_pk).hex() == "8d9a5ed9c9b1a58476b07262007c636d775f2a33f0533737f3b3b0eaf99a8c0c51b3f2d87dc03a657e07f1828ab760fa"
    assert bytes(scan_sk).hex() == "132567e4dec19a4f50d9e9a549f16283dfb5aa4ad1ffdb6a505fcfcc56a690f6"
    assert bytes(scan_pk).hex() == "a04f404bfbfdc9311736899fe32d2275bb007814510c3523529487ad7573607573ade20d31c75107b40331fff79ac896"
    assert bytes(spend_sk).hex() == "53d140b312a0e16316314274eb6398e15706d100fe8a754990540febd931b087"
    assert bytes(spend_pk).hex() == "8afc580192f44fab624f613369f792eff3220ea3ca822eb839ab2c9309e527dbf6f31e22e0831ba5088c952625a75c74"

    # Silent payment address
    sp_address = encode_silent_payment_address(bytes(scan_pk), bytes(spend_pk))
    assert sp_address.startswith("tspxch1")

    # --- Protocol Execution ---
    coin_id = hashlib.sha256(b"test-vector-1-coin").digest()
    assert coin_id.hex() == "5d759d2d97c03b1f6fe0657e91d25f6b7dd1311d6023271a1bcd35978a94a175"

    input_hash = compute_input_hash([coin_id], sender_syn_pk)
    assert hex(input_hash) == "0x38a1c8379cceb0fbebfdf3016707e54a1c7e9d21afb9489b9cc58f6055cc9411"

    # ECDH point S (for CHIP documentation)
    sender_scalar = int.from_bytes(bytes(sender_syn_sk), "big")
    adjusted_scalar = (input_hash * sender_scalar) % GROUP_ORDER
    ecdh_point = scalar_mult_g1(adjusted_scalar, scan_pk)
    assert bytes(ecdh_point).hex() == "aa15516b2b572ebedcd3c048c07189485f8374449923389534125e99763845700d6d84d8edaf73b6516874d9a798de09"

    shared_secret = compute_shared_secret_full(sender_syn_sk, scan_pk, input_hash)
    assert shared_secret.hex() == "aa15516b2b572ebedcd3c048c07189485f8374449923389534125e99763845700d6d84d8edaf73b6516874d9a798de09"

    tweak = derive_output_tweak(shared_secret, 0)
    assert hex(tweak) == "0x4fe606f09d9f66e5fd01801b940f4de9ef4d1349e9852b7b0d8091e102463990"

    onetime_pk = derive_onetime_pk_full(spend_pk, tweak)
    assert bytes(onetime_pk).hex() == "a88fd29dd2165432a0f6376844519d8f0a81f0377fa8775c5e996d7d2140b10cbb2c92532da2eda54c5451126a7b2547"

    puzzle_hash = puzzle_hash_for_pk(onetime_pk)
    assert puzzle_hash.hex() == "c634e0e39d1eac60ca7c7b04b8a91ab9f045c44f5bc5555d91f115d0861789db"

    address = puzzle_hash_to_address(puzzle_hash)
    assert address == "txch1cc6wpcuar6kxpjnu0vzt32g6h8cyt3z0t0z42hv37y2appsh38dszljxrl"

    # --- Verification ---
    # Scanner using b_scan + A produces the same puzzle hash
    detected = scan_for_silent_payment(
        scan_sk, spend_pk, sender_syn_pk, [coin_id], [output_coin(puzzle_hash)]
    )
    assert len(detected) == 1
    assert detected[0]["puzzle_hash"] == puzzle_hash
    assert detected[0]["spend_tweak"] == tweak

    # Recipient derives spending key from b_spend + t_0
    onetime_sk = derive_onetime_sk_full(spend_sk, detected[0]["spend_tweak"])
    assert bytes(onetime_sk).hex() == "2fc9a05086a2cb00dff8ea8875d10ec5f2964047e81144c59dd4a1cddb77ea16"
    assert onetime_sk.get_g1() == onetime_pk


def test_vector_2_multi_output():
    """Test Vector 2: Multi-output payment to two different recipients.

    Sender uses TEST_MNEMONIC_1. The keys of recipients A and B are given.
    Coin ID is SHA256("test-vector-2-coin").
    """
    # --- Key Derivation ---
    sender_master = mnemonic_to_master_sk(TEST_MNEMONIC_1)
    sender_wallet_sk = master_sk_to_wallet_sk(sender_master, 0)
    sender_syn_sk = calculate_synthetic_secret_key(sender_wallet_sk)
    sender_syn_pk = sender_syn_sk.get_g1()

    # Recipient A
    scan_sk_a = RECIPIENT_A_SCAN_SK
    scan_pk_a = scan_sk_a.get_g1()
    spend_pk_a = RECIPIENT_A_SPEND_SK.get_g1()

    # Recipient B
    scan_sk_b = RECIPIENT_B_SCAN_SK
    scan_pk_b = scan_sk_b.get_g1()
    spend_sk_b = RECIPIENT_B_SPEND_SK
    spend_pk_b = spend_sk_b.get_g1()

    # Assert recipient B key derivation
    assert bytes(scan_pk_b).hex() == "904b64222fcc0bcf254bcfadcd579cf0530b4fba7ed454f3e6d85799cc9f54913f048f1fb393e4acf1bbe56d09d73108"
    assert bytes(spend_pk_b).hex() == "99c454a391281b0c0c25ca8175d93ba9d6c4ce9dabe5a25e28b38c2e9ce66aabe50a73f64a477b212ce110dac1e79813"

    # --- Protocol Execution ---
    coin_id = hashlib.sha256(b"test-vector-2-coin").digest()
    assert coin_id.hex() == "b75c75c4787bade82b417272eff88ed90b3013a14b06c16be66b944856f378a2"

    input_hash = compute_input_hash([coin_id], sender_syn_pk)
    assert hex(input_hash) == "0x42b39c642d50849aa93f23c34085d80bb6a236cad4e0edd2841d526838c92b22"

    # Recipient A shared secret (same B_scan as vector 1)
    shared_secret_a = compute_shared_secret_full(sender_syn_sk, scan_pk_a, input_hash)
    assert shared_secret_a.hex() == "b3a1054387becefcca3549f7f3190b8b7f7de340f771a9a3579c132a44688f613ac18339e043d1efdfd2358d03933581"

    tweak_a = derive_output_tweak(shared_secret_a, 0)
    assert hex(tweak_a) == "0x198c4af3338a1e6bb69cc5db6da4e396b0dc2168661faed2a97f02b8c7ec984c"

    onetime_pk_a = derive_onetime_pk_full(spend_pk_a, tweak_a)
    assert bytes(onetime_pk_a).hex() == "b88ede672effe36f00c0edee93988b380d7921f32f368997767ba40f17764b63dbabe692eab367c50fdc785a480a1724"

    puzzle_hash_a = puzzle_hash_for_pk(onetime_pk_a)
    assert puzzle_hash_a.hex() == "307723ef25c57a2f1cbe72befc6405b45b6fe14bbc805f96f247bcc8932241ae"

    address_a = puzzle_hash_to_address(puzzle_hash_a)
    assert address_a == "txch1xpmj8me9c4az7897w2l0ceq9k3dklc2thjq9l9hjg77v3yezgxhq9g63ch"

    # Recipient B shared secret (different B_scan)
    shared_secret_b = compute_shared_secret_full(sender_syn_sk, scan_pk_b, input_hash)
    assert shared_secret_b.hex() == "8d81310a8aff8d1f15f2f5a828a9299a0031198e18ba556297bb6a618ec6df960bae6d49118c62005a004341868f1890"

    tweak_b = derive_output_tweak(shared_secret_b, 0)
    assert hex(tweak_b) == "0x667c974bebcc23e39416c28c2a53e6dc6a9148ad50359e34f621a94ff0512b3f"

    onetime_pk_b = derive_onetime_pk_full(spend_pk_b, tweak_b)
    assert bytes(onetime_pk_b).hex() == "aaa94c1c15da630beccd712c0683a53317d91367c11aa5ffa9fd0af51d1a7a09d427e281308357d70a2b6610f3642a0c"

    puzzle_hash_b = puzzle_hash_for_pk(onetime_pk_b)
    assert puzzle_hash_b.hex() == "a7c58d91f781cdf1671a4fbcc696243fc1706e2a8f4000de812625dafec6b564"

    address_b = puzzle_hash_to_address(puzzle_hash_b)
    assert address_b == "txch15lzcmy0hs8xlzec6f77vd93y8lqhqm323aqqph5pycja4lkxk4jqw5dznv"

    # Different recipients get different puzzle hashes and shared secrets
    assert puzzle_hash_a != puzzle_hash_b
    assert shared_secret_a != shared_secret_b

    # --- Verification via create_silent_payment_outputs ---
    outputs = create_silent_payment_outputs(
        sender_syn_sk, [coin_id],
        [(scan_pk_a, spend_pk_a), (scan_pk_b, spend_pk_b)]
    )
    assert outputs[0][1] == puzzle_hash_a
    assert outputs[1][1] == puzzle_hash_b

    # Scanner A detects their output
    detected_a = scan_for_silent_payment(
        scan_sk_a, spend_pk_a, sender_syn_pk, [coin_id],
        [output_coin(puzzle_hash_a), output_coin(puzzle_hash_b)]
    )
    assert len(detected_a) == 1
    assert detected_a[0]["puzzle_hash"] == puzzle_hash_a

    # Scanner B detects their output
    detected_b = scan_for_silent_payment(
        scan_sk_b, spend_pk_b, sender_syn_pk, [coin_id],
        [output_coin(puzzle_hash_a), output_coin(puzzle_hash_b)]
    )
    assert len(detected_b) == 1
    assert detected_b[0]["puzzle_hash"] == puzzle_hash_b


def test_vector_3_labeled_payment():
    """Test Vector 3: Labeled payment with label m=1.

    Sender uses TEST_MNEMONIC_1; the recipient keys are given. Recipient
    uses label m=1. Coin ID is SHA256("test-vector-3-coin").
    """
    # --- Key Derivation ---
    sender_master = mnemonic_to_master_sk(TEST_MNEMONIC_1)
    sender_wallet_sk = master_sk_to_wallet_sk(sender_master, 0)
    sender_syn_sk = calculate_synthetic_secret_key(sender_wallet_sk)
    sender_syn_pk = sender_syn_sk.get_g1()

    scan_sk = RECIPIENT_A_SCAN_SK
    scan_pk = scan_sk.get_g1()
    spend_sk = RECIPIENT_A_SPEND_SK
    spend_pk = spend_sk.get_g1()

    # Generate label m=1
    label_scalar, label_pk = generate_label(scan_sk, 1)
    assert hex(label_scalar) == "0x48fa440acca87f501b9984b5d23327d0b7766a4baa913dfb3001d412c48ce465"
    assert bytes(label_pk).hex() == "a6dcff3646739745ef7f3ba8e51808dac13765fa9d5e73386d3fbd7841e0773e02a0f8d91baf57d337954322bd06d80c"

    labeled_spend_pk = generate_labeled_spend_pk(spend_pk, label_pk)
    assert bytes(labeled_spend_pk).hex() == "965250fb8503cff4c244f360ab84075bfe2da01091745d0e8ce36024ab12e96277d1f02fbbe01cee412dd2ce1b7414c2"

    # Labeled silent payment address
    labeled_sp_address = encode_silent_payment_address(bytes(scan_pk), bytes(labeled_spend_pk))
    assert labeled_sp_address.startswith("tspxch1")

    # --- Protocol Execution ---
    coin_id = hashlib.sha256(b"test-vector-3-coin").digest()
    assert coin_id.hex() == "4504f59ea184be18924f95244649287382ec6cdc13f333a8990f648c803a6dac"

    input_hash = compute_input_hash([coin_id], sender_syn_pk)
    assert hex(input_hash) == "0x58a1875602949aa6bfaf9cb4837957e7175ffb0b14422dbc8d371799f98e66f5"

    shared_secret = compute_shared_secret_full(sender_syn_sk, scan_pk, input_hash)
    assert shared_secret.hex() == "8de66b590d241eb2f9a09626c8a662b4890d593b83480d96f0448db07e24201a68c4e583a5c4c4153c2c51b8d935438e"

    tweak = derive_output_tweak(shared_secret, 0)
    assert hex(tweak) == "0x16d9ff68c557fd06106adcb61c32ccb9909c577e659386e952d12318c65e60b9"

    onetime_pk = derive_onetime_pk_full(labeled_spend_pk, tweak)
    assert bytes(onetime_pk).hex() == "909a3232f7fc744df287a0867fb3023648589b3d13321ecb6270c4ae2198f5f6a96828ee25f7a2c294b066bd4f688169"

    puzzle_hash = puzzle_hash_for_pk(onetime_pk)
    assert puzzle_hash.hex() == "b7712704c5dd8705669c6ee42eaa3bedb061e6cc6fd2e8af7f9768ced57a0dda"

    address = puzzle_hash_to_address(puzzle_hash)
    assert address == "txch1kacjwpx9mkrs2e5udmjza23makcxrekvdlfw3tmlja5va4t6phdqsfsjt8"

    # --- Label Detection via Scanning ---
    labels_dict = {bytes(label_pk): 1}
    detected = scan_for_silent_payment(
        scan_sk, spend_pk, sender_syn_pk, [coin_id], [output_coin(puzzle_hash)],
        labels=labels_dict
    )
    assert len(detected) == 1
    assert detected[0]["label"] == 1
    assert detected[0]["k"] == 0
    assert detected[0]["puzzle_hash"] == puzzle_hash

    # --- Labeled Spending Key Derivation ---
    onetime_sk_base = derive_onetime_sk_full(spend_sk, detected[0]["t_k"])
    assert bytes(onetime_sk_base).hex() == "6aab401bd7f8de69269c1f2b0796659ae7a3287f641dfc32e32533049f901140"

    labeled_onetime_scalar = (
        int.from_bytes(bytes(onetime_sk_base), "big") + label_scalar
    ) % GROUP_ORDER
    labeled_onetime_sk = PrivateKey.from_bytes(
        labeled_onetime_scalar.to_bytes(32, "big")
    )
    assert bytes(labeled_onetime_sk).hex() == "3fb7dcd37b03e0710efbcbd8d027b5664b5beec80eb0de2f13270718641cf5a4"

    # Key pair consistency: labeled one-time SK matches the one-time PK
    assert labeled_onetime_sk.get_g1() == onetime_pk

    # The scanner hands over the single combined value (t_0 + label_scalar)
    # mod r; with it the signer needs only b_spend.
    assert detected[0]["spend_tweak"] == combine_spend_tweak(tweak, label_scalar)
    assert derive_onetime_sk_full(spend_sk, detected[0]["spend_tweak"]) == labeled_onetime_sk


def test_vector_4_multi_input():
    """Test Vector 4: Multi-input payment with 2 sender coins.

    Sender uses TEST_MNEMONIC_1 at derivation indices 0 and 1.
    The recipient keys are given.
    Coin IDs: SHA256("test-vector-4-coin-0") and SHA256("test-vector-4-coin-1").
    """
    import hashlib as _hashlib

    # --- Key Derivation ---
    sender_master = mnemonic_to_master_sk(TEST_MNEMONIC_1)
    wallet_sk_0 = master_sk_to_wallet_sk(sender_master, 0)
    wallet_sk_1 = master_sk_to_wallet_sk(sender_master, 1)
    syn_sk_0 = calculate_synthetic_secret_key(wallet_sk_0)
    syn_sk_1 = calculate_synthetic_secret_key(wallet_sk_1)
    syn_pk_0 = syn_sk_0.get_g1()
    syn_pk_1 = syn_sk_1.get_g1()

    # Assert individual key intermediate values
    # syn_sk_0 and syn_pk_0 match test_vector_1
    assert bytes(syn_sk_0).hex() == "5002eaf015c1c3a9694cc054e96273279732f4f963616ff89b6d4addcd678c7a"
    assert bytes(syn_pk_0).hex() == "8d9a5ed9c9b1a58476b07262007c636d775f2a33f0533737f3b3b0eaf99a8c0c51b3f2d87dc03a657e07f1828ab760fa"

    # syn_sk_1 and syn_pk_1 are NEW values (derivation index 1)
    assert bytes(syn_sk_1).hex() == "05fded8808216b65d439fc41cb07c7270e37ed743e0745652afe055cfe91cf0f"
    assert bytes(syn_pk_1).hex() == "94c5c19f4343bc2655af729469285a392de9048851363b0b1329a4539a46ab4c6e8bfb39d32da25bffe4d9cdbe3e1061"

    # Aggregate keys
    agg_sk = aggregate_sender_sks([syn_sk_0, syn_sk_1])
    agg_pk = agg_sk.get_g1()

    # PK consistency: scalar sum's PK == point sum
    pk_sum = aggregate_sender_pks([syn_pk_0, syn_pk_1])
    assert agg_pk == pk_sum

    assert bytes(agg_sk).hex() == "5600d8781de32f0f3d86bc96b46a3a4ea56ae26da168b55dc66b503acbf95b89"
    assert bytes(agg_pk).hex() == "a223ab27f801044cd98c8314014b8073347b0e5aae43c69b78b5ca2a562ee9f799b8efad179b34da1b306ca4d62bad40"

    # Recipient keys (same as vector 1)
    scan_sk = RECIPIENT_A_SCAN_SK
    scan_pk = scan_sk.get_g1()
    spend_sk = RECIPIENT_A_SPEND_SK
    spend_pk = spend_sk.get_g1()

    # --- Protocol Execution ---
    coin_id_0 = _hashlib.sha256(b"test-vector-4-coin-0").digest()
    coin_id_1 = _hashlib.sha256(b"test-vector-4-coin-1").digest()

    # Assert coin IDs
    assert coin_id_0.hex() == "2b9857e0307ebfbe51829e3be8c992ae57f6a8debe06a5deab429ddae83a8c1a"
    assert coin_id_1.hex() == "209bb03a4cd165785e6149bc6dcb27e35829006f02ec927ab5a20521fd27d21a"

    # Lexicographic minimum coin ID (coin_id_1 < coin_id_0)
    min_coin_id = min(coin_id_0, coin_id_1)
    assert min_coin_id == coin_id_1
    assert min_coin_id.hex() == "209bb03a4cd165785e6149bc6dcb27e35829006f02ec927ab5a20521fd27d21a"

    input_hash = compute_input_hash([coin_id_0, coin_id_1], agg_pk)
    assert 0 < input_hash < GROUP_ORDER
    assert hex(input_hash) == "0x3f1071552b7f2f5e49b68166cb204f0a1b6a23b0c30a28bcba59a9c3f766e166"

    # ECDH point S (for CHIP documentation)
    sender_scalar = int.from_bytes(bytes(agg_sk), "big")
    adjusted_scalar = (input_hash * sender_scalar) % GROUP_ORDER
    ecdh_point = scalar_mult_g1(adjusted_scalar, scan_pk)
    assert bytes(ecdh_point).hex() == "b99921528f3e0b744040ad552d2209eae9092542f4968ab7a85a5c68098f09241a5d5112916f232fdd0edca5f0045080"

    shared_secret = compute_shared_secret_full(agg_sk, scan_pk, input_hash)
    assert shared_secret.hex() == "b99921528f3e0b744040ad552d2209eae9092542f4968ab7a85a5c68098f09241a5d5112916f232fdd0edca5f0045080"

    tweak = derive_output_tweak(shared_secret, 0)
    assert 0 < tweak < GROUP_ORDER
    assert hex(tweak) == "0x1ccf1be05d9dadff148a0519d1e7720b62224564e682d241949d4c9929ba1d9d"

    onetime_pk = derive_onetime_pk_full(spend_pk, tweak)
    assert bytes(onetime_pk).hex() == "9842e1375c9c3ba45645f8b14e5dced5486a92bad29bec2085d4ed015fcb2bc2ea4636ea2cb4ed3dd3c8d3b2885818c3"

    puzzle_hash = puzzle_hash_for_pk(onetime_pk)
    assert puzzle_hash.hex() == "0ccc7588f5f840a69b93fa1dc0478e71c48c6be77e5ee9e2134e37b001e3f67e"

    address = puzzle_hash_to_address(puzzle_hash)
    assert address == "txch1pnx8tz84lpq2dxunlgwuq3uww8zgc6l80e0wncsnfcmmqq0r7elqxelm47"

    # --- Scanner-Side Verification ---
    detected = scan_for_silent_payment(
        scan_sk, spend_pk, agg_pk, [coin_id_0, coin_id_1], [output_coin(puzzle_hash)]
    )
    assert len(detected) == 1
    assert detected[0]["puzzle_hash"] == puzzle_hash

    # --- Recipient Derives Spending Key ---
    onetime_sk = derive_onetime_sk_full(spend_sk, tweak)
    assert bytes(onetime_sk).hex() == "70a05c93703e8f622abb478ebd4b0aecb9291665e50d478b24f15c8502ebce24"
    assert onetime_sk.get_g1() == onetime_pk

    # --- create_silent_payment_outputs consistency ---
    outputs = create_silent_payment_outputs(
        [syn_sk_0, syn_sk_1],
        [coin_id_0, coin_id_1],
        [(scan_pk, spend_pk)],
    )
    assert outputs[0][1] == puzzle_hash


def test_vector_5_address_encoding():
    """Test Vector 5: version 0 addresses for the keys of vector 1 and for
    the labeled key B_1 of vector 3."""
    scan_sk = RECIPIENT_A_SCAN_SK
    scan_pk = bytes(scan_sk.get_g1())
    spend_pk = RECIPIENT_A_SPEND_SK.get_g1()
    _, label_pk = generate_label(scan_sk, 1)
    labeled_pk = bytes(generate_labeled_spend_pk(spend_pk, label_pk))
    spend_pk = bytes(spend_pk)

    mainnet = encode_silent_payment_address(scan_pk, spend_pk, "spxch")
    testnet = encode_silent_payment_address(scan_pk, spend_pk, "tspxch")
    mainnet_labeled = encode_silent_payment_address(scan_pk, labeled_pk, "spxch")
    testnet_labeled = encode_silent_payment_address(scan_pk, labeled_pk, "tspxch")

    assert mainnet == "spxch1q5p85qjlmlhynz9ek3x07xtfzwkasq7q52yxr2g6jjjr66atnvp6h8t0zp5cuw5g8kspnrllhntyfdzhutqqe9az04d3y7cfnd8me9mlnyg828j5z96urn2evjvy72f7m7me3ughqsvd62zyvj5nztf6uwsmqrz7f"
    assert testnet == "tspxch1q5p85qjlmlhynz9ek3x07xtfzwkasq7q52yxr2g6jjjr66atnvp6h8t0zp5cuw5g8kspnrllhntyfdzhutqqe9az04d3y7cfnd8me9mlnyg828j5z96urn2evjvy72f7m7me3ughqsvd62zyvj5nztf6uws0zz572"
    assert mainnet_labeled == "spxch1q5p85qjlmlhynz9ek3x07xtfzwkasq7q52yxr2g6jjjr66atnvp6h8t0zp5cuw5g8kspnrllhntyfd9jj2rac2q707npyfumq4wzqwkl79ksppyt5t58gecmqyj4396tzwlglqtamuqwwusfd6t8pkaq5cg8n8kqj"
    assert testnet_labeled == "tspxch1q5p85qjlmlhynz9ek3x07xtfzwkasq7q52yxr2g6jjjr66atnvp6h8t0zp5cuw5g8kspnrllhntyfd9jj2rac2q707npyfumq4wzqwkl79ksppyt5t58gecmqyj4396tzwlglqtamuqwwusfd6t8pkaq5cgn3xqq3"

    # generate_labeled_address produces the same labeled address
    assert generate_labeled_address(scan_sk, RECIPIENT_A_SPEND_SK.get_g1(), 1, "spxch") == mainnet_labeled

    # Lengths, and the version 0 character right after the separator
    assert len(mainnet) == len(mainnet_labeled) == 167
    assert len(testnet) == len(testnet_labeled) == 168
    for address, prefix in ((mainnet, "spxch"), (testnet, "tspxch"),
                            (mainnet_labeled, "spxch"), (testnet_labeled, "tspxch")):
        assert address[len(prefix) + 1] == "q"

    assert decode_silent_payment_address(mainnet) == (scan_pk, spend_pk)
    assert decode_silent_payment_address(testnet_labeled) == (scan_pk, labeled_pk)


def test_vector_6_two_outputs_one_recipient():
    """Test Vector 6: the transaction of vector 1 with the same recipient
    listed twice. The second output uses k = 1."""
    sender_master = mnemonic_to_master_sk(TEST_MNEMONIC_1)
    sender_syn_sk = calculate_synthetic_secret_key(master_sk_to_wallet_sk(sender_master, 0))
    sender_syn_pk = sender_syn_sk.get_g1()
    scan_sk = RECIPIENT_A_SCAN_SK
    scan_pk = scan_sk.get_g1()
    spend_sk = RECIPIENT_A_SPEND_SK
    spend_pk = spend_sk.get_g1()
    coin_id = hashlib.sha256(b"test-vector-1-coin").digest()

    outputs = derive_silent_payment_outputs(
        sender_syn_sk, [coin_id], [(scan_pk, spend_pk), (scan_pk, spend_pk)]
    )
    assert [o["k"] for o in outputs] == [0, 1]

    # input_hash, shared_secret and the k = 0 output are those of vector 1
    assert outputs[0]["shared_secret"] == outputs[1]["shared_secret"]
    assert outputs[0]["shared_secret"].hex() == "aa15516b2b572ebedcd3c048c07189485f8374449923389534125e99763845700d6d84d8edaf73b6516874d9a798de09"
    assert outputs[0]["puzzle_hash"].hex() == "c634e0e39d1eac60ca7c7b04b8a91ab9f045c44f5bc5555d91f115d0861789db"

    assert hex(outputs[1]["t_k"]) == "0x5c1d1badd8ff5c8e707040a7329c18049684d03a4b8d46bbd6a95f05a3f7318a"
    assert bytes(outputs[1]["onetime_pk"]).hex() == "89355d03439d5ec22cd62004ee0332fa8c90ba4ff0fbf5b7a146caa1ba48fcdf9ad7952c7142418a64088ed01ea5d74a"
    assert outputs[1]["puzzle_hash"].hex() == "cde51d0965f2da543fc7c13784321a65ec18c5deeecbf10a514d3c9d0b568039"
    assert puzzle_hash_to_address(outputs[1]["puzzle_hash"]) == "txch1ehj36zt97td9g078cymcgvs6vhkp33w7am9lzzj3f57f6z6ksqus3q2vy4"

    onetime_sk = derive_onetime_sk_full(spend_sk, outputs[1]["t_k"])
    assert bytes(onetime_sk).hex() == "3c00b50dc202c0a95367ab14145dd8e099cdfd384a19600666fd6ef27d28e210"
    assert onetime_sk.get_g1() == outputs[1]["onetime_pk"]

    # --- Verification ---
    coins = [output_coin(o["puzzle_hash"]) for o in outputs]

    # A scanner finds the k = 0 output, continues, finds k = 1, stops at k = 2.
    detected = scan_for_silent_payment(scan_sk, spend_pk, sender_syn_pk, [coin_id], coins)
    assert [(d["k"], d["puzzle_hash"]) for d in detected] == [
        (0, outputs[0]["puzzle_hash"]), (1, outputs[1]["puzzle_hash"]),
    ]

    # If the k = 0 output is left out of the transaction, the scanner finds nothing.
    assert scan_for_silent_payment(scan_sk, spend_pk, sender_syn_pk, [coin_id], coins[1:]) == []


def test_vector_7_change_output():
    """Test Vector 7: the recipient of vector 1 sends change to its own
    address with the reserved change label m = 0."""
    sender_master = mnemonic_to_master_sk(TEST_MNEMONIC_1)
    sender_syn_sk = calculate_synthetic_secret_key(master_sk_to_wallet_sk(sender_master, 0))
    sender_syn_pk = sender_syn_sk.get_g1()
    scan_sk = RECIPIENT_A_SCAN_SK
    spend_sk = RECIPIENT_A_SPEND_SK
    spend_pk = spend_sk.get_g1()

    coin_id = hashlib.sha256(b"test-vector-7-coin").digest()
    assert coin_id.hex() == "10f36babd97f3da5027238f336ac15a0f12dfb10bc77191711de7eafba964c9f"

    label_scalar, label_pk = generate_label(scan_sk, 0)
    assert hex(label_scalar) == "0x3106829938a8b73a652a9a31c6c76a37e32f67f924a50e3649291d6904f22082"
    assert bytes(label_pk).hex() == "8314ad1fd7b1dc75d97e025a6d9af28af6ed21e11093a1103ea338c7e496d133d4f2bd863b47b9a2839ef1ff2d0e6a9f"

    scan_pk, change_spend_pk = own_change_recipient(scan_sk, spend_pk)
    assert scan_pk == scan_sk.get_g1()
    assert bytes(change_spend_pk).hex() == "a2c089434a6abae657b8e3a868f3d1b94299b141f3da6a6788f966b0856d68022bd58459d964b7514111529647ebd7e8"

    input_hash = compute_input_hash([coin_id], sender_syn_pk)
    assert hex(input_hash) == "0x620c82f4fd9faf8a41d7ed8025dbda3857797c0bc5f31f4c34e460ddc4a89e79"

    (output,) = derive_silent_payment_outputs(
        sender_syn_sk, [coin_id], [(scan_pk, change_spend_pk)]
    )
    assert output["shared_secret"].hex() == "a1277e003c3d5bd62ff8f558ed6ca0532e35f6795c1d5038f34cad0862834198294eb34451158a156dec83b61b6dd2fa"
    assert hex(output["t_k"]) == "0x43c5f2c412be5ca15e606d8a1ef87dd8366f53ca2cc3034ec2c0920346cf0ec7"
    assert bytes(output["onetime_pk"]).hex() == "a1ecf6e96fa1960e861835cfc388c18b287352402200fb6ef07b36fce682756c424b45ca989b2d521792a2fca3f7fa82"
    assert output["puzzle_hash"].hex() == "fb0527fcccdc06adceebdb27e951fa12ae65c3f4e3a10e0408f8584bc9fc3973"
    assert puzzle_hash_to_address(output["puzzle_hash"]) == "txch1lvzj0lxvmsr2mnhtmvn7j506z2hxtsl5uwssupqglpvyhj0u89esdae92r"

    # --- Verification ---
    # The unlabeled candidate at k = 0 is not the output...
    unlabeled_ph = puzzle_hash_for_pk(derive_onetime_pk_full(spend_pk, output["t_k"]))
    assert unlabeled_ph.hex() == "bf8d129e29c54adf49b6e898a12459b9545b324aa58f310ef9c61386b21830ce"
    assert unlabeled_ph != output["puzzle_hash"]

    # ...and the change label is checked even though no labels are registered.
    detected = scan_for_silent_payment(
        scan_sk, spend_pk, sender_syn_pk, [coin_id], [output_coin(output["puzzle_hash"])]
    )
    assert len(detected) == 1
    assert detected[0]["label"] == 0
    assert detected[0]["k"] == 0

    # One-time SK = (b_spend + t_0 + label_scalar) mod r
    onetime_sk = derive_onetime_sk_full(spend_sk, detected[0]["spend_tweak"])
    assert bytes(onetime_sk).hex() == "54b00ebd346a77f6a6827228c781a8ec1ce7e8c14ff42acf9c3dbf5924f2dfcf"
    assert onetime_sk.get_g1() == output["onetime_pk"]


def test_vector_8_key_derivation():
    """Test Vector 8: hardened derivation of the scan and spend keys from the
    BIP-39 test mnemonic. These are not the given keys of vectors 1-7."""
    master = mnemonic_to_master_sk(TEST_MNEMONIC_1)
    assert bytes(master).hex() == "11da8b4a2874a49dc42984b6aa127b68ef73adddc333319c36fd0446705204a9"
    assert bytes(master.get_g1()).hex() == "82ae65efe846b15a92c51b7ad6c32589fd79d38263d3cbefbeeba08be8e90d8bc335a1e2fcc66a10b8c817c06232285a"

    scan_sk = master_sk_to_scan_sk(master)
    spend_sk = master_sk_to_spend_sk(master)
    assert bytes(scan_sk).hex() == "0c474f92e8945069c200bb09302d1e569a9b52f59cc04a27874b1bca2adeca9f"
    assert bytes(scan_sk.get_g1()).hex() == "8bf2be64f401ccc10d3495503ac9e5b675c2e2b08b073917935beed951b70b8ccd01f60c406c4ee7e79237e2eb5affd9"
    assert bytes(spend_sk).hex() == "4f8acf271744cf7050197623569e1603b0193f84b958b5d5f1ce8fd18c908e7b"
    assert bytes(spend_sk.get_g1()).hex() == "ad0c7b65a3392b62782b8c0784b10c64b0f4dc8fc2d46d2d3c7c0e1b899bf183f76996226ddf9145789d6b0bf3499219"

    scan_pk, spend_pk = bytes(scan_sk.get_g1()), bytes(spend_sk.get_g1())
    assert encode_silent_payment_address(scan_pk, spend_pk, "spxch") == "spxch1q30etue85q8xvzrf5j4gr4j09ke6u9c4s3vrnj9unt0hdj5dhpwxv6q0kp3qxcnh8u7fr0chtttlantgv0dj6xwftvfuzhrq8sjcsce9s7nwglsk5d5knclqwrwyehuvr7a5evgndm7g527yadv9lxjvjryvvu9l2"
    assert encode_silent_payment_address(scan_pk, spend_pk, "tspxch") == "tspxch1q30etue85q8xvzrf5j4gr4j09ke6u9c4s3vrnj9unt0hdj5dhpwxv6q0kp3qxcnh8u7fr0chtttlantgv0dj6xwftvfuzhrq8sjcsce9s7nwglsk5d5knclqwrwyehuvr7a5evgndm7g527yadv9lxjvjrycwanlf"

    # Every level is hardened (the "n" steps); the unhardened path gives
    # different keys and must not be used.
    for purpose, derived_sk in ((12, scan_sk), (13, spend_sk)):
        hardened = master
        unhardened = master
        for index in (12381, 8444, purpose, 0):
            hardened = hardened.derive_hardened(index)
            unhardened = unhardened.derive_unhardened(index)
        assert derived_sk == hardened
        assert derived_sk != unhardened

    # These are not the given keys of vectors 1-7.
    assert scan_sk != RECIPIENT_A_SCAN_SK
    assert spend_sk != RECIPIENT_A_SPEND_SK
