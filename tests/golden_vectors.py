"""Golden values for CHIP-0057 Test Vectors 1-4, with LEGACY recipient keys.

Canonical inputs (mnemonics + coin IDs) and the expected values that
``test_vectors.py`` drives through the chia-wallet-sdk + glue and asserts
equality against: the synthetic, scan and spend keys, the label key and labeled
spend key of Vector 3, the key sum and input hash of Vector 4, and each
vector's one-time puzzle hash with its encoded address. The intermediate
values of the CHIP's own vectors (shared secret, tweak, one-time keys) are
checked from the machine-readable file in ``test_chip0057_vectors.py``.

What these values are — and are not:

* They are deterministic test values, not on-chain data. The mnemonics are the
  public BIP-39 test mnemonics below and the coin IDs are SHA256 of fixed tags
  (``SHA256("test-vector-1-coin")`` and so on, as in the CHIP's Test Cases).
* The recipient scan/spend keys are LEGACY keys: they are derived from those
  mnemonics with the UNHARDENED paths m/12381/8444/12/0 (scan) and
  m/12381/8444/13/0 (spend). That is the derivation every silent payment address
  used before CHIP-0057 was revised to require hardened derivation, so these
  values pin exactly what a coin paid to such an address looks like. They are
  reproduced with ``sdk_adapter.legacy_unhardened_keys_from_mnemonic`` — the
  helper behind ``--legacy-keys`` — and never with ``keys_from_mnemonic``, which
  is hardened and yields different keys. The unhardened derivation must never be
  used for a new address.
* The CHIP's Test Vectors 1-7 take the same four key values as "given" keys
  (independent of any derivation path); Test Vector 8 covers the hardened
  derivation. Both are checked from the machine-readable vectors in
  ``test_chip0057_vectors.py``.
"""

# --- Canonical inputs (mnemonics + coin ids) ------------------------------

TV1 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
TV2 = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"

# Coin ids: SHA256 of the named test-vector tags ("test-vector-1-coin", ...,
# "test-vector-4-coin-0", "test-vector-4-coin-1").
COIN_ID_TV1 = bytes.fromhex("5d759d2d97c03b1f6fe0657e91d25f6b7dd1311d6023271a1bcd35978a94a175")
COIN_ID_TV2 = bytes.fromhex("b75c75c4787bade82b417272eff88ed90b3013a14b06c16be66b944856f378a2")
COIN_ID_TV3 = bytes.fromhex("4504f59ea184be18924f95244649287382ec6cdc13f333a8990f648c803a6dac")
COIN_ID_TV4_0 = bytes.fromhex("2b9857e0307ebfbe51829e3be8c992ae57f6a8debe06a5deab429ddae83a8c1a")
COIN_ID_TV4_1 = bytes.fromhex("209bb03a4cd165785e6149bc6dcb27e35829006f02ec927ab5a20521fd27d21a")

# ==========================================================================
# GOLDEN_* byte-truths for the CHIP test vectors.
# ==========================================================================

# --- Sender synthetic keys (TV1 derivation index 0; TV4 also uses index 1) -
GOLDEN_SYN_SK_TV1_IDX0 = bytes.fromhex("5002eaf015c1c3a9694cc054e96273279732f4f963616ff89b6d4addcd678c7a")
GOLDEN_SYN_PK_TV1_IDX0 = bytes.fromhex("8d9a5ed9c9b1a58476b07262007c636d775f2a33f0533737f3b3b0eaf99a8c0c51b3f2d87dc03a657e07f1828ab760fa")
GOLDEN_SYN_SK_TV1_IDX1 = bytes.fromhex("05fded8808216b65d439fc41cb07c7270e37ed743e0745652afe055cfe91cf0f")
GOLDEN_SYN_PK_TV1_IDX1 = bytes.fromhex("94c5c19f4343bc2655af729469285a392de9048851363b0b1329a4539a46ab4c6e8bfb39d32da25bffe4d9cdbe3e1061")

# --- Recipient keys --------------------------------------------------------
# These are the LEGACY keys: the UNHARDENED derivation (m/12381/8444/12/0 scan,
# m/12381/8444/13/0 spend) that addresses generated before the CHIP's
# hardened-derivation revision used. They are reproduced with
# sdk_adapter.legacy_unhardened_keys_from_mnemonic — NOT with keys_from_mnemonic,
# which is hardened. The CHIP's own vectors 1-7 use the same four values as
# "given" keys.
# TV1 recipient (mnemonic TV1): scan/spend sk+pk.
GOLDEN_SCAN_SK_TV1 = bytes.fromhex("132567e4dec19a4f50d9e9a549f16283dfb5aa4ad1ffdb6a505fcfcc56a690f6")
GOLDEN_SCAN_PK_TV1 = bytes.fromhex("a04f404bfbfdc9311736899fe32d2275bb007814510c3523529487ad7573607573ade20d31c75107b40331fff79ac896")
GOLDEN_SPEND_SK_TV1 = bytes.fromhex("53d140b312a0e16316314274eb6398e15706d100fe8a754990540febd931b087")
GOLDEN_SPEND_PK_TV1 = bytes.fromhex("8afc580192f44fab624f613369f792eff3220ea3ca822eb839ab2c9309e527dbf6f31e22e0831ba5088c952625a75c74")
# TV2 recipient B (mnemonic TV2): scan/spend pk.
GOLDEN_SCAN_PK_TV2 = bytes.fromhex("904b64222fcc0bcf254bcfadcd579cf0530b4fba7ed454f3e6d85799cc9f54913f048f1fb393e4acf1bbe56d09d73108")
GOLDEN_SPEND_PK_TV2 = bytes.fromhex("99c454a391281b0c0c25ca8175d93ba9d6c4ce9dabe5a25e28b38c2e9ce66aabe50a73f64a477b212ce110dac1e79813")

# --- Input hash (int) ------------------------------------------------------
GOLDEN_INPUT_HASH_TV4 = 0x3f1071552b7f2f5e49b68166cb204f0a1b6a23b0c30a28bcba59a9c3f766e166

# --- TV1 single output (k=0) ----------------------------------------------
GOLDEN_ONETIME_PH_TV1 = bytes.fromhex("c634e0e39d1eac60ca7c7b04b8a91ab9f045c44f5bc5555d91f115d0861789db")
GOLDEN_ADDRESS_TV1 = "txch1cc6wpcuar6kxpjnu0vzt32g6h8cyt3z0t0z42hv37y2appsh38dszljxrl"

# --- TV2 multi-output (two recipients, k=0) -------------------------------
# Recipient A (mnemonic TV1).
GOLDEN_ONETIME_PH_TV2_A = bytes.fromhex("307723ef25c57a2f1cbe72befc6405b45b6fe14bbc805f96f247bcc8932241ae")
GOLDEN_ADDRESS_TV2_A = "txch1xpmj8me9c4az7897w2l0ceq9k3dklc2thjq9l9hjg77v3yezgxhq9g63ch"
# Recipient B (mnemonic TV2).
GOLDEN_ONETIME_PH_TV2_B = bytes.fromhex("a7c58d91f781cdf1671a4fbcc696243fc1706e2a8f4000de812625dafec6b564")
GOLDEN_ADDRESS_TV2_B = "txch15lzcmy0hs8xlzec6f77vd93y8lqhqm323aqqph5pycja4lkxk4jqw5dznv"

# --- TV3 labeled payment (m=1, k=0) ---------------------------------------
GOLDEN_LABEL_PK_TV3 = bytes.fromhex("a6dcff3646739745ef7f3ba8e51808dac13765fa9d5e73386d3fbd7841e0773e02a0f8d91baf57d337954322bd06d80c")
GOLDEN_LABELED_SPEND_PK_TV3 = bytes.fromhex("965250fb8503cff4c244f360ab84075bfe2da01091745d0e8ce36024ab12e96277d1f02fbbe01cee412dd2ce1b7414c2")
GOLDEN_ONETIME_PH_TV3 = bytes.fromhex("b7712704c5dd8705669c6ee42eaa3bedb061e6cc6fd2e8af7f9768ced57a0dda")
GOLDEN_ADDRESS_TV3 = "txch1kacjwpx9mkrs2e5udmjza23makcxrekvdlfw3tmlja5va4t6phdqsfsjt8"

# --- TV4 multi-input (2 sender coins, agg keys, k=0) ----------------------
GOLDEN_AGG_SK_TV4 = bytes.fromhex("5600d8781de32f0f3d86bc96b46a3a4ea56ae26da168b55dc66b503acbf95b89")
GOLDEN_AGG_PK_TV4 = bytes.fromhex("a223ab27f801044cd98c8314014b8073347b0e5aae43c69b78b5ca2a562ee9f799b8efad179b34da1b306ca4d62bad40")
GOLDEN_ONETIME_PH_TV4 = bytes.fromhex("0ccc7588f5f840a69b93fa1dc0478e71c48c6be77e5ee9e2134e37b001e3f67e")
GOLDEN_ADDRESS_TV4 = "txch1pnx8tz84lpq2dxunlgwuq3uww8zgc6l80e0wncsnfcmmqq0r7elqxelm47"
