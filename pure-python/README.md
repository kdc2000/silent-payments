# Silent Payments — pure-Python reference implementation

A dependency-light, from-scratch implementation of CHIP-0057 silent payments
for Chia (testnet11). This component is intended as a **readable reference**:
the cryptography is hand-rolled so you can follow every step of the ECDH key
derivation and on-chain detection without trusting a high-level wallet
library.

In particular, it does **not** depend on `chia-wallet-sdk`. The BLS12-381
elliptic-curve math, ECDH shared-secret computation, and one-time key
derivation all live in `shared.py` and are implemented directly on top of the
`chia_rs` primitive types (`G1Element`, `PrivateKey`, `Program`). The point of
this component is to keep that crypto path small and auditable.

The CHIP is the specification. Docstrings and comments refer to its sections
by name (for example "Inputs for Shared Secret Derivation" or "Scanning a
Spend Group"), and the function that implements a procedure of the CHIP says
so. The reference implements the whole of version 0: XCH, the Extension to
CATs (CATs and revocable CATs held in the standard puzzle) and payments
through settlement coins (offers).

## Modules

| Module | What it holds | CHIP sections |
|---|---|---|
| `shared.py` | Keys, addresses, labels, the sender's derivation and the scan of one spend group, bech32m | Silent Payment Address, Key Derivation, Sending, Scanning a Spend Group, Labeling, Recognizing an Eligible Spend, Matching Outputs under Wrappers |
| `layers.py` | Wrappers, `wrap(W, h)`, the `cat_v2` and revocation layers, `eligible_spend`, the wrapper of a CAT spend and the CHIP's wrapper order | Wrappers, Eligible CAT Spends, Wrapper List of a Block |
| `groups.py` | The conditions and children of a spend, the `SpendGroup` view, `block_wrappers`, `group_outputs` | Spend Groups across Assets, Wrapper List of a Block, Appendix A (cut-through) |
| `scanner.py` | Spend groups (the one grouping implementation), tweak points, `scan_block`, the block-range scanner | Inputs for Shared Secret Derivation, Scanning a Block, Output Matching Scope, Tweak Points, Changes to the Procedures |
| `send_payment.py` | The XCH script and its builder; `build_send` for XCH and CATs from one spend group | Sending, Outputs in CATs, Changes to the Procedures |
| `offers.py` | The payment encoding, the settlement announcement, `derive_settlement_outputs`, a two-party trade | Payments through Settlement Coins |
| `check.py` | `check_bundle`, a local check of a spend bundle before it is sent (not consensus) | — |
| `scan_coin.py`, `spend_coin.py`, `generate_address.py` | Command-line scripts | Spending, Labeling |

## What this is (and isn't)

- **Is**: a clear, self-contained walk-through of how a silent payment is
  derived, sent, scanned for, and spent. Optimised for readability over
  performance.
- **Isn't**: a production wallet. For an SDK-backed implementation see the
  sibling components in this repository.

## Dependencies

See `requirements.txt`. The footprint is intentionally minimal:

- `chia_rs` — BLS primitives, CLVM `Program`, coin-id hashing.
- `chia-puzzles-py` — the standard `p2_delegated_puzzle_or_hidden_puzzle`,
  `cat_v2`, the CHIP-0038 revocation layer and `settlement_payments`.
- `requests` — HTTP for the optional Sage wallet RPC path.
- `pytest` — to run the test suite.
- `hypothesis` — for the property tests only; without it they are skipped.

On-chain lookups use the `coinset` CLI (`coinset -t` for testnet11), which must
be installed and on `PATH`. The tests need `pytest` and no network access.

## Keys and addresses

- **Key derivation.** The scan and spend keys are derived from the mnemonic
  with hardened derivation at every level: scan key `m/12381n/8444n/12n/0n`,
  spend key `m/12381n/8444n/13n/0n`. The sender's coins use Chia's standard
  wallet path `m/12381/8444/2/<index>`, which stays unhardened.
- **Address format.** A bech32m string with prefix `spxch` (mainnet) or
  `tspxch` (testnet): one version character, then the payload. This
  implementation emits version 0 (96-byte payload, scan key then spend key).
  When decoding it accepts version 0 with exactly 96 bytes, accepts versions
  1–30 using the first 96 bytes, rejects version 31, accepts up to 1,023
  characters, and requires zero padding bits. Both keys must be valid,
  non-identity elements of the prime-order G1 subgroup.
- **Labels.** `generate_address.py --label m` prints a labeled address for
  `m >= 1`. Label 0 is reserved for the wallet's own change: it is always
  scanned for and never handed out as an address.

## Scripts

```bash
# Generate a silent payment address from a mnemonic (add --label 1 for a
# labeled address, --mainnet for an spxch address)
python generate_address.py "mnemonic words ..."

# Derive the one-time address for a silent payment to a recipient
python send_payment.py <silent_payment_address> [sender_mnemonic]

# Build and submit the payment from the wallet's coin at derivation index 0
python send_payment.py <silent_payment_address> -f keyfile.txt --amount 1000

# Send via Sage with multi-input support (auto-selects coins)
python send_payment.py <silent_payment_address> --sage --amount 1000

# Check whether a single coin belongs to a silent payment recipient
python scan_coin.py <coin_id_hex> [recipient_mnemonic]
python scan_coin.py <coin_id_hex> --scan-key <hex> --spend-pubkey <hex>

# Scan a range of testnet11 blocks for incoming silent payments
python scanner.py -s <start_height> [-e <end_height>] -f keyfile.txt
python scanner.py -s <start_height> --scan-key <hex> --spend-pubkey <hex> --labels 1,2

# Spend a detected silent payment coin back to the recipient's wallet
python spend_coin.py <coin_id_hex> [recipient_mnemonic]
python spend_coin.py <coin_id_hex> -f keyfile.txt --tweak <spend_tweak_hex>
```

Mnemonics can be supplied as arguments, via `-f <keyfile>`, or entered
interactively. Put options after the mnemonic words when the words are given
on the command line.

**Watch-only scanning.** `scanner.py` and `scan_coin.py` need only the scan
*secret* key and the spend *public* key, given with `--scan-key` and
`--spend-pubkey`. They never print a secret key. For each detected coin they
report the output index `k`, the label, and the *spend tweak*
`(t_k + label_scalar) mod r`, and the asset: XCH, or the CAT's asset ID.
`spend_coin.py`, which holds the spend secret key, derives the one-time key
as `(b_spend + spend tweak) mod r`; pass the tweak with `--tweak` to skip its
own scan. It spends XCH outputs and refuses a CAT output, which is spent
with `send_payment.owned_from_detection` and `send_payment.spend_owned_coins`.

**Sending.** The one-time address depends on the exact set of coins that are
spent, so `send_payment.py --amount N` builds the whole transaction itself:
the outputs are derived from the final set of coins, every silent payment
output is created by one of those coins, and when more than one coin is
spent they are bound into a single cycle of `ASSERT_CONCURRENT_SPEND`
conditions. Without `--amount` the script only prints the address, which is
valid only for a transaction that spends the listed coin alone and creates
the payment from it. The script transacts on testnet11 and rejects `spxch`
addresses.

## Scanner detection model

The scanner (`scanner.py`) forms the block's *spend groups* and runs the
detection procedure on each one. Only *eligible spends* take part
(`layers.eligible_spend`, "Eligible CAT Spends"): coin spends whose puzzle is
the standard puzzle curried with one public key, either bare (XCH), inside
`cat_v2` (a CAT), or inside `cat_v2` and the CHIP-0038 revocation layer spent
on the holder's path (a revocable CAT). Each layer must match exactly: the
module hash, the curried arguments and the tree hash of the whole layer. The
key is the synthetic public key of that standard puzzle. Any other spend (an
NFT, a CAT inside a CAT, a CAT around an offer's settlement coin, a revocable
CAT spent through the issuer's hidden path, any other puzzle that wraps the
standard puzzle) contributes no key, no coin ID and no edge in version 0.

- **Pass 1 — single-input groups.** Every eligible spend is a group on its
  own. The sender's synthetic public key is taken from the puzzle reveal,
  ECDH is performed with the recipient's scan key, and the derived one-time
  puzzle hashes are matched against the coins that spend created.

- **Pass 2 — multi-input groups.** A multi-input silent payment binds its
  inputs with a directed cycle of `ASSERT_CONCURRENT_SPEND` (condition code
  64) conditions. The scanner runs each eligible spend's puzzle with its
  solution, and builds a directed graph whose vertices are the eligible
  spends (edge `u -> v` when `u` asserts coin `v`, and `v` is an eligible
  spend in the block). Only what consensus treats as the condition counts:
  the one-byte code `0x40` with a 32-byte first argument. Every **strongly
  connected component** of size ≥ 2 (iterative Tarjan) is a group whose
  synthetic public keys are summed before ECDH.

  Using directed SCCs (rather than undirected connectivity) keeps third
  parties out: a spend that asserts a victim's coin id creates only a one-way
  edge and stays outside the victim's group.

  The vertices are the eligible spends of every asset, so one cycle over XCH
  and CAT coins is one spend group, with one key sum and one output counter
  across assets. A CAT spend's conditions are those of its full puzzle reveal
  run with its solution, as consensus runs it.

- **All additions, under every wrapper.** Every group is checked against
  *all* additions of the block that were created by a coin spend, not only
  against the children of its own coins ("Output Matching Scope"): a payment
  to a party to an offer is created by a settlement coin, which is not in the
  party's group. Each candidate one-time puzzle hash is tested bare and under
  every wrapper of the block's *wrapper list* (`groups.block_wrappers`): the
  distinct wrappers `W = (asset_id, hidden_ph)` of every `cat_v2` coin spent
  in the block, eligible or not, in the CHIP's fixed order. A coin with
  puzzle hash `wrap(W, p)` is a CAT output; the detection records `W` and
  keeps `p`, the bare one-time puzzle hash. A block with no CAT spend has an
  empty wrapper list, and the scan is the XCH-only one.

- **A CAT output is reported only with CAT lineage** ("Accepting a CAT
  Output"). Anyone can create a coin with puzzle hash `wrap(W, p)`, for
  example from an XCH coin. `scan_block` returns such a coin as a match (the
  scan goes on to `k + 1`), and `scanner.cat_lineage_holds` tells whether the
  spend that created it is a `cat_v2` spend of the same asset. The scripts
  (`scanner.py`, `scan_coin.py`, `spend_coin.py`, through
  `scanner.process_block`) make the check against the spends of the block
  they have fetched, name a coin that fails it on stderr, and do not report
  it as a payment. A caller of `scan_block` or `scan_block_tweak_points`
  makes the check itself; `send_payment.owned_from_detection` refuses a
  detection without lineage.

For each group the scanner tries output indices `k = 0, 1, ...` up to
`K_max = 2400`. At each index it tries the unlabeled candidate first, then
the labels in ascending order (label 0, the change label, is always
included), and records **every** coin that carries the matching puzzle hash.
It continues to `k+1` whenever there was a match — also when the wallet's own
policy (`--min-amount`) leaves the matched coin out of the report. Groups
whose key sum is the identity element, or whose `input_hash` is zero, are
skipped.

A multi-input set that emits **no** `ASSERT_CONCURRENT_SPEND` cycle carries no
on-chain linkage signal and is, by design, not detectable as a group.

### Tweak points

Everything a scanner needs from a spend group is one G1 point, the group's
tweak point `T = input_hash · A_sum` (`shared.compute_tweak_point`,
`scanner.block_tweak_points`). `scanner.scan_block_tweak_points` scans a block
from tweak points supplied by another party. Tweak points do not carry the
block's wrapper list, so the scanner also needs that list, from the same
party. Each point is validated (valid, in the prime-order subgroup, not the
identity) before it is multiplied by the scan secret key; a point that fails
is skipped, so one bad point cannot hide the block's other payments. Each
point is matched against all additions of the block that were created by a
coin spend, bare and under every wrapper of the list.

## Sending across assets

`send_payment.build_send` builds a payment that spends, and pays, XCH, CATs
and revocable CATs from one spend group. Every coin given to it is in one
`ASSERT_CONCURRENT_SPEND` cycle, whatever its asset; the derivation runs once
over all coins and all payments, so outputs to one scan key get `k = 0, 1,
...` in payment order across assets. Each output is created by a coin of its
asset: an XCH output is `CREATE_COIN(p, amount)` with no memo, a CAT output is
`CREATE_COIN(p, amount, (p))`, hinted with the bare one-time puzzle hash, and
the CAT layer (with the revocation layer for a revocable CAT) wraps it to
`wrap(W, p)`. A payment in an asset no coin of the group holds is refused.
`check.check_bundle` checks a built bundle locally before it is sent. The
`send_payment.py` script itself stays XCH-only.

## Offers

A party to an offer can be paid at a silent payment address
("Payments through Settlement Coins"). `offers.derive_settlement_outputs`
implements the procedure DeriveSettlementOutputs: the party derives its
requested payments from its own spend group, in one `k` sequence with its own
outputs (its change), and asserts one settlement announcement for each asset
over all of its requested payments in that asset. A requested payment is
encoded `(p, amount, ())` for XCH and `(p, amount, (p))` for a CAT; the
announcement is `SHA256(wrap(W, SETTLEMENT_PAYMENTS_HASH) || tree_hash((nonce
. payments)))`. `offers.build_trade` builds a complete two-party trade
offline. The scanner needs nothing offer-specific: the payment is one of the
block's additions, and a CAT settlement coin puts its wrapper in the block's
wrapper list.

## Block vectors

`test_vectors.json` gives the intermediate values of a payment. A second
file, `block_vectors.json`, gives whole blocks to feed to a block scanner:
coin spends with their puzzle reveals and solutions, the coins they create, a
recipient's keys, and what the scanner must find. Every expected value is
computed by this implementation from the block; `gen_block_vectors.py`
generates the file and checks it:

```bash
python gen_block_vectors.py            # writes block_vectors.json
python gen_block_vectors.py --check    # exit 1 unless the file is what would be written
```

The senders' keys are the standard wallet keys of the BIP-39 test mnemonic,
and the recipient is the one of the CHIP's Vectors 1, 3, 4, 6 and 7, with
label 1 registered. One small block per behaviour:

| Vector | What it shows |
|---|---|
| `single_xch_spend` | One XCH coin pays one output: one eligible spend, one single-input group. |
| `two_coin_cycle` | Two coins in a 2-cycle; outputs at `k` = 0 and, labeled, at `k` = 1, found from the multi-input group. |
| `two_coins_one_key_cycle` | Two coins of one key in a cycle: *A*<sub>sum</sub> has one term per coin. |
| `one_way_assertion` | A third party asserts both members of a cycle and is not asserted back: it does not join. |
| `ineligible_spend_on_cycle` | A → N → B → A with N not eligible binds nothing; the output derived from A alone is found, the one derived from A and B is not. |
| `ephemeral_coin_in_cycle` | A coin created and spent in the block is part of the cycle: its key and coin ID count. |
| `cat_spent_alone` | A CAT coin pays a CAT output; without the wrapper list it is missed. |
| `xch_and_cat_cycle` | One group across assets, one `k` sequence (CAT at 0, XCH at 1). |
| `revocable_cat_holder_path` | The holder's path is eligible; the output keeps the revocation layer. |
| `revocable_cat_hidden_path` | The issuer's hidden path is not eligible, here with *hidden_ph* = *inner_ph* so that only *hidden_flag* decides; its wrapper is in the list. |
| `revocable_cat_revealed_puzzle_mismatch` | A revealed holder puzzle that is not the one the layer holds: not eligible. |
| `cat_inside_cat` | Not eligible; the outer wrapper is in the list. |
| `wrapper_list_order` | One asset ID without and with two hidden puzzle hashes, and a second asset: the list's order. |
| `counterfeit_cat_output` | An XCH coin creates a coin with puzzle hash wrap(*W*, *h*): matched at `k` = 0, the output at `k` = 1 is still found, and a wallet does not accept it (`not_accepted`); a CAT output with lineage in the same block is accepted. |
| `two_additions_one_puzzle_hash` | Two coins with one one-time puzzle hash are both detected. |
| `identity_key_sum` | A cycle whose keys sum to the identity has no tweak point and is skipped. |
| `offer_maker_paid_through_settlement_coin` | The maker is paid a CAT by the settlement coin (`k` = 0), with XCH change at `k` = 1 under label 0; the settlement coins are not eligible. |
| `farming_reward_coin_spend` | A spent reward coin in the standard puzzle is an eligible spend. |
| `condition_code_with_leading_zero` | A condition whose code is `0x0040` is not `ASSERT_CONCURRENT_SPEND` and adds no edge. |

A block here is a list of coin spends and the coins they create. It carries
no signature, and its coins exist on no chain. The file's top-level `height`
(9,500,000) is the mainnet height whose consensus rules every block is
evaluated under. Every spend runs, except in
`revocable_cat_revealed_puzzle_mismatch` and `cat_inside_cat`: those two
puzzles raise, so such a spend cannot be in a block, and the vectors test the
recognizer alone (`expected.spends[].runs` is false).

### Format of the block vector file

The conventions are those of the vector file: hex strings without a prefix,
32-byte scalars and hashes, 48-byte compressed G1 points, JSON numbers for
`k`, `label`, `amount` and `group`, and a wrapper as an object or null. The
top-level member `vectors` lists the blocks. Each is identified by its `name`
and has these members:

- `recipient` — `scan_sk`, `scan_pk`, `spend_pk` and `labels`, the registered
  label indices (label 0 is always scanned for).
- `removals` — the block's coin spends in block order, each with its `coin`
  (`parent_coin_info`, `puzzle_hash`, `amount`), its `coin_id`, and the
  serialized `puzzle_reveal` and `solution`.
- `additions` — the coins those spends create, each with `parent_coin_info`,
  `puzzle_hash`, `amount` and `coin_id`.
- `expected` — what a scanner computes from the block:
  - `spends`, one per removal: whether it `runs` and is `eligible`, its `key`
    and `wrapper` if it is, and `cat_wrapper`, the wrapper it adds to the
    wrapper list;
  - `wrapper_list`, in order, and `edges`, the pairs [*X*, *Y*] of the
    concurrent-spend graph;
  - `groups`, single-input groups in block order, then multi-input groups,
    each with `coin_ids`, `a_sum`, `coin_id_l`, `input_hash` and
    `tweak_point`; for a group that is skipped the last two are null and
    `no_tweak_point` says why;
  - `tweak_points`, those of the groups, in order;
  - `detections`, each with `coin_id`, `k`, `label`, `wrapper`, the bare
    one-time `puzzle_hash`, `spend_tweak` and `group`, the index of the group
    that paid it;
  - `detections_without_wrapper_list`, the coins found with an empty wrapper
    list, and `not_detected`, coins that a named mistake would report;
  - `not_accepted`, detections that a wallet does not accept as received,
    each with its `coin_id` and the `reason`: `no_cat_lineage` is a detection
    under a wrapper whose coin was not created by a `cat_v2` spend of the
    wrapper's asset (the CHIP's "Accepting a CAT Output").

The order of multi-input groups and of detections is the reference
implementation's; the CHIP does not fix it.

## Tests

```bash
python -m pytest tests/ -q
```

The suite needs no node; chain access is mocked. The simulator tests under
`tests/sim` are collected only where chia-blockchain is installed (see
Simulator tests). Without them it covers:

- the CHIP's Test Vectors 1–8 with their intermediate values
  (`tests/test_vectors.py`). Vectors 1–7 treat the recipient keys as given
  values, so those tests take the keys from hex constants; Vector 8 covers
  the hardened key derivation;
- the machine-readable vectors (`tests/test_chip_vectors_json.py`, driven by
  `tests/data/chip-0057-test_vectors.json`): every payment, label, address,
  address case and the key derivation, recomputed by this implementation;
- the block vectors (`tests/test_block_vectors.py`, driven by
  `block_vectors.json`): the file's removals and additions through
  `eligible_spend`, the wrapper list, the edges, the spend groups, the tweak
  points and `scan_block`, the lineage check of a CAT output
  (`scanner.cat_lineage_holds`, and `scanner.process_block` and
  `scanner.detect_coin` leaving a counterfeit out), and the generator
  reproducing the file;
- every bullet of the CHIP's "Required Behaviors", plus zero scalars, `K_max`,
  label rules, tweak points and the scripts
  (`tests/test_required_behaviors.py`);
- the block scanner against mocked `coinset` responses
  (`tests/test_scanner.py`), protocol primitives (`tests/test_protocol.py`),
  and the sender's condition cycle (`tests/test_send_payment.py`);
- the Extension to CATs: eligible spends, the wrapper list, spend groups
  across assets and the block scan (`tests/test_cats.py`), sending XCH and
  CATs from one group (`tests/test_send_cats.py`), and the settlement
  payment encoding, DeriveSettlementOutputs and a trade
  (`tests/test_offers_unit.py`).

### Property tests

`tests/test_properties.py` draws its inputs at random (with `hypothesis`) and
compares the implementation with small models written in the test file:

- **Send and scan.** Random recipient keys, spend groups of one to four
  coins, labels (the change label 0 included), any number and order of
  outputs per scan key, in XCH, CATs and revocable CATs. Each recipient finds
  exactly its own outputs, with the right `k`, label, wrapper and tweak, from
  the group's keys and from its tweak point alone; the one-time secret key
  `(b_spend + spend tweak) mod r` gives the one-time public key. Other keys
  find nothing. Leaving out output `k`, a wrapper of the block's list or a
  registered label hides that output and every later one to the same scan
  key. A different input set finds nothing.
- **Whole blocks.** `build_send` over a random group of XCH, CAT and
  revocable CAT coins, with bystanders in the block; `scan_block` and the
  tweak-point path agree, and every coin found is spent with its one-time key
  in a bundle that `check_bundle` accepts.
- **Addresses.** Round trip; up to three changed characters are rejected; a
  flipped payload bit is rejected unless it is a point's sign bit, which
  gives the negated key; the version, length and padding rules against a
  model; keys that are the identity, off the curve or outside the subgroup.
- **Tweak points from another party.** Malformed points are refused before
  any multiplication, and skipped in a block without hiding its payments.
- **Spend groups.** Random `ASSERT_CONCURRENT_SPEND` graphs over eligible
  spends of every asset, with spends that are not eligible on the cycles:
  the groups are the singletons and the strongly connected components of two
  or more (computed in the test by transitive closure), and a spend that
  asserts without being asserted back never joins.

The default profile is small and derandomized (the same examples on every
run; it adds about 20 seconds to the suite). A larger, randomized profile,
about seven minutes:

```bash
SP_PROPERTY_PROFILE=deep python -m pytest tests/test_properties.py
```

## Simulator tests

`tests/sim/` runs this implementation on chia-blockchain's in-process
simulator (`SpendSim`), which applies the real mempool and block validation.
So a transaction it accepts has valid CLVM, signatures, CAT accounting and
lineage, announcements and settlement. The tests cover:

| Test | Shows |
|---|---|
| `test_layers.py` | The `cat_v2` and revocation layers equal chia-blockchain's `construct_cat_puzzle` and `create_revocation_layer`; `eligible_spend` on the holder's and the issuer's paths. |
| `test_mixed_send.py` | An XCH coin and a CAT coin in one group pay XCH and the CAT to one address; the recipient finds and spends both. Also a CAT-only group, and two assets, two recipients and a labeled address in one transaction. |
| `test_revocable.py` | A revocable CAT: its key is found in the solution, and the output keeps the revocation layer. |
| `test_non_eligible.py` | A cycle that passes through a coin that is not eligible binds nothing. |
| `test_checks.py` | The simulator rejects a missing signature and a settlement payment that is not the one asserted. An XCH-only transaction gives the same groups, tweak points and detections as a scanner without the Extension to CATs (`tests/sim/compat.py`). |
| `test_offers.py` | XCH-for-CAT offers with the maker silent, the taker silent, or both: each silent party finds and spends its proceeds and change. From the block's tweak list and wrapper list alone both parties find the same coins; without the wrapper list the CAT coin is missed. |
| `test_testnet_demo.py` | The testnet demo's whole sequence (split, mint, three offers, scan, report, sweep) on the simulator. |

They need a Python environment with chia-blockchain installed. In an
environment without it, nothing under `tests/sim` is collected
(`python -m pytest tests/sim` exits with status 5, no tests ran). Run them
from `pure-python/`:

```bash
CHIA_ROOT=$(mktemp -d) <python with chia-blockchain> -m pytest tests/sim
```

The simulator runs inside the test process: it opens no network port and
reads no node database. `CHIA_ROOT` points at a fresh temporary directory so
that nothing can touch `~/.chia`.

## Testnet demo

`tests/sim/testnet/demo.py` runs three XCH-for-CAT offers on testnet11
between two test wallets, t1 and t2: the maker paid silently, the taker paid
silently, and both. It mints its own test CAT first, and both sides of each
offer are built by this code; no wallet application takes part.

```bash
python -m tests.sim.testnet.demo --wallets <dir> status
```

Run it from `pure-python/` with the `coinset` CLI on `PATH`. `--wallets`
names a directory that holds the mnemonic files `t1_wallet` and `t2_wallet`;
they are read from there and never copied. The steps that set a fee from the
transaction's cost need chia-blockchain in the interpreter.

Every step that sends a transaction is a dry run unless `--broadcast` is
given: it builds the transaction, checks it locally and prints a summary.
Every `--broadcast` sends a real testnet11 transaction. Progress is kept in
`tests/sim/testnet/runs/` (coin IDs and heights only, never a key; not
tracked by git). The module docstring lists the steps, and
`tests/sim/test_testnet_demo.py` rehearses the whole sequence on the
simulator.

## Test vector generator

`gen_test_vectors.py` regenerates the CHIP's machine-readable vectors file
using only this implementation:

```bash
python gen_test_vectors.py test_vectors.json

# also compare every value printed in the CHIP's Test Cases section
python gen_test_vectors.py test_vectors.json --check chip-0057.md
```

The output is byte-identical to the vectors file that accompanies the CHIP
(and to the copy under `tests/data/`).
