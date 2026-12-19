# Silent Payments for Chia — example code

Example implementations of silent payments for the Chia blockchain (testnet11),
following CHIP-0057.

A recipient publishes one static address. A sender uses ECDH over BLS12-381 to
derive a unique one-time puzzle hash from it for every payment, so payments to
the same address cannot be linked on chain. The recipient scans the chain with
a scan key to find its payments, and spends each one with a one-time key
derived from its spend key.

**Testnet only. Do not use this code to move mainnet funds.** See
[Status and limitations](#status-and-limitations) and the
[threat model](docs/threat-model.md).

## The CHIP

**CHIP-0057 (Silent Payments)** is the specification:
https://github.com/Chia-Network/chips/pull/198

Read it for the protocol: address format, key derivation, sending, scanning,
labels, the Extension to CATs, payments through settlement coins (offers), and
the test vectors. Comments in this repository refer to its sections by name.

## What's in this repository

Three independent implementations:

| Directory | What it is |
|-----------|------------|
| top level | **SDK examples.** Scripts that use the [chia-wallet-sdk](https://github.com/xch-dev/chia-wallet-sdk) Python bindings for all cryptography and spend construction. |
| [`pure-python/`](pure-python/README.md) | **From-scratch reference implementation.** The protocol written out directly on `chia_rs` primitives, with no wallet SDK, so every step can be read. It also generates the CHIP's test vectors. |
| [`rust-scanner/`](rust-scanner/README.md) | **Scanning service and light client** in Rust: a server that indexes each block's tweak points and wrapper list, and a client that scans them locally. |

Alongside them:

| Directory | What it is |
|-----------|------------|
| [`scripts/`](scripts/) | **The Sage silent-offer demo** (SDK examples): an offer built with the SDK whose maker is paid at a silent payment address, taken in a Sage wallet on testnet11. See [below](#sage-silent-offer-demo). |
| [`docs/measurements/`](docs/measurements/) | **Testnet11 records** of the trades made with this code. See [below](#testnet-records). |
| [`docs/threat-model.md`](docs/threat-model.md) | **Threat model**: what an observer of the chain, the sender, a counterparty in an offer, a holder of the scan key and a server of tweak points each learn, and what has not been analysed. |

All three implementations follow the revised CHIP:

- **Hardened key derivation.** The scan key is `m/12381n/8444n/12n/0n` and the
  spend key is `m/12381n/8444n/13n/0n`, hardened at every level.
- **Scanning with the scan key and the spend public key only.** A scanner holds
  the scan secret key and the spend *public* key. It reports, for each coin it
  finds, the output index, the label and a tweak. The spend secret key is
  needed only to spend, where it is combined with that tweak. Each
  implementation has a watch-only mode that never sees the spend secret key.
- **Versioned addresses.** The SDK examples and `pure-python/` emit version 0
  addresses (`spxch1q…` / `tspxch1q…`) and apply the CHIP's decoding rules.
  `rust-scanner/` works with keys directly and has no address codec.
- **CATs in the same spend group.** XCH, CATs and revocable CATs held in the
  standard puzzle (the CHIP's Extension to CATs) form one spend group with one
  tweak point, and a scanner tests each candidate bare and under each wrapper
  of the block's wrapper list. The CHIP's machine-readable test vectors (13 of
  them, including payments through settlement coins) drive the tests of all
  three; `pure-python/gen_test_vectors.py` generates the file.

## Status and limitations

This is sample code that accompanies a draft CHIP. Read
[`docs/threat-model.md`](docs/threat-model.md) before relying on any privacy
property.

- **Testnet only.** This code has sent transactions on testnet11 only. It
  has not been run on mainnet, and the scripts that send refuse mainnet
  addresses. The only mainnet use is read-only: the measurement tools in
  `rust-scanner/` read a full node's database.
- **CHIP-0057 is a draft.** The protocol can still change, and with it the
  addresses and the test vectors.
- **Chain reorganisations are not handled.** The Rust service's index and the
  Rust client's coin store do not roll back when a block is replaced, and the
  Python scanners keep no state between runs. The SDK example `scanner.py`
  only avoids the most recent blocks: it stops 6 blocks below the peak unless
  `--confirmations` says otherwise.
- **CAT outputs are found but not spent by the example spend scripts.**
  Every scanner detects CAT and revocable CAT outputs. `spend_coin.py` (both
  the SDK example and the one in `pure-python/`) spends XCH outputs and
  refuses a CAT output. `pure-python/` can build the CAT spend as a library
  call (`send_payment.owned_from_detection` and `spend_owned_coins`); the
  Rust client leaves spending to a wallet.
- **The example spend scripts sweep to a reused address by default.** They
  send a detected coin to the recipient's first ordinary wallet address,
  which ties the coin to that address on chain. A wallet should not do this.
  The SDK example `spend_coin.py` prints a warning about it and takes another
  destination (`--dest`, `--dest-index`); the one in `pure-python/` always
  uses the first address.
- **The Rust service has no TLS and no authentication.** It listens on
  `127.0.0.1` unless `--bind` names another address. The Rust client sends
  the coin IDs of its unspent coins to the service to learn which were spent,
  which shows the service the wallet's coins.
- **Not audited.** The reference implementation is written to be read, not to
  resist side channels: its scalar multiplication is a plain loop in Python.
- **Tests and CI.** GitHub Actions runs the `pure-python/` tests (including
  randomized property tests), regenerates the CHIP's test vectors and the
  block-level vectors and compares them with the pinned files, and runs
  `cargo test` and `clippy` for
  `rust-scanner/`. It does **not** run the SDK example tests at the top
  level: they need a `chia_wallet_sdk` wheel built from source (see
  [`BUILD.md`](BUILD.md)), and without it they are reported as skipped.

## Pinned commits

| What | Pin |
|------|-----|
| chia-wallet-sdk branch (the head CHIP-0057 links) | `110f366cc61a14ffb36da60f1cd389356b865b2a` (`110f366`), branch `chip-0057-silent-payments` of https://github.com/kdc2000/chia-wallet-sdk, pull request [xch-dev/chia-wallet-sdk#407](https://github.com/xch-dev/chia-wallet-sdk/pull/407) |
| `chia_wallet_sdk` wheel the SDK examples and their tests require | `0.36.0+g1c362a25`, built from the branch's commit `1c362a25` (the commit before the head, which differs from it in the napi type definitions only); see [`BUILD.md`](BUILD.md) |
| CHIP-0057 test vectors | `tests/data/chip-0057-test_vectors.json` and `pure-python/tests/data/chip-0057-test_vectors.json`, byte-identical copies of the CHIP's file; every loader checks their SHA-256 |
| Block-level test vectors | `pure-python/block_vectors.json`, SHA-256 `1fd4a144d439fbfb9da3003bf8d93d1e1f30ca62e43b08902f73be5922fcca40`, checked by `pure-python/tests/test_block_vectors.py`, by `rust-scanner/crates/sp-client/tests/block_vectors.rs` and in CI |

CHIP-0057 names the commit of this repository it refers to; a README cannot name
its own commit.

## SDK examples (top level)

### Setup

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

The scripts also need the `chia_wallet_sdk` wheel **with silent-payment
support**, which is not yet in a release on PyPI (the `chia-wallet-sdk` package
there has no silent-payment API). Build the wheel `0.36.0+g1c362a25` from the
fork's branch as described in [`BUILD.md`](BUILD.md).

On-chain lookups and broadcasting use the
[`coinset`](https://github.com/AbandonedFactory/coinset) CLI, which must be on
your `PATH`. Sending through a [Sage](https://github.com/xch-dev/sage) wallet
(`--sage`) is optional. Neither is needed to run the tests.

### Commands

```bash
# Generate a silent payment address (add --label 1 for a labeled address)
python generate_address.py -f mnemonic.txt

# Send a silent payment from the single coin at the first wallet address.
# Dry run (the default): build and sign, print inputs, outputs, fee and change, send nothing
python send_payment.py <silent_payment_address> -f mnemonic.txt --amount 1000 --fee 50
# Send it, via coinset
python send_payment.py <silent_payment_address> -f mnemonic.txt --amount 1000 --fee 50 --broadcast
# ... or through a Sage wallet (selects coins; several coins are bound together)
python send_payment.py <silent_payment_address> --sage --amount 1000 --fee 50 --broadcast

# Scan a block range for incoming payments (XCH and CATs)
python scanner.py -s <start_height> [-e <end_height>] -f mnemonic.txt [--labels 1,2,3]
python scanner.py -s <start_height> -f mnemonic.txt --confirmations 0   # up to the peak

# Watch-only scan: scan secret key (in a file) + spend PUBLIC key, no mnemonic
python scanner.py -s <start_height> --scan-key-file scan_sk.hex --spend-key <spend_pk_hex>

# Scan through a full node instead of the hosted API (it must serve testnet11)
python scanner.py -s <start_height> -f mnemonic.txt --local
python scanner.py -s <start_height> -f mnemonic.txt --node https://mynode:8555

# Check whether one coin is a payment to you (single-input payments only)
python scan_coin.py <coin_id_hex> -f mnemonic.txt

# Spend a detected coin. Dry run (the default): detect, build and sign, print input, output and fee
python spend_coin.py <coin_id_hex> -f mnemonic.txt --fee 50
# Send it to your standard wallet address at index 7, or to any wallet address
python spend_coin.py <coin_id_hex> -f mnemonic.txt --fee 50 --dest-index 7 --broadcast
python spend_coin.py <coin_id_hex> -f mnemonic.txt --fee 50 --dest txch1... --broadcast [--sage]
```

**Keep secrets off the command line.** Give a mnemonic with `-f <file>` or at
the hidden prompt, and a watch-only scan key with `--scan-key-file <file>`. The
scripts still accept the mnemonic words as arguments (and `scanner.py` still
accepts `--scan-key <hex>`), but print a warning when they do: command-line
arguments can be read by other processes on the machine and are saved in shell
history.

**Nothing is sent without `--broadcast`.** `send_payment.py` requires
`--amount` (mojos): without it the script shows the coin it would spend and
exits with status 1, and nothing is built. With `--amount` and no `--broadcast`
it builds and signs the transaction, prints the summary and stops.
`spend_coin.py` is a dry run in the same way. In both, `--fee` defaults to 0,
and a fee of 0 prints a warning. With `--sage`, the connection is accepted only
if Sage presents its own `wallet.crt`, the certificate the script
authenticates with.

**Where the scan ends.** `scanner.py` stops `--confirmations` blocks below the
peak (default 6, about two minutes on testnet11), because a block near the peak
can still be replaced; `--end` cannot reach above that height, and
`--confirmations 0` scans up to the peak. A payment in one of the last 6 blocks
is therefore not reported until a later run. The scanner prints the height to
continue from (`-s <height>`).

**A block is scanned whole or the scan stops.** Each transaction block is
fetched in two `coinset` calls (all its spends, then its additions and
removals), and the spends are checked against the removals. If a block cannot
be fetched completely after `--retries` retries (default 2), or cannot be
processed, the scanner stops: the payments found so far are already printed, it
names the block, prints `Resume with: -s <height>` and exits with status 1. It
never reports such a block as having no payments. With `--node` or `--local`
the scanner asks the node which network it serves and refuses to scan unless
the answer is testnet11.

**Where a spent coin goes.** `spend_coin.py` sends the coin, minus `--fee`, to
`--dest <txch address>` or to your standard wallet address
`m/12381/8444/2/<--dest-index>` (index 0 by default). Each silent payment
arrives at its own one-time address; spending several of them to one address
links them on chain to that address and to each other. The default destination
is the same address for every coin, so the script prints a warning each time.
To keep payments unlinked, give each coin its own `--dest` or `--dest-index`.

`scanner.py` and `scan_coin.py` print the output index `k`, the label, the asset
and the tweak of each coin they find, never a secret key. The change label (0)
is always scanned for.

**`--legacy-keys`** (`scanner.py`, `scan_coin.py`, `spend_coin.py`) derives the
recipient keys with the unhardened paths `m/12381/8444/12/0` and
`m/12381/8444/13/0`. It applies only to addresses generated before the CHIP was
revised to require hardened derivation: coins paid to such an address can be
found and spent only with those keys. It must never be used for a new address,
and `generate_address.py` does not offer it.

### Tests

```bash
python -m pytest
```

The tests run offline and need the pinned `chia_wallet_sdk` wheel in the
active virtualenv (see `BUILD.md`). Without any `chia_wallet_sdk` wheel, every
test module is reported as **skipped**, with a message that names `BUILD.md`,
and nothing is reported as passed; this is what CI sees, since CI does not
build the wheel. With a wheel that is not the pinned one, or one installed
outside the virtualenv, the suite refuses to start. Set
`SP_REQUIRE_SDK_WHEEL=1` to make a missing wheel a failure too. They cover the
CHIP's machine-readable test vectors (`tests/test_chip0057_vectors.py`), the
recipient flow end to end in the SDK's simulator, including the scripts
(`tests/test_recipient_flow.py`), CAT payments (`tests/test_cat_adapter.py`),
the block scanner against mocked `coinset` responses, the SDK adapter, and the
Sage silent-offer demo with a stand-in taker in the simulator
(`tests/test_sage_silent_offer.py`). One test of the demo compares the sweep's
cost with a full node's count and runs only when `SP_CHIA_PYTHON` names a
chia-blockchain virtualenv's python; otherwise it skips, saying so.

## Sage silent-offer demo

`scripts/sage_silent_offer.py` builds an offer in which the maker offers XCH and
asks to be paid a CAT **at its own silent payment address**, then follows the
trade once a Sage wallet has taken it. The maker's mnemonic is read from a file
given with `-f` and nowhere else. The steps, in order:

```bash
python scripts/sage_silent_offer.py -f maker_mnemonic.txt offer
python scripts/sage_silent_offer.py -f maker_mnemonic.txt --run-dir <dir> preflight
python scripts/sage_silent_offer.py -f maker_mnemonic.txt --run-dir <dir> scan
python scripts/sage_silent_offer.py -f maker_mnemonic.txt --run-dir <dir> sweep              # dry run
python scripts/sage_silent_offer.py -f maker_mnemonic.txt --run-dir <dir> sweep --broadcast  # the one push
python scripts/sage_silent_offer.py -f maker_mnemonic.txt --run-dir <dir> report
```

- `offer` builds the offer file (`offer.txt`) from one of the maker's coins and
  starts the run's record (`run.json`: coin IDs, puzzle hashes, amounts,
  heights and scanner results; never a key or a tweak).
- `preflight` checks the file against the CHIP's settlement rule, the maker's
  signature and the chain before it is handed to anyone.
- `scan` waits for the take, then finds the maker's CAT payment (output index
  `k = 0`) and its silent XCH change (`k = 1`, label 0) in the trade block with
  three scanners: the SDK, this repository's `scanner.py`, and the CHIP-0057
  reference in `pure-python/` run over the block's tweak list and wrapper list
  by `scripts/ref_scan_runner.py` (set `SP_REFERENCE_ROOT` to use another copy
  of the reference).
- `sweep` spends both coins back to the maker's ordinary address. Without
  `--broadcast` nothing is sent; `--broadcast` is accepted by `sweep` alone and
  pushes the bundle once, after a dry run has been approved. The fee is set from
  the exact cost a full node charges, computed by `scripts/node_cost.py` in a
  chia-blockchain virtualenv named by `SP_CHIA_PYTHON` (required for this step;
  see `BUILD.md`).
- `report` writes `report.md`: what an observer of the chain can and cannot
  tell, and a check that no file of the run holds a secret.

The take itself is made in Sage, by hand or over Sage's RPC, never by the
script. The script talks to the chain through the `coinset` CLI only.

**What kind of offer this is.** The demo offer is a plain SDK offer, not an
offer Sage made: its XCH side is the maker's own coin, it carries no
`ASSERT_BEFORE_SECONDS_ABSOLUTE` condition, and the maker's change goes to an
unhinted one-time puzzle hash. Its CAT request is encoded as Sage encodes one,
`(p amount (p))`, which is why Sage settles it as listed. The demo does not
present the offer as indistinguishable from one Sage makes; what it shows is
that a maker can ask to be paid silently in an offer that Sage takes and
settles as written, and that nothing on the taker's side had to know that the
destination was silent. In the
recorded run, the take was made from Sage's wallet over Sage's RPC, at the
author's request, rather than by hand in Sage's window. The record is
[`docs/measurements/2026-10-11-testnet11-sage-silent-offer/`](docs/measurements/2026-10-11-testnet11-sage-silent-offer/README.md);
its trade block is the regression fixture
`tests/data/sage_offer_trade_block_4814854.json`.

## Testnet records

| Directory | What it records |
|-----------|-----------------|
| [`docs/measurements/2026-10-05-testnet11-silent-offers/`](docs/measurements/2026-10-05-testnet11-silent-offers/README.md) | Three XCH-for-CAT trades between two test wallets, with the maker, the taker, or both paid at a silent payment address; both sides built by this project's code. Cited by CHIP-0057's Security section. |
| [`docs/measurements/2026-10-11-testnet11-sage-silent-offer/`](docs/measurements/2026-10-11-testnet11-sage-silent-offer/README.md) | One maker-silent offer built with the SDK and taken in Sage (block 4,814,854), the maker's coins found by three scanners and swept. |

Each record holds its `run.json`, its `report.md` and a README; none holds a key
or a tweak. The 2026-10-11 record also holds the offer file as handed over; its
maker coin is spent, so the offer cannot be taken again.

## pure-python

```bash
cd pure-python
pip install -r requirements.txt
python -m pytest tests/ -q
```

The suite includes randomized property tests (`tests/test_properties.py`,
which needs `hypothesis`): send, scan and spend round trips over random keys,
labels, assets and input sets, address mutations, malformed points, and spend
groups against random `ASSERT_CONCURRENT_SPEND` graphs. The default profile
is small and repeatable; `SP_PROPERTY_PROFILE=deep` runs a larger, randomized
one.

The scripts have the same names as the SDK examples; see
[`pure-python/README.md`](pure-python/README.md) for their options, including
watch-only scanning with `--scan-key` and `--spend-pubkey`.

`pure-python/gen_test_vectors.py` regenerates the CHIP's machine-readable test
vectors (the `test_vectors.json` that accompanies the CHIP), using only that
implementation:

```bash
python gen_test_vectors.py test_vectors.json
```

Copies of that file drive the tests of both Python implementations
(`pure-python/tests/data/` and `tests/data/`) and of `rust-scanner/`.

`pure-python/gen_block_vectors.py` generates a second file,
`pure-python/block_vectors.json`: whole blocks (coin spends with puzzle
reveals and solutions, and the coins they create) with the eligible spends,
wrapper list, spend groups, tweak points and detections a scanner must
compute from each. The reference implementation and `rust-scanner/` both
check it; see [`pure-python/README.md`](pure-python/README.md) for the list of
blocks and the format.

## rust-scanner

```bash
cd rust-scanner
cargo build
cargo test
```

See [`rust-scanner/README.md`](rust-scanner/README.md) for the service's tweak
list and wrapper list, the client's watch-only mode, and its limitations.

## License

The code in this repository is licensed under the Apache License, Version 2.0; see [LICENSE](LICENSE). CHIP-0057 itself is published under CC0.
