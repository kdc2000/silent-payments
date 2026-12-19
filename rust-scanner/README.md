# rust-scanner

A Rust sample implementation of a silent-payment scanning service and light
client for CHIP-0057 silent payments on the Chia blockchain, for XCH coins and
for CATs (CHIP-0057 "Extension to CATs").

Silent payments let a sender derive a unique one-time puzzle hash per payment
from a static recipient address using ECDH (over BLS12-381), so on-chain
outputs are unlinkable to the recipient's published address. This workspace
shows how a server can index the data needed for detection (CHIP-0057
"Appendix A: Light Client Support") and how a light client can scan for its
own payments, in XCH and in any CAT, without giving the server any of its
keys.

## Workspace layout

The workspace is a Cargo workspace with three crates:

- **`sp-common`** — Shared cryptographic primitives and protocol logic:
  scalar-field arithmetic, tagged hashing, key derivation (mnemonic to scan/
  spend keys), ECDH shared-secret computation, standard Chia puzzle-hash
  construction, and the sender, scanner and label procedures used by both the
  service and the client. `wrapper.rs` holds the CHIP's wrapper
  `W = (asset_id, hidden_ph)`, the `wrap(W, h)` function computed from tree
  hashes alone, and `sort_wrappers`, the CHIP's total order of a block's
  wrapper list. The scanner procedures exist bare and "wrapped" (every
  candidate tested bare and under each wrapper of the block), with an
  optional work budget. It has no address codec.

- **`sp-service`** — The scanning service. Reads blocks from a local Chia full
  node database, runs each spend as consensus does, recognises the CHIP's
  closed list of eligible spends (`layers.rs`), forms the spend groups across
  assets, stores each block's tweak points, wrapper list and outputs in an
  index, serves them over WebSocket, follows the chain tip, and prunes blocks
  whose outputs are all spent. Ships the `sp-service` binary and two
  read-only measurement tools, `sp_measure` and `sp_census`.

- **`sp-client`** — The light client. Connects to the service over WebSocket,
  fetches the tweak points, wrapper list and outputs of every block, scans
  them locally (bare and under every wrapper of the block, within a scan-work
  budget), and stores detected coins with their asset in a local SQLite
  database. Ships the `sp-client` binary.

`sp-service` and `sp-client` both depend on `sp-common`; `sp-client` also
depends on `sp-service` for shared message and type definitions.

## Keys

The scan and spend keys are derived from the mnemonic with hardened derivation
at every level, as CHIP-0057 "Key Derivation" requires: scan key
`m/12381n/8444n/12n/0n`, spend key `m/12381n/8444n/13n/0n`. The sender's coins
use Chia's standard wallet path `m/12381/8444/2/<index>`, which stays
unhardened.

## Eligible spends and spend groups

The service's `layers.rs` implements the CHIP's procedure `eligible_spend`,
which returns a spend's key `A` and wrapper `W` for exactly three shapes of
puzzle reveal, the CHIP's closed list ("Eligible CAT Spends"):

1. the standard puzzle, bare: `(A, none)` — an XCH coin;
2. `cat_v2` around the standard puzzle: `(A, (asset_id, none))` — a CAT coin;
3. `cat_v2` around the CHIP-0038 revocation layer, spent on the holder's path
   with the standard puzzle as the revealed holder puzzle:
   `(A, (asset_id, hidden_ph))` — a revocable CAT coin.

`A` is always the synthetic public key curried into the standard puzzle, read
from the on-chain puzzle reveal. Matching is exact at every layer (module
hash, curried arguments, the tree hash of the whole layer). Every other spend
— a CAT inside a CAT, a CAT around an offer's settlement coin, a revocable CAT
spent through the issuer's hidden path, a puzzle that merely resembles one of
these layers — contributes no key, no coin ID and no edge.

The eligible spends of a block are the vertices of ONE directed graph of
`ASSERT_CONCURRENT_SPEND` conditions, whatever their asset, so a cycle over
XCH and CAT coins is one spend group with one key sum and one tweak point
(CHIP-0057 "Spend Groups across Assets"). A group records the wrapper of each
member.

## The block record the service serves

For each block the service publishes (`crates/sp-service/src/grouping.rs`):

- **The tweak list** CHIP-0057 defines in "Scanning a Block" and "Tweak
  Points": one tweak point per eligible spend (the single-input groups) and
  one per multi-input group, that is per strongly connected component of two
  or more eligible spends in the concurrent-spend graph. Using directed
  components keeps out a third party that merely asserts someone else's coin.
  A group whose key sum is the identity element, or whose `input_hash` is
  zero, is left out. A tweak point is `T = input_hash * A_sum`, and each
  group's `input_hash` uses the lexicographically smallest coin ID of the
  group.
- **The block's wrapper list** (CHIP-0057 "Wrapper List of a Block"): the
  wrapper of every exact `cat_v2` spend of the block, eligible or not, sorted
  in the CHIP's total order and deduplicated. Every `block_data` message
  carries the list of the same height, as an empty list for a block without
  CAT spends; a client never treats a missing list as an empty one.
- **The block's outputs**: every coin created by the block's spends. For
  pruning and for the UTXO-aware range request, a group's outputs include,
  besides its own children, the children of any spend whose puzzle
  announcement a coin of the group asserts (CHIP-0057 Appendix A), so a
  payment made through an offer's settlement coin stays with the party's
  group.

A tweak index written before wrapper lists existed is refused, never served
with empty lists.

The service also answers `get_puzzle_reveal` (a coin ID and the height of the
block that spends it) with that coin and its puzzle reveal, which it reads
from the Chia full node database by running the block's generator. The client
uses it for the lineage check below. A service started without a Chia
database answers with an error.

## The client

- **Scan key and spend public key only.** Syncing needs the scan secret key
  and the spend *public* key. Given a mnemonic, the client derives both and
  drops the spend secret key at once. In watch-only mode it is given the two
  keys directly and never sees a mnemonic or a spend secret key:

  ```bash
  sp-client --scan-sk-file scan.key --spend-pk <96 hex chars> --db-path coins.db
  ```

  `--scan-sk-file` names a file holding the scan secret key (64 hex
  characters); `--spend-pk` is the spend public key. The two flags must be
  given together and cannot be combined with `--mnemonic-file`.

- **Scanning under every wrapper.** For each tweak point and each output
  index `k`, the client computes the candidate one-time puzzle hash and tests
  it bare (an XCH payment) and wrapped with each wrapper of the block's list
  (`wrap(W, h)`, a CAT payment in that asset), for the unlabeled candidate and
  for every registered label. Every coin of the block that matches is
  recorded; `k` advances while any candidate matches. The detection keeps the
  bare one-time puzzle hash (what the key derivation checks) beside the coin's
  own puzzle hash and its asset.

- **A CAT coin is stored only with CAT lineage** (CHIP-0057 "Accepting a CAT
  Output"). A coin whose puzzle hash is `wrap(W, h)` can be created by any
  spend, so a match under a wrapper is not yet a payment. The tweak points
  carry no parent information, so before storing such a coin the client asks
  the service for the puzzle reveal of the coin's parent (`get_puzzle_reveal`)
  and checks the answer itself: the detected coin's ID is the ID of (parent,
  puzzle hash, amount), the served coin has the parent's ID, the served
  puzzle reveal hashes to that coin's puzzle hash, and the reveal is exactly
  `cat_v2` with the wrapper's asset ID. A coin that fails the last check is a
  counterfeit: it is logged and not stored, and the scan has already gone on
  to `k + 1` as for any match. A reveal that fails one of the other checks,
  or no reveal at all, stops the sync like a malformed block: nothing of the
  CAT coin is stored and no progress is recorded past the block. XCH
  detections need no such check. CAT coins stored by an earlier version of
  this client were not checked: delete that database and rescan.

- **The coin store keeps a tweak, not a secret key.** For each detected coin
  the database holds the output index `k`, the label, the combined tweak
  `(t_k + label_scalar) mod r`, and the coin's asset (none for XCH; the asset
  ID and, for a revocable CAT, the hidden puzzle hash). A signer that holds
  the spend secret key turns the tweak into the one-time key
  (`derive_onetime_sk_for_detection` in `crates/sp-client/src/scanner.rs`).
  Balances are reported per asset and never added across assets. A database
  written by an earlier version of this client, before coins recorded their
  asset, is upgraded once when opened; a database written with a schema that
  stored one-time secret keys is rejected: delete it and rescan.

- **Every block is fetched during catch-up.** A silent payment's puzzle hash
  is not known before the block's tweak points have been run through ECDH, so
  no block can be ruled out in advance. The client requests the tweak points,
  wrapper list and outputs of every indexed block in range and scans all of
  them; it does not use the service's compact filters or its UTXO-aware range
  request to skip blocks. A live block that is not the direct successor of
  the last scanned height first triggers a range request for the heights in
  between.

- **Served data is checked before any work is done on it.** Tweak points come
  from another party, so each is validated (a valid element of the
  prime-order G1 subgroup, not the identity) before it is multiplied by the
  scan secret key, and repeated tweak points are scanned once. A block with
  more wrapper entries or tweak points than any valid block can have, or
  without a wrapper list, is refused: nothing is stored, no progress is
  recorded, and the block is retried later.

- **A scan-work budget bounds the work per block.** Every candidate puzzle
  hash tested costs `1 + (number of wrappers in the block)` work units, at
  every `k` the scan reaches. A block whose scan runs out of the budget is
  refused like a malformed one. `--max-scan-work` sets the budget (default
  20,000,000, about four minutes of wrap hashing on one core); it has no
  unlimited value. Each `k` tests up to `--max-labels + 2` candidates, so the
  budget should grow in proportion when more labels are scanned.

- The change label (`m = 0`) is always scanned for; `--max-labels N` adds the
  labels `1..=N`. The scan stops at `K_max = 2400` outputs per spend group.

## Measuring on mainnet

Two read-only tools in `crates/sp-service` walk a height range of a synced
full node's database (opened read-only through the same block reader as the
service; nothing is written, no RPC call is made):

- `sp_measure` writes one CSV row per transaction block: eligible spends,
  multi-input groups, the length of the tweak list, additions and distinct
  puzzle hashes, and the size of the transactions filter and of the header
  block. It can also time the client's per-tweak-point work. The output of a
  run on 2026-10-03 is in [`measurements/`](measurements/README.md).
- `sp_census` counts spends by puzzle kind (standard XCH, CAT over the
  standard puzzle, CAT over the revocation layer, other CAT, other) and the
  concurrent-spend cycles by the kinds they contain (`kinds`); compares the
  cost of matching CAT-wrapped puzzle hashes against the paying group's assets
  with matching against every asset of the block (`wrap-cost`); and counts
  settlement-coin spends, who asserts their announcements, and the effect of
  the cut-through rule on groups (`offers`).

Both take `--db <path to blockchain_v2_mainnet.sqlite> --start <height>
--end <height>`.

## Limitations

- **Chain reorganisations are not handled.** Neither the service's index nor
  the client's coin store rolls back when a block is replaced: data recorded
  for an orphaned block stays, and the block that replaced it is not
  re-indexed or rescanned.
- The client trusts the service to return every tweak point, wrapper and
  output of every block: a service that withholds data can hide a payment.
  The service never receives the client's keys, and the block requests do not
  show which outputs are the client's, because the client asks for every
  block.
- **Spend-status checks reveal the client's coins to the service.** To track
  which detected coins have been spent, the client sends the coin IDs of its
  unspent coins to the service (`CheckCoinStatus`). A service that receives
  them knows those coins belong to one wallet.
- **The lineage check names the client's CAT coins to the service.** For
  each coin detected under a wrapper the client asks for the puzzle reveal of
  that coin's parent, in the block it has just been sent. A service that
  receives the request knows the wallet matched an output of that parent,
  and, as with `CheckCoinStatus`, a service that fabricates a block for a
  guessed address sees the guess confirmed by the request
  (`docs/threat-model.md`). XCH detections cause no request. A service could
  avoid the request by serving, with every output, its parent's coin and
  inner puzzle hash, which is enough to check the lineage; this service does
  not.
- **A client stalls at a CAT detection the service cannot answer for.** A
  service without a Chia database, or one built before `get_puzzle_reveal`,
  answers with an error; the client then records no progress past that block
  and retries. Each request makes the service run one block generator, and
  the service does not limit how often a client may ask.
- The client detects and records CAT coins; spending them (building the CAT
  spend around the one-time key) is left to a wallet.
- **The service has no TLS and no authentication.** It listens on the
  loopback address unless `--bind` names another one. Anyone who can reach it
  can read the index and send it coin IDs to look up, and a client that
  reaches it over a network sends its `CheckCoinStatus` and
  `get_puzzle_reveal` coin IDs in the clear.
- This is sample code for testnet use, not a production wallet.

## Build, test and run

```bash
cargo build
cargo test
```

The service runs next to a synced Chia full node and reads its block database
and RPC certificates (`--chia-db`, `--rpc-cert`, `--rpc-key` override the
defaults). The client connects to the service's `/ws` endpoint. The service
listens on `127.0.0.1`, port `9999`, by default (`--bind`, `--port`), and the
client's default `--server-url` is `ws://127.0.0.1:9999/ws`. The WebSocket API
has no TLS and no authentication, so the default reaches only clients on the
same machine; `--bind 0.0.0.0` (or another address) exposes it to the network
as it is, and the service logs a warning when it is started that way:

```bash
cargo run --bin sp-service -- --network testnet11
cargo run --bin sp-client -- --db-path coins.db --mnemonic-file mnemonic.txt
cargo run --bin sp-client -- --list-coins --db-path coins.db
```

`cargo test` needs no node and no network. It runs:

- the unit tests in each crate, including the service's tests of the closed
  list of eligible spends (`layers.rs`), of spend groups across assets and of
  the cut-through association, and the client's tests of wrapped scanning,
  refused blocks and the scan-work budget;
- the CHIP test-vector tests. `crates/sp-common/tests/chip_vectors.rs` holds
  hand-coded values of the XCH vectors. `crates/sp-common/tests/chip_vectors_json.rs`
  and `crates/sp-client/tests/chip_vectors_client.rs` read the CHIP's vectors
  file in place at the repository root, `tests/data/chip-0057-test_vectors.json`
  (the same file the Python implementations read), check its sha256 before
  parsing it, and recompute every scanner-side value of all thirteen numbered
  vectors — including the CAT payment, the mixed XCH/CAT group, the revocable
  CAT and the two payments through settlement coins — and run the client's
  `scan_block` on each entry's coins with and without its wrapper list. The
  service's unit tests read the same file for their CAT fixtures;
- the block-vector test, `crates/sp-client/tests/block_vectors.rs`. It reads
  `pure-python/block_vectors.json` in place (whole blocks generated by the
  reference implementation, sha256 checked before parsing), deserializes each
  block's coin spends, and compares what these crates compute with the file:
  `eligible_spend` and the wrapper of every spend, the block's wrapper list,
  the coins created, the spend groups with their key sums, input hashes and
  tweak points, and the detections of the client's `scan_block` with and
  without the wrapper list, and which detections have no CAT lineage
  (`not_accepted`);
- the WebSocket API tests in `crates/sp-service/tests/ws_integration.rs`
  (including the wrapper list in `block_data`, and `get_puzzle_reveal` read
  from a local Chia full node database when there is one) and the
  client-against-service sync tests in `crates/sp-client/tests/sync.rs`. The
  CAT sync tests run against a scripted server that serves puzzle reveals:
  the `counterfeit_cat_output` block of the block vector file (the CAT
  payment and the XCH output at `k = 1` are stored, the counterfeit is not),
  a parent of another asset, a server without reveals, a false reveal, and an
  output named under a parent that is not its own.

The tests in `crates/sp-service/tests/integration.rs` use a local Chia full
node:

- Six of them read real blocks from the node's database
  (`~/.chia/mainnet/db/blockchain_v2_mainnet.sqlite`, opened read-only). When
  that file is absent they have nothing to check.
- `test_live_sync_peak` queries the node's RPC. It is opt-in: it runs only when
  the environment variable `SP_TEST_LIVE_NODE` is set to `1`
  (`SP_TEST_LIVE_NODE=1 cargo test -p sp-service --test integration`), so a
  plain `cargo test` never contacts a node.

Rust has no runtime "skipped" status: a test that does not apply prints a
`SKIP:` line to stderr and returns, so it is reported as passed without having
checked anything (`cargo test -- --nocapture` shows the lines).
