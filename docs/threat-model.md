# Threat model: who learns what from a silent payment

This document says what CHIP-0057 silent payments hide, from whom, and what
they do not hide. It is written for wallet implementers and reviewers. The
specification is CHIP-0057 (https://github.com/Chia-Network/chips/pull/198);
sections of it are cited by name. Where this document goes beyond the CHIP's
Security section, it says so.

It is an informal analysis. Nothing here is a proof, and the code in this
repository is sample code for testnet (see the README's "Status and
limitations").

## The short version

A silent payment hides one thing: **which address a coin was paid to.** Two
payments to one address cannot be tied to each other or to the address by
anyone who lacks the scan secret key and the sender's keys.

It does not hide the sender's coins, the amounts, the asset, the time, or the
link from the sender's coin to the coin it creates. Those are as public as in
any Chia transaction. And what the protocol hides at the moment of payment
can be given away later by how the recipient spends.

| Party | Learns | Does not learn |
|---|---|---|
| Observer of the chain | Sender's coins and keys, every amount, the asset, the block, which coin created which. For a multi-input payment, that its coins were bound in an `ASSERT_CONCURRENT_SPEND` cycle. | The address paid; that the payment is a silent payment at all (with the limits below); that two coins have the same owner, until that owner spends them together. |
| Sender | The address, every coin it created for it, and later when and where those coins are spent. It can prove to anyone that a coin pays the address. | Any other payment to the address; any key. |
| Counterparty in an offer | The coins it traded against and the coins the other party received, as in any offer. | The other party's address, even when the proceeds went to one. |
| Holder of the scan secret key | Every payment to the address, past and future, with its amount, sender coins and label, and every later spend of those coins. | The spend secret key; any other key of the wallet. It cannot spend. |
| Server that supplies tweak points | That a client is scanning, from where, and over which blocks. With the sample client, the client's coins (see Light clients). | The scan key or the address, as long as it cannot test a guess (see Light clients). |

## What an observer of the chain sees

A silent payment output is an ordinary coin of the standard puzzle, bare for
XCH or inside the CAT layers for a CAT, with no data on chain that marks it
(CHIP-0057, Backwards Compatibility). The observer sees:

- the coins that were spent, their puzzle reveals and so the sender's
  synthetic public keys ("Sender Privacy");
- every coin created, its amount, and its parent. The parent link is never
  hidden: an output of a silent payment names the sender's coin as its
  parent, or a settlement coin in an offer;
- for a CAT output, the asset and a hint equal to the coin's inner puzzle
  hash, which is what any wallet's CAT payment carries ("Outputs in CATs");
- the block and its timestamp. Before the block, anyone watching the mempool
  sees the spend bundle as it was submitted, with its coins grouped.

The observer cannot compute the one-time key without the scan secret key or
the sender's secret keys. The CHIP's argument is that this needs a
Diffie-Hellman computation in the BLS12-381 G1 group, with the hash modelled
as a random function ("ECDH Security", "Address Unlinkability"). That holds
even for an observer who has the address, which is public by design. It is
the standard argument for this construction, not a proof written for this
protocol.

So the observer knows that the sender paid someone a given amount, and which
coin that someone now holds. It does not know who.

## The multi-input fingerprint

A payment funded by one coin needs no extra condition. It looks like any
spend of a standard-puzzle coin, and those are most of the chain: the
measurement in `rust-scanner/measurements/` counted 120,893 spend groups
(tweak points) in 20,000 heights of mainnet, 29 September to 4 October 2026.

A payment funded by two or more coins is different. The sender must bind the
coins in one cycle of `ASSERT_CONCURRENT_SPEND` conditions, because that is
how the scanner regroups them ("Inputs for Shared Secret Derivation"). The
cycle is visible. It does not say "silent payment": chia-wallet-sdk can emit
the same cycle for an ordinary multi-coin spend. But a wallet that binds its
coins another way, with coin announcements for example, produces
transactions that an observer can rule out. In the CHIP's words, the
anonymity set of a multi-input silent payment "is the set of transactions
that bind their inputs the same way" ("Indistinguishability from Standard
Transactions").

That set is small today. The CHIP's own survey ("Rationale for the
Extension") found, in a range of recent mainnet blocks, 53 concurrent-spend
cycles that held both XCH and CAT coins of the standard puzzle and 17 that
held XCH coins only; in a range one year earlier, 110 and 35. The CHIP does
not give the length of those ranges. The measurement in this repository,
made with a different tool over the 20,000 heights above (4.33 days), found
183 multi-input groups among the 120,893, in 158 blocks: 0.15 % of spend
groups, about forty a day. A 5,000-height range one year earlier had 99 of
23,315 (0.42 %), and one two years earlier had none.

Read plainly: a multi-input silent payment hides among a few dozen
transactions a day at most, all built by the wallets that use this binding.
These counts do not say how many distinct wallets or users are behind them;
if it is a handful of applications, the set is smaller than the count.
A wallet that wants the larger set pays from a single coin when one coin
covers the amount. Consolidating coins first does not help much, since the
consolidation is itself a visible multi-coin transaction just before the
payment.

The CHIP requires implementations to add nothing else that marks a
transaction: no silent-payment data in memos or hints, and condition lists
and output order like those of ordinary wallets. Whether a given
implementation meets that is a property of the implementation, and wallet
conventions drift. The offer built by this repository's demo, for example,
is recognisably not one that the Sage wallet made (the README lists the
differences).

## Amounts, timing, coin selection and change

None of this is hidden, and all of it narrows who the recipient could be.

- **Amounts.** A payment of an unusual or agreed amount is recognisable to
  anyone who knows the amount: an invoice, a published price, a donation
  tier. The observer does not need the address for that.
- **Timing.** A payment appears in a block shortly after it is requested. A
  recipient who spends a coin soon after receiving it adds a second
  timestamp.
- **Coin selection.** The sender's coins are spent in the open, and spending
  several of them together ties them to one wallet, as for any payment. The
  more coins, the more of the sender's wallet is tied together, and the
  cycle above applies.
- **Change.** The change coin is created by the same spend as the payment.
  If the change goes to an ordinary address of the sender's wallet, an
  observer who knows that wallet can tell which output is change and so
  which is the payment. A wallet with silent payment keys can pay its change
  to itself under the reserved label 0 ("Change Detection (m = 0)"): then
  both outputs are fresh one-time puzzle hashes. Amounts can still give the
  change away. The example scripts in this repository send change to the
  sender's ordinary address.

Sender requirement 7 has a privacy side as well as a correctness one: the
outputs depend on the exact set of coins, so a wallet that adds a coin for
the fee after deriving them must derive again, or the payment is lost.

## What the sender learns and keeps

The sender chose the address and created the coins, so it knows which coins
belong to the recipient, and it can watch them for as long as they exist.
When the recipient spends one, the sender sees where it goes and what it is
spent with.

The sender can also prove the payment. It can compute the shared secret, and
anyone given the shared secret and the address can recompute the one-time
puzzle hash. A recipient cannot deny to a third party that a coin is theirs
once the sender chooses to show this. This follows from the derivation in
"Sending"; the CHIP does not discuss it.

The sender learns nothing about other payments to the address and holds no
key of the recipient.

A sender can waste its own money in ways that look like the recipient's
problem. An output derived from the wrong set of coins, or with an index
skipped, is never found by the recipient ("Sending": all derived outputs
must be present). The funds are not stolen; they are lost unless the sender
tells the recipient the tweak.

## A counterparty in an offer

A party to an offer can have its proceeds paid to a silent payment address
("Payments through Settlement Coins"). The CHIP states what this hides and
what it does not ("Unlinkability of Settlement Coin Payments"):

- The destination cannot be tied to the address, or to another destination
  derived for it, by anyone without the scan secret key or the secret keys
  of the deriving party's coins. That includes the counterparty.
- The trade itself is not hidden. A party's proceeds are tied to the coins
  it spent in the same transaction. Amounts, the asset and the time are
  public. The counterparty knows which coins it paid for.
- An offer file shows the destination before the trade settles. Anyone who
  saw the file, on an offer board for instance, can recognise the coin
  afterwards.
- A party that derives a destination for someone else's address knows whose
  it is.

For a party paying itself, "a silent destination is no more private on chain
than a fresh address of its own wallet". What it gains is that the wallet
finds the coin again from its silent payment keys alone.

A counterparty cannot join or split the party's spend group. The group forms
from the party's own coins, whose conditions its signature fixes, and a
settlement coin is never part of a group ("Collaborative Transactions").

## Spending what was received

This is where most of the privacy is lost in practice, and the protocol
cannot prevent it.

- **Spent together.** Two one-time coins spent in one transaction are shown
  to have one owner. Each sender that paid one of them now knows the other
  coin, and so does every observer. A wallet that merges all received coins
  into one tells every past sender about every other payment it merged.
- **Swept to a reused address.** Sending received coins to an ordinary,
  reused address ties them to that address and to everything else it holds.
  The example `spend_coin.py` scripts in this repository do exactly this by
  default: they send a detected coin to the recipient's first ordinary
  wallet address. That is fine for a test and wrong for a wallet. The SDK
  example prints a warning each time and can send to another address
  (`--dest`) or to another index of the recipient's wallet (`--dest-index`);
  the one in `pure-python/` always uses the first address.
- **Paid onward.** Paying from a received coin is no worse than paying from
  any coin, but the sender of the original payment sees the spend.

A wallet that wants to keep what the protocol gave it spends received coins
separately, or accepts and explains the link when it does not.

## Dust and spam to a published address

Anyone who has the address can pay it, and a published address is public.

- **Dust as a probe.** A sender that pays a tiny amount knows the coin it
  created. If the wallet later spends that coin together with other coins,
  the sender learns that those are the recipient's too. Dust should be left
  unspent, or spent alone. A wallet may hide such coins from the user, but
  the scan must still continue past them: a match that wallet policy filters
  out still advances the output index ("Scanning a Spend Group").
- **Spam.** Outputs cost the sender block space and fees, not the amount
  paid, so a sender can create many. The recipient is the only one who can
  tell they are for it.
- **Scanning cost.** For a spend group that does not pay the scanner, which
  is almost all of them, the cost is one ECDH and then one candidate puzzle
  hash for the unlabeled case and one for each label scanned
  ("Scanning Cost of Labels"), each tested bare and under every wrapper of
  the block's wrapper list ("Matching Outputs under Wrappers"). With L
  labels (the change label included) and W wrappers that is (1 + L)
  candidates and (1 + L) × (1 + W) lookups.
- **The bound a hostile sender can reach.** A group that does pay the
  scanner makes it continue, up to K_max = 2,400 indices ("K_max: Maximum
  Outputs Per Spend Group"). If every output is paid to the address of the
  highest label, each index costs all (1 + L) candidates, so one group costs
  at most 2,400 × (1 + L) candidate puzzle hashes and 2,400 × (1 + L) × W
  wrap hashes. The sender also controls W
  to a degree, since any CAT coin spent in the block adds its wrapper. The
  CHIP's survey found a mean of 0.45 CAT assets in blocks with tweak points
  (95th percentile 2, maximum 9), and a wrap hash took about 13 microseconds
  on one core ("Omitted Wrapper Lists"). 2,400 outputs take about half a
  block, so this costs the attacker real fees each time.
- **What the implementations do.** The pure-Python scanner has no budget; it
  does the work, bounded as above. The Rust client charges the work against
  a budget (`--max-scan-work`) and refuses a block that exceeds it. That
  bounds the client's work, and turns the attack into one on liveness: the
  client does not get past the refused block until its operator raises the
  budget (`rust-scanner/README.md`).

Keeping the number of labels small is the main defence a wallet controls
("Scanning Cost of Labels").

## One address in several places, and labels

The payments to an address cannot be linked on chain. The address itself is
a string, and the same string in two places says the same owner in both. An
address on a public profile and on an invoice ties the profile to the
invoice, with no chain involved.

Labels do not fix this. Every labeled address of a wallet carries the same
scan public key, so anyone comparing two of them sees that they have one
owner ("Label Linkability Note"). A label tells the recipient which address
a payment came through. It is bookkeeping, not a second identity.

A recipient who needs two unlinkable contexts needs two wallets with
independent keys, and scans for both.

The label 0 address must never be handed out. Anyone who has it can make
payments that the wallet takes for its own change ("Change Detection
(m = 0)").

## Compromise of the scan key, and of the spend key

**Scan secret key.** Whoever holds it can find every payment the address has
received and will receive, with amounts, senders' coins and labels, and can
follow each coin when it is spent. The loss of privacy is complete and
cannot be undone for that address; there is no forward secrecy ("Scan Key
Exposure"). It does not allow spending. Because the keys use hardened
derivation, it reveals nothing about the spend key, the master key or any
other key, even to someone who also has the wallet's master public key
("Key Derivation").

Two consequences the CHIP does not spell out. The label scalars are derived
from the scan secret key alone, so its holder can compute every labeled
address, including the label 0 address, and can then make payments that the
wallet records as its own change. And a watch-only scanner run by someone
else, a hosted service for example, is a holder of the scan key in every
sense above.

**Spend secret key.** Whoever holds it and can find the coins can spend
them. Finding them needs the scan secret key or the tweaks, so the spend key
alone gives no view of the wallet. Together with the scan key it is the
whole wallet. A leaked tweak for one coin, without the spend key, reveals
only that the coin belongs to the address.

**The sender's keys.** The shared secret can be computed from either side.
Whoever obtains the secret keys of a sender's coins can test, for any
address they know, whether a payment from those coins went to it.

## Light clients

A client that does not process full blocks gets each block's tweak points
and wrapper list from a server, does the ECDH itself, and matches the result
against the block's new coins ("Appendix A: Light Client Support").

What the server learns, at least: that the client is scanning for silent
payments, its network address, when it connects, and which range of blocks
it asks for, which shows roughly when the wallet was created or last
synced. It does not receive the scan key or the address.

What the server can do:

- **Withhold.** Leaving out a tweak point, a wrapper or an output makes the
  client miss a payment, and every later output of the same group to that
  scan key ("Omitted Wrapper Lists"). The client cannot detect this without
  a second source. The CHIP's statement that the failure is "a missed
  detection, never a false spend" holds for a client that checks what it
  found against the chain.
- **Test a guess at the address.** This goes beyond the CHIP's text. A
  server that knows a public address can build a tweak point for which it
  knows the discrete logarithm, compute the shared secret from the scan
  public key, and serve a fabricated block with a coin that only a client
  scanning for that address would match. If the client then does anything
  the server can observe about that coin, the server has confirmed which
  address the client is scanning for. The Rust client's documentation notes
  the same capability from the cost side: such a server can serve a block
  whose scan is very expensive. A client that takes its coins and its tweak
  points from the same server cannot tell a fabricated block from a real
  one. We have reasoned this through and have not demonstrated it.

What the client gives away by asking:

- **Naming puzzle hashes or coins.** Chia light wallets usually follow their
  coins by registering puzzle hashes or coin IDs with a peer. A silent
  payment wallet that does this with its one-time puzzle hashes hands the
  peer the list of its coins, which is what the protocol kept off the chain.
- **Checking coin status.** The Rust client in this repository does a
  version of that. To learn which of its coins have been spent, it sends
  their coin IDs to the service (`CheckCoinStatus`). A service that receives
  them knows those coins belong to one wallet (`rust-scanner/README.md`,
  Limitations). Combined with the test above, that is the observable
  reaction.
- **Checking CAT lineage.** A coin matched under a wrapper is a payment only
  if its parent is a CAT spend of the same asset ("Accepting a CAT Output"),
  and the tweak points say nothing about parents. The Rust client asks the
  service for the puzzle reveal of the parent of each such coin
  (`get_puzzle_reveal`) and checks the answer itself. The request tells the
  service that the wallet matched an output of that parent, at once and for
  CAT detections only; it is a second observable reaction to a fabricated
  block.
- **Asking for some blocks only.** A client that skips blocks, by filter or
  by a request for blocks with unspent outputs, shows which blocks interest
  it. The Rust client asks for every block for this reason.
- **Looking up one coin.** The Python scripts read the chain through the
  `coinset` CLI, which by default queries a hosted API. Scanning a range
  shows the range. `scan_coin.py` and `spend_coin.py` ask about one coin by
  its ID, which tells the API's operator that the caller cares about that
  coin, and broadcasting through the same API ties the transaction to the
  caller's network address.

Scanning from one's own full node avoids all of this. The Rust service has
no TLS and no authentication and listens on the loopback address by default.

## Reorganisations

The derivation uses coin IDs and keys only, never a height or a block hash.
A payment that is mined again in another block after a reorganisation is the
same payment: its coins form the same group, since the cycle forces them
into one block, and a payment through a settlement coin stays in the block
of the spend that asserts it. A third party in the new block cannot change
the group ("Inputs for Shared Secret Derivation").

What a scanner must do is ordinary but necessary. A detection in a block
that is later replaced may no longer exist, if the sender's transaction was
not mined again or its coins were spent otherwise. A scanner has to rescan
replaced blocks and treat recent detections as provisional. A light client
also depends on its server noticing the reorganisation.

None of the implementations here does this. The Rust service and client do
not roll back: data recorded for an orphaned block stays, and the block that
replaced it is not indexed or scanned again. The Python scanners keep no
state between runs and scan whatever range they are given. The SDK example
`scanner.py` stays 6 blocks below the peak by default (`--confirmations`),
which avoids the blocks most likely to be replaced and does nothing about a
deeper reorganisation.

## What has not been analysed

- **No formal proof.** The unlinkability argument is the standard one for
  this construction, the one BIP-352 rests on. We know of no proof written
  for this protocol, for its use of BLS12-381, or for the extension to CATs
  and offers.
- **Collaborative transactions.** The protocol assumes that one party
  controls every coin in a spend group. A group built by several parties
  would need them to compute the shared secret jointly, and any one of them
  could make the payment undetectable. "There is no security analysis of
  this setting, and it is not recommended" ("Collaborative Transactions").
- **Vaults and hardware signers.** A vault is not an eligible spend in
  version 0, so it cannot fund a silent payment ("Non-Standard Puzzles",
  "Future Extensions"). A coin received at a silent payment address is held
  by a single key derived from the spend key, not by a vault's custody
  rules. A signer that keeps the spend key on a separate device must sign
  with that key plus a tweak supplied by the scanner; what a compromised
  scanner can make such a device sign has not been studied.
- **Side channels.** The reference implementation multiplies the scan secret
  key by points from the chain with a plain double-and-add loop in Python.
  It is not constant time and makes no attempt to be.
- **Network-level privacy.** Who broadcasts a transaction and from where is
  outside the protocol.
- **Statistical attacks at scale.** The figures above are counts from short
  ranges. We know of no attempt to cluster silent payment traffic by amount,
  timing and spending behaviour; this code has not been run on mainnet, so
  there is no such traffic from it to study.
