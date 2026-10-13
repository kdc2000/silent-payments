# A silent offer taken in Sage on testnet11, 2026-10-12

One XCH-for-CAT trade in which the maker, the repository's test wallet t1,
was paid at a silent payment address, and the taker was Sage. The offer file
was built on 2026-10-11 by `scripts/sage_silent_offer.py`, the script in
this repository, with the chia-wallet-sdk wheel `0.36.0+g9abcf704`; the
recorded scan, the sweep and `report.md` were made with the same script
after one change to it, the name under which the scan records the
reference scanner's point count. `report.md` was then edited by hand: in
section 1, the taker's XCH row was relabelled "taker proceeds and change"
and a note on that coin was added, to match the output of the script as it
is in this repository; it was not regenerated from the record. `run.json`
records the wheel but not the script's version. The chain was read, and the
one transaction this repository sent was pushed, through the `coinset` CLI
on testnet11.

The offer file was made by the script with the SDK and taken in Sage,
a wallet the project does not control. In the 2026-10-05 record
(`../2026-10-05-testnet11-silent-offers/`) both sides of every trade were
built by the project's own demo; here the taker's side was built by Sage.
The take was made from Sage's wallet over Sage's RPC, at the author's
request, rather than by hand in Sage's window.

## Files

| File | Contents |
|---|---|
| `offer.txt` | The offer file as handed to Sage. Its maker coin is spent: the offer cannot be taken again. |
| `run.json` | The run's record: coin IDs, puzzle hashes, amounts, heights and scanner results. No keys and no tweaks. |
| `report.md` | What an observer of the chain can and cannot tell, as written by `sage_silent_offer.py report`, with section 1's taker row relabelled and its note added by hand. |
| `tests/data/sage_offer_trade_block_4814854.json` (in the repository's test data, not in this directory) | The trade's own five spends and six new coins from block 4,814,854, with the two expected maker detections: the regression fixture of this trade. |

## Transactions

| Height | Transaction |
|---|---|
| 4,814,854 | t2 takes the offer in Sage: t1 (maker) paid silently, t2 (taker) at its ordinary address |
| 4,815,035 | t1 spends the CAT payment and the silent change to its ordinary address |

The trade is 1,000,000 mojos of XCH (0.000001 TXCH) for
10,000 mojos of the test CAT (10 in Sage), asset ID
`a553bf61b5013687b68bff1389da6a916d2586329277de1fbf560744d400a506`. The test CAT's
TAIL allows anyone to mint it. The maker coin
`32c2c6a2e32b83ffbd602cb32ad944d06ecee4e641f7cef1587c94a74da3375f` (1,487,139,360
mojos, t1's index 0) was spent in block 4,814,854; it created the offered
1,000,000-mojo settlement coin and t1's change of 1,486,139,360 mojos at a
one-time puzzle hash (output index k = 1, label 0). The CAT settlement coin
created t1's payment, coin `305106930d0cb50651d0b3b7d652817e7665b5fdd732c848f4c4d9ebed577a9c`,
10,000 mojos of the CAT at a one-time puzzle hash (k = 0). The sweep in
block 4,815,035 spent those two coins to t1's index-0 address: coin
`9b6ccf48ccf799a634166b58c3f2683e408a6869342143bb9aabe71f921649e4`, 1,236,177,920 mojos of
XCH (the change less the fee), and coin
`17e99a1ffb0d13142c632b7876a9ba95c8c0505f752c4b9e172b26b8e8689b64`, 10,000 mojos of the
CAT under the test CAT's puzzle, hinted with t1's puzzle hash.

Fees: the trade paid 700,000,000 mojos (0.0007 TXCH), the taker's fee
set in Sage's take (the `RESERVE_FEE` of the trade's spends, report.md
section 6; the offer carries no maker fee). The sweep paid 249,961,440 mojos
(0.00024996144 TXCH): 6 mojos per unit of the node's cost 41,660,240 for the
first build, which comes to 5.99 mojos per unit of the pushed bundle's
cost 41,708,246. testnet11's mempool was 78.0% full at the last pre-flight.

## Timeline

Each step that left this machine was made after the author approved it at
the time:

- the offer file was handed over at 2026-10-12T17:55Z, after a fresh
  pre-flight (13 of 13 checks, maker coin unspent); nothing was broadcast;
- the take was made at about 2026-10-12T19:49Z from Sage's t2 wallet over
  Sage's RPC with a fee of 0.0007 TXCH, Sage's transaction
  `59b439d886f81d7bc6609d928bd7770628e44346fdc684144f742d207aadc454`;
- the sweep was pushed once, at 2026-10-12T20:51:32Z, through `coinset push_tx`.

## What it shows

- The CHIP-0057 reference scanner, run over block 4,814,854's tweak list
  (1,923 points) and wrapper list (one wrapper, the test CAT) with t1's
  scan secret key and spend public key, found exactly t1's two coins: the CAT
  payment at output index k = 0 and the change at k = 1 under the change
  label. The chia-wallet-sdk path found the same two coins with the same
  tweaks, and `scanner.py` found the same two (2 detections, not
  inconclusive). The block held 1,905 spends and 25 new coins.
- Sage, taking the offer, paid the requested CAT to the one-time puzzle hash
  the offer named, through a settlement coin, as the offer asserted. Nothing
  on the taker's side had to know that the destination was silent.
- t1 spent both coins it was paid silently, the CAT coin included, with
  one-time keys derived from its spend secret key and the detections' tweaks;
  the spend confirmed at height 4,815,035, and coinset shows both new coins
  there.
- t1's scan public key and spend public key appear in none of the block's
  1,905 spends. Neither silent destination is an ordinary puzzle hash of t1
  (first 50 indices, bare or under the test CAT).
- t2's keys, scanning the same block, find nothing.

## What kind of offer this was

This is a plain SDK offer, not an offer Sage made. Its XCH side is t1's own
coin; it carries no `ASSERT_BEFORE_SECONDS_ABSOLUTE` condition (the one expiry
condition the pre-flight checks for); t1's change goes to an unhinted one-time
puzzle hash. Its CAT request is encoded as Sage encodes one, `(p amount (p))`, which is why
Sage settled it as listed. This record does not present the offer as
indistinguishable from an offer Sage makes; what it shows is that a maker
can ask to be paid silently in an offer that Sage takes and settles as
written. Whether Sage's t1 wallet displays the swept CAT coin (hinted with
t1's index-0 puzzle hash) was not observed.

What "unlinkable" means here, and what it does not, is set out in the
2026-10-05 record and in `report.md`, section 7: the trade itself, the
amounts, the asset and the time are not hidden, and the offer file showed
both one-time destinations to anyone who saw it before the trade settled.
