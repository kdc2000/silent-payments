# A silent offer taken in Sage on testnet11: what the chain shows

Test CAT asset ID `a553bf61b5013687b68bff1389da6a916d2586329277de1fbf560744d400a506`. The maker (t1) offered 1000000 mojos of XCH (0.000001000000 TXCH) for 10000 mojos of the CAT (10 CAT units in Sage); the trade settled in block 4814854. The offer was made by this repository's script with the chia-wallet-sdk and taken in Sage, a wallet the project does not control.

This file holds coin IDs, puzzle hashes, amounts and counts only: no key and no tweak.

## 1. Where the coins went

| Role | Amount | Puzzle hash | Paid silently |
|---|---|---|---|
| maker proceeds | 10000 mojos of the CAT | `4d1b820e9879ca969f58359f…` | yes |
| maker change | 1486139360 mojos of XCH | `7fe5d78221c2c3307b1adcd9…` | yes |
| settlement coin | 1000000 mojos of XCH | `cfbfdeed5c4ca2de3d0bf520…` | no |
| settlement coin | 0 mojos of the CAT | `c26c576cb29f00a92239aed5…` | no |
| taker proceeds and change | 441054747 mojos of XCH | `05449c207f3301f587d24619…` | no |
| taker change | 10001 mojos of the CAT | `5487e96ef1b54fc79fc12749…` | no |

- Silent destinations: 2.
- None is an ordinary puzzle hash of t1 (first 50 indices, bare or as the test CAT): **True**.
- The taker's XCH coin of 441054747 mojos, a child of the XCH settlement coin, holds the 1000000 mojos offered plus the taker's own XCH change (440054747 mojos), routed through the settlement coin's payment.

## 2. Do t1's silent payment keys appear in the trade?

- t1's scan public key: in **none** of the block's 1905 spends (puzzle reveals and solutions).
- t1's spend public key: in **none** of the block's 1905 spends (puzzle reveals and solutions).

## 3. Who else finds the coins

| Keys | Scanner | Coins found in block 4814854 |
|---|---|---|
| t1 (the maker) | CHIP-0057 reference (tweak list and wrapper list) | 2 |
| t1 (the maker) | SDK | 2 |
| t1 (the maker) | scanner.py | 2 |
| another wallet (`t2_wallet`) | SDK | 0 |

- t1's scan finds exactly the two recorded coins: **True**.

## 4. What kind of offer this was

- Maker coins in the offer file: **1**.
- XCH requested: **none**.
- ASSERT_BEFORE_SECONDS_ABSOLUTE (an expiry) in the maker spend: **no**.
- Memo on the maker's change: **none**.
- The requested CAT payment in the offer file: 1 payment, memos equal to (p0), its puzzle hash: **True**.

The pre-flight recorded the file as a plain SDK offer, not one Sage made: its XCH side is the maker's own coin, it carries no expiry, the maker's change goes to an unhinted one-time puzzle hash; its CAT request is encoded as Sage encodes one (p amount (p)).

It is a plain SDK offer; this record does not present it as indistinguishable from an offer Sage makes.

## 5. The crowd

- Spends in block 4814854: 1905; new coins: 25.
- Spends of settlement coins in the block (bare or under the test CAT): 2, of which 0 outside this trade.
- The block's wrapper list (reference scanner): `a553bf61b5013687b68bff1389da6a916d2586329277de1fbf560744d400a506`.
- Spends of this trade: 5; coins it created: 6.

## 6. Fees

- RESERVE_FEE of the trade's spends (the taker's fee; the offer carries no maker fee): 700000000 mojos (0.000700000000 TXCH).
- Value in minus value out over the trade's spends: 700000000 mojos.
- Sweep: fee 249961440 mojos (0.000249961440 TXCH) for cost 41708246 (5.99 mojos per unit of cost), set from cost 41660240 at 6 mojos per unit; confirmed at height 4815035.

## 7. What is not hidden

- The trade itself. The maker's proceeds and change are created in the transaction that spends the maker coin, so they are tied to that coin, as in any offer. If the maker coin is already tied to a person, so are the proceeds.
- Amounts, the asset, and the time.
- The taker knows which coins it paid and which it received.
- The offer file showed both one-time destinations (the requested payment's puzzle hash and the maker's change in its spend) before the trade settled. Anyone who saw the file can recognize them on chain.
- For a party paying itself, a silent destination is no more private on chain than a fresh address of its own wallet. What it adds is that the wallet needs only its silent payment keys to find the coins again.
