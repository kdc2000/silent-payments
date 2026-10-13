# Silent offers on testnet11: what the chain shows

Test CAT asset ID `a553bf61b5013687b68bff1389da6a916d2586329277de1fbf560744d400a506`. Each trade is 1000000 mojos of XCH for 10000 of the test CAT.

| Trade | Block | t1 (maker, gives XCH) | t2 (taker, gives CAT) |
|---|---|---|---|
| A | 4781772 | silent | ordinary address |
| B | 4781780 | ordinary address | silent |
| C | 4781782 | silent | silent |

## 1. Where the coins went

| Trade | Coin | Amount | Puzzle hash | Paid silently |
|---|---|---|---|---|
| A | taker proceeds | 1000000 | `ed060caf4c09e345cc083720…` | no |
| A | maker change | 1487139359 | `f5415f53df01723463b204cd…` | yes |
| A | maker proceeds | 10000 | `736f6f355f7e716dd9157541…` | yes |
| A | taker change | 20001 | `82a9ac62a7600740bf75837a…` | no |
| B | taker proceeds | 1000000 | `b737a5560e3d0e848f0e2769…` | yes |
| B | maker change | 1487139360 | `1f1b957ef5fccc24b64c81a2…` | no |
| B | maker proceeds | 10000 | `e0c317b9a292cc8728624e0d…` | no |
| B | taker change | 20002 | `5f704cd65bbe7bfd304fad56…` | yes |
| C | taker proceeds | 1000000 | `2af081b86649f7d518371f46…` | yes |
| C | maker change | 3449481721 | `bf20f19161c90755ac6480fc…` | yes |
| C | maker proceeds | 10000 | `44ff9e7474356c5fa263630f…` | yes |
| C | taker change | 20003 | `c3715aa431ef99ceab5eb8b0…` | yes |

- Silent destinations: 8. All different from each other: **True**.
- None is an ordinary address of either wallet (first 50 indices, bare or as the test CAT): **True**.

## 2. Do the silent payment addresses appear in the transactions?

- t1_wallet scan public key: found in the spends of trades **none**.
- t1_wallet spend public key: found in the spends of trades **none**.
- t2_wallet scan public key: found in the spends of trades **none**.
- t2_wallet spend public key: found in the spends of trades **none**.

## 3. Is a silent trade shaped differently from an ordinary one?

The shape of a spend is its puzzle and, for each condition it outputs, the opcode and the lengths of the arguments.

- t1 paid silently (trade A) against t1 paid at its ordinary address (trade B): same shape **True**.
- t2 paid silently (trade B) against t2 paid at its ordinary address (trade A): same shape **True**.

## 4. Who can find the coins?

| Trade | With t1's scan key | With t2's scan key | With a stranger's scan key and t1's spend public key |
|---|---|---|---|
| A | 2 coins | 0 coins | 0 coins |
| B | 0 coins | 2 coins | 0 coins |
| C | 2 coins | 2 coins | 0 coins |

## 5. What else was in those blocks?

| Trade | Block | Spends | Spend groups | New coins | Other settlement-coin spends | CAT assets |
|---|---|---|---|---|---|---|
| A | 4781772 | 1440 | 1915 | 2398 | 0 | 1 |
| B | 4781780 | 1407 | 1871 | 2343 | 0 | 1 |
| C | 4781782 | 1310 | 1744 | 2181 | 0 | 1 |
