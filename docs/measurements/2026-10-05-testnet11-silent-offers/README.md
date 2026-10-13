# Silent offers on testnet11, 2026-10-05

Three XCH-for-CAT trades between the repository's two test wallets, in which
one side or both was paid at a silent payment address. Built and sent by the
testnet demo now at `pure-python/tests/sim/testnet/demo.py`, in an earlier
copy, through the `coinset` CLI.

Both sides of every trade were built by the demo. No wallet application
made or took an offer.

## Files

| File | Contents |
|---|---|
| `run.json` | The demo's record: coin IDs, puzzle hashes, amounts and heights. No keys. |
| `report.md` | What an observer of the chain can and cannot tell, as written by `demo.py report`. |

## Transactions

| Height | Transaction |
|---|---|
| 4,781,738 | t1 splits a coin into five of about 60 million mojos (not used: too small for the fees that followed) |
| 4,781,746 | t2 creates the eve coin of the test CAT |
| 4,781,750 | t2 spends the eve coin with the TAIL revealed: 100,000 units in four coins |
| 4,781,767 | t1 splits a coin into four of about 2 billion mojos |
| 4,781,772 | Trade A: t1 (maker) paid silently, t2 (taker) at its ordinary address |
| 4,781,780 | Trade B: t1 at its ordinary address, t2 silently |
| 4,781,782 | Trade C: both silently; t1 gives from two coins bound in a cycle |
| 4,781,810 | t1 spends the four coins it was paid silently to its ordinary address |
| 4,781,816 | t2 does the same with its four coins, adding an ordinary coin for the fee |

Each trade is 1,000,000 mojos of XCH for 10,000 units of the test CAT, asset
ID `a553bf61b5013687b68bff1389da6a916d2586329277de1fbf560744d400a506`. The
test CAT's TAIL allows anyone to mint it.

Fees came to 2,663,754,756 mojos in total. The first three transactions paid
a flat 5 million mojos. testnet11's mempool then filled, the node refused the
trades at that fee, and the rest paid 6 mojos per unit of cost.

## What it shows

- Each wallet, scanning the trade blocks with its scan secret key and spend
  public key, found exactly the coins it was paid silently: its proceeds at
  output index 0 and its change at index 1 under the change label. The blocks
  held 1,310 to 1,440 spends and 1,744 to 1,915 spend groups.
- A wallet paid at its ordinary address found nothing, and a stranger's scan
  key with t1's spend public key found nothing.
- The proceeds of a silent side are created by a settlement coin, not by a
  coin of that side. In trade A the maker's group holds XCH only and was paid
  in the CAT.
- Each wallet spent everything it had been paid silently, CAT coins included.
- The spends of a side paid silently have the same shape as the spends of
  that side paid at its ordinary address: the same puzzles, the same
  conditions, the same argument lengths.
- Neither wallet's scan or spend public key appears in any spend of the
  trades.

## What "unlinkable" means here, and what it does not

**The claim.** A silent destination cannot be tied to the silent payment
address it was derived for, or to another destination derived for the same
address, by anyone who holds neither the scan secret key nor the secret keys
of the coins it was derived from.

**Why it holds.** The destination is the standard puzzle of the one-time key
*P* = *B*<sub>spend</sub> + *t* · *G* (plus the label key for change), with
*t* a hash of *b*<sub>scan</sub> · *T* and the output index, *T* being the
tweak point of the deriving party's spend group. *T* and *B*<sub>scan</sub> =
*b*<sub>scan</sub> · *G* are public. Computing *b*<sub>scan</sub> · *T* from
them is the computational Diffie-Hellman problem in the BLS12-381 G1 group.
If the hash is modelled as a random function, then to anyone who cannot
compute that point *t* is a uniformly random scalar and *P* a uniformly
random group element: it carries no information about the address or about
any other destination. This is the standard argument for this construction,
the one BIP-352 rests on. It is not a formal proof written for this protocol.

**What the demo adds.** It is evidence, not proof: on real blocks the eight
silent destinations were all different, none was an address of either wallet,
the addresses' keys were nowhere in the transactions, and only the right scan
key found the coins.

**What is not hidden.**

- The trade itself. A party's coins and the coins it receives are in one
  transaction, so its proceeds are tied to the coins it spent, as in any
  offer. If those coins are already tied to a person, so are the proceeds.
- Amounts, the asset, and the time.
- The other party knows which coins it paid for and which it gave.
- A party that derives a destination for someone else's address knows whose
  it is.
- An offer file shows the destination before the trade settles.

For a party paying itself, a silent destination is no more private on chain
than a fresh address from its own wallet. What it adds is that the wallet
needs only its silent payment keys to find the coin again, and that proceeds
can be sent to a third party's published address.

**The crowd on the day.** The trade blocks contained no other settlement-coin
spend and no other CAT. The trades were plainly trades; what was not visible
is that any of them was silent.
