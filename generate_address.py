#!/usr/bin/env python3
"""
Generate a silent payment address from a Chia mnemonic or Sage wallet.

The silent payment address consists of two BLS G1 public keys:
- B_scan: used by senders for ECDH derivation
- B_spend: used to derive one-time output keys

Both keys are encoded in a versioned (CHIP-0057 v0) bech32m address. Share the
address with senders -- each payment will arrive at a unique, unlinkable
on-chain puzzle hash.

The keys are derived from the mnemonic with HARDENED derivation, as CHIP-0057
requires: scan key m/12381n/8444n/12n/0n, spend key m/12381n/8444n/13n/0n. This
script only ever produces that address. (Addresses generated before the CHIP's
hardened-derivation revision used unhardened derivation and are different; coins
paid to them are reached with --legacy-keys on scan_coin.py / scanner.py /
spend_coin.py. That flag never applies to a new address.)

Usage:
    python generate_address.py -f keyfile.txt
    python generate_address.py                # interactive prompt
    python generate_address.py --sage
    python generate_address.py --sage --fingerprint 123

(The mnemonic words can still be given on the command line; that prints a
warning, because arguments are visible in the process list and shell history.)
"""

import sys
import argparse
import sdk_adapter
import shared
from shared import load_mnemonic   # mnemonic I/O glue (NOT crypto)

parser = argparse.ArgumentParser(description="Generate a silent payment address")
parser.add_argument(
    "mnemonic_words",
    nargs="*",
    help="Mnemonic words on the command line (visible in the process list and "
    "shell history; prefer -f FILE or the prompt)",
)
parser.add_argument("-f", "--mnemonic-file", help="File containing mnemonic")
parser.add_argument("--sage", action="store_true", help="Derive address from Sage wallet data")
parser.add_argument("--sage-url", help="Sage RPC URL")
parser.add_argument("--sage-cert", help="Path to Sage TLS client certificate")
parser.add_argument("--sage-key", help="Path to Sage TLS client key")
parser.add_argument("--fingerprint", type=int, help="Sage wallet fingerprint")
parser.add_argument("--label", type=int, help="Label index m (e.g., 1 for donations, 2 for invoices; 0 is reserved for change)")


def derive_and_print_address(mnemonic: str, label: int | None = None):
    """Derive scan/spend keys (hardened) from mnemonic and print the SP address."""
    keys = sdk_adapter.keys_from_mnemonic(mnemonic)
    scan_pk_hex = keys.scan_pk().to_bytes().hex()      # 48-byte compressed G1
    spend_pk_hex = keys.spend_pk().to_bytes().hex()

    if label is not None:
        addr = sdk_adapter.labeled_address(keys, label)
        # B_m (labeled spend pk) for the print line — recover via the adapter decoder.
        _, labeled_spend_pk = sdk_adapter.decode_silent_payment_address(addr)
        bm_hex = labeled_spend_pk.to_bytes().hex()

        print()
        print(f"=== Silent Payment Address (label {label}) ===")
        print(addr)
        print()
        print(f"  Scan key  (B_scan):  {scan_pk_hex}")
        print(f"  Spend key (B_spend): {spend_pk_hex}")
        print(f"  Label key (B_m):     {bm_hex}")
        print()
        print("Share this address with senders. Scan with --labels", label)
    else:
        addr = sdk_adapter.encode_silent_payment_address(keys)

        print()
        print("=== Silent Payment Address ===")
        print(addr)
        print()
        print(f"  Scan key  (B_scan):  {scan_pk_hex}")
        print(f"  Spend key (B_spend): {spend_pk_hex}")
        print()
        print("Share this address with senders.")


def main():
    args = parser.parse_args()

    if args.sage:
        # --- Sage RPC flow ---
        from sage_rpc import SageRPC

        sage = SageRPC(
            url=args.sage_url,
            cert_path=args.sage_cert,
            key_path=args.sage_key,
        )

        # Get wallet keys and select fingerprint
        keys_resp = sage.get_keys()
        keys = keys_resp.get("keys", [])
        if not keys:
            print("No wallets found in Sage.", file=sys.stderr)
            sys.exit(1)

        fingerprint = args.fingerprint
        if fingerprint is None:
            if len(keys) == 1:
                fingerprint = keys[0]["fingerprint"]
            else:
                print("Multiple wallets found. Use --fingerprint to select:", file=sys.stderr)
                for k in keys:
                    print(f"  {k['fingerprint']}: {k.get('name', 'unnamed')}", file=sys.stderr)
                sys.exit(1)

        sage.login(fingerprint)
        secret_resp = sage.get_secret_key(fingerprint)
        mnemonic = secret_resp["secrets"]["mnemonic"]
        derive_and_print_address(mnemonic, label=args.label)
    else:
        # --- Backward-compatible mnemonic flow ---
        if args.mnemonic_file:
            mnemonic = load_mnemonic(["-f", args.mnemonic_file], prompt="Enter recipient mnemonic: ")
        elif args.mnemonic_words:
            shared.warn_secret_on_argv("the mnemonic", "-f FILE or the interactive prompt")
            mnemonic = " ".join(args.mnemonic_words)
        else:
            mnemonic = load_mnemonic([], prompt="Enter recipient mnemonic: ")
        derive_and_print_address(mnemonic, label=args.label)


if __name__ == "__main__":
    main()
