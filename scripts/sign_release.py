#!/usr/bin/env python3
"""Offline Ed25519 signing helper for CompMaster release checksums (stdlib only).

Usage:
  python scripts/sign_release.py --keygen
  UPDATER_SIGNING_KEY=<private-seed-hex> python scripts/sign_release.py --sign dist/SHA256SUMS.txt
  python scripts/sign_release.py --verify dist/SHA256SUMS.txt dist/SHA256SUMS.txt.sig --key <public-key-hex>

The private key is a 32-byte Ed25519 seed (64 hex characters). The detached
signature is written as base64 text to `<file>.sig` unless `--out` is given.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import secrets
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from cm_mcp import ed25519  # noqa: E402


def _parse_hex_key(raw: str, label: str) -> bytes:
    text = str(raw or "").strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    try:
        key = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError(f"{label} must be valid hexadecimal.") from exc
    if len(key) != 32:
        raise ValueError(f"{label} must be exactly 32 bytes (64 hex characters).")
    return key


def _load_key(args: argparse.Namespace, *, env_name: str, label: str) -> bytes:
    if args.key:
        return _parse_hex_key(args.key, label)
    if args.key_file:
        try:
            raw = Path(args.key_file).read_text(encoding="utf-8-sig")
        except OSError as exc:
            raise ValueError(f"Unable to read key file: {exc}") from exc
        return _parse_hex_key(raw, label)
    env_raw = os.environ.get(env_name, "")
    if env_raw:
        return _parse_hex_key(env_raw, label)
    raise ValueError(
        f"Missing {label}. Provide --key, --key-file, or the {env_name} environment variable."
    )


def _cmd_keygen() -> int:
    seed = secrets.token_bytes(32)
    public_key = ed25519.public_key_from_seed(seed)
    print(f"private_key_hex={seed.hex()}")
    print(f"public_key_hex={public_key.hex()}")
    sys.stderr.write(
        "Store private_key_hex in GitHub Secret UPDATER_SIGNING_KEY. "
        "Embed public_key_hex as UPDATER_SIGNING_PUBKEY_HEX in cm_mcp/updater.py.\n"
    )
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    key = _load_key(args, env_name="UPDATER_SIGNING_KEY", label="UPDATER_SIGNING_KEY")
    source = Path(args.sign)
    try:
        message = source.read_bytes()
    except OSError as exc:
        sys.stderr.write(f"Unable to read file to sign: {exc}\n")
        return 2
    signature = ed25519.sign(key, message)
    out_path = Path(args.out) if args.out else Path(str(source) + ".sig")
    try:
        out_path.write_text(ed25519.encode_signature(signature), encoding="ascii")
    except OSError as exc:
        sys.stderr.write(f"Unable to write signature: {exc}\n")
        return 2
    print(f"SIGNATURE_WRITTEN {out_path}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    key = _load_key(args, env_name="UPDATER_SIGNING_PUBKEY", label="UPDATER_SIGNING_PUBKEY")
    source = Path(args.verify[0])
    sig_path = Path(args.verify[1])
    try:
        message = source.read_bytes()
        signature_raw = sig_path.read_bytes()
    except OSError as exc:
        sys.stderr.write(f"Unable to read verification inputs: {exc}\n")
        return 2
    signature = ed25519.decode_signature(signature_raw)
    if signature is None or not ed25519.verify(key, message, signature):
        print("SIGNATURE_INVALID")
        return 1
    print("SIGNATURE_VALID")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="CompMaster release checksum Ed25519 keygen/sign/verify (stdlib only)."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--keygen", action="store_true", help="Generate a new Ed25519 keypair.")
    mode.add_argument("--sign", metavar="FILE", help="Sign FILE and write FILE.sig.")
    mode.add_argument(
        "--verify",
        nargs=2,
        metavar=("FILE", "SIG"),
        help="Verify detached signature SIG for FILE.",
    )
    parser.add_argument("--key", help="Hex private seed (sign) or public key (verify).")
    parser.add_argument("--key-file", help="Path to a file containing the hex key.")
    parser.add_argument("--out", help="Signature output path for --sign (default: FILE.sig).")
    args = parser.parse_args(argv)
    try:
        if args.keygen:
            return _cmd_keygen()
        if args.sign:
            return _cmd_sign(args)
        return _cmd_verify(args)
    except ValueError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
