#!/usr/bin/env python3
import argparse
import base64
import json
import os
import time
import uuid
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization


def cmd_keygen(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    priv_path = out_dir / "sentinel_ed25519.priv"
    pub_path = out_dir / "sentinel_ed25519.pub"

    if priv_path.exists():
        raise SystemExit(f"Refusing to overwrite existing key at {priv_path}")

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    priv_raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    priv_path.write_bytes(priv_raw)
    os.chmod(priv_path, 0o600)
    pub_path.write_bytes(pub_raw)

    rust_bytes = ", ".join(f"0x{b:02x}" for b in pub_raw)
    print(f"Private key saved to: {priv_path} (KEEP SECRET - DO NOT COMMIT)")
    print(f"Public key saved to:  {pub_path}\n")
    print("Paste this constant into your Rust verifier (license.rs):")
    print(f"pub const SENTINEL_PUBLIC_KEY: [u8; 32] = [{rust_bytes}];")


def cmd_issue(
    priv_path: Path,
    email: str,
    tier: str,
    days: int | None,
    seats: int,
    machine_id: str | None,
) -> None:
    priv_raw = priv_path.read_bytes()
    if len(priv_raw) != 32:
        raise SystemExit("Invalid Ed25519 private key length (expected 32 raw bytes)")

    private_key = Ed25519PrivateKey.from_private_bytes(priv_raw)
    now = int(time.time())

    payload = {
        "v": 1,
        "id": str(uuid.uuid4()),
        "sub": email.strip(),
        "tier": tier,
        "seats": seats,
        "iat": now,
        "exp": (now + days * 86400) if days is not None else None,
        "mid": machine_id.strip() if machine_id else None,
    }

    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = private_key.sign(payload_bytes)

    payload_b64 = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")
    sig_b64 = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")

    license_key = f"SENTINEL-{tier.upper()}-{payload_b64}.{sig_b64}"

    print("\n=== ISSUED LICENSE ===")
    print(json.dumps(payload, indent=2))
    print("\nLicense Key:")
    print(license_key)


def main() -> None:
    parser = argparse.ArgumentParser(description="Sentinel Pro Offline License Generator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("keygen", help="Generate a new Ed25519 signing keypair")
    p_gen.add_argument("--out-dir", type=Path, default=Path.home() / ".sentinel-keys")

    p_issue = sub.add_parser("issue", help="Sign and issue a new license key")
    p_issue.add_argument("--private-key", type=Path, required=True)
    p_issue.add_argument("--email", required=True, help="Customer email or org name")
    p_issue.add_argument("--tier", choices=["pro", "enterprise"], default="pro")
    p_issue.add_argument("--days", type=int, default=365, help="Validity in days (omit for perpetual)")
    p_issue.add_argument("--perpetual", action="store_true", help="Issue non-expiring license")
    p_issue.add_argument("--seats", type=int, default=1)
    p_issue.add_argument("--machine-id", default=None, help="Optional hardware fingerprint lock")

    args = parser.parse_args()
    if args.cmd == "keygen":
        cmd_keygen(args.out_dir)
    elif args.cmd == "issue":
        days = None if args.perpetual else args.days
        cmd_issue(args.private_key, args.email, args.tier, days, args.seats, args.machine_id)


if __name__ == "__main__":
    main()
