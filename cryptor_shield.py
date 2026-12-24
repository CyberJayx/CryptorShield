#!/usr/bin/env python3
"""CryptorShield - ransomware canary files + integrity manifest (Cyberjay).

Offline, stdlib-only. Deploys decoy "canary" files whose names sort early
in a directory sweep, records their SHA-256 hashes in a manifest, and
later checks whether any canary was modified, deleted or renamed - the
behavioural tripwire ransomware triggers when it encrypts a folder.

Honest scope: this is *detection*, not encryption and not prevention.
It contains no homebrew cryptography. Hashing uses hashlib (SHA-256),
random canary content uses secrets, and the optional manifest signature
is HMAC-SHA256 with a key derived via PBKDF2-HMAC from a passphrase you
supply via environment variable - standard primitives, used as documented.
For actually encrypting files use a vetted tool (age, BitLocker, LUKS,
VeraCrypt); for prevention use EDR + least privilege + offline backups.

Usage:
  python3 cryptor_shield.py --demo
  python3 cryptor_shield.py deploy ./watched-folder
  python3 cryptor_shield.py check  ./watched-folder
  CRYPTOR_PASSPHRASE=... python3 cryptor_shield.py deploy ./folder --sign
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import secrets
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

CANARY_NAMES = ["000_critical_ledger.txt", "001_salaries_template.txt",
                "002_vault_manifest.txt", "003_backup_index.txt"]
MANIFEST_NAME = ".cryptorshield-manifest.json"
PBKDF2_ITERATIONS = 600_000  # OWASP-recommended order for PBKDF2-HMAC-SHA256


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def shannon_entropy(data: bytes) -> float:
    """Bits per byte (0-8). Encrypted/compressed data sits near 8;
    plain text near 4-5. A supporting signal only, never proof."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, PBKDF2_ITERATIONS)


def deploy(directory: str | Path, sign: bool = False) -> dict:
    folder = Path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    entries = {}
    for name in CANARY_NAMES:
        # Random content per deployment: an attacker cannot precompute hashes,
        # and identical canaries across machines would be fingerprintable.
        content = (f"CANARY FILE - integrity tripwire, do not edit.\n"
                   f"token: {secrets.token_hex(32)}\n").encode()
        (folder / name).write_bytes(content)
        entries[name] = {"sha256": sha256_bytes(content), "size": len(content),
                         "entropy": round(shannon_entropy(content), 3)}
    manifest = {"tool": "CryptorShield", "version": 2,
                "deployed_utc": datetime.now(timezone.utc).isoformat(),
                "canaries": entries}
    if sign:
        passphrase = os.environ.get("CRYPTOR_PASSPHRASE", "")
        if not passphrase:
            raise ValueError("--sign needs CRYPTOR_PASSPHRASE set in the environment")
        salt = secrets.token_bytes(16)
        key = _derive_key(passphrase, salt)
        body = json.dumps(entries, sort_keys=True).encode()
        manifest["signature"] = {"alg": "HMAC-SHA256/PBKDF2-HMAC-SHA256",
                                 "salt_hex": salt.hex(),
                                 "iterations": PBKDF2_ITERATIONS,
                                 "hmac_hex": hmac.new(key, body, hashlib.sha256).hexdigest()}
    (folder / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def verify_signature(manifest: dict, passphrase: str) -> bool:
    sig = manifest.get("signature")
    if not sig:
        return False
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode(),
                              bytes.fromhex(sig["salt_hex"]), sig["iterations"])
    body = json.dumps(manifest["canaries"], sort_keys=True).encode()
    expected = hmac.new(key, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig["hmac_hex"])


RANSOM_NOTE_MARKERS = ("decrypt", "how_to_recover", "how to recover",
                       "readme_recover", "restore_files", "your_files",
                       "recover_instructions", "ransom")

def scan_directory_indicators(directory: str | Path) -> list[dict]:
    """Flag ransom-note-style filenames and canaries renamed to a new
    extension (a common encryption-sweep artefact). Filename evidence
    only: file contents are never opened here, and a hit is a reason to
    investigate, not proof of ransomware."""
    folder = Path(directory)
    indicators = []
    canary_stems = {Path(name).stem for name in CANARY_NAMES}
    for path in sorted(folder.iterdir()):
        if not path.is_file() or path.name == MANIFEST_NAME:
            continue
        lower = path.name.lower()
        if path.name not in CANARY_NAMES and any(path.name.startswith(stem + ".") for stem in canary_stems):
            indicators.append({"file": path.name, "kind": "canary-renamed",
                               "detail": "canary stem kept but extension changed - encryption sweeps often append a new extension"})
        elif any(marker in lower for marker in RANSOM_NOTE_MARKERS):
            indicators.append({"file": path.name, "kind": "ransom-note-name",
                               "detail": "filename matches a ransom-note pattern; preserve it as evidence, do not follow its instructions"})
    return indicators

def check(directory: str | Path) -> dict:
    folder = Path(directory)
    manifest_path = folder / MANIFEST_NAME
    if not manifest_path.exists():
        raise FileNotFoundError(f"no manifest at {manifest_path} - run deploy first")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    results = []
    for name, meta in manifest["canaries"].items():
        path = folder / name
        if not path.exists():
            status, detail = "MISSING", "deleted or renamed - classic encryption-sweep behaviour"
        elif sha256_file(path) != meta["sha256"]:
            data = path.read_bytes()
            status = "MODIFIED"
            detail = (f"hash changed; size {meta['size']}->{len(data)}, "
                      f"entropy {meta['entropy']}->{round(shannon_entropy(data), 3)} "
                      f"(near 8.0 suggests encrypted/compressed content)")
        else:
            status, detail = "OK", "hash matches baseline"
        results.append({"canary": name, "status": status, "detail": detail})
    indicators = scan_directory_indicators(folder)
    alert = any(r["status"] != "OK" for r in results) or bool(indicators)
    signed = "signature" in manifest
    sig_ok = None
    if signed and os.environ.get("CRYPTOR_PASSPHRASE"):
        sig_ok = verify_signature(manifest, os.environ["CRYPTOR_PASSPHRASE"])
    return {"directory": str(folder), "alert": alert, "results": results,
            "indicators": indicators,
            "manifest_signed": signed, "signature_valid": sig_ok,
            "deployed_utc": manifest.get("deployed_utc")}


def render_check(result: dict) -> str:
    lines = [f"CryptorShield check: {result['directory']} "
             f"(deployed {result['deployed_utc']})"]
    for r in result["results"]:
        lines.append(f"  [{r['status']:<8}] {r['canary']} - {r['detail']}")
    for ind in result.get("indicators", []):
        lines.append(f"  [INDICATOR] {ind['file']} - {ind['detail']}")
    if result["manifest_signed"]:
        lines.append(f"  Manifest signature: "
                     f"{'valid' if result['signature_valid'] else 'UNVERIFIED (set CRYPTOR_PASSPHRASE)' if result['signature_valid'] is None else 'INVALID - manifest tampered'}")
    if result["alert"]:
        lines.append("ALERT: canary tripwire hit. Isolate the host from the network, "
                     "preserve evidence, and check backups before touching files.")
    else:
        lines.append("All canaries intact. (No tripwire hit is not proof of no compromise.)")
    return "\n".join(lines)


def demo() -> str:
    with tempfile.TemporaryDirectory() as tmp:
        deploy(tmp)
        before = render_check(check(tmp))
        # Simulate an encryption sweep touching one canary with random bytes.
        (Path(tmp) / CANARY_NAMES[0]).write_bytes(secrets.token_bytes(2048))
        (Path(tmp) / CANARY_NAMES[1]).unlink()
        after = render_check(check(tmp))
    return ("== deploy + clean check ==\n" + before +
            "\n\n== after simulated encryption sweep (1 overwritten, 1 deleted) ==\n" + after)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="CryptorShield canary tripwire (offline)")
    sub = ap.add_subparsers(dest="cmd")
    d = sub.add_parser("deploy"); d.add_argument("directory"); d.add_argument("--sign", action="store_true")
    c = sub.add_parser("check"); c.add_argument("directory"); c.add_argument("--json", action="store_true")
    ap.add_argument("--demo", action="store_true", help="self-contained synthetic demo")
    args = ap.parse_args(argv)
    if args.demo:
        print(demo())
        return 0
    if args.cmd == "deploy":
        manifest = deploy(args.directory, sign=args.sign)
        print(f"Deployed {len(manifest['canaries'])} canaries in {args.directory} "
              f"(manifest {MANIFEST_NAME}{' , signed' if args.sign else ''})")
        return 0
    if args.cmd == "check":
        result = check(args.directory)
        print(json.dumps(result, indent=2) if args.json else render_check(result))
        return 1 if result["alert"] else 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
