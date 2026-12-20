#!/usr/bin/env python3
"""Regenerate and verify supply-chain drill evidence (ADR-015).

Produces deterministic evidence using a public, test-only signing seed:

- ``evidence/release_manifest_drill.json``: a sample release manifest that
  pins the committed SBOM digest.
- ``evidence/release_manifest_drill.sig.json``: detached Ed25519 signature
  over the exact manifest bytes in the release-manifest domain.
- ``evidence/release_manifest_keyring.json``: public keyring for the drill key.

Then runs the compiled ``release_manifest`` example to prove: (1) the valid
manifest verifies (`status: pass`), (2) a tampered manifest fails
(`status: fail`, hash mismatch), (3) a signature with an unregistered key id
fails closed (`status: missing_evidence`), and (4) a flipped signature nibble
fails (`status: fail`).

Requires the example binary:
    cargo build -p agentrsi-crypto --example release_manifest
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent
EVIDENCE = CORE / "evidence"

# Public, non-secret drill seed (same as the Rust test constant). Never use
# for a real release; the production key is supplied via CI secret only.
DRILL_SEED_HEX = "6c" * 32
DRILL_KEY_ID = "release-drill"

MANIFEST_PATH = EVIDENCE / "release_manifest_drill.json"
SIGNATURE_PATH = EVIDENCE / "release_manifest_drill.sig.json"
KEYRING_PATH = EVIDENCE / "release_manifest_keyring.json"
SBOM_PATH = EVIDENCE / "sbom.cdx.json"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_binary() -> Path:
    override = os.environ.get("AGENTRSI_RELEASE_MANIFEST_BIN")
    suffix = ".exe" if os.name == "nt" else ""
    candidates = []
    if override:
        candidates.append(Path(override))
    target_dir = os.environ.get("CARGO_TARGET_DIR")
    if target_dir:
        candidates.append(Path(target_dir) / "debug" / "examples" / f"release_manifest{suffix}")
    candidates.append(CORE / "target" / "debug" / "examples" / f"release_manifest{suffix}")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise SystemExit(
        "release_manifest example binary not found; "
        "run `cargo build -p agentrsi-crypto --example release_manifest` first"
    )


def run(binary: Path, args: list[str]) -> tuple[int, dict]:
    result = subprocess.run(
        [str(binary), *args], capture_output=True, text=True, check=False
    )
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        payload = {"raw_stdout": result.stdout, "raw_stderr": result.stderr}
    return result.returncode, payload


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"supply-chain drill failed: {message}")


def main() -> int:
    if not SBOM_PATH.is_file():
        raise SystemExit("evidence/sbom.cdx.json missing; run golden/generate_sbom.py")
    sbom_sha = sha256_file(SBOM_PATH)
    manifest = {
        "schema_version": 1,
        "release": "drill-0.1.0",
        "tag": "v0.1.0-drill",
        "note": "Drill only: signed with a public test seed, not a production release.",
        "sbom_sha256": sbom_sha,
        "artifacts": [{"name": "sbom.cdx.json", "sha256": sbom_sha}],
    }
    MANIFEST_PATH.write_bytes(
        (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )

    binary = find_binary()
    code, keyring_summary = run(
        binary,
        [
            "pubkey",
            "--key-seed-hex",
            DRILL_SEED_HEX,
            "--key-id",
            DRILL_KEY_ID,
            "--out",
            str(KEYRING_PATH),
        ],
    )
    expect(code == 0, f"pubkey failed: {keyring_summary}")
    code, signature = run(
        binary,
        [
            "sign",
            "--key-seed-hex",
            DRILL_SEED_HEX,
            "--key-id",
            DRILL_KEY_ID,
            "--manifest",
            str(MANIFEST_PATH),
            "--out",
            str(SIGNATURE_PATH),
        ],
    )
    expect(code == 0 and signature.get("key_id") == DRILL_KEY_ID, "sign failed")
    keyring = json.loads(KEYRING_PATH.read_text(encoding="utf-8"))
    expect(len(keyring["keys"]) == 1, "keyring must carry exactly the drill key")
    expect(
        signature["public_key_hex"] == keyring["keys"][0]["public_key_hex"],
        "signature public key does not match the published keyring",
    )
    expect(signature["manifest_sha256"] == sha256_file(MANIFEST_PATH), "manifest hash mismatch")

    # Positive verification.
    code, result = run(
        binary,
        [
            "verify",
            "--keyring",
            str(KEYRING_PATH),
            "--manifest",
            str(MANIFEST_PATH),
            "--signature",
            str(SIGNATURE_PATH),
        ],
    )
    expect(code == 0 and result.get("status") == "pass", f"verify did not pass: {result}")
    expect(result.get("manifest_sha256") == signature["manifest_sha256"], "verify hash mismatch")

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        tmpdir = Path(tmp)
        # 1. Tampered manifest byte -> fail (sha256 mismatch).
        tampered = tmpdir / "tampered_manifest.json"
        tampered.write_bytes(MANIFEST_PATH.read_bytes().replace(b"drill-0.1.0", b"drill-0.1.1", 1))
        code, result = run(
            binary,
            [
                "verify",
                "--keyring",
                str(KEYRING_PATH),
                "--manifest",
                str(tampered),
                "--signature",
                str(SIGNATURE_PATH),
            ],
        )
        expect(
            code != 0
            and result.get("status") == "fail"
            and "sha256 mismatch" in json.dumps(result),
            f"tampered manifest was not rejected: {result}",
        )
        tampered_result = result

        # 2. Unregistered key id -> missing_evidence (not pass).
        unregistered = dict(signature)
        unregistered["key_id"] = "release-unregistered"
        unregistered_path = tmpdir / "unregistered.sig.json"
        unregistered_path.write_bytes(
            (json.dumps(unregistered, indent=2, sort_keys=True) + "\n").encode("utf-8")
        )
        code, result = run(
            binary,
            [
                "verify",
                "--keyring",
                str(KEYRING_PATH),
                "--manifest",
                str(MANIFEST_PATH),
                "--signature",
                str(unregistered_path),
            ],
        )
        expect(
            code != 0 and result.get("status") == "missing_evidence",
            f"unregistered key was not reported as missing_evidence: {result}",
        )
        unregistered_result = result

        # 3. Flipped signature nibble -> fail (signature invalid).
        flipped = dict(signature)
        first = flipped["signature_hex"][0]
        flipped["signature_hex"] = ("0" if first != "0" else "1") + flipped["signature_hex"][1:]
        flipped_path = tmpdir / "flipped.sig.json"
        flipped_path.write_bytes(
            (json.dumps(flipped, indent=2, sort_keys=True) + "\n").encode("utf-8")
        )
        code, result = run(
            binary,
            [
                "verify",
                "--keyring",
                str(KEYRING_PATH),
                "--manifest",
                str(MANIFEST_PATH),
                "--signature",
                str(flipped_path),
            ],
        )
        expect(
            code != 0
            and result.get("status") == "fail"
            and "signature invalid" in json.dumps(result),
            f"flipped signature was not rejected: {result}",
        )
        flipped_result = result

    summary = {
        "status": "pass",
        "key_id": DRILL_KEY_ID,
        "keyring_public_key_hex": keyring["keys"][0]["public_key_hex"],
        "manifest_sha256": signature["manifest_sha256"],
        "sbom_sha256": sbom_sha,
        "signature_sha256": sha256_file(SIGNATURE_PATH),
        "verify": "pass",
        "tampered_manifest": "fail",
        "unregistered_key": "missing_evidence",
        "flipped_signature": "fail",
        "evidence": {
            "manifest": str(MANIFEST_PATH.relative_to(CORE)).replace("\\", "/"),
            "signature": str(SIGNATURE_PATH.relative_to(CORE)).replace("\\", "/"),
            "keyring": str(KEYRING_PATH.relative_to(CORE)).replace("\\", "/"),
        },
        "tamper_first_divergences": {
            "tampered_manifest": tampered_result.get("first_divergence"),
            "unregistered_key": unregistered_result.get("first_divergence"),
            "flipped_signature": flipped_result.get("first_divergence"),
        },
    }
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
