#!/usr/bin/env python3
"""Build the deterministic release manifest for a tagged release (ADR-015).

Collects every artifact staged in ``--dist`` (binaries, ``SHA256SUMS`` and
``sbom.cdx.json``), records their SHA-256 digests and writes
``release_manifest.json`` sorted and formatted with LF. The manifest is then
signed detached with ``release_manifest sign`` in the release workflow.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

EXCLUDED = {"release_manifest.json", "release_manifest.sig.json", "release_keyring.json"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", required=True, help="directory containing staged artifacts")
    parser.add_argument("--tag", required=True, help="release tag, e.g. v0.1.0")
    parser.add_argument("--out", default=None, help="output manifest path (default <dist>/release_manifest.json)")
    args = parser.parse_args()

    dist = Path(args.dist)
    if not dist.is_dir():
        raise SystemExit(f"dist directory not found: {dist}")
    sbom = dist / "sbom.cdx.json"
    if not sbom.is_file():
        raise SystemExit("dist/sbom.cdx.json is required for a release manifest")
    artifacts = []
    for path in sorted(dist.iterdir(), key=lambda p: p.name):
        if not path.is_file() or path.name in EXCLUDED:
            continue
        artifacts.append(
            {"name": path.name, "sha256": sha256_file(path), "size": path.stat().st_size}
        )
    release = args.tag[1:] if args.tag.startswith("v") else args.tag
    manifest = {
        "schema_version": 1,
        "release": release,
        "tag": args.tag,
        "sbom_sha256": sha256_file(sbom),
        "artifacts": artifacts,
    }
    out = Path(args.out) if args.out else dist / "release_manifest.json"
    out.write_bytes((json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    print(
        json.dumps(
            {
                "status": "written",
                "out": str(out),
                "tag": args.tag,
                "artifacts": [a["name"] for a in artifacts],
                "manifest_sha256": sha256_file(out),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
