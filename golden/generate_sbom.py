#!/usr/bin/env python3
"""Deterministic CycloneDX 1.5 SBOM generator for agentrsi-core.

Reads the three committed Cargo.lock files (root workspace plus the two
standalone store crates), verifies that every non-local package comes from
the crates.io registry with a SHA-256 checksum, and writes
``evidence/sbom.cdx.json`` (sorted keys, LF). With ``--check`` it compares the
regenerated document with the committed one and exits non-zero on drift.

This is the offline, reproducible half of the supply-chain gate (ADR-015);
license policy lives in ``deny.toml`` + ``golden/check_licenses.py``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent
EVIDENCE = CORE / "evidence" / "sbom.cdx.json"

ALLOWED_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
LOCKFILES = [
    ("workspace", CORE / "Cargo.lock"),
    ("sqlite-store", CORE / "crates" / "agentrsi-store-sqlite" / "Cargo.lock"),
    ("postgres-store", CORE / "crates" / "agentrsi-store-postgres" / "Cargo.lock"),
]
SBOM_SCHEMA = 1
GENERATOR_NAME = "agentrsi-sbom-generator"
GENERATOR_VERSION = "1.0.0"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def load_toml(path: Path) -> dict:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def local_crates() -> dict[str, dict]:
    """Map local crate name -> {version, license} from committed manifests."""
    root = load_toml(CORE / "Cargo.toml")
    workspace_license = root.get("workspace", {}).get("package", {}).get("license")
    workspace_version = root.get("workspace", {}).get("package", {}).get("version")
    crates: dict[str, dict] = {}
    manifests = [CORE / member / "Cargo.toml" for member in root["workspace"]["members"]]
    manifests += [
        CORE / "crates" / "agentrsi-store-sqlite" / "Cargo.toml",
        CORE / "crates" / "agentrsi-store-postgres" / "Cargo.toml",
    ]
    for manifest_path in manifests:
        manifest = load_toml(manifest_path)
        package = manifest.get("package", {})
        name = package.get("name")
        if not name:
            continue
        version = package.get("version")
        if isinstance(version, dict) and version.get("workspace"):
            version = workspace_version
        license_value = package.get("license")
        if isinstance(license_value, dict) and license_value.get("workspace"):
            license_value = workspace_license
        crates[name] = {
            "version": version,
            "license": license_value if isinstance(license_value, str) else None,
        }
    return crates, workspace_version, workspace_license


def deterministic_uuid(seed: bytes) -> str:
    digest = bytearray(hashlib.sha256(seed).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x50  # UUID version 5 style
    digest[8] = (digest[8] & 0x3F) | 0x80  # RFC 4122 variant
    hex_value = digest.hex()
    return (
        f"urn:uuid:{hex_value[0:8]}-{hex_value[8:12]}-{hex_value[12:16]}-"
        f"{hex_value[16:20]}-{hex_value[20:32]}"
    )


def build_components(crates: dict[str, dict]):
    components: dict[tuple[str, str], dict] = {}
    lock_digests: dict[str, str] = {}
    total_entries = 0
    local_count = 0
    registry_count = 0
    for label, lock_path in LOCKFILES:
        if not lock_path.is_file():
            raise SystemExit(f"missing lockfile {lock_path}")
        lock_digests[label] = sha256_file(lock_path)
        lock = load_toml(lock_path)
        packages = lock.get("package", [])
        for package in packages:
            name = package["name"]
            version = package["version"]
            source = package.get("source", "")
            checksum = package.get("checksum")
            total_entries += 1
            if source == "":
                local = crates.get(name)
                if local is None:
                    raise SystemExit(f"local package `{name}` has no manifest")
                if local["version"] != version:
                    raise SystemExit(
                        f"local package `{name}` lock version {version} != manifest {local['version']}"
                    )
                component = {
                    "type": "library",
                    "bom-ref": f"pkg:cargo/{name}@{version}",
                    "name": name,
                    "version": version,
                    "purl": f"pkg:cargo/{name}@{version}",
                    "properties": [
                        {"name": "agentrsi:source", "value": "local"},
                        {"name": "agentrsi:lockfiles", "value": label},
                    ],
                }
                if local["license"]:
                    component["licenses"] = [{"license": {"id": local["license"]}}]
            else:
                if source != ALLOWED_REGISTRY:
                    raise SystemExit(
                        f"package `{name}@{version}` uses disallowed source `{source}`"
                    )
                if not isinstance(checksum, str) or len(checksum) != 64:
                    raise SystemExit(
                        f"registry package `{name}@{version}` has no valid checksum"
                    )
                component = {
                    "type": "library",
                    "bom-ref": f"pkg:cargo/{name}@{version}",
                    "name": name,
                    "version": version,
                    "purl": f"pkg:cargo/{name}@{version}",
                    "hashes": [{"alg": "SHA-256", "content": checksum}],
                    "properties": [
                        {"name": "agentrsi:source", "value": source},
                        {"name": "agentrsi:lockfiles", "value": label},
                    ],
                }
            key = (name, version)
            existing = components.get(key)
            if existing is not None:
                if existing.get("hashes") != component.get("hashes"):
                    raise SystemExit(
                        f"conflicting checksums for `{name}@{version}` across lockfiles"
                    )
                if existing["properties"][0]["value"] != component["properties"][0]["value"]:
                    raise SystemExit(
                        f"conflicting source for `{name}@{version}` across lockfiles"
                    )
                lockfiles = set(existing["properties"][1]["value"].split(","))
                lockfiles.add(label)
                existing["properties"][1]["value"] = ",".join(sorted(lockfiles))
            else:
                components[key] = component
                if source == "":
                    local_count += 1
                else:
                    registry_count += 1
    ordered = [components[key] for key in sorted(components)]
    return ordered, lock_digests, total_entries, local_count, registry_count


def build_sbom():
    crates, workspace_version, _ = local_crates()
    components, lock_digests, total_entries, local_count, registry_count = build_components(
        crates
    )
    metadata_properties = [
        {"name": "agentrsi:sbom_schema", "value": str(SBOM_SCHEMA)},
    ]
    for label, digest in sorted(lock_digests.items()):
        metadata_properties.append({"name": f"agentrsi:lockfile:{label}", "value": digest})
    serial_seed = json.dumps(
        {"components": components, "lockfiles": lock_digests, "schema": SBOM_SCHEMA},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": deterministic_uuid(serial_seed),
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": GENERATOR_NAME,
                        "version": GENERATOR_VERSION,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": f"pkg:cargo/agentrsi@{workspace_version}",
                "name": "agentrsi",
                "version": workspace_version,
                "purl": f"pkg:cargo/agentrsi@{workspace_version}",
            },
            "properties": metadata_properties,
        },
        "components": components,
    }
    text = json.dumps(sbom, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    summary = {
        "components": len(components),
        "local_components": local_count,
        "registry_components": registry_count,
        "lock_entries": total_entries,
        "lockfiles": lock_digests,
        "sbom_sha256": sha256_bytes(text.encode("utf-8")),
    }
    return text.encode("utf-8"), summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare against the committed evidence/sbom.cdx.json instead of writing",
    )
    parser.add_argument("--out", default=str(EVIDENCE), help="output path")
    args = parser.parse_args()
    out_path = Path(args.out)
    document, summary = build_sbom()
    if args.check:
        if not out_path.is_file():
            print(json.dumps({"status": "fail", "reason": "missing sbom", **summary}))
            return 1
        if out_path.read_bytes() != document:
            print(
                json.dumps(
                    {
                        "status": "fail",
                        "reason": "sbom drift: regenerate with golden/generate_sbom.py",
                        **summary,
                    }
                )
            )
            return 1
        print(json.dumps({"status": "pass", **summary}, sort_keys=True))
        return 0
    out_path.write_bytes(document)
    print(json.dumps({"status": "written", "path": str(out_path), **summary}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
