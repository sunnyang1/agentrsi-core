# ADR-015: Signed supply-chain gates — deterministic SBOM, dependency policy and signed release manifests

- **Status:** Accepted (implemented, local and CI gates; live tag release pipeline not yet exercised)
- **Date:** 2026-12-21
- **Related:** blueprint §15 (security), RG5; ADR-011; ADR-014; `docs/THREAT_MODEL.md` (Supply chain), `deny.toml`, `golden/generate_sbom.py`, `golden/check_licenses.py`, `golden/supply_chain_drill.py`, `golden/build_release_manifest.py`, `crates/agentrsi-crypto/src/release_manifest.rs`

## Context

R5/RG5 closed the kernel's runtime correctness and auditability gates (signed
events, snapshot provenance, transparency archive, PostgreSQL multi-instance
store), but the build and delivery path was still open: dependency versions
were locked by `Cargo.lock` yet no SBOM existed, no license/ban/source policy
was enforced, no advisory scan was run in CI, and release artifacts had no
signature, checksum or provenance statement. A compromised or inconsistent
dependency or release binary would not have been detectable from the
repository alone.

An initial advisory scan of the three lockfiles (root workspace, standalone
SQLite store, standalone PostgreSQL store) found real issues that had to be
handled as part of this ADR rather than documented away:

| Advisory | Crate | Exposure | Resolution |
|---|---|---|---|
| RUSTSEC-2025-0020 | `pyo3 0.22.6` | `PyString::from_object` NUL-handling bug (not called by this binding, but crate-level) | upgraded `pyo3` to `0.29.3` (fixed in 0.24.1) |
| RUSTSEC-2026-0177 | `pyo3 0.22.6` | `PyCFunction::new_closure` missing `Sync` bound (fixed in 0.29.0) | same upgrade |
| RUSTSEC-2026-0459 (CVE-2026-119375) | `libsqlite3-sys 0.30.1` via `rusqlite 0.32.1` | bundled SQLite < 3.54.0 page-cache disclosure | upgraded `rusqlite` to `0.41.1` (`libsqlite3-sys 0.39.1`, SQLite 3.54.1) |
| RUSTSEC-2026-0178 | `tokio-postgres 0.7.12` | `DataRow` panic on short rows | upgraded to `0.7.19` via `postgres 0.19.15` |
| RUSTSEC-2026-0179 / -0180 | `postgres-protocol 0.6.8` | unbounded SCRAM iteration count; malformed `hstore` panic | upgraded to `0.6.13` via `tokio-postgres 0.7.19` |
| RUSTSEC-2026-0620 | `curve25519-dalek 4.1.3` | AVX-512 backend arithmetic bug; **no fixed release exists** | ignored in `deny.toml` with rationale: only affects binaries compiled on nightly with the unstable AVX-512 backend; releases are built on stable Rust (serial/u64 backend) |

The PyO3 and SQLite upgrades required no source changes; all 98 Python tests
(7 skipped), 19 SQLite-store tests and 126 workspace tests pass afterwards, and
the minimal supported Rust version becomes 1.89 (declared in the workspace and
the standalone SQLite and promoted PostgreSQL manifests). The Python binding now targets
`abi3-py39` (Python 3.9+).

## Decision

### 1. Deterministic CycloneDX 1.5 SBOM (`golden/generate_sbom.py`)

- Inputs are the two committed `Cargo.lock` files (root workspace and the standalone SQLite store; the PostgreSQL store is a root-workspace member since P2.0); the generator parses
  them with `tomllib` (no network, no cargo), verifies every non-local package
  comes from `registry+https://github.com/rust-lang/crates.io-index` and
  carries a 64-hex SHA-256 checksum, rejects conflicting checksums for the
  same `name@version` across lockfiles, and emits `evidence/sbom.cdx.json`
  with sorted keys and LF.
- Each component carries `purl: pkg:cargo/<name>@<version>`, `hashes`
  (`SHA-256` from `Cargo.lock`), `agentrsi:source` and the
  `agentrsi:lockfiles` that reference it. Local workspace/store crates carry
  their manifest license (MIT). `serialNumber` is a deterministic UUID derived
  from the component/lockfile digest; `metadata.properties` record each
  lockfile's SHA-256 and the SBOM schema version.
- `--check` regenerates in memory and compares byte-for-byte with the
  committed SBOM; CI runs it and the `supply-chain` job additionally asserts
  `git diff --exit-code` on the evidence.

### 2. Dependency policy (`deny.toml` + offline mirror)

- `deny.toml` (cargo-deny 0.22 config): permissive license allow list (`0BSD`,
  `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-1-Clause`,
  `BSD-2-Clause`, `BSD-3-Clause`, `BSL-1.0`, `ISC`, `MIT`, `Unicode-3.0`,
  `Unlicense`, `Zlib`), `wildcards = "deny"`, `multiple-versions = "warn"`,
  `sources` limited to crates.io, and advisories with only the documented
  `RUSTSEC-2026-0620` ignore entry.
- Path dependencies now also declare `version = "0.1.0"` so the wildcard lint
  passes for every workspace/store crate instead of being disabled.
- `golden/check_licenses.py` applies the same allow list offline by parsing
  SPDX expressions (`AND`/`OR`/`WITH`, parentheses, legacy `/` as `OR`) from
  `cargo metadata --locked` for all three manifests, failing on any
  unevaluable or disallowed expression. CI runs cargo-deny `licenses bans
  sources advisories` for each manifest as well; cargo-deny advisories need
  the CI network to fetch the RustSec database.

### 3. Signed release manifest (`agentrsi-crypto::release_manifest`)

- Domain: `RELEASE_MANIFEST_DOMAIN_V1 = "AgentRSI/release-manifest/v1\0"`
  (distinct from event, snapshot, checkpoint and transparency domains).
- `ReleaseSignature` pins `schema_version`, `domain`, `key_id`, `algorithm`
  (`ed25519`), `public_key_hex`, `manifest_sha256` and `signature_hex`, where
  the signature is Ed25519 over the raw manifest bytes under the domain.
  `ReleaseKeyring` maps `key_id` to registered public keys.
- Parsing is strict (unknown fields, uppercase hex, wrong domain/schema/
  algorithm and duplicate key ids fail closed). Verification returns
  `MissingEvidence` when the signature's key id is not registered and `Fail`
  for public-key mismatch, manifest hash mismatch or invalid signature; no
  failure path returns success.
- CLI example `cargo run -p agentrsi-crypto --example release_manifest --
  <sign|verify|pubkey> ...` prints `{"status":"pass"}` with exit 0 only on
  success, or `{"status":"missing_evidence"|"fail","first_divergence":...}`
  with exit 1.
- `golden/supply_chain_drill.py` regenerates deterministic drill evidence with
  a public test seed (`0x6c` repeated, never used for releases):
  `evidence/release_manifest_drill.json` (pins the SBOM digest),
  `evidence/release_manifest_drill.sig.json` and
  `evidence/release_manifest_keyring.json`. It asserts pass for the valid
  manifest and rejects a tampered manifest (`fail`, sha256 mismatch), an
  unregistered key id (`missing_evidence`) and a flipped signature nibble
  (`fail`, signature invalid). Ed25519 signatures are deterministic, so
  repeated runs produce identical bytes.
- Unit/adversarial tests `crates/agentrsi-crypto/tests/release_manifest.rs`
  (`ar_sc_01_*`, 3 tests) cover the same cases plus cross-domain signatures,
  key substitution, malformed records, schema/algorithm changes, duplicate
  keyring ids and deterministic encoding.

### 4. Release pipeline (`.github/workflows/release.yml`)

- Triggered only by tags `v*`. Build job per OS (ubuntu/windows) verifies the
  committed SBOM, builds `agentrsi-cli --release` and uploads the binary.
- Release job downloads artifacts, writes `SHA256SUMS`, copies the SBOM, runs
  `golden/build_release_manifest.py --dist dist --tag <tag>` to produce the
  sorted manifest (artifact names, sizes, SHA-256, `sbom_sha256`), signs it
  with `release_manifest sign` using the repository secret
  `RELEASE_SIGNING_KEY_HEX` (fails closed with an explicit error when the
  secret is missing), derives the public keyring, and verifies the written
  signature before publishing.
- Build provenance is attested through GitHub OIDC
  (`actions/attest-build-provenance@v2`) for both binaries, the manifest and
  the SBOM, and the release is published with `gh release create` including
  `SHA256SUMS`, `sbom.cdx.json`, `release_manifest.json`,
  `release_manifest.sig.json` and `release_keyring.json`.
- Verification for a consumer: fetch the release files, check
  `sha256sum -c SHA256SUMS`, then run `release_manifest verify --keyring
  release_keyring.json --manifest release_manifest.json --signature
  release_manifest.sig.json`. The keyring itself must be compared against the
  pinned copy distributed out-of-band, because it is published in the same
  release.

## Consequences

- Positive: authoritative dependency inventory with cryptographic integrity
  (SBOM + checksums); enforced license/ban/source/advisory policy in CI and
  offline; known vulnerable dependency versions upgraded with test evidence;
  release artifacts carry detached signatures, checksums and GitHub build
  provenance; evidence artifacts are deterministic and diff-checked.
- Costs: CI adds a `supply-chain` job (cargo-deny download, advisory DB
  fetch, SBOM/license verification, signing drill) and the `postgres-store`
  job with a PostgreSQL service; local SBOM/license checks need Python 3.11+
  (`tomllib`) and a warm cargo registry for license metadata; MSRV is now
  1.89 and the Python wheel requires Python 3.9+.
- Residual risks (not claimed closed):
  - The release workflow and production signing key have not been exercised
    on a live tag in this round; only the local determinism drill and
    workflow definition are verified so far.
  - Production key custody is a repository secret, not an HSM; rotation is
    manual (`release-1` key id), and compromise of the signing secret allows
    signing arbitrary manifests unless the published keyring is pinned
    out-of-band.
  - The SBOM covers Rust crates from `Cargo.lock`; PyO3 wheels, OS/base image
    packages and Python dev tools are not included in the SBOM or the release
    manifest yet.
  - `RUSTSEC-2026-0620` remains ignored until a patched `curve25519-dalek`
    release exists; the rationale assumes stable-toolchain builds (a nightly
    build enabling the AVX-512 backend would invalidate it).
  - GitHub OIDC attestation binds artifacts to this repository/workflow, not
    to an independent auditor; transparency-log inclusion of release digests
    is future work.
