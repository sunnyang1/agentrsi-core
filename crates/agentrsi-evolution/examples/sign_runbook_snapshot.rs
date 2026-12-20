//! Deterministic snapshot provenance signer for runbook evidence (ADR-011 §11).
//!
//! Reads `evidence/kernel_snapshot.json`, signs `(stream_id, stream_version,
//! head_hash)` in the snapshot domain with a fixed *test-only* Ed25519 key
//! and writes the `provenance` field plus `evidence/kernel_keyring.json`
//! registering both the snapshot signer and the runbook event writer key.
//!
//! Run from `agentrsi-core/`:
//! `cargo run -p agentrsi-evolution --example sign_runbook_snapshot`.

use agentrsi_evolution::sign_snapshot;
use agentrsi_types::{ActorId, Hash256};
use ed25519_dalek::SigningKey;

const WRITER_SIGNER: &str = "did:key:runbook-writer";
const WRITER_KEY_VERSION: u32 = 1;
// Public, non-secret test-only writer seed (must match generate_kernel_evidence.py).
const WRITER_SEED: [u8; 32] = [0x57; 32];

const SNAPSHOT_SIGNER: &str = "did:key:runbook-snapshot";
const SNAPSHOT_KEY_VERSION: u32 = 1;
// Public, non-secret drill seed. Never use for production witnesses.
const SNAPSHOT_SEED: [u8; 32] = [0x58; 32];

fn main() {
    let evidence = std::path::Path::new("evidence");
    let snapshot_path = evidence.join("kernel_snapshot.json");
    let snapshot_text =
        std::fs::read_to_string(&snapshot_path).expect("evidence/kernel_snapshot.json missing");
    let mut snapshot: serde_json::Value =
        serde_json::from_str(&snapshot_text).expect("invalid kernel snapshot JSON");
    let object = snapshot
        .as_object_mut()
        .expect("kernel_snapshot.json must be a JSON object");
    let stream_id = object
        .get("stream_id")
        .and_then(|v| v.as_str())
        .expect("kernel_snapshot.json missing stream_id")
        .to_string();
    let stream_version = object
        .get("stream_version")
        .and_then(|v| v.as_u64())
        .expect("kernel_snapshot.json missing stream_version");
    let head_hash = Hash256::from_hex(
        object
            .get("head_hash")
            .and_then(|v| v.as_str())
            .expect("kernel_snapshot.json missing head_hash"),
    )
    .expect("head_hash must be 32-byte hex");

    let snapshot_key = SigningKey::from_bytes(&SNAPSHOT_SEED);
    let provenance = sign_snapshot(
        &stream_id,
        stream_version,
        head_hash,
        &snapshot_key,
        ActorId::from_verified(SNAPSHOT_SIGNER),
        SNAPSHOT_KEY_VERSION,
    );
    object.insert(
        "provenance".into(),
        serde_json::to_value(&provenance).expect("serialize provenance"),
    );
    std::fs::write(
        &snapshot_path,
        serde_json::to_string_pretty(&snapshot).expect("serialize snapshot") + "\n",
    )
    .expect("write kernel_snapshot.json");

    let writer_key = SigningKey::from_bytes(&WRITER_SEED);
    let keyring = serde_json::json!({
        "keys": [
            {
                "signer": WRITER_SIGNER,
                "key_version": WRITER_KEY_VERSION,
                "public_key": agentrsi_crypto::public_key_hex(&writer_key),
            },
            {
                "signer": SNAPSHOT_SIGNER,
                "key_version": SNAPSHOT_KEY_VERSION,
                "public_key": agentrsi_crypto::public_key_hex(&snapshot_key),
            },
        ]
    });
    std::fs::write(
        evidence.join("kernel_keyring.json"),
        serde_json::to_string_pretty(&keyring).expect("serialize keyring") + "\n",
    )
    .expect("write kernel_keyring.json");
    println!(
        "{}",
        serde_json::json!({
            "stream_id": stream_id,
            "stream_version": stream_version,
            "head_hash": head_hash.to_hex(),
            "snapshot_signer": SNAPSHOT_SIGNER,
            "snapshot_key_version": SNAPSHOT_KEY_VERSION,
            "writer_signer": WRITER_SIGNER,
            "writer_key_version": WRITER_KEY_VERSION,
        })
    );
}
