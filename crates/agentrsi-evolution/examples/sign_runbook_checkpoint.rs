//! Deterministic runbook/drill checkpoint generator (ADR-011 §4).
//!
//! Reads `evidence/kernel_snapshot.json`, computes the checkpoint digest and
//! signs `CHECKPOINT_DOMAIN_V2 || checkpoint_id || 0x00 || digest` with a
//! fixed *test-only* Ed25519 drill key. Writes `evidence/checkpoint.json` and
//! the matching `evidence/checkpoint_keyring.json`.
//!
//! Run from `agentrsi-core/`: `cargo run -p agentrsi-evolution --example sign_runbook_checkpoint`.

use agentrsi_evolution::{checkpoint_digest, sign_checkpoint};
use agentrsi_types::{ActorId, Hash256};
use ed25519_dalek::SigningKey;

const CHECKPOINT_ID: &str = "runbook-drill-checkpoint";
const WITNESS: &str = "did:key:runbook-witness";
const KEY_VERSION: u32 = 1;
// Public, non-secret drill key seed. Never use for production witnesses.
const DRILL_KEY_SEED: [u8; 32] = [0x42; 32];

fn main() {
    let evidence = std::path::Path::new("evidence");
    let snapshot_text = std::fs::read_to_string(evidence.join("kernel_snapshot.json"))
        .expect("evidence/kernel_snapshot.json missing; run golden/generate_kernel_evidence.py");
    let snapshot: serde_json::Value =
        serde_json::from_str(&snapshot_text).expect("invalid kernel snapshot JSON");
    let stream_id = snapshot["stream_id"]
        .as_str()
        .expect("kernel_snapshot.json missing stream_id")
        .to_string();
    let stream_version = snapshot["stream_version"]
        .as_u64()
        .expect("kernel_snapshot.json missing stream_version");
    let head_hash = Hash256::from_hex(
        snapshot["head_hash"]
            .as_str()
            .expect("kernel_snapshot.json missing head_hash"),
    )
    .expect("kernel_snapshot.json head_hash is not 32-byte hex");

    let heads = vec![(stream_id, stream_version, head_hash)];
    let digest = checkpoint_digest(&heads).expect("checkpoint digest");
    let key = SigningKey::from_bytes(&DRILL_KEY_SEED);
    let signature = sign_checkpoint(
        CHECKPOINT_ID,
        digest,
        &key,
        ActorId::from_verified(WITNESS),
        KEY_VERSION,
    );
    let checkpoint = serde_json::json!({
        "checkpoint_id": CHECKPOINT_ID,
        "stream_heads": heads
            .iter()
            .map(|(id, version, hash)| serde_json::json!([id, version, hash.to_hex()]))
            .collect::<Vec<_>>(),
        "digest": digest.to_hex(),
        "witness_signatures": [signature],
    });
    let keyring = serde_json::json!({
        "keys": [{
            "signer": WITNESS,
            "key_version": KEY_VERSION,
            "public_key": agentrsi_crypto::public_key_hex(&key),
        }]
    });
    std::fs::write(
        evidence.join("checkpoint.json"),
        serde_json::to_string_pretty(&checkpoint).expect("serialize checkpoint") + "\n",
    )
    .expect("write checkpoint.json");
    std::fs::write(
        evidence.join("checkpoint_keyring.json"),
        serde_json::to_string_pretty(&keyring).expect("serialize keyring") + "\n",
    )
    .expect("write checkpoint_keyring.json");
    println!(
        "{}",
        serde_json::json!({
            "checkpoint_id": CHECKPOINT_ID,
            "digest": digest.to_hex(),
            "witness": WITNESS,
            "key_version": KEY_VERSION,
        })
    );
}
