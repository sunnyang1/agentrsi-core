//! Deterministic runbook transparency archive generator (ADR-013).
//!
//! Reads the witness-signed `evidence/checkpoint.json`, appends it to the
//! append-only archive log, signs the tree head with the fixed drill witness
//! key (public test seed, never for production) and writes
//! `evidence/transparency_archive.json`.
//!
//! Run from `agentrsi-core/`:
//! `cargo run -p agentrsi-transparency --example build_runbook_archive`

use agentrsi_transparency::{sign_tree_head, ArchiveDraft};
use agentrsi_types::{ActorId, EventSignature, Hash256};
use ed25519_dalek::SigningKey;

const LOG_ID: &str = "did:key:runbook-transparency-log";
const WITNESS: &str = "did:key:runbook-witness";
const KEY_VERSION: u32 = 1;
// Public, non-secret drill key seed. Never use for production witnesses.
const DRILL_KEY_SEED: [u8; 32] = [0x42; 32];

fn main() {
    let evidence = std::path::Path::new("evidence");
    let checkpoint_text = std::fs::read_to_string(evidence.join("checkpoint.json"))
        .expect("evidence/checkpoint.json missing; run sign_runbook_checkpoint first");
    let checkpoint: serde_json::Value =
        serde_json::from_str(&checkpoint_text).expect("invalid checkpoint JSON");
    let checkpoint_id = checkpoint["checkpoint_id"]
        .as_str()
        .expect("checkpoint.json missing checkpoint_id")
        .to_string();
    let stream_heads: Vec<(String, u64, Hash256)> =
        serde_json::from_value(checkpoint["stream_heads"].clone())
            .expect("checkpoint.json stream_heads malformed");
    let witness_signatures: Vec<EventSignature> =
        serde_json::from_value(checkpoint["witness_signatures"].clone())
            .expect("checkpoint.json witness_signatures malformed");

    let mut draft = ArchiveDraft::new(LOG_ID).expect("archive log id");
    draft
        .append(&checkpoint_id, stream_heads, witness_signatures)
        .expect("append checkpoint to archive");
    let root = draft.root().expect("archive merkle root");
    let tree_size = draft.entries().len() as u64;
    let key = SigningKey::from_bytes(&DRILL_KEY_SEED);
    let tree_head_signature = sign_tree_head(
        LOG_ID,
        tree_size,
        root,
        &key,
        ActorId::from_verified(WITNESS),
        KEY_VERSION,
    );
    let archive = draft
        .seal(vec![tree_head_signature])
        .expect("seal transparency archive");
    let text =
        serde_json::to_string_pretty(&archive).expect("serialize transparency archive") + "\n";
    std::fs::write(evidence.join("transparency_archive.json"), text)
        .expect("write transparency_archive.json");
    println!(
        "{}",
        serde_json::json!({
            "log_id": LOG_ID,
            "tree_size": archive.tree_head.tree_size,
            "root_hash": archive.tree_head.root_hash.to_hex(),
            "checkpoint_id": archive.entries[0].checkpoint_id,
            "entry_hash": archive.entries[0].entry_hash.to_hex(),
        })
    );
}
