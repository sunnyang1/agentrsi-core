//! P1.3 transparency archive regression tests (ADR-013):
//! append-only witness-signed checkpoint log with Merkle inclusion and
//! consistency proofs. Missing keys/quorum are `missing_evidence`; forged or
//! rewritten history is `fail`; unknown schema is `unsupported`.

use agentrsi_audit::Keyring;
use agentrsi_evolution::{checkpoint_digest, sign_checkpoint};
use agentrsi_transparency::{
    merkle_root, sign_tree_head, verify_archive_value, verify_archive_with_evidence, Archive,
    ArchiveDraft, ArchiveStatus,
};
use agentrsi_types::{ActorId, EventSignature, Hash256};
use ed25519_dalek::SigningKey;

const LOG_ID: &str = "did:key:conformance-transparency-log";
const WITNESS_A: &str = "did:key:conformance-witness-a";
const WITNESS_B: &str = "did:key:conformance-witness-b";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn keyring(witnesses: &[(&str, u8)]) -> Keyring {
    let mut ring = Keyring::new();
    for (signer, seed) in witnesses {
        ring.insert(*signer, 1, key(*seed).verifying_key());
    }
    ring
}

fn checkpoint_for(
    id: &str,
    seed: u8,
    witnesses: &[(&str, u8)],
) -> (Vec<(String, u64, Hash256)>, Hash256, Vec<EventSignature>) {
    let heads = vec![(
        format!("task:{id}"),
        seed as u64,
        Hash256::from_bytes([seed; 32]),
    )];
    let digest = checkpoint_digest(&heads).unwrap();
    let signatures = witnesses
        .iter()
        .map(|(signer, key_seed)| {
            sign_checkpoint(
                id,
                digest,
                &key(*key_seed),
                ActorId::from_verified(*signer),
                1,
            )
        })
        .collect();
    (heads, digest, signatures)
}

fn signed_archive(entries: &[(&str, u8)], witnesses: &[(&str, u8)]) -> Archive {
    let mut draft = ArchiveDraft::new(LOG_ID).unwrap();
    for (id, seed) in entries {
        let (heads, _, signatures) = checkpoint_for(id, *seed, witnesses);
        draft.append(id, heads, signatures).unwrap();
    }
    let root = draft.root().unwrap();
    let size = draft.entries().len() as u64;
    let head_sigs = witnesses
        .iter()
        .map(|(signer, key_seed)| {
            sign_tree_head(
                LOG_ID,
                size,
                root,
                &key(*key_seed),
                ActorId::from_verified(*signer),
                1,
            )
        })
        .collect();
    draft.seal(head_sigs).unwrap()
}

fn json_of(archive: &Archive) -> serde_json::Value {
    serde_json::to_value(archive).unwrap()
}

fn checkpoint_json(id: &str, seed: u8, witnesses: &[(&str, u8)]) -> serde_json::Value {
    let (heads, digest, signatures) = checkpoint_for(id, seed, witnesses);
    serde_json::json!({
        "checkpoint_id": id,
        "stream_heads": heads,
        "digest": digest,
        "witness_signatures": signatures,
    })
}

fn prior_head_json(size: u64, root: Hash256, witnesses: &[(&str, u8)]) -> serde_json::Value {
    let signatures: Vec<EventSignature> = witnesses
        .iter()
        .map(|(signer, key_seed)| {
            sign_tree_head(
                LOG_ID,
                size,
                root,
                &key(*key_seed),
                ActorId::from_verified(*signer),
                1,
            )
        })
        .collect();
    serde_json::json!({
        "log_id": LOG_ID,
        "tree_size": size,
        "root_hash": root,
        "witness_signatures": signatures,
    })
}

#[test]
fn ar_arch_01_signed_archive_verifies_with_inclusion_and_growth_proof() {
    let witnesses = [(WITNESS_A, 41u8), (WITNESS_B, 42u8)];
    let ring = keyring(&witnesses);
    let archive = signed_archive(&[("cp-1", 1), ("cp-2", 2), ("cp-3", 3)], &witnesses);
    // Full JSON round trip: the on-disk document is what gets verified.
    let value: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&archive).unwrap()).unwrap();

    let report = verify_archive_value(&value, &ring, 2);
    assert_eq!(report.status, ArchiveStatus::Pass, "{report:?}");
    assert_eq!(report.entries_verified, 3);
    assert_eq!(report.entry_witness_signatures_checked, 6);
    assert_eq!(report.entry_witness_signatures_verified, 6);
    assert_eq!(report.tree_head_witness_signatures_verified, 2);
    assert_eq!(report.tree_head_distinct_witnesses, 2);
    assert!(report.root_hash.is_some());
    assert!(report.first_divergence.is_none());

    // Inclusion of the middle checkpoint plus consistency with a signed head
    // over the first two entries.
    let checkpoint = checkpoint_json("cp-2", 2, &witnesses);
    let old_root = merkle_root(&archive.entry_hashes()[..2]).unwrap();
    let prior = prior_head_json(2, old_root, &witnesses);
    let report = verify_archive_with_evidence(&value, Some(&checkpoint), Some(&prior), &ring, 2);
    assert_eq!(report.status, ArchiveStatus::Pass, "{report:?}");
    let inclusion = report.checkpoint_inclusion.as_ref().unwrap();
    assert!(inclusion.included && inclusion.verified);
    assert_eq!(inclusion.entry_index, 1);
    assert_eq!(inclusion.tree_size, 3);
    assert_eq!(inclusion.root_hash, archive.tree_head.root_hash);
    assert!(!inclusion.proof.is_empty());
    let consistency = report.consistency.as_ref().unwrap();
    assert!(consistency.verified);
    assert_eq!(consistency.prior_tree_size, 2);
    assert_eq!(consistency.current_tree_size, 3);
    assert_eq!(consistency.prior_witness_signatures_verified, 2);
    assert!(!consistency.proof.is_empty());
    // The emitted JSON exposes the evidence without null noise.
    let output = serde_json::to_value(&report).unwrap();
    assert_eq!(output["status"], "pass");
    assert!(output.get("first_divergence").is_none());
    assert_eq!(output["checkpoint_inclusion"]["included"], true);
    assert_eq!(output["consistency"]["verified"], true);
}

#[test]
fn ar_arch_02_missing_evidence_is_distinct_from_tampering() {
    let witnesses = [(WITNESS_A, 41u8), (WITNESS_B, 42u8)];
    let archive = signed_archive(&[("cp-1", 1), ("cp-2", 2)], &witnesses);
    let value = json_of(&archive);

    // Only one witness key registered: strict missing_evidence, never pass.
    let partial = keyring(&[(WITNESS_A, 41u8)]);
    let report = verify_archive_value(&value, &partial, 1);
    assert_eq!(report.status, ArchiveStatus::MissingEvidence);
    assert_eq!(
        report.first_divergence.as_ref().unwrap()["error_code"],
        "missing_public_key"
    );

    // Quorum required exceeds verified distinct witnesses.
    let full = keyring(&witnesses);
    let report = verify_archive_value(&value, &full, 3);
    assert_eq!(report.status, ArchiveStatus::MissingEvidence);
    assert_eq!(
        report.first_divergence.as_ref().unwrap()["error_code"],
        "insufficient_entry_witnesses"
    );

    // Forged tree head signature is fail, not missing.
    let mut forged = value.clone();
    forged["tree_head"]["witness_signatures"][0]["signature_hex"] =
        serde_json::json!("00".repeat(64));
    let report = verify_archive_value(&forged, &full, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.as_ref().unwrap()["error_code"],
        "tree_head_signature_invalid"
    );

    // Rewritten previous-entry link is fail at the entry chain.
    let mut rewritten = value.clone();
    rewritten["entries"][1]["prev_entry_hash"] = serde_json::json!("22".repeat(32));
    let report = verify_archive_value(&rewritten, &full, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.as_ref().unwrap()["error_code"],
        "entry_prev_hash_mismatch"
    );

    // Unknown archive schema is unsupported.
    let mut future = value.clone();
    future["schema"] = serde_json::json!("agentrsi.transparency-archive.v2");
    let report = verify_archive_value(&future, &full, 1);
    assert_eq!(report.status, ArchiveStatus::Unsupported);
    assert_eq!(
        report.first_divergence.as_ref().unwrap()["error_code"],
        "unsupported_archive_schema"
    );
}

#[test]
fn ar_arch_03_rollback_and_equivocation_are_rejected() {
    let witnesses = [(WITNESS_A, 41u8), (WITNESS_B, 42u8)];
    let ring = keyring(&witnesses);
    let archive = signed_archive(&[("cp-1", 1), ("cp-2", 2)], &witnesses);
    let value = json_of(&archive);

    // A validly signed prior head that claims a larger tree than the archive.
    let rollback = prior_head_json(3, archive.tree_head.root_hash, &witnesses);
    let report = verify_archive_with_evidence(&value, None, Some(&rollback), &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.as_ref().unwrap()["error_code"],
        "tree_head_rollback"
    );

    // A validly signed prior head for the same size but a different root.
    let equivocation = prior_head_json(2, Hash256::from_bytes([9; 32]), &witnesses);
    let report = verify_archive_with_evidence(&value, None, Some(&equivocation), &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.as_ref().unwrap()["error_code"],
        "tree_head_equivocation"
    );

    // A prior head for size 1 with a root that does not commit to entry 0.
    let forged_root = Hash256::from_bytes([8; 32]);
    let forged = prior_head_json(1, forged_root, &witnesses);
    let report = verify_archive_with_evidence(&value, None, Some(&forged), &ring, 1);
    assert_eq!(report.status, ArchiveStatus::Fail);
    assert_eq!(
        report.first_divergence.as_ref().unwrap()["error_code"],
        "consistency_invalid"
    );

    // Unsigned prior head leaves the consistency claim unauthenticated.
    let genuine_root = merkle_root(&archive.entry_hashes()[..1]).unwrap();
    let unsigned = serde_json::json!({
        "log_id": LOG_ID,
        "tree_size": 1,
        "root_hash": genuine_root,
        "witness_signatures": [],
    });
    let report = verify_archive_with_evidence(&value, None, Some(&unsigned), &ring, 1);
    assert_eq!(report.status, ArchiveStatus::MissingEvidence);
    assert_eq!(
        report.first_divergence.as_ref().unwrap()["error_code"],
        "missing_prior_tree_head_witnesses"
    );
    assert!(report.consistency.as_ref().unwrap().verified);
}
