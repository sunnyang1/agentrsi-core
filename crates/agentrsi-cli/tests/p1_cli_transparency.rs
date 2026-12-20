//! P1.3 CLI transparency archive regression tests (ADR-013):
//! `audit verify-archive` verifies the append-only checkpoint log, witness
//! quorum, optional Merkle inclusion and optional append-only consistency;
//! missing evidence and tampering both exit non-zero and never print `pass`.

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use agentrsi_evolution::{checkpoint_digest, sign_checkpoint};
use agentrsi_transparency::{merkle_root, sign_tree_head, ArchiveDraft};
use agentrsi_types::{ActorId, EventSignature, Hash256};
use ed25519_dalek::SigningKey;

static SEQ: AtomicU64 = AtomicU64::new(0);

const LOG_ID: &str = "did:key:cli-transparency-log";
const WITNESS_A: &str = "did:key:cli-witness-a";
const WITNESS_B: &str = "did:key:cli-witness-b";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn tmp_file(tag: &str, content: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "agentrsi-cli-transparency-{tag}-{}-{}.json",
        std::process::id(),
        n
    ));
    std::fs::write(&path, content).unwrap();
    path
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agentrsi"))
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

fn keyring_json(witnesses: &[(&str, u8)]) -> String {
    let keys: Vec<serde_json::Value> = witnesses
        .iter()
        .map(|(signer, seed)| {
            serde_json::json!({
                "signer": signer,
                "key_version": 1,
                "public_key": agentrsi_crypto::public_key_hex(&key(*seed)),
            })
        })
        .collect();
    serde_json::json!({ "keys": keys }).to_string()
}

struct Fixture {
    archive: serde_json::Value,
    witnesses: Vec<(&'static str, u8)>,
}

fn fixture() -> Fixture {
    let witnesses = vec![(WITNESS_A, 61u8), (WITNESS_B, 62u8)];
    let mut draft = ArchiveDraft::new(LOG_ID).unwrap();
    for (id, seed) in [("cp-1", 1u8), ("cp-2", 2u8), ("cp-3", 3u8)] {
        let heads = vec![(
            format!("task:{id}"),
            seed as u64,
            Hash256::from_bytes([seed; 32]),
        )];
        let digest = checkpoint_digest(&heads).unwrap();
        let sigs: Vec<EventSignature> = witnesses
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
        draft.append(id, heads, sigs).unwrap();
    }
    let root = draft.root().unwrap();
    let size = draft.entries().len() as u64;
    let head_sigs: Vec<EventSignature> = witnesses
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
    let archive = draft.seal(head_sigs).unwrap();
    Fixture {
        archive: serde_json::to_value(&archive).unwrap(),
        witnesses,
    }
}

fn checkpoint_json(id: &str, seed: u8, witnesses: &[(&str, u8)]) -> serde_json::Value {
    let heads = vec![(
        format!("task:{id}"),
        seed as u64,
        Hash256::from_bytes([seed; 32]),
    )];
    let digest = checkpoint_digest(&heads).unwrap();
    let sigs: Vec<EventSignature> = witnesses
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
    serde_json::json!({
        "checkpoint_id": id,
        "stream_heads": heads,
        "digest": digest,
        "witness_signatures": sigs,
    })
}

fn prior_head_json(size: u64, root: Hash256, witnesses: &[(&str, u8)]) -> serde_json::Value {
    let sigs: Vec<EventSignature> = witnesses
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
        "witness_signatures": sigs,
    })
}

#[test]
fn cli_verify_archive_passes_with_inclusion_and_consistency() {
    let fx = fixture();
    let archive_path = tmp_file("archive", &fx.archive.to_string());
    let keyring_path = tmp_file("keyring", &keyring_json(&fx.witnesses));
    let checkpoint_path = tmp_file(
        "checkpoint",
        &checkpoint_json("cp-2", 2, &fx.witnesses).to_string(),
    );
    let prior_path = tmp_file(
        "prior",
        &prior_head_json(
            2,
            merkle_root(&[
                Hash256::from_hex(fx.archive["entries"][0]["entry_hash"].as_str().unwrap())
                    .unwrap(),
                Hash256::from_hex(fx.archive["entries"][1]["entry_hash"].as_str().unwrap())
                    .unwrap(),
            ])
            .unwrap(),
            &fx.witnesses,
        )
        .to_string(),
    );

    let output = run(&[
        "audit",
        "verify-archive",
        "--archive",
        archive_path.to_str().unwrap(),
        "--keyring",
        keyring_path.to_str().unwrap(),
        "--min-witnesses",
        "2",
        "--checkpoint",
        checkpoint_path.to_str().unwrap(),
        "--prior-tree-head",
        prior_path.to_str().unwrap(),
    ]);
    let out = stdout(&output);
    assert!(
        output.status.success(),
        "stdout={out} stderr={}",
        stderr(&output)
    );
    let report: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(report["status"], "pass");
    assert_eq!(report["entries_verified"], 3);
    assert_eq!(report["entry_witness_signatures_verified"], 6);
    assert_eq!(report["tree_head_distinct_witnesses"], 2);
    assert_eq!(report["min_witnesses"], 2);
    assert!(report.get("first_divergence").is_none());
    assert_eq!(report["checkpoint_inclusion"]["included"], true);
    assert_eq!(report["checkpoint_inclusion"]["verified"], true);
    assert_eq!(report["checkpoint_inclusion"]["entry_index"], 1);
    assert_eq!(report["checkpoint_inclusion"]["tree_size"], 3);
    assert!(report["checkpoint_inclusion"]["proof"]
        .as_array()
        .is_some_and(|p| !p.is_empty()));
    assert_eq!(report["consistency"]["verified"], true);
    assert_eq!(report["consistency"]["prior_tree_size"], 2);
    assert_eq!(report["consistency"]["current_tree_size"], 3);
    assert_eq!(
        report["consistency"]["prior_witness_signatures_verified"],
        2
    );
    assert!(report["consistency"]["proof"]
        .as_array()
        .is_some_and(|p| !p.is_empty()));
}

#[test]
fn cli_verify_archive_fails_closed_without_keyring_or_quorum() {
    let fx = fixture();
    let archive_path = tmp_file("archive", &fx.archive.to_string());

    // No keyring: unverifiable witness signatures are missing_evidence.
    let output = run(&[
        "audit",
        "verify-archive",
        "--archive",
        archive_path.to_str().unwrap(),
    ]);
    let out = stdout(&output);
    assert!(!output.status.success());
    assert!(!out.contains("\"status\":\"pass\""));
    let report: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(report["status"], "missing_evidence");
    assert_eq!(report["entry_witness_signatures_verified"], 0);
    assert_eq!(
        report["first_divergence"]["error_code"],
        "missing_public_key"
    );

    // Partial keyring (one of two witnesses) is still missing_evidence, never pass.
    let partial = tmp_file("partial", &keyring_json(&[(WITNESS_A, 61u8)]));
    let output = run(&[
        "audit",
        "verify-archive",
        "--archive",
        archive_path.to_str().unwrap(),
        "--keyring",
        partial.to_str().unwrap(),
    ]);
    let out = stdout(&output);
    assert!(!output.status.success());
    assert!(!out.contains("\"status\":\"pass\""));
    let report: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(report["status"], "missing_evidence");
    assert_eq!(
        report["first_divergence"]["error_code"],
        "missing_public_key"
    );

    // Quorum above the number of distinct witnesses is missing_evidence.
    let keyring_path = tmp_file("keyring", &keyring_json(&fx.witnesses));
    let output = run(&[
        "audit",
        "verify-archive",
        "--archive",
        archive_path.to_str().unwrap(),
        "--keyring",
        keyring_path.to_str().unwrap(),
        "--min-witnesses",
        "3",
    ]);
    let out = stdout(&output);
    assert!(!output.status.success());
    let report: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(report["status"], "missing_evidence");
    assert_eq!(
        report["first_divergence"]["error_code"],
        "insufficient_entry_witnesses"
    );
}

#[test]
fn cli_verify_archive_rejects_tampering_bad_evidence_and_bad_input() {
    let fx = fixture();
    let archive_path = tmp_file("archive", &fx.archive.to_string());
    let keyring_path = tmp_file("keyring", &keyring_json(&fx.witnesses));
    let a = archive_path.to_str().unwrap();
    let k = keyring_path.to_str().unwrap();

    // Tampered tree head root.
    let mut tampered = fx.archive.clone();
    tampered["tree_head"]["root_hash"] = serde_json::json!("11".repeat(32));
    let tampered_path = tmp_file("tampered-root", &tampered.to_string());
    let output = run(&[
        "audit",
        "verify-archive",
        "--archive",
        tampered_path.to_str().unwrap(),
        "--keyring",
        k,
    ]);
    let report: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert!(!output.status.success());
    assert_eq!(report["status"], "fail");
    assert_eq!(
        report["first_divergence"]["error_code"],
        "tree_head_root_mismatch"
    );

    // Forged tree head witness signature.
    let mut forged = fx.archive.clone();
    forged["tree_head"]["witness_signatures"][0]["signature_hex"] =
        serde_json::json!("00".repeat(64));
    let forged_path = tmp_file("forged-head", &forged.to_string());
    let output = run(&[
        "audit",
        "verify-archive",
        "--archive",
        forged_path.to_str().unwrap(),
        "--keyring",
        k,
    ]);
    let report: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert!(!output.status.success());
    assert_eq!(report["status"], "fail");
    assert_eq!(
        report["first_divergence"]["error_code"],
        "tree_head_signature_invalid"
    );

    // Checkpoint that is not present in the archive.
    let unknown_checkpoint = tmp_file(
        "unknown-checkpoint",
        &checkpoint_json("cp-unknown", 9, &fx.witnesses).to_string(),
    );
    let output = run(&[
        "audit",
        "verify-archive",
        "--archive",
        a,
        "--keyring",
        k,
        "--checkpoint",
        unknown_checkpoint.to_str().unwrap(),
    ]);
    let report: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert!(!output.status.success());
    assert_eq!(report["status"], "fail");
    assert_eq!(
        report["first_divergence"]["error_code"],
        "checkpoint_not_in_archive"
    );

    // Prior tree head claiming more entries than the archive (rollback).
    let rollback = tmp_file(
        "rollback",
        &prior_head_json(4, Hash256::from_bytes([4; 32]), &fx.witnesses).to_string(),
    );
    let output = run(&[
        "audit",
        "verify-archive",
        "--archive",
        a,
        "--keyring",
        k,
        "--prior-tree-head",
        rollback.to_str().unwrap(),
    ]);
    let report: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert!(!output.status.success());
    assert_eq!(report["status"], "fail");
    assert_eq!(
        report["first_divergence"]["error_code"],
        "tree_head_rollback"
    );

    // Prior tree head of the same size with a different root (equivocation).
    let equivocation = tmp_file(
        "equivocation",
        &prior_head_json(3, Hash256::from_bytes([5; 32]), &fx.witnesses).to_string(),
    );
    let output = run(&[
        "audit",
        "verify-archive",
        "--archive",
        a,
        "--keyring",
        k,
        "--prior-tree-head",
        equivocation.to_str().unwrap(),
    ]);
    let report: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert!(!output.status.success());
    assert_eq!(report["status"], "fail");
    assert_eq!(
        report["first_divergence"]["error_code"],
        "tree_head_equivocation"
    );

    // Unknown archive schema is unsupported (not pass, not silently accepted).
    let mut future = fx.archive.clone();
    future["schema"] = serde_json::json!("agentrsi.transparency-archive.v2");
    let future_path = tmp_file("future", &future.to_string());
    let output = run(&[
        "audit",
        "verify-archive",
        "--archive",
        future_path.to_str().unwrap(),
        "--keyring",
        k,
    ]);
    let report: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert!(!output.status.success());
    assert_eq!(report["status"], "unsupported");
    assert_eq!(
        report["first_divergence"]["error_code"],
        "unsupported_archive_schema"
    );

    // Missing --archive and malformed archive JSON exit non-zero without pass output.
    let output = run(&["audit", "verify-archive"]);
    assert!(!output.status.success());
    assert!(stdout(&output).trim().is_empty());
    let malformed = tmp_file("malformed", "{broken");
    let output = run(&[
        "audit",
        "verify-archive",
        "--archive",
        malformed.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(!stdout(&output).contains("\"status\":\"pass\""));
}
