//! P1.1 CLI signed-evidence regression tests (ADR-011 §11):
//! full mode verifies signed events and signed snapshot provenance; snapshot
//! metadata (stream_id/stream_version) is bound even in explicit hash_only;
//! missing/forged/wrong-signer/wrong-head snapshots fail closed.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use agentrsi_evolution::sign_snapshot;
use agentrsi_types::{ActorId, Hash256};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn tmp_file(tag: &str, content: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "agentrsi-cli-p1-{tag}-{}-{}.json",
        std::process::id(),
        n
    ));
    std::fs::write(&path, content).unwrap();
    path
}

fn run(args: &[&str], stdin: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentrsi"));
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn evidence_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("evidence")
        .join(name)
}

fn evidence_snapshot() -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(evidence_path("kernel_snapshot.json")).unwrap())
        .unwrap()
}

/// Test-only snapshot signer matching evidence/kernel_keyring.json.
fn snapshot_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x58; 32])
}

fn provenance(
    stream_id: &str,
    stream_version: u64,
    head: &str,
    signer: &str,
    key_version: u32,
) -> serde_json::Value {
    let sig = sign_snapshot(
        stream_id,
        stream_version,
        Hash256::from_hex(head).unwrap(),
        &snapshot_key(),
        ActorId::from_verified(signer),
        key_version,
    );
    serde_json::to_value(sig).unwrap()
}

#[test]
fn cli_full_mode_verifies_signed_stream_and_snapshot() {
    let stream_jsonl = std::fs::read_to_string(evidence_path("kernel_stream_v2.jsonl")).unwrap();
    let keyring = evidence_path("kernel_keyring.json");
    let policy = evidence_path("kernel_policy.json");

    let out = run(
        &[
            "audit",
            "verify",
            "--store",
            evidence_path("kernel_stream_v2.jsonl").to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "{} {}",
        stdout(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = stdout(&out);
    assert!(text.contains("\"status\":\"pass\""), "{text}");
    assert!(text.contains("\"mode\":\"full\""), "{text}");
    assert!(text.contains("\"unsigned\":0"), "{text}");
    assert!(text.contains("\"verified\":5"), "{text}");

    // Full mode without the keyring is missing evidence, never pass.
    let out = run(
        &[
            "audit",
            "verify",
            "--store",
            evidence_path("kernel_stream_v2.jsonl").to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    let text = stdout(&out);
    assert!(text.contains("\"status\":\"missing_evidence\""), "{text}");
    assert!(!text.contains("\"status\":\"pass\""), "{text}");

    let snapshot = evidence_path("kernel_snapshot.json");
    let out = run(
        &[
            "audit",
            "diff",
            "--stream",
            "task:runbook-v2",
            "--snapshot",
            snapshot.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
        ],
        Some(&stream_jsonl),
    );
    assert!(
        out.status.success(),
        "{} {}",
        stdout(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = stdout(&out);
    assert!(text.contains("\"consistent\":true"), "{text}");
    assert!(text.contains("\"snapshot_authentic\":true"), "{text}");
    assert!(
        text.contains("\"snapshot_provenance\":\"verified\""),
        "{text}"
    );

    // Full diff without keyring rejects the signed snapshot provenance.
    let out = run(
        &[
            "audit",
            "diff",
            "--stream",
            "task:runbook-v2",
            "--snapshot",
            snapshot.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
        ],
        Some(&stream_jsonl),
    );
    assert!(!out.status.success());
    let text = stdout(&out);
    assert!(text.contains("\"consistent\":false"), "{text}");
    assert!(
        text.contains("\"snapshot_provenance\":\"missing_key\""),
        "{text}"
    );
    assert!(
        text.contains("missing_public_key:did:key:runbook-writer@v1"),
        "{text}"
    );
}

#[test]
fn cli_diff_rejects_unsigned_forged_and_mismatched_snapshots() {
    let stream_jsonl = std::fs::read_to_string(evidence_path("kernel_stream_v2.jsonl")).unwrap();
    let keyring = evidence_path("kernel_keyring.json");
    let policy = evidence_path("kernel_policy.json");
    let base_snapshot = evidence_snapshot();
    let head = base_snapshot["head_hash"].as_str().unwrap().to_string();
    let stream = "task:runbook-v2";

    let diff = |snapshot_file: &PathBuf, mode: &str| -> Output {
        run(
            &[
                "audit",
                "diff",
                "--stream",
                stream,
                "--snapshot",
                snapshot_file.to_str().unwrap(),
                "--policy",
                policy.to_str().unwrap(),
                "--keyring",
                keyring.to_str().unwrap(),
                "--mode",
                mode,
            ],
            Some(&stream_jsonl),
        )
    };

    // 1. Unsigned snapshot in full mode.
    let mut unsigned = base_snapshot.clone();
    unsigned.as_object_mut().unwrap().remove("provenance");
    let file = tmp_file("unsigned", &unsigned.to_string());
    let out = diff(&file, "full");
    assert!(!out.status.success());
    let text = stdout(&out);
    assert!(text.contains("\"consistent\":false"), "{text}");
    assert!(text.contains("snapshot_unsigned"), "{text}");
    assert!(text.contains("\"snapshot_authentic\":false"), "{text}");

    // 2. Properly signed snapshot that names a different stream.
    let other_stream = serde_json::json!({
        "stream_id": "task:other",
        "stream_version": 5,
        "head_hash": head,
        "provenance": provenance("task:other", 5, &head, "did:key:runbook-snapshot", 1),
    });
    let file = tmp_file("other-stream", &other_stream.to_string());
    let out = diff(&file, "full");
    assert!(!out.status.success());
    let text = stdout(&out);
    assert!(text.contains("snapshot_stream_mismatch"), "{text}");
    assert!(text.contains("\"consistent\":false"), "{text}");

    // 3. Properly signed snapshot whose version differs from the replay.
    let wrong_version = serde_json::json!({
        "stream_id": stream,
        "stream_version": 4,
        "head_hash": head,
        "provenance": provenance(stream, 4, &head, "did:key:runbook-snapshot", 1),
    });
    let file = tmp_file("wrong-version", &wrong_version.to_string());
    let out = diff(&file, "full");
    assert!(!out.status.success());
    assert!(stdout(&out).contains("snapshot_version_mismatch"));

    // 4. Forged signature bytes.
    let mut forged = base_snapshot.clone();
    forged["provenance"]["signature_hex"] = serde_json::json!("00".repeat(64));
    let file = tmp_file("forged", &forged.to_string());
    let out = diff(&file, "full");
    assert!(!out.status.success());
    let text = stdout(&out);
    assert!(text.contains("snapshot_signature_invalid"), "{text}");

    // 5. Signature by a key version not present in the keyring.
    let unknown_signer = serde_json::json!({
        "stream_id": stream,
        "stream_version": 5,
        "head_hash": head,
        "provenance": provenance(stream, 5, &head, "did:key:runbook-snapshot", 9),
    });
    let file = tmp_file("unknown-key", &unknown_signer.to_string());
    let out = diff(&file, "full");
    assert!(!out.status.success());
    assert!(stdout(&out).contains("snapshot_key_missing"));

    // 6. Authentic snapshot for this stream/version whose head is different.
    let other_head = Hash256::from_bytes([0xAB; 32]).to_hex();
    let wrong_head = serde_json::json!({
        "stream_id": stream,
        "stream_version": 5,
        "head_hash": other_head,
        "provenance": provenance(stream, 5, &other_head, "did:key:runbook-snapshot", 1),
    });
    let file = tmp_file("wrong-head", &wrong_head.to_string());
    let out = diff(&file, "full");
    assert!(!out.status.success());
    let text = stdout(&out);
    assert!(text.contains("head_mismatch"), "{text}");
    assert!(text.contains("\"consistent\":false"), "{text}");

    // 7. Full mode requires metadata fields even if provenance is present.
    let missing_metadata = serde_json::json!({
        "head_hash": head,
        "provenance": provenance(stream, 5, &head, "did:key:runbook-snapshot", 1),
    });
    let file = tmp_file("no-metadata", &missing_metadata.to_string());
    let out = diff(&file, "full");
    assert!(!out.status.success());
    assert!(stdout(&out).contains("snapshot_metadata_missing"));

    // 8. Explicit hash_only skips provenance verification but still rejects
    //    a present metadata mismatch (never silently accepts wrong stream).
    let mut mismatched = wrong_version.clone();
    mismatched.as_object_mut().unwrap().remove("provenance");
    let file = tmp_file("hash-only-version", &mismatched.to_string());
    let out = diff(&file, "hash_only");
    assert!(!out.status.success());
    assert!(stdout(&out).contains("snapshot_version_mismatch"));

    // 9. Legacy hash_only snapshot without metadata still works as explicit
    //    legacy behavior (same fixture shape as the P0 test).
    let legacy = serde_json::json!({ "head_hash": head });
    let file = tmp_file("legacy-hash-only", &legacy.to_string());
    let out = diff(&file, "hash_only");
    assert!(out.status.success(), "{}", stdout(&out));
    let text = stdout(&out);
    assert!(text.contains("\"consistent\":true"), "{text}");
    assert!(
        text.contains("\"snapshot_provenance\":\"absent_hash_only\""),
        "{text}"
    );
}
