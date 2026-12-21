//! P0.4 tenant audit identity regression tests.
//! Two tenants may reuse the same stream id, version and even event id; every
//! addressing surface must keep them separate and fail closed on ambiguity.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use agentrsi_crypto::{event_hash_v2, generate_signing_key, public_key_hex, sign_event_hash_for};
use agentrsi_evolution::{
    checkpoint_digest, checkpoint_digest_v3, sign_checkpoint, sign_checkpoint_v3, sign_snapshot_v3,
    CheckpointHeadV3,
};
use agentrsi_transparency::{sign_tree_head_v3, ArchiveDraftV3};
use agentrsi_types::*;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn tmp_file(tag: &str, content: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "agentrsi-p04-{}-{}-{}.json",
        tag,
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

fn keyring_file(key: &ed25519_dalek::SigningKey, signer: &str, version: u32) -> PathBuf {
    let json = serde_json::json!({
        "keys": [{
            "signer": signer,
            "key_version": version,
            "public_key": public_key_hex(key),
        }]
    });
    tmp_file("keyring", &json.to_string())
}

fn event(
    tenant: &str,
    stream: &str,
    version: u64,
    event_id: &str,
    objective: &str,
    key: Option<&ed25519_dalek::SigningKey>,
) -> EventEnvelope {
    let content = EventContent {
        schema_version: SchemaVersion::V2,
        stream_id: StreamId::from_verified(stream),
        stream_version: StreamVersion(version),
        event_id: EventId::from_verified(event_id),
        event_type: "task.created".into(),
        actor: ActorId::from_verified("planner"),
        tenant: TenantId::from_verified(tenant),
        recorded_at: "2030-01-01T00:00:00Z".into(),
        correlation_id: CorrelationId::from_verified("corr-1"),
        causation_id: None,
        command_id: CommandId::from_verified(format!("cmd-{tenant}")),
        policy_ref: None,
        previous_event_id: None,
        previous_hash: None,
        payload: EventPayload::TaskCreated(TaskCreatedV1 {
            objective: objective.into(),
            required_capabilities: vec![],
            parent_task_id: None,
            priority: 0,
            scope: "public".into(),
            tenant: None,
            input_ref: None,
            db_ref: None,
        }),
    };
    let hash = event_hash_v2(&content).unwrap();
    let signatures = match key {
        Some(key) => vec![sign_event_hash_for(
            key,
            ActorId::from_verified("did:key:signer"),
            1,
            hash,
        )],
        None => vec![],
    };
    EventEnvelope {
        content,
        hash,
        signatures,
    }
}

fn jsonl(events: &[&EventEnvelope]) -> String {
    events
        .iter()
        .map(|event| serde_json::to_string(event).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn cli_audit_identity_is_tenant_scoped_and_ambiguous_queries_fail_closed() {
    // Deliberately reuse the exact same stream id, version and event id
    // across two tenants, as observed in the P0.4 audit finding.
    let tenant_a = event("tenant-a", "task:shared", 1, "evt-shared-1", "a", None);
    let tenant_b = event("tenant-b", "task:shared", 1, "evt-shared-1", "b", None);
    assert_eq!(tenant_a.content.event_id, tenant_b.content.event_id);
    assert_ne!(tenant_a.hash, tenant_b.hash);
    let both = jsonl(&[&tenant_a, &tenant_b]);
    let store = tmp_file("store", &both);

    // audit verify keeps both tenant groups independent and reports tenants.
    let out = run(
        &[
            "audit",
            "verify",
            "--store",
            store.to_str().unwrap(),
            "--mode",
            "hash_only",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "{} {}",
        stdout(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let reports: Vec<serde_json::Value> = stdout(&out)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0]["tenant"], "tenant-a");
    assert_eq!(reports[0]["stream_id"], "task:shared");
    assert_eq!(reports[0]["status"], "pass");
    assert_eq!(reports[1]["tenant"], "tenant-b");
    assert_eq!(reports[1]["stream_id"], "task:shared");
    assert_eq!(reports[1]["status"], "pass");

    // Explicit tenant selection is isolated.
    let out = run(
        &[
            "audit",
            "verify",
            "--store",
            store.to_str().unwrap(),
            "--mode",
            "hash_only",
            "--tenant",
            "tenant-a",
        ],
        None,
    );
    assert!(out.status.success(), "{}", stdout(&out));
    let reports: Vec<serde_json::Value> = stdout(&out)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["tenant"], "tenant-a");

    // Unqualified explain on a colliding event id must return neither event.
    let out = run(
        &["audit", "explain", "--event", "evt-shared-1"],
        Some(&both),
    );
    assert!(!out.status.success());
    assert!(stdout(&out).trim().is_empty(), "{}", stdout(&out));
    assert!(String::from_utf8_lossy(&out.stderr).contains("ambiguous"));

    // Qualified explain selects exactly one tenant.
    let out = run(
        &[
            "audit",
            "explain",
            "--event",
            "evt-shared-1",
            "--tenant",
            "tenant-b",
        ],
        Some(&both),
    );
    assert!(out.status.success(), "{}", stdout(&out));
    let explained: serde_json::Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(explained["content"]["tenant"], "tenant-b");

    // Unqualified replay/diff-style stream selection is ambiguous and fails.
    let out = run(
        &[
            "audit",
            "replay",
            "--stream",
            "task:shared",
            "--mode",
            "hash_only",
        ],
        Some(&both),
    );
    assert!(!out.status.success());
    assert!(!stdout(&out).contains("\"status\":\"pass\""));

    let out = run(
        &[
            "audit",
            "replay",
            "--stream",
            "task:shared",
            "--tenant",
            "tenant-a",
            "--mode",
            "hash_only",
        ],
        Some(&both),
    );
    assert!(out.status.success(), "{}", stdout(&out));
    assert!(stdout(&out).contains("\"tenant\":\"tenant-a\""));

    // export-proof never mixes another tenant's event hashes.
    let out = run(
        &[
            "audit",
            "export-proof",
            "--stream",
            "task:shared",
            "--tenant",
            "tenant-a",
        ],
        Some(&both),
    );
    assert!(out.status.success(), "{}", stdout(&out));
    let proof: serde_json::Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(proof["tenant"], "tenant-a");
    assert_eq!(
        proof["event_hashes"],
        serde_json::json!([tenant_a.hash.to_hex()])
    );
    assert!(!stdout(&out).contains(&tenant_b.hash.to_hex()));

    let out = run(
        &[
            "audit",
            "export-proof",
            "--stream",
            "task:shared",
            "--tenant",
            "tenant-b",
        ],
        Some(&both),
    );
    assert!(out.status.success(), "{}", stdout(&out));
    let proof: serde_json::Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(
        proof["event_hashes"],
        serde_json::json!([tenant_b.hash.to_hex()])
    );
    assert!(!stdout(&out).contains(&tenant_a.hash.to_hex()));

    let out = run(
        &["audit", "export-proof", "--stream", "task:shared"],
        Some(&both),
    );
    assert!(!out.status.success());
    assert!(stdout(&out).trim().is_empty());
}

#[test]
fn cli_snapshot_provenance_uses_tenant_bound_v3_domain() {
    let key = generate_signing_key();
    let ring = tmp_file(
        "snapshot-keyring",
        &serde_json::json!({
            "keys": [
                {"signer": "did:key:runbook-snapshot", "key_version": 1, "public_key": public_key_hex(&key)},
                {"signer": "did:key:signer", "key_version": 1, "public_key": public_key_hex(&key)},
            ]
        })
        .to_string(),
    );
    let stream = "task:shared";
    let signed = event("tenant-a", stream, 1, "evt-a-1", "a", Some(&key));
    let input = jsonl(&[&signed]);
    let snapshot = |tenant: &str| {
        let provenance = sign_snapshot_v3(
            tenant,
            stream,
            1,
            signed.hash,
            &key,
            ActorId::from_verified("did:key:runbook-snapshot"),
            1,
        );
        serde_json::json!({
            "tenant": tenant,
            "stream_id": stream,
            "stream_version": 1,
            "head_hash": signed.hash.to_hex(),
            "provenance": provenance,
        })
        .to_string()
    };
    let good = tmp_file("snapshot-good", &snapshot("tenant-a"));
    let out = run(
        &[
            "audit",
            "diff",
            "--stream",
            stream,
            "--tenant",
            "tenant-a",
            "--snapshot",
            good.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
        ],
        Some(&input),
    );
    assert!(
        out.status.success(),
        "{} {}",
        stdout(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout(&out).contains("\"consistent\":true"));
    assert!(stdout(&out).contains("\"snapshot_provenance\":\"verified\""));
    assert!(stdout(&out).contains("\"tenant\":\"tenant-a\""));

    // A snapshot declaring another tenant is rejected even if its signature
    // is a valid V3 signature for that other tenant.
    let wrong = tmp_file("snapshot-wrong", &snapshot("tenant-b"));
    let out = run(
        &[
            "audit",
            "diff",
            "--stream",
            stream,
            "--tenant",
            "tenant-a",
            "--snapshot",
            wrong.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
        ],
        Some(&input),
    );
    assert!(!out.status.success());
    assert!(!stdout(&out).contains("\"consistent\":true"));
    assert!(stdout(&out).contains("snapshot_tenant_mismatch"));
}

#[test]
fn cli_v3_checkpoint_and_archive_are_tenant_bound_and_order_independent() {
    let key = generate_signing_key();
    let ring = keyring_file(&key, "did:key:witness", 1);
    let heads = vec![
        CheckpointHeadV3 {
            tenant: "tenant-a".into(),
            stream_id: "task:shared".into(),
            stream_version: 1,
            head_hash: Hash256::from_bytes([1; 32]),
        },
        CheckpointHeadV3 {
            tenant: "tenant-b".into(),
            stream_id: "task:shared".into(),
            stream_version: 1,
            head_hash: Hash256::from_bytes([2; 32]),
        },
    ];
    let digest = checkpoint_digest_v3(&heads).unwrap();
    let cp_signature = sign_checkpoint_v3(
        "cp-v3",
        digest,
        &key,
        ActorId::from_verified("did:key:witness"),
        1,
    );
    let checkpoint = serde_json::json!({
        "checkpoint_version": 3,
        "checkpoint_id": "cp-v3",
        "stream_heads": heads,
        "digest": digest.to_hex(),
        "witness_signatures": [cp_signature],
    });
    let cp_file = tmp_file("cp-v3", &checkpoint.to_string());
    let out = run(
        &[
            "audit",
            "verify-checkpoint",
            "--checkpoint",
            cp_file.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "{} {}",
        stdout(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout(&out).contains("\"checkpoint_version\":3"));
    assert!(stdout(&out).contains("\"status\":\"pass\""));

    // Reordering the heads keeps the canonical digest and signature valid.
    let mut reordered = checkpoint.clone();
    reordered["stream_heads"].as_array_mut().unwrap().reverse();
    let reordered_file = tmp_file("cp-v3-reordered", &reordered.to_string());
    let out = run(
        &[
            "audit",
            "verify-checkpoint",
            "--checkpoint",
            reordered_file.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
        ],
        None,
    );
    assert!(out.status.success(), "{}", stdout(&out));

    // Changing only the tenant invalidates the old digest and signature.
    let mut changed = checkpoint.clone();
    changed["stream_heads"][0]["tenant"] = serde_json::json!("tenant-z");
    let changed_file = tmp_file("cp-v3-changed", &changed.to_string());
    let out = run(
        &[
            "audit",
            "verify-checkpoint",
            "--checkpoint",
            changed_file.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    assert!(stdout(&out).contains("checkpoint_digest_mismatch"));

    // A legacy V2 checkpoint naming one stream twice cannot express tenant
    // identity and must be explicitly unsupported.
    let legacy_heads = vec![
        (
            "task:shared".to_string(),
            1u64,
            Hash256::from_bytes([1; 32]),
        ),
        (
            "task:shared".to_string(),
            1u64,
            Hash256::from_bytes([2; 32]),
        ),
    ];
    let legacy_digest = checkpoint_digest(&legacy_heads).unwrap();
    let legacy_sig = sign_checkpoint(
        "cp-v2",
        legacy_digest,
        &key,
        ActorId::from_verified("did:key:witness"),
        1,
    );
    let legacy = serde_json::json!({
        "checkpoint_id": "cp-v2",
        "stream_heads": legacy_heads,
        "digest": legacy_digest.to_hex(),
        "witness_signatures": [legacy_sig],
    });
    let legacy_file = tmp_file("cp-v2-ambiguous", &legacy.to_string());
    let out = run(
        &[
            "audit",
            "verify-checkpoint",
            "--checkpoint",
            legacy_file.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    assert!(stdout(&out).contains("\"status\":\"unsupported\""));
    assert!(stdout(&out).contains("ambiguous_tenant_identity"));

    // V3 transparency archive: tenant field is part of the signed entry.
    let v3_heads = vec![
        CheckpointHeadV3 {
            tenant: "tenant-a".into(),
            stream_id: "task:shared".into(),
            stream_version: 1,
            head_hash: Hash256::from_bytes([1; 32]),
        },
        CheckpointHeadV3 {
            tenant: "tenant-b".into(),
            stream_id: "task:shared".into(),
            stream_version: 1,
            head_hash: Hash256::from_bytes([2; 32]),
        },
    ];
    let archive_digest = checkpoint_digest_v3(&v3_heads).unwrap();
    let archive_cp_sig = sign_checkpoint_v3(
        "cp-v3",
        archive_digest,
        &key,
        ActorId::from_verified("did:key:witness"),
        1,
    );
    let mut draft = ArchiveDraftV3::new("did:key:test-log").unwrap();
    draft
        .append("cp-v3", v3_heads, vec![archive_cp_sig])
        .unwrap();
    let root = draft.root().unwrap();
    let head_sig = sign_tree_head_v3(
        "did:key:test-log",
        1,
        root,
        &key,
        ActorId::from_verified("did:key:witness"),
        1,
    );
    let archive = draft.seal(vec![head_sig]).unwrap();
    let archive_value = serde_json::to_value(&archive).unwrap();
    let archive_file = tmp_file("archive-v3", &archive_value.to_string());
    let out = run(
        &[
            "audit",
            "verify-archive",
            "--archive",
            archive_file.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "{} {}",
        stdout(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout(&out).contains("\"status\":\"pass\""));

    let mut tampered = archive_value.clone();
    tampered["entries"][0]["stream_heads"][0]["tenant"] = serde_json::json!("tenant-z");
    let tampered_file = tmp_file("archive-v3-tampered", &tampered.to_string());
    let out = run(
        &[
            "audit",
            "verify-archive",
            "--archive",
            tampered_file.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    assert!(stdout(&out).contains("entry_checkpoint_digest_mismatch"));
}
