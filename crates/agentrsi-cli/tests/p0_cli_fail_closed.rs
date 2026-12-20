//! P0-05 CLI fail-closed regression tests (ADR-011 §4).
//! Every malformed/missing/forged input must exit non-zero and never print
//! pass / consistent:true.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use agentrsi_crypto::{event_hash_v2, generate_signing_key, public_key_hex, sign_event_hash_for};
use agentrsi_evolution::{checkpoint_digest, sign_checkpoint};
use agentrsi_types::*;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn tmp_file(tag: &str, content: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "agentrsi-cli-{}-{}-{}.txt",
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

fn signed_event(version: u64, key: Option<&ed25519_dalek::SigningKey>) -> EventEnvelope {
    let content = EventContent {
        schema_version: SchemaVersion::V2,
        stream_id: StreamId::task("cli-1"),
        stream_version: StreamVersion(version),
        event_id: EventId::from_verified(format!("evt-{version}")),
        event_type: "task.created".into(),
        actor: ActorId::from_verified("planner"),
        tenant: TenantId::from_verified("research"),
        recorded_at: "2030-01-01T00:00:00Z".into(),
        correlation_id: CorrelationId::from_verified("corr-1"),
        causation_id: None,
        command_id: CommandId::from_verified("cmd-1"),
        policy_ref: None,
        previous_event_id: None,
        previous_hash: None,
        payload: EventPayload::TaskCreated(TaskCreatedV1 {
            objective: "x".into(),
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

fn checkpoint_json(
    key: Option<&ed25519_dalek::SigningKey>,
    checkpoint_id: &str,
    digest: Hash256,
) -> String {
    let heads = [("task:t1".to_string(), 1u64, Hash256::from_bytes([4; 32]))];
    let witness_signatures = match key {
        Some(key) => vec![sign_checkpoint(
            checkpoint_id,
            digest,
            key,
            ActorId::from_verified("witness-a"),
            1,
        )],
        None => vec![],
    };
    serde_json::json!({
        "checkpoint_id": checkpoint_id,
        "stream_heads": heads.iter().map(|(id, v, h)| serde_json::json!([id, v, h.to_hex()])).collect::<Vec<_>>(),
        "digest": digest.to_hex(),
        "witness_signatures": witness_signatures,
    })
    .to_string()
}

#[test]
fn cli_verify_rejects_empty_malformed_and_unsigned_inputs() {
    let empty = tmp_file("empty", "   \n\n");
    let out = run(
        &["audit", "verify", "--store", empty.to_str().unwrap()],
        None,
    );
    assert!(!out.status.success());
    assert!(!stdout(&out).contains("\"status\":\"pass\""));

    let malformed = tmp_file("malformed", "{not json}\n");
    let out = run(
        &["audit", "verify", "--store", malformed.to_str().unwrap()],
        None,
    );
    assert!(!out.status.success());
    assert!(!stdout(&out).contains("\"status\":\"pass\""));

    let mixed = tmp_file(
        "mixed",
        &format!(
            "{}\n{{broken}}\n",
            serde_json::to_string(&signed_event(1, None)).unwrap()
        ),
    );
    let out = run(
        &["audit", "verify", "--store", mixed.to_str().unwrap()],
        None,
    );
    assert!(!out.status.success());
    assert!(!stdout(&out).contains("\"status\":\"pass\""));

    // Unsigned event in default full mode is missing evidence, never pass.
    let unsigned = tmp_file(
        "unsigned",
        &format!(
            "{}\n",
            serde_json::to_string(&signed_event(1, None)).unwrap()
        ),
    );
    let out = run(
        &["audit", "verify", "--store", unsigned.to_str().unwrap()],
        None,
    );
    assert!(!out.status.success());
    assert!(
        stdout(&out).contains("missing_evidence"),
        "{}",
        stdout(&out)
    );

    // Explicit legacy mode accepts unsigned fixture and still detects tampering.
    let out = run(
        &[
            "audit",
            "verify",
            "--store",
            unsigned.to_str().unwrap(),
            "--mode",
            "hash_only",
        ],
        None,
    );
    assert!(out.status.success(), "{}", stdout(&out));
    assert!(stdout(&out).contains("\"status\":\"pass\""));
    assert!(stdout(&out).contains("\"mode\":\"hash_only\""));

    let mut tampered = signed_event(1, None);
    tampered.hash = Hash256::from_bytes([9; 32]);
    let tampered_file = tmp_file(
        "tampered",
        &format!("{}\n", serde_json::to_string(&tampered).unwrap()),
    );
    let out = run(
        &[
            "audit",
            "verify",
            "--store",
            tampered_file.to_str().unwrap(),
            "--mode",
            "hash_only",
        ],
        None,
    );
    assert!(!out.status.success());
    assert!(!stdout(&out).contains("\"status\":\"pass\""));
}

#[test]
fn cli_verify_signatures_and_keyring_are_fail_closed() {
    let key = generate_signing_key();
    let signed = tmp_file(
        "signed",
        &format!(
            "{}\n",
            serde_json::to_string(&signed_event(1, Some(&key))).unwrap()
        ),
    );
    let ring = keyring_file(&key, "did:key:signer", 1);

    // Missing keyring: signature present but public key is missing evidence.
    let out = run(
        &["audit", "verify", "--store", signed.to_str().unwrap()],
        None,
    );
    assert!(!out.status.success());
    assert!(
        stdout(&out).contains("missing_evidence"),
        "{}",
        stdout(&out)
    );

    // Matching keyring passes.
    let out = run(
        &[
            "audit",
            "verify",
            "--store",
            signed.to_str().unwrap(),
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

    // Wrong key version never falls back.
    let wrong_version = keyring_file(&key, "did:key:signer", 2);
    let out = run(
        &[
            "audit",
            "verify",
            "--store",
            signed.to_str().unwrap(),
            "--keyring",
            wrong_version.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    assert!(stdout(&out).contains("missing_evidence"));

    // Bad signature is fail, not pass.
    let mut bad = signed_event(1, Some(&key));
    bad.signatures[0].signature_hex = "00".repeat(64);
    let bad_file = tmp_file(
        "badsig",
        &format!("{}\n", serde_json::to_string(&bad).unwrap()),
    );
    let out = run(
        &[
            "audit",
            "verify",
            "--store",
            bad_file.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    assert!(
        stdout(&out).contains("\"status\":\"fail\""),
        "{}",
        stdout(&out)
    );

    // Unreadable/invalid keyring is an explicit error.
    let bad_ring = tmp_file("badring", "{not json");
    let out = run(
        &[
            "audit",
            "verify",
            "--store",
            signed.to_str().unwrap(),
            "--keyring",
            bad_ring.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
}

#[test]
fn cli_replay_explain_and_export_fail_closed() {
    let stream = StreamId::task("cli-1");
    let mut envelopes: Vec<EventEnvelope> = Vec::new();
    let first = signed_event(1, None);
    let content = EventContent {
        stream_version: StreamVersion(2),
        event_id: EventId::from_verified("evt-2"),
        event_type: "task.claimed".into(),
        command_id: CommandId::from_verified("cmd-2"),
        previous_event_id: Some(first.content.event_id.clone()),
        previous_hash: Some(first.hash),
        payload: EventPayload::TaskClaimed(TaskClaimedV1 {
            agent_did: "worker".into(),
            resource: None,
        }),
        ..first.content.clone()
    };
    let second = EventEnvelope {
        hash: event_hash_v2(&content).unwrap(),
        content,
        signatures: vec![],
    };
    envelopes.push(first);
    envelopes.push(second);
    let jsonl = envelopes
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";

    // Empty stdin, malformed line and missing target stream all fail.
    for (input, args) in [
        ("", vec!["audit", "replay", "--stream", stream.as_str()]),
        (
            "{broken}\n",
            vec![
                "audit",
                "replay",
                "--stream",
                stream.as_str(),
                "--mode",
                "hash_only",
            ],
        ),
        (
            jsonl.as_str(),
            vec![
                "audit",
                "replay",
                "--stream",
                "task:other",
                "--mode",
                "hash_only",
            ],
        ),
        (
            jsonl.as_str(),
            vec!["audit", "explain", "--event", "evt-missing"],
        ),
        (
            jsonl.as_str(),
            vec!["audit", "export-proof", "--stream", "task:other"],
        ),
    ] {
        let out = run(&args, Some(input));
        assert!(!out.status.success(), "args {args:?} input {input:?}");
        assert!(!stdout(&out).contains("\"status\":\"pass\""));
    }

    // Valid explicit hash_only replay of an unsigned multi-event stream passes.
    let out = run(
        &[
            "audit",
            "replay",
            "--stream",
            stream.as_str(),
            "--mode",
            "hash_only",
        ],
        Some(&jsonl),
    );
    assert!(out.status.success(), "{}", stdout(&out));
    assert!(stdout(&out).contains("\"status\":\"pass\""));

    // explain and export-proof work for valid input.
    let out = run(&["audit", "explain", "--event", "evt-2"], Some(&jsonl));
    assert!(out.status.success());
    let out = run(
        &["audit", "export-proof", "--stream", stream.as_str()],
        Some(&jsonl),
    );
    assert!(out.status.success());

    // Unknown command fails.
    let out = run(&["audit", "bogus"], None);
    assert!(!out.status.success());
}

#[test]
fn cli_diff_is_fail_closed_for_missing_invalid_snapshot_and_head_mismatch() {
    let key = generate_signing_key();
    let ring = keyring_file(&key, "did:key:signer", 1);
    let event = signed_event(1, Some(&key));
    let jsonl = format!("{}\n", serde_json::to_string(&event).unwrap());
    let stream = "task:cli-1";

    // Missing snapshot file.
    let out = run(
        &[
            "audit",
            "diff",
            "--stream",
            stream,
            "--snapshot",
            "definitely-missing.json",
        ],
        Some(&jsonl),
    );
    assert!(!out.status.success());

    let bad_json = tmp_file("snap-badjson", "{not json");
    let not_object = tmp_file("snap-array", "[]");
    let no_head = tmp_file("snap-nohead", "{\"stream_id\":\"task:cli-1\"}");
    let empty_head = tmp_file("snap-emptyhead", "{\"head_hash\":\"  \"}");
    let wrong_head = tmp_file(
        "snap-wrong",
        "{\"head_hash\":\"0000000000000000000000000000000000000000000000000000000000000000\"}",
    );
    for snap in [&bad_json, &not_object, &no_head, &empty_head] {
        let out = run(
            &[
                "audit",
                "diff",
                "--stream",
                stream,
                "--snapshot",
                snap.to_str().unwrap(),
            ],
            Some(&jsonl),
        );
        assert!(!out.status.success(), "snapshot {:?}", snap);
        assert!(!stdout(&out).contains("\"consistent\":true"));
    }

    let out = run(
        &[
            "audit",
            "diff",
            "--stream",
            stream,
            "--snapshot",
            wrong_head.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
            "--mode",
            "hash_only",
        ],
        Some(&jsonl),
    );
    assert!(!out.status.success());
    let text = stdout(&out);
    assert!(text.contains("\"consistent\":false"), "{text}");
    assert!(text.contains("head_mismatch"), "{text}");

    let matching = tmp_file(
        "snap-ok",
        &serde_json::json!({"head_hash": event.hash.to_hex()}).to_string(),
    );
    let out = run(
        &[
            "audit",
            "diff",
            "--stream",
            stream,
            "--snapshot",
            matching.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
            "--mode",
            "hash_only",
        ],
        Some(&jsonl),
    );
    assert!(
        out.status.success(),
        "{} {}",
        stdout(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout(&out).contains("\"consistent\":true"));

    // Empty replay input / missing target stream never reports consistent.
    let out = run(
        &[
            "audit",
            "diff",
            "--stream",
            stream,
            "--snapshot",
            matching.to_str().unwrap(),
        ],
        Some(""),
    );
    assert!(!out.status.success());
    let out = run(
        &[
            "audit",
            "diff",
            "--stream",
            "task:other",
            "--snapshot",
            matching.to_str().unwrap(),
        ],
        Some(&jsonl),
    );
    assert!(!out.status.success());
}

#[test]
fn cli_verify_checkpoint_requires_real_witness_signatures() {
    let key = generate_signing_key();
    let ring = keyring_file(&key, "witness-a", 1);
    let other = generate_signing_key();
    let wrong_ring = keyring_file(&other, "witness-a", 1);
    let digest =
        checkpoint_digest(&[("task:t1".to_string(), 1u64, Hash256::from_bytes([4; 32]))]).unwrap();
    let cp = checkpoint_json(Some(&key), "cp-1", digest);
    let cp_file = tmp_file("cp-ok", &cp);

    // Valid signature + matching keyring passes.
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
    let text = stdout(&out);
    assert!(text.contains("\"status\":\"pass\""), "{text}");
    assert!(text.contains("\"verified\":1"), "{text}");

    // Missing keyring: signature present but public key missing -> missing_evidence.
    let out = run(
        &[
            "audit",
            "verify-checkpoint",
            "--checkpoint",
            cp_file.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    let text = stdout(&out);
    assert!(text.contains("\"status\":\"missing_evidence\""), "{text}");
    assert!(!text.contains("\"status\":\"pass\""));

    // A different public key under the same signer/key_version -> fail.
    let out = run(
        &[
            "audit",
            "verify-checkpoint",
            "--checkpoint",
            cp_file.to_str().unwrap(),
            "--keyring",
            wrong_ring.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    let text = stdout(&out);
    assert!(text.contains("\"status\":\"fail\""), "{text}");
    assert!(text.contains("checkpoint_signature_invalid"), "{text}");

    // No witnesses / empty witness list -> missing_evidence.
    let no_witness = checkpoint_json(None, "cp-1", digest);
    let no_witness_file = tmp_file("cp-nowitness", &no_witness);
    let out = run(
        &[
            "audit",
            "verify-checkpoint",
            "--checkpoint",
            no_witness_file.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    assert!(
        stdout(&out).contains("\"status\":\"missing_evidence\""),
        "{}",
        stdout(&out)
    );

    // Forged/zero signature with known key -> fail.
    let mut zero_sig = serde_json::from_str::<serde_json::Value>(&cp).unwrap();
    zero_sig["witness_signatures"][0]["signature_hex"] = serde_json::json!("00".repeat(64));
    let zero_file = tmp_file("cp-zerosig", &zero_sig.to_string());
    let out = run(
        &[
            "audit",
            "verify-checkpoint",
            "--checkpoint",
            zero_file.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    assert!(
        stdout(&out).contains("\"status\":\"fail\""),
        "{}",
        stdout(&out)
    );

    // Tampered digest -> fail; tampered checkpoint_id breaks the signed message.
    let mut bad_digest = serde_json::from_str::<serde_json::Value>(&cp).unwrap();
    bad_digest["digest"] = serde_json::json!(Hash256::from_bytes([8; 32]).to_hex());
    let bad_digest_file = tmp_file("cp-baddigest", &bad_digest.to_string());
    let out = run(
        &[
            "audit",
            "verify-checkpoint",
            "--checkpoint",
            bad_digest_file.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    assert!(stdout(&out).contains("checkpoint_digest_mismatch"));

    let mut bad_id = serde_json::from_str::<serde_json::Value>(&cp).unwrap();
    bad_id["checkpoint_id"] = serde_json::json!("cp-other");
    let bad_id_file = tmp_file("cp-badid", &bad_id.to_string());
    let out = run(
        &[
            "audit",
            "verify-checkpoint",
            "--checkpoint",
            bad_id_file.to_str().unwrap(),
            "--keyring",
            ring.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    assert!(
        stdout(&out).contains("\"status\":\"fail\""),
        "{}",
        stdout(&out)
    );

    // Bogus witness entries / structural errors.
    for (tag, value) in [
        (
            "cp-noid",
            serde_json::json!({"stream_heads": [["task:t1", 1, Hash256::from_bytes([4; 32]).to_hex()]], "digest": digest.to_hex()}),
        ),
        (
            "cp-noheads",
            serde_json::json!({"checkpoint_id": "cp-1", "stream_heads": [], "digest": digest.to_hex()}),
        ),
        (
            "cp-nodigest",
            serde_json::json!({"checkpoint_id": "cp-1", "stream_heads": [["task:t1", 1, Hash256::from_bytes([4; 32]).to_hex()]]}),
        ),
        (
            "cp-bogus-witness",
            serde_json::json!({"checkpoint_id": "cp-1", "stream_heads": [["task:t1", 1, Hash256::from_bytes([4; 32]).to_hex()]], "digest": digest.to_hex(), "witness_signatures": [{"signer": 5}]}),
        ),
        (
            "cp-not-array",
            serde_json::json!({"checkpoint_id": "cp-1", "stream_heads": [["task:t1", 1, Hash256::from_bytes([4; 32]).to_hex()]], "digest": digest.to_hex(), "witness_signatures": "bogus"}),
        ),
    ] {
        let file = tmp_file(tag, &value.to_string());
        let out = run(
            &[
                "audit",
                "verify-checkpoint",
                "--checkpoint",
                file.to_str().unwrap(),
                "--keyring",
                ring.to_str().unwrap(),
            ],
            None,
        );
        assert!(!out.status.success(), "{tag}");
        assert!(
            !stdout(&out).contains("\"status\":\"pass\""),
            "{tag}: {}",
            stdout(&out)
        );
    }
}

// ---------------------------------------------------------------------------
// P0.2 acceptance probes: aggregate verify output + real replay diff
// ---------------------------------------------------------------------------

fn evidence_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("evidence")
        .join(name)
}

#[test]
fn cli_verify_mixed_input_never_prints_pass() {
    let valid = signed_event(1, None);
    let line = serde_json::to_string(&valid).unwrap();
    for bad in ["{broken", "{\"not\":\"an envelope\"}"] {
        let file = tmp_file("mixed", &format!("{line}\n{bad}\n"));
        let out = run(
            &[
                "audit",
                "verify",
                "--store",
                file.to_str().unwrap(),
                "--mode",
                "hash_only",
            ],
            None,
        );
        assert!(!out.status.success(), "mixed input must fail: {bad}");
        let text = stdout(&out);
        assert!(
            !text.contains("\"status\":\"pass\""),
            "failed verify must never print pass early: {text}"
        );
    }

    // All-valid input still prints the pass report.
    let ok = tmp_file("mixed-ok", &format!("{line}\n"));
    let out = run(
        &[
            "audit",
            "verify",
            "--store",
            ok.to_str().unwrap(),
            "--mode",
            "hash_only",
        ],
        None,
    );
    assert!(out.status.success(), "{}", stdout(&out));
    assert!(stdout(&out).contains("\"status\":\"pass\""));
}

#[test]
fn cli_diff_really_verifies_order_chain_hash_and_semantics() {
    let stream = "task:runbook-v2";
    let stream_jsonl = std::fs::read_to_string(evidence_path("kernel_stream_v2.jsonl")).unwrap();
    let last_hash = stream_jsonl
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["hash"].clone())
        .unwrap();
    let snapshot = tmp_file(
        "diff-evidence-snap",
        &serde_json::json!({ "head_hash": last_hash }).to_string(),
    );
    let policy = evidence_path("kernel_policy.json");
    let base = [
        "audit",
        "diff",
        "--stream",
        stream,
        "--snapshot",
        snapshot.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--mode",
        "hash_only",
    ];

    // Intact stream verifies and matches the snapshot head.
    let out = run(&base, Some(&stream_jsonl));
    assert!(
        out.status.success(),
        "{} {}",
        stdout(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = stdout(&out);
    assert!(text.contains("\"consistent\":true"), "{text}");

    let lines: Vec<String> = stream_jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    assert!(lines.len() >= 3, "fixture must be a multi-event stream");

    // Swap the first two events: the final event (and thus the old naive
    // "last hash == snapshot head" check) is unchanged.
    let mut swapped = lines.clone();
    swapped.swap(0, 1);
    let swapped_input = swapped.join("\n") + "\n";
    let out = run(&base, Some(&swapped_input));
    assert!(
        !out.status.success(),
        "reordered stream must not pass diff: {}",
        stdout(&out)
    );
    let text = stdout(&out);
    assert!(text.contains("\"consistent\":false"), "{text}");
    assert!(text.contains("\"first_divergence\""), "{text}");
    assert!(!text.contains("\"consistent\":true"), "{text}");

    // Tamper a middle event's hash while keeping the final event unchanged.
    let mut tampered = lines.clone();
    let mut middle: serde_json::Value = serde_json::from_str(&tampered[1]).unwrap();
    let original = middle["hash"].as_str().unwrap().to_string();
    let flipped = format!(
        "{}{}",
        if original.starts_with('0') { '1' } else { '0' },
        &original[1..]
    );
    middle["hash"] = serde_json::Value::String(flipped);
    tampered[1] = serde_json::to_string(&middle).unwrap();
    let tampered_input = tampered.join("\n") + "\n";
    let out = run(&base, Some(&tampered_input));
    assert!(
        !out.status.success(),
        "tampered middle event must not pass diff: {}",
        stdout(&out)
    );
    let text = stdout(&out);
    assert!(text.contains("\"consistent\":false"), "{text}");
    assert!(text.contains("\"first_divergence\""), "{text}");
}
