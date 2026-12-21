#![forbid(unsafe_code)]
//! CLI for audit / replay / explain / export. No write path to the kernel.
//!
//! Fail-closed contract (ADR-011 §4): empty input, malformed JSONL, missing
//! target stream, missing/invalid snapshot, missing snapshot head and empty
//! replay streams exit non-zero and never report `pass` / `consistent: true`.

use std::collections::BTreeSet;
use std::io::{self, Read};

use agentrsi_audit::{
    verify_jsonl, verify_stream, AuditMode, AuditReport, AuditStatus, Keyring, VerifyOptions,
};
use agentrsi_evolution::{
    checkpoint_digest, checkpoint_digest_v3, parse_checkpoint_heads_v3,
    verify_checkpoint_signature, verify_checkpoint_signature_v3, verify_snapshot_signature,
    verify_snapshot_signature_v3, EvolutionError,
};
use agentrsi_transparency::{verify_archive_with_evidence, ArchiveStatus};
use agentrsi_types::{
    EventEnvelope, EventSignature, Hash256, PolicySnapshot, StreamId, StreamVersion, TenantId,
};

type CliResult<T> = Result<T, String>;

fn usage() {
    eprintln!(
        "agentrsi <command> [args]\n\
         commands:\n\
           audit verify --store <path> [--policy <file>] [--keyring <file>] [--mode full|hash_only] [--tenant <id>]\n\
           audit replay --stream <id> [--tenant <id>] [--policy <file>] [--keyring <file>] [--mode full|hash_only]   replay JSONL from stdin\n\
           audit explain --event <id> [--tenant <id>] [--stream <id>]   explain one event from JSONL\n\
           audit export-proof --stream <id> [--tenant <id>]        export Merkle proof inputs from JSONL\n\
           audit diff --stream <id> --snapshot <file> [--policy <file>] [--keyring <file>] [--mode full|hash_only] [--tenant <id>]\n\
           (full mode requires snapshot stream_id/stream_version/head_hash and a\n\
            provenance signature verifiable with --keyring)\n\
           audit verify-checkpoint --checkpoint <file> [--keyring <file>]\n\
           audit verify-archive --archive <file> [--keyring <file>] [--min-witnesses <n>]\n\
             [--checkpoint <file>] [--prior-tree-head <file>]\n\
           (verify-archive checks the append-only checkpoint log, entry and tree-head\n\
            witness quorum; optional checkpoint proves Merkle inclusion, optional\n\
            prior tree head proves append-only consistency)\n\
         "
    );
}

fn read_stdin() -> String {
    let mut input = String::new();
    let _ = io::stdin().read_to_string(&mut input);
    input
}

fn read_file(path: &str, what: &str) -> CliResult<String> {
    if path.trim().is_empty() {
        return Err(format!("{what} path is required"));
    }
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {what} {path}: {e}"))
}

fn load_policy(args: &[String]) -> CliResult<Option<PolicySnapshot>> {
    let Some(path) = value_of(args, "--policy") else {
        return Ok(None);
    };
    let text = read_file(&path, "policy")?;
    let snapshot: PolicySnapshot =
        serde_json::from_str(&text).map_err(|e| format!("invalid policy snapshot {path}: {e}"))?;
    Ok(Some(snapshot))
}

fn load_keyring(args: &[String]) -> CliResult<Keyring> {
    let Some(path) = value_of(args, "--keyring") else {
        return Ok(Keyring::new());
    };
    let text = read_file(&path, "keyring")?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("invalid keyring JSON {path}: {e}"))?;
    Keyring::from_json(&value).map_err(|e| format!("invalid keyring {path}: {e}"))
}

fn load_mode(args: &[String]) -> CliResult<AuditMode> {
    match value_of(args, "--mode").as_deref() {
        None | Some("full") => Ok(AuditMode::Full),
        Some("hash_only") => Ok(AuditMode::HashOnly),
        Some(other) => Err(format!("invalid --mode {other} (expected full|hash_only)")),
    }
}

fn load_tenant(args: &[String]) -> CliResult<Option<TenantId>> {
    match value_of(args, "--tenant") {
        None => Ok(None),
        Some(raw) => TenantId::new(&raw)
            .map(Some)
            .map_err(|e| format!("invalid --tenant {raw}: {e}")),
    }
}

/// Parse JSONL strictly. Blank lines are ignored, any malformed line or an
/// input with no envelopes is an error (never silently dropped).
fn parse_envelopes(input: &str) -> CliResult<Vec<EventEnvelope>> {
    if input.trim().is_empty() {
        return Err("empty input: no event envelopes".into());
    }
    let mut out = Vec::new();
    for (index, line) in input.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let envelope: EventEnvelope = serde_json::from_str(line)
            .map_err(|e| format!("malformed JSONL at line {}: {e}", index + 1))?;
        out.push(envelope);
    }
    if out.is_empty() {
        return Err("empty input: no event envelopes".into());
    }
    Ok(out)
}

/// Select one `(tenant, stream_id)` stream from JSONL. A bare `--stream` is
/// accepted only when exactly one tenant owns that stream in the input;
/// otherwise the selection is ambiguous and fails closed.
fn stream_events(
    envelopes: Vec<EventEnvelope>,
    stream: &str,
    tenant: Option<&TenantId>,
) -> CliResult<(String, Vec<EventEnvelope>)> {
    if stream.trim().is_empty() {
        return Err("--stream is required".into());
    }
    let matching: Vec<EventEnvelope> = envelopes
        .into_iter()
        .filter(|e| e.content.stream_id.as_str() == stream)
        .collect();
    let tenants: BTreeSet<String> = matching
        .iter()
        .filter(|e| tenant.is_none_or(|t| e.content.tenant == *t))
        .map(|e| e.content.tenant.as_str().to_string())
        .collect();
    let selected: Vec<EventEnvelope> = matching
        .iter()
        .filter(|e| tenant.is_none_or(|t| e.content.tenant == *t))
        .cloned()
        .collect();
    if selected.is_empty() {
        return match tenant {
            Some(tenant) => Err(format!("stream {stream} not found for tenant {tenant}")),
            None => Err(format!("stream {stream} not found in input")),
        };
    }
    if tenant.is_none() && tenants.len() > 1 {
        return Err(format!(
            "ambiguous stream {stream}: present for tenants {}; pass --tenant",
            tenants.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    let selected_tenant = tenant
        .map(|t| t.as_str().to_string())
        .or_else(|| tenants.into_iter().next())
        .ok_or_else(|| format!("stream {stream} has no tenant identity"))?;
    Ok((selected_tenant, selected))
}

fn run(args: &[String]) -> CliResult<()> {
    let command = args.first().map(String::as_str).unwrap_or("");
    let subcommand = args.get(1).map(String::as_str).unwrap_or("");
    match (command, subcommand) {
        ("audit", "verify") => {
            let path = value_of(args, "--store")
                .ok_or_else(|| "--store <path> is required".to_string())?;
            let input = read_file(&path, "store")?;
            if input.trim().is_empty() {
                return Err(format!("empty input: {path} contains no events"));
            }
            let keyring = load_keyring(args)?;
            let mode = load_mode(args)?;
            let policy = load_policy(args)?;
            let tenant = load_tenant(args)?;
            let lines: Vec<String> = input.lines().map(String::from).collect();
            let options = VerifyOptions {
                from: StreamVersion::ZERO,
                to: None,
                keyring: &keyring,
                policy: policy.as_ref(),
                tenant: tenant.as_ref(),
                mode,
            };
            let reports =
                verify_jsonl(&lines, &options).map_err(|e| format!("audit error: {e}"))?;
            if reports.is_empty() {
                return Err("empty input: no events verified".into());
            }
            // Decide on the complete report set before emitting anything: a
            // failed verification never prints a pass line, even when some
            // streams in the same input passed.
            if let Some(report) = reports.iter().find(|r| r.status != AuditStatus::Pass) {
                let message = format!(
                    "audit did not pass: tenant {} stream {} status {:?}",
                    report.tenant, report.stream_id, report.status
                );
                let failed: Vec<AuditReport> = reports
                    .into_iter()
                    .filter(|r| r.status != AuditStatus::Pass)
                    .collect();
                print_reports(&failed);
                return Err(message);
            }
            print_reports(&reports);
            Ok(())
        }
        ("audit", "replay") => {
            let stream = value_of(args, "--stream")
                .ok_or_else(|| "--stream <id> is required".to_string())?;
            let tenant = load_tenant(args)?;
            let (selected_tenant, envelopes) =
                stream_events(parse_envelopes(&read_stdin())?, &stream, tenant.as_ref())?;
            let tenant_id = TenantId::from_verified(selected_tenant.clone());
            let from = envelopes
                .iter()
                .map(|e| e.content.stream_version)
                .min()
                .unwrap_or(StreamVersion::ZERO);
            let to = envelopes.iter().map(|e| e.content.stream_version).max();
            let keyring = load_keyring(args)?;
            let mode = load_mode(args)?;
            let policy = load_policy(args)?;
            let options = VerifyOptions {
                from,
                to,
                keyring: &keyring,
                policy: policy.as_ref(),
                tenant: Some(&tenant_id),
                mode,
            };
            let stream_id = StreamId::from_verified(&stream);
            let report = verify_stream(&stream_id, &envelopes, &options)
                .map_err(|e| format!("replay error: {e}"))?;
            print_reports(std::slice::from_ref(&report));
            if report.status != AuditStatus::Pass {
                return Err(format!(
                    "replay did not pass: tenant {selected_tenant} stream {stream} status {:?}",
                    report.status
                ));
            }
            Ok(())
        }
        ("audit", "explain") => {
            let event_id =
                value_of(args, "--event").ok_or_else(|| "--event <id> is required".to_string())?;
            let envelopes = parse_envelopes(&read_stdin())?;
            let tenant = load_tenant(args)?;
            let stream_filter = value_of(args, "--stream");
            let matches: Vec<&EventEnvelope> = envelopes
                .iter()
                .filter(|e| e.content.event_id.as_str() == event_id)
                .filter(|e| tenant.as_ref().is_none_or(|t| e.content.tenant == *t))
                .filter(|e| {
                    stream_filter
                        .as_deref()
                        .is_none_or(|stream| e.content.stream_id.as_str() == stream)
                })
                .collect();
            match matches.as_slice() {
                [event] => {
                    let json = serde_json::to_string_pretty(event)
                        .map_err(|e| format!("encode error: {e}"))?;
                    println!("{json}");
                    Ok(())
                }
                [] => Err(format!("event {event_id} not found")),
                _ => {
                    let locations: Vec<String> = matches
                        .iter()
                        .map(|e| {
                            format!("tenant={} stream={}", e.content.tenant, e.content.stream_id)
                        })
                        .collect();
                    Err(format!(
                        "ambiguous event {event_id}: {} matches ({locations:?}); pass --tenant and/or --stream",
                        matches.len()
                    ))
                }
            }
        }
        ("audit", "export-proof") => {
            let stream = value_of(args, "--stream")
                .ok_or_else(|| "--stream <id> is required".to_string())?;
            let tenant = load_tenant(args)?;
            let (selected_tenant, envelopes) =
                stream_events(parse_envelopes(&read_stdin())?, &stream, tenant.as_ref())?;
            let hashes: Vec<String> = envelopes.iter().map(|e| e.hash.to_hex()).collect();
            println!(
                "{}",
                serde_json::json!({
                    "tenant": selected_tenant,
                    "stream": stream,
                    "event_hashes": hashes
                })
            );
            Ok(())
        }
        ("audit", "diff") => {
            let stream = value_of(args, "--stream")
                .ok_or_else(|| "--stream <id> is required".to_string())?;
            let snapshot_path = value_of(args, "--snapshot")
                .ok_or_else(|| "--snapshot <file> is required".to_string())?;
            let tenant = load_tenant(args)?;
            let (selected_tenant, envelopes) =
                stream_events(parse_envelopes(&read_stdin())?, &stream, tenant.as_ref())?;
            let tenant_id = TenantId::from_verified(selected_tenant.clone());
            let snapshot_text = read_file(&snapshot_path, "snapshot")?;
            let snapshot: serde_json::Value = serde_json::from_str(&snapshot_text)
                .map_err(|e| format!("invalid snapshot JSON {snapshot_path}: {e}"))?;
            if !snapshot.is_object() {
                return Err(format!(
                    "invalid snapshot {snapshot_path}: expected JSON object"
                ));
            }
            let snapshot_head = snapshot
                .get("head_hash")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| format!("snapshot {snapshot_path} missing head_hash"))?
                .to_string();
            let snapshot_head_hash = Hash256::from_hex(&snapshot_head).map_err(|e| {
                format!("snapshot {snapshot_path} head_hash must be 32-byte hex: {e}")
            })?;
            let snapshot_stream = snapshot
                .get("stream_id")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            let snapshot_version = snapshot.get("stream_version").and_then(|v| v.as_u64());
            let snapshot_tenant = snapshot
                .get("tenant")
                .and_then(|v| v.as_str())
                .map(str::to_owned);

            // Real replay verification (L1 order/chain, L2 hashes, L5 policy,
            // L3 signatures, L4 stream versions + independent semantic fold)
            // must pass before the snapshot is compared.
            let keyring = load_keyring(args)?;
            let mode = load_mode(args)?;
            let policy = load_policy(args)?;
            let stream_id =
                StreamId::new(&stream).map_err(|e| format!("invalid --stream {stream}: {e}"))?;
            let to = envelopes.iter().map(|e| e.content.stream_version).max();
            let options = VerifyOptions {
                from: StreamVersion::ZERO,
                to,
                keyring: &keyring,
                policy: policy.as_ref(),
                tenant: Some(&tenant_id),
                mode,
            };
            let report = verify_stream(&stream_id, &envelopes, &options)
                .map_err(|e| format!("diff verify error: {e}"))?;
            let replay_head = envelopes.last().map(|e| e.hash).unwrap_or(Hash256::ZERO);
            let replay_version = envelopes
                .last()
                .map(|e| e.stream_version())
                .unwrap_or(StreamVersion::ZERO);
            let replay_head_hex = replay_head.to_hex();
            let verified = report.status == AuditStatus::Pass;

            // Snapshot metadata is part of the trust boundary: a snapshot
            // saying it belongs to another stream/version is not evidence for
            // this replay even if its head hash happens to match.
            let mut metadata_error: Option<serde_json::Value> = None;
            match (&snapshot_stream, snapshot_version) {
                (Some(sid), Some(version)) => {
                    if snapshot_tenant
                        .as_deref()
                        .is_some_and(|declared| declared != selected_tenant)
                    {
                        metadata_error = Some(serde_json::json!({
                            "tenant": selected_tenant,
                            "stream": stream,
                            "error_code": "snapshot_tenant_mismatch",
                            "expected_tenant": selected_tenant,
                            "snapshot_tenant": snapshot_tenant,
                        }));
                    } else if sid != &stream {
                        metadata_error = Some(serde_json::json!({
                            "tenant": selected_tenant,
                            "stream": stream,
                            "error_code": "snapshot_stream_mismatch",
                            "expected_stream": stream,
                            "snapshot_stream": sid,
                        }));
                    } else if version != replay_version.0 {
                        metadata_error = Some(serde_json::json!({
                            "tenant": selected_tenant,
                            "stream": stream,
                            "error_code": "snapshot_version_mismatch",
                            "expected_version": replay_version.0,
                            "snapshot_version": version,
                        }));
                    }
                }
                _ => {
                    if mode == AuditMode::Full {
                        metadata_error = Some(serde_json::json!({
                            "tenant": selected_tenant,
                            "stream": stream,
                            "error_code": "snapshot_metadata_missing",
                            "detail": "full mode requires snapshot stream_id and stream_version",
                        }));
                    }
                }
            }

            // Snapshot provenance: full mode requires a signature over
            // (stream_id, stream_version, head_hash) by a keyring-registered
            // signer. hash_only is an explicit legacy path that reports that
            // provenance was not verified.
            let provenance_value = snapshot.get("provenance").cloned();
            let mut provenance_error: Option<serde_json::Value> = None;
            let mut provenance_status = "verified";
            let mut snapshot_authentic = false;
            match &provenance_value {
                Some(serde_json::Value::Null) | None => match mode {
                    AuditMode::Full => {
                        provenance_status = "missing";
                        provenance_error = Some(serde_json::json!({
                            "stream": stream,
                            "error_code": "snapshot_unsigned",
                            "evidence_gap": "missing_snapshot_provenance",
                        }));
                    }
                    AuditMode::HashOnly => {
                        provenance_status = "absent_hash_only";
                    }
                },
                Some(value) => {
                    if mode == AuditMode::HashOnly {
                        provenance_status = "not_verified_hash_only";
                    } else {
                        match serde_json::from_value::<EventSignature>(value.clone()) {
                            Err(e) => {
                                provenance_status = "invalid";
                                provenance_error = Some(serde_json::json!({
                                    "stream": stream,
                                    "error_code": "snapshot_provenance_malformed",
                                    "detail": e.to_string(),
                                }));
                            }
                            Ok(signature) => {
                                let signer = signature.signer.as_str().to_string();
                                let key_version = signature.key_version;
                                let expected_stream = snapshot_stream.clone().unwrap_or_default();
                                let expected_version = snapshot_version.unwrap_or(0);
                                match keyring.lookup(&signer, key_version) {
                                    None => {
                                        provenance_status = "missing_key";
                                        provenance_error = Some(serde_json::json!({
                                            "stream": stream,
                                            "error_code": "snapshot_key_missing",
                                            "signer": signer,
                                            "key_version": key_version,
                                        }));
                                    }
                                    Some(key) => {
                                        let verification = match snapshot_tenant.as_deref() {
                                            Some(declared_tenant) => verify_snapshot_signature_v3(
                                                key,
                                                declared_tenant,
                                                &expected_stream,
                                                expected_version,
                                                snapshot_head_hash,
                                                &signature,
                                            ),
                                            None => verify_snapshot_signature(
                                                key,
                                                &expected_stream,
                                                expected_version,
                                                snapshot_head_hash,
                                                &signature,
                                            ),
                                        };
                                        match verification {
                                            Ok(()) => {
                                                snapshot_authentic = metadata_error.is_none();
                                            }
                                            Err(_) => {
                                                provenance_status = "invalid";
                                                provenance_error = Some(serde_json::json!({
                                                    "stream": stream,
                                                    "error_code": "snapshot_signature_invalid",
                                                    "signer": signer,
                                                    "key_version": key_version,
                                                }));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let head_matches = verified && snapshot_head_hash == replay_head;
            let consistent =
                verified && metadata_error.is_none() && provenance_error.is_none() && head_matches;
            let mut output = serde_json::json!({
                "tenant": selected_tenant,
                "stream": stream,
                "replay_head": replay_head_hex,
                "snapshot_head": snapshot_head,
                "replay_version": replay_version.0,
                "snapshot_version": snapshot_version,
                "snapshot_authentic": snapshot_authentic,
                "snapshot_provenance": provenance_status,
                "consistent": consistent,
                "verification": {
                    "audit_status": report.status,
                    "mode": report.mode,
                    "event_count": report.event_count,
                    "projection_consistent": report.projection_summary.consistent,
                },
            });
            if !consistent {
                if !verified {
                    let divergence = match &report.first_divergence {
                        Some(d) => serde_json::json!({
                            "stream": stream,
                            "error_code": "stream_verification_failed",
                            "audit_error_code": d.error_code,
                            "event_id": d.event_id,
                            "stream_version": d.stream_version.0,
                            "expected_hash": d.expected_hash.to_hex(),
                            "actual_hash": d.actual_hash.to_hex(),
                            "expected_state": d.expected_state,
                            "actual_state": d.actual_state,
                            "explanation": d.explanation,
                        }),
                        None => serde_json::json!({
                            "stream": stream,
                            "error_code": "stream_verification_failed",
                            "audit_status": report.status,
                            "evidence_gap": report.evidence_gap,
                        }),
                    };
                    output["first_divergence"] = divergence;
                } else if let Some(error) = metadata_error {
                    output["first_divergence"] = error;
                } else if let Some(error) = provenance_error {
                    output["first_divergence"] = error;
                } else {
                    output["first_divergence"] = serde_json::json!({
                        "stream": stream,
                        "error_code": "head_mismatch",
                        "expected_head_hash": snapshot_head,
                        "actual_head_hash": replay_head_hex,
                    });
                }
            }
            println!("{output}");
            if !consistent {
                if !verified {
                    return Err(format!(
                        "diff verification did not pass for stream {stream}: status {:?}",
                        report.status
                    ));
                }
                let reason = output
                    .get("first_divergence")
                    .and_then(|d| d.get("error_code"))
                    .and_then(|c| c.as_str())
                    .unwrap_or("snapshot_mismatch")
                    .to_string();
                return Err(format!("snapshot rejected for stream {stream}: {reason}"));
            }
            Ok(())
        }
        ("audit", "verify-checkpoint") => {
            let path = value_of(args, "--checkpoint")
                .ok_or_else(|| "--checkpoint <file> is required".to_string())?;
            let text = read_file(&path, "checkpoint")?;
            let checkpoint: serde_json::Value =
                serde_json::from_str(&text).map_err(|e| format!("invalid checkpoint JSON: {e}"))?;
            if !checkpoint.is_object() {
                return Err("invalid checkpoint: expected JSON object".into());
            }
            let keyring = load_keyring(args)?;
            verify_checkpoint(&checkpoint, &keyring)
        }
        ("audit", "verify-archive") => verify_archive(args),
        _ => Err("unknown command".into()),
    }
}

fn verify_archive(args: &[String]) -> CliResult<()> {
    let archive_path =
        value_of(args, "--archive").ok_or_else(|| "--archive <file> is required".to_string())?;
    let archive_text = read_file(&archive_path, "archive")?;
    let archive_value: serde_json::Value = serde_json::from_str(&archive_text)
        .map_err(|e| format!("invalid archive JSON {archive_path}: {e}"))?;
    if !archive_value.is_object() {
        return Err("invalid archive: expected JSON object".into());
    }
    let keyring = load_keyring(args)?;
    let min_witnesses = match value_of(args, "--min-witnesses") {
        None => 1usize,
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| format!("invalid --min-witnesses {raw}: expected positive integer"))?
            .max(1),
    };
    let checkpoint_value = match value_of(args, "--checkpoint") {
        Some(path) => {
            let text = read_file(&path, "checkpoint")?;
            let value: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| format!("invalid checkpoint JSON {path}: {e}"))?;
            if !value.is_object() {
                return Err(format!("invalid checkpoint {path}: expected JSON object"));
            }
            Some(value)
        }
        None => None,
    };
    let prior_value = match value_of(args, "--prior-tree-head") {
        Some(path) => {
            let text = read_file(&path, "prior tree head")?;
            let value: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| format!("invalid prior tree head JSON {path}: {e}"))?;
            if !value.is_object() {
                return Err(format!(
                    "invalid prior tree head {path}: expected JSON object"
                ));
            }
            Some(value)
        }
        None => None,
    };
    let report = verify_archive_with_evidence(
        &archive_value,
        checkpoint_value.as_ref(),
        prior_value.as_ref(),
        &keyring,
        min_witnesses,
    );
    let output = serde_json::to_string(&report)
        .map_err(|e| format!("archive report serialization error: {e}"))?;
    println!("{output}");
    if report.status != ArchiveStatus::Pass {
        return Err(format!(
            "transparency archive verification did not pass: {}",
            report.status.as_str()
        ));
    }
    Ok(())
}

fn checkpoint_version(checkpoint: &serde_json::Value) -> CliResult<u64> {
    let parse = |value: &serde_json::Value| -> Option<u64> {
        value.as_u64().or_else(|| {
            value
                .as_str()
                .and_then(|s| s.trim_start_matches('v').parse().ok())
        })
    };
    for key in ["checkpoint_version", "version"] {
        if let Some(value) = checkpoint.get(key) {
            return match parse(value) {
                Some(2) => Ok(2),
                Some(3) => Ok(3),
                _ => Err(format!(
                    "invalid or unsupported checkpoint {key} in checkpoint"
                )),
            };
        }
    }
    if let Some(schema) = checkpoint.get("schema").and_then(|v| v.as_str()) {
        if schema == "agentrsi.checkpoint.v3" {
            return Ok(3);
        }
        if schema == "agentrsi.checkpoint.v2" {
            return Ok(2);
        }
        return Err(format!("unsupported checkpoint schema {schema}"));
    }
    // Unmarked checkpoints with object stream heads (or 4-element
    // `[tenant, stream_id, version, head_hash]` tuples) are V3; the legacy V2
    // form is an array of 3-element tuples.
    let v3_heads = checkpoint
        .get("stream_heads")
        .and_then(|v| v.as_array())
        .is_some_and(|heads| {
            heads.iter().any(|head| {
                head.is_object() || head.as_array().is_some_and(|parts| parts.len() == 4)
            })
        });
    Ok(if v3_heads { 3 } else { 2 })
}

fn verify_checkpoint(checkpoint: &serde_json::Value, keyring: &Keyring) -> CliResult<()> {
    let checkpoint_id = checkpoint
        .get("checkpoint_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "invalid checkpoint: missing checkpoint_id".to_string())?
        .to_string();

    let heads_value = checkpoint
        .get("stream_heads")
        .cloned()
        .ok_or_else(|| "invalid checkpoint: missing stream_heads".to_string())?;
    let version = checkpoint_version(checkpoint)?;
    let computed = if version == 3 {
        let heads = parse_checkpoint_heads_v3(&heads_value)
            .map_err(|e| format!("invalid checkpoint: bad stream_heads: {e}"))?;
        if heads.is_empty() {
            return Err("invalid checkpoint: empty stream_heads".into());
        }
        checkpoint_digest_v3(&heads)
            .map_err(|e| format!("invalid checkpoint: cannot compute digest: {e}"))?
    } else {
        let heads: Vec<(String, u64, Hash256)> = serde_json::from_value(heads_value)
            .map_err(|e| format!("invalid checkpoint: bad stream_heads: {e}"))?;
        if heads.is_empty() {
            return Err("invalid checkpoint: empty stream_heads".into());
        }
        // A legacy V2 checkpoint cannot distinguish two tenants that reuse a
        // stream id. Fail closed instead of guessing which head is which.
        let mut seen_streams: BTreeSet<&str> = BTreeSet::new();
        if heads
            .iter()
            .any(|(id, _, _)| !seen_streams.insert(id.as_str()))
        {
            let output = serde_json::json!({
                "checkpoint_id": checkpoint_id,
                "checkpoint_version": 2,
                "status": "unsupported",
                "first_divergence": {
                    "error_code": "ambiguous_tenant_identity",
                    "detail": "legacy V2 stream_heads repeat a stream_id without tenant identity",
                }
            });
            println!("{output}");
            return Err(
                "checkpoint verification did not pass: unsupported (ambiguous_tenant_identity)"
                    .into(),
            );
        }
        checkpoint_digest(&heads)
            .map_err(|e| format!("invalid checkpoint: cannot compute digest: {e}"))?
    };
    let declared_text = checkpoint
        .get("digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "invalid checkpoint: missing digest".to_string())?;
    let declared = Hash256::from_hex(declared_text)
        .map_err(|e| format!("invalid checkpoint: bad digest: {e}"))?;

    let mut status = "pass";
    let mut first_divergence: Option<serde_json::Value> = None;

    if declared != computed {
        status = "fail";
        first_divergence = Some(serde_json::json!({
            "error_code": "checkpoint_digest_mismatch",
            "checkpoint_id": checkpoint_id,
            "expected_digest": computed.to_hex(),
            "declared_digest": declared.to_hex(),
        }));
    }

    let witness_values: Vec<serde_json::Value> = match checkpoint.get("witness_signatures") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(items)) => items.clone(),
        Some(_) => {
            status = "fail";
            first_divergence.get_or_insert_with(|| {
                serde_json::json!({
                    "error_code": "witness_signatures_not_array",
                    "checkpoint_id": checkpoint_id,
                })
            });
            Vec::new()
        }
    };
    let witness_count = witness_values.len();
    let mut verified = 0usize;
    let mut missing_key = 0usize;

    for (index, entry) in witness_values.iter().enumerate() {
        let signature: EventSignature = match serde_json::from_value(entry.clone()) {
            Ok(sig) => sig,
            Err(e) => {
                status = "fail";
                first_divergence.get_or_insert_with(|| {
                    serde_json::json!({
                        "error_code": "invalid_witness_entry",
                        "checkpoint_id": checkpoint_id,
                        "witness_index": index,
                        "detail": e.to_string(),
                    })
                });
                continue;
            }
        };
        if signature.signer.as_str().trim().is_empty() {
            status = "fail";
            first_divergence.get_or_insert_with(|| {
                serde_json::json!({
                    "error_code": "invalid_witness_entry",
                    "checkpoint_id": checkpoint_id,
                    "witness_index": index,
                    "detail": "empty signer",
                })
            });
            continue;
        }
        match keyring.lookup(signature.signer.as_str(), signature.key_version) {
            None => {
                missing_key += 1;
                if first_divergence.is_none() {
                    first_divergence = Some(serde_json::json!({
                        "error_code": "missing_public_key",
                        "checkpoint_id": checkpoint_id,
                        "signer": signature.signer.as_str(),
                        "key_version": signature.key_version,
                    }));
                }
            }
            Some(key) => {
                let verification = if version == 3 {
                    verify_checkpoint_signature_v3(key, &checkpoint_id, computed, &signature)
                } else {
                    verify_checkpoint_signature(key, &checkpoint_id, computed, &signature)
                };
                match verification {
                    Ok(()) => verified += 1,
                    Err(EvolutionError::Approval(_)) => {
                        status = "fail";
                        first_divergence.get_or_insert_with(|| {
                            serde_json::json!({
                                "error_code": "checkpoint_signature_invalid",
                                "checkpoint_id": checkpoint_id,
                                "signer": signature.signer.as_str(),
                                "key_version": signature.key_version,
                            })
                        });
                    }
                    Err(e) => {
                        status = "fail";
                        first_divergence = Some(serde_json::json!({
                            "error_code": "checkpoint_signature_invalid",
                            "checkpoint_id": checkpoint_id,
                            "signer": signature.signer.as_str(),
                            "key_version": signature.key_version,
                            "detail": e.to_string(),
                        }));
                    }
                }
            }
        }
    }

    let mut evidence_gap: Option<String> = None;
    if status != "fail" {
        if witness_count == 0 {
            status = "missing_evidence";
            evidence_gap = Some("no witness signatures".into());
            first_divergence = Some(serde_json::json!({
                "error_code": "missing_witness",
                "checkpoint_id": checkpoint_id,
            }));
        } else if verified == 0 || missing_key > 0 {
            status = "missing_evidence";
            evidence_gap = Some(format!(
                "verified {verified}/{witness_count} witness signatures; missing_key {missing_key}"
            ));
            if first_divergence.is_none() {
                first_divergence = Some(serde_json::json!({
                    "error_code": "missing_checkpoint_witness_key",
                    "checkpoint_id": checkpoint_id,
                }));
            }
        }
    }

    let mut output = serde_json::json!({
        "checkpoint_id": checkpoint_id,
        "checkpoint_version": version,
        "status": status,
        "computed_digest": computed.to_hex(),
        "declared_digest": declared.to_hex(),
        "witness_count": witness_count,
        "verified": verified,
        "missing_key": missing_key,
    });
    if let Some(divergence) = first_divergence {
        output["first_divergence"] = divergence;
    }
    if let Some(gap) = evidence_gap {
        output["evidence_gap"] = serde_json::Value::String(gap);
    }
    println!("{output}");
    if status != "pass" {
        return Err(format!("checkpoint verification did not pass: {status}"));
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        std::process::exit(2);
    }
    let known = matches!(
        (
            args[0].as_str(),
            args.get(1).map(String::as_str).unwrap_or("")
        ),
        ("audit", "verify")
            | ("audit", "replay")
            | ("audit", "explain")
            | ("audit", "export-proof")
            | ("audit", "diff")
            | ("audit", "verify-checkpoint")
            | ("audit", "verify-archive")
    );
    if !known {
        usage();
        std::process::exit(2);
    }
    if let Err(error) = run(&args) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn value_of(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn print_reports(reports: &[AuditReport]) {
    for report in reports {
        match serde_json::to_string(report) {
            Ok(json) => println!("{json}"),
            Err(e) => eprintln!("report serialization error: {e}"),
        }
    }
}
