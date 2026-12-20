#![forbid(unsafe_code)]
//! CLI for audit / replay / explain / export. No write path to the kernel.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

use agentrsi_audit::{verify_jsonl, verify_stream, AuditReport, VerifyOptions};
use agentrsi_types::{EventEnvelope, PolicySnapshot, StreamId, StreamVersion};

fn load_policy(args: &[String]) -> Option<PolicySnapshot> {
    let path = value_of(args, "--policy")?;
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("cannot read policy {path}: {e}");
        std::process::exit(1);
    });
    let snapshot: PolicySnapshot = serde_json::from_str(&text).unwrap_or_else(|e| {
        eprintln!("invalid policy snapshot {path}: {e}");
        std::process::exit(1);
    });
    Some(snapshot)
}

fn usage() {
    eprintln!(
        "agentrsi <command> [args]\n\
         commands:\n\
           audit verify --store <path> [--policy <file>]  verify a JSONL event export\n\
           audit replay --stream <id> [--policy <file>]    replay a stream from JSONL on stdin\n\
           audit explain --event <id>       explain one event from stdin\n\
           audit export-proof --stream <id> export Merkle proof inputs (JSONL on stdin)\n\
           audit diff --stream <id> --snapshot <file>\n\
           audit verify-checkpoint --checkpoint <file>\n\
         "
    );
}

fn read_stdin() -> String {
    let mut input = String::new();
    let _ = io::stdin().read_to_string(&mut input);
    input
}

fn parse_envelopes(input: &str) -> Vec<EventEnvelope> {
    input
        .lines()
        .filter_map(|line| serde_json::from_str::<EventEnvelope>(line).ok())
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        std::process::exit(2);
    }
    let command = args[0].as_str();
    let subcommand = args.get(1).map(String::as_str).unwrap_or("");
    let result: Result<(), Box<dyn std::error::Error>> = match (command, subcommand) {
        ("audit", "verify") => {
            let path = value_of(&args, "--store").unwrap_or_default();
            let input = match std::fs::read_to_string(&path) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("cannot read {path}: {e}");
                    std::process::exit(1);
                }
            };
            let keys = BTreeMap::new();
            let lines: Vec<String> = input.lines().map(String::from).collect();
            let policy = load_policy(&args);
            let options = VerifyOptions {
                from: StreamVersion::ZERO,
                to: None,
                public_keys: &keys,
                policy: policy.as_ref(),
                tenant: None,
            };
            match verify_jsonl(&lines, &options) {
                Ok(reports) => {
                    print_reports(&reports);
                    if reports
                        .iter()
                        .any(|r| r.status != agentrsi_audit::AuditStatus::Pass)
                    {
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("audit error: {e}");
                    std::process::exit(1);
                }
            }
            Ok(())
        }
        ("audit", "replay") => {
            let stream = value_of(&args, "--stream").unwrap_or_default();
            let envelopes = parse_envelopes(&read_stdin());
            let keys = BTreeMap::new();
            let stream_envelopes: Vec<EventEnvelope> = envelopes
                .into_iter()
                .filter(|e| e.content.stream_id.as_str() == stream)
                .collect();
            let from = stream_envelopes
                .iter()
                .map(|e| e.content.stream_version)
                .min()
                .unwrap_or(StreamVersion::ZERO);
            let to = stream_envelopes
                .iter()
                .map(|e| e.content.stream_version)
                .max();
            let policy = load_policy(&args);
            let options = VerifyOptions {
                from,
                to,
                public_keys: &keys,
                policy: policy.as_ref(),
                tenant: None,
            };
            let stream_id = StreamId::from_verified(&stream);
            let report =
                verify_stream(&stream_id, &stream_envelopes, &options).unwrap_or_else(|e| {
                    eprintln!("replay error: {e}");
                    std::process::exit(1);
                });
            print_reports(std::slice::from_ref(&report));
            if report.status != agentrsi_audit::AuditStatus::Pass {
                std::process::exit(1);
            }
            Ok(())
        }
        ("audit", "explain") => {
            let event_id = value_of(&args, "--event").unwrap_or_default();
            let envelopes = parse_envelopes(&read_stdin());
            match envelopes
                .iter()
                .find(|e| e.content.event_id.as_str() == event_id)
            {
                Some(event) => {
                    let json = serde_json::to_string_pretty(event).unwrap_or_default();
                    println!("{json}");
                    Ok(())
                }
                None => {
                    eprintln!("event {event_id} not found");
                    std::process::exit(1);
                }
            }
        }
        ("audit", "export-proof") => {
            let stream = value_of(&args, "--stream").unwrap_or_default();
            let envelopes = parse_envelopes(&read_stdin());
            let hashes: Vec<String> = envelopes
                .iter()
                .filter(|e| e.content.stream_id.as_str() == stream)
                .map(|e| e.hash.to_hex())
                .collect();
            println!(
                "{}",
                serde_json::json!({ "stream": stream, "event_hashes": hashes })
            );
            Ok(())
        }
        ("audit", "diff") => {
            let stream = value_of(&args, "--stream").unwrap_or_default();
            let snapshot_path = value_of(&args, "--snapshot").unwrap_or_default();
            let envelopes = parse_envelopes(&read_stdin());
            let replay_head = envelopes
                .iter()
                .rev()
                .find(|e| e.content.stream_id.as_str() == stream)
                .map(|e| e.hash.to_hex())
                .unwrap_or_default();
            let snapshot: serde_json::Value = match std::fs::read_to_string(&snapshot_path) {
                Ok(v) => serde_json::from_str(&v).unwrap_or(serde_json::Value::Null),
                Err(_) => serde_json::Value::Null,
            };
            let snapshot_head = snapshot["head_hash"].as_str().unwrap_or("").to_string();
            let consistent = snapshot_head.is_empty() || snapshot_head == replay_head;
            println!(
                "{}",
                serde_json::json!({
                    "stream": stream,
                    "replay_head": replay_head,
                    "snapshot_head": snapshot_head,
                    "consistent": consistent,
                })
            );
            if !consistent {
                std::process::exit(1);
            }
            Ok(())
        }
        ("audit", "verify-checkpoint") => {
            let path = value_of(&args, "--checkpoint").unwrap_or_default();
            let text = match std::fs::read_to_string(&path) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("cannot read {path}: {e}");
                    std::process::exit(1);
                }
            };
            let checkpoint: serde_json::Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("invalid checkpoint JSON: {e}");
                    std::process::exit(1);
                }
            };
            let heads: Vec<(String, u64, agentrsi_types::Hash256)> =
                serde_json::from_value(checkpoint["stream_heads"].clone()).unwrap_or_default();
            let computed = agentrsi_evolution::checkpoint_digest(&heads).unwrap_or_default();
            let declared = checkpoint["digest"].as_str().unwrap_or("");
            let witness_count = checkpoint["witness_signatures"]
                .as_array()
                .map_or(0, Vec::len);
            let status = if witness_count == 0 {
                "missing_evidence"
            } else if computed.to_hex() == declared {
                "pass"
            } else {
                "fail"
            };
            println!(
                "{}",
                serde_json::json!({
                    "status": status,
                    "computed_digest": computed.to_hex(),
                    "declared_digest": declared,
                    "witness_count": witness_count,
                })
            );
            if status != "pass" {
                std::process::exit(1);
            }
            Ok(())
        }
        _ => {
            usage();
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
    let _ = io::stdout().flush();
}

fn value_of(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn print_reports(reports: &[AuditReport]) {
    for report in reports {
        let json = serde_json::to_string(report).unwrap_or_default();
        println!("{json}");
    }
}
