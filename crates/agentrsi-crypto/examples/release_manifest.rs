//! CLI for release manifest signing / verification (ADR-015 supply-chain gate).
//!
//! ```text
//! release_manifest sign   --key-seed-hex <hex> --key-id <id> --manifest <file> [--out <file>]
//! release_manifest verify --keyring <json> --manifest <file> --signature <json>
//! release_manifest pubkey --key-seed-hex <hex> --key-id <id> [--out <file>]
//! ```
//!
//! `verify` prints `{"status":"pass"}` and exits 0 only when the manifest
//! hash, registered key and domain-separated Ed25519 signature all verify;
//! otherwise it prints `missing_evidence` or `fail` with `first_divergence`
//! and exits non-zero.

use agentrsi_crypto::release_manifest::{
    keyring_from_seed_hex, sign_release_manifest, verify_release_manifest, ReleaseKeyring,
    ReleaseManifestError, ReleaseSignature,
};
use std::fs;
use std::process::ExitCode;

fn fail(status: &str, code: &str, detail: &str) -> ExitCode {
    let value = serde_json::json!({
        "status": status,
        "first_divergence": { "error_code": code, "detail": detail },
    });
    println!("{value}");
    ExitCode::from(1)
}

fn report(error: ReleaseManifestError) -> ExitCode {
    match error {
        ReleaseManifestError::MissingEvidence(detail) => {
            fail("missing_evidence", "missing_evidence", &detail)
        }
        ReleaseManifestError::Fail(detail) => fail("fail", "release_manifest_invalid", &detail),
    }
}

type ParsedArgs = (Vec<(String, String)>, Vec<String>);

fn parse_args(args: &[String]) -> Result<ParsedArgs, String> {
    let mut flags = Vec::new();
    let mut positional = Vec::new();
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        if let Some(name) = arg.strip_prefix("--") {
            let value = iter
                .next()
                .ok_or_else(|| format!("flag --{name} requires a value"))?;
            flags.push((name.to_string(), value.clone()));
        } else {
            positional.push(arg.clone());
        }
    }
    Ok((flags, positional))
}

fn flag<'a>(flags: &'a [(String, String)], name: &str) -> Result<&'a str, String> {
    flags
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
        .ok_or_else(|| format!("missing required flag --{name}"))
}

fn optional_flag<'a>(flags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    flags
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn read_file(path: &str, what: &str) -> Result<Vec<u8>, ReleaseManifestError> {
    fs::read(path).map_err(|e| {
        ReleaseManifestError::MissingEvidence(format!("cannot read {what} `{path}`: {e}"))
    })
}

fn write_out(path: &str, text: &str) -> Result<(), ReleaseManifestError> {
    fs::write(path, text)
        .map_err(|e| ReleaseManifestError::MissingEvidence(format!("cannot write `{path}`: {e}")))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (flags, positional) = match parse_args(&args) {
        Ok(parts) => parts,
        Err(message) => return fail("fail", "invalid_arguments", &message),
    };
    let Some(command) = positional.first() else {
        return fail(
            "fail",
            "invalid_arguments",
            "usage: release_manifest <sign|verify|pubkey> ...",
        );
    };
    match command.as_str() {
        "sign" => {
            let (seed, key_id, manifest_path) = match (
                flag(&flags, "key-seed-hex"),
                flag(&flags, "key-id"),
                flag(&flags, "manifest"),
            ) {
                (Ok(seed), Ok(key_id), Ok(path)) => (seed, key_id, path),
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                    return fail("fail", "invalid_arguments", &e)
                }
            };
            let manifest = match read_file(manifest_path, "manifest") {
                Ok(bytes) => bytes,
                Err(error) => return report(error),
            };
            let signature = match sign_release_manifest(seed, key_id, &manifest) {
                Ok(signature) => signature,
                Err(error) => return report(error),
            };
            let text = signature.to_json_string();
            if let Some(out) = optional_flag(&flags, "out") {
                if let Err(error) = write_out(out, &text) {
                    return report(error);
                }
            }
            print!("{text}");
            ExitCode::SUCCESS
        }
        "pubkey" => {
            let (seed, key_id) = match (flag(&flags, "key-seed-hex"), flag(&flags, "key-id")) {
                (Ok(seed), Ok(key_id)) => (seed, key_id),
                (Err(e), _) | (_, Err(e)) => return fail("fail", "invalid_arguments", &e),
            };
            let keyring = match keyring_from_seed_hex(seed, key_id) {
                Ok(keyring) => keyring,
                Err(error) => return report(error),
            };
            let text = keyring.to_json_string();
            if let Some(out) = optional_flag(&flags, "out") {
                if let Err(error) = write_out(out, &text) {
                    return report(error);
                }
            }
            print!("{text}");
            ExitCode::SUCCESS
        }
        "verify" => {
            let (keyring_path, manifest_path, signature_path) = match (
                flag(&flags, "keyring"),
                flag(&flags, "manifest"),
                flag(&flags, "signature"),
            ) {
                (Ok(k), Ok(m), Ok(s)) => (k, m, s),
                _ => {
                    return fail(
                        "fail",
                        "invalid_arguments",
                        "verify requires --keyring --manifest --signature",
                    )
                }
            };
            let keyring_bytes = match read_file(keyring_path, "keyring") {
                Ok(bytes) => bytes,
                Err(error) => return report(error),
            };
            let manifest = match read_file(manifest_path, "manifest") {
                Ok(bytes) => bytes,
                Err(error) => return report(error),
            };
            let signature_bytes = match read_file(signature_path, "signature") {
                Ok(bytes) => bytes,
                Err(error) => return report(error),
            };
            let keyring_text = match String::from_utf8(keyring_bytes) {
                Ok(text) => text,
                Err(_) => return fail("fail", "release_manifest_invalid", "keyring is not UTF-8"),
            };
            let signature_text = match String::from_utf8(signature_bytes) {
                Ok(text) => text,
                Err(_) => {
                    return fail(
                        "fail",
                        "release_manifest_invalid",
                        "signature record is not UTF-8",
                    )
                }
            };
            let keyring = match ReleaseKeyring::from_json_str(&keyring_text) {
                Ok(keyring) => keyring,
                Err(error) => return report(error),
            };
            let signature = match ReleaseSignature::from_json_str(&signature_text) {
                Ok(signature) => signature,
                Err(error) => return report(error),
            };
            match verify_release_manifest(&keyring, &manifest, &signature) {
                Ok(()) => {
                    let value = serde_json::json!({
                        "status": "pass",
                        "key_id": signature.key_id,
                        "manifest_sha256": signature.manifest_sha256,
                    });
                    println!("{value}");
                    ExitCode::SUCCESS
                }
                Err(error) => report(error),
            }
        }
        other => fail(
            "fail",
            "invalid_arguments",
            &format!("unknown subcommand `{other}`"),
        ),
    }
}
