//! Adversarial tests for release manifest signing (ADR-015, AR-SC-01).
//! AR-SC-01: release manifests verify only with the registered key, the
//! exact manifest bytes and the release domain; every deviation fails closed.

use agentrsi_codec::SNAPSHOT_DOMAIN_V2;
use agentrsi_crypto::release_manifest::{
    keyring_from_seed_hex, sign_release_manifest, verify_release_manifest, ReleaseKeyring,
    ReleaseManifestError, ReleaseSignature, RELEASE_MANIFEST_DOMAIN_NAME,
};
use agentrsi_crypto::{public_key_hex, sha256_hex, sign_domain, signing_key_from_hex};

// Public, non-secret test-only seed; never used for a real release.
const SEED: &str = "6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c";
const OTHER_SEED: &str = "7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d";
const KEY_ID: &str = "release-drill";

fn manifest() -> &'static [u8] {
    b"{\"artifacts\":[],\"release\":\"drill-0.1.0\",\"schema_version\":1}\n"
}

fn keyring() -> ReleaseKeyring {
    keyring_from_seed_hex(SEED, KEY_ID).unwrap()
}

#[test]
fn ar_sc_01_release_manifest_round_trip_and_deterministic_encoding() {
    let signature = sign_release_manifest(SEED, KEY_ID, manifest()).unwrap();
    assert_eq!(signature.schema_version, 1);
    assert_eq!(signature.domain, RELEASE_MANIFEST_DOMAIN_NAME);
    assert_eq!(signature.algorithm, "ed25519");
    assert_eq!(signature.key_id, KEY_ID);
    assert_eq!(signature.manifest_sha256, sha256_hex(manifest()));
    let key = signing_key_from_hex(SEED).unwrap();
    assert_eq!(signature.public_key_hex, public_key_hex(&key));
    verify_release_manifest(&keyring(), manifest(), &signature).unwrap();

    // Deterministic: signing the same bytes twice yields identical records.
    let again = sign_release_manifest(SEED, KEY_ID, manifest()).unwrap();
    assert_eq!(signature, again);
    assert_eq!(signature.to_json_string(), again.to_json_string());

    // JSON round trip preserves every field and still verifies.
    let parsed = ReleaseSignature::from_json_str(&signature.to_json_string()).unwrap();
    assert_eq!(parsed, signature);
    verify_release_manifest(&keyring(), manifest(), &parsed).unwrap();

    let keyring_text = keyring().to_json_string();
    let parsed_keyring = ReleaseKeyring::from_json_str(&keyring_text).unwrap();
    assert_eq!(parsed_keyring, keyring());
    assert_eq!(parsed_keyring.to_json_string(), keyring_text);
    assert_eq!(parsed_keyring.keys.len(), 1);
    assert_eq!(parsed_keyring.keys[0].key_id, KEY_ID);
    assert_eq!(
        parsed_keyring.keys[0].public_key_hex,
        signature.public_key_hex
    );
}

#[test]
fn ar_sc_01_tampered_manifest_key_or_signature_fails_closed() {
    let signature = sign_release_manifest(SEED, KEY_ID, manifest()).unwrap();
    let keyring = keyring();

    // One byte of the manifest changes: both digest and signature break.
    let mut tampered = manifest().to_vec();
    tampered[2] = b'X';
    let err = verify_release_manifest(&keyring, &tampered, &signature).unwrap_err();
    assert!(matches!(err, ReleaseManifestError::Fail(ref msg) if msg.contains("sha256 mismatch")));

    // Digest updated to match tampered bytes, but signature stays old.
    let mut resign_claim = signature.clone();
    resign_claim.manifest_sha256 = sha256_hex(&tampered);
    let err = verify_release_manifest(&keyring, &tampered, &resign_claim).unwrap_err();
    assert!(
        matches!(err, ReleaseManifestError::Fail(ref msg) if msg.contains("signature invalid"))
    );

    // Signature from a different key claiming the registered public key.
    let foreign = sign_release_manifest(OTHER_SEED, KEY_ID, manifest()).unwrap();
    let mut swapped = foreign.clone();
    swapped.public_key_hex = signature.public_key_hex.clone();
    let err = verify_release_manifest(&keyring, manifest(), &swapped).unwrap_err();
    assert!(
        matches!(err, ReleaseManifestError::Fail(ref msg) if msg.contains("signature invalid"))
    );

    // Signature from a different key honestly naming its own public key is
    // caught by the registered-key comparison, and a keyring that registers
    // the other key rejects the original signature the same way.
    let err = verify_release_manifest(&keyring, manifest(), &foreign).unwrap_err();
    assert!(matches!(err, ReleaseManifestError::Fail(ref msg) if msg.contains("public key")));
    let other_keyring = keyring_from_seed_hex(OTHER_SEED, KEY_ID).unwrap();
    let err = verify_release_manifest(&other_keyring, manifest(), &signature).unwrap_err();
    assert!(matches!(err, ReleaseManifestError::Fail(ref msg) if msg.contains("public key")));

    // Unknown key id is missing evidence, not a silent pass.
    let mut unknown_key = signature.clone();
    unknown_key.key_id = "release-unregistered".into();
    let err = verify_release_manifest(&keyring, manifest(), &unknown_key).unwrap_err();
    assert!(matches!(err, ReleaseManifestError::MissingEvidence(_)));

    // Empty keyring means the key is missing.
    let empty = ReleaseKeyring::from_json_str(&format!(
        "{{\"domain\":\"{RELEASE_MANIFEST_DOMAIN_NAME}\",\"keys\":[],\"schema_version\":1}}"
    ))
    .unwrap();
    let err = verify_release_manifest(&empty, manifest(), &signature).unwrap_err();
    assert!(matches!(err, ReleaseManifestError::MissingEvidence(_)));

    // A signature over a manifest under another domain must not verify.
    let key = signing_key_from_hex(SEED).unwrap();
    let mut cross_domain = signature.clone();
    cross_domain.signature_hex = sign_domain(&key, SNAPSHOT_DOMAIN_V2, manifest());
    let err = verify_release_manifest(&keyring, manifest(), &cross_domain).unwrap_err();
    assert!(
        matches!(err, ReleaseManifestError::Fail(ref msg) if msg.contains("signature invalid"))
    );

    // Flipping a signature nibble fails.
    let mut flipped = signature.clone();
    let mut chars: Vec<char> = flipped.signature_hex.chars().collect();
    chars[0] = if chars[0] == '0' { '1' } else { '0' };
    flipped.signature_hex = chars.into_iter().collect();
    let err = verify_release_manifest(&keyring, manifest(), &flipped).unwrap_err();
    assert!(matches!(err, ReleaseManifestError::Fail(_)));
}

#[test]
fn ar_sc_01_malformed_records_are_rejected_not_defaulted() {
    let signature = sign_release_manifest(SEED, KEY_ID, manifest()).unwrap();
    let text = signature.to_json_string();

    // Wrong domain string inside the record is rejected at parse time.
    let wrong_domain = text.replace(RELEASE_MANIFEST_DOMAIN_NAME, "AgentRSI/event/v2");
    assert!(matches!(
        ReleaseSignature::from_json_str(&wrong_domain),
        Err(ReleaseManifestError::Fail(_))
    ));

    // Unknown extra field is rejected (no ignored fields).
    let with_extra = text.replace("{\n", "{\n  \"note\": \"x\",\n");
    assert!(matches!(
        ReleaseSignature::from_json_str(&with_extra),
        Err(ReleaseManifestError::Fail(_))
    ));

    // Uppercase hex is rejected; so is a truncated signature.
    let upper = text.replace(
        &signature.signature_hex,
        &signature.signature_hex.to_uppercase(),
    );
    assert!(matches!(
        ReleaseSignature::from_json_str(&upper),
        Err(ReleaseManifestError::Fail(_))
    ));
    let mut short = signature.clone();
    short.signature_hex.pop();
    assert!(matches!(
        ReleaseSignature::from_json_str(&short.to_json_string()),
        Err(ReleaseManifestError::Fail(_))
    ));

    // Unsupported schema versions are rejected.
    let wrong_schema = text.replace("\"schema_version\": 1", "\"schema_version\": 2");
    assert!(matches!(
        ReleaseSignature::from_json_str(&wrong_schema),
        Err(ReleaseManifestError::Fail(_))
    ));

    // Non-ed25519 algorithms are rejected.
    let wrong_alg = text.replace("\"algorithm\": \"ed25519\"", "\"algorithm\": \"rsa\"");
    assert!(matches!(
        ReleaseSignature::from_json_str(&wrong_alg),
        Err(ReleaseManifestError::Fail(_))
    ));

    // Duplicate key ids in a keyring are rejected.
    let key = keyring().keys[0].clone();
    let duplicate = format!(
        "{{\"domain\":\"{RELEASE_MANIFEST_DOMAIN_NAME}\",\"keys\":[{{\"key_id\":\"{}\",\"public_key_hex\":\"{}\"}},{{\"key_id\":\"{}\",\"public_key_hex\":\"{}\"}}],\"schema_version\":1}}",
        key.key_id, key.public_key_hex, key.key_id, key.public_key_hex
    );
    assert!(matches!(
        ReleaseKeyring::from_json_str(&duplicate),
        Err(ReleaseManifestError::Fail(_))
    ));

    // Not JSON / non-object / wrong field type all fail.
    for bad in ["{", "[]", "{\"schema_version\":1}", "null"] {
        assert!(ReleaseSignature::from_json_str(bad).is_err());
        assert!(ReleaseKeyring::from_json_str(bad).is_err());
    }
    assert!(sign_release_manifest("not-hex", KEY_ID, manifest()).is_err());
    assert!(sign_release_manifest(SEED, "", manifest()).is_err());
}
