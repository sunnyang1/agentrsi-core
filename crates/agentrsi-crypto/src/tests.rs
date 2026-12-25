use super::*;

#[test]
fn sha256_known_vector() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn legacy_hash_matches_python_golden_vector() {
    let payload = serde_json::json!({
        "objective": "demo",
        "required_capabilities": ["related-to"],
        "priority": 0
    });
    let hash = event_hash_v1_legacy(
        "evt-0001",
        "task:task-01",
        "task_create",
        "planner",
        "2026-01-01T00:00:00+00:00",
        &payload,
        None,
        "",
    );
    assert_eq!(
        hash.to_hex(),
        "8342c6a79a50bacaa8444866b9b1f56b684363735dbe69f8daa53ce8f6d26a1a"
    );
}

#[test]
fn ed25519_sign_verify_roundtrip() {
    let key = generate_signing_key();
    let hash = sha256(b"test");
    let sig = sign_event_hash_for(
        &key,
        agentrsi_types::ActorId::new("did:key:zAlice").unwrap(),
        1,
        hash,
    );
    verify_event_signature(&key.verifying_key(), &sig, hash).unwrap();
    assert!(verify_event_signature(&key.verifying_key(), &sig, sha256(b"other")).is_err());
}

#[test]
fn merkle_matches_python_golden_vector() {
    let hashes = [
        "d8b790fd1ad824ce64c0a296423e3fd644b15d43c8288499dfba74184b4ba471",
        "c9d8ae6a36bcda24d07ba45b27c16daf4a12cdceb00e39105521c5fd48f2acfb",
        "33d34182a3bec75c14b572ab17d3e692b4e205685a79ca892918db1a267c50ad",
        "ae953541a5e8655a30fac37e3e6946c6899513c581d3ab1b38a276590e21f4fc",
        "0ef2e8902194e1ca3d84788159ee45b27493c1d1a8a73c8e34be51231df619cb",
    ]
    .map(|h| Hash256::from_hex(h).unwrap());
    let tree = MerkleTree::new(&hashes).unwrap();
    assert_eq!(
        tree.root().to_hex(),
        "e31dd30a3d79ae9b799018da2f0b1059858679caf045e2f294071e4d7656fade"
    );
    let proof = tree.proof(1).unwrap();
    assert!(MerkleTree::verify_proof(&proof));
    assert_eq!(proof.siblings.len(), 3);
    assert_eq!(
        proof.siblings[0].0.to_hex(),
        "d8b790fd1ad824ce64c0a296423e3fd644b15d43c8288499dfba74184b4ba471"
    );
}
