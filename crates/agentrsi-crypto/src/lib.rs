#![forbid(unsafe_code)]
//! Hashing, signatures and Merkle proofs.
//!
//! All hash inputs are domain-separated. Strings are hashed as UTF-8 bytes;
//! hashes are lowercase hex on the wire.

use agentrsi_codec::{CanonicalV1Legacy, CanonicalV2};
use agentrsi_types::{EventContent, EventEnvelope, EventSignature, Hash256};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

pub mod release_manifest;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid signature encoding: {0}")]
    InvalidSignature(String),
    #[error("invalid key encoding: {0}")]
    InvalidKey(String),
    #[error("event hash does not match content")]
    HashMismatch,
    #[error("codec error: {0}")]
    Codec(String),
    #[error("Merkle tree requires at least one leaf")]
    EmptyMerkleTree,
}

impl From<agentrsi_codec::CodecError> for CryptoError {
    fn from(value: agentrsi_codec::CodecError) -> Self {
        Self::Codec(value.to_string())
    }
}

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------

pub fn sha256(bytes: &[u8]) -> Hash256 {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Hash256::from_bytes(hasher.finalize().into())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    sha256(bytes).to_hex()
}

/// Hash of a v2 event content: `SHA256("AgentRSI/event/v2\0" || canonical)`.
pub fn event_hash_v2(content: &EventContent) -> Result<Hash256, CryptoError> {
    let bytes = CanonicalV2::encode_event_content(content)?;
    Ok(sha256(&CanonicalV2::domain_prefixed_event(&bytes)))
}

/// Legacy v1 hash from raw fields. Used by the read-only verifier.
#[allow(clippy::too_many_arguments)]
pub fn event_hash_v1_legacy(
    event_id: &str,
    concept_id: &str,
    event_type: &str,
    actor: &str,
    timestamp: &str,
    payload: &serde_json::Value,
    previous_event_id: Option<&str>,
    prev_hash: &str,
) -> Hash256 {
    let bytes = CanonicalV1Legacy::event_content_bytes(
        event_id,
        concept_id,
        event_type,
        actor,
        timestamp,
        payload,
        previous_event_id,
        prev_hash,
    );
    sha256(&bytes)
}

/// Bind an envelope to its content by recomputing the hash.
pub fn verify_event_hash(envelope: &EventEnvelope) -> Result<(), CryptoError> {
    let expected = event_hash_v2(&envelope.content)?;
    if expected == envelope.hash {
        Ok(())
    } else {
        Err(CryptoError::HashMismatch)
    }
}

// ---------------------------------------------------------------------------
// Ed25519
// ---------------------------------------------------------------------------

pub fn generate_signing_key() -> SigningKey {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    SigningKey::from_bytes(&bytes)
}

pub fn signing_key_from_hex(hex_key: &str) -> Result<SigningKey, CryptoError> {
    let bytes =
        decode_hex_fixed::<32>(hex_key).map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
    Ok(SigningKey::from_bytes(&bytes))
}

pub fn public_key_hex(key: &SigningKey) -> String {
    hex_encode(key.verifying_key().as_bytes())
}

pub fn signature_hex(signature: &Signature) -> String {
    hex_encode(&signature.to_bytes())
}

/// Sign a domain-separated event hash.
pub fn sign_event_hash(key: &SigningKey, hash: Hash256) -> EventSignature {
    let domain = CanonicalV2::domain_prefixed_signature(hash);
    let signature = key.sign(&domain);
    EventSignature {
        // The signer DID is supplied by the caller at construction; this helper
        // returns an empty signer intentionally so it cannot be mistaken for
        // an authenticated claim.
        signer: agentrsi_types::ActorId::from_verified(""),
        key_version: 1,
        signature_hex: signature_hex(&signature),
    }
}

pub fn sign_event_hash_for(
    key: &SigningKey,
    signer: agentrsi_types::ActorId,
    key_version: u32,
    hash: Hash256,
) -> EventSignature {
    let domain = CanonicalV2::domain_prefixed_signature(hash);
    let signature = key.sign(&domain);
    EventSignature {
        signer,
        key_version,
        signature_hex: signature_hex(&signature),
    }
}

/// Event signing identity held by the runtime / binding boundary. The private
/// key never enters the event store: only the resulting `EventSignature` is
/// persisted with the envelope.
#[derive(Clone)]
pub struct EventSigner {
    signer: agentrsi_types::ActorId,
    key_version: u32,
    key: SigningKey,
}

impl EventSigner {
    pub fn new(signer: agentrsi_types::ActorId, key_version: u32, key: SigningKey) -> Self {
        Self {
            signer,
            key_version,
            key,
        }
    }

    /// Build from a 64-char lowercase/uppercase hex-ed25519 secret seed.
    pub fn from_seed_hex(
        signer: agentrsi_types::ActorId,
        key_version: u32,
        secret_hex: &str,
    ) -> Result<Self, CryptoError> {
        if signer.as_str().trim().is_empty() {
            return Err(CryptoError::InvalidKey(
                "signer id must not be empty".into(),
            ));
        }
        if key_version == 0 {
            return Err(CryptoError::InvalidKey("key_version must be >= 1".into()));
        }
        let seed = decode_hex_fixed::<32>(secret_hex)
            .map_err(|e| CryptoError::InvalidKey(format!("bad secret seed: {e}")))?;
        Ok(Self::new(
            signer,
            key_version,
            SigningKey::from_bytes(&seed),
        ))
    }

    pub fn signer(&self) -> &agentrsi_types::ActorId {
        &self.signer
    }

    pub fn key_version(&self) -> u32 {
        self.key_version
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    pub fn public_key_hex(&self) -> String {
        hex_encode(self.verifying_key().as_bytes())
    }

    pub fn sign_event_hash(&self, hash: Hash256) -> EventSignature {
        sign_event_hash_for(&self.key, self.signer.clone(), self.key_version, hash)
    }
}

pub fn verify_event_signature(
    public_key: &VerifyingKey,
    signature: &EventSignature,
    hash: Hash256,
) -> Result<(), CryptoError> {
    let domain = CanonicalV2::domain_prefixed_signature(hash);
    let sig_bytes = decode_hex_fixed::<64>(&signature.signature_hex)
        .map_err(|e| CryptoError::InvalidSignature(e.to_string()))?;
    let sig = Signature::from_bytes(&sig_bytes);
    public_key
        .verify(&domain, &sig)
        .map_err(|_| CryptoError::InvalidSignature("verification failed".into()))
}

/// Sign an arbitrary domain-separated payload (approvals, checkpoints).
pub fn sign_domain(key: &SigningKey, domain: &[u8], message: &[u8]) -> String {
    let mut bytes = Vec::with_capacity(domain.len() + message.len());
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(message);
    signature_hex(&key.sign(&bytes))
}

pub fn verify_domain(
    public_key: &VerifyingKey,
    domain: &[u8],
    message: &[u8],
    signature_hex_value: &str,
) -> Result<(), CryptoError> {
    let mut bytes = Vec::with_capacity(domain.len() + message.len());
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(message);
    let sig_bytes = decode_hex_fixed::<64>(signature_hex_value)
        .map_err(|e| CryptoError::InvalidSignature(e.to_string()))?;
    public_key
        .verify(&bytes, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| CryptoError::InvalidSignature("verification failed".into()))
}

fn decode_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], String> {
    if s.len() != N * 2 {
        return Err(format!("expected {} hex chars, got {}", N * 2, s.len()));
    }
    let mut out = [0u8; N];
    let bytes = s.as_bytes();
    for i in 0..N {
        let hi = hex_val(bytes[2 * i]).ok_or_else(|| format!("bad hex at {}", 2 * i))?;
        let lo = hex_val(bytes[2 * i + 1]).ok_or_else(|| format!("bad hex at {}", 2 * i + 1))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// Merkle tree — matches Python MerkleTree exactly, including odd-leaf
// duplication (the last leaf is paired with itself).
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MerkleSide {
    Left,
    Right,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub leaf_hash: Hash256,
    pub siblings: Vec<(Hash256, MerkleSide)>,
    pub root: Hash256,
}

#[derive(Clone, Debug)]
pub struct MerkleTree {
    levels: Vec<Vec<Hash256>>,
}

impl MerkleTree {
    pub fn new(leaves: &[Hash256]) -> Result<Self, CryptoError> {
        if leaves.is_empty() {
            return Err(CryptoError::EmptyMerkleTree);
        }
        let mut levels = vec![leaves.to_vec()];
        let mut current = leaves.to_vec();
        while current.len() > 1 {
            let mut next = Vec::with_capacity(current.len().div_ceil(2));
            for pair in current.chunks(2) {
                let left = pair[0];
                let right = pair.get(1).copied().unwrap_or(left);
                next.push(hash_pair(left, right));
            }
            current = next;
            levels.push(current.clone());
        }
        Ok(Self { levels })
    }

    pub fn root(&self) -> Hash256 {
        self.levels.last().expect("non-empty tree")[0]
    }

    pub fn proof(&self, index: usize) -> Result<MerkleProof, CryptoError> {
        if index >= self.levels[0].len() {
            return Err(CryptoError::InvalidSignature(
                "leaf index out of range".into(),
            ));
        }
        let mut siblings = Vec::new();
        let mut idx = index;
        for level in &self.levels[..self.levels.len() - 1] {
            if idx.is_multiple_of(2) {
                let sibling_idx = idx + 1;
                if sibling_idx < level.len() {
                    siblings.push((level[sibling_idx], MerkleSide::Right));
                } else {
                    siblings.push((level[idx], MerkleSide::Right));
                }
            } else {
                siblings.push((level[idx - 1], MerkleSide::Left));
            }
            idx /= 2;
        }
        Ok(MerkleProof {
            leaf_index: index,
            leaf_hash: self.levels[0][index],
            siblings,
            root: self.root(),
        })
    }

    pub fn verify_proof(proof: &MerkleProof) -> bool {
        let mut current = proof.leaf_hash;
        for (sibling, side) in &proof.siblings {
            current = match side {
                MerkleSide::Left => hash_pair(*sibling, current),
                MerkleSide::Right => hash_pair(current, *sibling),
            };
        }
        current == proof.root
    }
}

pub fn hash_pair(left: Hash256, right: Hash256) -> Hash256 {
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(left.as_bytes());
    bytes.extend_from_slice(right.as_bytes());
    sha256(&bytes)
}

/// Merkle root over event hashes in insertion order.
pub fn chain_merkle_root(event_hashes: &[Hash256]) -> Result<Hash256, CryptoError> {
    Ok(MerkleTree::new(event_hashes)?.root())
}

#[cfg(test)]
mod tests;
