//! Compact Merkle inclusion and consistency proofs for the transparency log.
//!
//! The tree shape follows RFC 6962 §2.1: leaves are `H(leaf_domain || entry)`,
//! internal nodes are `H(node_domain || left || right)`, and a tree of `n > 1`
//! leaves splits at the largest power of two strictly smaller than `n`.
//! Unlike [`agentrsi_crypto::MerkleTree`] (whose odd-leaf duplication rule is
//! frozen by the cross-language golden vectors), this shape supports compact
//! append-only consistency proofs.
//!
//! Proof lists are ordered bottom-up (leaf level first), matching the
//! recursive construction below; verification mirrors that recursion so an
//! auditor can re-derive the root without trusting the prover.

use agentrsi_crypto::sha256;
use agentrsi_types::Hash256;
use thiserror::Error;

pub const TRANSPARENCY_LEAF_DOMAIN_V2: &[u8] = b"AgentRSI/transparency-leaf/v2\0";
pub const TRANSPARENCY_NODE_DOMAIN_V2: &[u8] = b"AgentRSI/transparency-node/v2\0";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MerkleError {
    #[error("merkle tree requires at least one leaf")]
    EmptyTree,
    #[error("leaf index {index} out of range for tree size {size}")]
    IndexOutOfRange { index: usize, size: usize },
    #[error("invalid tree sizes: old {old_size}, new {new_size}")]
    InvalidSizes { old_size: usize, new_size: usize },
}

/// Domain-separated leaf hash over an archive entry hash.
pub fn leaf_hash(entry_hash: &Hash256) -> Hash256 {
    let mut bytes = Vec::with_capacity(TRANSPARENCY_LEAF_DOMAIN_V2.len() + 32);
    bytes.extend_from_slice(TRANSPARENCY_LEAF_DOMAIN_V2);
    bytes.extend_from_slice(entry_hash.as_bytes());
    sha256(&bytes)
}

/// Domain-separated internal node hash.
pub fn node_hash(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut bytes = Vec::with_capacity(TRANSPARENCY_NODE_DOMAIN_V2.len() + 64);
    bytes.extend_from_slice(TRANSPARENCY_NODE_DOMAIN_V2);
    bytes.extend_from_slice(left.as_bytes());
    bytes.extend_from_slice(right.as_bytes());
    sha256(&bytes)
}

/// Largest power of two strictly smaller than `n` (requires `n >= 2`).
fn split(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut k = 1usize;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn mth(leaves: &[Hash256]) -> Hash256 {
    debug_assert!(!leaves.is_empty());
    if leaves.len() == 1 {
        return leaves[0];
    }
    let k = split(leaves.len());
    node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
}

fn leaves_of(entry_hashes: &[Hash256]) -> Vec<Hash256> {
    entry_hashes.iter().map(leaf_hash).collect()
}

/// Merkle root over archive entry hashes (must be non-empty).
pub fn merkle_root(entry_hashes: &[Hash256]) -> Result<Hash256, MerkleError> {
    if entry_hashes.is_empty() {
        return Err(MerkleError::EmptyTree);
    }
    Ok(mth(&leaves_of(entry_hashes)))
}

fn path(index: usize, leaves: &[Hash256]) -> Vec<Hash256> {
    if leaves.len() == 1 {
        return Vec::new();
    }
    let k = split(leaves.len());
    if index < k {
        let mut proof = path(index, &leaves[..k]);
        proof.push(mth(&leaves[k..]));
        proof
    } else {
        let mut proof = path(index - k, &leaves[k..]);
        proof.push(mth(&leaves[..k]));
        proof
    }
}

/// Inclusion proof (bottom-up siblings) for `entry_hashes[index]`.
pub fn inclusion_proof(
    entry_hashes: &[Hash256],
    index: usize,
) -> Result<Vec<Hash256>, MerkleError> {
    let size = entry_hashes.len();
    if size == 0 {
        return Err(MerkleError::EmptyTree);
    }
    if index >= size {
        return Err(MerkleError::IndexOutOfRange { index, size });
    }
    Ok(path(index, &leaves_of(entry_hashes)))
}

struct ProofCursor<'a> {
    items: &'a [Hash256],
    pos: usize,
}

impl<'a> ProofCursor<'a> {
    fn next(&mut self) -> Option<Hash256> {
        let item = self.items.get(self.pos).copied()?;
        self.pos += 1;
        Some(item)
    }

    fn exhausted(&self) -> bool {
        self.pos == self.items.len()
    }
}

fn recompute_inclusion(
    leaf: Hash256,
    index: usize,
    n: usize,
    cursor: &mut ProofCursor<'_>,
) -> Option<Hash256> {
    if n == 1 {
        return Some(leaf);
    }
    let k = split(n);
    if index < k {
        let left = recompute_inclusion(leaf, index, k, cursor)?;
        let right = cursor.next()?;
        Some(node_hash(&left, &right))
    } else {
        let right = recompute_inclusion(leaf, index - k, n - k, cursor)?;
        let left = cursor.next()?;
        Some(node_hash(&left, &right))
    }
}

/// Verify that `entry_hash` at `index` in a tree of `tree_size` leaves hashes
/// to `root` under the given inclusion `proof`, consuming the whole proof.
pub fn verify_inclusion_proof(
    entry_hash: &Hash256,
    index: usize,
    tree_size: usize,
    proof: &[Hash256],
    root: &Hash256,
) -> bool {
    if tree_size == 0 || index >= tree_size {
        return false;
    }
    let mut cursor = ProofCursor {
        items: proof,
        pos: 0,
    };
    match recompute_inclusion(leaf_hash(entry_hash), index, tree_size, &mut cursor) {
        Some(computed) => cursor.exhausted() && computed == *root,
        None => false,
    }
}

fn subproof(m: usize, leaves: &[Hash256], complete: bool) -> Vec<Hash256> {
    let n = leaves.len();
    if m == n {
        if complete {
            return Vec::new();
        }
        return vec![mth(leaves)];
    }
    let k = split(n);
    if m <= k {
        let mut proof = subproof(m, &leaves[..k], complete);
        proof.push(mth(&leaves[k..]));
        proof
    } else {
        let mut proof = subproof(m - k, &leaves[k..], false);
        proof.push(mth(&leaves[..k]));
        proof
    }
}

/// Consistency proof showing the tree of size `old_size` (a prefix of the
/// current log) is extended by the tree of size `entry_hashes.len()`.
pub fn consistency_proof(
    entry_hashes: &[Hash256],
    old_size: usize,
) -> Result<Vec<Hash256>, MerkleError> {
    let new_size = entry_hashes.len();
    if new_size == 0 || old_size == 0 || old_size > new_size {
        return Err(MerkleError::InvalidSizes { old_size, new_size });
    }
    if old_size == new_size {
        return Ok(Vec::new());
    }
    Ok(subproof(old_size, &leaves_of(entry_hashes), true))
}

fn recompute_consistency(
    m: usize,
    n: usize,
    complete: bool,
    old_root: &Hash256,
    cursor: &mut ProofCursor<'_>,
) -> Option<(Hash256, Hash256)> {
    if m == n {
        if complete {
            // The old tree is exactly this subtree; its root is the caller's
            // externally known old root.
            return Some((*old_root, *old_root));
        }
        let h = cursor.next()?;
        return Some((h, h));
    }
    let k = split(n);
    if m <= k {
        let (old_part, left_new) = recompute_consistency(m, k, complete, old_root, cursor)?;
        let right = cursor.next()?;
        Some((old_part, node_hash(&left_new, &right)))
    } else {
        let (old_right, right_new) = recompute_consistency(m - k, n - k, false, old_root, cursor)?;
        let left = cursor.next()?;
        Some((node_hash(&left, &old_right), node_hash(&left, &right_new)))
    }
}

/// Verify that `old_root` is the root of the first `old_size` leaves and
/// `new_root` is the root of the first `new_size` leaves, i.e. the log only
/// appended entries between the two tree heads.
pub fn verify_consistency_proof(
    old_size: usize,
    new_size: usize,
    old_root: &Hash256,
    new_root: &Hash256,
    proof: &[Hash256],
) -> bool {
    if old_size == 0 || new_size == 0 || old_size > new_size {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    let mut cursor = ProofCursor {
        items: proof,
        pos: 0,
    };
    match recompute_consistency(old_size, new_size, true, old_root, &mut cursor) {
        Some((computed_old, computed_new)) => {
            cursor.exhausted() && computed_old == *old_root && computed_new == *new_root
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(seed: u8) -> Hash256 {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = seed.wrapping_mul(31).wrapping_add(i as u8);
        }
        Hash256::from_bytes(bytes)
    }

    #[test]
    fn inclusion_roundtrips_for_all_indices_and_sizes() {
        for n in 1..=24usize {
            let entries: Vec<Hash256> = (0..n).map(|i| entry(i as u8 + 1)).collect();
            let root = merkle_root(&entries).unwrap();
            for index in 0..n {
                let proof = inclusion_proof(&entries, index).unwrap();
                assert!(
                    verify_inclusion_proof(&entries[index], index, n, &proof, &root),
                    "n={n} index={index}"
                );
                // Wrong index, wrong size, or wrong leaf must fail.
                if n > 1 {
                    let wrong_index = (index + 1) % n;
                    assert!(!verify_inclusion_proof(
                        &entries[index],
                        wrong_index,
                        n,
                        &proof,
                        &root
                    ));
                }
                let tampered = entry(200);
                assert!(!verify_inclusion_proof(&tampered, index, n, &proof, &root));
                let wrong_root = entry(201);
                assert!(!verify_inclusion_proof(
                    &entries[index],
                    index,
                    n,
                    &proof,
                    &wrong_root
                ));
                if !proof.is_empty() {
                    let mut bad = proof.clone();
                    bad[0] = entry(202);
                    assert!(!verify_inclusion_proof(
                        &entries[index],
                        index,
                        n,
                        &bad,
                        &root
                    ));
                    let mut short = proof.clone();
                    short.pop();
                    assert!(!verify_inclusion_proof(
                        &entries[index],
                        index,
                        n,
                        &short,
                        &root
                    ));
                }
            }
        }
    }

    #[test]
    fn consistency_roundtrips_for_all_sizes() {
        for n in 1..=20usize {
            let entries: Vec<Hash256> = (0..n).map(|i| entry(i as u8 + 1)).collect();
            let root_n = merkle_root(&entries).unwrap();
            for m in 1..=n {
                let root_m = merkle_root(&entries[..m]).unwrap();
                let proof = consistency_proof(&entries, m).unwrap();
                assert!(
                    verify_consistency_proof(m, n, &root_m, &root_n, &proof),
                    "m={m} n={n}"
                );
                let other = entry(203);
                assert!(!verify_consistency_proof(m, n, &other, &root_n, &proof));
                assert!(!verify_consistency_proof(m, n, &root_m, &other, &proof));
                if m < n {
                    assert!(!proof.is_empty());
                    // Truncated and extended proofs must fail.
                    let mut short = proof.clone();
                    short.pop();
                    assert!(!verify_consistency_proof(m, n, &root_m, &root_n, &short));
                    let mut long = proof.clone();
                    long.push(other);
                    assert!(!verify_consistency_proof(m, n, &root_m, &root_n, &long));
                    // A proof for the wrong old size must not verify.
                    if m > 1 {
                        let proof_other = consistency_proof(&entries, m - 1).unwrap();
                        assert!(!verify_consistency_proof(
                            m,
                            n,
                            &root_m,
                            &root_n,
                            &proof_other
                        ));
                    }
                }
                // Rollback / invalid sizes always fail.
                if m < n {
                    assert!(!verify_consistency_proof(n, m, &root_n, &root_m, &proof));
                }
                assert!(!verify_consistency_proof(
                    0,
                    n,
                    &Hash256::ZERO,
                    &root_n,
                    &proof
                ));
            }
        }
    }

    #[test]
    fn duplicate_and_power_of_two_shapes_are_consistent() {
        // n = 2^k exercises the "old tree is a complete subtree" branches;
        // n = 2^k + 1 exercises the right-edge split.
        for n in [2usize, 3, 4, 5, 8, 9, 16, 17] {
            let entries: Vec<Hash256> = (0..n).map(|i| entry(i as u8 + 40)).collect();
            let root_n = merkle_root(&entries).unwrap();
            for m in [1usize, n / 2, n - 1, n] {
                if m == 0 || m > n {
                    continue;
                }
                let root_m = merkle_root(&entries[..m]).unwrap();
                let proof = consistency_proof(&entries, m).unwrap();
                assert!(
                    verify_consistency_proof(m, n, &root_m, &root_n, &proof),
                    "m={m} n={n}"
                );
            }
        }
    }
}
