//! The XMSS hash layer: SHA-256 with the project’s domain-separated byte encodings.
//!
//! Every hash input starts with the public parameter and a one-byte tweak,
//! which separates the four call sites. Chain, leaf and message hashes then
//! carry the epoch; a tree hash carries its level and index instead, after a
//! constant 64-byte prefix whose midstate is computed once per circuit.

use super::{DIGEST_LEN, Digest, Message, PUBLIC_PARAM_LEN, PublicParam, Randomness, V};
use crate::hashes::SHA256_IV;
use sha2::{Digest as _, Sha256, block_api::compress256};
/// Tweak of a chain step.
pub const TWEAK_CHAIN: u8 = 0x00;
/// Tweak of a WOTS public-key (Merkle leaf) hash.
pub const TWEAK_LEAF: u8 = 0x01;
/// Tweak of the message hash.
pub const TWEAK_MESSAGE: u8 = 0x02;
/// Tweak of an internal Merkle node.
pub const TWEAK_TREE: u8 = 0x03;

/// The bytes before a chain, leaf or message payload: `pp || tweak || epoch`.
pub const PREFIX_LEN: usize = PUBLIC_PARAM_LEN + 1 + 4;

/// The constant first block of a tree hash.
pub const TREE_PREFIX_LEN: usize = 64;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn truncate(h: &[u8; 32]) -> Digest {
    h[..DIGEST_LEN]
        .try_into()
        .expect("a digest is a prefix of the hash")
}

pub fn prefix(pp: &PublicParam, tweak: u8, epoch: u32) -> [u8; PREFIX_LEN] {
    let mut out = [0u8; PREFIX_LEN];
    out[..PUBLIC_PARAM_LEN].copy_from_slice(pp);
    out[PUBLIC_PARAM_LEN] = tweak;
    out[PUBLIC_PARAM_LEN + 1..].copy_from_slice(&epoch.to_le_bytes());
    out
}

/// SHA-256(pp || 02 || epoch || randomness || message), the full digest. The
/// encoding reads its first [`super::MESSAGE_DIGEST_LEN`] bytes.
pub fn message_hash(
    pp: &PublicParam,
    epoch: u32,
    randomness: &Randomness,
    message: &Message,
) -> [u8; 32] {
    sha256(&[&prefix(pp, TWEAK_MESSAGE, epoch), randomness, message])
}

/// SHA-256(pp || 00 || epoch || x || chain || position), truncated.
/// `position` is the chain position this step lands on.
pub fn chain_hash(pp: &PublicParam, epoch: u32, x: &Digest, chain: u8, position: u8) -> Digest {
    truncate(&sha256(&[
        &prefix(pp, TWEAK_CHAIN, epoch),
        x,
        &[chain, position],
    ]))
}

/// SHA-256(pp || 01 || epoch || ends), truncated: the Merkle leaf.
pub fn leaf_hash(pp: &PublicParam, epoch: u32, ends: &[Digest; V]) -> Digest {
    let mut h = Sha256::new();
    h.update(prefix(pp, TWEAK_LEAF, epoch));
    for end in ends {
        h.update(end);
    }
    truncate(&h.finalize().into())
}

/// `pp || 03 || 0^39`, the first block of every tree hash.
pub fn tree_prefix(pp: &PublicParam) -> [u8; TREE_PREFIX_LEN] {
    let mut out = [0u8; TREE_PREFIX_LEN];
    out[..PUBLIC_PARAM_LEN].copy_from_slice(pp);
    out[PUBLIC_PARAM_LEN] = TWEAK_TREE;
    out
}

/// The SHA-256 state after [`tree_prefix`].
pub fn tree_midstate(pp: &PublicParam) -> [u32; 8] {
    let mut st = SHA256_IV;
    compress256(&mut st, &[tree_prefix(pp)]);
    st
}

/// SHA-256(tree_prefix || level || index || left || right), truncated.
/// `level` is the children's level, 0 for a parent of two leaves, and `index`
/// is the parent's index within its own level.
pub fn tree_hash(pp: &PublicParam, level: u8, index: u32, left: &Digest, right: &Digest) -> Digest {
    truncate(&sha256(&[
        &tree_prefix(pp),
        &[level],
        &index.to_le_bytes(),
        left,
        right,
    ]))
}
