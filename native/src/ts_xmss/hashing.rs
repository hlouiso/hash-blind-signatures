//! The XMSS hash layer: SHA-256 with the project’s domain-separated byte encodings.
//!
//! These are the tweakable hash H_tw. Every input starts with the tag block
//! [`TAG_TW`], then P and the one-byte tag of the tweak, which separates the
//! four kinds of hash call.
//! Chain, leaf and message hashes then carry the epoch; a tree hash carries
//! its level and index instead, after a 64-byte prefix that is constant per
//! key and whose midstate is computed once per circuit. The tag block is
//! constant, so every hash resumes from [`tw_midstate`] and the tag costs no
//! compression.

use std::sync::LazyLock;

use super::{DIGEST_LEN, Digest, Message, PUBLIC_PARAM_LEN, PublicParam, Randomness, V};
use crate::commitment::{TAG_BYTES, tag_block, tag_midstate};
use sha2::block_api::compress256;

/// The tag block that starts every input of H_tw. Its label differs from those
/// of the commitment's tag blocks (`crate::commitment::XMSS_TAGS`).
pub const TAG_TW: [u8; TAG_BYTES] = tag_block(b"blind-xmss/sha256/v1/tweakable-hash");

static TW_MIDSTATE: LazyLock<[u32; 8]> = LazyLock::new(|| tag_midstate(&TAG_TW));

/// The SHA-256 state after [`TAG_TW`].
pub fn tw_midstate() -> [u32; 8] {
    *TW_MIDSTATE
}

/// Tag of a chain step's tweak.
pub const TWEAK_CHAIN: u8 = 0x00;
/// Tag of the tweak of a WOTS public-key (Merkle leaf) hash.
pub const TWEAK_LEAF: u8 = 0x01;
/// Tag of the message hash's tweak.
pub const TWEAK_MESSAGE: u8 = 0x02;
/// Tag of an internal Merkle node's tweak.
pub const TWEAK_TREE: u8 = 0x03;

/// The bytes before a chain, leaf or message payload: `pp || tag || epoch`.
pub const PREFIX_LEN: usize = PUBLIC_PARAM_LEN + 1 + 4;

/// The per-key block of a tree hash after [`TAG_TW`].
pub const TREE_PREFIX_LEN: usize = 64;

/// The bytes that [`tree_midstate`] has absorbed.
pub const TREE_MIDSTATE_BYTES: usize = TAG_BYTES + TREE_PREFIX_LEN;

/// SHA-256(TAG_TW || parts).
fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    resume(tw_midstate(), TAG_BYTES, parts)
}

/// Finishes SHA-256 over `parts` from `state`, the state after the first
/// `done` bytes of the input (a multiple of 64).
fn resume(mut state: [u32; 8], done: usize, parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    let mut fill = 0;
    let mut len = done;
    for part in parts {
        let mut rest = *part;
        while !rest.is_empty() {
            let take = rest.len().min(64 - fill);
            block[fill..fill + take].copy_from_slice(&rest[..take]);
            (fill, len, rest) = (fill + take, len + take, &rest[take..]);
            if fill == 64 {
                compress256(&mut state, &[block]);
                fill = 0;
            }
        }
    }
    block[fill] = 0x80;
    block[fill + 1..].fill(0);
    if fill >= 56 {
        compress256(&mut state, &[block]);
        block = [0; 64];
    }
    block[56..].copy_from_slice(&(len as u64 * 8).to_be_bytes());
    compress256(&mut state, &[block]);
    let mut out = [0u8; 32];
    for (o, w) in out.chunks_exact_mut(4).zip(state) {
        o.copy_from_slice(&w.to_be_bytes());
    }
    out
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

/// SHA-256(TAG_TW || P || 02 || epoch || nonce || message), the full digest. The
/// encoding reads its first [`super::MESSAGE_DIGEST_LEN`] bytes.
pub fn message_hash(
    pp: &PublicParam,
    epoch: u32,
    randomness: &Randomness,
    message: &Message,
) -> [u8; 32] {
    sha256(&[&prefix(pp, TWEAK_MESSAGE, epoch), randomness, message])
}

/// SHA-256(TAG_TW || pp || 00 || epoch || x || chain || position), truncated.
/// `position` is the chain position this step lands on.
pub fn chain_hash(pp: &PublicParam, epoch: u32, x: &Digest, chain: u8, position: u8) -> Digest {
    truncate(&sha256(&[
        &prefix(pp, TWEAK_CHAIN, epoch),
        x,
        &[chain, position],
    ]))
}

/// SHA-256(TAG_TW || pp || 01 || epoch || ends), truncated: the Merkle leaf.
pub fn leaf_hash(pp: &PublicParam, epoch: u32, ends: &[Digest; V]) -> Digest {
    let prefix = prefix(pp, TWEAK_LEAF, epoch);
    let mut parts: [&[u8]; V + 1] = [&prefix; V + 1];
    for (part, end) in parts[1..].iter_mut().zip(ends) {
        *part = end;
    }
    truncate(&sha256(&parts))
}

/// `pp || 03 || 0^39`, the block after [`TAG_TW`] in every tree hash.
pub fn tree_prefix(pp: &PublicParam) -> [u8; TREE_PREFIX_LEN] {
    let mut out = [0u8; TREE_PREFIX_LEN];
    out[..PUBLIC_PARAM_LEN].copy_from_slice(pp);
    out[PUBLIC_PARAM_LEN] = TWEAK_TREE;
    out
}

/// The SHA-256 state after [`TAG_TW`] and [`tree_prefix`].
pub fn tree_midstate(pp: &PublicParam) -> [u32; 8] {
    let mut st = tw_midstate();
    compress256(&mut st, &[tree_prefix(pp)]);
    st
}

/// SHA-256(TAG_TW || tree_prefix || level || index || left || right),
/// truncated. `level` is the children's level, 0 for a parent of two leaves,
/// and `index` is the parent's index within its own level.
pub fn tree_hash(pp: &PublicParam, level: u8, index: u32, left: &Digest, right: &Digest) -> Digest {
    truncate(&resume(
        tree_midstate(pp),
        TREE_MIDSTATE_BYTES,
        &[&[level], &index.to_le_bytes(), left, right],
    ))
}

#[cfg(test)]
mod tests {
    use sha2::{Digest as _, Sha256};

    use super::*;

    fn plain(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }

    #[test]
    fn hashes_resume_from_the_tag_midstate() {
        let data: Vec<u8> = (0..=200u8).collect();
        for n in 0..data.len() {
            let (a, b) = data[..n].split_at(n / 3);
            assert_eq!(sha256(&[a, b]), plain(&[&TAG_TW, &data[..n]]), "{n} bytes");
        }
    }

    #[test]
    fn every_hash_starts_with_the_tag_block() {
        let pp: PublicParam = std::array::from_fn(|i| i as u8);
        let (x, y): (Digest, Digest) = ([7; DIGEST_LEN], [9; DIGEST_LEN]);
        let ends: [Digest; V] = std::array::from_fn(|i| [i as u8; DIGEST_LEN]);
        let (nonce, msg): (Randomness, Message) = ([3; _], [5; _]);
        let tagged = |parts: &[&[u8]]| -> Digest {
            plain(&[&[&TAG_TW[..]], parts].concat())[..DIGEST_LEN]
                .try_into()
                .unwrap()
        };
        assert_eq!(
            message_hash(&pp, 77, &nonce, &msg),
            plain(&[&TAG_TW, &prefix(&pp, TWEAK_MESSAGE, 77), &nonce, &msg])
        );
        assert_eq!(
            chain_hash(&pp, 77, &x, 4, 6),
            tagged(&[&prefix(&pp, TWEAK_CHAIN, 77), &x, &[4, 6]])
        );
        assert_eq!(
            leaf_hash(&pp, 77, &ends),
            tagged(&[&prefix(&pp, TWEAK_LEAF, 77), ends.as_flattened()])
        );
        assert_eq!(
            tree_hash(&pp, 5, 11, &x, &y),
            tagged(&[&tree_prefix(&pp), &[5], &11u32.to_le_bytes(), &x, &y])
        );
    }
}
