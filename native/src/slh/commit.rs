//! The Halevi–Micali commitment of `crate::commitment` under the SLH-DSA
//! tags, so the SLH-DSA blind signature uses one hash function: SHA-256 for
//! SLH-DSA, for the commitment, and for Binius64's own transcript and Merkle
//! trees.
//!
//! Each of the three hashes, m̂ = H_msg(msg), y = H_com(r) and
//! d = H_sig(enc(M)), is SHA-256 of a 64-byte tag block followed by its
//! input. A tag block is ASCII padded with 0xFF, which keeps these inputs
//! apart from every other SHA-256 input in the scheme:
//! - SLH-DSA's F, H, T_l and PRF start with PK.seed || 0^48: bytes 16..64 zero;
//! - SLH-DSA's inner H_msg hash, with an empty context, has 0x00 0x00 at bytes 48..50;
//! - HMAC-SHA-256 in PRF_msg starts with K xor ipad/opad: bytes 16..64 all 0x36 or 0x5c;
//! - Binius64's Fiat–Shamir inputs start with a 32-byte SHA-256 chaining
//!   value, SHA-256("") for the first; its Merkle nodes use their own IV.
//!
//! Binius64's Merkle leaf hashes are plain SHA-256 over field elements and are
//! not separated by construction.
//!
//! A tag block is a constant first block, so the circuit starts from its
//! constant midstate and pays nothing for it.

use crate::commitment::{
    CommitTags, CommitmentOpening, GhashElement, HmCommitment, N_NONCE, N_Y, TAG_BYTES, tag_block,
};

pub const TAG_MESSAGE: [u8; TAG_BYTES] = tag_block(b"blind-slh-dsa/sha256/v1/message-hash");
pub const TAG_NONCE: [u8; TAG_BYTES] = tag_block(b"blind-slh-dsa/sha256/v1/commitment-y");
pub const TAG_DIGEST: [u8; TAG_BYTES] = tag_block(b"blind-slh-dsa/sha256/v1/commitment-d");

/// The stateless scheme's tags.
pub const SLH_TAGS: CommitTags = CommitTags {
    message: TAG_MESSAGE,
    nonce: TAG_NONCE,
    digest: TAG_DIGEST,
};

/// m̂ = SHA-256(TAG_MESSAGE || msg).
pub fn message_hash(msg: &[u8]) -> [u8; N_Y] {
    SLH_TAGS.message_hash(msg)
}

/// y = SHA-256(TAG_NONCE || r_0 || ... || r_5).
pub fn nonce_hash(r: &[GhashElement; N_NONCE]) -> [u8; N_Y] {
    SLH_TAGS.nonce_hash(r)
}

/// d = SHA-256(TAG_DIGEST || enc(M)), the message SLH-DSA signs.
pub fn com_digest(com: &HmCommitment) -> [u8; N_Y] {
    SLH_TAGS.com_digest(com)
}

pub fn hm_commit(
    msg: &[u8],
    a: &[[GhashElement; crate::commitment::N_NONCE]; crate::commitment::N_LINES],
    r: &[GhashElement; N_NONCE],
) -> HmCommitment {
    SLH_TAGS.hm_commit(msg, a, r)
}

/// Samples as `crate::commitment::sample_commitment` does, under the SLH-DSA tags.
pub fn sample_commitment(
    rng: &mut impl rand::Rng,
    msg: &[u8],
) -> (HmCommitment, CommitmentOpening) {
    SLH_TAGS.sample_commitment(rng, msg)
}

pub fn sample_commitment_for_digest(
    rng: &mut impl rand::Rng,
    digest: &[u8; N_Y],
) -> (HmCommitment, [GhashElement; N_NONCE]) {
    SLH_TAGS.sample_commitment_for_digest(rng, digest)
}
