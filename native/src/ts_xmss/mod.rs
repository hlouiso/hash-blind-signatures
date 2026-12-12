// Copyright 2026 The Binius Developers
// Copyright (c) 2026 leanEthereum
//! XMSS with WOTS-TS over SHA-256, native primitives.
//!
//! This is upstream's `binius_circuits::hash_based_sig` (Binius64 487127b4,
//! after leanVM-b's `xmss`) with three changes:
//!
//! - The tweakable hash H_tw is SHA-256 in the byte formats below, instead of
//!   keyed BLAKE3, so that Binius64 and Longfellow verify the same XMSS
//!   instance.
//! - The authentication path has [`LOG_LIFETIME`] = 24 levels instead of 32,
//!   to match the SP 800-230 sets of SLH-DSA.
//! - Hash values and P have 24 bytes instead of 16. The
//!   encoding still reads [`MESSAGE_DIGEST_LEN`] = 16 bytes of the message
//!   hash.
//!
//! The parameters, the target-sum encoding and the pooled chain walk are
//! upstream's. Every input starts with the constant tag block T =
//! [`hashing::TAG_TW`], whose midstate is fixed, so the block counts below
//! exclude it. Integer fields are little-endian:
//!
//! ```text
//! message = T || P || 02 || epoch || nonce || message                   (full digest)
//! chain   = T || P || 00 || epoch || node || chain || position          (one block)
//! leaf    = T || P || 01 || epoch || chain endpoints                    (17 blocks)
//! tree    = T || (P || 03 || 0^39) || level || index || left || right  (per-key first block)
//! ```
//!
//! Chain, leaf and tree digests are SHA-256 truncated to [`DIGEST_LEN`] bytes.
//! A chain step's position is the one it lands on, `1..CHAIN_LENGTH`; a tree
//! node's level byte is its children's level and its index is its own.
//!
//! In the paper's notation H_tw(P, tweak, x), the byte after P is the tweak's
//! tag and the epoch is the leaf index ℓ. Step j of chain i computes
//! H_tw(P, 0 || ℓ || i || j, node), with the node placed between ℓ and i in
//! the bytes, and the message hash is H_tw(P, 2 || ℓ, nonce || message).

pub mod hashing;
pub mod wots;
pub mod xmss;

/// Digest length in bytes: n = 192 bits, SHA-256 truncated as SHA-256/192.
pub const DIGEST_LEN: usize = 24;

/// A digest packed into 64-bit wires, eight big-endian bytes each.
pub const DIGEST_WIRES: usize = DIGEST_LEN / 8;

/// Length in bytes of P, the random value in the public key that every H_tw
/// call takes; it separates key pairs.
pub const PUBLIC_PARAM_LEN: usize = 24;

/// Wires holding P.
pub const PUBLIC_PARAM_WIRES: usize = PUBLIC_PARAM_LEN / 8;

/// Bytes of the message hash that the encoding reads: 128 bits.
pub const MESSAGE_DIGEST_LEN: usize = 16;

/// Nonce length in bytes. The signer samples nonces until the encoding is valid.
pub const RANDOMNESS_LEN: usize = 24;

/// Wires holding the nonce.
pub const RANDOMNESS_WIRES: usize = RANDOMNESS_LEN / 8;

/// Length of the signed message in bytes.
pub const MESSAGE_LEN: usize = 32;

/// The message as big-endian 32-bit words, such as a SHA-256 output.
pub const MESSAGE_WORDS: usize = MESSAGE_LEN / 4;

/// Number of Winternitz hash chains.
pub const V: usize = 42;

/// Bits per encoding digit.
pub const W: usize = 3;

/// Chain length: a digit selects one of `2^W` positions.
pub const CHAIN_LENGTH: usize = 1 << W;

/// Chain hashes the verifier walks, summed over all chains: `sum(CHAIN_LENGTH - 1 - e_i)`.
///
/// Constant because the encoding sum is fixed to [`TARGET_SUM`].
pub const NUM_CHAIN_HASHES: usize = 99;

/// A WOTS encoding `(e_0, .., e_{V-1})` is valid exactly when every `e_i < CHAIN_LENGTH`, the
/// digits sum to this, and the two leftover digest bits are zero.
pub const TARGET_SUM: usize = V * (CHAIN_LENGTH - 1) - NUM_CHAIN_HASHES;

/// Merkle tree height: a key is valid for up to `2^LOG_LIFETIME` epochs.
pub const LOG_LIFETIME: usize = 24;

/// A 192-bit digest.
pub type Digest = [u8; DIGEST_LEN];

/// The value P of a signer's public key.
pub type PublicParam = [u8; PUBLIC_PARAM_LEN];

/// A signature nonce.
pub type Randomness = [u8; RANDOMNESS_LEN];

/// The message to sign.
pub type Message = [u8; MESSAGE_LEN];

// The encoding uses V*W = 126 of the message digest's 128 bits; the 2 leftover top bits must
// vanish, so the message digest decomposes exactly into the digits.
const _: () = assert!(V * W + 2 == MESSAGE_DIGEST_LEN * 8);

// A chain step is one SHA-256 block: 55 bytes of input at most.
const _: () = assert!(PUBLIC_PARAM_LEN + 1 + 4 + DIGEST_LEN + 2 <= 55);

// The target sum is what fixes the verifier's chain work.
const _: () = assert!(TARGET_SUM == 195);

// Chain indices and positions are single bytes of the chain hash.
const _: () = assert!(V <= 256 && CHAIN_LENGTH <= 256);

// Epochs and node indices are four bytes of the hashes.
const _: () = assert!(LOG_LIFETIME <= 32);
