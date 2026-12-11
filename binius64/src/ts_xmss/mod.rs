// Copyright 2026 The Binius Developers
// Copyright (c) 2026 leanEthereum
//! Target-sum XMSS over SHA-256, natively and in circuit.
//!
//! This is upstream's `binius_circuits::hash_based_sig` (Binius64 487127b4,
//! after leanVM-b's `xmss`) with two changes:
//!
//! - The tweakable hash is SHA-256 in the byte formats below, instead of
//!   keyed BLAKE3, so that Binius64 and Longfellow verify the same XMSS
//!   instance.
//! - The Merkle path has [`LOG_LIFETIME`] = 24 levels instead of 32, the
//!   lifetime of SLH-DSA-128-24.
//! - Hash values and the public parameter have 24 bytes instead of 16, the
//!   n of the SHA-256/192 parameter sets of NIST SP 800-208. The encoding
//!   still reads [`MESSAGE_DIGEST_LEN`] = 16 bytes of the message hash.
//!
//! The parameters, the target-sum encoding and the pooled chain walk are
//! upstream's. Integer fields are little-endian:
//!
//! ```text
//! message = pp || 02 || epoch || randomness || message              (full digest)
//! chain   = pp || 00 || epoch || node || chain || position          (one block)
//! leaf    = pp || 01 || epoch || chain ends                         (17 blocks)
//! tree    = (pp || 03 || 0^39) || level || index || left || right  (constant first block)
//! ```
//!
//! Chain, leaf and tree digests are SHA-256 truncated to [`DIGEST_LEN`] bytes.
//! A chain step's position is the one it lands on, `1..CHAIN_LENGTH`; a tree
//! node's level byte is its children's level and its index is its own.
//!
//! In circuit, a verification costs 143 SHA-256 compressions: 2 for the
//! message, 99 chain steps (fixed by the target sum), 17 for the leaf, one per
//! path level, and one for the midstate after the tree prefix.

pub mod hashing;
pub mod wots;
pub mod xmss;

pub use blind_signatures_native::ts_xmss::*;
