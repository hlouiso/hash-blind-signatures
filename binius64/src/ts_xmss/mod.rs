// Copyright 2026 The Binius Developers
// Copyright (c) 2026 leanEthereum
//! Target-sum XMSS over SHA-256, natively and in circuit.
//!
//! This is upstream's `binius_circuits::hash_based_sig` (Binius64 487127b4,
//! after leanVM-b's `xmss`) with two changes:
//!
//! - The tweakable hash is SHA-256 in the byte formats of the Longfellow
//!   implementation, instead of keyed BLAKE3, so both
//!   implementations verify the same XMSS instance.
//! - The Merkle path has [`LOG_LIFETIME`] = 24 levels instead of 32, the
//!   lifetime of SLH-DSA-128-24.
//!
//! The parameters, the target-sum encoding and the pooled chain walk are
//! upstream's. Integer fields are little-endian:
//!
//! ```text
//! message = pp || 02 || epoch || randomness || message              (full digest)
//! chain   = pp || 00 || epoch || node || chain || position          (one block)
//! leaf    = pp || 01 || epoch || chain ends                         (11 blocks)
//! tree    = (pp || 03 || 0^47) || level || index || left || right  (constant first block)
//! ```
//!
//! Chain, leaf and tree digests are SHA-256 truncated to [`DIGEST_LEN`] bytes.
//! A chain step's position is the one it lands on, `1..CHAIN_LENGTH`; a tree
//! node's level byte is its children's level and its index is its own.
//!
//! In circuit, a verification costs 137 SHA-256 compressions: 2 for the
//! message, 99 chain steps (fixed by the target sum), 11 for the leaf, one per
//! path level, and one for the midstate after the tree prefix.

pub mod hashing;
pub mod wots;
pub mod xmss;

pub use blind_signatures_native::ts_xmss::*;
