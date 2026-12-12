// Copyright 2026 The Binius Developers
// Copyright (c) 2026 leanEthereum
//! XMSS with WOTS-TS over SHA-256, natively and in circuit.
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
//!
//! In circuit, a verification costs 143 SHA-256 compressions: 2 for the
//! message, 99 chain steps (fixed by the target sum), 17 for the leaf, one per
//! path level, and one for the midstate after the tree prefix.

pub mod hashing;
pub mod wots;
pub mod xmss;

pub use blind_signatures_native::ts_xmss::*;
