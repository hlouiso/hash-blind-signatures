// Copyright 2026 The Binius Developers
// Copyright (c) 2026 leanEthereum
//! XMSS: a Merkle tree of `2^LOG_LIFETIME` WOTS public-key hashes.
//!
//! A signature is a WOTS signature at one epoch plus the authentication path linking that epoch's
//! leaf to the committed root. Verification recovers the WOTS public key from the chain tips,
//! hashes it into the leaf, and climbs the path.
//!
//! Upstream's `hash_based_sig::xmss`, with the hashes of [`super::hashing`].

use super::{hashing::tree_hash, wots::*, *};
use rand::CryptoRng;
/// An XMSS public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmssPublicKey {
    pub merkle_root: Digest,
    pub public_param: PublicParam,
}

/// An XMSS signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmssSignature {
    /// The ground randomness the encoding is drawn from.
    pub randomness: Randomness,
    /// Each chain walked as far as its digit.
    pub chain_tips: [Digest; V],
    /// Sibling nodes from the leaf up to the root.
    pub merkle_path: [Digest; LOG_LIFETIME],
}

/// Why a signature failed to verify.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum XmssVerifyError {
    /// The randomness does not encode to a valid codeword.
    InvalidWots,
    /// The authentication path does not reach the committed root.
    InvalidMerklePath,
}

/// A Merkle parent at `level` (1 for a parent of two leaves) and `index` within that level.
pub fn merkle_node(
    public_param: &PublicParam,
    level: usize,
    index: u32,
    left: &Digest,
    right: &Digest,
) -> Digest {
    assert!(
        (1..=LOG_LIFETIME).contains(&level),
        "a parent sits at level 1..={LOG_LIFETIME}"
    );
    tree_hash(public_param, (level - 1) as u8, index, left, right)
}

/// Climbs an authentication path from a leaf to the root it implies.
pub fn climb(
    public_param: &PublicParam,
    leaf: &Digest,
    epoch: u32,
    merkle_path: &[Digest; LOG_LIFETIME],
) -> Digest {
    merkle_path
        .iter()
        .enumerate()
        .fold(*leaf, |current, (level, sibling)| {
            let is_left = ((epoch >> level) & 1) == 0;
            let (left, right) = if is_left {
                (current, *sibling)
            } else {
                (*sibling, current)
            };
            // The parent sits one level up, at half the index.
            let parent_index = ((epoch as u64) >> (level + 1)) as u32;
            merkle_node(public_param, level + 1, parent_index, &left, &right)
        })
}

/// Verifies an XMSS signature.
pub fn xmss_verify(
    public_key: &XmssPublicKey,
    message: &Message,
    signature: &XmssSignature,
    epoch: u32,
) -> Result<(), XmssVerifyError> {
    if u64::from(epoch) >> LOG_LIFETIME != 0 {
        return Err(XmssVerifyError::InvalidMerklePath);
    }
    let encoding = wots_encode(
        message,
        epoch,
        &public_key.public_param,
        &signature.randomness,
    )
    .ok_or(XmssVerifyError::InvalidWots)?;
    let chain_ends = recover_public_key(
        &signature.chain_tips,
        &encoding,
        epoch,
        &public_key.public_param,
    );
    let leaf = wots_public_key_hash(&public_key.public_param, epoch, &chain_ends);
    if climb(
        &public_key.public_param,
        &leaf,
        epoch,
        &signature.merkle_path,
    ) == public_key.merkle_root
    {
        Ok(())
    } else {
        Err(XmssVerifyError::InvalidMerklePath)
    }
}

/// Generates a key and a signature on `message` at `epoch`, for tests.
///
/// The tree exists only along the authentication path: its sibling nodes are random and the root
/// is whatever climbing the path from the leaf produces.
pub fn generate_signature(
    rng: &mut impl CryptoRng,
    message: &Message,
    epoch: u32,
) -> (XmssPublicKey, XmssSignature) {
    let mut public_param = [0u8; PUBLIC_PARAM_LEN];
    rng.fill_bytes(&mut public_param);

    let (randomness, encoding) =
        find_randomness_for_wots_encoding(message, epoch, &public_param, rng);

    let chain_tips: [Digest; V] = std::array::from_fn(|i| {
        let mut pre_image = [0u8; DIGEST_LEN];
        rng.fill_bytes(&mut pre_image);
        iterate_hash(&pre_image, encoding[i] as usize, &public_param, epoch, i, 0)
    });

    let chain_ends = recover_public_key(&chain_tips, &encoding, epoch, &public_param);
    let leaf = wots_public_key_hash(&public_param, epoch, &chain_ends);

    let merkle_path: [Digest; LOG_LIFETIME] = std::array::from_fn(|_| {
        let mut node = [0u8; DIGEST_LEN];
        rng.fill_bytes(&mut node);
        node
    });
    let merkle_root = climb(&public_param, &leaf, epoch, &merkle_path);

    (
        XmssPublicKey {
            merkle_root,
            public_param,
        },
        XmssSignature {
            randomness,
            chain_tips,
            merkle_path,
        },
    )
}
