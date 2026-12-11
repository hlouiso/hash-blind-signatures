// Copyright 2026 The Binius Developers
// Copyright (c) 2026 leanEthereum
//! WOTS (Winternitz one-time signature) with target-sum encoding.
//!
//! There are no checksum chains. Instead the signer grinds the signature randomness until the
//! encoding's digits sum to [`TARGET_SUM`], and a verifier that checks the sum knows no digit can
//! have been lowered without another being raised.
//!
//! Upstream's `hash_based_sig::wots`, with the hashes of [`super::hashing`].

use super::{
    hashing::{chain_hash, leaf_hash, message_hash},
    *,
};
use rand::CryptoRng;
/// Digits carried by each of the digest's two 64-bit words.
pub const DIGITS_PER_WORD: usize = V / 2;

const _: () = assert!(2 * DIGITS_PER_WORD == V);

/// The target-sum encoding.
///
/// `D` is the first 16 bytes of the message hash. Each of its two little-endian 64-bit words
/// holds 21 digits of [`W`] bits: digit `i < 21` at bits `3i` of word 0, digit `i >= 21` at bits
/// `3(i - 21)` of word 1.
///
/// The encoding is valid exactly when the leftover top bit of *each* word (bits 63 and 127) is
/// zero and the digits sum to [`TARGET_SUM`].
///
/// Returns `None` when the randomness does not produce a valid encoding, which is the signal the
/// grinding loop retries on.
pub fn wots_encode(
    message: &Message,
    epoch: u32,
    public_param: &PublicParam,
    randomness: &Randomness,
) -> Option<[u8; V]> {
    encode_message_hash(&message_hash(public_param, epoch, randomness, message))
}

/// The target-sum encoding of a message hash, read from its first
/// [`MESSAGE_DIGEST_LEN`] bytes, whichever hash function produced it.
pub fn encode_message_hash(hash: &[u8]) -> Option<[u8; V]> {
    let digest = &hash[..MESSAGE_DIGEST_LEN];

    if digest[7] >> 7 != 0 || digest[MESSAGE_DIGEST_LEN - 1] >> 7 != 0 {
        return None; // the leftover top bit of each 64-bit word must be zero
    }
    let bit = |j: usize| (digest[j / 8] >> (j % 8)) & 1;
    let pos = |i: usize| {
        if i < DIGITS_PER_WORD {
            W * i
        } else {
            64 + W * (i - DIGITS_PER_WORD)
        }
    };
    let encoding: [u8; V] =
        std::array::from_fn(|i| (0..W).fold(0, |acc, k| acc | (bit(pos(i) + k) << k)));
    (encoding.iter().map(|&x| x as usize).sum::<usize>() == TARGET_SUM).then_some(encoding)
}

/// Draws randomness until it encodes validly, about `2^14.85` attempts on average.
pub fn find_randomness_for_wots_encoding(
    message: &Message,
    epoch: u32,
    public_param: &PublicParam,
    rng: &mut impl CryptoRng,
) -> (Randomness, [u8; V]) {
    loop {
        let mut randomness = [0u8; RANDOMNESS_LEN];
        rng.fill_bytes(&mut randomness);
        if let Some(encoding) = wots_encode(message, epoch, public_param, &randomness) {
            return (randomness, encoding);
        }
    }
}

/// One chain step, from chain value `step` to `step + 1`.
pub fn chain_step(
    public_param: &PublicParam,
    epoch: u32,
    chain_index: usize,
    step: usize,
    x: &Digest,
) -> Digest {
    chain_hash(public_param, epoch, x, chain_index as u8, (step + 1) as u8)
}

/// Walks chain `chain_index` for `n` steps starting at chain value `start_step`.
pub fn iterate_hash(
    a: &Digest,
    n: usize,
    public_param: &PublicParam,
    epoch: u32,
    chain_index: usize,
    start_step: usize,
) -> Digest {
    (0..n).fold(*a, |acc, j| {
        chain_step(public_param, epoch, chain_index, start_step + j, &acc)
    })
}

/// Walks every chain from its tip to the public-key end.
pub fn recover_public_key(
    chain_tips: &[Digest; V],
    encoding: &[u8; V],
    epoch: u32,
    public_param: &PublicParam,
) -> [Digest; V] {
    std::array::from_fn(|i| {
        let digit = encoding[i] as usize;
        iterate_hash(
            &chain_tips[i],
            CHAIN_LENGTH - 1 - digit,
            public_param,
            epoch,
            i,
            digit,
        )
    })
}

/// The Merkle leaf: the hash over the [`V`] concatenated chain ends.
pub fn wots_public_key_hash(
    public_param: &PublicParam,
    epoch: u32,
    chain_ends: &[Digest; V],
) -> Digest {
    leaf_hash(public_param, epoch, chain_ends)
}
