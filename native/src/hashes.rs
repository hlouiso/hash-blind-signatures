//! The XMSS scheme's parameters and hashes, from `crate::ts_xmss`.

pub const N_HASH: usize = 32;

const _: () = assert!(N_HASH == MESSAGE_LEN);

pub use crate::ts_xmss::{
    CHAIN_LENGTH, DIGEST_LEN, DIGEST_WIRES, Digest, LOG_LIFETIME, MESSAGE_DIGEST_LEN, MESSAGE_LEN,
    MESSAGE_WORDS, Message, NUM_CHAIN_HASHES, PUBLIC_PARAM_LEN, PUBLIC_PARAM_WIRES, PublicParam,
    RANDOMNESS_LEN, RANDOMNESS_WIRES, Randomness, TARGET_SUM, V, W,
    hashing::{TWEAK_CHAIN, TWEAK_LEAF, TWEAK_MESSAGE, TWEAK_TREE},
    wots::{
        chain_step, encode_message_hash, find_randomness_for_wots_encoding, iterate_hash,
        recover_public_key, wots_encode, wots_public_key_hash,
    },
    xmss::merkle_node,
};

/// The hashes of one XMSS instance: the four a verifier evaluates, which a
/// backend's circuit proves, and the signer's key derivation, which no proof
/// sees. The parameters, the target-sum encoding of the first
/// [`MESSAGE_DIGEST_LEN`] bytes of [`XmssHash::message_hash`] and the tree traversal are the same
/// for every instance. [`Sha256Xmss`] is the instance of Binius64 and
/// Longfellow; `crate::shake::ShakeXmss` is VOLE-in-the-head's.
pub trait XmssHash: Send + Sync + 'static {
    /// The signer's chain-start key, derived once from `sk_seed`.
    type PrfKey: Send + Sync;

    /// The message hash of `randomness` and `message` at `epoch`.
    fn message_hash(
        pp: &PublicParam,
        epoch: u32,
        randomness: &Randomness,
        message: &Message,
    ) -> [u8; N_HASH];

    /// One step of chain `chain`, landing on `position` in `1..CHAIN_LENGTH`.
    fn chain_hash(pp: &PublicParam, epoch: u32, x: &Digest, chain: u8, position: u8) -> Digest;

    /// The Merkle leaf of the WOTS key whose chains end in `ends`.
    fn leaf_hash(pp: &PublicParam, epoch: u32, ends: &[Digest; V]) -> Digest;

    /// A Merkle parent: `level` is its children's level (0 above two leaves)
    /// and `index` its own index within its level.
    fn tree_hash(pp: &PublicParam, level: u8, index: u32, left: &Digest, right: &Digest) -> Digest;

    /// Every chain walked from its start to its end: the WOTS public key.
    /// An instance may override it to hash several chains at once.
    fn chain_ends(pp: &PublicParam, epoch: u32, starts: &[Digest; V]) -> [Digest; V] {
        std::array::from_fn(|i| {
            (1..CHAIN_LENGTH).fold(starts[i], |x, position| {
                Self::chain_hash(pp, epoch, &x, i as u8, position as u8)
            })
        })
    }

    fn prf_key(sk_seed: &[u8; 32]) -> Self::PrfKey;

    /// The chain starts of the WOTS key at `epoch`.
    fn chain_starts(key: &Self::PrfKey, pp: &PublicParam, epoch: u32) -> [Digest; V];

    /// The `levels` fixed siblings above a tree shorter than [`LOG_LIFETIME`],
    /// from the lowest up; sibling `i` must not depend on `levels`.
    fn upper_siblings(sk_seed: &[u8; 32], levels: usize) -> Vec<Digest>;
}

/// The SHA-256 instance of [`crate::ts_xmss::hashing`], with chain starts and
/// upper siblings from HMAC-SHA-256.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sha256Xmss;

impl XmssHash for Sha256Xmss {
    type PrfKey = [u8; 32];

    fn message_hash(
        pp: &PublicParam,
        epoch: u32,
        randomness: &Randomness,
        message: &Message,
    ) -> [u8; N_HASH] {
        crate::ts_xmss::hashing::message_hash(pp, epoch, randomness, message)
    }

    fn chain_hash(pp: &PublicParam, epoch: u32, x: &Digest, chain: u8, position: u8) -> Digest {
        crate::ts_xmss::hashing::chain_hash(pp, epoch, x, chain, position)
    }

    fn leaf_hash(pp: &PublicParam, epoch: u32, ends: &[Digest; V]) -> Digest {
        crate::ts_xmss::hashing::leaf_hash(pp, epoch, ends)
    }

    fn tree_hash(pp: &PublicParam, level: u8, index: u32, left: &Digest, right: &Digest) -> Digest {
        crate::ts_xmss::hashing::tree_hash(pp, level, index, left, right)
    }

    fn prf_key(sk_seed: &[u8; 32]) -> [u8; 32] {
        crate::wots::derive_wots_prf_key(sk_seed)
    }

    fn chain_starts(key: &[u8; 32], pp: &PublicParam, epoch: u32) -> [Digest; V] {
        crate::wots::derive_wots_secret_key_with(key, pp, epoch)
    }

    fn upper_siblings(sk_seed: &[u8; 32], levels: usize) -> Vec<Digest> {
        crate::xmss::derive_upper_siblings(sk_seed, levels)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_are_the_reference_scheme() {
        assert_eq!(
            (DIGEST_LEN, PUBLIC_PARAM_LEN, RANDOMNESS_LEN, MESSAGE_LEN),
            (24, 24, 24, 32)
        );
        assert_eq!(MESSAGE_DIGEST_LEN, 16);
        assert_eq!((V, W, CHAIN_LENGTH, TARGET_SUM), (42, 3, 8, 195));
        assert_eq!(LOG_LIFETIME, 24);
        assert_eq!(NUM_CHAIN_HASHES, V * (CHAIN_LENGTH - 1) - TARGET_SUM);
    }
}

/// Initial hash value from FIPS 180-4.
pub const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
