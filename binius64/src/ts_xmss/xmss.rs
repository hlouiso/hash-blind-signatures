// Copyright 2026 The Binius Developers
// Copyright (c) 2026 leanEthereum
//! XMSS: a Merkle tree of `2^LOG_LIFETIME` WOTS public-key hashes.
//!
//! A signature is a WOTS signature at one epoch plus the authentication path linking that epoch's
//! leaf to the committed root. Verification recovers the WOTS public key from the chain tips,
//! hashes it into the leaf, and climbs the path.
//!
//! Upstream's `hash_based_sig::xmss`, with the hashes of [`super::hashing`].

use std::iter;

use binius_core::Word;
use binius_frontend::{CircuitBuilder, Wire, WitnessFiller};

use super::{
    DIGEST_WIRES, LOG_LIFETIME, MESSAGE_WORDS, PUBLIC_PARAM_WIRES, RANDOMNESS_WIRES, V,
    hashing::{NodeW, XmssHasher, pack_be},
    wots::{circuit_recover_public_key, circuit_wots_encode, circuit_wots_public_key_hash},
};

pub use blind_signatures_native::ts_xmss::xmss::*;
/// The wires an [`XmssSignature`] occupies in circuit, packed eight big-endian bytes per wire.
#[derive(Debug, Clone)]
pub struct XmssSignatureWires {
    pub randomness: [Wire; RANDOMNESS_WIRES],
    pub chain_tips: [[Wire; DIGEST_WIRES]; V],
    pub merkle_path: [[Wire; DIGEST_WIRES]; LOG_LIFETIME],
}

impl XmssSignatureWires {
    /// Allocates the signature as private witness wires.
    pub fn new_witness(builder: &CircuitBuilder) -> Self {
        Self {
            randomness: std::array::from_fn(|_| builder.add_witness()),
            chain_tips: std::array::from_fn(|_| std::array::from_fn(|_| builder.add_witness())),
            merkle_path: std::array::from_fn(|_| std::array::from_fn(|_| builder.add_witness())),
        }
    }

    /// Populates the wires from a signature.
    pub fn populate(&self, w: &mut WitnessFiller<'_>, signature: &XmssSignature) {
        pack_be(w, &self.randomness, &signature.randomness);
        for (wires, tip) in iter::zip(&self.chain_tips, &signature.chain_tips) {
            pack_be(w, wires, tip);
        }
        for (wires, node) in iter::zip(&self.merkle_path, &signature.merkle_path) {
            pack_be(w, wires, node);
        }
    }
}

/// In-circuit form of [`xmss_verify`] at the hasher's public parameter and epoch.
///
/// Three checks are stacked:
/// 1. the randomness encodes to a valid codeword, and the chains walk from their tips to the
///    Winternitz public key,
/// 2. those chain ends hash into the Merkle leaf,
/// 3. the authentication path links that leaf to the committed root.
///
/// # Arguments
///
/// - `h`: the hasher of the signer's public parameter and the epoch, which also bounds the epoch.
/// - `public_param`: the packed public parameter `h` was built on.
/// - `merkle_root`: the signer's committed root, packed.
/// - `message`: the 32-byte message as big-endian words with empty high halves.
/// - `signature`: the signature's witness wires.
pub fn circuit_xmss_verify(
    h: &XmssHasher<'_>,
    public_param: &[Wire; PUBLIC_PARAM_WIRES],
    merkle_root: &[Wire; DIGEST_WIRES],
    message: &[Wire; MESSAGE_WORDS],
    signature: &XmssSignatureWires,
) {
    let builder = h.builder();
    let epoch = h.epoch();
    let digits = circuit_wots_encode(h, message, &signature.randomness);
    let chain_ends = circuit_recover_public_key(h, public_param, &signature.chain_tips, &digits);
    let leaf = circuit_wots_public_key_hash(h, &chain_ends);

    let root = signature
        .merkle_path
        .iter()
        .enumerate()
        .fold(leaf, |current, (level, sibling)| {
            let sibling: NodeW = h.unpack(sibling);
            // `select` reads its condition's most significant bit, so the epoch's level-th bit is
            // shifted up to it: set means this node is the right child.
            let is_right = builder.shl(epoch, (Word::BITS - 1 - level) as u32);
            let left: NodeW =
                std::array::from_fn(|k| builder.select(is_right, sibling[k], current[k]));
            let right: NodeW =
                std::array::from_fn(|k| builder.select(is_right, current[k], sibling[k]));
            h.tree(level, &left, &right)
        });

    builder.assert_eq_v("xmss_merkle_root", h.pack(&root), *merkle_root);
}

#[cfg(test)]
mod tests {
    use crate::ts_xmss::{DIGEST_LEN, Message, PUBLIC_PARAM_LEN};
    use rand::{Rng, SeedableRng, rngs::StdRng};

    use super::*;
    use crate::ts_xmss::MESSAGE_LEN;

    fn run_at(
        public_key: &XmssPublicKey,
        message: &Message,
        signature: &XmssSignature,
        epoch: u64,
    ) -> Result<(), String> {
        let b = CircuitBuilder::new();
        let param_w: [Wire; PUBLIC_PARAM_WIRES] = std::array::from_fn(|_| b.add_inout());
        let root_w: [Wire; DIGEST_WIRES] = std::array::from_fn(|_| b.add_inout());
        let message_w: [Wire; 4] = std::array::from_fn(|_| b.add_inout());
        let epoch_w = b.add_inout();
        let sig_w = XmssSignatureWires::new_witness(&b);

        let h = XmssHasher::new(&b, &param_w, epoch_w);
        let message_words: [Wire; MESSAGE_WORDS] = h.unpack_words(&message_w).try_into().unwrap();
        circuit_xmss_verify(&h, &param_w, &root_w, &message_words, &sig_w);

        let circuit = b.build();
        let mut w = circuit.new_witness_filler();
        pack_be(&mut w, &param_w, &public_key.public_param);
        pack_be(&mut w, &root_w, &public_key.merkle_root);
        pack_be(&mut w, &message_w, message);
        w[epoch_w] = Word::from_u64(epoch);
        sig_w.populate(&mut w, signature);

        circuit
            .populate_wire_witness(&mut w)
            .map_err(|e| format!("populate: {e:?}"))?;
        circuit
            .constraint_system()
            .verify(&w.into_value_vec())
            .map_err(|e| format!("verify: {e:?}"))
    }

    fn run(
        public_key: &XmssPublicKey,
        message: &Message,
        signature: &XmssSignature,
        epoch: u32,
    ) -> Result<(), String> {
        run_at(public_key, message, signature, epoch as u64)
    }

    fn generate(seed: u64, epoch: u32) -> (XmssPublicKey, Message, XmssSignature) {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut message = [0u8; MESSAGE_LEN];
        rng.fill_bytes(&mut message);
        let (public_key, signature) = generate_signature(&mut rng, &message, epoch);
        (public_key, message, signature)
    }

    #[test]
    fn a_generated_signature_verifies() {
        for epoch in [0, 1, 0x00AB_CDEF, (1 << LOG_LIFETIME) - 1] {
            let (public_key, message, signature) = generate(1, epoch);
            xmss_verify(&public_key, &message, &signature, epoch).unwrap();
            run(&public_key, &message, &signature, epoch).unwrap();
        }
    }

    #[test]
    fn a_tampered_path_node_is_rejected() {
        let (public_key, message, mut signature) = generate(2, 77);
        signature.merkle_path[0][0] ^= 0xFF;
        assert_eq!(
            xmss_verify(&public_key, &message, &signature, 77),
            Err(XmssVerifyError::InvalidMerklePath)
        );
        assert!(run(&public_key, &message, &signature, 77).is_err());
    }

    #[test]
    fn a_tampered_top_path_node_is_rejected() {
        let (public_key, message, mut signature) = generate(2, 77);
        signature.merkle_path[LOG_LIFETIME - 1][DIGEST_LEN - 1] ^= 1;
        assert!(run(&public_key, &message, &signature, 77).is_err());
    }

    #[test]
    fn a_tampered_root_is_rejected() {
        let (mut public_key, message, signature) = generate(3, 77);
        public_key.merkle_root[0] ^= 0xFF;
        assert!(run(&public_key, &message, &signature, 77).is_err());
    }

    #[test]
    fn another_message_is_rejected() {
        let (public_key, mut message, signature) = generate(4, 77);
        message[0] ^= 0xFF;
        assert!(run(&public_key, &message, &signature, 77).is_err());
    }

    #[test]
    fn another_epoch_is_rejected() {
        let (public_key, message, signature) = generate(5, 77);
        assert!(run(&public_key, &message, &signature, 78).is_err());
    }

    #[test]
    fn an_epoch_past_the_lifetime_is_rejected() {
        let (public_key, message, signature) = generate(6, 5);
        assert!(xmss_verify(&public_key, &message, &signature, 5 + (1 << LOG_LIFETIME)).is_err());
        assert!(run_at(&public_key, &message, &signature, (1 << LOG_LIFETIME) + 5).is_err());
    }

    #[test]
    fn the_path_climbs_the_side_its_index_says() {
        let pp = [1u8; PUBLIC_PARAM_LEN];
        let leaf = [2u8; DIGEST_LEN];
        let sibling0 = [3u8; DIGEST_LEN];
        let sibling1 = [4u8; DIGEST_LEN];
        let parent = merkle_node(&pp, 1, 0, &sibling0, &leaf);
        let grandparent = merkle_node(&pp, 2, 0, &parent, &sibling1);

        let mut path = [[0u8; DIGEST_LEN]; LOG_LIFETIME];
        path[0] = sibling0;
        path[1] = sibling1;
        let mut current = grandparent;
        for (level, sibling) in path.iter().enumerate().skip(2) {
            current = merkle_node(&pp, level + 1, 0, &current, sibling);
        }
        assert_eq!(climb(&pp, &leaf, 1, &path), current);
    }
}
