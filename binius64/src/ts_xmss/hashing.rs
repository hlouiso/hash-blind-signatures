//! The XMSS hash layer: SHA-256 with the project’s domain-separated byte encodings.
//!
//! These are the tweakable hash H_tw. Every input starts with the tag block
//! [`TAG_TW`], then P and the one-byte tag of the tweak, which separates the
//! four kinds of hash call.
//! Chain, leaf and message hashes then carry the epoch; a tree hash carries
//! its level and index instead, after a 64-byte prefix that is constant per
//! key and whose midstate is computed once per circuit. Every hash starts from
//! the constant [`tw_midstate`], so the tag block costs no compression.
//!
//! In circuit, a node is six big-endian 32-bit words. Witness and public
//! nodes are packed into three 64-bit wires, eight big-endian bytes each, and
//! unpacked here, which also keeps every word fed to SHA-256 below 2^32. P
//! has the same width.

use binius_circuits::sha256::{State, sha256_compress, sha256_compress_2x};
use binius_core::word::Word;
use binius_frontend::{CircuitBuilder, Wire, WitnessFiller};

use super::{
    DIGEST_LEN, DIGEST_WIRES, LOG_LIFETIME, MESSAGE_WORDS, PUBLIC_PARAM_LEN, PUBLIC_PARAM_WIRES,
    RANDOMNESS_WIRES, V,
};
use crate::commitment::TAG_BYTES;
use crate::sha_stream::{Chunk, ShaStream, Shift, c, wire, wire_bytes};

pub use blind_signatures_native::ts_xmss::hashing::*;
/// The 32-bit words of a node.
pub const NODE_WORDS: usize = DIGEST_LEN / 4;

/// A node as big-endian 32-bit words, each in the low half of its wire.
pub type NodeW = [Wire; NODE_WORDS];

/// The 32-bit words of P.
const PARAM_WORDS: usize = PUBLIC_PARAM_LEN / 4;

/// The 64-bit words that hold `bytes` eight big-endian bytes at a time.
pub fn packed_words(bytes: &[u8]) -> Vec<Word> {
    assert_eq!(bytes.len() % 8, 0, "packed values are whole 64-bit words");
    bytes
        .chunks_exact(8)
        .map(|b| Word(u64::from_be_bytes(b.try_into().expect("eight bytes"))))
        .collect()
}

/// Fills `wires` with [`packed_words`] of `bytes`.
pub fn pack_be(w: &mut WitnessFiller<'_>, wires: &[Wire], bytes: &[u8]) {
    let words = packed_words(bytes);
    assert_eq!(words.len(), wires.len(), "one wire per eight bytes");
    for (wire, word) in wires.iter().zip(words) {
        w[*wire] = word;
    }
}

/// The in-circuit hashes under one P and one epoch.
///
/// The words of P, the epoch's bytes and the tree midstate are built
/// once and shared by every hash, and by every signer of a multisignature.
pub struct XmssHasher<'a> {
    pub s: ShaStream<'a>,
    mask32: Wire,
    pp: [Wire; PARAM_WORDS],
    epoch: Wire,
    epoch_bytes: [Wire; 4],
    tw_mid: [Wire; 8],
    tree_mid: [Wire; 8],
}

impl<'a> XmssHasher<'a> {
    /// Also constrains the epoch below `2^LOG_LIFETIME`, so that its four
    /// hashed bytes are the epoch itself.
    pub fn new(
        b: &'a CircuitBuilder,
        public_param: &[Wire; PUBLIC_PARAM_WIRES],
        epoch: Wire,
    ) -> Self {
        b.assert_zero("xmss_epoch_in_range", b.shr(epoch, LOG_LIFETIME as u32));

        let s = ShaStream::new(b);
        let mask32 = s.konst(0xFFFF_FFFF);
        let pp = unpack_with(b, mask32, public_param);

        let tw_mid = tw_midstate().map(|v| s.konst(u64::from(v)));
        let mut blk = [s.konst(0); 16];
        blk[..PARAM_WORDS].copy_from_slice(&pp);
        blk[PUBLIC_PARAM_LEN / 4] = s.konst((TWEAK_TREE as u64) << 24);
        let tree_mid = sha256_compress(b, State(tw_mid), blk).0;

        let mut hasher = Self {
            s,
            mask32,
            pp,
            epoch,
            epoch_bytes: [epoch; 4],
            tw_mid,
            tree_mid,
        };
        hasher.epoch_bytes = hasher.shifted_bytes(0);
        hasher
    }

    pub fn builder(&self) -> &'a CircuitBuilder {
        self.s.b
    }

    pub fn epoch(&self) -> Wire {
        self.epoch
    }

    /// The four little-endian bytes of `epoch >> shift`, each in its own wire.
    fn shifted_bytes(&self, shift: usize) -> [Wire; 4] {
        std::array::from_fn(|k| {
            let up = 56 - shift - 8 * k;
            self.s.shift(
                self.s.shift(self.epoch, Shift::Shl(up as u32)),
                Shift::Shr(56),
            )
        })
    }

    /// Splits a packed node into its words.
    pub fn unpack(&self, packed: &[Wire; DIGEST_WIRES]) -> NodeW {
        unpack_with(self.s.b, self.mask32, packed)
    }

    /// The words of a packed value of any length.
    pub fn unpack_words(&self, packed: &[Wire]) -> Vec<Wire> {
        packed
            .iter()
            .flat_map(|&p| {
                [
                    self.s.shift(p, Shift::Shr(32)),
                    self.s.b.band(p, self.mask32),
                ]
            })
            .collect()
    }

    /// Packs a node's words, which must have empty high halves.
    pub fn pack(&self, n: &NodeW) -> [Wire; DIGEST_WIRES] {
        let b = self.s.b;
        std::array::from_fn(|k| b.bxor(b.shl(n[2 * k], 32), n[2 * k + 1]))
    }

    fn prefix(&self, tweak: u8) -> Vec<Chunk> {
        let mut chunks: Vec<Chunk> = self.pp.iter().map(|&w| wire(w)).collect();
        chunks.push(c(tweak as u32, 1));
        chunks.extend(self.epoch_bytes.iter().map(|&w| wire_bytes(w, 1)));
        chunks
    }

    fn digest(&self, init: [Wire; 8], chunks: &[Chunk], prefix_bytes: usize) -> [Wire; 8] {
        self.s.sha256(init, self.s.assemble(chunks, prefix_bytes))
    }

    /// [`message_hash`], from the nonce as big-endian words.
    pub fn message(
        &self,
        randomness: &[Wire; 2 * RANDOMNESS_WIRES],
        message: &[Wire; MESSAGE_WORDS],
    ) -> [Wire; 8] {
        let mut chunks = self.prefix(TWEAK_MESSAGE);
        chunks.extend(randomness.iter().chain(message).map(|&w| wire(w)));
        self.digest(self.tw_mid, &chunks, TAG_BYTES)
    }

    /// [`chain_hash`]. The chain and position must be wires below 2^8, which
    /// the chain walk's constraints ensure.
    pub fn chain(&self, x: &NodeW, chain: Wire, position: Wire) -> NodeW {
        let block = self.chain_block(x, chain, position);
        head(&sha256_compress(self.s.b, State(self.tw_mid), block).0)
    }

    fn chain_block(&self, x: &NodeW, chain: Wire, position: Wire) -> [Wire; 16] {
        let mut chunks = self.prefix(TWEAK_CHAIN);
        chunks.extend(x.iter().map(|&w| wire(w)));
        chunks.push(wire_bytes(chain, 1));
        chunks.push(wire_bytes(position, 1));
        let [block] = self
            .s
            .assemble(&chunks, TAG_BYTES)
            .try_into()
            .expect("one XMSS chain block");
        block
    }

    /// Hash two independent chain entries in the two SHA-256 lanes of a word.
    pub(super) fn chain_pair(&self, pair: [(&NodeW, Wire, Wire); 2]) -> [[Wire; DIGEST_WIRES]; 2] {
        let [lo, hi] = pair.map(|(x, chain, pos)| self.chain_block(x, chain, pos));
        let b = self.builder();
        let block = std::array::from_fn(|i| b.bxor(lo[i], b.shl(hi[i], 32)));
        let mid = tw_midstate().map(|v| self.s.konst(u64::from(v) * 0x1_0000_0001));
        let out = sha256_compress_2x(b, State(mid), block).0;
        let low = std::array::from_fn(|i| b.band(out[i], self.mask32));
        let high = std::array::from_fn(|i| b.shr(out[i], 32));
        [self.pack(&low), self.pack(&high)]
    }

    /// [`leaf_hash`].
    pub fn leaf(&self, ends: &[NodeW; V]) -> NodeW {
        let mut chunks = self.prefix(TWEAK_LEAF);
        chunks.extend(ends.iter().flatten().map(|&w| wire(w)));
        head(&self.digest(self.tw_mid, &chunks, TAG_BYTES))
    }

    /// [`tree_hash`] at `level` of the path from the epoch's leaf: the parent
    /// index is `epoch >> (level + 1)`.
    pub fn tree(&self, level: usize, left: &NodeW, right: &NodeW) -> NodeW {
        let mut chunks = vec![c(level as u32, 1)];
        chunks.extend(
            self.shifted_bytes(level + 1)
                .iter()
                .map(|&w| wire_bytes(w, 1)),
        );
        chunks.extend(left.iter().chain(right).map(|&w| wire(w)));
        head(&self.digest(self.tree_mid, &chunks, TREE_MIDSTATE_BYTES))
    }
}

fn unpack_with<const W: usize, const N: usize>(
    b: &CircuitBuilder,
    mask32: Wire,
    packed: &[Wire; W],
) -> [Wire; N] {
    const { assert!(N == 2 * W) };
    std::array::from_fn(|k| {
        let p = packed[k / 2];
        if k % 2 == 0 {
            b.shr(p, 32)
        } else {
            b.band(p, mask32)
        }
    })
}

fn head(h: &[Wire; 8]) -> NodeW {
    std::array::from_fn(|k| h[k])
}

#[cfg(test)]
mod tests {
    use crate::ts_xmss::{Digest, Message, PublicParam, Randomness};
    use rand::{Rng, RngExt, SeedableRng, rngs::StdRng};
    use sha2::block_api::compress256;

    use super::*;
    use crate::ts_xmss::{MESSAGE_LEN, RANDOMNESS_LEN};

    fn random<const N: usize>(rng: &mut StdRng) -> [u8; N] {
        let mut out = [0u8; N];
        rng.fill_bytes(&mut out);
        out
    }

    /// Builds one hash of each kind and checks the circuit against the native hashes.
    fn check(pp: PublicParam, epoch: u32, seed: u64) {
        let mut rng = StdRng::seed_from_u64(seed);
        let x: Digest = random(&mut rng);
        let ends: [Digest; V] = std::array::from_fn(|_| random(&mut rng));
        let randomness: Randomness = random(&mut rng);
        let message: Message = random(&mut rng);
        let (left, right): (Digest, Digest) = (random(&mut rng), random(&mut rng));
        let (chain, position) = (rng.random_range(0..V as u8), rng.random_range(1..8u8));
        let level = rng.random_range(0..LOG_LIFETIME);

        let b = CircuitBuilder::new();
        let pp_w: [Wire; PUBLIC_PARAM_WIRES] = std::array::from_fn(|_| b.add_inout());
        let epoch_w = b.add_inout();
        let x_w: [Wire; DIGEST_WIRES] = std::array::from_fn(|_| b.add_witness());
        let ends_w: [[Wire; DIGEST_WIRES]; V] =
            std::array::from_fn(|_| std::array::from_fn(|_| b.add_witness()));
        let rnd_w: [Wire; RANDOMNESS_WIRES] = std::array::from_fn(|_| b.add_witness());
        let msg_w: [Wire; 4] = std::array::from_fn(|_| b.add_witness());
        let lr_w: [[Wire; DIGEST_WIRES]; 2] =
            std::array::from_fn(|_| std::array::from_fn(|_| b.add_witness()));
        let chain_w = b.add_constant_64(chain as u64);
        let position_w = b.add_constant_64(position as u64);

        let h = XmssHasher::new(&b, &pp_w, epoch_w);
        let x_n = h.unpack(&x_w);
        let ends_n: [NodeW; V] = std::array::from_fn(|i| h.unpack(&ends_w[i]));
        let rnd: [Wire; 6] = h.unpack_words(&rnd_w).try_into().unwrap();
        let msg: [Wire; 8] = h.unpack_words(&msg_w).try_into().unwrap();
        let outputs = [
            h.message(&rnd, &msg).to_vec(),
            h.chain(&x_n, chain_w, position_w).to_vec(),
            h.leaf(&ends_n).to_vec(),
            h.tree(level, &h.unpack(&lr_w[0]), &h.unpack(&lr_w[1]))
                .to_vec(),
        ];
        let out_w: Vec<Vec<Wire>> = outputs
            .iter()
            .map(|o| {
                o.iter()
                    .map(|&w| {
                        let e = b.add_inout();
                        b.assert_eq("hash", w, e);
                        e
                    })
                    .collect()
            })
            .collect();

        let circuit = b.build();
        let mut w = circuit.new_witness_filler();
        pack_be(&mut w, &pp_w, &pp);
        w[epoch_w] = Word::from_u64(epoch as u64);
        pack_be(&mut w, &x_w, &x);
        for (wires, end) in ends_w.iter().zip(&ends) {
            pack_be(&mut w, wires, end);
        }
        pack_be(&mut w, &rnd_w, &randomness);
        pack_be(&mut w, &msg_w, &message);
        pack_be(&mut w, &lr_w[0], &left);
        pack_be(&mut w, &lr_w[1], &right);

        let index = epoch >> (level + 1);
        let expected: [Vec<u8>; 4] = [
            message_hash(&pp, epoch, &randomness, &message).to_vec(),
            chain_hash(&pp, epoch, &x, chain, position).to_vec(),
            leaf_hash(&pp, epoch, &ends).to_vec(),
            tree_hash(&pp, level as u8, index, &left, &right).to_vec(),
        ];
        for (wires, bytes) in out_w.iter().zip(&expected) {
            for (wire, word) in wires.iter().zip(bytes.chunks_exact(4)) {
                w[*wire] = Word(u32::from_be_bytes(word.try_into().unwrap()) as u64);
            }
        }

        circuit.populate_wire_witness(&mut w).unwrap();
        let values = w.into_value_vec();
        circuit.constraint_system().verify(&values).unwrap();
    }

    #[test]
    fn circuit_hashes_match_native() {
        let mut rng = StdRng::seed_from_u64(1);
        for (i, epoch) in [0u32, 1, 0x00AB_CDEF, (1 << LOG_LIFETIME) - 1]
            .into_iter()
            .enumerate()
        {
            check(random(&mut rng), epoch, i as u64);
        }
    }

    #[test]
    fn an_epoch_past_the_lifetime_has_no_witness() {
        let b = CircuitBuilder::new();
        let pp_w: [Wire; PUBLIC_PARAM_WIRES] = std::array::from_fn(|_| b.add_inout());
        let epoch_w = b.add_inout();
        let _h = XmssHasher::new(&b, &pp_w, epoch_w);
        let circuit = b.build();
        let mut w = circuit.new_witness_filler();
        w[epoch_w] = Word::from_u64(1 << LOG_LIFETIME);
        assert!(circuit.populate_wire_witness(&mut w).is_err());
    }

    #[test]
    fn byte_layouts_are_longfellow_s() {
        let pp = [0x11u8; PUBLIC_PARAM_LEN];
        let p = prefix(&pp, TWEAK_CHAIN, 0x0403_0201);
        assert_eq!(&p[PUBLIC_PARAM_LEN..], &[0, 1, 2, 3, 4]);
        let t = tree_prefix(&pp);
        let (tweak, zeros) = (t[PUBLIC_PARAM_LEN], &t[PUBLIC_PARAM_LEN + 1..]);
        assert_eq!((tweak, zeros.iter().all(|&b| b == 0)), (TWEAK_TREE, true));
        assert_eq!(PREFIX_LEN + DIGEST_LEN + 2, 55);
        assert_eq!(PREFIX_LEN + RANDOMNESS_LEN + MESSAGE_LEN, 85);
    }

    #[test]
    fn the_midstate_resumes_the_tree_hash() {
        let mut rng = StdRng::seed_from_u64(9);
        let pp: PublicParam = random(&mut rng);
        let (l, r): (Digest, Digest) = (random(&mut rng), random(&mut rng));
        let mut st = tree_midstate(&pp);
        let end = 5 + 2 * DIGEST_LEN;
        let mut tail = [0u8; 64];
        tail[0] = 5;
        tail[1..5].copy_from_slice(&7u32.to_le_bytes());
        tail[5..5 + DIGEST_LEN].copy_from_slice(&l);
        tail[5 + DIGEST_LEN..end].copy_from_slice(&r);
        tail[end] = 0x80;
        tail[56..].copy_from_slice(&((TREE_MIDSTATE_BYTES + end) as u64 * 8).to_be_bytes());
        compress256(&mut st, &[tail]);
        let out: Vec<u8> = st.iter().flat_map(|w| w.to_be_bytes()).collect();
        assert_eq!(&out[..DIGEST_LEN], &tree_hash(&pp, 5, 7, &l, &r));
    }
}
