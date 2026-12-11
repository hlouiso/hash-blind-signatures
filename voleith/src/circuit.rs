//! The blind-XMSS statement: the user knows an
//! HM opening `(r, a)` of a commitment to the message digest and an XMSS
//! signature on its digest that verifies under the public key.

use crate::engine::Engine;
use crate::keccak;
use crate::proof::{Dims, Relation};
use blind_signatures_native::commitment::{N_FE, N_LINES, N_NONCE};
use blind_signatures_native::hashes::{
    DIGEST_LEN, Digest, LOG_LIFETIME as H, MESSAGE_DIGEST_LEN, NUM_CHAIN_HASHES, PublicParam,
    RANDOMNESS_LEN, TARGET_SUM, V, W,
};
use blind_signatures_native::shake::{
    APP_PREFIX, TWEAK_CHAIN, TWEAK_LEAF, TWEAK_MESSAGE, TWEAK_TREE,
};
use sha3::Shake128;
use sha3::digest::Update;

/// The HM nonces `r`.
pub const R_BYTES: usize = N_NONCE * N_FE;
/// The HM coefficients `a`.
pub const A_BYTES: usize = N_LINES * N_NONCE * N_FE;
/// The signer's XMSS signature: epoch || randomness || chain tips || path.
pub const XMSS_SIG_BYTES: usize = 4 + RANDOMNESS_LEN + (V + H) * DIGEST_LEN;

/// The primary witness: `r || a || signature || schedule || chain ends`,
/// the schedule naming the chain of each of the 99 verifier chain steps.
pub const PRIMARY_BYTES: usize =
    R_BYTES + A_BYTES + XMSS_SIG_BYTES + NUM_CHAIN_HASHES + V * DIGEST_LEN;
pub const SIG_OFFSET: usize = R_BYTES + A_BYTES;
pub const SCHEDULE_OFFSET: usize = SIG_OFFSET + XMSS_SIG_BYTES;
pub const ENDPOINTS_OFFSET: usize = SCHEDULE_OFFSET + NUM_CHAIN_HASHES;

/// Bit position of digit `i` in the message digest: 21 digits per 64-bit
/// word, leaving bits 63 and 127 unused, as the native encoding reads them.
fn digit_bit(i: usize) -> usize {
    if i < V / 2 {
        W * i
    } else {
        64 + W * (i - V / 2)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub message: [u8; 32],
    pub pk_seed: PublicParam,
    pub root: Digest,
    /// The signer's real XMSS height, in `1..=24`.
    pub height: u8,
}

/// Gadgets shared by the XMSS and SLH-DSA circuits.
pub struct Circuit<'a, E: Engine> {
    pub e: &'a mut E,
}

pub type Bits<E> = Vec<<E as Engine>::Bit>;

impl<E: Engine> Circuit<'_, E> {
    pub fn constant(&self, bytes: &[u8]) -> Bits<E> {
        bytes
            .iter()
            .flat_map(|&v| (0..8).map(move |i| (v >> i) & 1 == 1))
            .map(|b| self.e.constant(b))
            .collect()
    }

    pub fn number(&self, v: u64, bits: usize) -> Bits<E> {
        (0..bits)
            .map(|i| self.e.constant(i < 64 && (v >> i) & 1 == 1))
            .collect()
    }

    pub fn input(&self, byte_offset: usize, bytes: usize) -> Bits<E> {
        (0..bytes * 8)
            .map(|i| self.e.bit(byte_offset * 8 + i))
            .collect()
    }

    pub fn invert(&self, b: &E::Bit) -> E::Bit {
        self.e.add(b, &self.e.constant(true))
    }

    pub fn xor(&self, a: &E::Bit, b: &E::Bit) -> E::Bit {
        self.e.add(a, b)
    }

    pub fn equal(&mut self, a: &[E::Bit], b: &[E::Bit]) -> E::Bit {
        if a.is_empty() {
            return self.e.constant(true);
        }
        let mut result = self.invert(&self.xor(&a[0], &b[0]));
        for i in 1..a.len() {
            let t = self.invert(&self.xor(&a[i], &b[i]));
            result = self.e.mul(&result, &t);
        }
        result
    }

    /// One Boolean indicator per value of a nonempty little-endian bit string.
    pub fn decode(&mut self, bits: &[E::Bit]) -> Bits<E> {
        let top = bits.last().unwrap();
        let mut flags = vec![self.invert(top), top.clone()];
        for n in (1..bits.len()).rev() {
            let mut next = Vec::with_capacity(2 * flags.len());
            for flag in &flags {
                let one = self.e.mul(flag, &bits[n - 1]);
                next.push(self.e.add(flag, &one));
                next.push(one);
            }
            flags = next;
        }
        flags
    }

    /// The products of the two halves have degree two and are used directly
    /// in all three field lookups.
    pub fn chain_flags(&mut self, index: &[E::Bit]) -> Vec<E::Field> {
        self.e.zero_bit(&index[6]);
        self.e.zero_bit(&index[7]);
        let lo = self.decode(&index[..3]);
        let hi = self.decode(&index[3..6]);
        (0..V)
            .map(|i| {
                let (l, h) = (
                    self.e.pack(&lo[i % 8..i % 8 + 1]),
                    self.e.pack(&hi[i / 8..i / 8 + 1]),
                );
                self.e.product(&l, &h)
            })
            .collect()
    }

    pub fn less(&mut self, a: &[E::Bit], b: &[E::Bit]) -> E::Bit {
        let mut result = self.e.constant(false);
        for i in 0..a.len() {
            let same = self.invert(&self.xor(&a[i], &b[i]));
            let x = self.e.mul(&same, &result);
            let y = self.e.mul(&self.invert(&a[i]), &b[i]);
            result = self.e.add(&x, &y);
        }
        result
    }

    pub fn add(&mut self, a: &[E::Bit], b: &[E::Bit], no_overflow: bool) -> Bits<E> {
        let mut out = Vec::with_capacity(a.len());
        let mut carry = self.e.constant(false);
        for i in 0..a.len() {
            out.push(self.e.add(&self.e.add(&a[i], &b[i]), &carry));
            let x = self.e.add(&a[i], &carry);
            let y = self.e.add(&b[i], &carry);
            let m = self.e.mul(&x, &y);
            carry = self.e.add(&m, &carry);
        }
        if no_overflow {
            self.e.zero_bit(&carry);
        }
        out
    }

    pub fn select(&mut self, flag: &E::Bit, yes: &[E::Bit], no: &[E::Bit]) -> Bits<E> {
        (0..yes.len())
            .map(|i| {
                let d = self.e.add(&yes[i], &no[i]);
                let m = self.e.mul(flag, &d);
                self.e.add(&no[i], &m)
            })
            .collect()
    }

    /// Nodes are Boolean wires, packed 128 at a time in the polynomial basis
    /// of GF(2^128).
    pub fn pack_node(&self, bits: &[E::Bit]) -> Vec<E::Field> {
        bits.chunks(128).map(|c| self.e.pack(c)).collect()
    }

    /// The `bits` witness bits of a node packed by [`Self::pack_node`].
    pub fn node_witness(&mut self, packed: &[E::Field], bits: usize) -> Bits<E> {
        let mut out = Vec::with_capacity(bits);
        for x in packed {
            let width = (bits - out.len()).min(128);
            out.extend(self.e.field_witness(x, width));
        }
        out
    }

    /// Multiplying each packed difference by the selector binds its 128
    /// output bits with one field constraint; the witness supplies them.
    pub fn select_node(&mut self, flag: &E::Bit, yes: &[E::Bit], no: &[E::Bit]) -> Bits<E> {
        let f = self.e.pack(core::slice::from_ref(flag));
        let x: Vec<_> = self
            .pack_node(yes)
            .iter()
            .zip(self.pack_node(no))
            .map(|(y, base)| {
                let diff = self.e.fadd(y, &base);
                self.e.fadd(&self.e.product(&f, &diff), &base)
            })
            .collect();
        self.node_witness(&x, no.len())
    }

    pub fn ordered_nodes(&mut self, swap: &E::Bit, node: &[E::Bit], sibling: &[E::Bit]) -> Bits<E> {
        let mut pair = self.select_node(swap, sibling, node);
        for i in 0..node.len() {
            let t = self.e.add(&self.e.add(&pair[i], &node[i]), &sibling[i]);
            pair.push(t);
        }
        pair
    }

    /// `m_hat[k] = b[k] + sum_i a[k, i] r[i]` in GF(2^128).
    pub fn commitment_intercepts(&mut self, m: &[E::Bit], a: &[E::Bit], r: &[E::Bit]) -> Bits<E> {
        let mut b = Vec::new();
        for line in 0..2 {
            let mut sum = self.e.product(
                &self.e.pack(&a[line * 768..line * 768 + 128]),
                &self.e.pack(&r[..128]),
            );
            for i in 1..6 {
                let o = line * 768 + i * 128;
                let p = self.e.product(
                    &self.e.pack(&a[o..o + 128]),
                    &self.e.pack(&r[i * 128..i * 128 + 128]),
                );
                sum = self.e.fadd(&sum, &p);
            }
            let x = self
                .e
                .fadd(&sum, &self.e.pack(&m[line * 128..line * 128 + 128]));
            b.extend(self.e.field_witness(&x, 128));
        }
        b
    }

    /// SHAKE256 of whole bytes, at most one rate of output.
    pub fn shake(
        &mut self,
        input: &[E::Bit],
        output_bytes: usize,
        init: Option<&[u64; 25]>,
    ) -> Bits<E> {
        assert!(
            input.len() % 8 == 0 && output_bytes <= 136,
            "SHAKE circuit size"
        );
        let mut padded = input.to_vec();
        padded.extend(self.number(0x1f, 8));
        while padded.len() % 1088 != 0 {
            padded.push(self.e.constant(false));
        }
        let last = padded.len() - 1;
        padded[last] = self.e.add(&padded[last], &self.e.constant(true));
        let mut state = self.number(0, 1600);
        if let Some(init) = init {
            for (i, s) in state.iter_mut().enumerate() {
                *s = self.e.constant((init[i / 64] >> (i % 64)) & 1 == 1);
            }
        }
        for off in (0..padded.len()).step_by(1088) {
            for i in 0..1088 {
                state[i] = self.e.add(&state[i], &padded[off + i]);
            }
            let keep = if off + 1088 == padded.len() {
                output_bytes * 8
            } else {
                1600
            };
            state = self.e.permute(state, keep);
        }
        state.truncate(output_bytes * 8);
        state
    }

    /// `shake_th`: `SHAKE256(APP_PREFIX || len(domain) || domain || data)`.
    pub fn hash(&mut self, domain: &[E::Bit], data: &[E::Bit], out: usize) -> Bits<E> {
        let mut prefix = self.constant(APP_PREFIX);
        prefix.extend(self.number((domain.len() / 8) as u64, 8));
        prefix.extend_from_slice(domain);
        prefix.extend_from_slice(data);
        self.shake(&prefix, out, None)
    }

    pub fn hash_str(&mut self, domain: &str, data: &[E::Bit], out: usize) -> Bits<E> {
        let d = self.constant(domain.as_bytes());
        self.hash(&d, data, out)
    }

    pub fn equal_field(&mut self, a: &[E::Bit], b: &[E::Bit]) {
        for (a, b) in self.pack_node(a).iter().zip(self.pack_node(b)) {
            let x = self.e.fadd(a, &b);
            self.e.zero(&x);
        }
    }

    fn packed_bit(&self, b: &E::Bit) -> E::Field {
        self.e.pack(core::slice::from_ref(b))
    }

    pub fn statement(&mut self, st: &Statement) -> anyhow::Result<()> {
        let height = st.height as usize;
        anyhow::ensure!(
            (1..=H).contains(&height),
            "XMSS height must be in [1,{}]",
            H
        );
        let (r, a) = (self.input(0, 96), self.input(96, 192));
        let (m, seed) = (self.constant(&st.message), self.constant(&st.pk_seed));
        let b = self.commitment_intercepts(&m, &a, &r);
        let y = self.hash_str("HMy", &r, 32);
        let mut com = a.clone();
        com.extend(b);
        com.extend(y);
        let d = self.hash_str("HMd", &com, 32);
        let epoch = self.input(SIG_OFFSET, 4);
        let nonce = self.input(SIG_OFFSET + 4, 24);
        // The path climbs all 24 levels; a leaf index at or above 2^h would
        // climb into the seed-derived siblings rather than the real tree.
        let high = self.e.pack(&epoch[height..]);
        self.e.zero(&high);
        let epoch_be: Bits<E> = (0..4)
            .flat_map(|i| epoch[(3 - i) * 8..(3 - i) * 8 + 8].to_vec())
            .collect();
        let mut msg_dom = seed.clone();
        msg_dom.extend(self.number(TWEAK_MESSAGE as u64, 8));
        msg_dom.extend_from_slice(&epoch_be);
        let mut msg = nonce;
        msg.extend(d);
        let digest = self.hash(&msg_dom, &msg, MESSAGE_DIGEST_LEN);
        self.e.zero_bit(&digest[63]);
        self.e.zero_bit(&digest[127]);
        let (mut coords, mut tips, mut ends) = (Vec::new(), Vec::new(), Vec::new());
        let mut endpoints = Vec::new();
        let mut total = self.number(0, 9);
        let seven = self.number(7, 3);
        for i in 0..V {
            let pos = digit_bit(i);
            let digit = digest[pos..pos + 3].to_vec();
            coords.push(self.e.pack(&digit));
            let mut term = digit.clone();
            term.resize(9, self.e.constant(false));
            total = self.add(&total, &term, false);
            let tip = self.input(SIG_OFFSET + 28 + DIGEST_LEN * i, DIGEST_LEN);
            tips.push(self.pack_node(&tip));
            let end = self.input(ENDPOINTS_OFFSET + DIGEST_LEN * i, DIGEST_LEN);
            ends.push(self.pack_node(&end));
            endpoints.extend(end);
            let complete = self.equal(&digit, &seven);
            let complete = self.packed_bit(&complete);
            for (t, e) in tips[i].iter().zip(&ends[i]) {
                let x = self.e.product(&complete, &self.e.fadd(t, e));
                self.e.zero(&x);
            }
        }
        let target = self.number(TARGET_SUM as u64, 9);
        self.equal_field(&total, &target);
        let one = self.e.pack(&self.number(1, 1));
        let (mut prev_index, mut prev_pos, mut prev_out) = (
            self.number(0, 8),
            self.number(0, 3),
            self.number(0, 8 * DIGEST_LEN),
        );
        for step in 0..NUM_CHAIN_HASHES {
            let index = self.input(SCHEDULE_OFFSET + step, 1);
            let flags = self.chain_flags(&index);
            let flag_sum = flags[1..]
                .iter()
                .fold(flags[0].clone(), |s, f| self.e.fadd(&s, f));
            let x = self.e.fadd(&flag_sum, &one);
            self.e.zero(&x);
            let same = if step > 0 {
                self.equal(&index, &prev_index)
            } else {
                self.e.constant(false)
            };
            if step > 0 {
                let l = self.less(&index, &prev_index);
                self.e.zero_bit(&l);
                let x = self.e.product(
                    &self.e.fadd(&self.packed_bit(&same), &one),
                    &self.e.fadd(&self.e.pack(&prev_pos), &self.e.pack(&seven)),
                );
                self.e.zero(&x);
            }
            let select = |nodes: &[Vec<E::Field>]| -> Vec<E::Field> {
                (0..nodes[0].len())
                    .map(|k| {
                        (1..V).fold(self.e.product(&flags[0], &nodes[0][k]), |s, i| {
                            self.e.fadd(&s, &self.e.product(&flags[i], &nodes[i][k]))
                        })
                    })
                    .collect()
            };
            let (sel_tip, sel_end) = (select(&tips), select(&ends));
            let mut sel_coord = self.e.product(&flags[0], &coords[0]);
            for i in 1..V {
                sel_coord = self
                    .e
                    .fadd(&sel_coord, &self.e.product(&flags[i], &coords[i]));
            }
            let coordinate = self.e.field_witness(&sel_coord, 3);
            let start = self.select(&same, &prev_pos, &coordinate);
            let position = self.add(&start, &self.number(1, 3), true);
            let sf = self.packed_bit(&same);
            let x: Vec<_> = sel_tip
                .iter()
                .zip(self.pack_node(&prev_out))
                .map(|(t, p)| self.e.fadd(&self.e.product(&sf, &self.e.fadd(t, &p)), t))
                .collect();
            let in_node = self.node_witness(&x, 8 * DIGEST_LEN);
            let mut chain_dom = in_node;
            chain_dom.extend(self.number(TWEAK_CHAIN as u64, 8));
            let mut chain_data = seed.clone();
            chain_data.extend_from_slice(&epoch_be);
            chain_data.extend_from_slice(&index);
            let mut position_byte = position.clone();
            position_byte.resize(8, self.e.constant(false));
            chain_data.extend(position_byte);
            let out_node = self.hash(&chain_dom, &chain_data, DIGEST_LEN);
            let last = self.equal(&position, &seven);
            let last = self.packed_bit(&last);
            for (e, o) in sel_end.iter().zip(self.pack_node(&out_node)) {
                let x = self.e.product(&last, &self.e.fadd(e, &o));
                self.e.zero(&x);
            }
            (prev_index, prev_pos, prev_out) = (index, position, out_node);
        }
        self.equal_field(&prev_pos, &seven);
        let mut leaf_dom = seed.clone();
        leaf_dom.extend(self.number(TWEAK_LEAF as u64, 8));
        leaf_dom.extend_from_slice(&epoch_be);
        let mut node = self.hash(&leaf_dom, &endpoints, DIGEST_LEN);
        let mut idx = epoch;
        for level in 0..H {
            let sibling = self.input(SIG_OFFSET + 28 + (V + level) * DIGEST_LEN, DIGEST_LEN);
            let children = self.ordered_nodes(&idx[0].clone(), &node, &sibling);
            idx.remove(0);
            idx.push(self.e.constant(false));
            let mut tree_dom = seed.clone();
            tree_dom.extend(self.number(TWEAK_TREE as u64, 8));
            tree_dom.extend(self.number(level as u64, 8));
            tree_dom.extend_from_slice(&idx);
            node = self.hash(&tree_dom, &children, DIGEST_LEN);
        }
        let root = self.constant(&st.root);
        self.equal_field(&node, &root);
        // The VOLE layer consumes whole bytes; bind the final padding bits too.
        while self.e.cursor() % 8 != 0 {
            let b = self.e.allocate(false);
            self.e.zero_bit(&b);
        }
        Ok(())
    }
}

/// Keccak permutations of the statement.
pub const PERMUTATIONS: usize = 111 + H;

impl Relation for Statement {
    fn version(&self) -> [u8; 8] {
        *b"HBVITH01"
    }

    fn domain(&self, h: &mut Shake128) {
        h.update(b"HBS-VOLE-PROOF-v1");
        h.update(&self.version());
    }

    fn absorb(&self, h: &mut Shake128) {
        h.update(&self.message);
        h.update(&self.pk_seed);
        h.update(&self.root);
        h.update(&[self.height]);
    }

    /// Degree 64 exposes the last six Keccak rounds directly. Multi-block
    /// hashes keep the whole state between absorptions and only the digest
    /// at their end; degrees 16 and 32 finish at a full-state snapshot.
    /// Each path node supplies a sibling and the selected left child as
    /// bits, with one packed field constraint per 128 bits to enforce the
    /// ordering.
    fn dims(&self, degree: usize) -> Dims {
        let last = if degree == 64 {
            8 * 1600 + 2 * 256 + 128 + (99 + 1 + H) * 8 * DIGEST_LEN
        } else {
            0
        };
        let keccak_bits = PERMUTATIONS * 1600 * keccak::snapshots(degree) + last;
        Dims {
            primary_bytes: PRIMARY_BYTES,
            witness_bits: 43712 + 384 * H + keccak_bits,
            constraints: 5883 + 2 * H + keccak_bits,
            permutations: PERMUTATIONS,
        }
    }

    fn evaluate<E: Engine>(&self, e: &mut E) -> anyhow::Result<()> {
        Circuit { e }.statement(self)
    }
}
