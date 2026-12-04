//! The SLH-DSA-SHAKE blind-signature statement (C++ `slh_circuit.hpp`,
//! a port of binius64's `slh/gadget.rs`): a Halevi–Micali opening of the
//! public `m_hat` with the tagged SHAKE256 hashes of
//! `blind_signatures_native::shake::SLH_SHAKE_TAGS`, and a pure SLH-DSA-SHAKE signature (empty
//! context) on `d = SHAKE256(TAG_DIGEST || a || b || y)` under
//! `(PK.seed, PK.root)`.
//!
//! The primary witness is `r || a || SIG`, with SIG the FIPS 205 encoding
//! `R || SIG_FORS || SIG_HT`; everything else (b, Keccak snapshots, selected
//! chain values, adder carries) is allocated while the circuit runs, in the
//! same order for every engine. The digest, indices, addresses and chain
//! digits are computed from the witness and stay secret. Every witness value
//! is one bit, so the ADRS fields are rewired digest bits.
//!
//! Each WOTS+ chain starts at the supplied signature node and its secret
//! digit; the circuit hashes `w - 1` times and selects the required prefix
//! endpoint once.

use crate::circuit::{A_BYTES, Bits, Circuit, R_BYTES};
use crate::engine::Engine;
use crate::keccak;
use crate::proof::{Dims, Relation};
use blind_signatures_native::commitment::{N_FE, N_LINES, N_Y};
use blind_signatures_native::keccak::RATE;
use blind_signatures_native::shake::{SLH_SHAKE_TAGS, tag_state};
use blind_signatures_native::slh::params::{N, SlhParams as Params};

const B_BYTES: usize = N_LINES * N_FE;
const Y_BYTES: usize = N_Y;

/// Whether the circuit handles `p`: a consistent FIPS 205 set whose digest
/// fits one SHAKE256 block and whose indices fit its integer gadgets.
pub fn params_ok(p: &Params) -> bool {
    p.lg_w >= 1
        && p.md_bytes() + p.tree_bytes() + p.leaf_bytes() == p.m
        && p.hp * p.d == p.h
        && p.h - p.hp <= 64
        && p.hp <= 30
        && p.a <= 31
        && p.lg_w <= 8
        && p.m <= RATE
}
use sha3::Shake256;
use sha3::digest::Update;

pub const R_OFFSET: usize = 0;
pub const A_OFFSET: usize = R_BYTES;
pub const SIG_OFFSET: usize = R_BYTES + A_BYTES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlhStatement {
    pub params: Params,
    /// `m_hat`.
    pub message: [u8; 32],
    pub pk_seed: [u8; 16],
    pub pk_root: [u8; 16],
}

/// Multiplications of [`SlhCircuit::sum_tree`] over `count` numbers of `bits`.
fn sum_tree_muls(mut count: usize, mut bits: usize) -> usize {
    let mut muls = 0;
    while count > 1 {
        muls += (count / 2) * bits;
        count = count / 2 + count % 2;
        bits += 1;
    }
    muls
}

pub fn dims(p: &Params, degree: usize) -> Dims {
    let snap = 1600 * keccak::snapshots(degree);
    let deg64 = degree == 64;
    let (mut bits, mut cons, mut perms) = (0usize, 0usize, 0usize);
    let mut perm = |keep: usize, bits: &mut usize, cons: &mut usize| {
        let k = if deg64 { keep } else { 0 };
        *bits += snap + k;
        *cons += snap + k;
        perms += 1;
    };
    let mut shake = |in_bytes: usize, out_bytes: usize, bits: &mut usize, cons: &mut usize| {
        let blocks = (in_bytes + 1).div_ceil(136);
        for _ in 1..blocks {
            perm(1600, bits, cons);
        }
        perm(8 * out_bytes, bits, cons);
    };
    let node_witness = |bits: &mut usize, cons: &mut usize| {
        *bits += 8 * N;
        *cons += 1;
    };
    let primary = R_BYTES + A_BYTES + p.sig_bytes();
    bits += 8 * primary;
    bits += 256; // b, two field witnesses
    cons += 2;
    shake(R_BYTES, 32, &mut bits, &mut cons); // y, after the tag block
    shake(A_BYTES + B_BYTES + 32, 32, &mut bits, &mut cons); // d, after the tag block
    shake(3 * N + 2 + 32, p.m as usize, &mut bits, &mut cons); // H_msg
    let th = N + 32; // PK.seed || ADRS
    for _ in 0..p.k {
        shake(th + N, N, &mut bits, &mut cons);
        for _ in 0..p.a {
            node_witness(&mut bits, &mut cons);
            shake(th + 2 * N, N, &mut bits, &mut cons);
        }
    }
    shake(th + p.k as usize * N, N, &mut bits, &mut cons); // T_k
    let (w, lg_w) = (p.w(), p.lg_w as usize);
    for _ in 0..p.d {
        let m = sum_tree_muls(p.len1(), lg_w);
        bits += m;
        cons += m;
        for _ in 0..p.len() {
            // One-hot digit decoder, then w - 2 increments modulo w of the address.
            let mut m = w - 2;
            if lg_w > 2 {
                m += (w - 2) * (lg_w - 2);
            }
            bits += m;
            cons += m;
            for _ in 0..w - 1 {
                shake(th + N, N, &mut bits, &mut cons);
            }
            node_witness(&mut bits, &mut cons); // decompose the selected endpoint
        }
        shake(th + p.len() * N, N, &mut bits, &mut cons); // T_len
        for _ in 0..p.hp {
            node_witness(&mut bits, &mut cons);
            shake(th + 2 * N, N, &mut bits, &mut cons);
        }
    }
    cons += 1; // the root
    let pad = (8 - bits % 8) % 8;
    Dims {
        primary_bytes: primary,
        witness_bits: bits + pad,
        constraints: cons + pad,
        permutations: perms,
    }
}

pub struct SlhCircuit<'a, E: Engine> {
    pub c: Circuit<'a, E>,
    pub p: Params,
}

/// Bit `t` of a byte string read as a big-endian bit stream.
fn stream_bit<B: Clone>(x: &[B], t: usize) -> B {
    x[8 * (t / 8) + 7 - t % 8].clone()
}

/// Bits `[start, start + n)` of the stream as an integer, LSB first (Alg. 4).
fn stream_int<B: Clone>(x: &[B], start: usize, n: usize) -> Vec<B> {
    (0..n).map(|j| stream_bit(x, start + n - 1 - j)).collect()
}

/// The low `bits` bits of the big-endian integer `x[off, off + nbytes)`.
fn be_int<B: Clone>(x: &[B], off: usize, nbytes: usize, bits: usize) -> Vec<B> {
    (0..bits)
        .map(|j| x[8 * (off + nbytes - 1 - j / 8) + j % 8].clone())
        .collect()
}

impl<E: Engine> SlhCircuit<'_, E> {
    fn zero(&self) -> E::Bit {
        self.c.e.constant(false)
    }

    /// The integer `v` (LSB first) as `nbytes` big-endian bytes.
    fn append_be(&self, out: &mut Bits<E>, v: &[E::Bit], nbytes: usize) {
        for j in 0..nbytes {
            for k in 0..8 {
                let bit = 8 * (nbytes - 1 - j) + k;
                out.push(if bit < v.len() {
                    v[bit].clone()
                } else {
                    self.zero()
                });
            }
        }
    }

    fn shr(&self, v: &[E::Bit], s: usize) -> Bits<E> {
        let mut out = vec![self.zero(); v.len()];
        for i in s..v.len() {
            out[i - s] = v[i].clone();
        }
        out
    }

    /// The 32-byte ADRS of FIPS 205 Section 4.2.
    fn adrs(
        &self,
        layer: u32,
        tree: &[E::Bit],
        ty: u32,
        kp: &[E::Bit],
        ch: &[E::Bit],
        ix: &[E::Bit],
    ) -> Bits<E> {
        let mut out = Vec::with_capacity(256);
        self.append_be(&mut out, &self.c.number(layer as u64, 32), 4);
        self.append_be(&mut out, tree, 12);
        self.append_be(&mut out, &self.c.number(ty as u64, 32), 4);
        self.append_be(&mut out, kp, 4);
        self.append_be(&mut out, ch, 4);
        self.append_be(&mut out, ix, 4);
        out
    }

    /// F, H, T_l: SHAKE256(PK.seed || ADRS || data, 8n).
    fn thash(&mut self, seed: &[E::Bit], a: &[E::Bit], data: &[E::Bit]) -> Bits<E> {
        let mut input = seed.to_vec();
        input.extend_from_slice(a);
        input.extend_from_slice(data);
        self.c.shake(&input, N, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn wots_endpoint(
        &mut self,
        seed: &[E::Bit],
        layer: u32,
        tree: &[E::Bit],
        leaf: &[E::Bit],
        chain: u32,
        digit: &[E::Bit],
        mut x: Bits<E>,
    ) -> Bits<E> {
        let flags = self.c.decode(digit);
        let w = flags.len();
        let term = |c: &Circuit<'_, E>, value: usize, x: &[E::Bit]| {
            c.e.product(&c.e.pack(&flags[value..value + 1]), &c.e.pack(x))
        };
        // For digit d the endpoint is H_{w-2}(...H_d(sig)). Only the first
        // w-1-d outputs matter. The address wraps only after that endpoint.
        let mut endpoint = term(&self.c, w - 1, &x);
        let mut pos = digit.to_vec();
        let chain_bits = self.c.number(chain as u64, 32);
        for step in 0..w - 1 {
            let a = self.adrs(layer, tree, 0, leaf, &chain_bits, &pos);
            x = self.thash(seed, &a, &x);
            let t = term(&self.c, w - 2 - step, &x);
            endpoint = self.c.e.fadd(&endpoint, &t);
            if step + 2 < w {
                let mut carry = pos[0].clone();
                pos[0] = self.c.invert(&carry);
                for j in 1..pos.len() {
                    let old = pos[j].clone();
                    pos[j] = self.c.e.add(&old, &carry);
                    if j + 1 < pos.len() {
                        carry = self.c.e.mul(&old, &carry);
                    }
                }
            }
        }
        self.c.e.field_witness(&endpoint, 128)
    }

    /// `a + b`, one bit wider; one multiplication per bit.
    fn add_grow(&mut self, a: &[E::Bit], b: &[E::Bit]) -> Bits<E> {
        let e = &mut *self.c.e;
        let mut out = Vec::with_capacity(a.len() + 1);
        let mut carry = e.constant(false);
        for i in 0..a.len() {
            out.push(e.add(&e.add(&a[i], &b[i]), &carry));
            carry = if i == 0 {
                e.mul(&a[0], &b[0])
            } else {
                let x = e.add(&a[i], &carry);
                let y = e.add(&b[i], &carry);
                let m = e.mul(&x, &y);
                e.add(&m, &carry)
            };
        }
        out.push(carry);
        out
    }

    /// Pairwise sums, widening by one bit per level.
    fn sum_tree(&mut self, mut v: Vec<Bits<E>>) -> Bits<E> {
        while v.len() > 1 {
            let mut next = Vec::with_capacity(v.len().div_ceil(2));
            for i in (0..v.len() - 1).step_by(2) {
                next.push(self.add_grow(&v[i], &v[i + 1]));
            }
            if v.len() % 2 == 1 {
                let mut last = v.last().unwrap().clone();
                last.push(self.zero());
                next.push(last);
            }
            v = next;
        }
        v.pop().unwrap()
    }

    pub fn statement(&mut self, s: &SlhStatement) -> anyhow::Result<()> {
        let p = self.p;
        anyhow::ensure!(params_ok(&p) && s.params == p, "SLH-DSA parameters");
        let n8 = 8 * N;
        let (r, a) = (
            self.c.input(R_OFFSET, R_BYTES),
            self.c.input(A_OFFSET, A_BYTES),
        );
        let (m, seed) = (self.c.constant(&s.message), self.c.constant(&s.pk_seed));

        let b = self.c.commitment_intercepts(&m, &a, &r);
        let y = self
            .c
            .shake(&r, Y_BYTES, Some(&tag_state(&SLH_SHAKE_TAGS.nonce)));
        let mut com = a.clone();
        com.extend(b);
        com.extend(y);
        let d = self
            .c
            .shake(&com, 32, Some(&tag_state(&SLH_SHAKE_TAGS.digest)));

        let sig = self.c.input(SIG_OFFSET, p.sig_bytes());
        let mut off = 0;
        let mut node = || {
            let x = sig[off..off + n8].to_vec();
            off += n8;
            x
        };
        let big_r = node();

        // H_msg = SHAKE256(R || PK.seed || PK.root || 0x00 || 0x00 || d, 8m).
        let mut input = big_r;
        input.extend_from_slice(&seed);
        input.extend(self.c.constant(&s.pk_root));
        input.extend(self.c.number(0, 16));
        input.extend(d);
        let digest = self.c.shake(&input, p.m as usize, None);
        let (md, tb, lb) = (p.md_bytes(), p.tree_bytes(), p.leaf_bytes());
        let mut tree = be_int(&digest, md, tb, (p.h - p.hp) as usize);
        tree.resize(64, self.zero());
        let mut leaf = be_int(&digest, md + tb, lb, p.hp as usize);
        leaf.resize(32, self.zero());
        let zero32 = self.c.number(0, 32);

        // Algorithm 17.
        let mut roots = Vec::new();
        for i in 0..p.k {
            let sk = node();
            let idx = stream_int(&digest, (p.a * i) as usize, p.a as usize);
            let mut leaf_index = self.c.number((i as u64) << p.a, 32);
            leaf_index[..p.a as usize].clone_from_slice(&idx);
            let ad = self.adrs(0, &tree, 3, &leaf, &zero32, &leaf_index);
            let mut cur = self.thash(&seed, &ad, &sk);
            for j in 0..p.a {
                let sib = node();
                let ad = self.adrs(
                    0,
                    &tree,
                    3,
                    &leaf,
                    &self.c.number(j as u64 + 1, 32),
                    &self.shr(&leaf_index, j as usize + 1),
                );
                let children = self.c.ordered_nodes(&idx[j as usize], &cur, &sib);
                cur = self.thash(&seed, &ad, &children);
            }
            roots.extend(cur);
        }
        let ad = self.adrs(0, &tree, 4, &leaf, &zero32, &zero32);
        let mut cur = self.thash(&seed, &ad, &roots);

        // Algorithm 13, one XMSS layer at a time.
        let (l1, l2, lg_w) = (p.len1(), p.len2(), p.lg_w as usize);
        for layer in 0..p.d as u32 {
            if layer > 0 {
                leaf = tree[..p.hp as usize].to_vec();
                leaf.resize(32, self.zero());
                tree = self.shr(&tree, p.hp as usize);
            }
            // Algorithm 8: base-w digits and the checksum digits.
            let mut digits = Vec::with_capacity(l1 + l2);
            let mut terms = Vec::with_capacity(l1);
            for i in 0..l1 {
                let dg = stream_int(&cur, lg_w * i, lg_w);
                terms.push(dg.iter().map(|x| self.c.invert(x)).collect::<Vec<_>>()); // w - 1 - digit
                digits.push(dg);
            }
            let csum = self.sum_tree(terms);
            let (cbits, shift) = (8 * p.csum_bytes(), p.csum_shift());
            for t in 0..l2 {
                let dg = (0..lg_w)
                    .map(|j| {
                        let bit = cbits - (t + 1) * lg_w + j; // of csum << shift
                        if bit >= shift && bit - shift < csum.len() {
                            csum[bit - shift].clone()
                        } else {
                            self.zero()
                        }
                    })
                    .collect();
                digits.push(dg);
            }
            let mut ends = Vec::with_capacity((l1 + l2) * n8);
            for (i, dg) in digits.iter().enumerate() {
                let x = node();
                ends.extend(self.wots_endpoint(&seed, layer, &tree, &leaf, i as u32, dg, x));
            }
            let ad = self.adrs(layer, &tree, 1, &leaf, &zero32, &zero32);
            cur = self.thash(&seed, &ad, &ends);
            // Algorithm 11, lines 7-16.
            for k in 0..p.hp {
                let sib = node();
                let ad = self.adrs(
                    layer,
                    &tree,
                    2,
                    &zero32,
                    &self.c.number(k as u64 + 1, 32),
                    &self.shr(&leaf, k as usize + 1),
                );
                let children = self.c.ordered_nodes(&leaf[k as usize], &cur, &sib);
                cur = self.thash(&seed, &ad, &children);
            }
        }
        anyhow::ensure!(off == sig.len(), "SLH-DSA signature layout");
        let root = self.c.constant(&s.pk_root);
        self.c.equal_field(&cur, &root);
        // The VOLE layer consumes whole bytes; bind the final padding bits too.
        while self.c.e.cursor() % 8 != 0 {
            let b = self.c.e.allocate(false);
            self.c.e.zero_bit(&b);
        }
        Ok(())
    }
}

impl Relation for SlhStatement {
    fn version(&self) -> [u8; 8] {
        *b"HBVSLH02"
    }

    fn domain(&self, h: &mut Shake256) {
        h.update(b"HBS-VOLE-SLH-PROOF-v1");
        h.update(&self.version());
        h.update(&[self.params.name.len() as u8]);
        h.update(self.params.name.as_bytes());
    }

    fn absorb(&self, h: &mut Shake256) {
        h.update(&self.message);
        h.update(&self.pk_seed);
        h.update(&self.pk_root);
    }

    fn dims(&self, degree: usize) -> Dims {
        dims(&self.params, degree)
    }

    fn evaluate<E: Engine>(&self, e: &mut E) -> anyhow::Result<()> {
        SlhCircuit {
            c: Circuit { e },
            p: self.params,
        }
        .statement(self)
    }
}
