//! The three ways to evaluate a circuit (`NativeContext` and
//! `AuthContext<Verify>` in C++ `circuit.hpp`): natively, to extend
//! the primary witness with every allocated bit; as the QuickSilver prover;
//! and as the verifier. They must allocate witness bits and emit constraints
//! in the same order.
//!
//! A `Bit` is a degree-1 Boolean wire, and a `Field` a GF(2^128)-valued
//! wire of any degree; products add degrees.

use crate::gf;
use crate::keccak::{self, Arith, State};
use crate::qs::{self, Key, Poly};
use smallvec::smallvec;

pub trait Engine {
    type Bit: Clone;
    type Field: Clone;

    fn degree(&self) -> usize;
    /// Index of the next witness bit.
    fn cursor(&self) -> usize;
    fn constraints(&self) -> usize;
    fn permutations(&self) -> usize;

    fn constant(&self, b: bool) -> Self::Bit;
    /// Witness bit `i`.
    fn bit(&self, i: usize) -> Self::Bit;
    /// A new witness bit; `value` is used by the native engine only.
    fn allocate(&mut self, value: bool) -> Self::Bit;
    fn add(&self, a: &Self::Bit, b: &Self::Bit) -> Self::Bit;
    /// A new witness bit constrained to `a b`.
    fn mul(&mut self, a: &Self::Bit, b: &Self::Bit) -> Self::Bit;
    fn zero_bit(&mut self, a: &Self::Bit);
    fn zero(&mut self, a: &Self::Field);
    /// `sum_i bits[i] x^i`.
    fn pack(&self, bits: &[Self::Bit]) -> Self::Field;
    fn product(&self, a: &Self::Field, b: &Self::Field) -> Self::Field;
    fn fadd(&self, a: &Self::Field, b: &Self::Field) -> Self::Field;
    /// The low `bits` bits of `a` as new witness bits, constrained by
    /// `a + pack(bits) = 0`.
    fn field_witness(&mut self, a: &Self::Field, bits: usize) -> Vec<Self::Bit>;
    /// Keccak-f[1600]; returns the first `keep` output bits (all 1600 for
    /// proof degrees 16 and 32).
    fn permute(&mut self, state: Vec<Self::Bit>, keep: usize) -> Vec<Self::Bit>;
}

/// Native evaluation: appends every allocated bit to the witness.
pub struct Native {
    pub witness: Vec<u8>,
    pub cursor: usize,
    pub constraints: usize,
    pub permutations: usize,
    pub degree: usize,
    /// Check constraints; the first violated one is recorded in `error`.
    pub check: bool,
    pub error: Option<&'static str>,
}

impl Native {
    pub fn new(primary: Vec<u8>, degree: usize, check: bool) -> Native {
        let cursor = primary.len() * 8;
        Native {
            witness: primary,
            cursor,
            constraints: 0,
            permutations: 0,
            degree,
            check,
            error: None,
        }
    }

    fn fail(&mut self, what: &'static str) {
        if self.check && self.error.is_none() {
            self.error = Some(what);
        }
    }
}

impl Engine for Native {
    type Bit = u8;
    type Field = u128;

    fn degree(&self) -> usize {
        self.degree
    }
    fn cursor(&self) -> usize {
        self.cursor
    }
    fn constraints(&self) -> usize {
        self.constraints
    }
    fn permutations(&self) -> usize {
        self.permutations
    }
    fn constant(&self, b: bool) -> u8 {
        b as u8
    }
    fn bit(&self, i: usize) -> u8 {
        (self.witness[i / 8] >> (i % 8)) & 1
    }
    fn allocate(&mut self, value: bool) -> u8 {
        if self.cursor / 8 >= self.witness.len() {
            self.witness.push(0);
        }
        self.witness[self.cursor / 8] |= (value as u8) << (self.cursor % 8);
        self.cursor += 1;
        value as u8
    }
    fn add(&self, a: &u8, b: &u8) -> u8 {
        a ^ b
    }
    fn mul(&mut self, a: &u8, b: &u8) -> u8 {
        self.constraints += 1;
        self.allocate(a & b == 1)
    }
    fn zero_bit(&mut self, a: &u8) {
        self.constraints += 1;
        if *a != 0 {
            self.fail("unsatisfied Boolean constraint");
        }
    }
    fn zero(&mut self, a: &u128) {
        self.constraints += 1;
        if *a != 0 {
            self.fail("unsatisfied field constraint");
        }
    }
    fn pack(&self, bits: &[u8]) -> u128 {
        assert!(bits.len() <= 128, "field packing overflow");
        bits.iter()
            .enumerate()
            .fold(0, |acc, (i, &b)| acc | (b as u128) << i)
    }
    fn product(&self, a: &u128, b: &u128) -> u128 {
        gf::mul(*a, *b)
    }
    fn fadd(&self, a: &u128, b: &u128) -> u128 {
        a ^ b
    }
    fn field_witness(&mut self, a: &u128, bits: usize) -> Vec<u8> {
        let out: Vec<u8> = (0..bits)
            .map(|i| self.allocate((a >> i) & 1 == 1))
            .collect();
        let packed = self.pack(&out);
        self.zero(&(a ^ packed));
        out
    }
    fn permute(&mut self, mut state: Vec<u8>, keep: usize) -> Vec<u8> {
        let mut words = [0u64; 25];
        for (i, &b) in state.iter().enumerate() {
            words[i / 64] |= (b as u64) << (i % 64);
        }
        let trace = keccak::trace(&mut words, self.degree);
        let n = trace.len();
        for (j, snap) in trace.iter().enumerate() {
            for i in 0..1600 {
                let b = self.allocate((snap[i / 64] >> (i % 64)) & 1 == 1);
                if j + 1 == n {
                    state[i] = b;
                }
            }
        }
        self.constraints += 1600 * n;
        if self.degree == 64 {
            state.truncate(keep);
            for (i, s) in state.iter_mut().enumerate() {
                *s = self.allocate((words[i / 64] >> (i % 64)) & 1 == 1);
            }
            self.constraints += keep;
        }
        self.permutations += 1;
        state
    }
}

/// Prover wire arithmetic on MAC polynomials.
pub struct ProverArith;

impl Arith for ProverArith {
    fn width(&self, deg: usize) -> usize {
        deg + 1
    }
    fn chi(&self, d: usize, a: &[u128], b: &[u128], c: &[u128], out: &mut [u128]) {
        let mut b1 = [0u128; 65];
        b1[..=d].copy_from_slice(b);
        b1[d] ^= 1;
        qs::poly_mul(&b1[..=d], c, out);
        qs::poly_add_raised(out, a);
    }
    fn chi_inv(&self, d: usize, b: [&[u128]; 5], out: &mut [u128]) {
        let mut t = [0u128; 65];
        t[..=d].copy_from_slice(b[3]);
        t[d] ^= 1;
        let mut inner = [0u128; 129];
        qs::poly_mul(&t[..=d], b[4], &mut inner[..=2 * d]);
        qs::poly_add_raised(&mut inner[..=2 * d], b[2]);
        t[..=d].copy_from_slice(b[1]);
        t[d] ^= 1;
        qs::poly_mul(&inner[..=2 * d], &t[..=d], out);
        qs::poly_add_raised(out, b[0]);
    }
    fn add_one(&self, d: usize, x: &mut [u128]) {
        x[d] ^= 1;
    }
}

/// Verifier wire arithmetic on keys.
pub struct VerifierArith {
    /// `Delta^0, ..., Delta^D`.
    pow: Vec<u128>,
}

impl Arith for VerifierArith {
    fn width(&self, _: usize) -> usize {
        1
    }
    fn chi(&self, d: usize, a: &[u128], b: &[u128], c: &[u128], out: &mut [u128]) {
        out[0] = gf::mul(b[0] ^ self.pow[d], c[0]) ^ gf::mul(a[0], self.pow[d]);
    }
    fn chi_inv(&self, d: usize, b: [&[u128]; 5], out: &mut [u128]) {
        let inner = gf::mul(b[3][0] ^ self.pow[d], b[4][0]) ^ gf::mul(b[2][0], self.pow[d]);
        out[0] = gf::mul(inner, b[1][0] ^ self.pow[d]) ^ gf::mul(b[0][0], self.pow[2 * d]);
    }
    fn add_one(&self, d: usize, x: &mut [u128]) {
        x[0] ^= self.pow[d];
    }
}

/// What the prover and verifier engines share to run the Keccak gadgets.
trait Auth: Engine {
    type A: Arith;
    fn arith(&self) -> Self::A;
    fn to_state(&self, bits: &[Self::Bit]) -> State;
    /// Constrain `f + g = 0`, raising `g` to the degree of `f`.
    fn constrain_wires(&mut self, f: &[u128], df: usize, g: &[u128], dg: usize);
}

/// Commit to the state after round `last` and constrain it to equal the
/// forward state by inverting rounds `last, last - 1, ...`.
fn meet<E: Auth>(e: &mut E, ar: &E::A, forward: &State, last: usize) -> Vec<E::Bit> {
    let bits: Vec<E::Bit> = (0..1600).map(|_| e.allocate(false)).collect();
    let mut back = e.to_state(&bits);
    let rounds = if forward.deg == 16 { 2 } else { 3 };
    for t in 0..rounds {
        back = keccak::backward(ar, last - t, &back);
    }
    for i in 0..1600 {
        e.constrain_wires(forward.wire(i), forward.deg, back.wire(i), back.deg);
    }
    bits
}

fn auth_permute<E: Auth>(e: &mut E, state: Vec<E::Bit>, keep: usize) -> Vec<E::Bit> {
    let degree = e.degree();
    let ar = e.arith();
    let stride = keccak::stride(degree);
    let mut state = state;
    for round in (0..24).step_by(stride) {
        let last = degree == 64 && round == 18;
        let mut f = e.to_state(&state);
        let mut r = round;
        while f.deg < degree {
            let k = if last && f.deg * 2 == degree {
                keep
            } else {
                1600
            };
            f = keccak::forward(&ar, r, &f, k);
            r += 1;
        }
        if last {
            // Commit only the digest bits, or the state for another absorption.
            state = (0..keep).map(|_| e.allocate(false)).collect();
            let s = e.to_state(&state);
            for i in 0..keep {
                e.constrain_wires(f.wire(i), f.deg, s.wire(i), 1);
            }
        } else {
            state = meet(e, &ar, &f, round + stride - 1);
        }
    }
    state
}

/// The QuickSilver prover.
pub struct Prover<'a> {
    pub qs: qs::Prover,
    /// The witness followed by the random mask rows (`u`).
    values: &'a [u8],
    macs: &'a [u128],
    cursor: usize,
    permutations: usize,
    degree: usize,
}

impl<'a> Prover<'a> {
    pub fn new(
        qs: qs::Prover,
        values: &'a [u8],
        macs: &'a [u128],
        primary_bits: usize,
        degree: usize,
    ) -> Prover<'a> {
        Prover {
            qs,
            values,
            macs,
            cursor: primary_bits,
            permutations: 0,
            degree,
        }
    }
}

impl Engine for Prover<'_> {
    type Bit = Poly;
    type Field = Poly;

    fn degree(&self) -> usize {
        self.degree
    }
    fn cursor(&self) -> usize {
        self.cursor
    }
    fn constraints(&self) -> usize {
        self.qs.constraints
    }
    fn permutations(&self) -> usize {
        self.permutations
    }
    fn constant(&self, b: bool) -> Poly {
        smallvec![0, b as u128]
    }
    fn bit(&self, i: usize) -> Poly {
        smallvec![self.macs[i], ((self.values[i / 8] >> (i % 8)) & 1) as u128]
    }
    fn allocate(&mut self, _: bool) -> Poly {
        self.cursor += 1;
        self.bit(self.cursor - 1)
    }
    fn add(&self, a: &Poly, b: &Poly) -> Poly {
        qs::poly_add(a, b)
    }
    fn mul(&mut self, a: &Poly, b: &Poly) -> Poly {
        let c = self.allocate(false);
        let x = qs::poly_add(&qs::poly_product(a, b), &c);
        self.qs.constrain(&x);
        c
    }
    fn zero_bit(&mut self, a: &Poly) {
        self.qs.constrain(a);
    }
    fn zero(&mut self, a: &Poly) {
        self.qs.constrain(a);
    }
    fn pack(&self, bits: &[Poly]) -> Poly {
        let mut out: Poly = smallvec![0, 0];
        for (i, b) in bits.iter().enumerate() {
            out[0] ^= gf::mul_x_pow(b[0], i as u32);
            out[1] ^= b[1] << i;
        }
        out
    }
    fn product(&self, a: &Poly, b: &Poly) -> Poly {
        qs::poly_product(a, b)
    }
    fn fadd(&self, a: &Poly, b: &Poly) -> Poly {
        qs::poly_add(a, b)
    }
    fn field_witness(&mut self, a: &Poly, bits: usize) -> Vec<Poly> {
        let out: Vec<Poly> = (0..bits).map(|_| self.allocate(false)).collect();
        let x = qs::poly_add(a, &self.pack(&out));
        self.qs.constrain(&x);
        out
    }
    fn permute(&mut self, state: Vec<Poly>, keep: usize) -> Vec<Poly> {
        let out = auth_permute(self, state, keep);
        self.permutations += 1;
        out
    }
}

impl Auth for Prover<'_> {
    type A = ProverArith;
    fn arith(&self) -> ProverArith {
        ProverArith
    }
    fn to_state(&self, bits: &[Poly]) -> State {
        State {
            deg: 1,
            w: 2,
            data: bits.iter().flat_map(|b| [b[0], b[1]]).collect(),
        }
    }
    fn constrain_wires(&mut self, f: &[u128], _: usize, g: &[u128], _: usize) {
        let mut x: Poly = Poly::from_slice(f);
        qs::poly_add_raised(&mut x, g);
        self.qs.constrain(&x);
    }
}

/// The QuickSilver verifier.
pub struct Verifier<'a> {
    pub qs: qs::Verifier,
    keys: &'a [u128],
    cursor: usize,
    permutations: usize,
    degree: usize,
}

impl<'a> Verifier<'a> {
    pub fn new(
        qs: qs::Verifier,
        keys: &'a [u128],
        primary_bits: usize,
        degree: usize,
    ) -> Verifier<'a> {
        Verifier {
            qs,
            keys,
            cursor: primary_bits,
            permutations: 0,
            degree,
        }
    }

    fn raise(&self, k: &Key, deg: usize) -> u128 {
        self.qs.raise(*k, deg)
    }
}

impl Engine for Verifier<'_> {
    type Bit = Key;
    type Field = Key;

    fn degree(&self) -> usize {
        self.degree
    }
    fn cursor(&self) -> usize {
        self.cursor
    }
    fn constraints(&self) -> usize {
        self.qs.constraints
    }
    fn permutations(&self) -> usize {
        self.permutations
    }
    fn constant(&self, b: bool) -> Key {
        Key {
            mac: if b { self.qs.delta_pow(1) } else { 0 },
            deg: 1,
        }
    }
    fn bit(&self, i: usize) -> Key {
        Key {
            mac: self.keys[i],
            deg: 1,
        }
    }
    fn allocate(&mut self, _: bool) -> Key {
        self.cursor += 1;
        self.bit(self.cursor - 1)
    }
    fn add(&self, a: &Key, b: &Key) -> Key {
        self.fadd(a, b)
    }
    fn mul(&mut self, a: &Key, b: &Key) -> Key {
        let c = self.allocate(false);
        let ab = self.product(a, b);
        let x = self.fadd(&ab, &c);
        self.qs.constrain(x);
        c
    }
    fn zero_bit(&mut self, a: &Key) {
        self.qs.constrain(*a);
    }
    fn zero(&mut self, a: &Key) {
        self.qs.constrain(*a);
    }
    fn pack(&self, bits: &[Key]) -> Key {
        let mac = bits.iter().enumerate().fold(0, |acc, (i, b)| {
            acc ^ gf::mul_x_pow(self.raise(b, 1), i as u32)
        });
        Key { mac, deg: 1 }
    }
    fn product(&self, a: &Key, b: &Key) -> Key {
        Key {
            mac: gf::mul(a.mac, b.mac),
            deg: a.deg + b.deg,
        }
    }
    fn fadd(&self, a: &Key, b: &Key) -> Key {
        let deg = a.deg.max(b.deg);
        Key {
            mac: self.raise(a, deg) ^ self.raise(b, deg),
            deg,
        }
    }
    fn field_witness(&mut self, a: &Key, bits: usize) -> Vec<Key> {
        let out: Vec<Key> = (0..bits).map(|_| self.allocate(false)).collect();
        let x = self.fadd(a, &self.pack(&out));
        self.qs.constrain(x);
        out
    }
    fn permute(&mut self, state: Vec<Key>, keep: usize) -> Vec<Key> {
        let out = auth_permute(self, state, keep);
        self.permutations += 1;
        out
    }
}

impl Auth for Verifier<'_> {
    type A = VerifierArith;
    fn arith(&self) -> VerifierArith {
        let mut pow = vec![1u128];
        pow.extend_from_slice(&self.qs.delta_powers);
        VerifierArith { pow }
    }
    fn to_state(&self, bits: &[Key]) -> State {
        State {
            deg: 1,
            w: 1,
            data: bits.iter().map(|b| self.raise(b, 1)).collect(),
        }
    }
    fn constrain_wires(&mut self, f: &[u128], df: usize, g: &[u128], dg: usize) {
        let x = Key {
            mac: f[0] ^ self.raise(&Key { mac: g[0], deg: dg }, df),
            deg: df,
        };
        self.qs.constrain(x);
    }
}
