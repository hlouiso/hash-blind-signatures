//! Degree-d QuickSilver (faest-arch-opt `quicksilver.hpp`).
//!
//! The prover keeps each value as its MAC polynomial `sum_i c_i X^i`, whose
//! top coefficient is the value; the verifier keeps its evaluation at
//! `X = Delta`. A degree-`d` constraint is raised to the proof degree `D`
//! by `X^(D - d)`; the prover hashes each of the `D` lower coefficients
//! over all constraints and the verifier its single key, with the
//! polynomial hashes of `uhasher_gfsecpar` (key in GF(2^128)) and
//! `uhasher_gfsecpar_64` (64-bit key), combined by two challenge elements.
//! The witness rows after the witness mask coefficients `0..D-1`.

use crate::gf::{self, Wide, clmul};
use smallvec::SmallVec;

/// A prover value: MAC polynomial coefficients, lowest first; the last one
/// is the value, so a degree-`d` value has `d + 1` coefficients.
pub type Poly = SmallVec<[u128; 4]>;

/// A verifier value: its key and degree.
#[derive(Clone, Copy, Debug)]
pub struct Key {
    pub mac: u128,
    pub deg: usize,
}

struct Challenge {
    comb: [u128; 2],
    key: u128,
    key64: u128,
}

fn load(chal: &[u8]) -> Challenge {
    Challenge {
        comb: [gf::load(chal), gf::load(&chal[16..])],
        key: gf::load(&chal[32..]),
        key64: gf::load64(&chal[48..]) as u128,
    }
}

/// `sum_{j < 128} rows[at + j] x^j`: combines lambda bit-VOLEs into one.
fn combine_rows(rows: &[u128], at: usize) -> u128 {
    let mut w = Wide::from(rows[at]);
    for j in 1..128 {
        let x = rows[at + j];
        w.lo ^= x << j;
        w.hi ^= x >> (128 - j);
    }
    w.reduce()
}

/// Product of two MAC polynomials, one output coefficient at a time.
#[inline]
pub fn poly_mul(a: &[u128], b: &[u128], out: &mut [u128]) {
    debug_assert_eq!(out.len(), a.len() + b.len() - 1);
    let (na, nb) = (a.len(), b.len());
    for (k, o) in out.iter_mut().enumerate() {
        let lo = k.saturating_sub(nb - 1);
        let hi = k.min(na - 1);
        let mut acc = gf::Acc::ZERO;
        for i in lo..=hi {
            acc.mul_add(a[i], b[k - i]);
        }
        *o = acc.reduce();
    }
}

/// Add `a` raised to `out.len() - 1` (degree `a.len() - 1`) into `out`.
#[inline]
pub fn poly_add_raised(out: &mut [u128], a: &[u128]) {
    let shift = out.len() - a.len();
    for (o, x) in out[shift..].iter_mut().zip(a) {
        *o ^= x;
    }
}

pub fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let (hi, lo) = if a.len() >= b.len() { (a, b) } else { (b, a) };
    let mut out = hi.clone();
    poly_add_raised(&mut out, lo);
    out
}

pub fn poly_product(a: &Poly, b: &Poly) -> Poly {
    let mut out: Poly = SmallVec::from_elem(0, a.len() + b.len() - 1);
    poly_mul(a, b, &mut out);
    out
}

/// The prover's constraint hashes.
pub struct Prover {
    degree: usize,
    ch: Challenge,
    h: Vec<u128>,
    h64: Vec<u128>,
    pub constraints: usize,
    /// Set when a constraint does not hold.
    pub failed: bool,
}

impl Prover {
    pub fn new(degree: usize, chal2: &[u8]) -> Prover {
        Prover {
            degree,
            ch: load(chal2),
            h: vec![0; degree],
            h64: vec![0; degree],
            constraints: 0,
            failed: false,
        }
    }

    /// Constrain a value of degree at most `D` to zero.
    pub fn constrain(&mut self, x: &[u128]) {
        let d = self.degree;
        assert!(
            x.len() <= d + 1,
            "constraint degree exceeds the proof degree"
        );
        if x[x.len() - 1] != 0 {
            self.failed = true;
        }
        let shift = d + 1 - x.len();
        for i in 0..d {
            let c = if i >= shift { x[i - shift] } else { 0 };
            self.h[i] = gf::mul(self.h[i], self.ch.key) ^ c;
            self.h64[i] = gf::mul(self.h64[i], self.ch.key64) ^ c;
        }
        self.constraints += 1;
    }

    /// The proof (coefficients `1..D`) and the check value (coefficient 0),
    /// masked with the rows from `witness_bits` on: `macs` are the prover's
    /// MACs and `values` the witness followed by the random mask bits.
    pub fn finish(&self, witness_bits: usize, macs: &[u128], values: &[u8]) -> (Vec<u8>, [u8; 16]) {
        let d = self.degree;
        let mut masks = vec![Wide::ZERO; d];
        for i in 0..d - 1 {
            let at = witness_bits + 128 * i;
            masks[i] ^= Wide::from(combine_rows(macs, at));
            masks[i + 1] ^= Wide::from(gf::load(&values[at / 8..]));
        }
        let mut proof = Vec::with_capacity(16 * (d - 1));
        let mut check = [0u8; 16];
        for i in 0..d {
            let sum = (clmul(self.ch.comb[0], self.h[i])
                ^ clmul(self.ch.comb[1], self.h64[i])
                ^ masks[i])
                .reduce()
                .to_le_bytes();
            if i == 0 {
                check = sum;
            } else {
                proof.extend_from_slice(&sum);
            }
        }
        (proof, check)
    }
}

/// The verifier's constraint hash.
pub struct Verifier {
    degree: usize,
    ch: Challenge,
    /// `Delta^1, ..., Delta^D`.
    pub delta_powers: Vec<u128>,
    h: u128,
    h64: u128,
    pub constraints: usize,
}

impl Verifier {
    pub fn new(degree: usize, chal2: &[u8], delta: u128) -> Verifier {
        Verifier {
            degree,
            ch: load(chal2),
            delta_powers: gf::powers(delta, degree),
            h: 0,
            h64: 0,
            constraints: 0,
        }
    }

    /// `Delta^n`, with `Delta^0 = 1`.
    #[inline]
    pub fn delta_pow(&self, n: usize) -> u128 {
        if n == 0 { 1 } else { self.delta_powers[n - 1] }
    }

    #[inline]
    pub fn raise(&self, k: Key, deg: usize) -> u128 {
        if k.deg == deg {
            k.mac
        } else {
            gf::mul(k.mac, self.delta_pow(deg - k.deg))
        }
    }

    pub fn constrain(&mut self, x: Key) {
        assert!(
            x.deg <= self.degree,
            "constraint degree exceeds the proof degree"
        );
        let k = self.raise(x, self.degree);
        self.h = gf::mul(self.h, self.ch.key) ^ k;
        self.h64 = gf::mul(self.h64, self.ch.key64) ^ k;
        self.constraints += 1;
    }

    /// The check value the prover's must equal.
    pub fn finish(&self, witness_bits: usize, keys: &[u128], proof: &[u8]) -> [u8; 16] {
        let d = self.degree;
        let mut mask = 0u128;
        if d >= 2 {
            mask = combine_rows(keys, witness_bits);
            for i in 1..d - 1 {
                let coeff =
                    gf::load(&proof[16 * (i - 1)..]) ^ combine_rows(keys, witness_bits + 128 * i);
                mask ^= gf::mul(coeff, self.delta_powers[i - 1]);
            }
            mask ^= gf::mul(gf::load(&proof[16 * (d - 2)..]), self.delta_powers[d - 2]);
        }
        (gf::mul(self.ch.comb[0], self.h) ^ gf::mul(self.ch.comb[1], self.h64) ^ mask).to_le_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngExt;

    /// A random VOLE correlation for `n` bits: values, MACs and keys.
    fn vole(n: usize, delta: u128) -> (Vec<u8>, Vec<u128>, Vec<u128>) {
        let mut rng = rand::rng();
        let values: Vec<u8> = (0..n / 8).map(|_| rng.random()).collect();
        let macs: Vec<u128> = (0..n).map(|_| rng.random()).collect();
        let keys = (0..n)
            .map(|i| {
                macs[i]
                    ^ if (values[i / 8] >> (i % 8)) & 1 == 1 {
                        delta
                    } else {
                        0
                    }
            })
            .collect();
        (values, macs, keys)
    }

    fn bit(values: &[u8], macs: &[u128], i: usize) -> Poly {
        smallvec::smallvec![macs[i], ((values[i / 8] >> (i % 8)) & 1) as u128]
    }

    #[test]
    fn degree_four_constraints() {
        let mut rng = rand::rng();
        let delta: u128 = rng.random();
        let chal: Vec<u8> = (0..56).map(|_| rng.random()).collect();
        let d = 4;
        let wbits = 64;
        let (mut values, macs, keys) = vole(wbits + (d - 1) * 128, delta);
        // Make bit 3 = bit 0 AND bit 1 AND bit 2.
        let b = |v: &[u8], i: usize| (v[i / 8] >> (i % 8)) & 1;
        let and = b(&values, 0) & b(&values, 1) & b(&values, 2);
        values[0] = (values[0] & !8) | (and << 3);
        let keys: Vec<u128> = keys
            .iter()
            .enumerate()
            .map(|(i, &k)| {
                if i == 3 {
                    macs[3] ^ if and == 1 { delta } else { 0 }
                } else {
                    k
                }
            })
            .collect();
        let mut p = Prover::new(d, &chal);
        let mut v = Verifier::new(d, &chal, delta);
        let prod = poly_product(
            &poly_product(&bit(&values, &macs, 0), &bit(&values, &macs, 1)),
            &bit(&values, &macs, 2),
        );
        let x = poly_add(&prod, &bit(&values, &macs, 3));
        p.constrain(&x);
        let kp = gf::mul(gf::mul(keys[0], keys[1]), keys[2]);
        v.constrain(Key {
            mac: kp ^ gf::mul(keys[3], gf::mul(delta, delta)),
            deg: 3,
        });
        assert!(!p.failed);
        let (proof, check) = p.finish(wbits, &macs, &values);
        assert_eq!(v.finish(wbits, &keys, &proof), check);
    }
}
