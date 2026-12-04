//! The VOLE consistency check (faest-arch-opt `vole_check.hpp`).
//!
//! Each column's QuickSilver rows are hashed with a polynomial hash over
//! GF(2^128) and one over GF(2^64), mapped by a random 2x2 matrix, truncated
//! to lambda + 16 bits and masked by the column's last lambda + 16 rows. The
//! sender's hash of `u` is the proof; every column hash goes to the
//! transcript.

use super::{CHECK_BYTES, LAMBDA, Params};
use crate::gf;
use sha3::digest::Update;

struct Challenge {
    matrix: [u128; 4],
    key: u128,
    key64: u64,
}

fn load(chal: &[u8]) -> Challenge {
    Challenge {
        matrix: core::array::from_fn(|i| gf::load(&chal[16 * i..])),
        key: gf::load(&chal[64..]),
        key64: gf::load64(&chal[80..]),
    }
}

/// Bytes `at..at + n` of a column.
pub fn column_bytes(col: &[u128], at: usize, n: usize) -> Vec<u8> {
    (at..at + n)
        .map(|o| (col[o / 16] >> (8 * (o % 16))) as u8)
        .collect()
}

fn column_hash(p: &Params, col: &[u128], ch: &Challenge) -> [u8; CHECK_BYTES] {
    let rows = p.qs_rows();
    let chunks = rows.div_ceil(LAMBDA);
    let (mut h, mut h64) = (0u128, 0u64);
    for (j, &block) in col[..chunks].iter().enumerate() {
        let left = rows - j * LAMBDA;
        let x = if left < LAMBDA {
            block & ((1u128 << left) - 1)
        } else {
            block
        };
        h = gf::mul(h, ch.key) ^ x;
        h64 = gf::mul64(h64, ch.key64) ^ x as u64;
        h64 = gf::mul64(h64, ch.key64) ^ (x >> 64) as u64;
    }
    let h64 = h64 as u128;
    let mapped = [
        gf::mul(ch.matrix[0], h) ^ gf::mul(ch.matrix[1], h64),
        gf::mul(ch.matrix[2], h) ^ gf::mul(ch.matrix[3], h64),
    ];
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(&mapped[0].to_le_bytes());
    bytes[16..].copy_from_slice(&mapped[1].to_le_bytes());
    let mask = column_bytes(col, rows / 8, CHECK_BYTES);
    core::array::from_fn(|i| bytes[i] ^ mask[i])
}

/// The sender's check: returns the proof (the hash of `u`) after absorbing
/// it and every column hash.
pub fn sender(
    p: &Params,
    u: &[u128],
    v: &[u128],
    chal1: &[u8],
    t: &mut impl Update,
) -> [u8; CHECK_BYTES] {
    let nb = p.col_blocks();
    let ch = load(chal1);
    let proof = column_hash(p, u, &ch);
    t.update(&proof);
    for c in 0..LAMBDA {
        let col = &v[c * nb..(c + 1) * nb];
        if c < p.delta_bits() {
            t.update(&column_hash(p, col, &ch));
        } else {
            t.update(&column_bytes(col, p.qs_rows() / 8, CHECK_BYTES));
        }
    }
    proof
}

/// The receiver's check; the caller absorbs the proof first.
pub fn receiver(
    p: &Params,
    q: &[u128],
    delta: &[u8; 16],
    chal1: &[u8],
    proof: &[u8; CHECK_BYTES],
    t: &mut impl Update,
) {
    let nb = p.col_blocks();
    let ch = load(chal1);
    for c in 0..LAMBDA {
        let col = &q[c * nb..(c + 1) * nb];
        if c < p.delta_bits() {
            let mut h = column_hash(p, col, &ch);
            if super::delta_bit(delta, c) {
                for (x, y) in h.iter_mut().zip(proof) {
                    *x ^= y;
                }
            }
            t.update(&h);
        } else {
            t.update(&column_bytes(col, p.qs_rows() / 8, CHECK_BYTES));
        }
    }
}
