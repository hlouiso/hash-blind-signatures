//! VOLE commitment and reconstruction (faest-arch-opt `vole_commit.inc`,
//! without CRT masks).
//!
//! Columns are stored one after the other, `col_blocks` 128-bit blocks
//! each; row `r` is bit `r % 128` of block `r / 128`. Columns at and above
//! `delta_bits` correspond to the ground zero bits of Delta and stay zero.

use super::{COMMIT_CHECK_BYTES, LAMBDA, Params, forest, small};
use crate::prg::Prg;
use rayon::prelude::*;

pub struct ProverVole {
    pub forest: forest::Forest,
    /// `u_0`, the sender's random vector.
    pub u: Vec<u128>,
    /// All `LAMBDA` columns of `v`.
    pub v: Vec<u128>,
    /// The corrections `u_0 + u_i` of trees `1..tau`.
    pub commitment: Vec<u8>,
    /// Hash of the leaf commitments, absorbed into the first challenge.
    pub check: [u8; COMMIT_CHECK_BYTES],
}

pub fn block_bytes(blocks: &[u128]) -> Vec<u8> {
    blocks.iter().flat_map(|b| b.to_le_bytes()).collect()
}

/// The columns of `cols` that belong to each tree, in tree order.
fn tree_columns<'a>(p: &Params, nb: usize, mut cols: &'a mut [u128]) -> Vec<&'a mut [u128]> {
    let mut out = Vec::with_capacity(p.tau);
    for i in 0..p.tau {
        let (mine, rest) = cols.split_at_mut(p.k(i) * nb);
        out.push(mine);
        cols = rest;
    }
    out
}

pub fn commit<P: Prg>(p: &Params, seed: u128, iv: u128) -> ProverVole {
    let nb = p.col_blocks();
    let forest = forest::commit::<P>(p, seed, iv);
    let check = forest::hash_leaves(&forest.leaves);
    let mut v = vec![0u128; LAMBDA * nb];
    // The trees' columns are consecutive from column 0.
    let us: Vec<Vec<u128>> = tree_columns(p, nb, &mut v)
        .into_par_iter()
        .enumerate()
        .map(|(i, cols)| {
            let mut ui = vec![0u128; nb];
            small::sender::<P>(p, i, &forest.leaves.seeds[i], iv, &mut ui, cols);
            ui
        })
        .collect();
    let u = us[0].clone();
    let mut commitment = Vec::with_capacity(p.commit_bytes());
    for ui in &us[1..] {
        let c: Vec<u128> = u.iter().zip(ui).map(|(a, b)| a ^ b).collect();
        commitment.extend_from_slice(&block_bytes(&c)[..p.correction_bytes()]);
    }
    ProverVole {
        forest,
        u,
        v,
        commitment,
        check,
    }
}

/// The receiver's `q` columns and the hash of the leaf commitments, or
/// `None` for a malformed opening.
pub fn reconstruct<P: Prg>(
    p: &Params,
    iv: u128,
    delta: &[u8; 16],
    commitment: &[u8],
    opening: &[u8],
) -> Option<(Vec<u128>, [u8; COMMIT_CHECK_BYTES])> {
    if commitment.len() != p.commit_bytes() {
        return None;
    }
    let nb = p.col_blocks();
    let leaves = forest::reconstruct::<P>(p, iv, delta, opening)?;
    let check = forest::hash_leaves(&leaves);
    let mut q = vec![0u128; LAMBDA * nb];
    let cb = p.correction_bytes();
    tree_columns(p, nb, &mut q)
        .into_par_iter()
        .enumerate()
        .for_each(|(i, cols)| {
            let hole = forest::hole(p, delta, i);
            let correction = (i > 0).then(|| &commitment[(i - 1) * cb..i * cb]);
            small::receiver::<P>(p, i, &leaves.seeds[i], hole, iv, correction, cols);
        });
    Some((q, check))
}

/// Add `Delta_c * correction` to the first rows of every column of `q`.
pub fn apply_correction(p: &Params, q: &mut [u128], delta: &[u8; 16], correction: &[u8]) {
    let nb = p.col_blocks();
    let mut blocks = vec![0u128; correction.len().div_ceil(16)];
    for (j, chunk) in correction.chunks(16).enumerate() {
        let mut b = [0u8; 16];
        b[..chunk.len()].copy_from_slice(chunk);
        blocks[j] = u128::from_le_bytes(b);
    }
    for c in 0..p.delta_bits() {
        if super::delta_bit(delta, c) {
            for (x, b) in q[c * nb..].iter_mut().zip(&blocks) {
                *x ^= b;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prg::Shake;
    use crate::vole::{CHAL1_BYTES, check, delta_bit};
    use sha3::Shake256;
    use sha3::digest::{ExtendableOutput, XofReader};

    #[test]
    fn reconstruction_is_a_vole_and_the_check_agrees() {
        let p = Params {
            tau: 8,
            grind: 16,
            degree: 4,
            witness_bits: 1024,
        };
        p.validate().unwrap();
        let iv = 0x0123_4567_89ab_cdef_0011_2233_4455_6677;
        let pv = commit::<Shake>(&p, 42, iv);
        let mut delta = [0u8; 16];
        for (i, b) in delta.iter_mut().enumerate().take(14) {
            *b = (i as u8).wrapping_mul(91) ^ 0xa5;
        }
        let opening = forest::open(&p, &pv.forest, &delta);
        let (q, check_hash) =
            reconstruct::<Shake>(&p, iv, &delta, &pv.commitment, &opening).unwrap();
        assert_eq!(check_hash, pv.check);
        let nb = p.col_blocks();
        let rows = p.correction_bytes() * 8;
        for c in 0..LAMBDA {
            for r in 0..rows {
                let bit = |cols: &[u128], c: usize| (cols[c * nb + r / 128] >> (r % 128)) & 1;
                let u = (pv.u[r / 128] >> (r % 128)) & 1;
                let want = bit(&pv.v, c) ^ (u & delta_bit(&delta, c) as u128);
                assert_eq!(bit(&q, c), want, "column {c} row {r}");
            }
        }
        let chal1: Vec<u8> = (0..CHAL1_BYTES as u8).collect();
        let (mut ts, mut tr) = (Shake256::default(), Shake256::default());
        let proof = check::sender(&p, &pv.u, &pv.v, &chal1, &mut ts);
        sha3::digest::Update::update(&mut tr, &proof);
        check::receiver(&p, &q, &delta, &chal1, &proof, &mut tr);
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        ts.finalize_xof().read(&mut a);
        tr.finalize_xof().read(&mut b);
        assert_eq!(a, b);
    }
}
