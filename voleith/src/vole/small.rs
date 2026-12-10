//! Small VOLEs from the leaves of one GGM tree (faest-arch-opt
//! `small_vole.inc`).
//!
//! With `r_x` the [`Prg`] stream of leaf seed `x` (tweak `2^31 + i`), the
//! sender gets `u = sum_x r_x` and `v_b = sum_x x_b r_x`; the receiver, who
//! misses the leaf `Delta_i`, gets `q_b = sum_x (x + Delta_i)_b r_x =
//! v_b + Delta_{i,b} u`. Leaves are taken eight at a time (the low three
//! index bits, reduced by divide and conquer) and the chunks in Gray-code
//! order, so each higher column only receives the running sum when its bit
//! flips.

use super::Params;
use crate::prg::{Block, LeafStreams, Prg, SEG, WIDTH, xor_into};

pub const WIDTH_SHIFT: usize = 3;
const _: () = assert!(WIDTH == 1 << WIDTH_SHIFT);

/// Accumulate the streams of `key(y)`, `y < 2^k`, into `accum` and the `k`
/// columns `cols[b * nb..(b + 1) * nb]`. `key` returns `None` for a missing
/// leaf, which contributes zero.
fn accumulate<P: Prg>(
    p: &Params,
    tree: usize,
    iv: u128,
    key: impl Fn(usize) -> Option<u128>,
    accum: &mut [u128],
    cols: &mut [u128],
) {
    let k = p.k(tree);
    let nb = p.col_blocks();
    debug_assert!(k > WIDTH_SHIFT && accum.len() == nb && cols.len() == k * nb);
    let tweak = (1u32 << 31) + tree as u32;
    let chunks = 1usize << (k - WIDTH_SHIFT);
    let (low, high) = cols.split_at_mut(WIDTH_SHIFT * nb);
    let (c0, rest) = low.split_at_mut(nb);
    let (c1, c2) = rest.split_at_mut(nb);
    for t in 0..chunks {
        let chunk = t ^ (t >> 1);
        // All ones for a present leaf, zero for the missing one.
        let mut live = [Block::splat(u128::MAX); WIDTH];
        let mut streams = P::streams(
            core::array::from_fn(|w| match key(chunk * WIDTH + w) {
                Some(seed) => seed,
                None => {
                    live[w] = Block::splat(0);
                    0
                }
            }),
            iv,
            tweak,
        );
        let mut seg = [[Block::splat(0); SEG]; WIDTH];
        // The column whose bit flips next; the last chunk closes the top column.
        let out = if t + 1 == chunks {
            k - 1
        } else {
            WIDTH_SHIFT + (t + 1).trailing_zeros() as usize
        };
        let out_col = &mut high[(out - WIDTH_SHIFT) * nb..(out - WIDTH_SHIFT + 1) * nb];
        for j in 0..nb {
            if j % SEG == 0 {
                streams.next(&mut seg);
            }
            let r: [Block; WIDTH] = core::array::from_fn(|w| seg[w][j % SEG] & live[w]);
            let (s01, s23, s45, s67) = (r[0] ^ r[1], r[2] ^ r[3], r[4] ^ r[5], r[6] ^ r[7]);
            xor_into(&mut c0[j], r[1] ^ r[3] ^ r[5] ^ r[7]);
            xor_into(&mut c1[j], s23 ^ s67);
            xor_into(&mut c2[j], s45 ^ s67);
            let acc = Block::load(&accum[j]) ^ s01 ^ s23 ^ s45 ^ s67;
            acc.store(&mut accum[j]);
            xor_into(&mut out_col[j], acc);
        }
    }
}

/// Sender for tree `i`: writes `u_i` into `u` and the tree's columns of `v`.
pub fn sender<P: Prg>(
    p: &Params,
    tree: usize,
    seeds: &[u128],
    iv: u128,
    u: &mut [u128],
    cols: &mut [u128],
) {
    u.fill(0);
    cols.fill(0);
    accumulate::<P>(p, tree, iv, |y| Some(seeds[y]), u, cols);
}

/// Receiver for tree `i`, missing leaf `hole`. For every tree but the first,
/// the columns start from the correction `c_i = u_0 + u_i` where Delta is 1.
pub fn receiver<P: Prg>(
    p: &Params,
    tree: usize,
    seeds: &[u128],
    hole: usize,
    iv: u128,
    correction: Option<&[u8]>,
    cols: &mut [u128],
) {
    let nb = p.col_blocks();
    cols.fill(0);
    if let Some(c) = correction {
        for b in 0..p.k(tree) {
            if (hole >> b) & 1 == 1 {
                let col = &mut cols[b * nb..(b + 1) * nb];
                for (j, chunk) in c.chunks(16).enumerate() {
                    let mut block = [0u8; 16];
                    block[..chunk.len()].copy_from_slice(chunk);
                    col[j] = u128::from_le_bytes(block);
                }
            }
        }
    }
    let mut accum = vec![0u128; nb];
    accumulate::<P>(
        p,
        tree,
        iv,
        |y| (y != 0).then(|| seeds[y ^ hole]),
        &mut accum,
        cols,
    );
}
