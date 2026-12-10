//! FAEST's GGM-forest batched all-but-one vector commitment
//! (`ggm_forest_bavc` in faest-arch-opt `vector_com.inc`) with the SHAKE
//! leaf hash, over a seed-expansion [`Prg`].
//!
//! Tree `i` is a GGM tree of depth `k_i`. The node at depth `d` expands to
//! its two children with tweak `(d + 1) * tau + i`; the roots come from the
//! proof's seed. A leaf node expands with `SHAKE128(node || iv || tweak ||
//! 0x00)`, tweak `(k_i + 1) * tau + i`, into a 16-byte VOLE seed and a
//! 32-byte commitment. The trees are independent and are expanded in
//! parallel.

use super::{LEAF_HASH_BYTES, Params};
use crate::prg::{Prg, shake_state, tag};
use rayon::prelude::*;
use sha3::Shake128;
use sha3::digest::{ExtendableOutput, Update, XofReader};

pub type LeafHash = [u8; LEAF_HASH_BYTES];

/// The leaves of every tree, in leaf-index order.
pub struct Leaves {
    pub seeds: Vec<Vec<u128>>,
    pub hashes: Vec<Vec<LeafHash>>,
}

/// The prover's forest: every node, as a heap per tree (root at index 1).
pub struct Forest {
    pub nodes: Vec<Vec<u128>>,
    pub leaves: Leaves,
}

/// `SHAKE128(node || iv || tweak || 0x00)`: the leaf's VOLE seed and its
/// commitment.
fn leaf_hash(node: u128, iv: u128, tweak: u32) -> (u128, LeafHash) {
    let mut s = shake_state(node, iv, tweak, tag::LEAF);
    blind_signatures_native::keccak::f1600()(&mut s);
    let c: Vec<u8> = s[2..2 + LEAF_HASH_BYTES / 8]
        .iter()
        .flat_map(|lane| lane.to_le_bytes())
        .collect();
    (s[0] as u128 | (s[1] as u128) << 64, c.try_into().unwrap())
}

fn tree_tweak(p: &Params, depth: usize, tree: usize) -> u32 {
    (depth * p.tau + tree) as u32
}

/// Expand `heap[1]` (a root at depth `root_depth`) into a full subtree of
/// height `h`, writing its leaves' seeds and hashes.
fn expand_subtree<P: Prg>(
    p: &Params,
    iv: u128,
    tree: usize,
    root: u128,
    root_depth: usize,
    h: usize,
    heap: &mut [u128],
    seeds: &mut [u128],
    hashes: &mut [LeafHash],
) {
    heap[1] = root;
    for level in 0..h {
        let tweak = tree_tweak(p, root_depth + level + 1, tree);
        for n in (1 << level)..(2 << level) {
            let (l, r) = P::expand(heap[n], iv, tweak);
            heap[2 * n] = l;
            heap[2 * n + 1] = r;
        }
    }
    let tweak = tree_tweak(p, p.k(tree) + 1, tree);
    for x in 0..(1 << h) {
        let (s, c) = leaf_hash(heap[(1 << h) + x], iv, tweak);
        seeds[x] = s;
        hashes[x] = c;
    }
}

pub fn commit<P: Prg>(p: &Params, seed: u128, iv: u128) -> Forest {
    let mut roots = vec![0u128; p.tau];
    P::roots(seed, iv, &mut roots);
    let trees: Vec<_> = roots
        .par_iter()
        .enumerate()
        .map(|(i, &root)| {
            let k = p.k(i);
            let mut heap = vec![0u128; 2 << k];
            let mut s = vec![0u128; 1 << k];
            let mut c = vec![[0u8; LEAF_HASH_BYTES]; 1 << k];
            expand_subtree::<P>(p, iv, i, root, 0, k, &mut heap, &mut s, &mut c);
            (heap, s, c)
        })
        .collect();
    let mut nodes = Vec::with_capacity(p.tau);
    let mut seeds = Vec::with_capacity(p.tau);
    let mut hashes = Vec::with_capacity(p.tau);
    for (heap, s, c) in trees {
        nodes.push(heap);
        seeds.push(s);
        hashes.push(c);
    }
    Forest {
        nodes,
        leaves: Leaves { seeds, hashes },
    }
}

/// Leaf index of the hole of tree `i`: bit `b` is Delta bit `offset + b`.
pub fn hole(p: &Params, delta: &[u8; 16], i: usize) -> usize {
    let off = p.col_offset(i);
    (0..p.k(i))
        .map(|b| (super::delta_bit(delta, off + b) as usize) << b)
        .sum()
}

/// The opening at Delta: per tree, the co-path from the top down, then the
/// commitment of the unopened leaf.
pub fn open(p: &Params, forest: &Forest, delta: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(p.open_bytes());
    for i in 0..p.tau {
        let k = p.k(i);
        let hole = hole(p, delta, i);
        for d in 1..=k {
            let sibling = ((1 << d) + (hole >> (k - d))) ^ 1;
            out.extend_from_slice(&forest.nodes[i][sibling].to_le_bytes());
        }
        out.extend_from_slice(&forest.leaves.hashes[i][hole]);
    }
    debug_assert_eq!(out.len(), p.open_bytes());
    out
}

/// Recompute every leaf but the hole of each tree from an opening; the
/// hole's commitment is taken from the opening and its seed is zero.
pub fn reconstruct<P: Prg>(
    p: &Params,
    iv: u128,
    delta: &[u8; 16],
    opening: &[u8],
) -> Option<Leaves> {
    if opening.len() != p.open_bytes() {
        return None;
    }
    // Each tree's part of the opening: its co-path, then the hole's commitment.
    let mut parts = Vec::with_capacity(p.tau);
    let mut at = 0;
    for i in 0..p.tau {
        let len = 16 * p.k(i) + LEAF_HASH_BYTES;
        parts.push(&opening[at..at + len]);
        at += len;
    }
    let trees: Vec<_> = parts
        .par_iter()
        .enumerate()
        .map(|(i, part)| {
            let k = p.k(i);
            let hole = hole(p, delta, i);
            let mut s = vec![0u128; 1 << k];
            let mut c = vec![[0u8; LEAF_HASH_BYTES]; 1 << k];
            let mut heap = vec![0u128; 2 << (k - 1)];
            for d in 1..=k {
                let key = u128::from_le_bytes(part[16 * (d - 1)..16 * d].try_into().unwrap());
                let sibling = ((1 << d) + (hole >> (k - d))) ^ 1;
                let h = k - d;
                let first = (sibling << h) - (1 << k);
                expand_subtree::<P>(
                    p,
                    iv,
                    i,
                    key,
                    d,
                    h,
                    &mut heap,
                    &mut s[first..first + (1 << h)],
                    &mut c[first..first + (1 << h)],
                );
            }
            c[hole] = part[16 * k..].try_into().unwrap();
            (s, c)
        })
        .collect();
    let (seeds, hashes) = trees.into_iter().unzip();
    Some(Leaves { seeds, hashes })
}

/// `SHAKE128(H_0 || ... || H_{tau-1} || 1)`, where `H_i` hashes the leaf
/// commitments of tree `i` the same way.
pub fn hash_leaves(leaves: &Leaves) -> [u8; super::COMMIT_CHECK_BYTES] {
    let inner: Vec<[u8; 32]> = leaves
        .hashes
        .par_iter()
        .map(|tree| {
            let mut h = Shake128::default();
            for c in tree {
                h.update(c);
            }
            h.update(&[1]);
            let mut d = [0u8; 32];
            h.finalize_xof().read(&mut d);
            d
        })
        .collect();
    let mut outer = Shake128::default();
    for d in &inner {
        outer.update(d);
    }
    outer.update(&[1]);
    let mut out = [0u8; super::COMMIT_CHECK_BYTES];
    outer.finalize_xof().read(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prg::Shake;

    #[test]
    fn opening_reconstructs_all_but_the_holes() {
        let p = Params {
            tau: 8,
            grind: 16,
            degree: 2,
            witness_bits: 8,
        };
        let forest = commit::<Shake>(&p, 0x1234, 0x5678);
        let mut delta = [0u8; 16];
        for (i, b) in delta.iter_mut().enumerate().take(14) {
            *b = (i as u8).wrapping_mul(37) ^ 0x5a;
        }
        let opening = open(&p, &forest, &delta);
        let leaves = reconstruct::<Shake>(&p, 0x5678, &delta, &opening).unwrap();
        for i in 0..p.tau {
            let hole = hole(&p, &delta, i);
            for x in 0..(1 << p.k(i)) {
                assert_eq!(leaves.hashes[i][x], forest.leaves.hashes[i][x]);
                if x != hole {
                    assert_eq!(leaves.seeds[i][x], forest.leaves.seeds[i][x]);
                }
            }
        }
        assert_eq!(hash_leaves(&leaves), hash_leaves(&forest.leaves));
    }
}
