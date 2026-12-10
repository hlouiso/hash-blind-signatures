//! SHA2 SLH verification with compressed FIPS 205 addresses. Indices and
//! digits remain private Boolean wires throughout the fixed schedule.
use crate::layout::{
    Bits, Builder, Wire, ZERO, be_integer, const_bytes, constants, reverse_bytes, state, widen,
};
use blind_signatures_native::slh::{
    native::{FORS_ROOTS, FORS_TREE, TREE, WOTS_HASH, WOTS_PK},
    params::SlhParams,
};
use longfellow_zk::circuits::sha256::constants::INITIAL;

fn address(
    layer: usize,
    tree: &[Wire],
    kind: u32,
    keypair: &[Wire],
    height: &[Wire],
    index: &[Wire],
) -> Bits {
    [
        const_bytes(&[layer as u8]),
        reverse_bytes(&widen(tree, 64)),
        const_bytes(&[kind as u8]),
        reverse_bytes(&widen(keypair, 32)),
        reverse_bytes(&widen(height, 32)),
        reverse_bytes(&widen(index, 32)),
    ]
    .concat()
}
fn parent(
    b: &mut Builder,
    mid: &[Wire],
    addr: Bits,
    side: Wire,
    node: &[Wire],
    sib: &[Wire],
) -> Bits {
    let left = b.mux(side, sib, node);
    let right = b.mux(side, node, sib);
    b.sha(mid, 64, &[addr, left, right].concat(), 16)
}
pub fn relation(
    b: &mut Builder,
    p: &SlhParams,
    seed: &[Wire],
    root: &[Wire],
    mid: &[Wire],
    d: &[Wire],
    signature: &[u8],
) {
    let sig = b.bytes(signature);
    let mut nodes = sig.chunks_exact(128);
    let r = nodes.next().unwrap();
    let m = [r, seed, root, &const_bytes(&[0, 0]), d].concat();
    let inner = b.sha(&state(INITIAL), 0, &m, 32);
    let digest = b.sha(
        &state(INITIAL),
        0,
        &[r, seed, &inner, &const_bytes(&[0; 4])].concat(),
        p.m,
    );
    let mut tree = be_integer(
        &digest,
        8 * (p.md_bytes() + p.tree_bytes()) - p.tree_bits(),
        p.tree_bits(),
    );
    let mut leaf = be_integer(&digest, 8 * p.m - p.hp, p.hp);
    let mut roots = Vec::new();
    for i in 0..p.k {
        let mut idx = constants((i << p.a) as u64, 32);
        idx[..p.a].copy_from_slice(&be_integer(&digest, i * p.a, p.a));
        let addr = address(0, &tree, FORS_TREE, &leaf, &[], &idx);
        let mut node = b.sha(
            mid,
            64,
            &[addr.as_slice(), nodes.next().unwrap()].concat(),
            16,
        );
        for j in 0..p.a {
            let addr = address(
                0,
                &tree,
                FORS_TREE,
                &leaf,
                &constants((j + 1) as u64, 32),
                &idx[j + 1..],
            );
            node = parent(b, mid, addr, idx[j], &node, nodes.next().unwrap());
        }
        roots.extend(node);
    }
    let mut node = b.sha(
        mid,
        64,
        &[address(0, &tree, FORS_ROOTS, &leaf, &[], &[]), roots].concat(),
        16,
    );
    for layer in 0..p.d {
        if layer > 0 {
            leaf = widen(&tree, p.hp);
            tree = tree.get(p.hp..).unwrap_or_default().to_vec();
        }
        let mut digits = Vec::new();
        let mut checksum = constants(0, 16);
        for i in 0..p.len1() {
            let digit = be_integer(&node, i * p.lg_w, p.lg_w);
            let complement: Bits = digit.iter().map(|&bit| b.not(bit)).collect();
            checksum = b.add(&checksum, &complement, 16);
            digits.push(digit);
        }
        for i in (0..p.len2()).rev() {
            digits.push(widen(&checksum[i * p.lg_w..], p.lg_w));
        }
        let mut ends = Vec::new();
        for (i, digit) in digits.iter().enumerate() {
            let mut x = nodes.next().unwrap().to_vec();
            let mut active = ZERO;
            for j in 0..p.w() - 1 {
                let at = b.matches(digit, &constants(j as u64, p.lg_w));
                active = b.xor(active, at); // the equalities are mutually exclusive
                let addr = address(
                    layer,
                    &tree,
                    WOTS_HASH,
                    &leaf,
                    &constants(i as u64, 32),
                    &constants(j as u64, 32),
                );
                let y = b.sha(mid, 64, &[addr, x.clone()].concat(), 16);
                x = b.mux(active, &y, &x);
            }
            ends.extend(x);
        }
        node = b.sha(
            mid,
            64,
            &[address(layer, &tree, WOTS_PK, &leaf, &[], &[]), ends].concat(),
            16,
        );
        for k in 0..p.hp {
            let addr = address(
                layer,
                &tree,
                TREE,
                &[],
                &constants((k + 1) as u64, 32),
                &leaf[k + 1..],
            );
            node = parent(b, mid, addr, leaf[k], &node, nodes.next().unwrap());
        }
    }
    assert!(nodes.next().is_none());
    b.equal(&node, root);
}
