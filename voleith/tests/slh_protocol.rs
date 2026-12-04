//! End-to-end stateless blind signing with the toy SLH-DSA set, and with
//! SLH-DSA-SHAKE-128-24 on a key whose top tree is real in one subtree only.

use blind_signatures_native::slh::native::{
    Adrs, HashFamily, Node, SlhCtx, SlhKey, TREE, WOTS_HASH, pure_message,
};
use blind_voleith::proof::{Config, Relation};
use blind_voleith::slh_protocol::{self as sp, SlhPublicKey, SlhSigner};
use blind_voleith::slh_protocol::{SHAKE_128_24, TOY_W4};

#[test]
fn dimensions() {
    let cfg = Config::default();
    let d = sp::statement(&SHAKE_128_24, &Default::default(), &[0; 32]).dims(cfg.degree);
    eprintln!("SHAKE-128-24: {d:?}, proof {} bytes", cfg.layout(&d).size);
    let d = sp::statement(&TOY_W4, &Default::default(), &[0; 32]).dims(cfg.degree);
    eprintln!("toy-w4: {d:?}, proof {} bytes", cfg.layout(&d).size);
}

#[test]
fn toy_prove_and_verify() {
    let cfg = Config::default();
    let p = TOY_W4;
    let signer = SlhSigner::generate(&p).unwrap();
    let pk = signer.public_key();
    let msg = b"stateless";
    let state = sp::commit(msg);
    let sig = signer.sign(&state.commitment);
    let t = std::time::Instant::now();
    let proof = sp::unblind(&cfg, &p, &state, &pk, &sig).unwrap();
    let tp = t.elapsed();
    let t = std::time::Instant::now();
    assert!(sp::verify_signature(&cfg, &p, &pk, msg, &proof));
    eprintln!(
        "toy prove {tp:?}, verify {:?}, {} bytes",
        t.elapsed(),
        proof.len()
    );
    assert!(!sp::verify_signature(&cfg, &p, &pk, b"other", &proof));
    let mut bad = proof.clone();
    bad[100] ^= 1;
    assert!(!sp::verify_signature(&cfg, &p, &pk, msg, &bad));
}

/// The lowest height of the top-tree levels handed to `SlhKey::from_top_cache`,
/// as in key generation: signing recomputes the 2^6-leaf subtree of its leaf.
const FIRST: usize = 6;

/// A node of the top-layer XMSS tree (FIPS 205 Algorithms 9 and 11 at layer
/// d - 1, tree 0).
fn top_node(ctx: &SlhCtx, sk_seed: &Node, i: u32, z: u32) -> Node {
    let mut a = Adrs::default();
    a.set_layer((ctx.p.d - 1) as u32);
    if z == 0 {
        a.set_type_and_clear(WOTS_HASH);
        a.set_keypair(i);
        return ctx.wots_pkgen(sk_seed, &a);
    }
    let l = top_node(ctx, sk_seed, 2 * i, z - 1);
    let r = top_node(ctx, sk_seed, 2 * i + 1, z - 1);
    top_parent(ctx, i, z, &l, &r)
}

fn top_parent(ctx: &SlhCtx, i: u32, z: u32, l: &Node, r: &Node) -> Node {
    let mut a = Adrs::default();
    a.set_layer((ctx.p.d - 1) as u32);
    a.set_type_and_clear(TREE);
    a.set_tree_height(z);
    a.set_tree_index(i);
    ctx.h(&a, l, r)
}

/// SLH-DSA-SHAKE-128-24 at full size without the 2^22-leaf key generation
/// (the ignored test in slh_full.rs and the CLI test run that): the top tree
/// is real under its first height-6 subtree, and filler nodes stand in for
/// the other 2^16 - 1 subtree roots. A signature whose leaf falls in the real
/// subtree is a genuine SLH-DSA signature under the resulting PK.root, so the
/// hedging randomness is ground until it does (2^16 tries on average).
#[test]
fn full_size_prove_and_verify() {
    let p = SHAKE_128_24;
    let (sk_seed, sk_prf, pk_seed) = ([1u8; 16], [2u8; 16], [3u8; 16]);
    let ctx = SlhCtx::with_family(p, HashFamily::Shake, &pk_seed);
    let mut levels = vec![vec![[0x5a; 16]; 1 << (p.hp - FIRST)]];
    levels[0][0] = top_node(&ctx, &sk_seed, 0, FIRST as u32);
    for z in FIRST + 1..=p.hp {
        let next = levels
            .last()
            .unwrap()
            .chunks_exact(2)
            .enumerate()
            .map(|(i, pair)| top_parent(&ctx, i as u32, z as u32, &pair[0], &pair[1]))
            .collect();
        levels.push(next);
    }
    let pk = SlhPublicKey {
        pk_seed,
        pk_root: levels[p.hp - FIRST][0],
    };
    let key = SlhKey::from_top_cache(
        p,
        HashFamily::Shake,
        &sk_seed,
        &sk_prf,
        &pk_seed,
        &pk.pk_root,
        FIRST,
        levels,
    )
    .expect("the levels hash up to PK.root");

    let cfg = Config::default();
    let msg = b"stateless, full size";
    let state = sp::commit(msg);
    let d = sp::commitment_digest(&state.commitment);
    let m = pure_message(&d, &[]);
    let addrnd = (0u64..)
        .map(|c| {
            let mut a = [0u8; 16];
            a[..8].copy_from_slice(&c.to_le_bytes());
            a
        })
        .find(|a| {
            let r = ctx.prf_msg(&sk_prf, a, &m);
            let digest = ctx.h_msg(&r, &pk.pk_root, &m);
            ctx.split_digest(&digest).2 < 1 << FIRST
        })
        .unwrap();
    let t = std::time::Instant::now();
    let sig = key.sign(&d, Some(&addrnd)).to_bytes();
    let ts = t.elapsed();
    assert!(sp::slh_verify(&p, &pk, &d, &sig));

    let t = std::time::Instant::now();
    let proof = sp::unblind(&cfg, &p, &state, &pk, &sig).unwrap();
    let tp = t.elapsed();
    let t = std::time::Instant::now();
    assert!(sp::verify_signature(&cfg, &p, &pk, msg, &proof));
    eprintln!(
        "SHAKE-128-24 sign {ts:?}, prove {tp:?}, verify {:?}, {} bytes",
        t.elapsed(),
        proof.len()
    );
    let dims = sp::statement(&p, &pk, &state.digest).dims(cfg.degree);
    assert_eq!(proof.len(), cfg.layout(&dims).size);
    assert!(!sp::verify_signature(&cfg, &p, &pk, b"other", &proof));
}
