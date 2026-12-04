//! End-to-end stateless blind signing with the toy SLH-DSA set.

use blind_voleith::proof::{Config, Relation};
use blind_voleith::slh_protocol::{self as sp, SlhSigner};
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
