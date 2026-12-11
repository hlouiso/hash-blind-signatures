//! End-to-end blind signing with a small signer tree.

use blind_voleith::circuit::Circuit;
use blind_voleith::engine::Native;
use blind_voleith::proof::{Config, Relation};
use blind_voleith::protocol::{self, Signer};

#[test]
fn witness_counts_match_the_paper_parameters() {
    let cfg = Config::default();
    let mut signer = Signer::generate(4).unwrap();
    let pk = signer.public_key();
    let state = protocol::commit(b"hello");
    let sig = signer.sign(&state.commitment, |_| Ok(())).unwrap();
    let primary = protocol::primary_witness(&state, &pk, &sig).unwrap();
    let st = protocol::statement(&pk, &state.digest);
    let dims = st.dims(cfg.degree);
    assert_eq!(dims.witness_bits, 522_176);
    assert_eq!(cfg.layout(&dims).size, 532_495);
    let w = cfg.witness(&st, &primary).unwrap();
    assert_eq!(w.len() * 8, dims.witness_bits);

    // A wrong message breaks a constraint.
    let mut bad = st.clone();
    bad.message[0] ^= 1;
    let mut native = Native::new(primary.clone(), cfg.degree, true);
    Circuit { e: &mut native }.statement(&bad).unwrap();
    assert!(native.error.is_some());
}

#[test]
fn prove_and_verify() {
    let cfg = Config::default();
    let mut signer = Signer::generate(4).unwrap();
    let pk = signer.public_key();
    let msg = b"blind message";
    let state = protocol::commit(msg);
    let sig = signer.sign(&state.commitment, |_| Ok(())).unwrap();
    let t = std::time::Instant::now();
    let proof = protocol::unblind(&cfg, &state, &pk, &sig).unwrap();
    let tp = t.elapsed();
    let t = std::time::Instant::now();
    assert!(protocol::verify_signature(&cfg, &pk, msg, &proof));
    eprintln!(
        "prove {tp:?}, verify {:?}, {} bytes",
        t.elapsed(),
        proof.len()
    );
    assert!(!protocol::verify_signature(
        &cfg,
        &pk,
        b"other message",
        &proof
    ));
    let mut tampered = proof.clone();
    let l = cfg.layout(&protocol::statement(&pk, &state.digest).dims(cfg.degree));
    tampered[l.quicksilver] ^= 1;
    assert!(!protocol::verify_signature(&cfg, &pk, msg, &tampered));
    let mut tampered = proof;
    tampered[l.correction + 100] ^= 4;
    assert!(!protocol::verify_signature(&cfg, &pk, msg, &tampered));
}
