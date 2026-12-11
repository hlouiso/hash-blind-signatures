use blind_longfellow::{PublicKey, Scheme, Setup, Signature};
use blind_signatures_native::{
    commitment::{com_digest, sample_commitment},
    slh::{native::SlhKey, params::SLH_DSA_SHA2_128_24 as P, serialize::slh_commit},
    xmss::XmssKeyPair,
};
use rand::{SeedableRng, rngs::StdRng};
#[test]
fn fresh_xmss_proof() {
    let mut rng = StdRng::seed_from_u64(42);
    let msg = b"holder test message";
    let (com, opening) = sample_commitment(&mut rng, msg);
    let mut signer = XmssKeyPair::generate_from_seed(&[1; 32], &[9; 24], 4);
    let sig = signer.sign(&mut rng, &com_digest(&com)).unwrap();
    let pk = PublicKey::Xmss {
        seed: sig.public_param,
        root: signer.root,
        height: 4,
    };
    let setup = Setup::compile(Scheme::Xmss).unwrap();
    let verifier = Setup::load(Scheme::Xmss, setup.encode())
        .unwrap()
        .verifier()
        .unwrap();
    let prover = setup.prover().unwrap();
    let digest = Scheme::Xmss.tags().message_hash(msg);
    let proof = prover
        .prove(&pk, &digest, &com, &opening.r, Signature::Xmss(&sig))
        .unwrap();
    verifier.verify(&pk, msg, &proof).unwrap();
    assert!(verifier.verify(&pk, b"another message", &proof).is_err());
    for wrong in [
        PublicKey::Xmss {
            seed: [10; 24],
            root: signer.root,
            height: 4,
        },
        PublicKey::Xmss {
            seed: sig.public_param,
            root: [3; 24],
            height: 4,
        },
        PublicKey::Xmss {
            seed: sig.public_param,
            root: signer.root,
            height: 3,
        },
        PublicKey::Slh {
            seed: sig.public_param[..16].try_into().unwrap(),
            root: signer.root[..16].try_into().unwrap(),
        },
    ] {
        assert!(verifier.verify(&wrong, msg, &proof).is_err());
    }
    let mut bad = com.clone();
    bad.b[1][0] ^= 1;
    let bad_sig = signer.sign(&mut rng, &com_digest(&bad)).unwrap();
    let result = prover.prove(&pk, &digest, &bad, &opening.r, Signature::Xmss(&bad_sig));
    if let Ok(invalid) = result {
        assert!(verifier.verify(&pk, msg, &invalid).is_err());
    }
    let mut truncated = proof.clone();
    truncated.pop();
    assert!(verifier.verify(&pk, msg, &truncated).is_err());
    let mut extended = proof.clone();
    extended.push(0);
    assert!(verifier.verify(&pk, msg, &extended).is_err());
    let mut changed = proof;
    changed[8] ^= 1;
    assert!(verifier.verify(&pk, msg, &changed).is_err());
}

#[test]
fn production_slh_round_trip() {
    let mut rng = StdRng::seed_from_u64(7);
    let msg = b"production SLH proof";
    let state = slh_commit(&mut rng, msg);
    let key = SlhKey::keygen_internal(P, &[1; 16], &[2; 16], &[3; 16]);
    let sig = key
        .sign(&Scheme::Slh.tags().com_digest(&state.com), Some(&[4; 16]))
        .to_bytes();
    let pk = PublicKey::Slh {
        seed: *key.pk_seed(),
        root: key.pk_root,
    };
    let setup = Setup::compile(Scheme::Slh).unwrap();
    let verifier = Setup::load(Scheme::Slh, setup.encode())
        .unwrap()
        .verifier()
        .unwrap();
    let prover = setup.prover().unwrap();
    let proof = prover
        .prove(
            &pk,
            &state.digest,
            &state.com,
            &state.r,
            Signature::Slh(&sig),
        )
        .unwrap();
    verifier.verify(&pk, msg, &proof).unwrap();
    assert!(verifier.verify(&pk, b"wrong document", &proof).is_err());
}
