//! Compare the application equations and SHA schedule against the native reference
//! and shared byte-level vectors. Protocol tests exercise the compiled proof as well.
use super::*;
use blind_signatures_native::slh::params::SlhParams;
use blind_signatures_native::{
    hashes::{Digest, PUBLIC_PARAM_LEN},
    slh::native::{SlhKey, SlhSignature, slh_verify},
    xmss::{XmssKeyPair, xmss_verify},
};
use serde_json::Value;

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}
fn array<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}
fn nodes<const N: usize>(v: &Value) -> [Digest; N] {
    std::array::from_fn(|i| array(&v[i]))
}
fn satisfied(b: &Builder) -> bool {
    let w = b.wiring.as_ref().unwrap();
    let mut rows = vec![0u128; w.equations as usize];
    for t in &w.linear {
        if b.values[t.l as usize] {
            rows[t.g as usize] ^= w.coefficients[t.k as usize];
        }
    }
    for t in &w.quadratic {
        if b.values[t.l as usize] && b.values[t.r as usize] {
            rows[t.g as usize] ^= w.coefficients[t.k as usize];
        }
    }
    rows.iter().all(|v| *v == 0)
}
const XMSS: &str = include_str!("../../test-vectors/xmss/sha256-xmss.json");
#[test]
fn commitment_vectors() {
    let xmss: Value = serde_json::from_str(XMSS).unwrap();
    let slh: Value =
        serde_json::from_str(include_str!("../../test-vectors/slh/commit-sha256.json")).unwrap();
    for (scheme, group) in [(Scheme::Xmss, &xmss["commitment"]), (Scheme::Slh, &slh)] {
        let tags = scheme.tags();
        for v in group["vectors"].as_array().unwrap() {
            let com = HmCommitment::from_bytes(&array(&v["commitment"]));
            let randomness = bytes(&v["r"]);
            let r = std::array::from_fn(|i| randomness[i * 16..i * 16 + 16].try_into().unwrap());
            let msg = bytes(&v["msg"]);
            let digest = tags.message_hash(&msg);
            assert_eq!(digest, array(&v["m_hat"]));
            assert_eq!(tags.hm_commit(&msg, &com.a, &r), com);
            let mut b = Builder::new(true);
            let m = b.bytes(&digest);
            let d = commitment_digest(&mut b, tags, &m, &com, &r);
            assert!(satisfied(&b));
            assert_eq!(
                d.chunks_exact(8)
                    .map(|bits| b.number(bits) as u8)
                    .collect::<Vec<_>>(),
                bytes(&v["d"])
            );
            let mut wrong = digest;
            wrong[24] ^= 1;
            let mut b = Builder::new(true);
            let m = b.bytes(&wrong);
            commitment_digest(&mut b, tags, &m, &com, &r);
            assert!(!satisfied(&b));
        }
    }
}
#[test]
fn xmss_hash_vectors() {
    use blind_signatures_native::ts_xmss::hashing::*;
    let data: Value = serde_json::from_str(XMSS).unwrap();
    for v in data["hashes"].as_array().unwrap() {
        let seed = array(&v["pk_seed"]);
        let epoch = v["epoch"].as_u64().unwrap() as u32;
        assert_eq!(
            chain_hash(
                &seed,
                epoch,
                &array(&v["chain_input"]),
                v["chain_index"].as_u64().unwrap() as u8,
                v["chain_position"].as_u64().unwrap() as u8
            ),
            array(&v["chain_hash"])
        );
        assert_eq!(
            leaf_hash(&seed, epoch, &nodes(&v["leaf_inputs"])),
            array(&v["leaf_hash"])
        );
        assert_eq!(
            tree_hash(
                &seed,
                v["tree_level"].as_u64().unwrap() as u8,
                v["tree_index"].as_u64().unwrap() as u32,
                &array(&v["tree_left"]),
                &array(&v["tree_right"])
            ),
            array(&v["tree_hash"])
        );
        assert_eq!(
            tree_midstate(&seed).map(u32::to_be_bytes).concat(),
            bytes(&v["tree_midstate"])
        );
        assert_eq!(
            message_hash(&seed, epoch, &array(&v["nonce"]), &array(&v["message"])),
            array(&v["message_hash"])
        );
    }
}
#[test]
fn xmss_vectors_and_private_witness_changes() {
    let data: Value = serde_json::from_str(XMSS).unwrap();
    for key in data["keys"].as_array().unwrap() {
        let seed = array(&key["pk_seed"]);
        let root = array(&key["root"]);
        let height = key["height"].as_u64().unwrap() as usize;
        let signer = XmssKeyPair::generate_from_seed(&array(&key["sk_seed"]), &seed, height);
        assert_eq!(signer.root, root);
        for sig in key["signatures"].as_array().unwrap() {
            let message = array(&sig["message"]);
            let signature = XmssSignature {
                epoch: sig["leaf_index"].as_u64().unwrap() as u32,
                public_param: seed,
                randomness: array(&sig["nonce"]),
                chain_tips: nodes(&sig["sig_hashes"]),
                merkle_path: nodes(&sig["auth_path"]),
                root,
                height,
            };
            assert!(xmss_verify(&root, &message, &signature));
            let check = |s: &XmssSignature, h| {
                let mut b = Builder::new(true);
                let msg = b.bytes(&message);
                let public = PublicKey::Xmss {
                    seed,
                    root,
                    height: h,
                }
                .key_inputs(&mut b)
                .unwrap();
                let epoch = b.bytes(&s.epoch.to_le_bytes());
                xmss::relation(
                    &mut b,
                    &public.seed,
                    &public.root,
                    &public.mid,
                    &public.mask,
                    &msg,
                    &epoch,
                    s,
                );
                satisfied(&b)
            };
            assert!(check(&signature, height));
            let mut changed = signature.clone();
            changed.chain_tips[3][2] ^= 1;
            assert!(!check(&changed, height));
            let mut changed = signature.clone();
            changed.merkle_path[19][7] ^= 1;
            assert!(!check(&changed, height));
            let mut changed = signature.clone();
            changed.randomness[12] ^= 1;
            assert!(!check(&changed, height));
            if signature.epoch >= 2 {
                assert!(!check(&signature, 1));
            }
        }
    }
}
fn slh_relation_ok(
    p: SlhParams,
    seed: [u8; 16],
    root: [u8; 16],
    msg: &[u8; 32],
    sig: &[u8],
) -> bool {
    let mut b = Builder::new(true);
    let msg = b.bytes(msg);
    let public = PublicKey::Slh { seed, root }.key_inputs(&mut b).unwrap();
    slh::relation(
        &mut b,
        &p,
        &public.seed,
        &public.root,
        &public.mid,
        &msg,
        sig,
    );
    satisfied(&b)
}
#[test]
fn slh_vectors_and_private_witness_changes() {
    let data: Value =
        serde_json::from_str(include_str!("../../test-vectors/slh/sha2-128-24.json")).unwrap();
    let p = SLH_DSA_SHA2_128_24;
    for (i, v) in data["vectors"].as_array().unwrap().iter().enumerate() {
        let seed = array(&v["pk_seed"]);
        let root = array(&v["pk_root"]);
        let msg = array(&v["msg"]);
        let sig = bytes(&v["signature"]);
        assert!(slh_verify(
            p,
            &seed,
            &root,
            &msg,
            &SlhSignature::from_bytes(&p, &sig).unwrap()
        ));
        assert!(slh_relation_ok(p, seed, root, &msg, &sig));
        if i == 0 {
            // R, FORS secret, FORS sibling, WOTS signature and hypertree sibling.
            for offset in [0, 16, 32, 16 * (1 + p.k * (1 + p.a)), sig.len() - 16] {
                let mut changed = sig.clone();
                changed[offset] ^= 1;
                assert!(!slh_relation_ok(p, seed, root, &msg, &changed));
            }
        }
    }
}
#[test]
fn toy_slh_relations_include_multilayer_addresses_and_checksums() {
    for p in [
        SlhParams {
            name: "toy",
            h: 6,
            d: 1,
            hp: 6,
            a: 5,
            k: 6,
            lg_w: 2,
            m: 5,
        },
        SlhParams {
            name: "toy multi",
            h: 6,
            d: 3,
            hp: 2,
            a: 4,
            k: 5,
            lg_w: 4,
            m: 5,
        },
    ] {
        let seed = [3; 16];
        let key = SlhKey::keygen_internal(p, &[1; 16], &[2; 16], &seed);
        let msg = [5; 32];
        let sig = key.sign(&msg, Some(&[4; 16])).to_bytes();
        assert!(slh_relation_ok(p, seed, key.pk_root, &msg, &sig));
    }
}
#[test]
fn corrupted_internal_sha_trace_cannot_verify() {
    let msg = b"trace";
    let seed = [3; PUBLIC_PARAM_LEN];
    let mut key = XmssKeyPair::generate_from_seed(&[1; 32], &seed, 1);
    let pk = PublicKey::Xmss {
        seed,
        root: key.root,
        height: 1,
    };
    let tags = Scheme::Xmss.tags();
    let digest = tags.message_hash(msg);
    let (com, r) = tags.sample_commitment_for_digest(&mut rand::rng(), &digest);
    let sig = key.sign(&mut rand::rng(), &tags.com_digest(&com)).unwrap();
    let setup = Setup::compile(Scheme::Xmss).unwrap();
    let verifier = Setup::load(Scheme::Xmss, setup.encode())
        .unwrap()
        .verifier()
        .unwrap();
    let prover = setup.prover().unwrap();
    let mut prepared = prover
        .prepare(&pk, &digest, &com, &r, Signature::Xmss(&sig))
        .unwrap();
    // Private source bits begin with r, the line coefficients and intercepts.
    // The next bit belongs to the first SHA compression's auxiliary trace.
    let trace = prepared.builder.public + 8 * (96 + 192 + 32);
    prepared.builder.values[trace] ^= true;
    if let Ok(proof) = prepared.prove() {
        assert!(verifier.verify(&pk, msg, &proof).is_err());
    }
}

#[test]
fn multisignature_binds_all_roots_one_commitment_and_one_epoch() {
    let seed = [7; PUBLIC_PARAM_LEN];
    let mut first = XmssKeyPair::generate_from_seed(&[1; 32], &seed, 3);
    let mut second = XmssKeyPair::generate_from_seed(&[2; 32], &seed, 3);
    let keys = [first.root, second.root].map(|root| PublicKey::Xmss {
        seed,
        root,
        height: 3,
    });
    let verifier = MultiSetup::compile(Scheme::Xmss, 2)
        .unwrap()
        .verifier()
        .unwrap();
    let prover = MultiSetup::compile(Scheme::Xmss, 2)
        .unwrap()
        .prover()
        .unwrap();
    let msg = b"all signers";
    let tags = Scheme::Xmss.tags();
    let digest = tags.message_hash(msg);
    let (com, r) = tags.sample_commitment_for_digest(&mut rand::rng(), &digest);
    let d = tags.com_digest(&com);
    let a = first.sign(&mut rand::rng(), &d).unwrap();
    let b = second.sign(&mut rand::rng(), &d).unwrap();
    let sigs = [Signature::Xmss(&a), Signature::Xmss(&b)];
    let proof = prover
        .prepare_multi(&keys, &digest, &com, &r, &sigs)
        .unwrap()
        .prove()
        .unwrap();
    verifier.verify_multi(&keys, msg, &proof).unwrap();
    for invalid in [
        vec![keys[1].clone(), keys[0].clone()],
        vec![keys[0].clone(); 2],
        vec![keys[0].clone()],
    ] {
        assert!(verifier.verify_multi(&invalid, msg, &proof).is_err());
    }
    assert!(verifier.verify_multi(&keys, b"other", &proof).is_err());
    assert!(
        prover
            .prepare_multi(&keys, &digest, &com, &r, &sigs[..1])
            .is_err()
    );
    // Bypass the prover prechecks. A second signature that is valid on its own
    // still cannot satisfy a different hidden epoch or a different commitment.
    let next_epoch = second.sign(&mut rand::rng(), &d).unwrap();
    let other_com = tags
        .sample_commitment_for_digest(&mut rand::rng(), &digest)
        .0;
    let mut same_second = XmssKeyPair::generate_from_seed(&[2; 32], &seed, 3);
    let other_digest = tags.com_digest(&other_com);
    let other_sig = same_second.sign(&mut rand::rng(), &other_digest).unwrap();
    assert!(xmss_verify(&second.root, &d, &next_epoch));
    assert!(xmss_verify(&second.root, &other_digest, &other_sig));
    for invalid in [&next_epoch, &other_sig] {
        let candidate = build(
            &keys,
            &digest,
            &com,
            &r,
            &[Signature::Xmss(&a), Signature::Xmss(invalid)],
            false,
        )
        .unwrap();
        if let Ok(bytes) = prover.prove_assignment(candidate) {
            assert!(verifier.verify_multi(&keys, msg, &bytes).is_err());
        }
    }
}
