//! The shared vectors of the SLH-DSA 128-24 sets in `../test-vectors/slh`, written by
//! binius64's `slh_kat`, in both hash families.

use blind_signatures_native::slh::native::{
    HashFamily, SlhCtx, SlhKey, SlhSignature, pure_message, slh_verify_with,
};
use blind_signatures_native::slh::params::SLH_DSA_SHA2_128_24 as P;

fn vectors(family: HashFamily) -> serde_json::Value {
    let file = match family {
        HashFamily::Sha2 => "sha2-128-24.json",
        HashFamily::Shake => "shake-128-24.json",
    };
    let path = format!("{}/../test-vectors/slh/{file}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex16(v: &serde_json::Value) -> [u8; 16] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn check_verify(family: HashFamily) {
    let j = vectors(family);
    assert_eq!(
        j["signature_bytes"].as_u64().unwrap() as usize,
        P.sig_bytes()
    );
    for v in j["vectors"].as_array().unwrap() {
        let (pk_seed, pk_root) = (hex16(&v["pk_seed"]), hex16(&v["pk_root"]));
        let msg = hex::decode(v["msg"].as_str().unwrap()).unwrap();
        let bytes = hex::decode(v["signature"].as_str().unwrap()).unwrap();
        let sig = SlhSignature::from_bytes(&P, &bytes).unwrap();
        let ctx = SlhCtx::with_family(P, family, &pk_seed);
        let mp = pure_message(&msg, &[]);
        let (ok, stats) = ctx.verify_internal(&pk_root, &mp, &sig);
        assert!(ok);
        assert_eq!(stats.hash_calls(), v["verify_hash_calls"].as_u64().unwrap());
        let digest = ctx.h_msg(&sig.r, &pk_root, &mp);
        assert_eq!(hex::encode(digest), v["digest"].as_str().unwrap());
        for at in [0, 16, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            let bad = SlhSignature::from_bytes(&P, &bad).unwrap();
            assert!(!slh_verify_with(P, family, &pk_seed, &pk_root, &msg, &bad));
        }
    }
}

fn check_sign(family: HashFamily) {
    let j = vectors(family);
    let mut key: Option<SlhKey> = None;
    for v in j["vectors"].as_array().unwrap() {
        let sk_seed = hex16(&v["sk_seed"]);
        if key.as_ref().map(|k| k.sk_seed) != Some(sk_seed) {
            let t = std::time::Instant::now();
            let k = SlhKey::keygen_internal_with(
                P,
                family,
                &sk_seed,
                &hex16(&v["sk_prf"]),
                &hex16(&v["pk_seed"]),
            );
            eprintln!("{family:?} keygen {:?}", t.elapsed());
            assert_eq!(k.pk_root, hex16(&v["pk_root"]));
            key = Some(k);
        }
        let msg = hex::decode(v["msg"].as_str().unwrap()).unwrap();
        let addrnd = (!v["addrnd"].is_null()).then(|| hex16(&v["addrnd"]));
        let t = std::time::Instant::now();
        let sig = key.as_ref().unwrap().sign(&msg, addrnd.as_ref());
        eprintln!("{family:?} sign {:?}", t.elapsed());
        assert_eq!(
            hex::encode(sig.to_bytes()),
            v["signature"].as_str().unwrap()
        );
    }
}

#[test]
fn sha2_vectors_verify() {
    check_verify(HashFamily::Sha2);
}

#[test]
fn shake_vectors_verify() {
    check_verify(HashFamily::Shake);
}

/// Key generation sweeps 2^22 WOTS leaves: run with `--ignored`.
#[test]
#[ignore]
fn sha2_vectors_sign() {
    check_sign(HashFamily::Sha2);
}

/// Key generation sweeps 2^22 WOTS leaves: run with `--ignored`.
#[test]
#[ignore]
fn shake_vectors_sign() {
    check_sign(HashFamily::Shake);
}
