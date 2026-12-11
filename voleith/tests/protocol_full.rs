//! Serialization, witness and proof tampering, bindings, grinding, leaf
//! reservation and the height range check.

use blind_signatures_native::hashes::{DIGEST_LEN, LOG_LIFETIME, PUBLIC_PARAM_LEN};
use blind_voleith::circuit::{Circuit, ENDPOINTS_OFFSET, SCHEDULE_OFFSET, SIG_OFFSET, Statement};
use blind_voleith::engine::Native;
use blind_voleith::proof::{Config, Relation};
use blind_voleith::protocol::{self, PublicKey, SecretKey, Signer, UserState};
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

fn native_accepts(primary: &[u8], st: &Statement) -> bool {
    let mut e = Native::new(primary.to_vec(), 64, true);
    Circuit { e: &mut e }.statement(st).is_ok() && e.error.is_none()
}

#[test]
fn chain_index_decoder_and_shake_padding() {
    for index in 0..64u64 {
        let mut e = Native::new(vec![0; 10], 64, true);
        let mut c = Circuit { e: &mut e };
        let bits = c.number(index, 8);
        let flags = c.chain_flags(&bits);
        assert_eq!(flags.len(), 42);
        for (i, f) in flags.iter().enumerate() {
            assert_eq!(*f, (i as u64 == index) as u128, "chain index decoder");
        }
    }
    for n in [0usize, 1, 135, 136, 137, 272, 693] {
        let data: Vec<u8> = (0..n).map(|i| (i * 71 + 3) as u8).collect();
        let mut e = Native::new(vec![], 64, false);
        let mut c = Circuit { e: &mut e };
        let input = c.constant(&data);
        let out = c.shake(&input, 32, None);
        let mut actual = [0u8; 32];
        for (i, b) in out.iter().enumerate() {
            actual[i / 8] |= b << (i % 8);
        }
        let mut expected = [0u8; 32];
        let mut h = Shake256::default();
        h.update(&data);
        h.finalize_xof().read(&mut expected);
        assert_eq!(actual, expected, "SHAKE circuit at {n} bytes");
    }
}

#[test]
fn protocol_checks() {
    let cfg = Config::default();
    let message = b"abc".to_vec();
    let mut signer = Signer::generate(2).unwrap();
    let pk = signer.public_key();
    let state = protocol::commit(&message);
    let r0 = signer.sign(&state.commitment, |_| Ok(())).unwrap();
    let response = signer.sign(&state.commitment, |_| Ok(())).unwrap();
    assert_eq!((r0.epoch, response.epoch), (0, 1), "leaf counter");

    // Serialization.
    let sk = signer.secret_key().encode().unwrap();
    assert_eq!(SecretKey::decode(&sk).unwrap().encode().unwrap(), sk);
    assert_eq!(PublicKey::decode(&pk.encode()).unwrap(), pk);
    assert_eq!(UserState::decode(&state.encode()).unwrap(), state);
    let enc = protocol::encode_response(&response);
    assert_eq!(
        protocol::encode_response(&protocol::decode_response(&enc).unwrap()),
        enc
    );
    let com = protocol::encode_commitment(&state.commitment);
    assert_eq!(protocol::decode_commitment(&com).unwrap(), state.commitment);
    let mut bad = pk.encode();
    bad.push(0);
    assert!(PublicKey::decode(&bad).is_err(), "trailing public key byte");
    for h in [0u8, LOG_LIFETIME as u8 + 1] {
        let mut bad = pk.encode();
        bad[8 + PUBLIC_PARAM_LEN + DIGEST_LEN] = h;
        assert!(
            PublicKey::decode(&bad).is_err(),
            "public key height out of range"
        );
    }
    let mut bad = sk.clone();
    bad[8 + 32 + PUBLIC_PARAM_LEN] = 0;
    assert!(SecretKey::decode(&bad).is_err(), "height zero");
    let mut bad = sk.clone();
    bad[8 + 32 + PUBLIC_PARAM_LEN + 1] = 5;
    assert!(
        SecretKey::decode(&bad).is_err(),
        "out-of-range leaf counter"
    );
    assert!(UserState::decode(&com).is_err(), "artifact type confusion");
    let mut bad = enc.clone();
    bad.pop();
    assert!(
        protocol::decode_response(&bad).is_err(),
        "truncated response"
    );

    // Witness tampering.
    let stmt = protocol::statement(&pk, &state.digest);
    let primary = protocol::primary_witness(&state, &pk, &response).unwrap();
    assert!(native_accepts(&primary, &stmt));
    for off in [
        0,
        96,
        SIG_OFFSET,
        SIG_OFFSET + 4,
        SIG_OFFSET + 28,
        SIG_OFFSET + 28 + 20,
        SIG_OFFSET + 28 + 42 * DIGEST_LEN,
        SIG_OFFSET + 28 + 42 * DIGEST_LEN + 20,
        ENDPOINTS_OFFSET,
        ENDPOINTS_OFFSET + 20,
    ] {
        let mut bad = primary.clone();
        bad[off] ^= 1;
        assert!(!native_accepts(&bad, &stmt), "flipped byte {off} accepted");
    }
    for index in [42u8, 63, 64, 128, 255] {
        let mut bad = primary.clone();
        bad[SCHEDULE_OFFSET] = index;
        assert!(!native_accepts(&bad, &stmt), "chain index {index} accepted");
    }
    let mut bad = primary.clone();
    bad[SCHEDULE_OFFSET..ENDPOINTS_OFFSET].reverse();
    assert!(!native_accepts(&bad, &stmt), "reversed schedule accepted");
    let mut bad = primary.clone();
    let first = primary[SCHEDULE_OFFSET];
    bad[SCHEDULE_OFFSET..ENDPOINTS_OFFSET].fill(first);
    assert!(!native_accepts(&bad, &stmt), "constant schedule accepted");
    let mut bad_state = state.clone();
    bad_state.r[0][0] ^= 1;
    assert!(
        protocol::primary_witness(&bad_state, &pk, &response).is_err(),
        "inconsistent opening"
    );
    let mut bad_response = protocol::decode_response(&enc).unwrap();
    bad_response.merkle_path[0][0] ^= 1;
    assert!(
        protocol::primary_witness(&state, &pk, &bad_response).is_err(),
        "invalid native signature"
    );

    // Proofs and bindings.
    let proof = protocol::unblind(&cfg, &state, &pk, &response).unwrap();
    assert!(
        protocol::verify_signature(&cfg, &pk, &message, &proof),
        "round trip"
    );
    let proof2 = protocol::unblind(&cfg, &state, &pk, &response).unwrap();
    assert!(
        proof != proof2 && protocol::verify_signature(&cfg, &pk, &message, &proof2),
        "fresh randomized proofs"
    );
    let mut wrong = message.clone();
    wrong[0] ^= 1;
    assert!(
        !protocol::verify_signature(&cfg, &pk, &wrong, &proof),
        "message binding"
    );
    let mut wpk = pk;
    wpk.root[0] ^= 1;
    assert!(
        !protocol::verify_signature(&cfg, &wpk, &message, &proof),
        "root binding"
    );
    let mut wpk = pk;
    wpk.seed[0] ^= 1;
    assert!(
        !protocol::verify_signature(&cfg, &wpk, &message, &proof),
        "hash parameter binding"
    );
    let mut wpk = pk;
    wpk.height = 1;
    assert!(
        !protocol::verify_signature(&cfg, &wpk, &message, &proof),
        "height binding"
    );
    let l = cfg.layout(&stmt.dims(cfg.degree));
    for off in [
        0,
        8,
        9,
        10,
        l.nonce,
        l.commitment,
        l.vole_check,
        l.correction,
        l.quicksilver,
        l.opening,
        l.delta,
        l.size - 1,
    ] {
        let mut altered = proof.clone();
        altered[off] ^= 1;
        assert!(!cfg.verify(&stmt, &altered), "altered byte {off} accepted");
    }
    let mut altered = proof.clone();
    altered[l.delta + 15] |= 0x80;
    assert!(!cfg.verify(&stmt, &altered), "grinding target not enforced");
    let mut altered = proof.clone();
    altered[l.counter] ^= 1;
    assert!(!cfg.verify(&stmt, &altered), "grinding counter not bound");
    for len in [0, 8, l.commitment, l.correction, l.opening, l.size - 1] {
        assert!(
            !cfg.verify(&stmt, &proof[..len]),
            "truncated proof accepted"
        );
    }
    let mut longer = proof.clone();
    longer.push(0);
    assert!(!cfg.verify(&stmt, &longer), "trailing proof byte accepted");

    // A failed reservation consumes its leaf.
    assert!(
        signer
            .sign(&state.commitment, |_| anyhow::bail!("disk failure"))
            .is_err()
    );
    assert_eq!(
        signer.secret_key().next_leaf,
        3,
        "failed reservation reused leaf"
    );
    let last = signer.sign(&state.commitment, |_| Ok(())).unwrap();
    assert_eq!(last.epoch, 3);
    // Leaf 3 reaches the same root under heights 2 and 1; only the range
    // check on the leaf index tells them apart.
    let top = protocol::primary_witness(&state, &pk, &last).unwrap();
    assert!(native_accepts(&top, &stmt));
    let mut low_pk = pk;
    low_pk.height = 1;
    assert!(
        protocol::primary_witness(&state, &low_pk, &last).is_err(),
        "native verifier accepted leaf 3 at height 1"
    );
    let mut low = stmt.clone();
    low.height = 1;
    assert!(
        !native_accepts(&top, &low),
        "circuit accepted leaf 3 at height 1"
    );
    assert!(
        signer.sign(&state.commitment, |_| Ok(())).is_err(),
        "exhausted key accepted"
    );

    let empty = protocol::commit(&[]);
    let mut small = Signer::generate(1).unwrap();
    let small_pk = small.public_key();
    let sig = small.sign(&empty.commitment, |_| Ok(())).unwrap();
    let empty_proof = protocol::unblind(&cfg, &empty, &small_pk, &sig).unwrap();
    assert!(
        protocol::verify_signature(&cfg, &small_pk, &[], &empty_proof),
        "empty message"
    );
}
