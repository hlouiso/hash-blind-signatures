//! SLH-DSA beyond the shared vectors: tags, the SHAKE circuit after a tag
//! block, WOTS+ endpoints, circuit dimensions and tampering, and the
//! end-to-end proof.

use blind_signatures_native::keccak::RATE as TAG_BYTES;
use blind_signatures_native::shake::{SLH_SHAKE_TAGS, tag_state};
use blind_signatures_native::slh::native::shake256;
use blind_signatures_native::slh::params::{N, SlhParams as Params};
use blind_voleith::circuit::Circuit;
use blind_voleith::engine::Native;
use blind_voleith::proof::{Config, Relation};
use blind_voleith::slh_circuit::{A_OFFSET, SIG_OFFSET, SlhCircuit, SlhStatement};
use blind_voleith::slh_protocol::{
    self as sp, SHAKE_128_24, SlhPublicKey, SlhSigner, SlhUserState, TOY_W4, TOY_W16,
};

const TAG_MESSAGE: [u8; TAG_BYTES] = SLH_SHAKE_TAGS.message;
const TAG_NONCE: [u8; TAG_BYTES] = SLH_SHAKE_TAGS.nonce;
const TAG_DIGEST: [u8; TAG_BYTES] = SLH_SHAKE_TAGS.digest;

#[test]
fn tags_and_tagged_shake() {
    let tags = [TAG_MESSAGE, TAG_NONCE, TAG_DIGEST];
    assert!(tags[0] != tags[1] && tags[1] != tags[2] && tags[0] != tags[2]);
    for t in &tags {
        assert!(
            t[16..19].iter().any(|&b| b != 0),
            "layer bytes of F, H, T_l, PRF"
        );
        assert!(t[20..24].iter().any(|&b| b != 0), "tree-address top bytes");
        assert!(t[48..50].iter().any(|&b| b != 0), "H_msg, empty context");
        assert!(t[32..34].iter().any(|&b| b != 0), "PRF_msg");
        assert!(&t[..9] != b"HBS-VOLE-" && &t[..6] == b"blind-");
        assert!(t[38..TAG_BYTES].iter().all(|&b| b == 0xff));
    }
    let x: Vec<u8> = (0..100).map(|i| (5 * i + 1) as u8).collect();
    let mut e = Native::new(vec![], 64, false);
    let mut c = Circuit { e: &mut e };
    let input = c.constant(&x);
    let out = c.shake(&input, 32, Some(&tag_state(&TAG_DIGEST)));
    let mut got = [0u8; 32];
    for (i, b) in out.iter().enumerate() {
        got[i / 8] |= b << (i % 8);
    }
    let mut want = [0u8; 32];
    shake256(&[&TAG_DIGEST, &x], &mut want);
    assert_eq!(got, want);
}

#[test]
fn wots_endpoints_match_native() {
    for p in [TOY_W4, TOY_W16] {
        let seed: [u8; N] = core::array::from_fn(|i| (i + 1) as u8);
        let sig: [u8; N] = core::array::from_fn(|i| (2 * i + 1) as u8);
        for d in 0..p.w() as u64 {
            let mut expected = sig;
            let mut addr = [0u8; 32];
            addr[27] = 7; // chain 7, layer/tree/keypair zero
            for step in d..p.w() as u64 - 1 {
                addr[31] = step as u8;
                let mut out = [0u8; N];
                shake256(&[&seed, &addr, &expected], &mut out);
                expected = out;
            }
            let mut e = Native::new(vec![], 64, true);
            let mut s = SlhCircuit {
                c: Circuit { e: &mut e },
                p,
            };
            let zero = s.c.number(0, 32);
            let (sd, dg, sg) = (
                s.c.constant(&seed),
                s.c.number(d, p.lg_w as usize),
                s.c.constant(&sig),
            );
            let got = s.wots_endpoint(&sd, 0, &zero, &zero, 7, &dg, sg);
            assert_eq!(got, s.c.constant(&expected), "{} digit {d}", p.name);
        }
    }
}

struct Fixture {
    p: Params,
    signer: SlhSigner,
    pk: SlhPublicKey,
    state: SlhUserState,
    sig: Vec<u8>,
    primary: Vec<u8>,
    stmt: SlhStatement,
}

fn fixture(p: Params, seed: u8, doc: &[u8]) -> Fixture {
    let s: [u8; 48] = core::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add((i * 7) as u8));
    let signer = SlhSigner::new(
        &p,
        s[..16].try_into().unwrap(),
        s[16..32].try_into().unwrap(),
        s[32..].try_into().unwrap(),
    )
    .unwrap();
    let pk = signer.public_key();
    let state = sp::commit(doc);
    let sig = signer.sign(&state.commitment);
    let primary = sp::primary_witness(&p, &state, &pk, &sig).unwrap();
    let stmt = sp::statement(&p, &pk, &state.digest);
    Fixture {
        p,
        signer,
        pk,
        state,
        sig,
        primary,
        stmt,
    }
}

fn native_accepts(s: &SlhStatement, primary: &[u8]) -> bool {
    let mut e = Native::new(primary.to_vec(), 64, true);
    s.evaluate(&mut e).is_ok() && e.error.is_none()
}

fn circuit_checks(p: Params, seed: u8) {
    let fx = fixture(p, seed, b"an SLH doc");
    let cfg = Config::default();
    let w = cfg
        .witness(&fx.stmt, &fx.primary)
        .expect("honest witness satisfies the circuit and slh_dims");
    assert_eq!(w.len() * 8, fx.stmt.dims(64).witness_bits);
    let (sig0, fors0) = (SIG_OFFSET, SIG_OFFSET + N);
    let ht0 = sig0 + N * (1 + (p.k * (1 + p.a)) as usize);
    let len = p.len();
    let wots_last = ht0 + (p.d as usize - 1) * N * (len + p.hp as usize) + N * (len - 1);
    let xmss_auth = ht0 + N * len + N * (p.hp as usize - 1) + 7;
    for (what, at) in [
        ("r", 0),
        ("a", A_OFFSET + 5),
        ("R", sig0 + 3),
        ("a FORS secret", fors0),
        ("a FORS authentication node", fors0 + N * p.a as usize + 15),
        ("the last WOTS+ value", wots_last),
        ("an XMSS authentication node", xmss_auth),
    ] {
        let mut bad = fx.primary.clone();
        bad[at] ^= 1;
        assert!(
            !native_accepts(&fx.stmt, &bad),
            "{}: changing {what} accepted",
            p.name
        );
    }
    let mut other_com = fx.state.commitment.clone();
    other_com.a[0][0][0] ^= 1;
    let other_sig = fx.signer.sign(&other_com);
    let mut bad = fx.primary.clone();
    bad[SIG_OFFSET..].copy_from_slice(&other_sig);
    assert!(
        !native_accepts(&fx.stmt, &bad),
        "a signature on another commitment"
    );
    let mut s = fx.stmt.clone();
    s.pk_root[0] ^= 1;
    assert!(!native_accepts(&s, &fx.primary), "another root");
    let mut s = fx.stmt.clone();
    s.pk_seed[0] ^= 1;
    assert!(!native_accepts(&s, &fx.primary), "another PK.seed");
    let mut s = fx.stmt.clone();
    s.message = sp::message_digest(b"other");
    assert!(!native_accepts(&s, &fx.primary), "another document");
}

fn protocol_checks(p: Params) {
    let cfg = Config::default();
    let doc = b"my secret";
    let fx = fixture(p, 9, doc);
    assert_eq!(fx.p, p);
    let proof = sp::unblind(&cfg, &p, &fx.state, &fx.pk, &fx.sig).unwrap();
    assert!(sp::verify_signature(&cfg, &p, &fx.pk, doc, &proof));
    let fresh = sp::unblind(&cfg, &p, &fx.state, &fx.pk, &fx.sig).unwrap();
    assert!(fresh != proof && sp::verify_signature(&cfg, &p, &fx.pk, doc, &fresh));
    let mut other = doc.to_vec();
    other[0] ^= 1;
    assert!(!sp::verify_signature(&cfg, &p, &fx.pk, &other, &proof));
    let mut bad = fx.pk;
    bad.pk_root[0] ^= 1;
    assert!(!sp::verify_signature(&cfg, &p, &bad, doc, &proof));
    let mut bad = fx.pk;
    bad.pk_seed[0] ^= 1;
    assert!(!sp::verify_signature(&cfg, &p, &bad, doc, &proof));
    let l = cfg.layout(&fx.stmt.dims(cfg.degree));
    for at in [
        0,
        8,
        l.nonce,
        l.commitment,
        l.vole_check,
        l.correction,
        l.correction + 4000,
        l.quicksilver,
        l.opening,
        l.delta,
        l.size - 1,
    ] {
        let mut alt = proof.clone();
        alt[at] ^= 1;
        assert!(
            !sp::verify_signature(&cfg, &p, &fx.pk, doc, &alt),
            "altered byte {at}"
        );
    }
    let mut longer = proof.clone();
    longer.push(0);
    assert!(!sp::verify_signature(
        &cfg,
        &p,
        &fx.pk,
        doc,
        &proof[..proof.len() - 1]
    ));
    assert!(!sp::verify_signature(&cfg, &p, &fx.pk, doc, &longer));
    assert!(!sp::verify_signature(&cfg, &p, &fx.pk, doc, &[]));
    let xmss = blind_voleith::circuit::Statement {
        message: fx.stmt.message,
        pk_seed: [&fx.pk.pk_seed[..], &[0; 8]].concat().try_into().unwrap(),
        root: [&fx.pk.pk_root[..], &[0; 8]].concat().try_into().unwrap(),
        height: 10,
    };
    assert!(!cfg.verify(&xmss, &proof), "the XMSS verifier accepts it");
    let mut bad_sig = fx.sig.clone();
    bad_sig[N] ^= 1;
    assert!(sp::primary_witness(&p, &fx.state, &fx.pk, &bad_sig).is_err());
    let mut bad_primary = fx.primary.clone();
    bad_primary[SIG_OFFSET + N] ^= 1;
    assert!(
        cfg.prove(&fx.stmt, &bad_primary).is_err(),
        "a tampered witness yields a proof"
    );
}

#[test]
fn toy_circuits() {
    circuit_checks(TOY_W4, 41);
    circuit_checks(TOY_W16, 43);
}

#[test]
fn toy_protocol() {
    protocol_checks(TOY_W4);
}

/// Key generation sweeps 2^22 WOTS+ leaves: run with `--ignored`.
#[test]
#[ignore]
fn shake_128_24_circuit_and_protocol() {
    circuit_checks(SHAKE_128_24, 47);
    protocol_checks(SHAKE_128_24);
}
