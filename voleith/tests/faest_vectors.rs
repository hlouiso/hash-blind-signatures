//! Byte compatibility with faest-arch-opt (1d8330979cb4) for TAU = 8,
//! GRIND = 16, a 1024-bit witness and QuickSilver degree 4. The expected
//! values are 16-byte SHAKE256 digests of faest-arch-opt's outputs on the
//! same inputs. The proofs expand seeds with SHAKE128; this test runs the
//! same VOLE layer with FAEST's AES-CTR PRG.

use blind_voleith::prg::FaestAes;
use blind_voleith::qs::{self, Poly};
use blind_voleith::vole::{CHAL1_BYTES, CHAL2_BYTES, Params, check, commit, forest, transpose};
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use smallvec::smallvec;

fn digest(data: &[u8]) -> String {
    let mut h = Shake256::default();
    h.update(data);
    let mut d = [0u8; 16];
    h.finalize_xof().read(&mut d);
    hex::encode(d)
}

#[test]
fn vole_and_quicksilver_match_faest() {
    let p = Params {
        tau: 8,
        grind: 16,
        degree: 4,
        witness_bits: 1024,
    };
    let iv = 0x0123_4567_89ab_cdef_0011_2233_4455_6677u128;
    let pv = commit::commit::<FaestAes>(&p, 42, iv);
    let nb = p.col_blocks();
    let cb = p.correction_bytes();
    assert_eq!(
        (p.vole_rows(), nb, cb, p.open_bytes()),
        (1552, 13, 194, 2048)
    );
    assert_eq!(digest(&pv.check), "9f957954f325f39c993f751c185646bf");
    assert_eq!(digest(&pv.commitment), "8f0819eff453cc09189524b3b7b48fea");
    let u = commit::block_bytes(&pv.u);
    assert_eq!(digest(&u[..cb]), "bdbcf37a6a0eeaebc755e1bbdd55fc65");
    let v: Vec<u8> = (0..128)
        .flat_map(|c| commit::block_bytes(&pv.v[c * nb..(c + 1) * nb])[..cb].to_vec())
        .collect();
    assert_eq!(digest(&v), "ed7bbb221e5b8dcd8f28bf9e0647c859");

    let mut delta = [0u8; 16];
    for (i, b) in delta.iter_mut().enumerate().take(14) {
        *b = (i as u8).wrapping_mul(91) ^ 0xa5;
    }
    assert_eq!(
        digest(&forest::open(&p, &pv.forest, &delta)),
        "1a042e5e167a1fb296534c1b9d53e6ab"
    );

    let chal1: Vec<u8> = (0..CHAL1_BYTES as u8).collect();
    let mut t = Shake256::default();
    let proof = check::sender(&p, &pv.u, &pv.v, &chal1, &mut t);
    assert_eq!(digest(&proof), "f1d56152349277f99a2af4df17330fbc");
    let mut out = [0u8; 32];
    t.finalize_xof().read(&mut out);
    assert_eq!(digest(&out), "9185c1fb25f8ed4fcb54dfd28fcc0c18");

    let macs = transpose::rows(&pv.v, nb, p.qs_rows());
    let chal2: Vec<u8> = (0..CHAL2_BYTES).map(|i| (3 * i + 1) as u8).collect();
    let mut qs = qs::Prover::new(4, &chal2);
    let bit = |i: usize| -> Poly { smallvec![macs[i], ((u[i / 8] >> (i % 8)) & 1) as u128] };
    for i in 0..10 {
        let x = qs::poly_product(&qs::poly_product(&bit(i), &bit(i + 1)), &bit(i + 2));
        qs.constrain(&qs::poly_add(&x, &bit(i + 3)));
    }
    qs.constrain(&bit(20));
    let mut c = [0u8; 16];
    (c[0], c[1], c[15]) = (0x13, 0x37, 0x80);
    let c: Poly = smallvec![u128::from_le_bytes(c)];
    let mut x = qs::poly_product(&bit(21), &c);
    for i in 22..25 {
        x = qs::poly_product(&x, &bit(i));
    }
    qs.constrain(&x);
    let (qproof, qcheck) = qs.finish(1024, &macs, &u);
    assert_eq!(digest(&qproof), "ac037f7ffeba38a20b7a534e76d446d1");
    assert_eq!(digest(&qcheck), "480bca469e67dc819ad01d7eb98dccce");
}
