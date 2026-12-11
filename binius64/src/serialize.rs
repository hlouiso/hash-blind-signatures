use crate::protocol::BlindSignature;
pub use blind_signatures_native::serialize::*;
pub fn write_blind_sig(sig: &BlindSignature) -> Vec<u8> {
    sig.proof.clone()
}

pub fn read_blind_sig(buf: &[u8]) -> BlindSignature {
    BlindSignature {
        proof: buf.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commitment::com_digest;
    use crate::protocol::{Signer, User};
    use crate::{
        hashes::{LOG_LIFETIME, RANDOMNESS_LEN},
        wots::{PK_SEED_BYTES, SK_SEED_BYTES},
        xmss::{N, XmssSignature},
    };
    use rand::prelude::*;
    use rand::rngs::StdRng;

    const H: usize = 8;

    fn signed_fixture(seed: u64) -> (Signer, XmssSignature, [u8; 32]) {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut user = User::new(&mut rng);
        let com = user.commit(b"a document to be blindly signed");
        let mut signer = Signer::new(&mut rng, H);
        let sig = signer.sign(&com).expect("sign failed");
        let d = com_digest(&com);
        (signer, sig, d)
    }

    #[test]
    fn xmss_sig_wire_size_is_minimal() {
        assert_eq!(XMSS_SIG_BYTES, 1612);
        let (_, sig, _) = signed_fixture(7);
        assert_eq!(write_xmss_sig(&sig).len(), XMSS_SIG_BYTES);
    }

    #[test]
    fn xmss_sig_roundtrip_reconstructs_every_derived_field() {
        let (signer, sig, d) = signed_fixture(42);
        let bytes = write_xmss_sig(&sig);
        let got = read_xmss_sig(&bytes, &signer.pk_seed(), H, &d).expect("read failed");

        assert_eq!(got, sig);
        assert_eq!(
            got.root,
            signer.public_key(),
            "root must match the public key"
        );
        assert_eq!(write_xmss_sig(&got), bytes);
    }

    #[test]
    fn expanded_signature_still_proves() {
        let mut rng = StdRng::seed_from_u64(9);
        let message = b"round-tripped through the wire format";
        let mut user = User::new(&mut rng);
        let com = user.commit(message);
        let mut signer = Signer::new(&mut rng, H);
        let sig = signer.sign(&com).expect("sign failed");

        let bytes = write_xmss_sig(&sig);
        let parsed =
            read_xmss_sig(&bytes, &signer.pk_seed(), H, &com_digest(&com)).expect("read failed");

        let blind = user
            .prove(&parsed)
            .expect("prove from parsed signature failed");
        let verifier = crate::Verifier::new(signer.public_key(), signer.pk_seed(), H);
        verifier
            .verify(&read_blind_sig(&write_blind_sig(&blind)), message)
            .expect("blind signature must verify");
    }

    #[test]
    fn read_rejects_wrong_length() {
        let (signer, sig, d) = signed_fixture(1);
        let bytes = write_xmss_sig(&sig);
        let pk_seed = signer.pk_seed();

        assert!(read_xmss_sig(&bytes[..bytes.len() - 1], &pk_seed, H, &d).is_none());
        let mut long = bytes.clone();
        long.push(0);
        assert!(
            read_xmss_sig(&long, &pk_seed, H, &d).is_none(),
            "trailing bytes must be rejected"
        );
    }

    #[test]
    fn read_rejects_wrong_message_and_wrong_seed() {
        let (signer, sig, d) = signed_fixture(2);
        let bytes = write_xmss_sig(&sig);

        assert!(read_xmss_sig(&bytes, &signer.pk_seed(), H, &[0xAAu8; 32]).is_none());

        let mut wrong_seed = signer.pk_seed();
        wrong_seed[0] ^= 1;
        assert!(read_xmss_sig(&bytes, &wrong_seed, H, &d).is_none());
    }

    #[test]
    fn read_rejects_an_epoch_above_the_claimed_height() {
        let mut rng = StdRng::seed_from_u64(4);
        let mut user = User::new(&mut rng);
        let com = user.commit(b"top half");
        let mut signer = Signer::new(&mut rng, H);
        let sk_seed = signer.sk_seed();
        signer = Signer::from_key(&sk_seed, &signer.pk_seed(), 1 << (H - 1), H);
        let sig = signer.sign(&com).expect("sign failed");
        let bytes = write_xmss_sig(&sig);
        let d = com_digest(&com);
        assert!(read_xmss_sig(&bytes, &signer.pk_seed(), H, &d).is_some());
        assert!(read_xmss_sig(&bytes, &signer.pk_seed(), H - 1, &d).is_none());
    }

    fn dummy_keys(n: usize) -> (Vec<SignerKey>, [u8; PK_SEED_BYTES]) {
        let keys = (0..n)
            .map(|i| SignerKey {
                sk_seed: [i as u8; SK_SEED_BYTES],
                next_leaf: 7 * i as u64,
            })
            .collect();
        (keys, [0xC3u8; PK_SEED_BYTES])
    }

    #[test]
    fn one_signer_key_and_pubkey_are_65_and_49_bytes() {
        let (keys, pk_seed) = dummy_keys(1);
        assert_eq!(write_signer_keys(&keys, &pk_seed, LOG_LIFETIME).len(), 65);
        assert_eq!(
            write_signer_pub(&[[9u8; N]], &pk_seed, LOG_LIFETIME).len(),
            49
        );
    }

    #[test]
    fn signer_key_roundtrips_at_every_signer_count() {
        for n in [1usize, 2, 10] {
            let (keys, pk_seed) = dummy_keys(n);
            let bytes = write_signer_keys(&keys, &pk_seed, LOG_LIFETIME);
            let (got, got_seed, got_h) = read_signer_keys(&bytes).expect("read failed");
            assert_eq!(got_seed, pk_seed);
            assert_eq!(got_h, LOG_LIFETIME, "the height is recovered");
            assert_eq!(got.len(), n, "signer count is recovered from the length");
            for (a, b) in got.iter().zip(&keys) {
                assert_eq!(a.sk_seed, b.sk_seed);
                assert_eq!(a.next_leaf, b.next_leaf);
            }

            let roots: Vec<[u8; N]> = (0..n).map(|i| [i as u8 + 1; N]).collect();
            let pub_bytes = write_signer_pub(&roots, &pk_seed, LOG_LIFETIME);
            let (got_roots, got_seed, got_h) = read_signer_pub(&pub_bytes).expect("read failed");
            assert_eq!(got_roots, roots);
            assert_eq!(got_seed, pk_seed);
            assert_eq!(got_h, LOG_LIFETIME, "the height is part of the public key");
        }
    }

    #[test]
    fn key_files_reject_lengths_that_name_no_signer_count() {
        let (keys, pk_seed) = dummy_keys(2);
        let bytes = write_signer_keys(&keys, &pk_seed, LOG_LIFETIME);
        assert!(read_signer_keys(&bytes[..bytes.len() - 1]).is_none());
        assert!(read_signer_keys(&[]).is_none());
        assert!(read_signer_keys(&pk_seed).is_none());

        let pub_bytes = write_signer_pub(&[[1u8; N], [2u8; N]], &pk_seed, 10);
        assert!(read_signer_pub(&pub_bytes[..pub_bytes.len() - 1]).is_none());
        assert!(read_signer_pub(&pk_seed).is_none());
        for bad_height in [0u8, LOG_LIFETIME as u8 + 1] {
            let mut bad = pub_bytes.clone();
            *bad.last_mut().unwrap() = bad_height;
            assert!(
                read_signer_pub(&bad).is_none(),
                "height {bad_height} must be rejected"
            );
        }
    }

    #[test]
    fn commitment_and_user_state_roundtrip() {
        let mut rng = StdRng::seed_from_u64(11);
        let mut user = User::new(&mut rng);
        let com = user.commit(b"a document to be blindly signed");

        let com_bytes = write_commitment(&com);
        assert_eq!(com_bytes.len(), crate::commitment::COMMITMENT_BYTES);
        assert_eq!(read_commitment(&com_bytes).expect("read failed"), com);
        assert!(read_commitment(&com_bytes[..255]).is_none());

        let state_bytes = write_user_state(user.state());
        let got = read_user_state(&state_bytes).expect("read failed");
        assert_eq!(got.com, com);
        assert_eq!(got.opening.msg, user.opening().msg);
        assert_eq!(got.opening.r, user.opening().r);
        assert!(read_user_state(&state_bytes[..state_bytes.len() - 1]).is_none());
        let mut long = state_bytes.clone();
        long.push(0);
        assert!(read_user_state(&long).is_none());
    }

    #[test]
    fn multi_signature_wire_form_roundtrips() {
        let (signer, sig, d) = signed_fixture(21);
        let bytes = write_xmss_sigs(std::slice::from_ref(&sig));
        assert_eq!(bytes.len(), XMSS_SIG_BYTES);

        let two = write_xmss_sigs(&[sig.clone(), sig.clone()]);
        let got = read_xmss_sigs(&two, &signer.pk_seed(), H, &d).expect("read failed");
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|g| g.root == sig.root));

        assert!(read_xmss_sigs(&two[..two.len() - 1], &signer.pk_seed(), H, &d).is_none());
        assert!(read_xmss_sigs(&[], &signer.pk_seed(), H, &d).is_none());
    }

    #[test]
    fn tampered_chain_value_breaks_the_root() {
        let (signer, sig, d) = signed_fixture(3);
        let mut bytes = write_xmss_sig(&sig);
        bytes[4 + RANDOMNESS_LEN] ^= 1;
        let got = read_xmss_sig(&bytes, &signer.pk_seed(), H, &d).expect("should still parse");
        assert_ne!(got.root, signer.public_key());
    }
}
