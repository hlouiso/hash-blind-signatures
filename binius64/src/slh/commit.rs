pub use crate::gadgets::{COMMIT_INOUTS, ShaCommitGadget};
pub use blind_signatures_native::slh::commit::*;
#[cfg(test)]
mod tests {
    use crate::commitment::{GhashElement, N_NONCE};
    use std::array;

    use binius_core::word::Word;
    use binius_frontend::{CircuitBuilder, Wire};
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use sha2::{Digest, Sha256};

    use super::*;

    #[test]
    fn tags_are_distinct_and_outside_the_other_sha256_domains() {
        let empty: [u8; 32] = Sha256::digest([]).into();
        let tags = [TAG_MESSAGE, TAG_NONCE, TAG_DIGEST];
        for (i, t) in tags.iter().enumerate() {
            for u in &tags[i + 1..] {
                assert_ne!(t, u);
            }
            assert!(t[16..].iter().any(|&x| x != 0), "SLH-DSA F/H/T/PRF");
            assert!(t[16..].iter().any(|&x| x != 0x36), "HMAC inner pad");
            assert!(t[16..].iter().any(|&x| x != 0x5c), "HMAC outer pad");
            assert!(t[48] != 0 || t[49] != 0, "SLH-DSA H_msg, empty context");
            assert_ne!(&t[..32], &empty, "first Fiat–Shamir input");
        }
    }

    #[test]
    fn circuit_digest_matches_native() {
        let mut rng = StdRng::seed_from_u64(7);
        let msg = b"a document";
        let (com, opening) = sample_commitment(&mut rng, msg);

        let b = CircuitBuilder::new();
        let g = ShaCommitGadget::new(&b, &SLH_TAGS);
        let out: [Wire; 8] = array::from_fn(|_| b.add_inout());
        for i in 0..8 {
            b.assert_eq("d", g.digest_words()[i], out[i]);
        }
        let circuit = b.build();
        let d = com_digest(&com);
        let fill = |r: &[GhashElement; N_NONCE]| {
            let mut w = circuit.new_witness_filler();
            g.populate(&mut w, msg, &com, r);
            for i in 0..8 {
                let word = u32::from_be_bytes(d[4 * i..4 * i + 4].try_into().unwrap());
                w[out[i]] = Word(word as u64);
            }
            circuit.populate_wire_witness(&mut w).is_ok()
        };
        assert!(fill(&opening.r));
        let mut bad = opening.r;
        bad[0][0] ^= 1;
        assert!(!fill(&bad), "a wrong opening has no witness");
    }
}
