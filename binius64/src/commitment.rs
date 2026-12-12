pub use blind_signatures_native::commitment::*;

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn xmss_tags_differ_from_binius64_tags() {
        use binius_hash::{LEAF_TAG, TRANSCRIPT_TAG};
        use blind_signatures_native::ts_xmss::hashing::TAG_TW;

        for t in [XMSS_TAGS.message, XMSS_TAGS.nonce, XMSS_TAGS.digest, TAG_TW] {
            assert!(t != LEAF_TAG && t != TRANSCRIPT_TAG);
        }
    }

    #[test]
    fn user_commit_opening_verified_with_verify_hm_opening() {
        use crate::User;

        let msg = b"hello world";
        let mut user = User::new(&mut StdRng::seed_from_u64(42));
        let com = user.commit(msg);
        let opening = user.opening();
        assert!(verify_hm_opening(&com, &opening.msg, &opening.r));
        assert_eq!(&opening.msg, msg);
    }
}
