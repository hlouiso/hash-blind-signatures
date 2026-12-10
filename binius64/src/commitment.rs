pub use blind_signatures_native::commitment::*;

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};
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
