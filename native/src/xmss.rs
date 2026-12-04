//! Stateful XMSS with a 24-level authentication path. Smaller research trees
//! use seed-derived siblings above their actual height. A two-level traversal
//! stores the top tree and the bottom subtree containing the current epoch.
//!
//! Keys and verification are generic over the instance's hashes
//! ([`XmssHash`]): [`XmssKey`] and the `_with` functions take it as a type
//! parameter, and [`XmssKeyPair`] and the functions without the suffix are
//! the SHA-256 instance.

use core::marker::PhantomData;

use rand::{CryptoRng, Rng};
use rayon::prelude::*;

use crate::slh::native::hmac_sha256;
use crate::ts_xmss::xmss::{
    XmssPublicKey, XmssSignature as TsXmssSignature, xmss_verify as ts_verify,
};

use crate::hashes::{DIGEST_LEN, Digest, LOG_LIFETIME, Message, PublicParam, Sha256Xmss, XmssHash};
use crate::wots::{
    LEN, PK_SEED_BYTES, SK_SEED_BYTES, build_wots_domain_param, compute_wots_chain_ends_with,
    compute_wots_signature_with, find_randomness_with, wots_encode_with,
};

pub const N: usize = DIGEST_LEN;

pub const SUBTREE_H: usize = 16;

/// The split height of a key whose top levels are stored between sessions:
/// they hold at most 2^17 nodes, and each signature rebuilds one bottom
/// subtree of 2^c leaves (c = 8 up to height 24).
pub fn cache_split_height(height: usize) -> usize {
    if height <= 8 {
        height
    } else {
        height.saturating_sub(16).max(8)
    }
}

/// Longfellow's label, shared so both implementations derive the same keys.
const UPPER_SIBLING_LABEL: &[u8] = b"blind-xmss-longfellow/upper-siblings/v1";

/// A Merkle parent at `level` (1 for a parent of two leaves) and `index`
/// within that level.
pub fn merkle_node_with<H: XmssHash>(
    param: &PublicParam,
    level: usize,
    index: u32,
    left: &Digest,
    right: &Digest,
) -> Digest {
    assert!(
        (1..=LOG_LIFETIME).contains(&level),
        "a parent sits at level 1..={LOG_LIFETIME}"
    );
    H::tree_hash(param, (level - 1) as u8, index, left, right)
}

fn build_subtree<H: XmssHash>(
    sk_seed: &[u8; SK_SEED_BYTES],
    param: &PublicParam,
    s: u32,
    subtree_h: usize,
) -> Vec<Vec<Digest>> {
    let width = 1usize << subtree_h;
    let base_epoch = (s as u64) << subtree_h;
    let prf_key = H::prf_key(sk_seed);

    let leaves: Vec<Digest> = (0..width)
        .into_par_iter()
        .map(|j| {
            let epoch = (base_epoch + j as u64) as u32;
            let sk = H::chain_starts(&prf_key, param, epoch);
            H::leaf_hash(param, epoch, &H::chain_ends(param, epoch, &sk))
        })
        .collect();

    let mut levels: Vec<Vec<Digest>> = vec![leaves];
    for h in 1..=subtree_h {
        let prev = &levels[h - 1];
        let base_index = (s as u64) << (subtree_h - h);
        let level: Vec<Digest> = (0..1usize << (subtree_h - h))
            .into_par_iter()
            .map(|j| {
                let index = (base_index + j as u64) as u32;
                merkle_node_with::<H>(param, h, index, &prev[2 * j], &prev[2 * j + 1])
            })
            .collect();
        levels.push(level);
    }
    levels
}

fn build_top<H: XmssHash>(
    param: &PublicParam,
    subtree_roots: Vec<Digest>,
    subtree_h: usize,
    top_h: usize,
) -> Vec<Vec<Digest>> {
    let mut levels: Vec<Vec<Digest>> = vec![subtree_roots];
    for r in 1..=top_h {
        let prev = &levels[r - 1];
        let level: Vec<Digest> = (0..1usize << (top_h - r))
            .into_par_iter()
            .map(|i| {
                merkle_node_with::<H>(
                    param,
                    subtree_h + r,
                    i as u32,
                    &prev[2 * i],
                    &prev[2 * i + 1],
                )
            })
            .collect();
        levels.push(level);
    }
    levels
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyExhaustedError {
    pub capacity: u64,
}

impl core::fmt::Display for KeyExhaustedError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "XMSS key exhausted: all {} leaves used", self.capacity)
    }
}

impl std::error::Error for KeyExhaustedError {}

#[derive(Debug)]
pub enum XmssSignError {
    KeyExhausted(KeyExhaustedError),
    /// A rebuilt bottom subtree disagrees with the stored top levels, which
    /// therefore belong to another key.
    TreeMismatch,
}

impl core::fmt::Display for XmssSignError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::KeyExhausted(e) => e.fmt(f),
            Self::TreeMismatch => write!(f, "the stored XMSS top levels do not belong to this key"),
        }
    }
}

impl std::error::Error for XmssSignError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::KeyExhausted(e) => Some(e),
            Self::TreeMismatch => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmssSignature {
    pub epoch: u32,
    pub public_param: PublicParam,
    pub randomness: crate::hashes::Randomness,
    pub chain_tips: [Digest; LEN],

    pub merkle_path: [Digest; LOG_LIFETIME],
    pub root: Digest,
    /// The real height h from the public key; `epoch < 2^h`.
    pub height: usize,
}

/// Whether `epoch` addresses a leaf of the real tree of height `height`.
pub fn epoch_in_tree(epoch: u32, height: usize) -> bool {
    (1..=LOG_LIFETIME).contains(&height) && u64::from(epoch) >> height == 0
}

impl XmssSignature {
    pub fn to_signature(&self) -> TsXmssSignature {
        TsXmssSignature {
            randomness: self.randomness,
            chain_tips: self.chain_tips,
            merkle_path: self.merkle_path,
        }
    }

    pub fn public_key(&self) -> XmssPublicKey {
        XmssPublicKey {
            merkle_root: self.root,
            public_param: self.public_param,
        }
    }

    pub fn auth_path(&self) -> [Digest; LOG_LIFETIME] {
        self.merkle_path
    }
}

pub fn xmss_verify(root: &Digest, message: &Message, sig: &XmssSignature) -> bool {
    if !epoch_in_tree(sig.epoch, sig.height) {
        return false;
    }
    let public_key = XmssPublicKey {
        merkle_root: *root,
        public_param: sig.public_param,
    };
    ts_verify(&public_key, message, &sig.to_signature(), sig.epoch).is_ok()
}

/// [`xmss_verify`] under the instance `H`.
pub fn xmss_verify_with<H: XmssHash>(
    root: &Digest,
    message: &Message,
    sig: &XmssSignature,
) -> bool {
    if !epoch_in_tree(sig.epoch, sig.height) {
        return false;
    }
    let param = &sig.public_param;
    let Some(encoding) = wots_encode_with::<H>(message, sig.epoch, param, &sig.randomness) else {
        return false;
    };
    let ends = compute_wots_chain_ends_with::<H>(param, sig.epoch, &sig.chain_tips, &encoding);
    let leaf = H::leaf_hash(param, sig.epoch, &ends);
    climb_with::<H>(param, &leaf, sig.epoch, &sig.merkle_path) == *root
}

pub fn climb(
    param: &PublicParam,
    leaf: &Digest,
    epoch: u32,
    merkle_path: &[Digest; LOG_LIFETIME],
) -> Digest {
    climb_with::<Sha256Xmss>(param, leaf, epoch, merkle_path)
}

/// The root an authentication path implies, under the instance `H`.
pub fn climb_with<H: XmssHash>(
    param: &PublicParam,
    leaf: &Digest,
    epoch: u32,
    merkle_path: &[Digest; LOG_LIFETIME],
) -> Digest {
    merkle_path
        .iter()
        .enumerate()
        .fold(*leaf, |current, (level, sibling)| {
            let (left, right) = if (epoch >> level) & 1 == 0 {
                (current, *sibling)
            } else {
                (*sibling, current)
            };
            let parent_index = ((epoch as u64) >> (level + 1)) as u32;
            merkle_node_with::<H>(param, level + 1, parent_index, &left, &right)
        })
}

pub fn xmss_expand(
    pk_seed: &[u8; PK_SEED_BYTES],
    height: usize,
    epoch: u32,
    randomness: &crate::hashes::Randomness,
    chain_tips: [Digest; LEN],
    merkle_path: [Digest; LOG_LIFETIME],
    message: &Message,
) -> Option<XmssSignature> {
    xmss_expand_with::<Sha256Xmss>(
        pk_seed,
        height,
        epoch,
        randomness,
        chain_tips,
        merkle_path,
        message,
    )
}

/// The signature carried by its wire fields, with the root they climb to
/// under the instance `H`; `None` unless the encoding is valid and the epoch
/// lies in the tree of height `height`.
pub fn xmss_expand_with<H: XmssHash>(
    pk_seed: &[u8; PK_SEED_BYTES],
    height: usize,
    epoch: u32,
    randomness: &crate::hashes::Randomness,
    chain_tips: [Digest; LEN],
    merkle_path: [Digest; LOG_LIFETIME],
    message: &Message,
) -> Option<XmssSignature> {
    if !epoch_in_tree(epoch, height) {
        return None;
    }
    let param = build_wots_domain_param(pk_seed);
    let encoding = wots_encode_with::<H>(message, epoch, &param, randomness)?;
    let chain_ends = compute_wots_chain_ends_with::<H>(&param, epoch, &chain_tips, &encoding);
    let leaf = H::leaf_hash(&param, epoch, &chain_ends);
    let root = climb_with::<H>(&param, &leaf, epoch, &merkle_path);

    Some(XmssSignature {
        epoch,
        public_param: param,
        randomness: *randomness,
        chain_tips,
        merkle_path,
        root,
        height,
    })
}

/// An XMSS signing key of the instance `H`.
pub struct XmssKey<H: XmssHash> {
    pub pk_seed: [u8; PK_SEED_BYTES],
    pub root: Digest,
    sk_seed: [u8; SK_SEED_BYTES],

    height: usize,

    subtree_h: usize,

    top: Vec<Vec<Digest>>,

    bottom: Option<(u32, Vec<Vec<Digest>>)>,

    upper: Vec<Digest>,
    next_leaf: u64,
    hash: PhantomData<fn() -> H>,
}

/// A key of the SHA-256 instance.
pub type XmssKeyPair = XmssKey<Sha256Xmss>;

impl<H: XmssHash> Drop for XmssKey<H> {
    fn drop(&mut self) {
        for b in self.sk_seed.iter_mut() {
            // SAFETY: `b` is a valid, aligned byte of `self`.
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

impl<H: XmssHash> XmssKey<H> {
    pub fn generate(rng: &mut impl Rng, pk_seed: &[u8; PK_SEED_BYTES]) -> Self {
        let mut sk_seed = [0u8; SK_SEED_BYTES];
        rng.fill_bytes(&mut sk_seed);
        Self::generate_from_seed(&sk_seed, pk_seed, LOG_LIFETIME)
    }

    pub fn generate_from_seed(
        sk_seed: &[u8; SK_SEED_BYTES],
        pk_seed: &[u8; PK_SEED_BYTES],
        height: usize,
    ) -> Self {
        Self::generate_from_seed_with_subtree_h(sk_seed, pk_seed, height, height.min(SUBTREE_H))
    }

    pub fn generate_from_seed_with_subtree_h(
        sk_seed: &[u8; SK_SEED_BYTES],
        pk_seed: &[u8; PK_SEED_BYTES],
        height: usize,
        subtree_h: usize,
    ) -> Self {
        assert!(
            (1..=LOG_LIFETIME).contains(&height),
            "XMSS height must be in 1..={LOG_LIFETIME}, got {height}",
        );
        assert!(
            (1..=height).contains(&subtree_h),
            "subtree height must be in 1..={height}, got {subtree_h}",
        );
        let param = build_wots_domain_param(pk_seed);
        let top_h = height - subtree_h;

        // When the real tree fits in one subtree, the nodes just built are
        // exactly the authentication-path cache for every signature.
        let (subtree_roots, bottom) = if top_h == 0 {
            let levels = build_subtree::<H>(sk_seed, &param, 0, subtree_h);
            (vec![levels[subtree_h][0]], Some((0, levels)))
        } else {
            let roots = (0..1u32 << top_h)
                .into_par_iter()
                .map(|s| build_subtree::<H>(sk_seed, &param, s, subtree_h)[subtree_h][0])
                .collect();
            (roots, None)
        };

        let top = build_top::<H>(&param, subtree_roots, subtree_h, top_h);
        let upper = H::upper_siblings(sk_seed, LOG_LIFETIME - height);
        let root = climb_upper::<H>(&param, &top[top_h][0], &upper, height);

        Self {
            pk_seed: *pk_seed,
            root,
            sk_seed: *sk_seed,
            height,
            subtree_h,
            top,
            bottom,
            upper,
            next_leaf: 0,
            hash: PhantomData,
        }
    }

    /// Rebuilds a key from the top levels of `top_levels`, without sweeping
    /// the leaves. None if their shape does not fit `height` and `subtree_h`
    /// or they are not one Merkle tree; a signature still checks the bottom
    /// subtree it rebuilds against them.
    pub fn from_top_levels(
        sk_seed: &[u8; SK_SEED_BYTES],
        pk_seed: &[u8; PK_SEED_BYTES],
        height: usize,
        subtree_h: usize,
        top: Vec<Vec<Digest>>,
    ) -> Option<Self> {
        if !(1..=LOG_LIFETIME).contains(&height) || !(1..=height).contains(&subtree_h) {
            return None;
        }
        let top_h = height - subtree_h;
        let shaped = top.len() == top_h + 1
            && top
                .iter()
                .enumerate()
                .all(|(r, level)| level.len() == 1 << (top_h - r));
        if !shaped {
            return None;
        }
        let param = build_wots_domain_param(pk_seed);
        if build_top::<H>(&param, top[0].clone(), subtree_h, top_h) != top {
            return None;
        }
        let upper = H::upper_siblings(sk_seed, LOG_LIFETIME - height);
        let root = climb_upper::<H>(&param, &top[top_h][0], &upper, height);
        Some(Self {
            pk_seed: *pk_seed,
            root,
            sk_seed: *sk_seed,
            height,
            subtree_h,
            top,
            bottom: None,
            upper,
            next_leaf: 0,
            hash: PhantomData,
        })
    }

    /// Levels subtree_h..=height of the tree, the part `from_top_levels` takes.
    pub fn top_levels(&self) -> &[Vec<Digest>] {
        &self.top
    }

    pub fn subtree_height(&self) -> usize {
        self.subtree_h
    }

    pub fn height(&self) -> usize {
        self.height
    }

    pub fn capacity(&self) -> u64 {
        1u64 << self.height
    }

    pub fn sign(
        &mut self,
        rng: &mut impl CryptoRng,
        message: &Message,
    ) -> Result<XmssSignature, XmssSignError> {
        if self.next_leaf >= self.capacity() {
            return Err(XmssSignError::KeyExhausted(KeyExhaustedError {
                capacity: self.capacity(),
            }));
        }
        let epoch = self.next_leaf as u32;
        self.next_leaf += 1;

        let param = build_wots_domain_param(&self.pk_seed);
        let (randomness, encoding) = find_randomness_with::<H>(message, epoch, &param, rng);

        let sk = H::chain_starts(&H::prf_key(&self.sk_seed), &param, epoch);
        let chain_tips = compute_wots_signature_with::<H>(&param, epoch, &sk, &encoding);
        let merkle_path = self.merkle_path(epoch).ok_or(XmssSignError::TreeMismatch)?;

        let sig = XmssSignature {
            epoch,
            public_param: param,
            randomness,
            chain_tips,
            merkle_path,
            root: self.root,
            height: self.height,
        };
        debug_assert!(
            xmss_verify_with::<H>(&self.root, message, &sig),
            "a freshly signed message must verify at epoch {epoch}",
        );
        Ok(sig)
    }

    fn merkle_path(&mut self, epoch: u32) -> Option<[Digest; LOG_LIFETIME]> {
        let s = (epoch as u64 >> self.subtree_h) as u32;
        if self.bottom.as_ref().map(|(cached, _)| *cached) != Some(s) {
            let param = build_wots_domain_param(&self.pk_seed);
            let built = build_subtree::<H>(&self.sk_seed, &param, s, self.subtree_h);
            if built[self.subtree_h][0] != self.top[0][s as usize] {
                return None;
            }
            self.bottom = Some((s, built));
        }
        let bottom = &self.bottom.as_ref().expect("just populated").1;

        let mut path = [[0u8; N]; LOG_LIFETIME];
        let mut idx = epoch as u64;
        for (h, slot) in path.iter_mut().take(self.subtree_h).enumerate() {
            let base = (s as u64) << (self.subtree_h - h);
            *slot = bottom[h][((idx ^ 1) - base) as usize];
            idx >>= 1;
        }

        for r in 0..self.height - self.subtree_h {
            path[self.subtree_h + r] = self.top[r][(idx ^ 1) as usize];
            idx >>= 1;
        }
        path[self.height..].copy_from_slice(&self.upper);
        Some(path)
    }

    pub fn public_key(&self) -> Digest {
        self.root
    }

    pub fn next_leaf(&self) -> u64 {
        self.next_leaf
    }

    pub fn set_next_leaf(&mut self, next_leaf: u64) {
        self.next_leaf = next_leaf;
    }

    pub fn remaining(&self) -> u64 {
        self.capacity() - self.next_leaf
    }
}

/// Sibling i above the real tree: HMAC-SHA-256(key, i), truncated, under
/// key = HMAC-SHA-256(sk_seed, label).
pub(crate) fn derive_upper_siblings(sk_seed: &[u8; SK_SEED_BYTES], levels: usize) -> Vec<Digest> {
    let key = hmac_sha256(sk_seed, &[UPPER_SIBLING_LABEL]);
    (0..levels)
        .map(|i| {
            let out = hmac_sha256(&key, &[&(i as u32).to_le_bytes()]);
            out[..N]
                .try_into()
                .expect("a digest is a prefix of the output")
        })
        .collect()
}

fn climb_upper<H: XmssHash>(
    param: &PublicParam,
    subtree_root: &Digest,
    upper: &[Digest],
    height: usize,
) -> Digest {
    upper
        .iter()
        .enumerate()
        .fold(*subtree_root, |current, (i, sibling)| {
            merkle_node_with::<H>(param, height + i + 1, 0, &current, sibling)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashes::{MESSAGE_LEN, merkle_node};
    use crate::wots::{compute_wots_public_key, derive_wots_secret_key, wots_leaf};
    use rand::prelude::*;

    const TEST_H: usize = 8;

    fn keypair_at(seed: u64, height: usize) -> (XmssKeyPair, StdRng) {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut pk_seed = [0u8; PK_SEED_BYTES];
        rng.fill_bytes(&mut pk_seed);
        let mut sk_seed = [0u8; SK_SEED_BYTES];
        rng.fill_bytes(&mut sk_seed);
        (
            XmssKeyPair::generate_from_seed(&sk_seed, &pk_seed, height),
            rng,
        )
    }

    fn keypair(seed: u64) -> (XmssKeyPair, StdRng) {
        keypair_at(seed, TEST_H)
    }

    fn message(byte: u8) -> Message {
        [byte; MESSAGE_LEN]
    }

    #[test]
    fn a_signature_verifies_under_the_published_root() {
        let (mut kp, mut rng) = keypair(42);
        let msg = message(0xAA);
        let sig = kp.sign(&mut rng, &msg).expect("sign failed");

        assert_eq!(sig.epoch, 0);
        assert_eq!(sig.root, kp.public_key());
        assert!(xmss_verify(&kp.root, &msg, &sig));
        assert!(!xmss_verify(&kp.root, &message(0xAB), &sig));
    }

    #[test]
    fn the_epoch_advances_and_the_root_holds() {
        let (mut kp, mut rng) = keypair(7);
        assert_eq!(kp.remaining(), 1 << TEST_H);

        let first = kp.sign(&mut rng, &message(0x11)).expect("sign failed");
        let second = kp.sign(&mut rng, &message(0x22)).expect("sign failed");

        assert_eq!((first.epoch, second.epoch), (0, 1));
        assert_eq!(first.root, second.root);
        assert_eq!(kp.remaining(), (1 << TEST_H) - 2);
        assert!(xmss_verify(&kp.root, &message(0x22), &second));
    }

    #[test]
    fn a_signature_does_not_move_to_a_neighbouring_epoch() {
        let (mut kp, mut rng) = keypair(3);
        let msg = message(0x5C);
        let mut sig = kp.sign(&mut rng, &msg).expect("sign failed");
        sig.epoch += 1;
        assert!(!xmss_verify(&kp.root, &msg, &sig));
    }

    #[test]
    fn every_epoch_of_the_tree_reaches_the_root() {
        let (mut kp, mut rng) = keypair(9);
        for epoch in [0u64, 1, (1 << TEST_H) - 1] {
            kp.set_next_leaf(epoch);
            let msg = message(epoch as u8);
            let sig = kp.sign(&mut rng, &msg).expect("sign failed");
            assert_eq!(u64::from(sig.epoch), epoch);
            assert!(
                xmss_verify(&kp.root, &msg, &sig),
                "epoch {epoch} must verify"
            );
        }
    }

    #[test]
    fn the_traversal_agrees_with_a_materialized_tree() {
        for (height, subtree_h) in (1usize..=8).flat_map(|h| (1..=h).map(move |sub| (h, sub))) {
            let sk_seed = [0x2Au8; SK_SEED_BYTES];
            let pk_seed = [0x3Bu8; PK_SEED_BYTES];
            let param = build_wots_domain_param(&pk_seed);

            let mut flat: Vec<Vec<Digest>> = vec![
                (0..1u32 << height)
                    .map(|epoch| {
                        let sk = derive_wots_secret_key(&sk_seed, &pk_seed, epoch);
                        let pk = compute_wots_public_key(&param, epoch, &sk);
                        wots_leaf(&param, epoch, &pk)
                    })
                    .collect(),
            ];
            for h in 1..=height {
                let prev = &flat[h - 1];
                let level = (0..1usize << (height - h))
                    .map(|i| merkle_node(&param, h, i as u32, &prev[2 * i], &prev[2 * i + 1]))
                    .collect();
                flat.push(level);
            }

            let mut kp = XmssKeyPair::generate_from_seed_with_subtree_h(
                &sk_seed, &pk_seed, height, subtree_h,
            );
            let label = format!("h={height} sub={subtree_h}");
            assert_eq!(
                kp.top[height - subtree_h][0],
                flat[height][0],
                "{label}: root"
            );

            for epoch in 0..1u32 << height {
                let path = kp.merkle_path(epoch).unwrap();
                let mut idx = epoch as usize;
                for h in 0..height {
                    assert_eq!(
                        path[h],
                        flat[h][idx ^ 1],
                        "{label}: epoch {epoch}, level {h} sibling",
                    );
                    idx >>= 1;
                }

                let leaf = flat[0][epoch as usize];
                assert_eq!(
                    climb(&param, &leaf, epoch, &path),
                    kp.root,
                    "{label}: climb"
                );
            }
        }
    }

    #[test]
    fn a_key_resumed_from_its_top_levels_signs_identically() {
        let mut rng = StdRng::seed_from_u64(0x70_9c);
        for (height, split) in [(1, 1), (5, 2), (8, 8), (9, 3), (10, 8), (12, 8)] {
            let mut sk_seed = [0u8; SK_SEED_BYTES];
            let mut pk_seed = [0u8; PK_SEED_BYTES];
            rng.fill_bytes(&mut sk_seed);
            rng.fill_bytes(&mut pk_seed);
            let mut full =
                XmssKeyPair::generate_from_seed_with_subtree_h(&sk_seed, &pk_seed, height, split);
            let top = full.top_levels().to_vec();
            let mut resumed =
                XmssKeyPair::from_top_levels(&sk_seed, &pk_seed, height, split, top.clone())
                    .unwrap();
            assert_eq!(
                resumed.public_key(),
                full.public_key(),
                "h={height} split={split}"
            );
            for epoch in (0..1u32 << height).step_by(1 + (1 << height) / 64) {
                assert_eq!(resumed.merkle_path(epoch), full.merkle_path(epoch));
            }

            // Shapes and internal consistency are checked on load.
            assert!(
                XmssKeyPair::from_top_levels(&sk_seed, &pk_seed, height, split, top[1..].to_vec())
                    .is_none()
            );
            if height > split {
                let mut bad = top.clone();
                bad[1][0][0] ^= 1;
                assert!(
                    XmssKeyPair::from_top_levels(&sk_seed, &pk_seed, height, split, bad).is_none()
                );
            }
            // A consistent tree of another key fails when signing.
            let mut other_seed = sk_seed;
            other_seed[0] ^= 1;
            let mut foreign =
                XmssKeyPair::from_top_levels(&other_seed, &pk_seed, height, split, top).unwrap();
            assert!(foreign.sign(&mut rng, &message(3)).is_err(), "h={height}");
        }
    }

    #[test]
    fn the_subtree_cache_survives_epochs_out_of_order() {
        let sk_seed = [0x77u8; SK_SEED_BYTES];
        let pk_seed = [0x88u8; PK_SEED_BYTES];
        let build = || XmssKeyPair::generate_from_seed_with_subtree_h(&sk_seed, &pk_seed, 8, 3);

        let mut kp = build();
        let ordered: Vec<_> = (0..1u32 << 8).map(|e| kp.merkle_path(e)).collect();

        let mut fresh = build();
        for epoch in [255u32, 0, 128, 1, 129, 64, 255, 3] {
            assert_eq!(
                fresh.merkle_path(epoch),
                ordered[epoch as usize],
                "epoch {epoch} must not depend on which subtree was cached",
            );
        }
    }

    #[test]
    fn the_key_is_a_function_of_its_seed() {
        let sk_seed = [5u8; SK_SEED_BYTES];
        let pk_seed = [6u8; PK_SEED_BYTES];
        let a = XmssKeyPair::generate_from_seed(&sk_seed, &pk_seed, TEST_H);
        let b = XmssKeyPair::generate_from_seed(&sk_seed, &pk_seed, TEST_H);
        assert_eq!(a.root, b.root);

        let mut other_seed = sk_seed;
        other_seed[0] ^= 1;
        assert_ne!(
            XmssKeyPair::generate_from_seed(&other_seed, &pk_seed, TEST_H).root,
            a.root
        );
    }

    #[test]
    fn the_key_is_exhausted_after_its_last_leaf() {
        let (mut kp, mut rng) = keypair(1);
        kp.set_next_leaf(1 << TEST_H);
        assert_eq!(kp.remaining(), 0);
        assert!(matches!(
            kp.sign(&mut rng, &message(0)),
            Err(XmssSignError::KeyExhausted(_))
        ));
    }

    #[test]
    fn expanding_the_wire_fields_recovers_the_signature() {
        let (mut kp, mut rng) = keypair(21);
        let msg = message(0x3E);
        let sig = kp.sign(&mut rng, &msg).expect("sign failed");

        let got = xmss_expand(
            &kp.pk_seed,
            TEST_H,
            sig.epoch,
            &sig.randomness,
            sig.chain_tips,
            sig.merkle_path,
            &msg,
        )
        .expect("expand failed");
        assert_eq!(got, sig);
        assert_eq!(got.root, kp.public_key());

        assert!(
            xmss_expand(
                &kp.pk_seed,
                TEST_H,
                sig.epoch,
                &sig.randomness,
                sig.chain_tips,
                sig.merkle_path,
                &message(0x3F),
            )
            .is_none()
        );
    }

    #[test]
    fn an_epoch_above_the_real_tree_is_rejected() {
        // Epoch 2^(h-1) climbs to the same root whatever height is claimed, so
        // only the range check tells heights h and h-1 apart.
        let (mut kp, mut rng) = keypair(33);
        let msg = message(0x77);
        kp.set_next_leaf(1 << (TEST_H - 1));
        let mut sig = kp.sign(&mut rng, &msg).expect("sign failed");
        assert!(xmss_verify(&kp.root, &msg, &sig));
        assert!(
            xmss_expand(
                &kp.pk_seed,
                TEST_H - 1,
                sig.epoch,
                &sig.randomness,
                sig.chain_tips,
                sig.merkle_path,
                &msg,
            )
            .is_none()
        );
        sig.height = TEST_H - 1;
        assert!(!xmss_verify(&kp.root, &msg, &sig));
        assert!(!epoch_in_tree(0, 0) && !epoch_in_tree(0, LOG_LIFETIME + 1));
        assert!(epoch_in_tree((1 << LOG_LIFETIME) - 1, LOG_LIFETIME));
        assert!(!epoch_in_tree(1 << LOG_LIFETIME, LOG_LIFETIME));
    }

    #[test]
    fn the_generic_sha256_path_is_the_original() {
        let (mut kp, mut rng) = keypair(77);
        let param = build_wots_domain_param(&kp.pk_seed);
        let sk = derive_wots_secret_key(&[1u8; SK_SEED_BYTES], &kp.pk_seed, 5);
        assert_eq!(
            Sha256Xmss::chain_ends(&param, 5, &sk),
            compute_wots_public_key(&param, 5, &sk)
        );
        let msg = message(0x19);
        let sig = kp.sign(&mut rng, &msg).expect("sign failed");
        assert!(xmss_verify_with::<Sha256Xmss>(&kp.root, &msg, &sig));
        for bad in [message(0x1A), msg] {
            let mut forged = sig.clone();
            if bad == msg {
                forged.chain_tips[3][0] ^= 1;
            }
            assert_eq!(
                xmss_verify_with::<Sha256Xmss>(&kp.root, &bad, &forged),
                xmss_verify(&kp.root, &bad, &forged)
            );
        }
    }
}
