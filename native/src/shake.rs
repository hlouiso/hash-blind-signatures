//! The SHAKE256 instances, which the VOLE-in-the-head backend proves: its
//! XMSS hashes ([`ShakeXmss`]) and the hashes of its two HM commitments
//! ([`XMSS_SHAKE_COMMIT`] for XMSS, [`SLH_SHAKE_TAGS`] for SLH-DSA-SHAKE).
//!
//! The XMSS hashes, which form the tweakable hash H_tw, and the XMSS
//! commitment's hashes are `SHAKE256(APP_PREFIX || len(domain) || domain ||
//! data)` ([`shake_th`]). The byte after P is the tag of H_tw's tweak:
//!
//! ```text
//! message = domain P || 02 || epoch,          data nonce || message  (32 bytes)
//! chain   = domain x || 00,                    data P || epoch || chain || position
//! leaf    = domain P || 03 || epoch,           data the chain endpoints
//! tree    = domain P || 01 || level || index,  data left || right
//! m̂, y, d = domains "MSG", "HMy" and "HMd"      (32 bytes)
//! ```
//!
//! Epochs are big-endian and tree indices little-endian; chain, leaf and tree
//! digests are the first [`DIGEST_LEN`] output bytes. The signer derives its chain starts
//! and upper siblings with [`shake_keyed_xof`]. The SLH-DSA commitment
//! instead puts a tag block of one full rate before each input, so the
//! circuit starts from the constant state after it ([`tag_state`]).
//!
//! Chain steps and tree nodes fit in one rate block and take one Keccak-f
//! permutation each; key generation hashes chains in pairs
//! ([`crate::keccak`]).

use crate::commitment::{CommitHash, GhashElement, HmCommitment, N_NONCE, N_Y};
use crate::hashes::{
    CHAIN_LENGTH, DIGEST_LEN, Digest, Message, N_HASH, PUBLIC_PARAM_LEN, PublicParam, Randomness,
    V, XmssHash,
};
use crate::keccak::{
    RATE, absorb_block, f1600, f1600x2, one_block, paired, shake_one_block, squeeze_block,
};
use crate::slh::native::shake256;

/// The prefix of every [`shake_th`] input.
pub const APP_PREFIX: &[u8] = b"HBS-VOLE-v1";
/// The prefix of every [`shake_keyed_xof`] input.
pub const PRF_PREFIX: &[u8] = b"HBS-VOLE-PRF-v1";
/// The [`shake_keyed_xof`] domain of the WOTS chain starts.
pub const PRG_WOTS: u8 = 1;
/// The [`shake_keyed_xof`] domain of the upper siblings.
pub const PRG_UPPER: u8 = 2;

pub const TWEAK_CHAIN: u8 = 0x00;
pub const TWEAK_TREE: u8 = 0x01;
pub const TWEAK_MESSAGE: u8 = 0x02;
pub const TWEAK_LEAF: u8 = 0x03;

/// `SHAKE256(APP_PREFIX || len(domain) || domain || data)`.
pub fn shake_th(domain: &[u8], data: &[u8], out: &mut [u8]) {
    assert!(domain.len() <= 255, "domain too long");
    let parts: [&[u8]; 4] = [APP_PREFIX, &[domain.len() as u8], domain, data];
    if out.len() > RATE || shake_one_block(&parts, out).is_none() {
        shake256(&parts, out);
    }
}

/// `SHAKE256(PRF_PREFIX || domain || key || data)`, assumed a PRF.
pub fn shake_keyed_xof(key: &[u8; 32], domain: u8, data: &[u8], out: &mut [u8]) {
    shake256(&[PRF_PREFIX, &[domain], key, data], out);
}

fn digest_of(domain: &[u8], data: &[u8]) -> Digest {
    let mut out = [0u8; DIGEST_LEN];
    shake_th(domain, data, &mut out);
    out
}

/// The domain and data of one chain step.
fn chain_input(
    pp: &PublicParam,
    epoch: u32,
    x: &Digest,
    chain: u8,
    position: u8,
) -> ([u8; DIGEST_LEN + 1], [u8; PUBLIC_PARAM_LEN + 6]) {
    let mut dom = [0u8; DIGEST_LEN + 1];
    dom[..DIGEST_LEN].copy_from_slice(x);
    dom[DIGEST_LEN] = TWEAK_CHAIN;
    let mut data = [0u8; PUBLIC_PARAM_LEN + 6];
    data[..PUBLIC_PARAM_LEN].copy_from_slice(pp);
    data[PUBLIC_PARAM_LEN..PUBLIC_PARAM_LEN + 4].copy_from_slice(&epoch.to_be_bytes());
    data[PUBLIC_PARAM_LEN + 4] = chain;
    data[PUBLIC_PARAM_LEN + 5] = position;
    (dom, data)
}

/// The domain `pp || tag || epoch` of message and leaf hashes.
fn epoch_domain(pp: &PublicParam, tweak: u8, epoch: u32) -> [u8; PUBLIC_PARAM_LEN + 5] {
    let mut dom = [0u8; PUBLIC_PARAM_LEN + 5];
    dom[..PUBLIC_PARAM_LEN].copy_from_slice(pp);
    dom[PUBLIC_PARAM_LEN] = tweak;
    dom[PUBLIC_PARAM_LEN + 1..].copy_from_slice(&epoch.to_be_bytes());
    dom
}

/// Step `position` of chains `chain` and `chain + 1`, hashed together.
fn chain_step2(
    pp: &PublicParam,
    epoch: u32,
    x: &[Digest; 2],
    chain: u8,
    position: u8,
) -> [Digest; 2] {
    let [mut s, mut t] = [0, 1].map(|k| {
        let (dom, data) = chain_input(pp, epoch, &x[k], chain + k as u8, position);
        one_block(&[APP_PREFIX, &[dom.len() as u8], &dom, &data])
            .expect("a chain step is one block")
    });
    f1600x2(&mut s, &mut t);
    [s, t].map(|s| {
        let mut out = [0u8; DIGEST_LEN];
        squeeze_block(&s, &mut out);
        out
    })
}

/// The SHAKE256 XMSS instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShakeXmss;

impl XmssHash for ShakeXmss {
    type PrfKey = [u8; 32];

    fn message_hash(
        pp: &PublicParam,
        epoch: u32,
        randomness: &Randomness,
        message: &Message,
    ) -> [u8; N_HASH] {
        let mut data = [0u8; 24 + 32];
        data[..24].copy_from_slice(randomness);
        data[24..].copy_from_slice(message);
        let mut out = [0u8; N_HASH];
        shake_th(&epoch_domain(pp, TWEAK_MESSAGE, epoch), &data, &mut out);
        out
    }

    fn chain_hash(pp: &PublicParam, epoch: u32, x: &Digest, chain: u8, position: u8) -> Digest {
        let (dom, data) = chain_input(pp, epoch, x, chain, position);
        digest_of(&dom, &data)
    }

    fn leaf_hash(pp: &PublicParam, epoch: u32, ends: &[Digest; V]) -> Digest {
        digest_of(&epoch_domain(pp, TWEAK_LEAF, epoch), ends.as_flattened())
    }

    fn tree_hash(pp: &PublicParam, level: u8, index: u32, left: &Digest, right: &Digest) -> Digest {
        let mut dom = [0u8; PUBLIC_PARAM_LEN + 6];
        dom[..PUBLIC_PARAM_LEN].copy_from_slice(pp);
        dom[PUBLIC_PARAM_LEN] = TWEAK_TREE;
        dom[PUBLIC_PARAM_LEN + 1] = level;
        dom[PUBLIC_PARAM_LEN + 2..].copy_from_slice(&index.to_le_bytes());
        let mut data = [0u8; 2 * DIGEST_LEN];
        data[..DIGEST_LEN].copy_from_slice(left);
        data[DIGEST_LEN..].copy_from_slice(right);
        digest_of(&dom, &data)
    }

    /// Chains `i` and `i + 1` hashed together where the CPU pairs Keccak-f.
    fn chain_ends(pp: &PublicParam, epoch: u32, starts: &[Digest; V]) -> [Digest; V] {
        let mut ends = *starts;
        let mut i = 0;
        if paired() {
            while i + 1 < V {
                let mut x = [starts[i], starts[i + 1]];
                for position in 1..CHAIN_LENGTH {
                    x = chain_step2(pp, epoch, &x, i as u8, position as u8);
                }
                ends[i..i + 2].copy_from_slice(&x);
                i += 2;
            }
        }
        for (k, end) in ends.iter_mut().enumerate().skip(i) {
            for position in 1..CHAIN_LENGTH {
                *end = Self::chain_hash(pp, epoch, end, k as u8, position as u8);
            }
        }
        ends
    }

    fn prf_key(sk_seed: &[u8; 32]) -> [u8; 32] {
        *sk_seed
    }

    fn chain_starts(sk_seed: &[u8; 32], _pp: &PublicParam, epoch: u32) -> [Digest; V] {
        let mut sk = [[0u8; DIGEST_LEN]; V];
        shake_keyed_xof(
            sk_seed,
            PRG_WOTS,
            &epoch.to_be_bytes(),
            sk.as_flattened_mut(),
        );
        sk
    }

    fn upper_siblings(sk_seed: &[u8; 32], levels: usize) -> Vec<Digest> {
        let mut upper = vec![[0u8; DIGEST_LEN]; levels];
        if levels > 0 {
            shake_keyed_xof(sk_seed, PRG_UPPER, &[], upper.as_flattened_mut());
        }
        upper
    }
}

/// HM commitment hashes as [`shake_th`] under three domains.
#[derive(Clone, Copy, Debug)]
pub struct ShakeThDomains {
    pub message: &'static [u8],
    pub nonce: &'static [u8],
    pub digest: &'static [u8],
}

/// The XMSS scheme's commitment hashes.
pub const XMSS_SHAKE_COMMIT: ShakeThDomains = ShakeThDomains {
    message: b"MSG",
    nonce: b"HMy",
    digest: b"HMd",
};

impl CommitHash for ShakeThDomains {
    fn message_hash(&self, msg: &[u8]) -> [u8; N_Y] {
        let mut out = [0u8; N_Y];
        shake_th(self.message, msg, &mut out);
        out
    }

    fn nonce_hash(&self, r: &[GhashElement; N_NONCE]) -> [u8; N_Y] {
        let mut out = [0u8; N_Y];
        shake_th(self.nonce, r.as_flattened(), &mut out);
        out
    }

    fn com_digest(&self, com: &HmCommitment) -> [u8; N_Y] {
        let mut out = [0u8; N_Y];
        shake_th(self.digest, &com.to_bytes(), &mut out);
        out
    }
}

/// A label padded with 0xFF to a full SHAKE256 rate block.
pub const fn shake_tag_block(label: &[u8]) -> [u8; RATE] {
    assert!(label.len() < RATE);
    let mut t = [0xFF; RATE];
    let mut i = 0;
    while i < label.len() {
        t[i] = label[i];
        i += 1;
    }
    t
}

/// The Keccak-f[1600] state after absorbing a tag block.
pub fn tag_state(tag: &[u8; RATE]) -> [u64; 25] {
    let mut s = absorb_block(tag);
    f1600()(&mut s);
    s
}

/// HM commitment hashes `SHAKE256(tag || input, 256)` under three tag blocks.
#[derive(Clone, Copy, Debug)]
pub struct ShakeTags {
    pub message: [u8; RATE],
    pub nonce: [u8; RATE],
    pub digest: [u8; RATE],
}

/// The SLH-DSA-SHAKE scheme's commitment hashes.
pub const SLH_SHAKE_TAGS: ShakeTags = ShakeTags {
    message: shake_tag_block(b"blind-slh-dsa/shake256/v1/message-hash"),
    nonce: shake_tag_block(b"blind-slh-dsa/shake256/v1/commitment-y"),
    digest: shake_tag_block(b"blind-slh-dsa/shake256/v1/commitment-d"),
};

fn tagged(tag: &[u8; RATE], data: &[u8]) -> [u8; N_Y] {
    let mut out = [0u8; N_Y];
    shake256(&[tag, data], &mut out);
    out
}

impl CommitHash for ShakeTags {
    fn message_hash(&self, msg: &[u8]) -> [u8; N_Y] {
        tagged(&self.message, msg)
    }

    fn nonce_hash(&self, r: &[GhashElement; N_NONCE]) -> [u8; N_Y] {
        tagged(&self.nonce, r.as_flattened())
    }

    fn com_digest(&self, com: &HmCommitment) -> [u8; N_Y] {
        tagged(&self.digest, &com.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xmss::{XmssKey, xmss_expand_with, xmss_verify_with};
    use sha3::Shake256;
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    fn sponge_th(domain: &[u8], data: &[u8], out: &mut [u8]) {
        let mut h = Shake256::default();
        h.update(APP_PREFIX);
        h.update(&[domain.len() as u8]);
        h.update(domain);
        h.update(data);
        h.finalize_xof().read(out);
    }

    #[test]
    fn one_block_path_matches_the_sponge() {
        let bytes: Vec<u8> = (0..300u32).map(|i| (i * 37 + 11) as u8).collect();
        // Inputs of 12 + 17 + len bytes cross the 136-byte boundary at len 107.
        for len in 0..=130 {
            for out_len in [16, 32, 136, 137] {
                let (mut fast, mut slow) = (vec![0; out_len], vec![0; out_len]);
                shake_th(&bytes[..17], &bytes[17..17 + len], &mut fast);
                sponge_th(&bytes[..17], &bytes[17..17 + len], &mut slow);
                assert_eq!(fast, slow, "data {len} bytes, output {out_len}");
            }
        }
    }

    #[test]
    fn paired_chains_match_single_chains() {
        let pp = [3u8; PUBLIC_PARAM_LEN];
        let sk = ShakeXmss::chain_starts(&[5u8; 32], &pp, 77);
        let single: [Digest; V] = std::array::from_fn(|i| {
            (1..CHAIN_LENGTH).fold(sk[i], |x, p| {
                ShakeXmss::chain_hash(&pp, 77, &x, i as u8, p as u8)
            })
        });
        assert_eq!(ShakeXmss::chain_ends(&pp, 77, &sk), single);
    }

    #[test]
    fn a_shake_key_signs_and_verifies() {
        let mut rng = rand::rng();
        let (sk_seed, pk_seed) = ([7u8; 32], [9u8; PUBLIC_PARAM_LEN]);
        for (height, split) in [(4, 4), (6, 3)] {
            let mut key = XmssKey::<ShakeXmss>::generate_from_seed_with_subtree_h(
                &sk_seed, &pk_seed, height, split,
            );
            for epoch in [0u64, 5, (1 << height) - 1] {
                key.set_next_leaf(epoch);
                let sig = key.sign(&mut rng, &[0x42; 32]).unwrap();
                assert!(xmss_verify_with::<ShakeXmss>(&key.root, &[0x42; 32], &sig));
                assert!(!xmss_verify_with::<ShakeXmss>(&key.root, &[0x43; 32], &sig));
                let expanded = xmss_expand_with::<ShakeXmss>(
                    &pk_seed,
                    height,
                    sig.epoch,
                    &sig.randomness,
                    sig.chain_tips,
                    sig.merkle_path,
                    &[0x42; 32],
                );
                assert_eq!(expanded, Some(sig));
            }
        }
    }

    #[test]
    fn tag_states_absorb_the_tag_block() {
        let tags = SLH_SHAKE_TAGS;
        let mut want = [0u8; N_Y];
        shake256(&[&tags.digest, b"x"], &mut want);
        let mut s = tag_state(&tags.digest);
        let mut block = [0u8; RATE];
        block[0] = b'x';
        block[1] = 0x1f;
        block[RATE - 1] = 0x80;
        for (lane, b) in s.iter_mut().zip(block.chunks_exact(8)) {
            *lane ^= u64::from_le_bytes(b.try_into().unwrap());
        }
        f1600()(&mut s);
        let mut got = [0u8; N_Y];
        squeeze_block(&s, &mut got);
        assert_eq!(got, want);
    }
}
