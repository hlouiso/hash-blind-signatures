//! The blind-signature protocol: the user
//! commits to the message digest, the signer XMSS-signs the digest
//! H_sig(M) of the commitment, and the user proves knowledge of the opening
//! and the signature with VOLEitH. XMSS and the
//! HM commitment are the shared native ones, under their SHAKE256 instances
//! ([`ShakeXmss`], [`XMSS_SHAKE_COMMIT`]).

use crate::circuit::{
    A_BYTES, ENDPOINTS_OFFSET, PRIMARY_BYTES, R_BYTES, SCHEDULE_OFFSET, SIG_OFFSET, Statement,
    XMSS_SIG_BYTES,
};
use crate::proof::Config;
use crate::random::{random, random_bytes};
use anyhow::{Context, bail, ensure};
use blind_signatures_native::commitment::{
    COMMITMENT_BYTES, CommitHash, GhashElement, HmCommitment, N_LINES, N_NONCE, hm_commit_digest,
};
use blind_signatures_native::hashes::{
    DIGEST_LEN, Digest, LOG_LIFETIME as H, PUBLIC_PARAM_LEN, PublicParam, Randomness, V,
};
use blind_signatures_native::shake::{ShakeXmss, XMSS_SHAKE_COMMIT};
use blind_signatures_native::wots::{MAX_STEPS, compute_wots_chain_ends_with, wots_encode_with};
use blind_signatures_native::xmss::{XmssKey, XmssSignature, cache_split_height, xmss_expand_with};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub seed: PublicParam,
    pub root: Digest,
    pub height: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretKey {
    pub seed: [u8; 32],
    pub public_seed: PublicParam,
    pub height: u8,
    pub next_leaf: u64,
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        for b in self.seed.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserState {
    /// `m_hat`.
    pub digest: [u8; 32],
    pub r: [GhashElement; N_NONCE],
    pub commitment: Commitment,
}

pub type Commitment = HmCommitment;

fn check_height(height: u8) -> anyhow::Result<()> {
    ensure!(
        (1..=H).contains(&(height as usize)),
        "XMSS height must be in [1,{}]",
        H
    );
    Ok(())
}

fn validate_key(key: &SecretKey) -> anyhow::Result<()> {
    ensure!(
        (1..=H).contains(&(key.height as usize)) && key.next_leaf <= 1u64 << key.height,
        "invalid XMSS secret key state"
    );
    Ok(())
}

pub struct Signer {
    key: SecretKey,
    tree: XmssKey<ShakeXmss>,
}

impl Signer {
    pub fn new(key: SecretKey) -> anyhow::Result<Signer> {
        validate_key(&key)?;
        let tree = XmssKey::generate_from_seed(&key.seed, &key.public_seed, key.height as usize);
        Ok(Signer { key, tree })
    }

    /// Splits the tree at `subtree_h`, so that `top_cache` holds the levels above.
    pub fn new_split(key: SecretKey, subtree_h: usize) -> anyhow::Result<Signer> {
        validate_key(&key)?;
        ensure!(
            (1..=key.height as usize).contains(&subtree_h),
            "XMSS split height out of range"
        );
        let tree = XmssKey::generate_from_seed_with_subtree_h(
            &key.seed,
            &key.public_seed,
            key.height as usize,
            subtree_h,
        );
        Ok(Signer { key, tree })
    }

    fn fresh(height: usize) -> anyhow::Result<SecretKey> {
        check_height(height as u8)?;
        Ok(SecretKey {
            seed: random(),
            public_seed: random(),
            height: height as u8,
            next_leaf: 0,
        })
    }

    /// The CLI and the benchmarks use height 24; the tests use smaller
    /// trees, which the circuit completes with seed-derived siblings.
    pub fn generate(height: usize) -> anyhow::Result<Signer> {
        Signer::new(Self::fresh(height)?)
    }

    /// Like `generate`, split at `cache_split_height` for a stored top cache.
    pub fn generate_cached(height: usize) -> anyhow::Result<Signer> {
        Signer::new_split(Self::fresh(height)?, cache_split_height(height))
    }

    /// Resumes a signer from `top_cache` without sweeping the leaves; `None`
    /// unless the nodes fit `(key.height, subtree_h)` and form one tree.
    pub fn from_cache(
        key: SecretKey,
        subtree_h: usize,
        nodes: &[u8],
    ) -> anyhow::Result<Option<Signer>> {
        validate_key(&key)?;
        let height = key.height as usize;
        if !(1..=height).contains(&subtree_h)
            || nodes.len() != ((2usize << (height - subtree_h)) - 1) * DIGEST_LEN
        {
            return Ok(None);
        }
        let top_h = height - subtree_h;
        let mut levels = Vec::with_capacity(top_h + 1);
        let mut at = 0;
        for r in 0..=top_h {
            let n = (1usize << (top_h - r)) * DIGEST_LEN;
            levels.push(
                nodes[at..at + n]
                    .chunks_exact(DIGEST_LEN)
                    .map(|c| c.try_into().unwrap())
                    .collect(),
            );
            at += n;
        }
        let tree = XmssKey::from_top_levels(&key.seed, &key.public_seed, height, subtree_h, levels);
        Ok(tree.map(|tree| Signer { key, tree }))
    }

    /// The levels above the split, from the bottom one up.
    pub fn top_cache(&self) -> Vec<u8> {
        self.tree
            .top_levels()
            .iter()
            .flat_map(|l| l.as_flattened().iter().copied())
            .collect()
    }

    pub fn subtree_height(&self) -> usize {
        self.tree.subtree_height()
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            seed: self.key.public_seed,
            root: self.tree.public_key(),
            height: self.key.height,
        }
    }

    pub fn secret_key(&self) -> &SecretKey {
        &self.key
    }

    /// `persist` runs after reserving the leaf and before producing a
    /// response; a failed operation consumes its leaf.
    pub fn sign(
        &mut self,
        com: &Commitment,
        persist: impl FnOnce(&SecretKey) -> anyhow::Result<()>,
    ) -> anyhow::Result<Response> {
        ensure!(
            self.key.next_leaf < 1u64 << self.key.height,
            "XMSS key exhausted"
        );
        let leaf = self.key.next_leaf;
        self.key.next_leaf += 1;
        persist(&self.key)?;
        self.tree.set_next_leaf(leaf);
        let sig = self
            .tree
            .sign(&mut rand::rng(), &XMSS_SHAKE_COMMIT.com_digest(com))
            .context("XMSS signing failed; reserved leaf consumed")?;
        Ok(Response::of(&sig))
    }
}

/// The signer's response: an XMSS signature without the fields the user
/// already holds, sent as epoch (little-endian) || nonce || chain tips
/// || authentication path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub epoch: u32,
    pub randomness: Randomness,
    pub chain_tips: [Digest; V],
    pub merkle_path: [Digest; H],
}

impl Response {
    pub fn of(sig: &XmssSignature) -> Response {
        Response {
            epoch: sig.epoch,
            randomness: sig.randomness,
            chain_tips: sig.chain_tips,
            merkle_path: sig.merkle_path,
        }
    }

    pub fn write(&self) -> [u8; XMSS_SIG_BYTES] {
        let mut out = [0u8; XMSS_SIG_BYTES];
        let tips = 4 + self.randomness.len();
        let path = tips + V * DIGEST_LEN;
        out[..4].copy_from_slice(&self.epoch.to_le_bytes());
        out[4..tips].copy_from_slice(&self.randomness);
        out[tips..path].copy_from_slice(self.chain_tips.as_flattened());
        out[path..].copy_from_slice(self.merkle_path.as_flattened());
        out
    }

    pub fn read(buf: &[u8]) -> Option<Response> {
        if buf.len() != XMSS_SIG_BYTES {
            return None;
        }
        let node = |o: usize| -> Digest { buf[o..o + DIGEST_LEN].try_into().unwrap() };
        let tips = 4 + core::mem::size_of::<Randomness>();
        let path = tips + V * DIGEST_LEN;
        Some(Response {
            epoch: u32::from_le_bytes(buf[..4].try_into().unwrap()),
            randomness: buf[4..tips].try_into().unwrap(),
            chain_tips: core::array::from_fn(|i| node(tips + DIGEST_LEN * i)),
            merkle_path: core::array::from_fn(|h| node(path + DIGEST_LEN * h)),
        })
    }

    /// The signature on `d` under `pk`; `None` unless it verifies.
    pub fn expand(&self, pk: &PublicKey, d: &[u8; 32]) -> Option<XmssSignature> {
        let sig = xmss_expand_with::<ShakeXmss>(
            &pk.seed,
            pk.height as usize,
            self.epoch,
            &self.randomness,
            self.chain_tips,
            self.merkle_path,
            d,
        )?;
        (sig.root == pk.root).then_some(sig)
    }
}

pub fn message_digest(message: &[u8]) -> [u8; 32] {
    XMSS_SHAKE_COMMIT.message_hash(message)
}

/// The commitment to `m_hat` under `a` and `r`, with `y` the hash of `r`.
fn hm_commit(
    m_hat: &[u8; 32],
    a: &[[GhashElement; N_NONCE]; N_LINES],
    r: &[GhashElement; N_NONCE],
) -> Commitment {
    hm_commit_digest(m_hat, a, r, XMSS_SHAKE_COMMIT.nonce_hash(r))
}

pub fn commit(message: &[u8]) -> UserState {
    let digest = message_digest(message);
    let r = core::array::from_fn(|_| random());
    let a = core::array::from_fn(|_| core::array::from_fn(|_| random()));
    UserState {
        digest,
        r,
        commitment: hm_commit(&digest, &a, &r),
    }
}

pub fn statement(pk: &PublicKey, digest: &[u8; 32]) -> Statement {
    Statement {
        message: *digest,
        pk_seed: pk.seed,
        root: pk.root,
        height: pk.height,
    }
}

/// `r || a || response || schedule || endpoints`; fails unless the
/// opening is consistent and the response verifies.
pub fn primary_witness(
    state: &UserState,
    pk: &PublicKey,
    response: &Response,
) -> anyhow::Result<Vec<u8>> {
    let a = &state.commitment.a;
    ensure!(
        hm_commit(&state.digest, a, &state.r) == state.commitment,
        "inconsistent HM opening"
    );
    let d = XMSS_SHAKE_COMMIT.com_digest(&state.commitment);
    let sig = response
        .expand(pk, &d)
        .context("invalid XMSS signer response")?;
    let encoding = wots_encode_with::<ShakeXmss>(&d, sig.epoch, &pk.seed, &sig.randomness)
        .context("invalid target-sum encoding")?;
    let mut p = vec![0u8; PRIMARY_BYTES];
    p[..R_BYTES].copy_from_slice(state.r.as_flattened());
    p[R_BYTES..R_BYTES + A_BYTES].copy_from_slice(a.as_flattened().as_flattened());
    p[SIG_OFFSET..SCHEDULE_OFFSET].copy_from_slice(&response.write());
    let mut at = SCHEDULE_OFFSET;
    for (i, &c) in encoding.iter().enumerate() {
        for _ in c as usize..MAX_STEPS {
            p[at] = i as u8;
            at += 1;
        }
    }
    ensure!(at == ENDPOINTS_OFFSET, "chain schedule length");
    let ends =
        compute_wots_chain_ends_with::<ShakeXmss>(&pk.seed, sig.epoch, &sig.chain_tips, &encoding);
    p[ENDPOINTS_OFFSET..].copy_from_slice(ends.as_flattened());
    Ok(p)
}

pub fn unblind(
    cfg: &Config,
    state: &UserState,
    pk: &PublicKey,
    response: &Response,
) -> anyhow::Result<Vec<u8>> {
    cfg.prove(
        &statement(pk, &state.digest),
        &primary_witness(state, pk, response)?,
    )
}

pub fn verify_signature(cfg: &Config, pk: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
    cfg.verify(&statement(pk, &message_digest(message)), signature)
}

const MAGIC: &[u8; 7] = b"HBVO001";

fn frame(kind: u8, payload: &[&[u8]]) -> Vec<u8> {
    let mut b = MAGIC.to_vec();
    b.push(kind);
    for p in payload {
        b.extend_from_slice(p);
    }
    b
}

fn payload(b: &[u8], kind: u8, n: usize) -> anyhow::Result<&[u8]> {
    if b.len() != 8 + n || &b[..7] != MAGIC || b[7] != kind {
        bail!("wrong artifact type, version or length");
    }
    Ok(&b[8..])
}

impl PublicKey {
    pub fn encode(&self) -> Vec<u8> {
        frame(b'P', &[&self.seed, &self.root, &[self.height]])
    }
    pub fn decode(b: &[u8]) -> anyhow::Result<PublicKey> {
        let (seed, rest) =
            payload(b, b'P', PUBLIC_PARAM_LEN + DIGEST_LEN + 1)?.split_at(PUBLIC_PARAM_LEN);
        let pk = PublicKey {
            seed: seed.try_into()?,
            root: rest[..DIGEST_LEN].try_into()?,
            height: rest[DIGEST_LEN],
        };
        check_height(pk.height)?;
        Ok(pk)
    }
}

impl SecretKey {
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        validate_key(self)?;
        Ok(frame(
            b'K',
            &[
                &self.seed,
                &self.public_seed,
                &[self.height],
                &self.next_leaf.to_le_bytes(),
            ],
        ))
    }
    pub fn decode(b: &[u8]) -> anyhow::Result<SecretKey> {
        let p = payload(b, b'K', 32 + PUBLIC_PARAM_LEN + 9)?;
        let (seed, rest) = p.split_at(32);
        let (public_seed, rest) = rest.split_at(PUBLIC_PARAM_LEN);
        let sk = SecretKey {
            seed: seed.try_into()?,
            public_seed: public_seed.try_into()?,
            height: rest[0],
            next_leaf: u64::from_le_bytes(rest[1..].try_into()?),
        };
        validate_key(&sk)?;
        Ok(sk)
    }
}

/// `m_hat || r || com`, shared with the stateless scheme's user state.
pub(crate) fn encode_opening(
    digest: &[u8; 32],
    r: &[GhashElement; N_NONCE],
    com: &Commitment,
) -> Vec<u8> {
    [&digest[..], r.as_flattened(), &com.to_bytes()].concat()
}

pub(crate) fn decode_opening(
    p: &[u8],
) -> anyhow::Result<([u8; 32], [GhashElement; N_NONCE], Commitment)> {
    ensure!(
        p.len() == 32 + R_BYTES + COMMITMENT_BYTES,
        "user state length"
    );
    let r = core::array::from_fn(|i| p[32 + 16 * i..48 + 16 * i].try_into().unwrap());
    Ok((
        p[..32].try_into()?,
        r,
        HmCommitment::from_bytes(p[32 + R_BYTES..].try_into()?),
    ))
}

impl UserState {
    pub fn encode(&self) -> Vec<u8> {
        frame(
            b'U',
            &[&encode_opening(&self.digest, &self.r, &self.commitment)],
        )
    }
    pub fn decode(b: &[u8]) -> anyhow::Result<UserState> {
        let (digest, r, commitment) =
            decode_opening(payload(b, b'U', 32 + R_BYTES + COMMITMENT_BYTES)?)?;
        Ok(UserState {
            digest,
            r,
            commitment,
        })
    }
}

pub fn encode_commitment(com: &Commitment) -> Vec<u8> {
    frame(b'C', &[&com.to_bytes()])
}

pub fn decode_commitment(b: &[u8]) -> anyhow::Result<Commitment> {
    Ok(HmCommitment::from_bytes(
        payload(b, b'C', COMMITMENT_BYTES)?.try_into()?,
    ))
}

pub fn encode_response(response: &Response) -> Vec<u8> {
    frame(b'S', &[&response.write()])
}

pub fn decode_response(b: &[u8]) -> anyhow::Result<Response> {
    Response::read(payload(b, b'S', XMSS_SIG_BYTES)?).context("invalid XMSS encoding")
}

/// Fill `out` from the OS random source (re-exported for the CLI).
pub fn fill_random(out: &mut [u8]) {
    random_bytes(out)
}
