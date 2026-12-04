//! The blind signature with pure SLH-DSA-SHAKE (empty context) underneath,
//! on SHAKE256 alone (C++ `slh_protocol.cpp`): the HM commitment
//! under [`SLH_SHAKE_TAGS`], a signature on its digest `d`, and a VOLEitH
//! proof of [`crate::slh_circuit`]. SLH-DSA is the shared native one in its
//! SHAKE family.

use crate::circuit::{A_BYTES, R_BYTES};
use crate::proof::Config;
use crate::protocol::{Commitment, decode_opening, encode_opening};
use crate::random::random;
use crate::slh_circuit::{SlhStatement, params_ok};
use anyhow::{bail, ensure};
use blind_signatures_native::commitment::{
    COMMITMENT_BYTES, CommitHash, GhashElement, N_LINES, N_NONCE, hm_commit_digest,
};
use blind_signatures_native::shake::SLH_SHAKE_TAGS;
use blind_signatures_native::slh::native::{HashFamily, SlhKey, SlhSignature, slh_verify_with};
use blind_signatures_native::slh::params::{N, SLH_DSA_SHA2_128_24, SlhParams};

/// SLH-DSA-SHAKE-128-24 (SP 800-230): the parameters of SLH-DSA-SHA2-128-24
/// in the SHAKE family.
pub const SHAKE_128_24: SlhParams = SlhParams {
    name: "SLH-DSA-SHAKE-128-24",
    ..SLH_DSA_SHA2_128_24
};

/// The toy sets of binius64's SLH-DSA tests.
pub const TOY_W4: SlhParams = SlhParams {
    name: "toy-w4-d1",
    h: 6,
    d: 1,
    hp: 6,
    a: 5,
    k: 6,
    lg_w: 2,
    m: 5,
};
pub const TOY_W16: SlhParams = SlhParams {
    name: "toy-w16-d3",
    h: 6,
    d: 3,
    hp: 2,
    a: 4,
    k: 5,
    lg_w: 4,
    m: 5,
};

const FAMILY: HashFamily = HashFamily::Shake;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlhPublicKey {
    pub pk_seed: [u8; N],
    pub pk_root: [u8; N],
}

/// The FIPS 205 secret key: what the signer needs to rebuild its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlhSecretKey {
    pub sk_seed: [u8; N],
    pub sk_prf: [u8; N],
    pub pk_seed: [u8; N],
    pub pk_root: [u8; N],
}

impl SlhSecretKey {
    pub fn public_key(&self) -> SlhPublicKey {
        SlhPublicKey {
            pk_seed: self.pk_seed,
            pk_root: self.pk_root,
        }
    }
}

impl Drop for SlhSecretKey {
    fn drop(&mut self) {
        for b in self.sk_seed.iter_mut().chain(self.sk_prf.iter_mut()) {
            // SAFETY: `b` is a valid, aligned byte of `self`.
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlhUserState {
    /// `m_hat`.
    pub digest: [u8; 32],
    pub r: [GhashElement; N_NONCE],
    pub commitment: Commitment,
}

pub struct SlhSigner {
    key: SlhKey,
}

impl SlhSigner {
    /// Algorithm 18 from explicit seeds; key generation computes the top tree.
    pub fn new(
        p: &SlhParams,
        sk_seed: &[u8; N],
        sk_prf: &[u8; N],
        pk_seed: &[u8; N],
    ) -> anyhow::Result<SlhSigner> {
        ensure!(params_ok(p), "SLH-DSA parameters");
        Ok(SlhSigner {
            key: SlhKey::keygen_internal_with(*p, FAMILY, sk_seed, sk_prf, pk_seed),
        })
    }

    /// Rebuilds a stored key; fails unless it yields the stored PK.root.
    pub fn from_secret(p: &SlhParams, sk: &SlhSecretKey) -> anyhow::Result<SlhSigner> {
        let s = SlhSigner::new(p, &sk.sk_seed, &sk.sk_prf, &sk.pk_seed)?;
        ensure!(
            s.key.pk_root == sk.pk_root,
            "SLH-DSA secret key does not yield its PK.root"
        );
        Ok(s)
    }

    pub fn generate(p: &SlhParams) -> anyhow::Result<SlhSigner> {
        let seeds: [u8; 48] = random();
        SlhSigner::new(
            p,
            seeds[..16].try_into()?,
            seeds[16..32].try_into()?,
            seeds[32..].try_into()?,
        )
    }

    /// Resumes a stored key from `top_cache` without key generation; `None`
    /// unless the levels form its top tree's upper part, rooted at PK.root.
    pub fn from_cache(
        p: &SlhParams,
        sk: &SlhSecretKey,
        first: u32,
        levels: &[u8],
    ) -> Option<SlhSigner> {
        let first = first as usize;
        if !params_ok(p) || first > p.hp || levels.len() != ((2usize << (p.hp - first)) - 1) * N {
            return None;
        }
        let mut split = Vec::with_capacity(p.hp - first + 1);
        let mut at = 0;
        for k in 0..=p.hp - first {
            let n = (1usize << (p.hp - first - k)) * N;
            split.push(
                levels[at..at + n]
                    .chunks_exact(N)
                    .map(|c| c.try_into().unwrap())
                    .collect(),
            );
            at += n;
        }
        let key = SlhKey::from_top_cache(
            *p,
            FAMILY,
            &sk.sk_seed,
            &sk.sk_prf,
            &sk.pk_seed,
            &sk.pk_root,
            first,
            split,
        )?;
        Some(SlhSigner { key })
    }

    /// The stored levels of the top-layer tree, from height `top_first` up.
    pub fn top_cache(&self) -> Vec<u8> {
        self.key
            .top_cache()
            .1
            .iter()
            .flat_map(|l| l.as_flattened().iter().copied())
            .collect()
    }
    pub fn top_first(&self) -> u32 {
        self.key.top_cache().0 as u32
    }
    pub fn params(&self) -> &SlhParams {
        &self.key.ctx.p
    }
    pub fn public_key(&self) -> SlhPublicKey {
        SlhPublicKey {
            pk_seed: self.key.ctx.pk_seed,
            pk_root: self.key.pk_root,
        }
    }
    pub fn secret_key(&self) -> SlhSecretKey {
        SlhSecretKey {
            sk_seed: self.key.sk_seed,
            sk_prf: self.key.sk_prf,
            pk_seed: self.key.ctx.pk_seed,
            pk_root: self.key.pk_root,
        }
    }

    /// The signer's round: a hedged pure signature on `d = H(TAG_DIGEST || com)`.
    pub fn sign(&self, com: &Commitment) -> Vec<u8> {
        let d = SLH_SHAKE_TAGS.com_digest(com);
        let addrnd: [u8; N] = random();
        self.key.sign(&d, Some(&addrnd)).to_bytes()
    }
}

/// Pure SLH-DSA-SHAKE verification with an empty context.
pub fn slh_verify(p: &SlhParams, pk: &SlhPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    SlhSignature::from_bytes(p, sig)
        .is_some_and(|sig| slh_verify_with(*p, FAMILY, &pk.pk_seed, &pk.pk_root, msg, &sig))
}

pub fn message_digest(message: &[u8]) -> [u8; 32] {
    SLH_SHAKE_TAGS.message_hash(message)
}

/// `d`, the message the signer signs.
pub fn commitment_digest(com: &Commitment) -> [u8; 32] {
    SLH_SHAKE_TAGS.com_digest(com)
}

fn hm_commit(
    m_hat: &[u8; 32],
    a: &[[GhashElement; N_NONCE]; N_LINES],
    r: &[GhashElement; N_NONCE],
) -> Commitment {
    hm_commit_digest(m_hat, a, r, SLH_SHAKE_TAGS.nonce_hash(r))
}

pub fn commit(message: &[u8]) -> SlhUserState {
    let digest = message_digest(message);
    let r = core::array::from_fn(|_| random());
    let a = core::array::from_fn(|_| core::array::from_fn(|_| random()));
    SlhUserState {
        digest,
        r,
        commitment: hm_commit(&digest, &a, &r),
    }
}

pub fn statement(p: &SlhParams, pk: &SlhPublicKey, m_hat: &[u8; 32]) -> SlhStatement {
    SlhStatement {
        params: *p,
        message: *m_hat,
        pk_seed: pk.pk_seed,
        pk_root: pk.pk_root,
    }
}

/// `r || a || SIG`; fails unless the signature verifies.
pub fn primary_witness(
    p: &SlhParams,
    state: &SlhUserState,
    pk: &SlhPublicKey,
    sig: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let a = &state.commitment.a;
    ensure!(
        hm_commit(&state.digest, a, &state.r) == state.commitment,
        "inconsistent HM opening"
    );
    let d = SLH_SHAKE_TAGS.com_digest(&state.commitment);
    ensure!(
        slh_verify(p, pk, &d, sig),
        "invalid SLH-DSA signer response"
    );
    let mut primary = Vec::with_capacity(R_BYTES + A_BYTES + sig.len());
    primary.extend_from_slice(state.r.as_flattened());
    primary.extend_from_slice(a.as_flattened().as_flattened());
    primary.extend_from_slice(sig);
    Ok(primary)
}

pub fn unblind(
    cfg: &Config,
    p: &SlhParams,
    state: &SlhUserState,
    pk: &SlhPublicKey,
    sig: &[u8],
) -> anyhow::Result<Vec<u8>> {
    cfg.prove(
        &statement(p, pk, &state.digest),
        &primary_witness(p, state, pk, sig)?,
    )
}

pub fn verify_signature(
    cfg: &Config,
    p: &SlhParams,
    pk: &SlhPublicKey,
    message: &[u8],
    proof: &[u8],
) -> bool {
    cfg.verify(&statement(p, pk, &message_digest(message)), proof)
}

// Artefact files of the stateless scheme, framed as in protocol.rs
// ("HBVO001" and a kind byte). The kinds are the lower-case letters of their
// stateful counterparts: 'k' secret key, 'p' public key, 'u' user state and
// 's' signer response. Keys and responses then name the parameter set in one
// byte; only SLH-DSA-SHAKE-128-24 has one. The commitment keeps kind 'C'.

const MAGIC: &[u8; 7] = b"HBVO001";
pub const ARTIFACT_HEADER: usize = 8;

fn set_id(p: &SlhParams) -> anyhow::Result<u8> {
    ensure!(
        p.name == SHAKE_128_24.name,
        "no artifact identifier for {}",
        p.name
    );
    Ok(1)
}

/// The kind byte of a framed artefact.
pub fn artifact_kind(b: &[u8]) -> Option<u8> {
    (b.len() >= ARTIFACT_HEADER && &b[..7] == MAGIC).then(|| b[7])
}

fn frame(kind: u8, p: Option<&SlhParams>, payload: &[&[u8]]) -> anyhow::Result<Vec<u8>> {
    let mut b = MAGIC.to_vec();
    b.push(kind);
    if let Some(p) = p {
        b.push(set_id(p)?);
    }
    for x in payload {
        b.extend_from_slice(x);
    }
    Ok(b)
}

fn payload<'a>(b: &'a [u8], kind: u8, p: Option<&SlhParams>, n: usize) -> anyhow::Result<&'a [u8]> {
    let head = ARTIFACT_HEADER + p.is_some() as usize;
    let set_ok = match p {
        Some(p) => b.get(8).copied() == Some(set_id(p)?),
        None => true,
    };
    if b.len() != head + n || artifact_kind(b) != Some(kind) || !set_ok {
        bail!("wrong artifact type, version, parameter set or length");
    }
    Ok(&b[head..])
}

impl SlhSecretKey {
    pub fn encode(&self, p: &SlhParams) -> anyhow::Result<Vec<u8>> {
        frame(
            b'k',
            Some(p),
            &[&self.sk_seed, &self.sk_prf, &self.pk_seed, &self.pk_root],
        )
    }
    pub fn decode(p: &SlhParams, b: &[u8]) -> anyhow::Result<SlhSecretKey> {
        let q = payload(b, b'k', Some(p), 64)?;
        Ok(SlhSecretKey {
            sk_seed: q[..16].try_into()?,
            sk_prf: q[16..32].try_into()?,
            pk_seed: q[32..48].try_into()?,
            pk_root: q[48..].try_into()?,
        })
    }
}

impl SlhPublicKey {
    pub fn encode(&self, p: &SlhParams) -> anyhow::Result<Vec<u8>> {
        frame(b'p', Some(p), &[&self.pk_seed, &self.pk_root])
    }
    pub fn decode(p: &SlhParams, b: &[u8]) -> anyhow::Result<SlhPublicKey> {
        let q = payload(b, b'p', Some(p), 32)?;
        Ok(SlhPublicKey {
            pk_seed: q[..16].try_into()?,
            pk_root: q[16..].try_into()?,
        })
    }
}

impl SlhUserState {
    pub fn encode(&self) -> Vec<u8> {
        frame(
            b'u',
            None,
            &[&encode_opening(&self.digest, &self.r, &self.commitment)],
        )
        .unwrap()
    }
    pub fn decode(b: &[u8]) -> anyhow::Result<SlhUserState> {
        let (digest, r, commitment) =
            decode_opening(payload(b, b'u', None, 32 + R_BYTES + COMMITMENT_BYTES)?)?;
        Ok(SlhUserState {
            digest,
            r,
            commitment,
        })
    }
}

pub fn encode_response(p: &SlhParams, sig: &[u8]) -> anyhow::Result<Vec<u8>> {
    ensure!(sig.len() == p.sig_bytes(), "SLH-DSA signature length");
    frame(b's', Some(p), &[sig])
}

pub fn decode_response(p: &SlhParams, b: &[u8]) -> anyhow::Result<Vec<u8>> {
    Ok(payload(b, b's', Some(p), p.sig_bytes())?.to_vec())
}
