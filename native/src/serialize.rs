//! Canonical protocol encodings. Integer fields are little-endian; XMSS
//! signatures omit recomputable public-key data, and blind signatures contain
//! only the proof transcript.

use crate::commitment::{COMMITMENT_BYTES, CommitmentOpening, HmCommitment};
use crate::hashes::{Digest, LOG_LIFETIME, Message, RANDOMNESS_LEN, Randomness};
#[derive(Debug, Clone)]
pub struct UserState {
    pub opening: CommitmentOpening,
    pub com: HmCommitment,
}

use crate::wots::{LEN, PK_SEED_BYTES, SK_SEED_BYTES};
use crate::xmss::{N, XmssSignature, xmss_expand};

pub const SIGNER_KEY_BYTES: usize = SK_SEED_BYTES + 8;

pub const SIGNER_PUB_BYTES: usize = N;

#[derive(Debug, Clone)]
pub struct SignerKey {
    pub sk_seed: [u8; SK_SEED_BYTES],
    pub next_leaf: u64,
}

pub fn write_signer_keys(
    keys: &[SignerKey],
    pk_seed: &[u8; PK_SEED_BYTES],
    height: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(keys.len() * SIGNER_KEY_BYTES + PK_SEED_BYTES + 1);
    for k in keys {
        out.extend_from_slice(&k.sk_seed);
    }
    out.extend_from_slice(pk_seed);
    out.push(u8::try_from(height).expect("height fits a byte"));
    for k in keys {
        out.extend_from_slice(&k.next_leaf.to_le_bytes());
    }
    debug_assert_eq!(out.len(), keys.len() * SIGNER_KEY_BYTES + PK_SEED_BYTES + 1);
    out
}

pub fn read_signer_keys(buf: &[u8]) -> Option<(Vec<SignerKey>, [u8; PK_SEED_BYTES], usize)> {
    let n = signer_count(buf.len().checked_sub(1)?, SIGNER_KEY_BYTES)?;
    let (seeds, rest) = buf.split_at(n * SK_SEED_BYTES);
    let (pk_seed, rest) = rest.split_at(PK_SEED_BYTES);
    let (height, leaves) = rest.split_first()?;
    let height = usize::from(*height);
    if !(1..=LOG_LIFETIME).contains(&height) {
        return None;
    }

    let keys = (0..n)
        .map(|i| SignerKey {
            sk_seed: seeds[i * SK_SEED_BYTES..(i + 1) * SK_SEED_BYTES]
                .try_into()
                .expect("SK_SEED_BYTES"),
            next_leaf: u64::from_le_bytes(
                leaves[i * 8..(i + 1) * 8].try_into().expect("eight bytes"),
            ),
        })
        .collect();
    Some((keys, pk_seed.try_into().expect("PK_SEED_BYTES"), height))
}

/// The public key: every signer's root, then the shared pk_seed and height.
pub fn write_signer_pub(
    roots: &[[u8; N]],
    pk_seed: &[u8; PK_SEED_BYTES],
    height: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(roots.len() * SIGNER_PUB_BYTES + PK_SEED_BYTES + 1);
    for root in roots {
        out.extend_from_slice(root);
    }
    out.extend_from_slice(pk_seed);
    out.push(u8::try_from(height).expect("height fits a byte"));
    out
}

pub fn read_signer_pub(buf: &[u8]) -> Option<(Vec<[u8; N]>, [u8; PK_SEED_BYTES], usize)> {
    let (height, body) = buf.split_last()?;
    let height = usize::from(*height);
    if !(1..=LOG_LIFETIME).contains(&height) {
        return None;
    }
    let n = signer_count(body.len(), SIGNER_PUB_BYTES)?;
    let (root_bytes, pk_seed) = body.split_at(n * N);
    let roots = root_bytes
        .chunks_exact(N)
        .map(|c| c.try_into().expect("N bytes"))
        .collect();
    Some((roots, pk_seed.try_into().expect("PK_SEED_BYTES"), height))
}

fn signer_count(len: usize, per: usize) -> Option<usize> {
    let body = len.checked_sub(PK_SEED_BYTES)?;
    if body == 0 || body % per != 0 {
        return None;
    }
    Some(body / per)
}

pub fn write_commitment(com: &HmCommitment) -> Vec<u8> {
    com.to_bytes().to_vec()
}

pub fn read_commitment(buf: &[u8]) -> Option<HmCommitment> {
    let bytes: &[u8; COMMITMENT_BYTES] = buf.try_into().ok()?;
    Some(HmCommitment::from_bytes(bytes))
}

pub fn write_user_state(state: &UserState) -> Vec<u8> {
    let msg = &state.opening.msg;
    let mut out = Vec::with_capacity(4 + msg.len() + COMMITMENT_BYTES + 6 * 16);
    out.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    out.extend_from_slice(msg);
    out.extend_from_slice(&state.com.to_bytes());
    for r_i in &state.opening.r {
        out.extend_from_slice(r_i);
    }
    out
}

pub fn read_user_state(buf: &[u8]) -> Option<UserState> {
    let r_bytes = state_nonce_bytes();
    if buf.len() < 4 + COMMITMENT_BYTES + r_bytes {
        return None;
    }
    let msg_len = u32::from_le_bytes(buf[..4].try_into().ok()?) as usize;
    if buf.len() != 4 + msg_len + COMMITMENT_BYTES + r_bytes {
        return None;
    }
    let msg = buf[4..4 + msg_len].to_vec();
    let com_bytes: &[u8; COMMITMENT_BYTES] = buf[4 + msg_len..4 + msg_len + COMMITMENT_BYTES]
        .try_into()
        .ok()?;
    let r_start = 4 + msg_len + COMMITMENT_BYTES;
    let r = std::array::from_fn(|i| {
        buf[r_start + i * 16..r_start + (i + 1) * 16]
            .try_into()
            .expect("sixteen bytes")
    });
    Some(UserState {
        opening: CommitmentOpening { msg, r },
        com: HmCommitment::from_bytes(com_bytes),
    })
}

fn state_nonce_bytes() -> usize {
    crate::commitment::N_NONCE * crate::commitment::N_FE
}

pub const XMSS_SIG_BYTES: usize = 4 + RANDOMNESS_LEN + LEN * N + LOG_LIFETIME * N;

pub fn write_xmss_sig(sig: &XmssSignature) -> Vec<u8> {
    let mut out = Vec::with_capacity(XMSS_SIG_BYTES);
    out.extend_from_slice(&sig.epoch.to_le_bytes());
    out.extend_from_slice(&sig.randomness);
    for tip in &sig.chain_tips {
        out.extend_from_slice(tip);
    }
    for node in &sig.merkle_path {
        out.extend_from_slice(node);
    }

    debug_assert_eq!(out.len(), XMSS_SIG_BYTES);
    out
}

pub fn read_xmss_sig(
    buf: &[u8],
    pk_seed: &[u8; PK_SEED_BYTES],
    height: usize,
    message: &Message,
) -> Option<XmssSignature> {
    if buf.len() != XMSS_SIG_BYTES {
        return None;
    }
    let (epoch_bytes, rest) = buf.split_at(4);
    let epoch = u32::from_le_bytes(epoch_bytes.try_into().ok()?);
    let (randomness, rest) = rest.split_at(RANDOMNESS_LEN);
    let randomness: Randomness = randomness.try_into().ok()?;
    let (tip_bytes, path_bytes) = rest.split_at(LEN * N);

    let digest_at = |bytes: &[u8], i: usize| -> Digest {
        bytes[i * N..(i + 1) * N].try_into().expect("N bytes")
    };
    let chain_tips: [Digest; LEN] = std::array::from_fn(|i| digest_at(tip_bytes, i));
    let merkle_path: [Digest; LOG_LIFETIME] = std::array::from_fn(|i| digest_at(path_bytes, i));

    xmss_expand(
        pk_seed,
        height,
        epoch,
        &randomness,
        chain_tips,
        merkle_path,
        message,
    )
}

pub fn write_xmss_sigs(sigs: &[XmssSignature]) -> Vec<u8> {
    let mut out = Vec::with_capacity(sigs.len() * XMSS_SIG_BYTES);
    for sig in sigs {
        out.extend_from_slice(&write_xmss_sig(sig));
    }
    out
}

pub fn read_xmss_sigs(
    buf: &[u8],
    pk_seed: &[u8; PK_SEED_BYTES],
    height: usize,
    message: &Message,
) -> Option<Vec<XmssSignature>> {
    if buf.is_empty() || buf.len() % XMSS_SIG_BYTES != 0 {
        return None;
    }
    buf.chunks_exact(XMSS_SIG_BYTES)
        .map(|c| read_xmss_sig(c, pk_seed, height, message))
        .collect()
}
