//! The non-interactive VOLE-in-the-head proof (C++ `proof.cpp`):
//! FAEST's VOLE commitment, consistency check and degree-`D` QuickSilver
//! with the blind-XMSS statement in place of the AES relation.

use crate::engine::{self, Engine, Native};
use crate::qs;
use crate::random::{random, random_bytes};
use crate::vole::{
    CHAL1_BYTES, CHAL2_BYTES, CHECK_BYTES, COMMIT_CHECK_BYTES, Params, check, commit, forest,
    transpose,
};
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

/// Sizes of a circuit for one proof degree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dims {
    pub primary_bytes: usize,
    pub witness_bits: usize,
    pub constraints: usize,
    pub permutations: usize,
}

/// A statement the VOLE-in-the-head proof covers: the blind-XMSS statement
/// of [`crate::circuit`] or the SLH-DSA one of [`crate::slh_circuit`].
pub trait Relation {
    /// The wire version, the first eight proof bytes; `tau`, `D` and the
    /// grinding bits follow.
    fn version(&self) -> [u8; 8];
    /// The transcript prefix before `tau`, `D`, the grinding bits and the tag.
    fn domain(&self, h: &mut Shake256);
    /// The public statement, absorbed into the first challenge.
    fn absorb(&self, h: &mut Shake256);
    fn dims(&self, degree: usize) -> Dims;
    /// Run the circuit; the engine's cursor starts after the primary witness.
    fn evaluate<E: Engine>(&self, e: &mut E) -> anyhow::Result<()>;
}

/// Proof parameters. The default (`tau = 8`, `D = 64`, 16 grinding bits) is
/// the one the C++ backend built and the paper reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub tau: usize,
    pub degree: usize,
    pub grind: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            tau: 8,
            degree: 64,
            grind: 16,
        }
    }
}

/// Byte offsets of the proof fields.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub nonce: usize,
    pub commitment: usize,
    pub vole_check: usize,
    pub correction: usize,
    pub quicksilver: usize,
    pub opening: usize,
    pub delta: usize,
    pub counter: usize,
    pub size: usize,
}

impl Config {
    pub fn params(&self, dims: &Dims) -> Params {
        Params {
            tau: self.tau,
            grind: self.grind,
            degree: self.degree,
            witness_bits: dims.witness_bits,
        }
    }

    pub fn layout(&self, dims: &Dims) -> Layout {
        let p = self.params(dims);
        let nonce = 8 + 3;
        let commitment = nonce + 32;
        let vole_check = commitment + p.commit_bytes();
        let correction = vole_check + CHECK_BYTES;
        let quicksilver = correction + p.witness_bytes();
        let opening = quicksilver + p.qs_proof_bytes();
        let delta = opening + p.open_bytes();
        let counter = delta + 16;
        let size = counter + if self.grind > 0 { 4 } else { 0 };
        Layout {
            nonce,
            commitment,
            vole_check,
            correction,
            quicksilver,
            opening,
            delta,
            counter,
            size,
        }
    }

    fn header(&self, r: &impl Relation) -> [u8; 11] {
        let mut h = [0u8; 11];
        h[..8].copy_from_slice(&r.version());
        (h[8], h[9], h[10]) = (self.tau as u8, self.degree as u8, self.grind as u8);
        h
    }

    fn transcript(&self, r: &impl Relation, tag: u8) -> Shake256 {
        let mut h = Shake256::default();
        r.domain(&mut h);
        h.update(&[self.tau as u8, self.degree as u8, self.grind as u8, tag]);
        h
    }

    fn iv(&self, r: &impl Relation, nonce: &[u8]) -> u128 {
        let mut h = self.transcript(r, 0);
        h.update(nonce);
        u128::from_le_bytes(squeeze(h))
    }

    fn challenge1(
        &self,
        r: &impl Relation,
        nonce: &[u8],
        check: &[u8; COMMIT_CHECK_BYTES],
        commitment: &[u8],
        iv: u128,
    ) -> [u8; CHAL1_BYTES] {
        let mut h = self.transcript(r, 1);
        r.absorb(&mut h);
        h.update(nonce);
        h.update(check);
        h.update(commitment);
        h.update(&iv.to_le_bytes());
        squeeze(h)
    }

    fn challenge3_prefix(
        &self,
        r: &impl Relation,
        chal2: &[u8],
        qs_check: &[u8; 16],
        qs_proof: &[u8],
    ) -> Shake256 {
        let mut h = self.transcript(r, 3);
        h.update(chal2);
        h.update(qs_check);
        h.update(qs_proof);
        h
    }

    fn challenge3(&self, prefix: &Shake256, counter: u32) -> [u8; 16] {
        let mut h = prefix.clone();
        if self.grind > 0 {
            h.update(&counter.to_le_bytes());
        }
        squeeze(h)
    }

    fn grinding_passes(&self, delta: &[u8; 16]) -> bool {
        (128 - self.grind..128).all(|b| (delta[b / 8] >> (b % 8)) & 1 == 0)
    }

    fn check_counts(dims: &Dims, e: &impl Engine) -> anyhow::Result<()> {
        anyhow::ensure!(
            e.cursor() == dims.witness_bits
                && e.constraints() == dims.constraints
                && e.permutations() == dims.permutations,
            "circuit and VOLE parameters disagree: the circuit has {} witness bits, {} constraints and {} permutations",
            e.cursor(),
            e.constraints(),
            e.permutations()
        );
        Ok(())
    }

    /// The full witness: the primary witness followed by every allocated
    /// wire. Fails if the statement does not hold.
    pub fn witness(&self, r: &impl Relation, primary: &[u8]) -> anyhow::Result<Vec<u8>> {
        let dims = r.dims(self.degree);
        anyhow::ensure!(primary.len() == dims.primary_bytes, "primary witness size");
        let mut native = Native::new(primary.to_vec(), self.degree, true);
        r.evaluate(&mut native)?;
        if let Some(err) = native.error {
            anyhow::bail!("{err}");
        }
        Self::check_counts(&dims, &native)?;
        Ok(native.witness)
    }

    pub fn prove(&self, r: &impl Relation, primary: &[u8]) -> anyhow::Result<Vec<u8>> {
        let dims = r.dims(self.degree);
        let p = self.params(&dims);
        p.validate()?;
        let witness = self.witness(r, primary)?;
        let l = self.layout(&dims);
        let wb = p.witness_bytes();
        let mut proof = vec![0u8; l.size];
        proof[..11].copy_from_slice(&self.header(r));
        let seed = u128::from_le_bytes(random());
        random_bytes(&mut proof[l.nonce..l.nonce + 32]);
        let iv = self.iv(r, &proof[l.nonce..l.nonce + 32]);
        let pv = commit::commit(&p, seed, iv);
        proof[l.commitment..l.vole_check].copy_from_slice(&pv.commitment);
        let chal1 = self.challenge1(
            r,
            &proof[l.nonce..l.nonce + 32],
            &pv.check,
            &pv.commitment,
            iv,
        );
        let mut h2 = self.transcript(r, 2);
        h2.update(&chal1);
        let vc = check::sender(&p, &pv.u, &pv.v, &chal1, &mut h2);
        proof[l.vole_check..l.correction].copy_from_slice(&vc);
        let mut values = commit::block_bytes(&pv.u);
        for i in 0..wb {
            proof[l.correction + i] = values[i] ^ witness[i];
        }
        h2.update(&proof[l.correction..l.quicksilver]);
        let chal2: [u8; CHAL2_BYTES] = squeeze(h2);
        let macs = transpose::rows(&pv.v, p.col_blocks(), p.qs_rows());
        // Keep the independent VOLE masks that follow the witness.
        values[..wb].copy_from_slice(&witness);
        let mut auth = engine::Prover::new(
            qs::Prover::new(self.degree, &chal2),
            &values,
            &macs,
            dims.primary_bytes * 8,
            self.degree,
        );
        r.evaluate(&mut auth)?;
        Self::check_counts(&dims, &auth)?;
        let (qs_proof, qs_check) = auth.qs.finish(p.witness_bits, &macs, &values);
        proof[l.quicksilver..l.opening].copy_from_slice(&qs_proof);
        let h3 = self.challenge3_prefix(r, &chal2, &qs_check, &qs_proof);
        let mut counter = 0u32;
        let mut delta = self.challenge3(&h3, counter);
        while !self.grinding_passes(&delta) {
            counter = counter
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("Fiat-Shamir grinding counter exhausted"))?;
            delta = self.challenge3(&h3, counter);
        }
        if self.grind > 0 {
            proof[l.counter..l.size].copy_from_slice(&counter.to_le_bytes());
        }
        proof[l.opening..l.delta].copy_from_slice(&forest::open(&p, &pv.forest, &delta));
        proof[l.delta..l.counter].copy_from_slice(&delta);
        Ok(proof)
    }

    pub fn verify(&self, r: &impl Relation, proof: &[u8]) -> bool {
        self.try_verify(r, proof).unwrap_or(false)
    }

    fn try_verify(&self, r: &impl Relation, proof: &[u8]) -> anyhow::Result<bool> {
        let dims = r.dims(self.degree);
        let p = self.params(&dims);
        p.validate()?;
        let l = self.layout(&dims);
        if proof.len() != l.size || proof[..11] != self.header(r) {
            return Ok(false);
        }
        let delta: [u8; 16] = proof[l.delta..l.counter].try_into()?;
        if !self.grinding_passes(&delta) {
            return Ok(false);
        }
        let nonce = &proof[l.nonce..l.commitment];
        let commitment = &proof[l.commitment..l.vole_check];
        let iv = self.iv(r, nonce);
        let Some((mut q, check_hash)) =
            commit::reconstruct(&p, iv, &delta, commitment, &proof[l.opening..l.delta])
        else {
            return Ok(false);
        };
        let chal1 = self.challenge1(r, nonce, &check_hash, commitment, iv);
        let mut h2 = self.transcript(r, 2);
        h2.update(&chal1);
        // The sender hashes u-tilde as its first column; the receiver
        // absorbs it explicitly.
        let vc: [u8; CHECK_BYTES] = proof[l.vole_check..l.correction].try_into()?;
        h2.update(&vc);
        check::receiver(&p, &q, &delta, &chal1, &vc, &mut h2);
        let correction = &proof[l.correction..l.quicksilver];
        h2.update(correction);
        let chal2: [u8; CHAL2_BYTES] = squeeze(h2);
        commit::apply_correction(&p, &mut q, &delta, correction);
        let keys = transpose::rows(&q, p.col_blocks(), p.qs_rows());
        let qs = qs::Verifier::new(self.degree, &chal2, u128::from_le_bytes(delta));
        let mut auth = engine::Verifier::new(qs, &keys, dims.primary_bytes * 8, self.degree);
        r.evaluate(&mut auth)?;
        Self::check_counts(&dims, &auth)?;
        let qs_proof = &proof[l.quicksilver..l.opening];
        let qs_check = auth.qs.finish(p.witness_bits, &keys, qs_proof);
        let counter = if self.grind > 0 {
            u32::from_le_bytes(proof[l.counter..l.size].try_into()?)
        } else {
            0
        };
        let expected = self.challenge3(
            &self.challenge3_prefix(r, &chal2, &qs_check, qs_proof),
            counter,
        );
        Ok(expected
            .iter()
            .zip(&delta)
            .fold(0u8, |d, (a, b)| d | (a ^ b))
            == 0)
    }
}

fn squeeze<const N: usize>(h: Shake256) -> [u8; N] {
    let mut out = [0u8; N];
    h.finalize_xof().read(&mut out);
    out
}
