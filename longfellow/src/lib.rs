//! Blind signatures and multisignatures over Longfellow v2's standalone binary proof.
mod archive;
mod compile;
mod layout;
mod slh;
mod xmss;
use anyhow::{Result, anyhow, ensure};
use blind_signatures_native::{
    commitment::{CommitTags, HmCommitment, XMSS_TAGS, tag_midstate},
    slh::{commit::SLH_TAGS, native::pk_seed_midstate, params::SLH_DSA_SHA2_128_24},
    ts_xmss::{Digest, PublicParam, hashing::tree_midstate},
    xmss::XmssSignature,
};
use compile::{Field, Relation};
use layout::{Bits, Builder, state};
use longfellow_zk::runtime::{
    algebra::range_interpolation::BinaryInterpolatorFactory,
    random::SecureRandomEngine,
    v2::{
        proto::{polygero::PolygeroConfig, zk::ZkProof},
        transcript::Opened,
        zk::{ZkProver, ZkVerifier},
    },
};
pub type Opening = [[u8; 16]; 6];

/// The entries of Longfellow's rate-1/7 Polygero catalog (`zk_tool`'s
/// `RATE7_PROFILES`, n = 7k) that these circuits use.
const RATE7: [(usize, usize, usize); 6] = [
    (512, 18, 87),
    (768, 26, 94),
    (896, 31, 94),
    (1152, 39, 95),
    (1408, 48, 95),
    (1536, 52, 95),
];

fn rate7(k: usize) -> PolygeroConfig {
    let &(k, s, t) = RATE7
        .iter()
        .find(|entry| entry.0 == k)
        .expect("profile outside the rate-7 catalog");
    PolygeroConfig { k, s, n: 7 * k, t }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Xmss,
    Slh,
}
impl Scheme {
    pub fn tags(self) -> &'static CommitTags {
        match self {
            Self::Xmss => &XMSS_TAGS,
            Self::Slh => &SLH_TAGS,
        }
    }
    /// Identity of the archived single-signer circuit.
    pub fn circuit_id(self) -> [u8; 32] {
        match self {
            Self::Xmss => [
                0x58, 0x2e, 0xa9, 0x19, 0x6a, 0x72, 0x27, 0x1d, 0xdc, 0xcd, 0xcf, 0x9e, 0x9c, 0x06,
                0xe5, 0x11, 0xa6, 0xc5, 0x1a, 0x93, 0xdc, 0x52, 0x7e, 0x2a, 0xc0, 0xbd, 0xc3, 0xac,
                0x3d, 0xf4, 0x07, 0x99,
            ],
            Self::Slh => [
                0xe4, 0xa9, 0xdd, 0xaf, 0x03, 0x85, 0x59, 0xcb, 0x8c, 0x3a, 0x28, 0xfa, 0xb8, 0xf4,
                0x10, 0xcb, 0xc6, 0xe7, 0x82, 0x06, 0x6f, 0x61, 0xd3, 0x28, 0xa2, 0x0d, 0x8e, 0x56,
                0x72, 0xfb, 0x74, 0xb4,
            ],
        }
    }
    /// Pinned Polygero profile for a single signer.
    pub fn profile(self) -> PolygeroConfig {
        match self {
            Self::Xmss => rate7(512),
            Self::Slh => rate7(768),
        }
    }
    fn archive_digest(self) -> [u8; 32] {
        match self {
            Self::Xmss => [
                0xb5, 0x5a, 0xcc, 0xbc, 0x9a, 0x7b, 0xaa, 0xa9, 0xd2, 0xe9, 0xea, 0xd2, 0x88, 0x90,
                0x46, 0x63, 0xc7, 0x28, 0x17, 0x72, 0xd0, 0xe4, 0xd7, 0x2f, 0x95, 0xf3, 0x75, 0x4b,
                0x0c, 0xe0, 0x9a, 0x17,
            ],
            Self::Slh => [
                0xc4, 0x7a, 0xee, 0x6f, 0x51, 0x10, 0x54, 0x1b, 0x66, 0x5f, 0x23, 0x21, 0x38, 0x37,
                0x3a, 0x66, 0x07, 0x36, 0x80, 0x7e, 0x04, 0x2a, 0xf3, 0xde, 0x0f, 0x36, 0xec, 0x41,
                0x69, 0x20, 0x34, 0xc6,
            ],
        }
    }
    fn context(self) -> &'static [u8] {
        match self {
            Self::Xmss => b"blind-xmss/h24/sha256/longfellow-v2/1",
            Self::Slh => b"blind-slh/sha2-128-24/longfellow-v2/1",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    Xmss {
        seed: PublicParam,
        root: Digest,
        height: usize,
    },
    Slh {
        seed: [u8; 16],
        root: [u8; 16],
    },
}
impl PublicKey {
    pub fn scheme(&self) -> Scheme {
        match self {
            Self::Xmss { .. } => Scheme::Xmss,
            Self::Slh { .. } => Scheme::Slh,
        }
    }
    fn key_inputs(&self, b: &mut Builder) -> Result<PublicWires> {
        let (seed, root, words, mask) = match self {
            Self::Xmss { seed, root, height } => {
                ensure!((1..=24).contains(height), "XMSS height out of range");
                (
                    seed.as_slice(),
                    root.as_slice(),
                    tree_midstate(seed),
                    Some(!((1u32 << height) - 1)),
                )
            }
            Self::Slh { seed, root } => (
                seed.as_slice(),
                root.as_slice(),
                pk_seed_midstate(seed),
                None,
            ),
        };
        let seed = b.bytes(seed);
        let root = b.bytes(root);
        let mid = b.bytes(&words.map(u32::to_le_bytes).concat());
        let mask = mask.map(|m| b.bytes(&m.to_le_bytes())).unwrap_or_default();
        Ok(PublicWires {
            seed,
            root,
            mid,
            mask,
        })
    }
}
struct PublicWires {
    seed: Bits,
    root: Bits,
    mid: Bits,
    mask: Bits,
}
#[derive(Clone, Copy)]
pub enum Signature<'s> {
    Xmss(&'s XmssSignature),
    Slh(&'s [u8]),
}
/// The ordered tuple of distinct authenticated keys is part of the statement.
pub fn validate_roster(keys: &[PublicKey]) -> Result<Scheme> {
    ensure!(
        (1..=MAX_SIGNERS).contains(&keys.len()),
        "expected 1 to {MAX_SIGNERS} signers"
    );
    let scheme = keys[0].scheme();
    for (i, key) in keys.iter().enumerate() {
        ensure!(!keys[..i].contains(key), "duplicate signer public key");
        ensure!(key.scheme() == scheme, "mixed signer schemes");
        if let (
            PublicKey::Xmss { seed, height, .. },
            PublicKey::Xmss {
                seed: shared,
                height: h,
                ..
            },
        ) = (key, &keys[0])
        {
            ensure!(
                seed == shared && height == h && (1..=24).contains(height),
                "XMSS signers need the same seed and tree height"
            );
        }
    }
    Ok(scheme)
}

fn public_inputs(
    b: &mut Builder,
    keys: &[PublicKey],
    digest: &[u8; 32],
) -> Result<(Bits, Vec<PublicWires>)> {
    let msg = b.bytes(digest);
    let wires = keys
        .iter()
        .map(|key| key.key_inputs(b))
        .collect::<Result<_>>()?;
    b.public = b.values.len();
    Ok((msg, wires))
}

fn build(
    keys: &[PublicKey],
    digest: &[u8; 32],
    com: &HmCommitment,
    r: &Opening,
    sigs: &[Signature],
    record: bool,
) -> Result<Builder> {
    let scheme = validate_roster(keys)?;
    ensure!(
        keys.len() == sigs.len(),
        "one signature required for each public key"
    );
    let mut b = Builder::new(record);
    let (msg, public) = public_inputs(&mut b, keys, digest)?;
    let d = commitment_digest(&mut b, scheme.tags(), &msg, com, r);
    // Every XMSS component reads these very same private wires.
    let epoch = match sigs[0] {
        Signature::Xmss(sig) => b.bytes(&sig.epoch.to_le_bytes()),
        Signature::Slh(_) => Vec::new(),
    };
    for (input, sig) in public.iter().zip(sigs) {
        match (scheme, sig) {
            (Scheme::Xmss, Signature::Xmss(sig)) => xmss::relation(
                &mut b,
                &input.seed,
                &input.root,
                &input.mid,
                &input.mask,
                &d,
                &epoch,
                sig,
            ),
            (Scheme::Slh, Signature::Slh(sig)) => {
                ensure!(
                    sig.len() == SLH_DSA_SHA2_128_24.sig_bytes(),
                    "incorrect SLH signature length"
                );
                slh::relation(
                    &mut b,
                    &SLH_DSA_SHA2_128_24,
                    &input.seed,
                    &input.root,
                    &input.mid,
                    &d,
                    sig,
                );
            }
            _ => anyhow::bail!("signature scheme mismatch"),
        }
    }
    Ok(b)
}
fn commitment_digest(
    b: &mut Builder,
    tags: &CommitTags,
    msg: &[layout::Wire],
    com: &HmCommitment,
    r: &Opening,
) -> Bits {
    let randomness = b.bytes(r.as_flattened());
    let a = b.bytes(com.a.as_flattened().as_flattened());
    let intercept = b.bytes(com.b.as_flattened());
    for k in 0..2 {
        let half = k * 128..(k + 1) * 128;
        b.affine_line(
            &intercept[half.clone()],
            &msg[half],
            &a[k * 768..(k + 1) * 768],
            &randomness,
        );
    }
    let y = b.sha(&state(tag_midstate(&tags.nonce)), 64, &randomness, 32);
    b.sha(
        &state(tag_midstate(&tags.digest)),
        64,
        &[a, intercept, y].concat(),
        32,
    )
}

/// Largest number of signers with measured in-memory circuit setup and pinned profiles.
pub const MAX_SIGNERS: usize = 32;

fn circuit_layout(scheme: Scheme, count: usize) -> Result<Builder> {
    ensure!(
        (1..=MAX_SIGNERS).contains(&count),
        "expected 1 to {MAX_SIGNERS} signers"
    );
    let raw = vec![0; SLH_DSA_SHA2_128_24.sig_bytes()];
    let xmss = XmssSignature {
        epoch: 0,
        public_param: Default::default(),
        randomness: Default::default(),
        chain_tips: [Digest::default(); 42],
        merkle_path: [Digest::default(); 24],
        root: Default::default(),
        height: 24,
    };
    let keys: Vec<_> = (0..count)
        .map(|i| {
            let id = (i as u128).to_le_bytes();
            match scheme {
                Scheme::Xmss => {
                    let mut root = Digest::default();
                    root[..16].copy_from_slice(&id);
                    PublicKey::Xmss {
                        seed: Default::default(),
                        root,
                        height: 24,
                    }
                }
                Scheme::Slh => PublicKey::Slh {
                    seed: [0; 16],
                    root: id,
                },
            }
        })
        .collect();
    let sig = match scheme {
        Scheme::Xmss => Signature::Xmss(&xmss),
        Scheme::Slh => Signature::Slh(&raw),
    };
    build(
        &keys,
        &[0; 32],
        &HmCommitment::from_bytes(&[0; 256]),
        &[[0; 16]; 6],
        &vec![sig; count],
        true,
    )
}

/// Multi-signer circuits are built locally from the scheme and the number of signers.
/// Both roles can retain their compiled setup across many messages and key tuples.
pub struct MultiSetup {
    circuit: Relation,
    scheme: Scheme,
    count: usize,
}
impl MultiSetup {
    pub fn compile(scheme: Scheme, count: usize) -> Result<Self> {
        let circuit = if count == 1 {
            Setup::compile(scheme)?.circuit
        } else {
            let mut b = circuit_layout(scheme, count)?;
            compile::instantiate(b.wiring.take().unwrap(), b.values.len(), b.public)
        };
        Ok(Self {
            scheme,
            count,
            circuit,
        })
    }
    fn profile(&self) -> PolygeroConfig {
        // Rate-7 catalog minima for the actual committed-cell count at each number of signers.
        if self.count == 1 {
            return self.scheme.profile();
        }
        // Above sixteen signers the counts are interpolated from the measured ones.
        rate7(match (self.scheme, self.count) {
            (Scheme::Xmss, 2) => 768,
            (Scheme::Xmss, 3) => 896,
            (Scheme::Xmss, 4..=6) => 1152,
            (Scheme::Xmss, 7..=9) => 1408,
            (Scheme::Slh, 2) => 1152,
            (Scheme::Slh, 3) => 1408,
            _ => 1536,
        })
    }
    fn context(&self) -> Vec<u8> {
        let mut domain = self.scheme.context().to_vec();
        if self.count > 1 {
            domain.extend_from_slice(b"/multisig/");
            domain.extend_from_slice(&(self.count as u32).to_le_bytes());
        }
        domain
    }
    pub fn prover(self) -> Result<Prover> {
        let f = Field::new();
        let domain = BinaryInterpolatorFactory::full_field(&f);
        let context = self.context();
        let profile = self.profile();
        let prover = ZkProver::new(self.circuit, profile, &domain).map_err(|e| anyhow!(e))?;
        Ok(Prover {
            prover,
            scheme: self.scheme,
            count: self.count,
            context,
        })
    }
    pub fn verifier(self) -> Result<Verifier> {
        let f = Field::new();
        let domain = BinaryInterpolatorFactory::full_field(&f);
        let context = self.context();
        let profile = self.profile();
        let verifier =
            ZkVerifier::new(self.circuit, profile, &domain).map_err(|e| anyhow!("{e:?}"))?;
        Ok(Verifier {
            verifier,
            scheme: self.scheme,
            count: self.count,
            context,
        })
    }
}
/// Deterministic circuit and the archive that reproduces it for either role.
pub struct Setup {
    circuit: Relation,
    encoded: Vec<u8>,
    scheme: Scheme,
}

impl Setup {
    pub fn compile(scheme: Scheme) -> Result<Self> {
        let mut b = circuit_layout(scheme, 1)?;
        let (circuit, encoded) =
            archive::compile(scheme, b.wiring.take().unwrap(), b.values.len(), b.public)?;
        ensure!(
            circuit.id == scheme.circuit_id(),
            "compiled circuit changed"
        );
        Ok(Self {
            circuit,
            encoded,
            scheme,
        })
    }
    pub fn id(&self) -> [u8; 32] {
        self.circuit.id
    }
    /// Source input bits, total wires across layers, and total gate terms.
    pub fn geometry(&self) -> (usize, usize, usize) {
        let raw = &self.circuit.raw;
        (
            raw.ninput,
            raw.noutput + raw.layers.iter().map(|l| l.nw).sum::<usize>(),
            raw.layers
                .iter()
                .map(|l| l.linear.num_terms() + l.quadratic.num_terms() + l.constant.num_terms())
                .sum(),
        )
    }
    pub fn encode(&self) -> &[u8] {
        &self.encoded
    }
    /// Authenticate the archive before decoding and check the reconstructed circuit ID.
    pub fn load(scheme: Scheme, bytes: &[u8]) -> Result<Self> {
        use sha2::{Digest, Sha256};
        ensure!(
            <[u8; 32]>::from(Sha256::digest(bytes)) == scheme.archive_digest(),
            "unexpected circuit archive digest"
        );
        let circuit = archive::decode(scheme, bytes, scheme.circuit_id())?;
        Ok(Self {
            scheme,
            circuit,
            encoded: bytes.to_vec(),
        })
    }
    pub fn prover(self) -> Result<Prover> {
        MultiSetup::from(self).prover()
    }
    pub fn verifier(self) -> Result<Verifier> {
        MultiSetup::from(self).verifier()
    }
}
impl From<Setup> for MultiSetup {
    fn from(setup: Setup) -> Self {
        Self {
            circuit: setup.circuit,
            scheme: setup.scheme,
            count: 1,
        }
    }
}
pub struct Prover {
    prover: ZkProver<Field>,
    scheme: Scheme,
    count: usize,
    context: Vec<u8>,
}
impl Prover {
    pub fn prove(
        &self,
        pk: &PublicKey,
        digest: &[u8; 32],
        com: &HmCommitment,
        r: &Opening,
        sig: Signature,
    ) -> Result<Vec<u8>> {
        self.prepare(pk, digest, com, r, sig)?.prove()
    }
    pub fn prepare(
        &self,
        pk: &PublicKey,
        digest: &[u8; 32],
        com: &HmCommitment,
        r: &Opening,
        sig: Signature,
    ) -> Result<PreparedWitness<'_>> {
        self.prepare_multi(std::slice::from_ref(pk), digest, com, r, &[sig])
    }
    /// Produce one proof for the ordered key tuple and the component signatures on one commitment.
    pub fn prove_multi(
        &self,
        keys: &[PublicKey],
        digest: &[u8; 32],
        com: &HmCommitment,
        r: &Opening,
        sigs: &[Signature],
    ) -> Result<Vec<u8>> {
        self.prepare_multi(keys, digest, com, r, sigs)?.prove()
    }
    pub fn prepare_multi(
        &self,
        keys: &[PublicKey],
        digest: &[u8; 32],
        com: &HmCommitment,
        r: &Opening,
        sigs: &[Signature],
    ) -> Result<PreparedWitness<'_>> {
        ensure!(
            keys.len() == self.count && keys.first().is_some_and(|k| k.scheme() == self.scheme),
            "wrong proving circuit"
        );
        ensure!(
            self.scheme.tags().nonce_hash(r) == com.y,
            "invalid commitment nonce hash"
        );
        if let Some(Signature::Xmss(first)) = sigs.first() {
            ensure!(
                sigs.iter()
                    .all(|s| matches!(s, Signature::Xmss(sig) if sig.epoch == first.epoch)),
                "XMSS signer epochs differ"
            );
        }
        let b = build(keys, digest, com, r, sigs, false)?;
        Ok(PreparedWitness {
            prover: self,
            builder: b,
        })
    }
    fn prove_assignment(&self, mut b: Builder) -> Result<Vec<u8>> {
        let f = Field::new();
        let domain = BinaryInterpolatorFactory::full_field(&f);
        let private = b.values.split_off(b.public);
        let statement = self
            .prover
            .statement(&self.context, &b.values)
            .map_err(|e| anyhow!(e))?;
        let committed = self
            .prover
            .commit(private, &statement, &domain, &mut SecureRandomEngine::new())
            .map_err(|e| anyhow!(e))?;
        Ok(self
            .prover
            .prove(committed)
            .map_err(|e| anyhow!(e))?
            .into_bytes())
    }
}
/// Witness built against this prover’s circuit and ready for commitment.
pub struct PreparedWitness<'a> {
    prover: &'a Prover,
    builder: Builder,
}
impl PreparedWitness<'_> {
    pub fn prove(self) -> Result<Vec<u8>> {
        self.prover.prove_assignment(self.builder)
    }
}
pub struct Verifier {
    verifier: ZkVerifier<Field>,
    scheme: Scheme,
    count: usize,
    context: Vec<u8>,
}
impl Verifier {
    pub fn committed_cells(&self) -> usize {
        self.verifier.geometry().circuit().nw()
    }
    /// Reconstruct the statement from the authenticated public key and original message.
    pub fn verify(&self, pk: &PublicKey, msg: &[u8], proof: &[u8]) -> Result<()> {
        self.verify_multi(std::slice::from_ref(pk), msg, proof)
    }
    pub fn verify_multi(&self, keys: &[PublicKey], msg: &[u8], proof: &[u8]) -> Result<()> {
        ensure!(
            validate_roster(keys)? == self.scheme && keys.len() == self.count,
            "wrong verification circuit"
        );
        let mut b = Builder::new(false);
        public_inputs(&mut b, keys, &self.scheme.tags().message_hash(msg))?;
        let f = Field::new();
        let domain = BinaryInterpolatorFactory::full_field(&f);
        let statement = self
            .verifier
            .statement(&self.context, &b.values)
            .map_err(|e| anyhow!("{e:?}"))?;
        let mut session = Opened::new(&statement);
        let proof = ZkProof::read(proof, &session.geometry(), &f).map_err(|e| anyhow!("{e:?}"))?;
        self.verifier
            .verify(session, proof, &domain)
            .map_err(|e| anyhow!("{e:?}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
