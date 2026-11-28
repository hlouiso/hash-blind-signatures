//! Single-signer blind signatures over Longfellow v2's standalone binary proof.
mod archive;
mod compile;
mod layout;
mod slh;
mod xmss;
use anyhow::{Result, anyhow, ensure};
use blind_signatures_native::{
    commitment::{CommitTags, HmCommitment, XMSS_TAGS, tag_midstate},
    slh::{commit::SLH_TAGS, native::pk_seed_midstate, params::SLH_DSA_SHA2_128_24},
    ts_xmss::hashing::tree_midstate,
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
    pub fn circuit_id(self) -> [u8; 32] {
        match self {
            Self::Xmss => [
                0x6c, 0xe9, 0x1b, 0x71, 0x1a, 0xea, 0xeb, 0xbe, 0xc5, 0x85, 0x8a, 0x6a, 0x66, 0xd6,
                0x89, 0x3e, 0xa0, 0x5d, 0x01, 0x98, 0x58, 0x0e, 0xc9, 0x1f, 0x45, 0x4f, 0xe7, 0x4c,
                0xa4, 0x65, 0xaf, 0xcc,
            ],
            Self::Slh => [
                0xe4, 0xa9, 0xdd, 0xaf, 0x03, 0x85, 0x59, 0xcb, 0x8c, 0x3a, 0x28, 0xfa, 0xb8, 0xf4,
                0x10, 0xcb, 0xc6, 0xe7, 0x82, 0x06, 0x6f, 0x61, 0xd3, 0x28, 0xa2, 0x0d, 0x8e, 0x56,
                0x72, 0xfb, 0x74, 0xb4,
            ],
        }
    }
    /// Pinned upstream catalog choice for the committed cells of this relation.
    pub fn profile(self) -> PolygeroConfig {
        match self {
            Self::Xmss => PolygeroConfig {
                k: 512,
                s: 64,
                n: 8192,
                t: 80,
            },
            Self::Slh => PolygeroConfig {
                k: 768,
                s: 96,
                n: 16384,
                t: 80,
            },
        }
    }
    fn archive_digest(self) -> [u8; 32] {
        match self {
            Self::Xmss => [
                0x16, 0x4f, 0xae, 0x3b, 0x11, 0x23, 0xeb, 0x5a, 0x32, 0x1e, 0x41, 0x57, 0xce, 0x84,
                0x9f, 0x07, 0x61, 0x3d, 0xf1, 0x47, 0x46, 0x14, 0xa7, 0x79, 0x2e, 0x5b, 0x8d, 0x36,
                0xad, 0x74, 0x7d, 0xdc,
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
#[derive(Clone)]
pub enum PublicKey {
    Xmss {
        seed: [u8; 16],
        root: [u8; 16],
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
    fn inputs(&self, digest: &[u8; 32], b: &mut Builder) -> Result<PublicWires> {
        let msg = b.bytes(digest);
        let (seed, root, words, mask) = match self {
            Self::Xmss { seed, root, height } => {
                ensure!((1..=24).contains(height), "XMSS height out of range");
                (
                    seed,
                    root,
                    tree_midstate(seed),
                    Some(!((1u32 << height) - 1)),
                )
            }
            Self::Slh { seed, root } => (seed, root, pk_seed_midstate(seed), None),
        };
        let seed = b.bytes(seed);
        let root = b.bytes(root);
        let mid = b.bytes(&words.map(u32::to_le_bytes).concat());
        let mask = mask.map(|m| b.bytes(&m.to_le_bytes())).unwrap_or_default();
        b.public = b.values.len();
        Ok(PublicWires {
            msg,
            seed,
            root,
            mid,
            mask,
        })
    }
}
struct PublicWires {
    msg: Bits,
    seed: Bits,
    root: Bits,
    mid: Bits,
    mask: Bits,
}
pub enum Signature<'s> {
    Xmss(&'s XmssSignature),
    Slh(&'s [u8]),
}
fn build(
    pk: &PublicKey,
    digest: &[u8; 32],
    com: &HmCommitment,
    r: &Opening,
    sig: Signature,
    record: bool,
) -> Result<Builder> {
    let tags = pk.scheme().tags();
    let mut b = Builder::new(record);
    let public = pk.inputs(digest, &mut b)?;
    let d = commitment_digest(&mut b, tags, &public.msg, com, r);
    match (pk, sig) {
        (PublicKey::Xmss { .. }, Signature::Xmss(sig)) => xmss::relation(
            &mut b,
            &public.seed,
            &public.root,
            &public.mid,
            &public.mask,
            &d,
            sig,
        ),
        (PublicKey::Slh { .. }, Signature::Slh(sig)) => {
            ensure!(
                sig.len() == SLH_DSA_SHA2_128_24.sig_bytes(),
                "incorrect SLH signature length"
            );
            slh::relation(
                &mut b,
                &SLH_DSA_SHA2_128_24,
                &public.seed,
                &public.root,
                &public.mid,
                &d,
                sig,
            );
        }
        _ => anyhow::bail!("signature scheme mismatch"),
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

/// Deterministic circuit and the archive that reproduces it for either role.
pub struct Setup {
    circuit: Relation,
    encoded: Vec<u8>,
    scheme: Scheme,
}

impl Setup {
    pub fn compile(scheme: Scheme) -> Result<Self> {
        let seed = [0; 16];
        let root = [0; 16];
        let sig = XmssSignature {
            epoch: 0,
            public_param: seed,
            randomness: [0; 24],
            chain_tips: [[0; 16]; 42],
            merkle_path: [[0; 16]; 24],
            root,
            height: 24,
        };
        let raw = vec![0; SLH_DSA_SHA2_128_24.sig_bytes()];
        let (pk, signature) = match scheme {
            Scheme::Xmss => (
                PublicKey::Xmss {
                    seed,
                    root,
                    height: 24,
                },
                Signature::Xmss(&sig),
            ),
            Scheme::Slh => (PublicKey::Slh { seed, root }, Signature::Slh(&raw)),
        };
        let com = HmCommitment::from_bytes(&[0; 256]);
        let mut b = build(&pk, &[0; 32], &com, &[[0; 16]; 6], signature, true)?;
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
        let f = Field::new();
        let d = BinaryInterpolatorFactory::full_field(&f);
        let prover =
            ZkProver::new(self.circuit, self.scheme.profile(), &d).map_err(|e| anyhow!(e))?;
        Ok(Prover {
            prover,
            scheme: self.scheme,
        })
    }
    pub fn verifier(self) -> Result<Verifier> {
        let f = Field::new();
        let d = BinaryInterpolatorFactory::full_field(&f);
        let verifier = ZkVerifier::new(self.circuit, self.scheme.profile(), &d)
            .map_err(|e| anyhow!("{e:?}"))?;
        Ok(Verifier {
            verifier,
            scheme: self.scheme,
        })
    }
}
pub struct Prover {
    prover: ZkProver<Field>,
    scheme: Scheme,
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
        ensure!(pk.scheme() == self.scheme, "wrong proving circuit");
        ensure!(
            self.scheme.tags().nonce_hash(r) == com.y,
            "invalid commitment nonce hash"
        );
        let b = build(pk, digest, com, r, sig, false)?;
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
            .statement(self.scheme.context(), &b.values)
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
}
impl Verifier {
    pub fn committed_cells(&self) -> usize {
        self.verifier.geometry().circuit().nw()
    }
    /// Reconstruct the statement from the authenticated public key and original document.
    pub fn verify(&self, pk: &PublicKey, msg: &[u8], proof: &[u8]) -> Result<()> {
        ensure!(self.scheme == pk.scheme(), "wrong verification circuit");
        let mut b = Builder::new(false);
        pk.inputs(&self.scheme.tags().message_hash(msg), &mut b)?;
        let f = Field::new();
        let domain = BinaryInterpolatorFactory::full_field(&f);
        let statement = self
            .verifier
            .statement(self.scheme.context(), &b.values)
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
