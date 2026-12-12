//! Longfellow v2 in the benchmark driver the three proof systems share; see
//! `blind_signatures_native::bench` for the method and the arguments.

use anyhow::Context;
use blind_longfellow::{
    MAX_SIGNERS, MultiSetup, Opening, Prover, PublicKey, Scheme as LfScheme, Setup, Signature,
    Verifier,
};
use blind_signatures_native::{
    bench::{self, Backend, Hash, Scheme},
    commitment::HmCommitment,
    hashes::{Digest, LOG_LIFETIME as H, PublicParam},
    serialize::write_xmss_sig,
    slh::{
        native::{HashFamily, SlhKey},
        params::SLH_DSA_SHA2_128_24 as SLH,
    },
    xmss::{XmssKeyPair, XmssSignature, cache_split_height},
};

enum Key {
    Xmss {
        secret: [u8; 32],
        top: Vec<Vec<Digest>>,
    },
    Slh(SlhKey),
}

enum Sig {
    Xmss(XmssSignature),
    Slh(Vec<u8>),
}

struct Longfellow {
    scheme: LfScheme,
    /// The value P that the XMSS signers' public keys share.
    seed: PublicParam,
    keys: Vec<Key>,
    roster: Vec<PublicKey>,
}

struct LfSetup {
    prover: Prover,
    verifier: Verifier,
    n: usize,
}

struct Session {
    digest: [u8; 32],
    com: HmCommitment,
    r: Opening,
}

impl Backend for Longfellow {
    const NAME: &'static str = "Longfellow";
    const HASH: Hash = Hash::Sha256;
    const MAX_SIGNERS: usize = MAX_SIGNERS;
    type Setup = LfSetup;
    type Session = Session;
    type Signature = Sig;
    type Proof = Vec<u8>;

    fn new(scheme: Scheme) -> anyhow::Result<Self> {
        Ok(Self {
            scheme: match scheme {
                Scheme::Stateful => LfScheme::Xmss,
                Scheme::Stateless => LfScheme::Slh,
            },
            seed: rand::random(),
            keys: Vec::new(),
            roster: Vec::new(),
        })
    }
    fn parameters(&self) -> Vec<String> {
        vec!["GF(2^128) · Polygero, rate 1/7".to_owned()]
    }
    fn keygen(&mut self) -> anyhow::Result<()> {
        match self.scheme {
            LfScheme::Xmss => {
                let secret = rand::random();
                let k = XmssKeyPair::generate_from_seed_with_subtree_h(
                    &secret,
                    &self.seed,
                    H,
                    cache_split_height(H),
                );
                self.roster.push(PublicKey::Xmss {
                    seed: self.seed,
                    root: k.root,
                    height: H,
                });
                self.keys.push(Key::Xmss {
                    secret,
                    top: k.top_levels().to_vec(),
                });
            }
            LfScheme::Slh => {
                let k =
                    SlhKey::keygen_internal(SLH, &rand::random(), &rand::random(), &rand::random());
                self.roster.push(PublicKey::Slh {
                    seed: *k.pk_seed(),
                    root: k.pk_root,
                });
                self.keys.push(Key::Slh(k));
            }
        }
        Ok(())
    }
    fn setup(&mut self, n: usize) -> anyhow::Result<LfSetup> {
        let (prover, verifier) = if n == 1 {
            // As `blindsig`: the prover compiles, the verifier loads the archive.
            let setup = Setup::compile(self.scheme)?;
            let verifier = Setup::load(self.scheme, setup.encode())?.verifier()?;
            (setup.prover()?, verifier)
        } else {
            (
                MultiSetup::compile(self.scheme, n)?.prover()?,
                MultiSetup::compile(self.scheme, n)?.verifier()?,
            )
        };
        Ok(LfSetup {
            prover,
            verifier,
            n,
        })
    }
    fn circuit(setup: &LfSetup) -> String {
        format!("{} committed cells", setup.verifier.committed_cells())
    }
    fn commit(&mut self, _: &mut LfSetup, document: &[u8]) -> anyhow::Result<Session> {
        let tags = self.scheme.tags();
        let digest = tags.message_hash(document);
        let (com, r) = tags.sample_commitment_for_digest(&mut rand::rng(), &digest);
        Ok(Session { digest, com, r })
    }
    fn sign(&mut self, i: usize, epoch: u64, session: &Session) -> anyhow::Result<Sig> {
        let d = self.scheme.tags().com_digest(&session.com);
        Ok(match &self.keys[i] {
            Key::Xmss { secret, top } => {
                let mut k = XmssKeyPair::from_top_levels(
                    secret,
                    &self.seed,
                    H,
                    cache_split_height(H),
                    top.clone(),
                )
                .context("the key's own top levels")?;
                k.set_next_leaf(epoch);
                Sig::Xmss(k.sign(&mut rand::rng(), &d)?)
            }
            Key::Slh(stored) => {
                let (first, levels) = stored.top_cache();
                let k = SlhKey::from_top_cache(
                    SLH,
                    HashFamily::Sha2,
                    &stored.sk_seed,
                    &stored.sk_prf,
                    stored.pk_seed(),
                    &stored.pk_root,
                    first,
                    levels.to_vec(),
                )
                .context("the key's own top levels")?;
                Sig::Slh(k.sign(&d, Some(&rand::random())).to_bytes())
            }
        })
    }
    fn prove(
        &mut self,
        setup: &mut LfSetup,
        session: &Session,
        signatures: &[Sig],
    ) -> anyhow::Result<Vec<u8>> {
        let sigs: Vec<Signature> = signatures
            .iter()
            .map(|s| match s {
                Sig::Xmss(s) => Signature::Xmss(s),
                Sig::Slh(s) => Signature::Slh(s),
            })
            .collect();
        setup.prover.prove_multi(
            &self.roster[..setup.n],
            &session.digest,
            &session.com,
            &session.r,
            &sigs,
        )
    }
    fn verify(&self, setup: &LfSetup, document: &[u8], proof: &Vec<u8>) -> bool {
        setup
            .verifier
            .verify_multi(&self.roster[..setup.n], document, proof)
            .is_ok()
    }
    fn message_sizes(session: &Session, signature: &Sig) -> (usize, usize) {
        let signature = match signature {
            Sig::Xmss(s) => write_xmss_sig(s).len(),
            Sig::Slh(s) => s.len(),
        };
        (session.com.to_bytes().len(), signature)
    }
    fn proof_size(proof: &Vec<u8>) -> usize {
        proof.len()
    }
}

fn main() -> anyhow::Result<()> {
    bench::main::<Longfellow, Longfellow>()
}
