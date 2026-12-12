//! Binius64 in the benchmark driver the three proof systems share; see
//! `blind_signatures_native::bench` for the method and the arguments.
//!
//! Upstream Binius64 at 487127b4 indexes its wiring matrix with 63 bits, so
//! a number of signers whose circuit exceeds about 2^20 AND constraints is reported as
//! unsupported and ends the sweep.

use std::sync::Arc;

use anyhow::{Context, anyhow};
use binius_frontend::{Circuit, CircuitStat};
use rand::SeedableRng;
use rand::rngs::StdRng;

use blind_signatures_native::bench::{self, Backend, Hash, Scheme};
use blind_xmss_binius64::setup::{LOG_INV_RATE, WiringCapacityError};
use blind_xmss_binius64::slh::SLH_DSA_SHA2_128_24 as SLH;
use blind_xmss_binius64::slh::commit::com_digest;
use blind_xmss_binius64::slh::native::{HashFamily, SlhKey, SlhSignature};
use blind_xmss_binius64::slh::protocol::{
    SlhPublicKey, SlhUser, SlhVerifier, build_slh_prover_setup_multi, build_slh_verifier_multi,
};
use blind_xmss_binius64::xmss::cache_split_height;
use blind_xmss_binius64::{
    BlindMultiSignature, BlindSignature, Digest, HmCommitment, LOG_LIFETIME, MultiUser,
    MultiVerifier, PK_SEED_BYTES, SK_SEED_BYTES, Signer, User, Verifier, XmssSignature,
    build_prover_setup, build_prover_setup_multi, build_verifier_setup, build_verifier_setup_multi,
    write_commitment, write_xmss_sig,
};

fn rng() -> StdRng {
    StdRng::from_rng(&mut rand::rng())
}

fn parameters() -> Vec<String> {
    vec![format!(
        "GF(2^128) · BaseFold rate 1/{}",
        1usize << LOG_INV_RATE
    )]
}

fn describe(circuit: &Circuit) -> String {
    let stat = CircuitStat::collect(circuit);
    format!(
        "{} AND, {} BMUL, 2^{} committed words",
        stat.n_and_constraints,
        stat.n_bmul_constraints,
        stat.committed_allocated.trailing_zeros()
    )
}

fn unsupported(err: &anyhow::Error) -> bool {
    err.is::<WiringCapacityError>()
}

struct XmssKey {
    sk_seed: [u8; SK_SEED_BYTES],
    root: Digest,
    top: Vec<Vec<Digest>>,
}

struct Xmss {
    /// The value P that the signers' public keys share.
    pk_seed: [u8; PK_SEED_BYTES],
    split: usize,
    keys: Vec<XmssKey>,
}

enum XmssSetup {
    Single {
        user: User,
        verifier: Verifier,
        circuit: String,
    },
    Multi {
        user: MultiUser,
        verifier: MultiVerifier,
        circuit: String,
    },
}

enum XmssProof {
    Single(BlindSignature),
    Multi(BlindMultiSignature),
}

impl Backend for Xmss {
    const NAME: &'static str = "Binius64";
    const HASH: Hash = Hash::Sha256;
    // No fixed limit: the wiring capacity ends the sweep.
    const MAX_SIGNERS: usize = usize::MAX;
    type Setup = XmssSetup;
    type Session = HmCommitment;
    type Signature = XmssSignature;
    type Proof = XmssProof;

    fn new(_: Scheme) -> anyhow::Result<Self> {
        Ok(Self {
            pk_seed: rand::random(),
            split: cache_split_height(LOG_LIFETIME),
            keys: Vec::new(),
        })
    }
    fn parameters(&self) -> Vec<String> {
        parameters()
    }
    fn keygen(&mut self) -> anyhow::Result<()> {
        let sk_seed = rand::random();
        let signer = Signer::from_key_split(&sk_seed, &self.pk_seed, 0, LOG_LIFETIME, self.split);
        self.keys.push(XmssKey {
            sk_seed,
            root: signer.public_key(),
            top: signer.top_levels().to_vec(),
        });
        Ok(())
    }
    fn setup(&mut self, n: usize) -> anyhow::Result<XmssSetup> {
        let roots: Vec<Digest> = self.keys[..n].iter().map(|k| k.root).collect();
        Ok(if n == 1 {
            let (setup, zk_prover) = build_prover_setup()?;
            let zk_verifier = build_verifier_setup()?;
            XmssSetup::Single {
                circuit: describe(&setup.circuit),
                user: User::with_setup(Arc::new(setup), Arc::new(zk_prover), &mut rng()),
                verifier: Verifier::with_zk_verifier(
                    Arc::new(zk_verifier),
                    roots[0],
                    self.pk_seed,
                    LOG_LIFETIME,
                ),
            }
        } else {
            let (setup, zk_prover) = build_prover_setup_multi(n)?;
            let zk_verifier = build_verifier_setup_multi(n)?;
            XmssSetup::Multi {
                circuit: describe(&setup.circuit),
                user: MultiUser::with_setup(Arc::new(setup), Arc::new(zk_prover), &mut rng()),
                verifier: MultiVerifier::with_zk_verifier(
                    Arc::new(zk_verifier),
                    roots,
                    self.pk_seed,
                    LOG_LIFETIME,
                ),
            }
        })
    }
    fn unsupported(err: &anyhow::Error) -> bool {
        unsupported(err)
    }
    fn circuit(setup: &XmssSetup) -> String {
        match setup {
            XmssSetup::Single { circuit, .. } | XmssSetup::Multi { circuit, .. } => circuit.clone(),
        }
    }
    fn commit(&mut self, setup: &mut XmssSetup, document: &[u8]) -> anyhow::Result<HmCommitment> {
        Ok(match setup {
            XmssSetup::Single { user, .. } => user.commit(document),
            XmssSetup::Multi { user, .. } => user.commit(document),
        })
    }
    fn sign(&mut self, i: usize, epoch: u64, com: &HmCommitment) -> anyhow::Result<XmssSignature> {
        let k = &self.keys[i];
        let mut signer = Signer::from_top_levels(
            &k.sk_seed,
            &self.pk_seed,
            epoch,
            LOG_LIFETIME,
            self.split,
            k.top.clone(),
        )
        .context("the key's own top levels")?;
        Ok(signer.sign(com)?)
    }
    fn prove(
        &mut self,
        setup: &mut XmssSetup,
        _: &HmCommitment,
        signatures: &[XmssSignature],
    ) -> anyhow::Result<XmssProof> {
        Ok(match setup {
            XmssSetup::Single { user, .. } => XmssProof::Single(
                user.prove(&signatures[0])
                    .map_err(|e| anyhow!("prove: {e:?}"))?,
            ),
            XmssSetup::Multi { user, .. } => XmssProof::Multi(
                user.prove(signatures)
                    .map_err(|e| anyhow!("prove: {e:?}"))?,
            ),
        })
    }
    fn verify(&self, setup: &XmssSetup, document: &[u8], proof: &XmssProof) -> bool {
        match (setup, proof) {
            (XmssSetup::Single { verifier, .. }, XmssProof::Single(sig)) => {
                verifier.verify(sig, document).is_ok()
            }
            (XmssSetup::Multi { verifier, .. }, XmssProof::Multi(sig)) => {
                verifier.verify(sig, document).is_ok()
            }
            _ => false,
        }
    }
    fn message_sizes(com: &HmCommitment, signature: &XmssSignature) -> (usize, usize) {
        (write_commitment(com).len(), write_xmss_sig(signature).len())
    }
    fn proof_size(proof: &XmssProof) -> usize {
        match proof {
            XmssProof::Single(sig) => sig.proof.len(),
            XmssProof::Multi(sig) => sig.proof.len(),
        }
    }
}

struct Slh {
    keys: Vec<SlhKey>,
}

struct SlhSetup {
    user: SlhUser,
    verifier: SlhVerifier,
    roster: Vec<SlhPublicKey>,
    circuit: String,
}

impl Backend for Slh {
    const NAME: &'static str = "Binius64";
    const HASH: Hash = Hash::Sha256;
    const MAX_SIGNERS: usize = usize::MAX;
    type Setup = SlhSetup;
    type Session = HmCommitment;
    type Signature = SlhSignature;
    type Proof = Vec<u8>;

    fn new(_: Scheme) -> anyhow::Result<Self> {
        Ok(Self { keys: Vec::new() })
    }
    fn parameters(&self) -> Vec<String> {
        parameters()
    }
    fn keygen(&mut self) -> anyhow::Result<()> {
        self.keys.push(SlhKey::keygen_internal(
            SLH,
            &rand::random(),
            &rand::random(),
            &rand::random(),
        ));
        Ok(())
    }
    fn setup(&mut self, n: usize) -> anyhow::Result<SlhSetup> {
        let roster: Vec<SlhPublicKey> = self.keys[..n]
            .iter()
            .map(|k| SlhPublicKey {
                pk_seed: *k.pk_seed(),
                pk_root: k.pk_root,
            })
            .collect();
        let (setup, zk_prover) = build_slh_prover_setup_multi(SLH, n)?;
        let zk_verifier = build_slh_verifier_multi(SLH, n)?;
        Ok(SlhSetup {
            circuit: describe(&setup.circuit),
            user: SlhUser::with_setup(Arc::new(setup), Arc::new(zk_prover), &mut rng()),
            verifier: SlhVerifier::new_multi(SLH, Arc::new(zk_verifier), roster.clone()),
            roster,
        })
    }
    fn unsupported(err: &anyhow::Error) -> bool {
        unsupported(err)
    }
    fn circuit(setup: &SlhSetup) -> String {
        setup.circuit.clone()
    }
    fn commit(&mut self, setup: &mut SlhSetup, document: &[u8]) -> anyhow::Result<HmCommitment> {
        Ok(setup.user.commit(document))
    }
    fn sign(&mut self, i: usize, _: u64, com: &HmCommitment) -> anyhow::Result<SlhSignature> {
        let stored = &self.keys[i];
        let (first, levels) = stored.top_cache();
        let key = SlhKey::from_top_cache(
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
        Ok(key.sign(&com_digest(com), Some(&rand::random())))
    }
    fn prove(
        &mut self,
        setup: &mut SlhSetup,
        _: &HmCommitment,
        signatures: &[SlhSignature],
    ) -> anyhow::Result<Vec<u8>> {
        setup.user.prove_multi(&setup.roster, signatures)
    }
    fn verify(&self, setup: &SlhSetup, document: &[u8], proof: &Vec<u8>) -> bool {
        setup.verifier.verify(proof, document).is_ok()
    }
    fn message_sizes(com: &HmCommitment, signature: &SlhSignature) -> (usize, usize) {
        (write_commitment(com).len(), signature.to_bytes().len())
    }
    fn proof_size(proof: &Vec<u8>) -> usize {
        proof.len()
    }
}

fn main() -> anyhow::Result<()> {
    bench::main::<Xmss, Slh>()
}
