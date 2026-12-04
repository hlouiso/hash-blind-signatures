//! VOLEitH in the benchmark driver the three proof systems share; see
//! `blind_signatures_native::bench` for the method and the arguments.
//! VOLEitH has no setup and no blind multi-signature.

use anyhow::Context;
use blind_signatures_native::bench::{self, Backend, Hash, Scheme};
use blind_signatures_native::hashes::LOG_LIFETIME as H;
use blind_voleith::proof::{Config, Dims, Relation};
use blind_voleith::protocol::{self, PublicKey, Response, SecretKey, Signer, UserState};
use blind_voleith::slh_protocol::{
    self as sp, SHAKE_128_24, SlhPublicKey, SlhSecretKey, SlhSigner, SlhUserState,
};

fn parameters(cfg: &Config) -> Vec<String> {
    vec![format!(
        "GF(2^128) · VOLE trees {} · degree {} · {} grinding bits",
        cfg.tau, cfg.degree, cfg.grind
    )]
}

fn circuit(dims: &Dims) -> String {
    format!(
        "{} Keccak-f permutations, {} constraints, {}-byte extended witness",
        dims.permutations,
        dims.constraints,
        dims.witness_bits / 8
    )
}

struct XmssKey {
    secret: SecretKey,
    public: PublicKey,
    split: usize,
    top: Vec<u8>,
}

struct Xmss {
    cfg: Config,
    key: Option<XmssKey>,
}

impl Xmss {
    fn key(&self) -> &XmssKey {
        self.key.as_ref().expect("keygen runs first")
    }
}

impl Backend for Xmss {
    const NAME: &'static str = "VOLEitH";
    const HASH: Hash = Hash::Shake256;
    const MAX_SIGNERS: usize = 1;
    type Setup = String;
    type Session = UserState;
    type Signature = Response;
    type Proof = Vec<u8>;

    fn new(_: Scheme) -> anyhow::Result<Self> {
        Ok(Self {
            cfg: Config::default(),
            key: None,
        })
    }
    fn parameters(&self) -> Vec<String> {
        parameters(&self.cfg)
    }
    fn keygen(&mut self) -> anyhow::Result<()> {
        let signer = Signer::generate_cached(H)?;
        self.key = Some(XmssKey {
            secret: signer.secret_key().clone(),
            public: signer.public_key(),
            split: signer.subtree_height(),
            top: signer.top_cache(),
        });
        Ok(())
    }
    fn setup(&mut self, _: usize) -> anyhow::Result<String> {
        let dims = protocol::statement(&self.key().public, &[0; 32]).dims(self.cfg.degree);
        Ok(circuit(&dims))
    }
    fn circuit(setup: &String) -> String {
        setup.clone()
    }
    fn commit(&mut self, _: &mut String, document: &[u8]) -> anyhow::Result<UserState> {
        Ok(protocol::commit(document))
    }
    fn sign(&mut self, _: usize, epoch: u64, session: &UserState) -> anyhow::Result<Response> {
        let k = self.key();
        let mut secret = k.secret.clone();
        secret.next_leaf = epoch;
        let mut signer =
            Signer::from_cache(secret, k.split, &k.top)?.context("the key's own top levels")?;
        signer.sign(&session.commitment, |_| Ok(()))
    }
    fn prove(
        &mut self,
        _: &mut String,
        session: &UserState,
        signatures: &[Response],
    ) -> anyhow::Result<Vec<u8>> {
        protocol::unblind(&self.cfg, session, &self.key().public, &signatures[0])
    }
    fn verify(&self, _: &String, document: &[u8], proof: &Vec<u8>) -> bool {
        protocol::verify_signature(&self.cfg, &self.key().public, document, proof)
    }
    fn message_sizes(session: &UserState, signature: &Response) -> (usize, usize) {
        (session.commitment.to_bytes().len(), signature.write().len())
    }
    fn proof_size(proof: &Vec<u8>) -> usize {
        proof.len()
    }
}

struct SlhKey {
    secret: SlhSecretKey,
    public: SlhPublicKey,
    first: u32,
    top: Vec<u8>,
}

struct Slh {
    cfg: Config,
    key: Option<SlhKey>,
}

impl Slh {
    fn key(&self) -> &SlhKey {
        self.key.as_ref().expect("keygen runs first")
    }
}

impl Backend for Slh {
    const NAME: &'static str = "VOLEitH";
    const HASH: Hash = Hash::Shake256;
    const MAX_SIGNERS: usize = 1;
    type Setup = String;
    type Session = SlhUserState;
    type Signature = Vec<u8>;
    type Proof = Vec<u8>;

    fn new(_: Scheme) -> anyhow::Result<Self> {
        Ok(Self {
            cfg: Config::default(),
            key: None,
        })
    }
    fn parameters(&self) -> Vec<String> {
        parameters(&self.cfg)
    }
    fn keygen(&mut self) -> anyhow::Result<()> {
        let signer = SlhSigner::generate(&SHAKE_128_24)?;
        self.key = Some(SlhKey {
            secret: signer.secret_key(),
            public: signer.public_key(),
            first: signer.top_first(),
            top: signer.top_cache(),
        });
        Ok(())
    }
    fn setup(&mut self, _: usize) -> anyhow::Result<String> {
        let dims = sp::statement(&SHAKE_128_24, &self.key().public, &[0; 32]).dims(self.cfg.degree);
        Ok(circuit(&dims))
    }
    fn circuit(setup: &String) -> String {
        setup.clone()
    }
    fn commit(&mut self, _: &mut String, document: &[u8]) -> anyhow::Result<SlhUserState> {
        Ok(sp::commit(document))
    }
    fn sign(&mut self, _: usize, _: u64, session: &SlhUserState) -> anyhow::Result<Vec<u8>> {
        let k = self.key();
        let signer = SlhSigner::from_cache(&SHAKE_128_24, &k.secret, k.first, &k.top)
            .context("the key's own top levels")?;
        Ok(signer.sign(&session.commitment))
    }
    fn prove(
        &mut self,
        _: &mut String,
        session: &SlhUserState,
        signatures: &[Vec<u8>],
    ) -> anyhow::Result<Vec<u8>> {
        sp::unblind(
            &self.cfg,
            &SHAKE_128_24,
            session,
            &self.key().public,
            &signatures[0],
        )
    }
    fn verify(&self, _: &String, document: &[u8], proof: &Vec<u8>) -> bool {
        sp::verify_signature(
            &self.cfg,
            &SHAKE_128_24,
            &self.key().public,
            document,
            proof,
        )
    }
    fn message_sizes(session: &SlhUserState, signature: &Vec<u8>) -> (usize, usize) {
        (session.commitment.to_bytes().len(), signature.len())
    }
    fn proof_size(proof: &Vec<u8>) -> usize {
        proof.len()
    }
}

fn main() -> anyhow::Result<()> {
    bench::main::<Xmss, Slh>()
}
