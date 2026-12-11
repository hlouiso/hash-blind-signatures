//! The five file-based rounds, using a fresh signer roster in each directory.
use anyhow::{Context, Result, bail, ensure};
use blind_longfellow::{
    MAX_SIGNERS, MultiSetup, Opening, PublicKey, Scheme, Setup, Signature, validate_roster,
};
use blind_signatures_native::{
    commitment::{HmCommitment, sample_commitment},
    hashes::LOG_LIFETIME,
    serialize::{self, SignerKey, UserState},
    slh::{
        native::{HashFamily, SlhKey, hmac_sha256, slh_verify},
        params::SLH_DSA_SHA2_128_24 as SLH,
        serialize as stateless,
    },
    xmss::{XmssKeyPair, cache_split_height, xmss_verify},
};

use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{:016x}", rand::random::<u64>()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let result = (|| -> Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        File::open(path.parent().unwrap())?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

/// The stateful scheme fixes the XMSS height at the 24 levels the circuit
/// checks; a key file of any other height was not made by this keygen.
fn fixed_height(height: usize, file: &str) -> Result<()> {
    ensure!(
        height == LOG_LIFETIME,
        "{file} has XMSS height {height}; keys have height {LOG_LIFETIME}, run keygen again"
    );
    Ok(())
}

fn cache_name(i: usize) -> String {
    if i == 0 {
        "signer_cache.bin".to_owned()
    } else {
        format!("signer_cache.{i}.bin")
    }
}
struct Session(PathBuf);
impl Session {
    fn read(&self, name: &str) -> Result<Vec<u8>> {
        fs::read(self.0.join(name)).with_context(|| format!("read {name}"))
    }
    fn write(&self, name: &str, data: &[u8]) -> Result<()> {
        atomic_write(&self.0.join(name), data)
    }
    fn public(&self) -> Result<Vec<PublicKey>> {
        let bytes = self.read("signer_pub.bin")?;
        let keys: Vec<_> = if bytes.starts_with(&stateless::SLH_PUB_MAGIC) {
            let (_, pks) = stateless::read_slh_pub(&bytes).context("invalid SLH public keys")?;
            pks.into_iter()
                .map(|pk| PublicKey::Slh {
                    seed: pk.pk_seed,
                    root: pk.pk_root,
                })
                .collect()
        } else {
            let (roots, seed, height) =
                serialize::read_signer_pub(&bytes).context("invalid XMSS public keys")?;
            fixed_height(height, "signer_pub.bin")?;
            roots
                .into_iter()
                .map(|root| PublicKey::Xmss { seed, root, height })
                .collect()
        };
        validate_roster(&keys)?;
        Ok(keys)
    }
    /// Caches the top tree levels; XMSS nodes have 24 bytes, SLH nodes 16.
    fn write_top<const N: usize>(
        &self,
        index: usize,
        secret: &[u8],
        first: usize,
        levels: &[Vec<[u8; N]>],
    ) -> Result<()> {
        let mut out = vec![first.try_into()?];
        for level in levels {
            out.extend_from_slice(level.as_flattened());
        }
        out.extend(hmac_sha256(
            secret,
            &[b"blind-longfellow-v2/signer-cache", &out],
        ));
        self.write(&cache_name(index), &out)
    }
    fn top<const N: usize>(
        &self,
        index: usize,
        secret: &[u8],
        h: usize,
    ) -> Option<(usize, Vec<Vec<[u8; N]>>)> {
        let data = self.read(&cache_name(index)).ok()?;
        let (body, tag) = data.split_at_checked(data.len().checked_sub(32)?)?;
        if hmac_sha256(secret, &[b"blind-longfellow-v2/signer-cache", body]) != tag {
            return None;
        }
        let (&first, mut rest) = body.split_first()?;
        let first = usize::from(first);
        if first > h {
            return None;
        }
        let mut levels = Vec::new();
        for z in first..=h {
            let (level, remaining) = rest.split_at_checked(N.checked_shl((h - z) as u32)?)?;
            levels.push(level.as_chunks::<N>().0.to_vec());
            rest = remaining;
        }
        rest.is_empty().then_some((first, levels))
    }
    fn keygen(&self, scheme: Scheme, n: usize) -> Result<()> {
        let height = LOG_LIFETIME;
        ensure!(
            (1..=MAX_SIGNERS).contains(&n),
            "expected 1 to {MAX_SIGNERS} signers"
        );
        let (public, private) = match scheme {
            Scheme::Xmss => {
                let seed = rand::random();
                let mut roots = Vec::new();
                let mut keys = Vec::new();
                for i in 0..n {
                    let secret = rand::random();
                    let k = XmssKeyPair::generate_from_seed_with_subtree_h(
                        &secret,
                        &seed,
                        height,
                        cache_split_height(height),
                    );
                    self.write_top(i, &secret, k.subtree_height(), k.top_levels())?;
                    roots.push(k.root);
                    keys.push(SignerKey {
                        sk_seed: secret,
                        next_leaf: 0,
                    });
                }
                (
                    serialize::write_signer_pub(&roots, &seed, height),
                    serialize::write_signer_keys(&keys, &seed, height),
                )
            }
            Scheme::Slh => {
                let mut keys = Vec::new();
                for i in 0..n {
                    let k = SlhKey::keygen_internal(
                        SLH,
                        &rand::random(),
                        &rand::random(),
                        &rand::random(),
                    );
                    let sk = stateless::SlhSecretKey::of(&k);
                    let (first, levels) = k.top_cache();
                    self.write_top(i, &sk.sk_seed, first, levels)?;
                    keys.push(sk);
                }
                let pks: Vec<_> = keys.iter().map(|sk| sk.public_key()).collect();
                (
                    stateless::write_slh_pub(&SLH, &pks),
                    stateless::write_slh_keys(&SLH, &keys),
                )
            }
        };
        self.write("signer_pub.bin", &public)?;
        self.write("signer_key.bin", &private)
    }
    fn commit(&self, scheme: Scheme, msg: &[u8]) -> Result<()> {
        let (com, bytes) = match scheme {
            Scheme::Xmss => {
                let (com, opening) = sample_commitment(&mut rand::rng(), msg);
                let bytes = serialize::write_user_state(&UserState {
                    com: com.clone(),
                    opening,
                });
                (com, bytes)
            }
            Scheme::Slh => {
                let state = stateless::slh_commit(&mut rand::rng(), msg);
                let bytes = stateless::write_slh_user_state(&state);
                (state.com, bytes)
            }
        };
        self.write("user_state.bin", &bytes)?;
        self.write("commitment.bin", &com.to_bytes())
    }
    fn sign(&self, pks: &[PublicKey]) -> Result<()> {
        let key = self.read("signer_key.bin")?;
        let com = serialize::read_commitment(&self.read("commitment.bin")?)
            .context("invalid commitment")?;
        let scheme = pks[0].scheme();
        let d = scheme.tags().com_digest(&com);
        match scheme {
            Scheme::Xmss => {
                let (mut keys, pk_seed, h) =
                    serialize::read_signer_keys(&key).context("invalid XMSS keys")?;
                fixed_height(h, "signer_key.bin")?;
                ensure!(keys.len() == pks.len(), "key count mismatch");
                let epoch = keys[0].next_leaf;
                ensure!(
                    keys.iter().all(|k| k.next_leaf == epoch),
                    "XMSS signer epochs differ"
                );
                ensure!(epoch < 1u64 << h, "XMSS key exhausted");
                let mut signatures = Vec::new();
                for (i, (sk, pk)) in keys.iter_mut().zip(pks).enumerate() {
                    let PublicKey::Xmss { seed, root, height } = pk else {
                        bail!("wrong signer scheme")
                    };
                    ensure!(h == *height && seed == &pk_seed, "key pair mismatch");
                    let mut signer = match self
                        .top(i, &sk.sk_seed, h)
                        .and_then(|(s, l)| XmssKeyPair::from_top_levels(&sk.sk_seed, seed, h, s, l))
                    {
                        Some(k) => k,
                        None => {
                            let k = XmssKeyPair::generate_from_seed_with_subtree_h(
                                &sk.sk_seed,
                                seed,
                                h,
                                cache_split_height(h),
                            );
                            self.write_top(i, &sk.sk_seed, k.subtree_height(), k.top_levels())?;
                            k
                        }
                    };
                    ensure!(&signer.root == root, "XMSS public root mismatch");
                    signer.set_next_leaf(sk.next_leaf);
                    let signature = signer.sign(&mut rand::rng(), &d)?;
                    ensure!(xmss_verify(root, &d, &signature), "invalid signer cache");
                    sk.next_leaf = signer.next_leaf();
                    signatures.push(signature);
                }
                // Reserve every leaf in one durable update before publishing any signature.
                self.write(
                    "signer_key.bin",
                    &serialize::write_signer_keys(&keys, &pk_seed, h),
                )?;
                self.write("xmss_sig.bin", &serialize::write_xmss_sigs(&signatures))
            }
            Scheme::Slh => {
                let (_, keys) = stateless::read_slh_keys(&key).context("invalid SLH keys")?;
                ensure!(keys.len() == pks.len(), "key count mismatch");
                let mut signatures = Vec::new();
                for (i, (sk, pk)) in keys.iter().zip(pks).enumerate() {
                    let PublicKey::Slh { seed, root } = pk else {
                        bail!("wrong signer scheme")
                    };
                    ensure!(
                        &sk.pk_seed == seed && &sk.pk_root == root,
                        "key pair mismatch"
                    );
                    let k = match self
                        .top(i, &sk.sk_seed, SLH.hp)
                        .and_then(|(first, levels)| {
                            SlhKey::from_top_cache(
                                SLH,
                                HashFamily::Sha2,
                                &sk.sk_seed,
                                &sk.sk_prf,
                                seed,
                                root,
                                first,
                                levels,
                            )
                        }) {
                        Some(k) => k,
                        None => {
                            let k = SlhKey::keygen_internal(SLH, &sk.sk_seed, &sk.sk_prf, seed);
                            let (first, levels) = k.top_cache();
                            self.write_top(i, &sk.sk_seed, first, levels)?;
                            k
                        }
                    };
                    let sig = k.sign(&d, Some(&rand::random()));
                    ensure!(
                        slh_verify(SLH, seed, root, &d, &sig),
                        "SLH signature does not verify"
                    );
                    signatures.push(sig);
                }
                self.write("slh_sig.bin", &stateless::write_slh_sigs(&SLH, &signatures))
            }
        }
    }
    fn setup(&self, keys: &[PublicKey]) -> Result<MultiSetup> {
        let scheme = keys[0].scheme();
        if keys.len() > 1 {
            return MultiSetup::compile(scheme, keys.len());
        }
        let name = match scheme {
            Scheme::Xmss => "xmss.lfc3",
            Scheme::Slh => "slh.lfc3-bundle",
        };
        let path = self.0.join(name);
        match fs::read(&path) {
            Ok(bytes) => Ok(Setup::load(scheme, &bytes)?.into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let s = Setup::compile(scheme)?;
                atomic_write(&path, s.encode())?;
                Ok(s.into())
            }
            Err(e) => Err(e.into()),
        }
    }
    fn prove(&self, keys: &[PublicKey]) -> Result<()> {
        let data = self.read("user_state.bin")?;
        let pk = &keys[0];
        let tags = pk.scheme().tags();
        let (digest, com, r): ([u8; 32], HmCommitment, Opening) = match pk {
            PublicKey::Xmss { .. } => {
                let s = serialize::read_user_state(&data).context("invalid XMSS user state")?;
                (tags.message_hash(&s.opening.msg), s.com, s.opening.r)
            }
            PublicKey::Slh { .. } => {
                let s = stateless::read_slh_user_state(&data).context("invalid SLH user state")?;
                (s.digest, s.com, s.r)
            }
        };
        let d = tags.com_digest(&com);
        let xmss;
        let slh;
        let signatures: Vec<_> = match pk {
            PublicKey::Xmss { seed, height, .. } => {
                xmss = serialize::read_xmss_sigs(&self.read("xmss_sig.bin")?, seed, *height, &d)
                    .context("invalid XMSS signatures")?;
                ensure!(xmss.len() == keys.len(), "signature count mismatch");
                for (pk, sig) in keys.iter().zip(&xmss) {
                    let PublicKey::Xmss { root, .. } = pk else {
                        bail!("wrong signer scheme")
                    };
                    ensure!(xmss_verify(root, &d, sig), "invalid XMSS signature");
                }
                xmss.iter().map(Signature::Xmss).collect()
            }
            PublicKey::Slh { .. } => {
                let (_, sigs) = stateless::read_slh_sigs(&self.read("slh_sig.bin")?)
                    .context("invalid SLH signatures")?;
                ensure!(sigs.len() == keys.len(), "signature count mismatch");
                for (pk, sig) in keys.iter().zip(&sigs) {
                    let PublicKey::Slh { seed, root } = pk else {
                        bail!("wrong signer scheme")
                    };
                    ensure!(
                        slh_verify(SLH, seed, root, &d, sig),
                        "invalid SLH signature"
                    );
                }
                slh = sigs.iter().map(|s| s.to_bytes()).collect::<Vec<_>>();
                slh.iter().map(|s| Signature::Slh(s)).collect()
            }
        };
        let prover = self.setup(keys)?.prover()?;
        let proof = prover.prove_multi(keys, &digest, &com, &r, &signatures)?;
        self.write("blind_sig.bin", &proof)?;
        println!("proof {} bytes", proof.len());
        Ok(())
    }
}
fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let command = args
        .next()
        .context("usage: blindsig keygen|commit|sign|prove|verify [document] [--dir DIR]")?;
    if matches!(command.as_str(), "help" | "-h" | "--help") {
        println!(
            "blindsig keygen [--stateful | --stateless] [--signers N]
blindsig commit DOCUMENT
blindsig sign
blindsig prove
blindsig verify DOCUMENT

All commands accept --dir DIRECTORY."
        );
        return Ok(());
    }
    ensure!(
        matches!(
            command.as_str(),
            "keygen" | "commit" | "sign" | "prove" | "verify"
        ),
        "unknown command {command}"
    );
    let mut dir = PathBuf::from(".");
    let mut scheme = None;
    let mut msg = None;
    let mut count = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-d" | "--dir" => dir = PathBuf::from(args.next().context("missing directory")?),
            "--stateless" | "--stateful" => {
                ensure!(
                    command == "keygen" && scheme.is_none(),
                    "unexpected scheme flag"
                );
                scheme = Some(if arg == "--stateless" {
                    Scheme::Slh
                } else {
                    Scheme::Xmss
                });
            }
            "--signers" => {
                ensure!(
                    command == "keygen" && count.is_none(),
                    "unexpected signer count"
                );
                count = Some(
                    args.next()
                        .context("missing signer count")?
                        .parse::<usize>()?,
                );
            }
            s if !s.starts_with('-')
                && matches!(command.as_str(), "commit" | "verify")
                && msg.is_none() =>
            {
                msg = Some(PathBuf::from(s))
            }
            _ => bail!("unexpected argument {arg}"),
        }
    }
    fs::create_dir_all(&dir)?;
    let session = Session(dir);
    if command == "keygen" || command == "sign" {
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(session.0.join("signer.lock"))?;
        file.lock()?;
        if command == "sign" {
            return session.sign(&session.public()?);
        }
        let scheme = scheme.unwrap_or(Scheme::Xmss);
        return session.keygen(scheme, count.unwrap_or(1));
    }
    let keys = session.public()?;
    let scheme = keys[0].scheme();
    match command.as_str() {
        "commit" | "verify" => {
            let document = fs::read(msg.context("missing document path")?)?;
            if command == "commit" {
                return session.commit(scheme, &document);
            }
            let verifier = session.setup(&keys)?.verifier()?;
            verifier.verify_multi(&keys, &document, &session.read("blind_sig.bin")?)?;
            println!("[PASS]");
            Ok(())
        }
        "prove" => session.prove(&keys),
        _ => bail!("unknown command {command}"),
    }
}
