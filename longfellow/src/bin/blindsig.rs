//! The five file-based rounds, using a fresh single-signer key in each directory.
use anyhow::{Context, Result, anyhow, bail, ensure};
use blind_longfellow::{Opening, PublicKey, Scheme, Setup, Signature};
use blind_signatures_native::{
    commitment::{HmCommitment, sample_commitment},
    serialize::{self, SignerKey, UserState},
    slh::{
        native::{HashFamily, SlhKey, hmac_sha256, slh_verify},
        params::SLH_DSA_SHA2_128_24 as SLH,
        serialize as stateless,
    },
    xmss::{XmssKeyPair, cache_split_height, xmss_verify},
};
use rand::Rng;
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

fn one<T>(records: Vec<T>) -> Result<T> {
    let [item]: [T; 1] = records
        .try_into()
        .map_err(|_| anyhow!("expected one signer"))?;
    Ok(item)
}
struct Session(PathBuf);
impl Session {
    fn read(&self, name: &str) -> Result<Vec<u8>> {
        fs::read(self.0.join(name)).with_context(|| format!("read {name}"))
    }
    fn write(&self, name: &str, data: &[u8]) -> Result<()> {
        atomic_write(&self.0.join(name), data)
    }
    fn public(&self) -> Result<PublicKey> {
        let bytes = self.read("signer_pub.bin")?;
        if bytes.starts_with(&stateless::SLH_PUB_MAGIC) {
            let (_, keys) = stateless::read_slh_pub(&bytes).context("invalid SLH public key")?;
            let pk = one(keys)?;
            Ok(PublicKey::Slh {
                seed: pk.pk_seed,
                root: pk.pk_root,
            })
        } else {
            let (roots, seed, height) =
                serialize::read_signer_pub(&bytes).context("invalid XMSS public key")?;
            Ok(PublicKey::Xmss {
                seed,
                root: one(roots)?,
                height,
            })
        }
    }
    fn write_top(&self, secret: &[u8], first: usize, levels: &[Vec<[u8; 16]>]) -> Result<()> {
        let mut out = vec![first.try_into()?];
        for level in levels {
            out.extend_from_slice(level.as_flattened());
        }
        out.extend(hmac_sha256(
            secret,
            &[b"blind-longfellow-v2/signer-cache", &out],
        ));
        self.write("signer_cache.bin", &out)
    }
    fn top(&self, secret: &[u8], h: usize) -> Option<(usize, Vec<Vec<[u8; 16]>>)> {
        let data = self.read("signer_cache.bin").ok()?;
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
            let (level, remaining) = rest.split_at_checked(16usize.checked_shl((h - z) as u32)?)?;
            levels.push(level.as_chunks::<16>().0.to_vec());
            rest = remaining;
        }
        rest.is_empty().then_some((first, levels))
    }
    fn keygen(&self, scheme: Scheme, height: usize) -> Result<()> {
        let mut rng = rand::rng();
        match scheme {
            Scheme::Xmss => {
                let mut secret = [0; 32];
                let mut pk_seed = [0; 16];
                rng.fill_bytes(&mut secret);
                rng.fill_bytes(&mut pk_seed);
                let kp = XmssKeyPair::generate_from_seed_with_subtree_h(
                    &secret,
                    &pk_seed,
                    height,
                    cache_split_height(height),
                );
                self.write_top(&secret, kp.subtree_height(), kp.top_levels())?;
                self.write(
                    "signer_pub.bin",
                    &serialize::write_signer_pub(&[kp.root], &pk_seed, height),
                )?;
                self.write(
                    "signer_key.bin",
                    &serialize::write_signer_keys(
                        &[SignerKey {
                            sk_seed: secret,
                            next_leaf: 0,
                        }],
                        &pk_seed,
                        height,
                    ),
                )?;
            }
            Scheme::Slh => {
                let key =
                    SlhKey::keygen_internal(SLH, &rand::random(), &rand::random(), &rand::random());
                let sk = stateless::SlhSecretKey::of(&key);
                let (first, levels) = key.top_cache();
                self.write_top(&sk.sk_seed, first, levels)?;
                self.write(
                    "signer_pub.bin",
                    &stateless::write_slh_pub(&SLH, &[sk.public_key()]),
                )?;
                self.write("signer_key.bin", &stateless::write_slh_keys(&SLH, &[sk]))?;
            }
        }
        Ok(())
    }
    fn commit(&self, pk: &PublicKey, msg: &[u8]) -> Result<()> {
        let (com, bytes) = match pk {
            PublicKey::Xmss { .. } => {
                let (com, opening) = sample_commitment(&mut rand::rng(), msg);
                let bytes = serialize::write_user_state(&UserState {
                    com: com.clone(),
                    opening,
                });
                (com, bytes)
            }
            PublicKey::Slh { .. } => {
                let state = stateless::slh_commit(&mut rand::rng(), msg);
                let bytes = stateless::write_slh_user_state(&state);
                (state.com, bytes)
            }
        };
        self.write("user_state.bin", &bytes)?;
        self.write("commitment.bin", &com.to_bytes())
    }
    fn sign(&self, pk: &PublicKey) -> Result<()> {
        let key = self.read("signer_key.bin")?;
        let com = serialize::read_commitment(&self.read("commitment.bin")?)
            .context("invalid commitment")?;
        let d = pk.scheme().tags().com_digest(&com);
        match pk {
            PublicKey::Xmss { seed, root, height } => {
                let (keys, pk_seed, h) =
                    serialize::read_signer_keys(&key).context("invalid XMSS key")?;
                let mut sk = one(keys)?;
                ensure!(h == *height && &pk_seed == seed, "key pair mismatch");
                ensure!(sk.next_leaf < 1u64 << h, "XMSS key exhausted");
                let mut signer = match self
                    .top(&sk.sk_seed, h)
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
                        self.write_top(&sk.sk_seed, k.subtree_height(), k.top_levels())?;
                        k
                    }
                };
                ensure!(&signer.root == root, "XMSS public root mismatch");
                signer.set_next_leaf(sk.next_leaf);
                let signature = signer.sign(&mut rand::rng(), &d)?;
                ensure!(xmss_verify(root, &d, &signature), "invalid signer cache");
                sk.next_leaf = signer.next_leaf();
                // Persist the consumed leaf before publishing any signature bytes.
                self.write(
                    "signer_key.bin",
                    &serialize::write_signer_keys(&[sk], seed, h),
                )?;
                self.write("xmss_sig.bin", &serialize::write_xmss_sig(&signature))
            }
            PublicKey::Slh { seed, root } => {
                let (_, secrets) = stateless::read_slh_keys(&key).context("invalid SLH key")?;
                let sk = one(secrets)?;
                ensure!(
                    &sk.pk_seed == seed && &sk.pk_root == root,
                    "key pair mismatch"
                );
                let k = match self.top(&sk.sk_seed, SLH.hp).and_then(|(i, l)| {
                    SlhKey::from_top_cache(
                        SLH,
                        HashFamily::Sha2,
                        &sk.sk_seed,
                        &sk.sk_prf,
                        seed,
                        root,
                        i,
                        l,
                    )
                }) {
                    Some(k) => k,
                    None => {
                        let k = SlhKey::keygen_internal(SLH, &sk.sk_seed, &sk.sk_prf, seed);
                        let (i, l) = k.top_cache();
                        self.write_top(&sk.sk_seed, i, l)?;
                        k
                    }
                };
                let sig = k.sign(&d, Some(&rand::random()));
                ensure!(
                    slh_verify(SLH, seed, root, &d, &sig),
                    "SLH signature does not verify"
                );
                self.write("slh_sig.bin", &stateless::write_slh_sigs(&SLH, &[sig]))
            }
        }
    }
    fn setup(&self, scheme: Scheme) -> Result<Setup> {
        let name = match scheme {
            Scheme::Xmss => "xmss.lfc3",
            Scheme::Slh => "slh.lfc3-bundle",
        };
        let path = self.0.join(name);
        match fs::read(&path) {
            Ok(bytes) => Setup::load(scheme, &bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let s = Setup::compile(scheme)?;
                atomic_write(&path, s.encode())?;
                Ok(s)
            }
            Err(e) => Err(e.into()),
        }
    }
    fn prove(&self, pk: &PublicKey) -> Result<()> {
        let data = self.read("user_state.bin")?;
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
        let prover = self.setup(pk.scheme())?.prover()?;
        let d = tags.com_digest(&com);
        let proof = match pk {
            PublicKey::Xmss { seed, root, height } => {
                let sig = serialize::read_xmss_sig(&self.read("xmss_sig.bin")?, seed, *height, &d)
                    .context("invalid XMSS signature")?;
                ensure!(xmss_verify(root, &d, &sig), "invalid XMSS signature");
                prover.prove(pk, &digest, &com, &r, Signature::Xmss(&sig))?
            }
            PublicKey::Slh { seed, root } => {
                let (_, sigs) = stateless::read_slh_sigs(&self.read("slh_sig.bin")?)
                    .context("invalid SLH signature")?;
                let sig = one(sigs)?;
                ensure!(
                    slh_verify(SLH, seed, root, &d, &sig),
                    "invalid SLH signature"
                );
                prover.prove(pk, &digest, &com, &r, Signature::Slh(&sig.to_bytes()))?
            }
        };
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
            "blindsig keygen [--stateful | --stateless] [--height 1..24]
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
    let mut height = None;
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
            "--height" => {
                ensure!(command == "keygen" && height.is_none(), "unexpected height");
                height = Some(args.next().context("missing height")?.parse::<usize>()?);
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
        ensure!(
            height.is_none() || scheme == Scheme::Xmss,
            "--height applies to XMSS"
        );
        let height = height.unwrap_or(24);
        ensure!((1..=24).contains(&height), "XMSS height out of range");
        return session.keygen(scheme, height);
    }
    let pk = session.public()?;
    match command.as_str() {
        "commit" | "verify" => {
            let document = fs::read(msg.context("missing document path")?)?;
            if command == "commit" {
                return session.commit(&pk, &document);
            }
            session.setup(pk.scheme())?.verifier()?.verify(
                &pk,
                &document,
                &session.read("blind_sig.bin")?,
            )?;
            println!("[PASS]");
            Ok(())
        }
        "prove" => session.prove(&pk),
        _ => bail!("unknown command {command}"),
    }
}
