//! The blind-signature CLI (C++ `cli.cpp`), with the same commands,
//! artefact files and signer cache.

use anyhow::{Context, bail, ensure};
use blind_signatures_native::hashes::LOG_LIFETIME;
use blind_signatures_native::shake::shake_th;
use blind_signatures_native::xmss::cache_split_height;
use blind_voleith::circuit::XMSS_SIG_BYTES;
use blind_voleith::proof::{Config, Relation};
use blind_voleith::protocol::{self, PublicKey, SecretKey, Signer, UserState};
use blind_voleith::slh_protocol::{
    self as sp, SHAKE_128_24, SlhPublicKey, SlhSecretKey, SlhSigner, SlhUserState,
};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn read(path: &Path, limit: u64) -> anyhow::Result<Vec<u8>> {
    let len = fs::metadata(path)
        .with_context(|| format!("cannot open {}", path.display()))?
        .len();
    ensure!(len <= limit, "invalid file length: {}", path.display());
    fs::read(path).with_context(|| format!("cannot read {}", path.display()))
}

/// The rename and fsync complete before a reserved XMSS leaf can be
/// released. A stable sidecar lock coordinates processes despite
/// replacement of the key.
fn write(path: &Path, b: &[u8]) -> anyhow::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let suffix: [u8; 6] = blind_voleith::random::random();
    let tmp = PathBuf::from(format!(
        "{}.tmp.{}",
        path.display(),
        suffix
            .iter()
            .map(|x| format!("{:02x}", x))
            .collect::<String>()
    ));
    let result = (|| -> anyhow::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .context("cannot create temporary artifact")?;
        f.write_all(b).context("artifact write failed")?;
        f.sync_all().context("artifact fsync failed")?;
        drop(f);
        fs::rename(&tmp, path).context("artifact replacement failed")?;
        File::open(dir)
            .context("cannot open artifact directory")?
            .sync_all()
            .context("directory fsync failed")
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// An exclusive lock on `signer.lock`, released on drop.
struct Lock(#[allow(dead_code)] File);

impl Lock {
    fn new(path: &Path) -> anyhow::Result<Lock> {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .context("cannot open signer lock")?;
        f.lock().context("cannot lock signer state")?;
        Ok(Lock(f))
    }
}

/// The stateful scheme fixes the XMSS height at the levels the circuit
/// checks; a key file of any other height was not made by this keygen.
fn require_fixed_height(height: u8, file: &str) -> anyhow::Result<()> {
    ensure!(
        height as usize == LOG_LIFETIME,
        "{file} has XMSS height {height}; keys have height {}, run keygen again",
        LOG_LIFETIME
    );
    Ok(())
}

fn usage(cfg: &Config) {
    let h = LOG_LIFETIME;
    println!(
        "usage: blindsig <keygen|commit|sign|prove|verify|params> [message_file] [-d directory] [--stateful|--stateless]"
    );
    println!(
        "keygen --stateful (the default) puts XMSS of height {h} underneath,\n2^{h} one-time signatures (the lifetime of SLH-DSA-128-24): each signature
consumes a leaf and sign rewrites signer_key.bin; keygen sweeps all the
leaves, a few minutes on 8 cores. keygen --stateless
puts SLH-DSA-SHAKE-128-24 underneath: sign never rewrites the key. The
other commands follow the scheme recorded in the key files. In both
schemes keygen also writes signer_cache.bin, the upper levels of the
signer's tree, so that sign rebuilds one small subtree instead of the
whole key; without it, sign rebuilds the key and rewrites the cache."
    );
    println!(
        "Application hashes: SHAKE256; VOLE: GF(2^128), tau={}, degree={}, grind={}.",
        cfg.tau, cfg.degree, cfg.grind
    );
}

// signer_cache.bin: the upper levels of the signer's tree, so that sign
// rebuilds one small subtree rather than the whole key. Framed like the other
// artefacts ("HBVO001", kind 'X' for XMSS or 'L' for SLH-DSA), then a header,
// the levels from the bottom one up and a 32-byte tag, SHAKE256 under the
// secret seed of everything before it, which ties the cache to its key. The
// XMSS header is height || split, the SLH-DSA header set || first. A missing
// or invalid cache only costs time: sign rebuilds the tree and writes a fresh
// cache.
const CACHE_MAGIC: &[u8; 7] = b"HBVO001";
const CACHE_DOMAIN: &[u8] = b"blindsig-voleith/signer-cache/v1";
const CACHE_TAG_BYTES: usize = 32;

fn cache_tag(secret: &[u8], body: &[u8]) -> [u8; CACHE_TAG_BYTES] {
    let mut m = secret.to_vec();
    m.extend_from_slice(body);
    let mut tag = [0u8; CACHE_TAG_BYTES];
    shake_th(CACHE_DOMAIN, &m, &mut tag);
    tag
}

fn cache_file(kind: u8, header: [u8; 2], nodes: &[u8], secret: &[u8]) -> Vec<u8> {
    let mut b = CACHE_MAGIC.to_vec();
    b.push(kind);
    b.extend_from_slice(&header);
    b.extend_from_slice(nodes);
    let tag = cache_tag(secret, &b);
    b.extend_from_slice(&tag);
    b
}

struct Cache {
    header: [u8; 2],
    nodes: Vec<u8>,
}

fn read_cache(dir: &Path, kind: u8, secret: &[u8]) -> anyhow::Result<Option<Cache>> {
    let path = dir.join("signer_cache.bin");
    if !path.exists() {
        return Ok(None);
    }
    let b = read(&path, 64 << 20)?;
    if b.len() < 10 + CACHE_TAG_BYTES || &b[..7] != CACHE_MAGIC || b[7] != kind {
        return Ok(None);
    }
    let body = b.len() - CACHE_TAG_BYTES;
    if cache_tag(secret, &b[..body])[..] != b[body..] {
        return Ok(None);
    }
    Ok(Some(Cache {
        header: [b[8], b[9]],
        nodes: b[10..body].to_vec(),
    }))
}

fn tree_source(from_cache: bool) -> &'static str {
    if from_cache {
        "from signer_cache.bin"
    } else {
        "rebuilt (no valid signer_cache.bin), cache written"
    }
}

/// signer_pub.bin tells the user and the verifier which scheme the signer has.
fn stateless_pub(dir: &Path, who: &str) -> anyhow::Result<(bool, Vec<u8>)> {
    ensure!(
        dir.join("signer_pub.bin").exists(),
        "{who} needs signer_pub.bin, which records the signer's scheme; run keygen first"
    );
    let pub_ = read(&dir.join("signer_pub.bin"), 64)?;
    Ok((sp::artifact_kind(&pub_) == Some(b'p'), pub_))
}

fn read_state(dir: &Path, stateless: bool) -> anyhow::Result<Vec<u8>> {
    let state = read(&dir.join("user_state.bin"), 400)?;
    if (sp::artifact_kind(&state) == Some(b'u')) != stateless {
        let (was, is) = if stateless {
            ("stateful (XMSS)", "stateless (SLH-DSA)")
        } else {
            ("stateless (SLH-DSA)", "stateful (XMSS)")
        };
        bail!(
            "user_state.bin was committed for the {was} scheme but signer_pub.bin is {is}; run commit again"
        );
    }
    Ok(state)
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let cfg = Config::default();
    let p = SHAKE_128_24;
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        usage(&cfg);
        std::process::exit(1);
    }
    let command = args[1].as_str();
    let (mut dir, mut message) = (PathBuf::from("."), None::<PathBuf>);
    let mut scheme = 0; // 0 unset, 1 stateful, 2 stateless
    let mut i = 2;
    while i < args.len() {
        let a = args[i].as_str();
        if (a == "-d" || a == "--dir") && i + 1 < args.len() {
            i += 1;
            dir = PathBuf::from(&args[i]);
        } else if a == "--stateful" || a == "--stateless" {
            let s = if a == "--stateful" { 1 } else { 2 };
            ensure!(
                scheme == 0 || scheme == s,
                "--stateful and --stateless are mutually exclusive"
            );
            scheme = s;
        } else if a == "-h" || a == "--help" {
            usage(&cfg);
            return Ok(());
        } else if !a.starts_with('-') && message.is_none() {
            message = Some(PathBuf::from(a));
        } else {
            bail!("unknown or incomplete argument: {a}");
        }
        i += 1;
    }
    if command == "--help" || command == "-h" {
        usage(&cfg);
        return Ok(());
    }
    let has_message = command == "commit" || command == "verify";
    ensure!(
        has_message == message.is_some(),
        "message file required only for commit and verify"
    );
    ensure!(
        scheme == 0 || command == "keygen",
        "--stateful and --stateless are keygen options; {command} follows the key files"
    );
    let start = Instant::now();
    let done = |start: Instant| println!("{command}: {} s", start.elapsed().as_secs_f64());
    match command {
        "keygen" => {
            fs::create_dir_all(&dir)?;
            let _lock = Lock::new(&dir.join("signer.lock"))?;
            ensure!(
                !dir.join("signer_key.bin").exists() && !dir.join("signer_pub.bin").exists(),
                "key artifacts already exist; choose a new directory"
            );
            if scheme == 2 {
                let signer = SlhSigner::generate(&p)?;
                let sk = signer.secret_key();
                write(&dir.join("signer_key.bin"), &sk.encode(&p)?)?;
                write(
                    &dir.join("signer_pub.bin"),
                    &signer.public_key().encode(&p)?,
                )?;
                write(
                    &dir.join("signer_cache.bin"),
                    &cache_file(
                        b'L',
                        [1, signer.top_first() as u8],
                        &signer.top_cache(),
                        &sk.sk_seed,
                    ),
                )?;
                println!("{} (stateless) capacity={}", p.name, 1u64 << 24);
            } else {
                let height = LOG_LIFETIME;
                let signer = Signer::generate_cached(height)?;
                let sk = signer.secret_key();
                write(&dir.join("signer_key.bin"), &sk.encode()?)?;
                write(&dir.join("signer_pub.bin"), &signer.public_key().encode())?;
                write(
                    &dir.join("signer_cache.bin"),
                    &cache_file(
                        b'X',
                        [height as u8, signer.subtree_height() as u8],
                        &signer.top_cache(),
                        &sk.seed,
                    ),
                )?;
                println!("XMSS height={height} capacity={}", 1u64 << height);
            }
        }
        "commit" => {
            let msg = fs::read(message.as_ref().unwrap())
                .with_context(|| format!("cannot open {}", message.as_ref().unwrap().display()))?;
            let (stateless, _) = stateless_pub(&dir, "commit")?;
            if stateless {
                let state = sp::commit(&msg);
                write(&dir.join("user_state.bin"), &state.encode())?;
                write(
                    &dir.join("commitment.bin"),
                    &protocol::encode_commitment(&state.commitment),
                )?;
            } else {
                let state = protocol::commit(&msg);
                write(&dir.join("user_state.bin"), &state.encode())?;
                write(
                    &dir.join("commitment.bin"),
                    &protocol::encode_commitment(&state.commitment),
                )?;
            }
        }
        "sign" if sp::artifact_kind(&read(&dir.join("signer_key.bin"), 128)?) == Some(b'k') => {
            // A stateless key is never rewritten, so signing needs no lock.
            let com = protocol::decode_commitment(&read(&dir.join("commitment.bin"), 264)?)?;
            let sk = SlhSecretKey::decode(&p, &read(&dir.join("signer_key.bin"), 128)?)?;
            let cached = match read_cache(&dir, b'L', &sk.sk_seed)? {
                Some(c) if c.header[0] == 1 => {
                    SlhSigner::from_cache(&p, &sk, c.header[1] as u32, &c.nodes)
                }
                _ => None,
            };
            let from_cache = cached.is_some();
            let signer = match cached {
                Some(s) => s,
                None => SlhSigner::from_secret(&p, &sk)?,
            };
            let sig = signer.sign(&com);
            let d = sp::commitment_digest(&com);
            ensure!(
                sp::slh_verify(&p, &sk.public_key(), &d, &sig),
                "the signature does not verify (deleting signer_cache.bin makes sign rebuild it)"
            );
            if !from_cache {
                write(
                    &dir.join("signer_cache.bin"),
                    &cache_file(
                        b'L',
                        [1, signer.top_first() as u8],
                        &signer.top_cache(),
                        &sk.sk_seed,
                    ),
                )?;
            }
            write(&dir.join("slh_sig.bin"), &sp::encode_response(&p, &sig)?)?;
            println!(
                "Stateless {} signature; signer_key.bin unchanged; top tree {}",
                p.name,
                tree_source(from_cache)
            );
        }
        "sign" => {
            let _lock = Lock::new(&dir.join("signer.lock"))?;
            let com = protocol::decode_commitment(&read(&dir.join("commitment.bin"), 264)?)?;
            let sk = SecretKey::decode(&read(&dir.join("signer_key.bin"), 65)?)?;
            require_fixed_height(sk.height, "signer_key.bin")?;
            ensure!(sk.next_leaf != 1u64 << sk.height, "XMSS key exhausted");
            let cached = match read_cache(&dir, b'X', &sk.seed)? {
                Some(c) if c.header[0] == sk.height => {
                    Signer::from_cache(sk.clone(), c.header[1] as usize, &c.nodes)?
                }
                _ => None,
            };
            let from_cache = cached.is_some();
            let mut signer = match cached {
                Some(s) => s,
                None => Signer::new_split(sk.clone(), cache_split_height(sk.height as usize))?,
            };
            if !from_cache {
                write(
                    &dir.join("signer_cache.bin"),
                    &cache_file(
                        b'X',
                        [sk.height, signer.subtree_height() as u8],
                        &signer.top_cache(),
                        &sk.seed,
                    ),
                )?;
            }
            let key_path = dir.join("signer_key.bin");
            let response = signer.sign(&com, |key| write(&key_path, &key.encode()?))?;
            write(
                &dir.join("xmss_sig.bin"),
                &protocol::encode_response(&response),
            )?;
            println!("Consumed XMSS leaf {}", response.epoch);
            println!("XMSS tree {}", tree_source(from_cache));
        }
        "prove" => {
            let (stateless, pub_) = stateless_pub(&dir, "prove")?;
            let state = read_state(&dir, stateless)?;
            let signature = if stateless {
                let pk = SlhPublicKey::decode(&p, &pub_)?;
                let state = SlhUserState::decode(&state)?;
                let sig = sp::decode_response(
                    &p,
                    &read(&dir.join("slh_sig.bin"), 16 + p.sig_bytes() as u64)?,
                )?;
                sp::unblind(&cfg, &p, &state, &pk, &sig)?
            } else {
                let pk = PublicKey::decode(&pub_)?;
                require_fixed_height(pk.height, "signer_pub.bin")?;
                let state = UserState::decode(&state)?;
                let response = protocol::decode_response(&read(
                    &dir.join("xmss_sig.bin"),
                    8 + XMSS_SIG_BYTES as u64,
                )?)?;
                protocol::unblind(&cfg, &state, &pk, &response)?
            };
            write(&dir.join("blind_sig.bin"), &signature)?;
            println!("Blind signature: {} bytes", signature.len());
        }
        "verify" => {
            let msg = fs::read(message.as_ref().unwrap())
                .with_context(|| format!("cannot open {}", message.as_ref().unwrap().display()))?;
            let (stateless, pub_) = stateless_pub(&dir, "verify")?;
            let ok = if stateless {
                let pk = SlhPublicKey::decode(&p, &pub_)?;
                let dims = sp::statement(&p, &pk, &[0; 32]).dims(cfg.degree);
                let proof = read(&dir.join("blind_sig.bin"), cfg.layout(&dims).size as u64)?;
                sp::verify_signature(&cfg, &p, &pk, &msg, &proof)
            } else {
                let pk = PublicKey::decode(&pub_)?;
                require_fixed_height(pk.height, "signer_pub.bin")?;
                let dims = protocol::statement(&pk, &[0; 32]).dims(cfg.degree);
                let proof = read(&dir.join("blind_sig.bin"), cfg.layout(&dims).size as u64)?;
                protocol::verify_signature(&cfg, &pk, &msg, &proof)
            };
            if !ok {
                eprintln!("[FAIL]");
                std::process::exit(1);
            }
            println!("[PASS]");
        }
        "params" => {
            let xd = protocol::statement(
                &PublicKey {
                    seed: [0; 16],
                    root: [0; 16],
                    height: LOG_LIFETIME as u8,
                },
                &[0; 32],
            )
            .dims(cfg.degree);
            println!(
                "Witness: {} bytes; constraints: {}; Keccak permutations: {}; proof: {} bytes",
                xd.witness_bits / 8,
                xd.constraints,
                xd.permutations,
                cfg.layout(&xd).size
            );
            let sd = sp::statement(&p, &Default::default(), &[0; 32]).dims(cfg.degree);
            println!(
                "Stateless ({}) witness: {} bytes; constraints: {}; Keccak permutations: {}; proof: {} bytes",
                p.name,
                sd.witness_bits / 8,
                sd.constraints,
                sd.permutations,
                cfg.layout(&sd).size
            );
        }
        _ => {
            usage(&cfg);
            std::process::exit(1);
        }
    }
    done(start);
    Ok(())
}
