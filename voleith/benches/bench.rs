//! Benchmarks of the blind signature on VOLEitH (C++ `bench.cpp`),
//! stateful (XMSS) by default or stateless (SLH-DSA-SHAKE-128-24) with
//! `--stateless`.
//!
//! Both follow the paper's methodology: a 10,240-byte document; each
//! iteration commits, has the signer sign, proves and verifies; proof
//! generation is the user's final round with witness generation included and
//! verification is the blind-signature verifier, both means over the
//! iterations (default 10). Key generation is reported separately: the
//! stateful key has the fixed XMSS height 24, whose 2^24 leaves keygen sweeps
//! once, and each signature resumes from the top levels, as `blindsig sign`
//! does from signer_cache.bin.
//!
//!   cargo bench -- [--stateful] [iterations]
//!   RAYON_NUM_THREADS=8 cargo bench -- --stateless [iterations]

use anyhow::{bail, ensure};
use blind_signatures_native::hashes::{LOG_LIFETIME as H, TARGET_SUM, V, W};
use blind_voleith::proof::{Config, Relation};
use blind_voleith::protocol::{self, Signer};
use blind_voleith::slh_protocol::{self as sp, SHAKE_128_24, SlhSigner};
use std::time::Instant;

const USAGE: &str = "usage: cargo bench -- [--stateful] [iterations]\n       cargo bench -- --stateless [iterations]";

fn print_size(label: &str, bytes: usize) {
    if bytes < 1024 {
        println!("    {label:<38} {bytes:>10} B");
    } else {
        println!("    {label:<38} {:>8.2} KiB", bytes as f64 / 1024.0);
    }
}

fn run_stateful(cfg: &Config, runs: usize) -> anyhow::Result<()> {
    let message = vec![0x61u8; 10 * 1024];
    let t = Instant::now();
    let keygen = Signer::generate_cached(H)?;
    let keygen_s = t.elapsed().as_secs_f64();
    let mut key = keygen.secret_key().clone();
    let pk = keygen.public_key();
    let split = keygen.subtree_height();
    let top = keygen.top_cache();
    drop(keygen);

    let (mut commit_s, mut sign_s, mut prove_s, mut verify_s) = (0.0, 0.0, 0.0, 0.0);
    let (mut com_bytes, mut sig_bytes, mut proof_bytes) = (0, 0, 0);
    for _ in 0..runs {
        let t = Instant::now();
        let state = protocol::commit(&message);
        commit_s += t.elapsed().as_secs_f64();

        let t = Instant::now();
        let response = {
            let Some(mut signer) = Signer::from_cache(key.clone(), split, &top)? else {
                bail!("the key's own top levels were rejected");
            };
            let r = signer.sign(&state.commitment, |_| Ok(()))?;
            key = signer.secret_key().clone();
            r
        };
        sign_s += t.elapsed().as_secs_f64();

        let t = Instant::now();
        let proof = protocol::unblind(cfg, &state, &pk, &response)?;
        prove_s += t.elapsed().as_secs_f64();

        let t = Instant::now();
        let valid = protocol::verify_signature(cfg, &pk, &message, &proof);
        verify_s += t.elapsed().as_secs_f64();
        ensure!(valid, "benchmark verification failed");
        com_bytes = protocol::encode_commitment(&state.commitment).len();
        sig_bytes = protocol::encode_response(&response).len();
        proof_bytes = proof.len();
    }
    let n = runs as f64;
    println!(
        "blind-xmss-voleith (Rust) benchmark  ·  {runs} iteration{}  ·  all verified",
        if runs == 1 { "" } else { "s" }
    );
    println!(
        "  message {} B  ·  SHAKE256, GF(2^128)  ·  XMSS h={}  ·  WOTS+ l={} w={} target={}",
        message.len(),
        H,
        V,
        1 << W,
        TARGET_SUM
    );
    println!(
        "  VOLE trees={}  ·  degree={}  ·  grinding={} bits",
        cfg.tau, cfg.degree, cfg.grind
    );
    println!(
        "  one-time keygen: {keygen_s:.2} s for the 2^{} leaves (excluded below)\n",
        H
    );
    println!("  Average execution times (s)");
    println!(
        "    {:<38} {:>10.6}",
        "Commitment computation (user)",
        commit_s / n
    );
    println!(
        "    {:<38} {:>10.6}",
        "Signature from cached top levels",
        sign_s / n
    );
    println!(
        "    {:<38} {:>10.6}",
        "Proof generation (user)",
        prove_s / n
    );
    println!(
        "    {:<38} {:>10.6}\n",
        "Proof verification (verifier)",
        verify_s / n
    );
    println!("  Sizes of the main objects");
    print_size("Public key of S (pk)", pk.encode().len());
    print_size("Secret key of S (sk)", key.encode()?.len());
    print_size("Commitment M", com_bytes);
    print_size("Signature of S", sig_bytes);
    print_size("Final signature (NIZK proof)", proof_bytes);
    Ok(())
}

fn run_stateless(cfg: &Config, runs: usize) -> anyhow::Result<()> {
    let p = SHAKE_128_24;
    let dims = sp::statement(&p, &Default::default(), &[0; 32]).dims(cfg.degree);
    println!(
        "== {} on VOLEitH (Rust)  (signature {} B, {} signer threads, {runs} iterations)",
        p.name,
        p.sig_bytes(),
        rayon::current_num_threads()
    );
    println!(
        "  VOLE trees={}  degree={}  grinding={} bits",
        cfg.tau, cfg.degree, cfg.grind
    );
    println!(
        "  circuit: {} Keccak-f permutations, {} constraints, {}-byte extended witness ({} primary)",
        dims.permutations,
        dims.constraints,
        dims.witness_bits / 8,
        dims.primary_bytes
    );
    let message = vec![0x61u8; 10 * 1024];
    let t = Instant::now();
    let signer = SlhSigner::generate(&p)?;
    let keygen_s = t.elapsed().as_secs_f64();
    let pk = signer.public_key();
    let (mut commit_s, mut sign_s, mut prove_s, mut verify_s) = (0.0, 0.0, 0.0, 0.0);
    let mut proof_bytes = 0;
    for i in 0..runs {
        let t = Instant::now();
        let state = sp::commit(&message);
        commit_s += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let sig = signer.sign(&state.commitment);
        sign_s += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let proof = sp::unblind(cfg, &p, &state, &pk, &sig)?;
        prove_s += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let ok = sp::verify_signature(cfg, &p, &pk, &message, &proof);
        verify_s += t.elapsed().as_secs_f64();
        ensure!(ok, "benchmark verification failed");
        proof_bytes = proof.len();
        if i == 0 {
            let mut other = message.clone();
            other[0] ^= 1;
            ensure!(
                !sp::verify_signature(cfg, &p, &pk, &other, &proof),
                "a wrong document verified"
            );
        }
    }
    let n = runs as f64;
    println!(
        "  signer: keygen {keygen_s:.2} s, sign {:.3} s (mean of {runs})",
        sign_s / n
    );
    println!("  Commitment (user)          {:8.4} s", commit_s / n);
    println!("  Proof generation (user)    {:8.4} s", prove_s / n);
    println!("  Proof verification         {:8.4} s", verify_s / n);
    println!(
        "  Blind signature            {:8.2} KB  ({proof_bytes} bytes)",
        proof_bytes as f64 / 1000.0
    );
    println!("  all verified; a wrong document is rejected");
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let mut stateless = false;
    let mut positional = Vec::new();
    // `cargo bench` passes `--bench`; ignore it.
    for a in std::env::args().skip(1).filter(|a| a != "--bench") {
        match a.as_str() {
            "--stateful" => stateless = false,
            "--stateless" => stateless = true,
            s if s.starts_with("--") => bail!("unknown option {s}\n{USAGE}"),
            _ => positional.push(a),
        }
    }
    ensure!(positional.len() <= 1, "{USAGE}");
    let runs = match positional.first() {
        None => 10,
        Some(v) => match v.parse::<usize>() {
            Ok(n) if (1..=1000).contains(&n) => n,
            _ => bail!("benchmark argument out of range: {v}"),
        },
    };
    let cfg = Config::default();
    if stateless {
        run_stateless(&cfg, runs)
    } else {
        run_stateful(&cfg, runs)
    }
}
