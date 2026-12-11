//! The benchmark driver of the three proof systems. Each `benches/bench.rs`
//! implements [`Backend`] and calls [`main`], so all three take the same
//! arguments, time the same steps and print the same report:
//!
//!   RAYON_NUM_THREADS=8 cargo bench --locked --bench bench -- \
//!     [--stateful | --stateless] [--signers N] [ITERATIONS]
//!
//! A session is the protocol on a 10,240-byte message: the user commits;
//! each signer resumes its key from the stored top levels at the session's
//! leaf and signs, as `blindsig sign` does from signer_cache.bin; the user
//! proves, witness generation included; the verifier verifies. One untimed
//! session warms up and checks that a wrong message is rejected; the report
//! gives the mean of each step over the ITERATIONS sessions that follow
//! (default 10) and the mean proof size. Key generation, at the fixed XMSS
//! height 24 or for the SLH-DSA 128-24 sets, and the circuit setup are timed once and
//! excluded.
//!
//! With `--signers N` (default 1) the blind multisignature follows for
//! n = 1, 2, 4, ..., N, with the same sessions in every row. The keys are
//! generated once and reused as n grows; the XMSS signers share the hash
//! parameter P and sign at one leaf per session. A number of signers the
//! backend cannot build ends the sweep.

use std::time::Instant;

use anyhow::{Context, bail, ensure};

use crate::hashes::{LOG_LIFETIME, TARGET_SUM, V, W};

/// The underlying signature scheme, as `blindsig keygen` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// XMSS with WOTS-TS at the fixed height.
    Stateful,
    /// SLH-DSA-SHA2-128-24 or SLH-DSA-SHAKE-128-24.
    Stateless,
}

/// The hash a backend instantiates both schemes with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Shake256,
}

/// The size of the message of every session.
pub const DOCUMENT_BYTES: usize = 10 * 1024;

/// One proof system and scheme, as the driver runs it.
pub trait Backend: Sized {
    /// The proof system, as the report names it.
    const NAME: &'static str;
    const HASH: Hash;
    /// The largest number of signers; 1 without a blind multisignature.
    const MAX_SIGNERS: usize;
    /// The prover's and the verifier's setup for one number of signers.
    type Setup;
    /// The user's state between commit and prove.
    type Session;
    /// One signer's response.
    type Signature;
    /// The blind (multi)signature.
    type Proof;

    fn new(scheme: Scheme) -> anyhow::Result<Self>;
    /// The proof system's parameters, one report line each.
    fn parameters(&self) -> Vec<String>;
    /// Generates the next signer's key and its stored top levels.
    fn keygen(&mut self) -> anyhow::Result<()>;
    /// Builds the prover and the verifier for the first `n` signers.
    fn setup(&mut self, n: usize) -> anyhow::Result<Self::Setup>;
    /// Whether a `setup` error means the backend cannot build the circuit for n,
    /// which ends the sweep rather than the run.
    fn unsupported(_err: &anyhow::Error) -> bool {
        false
    }
    /// The circuit's dimensions, for the report.
    fn circuit(setup: &Self::Setup) -> String;
    fn commit(&mut self, setup: &mut Self::Setup, document: &[u8])
    -> anyhow::Result<Self::Session>;
    /// Signer `i` resumes its key from the stored top levels at leaf `epoch`
    /// (XMSS) and signs the session's commitment.
    fn sign(
        &mut self,
        i: usize,
        epoch: u64,
        session: &Self::Session,
    ) -> anyhow::Result<Self::Signature>;
    fn prove(
        &mut self,
        setup: &mut Self::Setup,
        session: &Self::Session,
        signatures: &[Self::Signature],
    ) -> anyhow::Result<Self::Proof>;
    fn verify(&self, setup: &Self::Setup, document: &[u8], proof: &Self::Proof) -> bool;
    /// The bytes of the commitment the user sends and of one signature the
    /// signer returns.
    fn message_sizes(session: &Self::Session, signature: &Self::Signature) -> (usize, usize);
    fn proof_size(proof: &Self::Proof) -> usize;
}

const USAGE: &str = "usage: cargo bench --locked --bench bench -- \
                     [--stateful | --stateless] [--signers N] [ITERATIONS]";

struct Args {
    scheme: Scheme,
    signers: usize,
    iterations: usize,
}

fn parse() -> anyhow::Result<Args> {
    let mut scheme = None;
    let mut signers = None;
    let mut iterations = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            // `cargo bench` passes --bench to every harness = false target.
            "--bench" => {}
            "--stateful" | "--stateless" => {
                let s = if arg == "--stateful" {
                    Scheme::Stateful
                } else {
                    Scheme::Stateless
                };
                ensure!(
                    scheme.is_none_or(|t| t == s),
                    "--stateful and --stateless are mutually exclusive"
                );
                scheme = Some(s);
            }
            "--signers" => {
                ensure!(signers.is_none(), "--signers given twice\n{USAGE}");
                let v = args.next().context("--signers needs a value")?;
                signers = Some(
                    v.parse::<usize>()
                        .ok()
                        .filter(|&n| n >= 1)
                        .with_context(|| format!("--signers takes a positive integer, not {v}"))?,
                );
            }
            v if !v.starts_with('-') && iterations.is_none() => {
                iterations = Some(
                    v.parse::<usize>()
                        .ok()
                        .filter(|n| (1..=1000).contains(n))
                        .with_context(|| format!("ITERATIONS takes 1 to 1000, not {v}"))?,
                );
            }
            _ => bail!("unknown argument {arg}\n{USAGE}"),
        }
    }
    Ok(Args {
        scheme: scheme.unwrap_or(Scheme::Stateful),
        signers: signers.unwrap_or(1),
        iterations: iterations.unwrap_or(10),
    })
}

/// Runs the benchmark the command line asks for: `X` measures the stateful
/// scheme and `S` the stateless one.
pub fn main<X: Backend, S: Backend>() -> anyhow::Result<()> {
    let args = parse()?;
    match args.scheme {
        Scheme::Stateful => run::<X>(&args),
        Scheme::Stateless => run::<S>(&args),
    }
}

/// Means over the timed sessions for one number of signers n.
struct Row {
    n: usize,
    commit: f64,
    /// Per signer.
    sign: f64,
    prove: f64,
    verify: f64,
    proof_bytes: f64,
    /// Seconds for the keys this row added, and for its setup.
    keygen: f64,
    setup: f64,
    circuit: String,
}

fn sessions(n: usize) -> Vec<usize> {
    let mut ns: Vec<usize> = std::iter::successors(Some(1), |&k| Some(k * 2))
        .take_while(|&k| k < n)
        .collect();
    ns.push(n);
    ns
}

fn run<B: Backend>(args: &Args) -> anyhow::Result<()> {
    ensure!(
        args.signers <= B::MAX_SIGNERS,
        "{}",
        if B::MAX_SIGNERS == 1 {
            format!(
                "{} has no blind multisignature: --signers takes only 1",
                B::NAME
            )
        } else {
            format!("{} takes 1 to {} signers", B::NAME, B::MAX_SIGNERS)
        }
    );
    let mut backend = B::new(args.scheme)?;
    let document: Vec<u8> = (0..DOCUMENT_BYTES).map(|i| i as u8).collect();
    let mut wrong = document.clone();
    wrong[0] ^= 1;

    let scheme = match (args.scheme, B::HASH) {
        (Scheme::Stateful, hash) => format!(
            "XMSS with WOTS-TS over {}, h = {LOG_LIFETIME}, L = {V}, w = {}, T = {TARGET_SUM}",
            match hash {
                Hash::Sha256 => "SHA-256",
                Hash::Shake256 => "SHAKE256",
            },
            1 << W
        ),
        (Scheme::Stateless, Hash::Sha256) => "SLH-DSA-SHA2-128-24".to_owned(),
        (Scheme::Stateless, Hash::Shake256) => "SLH-DSA-SHAKE-128-24".to_owned(),
    };
    println!(
        "{} · {scheme} · {} sessions for each n · {} threads",
        B::NAME,
        args.iterations,
        rayon::current_num_threads()
    );
    for line in backend.parameters() {
        println!("  {line}");
    }
    println!("  message {DOCUMENT_BYTES} B; key generation and setup excluded from the means\n");

    let mut keys = 0;
    let mut epoch = 0u64;
    for n in sessions(args.signers) {
        let t = Instant::now();
        let added = n - keys;
        while keys < n {
            backend.keygen()?;
            keys += 1;
        }
        let keygen_s = t.elapsed().as_secs_f64();
        eprintln!(
            "  keygen: {added} key{} in {keygen_s:.2} s",
            if added == 1 { "" } else { "s" }
        );

        let t = Instant::now();
        let mut setup = match backend.setup(n) {
            Ok(setup) => setup,
            Err(err) if n > 1 && B::unsupported(&err) => {
                println!("  n = {n}: unsupported: {err:#}");
                break;
            }
            Err(err) => return Err(err.context(format!("setup for {n} signer(s)"))),
        };
        let setup_s = t.elapsed().as_secs_f64();
        eprintln!("  setup: n = {n} in {setup_s:.2} s");

        let warm = session(&mut backend, &mut setup, n, epoch, &document)?;
        epoch += 1;
        ensure!(
            !backend.verify(&setup, &wrong, &warm.proof),
            "{} accepted a blind signature on the wrong message",
            B::NAME
        );
        let mut total = [0.0; 5];
        for _ in 0..args.iterations {
            let s = session(&mut backend, &mut setup, n, epoch, &document)?;
            epoch += 1;
            let proof = B::proof_size(&s.proof) as f64;
            for (sum, x) in total
                .iter_mut()
                .zip([s.commit, s.sign, s.prove, s.verify, proof])
            {
                *sum += x;
            }
        }
        let [commit, sign, prove, verify, proof_bytes] = total.map(|x| x / args.iterations as f64);
        let row = Row {
            n,
            commit,
            sign,
            prove,
            verify,
            proof_bytes,
            keygen: keygen_s,
            setup: setup_s,
            circuit: B::circuit(&setup),
        };
        if n == 1 {
            let (commitment, signature) = B::message_sizes(&warm.session, &warm.signatures[0]);
            single(&row, args.iterations, commitment, signature);
        }
        if args.signers > 1 {
            if n == 1 {
                println!(
                    "\n  Blind multisignature, means over {} sessions per row",
                    args.iterations
                );
                println!(
                    "  {:>4} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>9}  circuit",
                    "n",
                    "proof (B)",
                    "(KB)",
                    "(KiB)",
                    "prove (s)",
                    "verify (s)",
                    "sign (s)",
                    "setup (s)"
                );
            }
            println!(
                "  {:>4} {:>10.0} {:>10.2} {:>10.2} {:>10.4} {:>10.4} {:>10.4} {:>9.2}  {}",
                row.n,
                row.proof_bytes,
                row.proof_bytes / 1000.0,
                row.proof_bytes / 1024.0,
                row.prove,
                row.verify,
                row.sign,
                row.setup,
                row.circuit
            );
        }
    }
    println!("\n  Every proof verified; a wrong message was rejected.");
    Ok(())
}

fn single(row: &Row, iterations: usize, commitment: usize, signature: usize) {
    println!("  circuit: {}", row.circuit);
    println!(
        "  key generation {:.2} s, setup {:.2} s (once, excluded)\n",
        row.keygen, row.setup
    );
    println!("  Mean over {iterations} sessions (s)");
    let line = |label: &str, s: f64| println!("    {label:<44} {s:>12.6}");
    line("Commitment (user)", row.commit);
    line("Signing (signer, from the stored top levels)", row.sign);
    line("Proof generation (user, witness included)", row.prove);
    line("Proof verification (verifier)", row.verify);
    println!("\n  Sizes (B)");
    let line = |label: &str, b: f64| println!("    {label:<44} {b:>12.0}");
    line("Commitment (user to signer)", commitment as f64);
    line("Signature (signer to user)", signature as f64);
    line("Blind signature (mean)", row.proof_bytes);
    println!(
        "    {:<44} {:>12}",
        "",
        format!(
            "= {:.2} KB = {:.2} KiB",
            row.proof_bytes / 1000.0,
            row.proof_bytes / 1024.0
        )
    );
}

struct Timed<B: Backend> {
    session: B::Session,
    signatures: Vec<B::Signature>,
    proof: B::Proof,
    commit: f64,
    sign: f64,
    prove: f64,
    verify: f64,
}

fn session<B: Backend>(
    backend: &mut B,
    setup: &mut B::Setup,
    n: usize,
    epoch: u64,
    document: &[u8],
) -> anyhow::Result<Timed<B>> {
    let t = Instant::now();
    let session = backend.commit(setup, document)?;
    let commit = t.elapsed().as_secs_f64();

    let t = Instant::now();
    let signatures = (0..n)
        .map(|i| backend.sign(i, epoch, &session))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let sign = t.elapsed().as_secs_f64() / n as f64;

    let t = Instant::now();
    let proof = backend.prove(setup, &session, &signatures)?;
    let prove = t.elapsed().as_secs_f64();

    let t = Instant::now();
    let valid = backend.verify(setup, document, &proof);
    let verify = t.elapsed().as_secs_f64();
    ensure!(valid, "{} rejected an honest blind signature", B::NAME);

    Ok(Timed {
        session,
        signatures,
        proof,
        commit,
        sign,
        prove,
        verify,
    })
}
