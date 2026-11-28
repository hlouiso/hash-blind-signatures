use anyhow::{Context, Result, bail, ensure};
use blind_longfellow::{PublicKey, Scheme, Setup, Signature};
use blind_signatures_native::{
    slh::{native::SlhKey, params::SLH_DSA_SHA2_128_24 as SLH},
    xmss::XmssKeyPair,
};
use std::time::Instant;

enum Signer {
    Xmss(XmssKeyPair),
    Slh(SlhKey),
}
fn main() -> Result<()> {
    let mut scheme = Scheme::Xmss;
    let mut iterations = None;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--stateless" => scheme = Scheme::Slh,
            "--bench" => {}
            n if iterations.is_none() => {
                iterations = Some(n.parse::<usize>().context("expected iteration count")?)
            }
            _ => bail!("unexpected argument {arg}"),
        }
    }
    let count = iterations.unwrap_or(if scheme == Scheme::Xmss { 10 } else { 5 });
    ensure!(
        count > 0 && (scheme == Scheme::Slh || count <= 1024),
        "invalid iteration count for benchmark key"
    );
    let t = Instant::now();
    let setup = Setup::compile(scheme)?;
    println!(
        "{scheme:?}  inputs/wires/terms {:?}  archive {} bytes  compile+encode {:.3} s",
        setup.geometry(),
        setup.encode().len(),
        t.elapsed().as_secs_f64()
    );
    let t = Instant::now();
    let cached = Setup::load(scheme, setup.encode())?;
    let load = t.elapsed();
    let t = Instant::now();
    let verifier = cached.verifier()?;
    let verify_setup = t.elapsed();
    let t = Instant::now();
    let prover = setup.prover()?;
    println!(
        "archive load {:.3} s  warm verifier {:.3} s  warm prover {:.3} s  committed cells {}",
        load.as_secs_f64(),
        verify_setup.as_secs_f64(),
        t.elapsed().as_secs_f64(),
        verifier.committed_cells()
    );
    let t = Instant::now();
    let (mut signer, pk) = match scheme {
        Scheme::Xmss => {
            let seed = rand::random();
            let k = XmssKeyPair::generate_from_seed(&rand::random(), &seed, 10);
            let pk = PublicKey::Xmss {
                root: k.root,
                seed,
                height: 10,
            };
            (Signer::Xmss(k), pk)
        }
        Scheme::Slh => {
            let seed = rand::random();
            let k = SlhKey::keygen_internal(SLH, &rand::random(), &rand::random(), &seed);
            let pk = PublicKey::Slh {
                seed,
                root: k.pk_root,
            };
            (Signer::Slh(k), pk)
        }
    };
    println!("keygen {:.3} s", t.elapsed().as_secs_f64());
    let doc: Vec<u8> = (0..10240).map(|i| i as u8).collect();
    let mut totals = [0.0; 6];
    for _ in 0..count {
        let t = Instant::now();
        let digest = scheme.tags().message_hash(&doc);
        let (com, r) = scheme
            .tags()
            .sample_commitment_for_digest(&mut rand::rng(), &digest);
        totals[0] += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let d = scheme.tags().com_digest(&com);
        let xmss;
        let slh;
        let sig = match &mut signer {
            Signer::Xmss(key) => {
                xmss = key.sign(&mut rand::rng(), &d)?;
                Signature::Xmss(&xmss)
            }
            Signer::Slh(key) => {
                slh = key.sign(&d, Some(&rand::random())).to_bytes();
                Signature::Slh(&slh)
            }
        };
        totals[1] += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let witness = prover.prepare(&pk, &digest, &com, &r, sig)?;
        totals[2] += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let proof = witness.prove()?;
        totals[3] += t.elapsed().as_secs_f64();
        let t = Instant::now();
        verifier.verify(&pk, &doc, &proof)?;
        totals[4] += t.elapsed().as_secs_f64();
        totals[5] += proof.len() as f64;
    }
    let [commit, sign, witness, prove, verify, bytes] = totals.map(|v| v / count as f64);
    println!(
        "{count} verified proofs (mean), {bytes:.1} bytes, {:.2} KiB",
        bytes / 1024.
    );
    println!(
        "commit {:.2} ms  sign {:.2} ms  witness {:.2} ms  proof engine {:.2} ms  witness+proof {:.2} ms  verify {:.2} ms",
        commit * 1000.,
        sign * 1000.,
        witness * 1000.,
        prove * 1000.,
        (witness + prove) * 1000.,
        verify * 1000.
    );
    Ok(())
}
