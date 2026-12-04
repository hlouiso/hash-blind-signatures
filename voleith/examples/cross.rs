//! Cross-implementation check against artefacts of the C++ backend:
//! `cross witness DIR`, `cross prove DIR`, `cross verify DIR FILE`.

use blind_voleith::proof::Config;
use blind_voleith::protocol::{self, PublicKey, UserState};
use blind_voleith::slh_protocol::TOY_W4;
use blind_voleith::slh_protocol::{self as sp, SlhPublicKey, SlhUserState};
use std::fs;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let d = &args[2];
    let rd = |f: &str| fs::read(format!("{d}/{f}"));
    let cfg = Config::default();
    if let Some(cmd) = args[1].strip_prefix("slh") {
        let p = TOY_W4;
        let raw = rd("slh_pub.raw")?;
        let pk = SlhPublicKey {
            pk_seed: raw[..16].try_into()?,
            pk_root: raw[16..].try_into()?,
        };
        match cmd {
            "witness" => {
                let st = SlhUserState::decode(&rd("slh_state.bin")?)?;
                let primary = sp::primary_witness(&p, &st, &pk, &rd("slh_sig.raw")?)?;
                let w = cfg.witness(&sp::statement(&p, &pk, &st.digest), &primary)?;
                anyhow::ensure!(w == rd("slh_witness.bin")?, "extended witness differs");
                println!("SLH witness identical ({} bytes)", w.len());
            }
            "prove" => {
                let st = SlhUserState::decode(&rd("slh_state.bin")?)?;
                fs::write(
                    format!("{d}/slh_proof_rs.bin"),
                    sp::unblind(&cfg, &p, &st, &pk, &rd("slh_sig.raw")?)?,
                )?;
            }
            "verify" => {
                let ok =
                    sp::verify_signature(&cfg, &p, &pk, &rd("slh_message.txt")?, &rd(&args[3])?);
                println!("{}", if ok { "PASS" } else { "FAIL" });
                std::process::exit(if ok { 0 } else { 1 });
            }
            _ => anyhow::bail!("unknown command"),
        }
        return Ok(());
    }
    let pk = PublicKey::decode(&rd("signer_pub.bin")?)?;
    match args[1].as_str() {
        "witness" => {
            let st = UserState::decode(&rd("user_state.bin")?)?;
            let sig = protocol::decode_response(&rd("xmss_sig.bin")?)?;
            let primary = protocol::primary_witness(&st, &pk, &sig)?;
            anyhow::ensure!(primary == rd("primary.bin")?, "primary witness differs");
            let w = cfg.witness(&protocol::statement(&pk, &st.digest), &primary)?;
            anyhow::ensure!(w == rd("witness.bin")?, "extended witness differs");
            println!("witness identical ({} bytes)", w.len());
        }
        "prove" => {
            let st = UserState::decode(&rd("user_state.bin")?)?;
            let sig = protocol::decode_response(&rd("xmss_sig.bin")?)?;
            fs::write(
                format!("{d}/blind_sig_rs.bin"),
                protocol::unblind(&cfg, &st, &pk, &sig)?,
            )?;
        }
        "verify" => {
            let ok = protocol::verify_signature(&cfg, &pk, &rd("message.txt")?, &rd(&args[3])?);
            println!("{}", if ok { "PASS" } else { "FAIL" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        _ => anyhow::bail!("unknown command"),
    }
    Ok(())
}
