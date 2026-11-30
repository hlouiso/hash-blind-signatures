use blind_signatures_native::serialize::read_signer_keys;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "blind-longfellow-test-{:016x}",
            rand::random::<u64>()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn invoke(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_blindsig"))
        .args(args)
        .arg("--dir")
        .arg(dir)
        .output()
        .unwrap()
}
fn ok(dir: &Path, args: &[&str]) {
    let result = invoke(dir, args);
    assert!(
        result.status.success(),
        "{:?}: {}",
        args,
        String::from_utf8_lossy(&result.stderr)
    );
}
#[test]
fn separate_processes_consume_each_leaf_once() {
    let session = Temp::new();
    let signer = &session.0;
    ok(signer, &["keygen", "--height", "1"]);
    let verifier = signer.join("verifier");
    fs::create_dir(&verifier).unwrap();
    fs::copy(
        signer.join("signer_pub.bin"),
        verifier.join("signer_pub.bin"),
    )
    .unwrap();
    let doc = signer.join("document");
    let doc_arg = doc.to_str().unwrap();
    for leaf in 0..2 {
        fs::write(&doc, [leaf]).unwrap();
        ok(signer, &["commit", doc_arg]);
        if leaf == 1 {
            fs::write(signer.join("signer_cache.bin"), b"damaged").unwrap();
        }
        ok(signer, &["sign"]);
        let key = fs::read(signer.join("signer_key.bin")).unwrap();
        assert_eq!(
            read_signer_keys(&key).unwrap().0[0].next_leaf,
            u64::from(leaf) + 1
        );
        ok(signer, &["prove"]);
        fs::copy(signer.join("blind_sig.bin"), verifier.join("blind_sig.bin")).unwrap();
        ok(&verifier, &["verify", doc_arg]);
    }
    let key = fs::read(signer.join("signer_key.bin")).unwrap();
    assert!(!invoke(signer, &["sign"]).status.success());
    assert_eq!(key, fs::read(signer.join("signer_key.bin")).unwrap());
    fs::write(verifier.join("xmss.lfc3"), b"altered cache").unwrap();
    assert!(!invoke(&verifier, &["verify", doc_arg]).status.success());
}

#[test]
fn stateless_cli_proof_verifies_with_only_the_public_key() {
    stateless_round_trip(1);
}
#[test]
fn stateless_cli_multisignature_verifies_with_only_the_public_roster() {
    stateless_round_trip(2);
}
fn stateless_round_trip(count: usize) {
    let dir = Temp::new();
    let holder = &dir.0;
    let verifier = holder.join("verifier");
    fs::create_dir(&verifier).unwrap();
    let doc = holder.join("document");
    fs::write(&doc, b"stateless round trip").unwrap();
    let msg = doc.to_str().unwrap();
    ok(
        holder,
        &["keygen", "--stateless", "--signers", &count.to_string()],
    );
    let key = fs::read(holder.join("signer_key.bin")).unwrap();
    ok(holder, &["commit", msg]);
    let cache = holder.join(if count == 1 {
        "signer_cache.bin"
    } else {
        "signer_cache.1.bin"
    });
    let expected_cache = fs::read(&cache).unwrap();
    fs::write(&cache, b"damaged").unwrap();
    ok(holder, &["sign"]);
    assert_eq!(fs::read(cache).unwrap(), expected_cache);
    ok(holder, &["prove"]);
    assert_eq!(key, fs::read(holder.join("signer_key.bin")).unwrap());
    for name in ["signer_pub.bin", "blind_sig.bin"] {
        fs::copy(holder.join(name), verifier.join(name)).unwrap();
    }
    ok(&verifier, &["verify", msg]);
    if count == 1 {
        return;
    }
    use blind_signatures_native::slh::serialize as slh;
    let public = verifier.join("signer_pub.bin");
    let (params, mut keys) = slh::read_slh_pub(&fs::read(&public).unwrap()).unwrap();
    keys.reverse();
    fs::write(&public, slh::write_slh_pub(&params, &keys)).unwrap();
    assert!(!invoke(&verifier, &["verify", msg]).status.success());
    let components = holder.join("slh_sig.bin");
    let (_, sigs) = slh::read_slh_sigs(&fs::read(&components).unwrap()).unwrap();
    fs::write(&components, slh::write_slh_sigs(&params, &sigs[..1])).unwrap();
    assert!(!invoke(holder, &["prove"]).status.success());
}

#[test]
fn concurrent_signers_respect_the_leaf_limit() {
    use std::process::Stdio;
    let dir = Temp::new();
    let root = &dir.0;
    ok(root, &["keygen", "--height", "1", "--signers", "2"]);
    let doc = root.join("document");
    fs::write(&doc, b"parallel signing").unwrap();
    ok(root, &["commit", doc.to_str().unwrap()]);
    let children: Vec<_> = (0..4)
        .map(|_| {
            Command::new(env!("CARGO_BIN_EXE_blindsig"))
                .arg("sign")
                .arg("--dir")
                .arg(root)
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut successes = 0;
    for child in children {
        let result = child.wait_with_output().unwrap();
        if result.status.success() {
            successes += 1;
        } else {
            assert!(String::from_utf8_lossy(&result.stderr).contains("exhausted"));
        }
    }
    assert_eq!(successes, 2);
    let key = fs::read(root.join("signer_key.bin")).unwrap();
    let counters: Vec<_> = read_signer_keys(&key)
        .unwrap()
        .0
        .iter()
        .map(|k| k.next_leaf)
        .collect();
    assert_eq!(counters, vec![2, 2]);
}

#[test]
fn xmss_multisigner_cli_checks_epochs_and_preserves_state_on_failure() {
    use blind_signatures_native::serialize::write_signer_keys;
    let session = Temp::new();
    let dir = &session.0;
    for n in ["0", "33"] {
        assert!(!invoke(dir, &["keygen", "--signers", n]).status.success());
    }
    ok(dir, &["keygen", "--height", "2", "--signers", "2"]);
    let doc = dir.join("document");
    fs::write(&doc, b"one document").unwrap();
    let msg = doc.to_str().unwrap();
    ok(dir, &["commit", msg]);
    ok(dir, &["sign"]);
    ok(dir, &["prove"]);
    ok(dir, &["verify", msg]);
    let path = dir.join("signer_key.bin");
    let (mut keys, seed, h) = read_signer_keys(&fs::read(&path).unwrap()).unwrap();
    keys[1].next_leaf += 1;
    let mismatched = write_signer_keys(&keys, &seed, h);
    fs::write(&path, &mismatched).unwrap();
    let last_signature = fs::read(dir.join("xmss_sig.bin")).unwrap();
    assert!(!invoke(dir, &["sign"]).status.success());
    assert_eq!(fs::read(path).unwrap(), mismatched);
    assert_eq!(fs::read(dir.join("xmss_sig.bin")).unwrap(), last_signature);
}
