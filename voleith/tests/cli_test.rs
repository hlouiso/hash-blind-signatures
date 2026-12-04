//! The `blindsig` binary across process boundaries, in both schemes: state
//! persistence, the signer lock, the tree caches and the scheme checks.
//! The stateful key has the fixed XMSS height 24: keygen sweeps its 2^24
//! leaves, a few minutes on 8 cores, once. The cache-rebuild checks run on
//! the stateless key (SLH-DSA-SHAKE-128-24), whose rebuild takes seconds;
//! its signer work comes to about a minute in all.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("voleith-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.file(name)).unwrap()
    }
    /// Writes a message file and returns its path as an argument.
    fn message(&self, name: &str, text: &[u8]) -> String {
        std::fs::write(self.file(name), text).unwrap();
        self.file(name).to_str().unwrap().to_owned()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn blindsig(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_blindsig"));
    command.args(args).arg("-d").arg(dir);
    command
}

/// Runs a command that must succeed; returns its stdout.
fn ok(dir: &Dir, args: &[&str]) -> String {
    let out = blindsig(&dir.0, args).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{args:?} failed:\n{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    text
}

/// Runs a command that must fail; returns its stdout and stderr.
fn fails(dir: &Dir, args: &[&str]) -> String {
    let out = blindsig(&dir.0, args).output().unwrap();
    assert!(!out.status.success(), "{args:?} should fail");
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

/// A missing or corrupted signer_cache.bin only costs time.
fn cache_is_rebuilt(dir: &Dir) {
    let cache = dir.read("signer_cache.bin");
    let mut bad = cache.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    std::fs::write(dir.file("signer_cache.bin"), &bad).unwrap();
    assert!(ok(dir, &["sign"]).contains("rebuilt"));
    assert_eq!(
        dir.read("signer_cache.bin"),
        cache,
        "the rebuilt cache is the original"
    );
    ok(dir, &["prove"]);
    std::fs::remove_file(dir.file("signer_cache.bin")).unwrap();
    assert!(ok(dir, &["sign"]).contains("rebuilt"));
    assert_eq!(dir.read("signer_cache.bin"), cache);
    assert!(ok(dir, &["sign"]).contains("from signer_cache.bin"));
    ok(dir, &["prove"]);
}

/// Returns the user state committed under the stateful key.
fn stateful() -> Vec<u8> {
    let dir = Dir::new("stateful");
    let msg = &dir.message("message", b"blind signature CLI integration test");
    let other = &dir.message("other", b"different");

    assert!(ok(&dir, &["keygen"]).contains(&format!("height=24 capacity={}", 1u64 << 24)));
    let original = dir.read("signer_key.bin");
    // The cache holds levels 8..=24, so sign rebuilds one 256-leaf subtree.
    assert_eq!(
        dir.read("signer_cache.bin").len(),
        10 + 16 * ((1 << 17) - 1) + 32
    );
    fails(&dir, &["keygen"]);
    assert_eq!(dir.read("signer_key.bin"), original);
    ok(&dir, &["commit", msg]);
    assert!(ok(&dir, &["sign"]).contains("from signer_cache.bin"));
    ok(&dir, &["prove"]);
    ok(&dir, &["verify", msg]);
    fails(&dir, &["verify", other]);

    // Atomic state replacement must not break the shared signer lock.
    let children: Vec<_> = (0..2)
        .map(|_| {
            blindsig(&dir.0, &["sign"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut leaves: Vec<u64> = children
        .into_iter()
        .map(|child| {
            let out = child.wait_with_output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(
                out.status.success(),
                "{text}{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let after = text.split("Consumed XMSS leaf ").nth(1).expect(&text);
            after.split_whitespace().next().unwrap().parse().unwrap()
        })
        .collect();
    leaves.sort();
    assert_eq!(leaves, [1, 2]);
    let key = dir.read("signer_key.bin");
    assert_eq!(
        u64::from_le_bytes(key[57..65].try_into().unwrap()),
        3,
        "next_leaf"
    );

    assert!(
        fails(&dir, &["keygen", "--height", "10"])
            .contains("unknown or incomplete argument: --height")
    );
    ok(&dir, &["params"]);
    dir.read("user_state.bin")
}

fn stateless(stateful_state: &[u8]) {
    let dir = Dir::new("stateless");
    let msg = &dir.message("message", b"stateless blind signature CLI integration test");
    let other = &dir.message("other", b"different");

    assert!(fails(&dir, &["keygen", "--stateful", "--stateless"]).contains("mutually exclusive"));
    assert!(fails(&dir, &["commit", msg]).contains("run keygen first"));
    ok(&dir, &["keygen", "--stateless"]);
    let key = dir.read("signer_key.bin");
    assert!(key.starts_with(b"HBVO001k"));
    fails(&dir, &["keygen", "--stateless"]);
    assert!(fails(&dir, &["sign", "--stateless"]).contains("keygen options"));
    ok(&dir, &["commit", msg]);
    assert!(ok(&dir, &["sign"]).contains("from signer_cache.bin"));
    let first = dir.read("slh_sig.bin");
    ok(&dir, &["sign"]);
    assert_eq!(
        dir.read("signer_key.bin"),
        key,
        "a stateless key is never rewritten"
    );
    assert_ne!(dir.read("slh_sig.bin"), first, "signatures are hedged");
    assert!(!dir.file("xmss_sig.bin").exists());
    ok(&dir, &["prove"]);
    assert!(ok(&dir, &["verify", msg]).contains("[PASS]"));
    fails(&dir, &["verify", other]);
    cache_is_rebuilt(&dir);

    // A state committed for the other scheme is refused with a clear error.
    std::fs::write(dir.file("user_state.bin"), stateful_state).unwrap();
    assert!(fails(&dir, &["prove"]).contains("run commit again"));
}

/// One test, because the last scheme check needs a state committed under the
/// stateful key, which costs minutes to generate: run with `--ignored`.
#[test]
#[ignore]
fn both_schemes_across_processes() {
    let state = stateful();
    stateless(&state);
}
