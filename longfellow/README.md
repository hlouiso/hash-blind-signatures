# Blind signatures with Longfellow v2

The Rust backend proves that a commitment opens to the verifier’s document and that its digest carries a signature from the authenticated public key. The signer uses target-sum XMSS or SLH-DSA-SHA2-128-24. The verifier needs the public key, document and one LFV9 proof. The opening, commitment, underlying signature and signing leaf stay private.

The sibling `native` crate provides the Halevi–Micali commitment, native signature operations, key traversal and issuance records for both Rust backends. Longfellow implements its own proof relations over Boolean source inputs in GF(2¹²⁸). The dependency is pinned at `80ed72e3cb505952a7e027aa2ee98aec7fded952`. [Shared native code](../native/src/lib.rs) · [Upstream standalone proof API](https://github.com/longfellow-zk/longfellow-zk/blob/80ed72e3cb505952a7e027aa2ee98aec7fded952/rust/src/runtime/v2/zk/README.md)

## Build and run

From this directory, with rustup installed, run

```sh
cargo build --release --locked --bin blindsig
cargo test --release --locked -- --test-threads=1
cargo test --release --manifest-path ../native/Cargo.toml
```

Start each session with a fresh key. The default XMSS height is 24. For a shorter local experiment, pass `--height 4` to `keygen`. The circuit always verifies a 24-level path and enforces the authenticated key’s actual leaf range. Use `keygen --stateless` for SLH.

```sh
bin=./target/release/blindsig
"$bin" keygen --dir session
"$bin" commit document.txt --dir session
"$bin" sign --dir session
"$bin" prove --dir session
"$bin" verify document.txt --dir session
```

For a separate verifier, copy `blind_sig.bin` into its directory and supply an authenticated `signer_pub.bin`. The verifier can build its own circuit cache. XMSS signing locks the local signer state and persists the consumed leaf before publishing the signature. SLH signing uses fresh randomness and leaves the key reusable. Use one authoritative copy of a stateful key across issuance sessions.

## Circuits and parameters

The prover hashes the commitment opening and checks both GF(2¹²⁸) affine equations. It wires the resulting commitment digest directly to signature verification. XMSS uses 42 digits with target sum 195, 99 pooled chain steps and a 24-level path. SLH uses the empty-context message framing, FORS, checksum WOTS chains and hypertree path. Both circuits reuse upstream’s SHA-256 compression gadget. The verifier reconstructs the document digest, seed midstate and XMSS height mask from its own inputs.

| Relation | Source bits | Wires | Terms | Committed cells | Archive bytes | Polygero (k, s, n, t) |
|---|---:|---:|---:|---:|---:|---|
| XMSS | 1,003,614 | 5,481,254 | 13,555,314 | 8,442 | 24,200,040 | (512, 64, 8192, 80) |
| SLH | 2,503,830 | 15,220,714 | 31,110,168 | 20,201 | 5,192,725 | (768, 96, 16384, 80) |

XMSS stores one LFC3 record. SLH exceeds the pinned upstream reader’s wire and term limits for a single record. Its cache groups the 407 SHA compressions into five LFC3 records of at most 96 compressions each, sharing the source-input vector. The first record also carries the application equations. The loader authenticates the archive against a compiled-in SHA-256 digest, reads each record with the stock reader, then reconstructs and checks the single circuit ID. The cache is local setup data. Each proof binds that circuit, a scheme-specific application context, public inputs and the locally fixed profile. [Archive reconstruction](src/archive.rs) · [Prover and verifier](src/lib.rs)

## Benchmarks

```sh
RUSTFLAGS="-C target-cpu=native" RAYON_NUM_THREADS=8 cargo bench --locked --bench bench -- 10
RUSTFLAGS="-C target-cpu=native" RAYON_NUM_THREADS=8 cargo bench --locked --bench bench -- --stateless 5
```

Measured on an Apple M3 on AC power with a 10,240-byte document. Each row averages two serial batches, with 10 fresh proofs per XMSS batch and 5 per SLH batch. Every proof was verified. The XMSS benchmark uses a height-10 signing key and the full circuit. A fresh height-24 key also passed the five-command CLI flow. The proof-generation column includes witness construction. Setup, key generation, commitment and signing are timed separately.

| Scheme and backend | Mean proof (KiB) | Generate (ms) | Verify (ms) |
|---|---:|---:|---:|
| XMSS, C++ v1 reference | 216.49 | 484.50 | 169.80 |
| XMSS, Rust v2 | 80.15 | 141.75 | 57.79 |
| SLH, C++ v1 reference | 293.62 | 1,381.65 | 481.35 |
| SLH, Rust v2 | 108.24 | 300.14 | 117.13 |

| Rust v2 | Witness (ms) | Proof engine (ms) | Compile and encode (s) | Load from bytes (s) | Warm prover / verifier setup (ms) | Peak process RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|
| XMSS | 2.05 | 139.71 | 1.12 | 0.086 | 3 / 3 | 557.1 |
| SLH | 5.16 | 294.98 | 2.46 | 1.200 | 3 / 3 | 1,269.3 |

Peak RSS is the largest per-batch measurement and covers the entire process, including compilation, native issuance, prover and verifier. The historical C++ implementation is available at commit `02ce462`.

## Scope of the security comparison

Upstream’s `zk_tool tune-polygero` selected the catalog profiles above using the committed-cell counts and 16-byte field elements. At the pinned revision, `zk_tool check-profiles --protocol polygero` passed all 64 exact catalog checks. The applicable counting checks include a rank budget in a field of size 2¹²⁸ and opening bounds with thresholds 2⁻¹³⁰ and 2⁻²⁶⁰. These are component bounds. [Upstream profile checks](https://github.com/longfellow-zk/longfellow-zk/blob/80ed72e3cb505952a7e027aa2ee98aec7fded952/rust/tools/src/bin/zk_tool/profiles.rs)

The paper requires adaptive multi-theorem zero knowledge in one programmable oracle and straight-line extraction from a list of accepted proofs in the presence of a signing oracle. Upstream’s checked endpoints are for its two-field mdoc application and its own profile. A paper claim for these one-field circuits still requires three steps.

1. Instantiate the simulator for repeated adaptive statements under a shared oracle, including the SHA-256 queries used by issuance, the scheme’s transcript contexts and the upstream Merkle and challenge encodings.
2. Specialize recovery from the original query trace to each standalone profile and geometry. Decode every extracted Boolean assignment to an opening and an XMSS or SLH signature satisfying the authenticated statement.
3. Bound simulation and extraction errors across all proof requests and signing-oracle queries. Establish the SHA-256 domain-separation assumptions for these application encodings and the cost of the resulting extractor.

The measurements above compare implementations. The paper’s performance table and security analysis still describe v1. [Upstream audit and assumptions](https://github.com/longfellow-zk/longfellow-zk/blob/80ed72e3cb505952a7e027aa2ee98aec7fded952/formal/AUDIT.md)
