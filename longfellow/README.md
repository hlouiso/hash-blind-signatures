# Blind signatures with Longfellow v2

The Rust backend proves that a commitment opens to the verifier’s document and that its digest carries a signature from every key in an authenticated roster. Signers use target-sum XMSS or SLH-DSA-SHA2-128-24. The verifier needs the ordered public keys, the document and one LFV9 proof. The opening, commitment, underlying signature and signing leaf stay private.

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

## Multisignatures

Use `blindsig keygen --signers 4 --dir session` for four XMSS signers, or add `--stateless` for SLH. Then run the same four remaining commands shown above. The research CLI keeps all signer keys together. The library also accepts component signatures from separate issuers. Every signer signs the same commitment digest.

The verifier supplies an ordered roster of **1–8 distinct public keys**. XMSS signers share the public seed and tree height. Each verification in the circuit reads the same private epoch wires. The file-based signer advances all counters in one durable update. Stateless signers have independent keys and leaf choices. The holder proves the commitment opening once in both modes. Each component verifies against that digest and its own public key.

For two or more signers the CLI builds the aggregate circuit locally in memory from the scheme and roster length. With the library, create the prover and verifier once using `MultiSetup::compile` and reuse them across documents and rosters of the same size. The proof transcript binds the roster order, circuit and signer count. [Aggregate circuit and role APIs](src/lib.rs)

The standalone backend uses **nonrecursive Polygero**. With `W` committed cells it sends response polynomials totaling `3k + s` field elements, and opens `t` columns of `ceil(W / (k - t)) + 3` elements each. Balancing these terms gives square-root-style growth at fixed security. At a fixed profile, the opened-column term grows linearly with `W`. The circuit and witness grow with the number of signature checks. [Pinned runtime](https://github.com/longfellow-zk/longfellow-zk/blob/80ed72e3cb505952a7e027aa2ee98aec7fded952/rust/src/runtime/v2/zk/README.md) · [Polygero geometry](https://github.com/longfellow-zk/longfellow-zk/blob/80ed72e3cb505952a7e027aa2ee98aec7fded952/rust/src/runtime/v2/proto/polygero.rs)

Each entry averages three fresh, verified proofs on an Apple M3, using a 10,240-byte document, Rust 1.98.1, native CPU instructions and eight Rayon threads. Times exclude key generation, native signing and setup. XMSS issuance uses a height-10 tree and the full 24-level verification circuit. SLH uses SHA2-128-24.

| Signers | XMSS proof (KiB) | Prove (s) | Verify (s) | SLH proof (KiB) | Prove (s) | Verify (s) |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 80.39 | 0.144 | 0.059 | 108.43 | 0.305 | 0.120 |
| 2 | 100.30 | 0.285 | 0.117 | 138.66 | 0.636 | 0.243 |
| 4 | 124.43 | 0.577 | 0.240 | 178.56 | 1.280 | 0.481 |
| 8 | 162.84 | 1.297 | 0.509 | 245.80 | 2.998 | 1.258 |

At eight signers the fresh verifier setup took 7.94 s for XMSS and 9.99 s for SLH. Peak RSS for the complete benchmark process was 3.24 GiB and 3.54 GiB respectively. Both schemes passed end-to-end verification at every roster size from one through eight. A separate CLI verifier also accepted an XMSS proof issued with two full-height keys. The eight-signer ceiling is the measured range of this implementation.

For comparison, there is a lower bound for a hypothetical **32-signer SLH** circuit with this layout. Each signer adds 400 SHA compressions, each with 184 private 32-bit trace words. Packing 128 bits per cell gives at least 588,800 cells. Upstream’s default variable-rate catalog opens 80 columns and has a maximum `k` of 1,536. Even at that width, the opened field elements alone take at least `80 × 16 × (ceil(588800 / 1456) + 3) = 522240` bytes, or **510 KiB**. This is a layout-specific bound. The project’s earlier 32-signer Binius64 SLH run measured 462.05 KiB for its complete proof. [SHA trace shape](https://github.com/longfellow-zk/longfellow-zk/blob/80ed72e3cb505952a7e027aa2ee98aec7fded952/rust/src/circuits/sha256/shape.rs) · [Upstream catalog and size estimator](https://github.com/longfellow-zk/longfellow-zk/blob/80ed72e3cb505952a7e027aa2ee98aec7fded952/rust/tools/src/bin/zk_tool/catalog.rs)

Use the benchmark’s `--signers` option to reproduce the sweep. For example, from this directory run

```sh
RUSTFLAGS="-C target-cpu=native" RAYON_NUM_THREADS=8 cargo bench --locked --bench bench -- --signers 8 3
RUSTFLAGS="-C target-cpu=native" RAYON_NUM_THREADS=8 cargo bench --locked --bench bench -- --stateless --signers 8 3
```

## Single-signer circuits and parameters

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
2. Specialize recovery from the original query trace to each standalone profile and geometry. Decode every extracted Boolean assignment to an opening and a valid component signature for each key in the authenticated roster, with one common epoch for XMSS.
3. Bound simulation and extraction errors across all proof requests and signing-oracle queries. Establish the SHA-256 domain-separation assumptions for these application encodings and the cost of the resulting extractor.

The measurements above compare implementations. The paper’s performance table and security analysis still describe v1. [Upstream audit and assumptions](https://github.com/longfellow-zk/longfellow-zk/blob/80ed72e3cb505952a7e027aa2ee98aec7fded952/formal/AUDIT.md)
