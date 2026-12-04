# Hash-Based Blind Signatures

Three implementations of the hash-based **blind (multi)signature** scheme
described in the accompanying paper.

All three share a **Halevi–Micali statistically-hiding commitment** over
GF(2¹²⁸) and one **target-sum WOTS+/XMSS** parameter set at tree height 24, and prove
the same statement: that the user holds a valid XMSS signature on a commitment
opening to the message. The commitment, the signature and the leaf index all
stay secret, so the issued signature is unlinkable to the signing session. The
instantiations differ in the proof system underneath:

| Directory | Proof system | Hash | Language |
|---|---|---|---|
| [`binius64/`](binius64/) | [Binius64](https://github.com/binius-zk/binius64) | SHA-256 | Rust |
| [`longfellow/`](longfellow/) | [Longfellow v2](https://github.com/longfellow-zk/longfellow-zk) | SHA-256 | Rust |
| [`voleith/`](voleith/) | [VOLE-in-the-head](https://eprint.iacr.org/2023/996) | SHAKE256 | Rust |

Each backend has its own build, tests and benchmark. All three share native
issuance in the sibling `native/` crate, which is generic over the hash:
SHA-256 for Binius64 and Longfellow, SHAKE256 for VOLEitH.

> ⚠️ Research/educational code. Not suitable for production use.

## AI-use disclosure

Large language models provided by Anthropic and OpenAI were used as assistive
tools to review and improve the mathematical proofs and all three software
implementations.
The models were not treated as authors or as authoritative sources. The human
authors reviewed all model-assisted changes, checked citations against the cited
sources, and retain full responsibility for the correctness, originality,
attribution, and reproducibility of the paper and its implementations.

## The `blindsig` CLI

All three build one binary, `blindsig`, exposing the protocol as the same five
commands over the same artefact files, so a session reads identically whichever
proof system is underneath:

```sh
blindsig keygen              # signer:   → signer_key.bin, signer_pub.bin
blindsig commit <msg_file>   # user:     → commitment.bin, user_state.bin
blindsig sign                # signer:   → xmss_sig.bin; next_leaf++
blindsig prove               # user:     → blind_sig.bin  (the blind signature)
blindsig verify <msg_file>   # verifier: [PASS]
```

`keygen` picks the underlying signature scheme, and the key files record it:

- `--stateful`, the default, uses target-sum XMSS. Each signature consumes a
  leaf, so `sign` rewrites `signer_key.bin`.
- `--stateless` uses SLH-DSA-128-24 (SP 800-230): SHAKE in `voleith/`, SHA2 in
  the other two. `sign` writes `slh_sig.bin` and never rewrites the key.

The default XMSS tree has height 24 and issues 2^24 one-time signatures,
the lifetime of SLH-DSA-128-24.

`-d, --dir <path>` keeps the artefacts out of the working directory.
`signer_pub.bin` is a trust anchor and is not carried by the signature: it has
to reach the verifier over an authenticated channel.

In Binius64 and Longfellow, `blindsig keygen --signers n` enables a blind
multisignature. For XMSS, the signers share one `pk_seed` and one commitment,
`sign` returns `n` XMSS signatures at a shared epoch, and `prove` aggregates
them into a single proof. With `--stateless`, the `n` signers hold independent
SLH-DSA keys. Longfellow verifies an ordered roster of 1–32 distinct keys.

| Directory | Build the CLI | Binary |
|---|---|---|
| `binius64/` | `cargo build --release --bin blindsig` | `target/release/blindsig` |
| `longfellow/` | `cargo build --release --locked --bin blindsig` | `target/release/blindsig` |
| `voleith/` | `cargo build --release --locked --bin blindsig` | `target/release/blindsig` |

## Benchmarks

Run each benchmark from its implementation directory.

| Directory | Command | Also produces |
|---|---|---|
| `binius64/` | `RUSTFLAGS="-C target-cpu=native" RAYON_NUM_THREADS=8 BENCH_MULTI_ITERS=10 cargo bench --bench bench --locked` | the multi-signature sweep |
| `longfellow/` | `RUSTFLAGS="-C target-cpu=native" RAYON_NUM_THREADS=8 cargo bench --locked --bench bench -- 10` | Rust v2 setup, witness, proof and verification timings |
| `voleith/` | `cargo bench --locked --bench bench -- [iters]` | key generation and signing timings; default: 10 iterations |

For stateless SLH, use `cargo bench --locked --bench bench -- --stateless` in
any of the three; `voleith/` takes the iteration count after the flag.
In Binius64, adding `multi` runs the stateless multi-signature sweep with
`BENCH_MIN_SIGNERS`, `BENCH_MAX_SIGNERS` and `BENCH_MULTI_ITERS`.

## License

[Apache 2.0](LICENSE)
