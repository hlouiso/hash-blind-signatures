# Hash-Based Blind Signatures

Three implementations of the hash-based **blind (multi)signature** scheme
described in the accompanying paper.

All three share a **Halevi–Micali statistically-hiding commitment** over
GF(2¹²⁸) and two underlying signature schemes: stateful **XMSS with WOTS-TS** at
tree height 24, and stateless **SLH-DSA-SHA2-128-24** (**SLH-DSA-SHAKE-128-24**
in `voleith/`) from SP 800-230, both with 2^24 signatures. Each proves the same
statement: that the user holds a valid signature on a commitment opening to
the message. The commitment, the signature and the leaf index all stay
secret, so the blind signature is unlinkable to the signing session. The
instantiations differ in the proof system underneath:

| Directory | Proof system | Hash |
|---|---|---|
| [`binius64/`](binius64/) | [Binius64](https://github.com/binius-zk/binius64) | SHA-256 |
| [`longfellow/`](longfellow/) | [Longfellow v2](https://github.com/longfellow-zk/longfellow-zk) | SHA-256 |
| [`voleith/`](voleith/) | [VOLE-in-the-head](https://eprint.iacr.org/2023/996) | SHAKE256 |

All three share the native commitment and signing code in the sibling
`native/` crate.

> ⚠️ Research/educational code. Not suitable for production use.

## AI-use disclosure

We used large language models from Anthropic and OpenAI to write most of the code.

## The `blindsig` CLI

All three build one binary, `blindsig`, with the same five commands and
artefact files:

```sh
blindsig keygen              # signer:   → signer_key.bin, signer_pub.bin
blindsig commit <msg_file>   # user:     → commitment.bin, user_state.bin
blindsig sign                # signer:   → xmss_sig.bin; next_leaf++
blindsig prove               # user:     → blind_sig.bin  (the blind signature)
blindsig verify <msg_file>   # verifier: [PASS]
```

`keygen` picks the underlying signature scheme, and the key files record it:

- `--stateful`, the default, uses XMSS. Each signature consumes a leaf, so
  `sign` rewrites `signer_key.bin`.
- `--stateless` uses SLH-DSA. `sign` writes `slh_sig.bin` and never rewrites
  the key.

`-d, --dir <path>` keeps the artefacts out of the working directory.
`signer_pub.bin` is a trust anchor and is not carried by the signature: it has
to reach the verifier over an authenticated channel.

In Binius64 and Longfellow, `blindsig keygen --signers n` enables a blind
multisignature. For XMSS, the signers share one commitment and the random
value P of their public keys, `sign` returns `n` XMSS signatures at a shared
epoch, and `prove` proves all of them in a single proof. With `--stateless`,
the `n` signers hold independent SLH-DSA keys. Longfellow verifies an ordered
tuple of 1–32 distinct public keys.

All three build the same way. From the implementation's directory,

```sh
cargo build --release --locked --bin blindsig   # → target/release/blindsig
```

The three crates pin toolchain 1.98.1 and share one release profile (thin
LTO, one codegen unit, `-C target-cpu=native`).

## Benchmarks

The three benchmarks share one driver (`native/src/bench.rs`). From the
implementation's directory:

```sh
RAYON_NUM_THREADS=8 cargo bench --locked --bench bench -- \
  [--stateful | --stateless] [--signers N] [ITERATIONS]
```

Each session runs the protocol on a 10,240-byte message. The user commits.
Each signer resumes its key from the stored top levels and signs, as
`blindsig sign` does. The user proves, with witness generation included, and
the verifier checks the proof. One untimed session warms up and checks that a
wrong message is rejected. The report gives the mean of each step over
`ITERATIONS` sessions (default 10), the mean proof size, and the sizes of the
commitment and the signature. Key generation and circuit setup run once and
are not included in the means.

`--signers N` (Binius64 and Longfellow) adds the blind multisignature for
n = 1, 2, 4, …, N, with the same number of sessions per row; the keys are
generated once and reused as n grows. In Binius64, a number of signers beyond the
wiring capacity of the pinned upstream ends the sweep.

## License

[Apache 2.0](LICENSE)
