# Blind XMSS with Longfellow

Rust implementation of the Longfellow v2 blind-signature instantiation using
SHA-256: projective sumcheck and nonrecursive Polygero over GF(2¹²⁸). It also supports the blind multi-signature
extension for 1–32 signers, and shares native issuance with `binius64/` through
the sibling `native/` crate.

See the [project README](../README.md) for the protocol overview, CLI usage,
build command, and benchmarks.

> ⚠️ Research/educational code. Not for production use.

## Test

```sh
cargo test --release --locked -- --test-threads=1
cargo test --release --manifest-path ../native/Cargo.toml
```
