# Blind XMSS with Longfellow

Rust implementation of the Longfellow v2 blind-signature instantiation using
SHA-256: projective sumcheck and nonrecursive Polygero over GF(2¹²⁸). It also supports the blind multi-signature
extension.

See the [project README](../README.md) for the protocol overview, CLI usage,
build command, and benchmarks.

> ⚠️ Research/educational code. Not for production use.

## Test

```sh
cargo test --release --locked
cargo test --release --manifest-path ../native/Cargo.toml
```

Appending `-- --ignored` runs the tests CI skips.
