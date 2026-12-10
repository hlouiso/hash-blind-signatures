# Blind XMSS with Binius64

Rust implementation of the Binius64-based blind-signature instantiation using
SHA-256. It also supports the blind multi-signature extension.

See the [project README](../README.md) for the protocol overview, CLI usage,
build command, and benchmarks.

> ⚠️ Research/educational code. Not for production use.

## Test

```sh
cargo test --release --locked
cargo test --release --manifest-path ../native/Cargo.toml
```

Appending `-- --ignored` runs the tests CI skips.
