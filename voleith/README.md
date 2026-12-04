# Blind XMSS with VOLE-in-the-head

Rust implementation of the VOLE-in-the-head blind-signature instantiation using
SHAKE256: FAEST's VOLE layer with degree-64 QuickSilver and PoMFRIT's Keccak
constraints. It shares native issuance with `binius64/` and `longfellow/`
through the sibling `native/` crate. Sources and license notices are in
[THIRD_PARTY.md](THIRD_PARTY.md).

See the [project README](../README.md) for the protocol overview, CLI usage,
build command, and benchmarks.

> ⚠️ Research/educational code. Not for production use.

## Test

```sh
cargo test --release --locked
cargo test --release --locked -- --ignored  # full-size key generation (CLI, SLH-DSA): minutes, not run in CI
```
