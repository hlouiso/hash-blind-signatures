# Blind signatures with VOLE-in-the-head

Rust implementation of the VOLE-in-the-head blind-signature instantiation using
SHAKE256: FAEST's VOLE layer with degree-64 QuickSilver and PoMFRIT's Keccak
constraints. Seeds are expanded with SHAKE128 rather than FAEST's AES-CTR, so
zero knowledge rests on the random oracle alone.

`src/vole/`, `src/gf.rs`, `src/qs.rs` and the AES-CTR PRG of `src/prg.rs` are
ported from
[faest-arch-opt](https://github.com/faest-sign/faest-arch-opt/tree/1d8330979cb467c54edac43ffe695da249fa3417)
(MIT, see [LICENSE-FAEST](LICENSE-FAEST)). The Keccak constraints of
`src/keccak.rs` are adapted from the
[PoMFRIT](https://github.com/shibammukherjee/pq_blind_signatures/tree/b984d1f141e318a351af9a660a3e6cee26307b65)
implementation ([Baum et al.](https://eprint.iacr.org/2026/109)).

See the [project README](../README.md) for the protocol overview, CLI usage,
build command, and benchmarks.

> ⚠️ Research/educational code. Not for production use.

## Test

```sh
cargo test --release --locked
cargo test --release --manifest-path ../native/Cargo.toml
```

Appending `-- --ignored` runs the tests CI skips.
