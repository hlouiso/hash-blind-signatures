# Sources

The new code retains the repository's Apache-2.0 license. Code ported from
third-party sources retains its upstream notices; that license does not
relicense it.

- FAEST: the VOLE-in-the-head layer (`src/vole/`), the PRG (`src/prg.rs`),
  the GF(2^128) polynomials (`src/gf.rs`) and degree-`D` QuickSilver
  (`src/qs.rs`) are ported from https://github.com/faest-sign/faest-arch-opt at
  `1d8330979cb467c54edac43ffe695da249fa3417` (MIT, notice in
  [LICENSE-FAEST](LICENSE-FAEST)). The port instantiates the original,
  non-CRT VOLE mask construction.
- PoMFRIT: the Keccak witness trace and round constraints in `src/keccak.rs`
  are adapted from `vole/common/fips202.*`, `vole/conservative_bs/owf_proof.inc`
  and `constants.hpp` of https://github.com/shibammukherjee/pq_blind_signatures
  at `b984d1f141e318a351af9a660a3e6cee26307b65` (Public Domain and Apache-2.0
  according to its SPDX notice; the constraint files carry no separate
  top-level license, and the MIT notice of its bundled FAEST directory covers
  the FAEST base). This file records attribution without assigning a new
  upstream license. The integration adds the sparse inverse-theta
  factorization, partial final output evaluation, degree-32/64 scheduling and
  odd snapshot spacings; these are tested against the independent permutation
  and all theta basis vectors.
- swanky: https://github.com/GaloisInc/swanky at
  `6dcb653149735192ef90ceed47242f40f372f5a7` (MIT), a Cargo dependency
  (`vectoreyes`, `swanky-field`, `swanky-field-binary`); no swanky code is
  copied.
- `../native`: XMSS, WOTS, the HM commitment and SLH-DSA are the shared crate
  of all three backends; their SHAKE256 instances (`native/src/shake.rs`) and
  the paired Keccak-f[1600] on the SHA3 instructions (`native/src/keccak.rs`)
  are new. XKCP, which the C/C++ backend used for SHAKE256 and paired
  permutations, is no longer used.

PoMFRIT: Baum, Beckmann, Beullens, Mukherjee and Rechberger,
*Concretely Efficient Blind Signatures Based on VOLE-in-the-Head Proofs and
the MAYO Trapdoor*, USENIX Security 2026, https://eprint.iacr.org/2026/109.
This integration proves an XMSS/HM relation and uses no MAYO component.
