//! The VOLE-in-the-head layer of faest-arch-opt, instantiated as
//! `parameter_set<s128, TAU, owf::v1, prg::aes_ctr, prg::aes_ctr,
//! leaf_hash::shake, GRIND>` with the GGM-forest BAVC and no CRT masks,
//! generic over the seed-expansion [`crate::prg::Prg`]. With
//! [`crate::prg::FaestAes`] it computes what faest-arch-opt does
//! (`tests/faest_vectors.rs`); the proofs use [`crate::prg::Shake`], so that
//! zero knowledge needs no assumption on AES.

pub mod check;
pub mod commit;
pub mod forest;
pub mod small;
pub mod transpose;

/// Security parameter in bits.
pub const LAMBDA: usize = 128;
/// Rows of the VOLE check masks: lambda + 16.
pub const CHECK_ROWS: usize = LAMBDA + 16;
pub const CHECK_BYTES: usize = CHECK_ROWS / 8;
/// Challenge sizes from `CONSTANTS<P>`.
pub const CHAL1_BYTES: usize = (5 * LAMBDA + 64) / 8;
pub const CHAL2_BYTES: usize = (3 * LAMBDA + 64) / 8;
pub const LEAF_HASH_BYTES: usize = 2 * LAMBDA / 8;
pub const COMMIT_CHECK_BYTES: usize = 2 * LAMBDA / 8;

/// Shape of one VOLE-in-the-head proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Number of GGM trees.
    pub tau: usize,
    /// Zero bits forced at the top of Delta by grinding.
    pub grind: usize,
    /// QuickSilver degree.
    pub degree: usize,
    /// Witness bits (a multiple of 8).
    pub witness_bits: usize,
}

impl Params {
    pub fn delta_bits(&self) -> usize {
        LAMBDA - self.grind
    }
    pub fn max_k(&self) -> usize {
        self.delta_bits() / self.tau + 1
    }
    pub fn num_max_k(&self) -> usize {
        self.delta_bits() % self.tau
    }
    /// Depth of tree `i`; the first `num_max_k` trees are one level taller.
    pub fn k(&self, i: usize) -> usize {
        if i < self.num_max_k() {
            self.max_k()
        } else {
            self.max_k() - 1
        }
    }
    /// First VOLE column (bit of Delta) of tree `i`.
    pub fn col_offset(&self, i: usize) -> usize {
        (0..i).map(|j| self.k(j)).sum()
    }
    pub fn witness_bytes(&self) -> usize {
        self.witness_bits / 8
    }
    /// Witness rows plus one lambda-bit mask per QuickSilver coefficient
    /// other than the top one.
    pub fn qs_rows(&self) -> usize {
        self.witness_bits + (self.degree - 1) * LAMBDA
    }
    pub fn vole_rows(&self) -> usize {
        self.qs_rows() + CHECK_ROWS
    }
    /// Bytes of each small-VOLE correction (all VOLE rows are corrected).
    pub fn correction_bytes(&self) -> usize {
        self.vole_rows() / 8
    }
    /// 128-bit blocks per VOLE column.
    pub fn col_blocks(&self) -> usize {
        self.vole_rows().div_ceil(128)
    }
    pub fn commit_bytes(&self) -> usize {
        self.correction_bytes() * (self.tau - 1)
    }
    pub fn open_bytes(&self) -> usize {
        self.delta_bits() * 16 + self.tau * LEAF_HASH_BYTES
    }
    pub fn qs_proof_bytes(&self) -> usize {
        (self.degree - 1) * 16
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.tau >= 1 && self.grind < LAMBDA,
            "invalid tau or grinding"
        );
        anyhow::ensure!(
            self.max_k() < 16,
            "FAEST requires floor((128-GRIND)/TAU)+1 < 16"
        );
        anyhow::ensure!(
            self.max_k() - 1 >= small::WIDTH_SHIFT,
            "trees are too small"
        );
        anyhow::ensure!(self.degree >= 2, "QuickSilver degree must be at least 2");
        anyhow::ensure!(self.witness_bits % 8 == 0, "witness must be whole bytes");
        Ok(())
    }
}

/// Bit `c` of a 16-byte Delta.
#[inline]
pub fn delta_bit(delta: &[u8; 16], c: usize) -> bool {
    (delta[c / 8] >> (c % 8)) & 1 == 1
}
