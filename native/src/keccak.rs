//! Keccak-f[1600] for the SHAKE256 instances: the `keccak` crate's
//! permutation, and two permutations at once, one in each 64-bit lane of the
//! ARMv8.2 SHA3 instructions (EOR3, RAX1, XAR, BCAX), the counterpart of
//! XKCP's `KeccakP-1600-times2`. A single permutation leaves the upper lane
//! of every register idle, so pairing independent hashes nearly doubles their
//! throughput. Elsewhere [`f1600x2`] makes two calls of [`f1600`].
//!
//! Most tweakable-hash inputs fit in one rate block; [`one_block`] pads them
//! into a state that one permutation turns into the output.

use std::sync::OnceLock;

/// The SHAKE256 rate in bytes.
pub const RATE: usize = 136;

/// The `keccak` crate's Keccak-f[1600], on its best backend for this CPU
/// (the ARMv8 SHA3 instructions where present).
pub fn f1600() -> keccak::Fn1600 {
    static F: OnceLock<keccak::Fn1600> = OnceLock::new();
    *F.get_or_init(|| {
        let mut f = None;
        keccak::Keccak::new().with_f1600(|g| f = Some(g));
        f.unwrap()
    })
}

/// The SHAKE256 state after padding the concatenation of `parts`, when it
/// fits in one rate block; one permutation then yields up to `RATE` bytes.
pub fn one_block(parts: &[&[u8]]) -> Option<[u64; 25]> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    if len >= RATE {
        return None;
    }
    let mut block = [0u8; RATE];
    let mut o = 0;
    for p in parts {
        block[o..o + p.len()].copy_from_slice(p);
        o += p.len();
    }
    block[len] = 0x1f;
    block[RATE - 1] ^= 0x80;
    Some(absorb_block(&block))
}

/// The zero state with one full rate block XORed in, before permuting.
pub fn absorb_block(block: &[u8; RATE]) -> [u64; 25] {
    let mut s = [0u64; 25];
    for (lane, b) in s.iter_mut().zip(block.chunks_exact(8)) {
        *lane = u64::from_le_bytes(b.try_into().unwrap());
    }
    s
}

/// The first `out.len() <= RATE` output bytes of a permuted state.
pub fn squeeze_block(s: &[u64; 25], out: &mut [u8]) {
    debug_assert!(out.len() <= RATE);
    for (b, lane) in out.chunks_mut(8).zip(s) {
        b.copy_from_slice(&lane.to_le_bytes()[..b.len()]);
    }
}

/// SHAKE256 of a one-block input, `out.len() <= RATE` bytes; `None` if the
/// input needs more blocks.
pub fn shake_one_block(parts: &[&[u8]], out: &mut [u8]) -> Option<()> {
    let mut s = one_block(parts)?;
    f1600()(&mut s);
    squeeze_block(&s, out);
    Some(())
}

/// Whether [`f1600x2`] runs both permutations in one pass.
pub fn paired() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("sha3")
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

/// Applies Keccak-f[1600] to `a` and to `b`.
pub fn f1600x2(a: &mut [u64; 25], b: &mut [u64; 25]) {
    #[cfg(target_arch = "aarch64")]
    if paired() {
        // SAFETY: the SHA3 extension was detected just above.
        unsafe { sha3::permute(a, b) };
        return;
    }
    f1600()(a);
    f1600()(b);
}

#[cfg(target_arch = "aarch64")]
mod sha3 {
    use core::arch::aarch64::*;

    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808a,
        0x8000000080008000,
        0x000000000000808b,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008a,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000a,
        0x000000008000808b,
        0x800000000000008b,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800a,
        0x800000008000000a,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];

    #[target_feature(enable = "neon,sha3")]
    pub unsafe fn permute(x: &mut [u64; 25], y: &mut [u64; 25]) {
        let mut a = [vdupq_n_u64(0); 25];
        for i in 0..25 {
            a[i] = vcombine_u64(vcreate_u64(x[i]), vcreate_u64(y[i]));
        }
        // `xar!(v, d, k)` is (v ^ d) rotated right by k: θ's column parity
        // folded into ρ, whose left rotation by r is a right one by 64 - r.
        macro_rules! xar {
            ($v:expr, $d:expr, $k:literal) => {
                vxarq_u64::<$k>($v, $d)
            };
        }
        let mut b = [vdupq_n_u64(0); 25];
        for rc in RC {
            // θ
            let c: [uint64x2_t; 5] = core::array::from_fn(|i| {
                veor3q_u64(veor3q_u64(a[i], a[i + 5], a[i + 10]), a[i + 15], a[i + 20])
            });
            let d: [uint64x2_t; 5] =
                core::array::from_fn(|i| vrax1q_u64(c[(i + 4) % 5], c[(i + 1) % 5]));
            // ρ and π: lane (x, y) moves to (y, 2x + 3y).
            b[0] = veorq_u64(a[0], d[0]);
            b[10] = xar!(a[1], d[1], 63);
            b[20] = xar!(a[2], d[2], 2);
            b[5] = xar!(a[3], d[3], 36);
            b[15] = xar!(a[4], d[4], 37);
            b[16] = xar!(a[5], d[0], 28);
            b[1] = xar!(a[6], d[1], 20);
            b[11] = xar!(a[7], d[2], 58);
            b[21] = xar!(a[8], d[3], 9);
            b[6] = xar!(a[9], d[4], 44);
            b[7] = xar!(a[10], d[0], 61);
            b[17] = xar!(a[11], d[1], 54);
            b[2] = xar!(a[12], d[2], 21);
            b[12] = xar!(a[13], d[3], 39);
            b[22] = xar!(a[14], d[4], 25);
            b[23] = xar!(a[15], d[0], 23);
            b[8] = xar!(a[16], d[1], 19);
            b[18] = xar!(a[17], d[2], 49);
            b[3] = xar!(a[18], d[3], 43);
            b[13] = xar!(a[19], d[4], 56);
            b[14] = xar!(a[20], d[0], 46);
            b[24] = xar!(a[21], d[1], 62);
            b[9] = xar!(a[22], d[2], 3);
            b[19] = xar!(a[23], d[3], 8);
            b[4] = xar!(a[24], d[4], 50);
            // χ: a[x] = b[x] ^ (!b[x + 1] & b[x + 2]) along each row.
            for row in (0..25).step_by(5) {
                for i in 0..5 {
                    a[row + i] = vbcaxq_u64(b[row + i], b[row + (i + 2) % 5], b[row + (i + 1) % 5]);
                }
            }
            // ι
            a[0] = veorq_u64(a[0], vdupq_n_u64(rc));
        }
        for i in 0..25 {
            x[i] = vgetq_lane_u64::<0>(a[i]);
            y[i] = vgetq_lane_u64::<1>(a[i]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_two_single_permutations() {
        let mut x: [u64; 25] =
            core::array::from_fn(|i| (i as u64 + 1).wrapping_mul(0x9e3779b97f4a7c15));
        let mut y: [u64; 25] =
            core::array::from_fn(|i| (i as u64 + 7).wrapping_mul(0xc2b2ae3d27d4eb4f));
        for _ in 0..4 {
            let (mut ex, mut ey) = (x, y);
            f1600()(&mut ex);
            f1600()(&mut ey);
            f1600x2(&mut x, &mut y);
            assert_eq!((x, y), (ex, ey));
        }
        // Keccak-f[1600] of the zero state (XKCP's KeccakF-1600 test vector).
        let (mut z, mut w) = ([0u64; 25], [0u64; 25]);
        f1600x2(&mut z, &mut w);
        assert_eq!(z[0], 0xf1258f7940e1dde7);
        assert_eq!(w, z);
    }
}
