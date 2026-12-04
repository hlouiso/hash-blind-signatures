//! Keccak-f[1600]: the native permutation with the round snapshots the
//! witness commits to, and its degree-d QuickSilver constraints (adapted from
//! PoMFRIT, `conservative_bs/owf_proof.inc`, b984d1f141e3, as in
//! C++ `keccak_constraints.hpp`).
//!
//! Bit `i` of the state is bit `i % 64` of lane `i / 64`, and lane
//! `x + 5 y` holds `A[x][y]`. A degree-`D` proof commits to the state every
//! `stride` rounds: `D` = 16, 32, 64 covers 6, 8, 9 rounds with `log2 D`
//! forward rounds and 2, 3, 3 inverted ones. With `D` = 64 the last six
//! rounds run forward, and only the output bits are committed.

pub const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// Rotation of `A[x][y]`, indexed by `5 x + y`.
pub const ROT: [usize; 25] = [
    0, 36, 3, 41, 18, 1, 44, 10, 45, 2, 62, 6, 43, 15, 61, 28, 55, 25, 21, 56, 27, 20, 39, 8, 14,
];

pub fn round(a: &mut [u64; 25], r: usize) {
    let c: [u64; 5] = core::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
    let d: [u64; 5] = core::array::from_fn(|x| c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1));
    let mut b = [0u64; 25];
    for x in 0..5 {
        for y in 0..5 {
            b[y + 5 * ((2 * x + 3 * y) % 5)] =
                (a[x + 5 * y] ^ d[x]).rotate_left(ROT[5 * x + y] as u32);
        }
    }
    for y in 0..5 {
        for x in 0..5 {
            a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
        }
    }
    a[0] ^= RC[r];
}

pub fn permute(a: &mut [u64; 25]) {
    for r in 0..24 {
        round(a, r);
    }
}

/// Rounds between committed states for proof degree `D`.
pub fn stride(degree: usize) -> usize {
    match degree {
        16 => 6,
        32 => 8,
        64 => 9,
        _ => panic!("the Keccak constraints support degree 16, 32 or 64"),
    }
}

pub fn snapshots(degree: usize) -> usize {
    24 / stride(degree)
}

/// Permute and return the state after every `stride` rounds (the witness).
pub fn trace(a: &mut [u64; 25], degree: usize) -> Vec<[u64; 25]> {
    let s = stride(degree);
    let mut out = Vec::new();
    for r in 0..24 {
        round(a, r);
        if r % s == s - 1 {
            out.push(*a);
        }
    }
    out
}

/// Arithmetic on authenticated wires: `width(d)` words per degree-`d` wire.
pub trait Arith {
    fn width(&self, deg: usize) -> usize;
    /// `out = (b + 1) c + a`; inputs of degree `d`, output of degree `2 d`.
    fn chi(&self, d: usize, a: &[u128], b: &[u128], c: &[u128], out: &mut [u128]);
    /// `out = ((b3 + 1) b4 + b2)(b1 + 1) + b0`; output of degree `3 d`.
    fn chi_inv(&self, d: usize, b: [&[u128]; 5], out: &mut [u128]);
    /// Add the constant 1 to a degree-`d` wire.
    fn add_one(&self, d: usize, x: &mut [u128]);
}

/// 1600 authenticated wires of one degree.
#[derive(Clone)]
pub struct State {
    pub deg: usize,
    pub w: usize,
    pub data: Vec<u128>,
}

impl State {
    pub fn zero(ar: &impl Arith, deg: usize, n: usize) -> State {
        let w = ar.width(deg);
        State {
            deg,
            w,
            data: vec![0; n * w],
        }
    }
    #[inline]
    pub fn wire(&self, i: usize) -> &[u128] {
        &self.data[i * self.w..(i + 1) * self.w]
    }
    #[inline]
    pub fn wire_mut(&mut self, i: usize) -> &mut [u128] {
        &mut self.data[i * self.w..(i + 1) * self.w]
    }
}

#[inline]
fn xor_into(dst: &mut [u128], src: &[u128]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

fn add_round_constant(ar: &impl Arith, st: &mut State, r: usize) {
    for z in 0..64 {
        if (RC[r] >> z) & 1 == 1 {
            let d = st.deg;
            ar.add_one(d, st.wire_mut(z));
        }
    }
}

/// One forward round; lanes at or past `keep` bits are left zero.
pub fn forward(ar: &impl Arith, r: usize, a: &State, keep: usize) -> State {
    let w = a.w;
    let mut c = vec![0u128; 320 * w];
    for x in 0..5 {
        for z in 0..64 {
            let dst = &mut c[(x * 64 + z) * w..(x * 64 + z + 1) * w];
            for y in 0..5 {
                xor_into(dst, a.wire((5 * y + x) * 64 + z));
            }
        }
    }
    let mut d = vec![0u128; 320 * w];
    for x in 0..5 {
        for z in 0..64 {
            let dst = &mut d[(x * 64 + z) * w..(x * 64 + z + 1) * w];
            let l = ((x + 4) % 5) * 64 + z;
            let rr = ((x + 1) % 5) * 64 + (z + 63) % 64;
            xor_into(dst, &c[l * w..(l + 1) * w]);
            xor_into(dst, &c[rr * w..(rr + 1) * w]);
        }
    }
    let mut b = State {
        deg: a.deg,
        w,
        data: vec![0; 1600 * w],
    };
    for y in 0..5 {
        for x in 0..5 {
            let out_lane = 5 * ((2 * x + 3 * y) % 5) + y;
            let rot = ROT[5 * x + y];
            for z in 0..64 {
                let dst = b.wire_mut(out_lane * 64 + (z + rot) % 64);
                dst.copy_from_slice(a.wire((5 * y + x) * 64 + z));
                xor_into(dst, &d[(x * 64 + z) * w..(x * 64 + z + 1) * w]);
            }
        }
    }
    let mut out = State::zero(ar, 2 * a.deg, 1600);
    for y in 0..5 {
        for x in 0..5 {
            let lane = 5 * y + x;
            if lane * 64 >= keep {
                continue;
            }
            for z in 0..64 {
                let (ai, bi, ci) = (
                    lane * 64 + z,
                    (5 * y + (x + 1) % 5) * 64 + z,
                    (5 * y + (x + 2) % 5) * 64 + z,
                );
                let ow = out.w;
                ar.chi(
                    a.deg,
                    b.wire(ai),
                    b.wire(bi),
                    b.wire(ci),
                    &mut out.data[(lane * 64 + z) * ow..(lane * 64 + z + 1) * ow],
                );
            }
        }
    }
    add_round_constant(ar, &mut out, r);
    out
}

/// `L^-1 = L^191` on the column parities, in seven sparse passes.
fn inverse_theta(st: &mut State) {
    let w = st.w;
    let mut parity = vec![0u128; 320 * w];
    for x in 0..5 {
        for z in 0..64 {
            let dst = &mut parity[(x * 64 + z) * w..(x * 64 + z + 1) * w];
            for y in 0..5 {
                xor_into(dst, st.wire((y * 5 + x) * 64 + z));
            }
        }
    }
    let mut next = vec![0u128; 320 * w];
    for power in [1usize, 2, 4, 8, 16, 32, 128] {
        let (shift, rotation) = (power % 5, power % 64);
        for x in 0..5 {
            for z in 0..64 {
                let i = x * 64 + z;
                let j = ((x + 5 - shift) % 5) * 64 + z;
                let k = ((x + shift) % 5) * 64 + (z + 64 - rotation) % 64;
                for t in 0..w {
                    next[i * w + t] = parity[i * w + t] ^ parity[j * w + t] ^ parity[k * w + t];
                }
            }
        }
        core::mem::swap(&mut parity, &mut next);
    }
    for x in 0..5 {
        for z in 0..64 {
            let i = ((x + 4) % 5) * 64 + z;
            let j = ((x + 1) % 5) * 64 + (z + 63) % 64;
            for y in 0..5 {
                let o = ((y * 5 + x) * 64 + z) * w;
                for t in 0..w {
                    st.data[o + t] ^= parity[i * w + t] ^ parity[j * w + t];
                }
            }
        }
    }
}

/// One inverted round: from the state after round `r` to the one before.
pub fn backward(ar: &impl Arith, r: usize, input: &State) -> State {
    let mut a = input.clone();
    add_round_constant(ar, &mut a, r);
    let mut out = State::zero(ar, 3 * a.deg, 1600);
    let ow = out.w;
    for row in 0..5 {
        for x in 0..5 {
            let (src_row, src_col) = (x, (3 * row + x) % 5);
            let rot = ROT[5 * src_col + src_row];
            let out_lane = 5 * src_row + src_col;
            for z in 0..64 {
                let b: [&[u128]; 5] =
                    core::array::from_fn(|j| a.wire((5 * row + (x + j) % 5) * 64 + z));
                let o = out_lane * 64 + (z + 64 - rot) % 64;
                ar.chi_inv(a.deg, b, &mut out.data[o * ow..(o + 1) * ow]);
            }
        }
    }
    inverse_theta(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak_f_zero_state() {
        // Keccak-f[1600] of the zero state, first lane (Keccak team test vector).
        let mut a = [0u64; 25];
        permute(&mut a);
        assert_eq!(a[0], 0xF1258F7940E1DDE7);
        assert_eq!(a[24], 0xEAF1FF7B5CECA249);
    }

    /// Plain bits as degree-0 "wires", to check the round algebra.
    struct Bits;
    impl Arith for Bits {
        fn width(&self, _: usize) -> usize {
            1
        }
        fn chi(&self, _: usize, a: &[u128], b: &[u128], c: &[u128], out: &mut [u128]) {
            out[0] = ((b[0] ^ 1) & c[0]) ^ a[0];
        }
        fn chi_inv(&self, _: usize, b: [&[u128]; 5], out: &mut [u128]) {
            let inner = ((b[3][0] ^ 1) & b[4][0]) ^ b[2][0];
            out[0] = (inner & (b[1][0] ^ 1)) ^ b[0][0];
        }
        fn add_one(&self, _: usize, x: &mut [u128]) {
            x[0] ^= 1;
        }
    }

    fn to_state(a: &[u64; 25]) -> State {
        State {
            deg: 0,
            w: 1,
            data: (0..1600)
                .map(|i| ((a[i / 64] >> (i % 64)) & 1) as u128)
                .collect(),
        }
    }

    #[test]
    fn forward_and_backward_rounds() {
        let mut a: [u64; 25] =
            core::array::from_fn(|i| (i as u64 + 1).wrapping_mul(0x9E3779B97F4A7C15));
        for r in 0..24 {
            let before = to_state(&a);
            round(&mut a, r);
            let after = to_state(&a);
            assert_eq!(
                forward(&Bits, r, &before, 1600).data,
                after.data,
                "forward {r}"
            );
            assert_eq!(backward(&Bits, r, &after).data, before.data, "backward {r}");
        }
    }
}
