//! GF(2^128) and GF(2^64) in the polynomial basis FAEST uses.
//!
//! An element is a `u128` (or `u64`) whose bit `i` is the coefficient of
//! `x^i`; the byte encoding is little endian. GF(2^128) is reduced modulo
//! `x^128 + x^7 + x^2 + x + 1`, the modulus of swanky's [`F128b`], and
//! GF(2^64) modulo `x^64 + x^4 + x^3 + x + 1`, the one FAEST's universal
//! hash uses (swanky's `F64b` has another).
//!
//! QuickSilver multiplies polynomials with GF(2^128) coefficients, so the
//! hot path keeps 256-bit carry-less products unreduced ([`Wide`]) and
//! reduces once per output coefficient.

use swanky_field_binary::F128b;
use vectoreyes::U8x16;

/// Carry-less product of two 64-bit polynomials.
#[inline(always)]
pub fn clmul64(a: u64, b: u64) -> u128 {
    #[cfg(target_arch = "aarch64")]
    {
        // The crypto extension is part of every AArch64 target this crate
        // supports (the C++ backend required it too).
        unsafe { core::arch::aarch64::vmull_p64(a, b) }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "pclmulqdq"))]
    {
        use core::arch::x86_64::*;
        unsafe {
            let x = _mm_set_epi64x(0, a as i64);
            let y = _mm_set_epi64x(0, b as i64);
            let z = _mm_clmulepi64_si128::<0>(x, y);
            core::mem::transmute::<__m128i, u128>(z)
        }
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        all(target_arch = "x86_64", target_feature = "pclmulqdq")
    )))]
    {
        let mut r = 0u128;
        for i in 0..64 {
            if (b >> i) & 1 == 1 {
                r ^= (a as u128) << i;
            }
        }
        r
    }
}

/// An unreduced 255-bit carry-less product.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Wide {
    pub lo: u128,
    pub hi: u128,
}

impl Wide {
    pub const ZERO: Wide = Wide { lo: 0, hi: 0 };

    #[inline(always)]
    pub fn from(x: u128) -> Wide {
        Wide { lo: x, hi: 0 }
    }

    #[inline(always)]
    pub fn reduce(self) -> u128 {
        reduce(self.lo, self.hi)
    }
}

impl core::ops::BitXor for Wide {
    type Output = Wide;
    #[inline(always)]
    fn bitxor(self, o: Wide) -> Wide {
        Wide {
            lo: self.lo ^ o.lo,
            hi: self.hi ^ o.hi,
        }
    }
}

impl core::ops::BitXorAssign for Wide {
    #[inline(always)]
    fn bitxor_assign(&mut self, o: Wide) {
        self.lo ^= o.lo;
        self.hi ^= o.hi;
    }
}

/// Carry-less product of two 128-bit polynomials.
#[inline(always)]
pub fn clmul(a: u128, b: u128) -> Wide {
    let (a0, a1) = (a as u64, (a >> 64) as u64);
    let (b0, b1) = (b as u64, (b >> 64) as u64);
    let lo = clmul64(a0, b0);
    let hi = clmul64(a1, b1);
    let mid = clmul64(a0, b1) ^ clmul64(a1, b0);
    Wide {
        lo: lo ^ (mid << 64),
        hi: hi ^ (mid >> 64),
    }
}

/// Reduce `lo + hi * x^128` modulo `x^128 + x^7 + x^2 + x + 1`.
#[inline(always)]
pub fn reduce(lo: u128, hi: u128) -> u128 {
    // hi * x^128 = hi * (x^7 + x^2 + x + 1); fold the 7 bits that overflow.
    let c = (hi >> 127) ^ (hi >> 126) ^ (hi >> 121);
    lo ^ hi ^ (hi << 1) ^ (hi << 2) ^ (hi << 7) ^ c ^ (c << 1) ^ (c << 2) ^ (c << 7)
}

/// Product in GF(2^128).
#[inline(always)]
pub fn mul(a: u128, b: u128) -> u128 {
    let mut acc = Acc::ZERO;
    acc.mul_add(a, b);
    acc.reduce()
}

/// A sum of unreduced GF(2^128) products, reduced once. On AArch64 it stays
/// in vector registers: the three partial products of the 64-bit halves
/// are accumulated separately and combined when reducing.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub struct Acc {
    lo: core::arch::aarch64::uint64x2_t,
    mid: core::arch::aarch64::uint64x2_t,
    hi: core::arch::aarch64::uint64x2_t,
}

#[cfg(target_arch = "aarch64")]
mod neon {
    use core::arch::aarch64::*;

    #[inline(always)]
    pub fn v(x: u128) -> uint64x2_t {
        unsafe { core::mem::transmute(x) }
    }

    #[inline(always)]
    pub fn pmull_lo(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
        unsafe { v(vmull_p64(vgetq_lane_u64::<0>(a), vgetq_lane_u64::<0>(b))) }
    }

    #[inline(always)]
    pub fn pmull_hi(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
        unsafe {
            v(vmull_high_p64(
                vreinterpretq_p64_u64(a),
                vreinterpretq_p64_u64(b),
            ))
        }
    }
}

#[cfg(target_arch = "aarch64")]
impl Acc {
    pub const ZERO: Acc = unsafe { core::mem::transmute([0u128; 3]) };

    /// `self += a * b`.
    #[inline(always)]
    pub fn mul_add(&mut self, a: u128, b: u128) {
        use core::arch::aarch64::*;
        let (a, b) = (neon::v(a), neon::v(b));
        unsafe {
            let swapped = vextq_u64::<1>(b, b);
            self.lo = veorq_u64(self.lo, neon::pmull_lo(a, b));
            self.hi = veorq_u64(self.hi, neon::pmull_hi(a, b));
            self.mid = veorq_u64(
                self.mid,
                veorq_u64(neon::pmull_lo(a, swapped), neon::pmull_hi(a, swapped)),
            );
        }
    }

    /// `self += x`, for `x` already reduced.
    #[inline(always)]
    pub fn add(&mut self, x: u128) {
        unsafe { self.lo = core::arch::aarch64::veorq_u64(self.lo, neon::v(x)) }
    }

    #[inline(always)]
    pub fn reduce(self) -> u128 {
        use core::arch::aarch64::*;
        unsafe {
            let z = vdupq_n_u64(0);
            let k = vdupq_n_u64(0x87);
            let lo = veorq_u64(self.lo, vextq_u64::<1>(z, self.mid));
            let hi = veorq_u64(self.hi, vextq_u64::<1>(self.mid, z));
            // x^192 h_1 = x^64 (0x87 h_1); its top seven bits fold into h_0.
            let t1 = neon::pmull_hi(hi, k);
            let lo = veorq_u64(lo, vextq_u64::<1>(z, t1));
            let h0 = veorq_u64(hi, vextq_u64::<1>(t1, z));
            core::mem::transmute(veorq_u64(lo, neon::pmull_lo(h0, k)))
        }
    }
}

#[cfg(not(target_arch = "aarch64"))]
#[derive(Clone, Copy)]
pub struct Acc(Wide);

#[cfg(not(target_arch = "aarch64"))]
impl Acc {
    pub const ZERO: Acc = Acc(Wide::ZERO);

    #[inline(always)]
    pub fn mul_add(&mut self, a: u128, b: u128) {
        self.0 ^= clmul(a, b);
    }

    #[inline(always)]
    pub fn add(&mut self, x: u128) {
        self.0.lo ^= x;
    }

    #[inline(always)]
    pub fn reduce(self) -> u128 {
        self.0.reduce()
    }
}

/// Multiplication by `x^n`, `n < 128`, in GF(2^128).
#[inline(always)]
pub fn mul_x_pow(a: u128, n: u32) -> u128 {
    if n == 0 {
        a
    } else {
        reduce(a << n, a >> (128 - n))
    }
}

/// Product in GF(2^64) modulo `x^64 + x^4 + x^3 + x + 1`.
#[inline(always)]
pub fn mul64(a: u64, b: u64) -> u64 {
    let p = clmul64(a, b);
    let (lo, hi) = (p as u64, (p >> 64) as u64);
    let c = (hi >> 63) ^ (hi >> 61) ^ (hi >> 60);
    lo ^ hi ^ (hi << 1) ^ (hi << 3) ^ (hi << 4) ^ c ^ (c << 1) ^ (c << 3) ^ (c << 4)
}

#[inline(always)]
pub fn load(bytes: &[u8]) -> u128 {
    u128::from_le_bytes(bytes[..16].try_into().unwrap())
}

#[inline(always)]
pub fn load64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}

/// Powers `[x, x^2, ..., x^n]`.
pub fn powers(x: u128, n: usize) -> Vec<u128> {
    let mut out = Vec::with_capacity(n);
    let mut p = x;
    for _ in 0..n {
        out.push(p);
        p = mul(p, x);
    }
    out
}

/// Conversions to swanky's GF(2^128), which uses the same basis and modulus.
pub fn to_swanky(x: u128) -> F128b {
    F128b::from(U8x16::from(x.to_le_bytes()))
}

pub fn from_swanky(x: F128b) -> u128 {
    u128::from_le_bytes(<[u8; 16]>::from(U8x16::from(x)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngExt;
    use swanky_field::FiniteRing;

    #[test]
    fn agrees_with_swanky() {
        let mut rng = rand::rng();
        for _ in 0..1000 {
            let (a, b): (u128, u128) = (rng.random(), rng.random());
            assert_eq!(mul(a, b), from_swanky(to_swanky(a) * to_swanky(b)));
            assert_eq!(from_swanky(to_swanky(a)), a);
        }
        assert_eq!(from_swanky(F128b::ONE), 1);
    }

    #[test]
    fn accumulated_products() {
        let mut rng = rand::rng();
        for n in 1..20 {
            let (mut acc, mut w, mut want) = (Acc::ZERO, Wide::ZERO, 0u128);
            for _ in 0..n {
                let (a, b): (u128, u128) = (rng.random(), rng.random());
                acc.mul_add(a, b);
                w ^= clmul(a, b);
                want ^= from_swanky(to_swanky(a) * to_swanky(b));
            }
            assert_eq!(acc.reduce(), want);
            assert_eq!(w.reduce(), want);
        }
    }

    #[test]
    fn x_powers() {
        let mut rng = rand::rng();
        let a: u128 = rng.random();
        let mut p = a;
        for n in 0..128 {
            assert_eq!(mul_x_pow(a, n), p);
            p = mul(p, 2);
        }
    }

    #[test]
    fn gf64() {
        // x^63 * x = x^64 = x^4 + x^3 + x + 1.
        assert_eq!(mul64(1 << 63, 2), 0x1b);
        let mut rng = rand::rng();
        for _ in 0..100 {
            let (a, b, c): (u64, u64, u64) = (rng.random(), rng.random(), rng.random());
            assert_eq!(mul64(a, b ^ c), mul64(a, b) ^ mul64(a, c));
            assert_eq!(mul64(mul64(a, b), c), mul64(a, mul64(b, c)));
        }
    }
}
