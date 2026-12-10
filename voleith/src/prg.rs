//! The PRG of the VOLE commitment: every expansion of a seed, from the tree
//! roots down to the leaf streams that become the small VOLEs.
//!
//! [`Shake`] is the one the proofs use. Each call hashes a 37-byte block
//! `x || iv || tweak || tag` with SHAKE128, where `x` is the 16-byte seed,
//! `tweak` a little-endian `u32` and `tag` one of the [`tag`] bytes. The
//! leaf commitments use the same layout with tag 0 and the hash of the leaf
//! commitments ends in a 1 byte, both as in FAEST, so no two kinds of call,
//! nor a Fiat--Shamir transcript (which starts with a longer domain string),
//! share an input. With SHAKE128 modeled as a random oracle, the values that
//! derive from a hidden seed are uniform until someone queries that seed.
//!
//! [`FaestAes`] is FAEST's AES-128-CTR PRG (`aes_ctr_prg` in faest-arch-opt
//! `prgs.hpp`), with which `tests/faest_vectors.rs` checks the VOLE layer
//! against faest-arch-opt. Block `j` under key `K` is `AES_K(iv + (j, 0, 0,
//! tweak))`, where the IV is read as four little-endian 32-bit lanes and the
//! addition is lane-wise.

use vectoreyes::{Aes128EncryptOnly, AesBlockCipher, U8x16};

#[inline(always)]
pub fn ctr_block(iv: u128, counter: u32, tweak: u32) -> u128 {
    let lane0 = (iv as u32).wrapping_add(counter) as u128;
    let lane3 = ((iv >> 96) as u32).wrapping_add(tweak) as u128;
    (iv & !(0xffff_ffffu128 | (0xffff_ffffu128 << 96))) | lane0 | (lane3 << 96)
}

#[inline(always)]
fn to_u8x16(x: u128) -> U8x16 {
    bytemuck::cast(x)
}

#[inline(always)]
fn from_u8x16(x: U8x16) -> u128 {
    bytemuck::cast(x)
}

/// An expanded AES-128 key.
#[derive(Clone)]
pub struct Aes(Aes128EncryptOnly);

impl Aes {
    #[inline(always)]
    pub fn new(key: u128) -> Aes {
        Aes(Aes128EncryptOnly::new_with_key(to_u8x16(key)))
    }

    #[inline(always)]
    pub fn encrypt(&self, block: u128) -> u128 {
        from_u8x16(self.0.encrypt(to_u8x16(block)))
    }

    #[inline(always)]
    pub fn encrypt2(&self, a: u128, b: u128) -> (u128, u128) {
        let [x, y] = self.0.encrypt_many([to_u8x16(a), to_u8x16(b)]);
        (from_u8x16(x), from_u8x16(y))
    }

    /// CTR output blocks `start..start + out.len()`.
    pub fn ctr(&self, iv: u128, tweak: u32, start: u32, out: &mut [u128]) {
        let mut chunks = out.chunks_exact_mut(8);
        let mut counter = start;
        for chunk in &mut chunks {
            let blocks: [U8x16; 8] =
                core::array::from_fn(|i| to_u8x16(ctr_block(iv, counter + i as u32, tweak)));
            let enc = self.0.encrypt_many(blocks);
            for (o, e) in chunk.iter_mut().zip(enc) {
                *o = from_u8x16(e);
            }
            counter += 8;
        }
        for o in chunks.into_remainder() {
            *o = self.encrypt(ctr_block(iv, counter, tweak));
            counter += 1;
        }
    }
}

/// A 128-bit block kept in a vector register where there is one.
#[derive(Clone, Copy)]
pub struct Block(
    #[cfg(target_arch = "aarch64")] core::arch::aarch64::uint8x16_t,
    #[cfg(not(target_arch = "aarch64"))] u128,
);

impl Block {
    #[inline(always)]
    pub fn load(x: &u128) -> Block {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            Block(core::arch::aarch64::vld1q_u8(x as *const u128 as *const u8))
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Block(*x)
        }
    }

    #[inline(always)]
    pub fn store(self, x: &mut u128) {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::aarch64::vst1q_u8(x as *mut u128 as *mut u8, self.0)
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            *x = self.0
        }
    }

    #[inline(always)]
    pub fn splat(x: u128) -> Block {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            Block(core::mem::transmute::<u128, core::arch::aarch64::uint8x16_t>(x))
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Block(x)
        }
    }

    #[inline(always)]
    pub fn to_u128(self) -> u128 {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::mem::transmute::<core::arch::aarch64::uint8x16_t, u128>(self.0)
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            self.0
        }
    }
}

impl core::ops::BitXor for Block {
    type Output = Block;
    #[inline(always)]
    fn bitxor(self, o: Block) -> Block {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            Block(core::arch::aarch64::veorq_u8(self.0, o.0))
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Block(self.0 ^ o.0)
        }
    }
}

impl core::ops::BitAnd for Block {
    type Output = Block;
    #[inline(always)]
    fn bitand(self, o: Block) -> Block {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            Block(core::arch::aarch64::vandq_u8(self.0, o.0))
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Block(self.0 & o.0)
        }
    }
}

/// `x ^= y` on a stored block.
#[inline(always)]
pub fn xor_into(x: &mut u128, y: Block) {
    (Block::load(x) ^ y).store(x)
}

/// AES-128 under `N` keys, one block per key, with the rounds of the `N`
/// encryptions interleaved (the small-VOLE inner loop).
#[derive(Clone)]
pub struct MultiAes<const N: usize> {
    #[cfg(target_arch = "aarch64")]
    rk: [[core::arch::aarch64::uint8x16_t; 11]; N],
    #[cfg(not(target_arch = "aarch64"))]
    keys: [Aes; N],
}

#[cfg(target_arch = "aarch64")]
fn sub_word(w: u32) -> u32 {
    use core::arch::aarch64::*;
    // AESE with a zero key on four equal columns is SubBytes: ShiftRows only
    // permutes equal bytes.
    unsafe {
        vgetq_lane_u32::<0>(vreinterpretq_u32_u8(vaeseq_u8(
            vreinterpretq_u8_u32(vdupq_n_u32(w)),
            vdupq_n_u8(0),
        )))
    }
}

#[cfg(target_arch = "aarch64")]
fn expand_key(key: u128) -> [core::arch::aarch64::uint8x16_t; 11] {
    const RCON: [u32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let mut w = [0u32; 44];
    for (i, x) in w.iter_mut().take(4).enumerate() {
        *x = (key >> (32 * i)) as u32;
    }
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            t = sub_word(t.rotate_right(8)) ^ RCON[i / 4 - 1];
        }
        w[i] = w[i - 4] ^ t;
    }
    core::array::from_fn(|r| {
        let k = (0..4).fold(0u128, |k, c| k | (w[4 * r + c] as u128) << (32 * c));
        unsafe { core::mem::transmute::<u128, core::arch::aarch64::uint8x16_t>(k) }
    })
}

impl<const N: usize> MultiAes<N> {
    pub fn new(keys: [u128; N]) -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            MultiAes {
                rk: keys.map(expand_key),
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            MultiAes {
                keys: keys.map(Aes::new),
            }
        }
    }

    /// `AES_{k_w}(block)` for every key `k_w`.
    #[inline(always)]
    pub fn encrypt_same(&self, block: u128) -> [u128; N] {
        self.encrypt_blocks(Block::splat(block)).map(Block::to_u128)
    }

    #[inline(always)]
    pub fn encrypt_blocks(&self, block: Block) -> [Block; N] {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            use core::arch::aarch64::*;
            let mut s = [block.0; N];
            for r in 0..9 {
                for w in 0..N {
                    s[w] = vaesmcq_u8(vaeseq_u8(s[w], self.rk[w][r]));
                }
            }
            for w in 0..N {
                s[w] = veorq_u8(vaeseq_u8(s[w], self.rk[w][9]), self.rk[w][10]);
            }
            s.map(Block)
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            core::array::from_fn(|w| Block(self.keys[w].encrypt(block.0)))
        }
    }
}

/// Leaves expanded together by [`Prg::streams`].
pub const WIDTH: usize = 8;
/// Blocks per [`LeafStreams::next`] call: two SHAKE128 squeezes.
pub const SEG: usize = 21;

/// The seed expansions of the GGM forest and of its leaves.
pub trait Prg {
    type Streams: LeafStreams;
    /// The `out.len()` tree roots from the proof's seed.
    fn roots(seed: u128, iv: u128, out: &mut [u128]);
    /// The two children of a tree node.
    fn expand(node: u128, iv: u128, tweak: u32) -> (u128, u128);
    /// The streams of [`WIDTH`] leaf seeds, read [`SEG`] blocks at a time.
    fn streams(keys: [u128; WIDTH], iv: u128, tweak: u32) -> Self::Streams;
}

pub trait LeafStreams {
    /// The next [`SEG`] blocks of every stream.
    fn next(&mut self, out: &mut [[Block; SEG]; WIDTH]);
}

/// Domain tags of the SHAKE128 calls, the last byte of their input.
pub mod tag {
    /// Leaf commitment (FAEST's leaf hash).
    pub const LEAF: u8 = 0;
    /// Children of a tree node.
    pub const NODE: u8 = 2;
    /// Tree roots from the proof's seed.
    pub const ROOTS: u8 = 3;
    /// Stream of a leaf seed.
    pub const STREAM: u8 = 4;
}

/// SHAKE128 rate in bytes.
const RATE: usize = 168;
const RATE_LANES: usize = RATE / 8;

/// The SHAKE128 state of `x || iv || tweak || tag`, padded and absorbed but
/// not yet permuted.
#[inline(always)]
pub fn shake_state(x: u128, iv: u128, tweak: u32, tag: u8) -> [u64; 25] {
    let mut s = [0u64; 25];
    s[0] = x as u64;
    s[1] = (x >> 64) as u64;
    s[2] = iv as u64;
    s[3] = (iv >> 64) as u64;
    // Bytes 32..37 are the tweak and the tag; 0x1f opens SHAKE's padding.
    s[4] = tweak as u64 | (tag as u64) << 32 | 0x1f << 40;
    s[RATE_LANES - 1] ^= 0x80 << 56;
    s
}

/// The first output block pair of a permuted state.
#[inline(always)]
pub fn shake_out2(s: &[u64; 25]) -> (u128, u128) {
    (
        s[0] as u128 | (s[1] as u128) << 64,
        s[2] as u128 | (s[3] as u128) << 64,
    )
}

/// SHAKE128 seed expansion.
pub struct Shake;

impl Prg for Shake {
    type Streams = ShakeStreams;

    fn roots(seed: u128, iv: u128, out: &mut [u128]) {
        use sha3::Shake128;
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let mut h = Shake128::default();
        h.update(&seed.to_le_bytes());
        h.update(&iv.to_le_bytes());
        h.update(&0u32.to_le_bytes());
        h.update(&[tag::ROOTS]);
        let mut r = h.finalize_xof();
        for o in out {
            let mut b = [0u8; 16];
            r.read(&mut b);
            *o = u128::from_le_bytes(b);
        }
    }

    #[inline(always)]
    fn expand(node: u128, iv: u128, tweak: u32) -> (u128, u128) {
        let mut s = shake_state(node, iv, tweak, tag::NODE);
        blind_signatures_native::keccak::f1600()(&mut s);
        shake_out2(&s)
    }

    fn streams(keys: [u128; WIDTH], iv: u128, tweak: u32) -> ShakeStreams {
        ShakeStreams {
            states: keys.map(|k| shake_state(k, iv, tweak, tag::STREAM)),
        }
    }
}

/// [`WIDTH`] SHAKE128 squeezes, permuted two at a time.
pub struct ShakeStreams {
    states: [[u64; 25]; WIDTH],
}

impl LeafStreams for ShakeStreams {
    fn next(&mut self, out: &mut [[Block; SEG]; WIDTH]) {
        use blind_signatures_native::keccak::f1600x2;
        let mut lanes = [[0u64; 2 * RATE_LANES]; WIDTH];
        for half in 0..2 {
            for w in (0..WIDTH).step_by(2) {
                let (a, b) = self.states.split_at_mut(w + 1);
                f1600x2(&mut a[w], &mut b[0]);
            }
            for (l, s) in lanes.iter_mut().zip(&self.states) {
                l[half * RATE_LANES..(half + 1) * RATE_LANES].copy_from_slice(&s[..RATE_LANES]);
            }
        }
        for (o, l) in out.iter_mut().zip(&lanes) {
            for (block, [lo, hi]) in o.iter_mut().zip(l.as_chunks::<2>().0) {
                *block = Block::splat(*lo as u128 | (*hi as u128) << 64);
            }
        }
    }
}

/// FAEST's AES-128-CTR seed expansion.
pub struct FaestAes;

impl Prg for FaestAes {
    type Streams = AesStreams;

    fn roots(seed: u128, iv: u128, out: &mut [u128]) {
        Aes::new(seed).ctr(iv, 0, 0, out);
    }

    #[inline(always)]
    fn expand(node: u128, iv: u128, tweak: u32) -> (u128, u128) {
        Aes::new(node).encrypt2(ctr_block(iv, 0, tweak), ctr_block(iv, 1, tweak))
    }

    fn streams(keys: [u128; WIDTH], iv: u128, tweak: u32) -> AesStreams {
        AesStreams {
            aes: MultiAes::new(keys),
            iv,
            tweak,
            counter: 0,
        }
    }
}

/// [`WIDTH`] AES-CTR streams, block by block.
pub struct AesStreams {
    aes: MultiAes<WIDTH>,
    iv: u128,
    tweak: u32,
    counter: u32,
}

impl LeafStreams for AesStreams {
    fn next(&mut self, out: &mut [[Block; SEG]; WIDTH]) {
        for b in 0..SEG {
            let r =
                self.aes
                    .encrypt_blocks(Block::splat(ctr_block(self.iv, self.counter, self.tweak)));
            for (o, x) in out.iter_mut().zip(r) {
                o[b] = x;
            }
            self.counter += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips197_vector() {
        // FIPS-197 Appendix C.1.
        let key = u128::from_le_bytes(
            hex::decode("000102030405060708090a0b0c0d0e0f")
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let pt = u128::from_le_bytes(
            hex::decode("00112233445566778899aabbccddeeff")
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let ct = Aes::new(key).encrypt(pt).to_le_bytes();
        assert_eq!(hex::encode(ct), "69c4e0d86a7b0430d8cdb78070b4c55a");
    }

    #[test]
    fn multi_key_matches_single_key() {
        let keys: [u128; 8] = core::array::from_fn(|i| {
            (i as u128 + 1).wrapping_mul(0x9E3779B97F4A7C15_F39CC0605CEDC834)
        });
        let block = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128;
        let m = MultiAes::new(keys).encrypt_same(block);
        for w in 0..8 {
            assert_eq!(m[w], Aes::new(keys[w]).encrypt(block));
        }
    }

    #[test]
    fn shake_calls_match_the_sha3_crate() {
        use sha3::Shake128;
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let (x, iv, tweak): (u128, u128, u32) =
            (0x0123_4567_89ab_cdef << 40 | 7, u128::MAX / 3, 0x8000_0005);
        let reference = |t: u8, n: usize| {
            let mut h = Shake128::default();
            h.update(&x.to_le_bytes());
            h.update(&iv.to_le_bytes());
            h.update(&tweak.to_le_bytes());
            h.update(&[t]);
            let mut out = vec![0u8; n];
            h.finalize_xof().read(&mut out);
            out
        };
        let (l, r) = Shake::expand(x, iv, tweak);
        let want = reference(tag::NODE, 32);
        assert_eq!(l.to_le_bytes(), want[..16]);
        assert_eq!(r.to_le_bytes(), want[16..]);

        let keys: [u128; WIDTH] = core::array::from_fn(|w| if w == 3 { x } else { w as u128 });
        let mut st = Shake::streams(keys, iv, tweak);
        let mut out = [[Block::splat(0); SEG]; WIDTH];
        let mut got = Vec::new();
        for _ in 0..3 {
            st.next(&mut out);
            got.extend(out[3].iter().flat_map(|b| b.to_u128().to_le_bytes()));
        }
        assert_eq!(got, reference(tag::STREAM, 3 * SEG * 16));

        let mut roots = [0u128; 12];
        Shake::roots(x, iv, &mut roots);
        let mut h = Shake128::default();
        h.update(&x.to_le_bytes());
        h.update(&iv.to_le_bytes());
        h.update(&0u32.to_le_bytes());
        h.update(&[tag::ROOTS]);
        let mut want = [0u8; 12 * 16];
        h.finalize_xof().read(&mut want);
        let got: Vec<u8> = roots.iter().flat_map(|r| r.to_le_bytes()).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn aes_streams_are_the_ctr_streams() {
        let keys: [u128; WIDTH] = core::array::from_fn(|w| 1000 + w as u128);
        let (iv, tweak) = (0xdead_beef_u128 << 64 | 0xffff_fff0, 9);
        let mut st = FaestAes::streams(keys, iv, tweak);
        let mut out = [[Block::splat(0); SEG]; WIDTH];
        st.next(&mut out);
        st.next(&mut out);
        let mut want = [0u128; 2 * SEG];
        Aes::new(keys[5]).ctr(iv, tweak, 0, &mut want);
        for b in 0..SEG {
            assert_eq!(out[5][b].to_u128(), want[SEG + b]);
        }
    }

    #[test]
    fn counter_lanes() {
        let iv = u128::MAX;
        // Lanes wrap independently: no carry into lanes 1 and 2.
        assert_eq!(ctr_block(iv, 1, 0), iv & !0xffff_ffff);
        assert_eq!(ctr_block(0, 5, 7), 5 | (7u128 << 96));
    }
}
