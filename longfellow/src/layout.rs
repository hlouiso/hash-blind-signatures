//! The statement connects Boolean source wires to copies of the upstream SHA block.
//! Each independent Boolean residual occupies one polynomial coordinate of a field
//! equation. Field-valued HM equations occupy their own rows.
use blind_signatures_native::commitment::ghash_mul;
use longfellow_zk::{
    circuits::sha256::{Given, derived},
    core::proto::v2::{Linear, Quadratic},
};

pub type Wire = u32;
pub type Bits = Vec<Wire>;
pub const ZERO: Wire = 0;
pub const ONE: Wire = 1;

#[derive(Default)]
pub struct Wiring {
    pub blocks: Vec<Vec<Wire>>,
    pub linear: Vec<Linear>,
    pub quadratic: Vec<Quadratic>,
    pub equations: u32,
    pub coefficients: Vec<u128>,
    pub(super) coordinate: u32,
}

pub struct Builder {
    pub values: Vec<bool>,
    pub public: usize,
    pub wiring: Option<Wiring>,
}

pub fn constants(value: u64, width: usize) -> Bits {
    (0..width)
        .map(|i| u32::from(i < 64 && (value >> i) & 1 != 0))
        .collect()
}
pub fn const_bytes(bytes: &[u8]) -> Bits {
    bytes.iter().flat_map(|&b| constants(b.into(), 8)).collect()
}
pub fn widen(bits: &[Wire], width: usize) -> Bits {
    bits.iter()
        .copied()
        .chain(std::iter::repeat(ZERO))
        .take(width)
        .collect()
}
/// Reverse bytes while preserving the polynomial bit order inside each byte.
pub fn reverse_bytes(bits: &[Wire]) -> Bits {
    assert!(bits.len().is_multiple_of(8));
    bits.chunks_exact(8).rev().flatten().copied().collect()
}
pub fn be_integer(bits: &[Wire], offset: usize, width: usize) -> Bits {
    (offset..offset + width)
        .rev()
        .map(|i| bits[i / 8 * 8 + 7 - i % 8])
        .collect()
}

impl Builder {
    pub fn new(record: bool) -> Self {
        let wiring = record.then(|| Wiring {
            coefficients: (0..255)
                .scan(1u128, |v, _| {
                    let old = *v;
                    *v = ghash_mul(*v, 2);
                    Some(old)
                })
                .collect(),
            ..Default::default()
        });
        Self {
            values: vec![false, true],
            public: 2,
            wiring,
        }
    }
    pub fn input(&mut self, value: bool) -> Wire {
        let wire = u32::try_from(self.values.len()).expect("circuit input fits u32");
        self.values.push(value);
        wire
    }
    pub fn bytes(&mut self, bytes: &[u8]) -> Bits {
        bytes
            .iter()
            .flat_map(|&b| (0..8).map(move |i| b >> i & 1 != 0))
            .map(|b| self.input(b))
            .collect()
    }
    pub fn number(&self, bits: &[Wire]) -> u64 {
        assert!(bits.len() <= 64);
        bits.iter()
            .enumerate()
            .fold(0, |v, (i, w)| v | ((self.values[*w as usize] as u64) << i))
    }
    fn residual(&mut self, linear: &[Wire], quadratic: &[(Wire, Wire)]) {
        if let Some(w) = &mut self.wiring {
            if w.coordinate == 0 {
                w.equations += 1;
            }
            let g = w.equations - 1;
            let k = w.coordinate;
            w.linear.extend(linear.iter().map(|&l| Linear { g, l, k }));
            w.quadratic
                .extend(quadratic.iter().map(|&(l, r)| Quadratic { g, l, r, k }));
            w.coordinate = (w.coordinate + 1) % 128;
        }
    }
    pub fn equal(&mut self, a: &[Wire], b: &[Wire]) {
        assert_eq!(a.len(), b.len());
        for (&x, &y) in a.iter().zip(b) {
            self.residual(&[x, y], &[]);
        }
    }
    pub fn equal_if(&mut self, sel: Wire, a: &[Wire], b: &[Wire]) {
        assert_eq!(a.len(), b.len());
        for (&x, &y) in a.iter().zip(b) {
            self.residual(&[], &[(sel, x), (sel, y)]);
        }
    }
    pub fn xor(&mut self, a: Wire, b: Wire) -> Wire {
        let y = self.input(self.values[a as usize] ^ self.values[b as usize]);
        self.residual(&[y, a, b], &[]);
        y
    }
    pub fn and(&mut self, a: Wire, b: Wire) -> Wire {
        let y = self.input(self.values[a as usize] & self.values[b as usize]);
        self.residual(&[y], &[(a, b)]);
        y
    }
    pub fn not(&mut self, a: Wire) -> Wire {
        self.xor(a, ONE)
    }
    pub fn matches(&mut self, a: &[Wire], b: &[Wire]) -> Wire {
        assert_eq!(a.len(), b.len());
        a.iter().zip(b).fold(ONE, |acc, (&x, &y)| {
            let diff = self.xor(x, y);
            let same = self.not(diff);
            self.and(acc, same)
        })
    }
    pub fn mux(&mut self, sel: Wire, yes: &[Wire], no: &[Wire]) -> Bits {
        assert_eq!(yes.len(), no.len());
        yes.iter()
            .zip(no)
            .map(|(&a, &b)| {
                let y =
                    self.input(self.values[if self.values[sel as usize] { a } else { b } as usize]);
                self.residual(&[y, b], &[(sel, a), (sel, b)]);
                y
            })
            .collect()
    }
    pub fn add(&mut self, a: &[Wire], b: &[Wire], width: usize) -> Bits {
        let mut carry = ZERO;
        (0..width)
            .map(|i| {
                let x = a.get(i).copied().unwrap_or(ZERO);
                let y = b.get(i).copied().unwrap_or(ZERO);
                let parity = self.xor(x, y);
                let out = self.xor(parity, carry);
                let next = self.input(
                    (self.values[x as usize] && self.values[y as usize])
                        || (self.values[parity as usize] && self.values[carry as usize]),
                );
                self.residual(&[next], &[(x, y), (parity, carry)]);
                carry = next;
                out
            })
            .collect()
    }
    /// b + m_hat + sum(a_i * r_i) in the polynomial basis. x^(i+j)
    /// coefficients above degree 127 were reduced when the table was built.
    pub fn affine_line(&mut self, b: &[Wire], msg: &[Wire], a: &[Wire], r: &[Wire]) {
        if let Some(w) = &mut self.wiring {
            w.coordinate = 0;
            let g = w.equations;
            w.equations += 1;
            for (i, (&x, &y)) in b.iter().zip(msg).enumerate() {
                for l in [x, y] {
                    w.linear.push(Linear { g, l, k: i as u32 });
                }
            }
            for (aa, rr) in a.chunks_exact(128).zip(r.chunks_exact(128)) {
                for (i, &l) in aa.iter().enumerate() {
                    for (j, &r) in rr.iter().enumerate() {
                        w.quadratic.push(Quadratic {
                            g,
                            l,
                            r,
                            k: (i + j) as u32,
                        });
                    }
                }
            }
        }
    }
    /// Hash a byte string after a whole-block prefix whose state is known.
    /// State words are LSB first. Message and digest bytes retain SHA byte order.
    pub fn sha(&mut self, state: &[Wire], prefix: usize, msg: &[Wire], out_bytes: usize) -> Bits {
        assert_eq!(state.len(), 256);
        assert!(msg.len().is_multiple_of(8));
        let mut padded = msg.to_vec();
        padded.extend(const_bytes(&[0x80]));
        while padded.len() % 512 != 448 {
            padded.extend([ZERO; 8]);
        }
        padded.extend(const_bytes(
            &((prefix as u64) * 8 + msg.len() as u64).to_be_bytes(),
        ));
        let mut h = state.to_vec();
        for block in padded.chunks_exact(512) {
            let mut map: Bits = block.chunks_exact(32).flat_map(reverse_bytes).collect();
            let given = Given {
                input_block: std::array::from_fn(|i| self.number(&map[32 * i..32 * i + 32]) as u32),
                h0: std::array::from_fn(|i| self.number(&h[32 * i..32 * i + 32]) as u32),
            };
            map.extend_from_slice(&h);
            let trace = derived(&given);
            trace.for_each(|word| {
                for i in 0..32 {
                    map.push(self.input(word >> i & 1 != 0));
                }
            });
            h = map[map.len() - 256..].to_vec();
            if let Some(w) = &mut self.wiring {
                w.blocks.push(map);
            }
        }
        h.chunks_exact(32)
            .flat_map(reverse_bytes)
            .take(out_bytes * 8)
            .collect()
    }
}
pub fn state(words: [u32; 8]) -> Bits {
    words
        .iter()
        .flat_map(|&v| constants(u64::from(v), 32))
        .collect()
}
