//! Instantiate one compiler-generated SHA-256 gadget per scheduled compression.
//! All copies see the SAME packed source witness. Only the deepest layer uses
//! the statement's lookup table. Interior layers and assertion outputs are disjoint.
use super::layout::Wiring;
use longfellow_zk::{
    circuits::{
        bitvec::{BitvecIO, BitvecLogic},
        sha256::{Derived, Given, Sha256},
    },
    compile::{
        algebra::gf2_128::Gf2_128Field as CompileField,
        compiler::{compile_v2, segment_circuit_v2},
        logic::K_FIRST_WIRE_POSITION,
    },
    core::proto::v2::{
        Circuit, CircuitReader, CircuitWriter, Constant, Layer, Linear, Quadratic,
        RawCircuitBuilder, Stream,
    },
    runtime::algebra::gf2_128::Gf2_128Field,
};
use std::sync::OnceLock;
pub type Field = Gf2_128Field;
pub type Relation = Circuit<Field>;

fn block_template() -> &'static Relation {
    static TEMPLATE: OnceLock<Relation> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        let f = CompileField::new();
        let (raw, _, _) = compile_v2(&f, |l| {
            let bv = BitvecLogic::new(&l);
            let io = BitvecIO::new(&bv);
            let mut pos = K_FIRST_WIRE_POSITION;
            let given = Given::from_fn(|| io.next(&mut pos));
            let trace = Derived::from_fn(|| io.next(&mut pos));
            (
                Sha256::new(&l).assert_transform_block(&given, &trace),
                K_FIRST_WIRE_POSITION,
            )
        });
        let bytes = CircuitWriter::new(&f).to_bytes(&segment_circuit_v2(&f, raw));
        let (c, rest) = CircuitReader::new(&Field::new())
            .from_bytes(&bytes)
            .expect("compiler-generated SHA template");
        assert!(rest.is_empty());
        c
    })
}
pub fn instantiate(w: Wiring, ninput: usize, npublic: usize) -> Relation {
    let f = Field::new();
    let t = block_template();
    let count = w.blocks.len();
    let last = t.raw.layers.len() - 1;
    let mut coefficients = t.raw.constants.clone();
    let mut index = |value| {
        if let Some(i) = coefficients.iter().position(|x| *x == value) {
            i as u32
        } else {
            coefficients.push(value);
            (coefficients.len() - 1) as u32
        }
    };
    let zero = index(0u128.into());
    let keys: Vec<_> = w.coefficients.iter().map(|v| index((*v).into())).collect();
    let mut layers = Vec::new();
    for (i, src) in t.raw.layers.iter().enumerate() {
        let out = if i == 0 {
            t.raw.noutput
        } else {
            t.raw.layers[i - 1].nw
        };
        let mut quad = Vec::new();
        let mut lin = Vec::new();
        let mut konst = Vec::new();
        for (copy, map) in w.blocks.iter().enumerate() {
            let output = |g: u32| g + (copy * out) as u32;
            let source = |l: u32| {
                if i == last {
                    map[l as usize]
                } else {
                    l + (copy * src.nw) as u32
                }
            };
            src.quadratic.for_each(|t| {
                quad.push(Quadratic {
                    g: output(t.g),
                    l: source(t.l),
                    r: source(t.r),
                    k: t.k,
                })
            });
            src.linear.for_each(|t| {
                lin.push(Linear {
                    g: output(t.g),
                    l: source(t.l),
                    k: t.k,
                })
            });
            src.constant.for_each(|t| {
                konst.push(Constant {
                    g: output(t.g),
                    k: t.k,
                })
            });
        }
        if i == last {
            let offset = (out * count) as u32;
            lin.extend(w.linear.iter().map(|t| Linear {
                g: offset + t.g,
                k: keys[t.k as usize],
                ..*t
            }));
            quad.extend(w.quadratic.iter().map(|t| Quadratic {
                g: offset + t.g,
                k: keys[t.k as usize],
                ..*t
            }));
        }
        // Zero-coefficient linear terms assert that the input wire is zero.
        if i + 1 == last {
            let offset = (src.nw * count) as u32;
            lin.extend((0..w.equations).map(|j| Linear {
                g: 0,
                l: offset + j,
                k: zero,
            }));
        }
        let nw = if i == last {
            ninput
        } else if i + 1 == last {
            count * src.nw + w.equations as usize
        } else {
            count * src.nw
        };
        layers.push(Layer::new(
            nw,
            Stream::<Quadratic>::from_terms(quad),
            Stream::<Linear>::from_terms(lin),
            Stream::<Constant>::from_terms(konst),
        ));
    }
    let raw = RawCircuitBuilder {
        ninput,
        npublic_input: npublic,
        noutput: t.raw.noutput * count,
        logv: (t.raw.noutput * count).next_power_of_two().ilog2() as usize,
        constants: coefficients,
        layers,
    }
    .build();
    segment_circuit_v2(&f, raw)
}
