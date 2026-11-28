//! The SLH cache stores five bounded LFC3 circuits. They share the entire
//! source-input vector. Joining concatenates their gates at every other
//! layer, producing a single standalone circuit and a single proof.
use crate::{
    Scheme,
    compile::{self, Field, Relation},
    layout::Wiring,
};
use anyhow::{Result, anyhow, ensure};
use longfellow_zk::{
    compile::compiler::segment_circuit_v2,
    core::proto::v2::{
        CircuitReader, CircuitWriter, Constant, Layer, Linear, Quadratic, RawCircuitBuilder,
        Stream, limits,
    },
};

const MAGIC: &[u8; 4] = b"HBC2";
const BLOCKS_PER_PART: usize = 96;

fn join(parts: &[Relation]) -> Result<Relation> {
    let first = &parts[0].raw;
    let depth = first.layers.len();
    let mut constants = Vec::new();
    let mut keys = Vec::new();
    for c in parts {
        ensure!(
            c.raw.layers.len() == depth
                && c.raw.npublic_input == first.npublic_input
                && c.raw.ninput == first.ninput,
            "incompatible circuit parts"
        );
        keys.push(
            c.raw
                .constants
                .iter()
                .map(|v| {
                    if let Some(k) = constants.iter().position(|x| x == v) {
                        k as u32
                    } else {
                        constants.push(*v);
                        (constants.len() - 1) as u32
                    }
                })
                .collect::<Vec<_>>(),
        );
    }
    let mut layers = Vec::new();
    let mut total_outputs = 0;
    for i in 0..depth {
        let mut source = 0;
        let mut dest = 0;
        let mut q = Vec::new();
        let mut l = Vec::new();
        let mut k = Vec::new();
        for (c, keys) in parts.iter().zip(&keys) {
            let layer = &c.raw.layers[i];
            layer.linear.for_each(|t| {
                l.push(Linear {
                    g: t.g + dest,
                    l: t.l + source,
                    k: keys[t.k as usize],
                })
            });
            layer.quadratic.for_each(|t| {
                q.push(Quadratic {
                    g: t.g + dest,
                    l: t.l + source,
                    r: t.r + source,
                    k: keys[t.k as usize],
                })
            });
            layer.constant.for_each(|t| {
                k.push(Constant {
                    g: t.g + dest,
                    k: keys[t.k as usize],
                })
            });
            dest += if i == 0 {
                c.raw.noutput
            } else {
                c.raw.layers[i - 1].nw
            } as u32;
            if i + 1 < depth {
                source += layer.nw as u32;
            }
        }
        if i == 0 {
            total_outputs = dest as usize;
        }
        let width = if i + 1 == depth {
            first.ninput
        } else {
            source as usize
        };
        layers.push(Layer::new(
            width,
            Stream::<Quadratic>::from_terms(q),
            Stream::<Linear>::from_terms(l),
            Stream::<Constant>::from_terms(k),
        ));
    }
    Ok(segment_circuit_v2(
        &Field::new(),
        RawCircuitBuilder {
            ninput: first.ninput,
            npublic_input: first.npublic_input,
            noutput: total_outputs,
            logv: total_outputs.next_power_of_two().ilog2() as usize,
            constants,
            layers,
        }
        .build(),
    ))
}

pub(super) fn compile(
    scheme: Scheme,
    mut wiring: Wiring,
    ninput: usize,
    npublic: usize,
) -> Result<(Relation, Vec<u8>)> {
    let f = Field::new();
    let writer = CircuitWriter::new(&f);
    if scheme == Scheme::Xmss {
        let c = compile::instantiate(wiring, ninput, npublic);
        let bytes = writer.to_bytes(&c);
        return Ok((c, bytes));
    }
    let mut bytes = MAGIC.to_vec();
    let blocks = std::mem::take(&mut wiring.blocks);
    let mut parts = Vec::new();
    for chunk in blocks.chunks(BLOCKS_PER_PART) {
        // Only the first part owns the application equations. All parts use
        // the same input indices, including cross-part SHA chaining values.
        let fragment = Wiring {
            blocks: chunk.to_vec(),
            equations: std::mem::take(&mut wiring.equations),
            linear: std::mem::take(&mut wiring.linear),
            quadratic: std::mem::take(&mut wiring.quadratic),
            coefficients: wiring.coefficients.clone(),
            ..Default::default()
        };
        let c = compile::instantiate(fragment, ninput, npublic);
        let part = writer.to_bytes(&c);
        bytes.extend_from_slice(&u32::try_from(part.len())?.to_le_bytes());
        bytes.extend(part);
        parts.push(c);
    }
    Ok((join(&parts)?, bytes))
}
pub(super) fn decode(scheme: Scheme, bytes: &[u8], trusted: [u8; 32]) -> Result<Relation> {
    ensure!(
        bytes.len() <= limits::MAX_ARCHIVE_BYTES,
        "oversized circuit file"
    );
    let f = Field::new();
    let reader = CircuitReader::new(&f);
    let read = |bytes: &[u8]| -> Result<Relation> {
        let (c, tail) = reader.from_bytes(bytes).map_err(|e| anyhow!(e))?;
        ensure!(tail.is_empty(), "trailing circuit data");
        Ok(c)
    };
    let c = if scheme == Scheme::Xmss {
        read(bytes)?
    } else {
        let mut remaining = bytes
            .strip_prefix(MAGIC)
            .ok_or_else(|| anyhow!("invalid circuit archive"))?;
        let mut parts = Vec::new();
        while !remaining.is_empty() {
            ensure!(parts.len() < 5, "too many SLH circuit parts");
            let (len, body) = remaining
                .split_at_checked(4)
                .ok_or_else(|| anyhow!("missing circuit length"))?;
            let (data, rest) = body
                .split_at_checked(u32::from_le_bytes(len.try_into()?) as usize)
                .ok_or_else(|| anyhow!("short circuit record"))?;
            parts.push(read(data)?);
            remaining = rest;
        }
        ensure!(parts.len() == 5, "incomplete SLH circuit archive");
        join(&parts)?
    };
    ensure!(c.id == trusted, "unexpected circuit identity");
    Ok(c)
}
