//! XMSS with WOTS-TS. All 99 pooled chain steps (slots) have the same shape
//! irrespective of the hidden digits. Each nonempty chain has one contiguous run.
use crate::layout::{Builder, ONE, Wire, ZERO, const_bytes, constants, state, widen};
use blind_signatures_native::{
    commitment::TAG_BYTES,
    hashes::{
        DIGEST_LEN, MESSAGE_DIGEST_LEN, NUM_CHAIN_HASHES, TARGET_SUM, TWEAK_CHAIN, TWEAK_LEAF,
        TWEAK_MESSAGE, V,
    },
    ts_xmss::hashing::{TREE_MIDSTATE_BYTES, chain_hash, tw_midstate},
    xmss::XmssSignature,
};

pub fn relation(
    b: &mut Builder,
    seed: &[Wire],
    root: &[Wire],
    mid: &[Wire],
    mask: &[Wire],
    d: &[Wire],
    epoch: &[Wire],
    sig: &XmssSignature,
) {
    for (&e, &m) in epoch.iter().zip(mask) {
        let invalid = b.and(e, m);
        b.equal(&[invalid], &[ZERO]);
    }
    let nonce = b.bytes(&sig.randomness);
    let tw = state(tw_midstate());
    let msg = [seed, &const_bytes(&[TWEAK_MESSAGE]), epoch, &nonce, d].concat();
    let hash = b.sha(&tw, TAG_BYTES, &msg, MESSAGE_DIGEST_LEN);
    b.equal(&[hash[63], hash[127]], &[ZERO, ZERO]);
    let digits: Vec<_> = (0..V)
        .map(|i| {
            let p = 64 * (i / 21) + 3 * (i % 21);
            &hash[p..p + 3]
        })
        .collect();
    let mut sum = constants(0, 9);
    for digit in &digits {
        sum = b.add(&sum, digit, 9);
    }
    b.equal(&sum, &constants(TARGET_SUM as u64, 9));

    let tips: Vec<_> = sig.chain_tips.iter().map(|tip| b.bytes(tip)).collect();
    let mut slots = Vec::new();
    let mut ends = Vec::new();
    for (c, (&tip, digit)) in sig.chain_tips.iter().zip(&digits).enumerate() {
        let mut x = tip;
        for pos in b.number(digit) + 1..=7 {
            slots.push((c as u8, pos as u8, x));
            x = chain_hash(&sig.public_param, sig.epoch, &x, c as u8, pos as u8);
        }
        ends.push(b.bytes(&x));
    }
    // A dummy witness is used for setup. Its assignments need not satisfy the
    // relation, but the layout must always contain exactly the same 99 slots.
    slots.resize(NUM_CHAIN_HASHES, (0, 0, [0; DIGEST_LEN]));
    let mut chains = Vec::new();
    let mut positions = Vec::new();
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    for (c, p, x) in slots {
        let chain = b.bytes(&[c]);
        let pos = b.bytes(&[p]);
        let input = b.bytes(&x);
        let msg = [
            seed,
            &const_bytes(&[TWEAK_CHAIN]),
            epoch,
            &input,
            &chain,
            &pos,
        ]
        .concat();
        outputs.push(b.sha(&tw, TAG_BYTES, &msg, DIGEST_LEN));
        inputs.push(input);
        chains.push(chain);
        positions.push(pos);
    }
    let mut starts = vec![ONE];
    for j in 1..NUM_CHAIN_HASHES {
        let same = b.matches(&chains[j], &chains[j - 1]);
        starts.push(b.not(same));
        let next = b.add(&positions[j - 1], &[ONE], 8);
        b.equal_if(same, &next, &positions[j]);
        b.equal_if(same, &inputs[j], &outputs[j - 1]);
    }
    let mut lasts = starts[1..].to_vec();
    lasts.push(ONE);
    for j in 0..NUM_CHAIN_HASHES {
        b.equal_if(lasts[j], &positions[j], &constants(7, 8));
    }
    let mut used: Vec<Vec<Wire>> = vec![Vec::new(); NUM_CHAIN_HASHES];
    for c in 0..V {
        let saturated = b.matches(digits[c], &[ONE; 3]);
        b.equal_if(saturated, &tips[c], &ends[c]);
        let first_pos = b.add(digits[c], &[ONE], 8);
        let mut parity = ZERO;
        for j in 0..NUM_CHAIN_HASHES {
            let selected = b.matches(&chains[j], &constants(c as u64, 8));
            used[j].push(selected);
            let first = b.and(starts[j], selected);
            let last = b.and(lasts[j], selected);
            parity = b.xor(parity, first);
            b.equal_if(first, &inputs[j], &tips[c]);
            b.equal_if(first, &positions[j], &first_pos);
            b.equal_if(last, &outputs[j], &ends[c]);
        }
        // Each unsaturated chain needs an odd number of complete runs. Each
        // run costs (7 − digit) slots. Their minima already use all 99 slots.
        let active = b.not(saturated);
        b.equal(&[parity], &[active]);
    }
    for choices in used {
        let valid = choices.into_iter().fold(ZERO, |acc, sel| b.xor(acc, sel));
        b.equal(&[valid], &[ONE]);
    }
    let msg = [seed, &const_bytes(&[TWEAK_LEAF]), epoch, &ends.concat()].concat();
    let mut node = b.sha(&tw, TAG_BYTES, &msg, DIGEST_LEN);
    for (level, sib) in sig.merkle_path.iter().enumerate() {
        let sibling = b.bytes(sib);
        let left = b.mux(epoch[level], &sibling, &node);
        let right = b.mux(epoch[level], &node, &sibling);
        let index = widen(&epoch[level + 1..], 32);
        let tail = [const_bytes(&[level as u8]), index, left, right].concat();
        node = b.sha(mid, TREE_MIDSTATE_BYTES, &tail, DIGEST_LEN);
    }
    b.equal(&node, root);
}
