//! Columns to rows: bit `c` of row `r` is bit `r` of column `c`.

use super::LAMBDA;

/// Transpose a 128x128 bit matrix in place (`a[i]` bit `j` becomes `a[j]`
/// bit `i`) by swapping off-diagonal blocks of halving size.
#[inline]
pub fn transpose128(a: &mut [u128; 128]) {
    const MASKS: [(usize, u128); 7] = [
        (64, 0x0000_0000_0000_0000_ffff_ffff_ffff_ffff),
        (32, 0x0000_0000_ffff_ffff_0000_0000_ffff_ffff),
        (16, 0x0000_ffff_0000_ffff_0000_ffff_0000_ffff),
        (8, 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ff),
        (4, 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f),
        (2, 0x3333_3333_3333_3333_3333_3333_3333_3333),
        (1, 0x5555_5555_5555_5555_5555_5555_5555_5555),
    ];
    for (w, m) in MASKS {
        for i in 0..128 {
            if i & w == 0 {
                let t = ((a[i] >> w) ^ a[i + w]) & m;
                a[i + w] ^= t;
                a[i] ^= t << w;
            }
        }
    }
}

/// The first `rows` rows of `LAMBDA` columns of `nb` blocks each.
pub fn rows(cols: &[u128], nb: usize, rows: usize) -> Vec<u128> {
    assert!(rows <= nb * 128 && cols.len() == LAMBDA * nb);
    let mut out = vec![0u128; rows.div_ceil(128) * 128];
    let mut tile = [0u128; 128];
    for (j, dst) in out.chunks_exact_mut(128).enumerate() {
        for (c, t) in tile.iter_mut().enumerate() {
            *t = cols[c * nb + j];
        }
        transpose128(&mut tile);
        dst.copy_from_slice(&tile);
    }
    out.truncate(rows);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngExt;

    #[test]
    fn matches_naive() {
        let mut rng = rand::rng();
        let nb = 3;
        let cols: Vec<u128> = (0..LAMBDA * nb).map(|_| rng.random()).collect();
        let r = rows(&cols, nb, 300);
        for (row, &x) in r.iter().enumerate() {
            for c in 0..LAMBDA {
                let want = (cols[c * nb + row / 128] >> (row % 128)) & 1;
                assert_eq!((x >> c) & 1, want);
            }
        }
    }
}
