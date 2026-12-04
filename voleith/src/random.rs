//! Bytes from the operating system.

/// Fills `out` from the OS random source.
pub fn random_bytes(out: &mut [u8]) {
    getrandom::fill(out).expect("OS random source failed");
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    random_bytes(&mut b);
    b
}
