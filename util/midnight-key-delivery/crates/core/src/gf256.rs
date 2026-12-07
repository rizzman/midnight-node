//! GF(256) arithmetic with Rijndael (AES) polynomial 0x11b.

#[inline]
pub fn add(a: u8, b: u8) -> u8 {
    a ^ b
}

#[inline]
pub fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

pub fn div(a: u8, b: u8) -> u8 {
    assert!(b != 0, "div by zero in GF(256)");
    mul(a, inv(b))
}

pub fn inv(a: u8) -> u8 {
    assert!(a != 0, "inv of zero");
    // a^(254) in GF(256)
    let mut r = a;
    for _ in 0..6 {
        r = mul(r, r);
        r = mul(r, a);
    }
    mul(r, r) // a^254
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mul_div_inv() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1);
            for b in 1..=255u8 {
                assert_eq!(div(mul(a, b), b), a);
            }
        }
    }
}
