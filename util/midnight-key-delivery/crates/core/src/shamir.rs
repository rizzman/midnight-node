//! Byte-wise Shamir secret sharing over GF(256).

use crate::gf256;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareScheme {
    pub threshold: u8,
    pub total: u8,
}

impl ShareScheme {
    pub fn validate(self) -> Result<(), ShamirError> {
        if self.threshold == 0 || self.total == 0 {
            return Err(ShamirError::InvalidScheme(
                "threshold and total must be > 0".into(),
            ));
        }
        if self.threshold > self.total {
            return Err(ShamirError::InvalidScheme(
                "threshold cannot exceed total".into(),
            ));
        }
        Ok(())
    }
}

/// Share x-coordinate in 1..=n (never 0 — x=0 is the secret).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ShareId(u8);

impl From<ShareId> for u8 {
    fn from(value: ShareId) -> Self {
        value.0
    }
}

impl ShareId {
    pub fn new(id: u8) -> Result<Self, ShamirError> {
        if id == 0 {
            return Err(ShamirError::InvalidShareId);
        }
        Ok(Self(id))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    pub id: ShareId,
    /// y values, one per secret byte
    pub data: Vec<u8>,
}

impl Share {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(1 + self.data.len());
        v.push(self.id.0);
        v.extend_from_slice(&self.data);
        v
    }

    pub fn from_bytes(id: ShareId, bytes: &[u8]) -> Result<Self, ShamirError> {
        if bytes.is_empty() {
            return Err(ShamirError::EmptyShare);
        }
        // wire format: [id][data...] — id already known from caller
        if bytes[0] != id.0 {
            return Err(ShamirError::ShareIdMismatch);
        }
        Ok(Self {
            id,
            data: bytes[1..].to_vec(),
        })
    }
}

#[derive(Debug, Error)]
pub enum ShamirError {
    #[error("invalid scheme: {0}")]
    InvalidScheme(String),
    #[error("invalid share id")]
    InvalidShareId,
    #[error("empty share")]
    EmptyShare,
    #[error("share id mismatch")]
    ShareIdMismatch,
    #[error("share length mismatch")]
    LengthMismatch,
    #[error("duplicate share id")]
    DuplicateId,
    #[error("need at least {0} shares")]
    NeedMore(u8),
}

pub fn split(secret: &[u8], scheme: ShareScheme) -> Result<Vec<Share>, ShamirError> {
    scheme.validate()?;
    let mut shares = Vec::with_capacity(scheme.total as usize);
    for i in 1..=scheme.total {
        shares.push(Share {
            id: ShareId::new(i)?,
            data: vec![0u8; secret.len()],
        });
    }

    let mut rng = rand::thread_rng();
    for (byte_idx, &secret_byte) in secret.iter().enumerate() {
        // coeffs[0] = secret_byte; random coeffs[1..t)
        let mut coeffs = vec![0u8; scheme.threshold as usize];
        coeffs[0] = secret_byte;
        rng.fill_bytes(&mut coeffs[1..]);

        for share in shares.iter_mut() {
            let x = share.id.0;
            let mut y = 0u8;
            let mut x_pow = 1u8;
            for &c in &coeffs {
                y = gf256::add(y, gf256::mul(c, x_pow));
                x_pow = gf256::mul(x_pow, x);
            }
            share.data[byte_idx] = y;
        }
    }
    Ok(shares)
}

pub fn reconstruct(shares: &[Share], scheme: ShareScheme) -> Result<Vec<u8>, ShamirError> {
    scheme.validate()?;
    if shares.len() < scheme.threshold as usize {
        return Err(ShamirError::NeedMore(scheme.threshold));
    }
    let shares = &shares[..scheme.threshold as usize];
    let len = shares[0].data.len();
    for s in shares.iter().skip(1) {
        if s.data.len() != len {
            return Err(ShamirError::LengthMismatch);
        }
    }
    let mut seen = std::collections::HashSet::new();
    for s in shares {
        if !seen.insert(s.id.0) {
            return Err(ShamirError::DuplicateId);
        }
    }

    let mut secret = vec![0u8; len];
    for byte_idx in 0..len {
        let mut acc = 0u8;
        for (i, si) in shares.iter().enumerate() {
            let xi = si.id.0;
            let yi = si.data[byte_idx];
            // Lagrange basis at 0: l_i(0) = Π_{j≠i} (0-xj)/(xi-xj) = Π xj / (xj+xi) in GF(256) (add=xor)
            let mut num = 1u8;
            let mut den = 1u8;
            for (j, sj) in shares.iter().enumerate() {
                if i == j {
                    continue;
                }
                let xj = sj.id.0;
                num = gf256::mul(num, xj);
                den = gf256::mul(den, gf256::add(xi, xj));
            }
            let li0 = gf256::div(num, den);
            acc = gf256::add(acc, gf256::mul(yi, li0));
        }
        secret[byte_idx] = acc;
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shamir_128_byte_key() {
        let secret: Vec<u8> = (0..128).map(|i| i as u8).collect();
        let scheme = ShareScheme {
            threshold: 2,
            total: 3,
        };
        let shares = split(&secret, scheme).unwrap();
        let out = reconstruct(&[shares[0].clone(), shares[2].clone()], scheme).unwrap();
        assert_eq!(out, secret);
    }
}
