//! Core types, GF(256) Shamir shares, and envelope helpers.
//!
//! Relays see only opaque ciphertext. Plaintext keys must be wiped after use.

#![forbid(unsafe_code)]

mod gf256;
mod shamir;

pub use shamir::{reconstruct, split, Share, ShareId, ShareScheme};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroize;

/// Default platform share scheme: 2-of-3.
pub const DEFAULT_SHARE_SCHEME: ShareScheme = ShareScheme { threshold: 2, total: 3 };

/// Opaque blob stored on a relay (recipient-encrypted share bytes).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedBlob {
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
}

/// On-chain locator payload (small; never carries full layer key on primary path).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocatorEnvelopeV1 {
    pub keyset_id: Uuid,
    pub layer: u8,
    pub share_scheme: ShareScheme,
    /// Relay fetch hints / single-use tokens (already recipient-oriented at higher layers).
    pub relay_hints: Vec<RelayHint>,
    pub mac: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayHint {
    pub relay_base_url: String,
    pub blob_id: Uuid,
    pub share_index: ShareId,
    pub single_use_token: String,
}

/// Full key envelope — stays off-chain on primary path (or optional Compact fallback).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyEnvelopeV1 {
    pub keyset_id: Uuid,
    pub layer: u8,
    pub alg: u8,
    pub key_bytes: Vec<u8>,
}

impl Drop for KeyEnvelopeV1 {
    fn drop(&mut self) {
        self.key_bytes.zeroize();
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LayerPublishPlan {
    pub keyset_id: Uuid,
    pub layer: u8,
    pub share_scheme: ShareScheme,
    pub blobs: Vec<(ShareId, EncryptedBlob)>,
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("aead failure")]
    Aead,
    #[error("share scheme error: {0}")]
    Share(String),
    #[error("insufficient shares: need {need}, got {got}")]
    InsufficientShares { need: u8, got: usize },
}

/// Encrypt `plaintext` to a symmetric key derived from `recipient_key_material`.
/// Scaffold uses ChaCha20-Poly1305; production will bind to Midnight recipient encryption.
pub fn encrypt_for_recipient(
    recipient_key_material: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedBlob, CryptoError> {
    let key = derive_aead_key(recipient_key_material);
    let cipher = ChaCha20Poly1305::new((&key).into());
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)?;
    Ok(EncryptedBlob {
        ciphertext,
        nonce: nonce_bytes,
    })
}

pub fn decrypt_for_recipient(
    recipient_key_material: &[u8],
    blob: &EncryptedBlob,
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let key = derive_aead_key(recipient_key_material);
    let cipher = ChaCha20Poly1305::new((&key).into());
    let nonce = Nonce::from_slice(&blob.nonce);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &blob.ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)
}

fn derive_aead_key(material: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"midnight-key-delivery/aead/v1");
    hasher.update(material);
    let out = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    key
}

/// Split a layer key into recipient-encrypted share blobs (encrypt-before-upload).
pub fn prepare_layer_shares(
    keyset_id: Uuid,
    layer: u8,
    key_bytes: &[u8],
    recipient_key_material: &[u8],
    scheme: ShareScheme,
) -> Result<LayerPublishPlan, CryptoError> {
    let shares = split(key_bytes, scheme).map_err(|e| CryptoError::Share(e.to_string()))?;
    let aad = aad_for_layer(keyset_id, layer);
    let mut blobs = Vec::with_capacity(shares.len());
    for share in shares {
        let plain = share.to_bytes();
        let blob = encrypt_for_recipient(recipient_key_material, &plain, &aad)?;
        blobs.push((share.id, blob));
    }
    Ok(LayerPublishPlan {
        keyset_id,
        layer,
        share_scheme: scheme,
        blobs,
    })
}

pub fn reconstruct_layer_key(
    keyset_id: Uuid,
    layer: u8,
    recipient_key_material: &[u8],
    encrypted_shares: &[(ShareId, EncryptedBlob)],
    scheme: ShareScheme,
) -> Result<Vec<u8>, CryptoError> {
    let aad = aad_for_layer(keyset_id, layer);
    let mut shares = Vec::new();
    for (id, blob) in encrypted_shares {
        let bytes = decrypt_for_recipient(recipient_key_material, blob, &aad)?;
        let share = Share::from_bytes(*id, &bytes).map_err(|e| CryptoError::Share(e.to_string()))?;
        shares.push(share);
    }
    if shares.len() < scheme.threshold as usize {
        return Err(CryptoError::InsufficientShares {
            need: scheme.threshold,
            got: shares.len(),
        });
    }
    reconstruct(&shares, scheme).map_err(|e| CryptoError::Share(e.to_string()))
}

pub fn aad_for_layer(keyset_id: Uuid, layer: u8) -> Vec<u8> {
    let mut v = Vec::with_capacity(17);
    v.extend_from_slice(keyset_id.as_bytes());
    v.push(layer);
    v
}

pub fn locator_mac(locator: &LocatorEnvelopeV1, recipient_key_material: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"midnight-key-delivery/locator-mac/v1");
    hasher.update(recipient_key_material);
    hasher.update(locator.keyset_id.as_bytes());
    hasher.update([locator.layer]);
    hasher.update([locator.share_scheme.threshold, locator.share_scheme.total]);
    for h in &locator.relay_hints {
        hasher.update(h.blob_id.as_bytes());
        hasher.update([u8::from(h.share_index)]);
        hasher.update(h.single_use_token.as_bytes());
        hasher.update(h.relay_base_url.as_bytes());
    }
    let out = hasher.finalize();
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&out);
    mac
}

/// Best-effort wipe helper for plaintext buffers after use.
pub fn wipe_bytes(buf: &mut [u8]) {
    buf.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_2_of_3() {
        let keyset = Uuid::new_v4();
        let key = b"threefish-1024-key-material-32b!!"; // 32B demo; real keys up to 128B+
        let recipient = b"recipient-secret-material";
        let plan = prepare_layer_shares(keyset, 0, key, recipient, DEFAULT_SHARE_SCHEME).unwrap();
        assert_eq!(plan.blobs.len(), 3);

        // Drop share index 2 — still reconstruct with 0 and 1.
        let subset: Vec<_> = plan
            .blobs
            .iter()
            .filter(|(id, _)| u8::from(*id) != 2)
            .cloned()
            .collect();
        let out = reconstruct_layer_key(keyset, 0, recipient, &subset, DEFAULT_SHARE_SCHEME).unwrap();
        assert_eq!(out, key);
    }

    #[test]
    fn one_share_insufficient() {
        let keyset = Uuid::new_v4();
        let plan =
            prepare_layer_shares(keyset, 1, b"hello-key", b"rk", DEFAULT_SHARE_SCHEME).unwrap();
        let one = vec![plan.blobs[0].clone()];
        let err = reconstruct_layer_key(keyset, 1, b"rk", &one, DEFAULT_SHARE_SCHEME).unwrap_err();
        assert!(matches!(err, CryptoError::InsufficientShares { .. }));
    }
}
