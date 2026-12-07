//! Crypto primitives: key type, KDF, AEAD sealing, recovery key.

use crate::error::{Result, VpError};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const KEK_INFO: &[u8] = b"vaultpass/v1/kek";
const RECOVERY_INFO: &[u8] = b"vaultpass/v1/recovery";

const MIN_M_KIB: u32 = 65536;
const MIN_T: u32 = 3;
const MAX_M_KIB: u32 = 1_048_576;
const MAX_T: u32 = 64;
const MAX_P: u32 = 16;

fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| VpError::Rng)
}

/// A 256-bit secret key, zeroized on drop, with redacted `Debug`.
pub struct Key32(Zeroizing<[u8; 32]>);

impl Key32 {
    pub fn random() -> Result<Key32> {
        let mut k = Zeroizing::new([0u8; 32]);
        fill_random(&mut *k)?;
        Ok(Key32(k))
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Key32 {
        Key32(Zeroizing::new(*bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for Key32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key32(<redacted>)")
    }
}

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        KdfParams {
            m_kib: 65536,
            t: 3,
            p: 1,
        }
    }
}

impl KdfParams {
    /// Rejects parameters below the security floor (`WeakKdfParams`) or above
    /// the sanity ceiling (`Corrupt`; headers come from untrusted files).
    pub fn validate(&self) -> Result<()> {
        if self.m_kib > MAX_M_KIB || self.t > MAX_T || self.p > MAX_P {
            return Err(VpError::Corrupt);
        }
        if self.m_kib < MIN_M_KIB || self.t < MIN_T || self.p < 1 {
            return Err(VpError::WeakKdfParams);
        }
        Ok(())
    }
}

fn hkdf_key(ikm: &[u8], info: &[u8]) -> Result<Key32> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *out).map_err(|_| VpError::Corrupt)?;
    Ok(Key32(out))
}

/// Derives the key-encryption key from a master password.
pub fn derive_kek(password: &str, salt: &[u8; 16], params: &KdfParams) -> Result<Key32> {
    params.validate()?;
    let normalized: Zeroizing<String> = Zeroizing::new(password.nfc().collect());
    let argon_params = Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|_| VpError::WeakKdfParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut raw = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(normalized.as_bytes(), salt, &mut *raw)
        .map_err(|_| VpError::WeakKdfParams)?;
    hkdf_key(&*raw, KEK_INFO)
}

/// Encrypts: returns `nonce(24) || ciphertext || tag`.
pub fn seal(key: &Key32, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    seal_with_nonce(key, plaintext, aad, nonce)
}

/// Like [`seal`] with a caller-chosen nonce. Reusing a nonce under one key breaks
/// the cipher; only the format module (test vectors) calls this.
pub(crate) fn seal_with_nonce(
    key: &Key32,
    plaintext: &[u8],
    aad: &[u8],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VpError::Corrupt)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts the output of [`seal`]. Any failure is `Corrupt`.
pub fn open(key: &Key32, sealed: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(VpError::Corrupt);
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| VpError::Corrupt)?;
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| VpError::Corrupt)
}

/// 256-bit recovery key, displayed as Crockford base32 in dash-separated groups of 4.
pub struct RecoveryKey(Zeroizing<String>);

fn crockford() -> Result<data_encoding::Encoding> {
    let mut spec = data_encoding::Specification::new();
    spec.symbols.push_str("0123456789ABCDEFGHJKMNPQRSTVWXYZ");
    spec.translate.from.push_str("abcdefghjkmnpqrstvwxyzOoIiLl");
    spec.translate.to.push_str("ABCDEFGHJKMNPQRSTVWXYZ001111");
    spec.encoding().map_err(|_| VpError::Corrupt)
}

fn group(enc: &str) -> Zeroizing<String> {
    let mut s = String::with_capacity(enc.len() + enc.len() / 4);
    for (i, c) in enc.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            s.push('-');
        }
        s.push(c);
    }
    Zeroizing::new(s)
}

impl RecoveryKey {
    pub fn generate() -> Result<RecoveryKey> {
        let mut raw = Zeroizing::new([0u8; 32]);
        fill_random(&mut *raw)?;
        let enc = Zeroizing::new(crockford()?.encode(&*raw));
        Ok(RecoveryKey(group(&enc)))
    }

    /// Parses user input; case-insensitive, ignores spaces and dashes.
    pub fn parse(input: &str) -> Result<RecoveryKey> {
        let cleaned: Zeroizing<String> = Zeroizing::new(
            input
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .collect(),
        );
        let raw = Zeroizing::new(
            crockford()?
                .decode(cleaned.as_bytes())
                .map_err(|_| VpError::Corrupt)?,
        );
        if raw.len() != 32 {
            return Err(VpError::Corrupt);
        }
        let canonical = Zeroizing::new(crockford()?.encode(&raw));
        Ok(RecoveryKey(group(&canonical)))
    }

    /// The display string the user should write down.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn to_kek(&self) -> Result<Key32> {
        let cleaned: Zeroizing<String> = Zeroizing::new(self.0.replace('-', ""));
        let raw = Zeroizing::new(
            crockford()?
                .decode(cleaned.as_bytes())
                .map_err(|_| VpError::Corrupt)?,
        );
        hkdf_key(&raw, RECOVERY_INFO)
    }
}

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryKey(<redacted>)")
    }
}
