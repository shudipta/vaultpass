//! Versioned vault file format.
//!
//! `b"VPV1" | u16 BE version (=1) | u32 BE header_len | CBOR(Header) | seal(VK, CBOR(Vault))`
//! where the body's AEAD associated data is every preceding byte.

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{self, derive_kek, KdfParams, Key32, RecoveryKey};
use crate::error::{Result, VpError};
use crate::model::Vault;

const MAGIC: &[u8; 4] = b"VPV1";
const FORMAT_VERSION: u16 = 1;
const PREFIX_LEN: usize = 4 + 2 + 4;
const MAX_HEADER_LEN: usize = 4096;
const WRAP_INFO: &[u8] = b"vaultpass/v1/vk";
/// nonce(24) + key(32) + tag(16)
const WRAPPED_LEN: usize = 72;

/// Cleartext file header; authenticated as AAD of the body and of each wrapped key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub kdf: KdfParams,
    #[serde(with = "bytes16")]
    pub salt: [u8; 16],
    pub vault_id: Uuid,
    pub key_id: u32,
    #[serde(with = "bytes_vec")]
    pub wrapped_vk_pw: Vec<u8>,
    #[serde(with = "bytes_vec")]
    pub wrapped_vk_recovery: Vec<u8>,
}

struct BytesVisitor;

impl<'de> Visitor<'de> for BytesVisitor {
    type Value = Vec<u8>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a byte string")
    }
    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> std::result::Result<Vec<u8>, E> {
        Ok(v.to_vec())
    }
    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> std::result::Result<Vec<u8>, E> {
        Ok(v)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Vec<u8>, A::Error> {
        let mut out = Vec::new();
        while let Some(b) = seq.next_element::<u8>()? {
            if out.len() >= MAX_HEADER_LEN {
                return Err(de::Error::custom("too long"));
            }
            out.push(b);
        }
        Ok(out)
    }
}

/// Serialize byte strings as CBOR bytes, not arrays of integers.
mod bytes_vec {
    use super::*;
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
        d.deserialize_bytes(BytesVisitor)
    }
}

mod bytes16 {
    use super::*;
    pub fn serialize<S: Serializer>(v: &[u8; 16], s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<[u8; 16], D::Error> {
        let v = d.deserialize_bytes(BytesVisitor)?;
        v.try_into()
            .map_err(|_| de::Error::custom("salt must be 16 bytes"))
    }
}

fn wrap_aad(vault_id: &Uuid, key_id: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(WRAP_INFO.len() + 16 + 4);
    aad.extend_from_slice(WRAP_INFO);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(&key_id.to_be_bytes());
    aad
}

impl Header {
    /// Builds a header wrapping `vk` under the password KEK and the recovery KEK.
    pub fn create(
        password: &str,
        kdf: KdfParams,
        salt: [u8; 16],
        vault_id: Uuid,
        key_id: u32,
        vk: &Key32,
        recovery: &RecoveryKey,
    ) -> Result<Header> {
        let aad = wrap_aad(&vault_id, key_id);
        let kek = derive_kek(password, &salt, &kdf)?;
        let wrapped_vk_pw = crypto::seal(&kek, vk.as_bytes(), &aad)?;
        let wrapped_vk_recovery = crypto::seal(&recovery.to_kek()?, vk.as_bytes(), &aad)?;
        Ok(Header {
            kdf,
            salt,
            vault_id,
            key_id,
            wrapped_vk_pw,
            wrapped_vk_recovery,
        })
    }
}

fn header_bytes(header: &Header) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(header, &mut out).map_err(|_| VpError::Corrupt)?;
    if out.len() > MAX_HEADER_LEN {
        return Err(VpError::Corrupt);
    }
    Ok(out)
}

fn prefix_and_header(header: &Header) -> Result<Vec<u8>> {
    let hb = header_bytes(header)?;
    let mut out = Vec::with_capacity(PREFIX_LEN + hb.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    out.extend_from_slice(&(hb.len() as u32).to_be_bytes());
    out.extend_from_slice(&hb);
    Ok(out)
}

fn vault_bytes(vault: &Vault) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    ciborium::into_writer(vault, &mut *out).map_err(|_| VpError::Corrupt)?;
    Ok(out)
}

/// Serializes and encrypts a vault.
pub fn encode(header: &Header, vk: &Key32, vault: &Vault) -> Result<Vec<u8>> {
    let mut out = prefix_and_header(header)?;
    let body = crypto::seal(vk, &vault_bytes(vault)?, &out)?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Like [`encode`] with a fixed body nonce, to produce reproducible test vectors.
#[cfg(feature = "test-vectors")]
#[doc(hidden)]
pub fn encode_deterministic(
    header: &Header,
    vk: &Key32,
    vault: &Vault,
    nonce: [u8; 24],
) -> Result<Vec<u8>> {
    let mut out = prefix_and_header(header)?;
    let body = crypto::seal_with_nonce(vk, &vault_bytes(vault)?, &out, nonce)?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Parses and validates the header region; returns the header and the body offset.
fn parse(bytes: &[u8]) -> Result<(Header, usize)> {
    if bytes.len() < PREFIX_LEN || &bytes[..4] != MAGIC {
        return Err(VpError::Corrupt);
    }
    let version = u16::from_be_bytes([bytes[4], bytes[5]]);
    if version != FORMAT_VERSION {
        return Err(VpError::UnsupportedVersion(version));
    }
    let len = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    if len > MAX_HEADER_LEN || len > bytes.len() - PREFIX_LEN {
        return Err(VpError::Corrupt);
    }
    let end = PREFIX_LEN + len;
    let mut region = &bytes[PREFIX_LEN..end];
    let header: Header = ciborium::from_reader(&mut region).map_err(|_| VpError::Corrupt)?;
    if !region.is_empty() {
        return Err(VpError::Corrupt);
    }
    header.kdf.validate()?;
    if header.wrapped_vk_pw.len() != WRAPPED_LEN || header.wrapped_vk_recovery.len() != WRAPPED_LEN
    {
        return Err(VpError::Corrupt);
    }
    Ok((header, end))
}

/// Reads the header without any key. Rejects weak or absurd KDF parameters.
pub fn read_header(bytes: &[u8]) -> Result<Header> {
    parse(bytes).map(|(h, _)| h)
}

fn unwrap_vk(kek: &Key32, h: &Header, wrapped: &[u8]) -> Result<Key32> {
    let plain = crypto::open(kek, wrapped, &wrap_aad(&h.vault_id, h.key_id))
        .map_err(|_| VpError::WrongPassword)?;
    let arr: [u8; 32] = plain.as_slice().try_into().map_err(|_| VpError::Corrupt)?;
    let key = Key32::from_bytes(&arr);
    let mut arr = arr;
    zeroize::Zeroize::zeroize(&mut arr);
    Ok(key)
}

pub fn unwrap_vk_password(h: &Header, password: &str) -> Result<Key32> {
    let kek = derive_kek(password, &h.salt, &h.kdf)?;
    unwrap_vk(&kek, h, &h.wrapped_vk_pw)
}

pub fn unwrap_vk_recovery(h: &Header, rk: &RecoveryKey) -> Result<Key32> {
    unwrap_vk(&rk.to_kek()?, h, &h.wrapped_vk_recovery)
}

/// Decrypts and decodes the vault body. Any failure is `Corrupt`
/// (or `UnsupportedVersion` for an unknown format version).
pub fn decode_body(bytes: &[u8], vk: &Key32) -> Result<Vault> {
    let (_, end) = parse(bytes)?;
    let plain = crypto::open(vk, &bytes[end..], &bytes[..end])?;
    ciborium::from_reader(plain.as_slice()).map_err(|_| VpError::Corrupt)
}
