//! Error type shared by all core APIs.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, VpError>;

#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum VpError {
    #[error("wrong password")]
    WrongPassword,
    #[error("data is corrupt")]
    Corrupt,
    #[error("unsupported format version {0}")]
    UnsupportedVersion(u16),
    #[error("KDF parameters are below the minimum")]
    WeakKdfParams,
    #[error("password is too weak")]
    WeakPassword,
    #[error("vault key was rotated (remote key id {remote_key_id})")]
    KeyRotated { remote_key_id: u32 },
    #[error("not found")]
    NotFound,
    #[error("invalid rule: {0}")]
    InvalidRule(String),
    #[error("csv error: {0}")]
    Csv(String),
    #[error("random number generator failure")]
    Rng,
}
