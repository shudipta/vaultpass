//! VaultPass core library.
#![forbid(unsafe_code)]

pub mod crypto;
pub mod error;

pub use error::{Result, VpError};
