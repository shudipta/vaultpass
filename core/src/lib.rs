//! VaultPass core library.
#![forbid(unsafe_code)]

pub mod crypto;
pub mod csv_io;
pub mod domain;
pub mod error;
pub mod format;
pub mod generator;
pub mod handle;
pub mod hlc;
pub mod merge;
pub mod model;

pub use error::{Result, VpError};
