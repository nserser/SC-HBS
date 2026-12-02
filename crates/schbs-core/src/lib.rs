//! SC-HBS v0.35 foundation. Not a complete threshold signer.
#![deny(unsafe_op_in_unsafe_fn)]
pub mod bch;
pub mod domains;
pub mod encoding;
pub mod field;
pub mod hash;
pub mod lms;
pub mod params;
pub mod sharing;
pub type Hash = [u8; 32];
pub type Error = &'static str;
pub type Result<T> = std::result::Result<T, Error>;

pub mod state;

pub mod resident;

pub mod role_index;
