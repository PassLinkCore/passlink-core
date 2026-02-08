//! Secure transfer module.
//!
//! Handles the secure transfer of credentials with:
//! - Single-entry decryption
//! - E2E encryption for transport
//! - Immediate zeroization after use

mod payload;
mod sender;

pub use payload::{TransferPayload, TransferType};
pub use sender::{SecureTransfer, TransferRequest, TransferResult};
