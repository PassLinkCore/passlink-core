//! # PassLink Core
//!
//! Zero-Knowledge Password Manager Core Library.
//!
//! ## Security Principles
//!
//! 1. **Per-Entry Isolation**: Each password is encrypted with its own key.
//!    The vault NEVER decrypts all entries at once.
//!
//! 2. **Just-In-Time Decryption**: Secrets are decrypted only when explicitly
//!    requested by the user for transfer.
//!
//! 3. **Immediate Zeroization**: All sensitive data is zeroized immediately
//!    after use.
//!
//! 4. **E2E Encryption**: All data transferred over the network is encrypted
//!    end-to-end. The server cannot see the content.
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────┐
//! │                    ENCRYPTED STORAGE                     │
//! │  ┌─────────┐ ┌─────────┐ ┌─────────┐                   │
//! │  │Entry #1 │ │Entry #2 │ │Entry #3 │  Each encrypted   │
//! │  │ 🔒      │ │ 🔒      │ │ 🔒      │  with unique key  │
//! │  └─────────┘ └─────────┘ └─────────┘                   │
//! └─────────────────────────────────────────────────────────┘
//!                           │
//!                           ▼ User selects ONE entry
//! ┌─────────────────────────────────────────────────────────┐
//! │  SINGLE ENTRY DECRYPTION → TRANSFER → ZEROIZE          │
//! └─────────────────────────────────────────────────────────┘
//! ```

// SECURITY: unsafe code is forbidden EXCEPT for the optional mlock feature
// which requires unsafe for mlock/munlock syscalls
#![cfg_attr(not(feature = "mlock"), forbid(unsafe_code))]
#![cfg_attr(feature = "mlock", deny(unsafe_code))] // Allow but require explicit #[allow]
#![warn(missing_docs, rust_2018_idioms)]

pub mod crypto;
pub mod models;
pub mod auth;
pub mod audit;
pub mod edition;
pub mod protocol;
pub mod transfer;
pub mod generator;
pub mod export;
pub mod error;

#[cfg(feature = "storage")]
pub mod storage;

#[cfg(feature = "connection")]
pub mod connection;

#[cfg(feature = "qr")]
pub mod qr;

pub mod p2p;

pub use error::{Error, Result};
pub use edition::Edition;

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Protocol version for QR Bridge
pub const PROTOCOL_VERSION: u8 = 1;
