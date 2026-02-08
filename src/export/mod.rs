//! Secure export/import module.
//!
//! # Security Architecture
//!
//! Export files (.plx) are encrypted with a user-provided password.
//! The encryption uses the same primitives as the vault:
//!
//! - **KDF**: Argon2id (64MB memory, 3 iterations)
//! - **Encryption**: XChaCha20-Poly1305
//! - **Integrity**: BLAKE3 checksum
//!
//! ## File Format (.plx)
//!
//! ```text
//! ┌─────────────────────────────────────────────┐
//! │ Magic Bytes: "PLXV" (4 bytes)              │
//! │ Version: u8 (1 byte)                       │
//! │ Salt: [u8; 32]                             │
//! │ Nonce: [u8; 24]                            │
//! │ Metadata Length: u32 (4 bytes)             │
//! │ Encrypted Metadata: [u8; N]                │
//! │ Entry Count: u32 (4 bytes)                 │
//! │ ┌─────────────────────────────────────────┐│
//! ││ Entry #1:                                ││
//! ││   Entry ID: [u8; 16] (UUID)              ││
//! ││   Entry Nonce: [u8; 24]                  ││
//! ││   Entry Length: u32                      ││
//! ││   Encrypted Entry: [u8; M]               ││
//! │└─────────────────────────────────────────┘│
//! │ ... more entries ...                       │
//! │ Checksum: [u8; 32] (BLAKE3)               │
//! └─────────────────────────────────────────────┘
//! ```
//!
//! ## Security Features
//!
//! - Each entry is encrypted with its own nonce
//! - Salt is unique per export (regenerated each time)
//! - Strong password requirements enforced
//! - Checksum prevents tampering

mod format;
mod exporter;
mod importer;

pub use format::{
    ExportMetadata, ExportEntry, ExportFormat,
    PLX_MAGIC, PLX_VERSION,
};

pub use exporter::{
    Exporter, ExportConfig, ExportResult,
};

pub use importer::{
    Importer, ImportConfig, ImportResult, ImportError,
};
