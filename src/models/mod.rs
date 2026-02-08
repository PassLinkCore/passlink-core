//! Data models for PassLink.
//!
//! # Security Architecture
//!
//! Data is split into two categories:
//!
//! 1. **Metadata** - Non-sensitive info for display (service name, icon, timestamps).
//!    Encrypted with master key, decrypted when vault is unlocked.
//!
//! 2. **Secrets** - Sensitive data (username, password, TOTP secret).
//!    Each entry encrypted with its OWN key derived from master key + entry_id.
//!    NEVER decrypted in bulk - only one at a time when user explicitly requests.

mod entry;
mod credential;
mod totp_account;

pub use entry::{
    Entry, EntryMetadata, EntrySecret, EntryType, SecretPayload,
    EncryptedEntry, EncryptedSecret, EncryptedBlob,
    ENTRY_METADATA_VERSION, ENTRY_SECRET_VERSION,
};

pub use credential::Credential;
pub use totp_account::{TotpAccount, TotpCode};
