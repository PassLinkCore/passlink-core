//! Secure storage with per-entry encryption.
//!
//! # Security Architecture
//!
//! The vault implements a strict isolation model:
//!
//! 1. **Metadata** is encrypted with master key and decrypted when vault unlocks.
//!    This allows displaying the list of entries without exposing secrets.
//!
//! 2. **Secrets** are encrypted with per-entry keys derived from master key + entry_id.
//!    Each entry's secret is independently encrypted - decrypting one doesn't help with others.
//!
//! 3. **Single-entry decryption**: The `decrypt_secret` method decrypts exactly ONE entry
//!    and immediately returns a zeroizing wrapper that clears memory on drop.
//!
//! # Example
//!
//! ```ignore
//! // Unlock vault (decrypts metadata only)
//! vault.unlock(master_password)?;
//!
//! // List entries (no secrets in memory)
//! let entries = vault.list_entries();
//!
//! // User selects entry to send
//! let entry_id = entries[0].id;
//!
//! // Decrypt ONLY this entry for transfer
//! let secret = vault.decrypt_secret_for_transfer(entry_id)?;
//!
//! // Use secret, then drop - memory is zeroized automatically
//! transfer.send(&secret)?;
//! drop(secret); // Explicit zeroization
//! ```

mod vault;
mod database;

pub use vault::{Vault, VaultConfig, VaultState};
pub use database::Database;
