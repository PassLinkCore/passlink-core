//! Entry models with metadata/secret separation.
//!
//! # Security Design
//!
//! Each entry consists of:
//! - `EntryMetadata`: For display in list (service name, icon). Encrypted with master key.
//! - `EntrySecret`: The actual credentials. Encrypted with per-entry key.
//!
//! This separation ensures that:
//! 1. User can browse entries without decrypting any passwords
//! 2. Decrypting one entry doesn't expose keys for others
//! 3. Memory never contains all decrypted passwords simultaneously
//!
//! # Versioning
//!
//! All entry structures include a format version to enable forward-compatible migrations.
//! When deserializing, always check the version and apply necessary transformations.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{Credential, TotpAccount};

/// Current version of the entry metadata format.
pub const ENTRY_METADATA_VERSION: u8 = 1;

/// Current version of the entry secret format.
pub const ENTRY_SECRET_VERSION: u8 = 1;

/// Type of entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryType {
    /// Password/credential entry.
    Password,
    /// TOTP authenticator entry.
    Totp,
}

/// Entry metadata - safe to decrypt and keep in memory for UI.
///
/// Contains ONLY non-sensitive data needed for displaying entry list.
/// Does NOT contain username, password, or TOTP secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryMetadata {
    /// Format version for forward compatibility.
    /// Always check this when deserializing to handle migrations.
    #[serde(default = "default_metadata_version")]
    pub version: u8,

    /// Unique entry identifier.
    pub id: Uuid,

    /// Type of entry (password or TOTP).
    pub entry_type: EntryType,

    /// Service/website name (e.g., "Google", "GitHub").
    pub service_name: String,

    /// Optional icon identifier or URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,

    /// When entry was created.
    pub created_at: DateTime<Utc>,

    /// When entry was last modified.
    pub updated_at: DateTime<Utc>,

    /// When entry was last used (sent via bridge).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<DateTime<Utc>>,

    /// Optional category/folder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,

    /// Is entry marked as favorite.
    #[serde(default)]
    pub is_favorite: bool,
}

fn default_metadata_version() -> u8 {
    ENTRY_METADATA_VERSION
}

impl EntryMetadata {
    /// Create new password entry metadata.
    pub fn new_password(service_name: impl Into<String>) -> Self {
        let now = Utc::now();
        Self {
            version: ENTRY_METADATA_VERSION,
            id: Uuid::new_v4(),
            entry_type: EntryType::Password,
            service_name: service_name.into(),
            icon: None,
            created_at: now,
            updated_at: now,
            last_used_at: None,
            category: None,
            is_favorite: false,
        }
    }

    /// Create new TOTP entry metadata.
    pub fn new_totp(service_name: impl Into<String>) -> Self {
        let now = Utc::now();
        Self {
            version: ENTRY_METADATA_VERSION,
            id: Uuid::new_v4(),
            entry_type: EntryType::Totp,
            service_name: service_name.into(),
            icon: None,
            created_at: now,
            updated_at: now,
            last_used_at: None,
            category: None,
            is_favorite: false,
        }
    }

    /// Mark entry as used now.
    pub fn mark_used(&mut self) {
        self.last_used_at = Some(Utc::now());
    }

    /// Migrate entry from older version if needed.
    ///
    /// Returns true if migration was performed.
    pub fn migrate(&mut self) -> bool {
        if self.version < ENTRY_METADATA_VERSION {
            // Future migrations go here
            // Example:
            // if self.version == 1 {
            //     // Migrate from v1 to v2
            //     self.new_field = Some(default_value);
            // }
            self.version = ENTRY_METADATA_VERSION;
            true
        } else {
            false
        }
    }
}

/// Entry secret data - sensitive, decrypted only when needed.
///
/// This is the actual secret data (password, TOTP secret).
/// MUST be zeroized immediately after use.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EntrySecret {
    /// Format version for forward compatibility.
    #[serde(default = "default_secret_version")]
    #[zeroize(skip)]
    pub version: u8,

    /// The secret payload (credential or TOTP).
    #[zeroize(skip)] // Inner type handles zeroization
    pub payload: SecretPayload,

    /// Optional notes (also sensitive).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

fn default_secret_version() -> u8 {
    ENTRY_SECRET_VERSION
}

impl EntrySecret {
    /// Create new password secret.
    pub fn new_password(credential: Credential) -> Self {
        Self {
            version: ENTRY_SECRET_VERSION,
            payload: SecretPayload::Password(credential),
            notes: None,
        }
    }

    /// Create new TOTP secret.
    pub fn new_totp(totp_account: TotpAccount) -> Self {
        Self {
            version: ENTRY_SECRET_VERSION,
            payload: SecretPayload::Totp(totp_account),
            notes: None,
        }
    }

    /// Migrate secret from older version if needed.
    pub fn migrate(&mut self) -> bool {
        if self.version < ENTRY_SECRET_VERSION {
            // Future migrations go here
            self.version = ENTRY_SECRET_VERSION;
            true
        } else {
            false
        }
    }
}

/// The actual secret payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum SecretPayload {
    /// Password credential.
    Password(Credential),
    /// TOTP account.
    Totp(TotpAccount),
}

impl Zeroize for SecretPayload {
    fn zeroize(&mut self) {
        match self {
            SecretPayload::Password(cred) => cred.zeroize(),
            SecretPayload::Totp(totp) => totp.zeroize(),
        }
    }
}

/// Complete entry (metadata + decrypted secret).
///
/// This struct should exist in memory for the MINIMUM time necessary.
/// After transfer, it MUST be dropped (which triggers zeroization).
#[derive(Debug, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    /// Non-sensitive metadata.
    #[zeroize(skip)]
    pub metadata: EntryMetadata,

    /// Sensitive secret data.
    pub secret: EntrySecret,
}

impl Entry {
    /// Create new password entry.
    pub fn new_password(
        service_name: impl Into<String>,
        credential: Credential,
    ) -> Self {
        Self {
            metadata: EntryMetadata::new_password(service_name),
            secret: EntrySecret::new_password(credential),
        }
    }

    /// Create new TOTP entry.
    pub fn new_totp(
        service_name: impl Into<String>,
        totp_account: TotpAccount,
    ) -> Self {
        Self {
            metadata: EntryMetadata::new_totp(service_name),
            secret: EntrySecret::new_totp(totp_account),
        }
    }

    /// Get entry ID.
    pub fn id(&self) -> Uuid {
        self.metadata.id
    }

    /// Migrate entry from older version if needed.
    pub fn migrate(&mut self) -> bool {
        let meta_migrated = self.metadata.migrate();
        let secret_migrated = self.secret.migrate();
        meta_migrated || secret_migrated
    }
}

/// Encrypted entry as stored in database.
///
/// Metadata is encrypted with master key (for listing).
/// Secret is encrypted with per-entry key (for isolation).
#[derive(Debug, Clone)]
pub struct EncryptedEntry {
    /// Entry ID (not encrypted, used for lookups).
    pub id: Uuid,

    /// Encrypted metadata (service name, icon, timestamps).
    pub encrypted_metadata: EncryptedBlob,

    /// Encrypted secret (username, password, TOTP).
    pub encrypted_secret: EncryptedSecret,
}

/// Encrypted blob with nonce.
#[derive(Debug, Clone)]
pub struct EncryptedBlob {
    /// Encryption nonce.
    pub nonce: Vec<u8>,
    /// Ciphertext with auth tag.
    pub ciphertext: Vec<u8>,
}

/// Encrypted secret with its own key material.
///
/// The entry_key is encrypted with master key, then used to decrypt the secret.
/// This provides per-entry isolation.
#[derive(Debug, Clone)]
pub struct EncryptedSecret {
    /// Entry key encrypted with master key.
    pub encrypted_entry_key: EncryptedBlob,

    /// Secret data encrypted with entry key.
    pub encrypted_data: EncryptedBlob,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Credential;

    #[test]
    fn test_entry_metadata_new() {
        let meta = EntryMetadata::new_password("Google");

        assert_eq!(meta.service_name, "Google");
        assert_eq!(meta.entry_type, EntryType::Password);
        assert!(meta.last_used_at.is_none());
    }

    #[test]
    fn test_entry_mark_used() {
        let mut meta = EntryMetadata::new_password("GitHub");

        assert!(meta.last_used_at.is_none());

        meta.mark_used();

        assert!(meta.last_used_at.is_some());
    }

    #[test]
    fn test_entry_creation() {
        let cred = Credential::new("user@example.com", "password123");
        let entry = Entry::new_password("Example", cred);

        assert_eq!(entry.metadata.service_name, "Example");
        assert_eq!(entry.metadata.entry_type, EntryType::Password);
    }

    #[test]
    fn test_entry_versioning() {
        let meta = EntryMetadata::new_password("Test");
        assert_eq!(meta.version, ENTRY_METADATA_VERSION);

        let cred = Credential::new("user", "pass");
        let secret = EntrySecret::new_password(cred);
        assert_eq!(secret.version, ENTRY_SECRET_VERSION);
    }

    #[test]
    fn test_entry_serialization_with_version() {
        let meta = EntryMetadata::new_password("Test");
        let json = serde_json::to_string(&meta).unwrap();

        // Version should be in JSON
        assert!(json.contains("\"version\":1"));

        // Deserialize and check
        let restored: EntryMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.version, ENTRY_METADATA_VERSION);
    }

    #[test]
    fn test_entry_deserialization_without_version() {
        // Simulate old entry without version field
        let json = r#"{
            "id": "550e8400-e29b-41d4-a716-446655440000",
            "entry_type": "password",
            "service_name": "Legacy",
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2024-01-01T00:00:00Z"
        }"#;

        let meta: EntryMetadata = serde_json::from_str(json).unwrap();
        // Should default to current version
        assert_eq!(meta.version, ENTRY_METADATA_VERSION);
        assert_eq!(meta.service_name, "Legacy");
    }
}
