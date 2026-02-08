//! Secure vault with single-entry decryption.
//!
//! The vault ensures that secrets are NEVER all decrypted at once.
//! Each secret requires explicit user action and is immediately zeroized after use.

use std::collections::HashMap;
use std::sync::RwLock;

use secrecy::{ExposeSecret, SecretVec};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{
    self,
    derive_master_key, derive_entry_key, generate_salt,
    encrypt, decrypt, encrypt_with_aad, decrypt_with_aad,
    KEY_SIZE, SALT_SIZE,
};
use crate::models::{
    Entry, EntryMetadata, EntrySecret, EntryType,
    EncryptedEntry, EncryptedBlob, EncryptedSecret,
    Credential, TotpAccount,
};
use crate::{Error, Result};

/// Vault state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultState {
    /// Vault is locked, no keys in memory.
    Locked,
    /// Vault is unlocked, master key in memory.
    Unlocked,
}

/// Vault configuration.
#[derive(Debug, Clone)]
pub struct VaultConfig {
    /// Auto-lock timeout in seconds.
    pub auto_lock_timeout: u64,
    /// Maximum entries for this edition (None = unlimited).
    pub max_entries: Option<usize>,
    /// Maximum TOTP accounts for this edition.
    pub max_totp_accounts: Option<usize>,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            auto_lock_timeout: 300, // 5 minutes
            max_entries: None,
            max_totp_accounts: None,
        }
    }
}

/// Secure password vault with per-entry encryption.
///
/// # Security Guarantees
///
/// 1. Master key is stored in memory ONLY when unlocked
/// 2. Entry metadata is decrypted when unlocked (for display)
/// 3. Entry secrets are NEVER all decrypted - only one at a time
/// 4. All sensitive data uses Zeroizing wrappers
pub struct Vault {
    /// Vault state.
    state: RwLock<VaultState>,

    /// Master key (only present when unlocked).
    master_key: RwLock<Option<SecretVec<u8>>>,

    /// Salt for key derivation.
    salt: [u8; SALT_SIZE],

    /// Configuration.
    config: VaultConfig,

    /// Decrypted metadata (present when unlocked).
    /// Does NOT contain any secrets!
    metadata_cache: RwLock<HashMap<Uuid, EntryMetadata>>,

    /// Encrypted entries storage.
    /// Secrets remain encrypted even when vault is unlocked.
    encrypted_entries: RwLock<HashMap<Uuid, EncryptedEntry>>,
}

impl Vault {
    /// Create a new vault with the given master password.
    pub fn create(master_password: &str) -> Result<Self> {
        crypto::verify_password_strength(master_password)?;

        let salt = generate_salt();
        let master_key = derive_master_key(master_password.as_bytes(), &salt)?;

        Ok(Self {
            state: RwLock::new(VaultState::Unlocked),
            master_key: RwLock::new(Some(SecretVec::new(master_key.to_vec()))),
            salt,
            config: VaultConfig::default(),
            metadata_cache: RwLock::new(HashMap::new()),
            encrypted_entries: RwLock::new(HashMap::new()),
        })
    }

    /// Create vault from existing salt (for loading from storage).
    pub fn from_salt(salt: [u8; SALT_SIZE]) -> Self {
        Self {
            state: RwLock::new(VaultState::Locked),
            master_key: RwLock::new(None),
            salt,
            config: VaultConfig::default(),
            metadata_cache: RwLock::new(HashMap::new()),
            encrypted_entries: RwLock::new(HashMap::new()),
        }
    }

    /// Get vault salt (for storage).
    pub fn salt(&self) -> &[u8; SALT_SIZE] {
        &self.salt
    }

    /// Get current vault state.
    /// SECURITY: Returns Locked if RwLock is poisoned (fail-safe).
    pub fn state(&self) -> VaultState {
        self.state.read()
            .map(|s| *s)
            .unwrap_or(VaultState::Locked)
    }

    /// Check if vault is unlocked.
    pub fn is_unlocked(&self) -> bool {
        self.state() == VaultState::Unlocked
    }

    /// Set vault configuration.
    pub fn set_config(&mut self, config: VaultConfig) {
        self.config = config;
    }

    /// Unlock vault with master password.
    ///
    /// This:
    /// 1. Derives master key from password
    /// 2. Decrypts all entry METADATA (not secrets!)
    /// 3. Stores master key in memory for subsequent operations
    pub fn unlock(&self, master_password: &str) -> Result<()> {
        if self.is_unlocked() {
            return Err(Error::VaultAlreadyUnlocked);
        }

        let master_key = derive_master_key(master_password.as_bytes(), &self.salt)?;

        // Try to decrypt metadata to verify password is correct
        // SECURITY: If RwLock is poisoned, treat vault as corrupted
        let entries = self.encrypted_entries.read()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))?;
        let mut metadata_cache = HashMap::new();

        for (id, encrypted) in entries.iter() {
            let metadata = self.decrypt_metadata(&*master_key, encrypted)?;
            metadata_cache.insert(*id, metadata);
        }

        // Password is correct, store key and metadata
        // SECURITY: If any RwLock is poisoned, fail safely
        *self.master_key.write()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))? = Some(SecretVec::new(master_key.to_vec()));
        *self.metadata_cache.write()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))? = metadata_cache;
        *self.state.write()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))? = VaultState::Unlocked;

        Ok(())
    }

    /// Lock vault, clearing all sensitive data from memory.
    /// SECURITY: Ignores poisoned locks - clearing sensitive data is critical.
    pub fn lock(&self) {
        // Zeroize master key - ignore poison, clearing is critical
        if let Ok(mut guard) = self.master_key.write() {
            *guard = None;
        }

        // Clear metadata cache - ignore poison
        if let Ok(mut guard) = self.metadata_cache.write() {
            guard.clear();
        }

        // Set state to locked - ignore poison
        if let Ok(mut guard) = self.state.write() {
            *guard = VaultState::Locked;
        }
    }

    /// List all entry metadata (no secrets!).
    ///
    /// Returns only metadata - service names, icons, timestamps.
    /// Passwords and TOTP secrets are NOT decrypted.
    pub fn list_entries(&self) -> Result<Vec<EntryMetadata>> {
        self.ensure_unlocked()?;

        let cache = self.metadata_cache.read()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))?;
        let mut entries: Vec<_> = cache.values().cloned().collect();

        // Sort by last used (most recent first), then by name
        entries.sort_by(|a, b| {
            match (&b.last_used_at, &a.last_used_at) {
                (Some(b_time), Some(a_time)) => b_time.cmp(a_time),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => a.service_name.cmp(&b.service_name),
            }
        });

        Ok(entries)
    }

    /// Get single entry metadata by ID.
    pub fn get_metadata(&self, entry_id: Uuid) -> Result<EntryMetadata> {
        self.ensure_unlocked()?;

        self.metadata_cache
            .read()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))?
            .get(&entry_id)
            .cloned()
            .ok_or(Error::EntryNotFound(entry_id))
    }

    /// Add a new password entry.
    pub fn add_password_entry(
        &self,
        service_name: impl Into<String>,
        credential: Credential,
    ) -> Result<Uuid> {
        self.ensure_unlocked()?;
        self.check_entry_limit(EntryType::Password)?;

        let entry = Entry::new_password(service_name, credential);
        self.add_entry(entry)
    }

    /// Add a new TOTP entry.
    pub fn add_totp_entry(
        &self,
        service_name: impl Into<String>,
        totp_account: TotpAccount,
    ) -> Result<Uuid> {
        self.ensure_unlocked()?;
        self.check_entry_limit(EntryType::Totp)?;

        let entry = Entry::new_totp(service_name, totp_account);
        self.add_entry(entry)
    }

    /// Decrypt secret for a SINGLE entry.
    ///
    /// # Security
    ///
    /// This is the ONLY way to access secrets. It:
    /// 1. Decrypts only the requested entry
    /// 2. Returns a Zeroizing wrapper that clears memory on drop
    /// 3. Updates last_used timestamp
    ///
    /// The returned `EntrySecret` MUST be dropped as soon as possible.
    pub fn decrypt_secret_for_transfer(&self, entry_id: Uuid) -> Result<Zeroizing<EntrySecret>> {
        self.ensure_unlocked()?;

        let master_key = self.get_master_key()?;
        let entries = self.encrypted_entries.read()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))?;

        let encrypted = entries
            .get(&entry_id)
            .ok_or(Error::EntryNotFound(entry_id))?;

        let secret = self.decrypt_secret(&*master_key, entry_id, encrypted)?;

        // Update last used timestamp
        drop(entries);
        if let Ok(mut cache) = self.metadata_cache.write() {
            if let Some(meta) = cache.get_mut(&entry_id) {
                meta.mark_used();
            }
        }

        Ok(secret)
    }

    /// Delete an entry.
    pub fn delete_entry(&self, entry_id: Uuid) -> Result<()> {
        self.ensure_unlocked()?;

        let mut entries = self.encrypted_entries.write()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))?;
        let mut metadata = self.metadata_cache.write()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))?;

        if entries.remove(&entry_id).is_none() {
            return Err(Error::EntryNotFound(entry_id));
        }

        metadata.remove(&entry_id);
        Ok(())
    }

    /// Update entry metadata (service name, icon, etc.).
    pub fn update_metadata(&self, metadata: EntryMetadata) -> Result<()> {
        self.ensure_unlocked()?;

        let master_key = self.get_master_key()?;
        let entry_id = metadata.id;

        let mut entries = self.encrypted_entries.write()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))?;
        let entry = entries
            .get_mut(&entry_id)
            .ok_or(Error::EntryNotFound(entry_id))?;

        // Re-encrypt metadata
        entry.encrypted_metadata = self.encrypt_metadata(&*master_key, &metadata)?;

        // Update cache
        self.metadata_cache.write()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))?
            .insert(entry_id, metadata);

        Ok(())
    }

    /// Get entry count by type.
    /// SECURITY: Returns 0 if RwLock is poisoned (fail-safe).
    pub fn entry_count(&self, entry_type: EntryType) -> usize {
        self.metadata_cache
            .read()
            .map(|cache| cache.values().filter(|m| m.entry_type == entry_type).count())
            .unwrap_or(0)
    }

    // =========================================================================
    // Private methods
    // =========================================================================

    fn ensure_unlocked(&self) -> Result<()> {
        if !self.is_unlocked() {
            return Err(Error::VaultLocked);
        }
        Ok(())
    }

    fn get_master_key(&self) -> Result<Zeroizing<[u8; KEY_SIZE]>> {
        let guard = self.master_key.read()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))?;
        let key = guard.as_ref().ok_or(Error::VaultLocked)?;

        let mut arr = Zeroizing::new([0u8; KEY_SIZE]);
        arr.copy_from_slice(key.expose_secret());
        Ok(arr)
    }

    fn check_entry_limit(&self, entry_type: EntryType) -> Result<()> {
        let current = self.entry_count(entry_type);

        let limit = match entry_type {
            EntryType::Password => self.config.max_entries,
            EntryType::Totp => self.config.max_totp_accounts,
        };

        if let Some(max) = limit {
            if current >= max {
                return Err(Error::LimitExceeded {
                    limit_name: format!("{:?} entries", entry_type),
                    max,
                    current,
                });
            }
        }

        Ok(())
    }

    fn add_entry(&self, entry: Entry) -> Result<Uuid> {
        let master_key = self.get_master_key()?;
        let entry_id = entry.id();

        let encrypted = self.encrypt_entry(&*master_key, &entry)?;

        self.encrypted_entries.write()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))?
            .insert(entry_id, encrypted);
        self.metadata_cache.write()
            .map_err(|_| Error::Internal("vault state corrupted".to_string()))?
            .insert(entry_id, entry.metadata.clone());

        Ok(entry_id)
    }

    fn encrypt_entry(&self, master_key: &[u8], entry: &Entry) -> Result<EncryptedEntry> {
        let entry_id = entry.id();

        // Encrypt metadata with master key
        let metadata_json = serde_json::to_vec(&entry.metadata)?;
        let (meta_nonce, meta_ciphertext) = encrypt(master_key, &metadata_json)?;

        // Generate per-entry key
        let entry_key = derive_entry_key(master_key, entry_id.as_bytes())?;

        // Encrypt entry key with master key (for storage)
        let (key_nonce, key_ciphertext) = encrypt_with_aad(
            master_key,
            &*entry_key,
            entry_id.as_bytes(),
        )?;

        // Encrypt secret with entry key
        let secret_json = serde_json::to_vec(&entry.secret)?;
        let (secret_nonce, secret_ciphertext) = encrypt_with_aad(
            &*entry_key,
            &secret_json,
            entry_id.as_bytes(),
        )?;

        Ok(EncryptedEntry {
            id: entry_id,
            encrypted_metadata: EncryptedBlob {
                nonce: meta_nonce,
                ciphertext: meta_ciphertext,
            },
            encrypted_secret: EncryptedSecret {
                encrypted_entry_key: EncryptedBlob {
                    nonce: key_nonce,
                    ciphertext: key_ciphertext,
                },
                encrypted_data: EncryptedBlob {
                    nonce: secret_nonce,
                    ciphertext: secret_ciphertext,
                },
            },
        })
    }

    fn encrypt_metadata(
        &self,
        master_key: &[u8],
        metadata: &EntryMetadata,
    ) -> Result<EncryptedBlob> {
        let metadata_json = serde_json::to_vec(metadata)?;
        let (nonce, ciphertext) = encrypt(master_key, &metadata_json)?;
        Ok(EncryptedBlob { nonce, ciphertext })
    }

    fn decrypt_metadata(
        &self,
        master_key: &[u8],
        encrypted: &EncryptedEntry,
    ) -> Result<EntryMetadata> {
        let plaintext = decrypt(
            master_key,
            &encrypted.encrypted_metadata.nonce,
            &encrypted.encrypted_metadata.ciphertext,
        )?;

        let metadata: EntryMetadata = serde_json::from_slice(&plaintext)?;
        Ok(metadata)
    }

    fn decrypt_secret(
        &self,
        master_key: &[u8],
        entry_id: Uuid,
        encrypted: &EncryptedEntry,
    ) -> Result<Zeroizing<EntrySecret>> {
        // Step 1: Decrypt the entry key using master key
        let entry_key_bytes = decrypt_with_aad(
            master_key,
            &encrypted.encrypted_secret.encrypted_entry_key.nonce,
            &encrypted.encrypted_secret.encrypted_entry_key.ciphertext,
            entry_id.as_bytes(),
        )?;

        // Step 2: Decrypt the secret using entry key
        let secret_bytes = decrypt_with_aad(
            &entry_key_bytes,
            &encrypted.encrypted_secret.encrypted_data.nonce,
            &encrypted.encrypted_secret.encrypted_data.ciphertext,
            entry_id.as_bytes(),
        )?;

        // Step 3: Deserialize
        let secret: EntrySecret = serde_json::from_slice(&secret_bytes)?;

        // entry_key_bytes is automatically zeroized here (Zeroizing wrapper)

        Ok(Zeroizing::new(secret))
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        // Ensure all sensitive data is cleared
        self.lock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vault_create_and_unlock() {
        let vault = Vault::create("MySecurePassword123!").unwrap();
        assert!(vault.is_unlocked());

        vault.lock();
        assert!(!vault.is_unlocked());

        vault.unlock("MySecurePassword123!").unwrap();
        assert!(vault.is_unlocked());
    }

    #[test]
    fn test_vault_wrong_password() {
        let vault = Vault::create("MySecurePassword123!").unwrap();

        // Add an entry so we have something to decrypt for password verification
        let cred = Credential::new("test@test.com", "testpass123");
        vault.add_password_entry("Test", cred).unwrap();

        let salt = *vault.salt();

        vault.lock();

        let vault2 = Vault::from_salt(salt);
        // Load encrypted entries from original vault for testing
        // In real use, entries would be loaded from database
        let entries = vault.encrypted_entries.read().unwrap().clone();
        *vault2.encrypted_entries.write().unwrap() = entries;

        let result = vault2.unlock("WrongPassword123!");

        // Can be Decryption, InvalidMasterPassword, or Internal (if RwLock poisoned)
        assert!(matches!(
            result,
            Err(Error::Decryption) | Err(Error::InvalidMasterPassword) | Err(Error::Internal(_))
        ));
    }

    #[test]
    fn test_add_and_list_entries() {
        let vault = Vault::create("MySecurePassword123!").unwrap();

        let cred = Credential::new("user@example.com", "password123");
        let entry_id = vault.add_password_entry("Example", cred).unwrap();

        let entries = vault.list_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, entry_id);
        assert_eq!(entries[0].service_name, "Example");
    }

    #[test]
    fn test_decrypt_secret_isolation() {
        let vault = Vault::create("MySecurePassword123!").unwrap();

        // Add multiple entries
        let cred1 = Credential::new("user1", "pass1");
        let cred2 = Credential::new("user2", "pass2");

        let id1 = vault.add_password_entry("Service1", cred1).unwrap();
        let id2 = vault.add_password_entry("Service2", cred2).unwrap();

        // Decrypt only entry 1
        let secret1 = vault.decrypt_secret_for_transfer(id1).unwrap();

        // Verify we got the right secret
        if let crate::models::SecretPayload::Password(cred) = &secret1.payload {
            assert_eq!(cred.username, "user1");
            assert_eq!(cred.password, "pass1");
        } else {
            panic!("Expected password payload");
        }

        // Drop secret1 - it will be zeroized
        drop(secret1);

        // Now decrypt entry 2
        let secret2 = vault.decrypt_secret_for_transfer(id2).unwrap();

        if let crate::models::SecretPayload::Password(cred) = &secret2.payload {
            assert_eq!(cred.username, "user2");
            assert_eq!(cred.password, "pass2");
        } else {
            panic!("Expected password payload");
        }
    }

    #[test]
    fn test_entry_not_found() {
        let vault = Vault::create("MySecurePassword123!").unwrap();

        let fake_id = Uuid::new_v4();
        let result = vault.decrypt_secret_for_transfer(fake_id);

        assert!(matches!(result, Err(Error::EntryNotFound(_))));
    }

    #[test]
    fn test_vault_locked_operations() {
        let vault = Vault::create("MySecurePassword123!").unwrap();
        vault.lock();

        let result = vault.list_entries();
        assert!(matches!(result, Err(Error::VaultLocked)));

        let result = vault.add_password_entry("Test", Credential::new("u", "p"));
        assert!(matches!(result, Err(Error::VaultLocked)));
    }

    #[test]
    fn test_delete_entry() {
        let vault = Vault::create("MySecurePassword123!").unwrap();

        let cred = Credential::new("user", "pass");
        let entry_id = vault.add_password_entry("Test", cred).unwrap();

        assert_eq!(vault.list_entries().unwrap().len(), 1);

        vault.delete_entry(entry_id).unwrap();

        assert_eq!(vault.list_entries().unwrap().len(), 0);
    }

    #[test]
    fn test_entry_limits() {
        let mut vault = Vault::create("MySecurePassword123!").unwrap();
        vault.set_config(VaultConfig {
            max_entries: Some(2),
            max_totp_accounts: Some(1),
            ..Default::default()
        });

        // Add 2 password entries (should work)
        vault.add_password_entry("S1", Credential::new("u1", "p1")).unwrap();
        vault.add_password_entry("S2", Credential::new("u2", "p2")).unwrap();

        // Third should fail
        let result = vault.add_password_entry("S3", Credential::new("u3", "p3"));
        assert!(matches!(result, Err(Error::LimitExceeded { .. })));
    }
}
