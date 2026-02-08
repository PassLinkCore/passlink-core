//! Key Derivation Functions.
//!
//! Uses Argon2id for password-based key derivation with parameters
//! designed to resist GPU/ASIC attacks while remaining usable on mobile.

use argon2::{Argon2, Algorithm, Params, Version};
use rand::RngCore;
use zeroize::Zeroizing;

use crate::{Error, Result};
use super::encryption::KEY_SIZE;

/// Salt size (32 bytes / 256 bits).
pub const SALT_SIZE: usize = 32;

/// Argon2id memory cost in KB (64 MB).
/// Chosen for balance between security and mobile device performance.
pub const ARGON2_MEMORY_KB: u32 = 65536;

/// Argon2id time cost (iterations).
/// SECURITY: OWASP recommends minimum 4 iterations with 64MB memory.
/// Previous value of 3 was below recommendation.
pub const ARGON2_ITERATIONS: u32 = 4;

/// Argon2id parallelism (lanes).
pub const ARGON2_PARALLELISM: u32 = 4;

/// Minimum password length.
pub const MIN_PASSWORD_LENGTH: usize = 12;

/// Generate a random salt.
pub fn generate_salt() -> [u8; SALT_SIZE] {
    let mut salt = [0u8; SALT_SIZE];
    rand::thread_rng().fill_bytes(&mut salt);
    salt
}

/// Derive master key from password using Argon2id.
///
/// # Arguments
/// * `password` - User's master password
/// * `salt` - Random salt (should be stored alongside encrypted data)
///
/// # Returns
/// 256-bit key suitable for symmetric encryption.
///
/// # Security
/// - Uses Argon2id (hybrid of Argon2i and Argon2d)
/// - 64MB memory to resist GPU attacks
/// - ~1 second on modern mobile devices
pub fn derive_master_key(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; KEY_SIZE]>> {
    if salt.len() != SALT_SIZE {
        return Err(Error::InvalidInput(format!(
            "Salt must be {} bytes, got {}",
            SALT_SIZE,
            salt.len()
        )));
    }

    let params = Params::new(
        ARGON2_MEMORY_KB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(KEY_SIZE),
    )
    .map_err(|e| Error::KeyDerivation(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    argon2
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|e| Error::KeyDerivation(e.to_string()))?;

    Ok(key)
}

/// Derive database encryption key from master key.
///
/// # Security
/// CRITICAL: The database key MUST be derived separately from the master key
/// to maintain key separation. This allows:
/// - Independent key rotation for database vs. entries
/// - Defense in depth (compromising one doesn't directly expose the other)
/// - Clear cryptographic hygiene
///
/// # Arguments
/// * `master_key` - The user's master key (32 bytes)
///
/// # Returns
/// Database-specific encryption key for SQLCipher.
pub fn derive_database_key(master_key: &[u8]) -> Result<Zeroizing<[u8; KEY_SIZE]>> {
    use blake3::Hasher;

    if master_key.len() != KEY_SIZE {
        return Err(Error::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: master_key.len(),
        });
    }

    let key_array: &[u8; 32] = master_key.try_into()
        .map_err(|_| Error::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: master_key.len(),
        })?;

    let mut hasher = Hasher::new_keyed(key_array);
    hasher.update(b"passlink-database-key-v1");

    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    key.copy_from_slice(hasher.finalize().as_bytes());
    Ok(key)
}

/// Derive a unique key for each entry.
///
/// Each password entry is encrypted with its own key derived from:
/// - Master key
/// - Entry-specific salt (entry_id)
///
/// This ensures that decrypting one entry doesn't expose the keys for others.
///
/// # Arguments
/// * `master_key` - The user's master key
/// * `entry_id` - Unique identifier for the entry (used as salt)
///
/// # Returns
/// Entry-specific encryption key.
pub fn derive_entry_key(
    master_key: &[u8],
    entry_id: &[u8],
) -> Result<Zeroizing<[u8; KEY_SIZE]>> {
    use blake3::Hasher;

    if master_key.len() != KEY_SIZE {
        return Err(Error::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: master_key.len(),
        });
    }

    // Use BLAKE3 as the underlying hash for HKDF
    // We use a simple HKDF-like construction with BLAKE3
    // SECURITY: Properly handle key conversion instead of panicking
    let key_array: &[u8; 32] = master_key.try_into()
        .map_err(|_| Error::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: master_key.len(),
        })?;
    let mut hasher = Hasher::new_keyed(key_array);
    hasher.update(b"passlink-entry-key-v1");
    hasher.update(entry_id);

    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    let hash = hasher.finalize();
    key.copy_from_slice(hash.as_bytes());

    Ok(key)
}

/// Verify password strength.
///
/// Returns Ok(()) if password meets requirements, Err with explanation otherwise.
///
/// # Requirements
/// - Minimum 12 characters
/// - At least one lowercase letter
/// - At least one uppercase letter
/// - At least one digit
/// - At least one special character
///
/// # Security
/// These requirements ensure a minimum entropy of approximately 60 bits
/// for randomly generated passwords meeting all criteria.
pub fn verify_password_strength(password: &str) -> Result<()> {
    if password.len() < MIN_PASSWORD_LENGTH {
        return Err(Error::WeakPassword(format!(
            "Password must be at least {} characters",
            MIN_PASSWORD_LENGTH
        )));
    }

    let has_lowercase = password.chars().any(|c| c.is_lowercase());
    let has_uppercase = password.chars().any(|c| c.is_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_special = password.chars().any(|c| {
        !c.is_alphanumeric() && !c.is_whitespace()
    });

    if !has_lowercase {
        return Err(Error::WeakPassword(
            "Password must contain at least one lowercase letter".to_string(),
        ));
    }

    if !has_uppercase {
        return Err(Error::WeakPassword(
            "Password must contain at least one uppercase letter".to_string(),
        ));
    }

    if !has_digit {
        return Err(Error::WeakPassword(
            "Password must contain at least one digit".to_string(),
        ));
    }

    if !has_special {
        return Err(Error::WeakPassword(
            "Password must contain at least one special character (!@#$%^&* etc.)".to_string(),
        ));
    }

    Ok(())
}

/// Estimate password entropy in bits.
pub fn estimate_entropy(password: &str) -> f64 {
    let mut charset_size = 0u32;

    let has_lowercase = password.chars().any(|c| c.is_lowercase());
    let has_uppercase = password.chars().any(|c| c.is_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_special = password.chars().any(|c| !c.is_alphanumeric());

    if has_lowercase {
        charset_size += 26;
    }
    if has_uppercase {
        charset_size += 26;
    }
    if has_digit {
        charset_size += 10;
    }
    if has_special {
        charset_size += 32; // Common special characters
    }

    if charset_size == 0 {
        return 0.0;
    }

    password.len() as f64 * (charset_size as f64).log2()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_master_key() {
        let password = b"MySecurePassword123!";
        let salt = generate_salt();

        let key1 = derive_master_key(password, &salt).unwrap();
        let key2 = derive_master_key(password, &salt).unwrap();

        // Same password + salt = same key
        assert_eq!(*key1, *key2);
    }

    #[test]
    fn test_different_salt_different_key() {
        let password = b"MySecurePassword123!";
        let salt1 = generate_salt();
        let salt2 = generate_salt();

        let key1 = derive_master_key(password, &salt1).unwrap();
        let key2 = derive_master_key(password, &salt2).unwrap();

        assert_ne!(*key1, *key2);
    }

    #[test]
    fn test_different_password_different_key() {
        let salt = generate_salt();

        let key1 = derive_master_key(b"Password1!", &salt).unwrap();
        let key2 = derive_master_key(b"Password2!", &salt).unwrap();

        assert_ne!(*key1, *key2);
    }

    #[test]
    fn test_derive_entry_key() {
        let master_key = [0x42u8; KEY_SIZE];
        let entry_id1 = b"entry-uuid-1";
        let entry_id2 = b"entry-uuid-2";

        let key1 = derive_entry_key(&master_key, entry_id1).unwrap();
        let key2 = derive_entry_key(&master_key, entry_id2).unwrap();

        // Different entries get different keys
        assert_ne!(*key1, *key2);
    }

    #[test]
    fn test_password_strength_valid() {
        assert!(verify_password_strength("MyPassword123!").is_ok());
        assert!(verify_password_strength("Abcdefghij12@").is_ok());
        assert!(verify_password_strength("SecurePass1#$").is_ok());
    }

    #[test]
    fn test_password_strength_no_special() {
        let result = verify_password_strength("Abcdefghij12");
        assert!(matches!(result, Err(Error::WeakPassword(_))));
    }

    #[test]
    fn test_password_strength_too_short() {
        let result = verify_password_strength("Short1!");
        assert!(matches!(result, Err(Error::WeakPassword(_))));
    }

    #[test]
    fn test_password_strength_no_uppercase() {
        let result = verify_password_strength("alllowercase123");
        assert!(matches!(result, Err(Error::WeakPassword(_))));
    }

    #[test]
    fn test_entropy_estimation() {
        // All lowercase: 26 chars
        let entropy1 = estimate_entropy("abcdefgh");
        // Lowercase + uppercase + digits: 62 chars
        let entropy2 = estimate_entropy("Abcd1234");

        assert!(entropy2 > entropy1);
    }

    #[test]
    fn test_derive_database_key() {
        let master_key = [0x42u8; KEY_SIZE];

        let db_key1 = derive_database_key(&master_key).unwrap();
        let db_key2 = derive_database_key(&master_key).unwrap();

        // Same master key = same database key
        assert_eq!(*db_key1, *db_key2);

        // Database key should be different from master key
        assert_ne!(&*db_key1, &master_key);
    }

    #[test]
    fn test_derive_database_key_differs_from_entry_key() {
        let master_key = [0x42u8; KEY_SIZE];
        let entry_id = b"some-entry-id";

        let db_key = derive_database_key(&master_key).unwrap();
        let entry_key = derive_entry_key(&master_key, entry_id).unwrap();

        // Database key and entry key should be different
        assert_ne!(*db_key, *entry_key);
    }

    #[test]
    fn test_derive_database_key_invalid_length() {
        let short_key = [0x42u8; 16];

        let result = derive_database_key(&short_key);
        assert!(matches!(result, Err(Error::InvalidKeyLength { .. })));
    }
}
