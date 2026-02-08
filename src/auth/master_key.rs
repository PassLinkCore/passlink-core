//! Master key management.

use std::time::Duration;

use secrecy::{ExposeSecret, SecretVec};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::crypto::{
    derive_master_key, generate_salt, verify_password_strength,
    KEY_SIZE, SALT_SIZE,
};
use crate::{Error, Result};

use super::rate_limiter::{RateLimiter, RateLimitConfig};

/// Wrapper for master key with secure memory handling.
pub struct MasterKey {
    /// The actual key (zeroized on drop).
    key: SecretVec<u8>,
}

impl MasterKey {
    /// Derive master key from password.
    pub fn derive(password: &str, salt: &[u8]) -> Result<Self> {
        let key = derive_master_key(password.as_bytes(), salt)?;
        Ok(Self {
            key: SecretVec::new(key.to_vec()),
        })
    }

    /// Get key bytes (for crypto operations).
    pub fn expose(&self) -> &[u8] {
        self.key.expose_secret()
    }

    /// Get key as fixed-size array.
    pub fn as_array(&self) -> Zeroizing<[u8; KEY_SIZE]> {
        let mut arr = Zeroizing::new([0u8; KEY_SIZE]);
        arr.copy_from_slice(self.expose());
        arr
    }
}

/// Manager for master key operations with rate limiting.
pub struct MasterKeyManager {
    salt: [u8; SALT_SIZE],
    /// Hash of correct password for verification (optional).
    password_hash: Option<[u8; 32]>,
    /// Rate limiter for brute-force protection.
    rate_limiter: RateLimiter,
}

impl MasterKeyManager {
    /// Create new manager with fresh salt.
    pub fn new() -> Self {
        Self {
            salt: generate_salt(),
            password_hash: None,
            rate_limiter: RateLimiter::new(),
        }
    }

    /// Create with custom rate limit config.
    pub fn with_rate_limit(config: RateLimitConfig) -> Self {
        Self {
            salt: generate_salt(),
            password_hash: None,
            rate_limiter: RateLimiter::with_config(config),
        }
    }

    /// Create from existing salt.
    pub fn from_salt(salt: [u8; SALT_SIZE]) -> Self {
        Self {
            salt,
            password_hash: None,
            rate_limiter: RateLimiter::new(),
        }
    }

    /// Get salt.
    pub fn salt(&self) -> &[u8; SALT_SIZE] {
        &self.salt
    }

    /// Set password (validates strength and stores hash for future verification).
    pub fn set_password(&mut self, password: &str) -> Result<MasterKey> {
        verify_password_strength(password)?;

        let key = MasterKey::derive(password, &self.salt)?;

        // Store hash for future verification
        self.password_hash = Some(blake3::hash(key.expose()).into());

        Ok(key)
    }

    /// Verify password and get master key.
    ///
    /// # Security
    ///
    /// This method implements rate limiting to protect against brute-force attacks.
    /// After `max_attempts` failures, exponential backoff is applied.
    ///
    /// # Errors
    ///
    /// - `Error::RateLimited` if too many failed attempts
    /// - `Error::InvalidMasterPassword` if password is wrong
    pub fn verify_password(&mut self, password: &str) -> Result<MasterKey> {
        // SECURITY: Check rate limit before attempting verification
        if let Err(remaining) = self.rate_limiter.check() {
            return Err(Error::RateLimited {
                retry_after: remaining,
            });
        }

        let key = MasterKey::derive(password, &self.salt)?;

        // If we have a stored hash, verify against it
        // SECURITY: Use constant-time comparison to prevent timing attacks
        if let Some(expected_hash) = &self.password_hash {
            let actual_hash: [u8; 32] = blake3::hash(key.expose()).into();
            if actual_hash.ct_eq(expected_hash).unwrap_u8() != 1 {
                // Record failed attempt
                self.rate_limiter.record_failure();
                return Err(Error::InvalidMasterPassword);
            }
        }

        // Success - reset rate limiter
        self.rate_limiter.record_success();
        Ok(key)
    }

    /// Check if currently rate limited.
    pub fn is_rate_limited(&self) -> bool {
        self.rate_limiter.is_locked_out()
    }

    /// Get remaining lockout duration if rate limited.
    pub fn lockout_remaining(&self) -> Option<Duration> {
        self.rate_limiter.lockout_remaining()
    }

    /// Get remaining attempts before lockout.
    pub fn remaining_attempts(&self) -> u32 {
        self.rate_limiter.remaining_attempts()
    }

    /// Reset rate limiter (e.g., after successful biometric auth).
    pub fn reset_rate_limit(&mut self) {
        self.rate_limiter.reset();
    }

    /// Change password.
    ///
    /// Returns the new master key. The vault must be re-encrypted with this key.
    pub fn change_password(
        &mut self,
        old_password: &str,
        new_password: &str,
    ) -> Result<(MasterKey, MasterKey)> {
        // Verify old password
        let old_key = self.verify_password(old_password)?;

        // Validate new password
        verify_password_strength(new_password)?;

        // Generate new salt and derive new key
        self.salt = generate_salt();
        let new_key = MasterKey::derive(new_password, &self.salt)?;

        // Update stored hash
        self.password_hash = Some(blake3::hash(new_key.expose()).into());

        Ok((old_key, new_key))
    }
}

impl Default for MasterKeyManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_master_key_derive() {
        let salt = generate_salt();
        let password = "MySecurePassword123!";

        let key1 = MasterKey::derive(password, &salt).unwrap();
        let key2 = MasterKey::derive(password, &salt).unwrap();

        assert_eq!(key1.expose(), key2.expose());
    }

    #[test]
    fn test_manager_set_password() {
        let mut manager = MasterKeyManager::new();

        let key = manager.set_password("SecurePassword123!").unwrap();
        assert_eq!(key.expose().len(), KEY_SIZE);
    }

    #[test]
    fn test_manager_verify_password() {
        let mut manager = MasterKeyManager::new();

        manager.set_password("SecurePassword123!").unwrap();

        // Correct password
        assert!(manager.verify_password("SecurePassword123!").is_ok());

        // Wrong password
        assert!(manager.verify_password("WrongPassword123!").is_err());
    }

    #[test]
    fn test_manager_change_password() {
        let mut manager = MasterKeyManager::new();

        manager.set_password("OldPassword123!").unwrap();

        let (old_key, new_key) = manager
            .change_password("OldPassword123!", "NewPassword456!")
            .unwrap();

        // Keys should be different
        assert_ne!(old_key.expose(), new_key.expose());

        // New password should work
        assert!(manager.verify_password("NewPassword456!").is_ok());

        // Old password should NOT work
        assert!(manager.verify_password("OldPassword123!").is_err());
    }

    #[test]
    fn test_weak_password_rejected() {
        let mut manager = MasterKeyManager::new();

        let result = manager.set_password("weak");
        assert!(matches!(result, Err(Error::WeakPassword(_))));
    }

    #[test]
    fn test_rate_limiting() {
        let mut manager = MasterKeyManager::with_rate_limit(RateLimitConfig {
            max_attempts: 3,
            base_delay: std::time::Duration::from_millis(100),
            max_delay: std::time::Duration::from_secs(10),
            window: std::time::Duration::from_secs(60),
        });

        manager.set_password("SecurePassword123!").unwrap();

        // First 3 wrong attempts should return InvalidMasterPassword
        for _ in 0..3 {
            let result = manager.verify_password("WrongPassword123!");
            assert!(matches!(result, Err(Error::InvalidMasterPassword)));
        }

        // 4th attempt should be rate limited
        let result = manager.verify_password("WrongPassword123!");
        assert!(matches!(result, Err(Error::RateLimited { .. })));
    }

    #[test]
    fn test_rate_limit_reset_on_success() {
        let mut manager = MasterKeyManager::with_rate_limit(RateLimitConfig {
            max_attempts: 3,
            base_delay: std::time::Duration::from_millis(100),
            max_delay: std::time::Duration::from_secs(10),
            window: std::time::Duration::from_secs(60),
        });

        manager.set_password("SecurePassword123!").unwrap();

        // Fail twice
        manager.verify_password("WrongPassword123!").ok();
        manager.verify_password("WrongPassword123!").ok();
        assert_eq!(manager.remaining_attempts(), 1);

        // Success resets
        manager.verify_password("SecurePassword123!").unwrap();
        assert_eq!(manager.remaining_attempts(), 3);
    }
}
