//! Error types for PassLink Core.

use thiserror::Error;

/// Result type alias for PassLink operations.
pub type Result<T> = std::result::Result<T, Error>;

/// PassLink error types.
#[derive(Error, Debug)]
pub enum Error {
    // =========================================================================
    // Crypto errors
    // =========================================================================
    /// Encryption failed
    #[error("Encryption failed: {0}")]
    Encryption(String),

    /// Decryption failed (wrong key or corrupted data)
    #[error("Decryption failed: invalid key or corrupted data")]
    Decryption,

    /// Key derivation failed
    #[error("Key derivation failed: {0}")]
    KeyDerivation(String),

    /// Invalid key length
    #[error("Invalid key length: expected {expected}, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    /// Invalid nonce length
    #[error("Invalid nonce length: expected {expected}, got {actual}")]
    InvalidNonceLength { expected: usize, actual: usize },

    // =========================================================================
    // Storage errors
    // =========================================================================
    /// Database error
    #[error("Database error: {0}")]
    Database(String),

    /// Entry not found
    #[error("Entry not found: {0}")]
    EntryNotFound(uuid::Uuid),

    /// Vault is locked
    #[error("Vault is locked - unlock with master password first")]
    VaultLocked,

    /// Vault is already unlocked
    #[error("Vault is already unlocked")]
    VaultAlreadyUnlocked,

    // =========================================================================
    // Auth errors
    // =========================================================================
    /// Invalid master password
    #[error("Invalid master password")]
    InvalidMasterPassword,

    /// Too many failed attempts - rate limited
    #[error("Too many failed attempts, retry after {retry_after:?}")]
    RateLimited {
        /// Duration to wait before retry
        retry_after: std::time::Duration,
    },

    /// Master password too weak
    #[error("Master password too weak: {0}")]
    WeakPassword(String),

    /// TOTP error
    #[error("TOTP error: {0}")]
    Totp(String),

    // =========================================================================
    // Protocol errors
    // =========================================================================
    /// Invalid QR code
    #[error("Invalid QR code: {0}")]
    InvalidQrCode(String),

    /// Protocol version mismatch
    #[error("Protocol version mismatch: expected {expected}, got {actual}")]
    ProtocolVersionMismatch { expected: u8, actual: u8 },

    /// Session expired
    #[error("Session expired")]
    SessionExpired,

    /// Session not found
    #[error("Session not found")]
    SessionNotFound,

    /// Connection error
    #[error("Connection error: {0}")]
    Connection(String),

    /// Invalid host (not in whitelist)
    #[error("Invalid host: {0} is not in the allowed hosts list")]
    InvalidHost(String),

    // =========================================================================
    // Edition errors
    // =========================================================================
    /// Feature not available in current edition
    #[error("Feature '{feature}' requires {required_edition} edition")]
    FeatureNotAvailable {
        feature: String,
        required_edition: String,
    },

    /// Limit exceeded
    #[error("Limit exceeded: {limit_name} (max: {max}, current: {current})")]
    LimitExceeded {
        limit_name: String,
        max: usize,
        current: usize,
    },

    // =========================================================================
    // Transfer errors
    // =========================================================================
    /// Transfer not confirmed by user
    #[error("Transfer not confirmed by user")]
    TransferNotConfirmed,

    /// Transfer failed
    #[error("Transfer failed: {0}")]
    TransferFailed(String),

    // =========================================================================
    // Generic errors
    // =========================================================================
    /// Serialization error
    #[error("Serialization error: {0}")]
    Serialization(String),

    /// Invalid input
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// Internal error
    #[error("Internal error: {0}")]
    Internal(String),

    /// I/O error
    #[error("I/O error: {0}")]
    Io(String),

    /// Protocol error
    #[error("Protocol error: {0}")]
    Protocol(String),
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Serialization(e.to_string())
    }
}

impl From<base64::DecodeError> for Error {
    fn from(e: base64::DecodeError) -> Self {
        Error::Serialization(format!("Base64 decode error: {}", e))
    }
}

#[cfg(feature = "storage")]
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Database(e.to_string())
    }
}
