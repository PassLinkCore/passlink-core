//! Authentication session management.

use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Session token for authenticated operations.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionToken {
    /// Random token bytes.
    bytes: [u8; 32],
}

impl SessionToken {
    /// Generate new random session token.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self { bytes }
    }

    /// Get token as hex string.
    pub fn to_hex(&self) -> String {
        hex::encode(self.bytes)
    }

    /// Verify token matches.
    /// SECURITY: Uses constant-time comparison to prevent timing attacks.
    pub fn verify(&self, other: &SessionToken) -> bool {
        // Use subtle crate for guaranteed constant-time comparison
        // Manual XOR loop can be optimized away by compiler
        self.bytes.ct_eq(&other.bytes).unwrap_u8() == 1
    }
}

/// Authentication session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSession {
    /// Session ID.
    pub id: Uuid,

    /// When session was created.
    pub created_at: DateTime<Utc>,

    /// When session expires.
    pub expires_at: DateTime<Utc>,

    /// When session was last active.
    pub last_active_at: DateTime<Utc>,

    /// Whether biometric authentication was used.
    pub used_biometric: bool,

    /// Device identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
}

impl AuthSession {
    /// Create new session with default timeout (30 minutes).
    pub fn new() -> Self {
        Self::with_timeout(Duration::minutes(30))
    }

    /// Create session with custom timeout.
    pub fn with_timeout(timeout: Duration) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            created_at: now,
            expires_at: now + timeout,
            last_active_at: now,
            used_biometric: false,
            device_id: None,
        }
    }

    /// Check if session is expired.
    pub fn is_expired(&self) -> bool {
        Utc::now() > self.expires_at
    }

    /// Check if session is valid (not expired).
    pub fn is_valid(&self) -> bool {
        !self.is_expired()
    }

    /// Refresh session activity (extends expiry if needed).
    pub fn refresh(&mut self) {
        self.last_active_at = Utc::now();
    }

    /// Extend session expiry.
    pub fn extend(&mut self, duration: Duration) {
        self.expires_at = Utc::now() + duration;
        self.last_active_at = Utc::now();
    }

    /// Get remaining time until expiry.
    pub fn remaining(&self) -> Duration {
        let remaining = self.expires_at - Utc::now();
        if remaining < Duration::zero() {
            Duration::zero()
        } else {
            remaining
        }
    }

    /// Mark that biometric authentication was used.
    pub fn set_biometric(&mut self, used: bool) {
        self.used_biometric = used;
    }
}

impl Default for AuthSession {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_session_token_generate() {
        let token1 = SessionToken::generate();
        let token2 = SessionToken::generate();

        // Tokens should be different
        assert!(!token1.verify(&token2));
    }

    #[test]
    fn test_session_token_verify() {
        let token = SessionToken::generate();
        let same = SessionToken { bytes: token.bytes };

        assert!(token.verify(&same));
    }

    #[test]
    fn test_session_creation() {
        let session = AuthSession::new();

        assert!(session.is_valid());
        assert!(!session.is_expired());
    }

    #[test]
    fn test_session_expiry() {
        let session = AuthSession::with_timeout(Duration::seconds(-1));

        assert!(session.is_expired());
        assert!(!session.is_valid());
    }

    #[test]
    fn test_session_extend() {
        let mut session = AuthSession::with_timeout(Duration::seconds(10));

        let original_expiry = session.expires_at;

        session.extend(Duration::minutes(30));

        assert!(session.expires_at > original_expiry);
    }

    #[test]
    fn test_session_remaining() {
        let session = AuthSession::with_timeout(Duration::minutes(5));

        let remaining = session.remaining();

        // Should be approximately 5 minutes
        assert!(remaining > Duration::minutes(4));
        assert!(remaining <= Duration::minutes(5));
    }
}
