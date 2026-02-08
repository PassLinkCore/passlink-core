//! Bridge session management.

use chrono::{DateTime, Duration, Utc};
use secrecy::SecretVec;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{
    KeyPair, PublicKey,
    generate_keypair, compute_shared_secret,
    derive_session_key, generate_visual_fingerprint,
    KEY_SIZE,
};
use crate::{Error, Result};

/// Session state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Session created, waiting for peer.
    WaitingForPeer,
    /// Peer connected, keys exchanged.
    Connected,
    /// Session verified (fingerprints matched).
    Verified,
    /// Session closed.
    Closed,
    /// Session expired.
    Expired,
}

/// Information about the connected peer.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    /// Peer's public key.
    pub public_key: PublicKey,
    /// Client type (web, mobile, extension).
    pub client_type: String,
    /// When peer connected.
    pub connected_at: DateTime<Utc>,
}

/// QR Bridge session.
///
/// Manages the cryptographic handshake and session key derivation.
pub struct BridgeSession {
    /// Session ID.
    id: Uuid,

    /// Our key pair.
    keypair: KeyPair,

    /// Peer info (after connection).
    peer: Option<PeerInfo>,

    /// Derived session key (after key exchange).
    session_key: Option<SecretVec<u8>>,

    /// Visual fingerprint (after key exchange).
    fingerprint: Option<[String; 4]>,

    /// Session state.
    state: SessionState,

    /// When session was created.
    created_at: DateTime<Utc>,

    /// When session expires.
    expires_at: DateTime<Utc>,

    /// Last activity timestamp.
    last_active_at: DateTime<Utc>,
}

impl BridgeSession {
    /// Default session timeout (5 minutes before connection).
    pub const DEFAULT_TIMEOUT: Duration = Duration::minutes(5);

    /// Session timeout after connection (30 minutes).
    pub const CONNECTED_TIMEOUT: Duration = Duration::minutes(30);

    /// Idle timeout (10 minutes of no activity).
    pub const IDLE_TIMEOUT: Duration = Duration::minutes(10);

    /// Create new session (typically on web side).
    pub fn new() -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            keypair: generate_keypair(),
            peer: None,
            session_key: None,
            fingerprint: None,
            state: SessionState::WaitingForPeer,
            created_at: now,
            expires_at: now + Self::DEFAULT_TIMEOUT,
            last_active_at: now,
        }
    }

    /// Create session from existing ID (for joining).
    pub fn join(session_id: Uuid) -> Self {
        let now = Utc::now();
        Self {
            id: session_id,
            keypair: generate_keypair(),
            peer: None,
            session_key: None,
            fingerprint: None,
            state: SessionState::WaitingForPeer,
            created_at: now,
            expires_at: now + Self::CONNECTED_TIMEOUT,
            last_active_at: now,
        }
    }

    /// Get session ID.
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// Get session ID as string.
    pub fn id_string(&self) -> String {
        self.id.to_string()
    }

    /// Get our public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.keypair.public
    }

    /// Get our public key as base64url.
    pub fn public_key_base64(&self) -> String {
        self.keypair.public.to_base64url()
    }

    /// Get current state.
    pub fn state(&self) -> SessionState {
        self.state
    }

    /// Check if session is connected.
    pub fn is_connected(&self) -> bool {
        matches!(self.state, SessionState::Connected | SessionState::Verified)
    }

    /// Check if session is verified.
    pub fn is_verified(&self) -> bool {
        matches!(self.state, SessionState::Verified)
    }

    /// Check if session is expired.
    pub fn is_expired(&self) -> bool {
        let now = Utc::now();

        // Check absolute expiry
        if now > self.expires_at {
            return true;
        }

        // Check idle timeout (only if connected)
        if self.is_connected() {
            if now - self.last_active_at > Self::IDLE_TIMEOUT {
                return true;
            }
        }

        false
    }

    /// Get visual fingerprint (4 emoji).
    pub fn fingerprint(&self) -> Option<&[String; 4]> {
        self.fingerprint.as_ref()
    }

    /// Get peer info.
    pub fn peer(&self) -> Option<&PeerInfo> {
        self.peer.as_ref()
    }

    /// Handle peer connection.
    ///
    /// Performs X25519 key exchange and derives session key.
    pub fn on_peer_joined(
        &mut self,
        peer_public_key: PublicKey,
        peer_client_type: String,
    ) -> Result<()> {
        if self.state != SessionState::WaitingForPeer {
            return Err(Error::InvalidInput(
                "Session already has a peer".to_string(),
            ));
        }

        // Compute shared secret (X25519 ECDH)
        let shared_secret = compute_shared_secret(&self.keypair.secret, &peer_public_key);

        // Derive session key
        // SECURITY: derive_session_key returns Result to enforce 32-byte shared secret
        let session_key = derive_session_key(&*shared_secret, self.id.as_bytes())
            .map_err(|e| Error::KeyDerivation(e.to_string()))?;

        // Generate visual fingerprint
        let fingerprint = generate_visual_fingerprint(&*shared_secret);

        // Store peer info
        self.peer = Some(PeerInfo {
            public_key: peer_public_key,
            client_type: peer_client_type,
            connected_at: Utc::now(),
        });

        self.session_key = Some(SecretVec::new(session_key.to_vec()));
        self.fingerprint = Some(fingerprint);
        self.state = SessionState::Connected;
        self.expires_at = Utc::now() + Self::CONNECTED_TIMEOUT;
        self.last_active_at = Utc::now();

        Ok(())
    }

    /// Mark session as verified (user confirmed fingerprints match).
    pub fn verify(&mut self) -> Result<()> {
        if self.state != SessionState::Connected {
            return Err(Error::InvalidInput(
                "Session must be connected before verification".to_string(),
            ));
        }

        self.state = SessionState::Verified;
        self.last_active_at = Utc::now();

        Ok(())
    }

    /// Get session key for encryption/decryption.
    ///
    /// Only available after successful key exchange.
    pub fn session_key(&self) -> Result<Zeroizing<[u8; KEY_SIZE]>> {
        let key = self.session_key
            .as_ref()
            .ok_or(Error::InvalidInput("Session key not established".to_string()))?;

        use secrecy::ExposeSecret;
        let mut arr = Zeroizing::new([0u8; KEY_SIZE]);
        arr.copy_from_slice(key.expose_secret());
        Ok(arr)
    }

    /// Record activity (resets idle timeout).
    pub fn touch(&mut self) {
        self.last_active_at = Utc::now();
    }

    /// Close session.
    pub fn close(&mut self) {
        self.state = SessionState::Closed;
        // Session key will be zeroized when dropped
    }

    /// Get remaining time until expiry.
    pub fn remaining_time(&self) -> Duration {
        let remaining = self.expires_at - Utc::now();
        if remaining < Duration::zero() {
            Duration::zero()
        } else {
            remaining
        }
    }
}

impl Default for BridgeSession {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for BridgeSession {
    fn drop(&mut self) {
        // Ensure session key is cleared
        self.session_key = None;
        self.state = SessionState::Closed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_session_creation() {
        let session = BridgeSession::new();

        assert_eq!(session.state(), SessionState::WaitingForPeer);
        assert!(!session.is_connected());
        assert!(!session.is_expired());
    }

    #[test]
    fn test_key_exchange() {
        // Simulate web and mobile
        let mut web_session = BridgeSession::new();
        let mut mobile_session = BridgeSession::join(web_session.id());

        // Exchange public keys
        let web_public = web_session.public_key().clone();
        let mobile_public = mobile_session.public_key().clone();

        // Both sides process peer's public key
        web_session.on_peer_joined(mobile_public, "mobile".to_string()).unwrap();
        mobile_session.on_peer_joined(web_public, "web".to_string()).unwrap();

        // Both should be connected
        assert!(web_session.is_connected());
        assert!(mobile_session.is_connected());

        // Session keys should be identical
        let web_key = web_session.session_key().unwrap();
        let mobile_key = mobile_session.session_key().unwrap();
        assert_eq!(*web_key, *mobile_key);

        // Fingerprints should be identical
        assert_eq!(web_session.fingerprint(), mobile_session.fingerprint());
    }

    #[test]
    fn test_session_verification() {
        let mut session = BridgeSession::new();

        // Can't verify before connection
        assert!(session.verify().is_err());

        // Connect
        let peer_keypair = generate_keypair();
        session.on_peer_joined(peer_keypair.public, "mobile".to_string()).unwrap();

        // Now can verify
        session.verify().unwrap();
        assert!(session.is_verified());
    }

    #[test]
    fn test_session_close() {
        let mut session = BridgeSession::new();

        session.close();

        assert_eq!(session.state(), SessionState::Closed);
    }

    #[test]
    fn test_fingerprint_generation() {
        let mut session = BridgeSession::new();
        let peer_keypair = generate_keypair();

        session.on_peer_joined(peer_keypair.public, "mobile".to_string()).unwrap();

        let fingerprint = session.fingerprint().unwrap();
        assert_eq!(fingerprint.len(), 4);

        // Each should be a non-empty emoji
        for emoji in fingerprint {
            assert!(!emoji.is_empty());
        }
    }
}
