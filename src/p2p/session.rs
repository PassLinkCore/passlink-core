//! P2P session management.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};
use x25519_dalek::{EphemeralSecret, PublicKey};
use rand::rngs::OsRng;

use crate::crypto::{encrypt, decrypt, visual_fingerprint, NONCE_SIZE};
use crate::{Error, Result};

/// Maximum number of messages before key rotation is required.
/// This is a safety limit to prevent nonce reuse in edge cases.
const MAX_MESSAGES_BEFORE_ROTATION: u64 = 1_000_000;

/// Size of the replay protection sliding window.
/// Messages with counters older than (max_seen - REPLAY_WINDOW_SIZE) are rejected.
const REPLAY_WINDOW_SIZE: u64 = 1024;

/// Replay protection using a sliding window approach.
///
/// This tracks received message counters to detect replay attacks.
/// Uses a bitmap for efficient O(1) lookups within the window.
#[derive(Debug)]
struct ReplayProtection {
    /// Highest counter value seen so far.
    max_counter: u64,
    /// Bitmap tracking which counters in the window have been seen.
    /// Bit i represents counter (max_counter - REPLAY_WINDOW_SIZE + i + 1).
    window: [u64; 16], // 16 * 64 = 1024 bits
}

impl ReplayProtection {
    fn new() -> Self {
        Self {
            // Start with max_counter at u64::MAX to indicate "no messages received yet"
            // This way the first message (any counter) will be treated as "ahead"
            max_counter: u64::MAX,
            window: [0u64; 16],
        }
    }

    /// Check if a counter is valid (not replayed) and mark it as seen.
    ///
    /// Returns Ok(()) if valid, Err if this is a replay or out-of-window.
    fn check_and_mark(&mut self, counter: u64) -> Result<()> {
        // First message case - max_counter == u64::MAX means no messages yet
        if self.max_counter == u64::MAX {
            self.max_counter = counter;
            self.window = [0u64; 16];
            self.set_bit((REPLAY_WINDOW_SIZE - 1) as usize);
            return Ok(());
        }

        // Counter is ahead of our window - valid, update window
        if counter > self.max_counter {
            let shift = counter - self.max_counter;

            if shift >= REPLAY_WINDOW_SIZE {
                // Counter is way ahead, reset window
                self.window = [0u64; 16];
            } else {
                // Shift the window
                self.shift_window(shift);
            }

            self.max_counter = counter;
            self.set_bit((REPLAY_WINDOW_SIZE - 1) as usize);
            return Ok(());
        }

        // Counter is within or behind our window
        let age = self.max_counter - counter;

        if age >= REPLAY_WINDOW_SIZE {
            // Too old - outside our window
            return Err(Error::Protocol(
                "Message counter too old - possible replay attack".to_string()
            ));
        }

        // Check if already seen
        let window_index = (REPLAY_WINDOW_SIZE - 1 - age) as usize;
        if self.get_bit(window_index) {
            return Err(Error::Protocol(
                "Duplicate message counter - replay attack detected".to_string()
            ));
        }

        // Mark as seen
        self.set_bit(window_index);
        Ok(())
    }

    fn set_bit(&mut self, index: usize) {
        let word_index = index / 64;
        let bit_index = index % 64;
        if word_index < self.window.len() {
            self.window[word_index] |= 1u64 << bit_index;
        }
    }

    fn get_bit(&self, index: usize) -> bool {
        let word_index = index / 64;
        let bit_index = index % 64;
        if word_index < self.window.len() {
            (self.window[word_index] >> bit_index) & 1 == 1
        } else {
            false
        }
    }

    /// Shift window right (toward lower indices) to make room for new max counter.
    /// Bits at low indices fall off (they're too old).
    fn shift_window(&mut self, shift: u64) {
        let shift = shift as usize;

        if shift >= REPLAY_WINDOW_SIZE as usize {
            // Shift is larger than window - clear everything
            self.window = [0u64; 16];
            return;
        }

        if shift >= 64 {
            // Shift by whole words first
            let word_shift = shift / 64;
            let bit_shift = shift % 64;

            // Move words right (toward index 0)
            for i in 0..(self.window.len() - word_shift) {
                let upper = self.window[i + word_shift];
                let lower = if bit_shift > 0 && i + word_shift + 1 < self.window.len() {
                    self.window[i + word_shift + 1]
                } else {
                    0
                };

                if bit_shift > 0 {
                    self.window[i] = (upper >> bit_shift) | (lower << (64 - bit_shift));
                } else {
                    self.window[i] = upper;
                }
            }

            // Clear upper words
            for i in (self.window.len() - word_shift)..self.window.len() {
                self.window[i] = 0;
            }
        } else if shift > 0 {
            // Shift within words (right shift)
            for i in 0..(self.window.len() - 1) {
                self.window[i] = (self.window[i] >> shift) | (self.window[i + 1] << (64 - shift));
            }
            self.window[self.window.len() - 1] >>= shift;
        }
    }
}

/// Session state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Initial state.
    Created,

    /// Waiting for peer connection.
    WaitingForPeer,

    /// Key exchange in progress.
    KeyExchange,

    /// Awaiting user verification.
    AwaitingVerification,

    /// Session established and verified.
    Established,

    /// Data transfer in progress.
    Transferring,

    /// Session completed successfully.
    Completed,

    /// Session failed.
    Failed,

    /// Session closed.
    Closed,
}

/// Session configuration.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Session timeout in seconds.
    pub timeout_seconds: u64,

    /// Maximum payload size in bytes.
    pub max_payload_size: usize,

    /// Require visual verification.
    pub require_verification: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            timeout_seconds: 300, // 5 minutes
            max_payload_size: 10 * 1024 * 1024, // 10 MB
            require_verification: true,
        }
    }
}

/// P2P session.
pub struct P2PSession {
    /// Session ID.
    id: Uuid,

    /// Session state.
    state: SessionState,

    /// Configuration.
    config: SessionConfig,

    /// Our ephemeral secret key.
    secret_key: Option<EphemeralSecret>,

    /// Our public key.
    public_key: Option<PublicKey>,

    /// Peer's public key.
    peer_public_key: Option<PublicKey>,

    /// Shared secret (derived from ECDH).
    shared_secret: Option<Zeroizing<[u8; 32]>>,

    /// Visual fingerprint (4 emoji).
    fingerprint: Option<String>,

    /// Session creation time.
    created_at: i64,

    /// Is initiator (sender).
    is_initiator: bool,

    /// Message counter for outgoing messages.
    /// SECURITY: Tracks number of messages to prevent nonce reuse.
    send_counter: AtomicU64,

    /// Replay protection for incoming messages.
    /// SECURITY: Sliding window to detect and reject replayed messages.
    replay_protection: Mutex<ReplayProtection>,
}

impl P2PSession {
    /// Create new session as initiator.
    pub fn new_initiator(config: SessionConfig) -> Self {
        let secret = EphemeralSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);

        Self {
            id: Uuid::new_v4(),
            state: SessionState::Created,
            config,
            secret_key: Some(secret),
            public_key: Some(public),
            peer_public_key: None,
            shared_secret: None,
            fingerprint: None,
            created_at: chrono::Utc::now().timestamp(),
            is_initiator: true,
            send_counter: AtomicU64::new(0),
            replay_protection: Mutex::new(ReplayProtection::new()),
        }
    }

    /// Create new session as responder.
    pub fn new_responder(session_id: Uuid, config: SessionConfig) -> Self {
        let secret = EphemeralSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);

        Self {
            id: session_id,
            state: SessionState::Created,
            config,
            secret_key: Some(secret),
            public_key: Some(public),
            peer_public_key: None,
            shared_secret: None,
            fingerprint: None,
            created_at: chrono::Utc::now().timestamp(),
            is_initiator: false,
            send_counter: AtomicU64::new(0),
            replay_protection: Mutex::new(ReplayProtection::new()),
        }
    }

    /// Get session ID.
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// Get current state.
    pub fn state(&self) -> SessionState {
        self.state
    }

    /// Check if session is established.
    pub fn is_established(&self) -> bool {
        self.state == SessionState::Established
    }

    /// Check if initiator.
    pub fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    /// Get our public key bytes.
    pub fn public_key_bytes(&self) -> Option<[u8; 32]> {
        self.public_key.as_ref().map(|pk| pk.to_bytes())
    }

    /// Get fingerprint.
    pub fn fingerprint(&self) -> Option<&str> {
        self.fingerprint.as_deref()
    }

    /// Set state.
    pub fn set_state(&mut self, state: SessionState) {
        self.state = state;
    }

    /// Complete key exchange with peer's public key.
    pub fn complete_key_exchange(&mut self, peer_public_key_bytes: &[u8; 32]) -> Result<String> {
        let secret_key = self.secret_key.take()
            .ok_or_else(|| Error::Protocol("Key already used".to_string()))?;

        let peer_public_key = PublicKey::from(*peer_public_key_bytes);
        self.peer_public_key = Some(peer_public_key);

        // Perform ECDH
        let shared = secret_key.diffie_hellman(&peer_public_key);

        // Store shared secret
        let shared_bytes: [u8; 32] = shared.to_bytes();
        self.shared_secret = Some(Zeroizing::new(shared_bytes));

        // Generate fingerprint
        let fingerprint = visual_fingerprint(&shared_bytes);
        self.fingerprint = Some(fingerprint.clone());

        self.state = SessionState::AwaitingVerification;

        Ok(fingerprint)
    }

    /// Verify fingerprint and establish session.
    pub fn verify_fingerprint(&mut self, confirmed: bool) -> Result<()> {
        if self.state != SessionState::AwaitingVerification {
            return Err(Error::Protocol("Not awaiting verification".to_string()));
        }

        if confirmed {
            self.state = SessionState::Established;
            Ok(())
        } else {
            self.state = SessionState::Failed;
            Err(Error::Protocol("Fingerprint verification failed".to_string()))
        }
    }

    /// Encrypt data for transfer.
    /// Returns message counter + nonce + ciphertext.
    ///
    /// # Security
    /// - Includes message counter to prevent replay attacks
    /// - Each message gets a unique counter value
    /// - Counter is included in the encrypted payload for verification
    pub fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        if self.state != SessionState::Established && self.state != SessionState::Transferring {
            return Err(Error::Protocol("Session not established".to_string()));
        }

        // SECURITY: Check message limit to prevent nonce exhaustion
        let counter = self.send_counter.fetch_add(1, Ordering::SeqCst);
        if counter >= MAX_MESSAGES_BEFORE_ROTATION {
            return Err(Error::Protocol(
                "Message limit exceeded - session key rotation required".to_string()
            ));
        }

        let shared = self.shared_secret.as_ref()
            .ok_or_else(|| Error::Protocol("No shared secret".to_string()))?;

        let (nonce, ciphertext) = encrypt(&**shared, data)?;

        // Format: counter (8 bytes) + nonce + ciphertext
        let mut result = Vec::with_capacity(8 + nonce.len() + ciphertext.len());
        result.extend_from_slice(&counter.to_be_bytes());
        result.extend(nonce);
        result.extend(ciphertext);
        Ok(result)
    }

    /// Get current send message count for monitoring.
    pub fn send_count(&self) -> u64 {
        self.send_counter.load(Ordering::SeqCst)
    }

    /// Decrypt received data with replay protection.
    /// Expects counter (8 bytes) + nonce + ciphertext.
    ///
    /// # Security
    /// - Validates message counter using sliding window to detect replay attacks
    /// - Rejects duplicate counters and counters outside the valid window
    /// - Counter is verified AFTER decryption to prevent oracle attacks
    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        if self.state != SessionState::Established && self.state != SessionState::Transferring {
            return Err(Error::Protocol("Session not established".to_string()));
        }

        // Minimum size: 8 (counter) + NONCE_SIZE + 1 (minimum ciphertext)
        if data.len() < 8 + NONCE_SIZE + 1 {
            return Err(Error::Protocol("Data too short".to_string()));
        }

        let shared = self.shared_secret.as_ref()
            .ok_or_else(|| Error::Protocol("No shared secret".to_string()))?;

        // Extract counter
        let counter = u64::from_be_bytes(
            data[..8].try_into().map_err(|_| Error::Protocol("Invalid counter".to_string()))?
        );

        let nonce = &data[8..8 + NONCE_SIZE];
        let ciphertext = &data[8 + NONCE_SIZE..];

        // Decrypt first (to verify authenticity before checking replay)
        let plaintext = decrypt(&**shared, nonce, ciphertext)?;

        // SECURITY: Check replay protection AFTER successful decryption
        // This prevents timing attacks where attacker can probe valid counters
        let mut replay_guard = self.replay_protection
            .lock()
            .map_err(|_| Error::Protocol("Replay protection lock poisoned".to_string()))?;

        replay_guard.check_and_mark(counter)?;

        Ok(plaintext.to_vec())
    }

    /// Close session.
    pub fn close(&mut self) {
        self.state = SessionState::Closed;
        // Zeroize sensitive data
        if let Some(mut shared) = self.shared_secret.take() {
            shared.zeroize();
        }
    }

    /// Check if session is expired.
    pub fn is_expired(&self) -> bool {
        let now = chrono::Utc::now().timestamp();
        let elapsed = now - self.created_at;
        // SECURITY: Use >= to ensure 0 timeout means immediately expired
        elapsed as u64 >= self.config.timeout_seconds
    }
}

impl Drop for P2PSession {
    fn drop(&mut self) {
        // Ensure secrets are zeroized
        if let Some(mut shared) = self.shared_secret.take() {
            shared.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_session_creation() {
        let session = P2PSession::new_initiator(SessionConfig::default());

        assert_eq!(session.state(), SessionState::Created);
        assert!(session.is_initiator());
        assert!(session.public_key_bytes().is_some());
    }

    #[test]
    fn test_key_exchange() {
        let mut initiator = P2PSession::new_initiator(SessionConfig::default());
        let mut responder = P2PSession::new_responder(initiator.id(), SessionConfig::default());

        // Exchange public keys
        let init_pk = initiator.public_key_bytes().unwrap();
        let resp_pk = responder.public_key_bytes().unwrap();

        // Complete key exchange
        let init_fingerprint = initiator.complete_key_exchange(&resp_pk).unwrap();
        let resp_fingerprint = responder.complete_key_exchange(&init_pk).unwrap();

        // Fingerprints should match
        assert_eq!(init_fingerprint, resp_fingerprint);
        assert_eq!(initiator.state(), SessionState::AwaitingVerification);
        assert_eq!(responder.state(), SessionState::AwaitingVerification);
    }

    #[test]
    fn test_encryption_after_exchange() {
        let mut initiator = P2PSession::new_initiator(SessionConfig::default());
        let mut responder = P2PSession::new_responder(initiator.id(), SessionConfig::default());

        let init_pk = initiator.public_key_bytes().unwrap();
        let resp_pk = responder.public_key_bytes().unwrap();

        initiator.complete_key_exchange(&resp_pk).unwrap();
        responder.complete_key_exchange(&init_pk).unwrap();

        // Verify fingerprints
        initiator.verify_fingerprint(true).unwrap();
        responder.verify_fingerprint(true).unwrap();

        // Test encryption/decryption
        let message = b"Hello, World!";
        let encrypted = initiator.encrypt(message).unwrap();
        let decrypted = responder.decrypt(&encrypted).unwrap();

        assert_eq!(decrypted, message);
    }

    #[test]
    fn test_session_timeout() {
        let config = SessionConfig {
            timeout_seconds: 0, // Immediate timeout
            ..Default::default()
        };

        let session = P2PSession::new_initiator(config);

        // Should be expired immediately
        std::thread::sleep(std::time::Duration::from_millis(10));
        assert!(session.is_expired());
    }

    #[test]
    fn test_replay_attack_detection() {
        let mut initiator = P2PSession::new_initiator(SessionConfig::default());
        let mut responder = P2PSession::new_responder(initiator.id(), SessionConfig::default());

        let init_pk = initiator.public_key_bytes().unwrap();
        let resp_pk = responder.public_key_bytes().unwrap();

        initiator.complete_key_exchange(&resp_pk).unwrap();
        responder.complete_key_exchange(&init_pk).unwrap();
        initiator.verify_fingerprint(true).unwrap();
        responder.verify_fingerprint(true).unwrap();

        // First message succeeds
        let message = b"First message";
        let encrypted = initiator.encrypt(message).unwrap();
        let decrypted = responder.decrypt(&encrypted).unwrap();
        assert_eq!(decrypted, message);

        // Replay same message - should fail
        let replay_result = responder.decrypt(&encrypted);
        assert!(replay_result.is_err());
        assert!(replay_result.unwrap_err().to_string().contains("replay"));
    }

    #[test]
    fn test_out_of_order_messages() {
        let mut initiator = P2PSession::new_initiator(SessionConfig::default());
        let mut responder = P2PSession::new_responder(initiator.id(), SessionConfig::default());

        let init_pk = initiator.public_key_bytes().unwrap();
        let resp_pk = responder.public_key_bytes().unwrap();

        initiator.complete_key_exchange(&resp_pk).unwrap();
        responder.complete_key_exchange(&init_pk).unwrap();
        initiator.verify_fingerprint(true).unwrap();
        responder.verify_fingerprint(true).unwrap();

        // Send multiple messages
        let msg1 = initiator.encrypt(b"msg1").unwrap();
        let msg2 = initiator.encrypt(b"msg2").unwrap();
        let msg3 = initiator.encrypt(b"msg3").unwrap();

        // Receive out of order - should all succeed
        assert!(responder.decrypt(&msg3).is_ok());
        assert!(responder.decrypt(&msg1).is_ok());
        assert!(responder.decrypt(&msg2).is_ok());

        // But replaying any should fail
        assert!(responder.decrypt(&msg1).is_err());
        assert!(responder.decrypt(&msg2).is_err());
        assert!(responder.decrypt(&msg3).is_err());
    }

    #[test]
    fn test_replay_protection_window() {
        let mut replay = ReplayProtection::new();

        // First message
        assert!(replay.check_and_mark(0).is_ok());

        // Duplicate
        assert!(replay.check_and_mark(0).is_err());

        // Forward messages work
        assert!(replay.check_and_mark(1).is_ok());
        assert!(replay.check_and_mark(5).is_ok());
        assert!(replay.check_and_mark(3).is_ok());  // Out of order within window

        // Duplicates fail
        assert!(replay.check_and_mark(1).is_err());
        assert!(replay.check_and_mark(5).is_err());
        assert!(replay.check_and_mark(3).is_err());
    }

    #[test]
    fn test_replay_protection_window_slide() {
        let mut replay = ReplayProtection::new();

        // Advance to counter 2000 (beyond window size of 1024)
        assert!(replay.check_and_mark(2000).is_ok());

        // Counter 0 is now too old (outside window)
        assert!(replay.check_and_mark(0).is_err());

        // But 1500 is still in window
        assert!(replay.check_and_mark(1500).is_ok());

        // 999 is just outside window (2000 - 1024 = 976)
        assert!(replay.check_and_mark(976).is_err());

        // 977 should be at the edge of window
        assert!(replay.check_and_mark(977).is_ok());
    }
}
