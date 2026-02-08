//! Secure transfer sender.

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::encrypt_with_aad;
use crate::models::EntryMetadata;
use crate::protocol::{BridgeSession, DataMessage, DataType};
use crate::{Error, Result};

use super::{TransferPayload, TransferType};

/// Transfer request - requires explicit user confirmation.
#[derive(Debug)]
pub struct TransferRequest {
    /// Entry ID to transfer.
    pub entry_id: Uuid,
    /// Entry metadata (for display).
    pub metadata: EntryMetadata,
    /// Session fingerprint for verification.
    pub fingerprint: [String; 4],
    /// Peer info for display.
    pub peer_description: String,
}

impl TransferRequest {
    /// Create transfer request.
    pub fn new(
        entry_id: Uuid,
        metadata: EntryMetadata,
        session: &BridgeSession,
    ) -> Result<Self> {
        let fingerprint = session
            .fingerprint()
            .ok_or(Error::InvalidInput("Session not connected".to_string()))?
            .clone();

        let peer_desc = session
            .peer()
            .map(|p| format!("{} client", p.client_type))
            .unwrap_or_else(|| "Unknown".to_string());

        Ok(Self {
            entry_id,
            metadata,
            fingerprint,
            peer_description: peer_desc,
        })
    }

    /// Get confirmation message for UI.
    pub fn confirmation_message(&self) -> String {
        format!(
            "Send '{}' to {}?\n\nFingerprint: {} {} {} {}",
            self.metadata.service_name,
            self.peer_description,
            self.fingerprint[0],
            self.fingerprint[1],
            self.fingerprint[2],
            self.fingerprint[3],
        )
    }
}

/// Result of a transfer.
#[derive(Debug)]
pub struct TransferResult {
    /// Message ID.
    pub message_id: String,
    /// Whether transfer was acknowledged.
    pub acknowledged: bool,
    /// Transfer duration in milliseconds.
    pub duration_ms: u64,
}

/// Secure transfer handler.
///
/// Encrypts payloads with session key and produces ready-to-send messages.
pub struct SecureTransfer;

impl SecureTransfer {
    /// Encrypt payload for transfer.
    ///
    /// # Security
    ///
    /// 1. Serializes payload to JSON (in Zeroizing buffer)
    /// 2. Encrypts with session key using AAD (message ID)
    /// 3. Zeroizes plaintext immediately
    /// 4. Returns encrypted message ready for sending
    pub fn encrypt_payload(
        session: &BridgeSession,
        payload: TransferPayload,
    ) -> Result<DataMessage> {
        // Get session key
        let session_key = session.session_key()?;

        // Serialize payload
        let json = payload.to_json()?;
        let message_id = payload.message_id().to_string();

        // Determine data type
        let data_type = match payload.transfer_type {
            TransferType::Credential => DataType::Credential,
            TransferType::Totp => DataType::Totp,
            TransferType::Text => DataType::Text,
        };

        // Encrypt with AAD (message ID prevents replay)
        let (nonce, ciphertext) = encrypt_with_aad(
            &*session_key,
            json.as_bytes(),
            message_id.as_bytes(),
        )?;

        // json is automatically zeroized when dropped

        // Encode for transport
        use base64::Engine;
        let encrypted_b64 = base64::engine::general_purpose::STANDARD.encode(&ciphertext);
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(&nonce);

        Ok(DataMessage {
            id: message_id,
            data_type,
            encrypted: encrypted_b64,
            nonce: nonce_b64,
        })
    }

    /// Decrypt received message.
    ///
    /// Returns the payload wrapped in Zeroizing for automatic cleanup.
    pub fn decrypt_message(
        session: &BridgeSession,
        message: &DataMessage,
    ) -> Result<Zeroizing<TransferPayload>> {
        use crate::crypto::decrypt_with_aad;

        // Get session key
        let session_key = session.session_key()?;

        // Decode from base64
        use base64::Engine;
        let ciphertext = base64::engine::general_purpose::STANDARD
            .decode(&message.encrypted)?;
        let nonce = base64::engine::general_purpose::STANDARD
            .decode(&message.nonce)?;

        // Decrypt with AAD verification
        let plaintext = decrypt_with_aad(
            &*session_key,
            &nonce,
            &ciphertext,
            message.id.as_bytes(),
        )?;

        // Deserialize
        let payload: TransferPayload = serde_json::from_slice(&plaintext)?;

        Ok(Zeroizing::new(payload))
    }

    /// Create ACK message for received data.
    pub fn create_ack(session_id: &str, message_id: &str) -> crate::protocol::SignalingMessage {
        crate::protocol::SignalingMessage::ack(session_id, message_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_keypair;
    use crate::models::Credential;

    fn setup_connected_session() -> BridgeSession {
        let mut session = BridgeSession::new();
        let peer = generate_keypair();
        session.on_peer_joined(peer.public, "test".to_string()).unwrap();
        session
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        // Setup two connected sessions
        let mut session1 = BridgeSession::new();
        let mut session2 = BridgeSession::join(session1.id());

        let pub1 = session1.public_key().clone();
        let pub2 = session2.public_key().clone();

        session1.on_peer_joined(pub2, "mobile".to_string()).unwrap();
        session2.on_peer_joined(pub1, "web".to_string()).unwrap();

        // Create payload
        let cred = Credential::new("user@test.com", "supersecret");
        let payload = TransferPayload::from_credential("TestService", &cred);
        let original_password = payload.password.clone();

        // Encrypt on session1
        let encrypted = SecureTransfer::encrypt_payload(&session1, payload).unwrap();

        // Decrypt on session2
        let decrypted = SecureTransfer::decrypt_message(&session2, &encrypted).unwrap();

        assert_eq!(decrypted.password, original_password);
        assert_eq!(decrypted.username, Some("user@test.com".to_string()));
    }

    #[test]
    fn test_transfer_request() {
        let session = setup_connected_session();

        let metadata = EntryMetadata::new_password("GitHub");
        let request = TransferRequest::new(metadata.id, metadata.clone(), &session).unwrap();

        assert_eq!(request.metadata.service_name, "GitHub");
        assert_eq!(request.fingerprint.len(), 4);
    }

    #[test]
    fn test_confirmation_message() {
        let session = setup_connected_session();

        let metadata = EntryMetadata::new_password("GitHub");
        let request = TransferRequest::new(metadata.id, metadata, &session).unwrap();

        let msg = request.confirmation_message();
        assert!(msg.contains("GitHub"));
        assert!(msg.contains("Fingerprint"));
    }

    #[test]
    fn test_wrong_session_cannot_decrypt() {
        let session1 = setup_connected_session();
        let session2 = setup_connected_session(); // Different session!

        let payload = TransferPayload::text("secret".to_string());
        let encrypted = SecureTransfer::encrypt_payload(&session1, payload).unwrap();

        // Try to decrypt with different session
        let result = SecureTransfer::decrypt_message(&session2, &encrypted);
        assert!(result.is_err());
    }

    #[test]
    fn test_tampered_message_fails() {
        let mut session1 = BridgeSession::new();
        let mut session2 = BridgeSession::join(session1.id());

        let pub1 = session1.public_key().clone();
        let pub2 = session2.public_key().clone();

        session1.on_peer_joined(pub2, "mobile".to_string()).unwrap();
        session2.on_peer_joined(pub1, "web".to_string()).unwrap();

        let payload = TransferPayload::text("secret".to_string());
        let mut encrypted = SecureTransfer::encrypt_payload(&session1, payload).unwrap();

        // Tamper with the message ID (AAD)
        encrypted.id = "tampered-id".to_string();

        let result = SecureTransfer::decrypt_message(&session2, &encrypted);
        assert!(result.is_err());
    }
}
