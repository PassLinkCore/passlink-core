//! Protocol message types.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Signaling message types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageType {
    /// Create new session (Web → Server).
    SessionCreate,
    /// Join existing session (Mobile → Server).
    SessionJoin,
    /// Peer joined notification (Server → Client).
    PeerJoined,
    /// ICE candidate exchange.
    IceCandidate,
    /// SDP offer (for WebRTC).
    SdpOffer,
    /// SDP answer (for WebRTC).
    SdpAnswer,
    /// Encrypted data message.
    Data,
    /// Acknowledgment.
    Ack,
    /// Keep-alive ping.
    Ping,
    /// Keep-alive pong.
    Pong,
    /// Close session.
    Close,
    /// Error occurred.
    Error,
}

/// Signaling protocol message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalingMessage {
    /// Message type.
    #[serde(rename = "type")]
    pub msg_type: MessageType,

    /// Session identifier.
    pub session_id: String,

    /// Message payload (type-dependent).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,

    /// Unix timestamp (milliseconds).
    pub timestamp: u64,
}

impl SignalingMessage {
    /// Create new message.
    pub fn new(msg_type: MessageType, session_id: impl Into<String>) -> Self {
        // SECURITY: Handle system clock edge cases gracefully
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        Self {
            msg_type,
            session_id: session_id.into(),
            payload: None,
            timestamp,
        }
    }

    /// Add payload.
    ///
    /// # Panics
    ///
    /// This method will panic if the payload cannot be serialized to JSON.
    /// This should only happen with types that have custom Serialize implementations
    /// that return errors. For standard types and serde_json::json! values, this is safe.
    pub fn with_payload(mut self, payload: impl Serialize) -> Self {
        // Note: serde_json::to_value can only fail for:
        // 1. Maps with non-string keys
        // 2. Custom Serialize implementations that return errors
        // For our use cases (json! macro and simple structs), this is infallible.
        self.payload = Some(
            serde_json::to_value(payload)
                .expect("payload serialization failed - this is a bug")
        );
        self
    }

    /// Try to add payload, returning None if serialization fails.
    pub fn try_with_payload(mut self, payload: impl Serialize) -> Option<Self> {
        self.payload = serde_json::to_value(payload).ok();
        if self.payload.is_some() {
            Some(self)
        } else {
            None
        }
    }

    /// Create session_create message.
    pub fn session_create(session_id: &str, public_key: &str, client_type: &str) -> Self {
        Self::new(MessageType::SessionCreate, session_id)
            .with_payload(serde_json::json!({
                "public_key": public_key,
                "client_type": client_type,
            }))
    }

    /// Create session_join message.
    pub fn session_join(session_id: &str, public_key: &str, client_type: &str) -> Self {
        Self::new(MessageType::SessionJoin, session_id)
            .with_payload(serde_json::json!({
                "public_key": public_key,
                "client_type": client_type,
            }))
    }

    /// Create peer_joined message.
    pub fn peer_joined(session_id: &str, peer_public_key: &str) -> Self {
        Self::new(MessageType::PeerJoined, session_id)
            .with_payload(serde_json::json!({
                "peer_public_key": peer_public_key,
            }))
    }

    /// Create data message.
    pub fn data(session_id: &str, encrypted: &str, nonce: &str, message_id: &str) -> Self {
        Self::new(MessageType::Data, session_id)
            .with_payload(serde_json::json!({
                "id": message_id,
                "encrypted": encrypted,
                "nonce": nonce,
            }))
    }

    /// Create ACK message.
    pub fn ack(session_id: &str, message_id: &str) -> Self {
        Self::new(MessageType::Ack, session_id)
            .with_payload(serde_json::json!({
                "message_id": message_id,
            }))
    }

    /// Create ping message.
    pub fn ping(session_id: &str) -> Self {
        Self::new(MessageType::Ping, session_id)
    }

    /// Create pong message.
    pub fn pong(session_id: &str) -> Self {
        Self::new(MessageType::Pong, session_id)
    }

    /// Create close message.
    pub fn close(session_id: &str) -> Self {
        Self::new(MessageType::Close, session_id)
    }

    /// Create error message.
    pub fn error(session_id: &str, code: u16, message: &str) -> Self {
        Self::new(MessageType::Error, session_id)
            .with_payload(serde_json::json!({
                "code": code,
                "message": message,
            }))
    }
}

/// Data channel message types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DataType {
    /// Plain text.
    Text,
    /// Password credential.
    Credential,
    /// TOTP code.
    Totp,
    /// Acknowledgment.
    Ack,
}

/// Encrypted data message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataMessage {
    /// Message ID.
    pub id: String,

    /// Data type.
    #[serde(rename = "type")]
    pub data_type: DataType,

    /// Base64-encoded ciphertext.
    pub encrypted: String,

    /// Base64-encoded nonce.
    pub nonce: String,
}

impl DataMessage {
    /// Create new data message.
    pub fn new(data_type: DataType, encrypted: String, nonce: String) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            data_type,
            encrypted,
            nonce,
        }
    }
}

/// Credential payload (plaintext, before encryption).
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CredentialPayload {
    /// Service name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,

    /// Username.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,

    /// Password.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,

    /// URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,

    /// Notes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl CredentialPayload {
    /// Create from credential.
    pub fn from_credential(
        service: &str,
        username: &str,
        password: &str,
        url: Option<&str>,
    ) -> Self {
        Self {
            service: Some(service.to_string()),
            username: Some(username.to_string()),
            password: Some(password.to_string()),
            url: url.map(|s| s.to_string()),
            notes: None,
        }
    }
}

/// TOTP payload.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TotpPayload {
    /// TOTP code (6-8 digits).
    pub code: String,

    /// Service name.
    pub service: String,

    /// Seconds remaining until code expires.
    #[zeroize(skip)]
    pub remaining_seconds: u32,
}

impl TotpPayload {
    /// Create from TOTP code.
    pub fn new(code: String, service: String, remaining_seconds: u32) -> Self {
        Self {
            code,
            service,
            remaining_seconds,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signaling_message_serialize() {
        let msg = SignalingMessage::session_create("abc123", "base64key", "web");

        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("session_create"));
        assert!(json.contains("abc123"));
    }

    #[test]
    fn test_data_message() {
        let msg = DataMessage::new(
            DataType::Credential,
            "encrypted_data".to_string(),
            "nonce123".to_string(),
        );

        assert!(!msg.id.is_empty());
        assert_eq!(msg.data_type, DataType::Credential);
    }

    #[test]
    fn test_credential_payload_zeroize() {
        let payload = CredentialPayload::from_credential(
            "Test",
            "user",
            "secret_password",
            Some("https://example.com"),
        );

        // Just verify it compiles and doesn't panic
        drop(payload);
    }
}
