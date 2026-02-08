//! P2P message types.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// P2P message wrapper.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2PMessage {
    /// Message type.
    #[serde(rename = "type")]
    pub msg_type: P2PMessageType,

    /// Session ID.
    pub session_id: Uuid,

    /// Message payload (encrypted for data messages).
    pub payload: Vec<u8>,

    /// Timestamp (Unix epoch milliseconds).
    pub timestamp: i64,
}

/// Message types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum P2PMessageType {
    /// Initial handshake from responder.
    Hello,

    /// Key exchange - contains public key.
    KeyExchange,

    /// Key exchange acknowledgment.
    KeyExchangeAck,

    /// Encrypted data payload.
    Data,

    /// Acknowledgment of received data.
    DataAck,

    /// Error message.
    Error,

    /// Session termination.
    Close,
}

/// Payload types for data messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadType {
    /// Single password entry.
    SingleEntry,

    /// Multiple entries (bulk transfer).
    BulkEntries,

    /// Full vault export.
    VaultExport,

    /// TOTP account only.
    TotpOnly,
}

/// Decrypted payload content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2PPayload {
    /// Payload type.
    pub payload_type: PayloadType,

    /// Number of entries.
    pub entry_count: u32,

    /// Serialized entries (JSON).
    pub entries_json: String,

    /// Optional metadata.
    pub metadata: Option<PayloadMetadata>,
}

/// Payload metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadMetadata {
    /// Sender device ID.
    pub device_id: String,

    /// Sender device name.
    pub device_name: String,

    /// Transfer timestamp.
    pub transfer_time: i64,
}

impl P2PMessage {
    /// Create a new message.
    pub fn new(msg_type: P2PMessageType, session_id: Uuid, payload: Vec<u8>) -> Self {
        Self {
            msg_type,
            session_id,
            payload,
            timestamp: chrono::Utc::now().timestamp_millis(),
        }
    }

    /// Create hello message.
    pub fn hello(session_id: Uuid) -> Self {
        Self::new(P2PMessageType::Hello, session_id, vec![])
    }

    /// Create key exchange message.
    pub fn key_exchange(session_id: Uuid, public_key: &[u8]) -> Self {
        Self::new(P2PMessageType::KeyExchange, session_id, public_key.to_vec())
    }

    /// Create key exchange acknowledgment.
    pub fn key_exchange_ack(session_id: Uuid, public_key: &[u8]) -> Self {
        Self::new(P2PMessageType::KeyExchangeAck, session_id, public_key.to_vec())
    }

    /// Create data message.
    pub fn data(session_id: Uuid, encrypted_payload: Vec<u8>) -> Self {
        Self::new(P2PMessageType::Data, session_id, encrypted_payload)
    }

    /// Create data acknowledgment.
    pub fn data_ack(session_id: Uuid) -> Self {
        Self::new(P2PMessageType::DataAck, session_id, vec![])
    }

    /// Create error message.
    pub fn error(session_id: Uuid, error: &str) -> Self {
        Self::new(P2PMessageType::Error, session_id, error.as_bytes().to_vec())
    }

    /// Create close message.
    pub fn close(session_id: Uuid) -> Self {
        Self::new(P2PMessageType::Close, session_id, vec![])
    }

    /// Serialize to JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Deserialize from JSON.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

impl P2PPayload {
    /// Create new payload.
    pub fn new(
        payload_type: PayloadType,
        entries_json: String,
        entry_count: u32,
        metadata: Option<PayloadMetadata>,
    ) -> Self {
        Self {
            payload_type,
            entry_count,
            entries_json,
            metadata,
        }
    }

    /// Serialize to bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_message_serialization() {
        let session_id = Uuid::new_v4();
        let msg = P2PMessage::hello(session_id);

        let json = msg.to_json().unwrap();
        let parsed = P2PMessage::from_json(&json).unwrap();

        assert_eq!(parsed.msg_type, P2PMessageType::Hello);
        assert_eq!(parsed.session_id, session_id);
    }

    #[test]
    fn test_key_exchange_message() {
        let session_id = Uuid::new_v4();
        let public_key = vec![1, 2, 3, 4, 5];

        let msg = P2PMessage::key_exchange(session_id, &public_key);

        assert_eq!(msg.msg_type, P2PMessageType::KeyExchange);
        assert_eq!(msg.payload, public_key);
    }

    #[test]
    fn test_payload_serialization() {
        let payload = P2PPayload::new(
            PayloadType::SingleEntry,
            r#"{"password": "secret"}"#.to_string(),
            1,
            None,
        );

        let bytes = payload.to_bytes().unwrap();
        let parsed = P2PPayload::from_bytes(&bytes).unwrap();

        assert_eq!(parsed.payload_type, PayloadType::SingleEntry);
        assert_eq!(parsed.entry_count, 1);
    }
}
