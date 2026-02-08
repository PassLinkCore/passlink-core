//! P2P initiator (sender) implementation.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use base64::Engine;

use crate::{Error, Result};
use super::session::{P2PSession, SessionConfig, SessionState};
use super::messages::{P2PMessage, P2PPayload};

/// QR code data for initiator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitiatorQR {
    /// Protocol version.
    pub version: u8,

    /// Session ID.
    pub session_id: Uuid,

    /// Initiator's public key (32 bytes, base64).
    pub public_key: String,

    /// Connection addresses.
    pub addresses: Vec<String>,

    /// Connection port.
    pub port: u16,

    /// Optional encryption hint.
    pub hint: Option<String>,
}

impl InitiatorQR {
    /// Create QR data for session.
    pub fn new(
        session: &P2PSession,
        addresses: Vec<String>,
        port: u16,
    ) -> Result<Self> {
        let public_key_bytes = session.public_key_bytes()
            .ok_or_else(|| Error::Protocol("No public key".to_string()))?;

        Ok(Self {
            version: 1,
            session_id: session.id(),
            public_key: base64::engine::general_purpose::STANDARD.encode(public_key_bytes),
            addresses,
            port,
            hint: None,
        })
    }

    /// Encode to JSON for QR code.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self)
            .map_err(|e| Error::Serialization(e.to_string()))
    }

    /// Decode from JSON.
    pub fn from_json(json: &str) -> Result<Self> {
        serde_json::from_str(json)
            .map_err(|e| Error::Serialization(e.to_string()))
    }

    /// Get public key bytes.
    pub fn public_key_bytes(&self) -> Result<[u8; 32]> {
        let bytes = base64::engine::general_purpose::STANDARD.decode(&self.public_key)
            .map_err(|e| Error::Protocol(format!("Invalid public key: {}", e)))?;

        if bytes.len() != 32 {
            return Err(Error::Protocol("Invalid public key length".to_string()));
        }

        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(arr)
    }
}

/// P2P initiator (the device that starts the transfer).
pub struct P2PInitiator {
    session: P2PSession,
    bind_addresses: Vec<String>,
    port: u16,
}

impl P2PInitiator {
    /// Create new initiator.
    pub fn new(config: SessionConfig) -> Self {
        Self {
            session: P2PSession::new_initiator(config),
            bind_addresses: Vec::new(),
            port: 0,
        }
    }

    /// Get session reference.
    pub fn session(&self) -> &P2PSession {
        &self.session
    }

    /// Get mutable session reference.
    pub fn session_mut(&mut self) -> &mut P2PSession {
        &mut self.session
    }

    /// Set bind addresses (discovered local IPs).
    pub fn set_addresses(&mut self, addresses: Vec<String>, port: u16) {
        self.bind_addresses = addresses;
        self.port = port;
    }

    /// Generate QR code data.
    pub fn generate_qr(&self) -> Result<InitiatorQR> {
        if self.bind_addresses.is_empty() {
            return Err(Error::Protocol("No bind addresses set".to_string()));
        }

        InitiatorQR::new(&self.session, self.bind_addresses.clone(), self.port)
    }

    /// Handle incoming connection and key exchange.
    pub fn handle_connection(&mut self, peer_public_key: &[u8; 32]) -> Result<String> {
        self.session.set_state(SessionState::KeyExchange);
        self.session.complete_key_exchange(peer_public_key)
    }

    /// Confirm fingerprint verification.
    pub fn confirm_verification(&mut self) -> Result<()> {
        self.session.verify_fingerprint(true)
    }

    /// Reject fingerprint verification.
    pub fn reject_verification(&mut self) -> Result<()> {
        self.session.verify_fingerprint(false)
    }

    /// Send payload.
    pub fn send_payload(&mut self, payload: P2PPayload) -> Result<P2PMessage> {
        if !self.session.is_established() {
            return Err(Error::Protocol("Session not established".to_string()));
        }

        self.session.set_state(SessionState::Transferring);

        let payload_bytes = payload.to_bytes()
            .map_err(|e| Error::Serialization(e.to_string()))?;

        let encrypted = self.session.encrypt(&payload_bytes)?;

        Ok(P2PMessage::data(self.session.id(), encrypted))
    }

    /// Handle data acknowledgment.
    pub fn handle_ack(&mut self) {
        self.session.set_state(SessionState::Completed);
    }

    /// Close session.
    pub fn close(&mut self) {
        self.session.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qr_generation() {
        let mut initiator = P2PInitiator::new(SessionConfig::default());
        initiator.set_addresses(vec!["192.168.1.1".to_string()], 12345);

        let qr = initiator.generate_qr().unwrap();

        assert_eq!(qr.version, 1);
        assert_eq!(qr.port, 12345);
        assert!(!qr.addresses.is_empty());
    }

    #[test]
    fn test_qr_serialization() {
        let mut initiator = P2PInitiator::new(SessionConfig::default());
        initiator.set_addresses(vec!["192.168.1.1".to_string()], 12345);

        let qr = initiator.generate_qr().unwrap();
        let json = qr.to_json().unwrap();
        let parsed = InitiatorQR::from_json(&json).unwrap();

        assert_eq!(parsed.session_id, qr.session_id);
        assert_eq!(parsed.public_key, qr.public_key);
    }

    #[test]
    fn test_public_key_extraction() {
        let mut initiator = P2PInitiator::new(SessionConfig::default());
        initiator.set_addresses(vec!["192.168.1.1".to_string()], 12345);

        let qr = initiator.generate_qr().unwrap();
        let pk_bytes = qr.public_key_bytes().unwrap();

        assert_eq!(pk_bytes.len(), 32);
    }
}
