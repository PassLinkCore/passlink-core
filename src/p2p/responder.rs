//! P2P responder (receiver) implementation.

use crate::{Error, Result};
use super::session::{P2PSession, SessionConfig, SessionState};
use super::initiator::InitiatorQR;
use super::messages::{P2PMessage, P2PPayload};

/// Connection info parsed from QR.
#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    /// Session ID.
    pub session_id: uuid::Uuid,

    /// Initiator's public key.
    pub initiator_public_key: [u8; 32],

    /// Connection addresses to try.
    pub addresses: Vec<String>,

    /// Connection port.
    pub port: u16,
}

impl ConnectionInfo {
    /// Parse from QR data.
    pub fn from_qr(qr: &InitiatorQR) -> Result<Self> {
        Ok(Self {
            session_id: qr.session_id,
            initiator_public_key: qr.public_key_bytes()?,
            addresses: qr.addresses.clone(),
            port: qr.port,
        })
    }

    /// Get socket addresses.
    pub fn socket_addresses(&self) -> Vec<std::net::SocketAddr> {
        self.addresses
            .iter()
            .filter_map(|addr| {
                format!("{}:{}", addr, self.port).parse().ok()
            })
            .collect()
    }
}

/// P2P responder (the device that receives the transfer).
pub struct P2PResponder {
    session: P2PSession,
    connection_info: Option<ConnectionInfo>,
}

impl P2PResponder {
    /// Create new responder from scanned QR.
    pub fn from_qr(qr: &InitiatorQR, config: SessionConfig) -> Result<Self> {
        let connection_info = ConnectionInfo::from_qr(qr)?;

        Ok(Self {
            session: P2PSession::new_responder(connection_info.session_id, config),
            connection_info: Some(connection_info),
        })
    }

    /// Get session reference.
    pub fn session(&self) -> &P2PSession {
        &self.session
    }

    /// Get mutable session reference.
    pub fn session_mut(&mut self) -> &mut P2PSession {
        &mut self.session
    }

    /// Get connection info.
    pub fn connection_info(&self) -> Option<&ConnectionInfo> {
        self.connection_info.as_ref()
    }

    /// Get our public key for sending to initiator.
    pub fn public_key_bytes(&self) -> Option<[u8; 32]> {
        self.session.public_key_bytes()
    }

    /// Complete key exchange with initiator's public key.
    pub fn complete_key_exchange(&mut self) -> Result<String> {
        let conn_info = self.connection_info.as_ref()
            .ok_or_else(|| Error::Protocol("No connection info".to_string()))?;

        self.session.set_state(SessionState::KeyExchange);
        self.session.complete_key_exchange(&conn_info.initiator_public_key)
    }

    /// Confirm fingerprint verification.
    pub fn confirm_verification(&mut self) -> Result<()> {
        self.session.verify_fingerprint(true)
    }

    /// Reject fingerprint verification.
    pub fn reject_verification(&mut self) -> Result<()> {
        self.session.verify_fingerprint(false)
    }

    /// Receive and decrypt payload.
    pub fn receive_payload(&self, message: &P2PMessage) -> Result<P2PPayload> {
        if !self.session.is_established() {
            return Err(Error::Protocol("Session not established".to_string()));
        }

        let decrypted = self.session.decrypt(&message.payload)?;

        P2PPayload::from_bytes(&decrypted)
            .map_err(|e| Error::Serialization(e.to_string()))
    }

    /// Create acknowledgment message.
    pub fn create_ack(&self) -> P2PMessage {
        P2PMessage::data_ack(self.session.id())
    }

    /// Close session.
    pub fn close(&mut self) {
        self.session.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::initiator::P2PInitiator;
    use super::super::messages::PayloadType;

    fn create_test_qr() -> InitiatorQR {
        let mut initiator = P2PInitiator::new(SessionConfig::default());
        initiator.set_addresses(vec!["192.168.1.1".to_string()], 12345);
        initiator.generate_qr().unwrap()
    }

    #[test]
    fn test_responder_creation() {
        let qr = create_test_qr();
        let responder = P2PResponder::from_qr(&qr, SessionConfig::default()).unwrap();

        assert!(responder.connection_info().is_some());
        assert!(responder.public_key_bytes().is_some());
    }

    #[test]
    fn test_full_flow() {
        // Initiator side
        let mut initiator = P2PInitiator::new(SessionConfig::default());
        initiator.set_addresses(vec!["192.168.1.1".to_string()], 12345);
        let qr = initiator.generate_qr().unwrap();

        // Responder side
        let mut responder = P2PResponder::from_qr(&qr, SessionConfig::default()).unwrap();

        // Key exchange
        let resp_pk = responder.public_key_bytes().unwrap();
        let init_fingerprint = initiator.handle_connection(&resp_pk).unwrap();
        let resp_fingerprint = responder.complete_key_exchange().unwrap();

        // Fingerprints should match
        assert_eq!(init_fingerprint, resp_fingerprint);

        // Verify
        initiator.confirm_verification().unwrap();
        responder.confirm_verification().unwrap();

        // Send payload
        let payload = P2PPayload::new(
            PayloadType::SingleEntry,
            r#"{"username": "test", "password": "secret"}"#.to_string(),
            1,
            None,
        );

        let message = initiator.send_payload(payload).unwrap();

        // Receive payload
        let received = responder.receive_payload(&message).unwrap();

        assert_eq!(received.payload_type, PayloadType::SingleEntry);
        assert_eq!(received.entry_count, 1);
    }
}
