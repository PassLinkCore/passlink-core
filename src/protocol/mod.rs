//! QR Bridge Protocol implementation.
//!
//! Handles:
//! - QR code data format
//! - Signaling messages
//! - Encrypted data channel messages

mod messages;
mod session;
mod qr_data;

pub use messages::{
    SignalingMessage, MessageType,
    DataMessage, DataType,
    CredentialPayload, TotpPayload,
};
pub use session::{BridgeSession, SessionState, PeerInfo};
pub use qr_data::{QrCodeData, parse_qr_url, generate_qr_url};
