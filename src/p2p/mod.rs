//! P2P device-to-device transfer module.
//!
//! # Security Architecture
//!
//! Direct peer-to-peer transfer between two PassLink devices using:
//!
//! - **QR Code**: Contains ephemeral X25519 public key + connection info
//! - **Key Exchange**: X25519 ECDH for shared secret
//! - **Encryption**: XChaCha20-Poly1305 with unique session key
//! - **Visual Verification**: 4 emoji fingerprint for MitM protection
//!
//! ## Protocol Flow
//!
//! ```text
//! ┌─────────────────┐                      ┌─────────────────┐
//! │   INITIATOR     │                      │    RESPONDER    │
//! │  (Sender)       │                      │   (Receiver)    │
//! └────────┬────────┘                      └────────┬────────┘
//!          │                                        │
//!          │  1. Generate keypair                   │
//!          │  2. Start local server                 │
//!          │  3. Display QR code                    │
//!          │         ─────────────────────►         │
//!          │                                        │
//!          │                               4. Scan QR
//!          │                               5. Generate keypair
//!          │                               6. Connect to initiator
//!          │         ◄─────────────────────         │
//!          │                                        │
//!          │  7. ECDH key exchange                  │
//!          │  8. Display emoji fingerprint          │
//!          │         ────────────────────►          │
//!          │         ◄────────────────────          │
//!          │                                        │
//!          │  9. User verifies fingerprints match   │
//!          │                                        │
//!          │  10. Send encrypted payload            │
//!          │         ────────────────────►          │
//!          │                                        │
//!          │  11. ACK                               │
//!          │         ◄────────────────────          │
//!          └────────────────────────────────────────┘
//! ```
//!
//! ## Security Guarantees
//!
//! - Forward secrecy: New keypair for each session
//! - MitM protection: Visual fingerprint verification
//! - No server needed: Direct device communication
//! - Encryption: XChaCha20-Poly1305

mod session;
mod initiator;
mod responder;
mod messages;
mod discovery;

pub use session::{P2PSession, SessionState, SessionConfig};
pub use initiator::{P2PInitiator, InitiatorQR};
pub use responder::{P2PResponder, ConnectionInfo};
pub use messages::{P2PMessage, P2PPayload, PayloadType};
pub use discovery::{LocalDiscovery, PeerInfo};
