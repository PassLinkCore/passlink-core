//! Network connection module (WebSocket signaling).
//!
//! This module is optional and requires the `connection` feature.

mod signaling;

pub use signaling::{SignalingClient, SignalingConfig, ConnectionState};
