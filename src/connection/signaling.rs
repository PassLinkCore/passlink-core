//! WebSocket signaling client.

use tokio::sync::mpsc;
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{connect_async, tungstenite::Message};

use crate::protocol::SignalingMessage;
use crate::{Error, Result};

/// Connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Not connected.
    Disconnected,
    /// Connecting to server.
    Connecting,
    /// Connected to server.
    Connected,
    /// Connection error.
    Error,
}

/// Signaling client configuration.
#[derive(Debug, Clone)]
pub struct SignalingConfig {
    /// WebSocket URL (e.g., wss://signal.passlink.io/v1/ws).
    pub url: String,
    /// Ping interval in seconds.
    pub ping_interval: u64,
    /// Connection timeout in seconds.
    pub connect_timeout: u64,
}

impl Default for SignalingConfig {
    fn default() -> Self {
        Self {
            url: "wss://signal.passlink.io/v1/ws".to_string(),
            ping_interval: 30,
            connect_timeout: 10,
        }
    }
}

/// Signaling client for WebSocket communication.
pub struct SignalingClient {
    config: SignalingConfig,
    state: ConnectionState,
    tx: Option<mpsc::Sender<SignalingMessage>>,
}

impl SignalingClient {
    /// Create new signaling client.
    pub fn new(config: SignalingConfig) -> Self {
        Self {
            config,
            state: ConnectionState::Disconnected,
            tx: None,
        }
    }

    /// Get current state.
    pub fn state(&self) -> ConnectionState {
        self.state
    }

    /// Check if connected.
    pub fn is_connected(&self) -> bool {
        self.state == ConnectionState::Connected
    }

    /// Connect to signaling server.
    pub async fn connect(&mut self) -> Result<mpsc::Receiver<SignalingMessage>> {
        self.state = ConnectionState::Connecting;

        let (ws_stream, _) = connect_async(&self.config.url)
            .await
            .map_err(|e| Error::Connection(format!("WebSocket connection failed: {}", e)))?;

        let (mut write, mut read) = ws_stream.split();

        // Channel for outgoing messages
        let (out_tx, mut out_rx) = mpsc::channel::<SignalingMessage>(32);

        // Channel for incoming messages
        let (in_tx, in_rx) = mpsc::channel::<SignalingMessage>(32);

        self.tx = Some(out_tx);
        self.state = ConnectionState::Connected;

        // Spawn task to handle outgoing messages
        tokio::spawn(async move {
            while let Some(msg) = out_rx.recv().await {
                let json = match serde_json::to_string(&msg) {
                    Ok(j) => j,
                    Err(_) => continue,
                };
                if write.send(Message::Text(json)).await.is_err() {
                    break;
                }
            }
        });

        // Spawn task to handle incoming messages
        tokio::spawn(async move {
            while let Some(msg) = read.next().await {
                match msg {
                    Ok(Message::Text(text)) => {
                        if let Ok(parsed) = serde_json::from_str::<SignalingMessage>(&text) {
                            if in_tx.send(parsed).await.is_err() {
                                break;
                            }
                        }
                    }
                    Ok(Message::Close(_)) => break,
                    Err(_) => break,
                    _ => {}
                }
            }
        });

        Ok(in_rx)
    }

    /// Send message to server.
    pub async fn send(&self, message: SignalingMessage) -> Result<()> {
        let tx = self.tx.as_ref().ok_or(Error::Connection("Not connected".to_string()))?;

        tx.send(message)
            .await
            .map_err(|_| Error::Connection("Send failed".to_string()))
    }

    /// Disconnect from server.
    pub fn disconnect(&mut self) {
        self.tx = None;
        self.state = ConnectionState::Disconnected;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_default() {
        let config = SignalingConfig::default();
        assert!(config.url.starts_with("wss://"));
    }

    #[test]
    fn test_client_initial_state() {
        let client = SignalingClient::new(SignalingConfig::default());
        assert_eq!(client.state(), ConnectionState::Disconnected);
        assert!(!client.is_connected());
    }
}
