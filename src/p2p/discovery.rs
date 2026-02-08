//! Local network discovery for P2P connections.

use std::net::UdpSocket;

use serde::{Deserialize, Serialize};

/// Peer information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    /// Device name.
    pub device_name: String,

    /// Device ID.
    pub device_id: String,

    /// IP addresses.
    pub addresses: Vec<String>,

    /// Listening port.
    pub port: u16,

    /// Discovery timestamp.
    pub discovered_at: i64,
}

/// Local network discovery.
pub struct LocalDiscovery {
    /// Our device name.
    device_name: String,

    /// Our device ID.
    device_id: String,
}

impl LocalDiscovery {
    /// Create new discovery instance.
    pub fn new(device_name: String, device_id: String) -> Self {
        Self {
            device_name,
            device_id,
        }
    }

    /// Get local IP addresses.
    pub fn get_local_addresses() -> Vec<String> {
        let mut addresses = Vec::new();

        // Try to get addresses by creating UDP socket
        if let Ok(socket) = UdpSocket::bind("0.0.0.0:0") {
            // Try to connect to a public address to determine local IP
            if socket.connect("8.8.8.8:80").is_ok() {
                if let Ok(local_addr) = socket.local_addr() {
                    addresses.push(local_addr.ip().to_string());
                }
            }
        }

        // Also try common private ranges
        for candidate in get_interface_addresses() {
            if !addresses.contains(&candidate) {
                addresses.push(candidate);
            }
        }

        // Fallback to localhost
        if addresses.is_empty() {
            addresses.push("127.0.0.1".to_string());
        }

        addresses
    }

    /// Create peer info for this device.
    pub fn create_peer_info(&self, port: u16) -> PeerInfo {
        PeerInfo {
            device_name: self.device_name.clone(),
            device_id: self.device_id.clone(),
            addresses: Self::get_local_addresses(),
            port,
            discovered_at: chrono::Utc::now().timestamp(),
        }
    }

    /// Find a free port in the given range.
    pub fn find_free_port(start: u16, end: u16) -> Option<u16> {
        for port in start..=end {
            if std::net::TcpListener::bind(format!("0.0.0.0:{}", port)).is_ok() {
                return Some(port);
            }
        }
        None
    }

    /// Check if port is available.
    pub fn is_port_available(port: u16) -> bool {
        std::net::TcpListener::bind(format!("0.0.0.0:{}", port)).is_ok()
    }
}

/// Try to get interface addresses.
fn get_interface_addresses() -> Vec<String> {
    let mut addresses = Vec::new();

    // This is a cross-platform fallback that works without external deps
    // For a complete implementation, use the `if_addrs` crate

    // Try binding to different local addresses
    for port in [0, 1234, 5678] {
        if let Ok(socket) = UdpSocket::bind(format!("0.0.0.0:{}", port)) {
            // Try connecting to various targets to discover local IPs
            for target in ["8.8.8.8:80", "1.1.1.1:80", "192.168.1.1:80"] {
                if socket.connect(target).is_ok() {
                    if let Ok(local) = socket.local_addr() {
                        let ip = local.ip().to_string();
                        if !addresses.contains(&ip) && !ip.starts_with("127.") {
                            addresses.push(ip);
                        }
                    }
                }
            }
        }
    }

    addresses
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_local_addresses() {
        let addresses = LocalDiscovery::get_local_addresses();
        assert!(!addresses.is_empty());
    }

    #[test]
    fn test_peer_info_creation() {
        let discovery = LocalDiscovery::new(
            "Test Device".to_string(),
            "device-123".to_string(),
        );

        let peer_info = discovery.create_peer_info(12345);

        assert_eq!(peer_info.device_name, "Test Device");
        assert_eq!(peer_info.port, 12345);
        assert!(!peer_info.addresses.is_empty());
    }

    #[test]
    fn test_port_availability() {
        // Port 0 should always be "available" in the sense that the OS will assign one
        let port = LocalDiscovery::find_free_port(49152, 65535);
        assert!(port.is_some());
    }
}
