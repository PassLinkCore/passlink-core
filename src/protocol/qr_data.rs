//! QR code data format.

use url::Url;
use uuid::Uuid;

use crate::crypto::PublicKey;
use crate::{Error, Result, PROTOCOL_VERSION};

/// Default signaling server host.
pub const DEFAULT_HOST: &str = "signal.passlink.io";

/// Allowed hosts whitelist for production.
/// SECURITY: Development hosts (localhost, 127.0.0.1) are only allowed in debug builds.
#[cfg(not(debug_assertions))]
pub const ALLOWED_HOSTS: &[&str] = &[
    "signal.passlink.io",
];

/// Allowed hosts whitelist for development.
/// SECURITY: Includes localhost for testing purposes only.
#[cfg(debug_assertions)]
pub const ALLOWED_HOSTS: &[&str] = &[
    "signal.passlink.io",
    "localhost",
    "127.0.0.1",
];

/// Parsed QR code data.
#[derive(Debug, Clone)]
pub struct QrCodeData {
    /// Protocol version.
    pub version: u8,
    /// Session ID.
    pub session_id: Uuid,
    /// Web's public key.
    pub public_key: PublicKey,
    /// Signaling server host.
    pub host: String,
}

impl QrCodeData {
    /// Create new QR code data.
    pub fn new(session_id: Uuid, public_key: PublicKey, host: impl Into<String>) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            session_id,
            public_key,
            host: host.into(),
        }
    }

    /// Generate URL for QR code.
    pub fn to_url(&self) -> String {
        generate_qr_url(
            self.version,
            &self.session_id.to_string(),
            &self.public_key.to_base64url(),
            &self.host,
        )
    }
}

/// Parse QR code URL.
///
/// Format: `passlink://connect?v=1&s=<session_id>&k=<public_key>&h=<host>`
pub fn parse_qr_url(url_str: &str) -> Result<QrCodeData> {
    // Handle custom scheme
    let normalized = if url_str.starts_with("passlink://") {
        url_str.replace("passlink://", "https://passlink.local/")
    } else {
        url_str.to_string()
    };

    let url = Url::parse(&normalized)
        .map_err(|e| Error::InvalidQrCode(format!("Invalid URL: {}", e)))?;

    // Extract parameters
    let mut version: Option<u8> = None;
    let mut session_id: Option<String> = None;
    let mut public_key: Option<String> = None;
    let mut host: Option<String> = None;

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "v" => version = value.parse().ok(),
            "s" => session_id = Some(value.to_string()),
            "k" => public_key = Some(value.to_string()),
            "h" => host = Some(value.to_string()),
            _ => {}
        }
    }

    // Validate version
    let version = version.ok_or_else(|| Error::InvalidQrCode("Missing version".to_string()))?;
    if version != PROTOCOL_VERSION {
        return Err(Error::ProtocolVersionMismatch {
            expected: PROTOCOL_VERSION,
            actual: version,
        });
    }

    // Parse session ID
    let session_id_str = session_id
        .ok_or_else(|| Error::InvalidQrCode("Missing session ID".to_string()))?;
    let session_id = Uuid::parse_str(&session_id_str)
        .map_err(|e| Error::InvalidQrCode(format!("Invalid session ID: {}", e)))?;

    // Parse public key
    let public_key_str = public_key
        .ok_or_else(|| Error::InvalidQrCode("Missing public key".to_string()))?;
    let public_key = PublicKey::from_base64url(&public_key_str)?;

    // Validate host
    let host = host.ok_or_else(|| Error::InvalidQrCode("Missing host".to_string()))?;
    validate_host(&host)?;

    Ok(QrCodeData {
        version,
        session_id,
        public_key,
        host,
    })
}

/// Generate QR code URL.
pub fn generate_qr_url(
    version: u8,
    session_id: &str,
    public_key_base64: &str,
    host: &str,
) -> String {
    format!(
        "passlink://connect?v={}&s={}&k={}&h={}",
        version, session_id, public_key_base64, host
    )
}

/// Validate host is in whitelist.
/// SECURITY: Uses exact match only to prevent subdomain attacks.
/// e.g., "evil.signal.passlink.io" would NOT be allowed.
fn validate_host(host: &str) -> Result<()> {
    // Extract hostname without port
    let hostname = host.split(':').next().unwrap_or(host);

    // SECURITY: Exact match only - no subdomain wildcards
    // Previously used ends_with() which allowed evil.signal.passlink.io
    let is_allowed = ALLOWED_HOSTS.iter().any(|&allowed| hostname == allowed);

    if !is_allowed {
        return Err(Error::InvalidHost(host.to_string()));
    }

    Ok(())
}

/// Check if host is in the allowed list.
pub fn is_host_allowed(host: &str) -> bool {
    validate_host(host).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_keypair;

    #[test]
    fn test_generate_qr_url() {
        let url = generate_qr_url(1, "abc-123", "publickey", "signal.passlink.io");

        assert!(url.starts_with("passlink://connect?"));
        assert!(url.contains("v=1"));
        assert!(url.contains("s=abc-123"));
        assert!(url.contains("k=publickey"));
        assert!(url.contains("h=signal.passlink.io"));
    }

    #[test]
    fn test_parse_qr_url() {
        let keypair = generate_keypair();
        let session_id = Uuid::new_v4();

        let url = generate_qr_url(
            1,
            &session_id.to_string(),
            &keypair.public.to_base64url(),
            "signal.passlink.io",
        );

        let parsed = parse_qr_url(&url).unwrap();

        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.session_id, session_id);
        assert_eq!(parsed.host, "signal.passlink.io");
    }

    #[test]
    fn test_qr_code_data_roundtrip() {
        let keypair = generate_keypair();
        let session_id = Uuid::new_v4();

        let data = QrCodeData::new(
            session_id,
            keypair.public.clone(),
            "signal.passlink.io",
        );

        let url = data.to_url();
        let parsed = parse_qr_url(&url).unwrap();

        assert_eq!(parsed.session_id, session_id);
        assert_eq!(parsed.public_key.as_bytes(), keypair.public.as_bytes());
    }

    #[test]
    fn test_invalid_version() {
        let keypair = generate_keypair();
        let url = generate_qr_url(
            99, // Invalid version
            &Uuid::new_v4().to_string(),
            &keypair.public.to_base64url(),
            "signal.passlink.io",
        );

        let result = parse_qr_url(&url);
        assert!(matches!(result, Err(Error::ProtocolVersionMismatch { .. })));
    }

    #[test]
    fn test_invalid_host() {
        let keypair = generate_keypair();
        let url = generate_qr_url(
            1,
            &Uuid::new_v4().to_string(),
            &keypair.public.to_base64url(),
            "evil.com",
        );

        let result = parse_qr_url(&url);
        assert!(matches!(result, Err(Error::InvalidHost(_))));
    }

    #[test]
    fn test_host_validation() {
        assert!(is_host_allowed("signal.passlink.io"));
        assert!(is_host_allowed("localhost"));
        assert!(is_host_allowed("localhost:8080"));
        assert!(is_host_allowed("127.0.0.1"));

        assert!(!is_host_allowed("evil.com"));
        assert!(!is_host_allowed("passlink.io.evil.com"));
    }
}
