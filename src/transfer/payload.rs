//! Transfer payload types.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::models::{EntrySecret, SecretPayload, Credential, TotpCode};

/// Type of data being transferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferType {
    /// Password credential.
    Credential,
    /// TOTP code.
    Totp,
    /// Plain text.
    Text,
}

/// Payload for secure transfer.
///
/// This struct contains sensitive data and will be zeroized on drop.
#[derive(Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TransferPayload {
    /// Unique message ID.
    #[zeroize(skip)]
    pub id: String,

    /// Type of transfer.
    #[zeroize(skip)]
    pub transfer_type: TransferType,

    /// Service name (for display).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,

    /// Username.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,

    /// Password (sensitive!).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,

    /// URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,

    /// TOTP code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<String>,

    /// TOTP remaining seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub totp_remaining: Option<u32>,

    /// Plain text content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,

    /// Notes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl TransferPayload {
    /// Create from entry secret.
    ///
    /// The entry secret is consumed and zeroized after payload creation.
    pub fn from_secret(
        service_name: &str,
        mut secret: zeroize::Zeroizing<EntrySecret>,
    ) -> Self {
        let id = Uuid::new_v4().to_string();

        let payload = match &secret.payload {
            SecretPayload::Password(cred) => Self {
                id,
                transfer_type: TransferType::Credential,
                service: Some(service_name.to_string()),
                username: Some(cred.username.clone()),
                password: Some(cred.password.clone()),
                url: cred.url.clone(),
                totp_code: None,
                totp_remaining: None,
                text: None,
                notes: secret.notes.clone(),
            },
            SecretPayload::Totp(totp) => {
                // Generate current TOTP code
                let code = totp.generate_code().ok();

                Self {
                    id,
                    transfer_type: TransferType::Totp,
                    service: Some(service_name.to_string()),
                    username: totp.account_name.clone(),
                    password: None,
                    url: None,
                    totp_code: code.as_ref().map(|c| c.code.clone()),
                    totp_remaining: code.map(|c| c.remaining_seconds),
                    text: None,
                    notes: secret.notes.clone(),
                }
            }
        };

        // Zeroize the source secret
        secret.zeroize();

        payload
    }

    /// Create from credential.
    pub fn from_credential(service_name: &str, cred: &Credential) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            transfer_type: TransferType::Credential,
            service: Some(service_name.to_string()),
            username: Some(cred.username.clone()),
            password: Some(cred.password.clone()),
            url: cred.url.clone(),
            totp_code: None,
            totp_remaining: None,
            text: None,
            notes: None,
        }
    }

    /// Create from TOTP code.
    pub fn from_totp(service_name: &str, code: &TotpCode) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            transfer_type: TransferType::Totp,
            service: Some(service_name.to_string()),
            username: None,
            password: None,
            url: None,
            totp_code: Some(code.code.clone()),
            totp_remaining: Some(code.remaining_seconds),
            text: None,
            notes: None,
        }
    }

    /// Create text payload.
    pub fn text(content: String) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            transfer_type: TransferType::Text,
            service: None,
            username: None,
            password: None,
            url: None,
            totp_code: None,
            totp_remaining: None,
            text: Some(content),
            notes: None,
        }
    }

    /// Get message ID.
    pub fn message_id(&self) -> &str {
        &self.id
    }

    /// Serialize to JSON.
    pub fn to_json(&self) -> Result<zeroize::Zeroizing<String>, serde_json::Error> {
        let json = serde_json::to_string(self)?;
        Ok(zeroize::Zeroizing::new(json))
    }

    /// Deserialize from JSON.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_credential_payload() {
        let cred = Credential::new("user@example.com", "secret123");
        let payload = TransferPayload::from_credential("Example", &cred);

        assert_eq!(payload.transfer_type, TransferType::Credential);
        assert_eq!(payload.service, Some("Example".to_string()));
        assert_eq!(payload.username, Some("user@example.com".to_string()));
        assert_eq!(payload.password, Some("secret123".to_string()));
    }

    #[test]
    fn test_totp_payload() {
        let code = TotpCode {
            code: "123456".to_string(),
            remaining_seconds: 15,
            period: 30,
        };
        let payload = TransferPayload::from_totp("GitHub", &code);

        assert_eq!(payload.transfer_type, TransferType::Totp);
        assert_eq!(payload.totp_code, Some("123456".to_string()));
        assert_eq!(payload.totp_remaining, Some(15));
    }

    #[test]
    fn test_text_payload() {
        let payload = TransferPayload::text("Hello, World!".to_string());

        assert_eq!(payload.transfer_type, TransferType::Text);
        assert_eq!(payload.text, Some("Hello, World!".to_string()));
    }

    #[test]
    fn test_json_roundtrip() {
        let cred = Credential::new("user", "pass");
        let payload = TransferPayload::from_credential("Test", &cred);

        let json = payload.to_json().unwrap();
        let restored = TransferPayload::from_json(&json).unwrap();

        assert_eq!(restored.username, payload.username);
        assert_eq!(restored.password, payload.password);
    }

    #[test]
    fn test_payload_zeroize() {
        let payload = TransferPayload::from_credential(
            "Test",
            &Credential::new("user", "sensitive_password"),
        );

        // Verify it compiles and doesn't panic
        drop(payload);
    }
}
