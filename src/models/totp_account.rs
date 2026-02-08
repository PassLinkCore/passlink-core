//! TOTP (Time-based One-Time Password) account model.

use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, TOTP, Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, Result};

/// TOTP algorithm type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "UPPERCASE")]
pub enum TotpAlgorithm {
    /// SHA1 (most common, default for Google Authenticator).
    #[default]
    Sha1,
    /// SHA256.
    Sha256,
    /// SHA512.
    Sha512,
}

impl From<TotpAlgorithm> for Algorithm {
    fn from(alg: TotpAlgorithm) -> Self {
        match alg {
            TotpAlgorithm::Sha1 => Algorithm::SHA1,
            TotpAlgorithm::Sha256 => Algorithm::SHA256,
            TotpAlgorithm::Sha512 => Algorithm::SHA512,
        }
    }
}

/// TOTP account with automatic memory zeroization.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TotpAccount {
    /// Secret key (base32 encoded).
    pub secret: String,

    /// Account name/email.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,

    /// Issuer (service name).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,

    /// Number of digits in code (usually 6 or 8).
    #[serde(default = "default_digits")]
    #[zeroize(skip)]
    pub digits: u32,

    /// Time step in seconds (usually 30).
    #[serde(default = "default_period")]
    #[zeroize(skip)]
    pub period: u64,

    /// Hash algorithm.
    #[serde(default)]
    #[zeroize(skip)]
    pub algorithm: TotpAlgorithm,
}

fn default_digits() -> u32 {
    6
}

fn default_period() -> u64 {
    30
}

impl TotpAccount {
    /// Create new TOTP account with default settings.
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            secret: secret.into(),
            account_name: None,
            issuer: None,
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        }
    }

    /// Create from otpauth:// URI.
    ///
    /// Example: `otpauth://totp/Example:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example`
    pub fn from_otpauth_uri(uri: &str) -> Result<Self> {
        let totp = TOTP::from_url(uri)
            .map_err(|e| Error::Totp(format!("Invalid otpauth URI: {}", e)))?;

        let algorithm = match totp.algorithm {
            Algorithm::SHA1 => TotpAlgorithm::Sha1,
            Algorithm::SHA256 => TotpAlgorithm::Sha256,
            Algorithm::SHA512 => TotpAlgorithm::Sha512,
        };

        Ok(Self {
            secret: totp.get_secret_base32(),
            account_name: if totp.account_name.is_empty() {
                None
            } else {
                Some(totp.account_name)
            },
            issuer: totp.issuer,
            digits: totp.digits as u32,
            period: totp.step,
            algorithm,
        })
    }

    /// Generate current TOTP code.
    pub fn generate_code(&self) -> Result<TotpCode> {
        let totp = self.to_totp()?;
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| Error::Totp(format!("Time error: {}", e)))?
            .as_secs();

        let code = totp
            .generate(time)
            .to_string();

        // Calculate remaining seconds in current period
        let remaining = self.period - (time % self.period);

        Ok(TotpCode {
            code,
            remaining_seconds: remaining as u32,
            period: self.period as u32,
        })
    }

    /// Verify a TOTP code.
    pub fn verify(&self, code: &str) -> Result<bool> {
        let totp = self.to_totp()?;
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| Error::Totp(format!("Time error: {}", e)))?
            .as_secs();

        Ok(totp.check(code, time))
    }

    /// Convert to otpauth:// URI.
    pub fn to_otpauth_uri(&self) -> Result<String> {
        let totp = self.to_totp()?;
        Ok(totp.get_url())
    }

    fn to_totp(&self) -> Result<TOTP> {
        let secret = Secret::Encoded(self.secret.clone())
            .to_bytes()
            .map_err(|e| Error::Totp(format!("Invalid secret: {}", e)))?;

        TOTP::new(
            self.algorithm.into(),
            self.digits as usize,
            1, // skew
            self.period,
            secret,
            self.issuer.clone(),
            self.account_name.clone().unwrap_or_default(),
        )
        .map_err(|e| Error::Totp(format!("TOTP creation failed: {}", e)))
    }
}

/// Generated TOTP code with timing info.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TotpCode {
    /// The code (e.g., "123456").
    pub code: String,

    /// Seconds remaining before code expires.
    #[zeroize(skip)]
    pub remaining_seconds: u32,

    /// Total period in seconds.
    #[zeroize(skip)]
    pub period: u32,
}

impl TotpCode {
    /// Get progress as percentage (0.0 to 1.0).
    pub fn progress(&self) -> f32 {
        1.0 - (self.remaining_seconds as f32 / self.period as f32)
    }

    /// Check if code is about to expire (< 5 seconds).
    pub fn is_expiring_soon(&self) -> bool {
        self.remaining_seconds < 5
    }
}

/// Generate a new random TOTP secret.
pub fn generate_totp_secret() -> String {
    use rand::RngCore;

    let mut bytes = [0u8; 20]; // 160 bits
    rand::thread_rng().fill_bytes(&mut bytes);

    // Base32 encode
    base32_encode(&bytes)
}

fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    let mut result = String::new();
    let mut buffer: u64 = 0;
    let mut bits_in_buffer = 0;

    for &byte in data {
        buffer = (buffer << 8) | (byte as u64);
        bits_in_buffer += 8;

        while bits_in_buffer >= 5 {
            bits_in_buffer -= 5;
            let index = ((buffer >> bits_in_buffer) & 0x1F) as usize;
            result.push(ALPHABET[index] as char);
        }
    }

    if bits_in_buffer > 0 {
        let index = ((buffer << (5 - bits_in_buffer)) & 0x1F) as usize;
        result.push(ALPHABET[index] as char);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_totp_account_new() {
        let account = TotpAccount::new("JBSWY3DPEHPK3PXP");

        assert_eq!(account.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(account.digits, 6);
        assert_eq!(account.period, 30);
    }

    #[test]
    fn test_totp_generate_code() {
        // SECURITY: Use 128-bit secret (minimum required by totp-rs)
        // JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP = 20 bytes (160 bits) base32 encoded
        let account = TotpAccount::new("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
        let code = account.generate_code().unwrap();

        assert_eq!(code.code.len(), 6);
        assert!(code.remaining_seconds <= 30);
    }

    #[test]
    fn test_totp_from_otpauth() {
        // SECURITY: Use 128-bit secret (minimum required by totp-rs)
        let uri = "otpauth://totp/Example:user@example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Example";
        let account = TotpAccount::from_otpauth_uri(uri).unwrap();

        assert_eq!(account.secret, "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
        assert_eq!(account.issuer, Some("Example".to_string()));
        assert_eq!(account.account_name, Some("user@example.com".to_string()));
    }

    #[test]
    fn test_totp_verify() {
        // SECURITY: Use 128-bit secret (minimum required by totp-rs)
        let account = TotpAccount::new("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
        let code = account.generate_code().unwrap();

        // Current code should be valid
        assert!(account.verify(&code.code).unwrap());

        // Random code should be invalid
        assert!(!account.verify("000000").unwrap());
    }

    #[test]
    fn test_generate_totp_secret() {
        let secret1 = generate_totp_secret();
        let secret2 = generate_totp_secret();

        // Should be different
        assert_ne!(secret1, secret2);

        // Should be base32 (only uppercase letters and 2-7)
        assert!(secret1.chars().all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c)));
    }

    #[test]
    fn test_totp_code_progress() {
        let code = TotpCode {
            code: "123456".to_string(),
            remaining_seconds: 15,
            period: 30,
        };

        assert!((code.progress() - 0.5).abs() < 0.01);
    }

    #[test]
    fn test_totp_code_expiring_soon() {
        let expiring = TotpCode {
            code: "123456".to_string(),
            remaining_seconds: 3,
            period: 30,
        };

        let not_expiring = TotpCode {
            code: "123456".to_string(),
            remaining_seconds: 20,
            period: 30,
        };

        assert!(expiring.is_expiring_soon());
        assert!(!not_expiring.is_expiring_soon());
    }
}
