//! Password credential model.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Password credential with automatic memory zeroization.
///
/// All sensitive fields are zeroized when the struct is dropped.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Credential {
    /// Username or email.
    pub username: String,

    /// Password (sensitive!).
    pub password: String,

    /// Website URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl Credential {
    /// Create new credential.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            url: None,
        }
    }

    /// Create new credential with URL.
    pub fn with_url(
        username: impl Into<String>,
        password: impl Into<String>,
        url: impl Into<String>,
    ) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            url: Some(url.into()),
        }
    }

    /// Get password length without exposing content.
    pub fn password_length(&self) -> usize {
        self.password.len()
    }

    /// Check if password meets minimum requirements.
    pub fn is_password_strong(&self) -> bool {
        let pass = &self.password;

        if pass.len() < 12 {
            return false;
        }

        let has_lower = pass.chars().any(|c| c.is_lowercase());
        let has_upper = pass.chars().any(|c| c.is_uppercase());
        let has_digit = pass.chars().any(|c| c.is_ascii_digit());
        let has_special = pass.chars().any(|c| !c.is_alphanumeric());

        has_lower && has_upper && has_digit && has_special
    }
}

/// Generate a secure random password.
pub fn generate_password(length: usize, include_special: bool) -> String {
    use rand::Rng;

    const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const DIGITS: &[u8] = b"0123456789";
    const SPECIAL: &[u8] = b"!@#$%^&*()_+-=[]{}|;:,.<>?";

    let mut charset: Vec<u8> = Vec::new();
    charset.extend_from_slice(LOWERCASE);
    charset.extend_from_slice(UPPERCASE);
    charset.extend_from_slice(DIGITS);

    if include_special {
        charset.extend_from_slice(SPECIAL);
    }

    let mut rng = rand::thread_rng();
    let mut password = String::with_capacity(length);

    // Ensure at least one character from each category
    let min_length = if include_special { 4 } else { 3 };
    let actual_length = length.max(min_length);

    // Add one from each category first
    password.push(LOWERCASE[rng.gen_range(0..LOWERCASE.len())] as char);
    password.push(UPPERCASE[rng.gen_range(0..UPPERCASE.len())] as char);
    password.push(DIGITS[rng.gen_range(0..DIGITS.len())] as char);

    if include_special {
        password.push(SPECIAL[rng.gen_range(0..SPECIAL.len())] as char);
    }

    // Fill the rest randomly
    for _ in password.len()..actual_length {
        let idx = rng.gen_range(0..charset.len());
        password.push(charset[idx] as char);
    }

    // Shuffle the password
    let mut chars: Vec<char> = password.chars().collect();
    for i in (1..chars.len()).rev() {
        let j = rng.gen_range(0..=i);
        chars.swap(i, j);
    }

    chars.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_credential_new() {
        let cred = Credential::new("user@example.com", "password123");

        assert_eq!(cred.username, "user@example.com");
        assert_eq!(cred.password, "password123");
        assert!(cred.url.is_none());
    }

    #[test]
    fn test_credential_with_url() {
        let cred = Credential::with_url(
            "user",
            "pass",
            "https://example.com",
        );

        assert_eq!(cred.url, Some("https://example.com".to_string()));
    }

    #[test]
    fn test_password_strength_weak() {
        let cred = Credential::new("user", "weak");
        assert!(!cred.is_password_strong());
    }

    #[test]
    fn test_password_strength_strong() {
        let cred = Credential::new("user", "MyStr0ng!Pass@123");
        assert!(cred.is_password_strong());
    }

    #[test]
    fn test_generate_password() {
        let pass = generate_password(16, true);

        assert_eq!(pass.len(), 16);
        assert!(pass.chars().any(|c| c.is_lowercase()));
        assert!(pass.chars().any(|c| c.is_uppercase()));
        assert!(pass.chars().any(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_generate_password_uniqueness() {
        let pass1 = generate_password(20, true);
        let pass2 = generate_password(20, true);

        assert_ne!(pass1, pass2);
    }

    #[test]
    fn test_zeroize_on_drop() {
        // This test verifies the Zeroize derive works
        // We can't actually check memory after drop, but we ensure no panic
        let cred = Credential::new("user", "sensitive_password");
        drop(cred);
        // If we get here, zeroization didn't panic
    }
}
