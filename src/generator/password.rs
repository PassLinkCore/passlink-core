//! Password generation with configurable characteristics.

use rand::{Rng, seq::SliceRandom};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::{Error, Result};

/// Minimum password length for security.
pub const MIN_PASSWORD_LENGTH: usize = 12;

/// Minimum entropy in bits.
/// SECURITY: 80 bits provides adequate security against modern attacks.
/// 60 bits (~10^18) can be cracked by GPUs in weeks.
/// 80 bits (~10^24) is considered secure for the foreseeable future.
pub const MIN_ENTROPY_BITS: f64 = 80.0;

/// Recommended entropy for maximum security.
pub const RECOMMENDED_ENTROPY_BITS: f64 = 128.0;

/// Character sets for password generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CharacterSet {
    /// Lowercase letters (a-z).
    Lowercase,
    /// Uppercase letters (A-Z).
    Uppercase,
    /// Digits (0-9).
    Digits,
    /// Common symbols (!@#$%^&*).
    Symbols,
    /// Extended symbols (brackets, quotes, etc.).
    ExtendedSymbols,
    /// Ambiguous characters excluded (0, O, l, 1, I).
    ExcludeAmbiguous,
}

impl CharacterSet {
    /// Get characters for this set.
    pub fn chars(&self) -> &'static str {
        match self {
            Self::Lowercase => "abcdefghijklmnopqrstuvwxyz",
            Self::Uppercase => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            Self::Digits => "0123456789",
            Self::Symbols => "!@#$%^&*()-_=+",
            Self::ExtendedSymbols => "[]{}|;:',.<>?/`~\"\\",
            Self::ExcludeAmbiguous => "", // Marker, handled specially
        }
    }

    /// Ambiguous characters to exclude.
    pub fn ambiguous_chars() -> &'static str {
        "0O1lI|"
    }
}

/// Password generation configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordConfig {
    /// Desired password length.
    pub length: usize,

    /// Include lowercase letters.
    pub lowercase: bool,

    /// Include uppercase letters.
    pub uppercase: bool,

    /// Include digits.
    pub digits: bool,

    /// Include symbols.
    pub symbols: bool,

    /// Include extended symbols.
    pub extended_symbols: bool,

    /// Exclude ambiguous characters (0, O, l, 1, I).
    pub exclude_ambiguous: bool,

    /// Custom characters to include.
    pub custom_chars: Option<String>,

    /// Characters to exclude.
    pub exclude_chars: Option<String>,

    /// Minimum digits required.
    pub min_digits: usize,

    /// Minimum symbols required.
    pub min_symbols: usize,

    /// Minimum uppercase required.
    pub min_uppercase: usize,

    /// Minimum lowercase required.
    pub min_lowercase: usize,
}

impl Default for PasswordConfig {
    fn default() -> Self {
        Self {
            // SECURITY: 20 chars with full charset provides ~118 bits entropy
            // which exceeds MIN_ENTROPY_BITS (80) requirement
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            extended_symbols: false,
            exclude_ambiguous: true,
            custom_chars: None,
            exclude_chars: None,
            min_digits: 1,
            min_symbols: 1,
            min_uppercase: 1,
            min_lowercase: 1,
        }
    }
}

impl PasswordConfig {
    /// Create config for maximum security.
    pub fn maximum_security() -> Self {
        Self {
            length: 32,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            extended_symbols: true,
            exclude_ambiguous: false,
            custom_chars: None,
            exclude_chars: None,
            min_digits: 2,
            min_symbols: 2,
            min_uppercase: 2,
            min_lowercase: 2,
        }
    }

    /// Create config for easy to type passwords.
    pub fn easy_to_type() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: false,
            extended_symbols: false,
            exclude_ambiguous: true,
            custom_chars: None,
            exclude_chars: None,
            min_digits: 2,
            min_symbols: 0,
            min_uppercase: 2,
            min_lowercase: 2,
        }
    }

    /// Create config for PIN codes.
    pub fn pin(length: usize) -> Self {
        Self {
            length: length.max(4),
            lowercase: false,
            uppercase: false,
            digits: true,
            symbols: false,
            extended_symbols: false,
            exclude_ambiguous: false,
            custom_chars: None,
            exclude_chars: None,
            min_digits: 0,
            min_symbols: 0,
            min_uppercase: 0,
            min_lowercase: 0,
        }
    }

    /// Validate configuration.
    pub fn validate(&self) -> Result<()> {
        if self.length < MIN_PASSWORD_LENGTH {
            return Err(Error::InvalidInput(format!(
                "Password length must be at least {} characters",
                MIN_PASSWORD_LENGTH
            )));
        }

        let min_required = self.min_digits + self.min_symbols +
                           self.min_uppercase + self.min_lowercase;

        if min_required > self.length {
            return Err(Error::InvalidInput(
                "Minimum character requirements exceed password length".to_string()
            ));
        }

        if !self.lowercase && !self.uppercase && !self.digits &&
           !self.symbols && self.custom_chars.is_none() {
            return Err(Error::InvalidInput(
                "At least one character set must be enabled".to_string()
            ));
        }

        Ok(())
    }

    /// Estimate entropy for this configuration.
    pub fn estimate_entropy(&self) -> f64 {
        let charset_size = self.build_charset().len();
        if charset_size == 0 {
            return 0.0;
        }
        self.length as f64 * (charset_size as f64).log2()
    }

    /// Build the complete character set.
    fn build_charset(&self) -> Vec<char> {
        let mut chars = HashSet::new();

        if self.lowercase {
            for c in CharacterSet::Lowercase.chars().chars() {
                chars.insert(c);
            }
        }

        if self.uppercase {
            for c in CharacterSet::Uppercase.chars().chars() {
                chars.insert(c);
            }
        }

        if self.digits {
            for c in CharacterSet::Digits.chars().chars() {
                chars.insert(c);
            }
        }

        if self.symbols {
            for c in CharacterSet::Symbols.chars().chars() {
                chars.insert(c);
            }
        }

        if self.extended_symbols {
            for c in CharacterSet::ExtendedSymbols.chars().chars() {
                chars.insert(c);
            }
        }

        if let Some(ref custom) = self.custom_chars {
            for c in custom.chars() {
                chars.insert(c);
            }
        }

        // Remove excluded characters
        if self.exclude_ambiguous {
            for c in CharacterSet::ambiguous_chars().chars() {
                chars.remove(&c);
            }
        }

        if let Some(ref exclude) = self.exclude_chars {
            for c in exclude.chars() {
                chars.remove(&c);
            }
        }

        chars.into_iter().collect()
    }
}

/// Secure password generator.
pub struct PasswordGenerator {
    config: PasswordConfig,
    rng: OsRng,
}

impl PasswordGenerator {
    /// Create new generator with configuration.
    pub fn new(config: PasswordConfig) -> Result<Self> {
        config.validate()?;

        let entropy = config.estimate_entropy();
        if entropy < MIN_ENTROPY_BITS {
            return Err(Error::WeakPassword(format!(
                "Configuration provides only {:.1} bits of entropy, minimum is {} bits",
                entropy, MIN_ENTROPY_BITS
            )));
        }

        Ok(Self {
            config,
            rng: OsRng,
        })
    }

    /// Generate a password.
    pub fn generate(&mut self) -> Result<String> {
        let charset = self.config.build_charset();
        if charset.is_empty() {
            return Err(Error::InvalidInput("No characters available".to_string()));
        }

        let mut password = Vec::with_capacity(self.config.length);

        // First, satisfy minimum requirements
        let mut required_chars = Vec::new();

        if self.config.lowercase && self.config.min_lowercase > 0 {
            let lowercase: Vec<char> = CharacterSet::Lowercase.chars().chars()
                .filter(|c| charset.contains(c))
                .collect();
            for _ in 0..self.config.min_lowercase {
                if !lowercase.is_empty() {
                    let idx = self.rng.gen_range(0..lowercase.len());
                    required_chars.push(lowercase[idx]);
                }
            }
        }

        if self.config.uppercase && self.config.min_uppercase > 0 {
            let uppercase: Vec<char> = CharacterSet::Uppercase.chars().chars()
                .filter(|c| charset.contains(c))
                .collect();
            for _ in 0..self.config.min_uppercase {
                if !uppercase.is_empty() {
                    let idx = self.rng.gen_range(0..uppercase.len());
                    required_chars.push(uppercase[idx]);
                }
            }
        }

        if self.config.digits && self.config.min_digits > 0 {
            let digits: Vec<char> = CharacterSet::Digits.chars().chars()
                .filter(|c| charset.contains(c))
                .collect();
            for _ in 0..self.config.min_digits {
                if !digits.is_empty() {
                    let idx = self.rng.gen_range(0..digits.len());
                    required_chars.push(digits[idx]);
                }
            }
        }

        if (self.config.symbols || self.config.extended_symbols) && self.config.min_symbols > 0 {
            let mut symbols: Vec<char> = Vec::new();
            if self.config.symbols {
                symbols.extend(CharacterSet::Symbols.chars().chars()
                    .filter(|c| charset.contains(c)));
            }
            if self.config.extended_symbols {
                symbols.extend(CharacterSet::ExtendedSymbols.chars().chars()
                    .filter(|c| charset.contains(c)));
            }
            for _ in 0..self.config.min_symbols {
                if !symbols.is_empty() {
                    let idx = self.rng.gen_range(0..symbols.len());
                    required_chars.push(symbols[idx]);
                }
            }
        }

        // Add required characters
        password.extend(&required_chars);

        // Fill remaining length with random characters
        let remaining = self.config.length.saturating_sub(password.len());
        for _ in 0..remaining {
            let idx = self.rng.gen_range(0..charset.len());
            password.push(charset[idx]);
        }

        // Shuffle to randomize position of required characters
        password.shuffle(&mut self.rng);

        Ok(password.into_iter().collect())
    }

    /// Generate multiple passwords.
    pub fn generate_many(&mut self, count: usize) -> Result<Vec<String>> {
        let mut passwords = Vec::with_capacity(count);
        for _ in 0..count {
            passwords.push(self.generate()?);
        }
        Ok(passwords)
    }
}

/// Generate password with default configuration.
pub fn generate_password(length: usize) -> Result<String> {
    let config = PasswordConfig {
        length,
        ..Default::default()
    };
    let mut generator = PasswordGenerator::new(config)?;
    generator.generate()
}

/// Generate a numeric PIN.
pub fn generate_pin(length: usize) -> Result<String> {
    if length < 4 {
        return Err(Error::InvalidInput("PIN must be at least 4 digits".to_string()));
    }

    let mut result = String::with_capacity(length);
    let mut rng = OsRng;

    for _ in 0..length {
        let digit = rng.gen_range(0..10);
        result.push(char::from_digit(digit, 10).unwrap());
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = PasswordConfig::default();
        assert!(config.validate().is_ok());
        assert!(config.estimate_entropy() >= MIN_ENTROPY_BITS);
    }

    #[test]
    fn test_generate_password() {
        let mut generator = PasswordGenerator::new(PasswordConfig::default()).unwrap();
        let password = generator.generate().unwrap();

        assert_eq!(password.len(), 20);
        assert!(password.chars().any(|c| c.is_lowercase()));
        assert!(password.chars().any(|c| c.is_uppercase()));
        assert!(password.chars().any(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_password_uniqueness() {
        let mut generator = PasswordGenerator::new(PasswordConfig::default()).unwrap();
        let p1 = generator.generate().unwrap();
        let p2 = generator.generate().unwrap();

        assert_ne!(p1, p2);
    }

    #[test]
    fn test_minimum_requirements() {
        let config = PasswordConfig {
            length: 20,
            min_digits: 3,
            min_symbols: 2,
            min_uppercase: 2,
            min_lowercase: 2,
            ..Default::default()
        };

        let mut generator = PasswordGenerator::new(config).unwrap();
        let password = generator.generate().unwrap();

        let digit_count = password.chars().filter(|c| c.is_ascii_digit()).count();
        let symbol_count = password.chars().filter(|c| !c.is_alphanumeric()).count();
        let upper_count = password.chars().filter(|c| c.is_uppercase()).count();
        let lower_count = password.chars().filter(|c| c.is_lowercase()).count();

        assert!(digit_count >= 3);
        assert!(symbol_count >= 2);
        assert!(upper_count >= 2);
        assert!(lower_count >= 2);
    }

    #[test]
    fn test_exclude_ambiguous() {
        let config = PasswordConfig {
            exclude_ambiguous: true,
            ..Default::default()
        };

        let mut generator = PasswordGenerator::new(config).unwrap();

        for _ in 0..100 {
            let password = generator.generate().unwrap();
            let ambiguous = CharacterSet::ambiguous_chars();

            for c in password.chars() {
                assert!(!ambiguous.contains(c));
            }
        }
    }

    #[test]
    fn test_pin_generation() {
        let pin = generate_pin(6).unwrap();

        assert_eq!(pin.len(), 6);
        assert!(pin.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_too_short_rejected() {
        let config = PasswordConfig {
            length: 8,
            ..Default::default()
        };

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_maximum_security() {
        let config = PasswordConfig::maximum_security();
        let mut generator = PasswordGenerator::new(config.clone()).unwrap();
        let password = generator.generate().unwrap();

        assert_eq!(password.len(), 32);
        assert!(config.estimate_entropy() > 100.0);
    }
}
