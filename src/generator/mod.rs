//! Secure password generator with customizable characteristics.
//!
//! # Security Features
//!
//! - Uses cryptographically secure RNG (OsRng)
//! - Enforces minimum entropy requirements
//! - Guarantees character class presence
//! - Prevents predictable patterns

mod password;
mod passphrase;
mod analyzer;

pub use password::{
    PasswordGenerator, PasswordConfig, CharacterSet,
    generate_password, generate_pin,
};

pub use passphrase::{
    PassphraseGenerator, PassphraseConfig,
    generate_passphrase,
};

pub use analyzer::{
    PasswordStrength, analyze_password, estimate_entropy,
    estimate_crack_time, StrengthLevel,
};
