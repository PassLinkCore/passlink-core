//! Password strength analyzer.
//!
//! Analyzes password quality and estimates security level.
//! Based on entropy calculation and pattern detection.

use serde::{Deserialize, Serialize};

/// Strength level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum StrengthLevel {
    /// Very weak - easily cracked.
    VeryWeak,
    /// Weak - susceptible to attacks.
    Weak,
    /// Fair - acceptable for low-value accounts.
    Fair,
    /// Strong - good for most purposes.
    Strong,
    /// VeryStrong - suitable for high-value targets.
    VeryStrong,
}

impl StrengthLevel {
    /// Get human-readable description.
    pub fn description(&self) -> &'static str {
        match self {
            Self::VeryWeak => "Very weak - change immediately",
            Self::Weak => "Weak - easy to crack",
            Self::Fair => "Fair - acceptable",
            Self::Strong => "Strong - good security",
            Self::VeryStrong => "Very strong - excellent security",
        }
    }

    /// Get score 0-100.
    pub fn score(&self) -> u8 {
        match self {
            Self::VeryWeak => 10,
            Self::Weak => 30,
            Self::Fair => 50,
            Self::Strong => 75,
            Self::VeryStrong => 100,
        }
    }
}

/// Password strength analysis result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordStrength {
    /// Overall strength level.
    pub level: StrengthLevel,

    /// Estimated entropy in bits.
    pub entropy_bits: f64,

    /// Estimated time to crack (human-readable).
    pub crack_time: String,

    /// Score 0-100.
    pub score: u8,

    /// Detailed feedback.
    pub feedback: Vec<String>,

    /// Character composition.
    pub composition: Composition,
}

/// Character composition.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Composition {
    pub length: usize,
    pub lowercase: usize,
    pub uppercase: usize,
    pub digits: usize,
    pub symbols: usize,
    pub spaces: usize,
}

impl Composition {
    fn analyze(password: &str) -> Self {
        let mut comp = Self {
            length: password.chars().count(),
            ..Default::default()
        };

        for c in password.chars() {
            if c.is_ascii_lowercase() {
                comp.lowercase += 1;
            } else if c.is_ascii_uppercase() {
                comp.uppercase += 1;
            } else if c.is_ascii_digit() {
                comp.digits += 1;
            } else if c == ' ' {
                comp.spaces += 1;
            } else {
                comp.symbols += 1;
            }
        }

        comp
    }

    /// Count unique character classes used.
    fn class_count(&self) -> usize {
        let mut count = 0;
        if self.lowercase > 0 {
            count += 1;
        }
        if self.uppercase > 0 {
            count += 1;
        }
        if self.digits > 0 {
            count += 1;
        }
        if self.symbols > 0 || self.spaces > 0 {
            count += 1;
        }
        count
    }

    /// Estimate character pool size.
    fn pool_size(&self) -> usize {
        let mut size = 0;
        if self.lowercase > 0 {
            size += 26;
        }
        if self.uppercase > 0 {
            size += 26;
        }
        if self.digits > 0 {
            size += 10;
        }
        if self.symbols > 0 || self.spaces > 0 {
            size += 33; // Common symbols + space
        }
        size.max(1)
    }
}

/// Analyze password strength.
pub fn analyze_password(password: &str) -> PasswordStrength {
    let composition = Composition::analyze(password);
    let mut feedback = Vec::new();

    // Calculate entropy
    let entropy = estimate_entropy(password, &composition);

    // Detect patterns and reduce effective entropy
    let pattern_penalty = detect_patterns(password, &mut feedback);
    let effective_entropy = (entropy - pattern_penalty).max(0.0);

    // Determine strength level
    let level = entropy_to_level(effective_entropy);

    // Calculate crack time
    let crack_time = estimate_crack_time(effective_entropy);

    // Generate feedback
    generate_feedback(&composition, &mut feedback);

    PasswordStrength {
        level,
        entropy_bits: effective_entropy,
        crack_time,
        score: level.score(),
        feedback,
        composition,
    }
}

/// Estimate password entropy in bits.
pub fn estimate_entropy(password: &str, composition: &Composition) -> f64 {
    if password.is_empty() {
        return 0.0;
    }

    let pool_size = composition.pool_size();
    let length = composition.length;

    // Base entropy: log2(pool^length)
    (pool_size as f64).log2() * length as f64
}

/// Convert entropy to strength level.
fn entropy_to_level(entropy: f64) -> StrengthLevel {
    if entropy < 28.0 {
        StrengthLevel::VeryWeak
    } else if entropy < 36.0 {
        StrengthLevel::Weak
    } else if entropy < 60.0 {
        StrengthLevel::Fair
    } else if entropy < 80.0 {
        StrengthLevel::Strong
    } else {
        StrengthLevel::VeryStrong
    }
}

/// Estimate time to crack password.
pub fn estimate_crack_time(entropy_bits: f64) -> String {
    // Assume 10 billion guesses per second (modern GPU cluster)
    let guesses_per_second: f64 = 10_000_000_000.0;

    // Total possible combinations
    let total_combinations = 2.0_f64.powf(entropy_bits);

    // Average time (half of total)
    let seconds = total_combinations / guesses_per_second / 2.0;

    format_duration(seconds)
}

/// Format duration in human-readable form.
fn format_duration(seconds: f64) -> String {
    if seconds < 0.001 {
        "instantly".to_string()
    } else if seconds < 1.0 {
        format!("{:.0} milliseconds", seconds * 1000.0)
    } else if seconds < 60.0 {
        format!("{:.0} seconds", seconds)
    } else if seconds < 3600.0 {
        format!("{:.0} minutes", seconds / 60.0)
    } else if seconds < 86400.0 {
        format!("{:.1} hours", seconds / 3600.0)
    } else if seconds < 31536000.0 {
        format!("{:.1} days", seconds / 86400.0)
    } else if seconds < 31536000.0 * 100.0 {
        format!("{:.1} years", seconds / 31536000.0)
    } else if seconds < 31536000.0 * 1000.0 {
        format!("{:.0} centuries", seconds / 31536000.0 / 100.0)
    } else {
        "millions of years".to_string()
    }
}

/// Detect common patterns and return entropy penalty.
fn detect_patterns(password: &str, feedback: &mut Vec<String>) -> f64 {
    let mut penalty = 0.0;
    let lower = password.to_lowercase();

    // Check for common words
    let common_words = [
        "password", "123456", "qwerty", "admin", "login", "welcome",
        "letmein", "monkey", "dragon", "master", "hello", "shadow",
        "sunshine", "princess", "football", "baseball", "iloveyou",
        "trustno1", "superman", "batman", "passw0rd", "p@ssword",
    ];

    for word in &common_words {
        if lower.contains(word) {
            penalty += 15.0;
            feedback.push(format!("Contains common word: '{}'", word));
        }
    }

    // Check for keyboard patterns
    let keyboard_patterns = [
        "qwerty", "asdfgh", "zxcvbn", "qazwsx", "123456", "654321",
        "abcdef", "fedcba", "111111", "000000", "aaaaaa",
    ];

    for pattern in &keyboard_patterns {
        if lower.contains(pattern) {
            penalty += 10.0;
            feedback.push("Contains keyboard pattern".to_string());
            break;
        }
    }

    // Check for sequential characters
    if has_sequential_chars(password, 4) {
        penalty += 8.0;
        feedback.push("Contains sequential characters".to_string());
    }

    // Check for repeated characters
    if has_repeated_chars(password, 3) {
        penalty += 5.0;
        feedback.push("Contains repeated characters".to_string());
    }

    // Check for common substitutions (l33t speak)
    if has_simple_substitutions(&lower) {
        penalty += 3.0;
        feedback.push("Uses predictable character substitutions".to_string());
    }

    penalty
}

/// Check for sequential characters (abc, 123, etc.).
fn has_sequential_chars(password: &str, min_length: usize) -> bool {
    let chars: Vec<char> = password.chars().collect();

    if chars.len() < min_length {
        return false;
    }

    let mut seq_len = 1;
    for i in 1..chars.len() {
        let curr = chars[i] as i32;
        let prev = chars[i - 1] as i32;

        if curr == prev + 1 || curr == prev - 1 {
            seq_len += 1;
            if seq_len >= min_length {
                return true;
            }
        } else {
            seq_len = 1;
        }
    }

    false
}

/// Check for repeated characters.
fn has_repeated_chars(password: &str, min_length: usize) -> bool {
    let chars: Vec<char> = password.chars().collect();

    if chars.len() < min_length {
        return false;
    }

    let mut rep_len = 1;
    for i in 1..chars.len() {
        if chars[i] == chars[i - 1] {
            rep_len += 1;
            if rep_len >= min_length {
                return true;
            }
        } else {
            rep_len = 1;
        }
    }

    false
}

/// Check for simple l33t substitutions.
fn has_simple_substitutions(password: &str) -> bool {
    let subs = [
        ('0', 'o'), ('1', 'l'), ('1', 'i'), ('3', 'e'),
        ('4', 'a'), ('5', 's'), ('7', 't'), ('@', 'a'),
        ('$', 's'), ('!', 'i'),
    ];

    let mut sub_count = 0;
    for c in password.chars() {
        for &(sub, _original) in &subs {
            if c == sub {
                sub_count += 1;
            }
        }
    }

    sub_count >= 2
}

/// Generate improvement feedback.
fn generate_feedback(composition: &Composition, feedback: &mut Vec<String>) {
    if composition.length < 12 {
        feedback.push("Use at least 12 characters".to_string());
    }

    if composition.class_count() < 3 {
        feedback.push("Use at least 3 character types (lowercase, uppercase, digits, symbols)".to_string());
    }

    if composition.lowercase == 0 {
        feedback.push("Add lowercase letters".to_string());
    }

    if composition.uppercase == 0 {
        feedback.push("Add uppercase letters".to_string());
    }

    if composition.digits == 0 {
        feedback.push("Add digits".to_string());
    }

    if composition.symbols == 0 {
        feedback.push("Add symbols".to_string());
    }

    if feedback.is_empty() {
        feedback.push("Good password!".to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_very_weak_password() {
        let result = analyze_password("password");
        assert_eq!(result.level, StrengthLevel::VeryWeak);
    }

    #[test]
    fn test_weak_password() {
        let result = analyze_password("Password1");
        assert!(result.level <= StrengthLevel::Fair);
    }

    #[test]
    fn test_strong_password() {
        let result = analyze_password("Kj#9mN!pL2qR&xZ5");
        assert!(result.level >= StrengthLevel::Strong);
    }

    #[test]
    fn test_passphrase() {
        let result = analyze_password("correct horse battery staple");
        // Long passphrase should be at least fair
        assert!(result.level >= StrengthLevel::Fair);
    }

    #[test]
    fn test_empty_password() {
        let result = analyze_password("");
        assert_eq!(result.level, StrengthLevel::VeryWeak);
        assert_eq!(result.entropy_bits, 0.0);
    }

    #[test]
    fn test_sequential_detection() {
        assert!(has_sequential_chars("abcdef", 4));
        assert!(has_sequential_chars("123456", 4));
        assert!(!has_sequential_chars("axbycz", 4));
    }

    #[test]
    fn test_repeated_detection() {
        assert!(has_repeated_chars("aaabbb", 3));
        assert!(has_repeated_chars("passssword", 3));
        assert!(!has_repeated_chars("password", 3));
    }

    #[test]
    fn test_composition() {
        let comp = Composition::analyze("Abc123!@#");
        assert_eq!(comp.length, 9);
        assert_eq!(comp.lowercase, 2);
        assert_eq!(comp.uppercase, 1);
        assert_eq!(comp.digits, 3);
        assert_eq!(comp.symbols, 3);
    }

    #[test]
    fn test_crack_time_format() {
        assert_eq!(estimate_crack_time(0.0), "instantly");
        assert!(estimate_crack_time(128.0).contains("years") || estimate_crack_time(128.0).contains("centuries"));
    }

    #[test]
    fn test_strength_level_ordering() {
        assert!(StrengthLevel::VeryWeak < StrengthLevel::Weak);
        assert!(StrengthLevel::Weak < StrengthLevel::Fair);
        assert!(StrengthLevel::Fair < StrengthLevel::Strong);
        assert!(StrengthLevel::Strong < StrengthLevel::VeryStrong);
    }
}
