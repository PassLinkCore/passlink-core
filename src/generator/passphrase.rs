//! Passphrase generation using word lists.
//!
//! Passphrases are easier to remember than random passwords
//! while providing excellent security through length.

use rand::Rng;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// Minimum words for security.
pub const MIN_WORDS: usize = 4;

/// EFF short wordlist (first 200 words for demo, full list has 1296 words).
/// In production, use the complete EFF wordlist.
const WORDLIST: &[&str] = &[
    "ace", "act", "add", "age", "ago", "aid", "aim", "air", "all", "and",
    "ant", "any", "ape", "arc", "are", "ark", "arm", "art", "ash", "ask",
    "ate", "awe", "axe", "bad", "bag", "ban", "bar", "bat", "bay", "bed",
    "bee", "beg", "bet", "bid", "big", "bin", "bit", "bob", "bog", "bow",
    "box", "boy", "bud", "bug", "bus", "but", "buy", "cab", "cam", "can",
    "cap", "car", "cat", "cob", "cod", "cog", "cop", "cow", "cry", "cub",
    "cud", "cup", "cur", "cut", "dab", "dad", "dam", "day", "den", "dew",
    "did", "die", "dig", "dim", "dip", "dog", "dot", "dry", "dub", "dud",
    "due", "dug", "dye", "ear", "eat", "eel", "egg", "ego", "elf", "elk",
    "elm", "emu", "end", "era", "eve", "eye", "fad", "fan", "far", "fat",
    "fax", "fed", "fee", "few", "fig", "fin", "fir", "fit", "fix", "fly",
    "foe", "fog", "for", "fox", "fry", "fun", "fur", "gab", "gag", "gap",
    "gas", "gel", "gem", "get", "gig", "gin", "gnu", "god", "got", "gum",
    "gun", "gut", "guy", "gym", "had", "hag", "ham", "has", "hat", "hay",
    "hem", "hen", "her", "hew", "hid", "him", "hip", "his", "hit", "hob",
    "hog", "hop", "hot", "how", "hub", "hue", "hug", "hum", "hut", "ice",
    "icy", "ill", "imp", "ink", "inn", "ion", "ire", "irk", "its", "ivy",
    "jab", "jag", "jam", "jar", "jaw", "jay", "jet", "jig", "job", "jog",
    "jot", "joy", "jug", "jut", "keg", "ken", "key", "kid", "kin", "kit",
    "lab", "lac", "lad", "lag", "lap", "law", "lay", "lea", "led", "leg",
    // Extended wordlist would continue...
    "acid", "acorn", "acre", "actor", "acute", "adapt", "admit", "adopt",
    "adult", "agent", "agile", "agree", "alarm", "album", "alert", "alien",
    "align", "alike", "alive", "alley", "allot", "allow", "alloy", "alone",
    "alpha", "alter", "amber", "amend", "ample", "angel", "anger", "angle",
    "angry", "ankle", "annex", "antic", "anvil", "apart", "apple", "apply",
    "apron", "arena", "argue", "arise", "armor", "aroma", "arrow", "arson",
    "artist", "aspect", "asset", "atlas", "atom", "attic", "audio", "audit",
    "avoid", "awake", "award", "aware", "awful", "bacon", "badge", "badly",
    "basic", "basin", "basis", "batch", "beach", "beard", "beast", "began",
    "begin", "being", "belly", "below", "bench", "berry", "birth", "black",
    "blade", "blame", "bland", "blank", "blast", "blaze", "bleak", "blend",
    "bless", "blind", "blink", "bliss", "block", "blond", "blood", "bloom",
    "blown", "blues", "blunt", "blurt", "blush", "board", "boast", "bogus",
];

/// Passphrase configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassphraseConfig {
    /// Number of words.
    pub word_count: usize,

    /// Separator between words.
    pub separator: String,

    /// Capitalize first letter of each word.
    pub capitalize: bool,

    /// Include a random number.
    pub include_number: bool,

    /// Include a random symbol.
    pub include_symbol: bool,
}

impl Default for PassphraseConfig {
    fn default() -> Self {
        Self {
            // SECURITY: With ~300 word list, 10 words + number provides ~80+ bits entropy
            word_count: 10,
            separator: "-".to_string(),
            capitalize: true,
            include_number: true,
            include_symbol: false,
        }
    }
}

impl PassphraseConfig {
    /// Create memorable passphrase config.
    /// Note: Lower entropy than default, suitable for low-risk scenarios.
    pub fn memorable() -> Self {
        Self {
            // 10 words with ~300 word list provides ~80 bits
            word_count: 10,
            separator: " ".to_string(),
            capitalize: true,
            include_number: false,
            include_symbol: false,
        }
    }

    /// Create strong passphrase config.
    pub fn strong() -> Self {
        Self {
            // 10 words + number + symbol provides ~85+ bits entropy
            word_count: 10,
            separator: "-".to_string(),
            capitalize: true,
            include_number: true,
            include_symbol: true,
        }
    }

    /// Estimate entropy in bits.
    pub fn estimate_entropy(&self) -> f64 {
        let word_entropy = self.word_count as f64 * (WORDLIST.len() as f64).log2();
        let number_entropy = if self.include_number { 10.0_f64.log2() } else { 0.0 };
        let symbol_entropy = if self.include_symbol { 4.0_f64.log2() } else { 0.0 }; // !@#$

        word_entropy + number_entropy + symbol_entropy
    }

    /// Validate configuration.
    pub fn validate(&self) -> Result<()> {
        if self.word_count < MIN_WORDS {
            return Err(Error::InvalidInput(format!(
                "Passphrase must have at least {} words",
                MIN_WORDS
            )));
        }

        // SECURITY: Use the same minimum entropy as password generator (80 bits)
        if self.estimate_entropy() < 80.0 {
            return Err(Error::WeakPassword(
                "Passphrase configuration provides insufficient entropy".to_string()
            ));
        }

        Ok(())
    }
}

/// Passphrase generator.
pub struct PassphraseGenerator {
    config: PassphraseConfig,
    rng: OsRng,
}

impl PassphraseGenerator {
    /// Create new generator.
    pub fn new(config: PassphraseConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            rng: OsRng,
        })
    }

    /// Generate a passphrase.
    pub fn generate(&mut self) -> String {
        let mut words: Vec<String> = Vec::with_capacity(self.config.word_count);

        // Select random words
        for _ in 0..self.config.word_count {
            let idx = self.rng.gen_range(0..WORDLIST.len());
            let mut word = WORDLIST[idx].to_string();

            if self.config.capitalize {
                word = capitalize_first(&word);
            }

            words.push(word);
        }

        // Insert number at random position
        if self.config.include_number {
            let num = self.rng.gen_range(0..10);
            let pos = self.rng.gen_range(0..=words.len());
            words.insert(pos, num.to_string());
        }

        // Insert symbol at random position
        if self.config.include_symbol {
            let symbols = ['!', '@', '#', '$'];
            let sym = symbols[self.rng.gen_range(0..symbols.len())];
            let pos = self.rng.gen_range(0..=words.len());
            words.insert(pos, sym.to_string());
        }

        words.join(&self.config.separator)
    }

    /// Generate multiple passphrases.
    pub fn generate_many(&mut self, count: usize) -> Vec<String> {
        (0..count).map(|_| self.generate()).collect()
    }
}

/// Generate passphrase with default configuration.
pub fn generate_passphrase(word_count: usize) -> Result<String> {
    let config = PassphraseConfig {
        word_count,
        ..Default::default()
    };
    let mut generator = PassphraseGenerator::new(config)?;
    Ok(generator.generate())
}

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => first.to_uppercase().chain(chars).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_passphrase() {
        let config = PassphraseConfig::default();
        let mut generator = PassphraseGenerator::new(config).unwrap();
        let passphrase = generator.generate();

        assert!(passphrase.contains('-'));
        let parts: Vec<&str> = passphrase.split('-').collect();
        assert!(parts.len() >= 10); // 10 words + maybe number
    }

    #[test]
    fn test_memorable_passphrase() {
        let config = PassphraseConfig::memorable();
        let mut generator = PassphraseGenerator::new(config).unwrap();
        let passphrase = generator.generate();

        assert!(passphrase.contains(' '));
        let words: Vec<&str> = passphrase.split(' ').collect();
        assert_eq!(words.len(), 10);
    }

    #[test]
    fn test_strong_passphrase() {
        let config = PassphraseConfig::strong();
        let mut generator = PassphraseGenerator::new(config).unwrap();
        let passphrase = generator.generate();

        // Should have number and symbol
        assert!(passphrase.chars().any(|c| c.is_ascii_digit()));
        assert!(passphrase.chars().any(|c| "!@#$".contains(c)));
    }

    #[test]
    fn test_passphrase_uniqueness() {
        let mut generator = PassphraseGenerator::new(PassphraseConfig::default()).unwrap();
        let p1 = generator.generate();
        let p2 = generator.generate();

        assert_ne!(p1, p2);
    }

    #[test]
    fn test_entropy_estimation() {
        let config = PassphraseConfig::default();
        let entropy = config.estimate_entropy();

        // 10 words from ~300 word list ≈ 80+ bits
        assert!(entropy >= 80.0);
    }

    #[test]
    fn test_too_few_words_rejected() {
        let config = PassphraseConfig {
            word_count: 2,
            ..Default::default()
        };

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_capitalize() {
        assert_eq!(capitalize_first("hello"), "Hello");
        assert_eq!(capitalize_first("HELLO"), "HELLO");
        assert_eq!(capitalize_first(""), "");
    }
}
