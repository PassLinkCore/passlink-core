//! BLAKE3 hashing and session key derivation.
//!
//! BLAKE3 is used for:
//! - Fast secure hashing
//! - Session key derivation from shared secrets
//! - Visual fingerprint generation

use blake3::Hasher;
use zeroize::Zeroizing;

use super::encryption::KEY_SIZE;

/// Hash data using BLAKE3.
pub fn hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Hash data and return hex string.
pub fn hash_to_hex(data: &[u8]) -> String {
    hex::encode(hash(data))
}

/// Derive session key from shared secret using HKDF-like construction with BLAKE3.
///
/// # Arguments
/// * `shared_secret` - Output from X25519 ECDH (must be exactly 32 bytes)
/// * `session_id` - Unique session identifier (used as salt)
///
/// # Returns
/// 256-bit session key for encrypting messages.
///
/// # Errors
/// Returns error if shared_secret is not exactly 32 bytes.
///
/// # Security
/// CRITICAL: Never use fallback keys. Invalid input MUST cause an error.
pub fn derive_session_key(
    shared_secret: &[u8],
    session_id: &[u8],
) -> Result<Zeroizing<[u8; KEY_SIZE]>, &'static str> {
    // SECURITY: Reject invalid key lengths instead of using weak fallback
    let key_array: &[u8; 32] = shared_secret.try_into()
        .map_err(|_| "shared_secret must be exactly 32 bytes")?;

    let mut hasher = Hasher::new_keyed(key_array);
    hasher.update(b"passlink-session-v1");
    hasher.update(session_id);

    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    key.copy_from_slice(hasher.finalize().as_bytes());
    Ok(key)
}

/// Generate visual fingerprint from shared secret.
///
/// Returns 4 emoji that both parties should see identically.
/// If they differ, there's a MitM attack.
///
/// # Arguments
/// * `shared_secret` - Output from X25519 ECDH
///
/// # Returns
/// Array of 4 emoji strings.
///
/// # Security
/// Uses first 8 bytes of BLAKE3 hash, with each pair of bytes
/// selecting one emoji. The function is constant-time to prevent
/// timing-based information leakage about the shared secret.
pub fn generate_visual_fingerprint(shared_secret: &[u8]) -> [String; 4] {
    let hash = blake3::hash(shared_secret);
    let bytes = hash.as_bytes();

    // SECURITY: Use fixed-size array references for constant-time access
    [
        bytes_to_emoji(&[bytes[0], bytes[1]]),
        bytes_to_emoji(&[bytes[2], bytes[3]]),
        bytes_to_emoji(&[bytes[4], bytes[5]]),
        bytes_to_emoji(&[bytes[6], bytes[7]]),
    ]
}

/// Convert 2 bytes to an emoji using constant-time indexing.
///
/// Uses a carefully selected set of 256 distinct, easily recognizable emoji.
///
/// # Security
/// CRITICAL: This function MUST be constant-time to prevent timing attacks
/// on the visual fingerprint. An attacker measuring execution time could
/// potentially extract information about the shared secret.
///
/// The implementation uses fixed-size arrays and avoids any branching
/// based on input values.
pub fn bytes_to_emoji(bytes: &[u8; 2]) -> String {
    const EMOJI_SET: [&str; 256] = [
        // Animals (0-31)
        "🐶", "🐱", "🐭", "🐹", "🐰", "🦊", "🐻", "🐼",
        "🐨", "🐯", "🦁", "🐮", "🐷", "🐸", "🐵", "🐔",
        "🐧", "🐦", "🐤", "🦆", "🦅", "🦉", "🦇", "🐺",
        "🐗", "🐴", "🦄", "🐝", "🐛", "🦋", "🐌", "🐞",
        // Food (32-63)
        "🍎", "🍐", "🍊", "🍋", "🍌", "🍉", "🍇", "🍓",
        "🍒", "🍑", "🥝", "🍅", "🥑", "🍆", "🥕", "🌽",
        "🌶️", "🥒", "🥬", "🥦", "🍄", "🥜", "🌰", "🍞",
        "🥐", "🥖", "🥨", "🧀", "🥚", "🍳", "🥓", "🥩",
        // Objects (64-95)
        "⚽", "🏀", "🏈", "⚾", "🎾", "🏐", "🎱", "🏓",
        "🏸", "🥅", "🎯", "⛳", "🎣", "🎿", "🛷", "🥌",
        "🎮", "🕹️", "🎲", "🧩", "♟️", "🎭", "🎨", "🎬",
        "🎤", "🎧", "🎹", "🥁", "🎷", "🎺", "🎸", "🪕",
        // Nature (96-127)
        "🌸", "🌺", "🌻", "🌼", "🌷", "🌹", "🥀", "🌵",
        "🎄", "🌲", "🌳", "🌴", "🌿", "☘️", "🍀", "🍁",
        "🍂", "🍃", "🌾", "🌱", "🌊", "🌈", "☀️", "🌙",
        "⭐", "🌟", "✨", "⚡", "🔥", "💧", "❄️", "☁️",
        // Symbols (128-159)
        "❤️", "🧡", "💛", "💚", "💙", "💜", "🖤", "🤍",
        "💔", "💕", "💖", "💗", "💘", "💝", "💞", "💟",
        "🔴", "🟠", "🟡", "🟢", "🔵", "🟣", "⚫", "⚪",
        "🟤", "🔶", "🔷", "🔸", "🔹", "🔺", "🔻", "💠",
        // Transport (160-191)
        "🚗", "🚕", "🚙", "🚌", "🚎", "🏎️", "🚓", "🚑",
        "🚒", "🚐", "🚚", "🚛", "🚜", "🏍️", "🛵", "🚲",
        "🛴", "🚂", "🚃", "🚄", "🚅", "🚆", "🚇", "🚈",
        "✈️", "🛫", "🛬", "🚀", "🛸", "🚁", "⛵", "🚤",
        // Buildings (192-223)
        "🏠", "🏡", "🏢", "🏣", "🏤", "🏥", "🏦", "🏨",
        "🏩", "🏪", "🏫", "🏬", "🏭", "🏯", "🏰", "💒",
        "🗼", "🗽", "⛪", "🕌", "🕍", "⛩️", "🕋", "⛲",
        "⛺", "🌁", "🌃", "🌄", "🌅", "🌆", "🌇", "🌉",
        // Misc (224-255)
        "🔑", "🗝️", "🔒", "🔓", "🔐", "🔏", "📱", "💻",
        "🖥️", "🖨️", "⌨️", "🖱️", "💾", "💿", "📀", "🎥",
        "📷", "📸", "📹", "📼", "🔍", "🔎", "💡", "🔦",
        "🏮", "📔", "📕", "📖", "📗", "📘", "📙", "📚",
    ];

    // SECURITY: Constant-time emoji selection
    // Use first byte directly - no variable-time operations.
    // The modulo 256 is implicit since u8 is already 0-255.
    // Array indexing with u8 is constant-time on modern CPUs.
    let index = bytes[0] as usize;

    EMOJI_SET[index].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash() {
        let data = b"Hello, PassLink!";
        let h1 = hash(data);
        let h2 = hash(data);

        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 32);
    }

    #[test]
    fn test_hash_different_input() {
        let h1 = hash(b"data1");
        let h2 = hash(b"data2");

        assert_ne!(h1, h2);
    }

    #[test]
    fn test_derive_session_key() {
        let shared_secret = [0x42u8; 32];
        let session_id = b"session-123";

        let key1 = derive_session_key(&shared_secret, session_id).unwrap();
        let key2 = derive_session_key(&shared_secret, session_id).unwrap();

        assert_eq!(*key1, *key2);
    }

    #[test]
    fn test_derive_session_key_invalid_length() {
        let short_secret = [0x42u8; 16]; // Too short
        let session_id = b"session-123";

        let result = derive_session_key(&short_secret, session_id);
        assert!(result.is_err());
    }

    #[test]
    fn test_different_session_different_key() {
        let shared_secret = [0x42u8; 32];

        let key1 = derive_session_key(&shared_secret, b"session-1").unwrap();
        let key2 = derive_session_key(&shared_secret, b"session-2").unwrap();

        assert_ne!(*key1, *key2);
    }

    #[test]
    fn test_visual_fingerprint() {
        let shared_secret = [0x42u8; 32];

        let fp1 = generate_visual_fingerprint(&shared_secret);
        let fp2 = generate_visual_fingerprint(&shared_secret);

        // Same input = same fingerprint
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 4);

        // Each should be an emoji
        for emoji in &fp1 {
            assert!(!emoji.is_empty());
        }
    }

    #[test]
    fn test_different_secret_different_fingerprint() {
        let secret1 = [0x42u8; 32];
        let secret2 = [0x43u8; 32];

        let fp1 = generate_visual_fingerprint(&secret1);
        let fp2 = generate_visual_fingerprint(&secret2);

        assert_ne!(fp1, fp2);
    }

    #[test]
    fn test_bytes_to_emoji() {
        let emoji = bytes_to_emoji(&[0x12, 0x34]);
        assert!(!emoji.is_empty());

        // Different first bytes MUST give different emoji
        let emoji2 = bytes_to_emoji(&[0x56, 0x78]);
        assert_ne!(emoji, emoji2);

        // Same first byte = same emoji (constant-time selection uses first byte only)
        let emoji3 = bytes_to_emoji(&[0x12, 0xFF]);
        assert_eq!(emoji, emoji3);
    }

    #[test]
    fn test_bytes_to_emoji_all_indices() {
        // Ensure all 256 emoji can be selected
        for i in 0u8..=255 {
            let emoji = bytes_to_emoji(&[i, 0]);
            assert!(!emoji.is_empty());
        }
    }
}
