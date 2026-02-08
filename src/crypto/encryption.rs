//! XChaCha20-Poly1305 authenticated encryption with key commitment.
//!
//! All encryption uses XChaCha20-Poly1305 which provides:
//! - 256-bit key security
//! - 192-bit nonce (safe for random generation)
//! - Poly1305 authentication tag (prevents tampering)
//!
//! # Key Commitment
//!
//! XChaCha20-Poly1305 is not key-committing, meaning an attacker could craft
//! a ciphertext that decrypts to different plaintexts with different keys
//! (invisible salamanders attack). We add a BLAKE3-based commitment to prevent this.
//!
//! The committed encryption format is:
//! ```text
//! commitment (32 bytes) || nonce (24 bytes) || ciphertext
//! ```

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rand::RngCore;
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Nonce size for XChaCha20-Poly1305 (24 bytes / 192 bits).
pub const NONCE_SIZE: usize = 24;

/// Key size for XChaCha20-Poly1305 (32 bytes / 256 bits).
pub const KEY_SIZE: usize = 32;

/// Commitment size for key commitment (32 bytes / 256 bits).
pub const COMMITMENT_SIZE: usize = 32;

/// Generate a random encryption key.
pub fn generate_key() -> Zeroizing<[u8; KEY_SIZE]> {
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    rand::thread_rng().fill_bytes(key.as_mut());
    key
}

/// Generate a random nonce.
///
/// XChaCha20-Poly1305 uses 192-bit nonces which are safe to generate randomly
/// without risk of collision (unlike ChaCha20 with 96-bit nonces).
pub fn generate_nonce() -> [u8; NONCE_SIZE] {
    let mut nonce = [0u8; NONCE_SIZE];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce
}

/// Encrypt plaintext using XChaCha20-Poly1305.
///
/// # Arguments
/// * `key` - 256-bit encryption key
/// * `plaintext` - Data to encrypt
///
/// # Returns
/// Tuple of (nonce, ciphertext). The nonce must be stored alongside the ciphertext.
///
/// # Security
/// Each call generates a new random nonce. Never reuse nonces with the same key.
pub fn encrypt(key: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if key.len() != KEY_SIZE {
        return Err(Error::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: key.len(),
        });
    }

    // SECURITY: Do not leak internal crypto error details
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Encryption("cipher initialization failed".to_string()))?;

    let nonce_bytes = generate_nonce();
    let nonce = XNonce::from_slice(&nonce_bytes);

    // SECURITY: Do not leak internal crypto error details
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| Error::Encryption("encryption failed".to_string()))?;

    Ok((nonce_bytes.to_vec(), ciphertext))
}

/// Decrypt ciphertext using XChaCha20-Poly1305.
///
/// # Arguments
/// * `key` - 256-bit encryption key
/// * `nonce` - 192-bit nonce used during encryption
/// * `ciphertext` - Encrypted data with auth tag
///
/// # Returns
/// Decrypted plaintext wrapped in Zeroizing for automatic cleanup.
///
/// # Errors
/// Returns `Error::Decryption` if the key is wrong or data is corrupted.
pub fn decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if key.len() != KEY_SIZE {
        return Err(Error::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: key.len(),
        });
    }

    if nonce.len() != NONCE_SIZE {
        return Err(Error::InvalidNonceLength {
            expected: NONCE_SIZE,
            actual: nonce.len(),
        });
    }

    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Decryption)?;

    let nonce = XNonce::from_slice(nonce);

    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| Error::Decryption)?;

    Ok(Zeroizing::new(plaintext))
}

/// Encrypt with Additional Authenticated Data (AAD).
///
/// AAD is authenticated but not encrypted. Useful for binding ciphertext
/// to context (e.g., entry_id, message_id) to prevent replay attacks.
///
/// # Arguments
/// * `key` - 256-bit encryption key
/// * `plaintext` - Data to encrypt
/// * `aad` - Additional data to authenticate (not encrypted)
pub fn encrypt_with_aad(
    key: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    if key.len() != KEY_SIZE {
        return Err(Error::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: key.len(),
        });
    }

    // SECURITY: Do not leak internal crypto error details
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Encryption("cipher initialization failed".to_string()))?;

    let nonce_bytes = generate_nonce();
    let nonce = XNonce::from_slice(&nonce_bytes);

    let payload = Payload {
        msg: plaintext,
        aad,
    };

    // SECURITY: Do not leak internal crypto error details
    let ciphertext = cipher
        .encrypt(nonce, payload)
        .map_err(|_| Error::Encryption("encryption failed".to_string()))?;

    Ok((nonce_bytes.to_vec(), ciphertext))
}

/// Decrypt with Additional Authenticated Data (AAD).
///
/// The AAD must match exactly what was used during encryption,
/// otherwise decryption will fail.
pub fn decrypt_with_aad(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if key.len() != KEY_SIZE {
        return Err(Error::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: key.len(),
        });
    }

    if nonce.len() != NONCE_SIZE {
        return Err(Error::InvalidNonceLength {
            expected: NONCE_SIZE,
            actual: nonce.len(),
        });
    }

    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Decryption)?;

    let nonce = XNonce::from_slice(nonce);

    let payload = Payload {
        msg: ciphertext,
        aad,
    };

    let plaintext = cipher
        .decrypt(nonce, payload)
        .map_err(|_| Error::Decryption)?;

    Ok(Zeroizing::new(plaintext))
}

// =============================================================================
// Key-Committing Encryption
// =============================================================================

/// Compute key commitment using BLAKE3.
///
/// The commitment binds the key and nonce together, preventing attacks where
/// an adversary crafts a ciphertext that decrypts validly under multiple keys.
///
/// # Security
///
/// commitment = BLAKE3(key || nonce || "passlink-key-commitment-v1")
fn compute_commitment(key: &[u8], nonce: &[u8]) -> [u8; COMMITMENT_SIZE] {
    use blake3::Hasher;

    let mut hasher = Hasher::new();
    hasher.update(key);
    hasher.update(nonce);
    hasher.update(b"passlink-key-commitment-v1");

    let mut commitment = [0u8; COMMITMENT_SIZE];
    commitment.copy_from_slice(hasher.finalize().as_bytes());
    commitment
}

/// Encrypt with key commitment.
///
/// Returns a blob containing: commitment || nonce || ciphertext
///
/// # Security
///
/// This prevents invisible salamanders attacks by binding the ciphertext
/// to a specific key. During decryption, the commitment is verified before
/// attempting decryption.
pub fn encrypt_committed(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    if key.len() != KEY_SIZE {
        return Err(Error::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: key.len(),
        });
    }

    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Encryption("cipher initialization failed".to_string()))?;

    let nonce_bytes = generate_nonce();
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| Error::Encryption("encryption failed".to_string()))?;

    // Compute commitment
    let commitment = compute_commitment(key, &nonce_bytes);

    // Format: commitment (32) || nonce (24) || ciphertext
    let mut result = Vec::with_capacity(COMMITMENT_SIZE + NONCE_SIZE + ciphertext.len());
    result.extend_from_slice(&commitment);
    result.extend_from_slice(&nonce_bytes);
    result.extend(ciphertext);

    Ok(result)
}

/// Decrypt with key commitment verification.
///
/// Expects blob format: commitment (32) || nonce (24) || ciphertext
///
/// # Security
///
/// The commitment is verified BEFORE decryption to prevent oracle attacks.
/// If commitment doesn't match, we reject immediately without attempting decryption.
pub fn decrypt_committed(key: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if key.len() != KEY_SIZE {
        return Err(Error::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: key.len(),
        });
    }

    // Minimum size check
    let min_size = COMMITMENT_SIZE + NONCE_SIZE + 16; // 16 = auth tag minimum
    if blob.len() < min_size {
        return Err(Error::Decryption);
    }

    // Extract components
    let commitment = &blob[..COMMITMENT_SIZE];
    let nonce = &blob[COMMITMENT_SIZE..COMMITMENT_SIZE + NONCE_SIZE];
    let ciphertext = &blob[COMMITMENT_SIZE + NONCE_SIZE..];

    // SECURITY: Verify commitment FIRST using constant-time comparison
    let expected_commitment = compute_commitment(key, nonce);
    use subtle::ConstantTimeEq;
    if commitment.ct_eq(&expected_commitment).unwrap_u8() != 1 {
        return Err(Error::Decryption);
    }

    // Commitment verified - now decrypt
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Decryption)?;

    let nonce = XNonce::from_slice(nonce);

    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| Error::Decryption)?;

    Ok(Zeroizing::new(plaintext))
}

/// Encrypt with key commitment and AAD.
///
/// Returns a blob containing: commitment || nonce || ciphertext
pub fn encrypt_committed_with_aad(
    key: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if key.len() != KEY_SIZE {
        return Err(Error::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: key.len(),
        });
    }

    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Encryption("cipher initialization failed".to_string()))?;

    let nonce_bytes = generate_nonce();
    let nonce = XNonce::from_slice(&nonce_bytes);

    let payload = Payload {
        msg: plaintext,
        aad,
    };

    let ciphertext = cipher
        .encrypt(nonce, payload)
        .map_err(|_| Error::Encryption("encryption failed".to_string()))?;

    // Compute commitment (includes AAD in commitment for extra binding)
    let commitment = {
        use blake3::Hasher;
        let mut hasher = Hasher::new();
        hasher.update(key);
        hasher.update(&nonce_bytes);
        hasher.update(aad);
        hasher.update(b"passlink-key-commitment-v1");
        let mut c = [0u8; COMMITMENT_SIZE];
        c.copy_from_slice(hasher.finalize().as_bytes());
        c
    };

    // Format: commitment (32) || nonce (24) || ciphertext
    let mut result = Vec::with_capacity(COMMITMENT_SIZE + NONCE_SIZE + ciphertext.len());
    result.extend_from_slice(&commitment);
    result.extend_from_slice(&nonce_bytes);
    result.extend(ciphertext);

    Ok(result)
}

/// Decrypt with key commitment and AAD verification.
///
/// Expects blob format: commitment (32) || nonce (24) || ciphertext
pub fn decrypt_committed_with_aad(
    key: &[u8],
    blob: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if key.len() != KEY_SIZE {
        return Err(Error::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: key.len(),
        });
    }

    // Minimum size check
    let min_size = COMMITMENT_SIZE + NONCE_SIZE + 16;
    if blob.len() < min_size {
        return Err(Error::Decryption);
    }

    // Extract components
    let commitment = &blob[..COMMITMENT_SIZE];
    let nonce = &blob[COMMITMENT_SIZE..COMMITMENT_SIZE + NONCE_SIZE];
    let ciphertext = &blob[COMMITMENT_SIZE + NONCE_SIZE..];

    // Compute expected commitment (includes AAD)
    let expected_commitment = {
        use blake3::Hasher;
        let mut hasher = Hasher::new();
        hasher.update(key);
        hasher.update(nonce);
        hasher.update(aad);
        hasher.update(b"passlink-key-commitment-v1");
        let mut c = [0u8; COMMITMENT_SIZE];
        c.copy_from_slice(hasher.finalize().as_bytes());
        c
    };

    // SECURITY: Verify commitment FIRST
    use subtle::ConstantTimeEq;
    if commitment.ct_eq(&expected_commitment).unwrap_u8() != 1 {
        return Err(Error::Decryption);
    }

    // Commitment verified - now decrypt
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Decryption)?;

    let nonce = XNonce::from_slice(nonce);

    let payload = Payload {
        msg: ciphertext,
        aad,
    };

    let plaintext = cipher
        .decrypt(nonce, payload)
        .map_err(|_| Error::Decryption)?;

    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt() {
        let key = generate_key();
        let plaintext = b"Hello, PassLink!";

        let (nonce, ciphertext) = encrypt(&*key, plaintext).unwrap();
        let decrypted = decrypt(&*key, &nonce, &ciphertext).unwrap();

        assert_eq!(&*decrypted, plaintext);
    }

    #[test]
    fn test_wrong_key_fails() {
        let key1 = generate_key();
        let key2 = generate_key();
        let plaintext = b"Secret data";

        let (nonce, ciphertext) = encrypt(&*key1, plaintext).unwrap();
        let result = decrypt(&*key2, &nonce, &ciphertext);

        assert!(matches!(result, Err(Error::Decryption)));
    }

    #[test]
    fn test_tampered_ciphertext_fails() {
        let key = generate_key();
        let plaintext = b"Secret data";

        let (nonce, mut ciphertext) = encrypt(&*key, plaintext).unwrap();

        // Tamper with ciphertext
        if let Some(byte) = ciphertext.get_mut(0) {
            *byte ^= 0xFF;
        }

        let result = decrypt(&*key, &nonce, &ciphertext);
        assert!(matches!(result, Err(Error::Decryption)));
    }

    #[test]
    fn test_encrypt_decrypt_with_aad() {
        let key = generate_key();
        let plaintext = b"Secret password";
        let aad = b"entry-id-12345";

        let (nonce, ciphertext) = encrypt_with_aad(&*key, plaintext, aad).unwrap();
        let decrypted = decrypt_with_aad(&*key, &nonce, &ciphertext, aad).unwrap();

        assert_eq!(&*decrypted, plaintext);
    }

    #[test]
    fn test_wrong_aad_fails() {
        let key = generate_key();
        let plaintext = b"Secret password";
        let aad1 = b"entry-id-12345";
        let aad2 = b"entry-id-99999";

        let (nonce, ciphertext) = encrypt_with_aad(&*key, plaintext, aad1).unwrap();
        let result = decrypt_with_aad(&*key, &nonce, &ciphertext, aad2);

        assert!(matches!(result, Err(Error::Decryption)));
    }

    #[test]
    fn test_nonce_uniqueness() {
        let nonce1 = generate_nonce();
        let nonce2 = generate_nonce();

        // Nonces should be different (with overwhelming probability)
        assert_ne!(nonce1, nonce2);
    }

    // =========================================================================
    // Key-Committing Encryption Tests
    // =========================================================================

    #[test]
    fn test_committed_encrypt_decrypt() {
        let key = generate_key();
        let plaintext = b"Hello, PassLink with commitment!";

        let blob = encrypt_committed(&*key, plaintext).unwrap();
        let decrypted = decrypt_committed(&*key, &blob).unwrap();

        assert_eq!(&*decrypted, plaintext);
    }

    #[test]
    fn test_committed_wrong_key_fails() {
        let key1 = generate_key();
        let key2 = generate_key();
        let plaintext = b"Secret data";

        let blob = encrypt_committed(&*key1, plaintext).unwrap();
        let result = decrypt_committed(&*key2, &blob);

        // Should fail at commitment check, not decryption
        assert!(matches!(result, Err(Error::Decryption)));
    }

    #[test]
    fn test_committed_tampered_commitment_fails() {
        let key = generate_key();
        let plaintext = b"Secret data";

        let mut blob = encrypt_committed(&*key, plaintext).unwrap();

        // Tamper with commitment (first 32 bytes)
        blob[0] ^= 0xFF;

        let result = decrypt_committed(&*key, &blob);
        assert!(matches!(result, Err(Error::Decryption)));
    }

    #[test]
    fn test_committed_tampered_ciphertext_fails() {
        let key = generate_key();
        let plaintext = b"Secret data";

        let mut blob = encrypt_committed(&*key, plaintext).unwrap();

        // Tamper with ciphertext (after commitment + nonce)
        let ct_offset = COMMITMENT_SIZE + NONCE_SIZE;
        if blob.len() > ct_offset {
            blob[ct_offset] ^= 0xFF;
        }

        let result = decrypt_committed(&*key, &blob);
        assert!(matches!(result, Err(Error::Decryption)));
    }

    #[test]
    fn test_committed_with_aad() {
        let key = generate_key();
        let plaintext = b"Secret password";
        let aad = b"entry-id-12345";

        let blob = encrypt_committed_with_aad(&*key, plaintext, aad).unwrap();
        let decrypted = decrypt_committed_with_aad(&*key, &blob, aad).unwrap();

        assert_eq!(&*decrypted, plaintext);
    }

    #[test]
    fn test_committed_wrong_aad_fails() {
        let key = generate_key();
        let plaintext = b"Secret password";
        let aad1 = b"entry-id-12345";
        let aad2 = b"entry-id-99999";

        let blob = encrypt_committed_with_aad(&*key, plaintext, aad1).unwrap();
        let result = decrypt_committed_with_aad(&*key, &blob, aad2);

        // Should fail at commitment check since AAD is part of commitment
        assert!(matches!(result, Err(Error::Decryption)));
    }

    #[test]
    fn test_committed_blob_format() {
        let key = generate_key();
        let plaintext = b"Test";

        let blob = encrypt_committed(&*key, plaintext).unwrap();

        // Verify minimum size: commitment (32) + nonce (24) + ciphertext (4 + 16 tag)
        assert!(blob.len() >= COMMITMENT_SIZE + NONCE_SIZE + 16);

        // First 32 bytes should be commitment
        assert_eq!(blob.len(), COMMITMENT_SIZE + NONCE_SIZE + plaintext.len() + 16);
    }
}
