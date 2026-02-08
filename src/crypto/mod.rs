//! Cryptographic primitives for PassLink.
//!
//! This module provides:
//! - XChaCha20-Poly1305 authenticated encryption
//! - X25519 key exchange (ECDH)
//! - Argon2id key derivation
//! - BLAKE3 hashing
//! - HKDF for session key derivation
//! - Memory locking (optional, with `mlock` feature)

mod encryption;
mod key_exchange;
mod kdf;
mod hash;
mod memory;

pub use encryption::{
    encrypt, decrypt,
    encrypt_with_aad, decrypt_with_aad,
    encrypt_committed, decrypt_committed,
    encrypt_committed_with_aad, decrypt_committed_with_aad,
    generate_nonce, generate_key,
    NONCE_SIZE, KEY_SIZE, COMMITMENT_SIZE,
};

pub use key_exchange::{
    KeyPair, PublicKey, SecretKey,
    generate_keypair, compute_shared_secret,
};

pub use kdf::{
    derive_master_key, derive_entry_key, derive_database_key,
    generate_salt, verify_password_strength,
    SALT_SIZE, ARGON2_MEMORY_KB, ARGON2_ITERATIONS, ARGON2_PARALLELISM,
};

pub use hash::{
    hash, hash_to_hex,
    derive_session_key, generate_visual_fingerprint,
    bytes_to_emoji,
};

pub use memory::{
    LockedBox, mlock_slice, munlock_slice,
    secure_compare, secure_zero,
};

/// Derive key from password with custom parameters (for export/import).
pub fn derive_key(
    password: &[u8],
    salt: &[u8],
    memory_kb: u32,
    iterations: u32,
) -> crate::Result<zeroize::Zeroizing<[u8; KEY_SIZE]>> {
    use argon2::{Argon2, Algorithm, Params, Version};

    let params = Params::new(memory_kb, iterations, 4, Some(KEY_SIZE))
        .map_err(|e| crate::Error::KeyDerivation(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = zeroize::Zeroizing::new([0u8; KEY_SIZE]);
    argon2
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|e| crate::Error::KeyDerivation(e.to_string()))?;

    Ok(key)
}

/// Hash data for checksums.
pub fn hash_data(data: &[u8]) -> [u8; 32] {
    hash(data)
}

/// Generate visual fingerprint as a single string (4 emoji).
pub fn visual_fingerprint(shared_secret: &[u8]) -> String {
    let fp = generate_visual_fingerprint(shared_secret);
    fp.join("")
}
