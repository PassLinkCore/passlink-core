//! X25519 Elliptic Curve Diffie-Hellman key exchange.
//!
//! Used for establishing shared secrets between mobile app and web client
//! without the server being able to derive the secret.

use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Size of X25519 public key (32 bytes).
pub const PUBLIC_KEY_SIZE: usize = 32;

/// Size of X25519 secret key (32 bytes).
pub const SECRET_KEY_SIZE: usize = 32;

/// X25519 public key wrapper.
#[derive(Clone, Debug)]
pub struct PublicKey(X25519PublicKey);

impl PublicKey {
    /// Create from raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PUBLIC_KEY_SIZE {
            return Err(Error::InvalidKeyLength {
                expected: PUBLIC_KEY_SIZE,
                actual: bytes.len(),
            });
        }

        let mut arr = [0u8; PUBLIC_KEY_SIZE];
        arr.copy_from_slice(bytes);
        Ok(Self(X25519PublicKey::from(arr)))
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        self.0.as_bytes()
    }

    /// Encode to base64url (for QR codes).
    pub fn to_base64url(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.as_bytes())
    }

    /// Decode from base64url.
    pub fn from_base64url(s: &str) -> Result<Self> {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|e| Error::InvalidInput(format!("Invalid base64: {}", e)))?;
        Self::from_bytes(&bytes)
    }
}

/// X25519 secret key wrapper with automatic zeroization.
pub struct SecretKey(StaticSecret);

impl SecretKey {
    /// Create from raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SECRET_KEY_SIZE {
            return Err(Error::InvalidKeyLength {
                expected: SECRET_KEY_SIZE,
                actual: bytes.len(),
            });
        }

        // SECURITY: Use Zeroizing to ensure temporary array is zeroized on drop
        let mut arr = Zeroizing::new([0u8; SECRET_KEY_SIZE]);
        arr.copy_from_slice(bytes);
        let secret = StaticSecret::from(*arr);
        // arr is automatically zeroized when dropped here

        Ok(Self(secret))
    }

    /// Compute shared secret with peer's public key.
    ///
    /// Returns a 32-byte shared secret that can be used as key material.
    /// The shared secret is wrapped in Zeroizing for automatic cleanup.
    pub fn diffie_hellman(&self, peer_public: &PublicKey) -> Zeroizing<[u8; 32]> {
        let shared = self.0.diffie_hellman(&peer_public.0);
        Zeroizing::new(*shared.as_bytes())
    }
}

/// Key pair containing both public and secret keys.
pub struct KeyPair {
    /// Public key (can be shared).
    pub public: PublicKey,
    /// Secret key (must be kept private).
    pub secret: SecretKey,
}

/// Generate a new X25519 key pair.
///
/// Uses OS-provided cryptographically secure random number generator.
pub fn generate_keypair() -> KeyPair {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = X25519PublicKey::from(&secret);

    KeyPair {
        public: PublicKey(public),
        secret: SecretKey(secret),
    }
}

/// Compute shared secret between two parties.
///
/// This is a convenience function that performs X25519 ECDH.
/// Both parties will derive the same shared secret.
///
/// # Arguments
/// * `our_secret` - Our secret key
/// * `their_public` - Their public key
///
/// # Returns
/// 32-byte shared secret wrapped in Zeroizing.
pub fn compute_shared_secret(
    our_secret: &SecretKey,
    their_public: &PublicKey,
) -> Zeroizing<[u8; 32]> {
    our_secret.diffie_hellman(their_public)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_exchange() {
        // Simulate Alice and Bob
        let alice = generate_keypair();
        let bob = generate_keypair();

        // Both compute shared secret
        let alice_shared = compute_shared_secret(&alice.secret, &bob.public);
        let bob_shared = compute_shared_secret(&bob.secret, &alice.public);

        // They should get the same result
        assert_eq!(*alice_shared, *bob_shared);
    }

    #[test]
    fn test_public_key_serialization() {
        let keypair = generate_keypair();

        // Round-trip through bytes
        let bytes = keypair.public.as_bytes();
        let restored = PublicKey::from_bytes(bytes).unwrap();

        assert_eq!(keypair.public.as_bytes(), restored.as_bytes());
    }

    #[test]
    fn test_public_key_base64url() {
        let keypair = generate_keypair();

        // Round-trip through base64url
        let encoded = keypair.public.to_base64url();
        let decoded = PublicKey::from_base64url(&encoded).unwrap();

        assert_eq!(keypair.public.as_bytes(), decoded.as_bytes());
    }

    #[test]
    fn test_different_keypairs_different_public_keys() {
        let kp1 = generate_keypair();
        let kp2 = generate_keypair();

        assert_ne!(kp1.public.as_bytes(), kp2.public.as_bytes());
    }

    #[test]
    fn test_invalid_public_key_length() {
        let result = PublicKey::from_bytes(&[0u8; 16]);
        assert!(matches!(result, Err(Error::InvalidKeyLength { .. })));
    }
}
