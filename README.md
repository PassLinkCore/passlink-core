# PassLink Core

Zero-Knowledge Password Manager Core Library.

## Security Principles

1. **Per-Entry Isolation** - Each password is encrypted with its own key derived from `KDF(master_key || entry_id)`. The vault NEVER decrypts all entries at once.

2. **Just-In-Time Decryption** - Secrets are decrypted only when explicitly requested for transfer.

3. **Immediate Zeroization** - All sensitive data (`Zeroizing<T>`) is cleared immediately after use.

4. **E2E Encryption** - All network transfers are encrypted end-to-end. The server cannot see passwords.

## Cryptographic Stack

| Operation | Algorithm |
|-----------|-----------|
| Symmetric Encryption | XChaCha20-Poly1305 |
| Key Exchange | X25519 (ECDH) |
| Key Derivation | Argon2id (64MB, 4 iterations) |
| Hashing | BLAKE3 |
| Constant-time Compare | `subtle` crate |

## Module Structure

```
src/
├── crypto/         # Encryption, KDF, key exchange, hashing
├── models/         # EntryMetadata, EntrySecret, Credential, TotpAccount
├── auth/           # MasterKey derivation, Session, RateLimiter
├── edition/        # Subscription tiers (Free/Paranoid/Business)
├── protocol/       # QR Bridge Protocol, signaling messages
├── transfer/       # Secure payload encryption
├── p2p/            # Device-to-device discovery and sessions
├── generator/      # Password/passphrase generation, strength analysis
├── export/         # .plx file format import/export
├── audit/          # Audit logging
├── storage/        # [feature] SQLCipher vault
├── connection/     # [feature] WebSocket signaling
└── qr/             # [feature] QR code generation
```

## Features

```toml
[features]
default = ["full"]
full = ["storage", "connection", "qr"]
storage = ["dep:rusqlite"]         # SQLCipher-encrypted database
connection = ["dep:tokio", ...]    # Async WebSocket signaling
qr = ["dep:qrcode", "dep:image"]   # QR code generation
mlock = ["dep:memsec"]             # Memory locking (prevents swap)
```

## Usage

```rust
use passlink_core::{
    auth::MasterKeyManager,
    storage::Vault,
    models::{EntryMetadata, Credential},
    Edition,
};

// Create vault with master password
let manager = MasterKeyManager::new("strong-password-here")?;
let mut vault = Vault::create_in_memory(&manager)?;

// Add entry
let metadata = EntryMetadata::new("GitHub", "https://github.com");
let credential = Credential::new("user@example.com", "secret123");
vault.add_entry(metadata, credential.into())?;

// Decrypt single entry for transfer
let secret = vault.decrypt_secret(entry_id, &master_key)?;
// secret is Zeroizing<EntrySecret> - auto-cleared on drop
```

## Build

```bash
cargo build                           # Debug (full features)
cargo build --release                 # Release
cargo test                            # Run tests

# Minimal build
cargo build --no-default-features

# With specific features
cargo build --no-default-features --features storage
```

## Security

Found a vulnerability? Report it via [GitHub Security Advisories](https://github.com/PassLinkCore/passlink-core/security/advisories/new).

We follow responsible disclosure (90 days) and may offer bug bounties.

## License

**PassLink Core License** - Source-available, not open-source.

- View and audit the code
- Report vulnerabilities
- Personal and educational use
- **Commercial use requires a separate license**

See [LICENSE](LICENSE) for full terms.
