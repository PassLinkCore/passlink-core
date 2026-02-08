//! Import functionality.

use zeroize::Zeroizing;

use crate::crypto::{derive_key, decrypt, hash_data, NONCE_SIZE};
use super::format::{ExportFormat, ExportMetadata, ExportEntry, PLX_MAGIC, PLX_VERSION};

/// Import configuration.
#[derive(Debug, Clone)]
pub struct ImportConfig {
    /// Argon2 memory cost in KB.
    pub memory_cost_kb: u32,

    /// Argon2 iterations.
    pub iterations: u32,

    /// Allow import from older versions.
    pub allow_legacy: bool,
}

impl Default for ImportConfig {
    fn default() -> Self {
        Self {
            memory_cost_kb: 64 * 1024, // 64 MB
            iterations: 3,
            allow_legacy: true,
        }
    }
}

/// Import-specific errors.
#[derive(Debug, Clone)]
pub enum ImportError {
    /// Invalid file format.
    InvalidFormat(String),

    /// Unsupported version.
    UnsupportedVersion(u8),

    /// Checksum mismatch.
    ChecksumMismatch,

    /// Wrong password.
    WrongPassword,

    /// Corrupted data.
    CorruptedData(String),
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidFormat(s) => write!(f, "Invalid format: {}", s),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {}", v),
            Self::ChecksumMismatch => write!(f, "File checksum mismatch - file may be corrupted"),
            Self::WrongPassword => write!(f, "Wrong password"),
            Self::CorruptedData(s) => write!(f, "Corrupted data: {}", s),
        }
    }
}

impl std::error::Error for ImportError {}

/// Import result.
#[derive(Debug)]
pub struct ImportResult {
    /// Imported data.
    pub data: ExportFormat,

    /// File version.
    pub version: u8,

    /// Number of imported entries.
    pub entry_count: usize,
}

/// Secure importer.
pub struct Importer {
    config: ImportConfig,
}

impl Importer {
    /// Create new importer.
    pub fn new(config: ImportConfig) -> Self {
        Self { config }
    }

    /// Import from encrypted PLX data.
    ///
    /// # Arguments
    ///
    /// * `data` - Encrypted PLX file data
    /// * `password` - Export password (will be zeroized)
    ///
    /// # Security
    ///
    /// - Validates checksum before decryption
    /// - Verifies magic bytes and version
    /// - Decrypts using provided password
    pub fn import(
        &self,
        data: &[u8],
        password: Zeroizing<String>,
    ) -> std::result::Result<ImportResult, ImportError> {
        // Minimum size check: magic(4) + version(1) + salt(32) + nonce(24) + meta_len(4) +
        // nonce(24) + entries_len(4) + checksum(32)
        if data.len() < 125 {
            return Err(ImportError::InvalidFormat("File too small".to_string()));
        }

        // Verify magic bytes
        if &data[0..4] != PLX_MAGIC {
            return Err(ImportError::InvalidFormat("Invalid magic bytes".to_string()));
        }

        // Check version
        let version = data[4];
        if version > PLX_VERSION && !self.config.allow_legacy {
            return Err(ImportError::UnsupportedVersion(version));
        }

        // Verify checksum
        let checksum_start = data.len() - 32;
        let file_checksum = &data[checksum_start..];
        let computed_checksum = hash_data(&data[..checksum_start]);

        if file_checksum != computed_checksum {
            return Err(ImportError::ChecksumMismatch);
        }

        // Extract salt
        let salt = &data[5..37];

        // Derive key
        let key = derive_key(
            password.as_bytes(),
            salt,
            self.config.memory_cost_kb,
            self.config.iterations,
        ).map_err(|_| ImportError::WrongPassword)?;

        // Read metadata
        let mut pos = 37;

        // Metadata nonce
        if pos + NONCE_SIZE > checksum_start {
            return Err(ImportError::CorruptedData("Metadata nonce overflow".to_string()));
        }
        let meta_nonce = &data[pos..pos + NONCE_SIZE];
        pos += NONCE_SIZE;

        // Metadata length
        if pos + 4 > checksum_start {
            return Err(ImportError::CorruptedData("Metadata length overflow".to_string()));
        }
        let meta_len = read_u32(&data[pos..pos + 4]) as usize;
        pos += 4;

        // Metadata ciphertext
        if pos + meta_len > checksum_start {
            return Err(ImportError::CorruptedData("Metadata overflow".to_string()));
        }
        let meta_ciphertext = &data[pos..pos + meta_len];
        pos += meta_len;

        // Entries nonce
        if pos + NONCE_SIZE > checksum_start {
            return Err(ImportError::CorruptedData("Entries nonce overflow".to_string()));
        }
        let entries_nonce = &data[pos..pos + NONCE_SIZE];
        pos += NONCE_SIZE;

        // Entries length
        if pos + 4 > checksum_start {
            return Err(ImportError::CorruptedData("Entries length overflow".to_string()));
        }
        let entries_len = read_u32(&data[pos..pos + 4]) as usize;
        pos += 4;

        // Entries ciphertext
        if pos + entries_len > checksum_start {
            return Err(ImportError::CorruptedData("Entries overflow".to_string()));
        }
        let entries_ciphertext = &data[pos..pos + entries_len];

        // Decrypt metadata
        let metadata_json = decrypt(&*key, meta_nonce, meta_ciphertext)
            .map_err(|_| ImportError::WrongPassword)?;

        let metadata: ExportMetadata = serde_json::from_slice(&metadata_json)
            .map_err(|e| ImportError::CorruptedData(format!("Metadata parse error: {}", e)))?;

        // Decrypt entries
        let entries_json = decrypt(&*key, entries_nonce, entries_ciphertext)
            .map_err(|_| ImportError::WrongPassword)?;

        let entries: Vec<ExportEntry> = serde_json::from_slice(&entries_json)
            .map_err(|e| ImportError::CorruptedData(format!("Entries parse error: {}", e)))?;

        let entry_count = entries.len();

        Ok(ImportResult {
            data: ExportFormat { metadata, entries },
            version,
            entry_count,
        })
    }

    /// Import from file.
    pub fn import_from_file(
        &self,
        path: &std::path::Path,
        password: Zeroizing<String>,
    ) -> std::result::Result<ImportResult, ImportError> {
        let data = std::fs::read(path)
            .map_err(|e| ImportError::CorruptedData(format!("Read error: {}", e)))?;

        self.import(&data, password)
    }

    /// Verify file without full decryption.
    ///
    /// Returns metadata if password is correct.
    pub fn verify(
        &self,
        data: &[u8],
        password: Zeroizing<String>,
    ) -> std::result::Result<ExportMetadata, ImportError> {
        // Same validation as import
        if data.len() < 125 {
            return Err(ImportError::InvalidFormat("File too small".to_string()));
        }

        if &data[0..4] != PLX_MAGIC {
            return Err(ImportError::InvalidFormat("Invalid magic bytes".to_string()));
        }

        // Verify checksum
        let checksum_start = data.len() - 32;
        let file_checksum = &data[checksum_start..];
        let computed_checksum = hash_data(&data[..checksum_start]);

        if file_checksum != computed_checksum {
            return Err(ImportError::ChecksumMismatch);
        }

        let salt = &data[5..37];

        let key = derive_key(
            password.as_bytes(),
            salt,
            self.config.memory_cost_kb,
            self.config.iterations,
        ).map_err(|_| ImportError::WrongPassword)?;

        // Only decrypt metadata
        let meta_nonce = &data[37..37 + NONCE_SIZE];
        let meta_len = read_u32(&data[37 + NONCE_SIZE..37 + NONCE_SIZE + 4]) as usize;
        let meta_ciphertext = &data[37 + NONCE_SIZE + 4..37 + NONCE_SIZE + 4 + meta_len];

        let metadata_json = decrypt(&*key, meta_nonce, meta_ciphertext)
            .map_err(|_| ImportError::WrongPassword)?;

        serde_json::from_slice(&metadata_json)
            .map_err(|e| ImportError::CorruptedData(format!("Metadata parse error: {}", e)))
    }
}

impl Default for Importer {
    fn default() -> Self {
        Self::new(ImportConfig::default())
    }
}

/// Read u32 from little-endian bytes.
fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::{Exporter, ExportEntry};
    use uuid::Uuid;

    fn create_test_export() -> ExportFormat {
        let mut export = ExportFormat::new(
            "test-device".to_string(),
            "Test Device".to_string(),
            Some("Test export".to_string()),
        );

        export.add_entry(ExportEntry {
            id: Uuid::new_v4(),
            entry_type: "password".to_string(),
            service_name: "GitHub".to_string(),
            url: Some("https://github.com".to_string()),
            icon: None,
            username: Some("user@example.com".to_string()),
            password: Some("super_secret_password".to_string()),
            totp_secret: None,
            totp_issuer: None,
            notes: Some("My notes".to_string()),
            created_at: 1234567890,
            updated_at: 1234567890,
            tags: vec!["work".to_string()],
            custom_fields: vec![],
        });

        export
    }

    #[test]
    fn test_import_roundtrip() {
        let password = "strong_password_123";

        // Export
        let exporter = Exporter::default();
        let export = create_test_export();
        let export_result = exporter.export(
            &export,
            Zeroizing::new(password.to_string()),
        ).unwrap();

        // Import
        let importer = Importer::default();
        let import_result = importer.import(
            &export_result.data,
            Zeroizing::new(password.to_string()),
        ).unwrap();

        assert_eq!(import_result.entry_count, 1);
        assert_eq!(import_result.data.entries[0].service_name, "GitHub");
        assert_eq!(import_result.data.entries[0].password, Some("super_secret_password".to_string()));
    }

    #[test]
    fn test_wrong_password() {
        let password = "strong_password_123";

        // Export
        let exporter = Exporter::default();
        let export = create_test_export();
        let export_result = exporter.export(
            &export,
            Zeroizing::new(password.to_string()),
        ).unwrap();

        // Import with wrong password
        let importer = Importer::default();
        let result = importer.import(
            &export_result.data,
            Zeroizing::new("wrong_password".to_string()),
        );

        assert!(matches!(result, Err(ImportError::WrongPassword)));
    }

    #[test]
    fn test_corrupted_checksum() {
        let password = "strong_password_123";

        // Export
        let exporter = Exporter::default();
        let export = create_test_export();
        let mut export_result = exporter.export(
            &export,
            Zeroizing::new(password.to_string()),
        ).unwrap();

        // Corrupt data
        export_result.data[50] ^= 0xFF;

        // Import should fail
        let importer = Importer::default();
        let result = importer.import(
            &export_result.data,
            Zeroizing::new(password.to_string()),
        );

        assert!(matches!(result, Err(ImportError::ChecksumMismatch)));
    }

    #[test]
    fn test_verify() {
        let password = "strong_password_123";

        // Export
        let exporter = Exporter::default();
        let export = create_test_export();
        let export_result = exporter.export(
            &export,
            Zeroizing::new(password.to_string()),
        ).unwrap();

        // Verify
        let importer = Importer::default();
        let metadata = importer.verify(
            &export_result.data,
            Zeroizing::new(password.to_string()),
        ).unwrap();

        assert_eq!(metadata.device_name, "Test Device");
        assert_eq!(metadata.entry_count, 1);
    }

    #[test]
    fn test_invalid_magic() {
        let importer = Importer::default();
        let invalid_data = vec![0u8; 200]; // All zeros, no valid magic

        let result = importer.import(
            &invalid_data,
            Zeroizing::new("password".to_string()),
        );

        assert!(matches!(result, Err(ImportError::InvalidFormat(_))));
    }
}
