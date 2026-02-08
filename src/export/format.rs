//! PLX file format structures.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// PLX file magic bytes.
pub const PLX_MAGIC: &[u8; 4] = b"PLXV";

/// Current PLX format version.
pub const PLX_VERSION: u8 = 1;

/// Export file metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportMetadata {
    /// Export timestamp (Unix epoch seconds).
    pub exported_at: i64,

    /// Source device identifier.
    pub device_id: String,

    /// Source device name.
    pub device_name: String,

    /// PassLink version.
    pub version: String,

    /// Number of entries.
    pub entry_count: u32,

    /// Optional description.
    pub description: Option<String>,
}

/// Exported entry (before encryption).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportEntry {
    /// Entry unique identifier.
    pub id: Uuid,

    /// Entry type.
    pub entry_type: String,

    /// Service name.
    pub service_name: String,

    /// Service URL.
    pub url: Option<String>,

    /// Icon identifier.
    pub icon: Option<String>,

    /// Username.
    pub username: Option<String>,

    /// Password (encrypted in file).
    pub password: Option<String>,

    /// TOTP secret (encrypted in file).
    pub totp_secret: Option<String>,

    /// TOTP issuer.
    pub totp_issuer: Option<String>,

    /// Notes (encrypted in file).
    pub notes: Option<String>,

    /// Created timestamp.
    pub created_at: i64,

    /// Last modified timestamp.
    pub updated_at: i64,

    /// Tags.
    pub tags: Vec<String>,

    /// Custom fields.
    pub custom_fields: Vec<CustomField>,
}

/// Custom field.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomField {
    /// Field name.
    pub name: String,

    /// Field value.
    pub value: String,

    /// Whether the field is sensitive.
    pub is_sensitive: bool,
}

/// Complete export format (in-memory representation).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportFormat {
    /// File metadata.
    pub metadata: ExportMetadata,

    /// All entries.
    pub entries: Vec<ExportEntry>,
}

impl ExportFormat {
    /// Create new export format.
    pub fn new(
        device_id: String,
        device_name: String,
        description: Option<String>,
    ) -> Self {
        Self {
            metadata: ExportMetadata {
                exported_at: chrono::Utc::now().timestamp(),
                device_id,
                device_name,
                version: crate::VERSION.to_string(),
                entry_count: 0,
                description,
            },
            entries: Vec::new(),
        }
    }

    /// Add entry to export.
    pub fn add_entry(&mut self, entry: ExportEntry) {
        self.entries.push(entry);
        self.metadata.entry_count = self.entries.len() as u32;
    }

    /// Get entry count.
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_export_format_creation() {
        let mut export = ExportFormat::new(
            "device-123".to_string(),
            "iPhone".to_string(),
            Some("Backup".to_string()),
        );

        assert_eq!(export.entry_count(), 0);

        export.add_entry(ExportEntry {
            id: Uuid::new_v4(),
            entry_type: "password".to_string(),
            service_name: "Test".to_string(),
            url: None,
            icon: None,
            username: Some("user".to_string()),
            password: Some("pass".to_string()),
            totp_secret: None,
            totp_issuer: None,
            notes: None,
            created_at: 0,
            updated_at: 0,
            tags: vec![],
            custom_fields: vec![],
        });

        assert_eq!(export.entry_count(), 1);
        assert_eq!(export.metadata.entry_count, 1);
    }
}
