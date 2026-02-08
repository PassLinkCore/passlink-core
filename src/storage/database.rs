//! SQLCipher database for persistent storage.

use rusqlite::{Connection, params};
use std::path::Path;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::models::{EncryptedEntry, EncryptedBlob, EncryptedSecret};
use crate::{Error, Result};

/// SQLCipher-encrypted database.
pub struct Database {
    conn: Connection,
}

impl Database {
    /// Create new database at the given path.
    pub fn create(path: impl AsRef<Path>, db_key: &[u8]) -> Result<Self> {
        let conn = Connection::open(path)?;

        // Set SQLCipher key
        // SECURITY: Use Zeroizing to ensure key is cleared from memory after use
        let key_hex = Zeroizing::new(hex::encode(db_key));
        conn.pragma_update(None, "key", format!("x'{}'", *key_hex))?;

        // Configure SQLCipher with enhanced security
        conn.pragma_update(None, "cipher_page_size", 4096)?;
        conn.pragma_update(None, "kdf_iter", 256000)?;
        conn.pragma_update(None, "cipher_memory_security", "ON")?;

        // SECURITY: Enable HMAC for tamper detection
        // This ensures database modifications are detected
        conn.pragma_update(None, "cipher_hmac_algorithm", "HMAC_SHA512")?;
        conn.pragma_update(None, "cipher_kdf_algorithm", "PBKDF2_HMAC_SHA512")?;

        let db = Self { conn };
        db.init_schema()?;

        Ok(db)
    }

    /// Open existing database.
    pub fn open(path: impl AsRef<Path>, db_key: &[u8]) -> Result<Self> {
        let conn = Connection::open(path)?;

        // Set SQLCipher key
        // SECURITY: Use Zeroizing to ensure key is cleared from memory after use
        let key_hex = Zeroizing::new(hex::encode(db_key));
        conn.pragma_update(None, "key", format!("x'{}'", *key_hex))?;

        // Verify key is correct by reading something
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
            .map_err(|_| Error::InvalidMasterPassword)?;

        Ok(Self { conn })
    }

    /// Create in-memory database (for testing).
    pub fn in_memory(db_key: &[u8]) -> Result<Self> {
        let conn = Connection::open(":memory:")?;

        // SECURITY: Use Zeroizing to ensure key is cleared from memory after use
        let key_hex = Zeroizing::new(hex::encode(db_key));
        conn.pragma_update(None, "key", format!("x'{}'", *key_hex))?;

        let db = Self { conn };
        db.init_schema()?;

        Ok(db)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            -- Vault metadata
            CREATE TABLE IF NOT EXISTS vault_meta (
                key TEXT PRIMARY KEY,
                value BLOB NOT NULL
            );

            -- Entry metadata (encrypted, but loaded on unlock)
            CREATE TABLE IF NOT EXISTS entries_metadata (
                id TEXT PRIMARY KEY,
                entry_type TEXT NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT
            );

            -- Entry secrets (encrypted with per-entry key, loaded only on demand)
            CREATE TABLE IF NOT EXISTS entries_secrets (
                entry_id TEXT PRIMARY KEY REFERENCES entries_metadata(id) ON DELETE CASCADE,
                entry_key_nonce BLOB NOT NULL,
                entry_key_ciphertext BLOB NOT NULL,
                data_nonce BLOB NOT NULL,
                data_ciphertext BLOB NOT NULL
            );

            -- Indexes for efficient querying
            CREATE INDEX IF NOT EXISTS idx_entries_type ON entries_metadata(entry_type);
            CREATE INDEX IF NOT EXISTS idx_entries_created ON entries_metadata(created_at);
            CREATE INDEX IF NOT EXISTS idx_entries_last_used ON entries_metadata(last_used_at);
            "#,
        )?;

        Ok(())
    }

    /// Store vault salt.
    pub fn set_salt(&self, salt: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO vault_meta (key, value) VALUES ('salt', ?)",
            [salt],
        )?;
        Ok(())
    }

    /// Get vault salt.
    pub fn get_salt(&self) -> Result<Vec<u8>> {
        let salt = self.conn.query_row(
            "SELECT value FROM vault_meta WHERE key = 'salt'",
            [],
            |row| row.get(0),
        )?;
        Ok(salt)
    }

    /// Insert encrypted entry.
    pub fn insert_entry(&self, entry: &EncryptedEntry) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;

        // Insert metadata
        tx.execute(
            r#"
            INSERT INTO entries_metadata (id, entry_type, nonce, ciphertext, created_at)
            VALUES (?, 'password', ?, ?, datetime('now'))
            "#,
            params![
                entry.id.to_string(),
                &entry.encrypted_metadata.nonce,
                &entry.encrypted_metadata.ciphertext,
            ],
        )?;

        // Insert secrets
        tx.execute(
            r#"
            INSERT INTO entries_secrets
            (entry_id, entry_key_nonce, entry_key_ciphertext, data_nonce, data_ciphertext)
            VALUES (?, ?, ?, ?, ?)
            "#,
            params![
                entry.id.to_string(),
                &entry.encrypted_secret.encrypted_entry_key.nonce,
                &entry.encrypted_secret.encrypted_entry_key.ciphertext,
                &entry.encrypted_secret.encrypted_data.nonce,
                &entry.encrypted_secret.encrypted_data.ciphertext,
            ],
        )?;

        tx.commit()?;
        Ok(())
    }

    /// Load all encrypted entries.
    pub fn load_entries(&self) -> Result<Vec<EncryptedEntry>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT
                m.id,
                m.nonce, m.ciphertext,
                s.entry_key_nonce, s.entry_key_ciphertext,
                s.data_nonce, s.data_ciphertext
            FROM entries_metadata m
            JOIN entries_secrets s ON m.id = s.entry_id
            "#,
        )?;

        let entries = stmt.query_map([], |row| {
            let id_str: String = row.get(0)?;
            let id = Uuid::parse_str(&id_str).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?;

            Ok(EncryptedEntry {
                id,
                encrypted_metadata: EncryptedBlob {
                    nonce: row.get(1)?,
                    ciphertext: row.get(2)?,
                },
                encrypted_secret: EncryptedSecret {
                    encrypted_entry_key: EncryptedBlob {
                        nonce: row.get(3)?,
                        ciphertext: row.get(4)?,
                    },
                    encrypted_data: EncryptedBlob {
                        nonce: row.get(5)?,
                        ciphertext: row.get(6)?,
                    },
                },
            })
        })?;

        entries.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Delete entry by ID.
    pub fn delete_entry(&self, id: Uuid) -> Result<bool> {
        let affected = self.conn.execute(
            "DELETE FROM entries_metadata WHERE id = ?",
            [id.to_string()],
        )?;
        Ok(affected > 0)
    }

    /// Update entry metadata.
    pub fn update_metadata(&self, id: Uuid, blob: &EncryptedBlob) -> Result<()> {
        self.conn.execute(
            "UPDATE entries_metadata SET nonce = ?, ciphertext = ? WHERE id = ?",
            params![&blob.nonce, &blob.ciphertext, id.to_string()],
        )?;
        Ok(())
    }

    /// Get entry count.
    pub fn entry_count(&self) -> Result<usize> {
        let count: i64 = self.conn.query_row(
            "SELECT count(*) FROM entries_metadata",
            [],
            |row| row.get(0),
        )?;
        Ok(count as usize)
    }

    /// Vacuum database to reclaim space.
    pub fn vacuum(&self) -> Result<()> {
        self.conn.execute("VACUUM", [])?;
        Ok(())
    }

    /// Close database connection gracefully.
    ///
    /// # Security
    /// This ensures all pending writes are flushed and the database file
    /// is properly closed. Should be called before application exit to
    /// prevent data corruption.
    ///
    /// # Errors
    /// Returns error if database has active transactions or cannot be closed.
    pub fn close(self) -> Result<()> {
        // Consume self to take ownership of connection
        self.conn.close().map_err(|(_, e)| Error::Database(format!(
            "Failed to close database: {}", e
        )))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_key;

    #[test]
    fn test_database_create() {
        let key = generate_key();
        let db = Database::in_memory(&*key).unwrap();

        assert_eq!(db.entry_count().unwrap(), 0);
    }

    #[test]
    fn test_salt_storage() {
        let key = generate_key();
        let db = Database::in_memory(&*key).unwrap();

        let salt = [0x42u8; 32];
        db.set_salt(&salt).unwrap();

        let loaded = db.get_salt().unwrap();
        assert_eq!(loaded, salt);
    }

    #[test]
    fn test_entry_storage() {
        let key = generate_key();
        let db = Database::in_memory(&*key).unwrap();

        let entry = EncryptedEntry {
            id: Uuid::new_v4(),
            encrypted_metadata: EncryptedBlob {
                nonce: vec![1, 2, 3],
                ciphertext: vec![4, 5, 6],
            },
            encrypted_secret: EncryptedSecret {
                encrypted_entry_key: EncryptedBlob {
                    nonce: vec![7, 8, 9],
                    ciphertext: vec![10, 11, 12],
                },
                encrypted_data: EncryptedBlob {
                    nonce: vec![13, 14, 15],
                    ciphertext: vec![16, 17, 18],
                },
            },
        };

        db.insert_entry(&entry).unwrap();
        assert_eq!(db.entry_count().unwrap(), 1);

        let loaded = db.load_entries().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, entry.id);
    }

    #[test]
    fn test_delete_entry() {
        let key = generate_key();
        let db = Database::in_memory(&*key).unwrap();

        let entry = EncryptedEntry {
            id: Uuid::new_v4(),
            encrypted_metadata: EncryptedBlob {
                nonce: vec![1],
                ciphertext: vec![2],
            },
            encrypted_secret: EncryptedSecret {
                encrypted_entry_key: EncryptedBlob {
                    nonce: vec![3],
                    ciphertext: vec![4],
                },
                encrypted_data: EncryptedBlob {
                    nonce: vec![5],
                    ciphertext: vec![6],
                },
            },
        };

        db.insert_entry(&entry).unwrap();
        assert_eq!(db.entry_count().unwrap(), 1);

        db.delete_entry(entry.id).unwrap();
        assert_eq!(db.entry_count().unwrap(), 0);
    }
}
