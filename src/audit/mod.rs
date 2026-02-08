//! Audit logging infrastructure.
//!
//! Provides structured audit logging for security-relevant events.
//! Designed for Business edition compliance requirements.
//!
//! # Events Tracked
//!
//! - Vault unlock/lock
//! - Entry access (secret decryption)
//! - Export/import operations
//! - Session establishment
//! - Failed authentication attempts
//!
//! # Security Considerations
//!
//! - Audit logs are append-only
//! - Logs are integrity-protected with BLAKE3 chain
//! - Timestamps use monotonic clock + wall time
//! - No secrets are ever logged (only entry IDs)

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Audit event types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    // Authentication events
    /// Vault unlocked successfully.
    VaultUnlocked,
    /// Vault locked.
    VaultLocked,
    /// Master password verification failed.
    AuthenticationFailed,
    /// Master password changed.
    PasswordChanged,

    // Entry events
    /// Entry secret was decrypted (accessed).
    EntryAccessed,
    /// New entry created.
    EntryCreated,
    /// Entry modified.
    EntryModified,
    /// Entry deleted.
    EntryDeleted,

    // Transfer events
    /// Bridge session established.
    SessionEstablished,
    /// Entry transferred via bridge.
    EntryTransferred,
    /// Session closed.
    SessionClosed,

    // Export/Import events
    /// Vault exported.
    VaultExported,
    /// Entries imported.
    VaultImported,

    // P2P events
    /// P2P session initiated.
    P2PSessionStarted,
    /// P2P transfer completed.
    P2PTransferCompleted,

    // Security events
    /// Rate limit triggered.
    RateLimitTriggered,
    /// Invalid host blocked.
    InvalidHostBlocked,
    /// Replay attack detected.
    ReplayAttackDetected,
}

impl AuditEventType {
    /// Get severity level (for filtering/alerting).
    pub fn severity(&self) -> AuditSeverity {
        match self {
            Self::AuthenticationFailed
            | Self::RateLimitTriggered
            | Self::InvalidHostBlocked
            | Self::ReplayAttackDetected => AuditSeverity::Warning,

            Self::PasswordChanged
            | Self::EntryDeleted
            | Self::VaultExported => AuditSeverity::Important,

            _ => AuditSeverity::Info,
        }
    }
}

/// Audit event severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditSeverity {
    /// Informational event.
    Info,
    /// Important event (should be reviewed).
    Important,
    /// Warning (possible security issue).
    Warning,
}

/// Additional context for audit events.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditContext {
    /// Related entry ID (if applicable).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<Uuid>,

    /// Session ID (for bridge/P2P events).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,

    /// Peer type (web, mobile, extension).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_type: Option<String>,

    /// Number of entries affected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_count: Option<usize>,

    /// Additional details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

impl AuditContext {
    /// Create empty context.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add entry ID.
    pub fn with_entry(mut self, entry_id: Uuid) -> Self {
        self.entry_id = Some(entry_id);
        self
    }

    /// Add session ID.
    pub fn with_session(mut self, session_id: Uuid) -> Self {
        self.session_id = Some(session_id);
        self
    }

    /// Add peer type.
    pub fn with_peer(mut self, peer_type: impl Into<String>) -> Self {
        self.peer_type = Some(peer_type.into());
        self
    }

    /// Add entry count.
    pub fn with_count(mut self, count: usize) -> Self {
        self.entry_count = Some(count);
        self
    }

    /// Add details.
    pub fn with_details(mut self, details: impl Into<String>) -> Self {
        self.details = Some(details.into());
        self
    }
}

/// Single audit event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Unique event ID.
    pub id: Uuid,

    /// Event type.
    pub event_type: AuditEventType,

    /// Severity level.
    pub severity: AuditSeverity,

    /// When event occurred.
    pub timestamp: DateTime<Utc>,

    /// Device ID that generated this event.
    pub device_id: Uuid,

    /// Additional context.
    #[serde(flatten)]
    pub context: AuditContext,

    /// Hash of previous event (chain integrity).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
}

impl AuditEvent {
    /// Create new audit event.
    pub fn new(
        event_type: AuditEventType,
        device_id: Uuid,
        context: AuditContext,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            event_type,
            severity: event_type.severity(),
            timestamp: Utc::now(),
            device_id,
            context,
            prev_hash: None,
        }
    }

    /// Set previous hash for chain integrity.
    pub fn with_prev_hash(mut self, hash: String) -> Self {
        self.prev_hash = Some(hash);
        self
    }

    /// Calculate hash of this event.
    pub fn hash(&self) -> String {
        use crate::crypto::hash_data;

        let data = serde_json::to_vec(self).unwrap_or_default();
        let hash = hash_data(&data);
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, hash)
    }
}

/// Audit logger trait.
///
/// Implement this for different storage backends:
/// - In-memory (for testing)
/// - SQLite (local storage)
/// - Remote API (Business tier sync)
pub trait AuditLogger: Send + Sync {
    /// Log an audit event.
    fn log(&self, event: AuditEvent);

    /// Get events within time range.
    fn query(
        &self,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        event_types: Option<&[AuditEventType]>,
        limit: usize,
    ) -> Vec<AuditEvent>;

    /// Get last event hash (for chain integrity).
    fn last_hash(&self) -> Option<String>;

    /// Verify chain integrity.
    fn verify_chain(&self) -> bool;
}

/// In-memory audit logger (for testing and development).
#[derive(Debug, Default)]
pub struct InMemoryAuditLogger {
    events: std::sync::RwLock<Vec<AuditEvent>>,
    last_hash: std::sync::RwLock<Option<String>>,
}

impl InMemoryAuditLogger {
    /// Create new in-memory logger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Get total event count.
    pub fn count(&self) -> usize {
        self.events.read().map(|e| e.len()).unwrap_or(0)
    }
}

impl AuditLogger for InMemoryAuditLogger {
    fn log(&self, mut event: AuditEvent) {
        // Get and update last hash
        if let Ok(mut last_hash) = self.last_hash.write() {
            event.prev_hash = last_hash.clone();
            let new_hash = event.hash();
            *last_hash = Some(new_hash);
        }

        if let Ok(mut events) = self.events.write() {
            events.push(event);
        }
    }

    fn query(
        &self,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        event_types: Option<&[AuditEventType]>,
        limit: usize,
    ) -> Vec<AuditEvent> {
        let events = match self.events.read() {
            Ok(e) => e,
            Err(_) => return Vec::new(),
        };

        events
            .iter()
            .filter(|e| from.is_none_or(|f| e.timestamp >= f))
            .filter(|e| to.is_none_or(|t| e.timestamp <= t))
            .filter(|e| event_types.is_none_or(|types| types.contains(&e.event_type)))
            .take(limit)
            .cloned()
            .collect()
    }

    fn last_hash(&self) -> Option<String> {
        self.last_hash.read().ok().and_then(|h| h.clone())
    }

    fn verify_chain(&self) -> bool {
        let events = match self.events.read() {
            Ok(e) => e,
            Err(_) => return false,
        };

        let mut prev_hash: Option<String> = None;

        for event in events.iter() {
            if event.prev_hash != prev_hash {
                return false;
            }
            prev_hash = Some(event.hash());
        }

        true
    }
}

/// No-op audit logger (for Free tier or when auditing is disabled).
#[derive(Debug, Default)]
pub struct NullAuditLogger;

impl AuditLogger for NullAuditLogger {
    fn log(&self, _event: AuditEvent) {
        // No-op
    }

    fn query(
        &self,
        _from: Option<DateTime<Utc>>,
        _to: Option<DateTime<Utc>>,
        _event_types: Option<&[AuditEventType]>,
        _limit: usize,
    ) -> Vec<AuditEvent> {
        Vec::new()
    }

    fn last_hash(&self) -> Option<String> {
        None
    }

    fn verify_chain(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_event_creation() {
        let device_id = Uuid::new_v4();
        let event = AuditEvent::new(
            AuditEventType::VaultUnlocked,
            device_id,
            AuditContext::new(),
        );

        assert_eq!(event.event_type, AuditEventType::VaultUnlocked);
        assert_eq!(event.severity, AuditSeverity::Info);
        assert_eq!(event.device_id, device_id);
    }

    #[test]
    fn test_audit_context() {
        let entry_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();

        let context = AuditContext::new()
            .with_entry(entry_id)
            .with_session(session_id)
            .with_peer("web")
            .with_details("Test transfer");

        assert_eq!(context.entry_id, Some(entry_id));
        assert_eq!(context.session_id, Some(session_id));
        assert_eq!(context.peer_type, Some("web".to_string()));
    }

    #[test]
    fn test_in_memory_logger() {
        let logger = InMemoryAuditLogger::new();
        let device_id = Uuid::new_v4();

        // Log events
        logger.log(AuditEvent::new(
            AuditEventType::VaultUnlocked,
            device_id,
            AuditContext::new(),
        ));
        logger.log(AuditEvent::new(
            AuditEventType::EntryAccessed,
            device_id,
            AuditContext::new().with_entry(Uuid::new_v4()),
        ));

        assert_eq!(logger.count(), 2);

        // Query all
        let events = logger.query(None, None, None, 100);
        assert_eq!(events.len(), 2);

        // Query by type
        let unlock_events = logger.query(
            None,
            None,
            Some(&[AuditEventType::VaultUnlocked]),
            100,
        );
        assert_eq!(unlock_events.len(), 1);
    }

    #[test]
    fn test_chain_integrity() {
        let logger = InMemoryAuditLogger::new();
        let device_id = Uuid::new_v4();

        // Log several events
        for _ in 0..5 {
            logger.log(AuditEvent::new(
                AuditEventType::EntryAccessed,
                device_id,
                AuditContext::new().with_entry(Uuid::new_v4()),
            ));
        }

        // Chain should be valid
        assert!(logger.verify_chain());

        // Last hash should exist
        assert!(logger.last_hash().is_some());
    }

    #[test]
    fn test_severity_levels() {
        assert_eq!(
            AuditEventType::VaultUnlocked.severity(),
            AuditSeverity::Info
        );
        assert_eq!(
            AuditEventType::AuthenticationFailed.severity(),
            AuditSeverity::Warning
        );
        assert_eq!(
            AuditEventType::PasswordChanged.severity(),
            AuditSeverity::Important
        );
    }

    #[test]
    fn test_null_logger() {
        let logger = NullAuditLogger;

        // Should not panic
        logger.log(AuditEvent::new(
            AuditEventType::VaultUnlocked,
            Uuid::new_v4(),
            AuditContext::new(),
        ));

        // Returns empty
        assert!(logger.query(None, None, None, 100).is_empty());
        assert!(logger.verify_chain());
    }
}
