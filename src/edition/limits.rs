//! Edition limits.

use super::Edition;

/// Limits for an edition.
#[derive(Debug, Clone, Copy)]
pub struct EditionLimits {
    /// Maximum password entries (None = unlimited).
    pub max_entries: Option<usize>,

    /// Maximum TOTP accounts (None = unlimited).
    pub max_totp_accounts: Option<usize>,

    /// Maximum connected devices (None = unlimited).
    pub max_devices: Option<usize>,

    /// Session timeout in minutes.
    pub session_timeout_minutes: u32,

    /// Maximum transfers per hour.
    pub max_transfers_per_hour: Option<u32>,
}

impl EditionLimits {
    /// Get limits for edition.
    pub fn for_edition(edition: &Edition) -> Self {
        match edition {
            Edition::Free => Self::free(),
            Edition::Paranoid { .. } => Self::paranoid(),
            Edition::Business { .. } => Self::business(),
        }
    }

    /// Free tier limits.
    pub fn free() -> Self {
        Self {
            max_entries: Some(50),
            max_totp_accounts: Some(20),
            max_devices: Some(2),
            session_timeout_minutes: 30,
            max_transfers_per_hour: Some(100),
        }
    }

    /// Paranoid tier limits.
    pub fn paranoid() -> Self {
        Self {
            max_entries: None,
            max_totp_accounts: None,
            max_devices: Some(10),
            session_timeout_minutes: 60,
            max_transfers_per_hour: None,
        }
    }

    /// Business tier limits.
    pub fn business() -> Self {
        Self {
            max_entries: None,
            max_totp_accounts: None,
            max_devices: None,
            session_timeout_minutes: 120,
            max_transfers_per_hour: None,
        }
    }

    /// Check if entry limit would be exceeded.
    pub fn would_exceed_entries(&self, current: usize) -> bool {
        self.max_entries.map(|max| current >= max).unwrap_or(false)
    }

    /// Check if TOTP limit would be exceeded.
    pub fn would_exceed_totp(&self, current: usize) -> bool {
        self.max_totp_accounts.map(|max| current >= max).unwrap_or(false)
    }

    /// Check if device limit would be exceeded.
    pub fn would_exceed_devices(&self, current: usize) -> bool {
        self.max_devices.map(|max| current >= max).unwrap_or(false)
    }

    /// Get remaining entries allowed.
    pub fn remaining_entries(&self, current: usize) -> Option<usize> {
        self.max_entries.map(|max| max.saturating_sub(current))
    }

    /// Get remaining TOTP accounts allowed.
    pub fn remaining_totp(&self, current: usize) -> Option<usize> {
        self.max_totp_accounts.map(|max| max.saturating_sub(current))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_free_limits() {
        let limits = EditionLimits::free();

        assert_eq!(limits.max_entries, Some(50));
        assert_eq!(limits.max_totp_accounts, Some(20));
    }

    #[test]
    fn test_paranoid_unlimited_entries() {
        let limits = EditionLimits::paranoid();

        assert!(limits.max_entries.is_none());
        assert!(limits.max_totp_accounts.is_none());
    }

    #[test]
    fn test_would_exceed() {
        let limits = EditionLimits::free();

        assert!(!limits.would_exceed_entries(10));
        assert!(!limits.would_exceed_entries(49));
        assert!(limits.would_exceed_entries(50));
        assert!(limits.would_exceed_entries(100));
    }

    #[test]
    fn test_remaining() {
        let limits = EditionLimits::free();

        assert_eq!(limits.remaining_entries(10), Some(40));
        assert_eq!(limits.remaining_entries(50), Some(0));
        assert_eq!(limits.remaining_entries(60), Some(0));
    }

    #[test]
    fn test_unlimited_remaining() {
        let limits = EditionLimits::paranoid();

        assert!(limits.remaining_entries(1000).is_none());
    }
}
