//! Edition system - Free, Paranoid, Business.
//!
//! Controls feature availability and limits based on subscription tier.

mod limits;
mod features;

pub use limits::EditionLimits;
pub use features::EditionFeatures;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// PassLink edition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Edition {
    /// Free tier with ads and limits.
    Free,

    /// Paranoid tier for security maximalists.
    Paranoid {
        /// Subscription expiry (None = lifetime).
        #[serde(skip_serializing_if = "Option::is_none")]
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
    },

    /// Business tier for organizations.
    Business {
        /// Organization ID.
        org_id: Uuid,
        /// Subscription expiry.
        expires_at: chrono::DateTime<chrono::Utc>,
    },
}

impl Edition {
    /// Create Free edition.
    pub fn free() -> Self {
        Self::Free
    }

    /// Create Paranoid edition with monthly subscription.
    pub fn paranoid_monthly() -> Self {
        Self::Paranoid {
            expires_at: Some(chrono::Utc::now() + chrono::Duration::days(30)),
        }
    }

    /// Create Paranoid edition with lifetime license.
    pub fn paranoid_lifetime() -> Self {
        Self::Paranoid { expires_at: None }
    }

    /// Create Business edition.
    pub fn business(org_id: Uuid, expires_at: chrono::DateTime<chrono::Utc>) -> Self {
        Self::Business { org_id, expires_at }
    }

    /// Get edition name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Free => "Free",
            Self::Paranoid { .. } => "Paranoid",
            Self::Business { .. } => "Business",
        }
    }

    /// Check if edition is expired.
    pub fn is_expired(&self) -> bool {
        match self {
            Self::Free => false,
            Self::Paranoid { expires_at: Some(exp) } => chrono::Utc::now() > *exp,
            Self::Paranoid { expires_at: None } => false,
            Self::Business { expires_at, .. } => chrono::Utc::now() > *expires_at,
        }
    }

    /// Check if this is a paid edition.
    pub fn is_paid(&self) -> bool {
        !matches!(self, Self::Free)
    }

    /// Get limits for this edition.
    pub fn limits(&self) -> EditionLimits {
        EditionLimits::for_edition(self)
    }

    /// Get features for this edition.
    pub fn features(&self) -> EditionFeatures {
        EditionFeatures::for_edition(self)
    }

    /// Check if a specific feature is available.
    pub fn has_feature(&self, feature: Feature) -> bool {
        self.features().has(feature)
    }

    /// Get organization ID (Business only).
    pub fn org_id(&self) -> Option<Uuid> {
        match self {
            Self::Business { org_id, .. } => Some(*org_id),
            _ => None,
        }
    }
}

impl Default for Edition {
    fn default() -> Self {
        Self::Free
    }
}

/// Individual features that can be checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Feature {
    /// Show ads in web client.
    Ads,
    /// Browser extension support.
    BrowserExtension,
    /// Persistent extension connection (no QR each time).
    PersistentConnection,
    /// Panic mode (decoy/wipe).
    PanicMode,
    /// Breach monitoring (HIBP).
    BreachMonitoring,
    /// Custom categories.
    CustomCategories,
    /// Priority signaling servers.
    PriorityServers,
    /// Audit logs.
    AuditLogs,
    /// SSO integration.
    Sso,
    /// SCIM provisioning.
    Scim,
    /// Team management.
    TeamManagement,
    /// Self-hosted server.
    SelfHosted,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_free_edition() {
        let edition = Edition::free();

        assert_eq!(edition.name(), "Free");
        assert!(!edition.is_paid());
        assert!(!edition.is_expired());
    }

    #[test]
    fn test_paranoid_lifetime() {
        let edition = Edition::paranoid_lifetime();

        assert_eq!(edition.name(), "Paranoid");
        assert!(edition.is_paid());
        assert!(!edition.is_expired());
    }

    #[test]
    fn test_business_edition() {
        let org_id = Uuid::new_v4();
        let expires = chrono::Utc::now() + chrono::Duration::days(365);
        let edition = Edition::business(org_id, expires);

        assert_eq!(edition.name(), "Business");
        assert!(edition.is_paid());
        assert_eq!(edition.org_id(), Some(org_id));
    }

    #[test]
    fn test_expired_edition() {
        let past = chrono::Utc::now() - chrono::Duration::days(1);
        let edition = Edition::Paranoid {
            expires_at: Some(past),
        };

        assert!(edition.is_expired());
    }

    #[test]
    fn test_free_has_ads() {
        let edition = Edition::free();
        assert!(edition.has_feature(Feature::Ads));
    }

    #[test]
    fn test_paranoid_no_ads() {
        let edition = Edition::paranoid_lifetime();
        assert!(!edition.has_feature(Feature::Ads));
    }

    #[test]
    fn test_business_has_audit_logs() {
        let edition = Edition::business(
            Uuid::new_v4(),
            chrono::Utc::now() + chrono::Duration::days(30),
        );
        assert!(edition.has_feature(Feature::AuditLogs));
    }
}
