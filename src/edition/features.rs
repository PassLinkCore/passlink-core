//! Edition features.

use std::collections::HashSet;
use super::{Edition, Feature};

/// Features available for an edition.
#[derive(Debug, Clone)]
pub struct EditionFeatures {
    features: HashSet<Feature>,
}

impl EditionFeatures {
    /// Get features for edition.
    pub fn for_edition(edition: &Edition) -> Self {
        match edition {
            Edition::Free => Self::free(),
            Edition::Paranoid { .. } => Self::paranoid(),
            Edition::Business { .. } => Self::business(),
        }
    }

    /// Free tier features.
    pub fn free() -> Self {
        let mut features = HashSet::new();
        features.insert(Feature::Ads); // Has ads
        Self { features }
    }

    /// Paranoid tier features.
    pub fn paranoid() -> Self {
        let mut features = HashSet::new();
        // No ads!
        features.insert(Feature::BrowserExtension);
        features.insert(Feature::PersistentConnection);
        features.insert(Feature::PanicMode);
        features.insert(Feature::BreachMonitoring);
        features.insert(Feature::CustomCategories);
        features.insert(Feature::PriorityServers);
        Self { features }
    }

    /// Business tier features.
    pub fn business() -> Self {
        let mut features = HashSet::new();
        // All Paranoid features
        features.insert(Feature::BrowserExtension);
        features.insert(Feature::PersistentConnection);
        features.insert(Feature::PanicMode);
        features.insert(Feature::BreachMonitoring);
        features.insert(Feature::CustomCategories);
        features.insert(Feature::PriorityServers);
        // Plus Business-only
        features.insert(Feature::AuditLogs);
        features.insert(Feature::Sso);
        features.insert(Feature::Scim);
        features.insert(Feature::TeamManagement);
        features.insert(Feature::SelfHosted);
        Self { features }
    }

    /// Check if feature is available.
    pub fn has(&self, feature: Feature) -> bool {
        self.features.contains(&feature)
    }

    /// Get all available features.
    pub fn list(&self) -> Vec<Feature> {
        self.features.iter().copied().collect()
    }

    /// Check if ads should be shown.
    pub fn should_show_ads(&self) -> bool {
        self.has(Feature::Ads)
    }

    /// Check if panic mode is available.
    pub fn has_panic_mode(&self) -> bool {
        self.has(Feature::PanicMode)
    }

    /// Check if browser extension is available.
    pub fn has_browser_extension(&self) -> bool {
        self.has(Feature::BrowserExtension)
    }

    /// Check if audit logging is available.
    pub fn has_audit_logs(&self) -> bool {
        self.has(Feature::AuditLogs)
    }

    /// Check if SSO is available.
    pub fn has_sso(&self) -> bool {
        self.has(Feature::Sso)
    }
}

/// Feature information for UI.
#[derive(Debug, Clone)]
pub struct FeatureInfo {
    /// Feature identifier.
    pub feature: Feature,
    /// Display name.
    pub name: &'static str,
    /// Description.
    pub description: &'static str,
    /// Required edition.
    pub required_edition: &'static str,
}

impl FeatureInfo {
    /// Get info for all features.
    pub fn all() -> Vec<Self> {
        vec![
            Self {
                feature: Feature::BrowserExtension,
                name: "Browser Extension",
                description: "Chrome/Firefox extension for autofill",
                required_edition: "Paranoid",
            },
            Self {
                feature: Feature::PersistentConnection,
                name: "Persistent Connection",
                description: "Stay connected without QR each time",
                required_edition: "Paranoid",
            },
            Self {
                feature: Feature::PanicMode,
                name: "Panic Mode",
                description: "Decoy vault or wipe on duress PIN",
                required_edition: "Paranoid",
            },
            Self {
                feature: Feature::BreachMonitoring,
                name: "Breach Monitoring",
                description: "Check if passwords appear in data breaches",
                required_edition: "Paranoid",
            },
            Self {
                feature: Feature::CustomCategories,
                name: "Custom Categories",
                description: "Organize entries with custom folders",
                required_edition: "Paranoid",
            },
            Self {
                feature: Feature::PriorityServers,
                name: "Priority Servers",
                description: "Faster connection through dedicated servers",
                required_edition: "Paranoid",
            },
            Self {
                feature: Feature::AuditLogs,
                name: "Audit Logs",
                description: "Track all team activity",
                required_edition: "Business",
            },
            Self {
                feature: Feature::Sso,
                name: "SSO Integration",
                description: "SAML/OIDC single sign-on",
                required_edition: "Business",
            },
            Self {
                feature: Feature::Scim,
                name: "SCIM Provisioning",
                description: "Automatic user provisioning",
                required_edition: "Business",
            },
            Self {
                feature: Feature::TeamManagement,
                name: "Team Management",
                description: "Manage team members and permissions",
                required_edition: "Business",
            },
            Self {
                feature: Feature::SelfHosted,
                name: "Self-Hosted",
                description: "Run your own signaling server",
                required_edition: "Business",
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_free_features() {
        let features = EditionFeatures::free();

        assert!(features.should_show_ads());
        assert!(!features.has_panic_mode());
        assert!(!features.has_browser_extension());
    }

    #[test]
    fn test_paranoid_features() {
        let features = EditionFeatures::paranoid();

        assert!(!features.should_show_ads());
        assert!(features.has_panic_mode());
        assert!(features.has_browser_extension());
        assert!(!features.has_sso()); // Business only
    }

    #[test]
    fn test_business_features() {
        let features = EditionFeatures::business();

        assert!(!features.should_show_ads());
        assert!(features.has_panic_mode());
        assert!(features.has_browser_extension());
        assert!(features.has_sso());
        assert!(features.has_audit_logs());
    }

    #[test]
    fn test_feature_info() {
        let all = FeatureInfo::all();

        assert!(!all.is_empty());
        assert!(all.iter().any(|f| f.feature == Feature::PanicMode));
    }
}
