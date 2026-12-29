//! Privacy and spyware-risk analysis engine for Threatshield.
//!
//! Android sandboxing honesty:
//! - Threatshield reports observable permission combinations, catalog matches,
//!   and user-granted metadata signals. It explicitly emits
//!   [`PlatformLimitationNote`] entries explaining what Android prevents any
//!   non-root user-space security app from inspecting, and never claims
//!   guaranteed detection of all spyware.

use serde::{Deserialize, Serialize};
use threatshield_risk_engine::{
    Indicator, RiskAssessment, RiskEngine, RiskLevel, ThreatCategory,
};

/// Explicit disclosure describing an Android OS visibility or sandboxing limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformLimitationNote {
    /// Stable identifier (e.g. `ANDROID_NO_PRIVATE_APP_DATA`).
    pub code: String,
    /// Clear explanation surfaced in reports and UI screens.
    pub message: String,
}

/// Returns the standard Android sandboxing disclosures attached to privacy audits.
pub fn default_android_limitations() -> Vec<PlatformLimitationNote> {
    vec![
        PlatformLimitationNote {
            code: "ANDROID_NO_PRIVATE_APP_DATA".to_string(),
            message: "Android sandboxing prevents scanning private internal storage or runtime memory of other apps.".to_string(),
        },
        PlatformLimitationNote {
            code: "ANDROID_ACCESSIBILITY_VISIBILITY_LIMIT".to_string(),
            message: "Inspecting enabled Accessibility Services and system settings is restricted by Android OS versions and requires user consent.".to_string(),
        },
        PlatformLimitationNote {
            code: "ANDROID_VPN_DNS_ONLY".to_string(),
            message: "Network protection uses DNS-level filtering via VpnService and does NOT intercept or decrypt private HTTPS/TLS traffic.".to_string(),
        },
        PlatformLimitationNote {
            code: "ANDROID_SPYWARE_DETECTION_BEST_EFFORT".to_string(),
            message: "Heuristic risk analysis cannot guarantee detection of zero-day, OS-level, or commercial spyware.".to_string(),
        },
    ]
}

/// Known stalkerware/spyware indicator entry maintained by threat intelligence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpywarePackageEntry {
    /// Package name or prefix pattern (e.g. `com.example.stealth`).
    pub package_name: String,
    /// Family or product label when attributed.
    pub family: String,
    /// Severity level assigned to this catalog hit.
    pub severity: RiskLevel,
    /// Attribution source name.
    pub source: String,
}

/// Catalog abstraction for known spyware/stalkerware package lookups.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpywareCatalog {
    entries: Vec<SpywarePackageEntry>,
}

impl SpywareCatalog {
    /// Creates a catalog from threat-intelligence entries.
    pub fn new(entries: Vec<SpywarePackageEntry>) -> Self {
        Self { entries }
    }

    /// Finds an exact package-name match in the catalog (case-insensitive).
    pub fn lookup(&self, package_name: &str) -> Option<&SpywarePackageEntry> {
        let target = package_name.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .find(|e| e.package_name.trim().to_ascii_lowercase() == target)
    }
}

/// Detailed risk classification for a single declared/granted permission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRiskItem {
    /// Full or short Android permission name.
    pub permission: String,
    /// Human-readable functional category (e.g. `messaging`, `accessibility`).
    pub group: String,
    /// Individual sensitivity level.
    pub sensitivity: RiskLevel,
    /// Plain-language privacy impact explanation.
    pub rationale: String,
}

/// Metadata collected for an installed Android app during a privacy audit.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppPrivacySnapshot {
    /// Android package name.
    pub package_name: String,
    /// Granted or declared dangerous/special Android permissions.
    pub permissions: Vec<String>,
    /// Whether the app currently holds Accessibility Service binding.
    pub accessibility_enabled: bool,
    /// Whether the app holds active Device Administrator status.
    pub device_admin_enabled: bool,
    /// Whether the app hides its launcher icon from the home screen drawer.
    pub hidden_launcher_icon: bool,
    /// Whether the app was installed outside a verified app store.
    pub unknown_installer_source: bool,
    /// Whether the app registers persistent boot or background receivers.
    pub persistent_background_activity: bool,
    /// Optional Android API level reported by the device.
    pub android_api_level: Option<u32>,
}

/// Structured output of a privacy and spyware-risk evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyAnalysisResult {
    /// Evaluated Android package name.
    pub package_name: String,
    /// Indicators triggered by permission combinations and spyware metadata.
    pub indicators: Vec<Indicator>,
    /// Per-permission privacy sensitivity breakdown for UI display.
    pub permission_breakdown: Vec<PermissionRiskItem>,
    /// Multi-indicator risk assessment from [`RiskEngine`].
    pub assessment: RiskAssessment,
    /// Mandatory platform-limitation disclosures for honest user reporting.
    pub limitations: Vec<PlatformLimitationNote>,
}

/// Trait implemented by privacy/spyware risk analyzers.
pub trait PrivacyAnalyzer: Send + Sync {
    /// Evaluates observable permission and metadata signals for one app.
    fn analyze(&self, snapshot: &AppPrivacySnapshot) -> PrivacyAnalysisResult;
}

/// Default permission-combination and spyware-metadata privacy analyzer.
#[derive(Debug, Clone, Default)]
pub struct DefaultPrivacyAnalyzer {
    risk_engine: RiskEngine,
}

impl DefaultPrivacyAnalyzer {
    /// Creates an analyzer using a custom [`RiskEngine`].
    pub fn new(risk_engine: RiskEngine) -> Self {
        Self { risk_engine }
    }

    /// Evaluates an app snapshot against an explicit [`SpywareCatalog`].
    pub fn analyze_with_catalog(
        &self,
        snapshot: &AppPrivacySnapshot,
        catalog: &SpywareCatalog,
    ) -> PrivacyAnalysisResult {
        let (mut indicators, mut category) = build_privacy_indicators(snapshot);

        if let Some(hit) = catalog.lookup(&snapshot.package_name) {
            category = ThreatCategory::Spyware;
            let weight = match hit.severity {
                RiskLevel::High => 55,
                RiskLevel::Suspicious => 35,
                RiskLevel::Low => 15,
            };
            indicators.push(Indicator {
                code: "SPYWARE_CATALOG_MATCH".to_string(),
                description: format!("Package matches known spyware family '{}'", hit.family),
                weight,
                source: hit.source.clone(),
                severity: hit.severity,
            });
        }

        let permission_breakdown = build_permission_breakdown(&snapshot.permissions);
        let assessment = self.risk_engine.evaluate(category, &indicators);

        PrivacyAnalysisResult {
            package_name: snapshot.package_name.clone(),
            indicators,
            permission_breakdown,
            assessment,
            limitations: default_android_limitations(),
        }
    }
}

fn has_perm(perms: &[String], name: &str) -> bool {
    perms
        .iter()
        .any(|p| p == name || p.ends_with(&format!(".{name}")))
}

/// Produces a plain-language per-permission risk breakdown for client reports.
pub fn build_permission_breakdown(permissions: &[String]) -> Vec<PermissionRiskItem> {
    let mut items = Vec::new();
    for perm in permissions {
        let short = perm.rsplit('.').next().unwrap_or(perm.as_str());
        let (group, sensitivity, rationale) = match short {
            "BIND_ACCESSIBILITY_SERVICE" => (
                "accessibility",
                RiskLevel::High,
                "Can inspect screen content and simulate user taps across apps.",
            ),
            "BIND_DEVICE_ADMIN" => (
                "device_admin",
                RiskLevel::High,
                "Prevents easy uninstallation and can enforce device policies.",
            ),
            "READ_SMS" | "RECEIVE_SMS" | "SEND_SMS" => (
                "messaging",
                RiskLevel::High,
                "Can read, intercept, or send SMS messages including OTP codes.",
            ),
            "ACCESS_BACKGROUND_LOCATION" => (
                "location",
                RiskLevel::High,
                "Tracks precise or coarse device location while app is not in use.",
            ),
            "RECORD_AUDIO" => (
                "microphone",
                RiskLevel::Suspicious,
                "Allows capturing ambient audio or phone conversation surroundings.",
            ),
            "CAMERA" => (
                "camera",
                RiskLevel::Suspicious,
                "Allows capturing photos or video streams.",
            ),
            "SYSTEM_ALERT_WINDOW" => (
                "overlay",
                RiskLevel::Suspicious,
                "Can draw over other apps, risking tapjacking or fake login overlays.",
            ),
            "READ_CALL_LOG" => (
                "call_log",
                RiskLevel::Suspicious,
                "Exposes incoming, outgoing, and missed call history.",
            ),
            "READ_CONTACTS" => (
                "contacts",
                RiskLevel::Suspicious,
                "Reads stored names, phone numbers, and contact metadata.",
            ),
            "REQUEST_INSTALL_PACKAGES" => (
                "installer",
                RiskLevel::Suspicious,
                "Can prompt installation of secondary APKs outside the store.",
            ),
            _ => (
                "standard",
                RiskLevel::Low,
                "General Android capability; review in context of the app's stated purpose.",
            ),
        };

        items.push(PermissionRiskItem {
            permission: perm.clone(),
            group: group.to_string(),
            sensitivity,
            rationale: rationale.to_string(),
        });
    }
    items
}

/// Builds privacy and spyware-risk indicators from an [`AppPrivacySnapshot`].
pub fn build_privacy_indicators(snapshot: &AppPrivacySnapshot) -> (Vec<Indicator>, ThreatCategory) {
    let p = &snapshot.permissions;
    let has_sms = has_perm(p, "READ_SMS") || has_perm(p, "RECEIVE_SMS");
    let has_contacts = has_perm(p, "READ_CONTACTS");
    let has_call_log = has_perm(p, "READ_CALL_LOG");
    let has_bg_location = has_perm(p, "ACCESS_BACKGROUND_LOCATION");
    let has_mic = has_perm(p, "RECORD_AUDIO");
    let has_camera = has_perm(p, "CAMERA");
    let has_overlay = has_perm(p, "SYSTEM_ALERT_WINDOW");
    let has_accessibility =
        snapshot.accessibility_enabled || has_perm(p, "BIND_ACCESSIBILITY_SERVICE");
    let has_device_admin = snapshot.device_admin_enabled || has_perm(p, "BIND_DEVICE_ADMIN");

    let mut indicators = Vec::new();
    let mut category = ThreatCategory::Benign;

    if has_sms && has_accessibility && has_contacts {
        category = ThreatCategory::Spyware;
        indicators.push(Indicator {
            code: "PRIV_COMBO_SMS_ACCESSIBILITY_CONTACTS".to_string(),
            description: "Combines SMS access, Accessibility Service, and Contacts access"
                .to_string(),
            weight: 45,
            source: "privacy_combo_rules".to_string(),
            severity: RiskLevel::High,
        });
    } else if has_sms && has_accessibility {
        category = ThreatCategory::Spyware;
        indicators.push(Indicator {
            code: "PRIV_COMBO_SMS_ACCESSIBILITY".to_string(),
            description: "Combines SMS reading capability with Accessibility Service control"
                .to_string(),
            weight: 35,
            source: "privacy_combo_rules".to_string(),
            severity: RiskLevel::High,
        });
    }

    if has_accessibility && has_device_admin {
        category = ThreatCategory::Spyware;
        indicators.push(Indicator {
            code: "PRIV_COMBO_ACCESSIBILITY_DEVICE_ADMIN".to_string(),
            description: "Holds both Accessibility Service and Device Administrator privileges"
                .to_string(),
            weight: 40,
            source: "privacy_combo_rules".to_string(),
            severity: RiskLevel::High,
        });
    }

    if has_bg_location && (has_mic || has_camera) {
        if !matches!(category, ThreatCategory::Spyware) {
            category = ThreatCategory::ExcessivePrivacyRisk;
        }
        indicators.push(Indicator {
            code: "PRIV_COMBO_BG_LOCATION_MEDIA".to_string(),
            description: "Combines background location with microphone or camera permissions"
                .to_string(),
            weight: 30,
            source: "privacy_combo_rules".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    if has_sms && has_call_log && has_contacts {
        if !matches!(category, ThreatCategory::Spyware) {
            category = ThreatCategory::ExcessivePrivacyRisk;
        }
        indicators.push(Indicator {
            code: "PRIV_COMBO_SMS_CALLLOG_CONTACTS".to_string(),
            description: "Broad access to SMS, call history, and contact directory together"
                .to_string(),
            weight: 25,
            source: "privacy_combo_rules".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    if has_overlay && has_accessibility {
        category = ThreatCategory::Spyware;
        indicators.push(Indicator {
            code: "PRIV_COMBO_OVERLAY_ACCESSIBILITY".to_string(),
            description: "Overlay permission combined with Accessibility Service enables hijacking"
                .to_string(),
            weight: 30,
            source: "privacy_combo_rules".to_string(),
            severity: RiskLevel::High,
        });
    }

    if snapshot.hidden_launcher_icon {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::Spyware;
        }
        indicators.push(Indicator {
            code: "SPYWARE_HIDDEN_LAUNCHER_ICON".to_string(),
            description: "App hides its launcher icon, reducing user visibility".to_string(),
            weight: 25,
            source: "spyware_metadata".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    if snapshot.unknown_installer_source {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::ExcessivePrivacyRisk;
        }
        indicators.push(Indicator {
            code: "SPYWARE_UNKNOWN_INSTALLER".to_string(),
            description: "App was sideloaded from an unverified installer source".to_string(),
            weight: 15,
            source: "spyware_metadata".to_string(),
            severity: RiskLevel::Low,
        });
    }

    if snapshot.persistent_background_activity && (has_bg_location || has_mic || has_sms) {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::ExcessivePrivacyRisk;
        }
        indicators.push(Indicator {
            code: "SPYWARE_PERSISTENT_SENSITIVE_BG".to_string(),
            description: "Persistent background execution paired with sensitive data permissions"
                .to_string(),
            weight: 20,
            source: "spyware_metadata".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    (indicators, category)
}

impl PrivacyAnalyzer for DefaultPrivacyAnalyzer {
    fn analyze(&self, snapshot: &AppPrivacySnapshot) -> PrivacyAnalysisResult {
        self.analyze_with_catalog(snapshot, &SpywareCatalog::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_stalkerware_permission_combo_as_high_risk() {
        let analyzer = DefaultPrivacyAnalyzer::default();
        let snapshot = AppPrivacySnapshot {
            package_name: "com.stealth.tracker".to_string(),
            permissions: vec![
                "android.permission.READ_SMS".to_string(),
                "android.permission.READ_CONTACTS".to_string(),
                "android.permission.READ_CALL_LOG".to_string(),
                "android.permission.ACCESS_BACKGROUND_LOCATION".to_string(),
                "android.permission.RECORD_AUDIO".to_string(),
            ],
            accessibility_enabled: true,
            device_admin_enabled: true,
            hidden_launcher_icon: true,
            unknown_installer_source: true,
            persistent_background_activity: true,
            android_api_level: Some(34),
        };

        let result = analyzer.analyze(&snapshot);
        assert_eq!(result.assessment.category, ThreatCategory::Spyware);
        assert_eq!(result.assessment.level, RiskLevel::High);
        assert!(result.assessment.score >= 70);
        assert_eq!(result.permission_breakdown.len(), 5);
        assert!(!result.limitations.is_empty());
        assert!(result
            .limitations
            .iter()
            .any(|n| n.code == "ANDROID_NO_PRIVATE_APP_DATA"));
    }

    #[test]
    fn catalog_match_elevates_with_secondary_indicator() {
        let analyzer = DefaultPrivacyAnalyzer::default();
        let catalog = SpywareCatalog::new(vec![SpywarePackageEntry {
            package_name: "com.example.stalker".to_string(),
            family: "SyntheticStalker".to_string(),
            severity: RiskLevel::High,
            source: "intel_catalog".to_string(),
        }]);
        let snapshot = AppPrivacySnapshot {
            package_name: "com.example.stalker".to_string(),
            unknown_installer_source: true,
            ..AppPrivacySnapshot::default()
        };

        let result = analyzer.analyze_with_catalog(&snapshot, &catalog);
        assert_eq!(result.assessment.category, ThreatCategory::Spyware);
        assert_eq!(result.assessment.level, RiskLevel::High);
        assert!(result
            .indicators
            .iter()
            .any(|i| i.code == "SPYWARE_CATALOG_MATCH"));
    }

    #[test]
    fn single_hidden_icon_indicator_stays_below_high() {
        let analyzer = DefaultPrivacyAnalyzer::default();
        let snapshot = AppPrivacySnapshot {
            package_name: "com.vendor.helper".to_string(),
            hidden_launcher_icon: true,
            ..AppPrivacySnapshot::default()
        };

        let result = analyzer.analyze(&snapshot);
        assert!(result.assessment.score < 70);
        assert!(!result.limitations.is_empty());
    }

    #[test]
    fn minimal_permission_app_scores_low() {
        let analyzer = DefaultPrivacyAnalyzer::default();
        let snapshot = AppPrivacySnapshot {
            package_name: "com.example.notes".to_string(),
            permissions: vec!["android.permission.INTERNET".to_string()],
            ..AppPrivacySnapshot::default()
        };

        let result = analyzer.analyze(&snapshot);
        assert_eq!(result.assessment.level, RiskLevel::Low);
        assert_eq!(result.assessment.score, 0);
        assert_eq!(result.assessment.category, ThreatCategory::Benign);
        assert_eq!(result.permission_breakdown[0].group, "standard");
    }
}
