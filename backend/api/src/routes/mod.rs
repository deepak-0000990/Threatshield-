//! Route module aggregation and shared enum conversion helpers for `threatshield-api`.

pub mod auth;
pub mod calls;
pub mod dashboard;
pub mod devices;
pub mod health;
pub mod intelligence;
pub mod malware;
pub mod metrics;
pub mod privacy;
pub mod sms;
pub mod v1;

use threatshield_risk_engine::{ConfidenceLevel, RecommendedAction, RiskLevel, ThreatCategory};

pub fn risk_level_str(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::Low => "low",
        RiskLevel::Suspicious => "suspicious",
        RiskLevel::High => "high",
    }
}

pub fn confidence_level_str(level: ConfidenceLevel) -> &'static str {
    match level {
        ConfidenceLevel::Low => "low",
        ConfidenceLevel::Medium => "medium",
        ConfidenceLevel::High => "high",
    }
}

pub fn recommended_action_str(action: RecommendedAction) -> &'static str {
    match action {
        RecommendedAction::Allow => "allow",
        RecommendedAction::Warn => "warn",
        RecommendedAction::Quarantine => "quarantine",
        RecommendedAction::Block => "block",
        RecommendedAction::ReviewPermissions => "review_permissions",
    }
}

pub fn threat_category_str(category: ThreatCategory) -> &'static str {
    match category {
        ThreatCategory::Benign => "benign",
        ThreatCategory::SpamCall => "spam_call",
        ThreatCategory::FraudCall => "fraud_call",
        ThreatCategory::SmsPhishing => "sms_phishing",
        ThreatCategory::FakeBanking => "fake_banking",
        ThreatCategory::OtpPhishing => "otp_phishing",
        ThreatCategory::DeliveryScam => "delivery_scam",
        ThreatCategory::MaliciousUrl => "malicious_url",
        ThreatCategory::MaliciousDomain => "malicious_domain",
        ThreatCategory::MalwareApk => "malware_apk",
        ThreatCategory::Spyware => "spyware",
        ThreatCategory::ExcessivePrivacyRisk => "excessive_privacy_risk",
    }
}
