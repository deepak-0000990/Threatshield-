//! Unified multi-indicator risk scoring engine for Threatshield.
//!
//! Risk scores are normalized to `0..=100`:
//! - `0..=29`: [`RiskLevel::Low`]
//! - `30..=69`: [`RiskLevel::Suspicious`]
//! - `70..=100`: [`RiskLevel::High`]
//!
//! Multi-indicator policy:
//! A single indicator (or repeated copies of the exact same indicator code from
//! the same source) can never classify an assessment as [`RiskLevel::High`].
//! Its score is strictly capped at `thresholds.high_min.saturating_sub(1)`
//! (default `69`) with [`ConfidenceLevel::Low`].

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Coarse risk classification derived from the normalized score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Suspicious,
    High,
}

/// Primary threat category evaluated by a detection engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    Benign,
    SpamCall,
    FraudCall,
    SmsPhishing,
    FakeBanking,
    OtpPhishing,
    DeliveryScam,
    MaliciousUrl,
    MaliciousDomain,
    MalwareApk,
    Spyware,
    ExcessivePrivacyRisk,
}

/// Confidence attached to a risk assessment based on corroboration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

/// Action recommended to the client or orchestration layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendedAction {
    Allow,
    Warn,
    Quarantine,
    Block,
    ReviewPermissions,
}

/// Configurable score thresholds separating Low, Suspicious, and High risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskThresholds {
    /// Minimum score (inclusive) required for [`RiskLevel::Suspicious`].
    pub suspicious_min: u8,
    /// Minimum score (inclusive) required for [`RiskLevel::High`].
    pub high_min: u8,
}

impl Default for RiskThresholds {
    fn default() -> Self {
        Self {
            suspicious_min: 30,
            high_min: 70,
        }
    }
}

impl RiskThresholds {
    /// Validates threshold ordering and bounds.
    pub fn validate(&self) -> Result<(), RiskEngineError> {
        if self.suspicious_min == 0 || self.high_min > 100 || self.suspicious_min >= self.high_min {
            return Err(RiskEngineError::InvalidThresholds {
                suspicious_min: self.suspicious_min,
                high_min: self.high_min,
            });
        }
        Ok(())
    }
}

/// A single weighted signal emitted by a detection module or threat feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Indicator {
    pub code: String,
    pub description: String,
    pub weight: u8,
    pub source: String,
    pub severity: RiskLevel,
}

/// Final structured output produced by [`RiskEngine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub score: u8,
    pub level: RiskLevel,
    pub category: ThreatCategory,
    pub confidence: ConfidenceLevel,
    pub reasons: Vec<String>,
    pub recommended_action: RecommendedAction,
    pub indicator_count: usize,
}

/// Errors produced when configuring the risk engine.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RiskEngineError {
    #[error(
        "invalid risk thresholds: suspicious_min={suspicious_min}, high_min={high_min} (require 0 < suspicious_min < high_min <= 100)"
    )]
    InvalidThresholds { suspicious_min: u8, high_min: u8 },
}

/// Deterministic, explainable risk scoring engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskEngine {
    thresholds: RiskThresholds,
}

impl Default for RiskEngine {
    fn default() -> Self {
        Self {
            thresholds: RiskThresholds::default(),
        }
    }
}

impl RiskEngine {
    /// Creates a new [`RiskEngine`] after validating thresholds.
    pub fn new(thresholds: RiskThresholds) -> Result<Self, RiskEngineError> {
        thresholds.validate()?;
        Ok(Self { thresholds })
    }

    /// Returns the active thresholds.
    pub fn thresholds(&self) -> &RiskThresholds {
        &self.thresholds
    }

    /// Evaluates a slice of indicators under the configured thresholds and
    /// multi-indicator corroboration policy.
    pub fn evaluate(&self, category: ThreatCategory, indicators: &[Indicator]) -> RiskAssessment {
        if indicators.is_empty() {
            return RiskAssessment {
                score: 0,
                level: RiskLevel::Low,
                category: ThreatCategory::Benign,
                confidence: ConfidenceLevel::Low,
                reasons: Vec::new(),
                recommended_action: RecommendedAction::Allow,
                indicator_count: 0,
            };
        }

        let mut raw_score: u8 = 0;
        let mut distinct_indicators: HashSet<(String, String)> = HashSet::new();
        let mut distinct_sources: HashSet<String> = HashSet::new();
        let mut reasons: Vec<String> = Vec::with_capacity(indicators.len() + 1);

        for indicator in indicators {
            raw_score = raw_score.saturating_add(indicator.weight);

            let normalized_source = indicator.source.trim().to_ascii_lowercase();
            let normalized_code = indicator.code.trim().to_ascii_lowercase();

            if !normalized_source.is_empty() {
                distinct_sources.insert(normalized_source.clone());
            }
            distinct_indicators.insert((normalized_source, normalized_code));

            reasons.push(format!(
                "[{}:{}] {} (+{})",
                indicator.source, indicator.code, indicator.description, indicator.weight
            ));
        }

        let clamped_score = raw_score.min(100);
        let single_indicator_only = distinct_indicators.len() < 2;

        let score = if single_indicator_only {
            let cap = self.thresholds.high_min.saturating_sub(1);
            if clamped_score > cap {
                reasons.push(format!(
                    "Multi-indicator policy: score capped at {cap} because fewer than 2 distinct indicators corroborated this finding."
                ));
                cap
            } else {
                clamped_score
            }
        } else {
            clamped_score
        };

        let level = if score >= self.thresholds.high_min {
            RiskLevel::High
        } else if score >= self.thresholds.suspicious_min {
            RiskLevel::Suspicious
        } else {
            RiskLevel::Low
        };

        let confidence = if single_indicator_only {
            ConfidenceLevel::Low
        } else if distinct_sources.len() >= 2 && level == RiskLevel::High {
            ConfidenceLevel::High
        } else if distinct_sources.len() >= 2 || level == RiskLevel::High {
            ConfidenceLevel::Medium
        } else {
            ConfidenceLevel::Low
        };

        let effective_category = if level == RiskLevel::Low && score == 0 {
            ThreatCategory::Benign
        } else {
            category
        };

        let recommended_action = recommended_action_for(level, effective_category);

        RiskAssessment {
            score,
            level,
            category: effective_category,
            confidence,
            reasons,
            recommended_action,
            indicator_count: indicators.len(),
        }
    }
}

fn recommended_action_for(level: RiskLevel, category: ThreatCategory) -> RecommendedAction {
    match level {
        RiskLevel::Low => RecommendedAction::Allow,
        RiskLevel::Suspicious => match category {
            ThreatCategory::ExcessivePrivacyRisk => RecommendedAction::ReviewPermissions,
            _ => RecommendedAction::Warn,
        },
        RiskLevel::High => match category {
            ThreatCategory::MalwareApk | ThreatCategory::Spyware => RecommendedAction::Quarantine,
            ThreatCategory::ExcessivePrivacyRisk => RecommendedAction::ReviewPermissions,
            _ => RecommendedAction::Block,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ind(code: &str, source: &str, weight: u8, severity: RiskLevel) -> Indicator {
        Indicator {
            code: code.to_string(),
            description: format!("test indicator {code}"),
            weight,
            source: source.to_string(),
            severity,
        }
    }

    #[test]
    fn empty_indicators_returns_benign_low() {
        let engine = RiskEngine::default();
        let result = engine.evaluate(ThreatCategory::SmsPhishing, &[]);
        assert_eq!(result.score, 0);
        assert_eq!(result.level, RiskLevel::Low);
        assert_eq!(result.category, ThreatCategory::Benign);
        assert_eq!(result.confidence, ConfidenceLevel::Low);
        assert_eq!(result.recommended_action, RecommendedAction::Allow);
        assert_eq!(result.indicator_count, 0);
        assert!(result.reasons.is_empty());
    }

    #[test]
    fn low_risk_band_0_to_29() {
        let engine = RiskEngine::default();
        let indicators = vec![
            ind("CALL_LOW_VOL", "call_rep", 10, RiskLevel::Low),
            ind("CALL_UNKNOWN", "carrier_meta", 15, RiskLevel::Low),
        ];
        let result = engine.evaluate(ThreatCategory::SpamCall, &indicators);
        assert_eq!(result.score, 25);
        assert_eq!(result.level, RiskLevel::Low);
        assert_eq!(result.recommended_action, RecommendedAction::Allow);
        assert_eq!(result.indicator_count, 2);
    }

    #[test]
    fn suspicious_risk_band_30_to_69() {
        let engine = RiskEngine::default();
        let indicators = vec![
            ind("SMS_URGENT", "sms_heuristic", 25, RiskLevel::Suspicious),
            ind("URL_NEW_DOMAIN", "url_rep", 25, RiskLevel::Suspicious),
        ];
        let result = engine.evaluate(ThreatCategory::SmsPhishing, &indicators);
        assert_eq!(result.score, 50);
        assert_eq!(result.level, RiskLevel::Suspicious);
        assert_eq!(result.confidence, ConfidenceLevel::Medium);
        assert_eq!(result.recommended_action, RecommendedAction::Warn);
    }

    #[test]
    fn high_risk_band_70_to_100_multi_source() {
        let engine = RiskEngine::default();
        let indicators = vec![
            ind("APK_YARA_MATCH", "yara", 50, RiskLevel::High),
            ind("APK_KNOWN_SHA256", "threat_intel", 40, RiskLevel::High),
        ];
        let result = engine.evaluate(ThreatCategory::MalwareApk, &indicators);
        assert_eq!(result.score, 90);
        assert_eq!(result.level, RiskLevel::High);
        assert_eq!(result.confidence, ConfidenceLevel::High);
        assert_eq!(result.recommended_action, RecommendedAction::Quarantine);
    }

    #[test]
    fn single_indicator_cannot_classify_high_risk() {
        let engine = RiskEngine::default();
        let indicators = vec![ind("SINGLE_CRITICAL", "only_one", 95, RiskLevel::High)];
        let result = engine.evaluate(ThreatCategory::FraudCall, &indicators);
        assert_eq!(result.score, 69);
        assert_eq!(result.level, RiskLevel::Suspicious);
        assert_eq!(result.confidence, ConfidenceLevel::Low);
        assert_eq!(result.recommended_action, RecommendedAction::Warn);
        assert_eq!(result.reasons.len(), 2);
    }

    #[test]
    fn duplicate_identical_indicators_remain_capped() {
        let engine = RiskEngine::default();
        let indicators = vec![
            ind("SAME_CODE", "same_source", 45, RiskLevel::High),
            ind("same_code", "SAME_SOURCE", 45, RiskLevel::High),
        ];
        let result = engine.evaluate(ThreatCategory::MaliciousUrl, &indicators);
        assert_eq!(result.score, 69);
        assert_eq!(result.level, RiskLevel::Suspicious);
        assert_eq!(result.confidence, ConfidenceLevel::Low);
    }

    #[test]
    fn overflow_clamps_to_100() {
        let engine = RiskEngine::default();
        let indicators = vec![
            ind("SIG_1", "src_a", 200, RiskLevel::High),
            ind("SIG_2", "src_b", 200, RiskLevel::High),
        ];
        let result = engine.evaluate(ThreatCategory::FakeBanking, &indicators);
        assert_eq!(result.score, 100);
        assert_eq!(result.level, RiskLevel::High);
        assert_eq!(result.recommended_action, RecommendedAction::Block);
    }

    #[test]
    fn custom_thresholds_and_validation() {
        let custom = RiskEngine::new(RiskThresholds {
            suspicious_min: 20,
            high_min: 50,
        });
        assert!(custom.is_ok());
        let engine = match custom {
            Ok(e) => e,
            Err(err) => panic!("expected valid thresholds, got {err}"),
        };

        let single = vec![ind("ONLY_ONE", "src_a", 80, RiskLevel::High)];
        let capped = engine.evaluate(ThreatCategory::ExcessivePrivacyRisk, &single);
        assert_eq!(capped.score, 49);
        assert_eq!(capped.level, RiskLevel::Suspicious);
        assert_eq!(
            capped.recommended_action,
            RecommendedAction::ReviewPermissions
        );

        let multi = vec![
            ind("A", "src_a", 30, RiskLevel::Suspicious),
            ind("B", "src_b", 25, RiskLevel::Suspicious),
        ];
        let high = engine.evaluate(ThreatCategory::ExcessivePrivacyRisk, &multi);
        assert_eq!(high.score, 55);
        assert_eq!(high.level, RiskLevel::High);
        assert_eq!(
            high.recommended_action,
            RecommendedAction::ReviewPermissions
        );

        assert!(RiskEngine::new(RiskThresholds {
            suspicious_min: 0,
            high_min: 70,
        })
        .is_err());
        assert!(RiskEngine::new(RiskThresholds {
            suspicious_min: 70,
            high_min: 70,
        })
        .is_err());
        assert!(RiskEngine::new(RiskThresholds {
            suspicious_min: 30,
            high_min: 101,
        })
        .is_err());
    }
}
