//! Call protection analysis engine for Threatshield.
//!
//! Normalizes incoming phone numbers to basic E.164 format, consults user
//! whitelist/blacklist, country/prefix heuristics, and reputation signals, and
//! delegates final scoring to [`RiskEngine`] so single indicators cannot
//! falsely escalate calls to High risk.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use threatshield_risk_engine::{
    Indicator, RiskAssessment, RiskEngine, RiskLevel, ThreatCategory,
};

/// Errors produced when validating call analysis inputs.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CallEngineError {
    /// Input phone number could not be normalized to valid E.164 format.
    #[error("invalid phone number: {0}")]
    InvalidPhoneNumber(String),
}

/// Request DTO describing an incoming or queried phone call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallAnalysisRequest {
    /// Raw caller phone number (e.g. `+1 (415) 555-0199`).
    pub phone_number: String,
    /// Optional default country calling code digits without `+` (e.g. `"1"` or `"91"`).
    pub default_country_code: Option<String>,
    /// Optional caller display name presented by the telecom network or carrier.
    pub caller_display_name: Option<String>,
    /// Whether the number is explicitly trusted in the user's allowlist.
    pub is_whitelisted: bool,
    /// Whether the number is explicitly blocked in the user's personal blacklist.
    pub is_blacklisted: bool,
    /// Known reputation snapshot from local cache or threat intelligence DB.
    pub reputation: Option<CallReputationSignal>,
}

/// Reputation attributes fetched from `phone_reputation` or offline cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallReputationSignal {
    /// Number of independent community or carrier spam/fraud reports.
    pub report_count: u32,
    /// Known upstream reputation score in `0..=100`.
    pub upstream_score: u8,
    /// Upstream source identifier (e.g. `"community_reports"`, `"carrier_stir_shaken"`).
    pub source: String,
    /// Whether the call matches known fraud/impersonation patterns.
    pub suspected_fraud: bool,
    /// Whether network-level caller ID attestation failed (e.g. STIR/SHAKEN failure).
    pub attestation_failed: bool,
}

/// Supplementary telecom/pattern spam signal attached by callers or carriers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpamSignal {
    /// Stable signal code (e.g. `"CALL_HIGH_BURST_RATE"`).
    pub code: String,
    /// Human-readable rationale included in the assessment.
    pub description: String,
    /// Weight in `0..=100`.
    pub weight: u8,
    /// Originating source name (e.g. `"carrier_analytics"`).
    pub source: String,
    /// Signal severity.
    pub severity: RiskLevel,
}

/// Structured result returned by the call protection engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallAnalysisResult {
    /// Normalized E.164 phone number (`+<country><subscriber>`).
    pub normalized_number: String,
    /// Best-effort extracted calling code prefix when recognized.
    pub country_code: Option<String>,
    /// Indicators collected before final scoring.
    pub indicators: Vec<Indicator>,
    /// Multi-indicator risk assessment from [`RiskEngine`].
    pub assessment: RiskAssessment,
    /// Note indicating whether a personal allowlist/blocklist override applied.
    pub list_override: Option<CallListOverride>,
}

/// Explicit user list override applied during call evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallListOverride {
    Whitelisted,
    Blacklisted,
}

/// Abstraction for call analysis implementations.
pub trait CallAnalyzer: Send + Sync {
    /// Analyzes an incoming call and returns a normalized risk assessment.
    fn analyze(&self, request: &CallAnalysisRequest) -> Result<CallAnalysisResult, CallEngineError>;
}

/// Default indicator-based call protection engine backed by [`RiskEngine`].
#[derive(Debug, Clone, Default)]
pub struct DefaultCallAnalyzer {
    risk_engine: RiskEngine,
}

impl DefaultCallAnalyzer {
    /// Creates a new analyzer using the provided [`RiskEngine`].
    pub fn new(risk_engine: RiskEngine) -> Self {
        Self { risk_engine }
    }
}

/// Normalizes a phone number into basic E.164 format (`+[1-9][0-9]{6,14}`).
///
/// Strips ASCII spaces, hyphens, parentheses, and dots. Converts a leading `00`
/// international prefix to `+`. When no leading `+` is present, prepends
/// `default_country_code` if provided.
pub fn normalize_e164(
    raw: &str,
    default_country_code: Option<&str>,
) -> Result<String, CallEngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CallEngineError::InvalidPhoneNumber("empty input".to_string()));
    }

    let mut cleaned = String::with_capacity(trimmed.len() + 1);
    for (idx, ch) in trimmed.chars().enumerate() {
        match ch {
            '+' if idx == 0 => cleaned.push('+'),
            '0'..='9' => cleaned.push(ch),
            ' ' | '-' | '(' | ')' | '.' => {}
            _ => {
                return Err(CallEngineError::InvalidPhoneNumber(
                    "contains unsupported characters".to_string(),
                ));
            }
        }
    }

    let with_plus = if cleaned.starts_with('+') {
        cleaned
    } else if let Some(rest) = cleaned.strip_prefix("00") {
        format!("+{rest}")
    } else if let Some(cc) = default_country_code {
        let cc_digits: String = cc.chars().filter(|c| c.is_ascii_digit()).collect();
        if cc_digits.is_empty() || cc_digits.starts_with('0') {
            return Err(CallEngineError::InvalidPhoneNumber(
                "invalid default country code".to_string(),
            ));
        }
        format!("+{cc_digits}{cleaned}")
    } else {
        return Err(CallEngineError::InvalidPhoneNumber(
            "missing leading '+' country prefix".to_string(),
        ));
    };

    let digits = &with_plus[1..];
    if digits.is_empty() || digits.starts_with('0') {
        return Err(CallEngineError::InvalidPhoneNumber(
            "country code must start with 1-9".to_string(),
        ));
    }
    if !(7..=15).contains(&digits.len()) {
        return Err(CallEngineError::InvalidPhoneNumber(
            "E.164 digit length must be between 7 and 15".to_string(),
        ));
    }

    Ok(with_plus)
}

/// Extracts a common country calling code prefix from a normalized E.164 number.
pub fn infer_country_code(e164: &str) -> Option<String> {
    let digits = e164.strip_prefix('+')?;
    if digits.starts_with('1') || digits.starts_with('7') {
        return Some(digits[..1].to_string());
    }
    const TWO_DIGIT_CODES: &[&str] = &[
        "20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45", "46",
        "47", "48", "49", "51", "52", "53", "54", "55", "56", "57", "58", "60", "61", "62", "63",
        "64", "65", "66", "81", "82", "84", "86", "90", "91", "92", "93", "94", "95", "98",
    ];
    if digits.len() >= 2 {
        let two = &digits[..2];
        if TWO_DIGIT_CODES.contains(&two) {
            return Some(two.to_string());
        }
    }
    if digits.len() >= 3 {
        return Some(digits[..3].to_string());
    }
    None
}

/// Detects synthetic/spoofed number patterns such as long runs of repeated
/// digits or sequential dialing patterns often seen in robocall spoofing.
pub fn detect_number_pattern_indicators(e164: &str) -> Vec<Indicator> {
    let mut indicators = Vec::new();
    let Some(digits) = e164.strip_prefix('+') else {
        return indicators;
    };

    // Flag 6+ identical trailing/consecutive digits (e.g., +14150000000).
    let mut max_run = 1usize;
    let mut cur_run = 1usize;
    let bytes = digits.as_bytes();
    for idx in 1..bytes.len() {
        if bytes[idx] == bytes[idx - 1] {
            cur_run += 1;
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 1;
        }
    }
    if max_run >= 6 {
        indicators.push(Indicator {
            code: "CALL_REPEATED_DIGIT_PATTERN".to_string(),
            description: "Caller ID contains a long repeated-digit run suggestive of spoofing"
                .to_string(),
            weight: 15,
            source: "number_pattern_heuristic".to_string(),
            severity: RiskLevel::Low,
        });
    }

    // Flag suspicious high-cost / premium-rate prefixes commonly abused for wangiri callback scams.
    const HIGH_RISK_PREFIXES: &[&str] = &["+900", "+1900", "+882", "+883", "+870"];
    if HIGH_RISK_PREFIXES.iter().any(|p| e164.starts_with(p)) {
        indicators.push(Indicator {
            code: "CALL_PREMIUM_OR_SAT_PREFIX".to_string(),
            description: "Number prefix matches a premium-rate or satellite range abused in callback scams"
                .to_string(),
            weight: 25,
            source: "prefix_heuristic".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    indicators
}

/// Builds call risk indicators from blacklist/whitelist flags and reputation data.
pub fn build_call_indicators(request: &CallAnalysisRequest) -> (Vec<Indicator>, ThreatCategory) {
    let mut indicators = Vec::new();
    let mut category = ThreatCategory::Benign;

    if request.is_whitelisted {
        return (indicators, ThreatCategory::Benign);
    }

    if request.is_blacklisted {
        category = ThreatCategory::SpamCall;
        indicators.push(Indicator {
            code: "CALL_USER_BLACKLIST".to_string(),
            description: "Caller matches the user's personal blocklist".to_string(),
            weight: 60,
            source: "user_blacklist".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    if let Some(ref rep) = request.reputation {
        if rep.report_count >= 10 {
            category = ThreatCategory::SpamCall;
            indicators.push(Indicator {
                code: "CALL_HIGH_REPORT_VOLUME".to_string(),
                description: format!("Number has {} community/carrier spam reports", rep.report_count),
                weight: 45,
                source: rep.source.clone(),
                severity: RiskLevel::High,
            });
        } else if rep.report_count >= 3 {
            category = ThreatCategory::SpamCall;
            indicators.push(Indicator {
                code: "CALL_MODERATE_REPORT_VOLUME".to_string(),
                description: format!("Number has {} recent spam reports", rep.report_count),
                weight: 25,
                source: rep.source.clone(),
                severity: RiskLevel::Suspicious,
            });
        }

        if rep.upstream_score >= 70 {
            if matches!(category, ThreatCategory::Benign) {
                category = ThreatCategory::SpamCall;
            }
            indicators.push(Indicator {
                code: "CALL_UPSTREAM_HIGH_REPUTATION_RISK".to_string(),
                description: format!(
                    "Upstream reputation flagged elevated risk ({}/100)",
                    rep.upstream_score
                ),
                weight: 40,
                source: format!("reputation:{}", rep.source),
                severity: RiskLevel::High,
            });
        } else if rep.upstream_score >= 30 {
            if matches!(category, ThreatCategory::Benign) {
                category = ThreatCategory::SpamCall;
            }
            indicators.push(Indicator {
                code: "CALL_UPSTREAM_SUSPICIOUS_REPUTATION".to_string(),
                description: format!(
                    "Upstream reputation marked number suspicious ({}/100)",
                    rep.upstream_score
                ),
                weight: 25,
                source: format!("reputation:{}", rep.source),
                severity: RiskLevel::Suspicious,
            });
        }

        if rep.suspected_fraud {
            category = ThreatCategory::FraudCall;
            indicators.push(Indicator {
                code: "CALL_SUSPECTED_FRAUD_PATTERN".to_string(),
                description: "Reputation intelligence links caller to suspected fraud".to_string(),
                weight: 45,
                source: "fraud_intel".to_string(),
                severity: RiskLevel::High,
            });
        }

        if rep.attestation_failed {
            if matches!(category, ThreatCategory::Benign) {
                category = ThreatCategory::SpamCall;
            }
            indicators.push(Indicator {
                code: "CALL_ATTESTATION_FAILED".to_string(),
                description: "Caller ID attestation failed (possible number spoofing)".to_string(),
                weight: 25,
                source: "network_attestation".to_string(),
                severity: RiskLevel::Suspicious,
            });
        }
    }

    (indicators, category)
}

/// Evaluates a call combining normalized E.164 pattern heuristics, user lists,
/// database reputation, and optional supplementary [`SpamSignal`] entries.
pub fn evaluate_call_with_reputation(
    risk_engine: &RiskEngine,
    phone_number: &str,
    default_country_code: Option<&str>,
    reputation: Option<&CallReputationSignal>,
    is_whitelisted: bool,
    is_blacklisted: bool,
    extra_signals: &[SpamSignal],
) -> Result<CallAnalysisResult, CallEngineError> {
    let normalized_number = normalize_e164(phone_number, default_country_code)?;
    let country_code = infer_country_code(&normalized_number);

    let req = CallAnalysisRequest {
        phone_number: normalized_number.clone(),
        default_country_code: default_country_code.map(str::to_string),
        caller_display_name: None,
        is_whitelisted,
        is_blacklisted,
        reputation: reputation.cloned(),
    };

    let list_override = if is_whitelisted {
        Some(CallListOverride::Whitelisted)
    } else if is_blacklisted {
        Some(CallListOverride::Blacklisted)
    } else {
        None
    };

    let (mut indicators, mut category) = build_call_indicators(&req);

    if !is_whitelisted {
        let pattern_indicators = detect_number_pattern_indicators(&normalized_number);
        if !pattern_indicators.is_empty() && matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::SpamCall;
        }
        indicators.extend(pattern_indicators);

        for signal in extra_signals {
            if matches!(category, ThreatCategory::Benign) {
                category = ThreatCategory::SpamCall;
            }
            indicators.push(Indicator {
                code: signal.code.clone(),
                description: signal.description.clone(),
                weight: signal.weight,
                source: signal.source.clone(),
                severity: signal.severity,
            });
        }
    }

    let assessment = risk_engine.evaluate(category, &indicators);
    Ok(CallAnalysisResult {
        normalized_number,
        country_code,
        indicators,
        assessment,
        list_override,
    })
}

impl CallAnalyzer for DefaultCallAnalyzer {
    fn analyze(&self, request: &CallAnalysisRequest) -> Result<CallAnalysisResult, CallEngineError> {
        evaluate_call_with_reputation(
            &self.risk_engine,
            &request.phone_number,
            request.default_country_code.as_deref(),
            request.reputation.as_ref(),
            request.is_whitelisted,
            request.is_blacklisted,
            &[],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_valid_e164_numbers() {
        assert_eq!(
            normalize_e164("+1 (415) 555-0199", None),
            Ok("+14155550199".to_string())
        );
        assert_eq!(
            normalize_e164("0044 20 7946 0958", None),
            Ok("+442079460958".to_string())
        );
        assert_eq!(
            normalize_e164("98765-43210", Some("91")),
            Ok("+919876543210".to_string())
        );
    }

    #[test]
    fn infers_country_codes() {
        assert_eq!(infer_country_code("+15550100123"), Some("1".to_string()));
        assert_eq!(infer_country_code("+441632960123"), Some("44".to_string()));
        assert_eq!(infer_country_code("+919876543210"), Some("91".to_string()));
        assert_eq!(infer_country_code("+35315550123"), Some("353".to_string()));
    }

    #[test]
    fn rejects_invalid_phone_numbers() {
        assert!(normalize_e164("", None).is_err());
        assert!(normalize_e164("4155550199", None).is_err());
        assert!(normalize_e164("+0123456789", None).is_err());
        assert!(normalize_e164("+12345", None).is_err());
        assert!(normalize_e164("+1415abc0199", None).is_err());
    }

    #[test]
    fn whitelisted_caller_overrides_reputation_to_low() {
        let analyzer = DefaultCallAnalyzer::default();
        let req = CallAnalysisRequest {
            phone_number: "+14155550199".to_string(),
            default_country_code: None,
            caller_display_name: Some("Bank Support".to_string()),
            is_whitelisted: true,
            is_blacklisted: false,
            reputation: Some(CallReputationSignal {
                report_count: 50,
                upstream_score: 95,
                source: "community".to_string(),
                suspected_fraud: true,
                attestation_failed: true,
            }),
        };

        let result = analyzer.analyze(&req);
        assert!(result.is_ok());
        if let Ok(res) = result {
            assert_eq!(res.list_override, Some(CallListOverride::Whitelisted));
            assert_eq!(res.assessment.level, RiskLevel::Low);
            assert_eq!(res.assessment.score, 0);
            assert!(res.indicators.is_empty());
        }
    }

    #[test]
    fn multi_indicator_fraud_call_scores_high() {
        let analyzer = DefaultCallAnalyzer::default();
        let req = CallAnalysisRequest {
            phone_number: "+1-415-555-0100".to_string(),
            default_country_code: None,
            caller_display_name: None,
            is_whitelisted: false,
            is_blacklisted: false,
            reputation: Some(CallReputationSignal {
                report_count: 25,
                upstream_score: 82,
                source: "carrier_feed".to_string(),
                suspected_fraud: true,
                attestation_failed: true,
            }),
        };

        let result = analyzer.analyze(&req);
        assert!(result.is_ok());
        if let Ok(res) = result {
            assert_eq!(res.normalized_number, "+14155550100");
            assert_eq!(res.country_code, Some("1".to_string()));
            assert_eq!(res.assessment.category, ThreatCategory::FraudCall);
            assert_eq!(res.assessment.level, RiskLevel::High);
            assert!(res.assessment.score >= 70);
        }
    }

    #[test]
    fn single_blacklist_indicator_is_capped_below_high() {
        let analyzer = DefaultCallAnalyzer::default();
        let req = CallAnalysisRequest {
            phone_number: "+14155550123".to_string(),
            default_country_code: None,
            caller_display_name: None,
            is_whitelisted: false,
            is_blacklisted: true,
            reputation: None,
        };

        let result = analyzer.analyze(&req);
        assert!(result.is_ok());
        if let Ok(res) = result {
            assert_eq!(res.list_override, Some(CallListOverride::Blacklisted));
            assert!(res.assessment.score < 70);
        }
    }

    #[test]
    fn detects_premium_prefix_and_repeated_digits_with_extra_signal() {
        let engine = RiskEngine::default();
        let extra = [SpamSignal {
            code: "CALL_BURST_VOLUME".to_string(),
            description: "High outbound call burst observed across carrier network".to_string(),
            weight: 35,
            source: "carrier_analytics".to_string(),
            severity: RiskLevel::Suspicious,
        }];
        let result = evaluate_call_with_reputation(
            &engine,
            "+882000000012",
            None,
            None,
            false,
            false,
            &extra,
        );
        assert!(result.is_ok());
        if let Ok(res) = result {
            assert_eq!(res.assessment.level, RiskLevel::High);
            assert!(res
                .indicators
                .iter()
                .any(|i| i.code == "CALL_PREMIUM_OR_SAT_PREFIX"));
            assert!(res
                .indicators
                .iter()
                .any(|i| i.code == "CALL_REPEATED_DIGIT_PATTERN"));
        }
    }
}
