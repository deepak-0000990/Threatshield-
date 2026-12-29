//! Privacy-first SMS phishing and URL threat analysis engine for Threatshield.
//!
//! Privacy invariant:
//! - SMS message text is inspected strictly in memory and NEVER returned or
//!   persisted in [`SmsAnalysisResult`]. Only a SHA-256 hash, redacted preview
//!   (with OTPs, long numeric identifiers, emails, and URL query strings
//!   scrubbed), extracted domains, and indicator codes are emitted.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use threatshield_risk_engine::{
    Indicator, RiskAssessment, RiskEngine, RiskLevel, ThreatCategory,
};

/// Maximum accepted SMS payload size in bytes to bound CPU and memory usage.
pub const MAX_SMS_BODY_BYTES: usize = 8 * 1024;

/// Maximum accepted URL length in bytes.
pub const MAX_URL_LENGTH: usize = 2048;

/// Errors produced when validating SMS or URL analysis requests.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SmsEngineError {
    /// SMS body exceeded maximum safe processing length.
    #[error("sms body exceeds maximum allowed size of {MAX_SMS_BODY_BYTES} bytes")]
    PayloadTooLarge,

    /// URL input was empty, malformed, or exceeded maximum length.
    #[error("invalid url: {0}")]
    InvalidUrl(String),
}

/// Request DTO for in-memory SMS heuristic analysis.
///
/// Callers must NOT log this struct verbatim; prefer logging the returned
/// [`SmsAnalysisResult::message_sha256`].
#[derive(Clone, Deserialize)]
pub struct SmsAnalysisRequest {
    /// Sender ID or phone number (e.g. `"VK-BANK"`, `"+14155550100"`).
    pub sender: String,
    /// Raw SMS body analyzed transiently in memory and never persisted.
    pub body: String,
    /// Optional known sender reputation score (`0..=100`).
    pub sender_reputation_score: Option<u8>,
}

/// Privacy-safe analysis output containing zero raw SMS body content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmsAnalysisResult {
    /// SHA-256 digest of the raw SMS body for deduplication without retention.
    pub message_sha256: String,
    /// SHA-256 digest of the normalized sender string.
    pub sender_sha256: String,
    /// Redacted preview with OTP codes, long digits, and URL query strings masked.
    pub redacted_preview: String,
    /// Sanitized hostnames extracted from embedded links.
    pub extracted_domains: Vec<String>,
    /// Heuristic indicators used to compute the risk score.
    pub indicators: Vec<Indicator>,
    /// Final multi-indicator risk assessment.
    pub assessment: RiskAssessment,
}

/// Request DTO for standalone URL threat analysis (`/api/v1/urls/analyze`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlAnalysisRequest {
    /// Candidate HTTP/HTTPS URL to inspect statically (never fetched!).
    pub url: String,
    /// Optional upstream feed reputation score (`0..=100`).
    #[serde(default)]
    pub upstream_reputation_score: Option<u8>,
    /// Optional flag indicating a confirmed domain/URL blocklist hit.
    #[serde(default)]
    pub is_blocklisted: bool,
    /// Optional name of the upstream threat intelligence source.
    #[serde(default)]
    pub upstream_source: Option<String>,
}

/// Structured output returned by [`UrlAnalyzer`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlAnalysisResponse {
    /// Canonical normalized URL without fragment or query parameters (privacy-safe).
    pub canonical_url: String,
    /// SHA-256 hex digest of the canonical URL.
    pub url_sha256: String,
    /// Normalized lowercase hostname extracted from the URL.
    pub domain: String,
    /// Indicators triggered by URL structure and reputation signals.
    pub indicators: Vec<Indicator>,
    /// Final multi-indicator risk assessment from [`RiskEngine`].
    pub assessment: RiskAssessment,
}

/// Abstraction for SMS heuristic analyzers.
pub trait SmsAnalyzer: Send + Sync {
    /// Analyzes an SMS message in memory without persisting raw content.
    fn analyze(&self, request: &SmsAnalysisRequest) -> Result<SmsAnalysisResult, SmsEngineError>;
}

/// Abstraction for static URL threat analyzers.
pub trait UrlAnalyzer: Send + Sync {
    /// Evaluates a URL statically without issuing outbound network requests.
    fn analyze_url(
        &self,
        request: &UrlAnalysisRequest,
    ) -> Result<UrlAnalysisResponse, SmsEngineError>;
}

/// Default heuristic SMS phishing analyzer backed by [`RiskEngine`].
#[derive(Debug, Clone, Default)]
pub struct DefaultSmsAnalyzer {
    risk_engine: RiskEngine,
}

impl DefaultSmsAnalyzer {
    /// Creates an analyzer with a custom [`RiskEngine`].
    pub fn new(risk_engine: RiskEngine) -> Self {
        Self { risk_engine }
    }
}

/// Default static URL phishing analyzer backed by [`RiskEngine`].
#[derive(Debug, Clone, Default)]
pub struct DefaultUrlAnalyzer {
    risk_engine: RiskEngine,
}

impl DefaultUrlAnalyzer {
    /// Creates a URL analyzer with a custom [`RiskEngine`].
    pub fn new(risk_engine: RiskEngine) -> Self {
        Self { risk_engine }
    }
}

/// Computes lowercase hex SHA-256 digest of a UTF-8 string.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Extracts candidate HTTP/HTTPS URLs from SMS text without executing or fetching them.
pub fn extract_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for token in text.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';' | '!' | '?'
            )
        });
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            let cleaned = trimmed.trim_end_matches('.');
            if !cleaned.is_empty() && !urls.iter().any(|u: &String| u == cleaned) {
                urls.push(cleaned.to_string());
            }
        }
    }
    urls
}

/// Extracts a normalized lowercase hostname from an HTTP/HTTPS URL string.
pub fn extract_domain(url: &str) -> Option<String> {
    let lower = url.to_ascii_lowercase();
    let without_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))?;
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);

    // Preserve bracketed IPv6 literals such as `[::1]`.
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    }
    .trim_end_matches('.');

    if host.is_empty() {
        return None;
    }
    if host.contains('.') || host.contains(':') {
        Some(host.to_string())
    } else {
        None
    }
}

/// Normalizes a URL into `scheme://host/path` stripping query strings and fragments
/// so sensitive tokens in URL parameters are never retained.
pub fn canonicalize_url_without_query(url: &str) -> Result<(String, String, String, bool), SmsEngineError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(SmsEngineError::InvalidUrl("url must not be empty".to_string()));
    }
    if trimmed.len() > MAX_URL_LENGTH {
        return Err(SmsEngineError::InvalidUrl(format!(
            "url exceeds maximum length of {MAX_URL_LENGTH} bytes"
        )));
    }

    let lower = trimmed.to_ascii_lowercase();
    let (scheme, rest) = if let Some(r) = lower.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = lower.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(SmsEngineError::InvalidUrl(
            "only http:// and https:// schemes are supported".to_string(),
        ));
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let has_userinfo = authority.contains('@');

    let domain = extract_domain(trimmed)
        .ok_or_else(|| SmsEngineError::InvalidUrl("missing or invalid hostname".to_string()))?;

    let path_and_more = &rest[authority_end..];
    let path_end = path_and_more
        .find(['?', '#'])
        .unwrap_or(path_and_more.len());
    let path = &path_and_more[..path_end];
    let normalized_path = if path.is_empty() { "/" } else { path };

    let canonical = format!("{scheme}://{domain}{normalized_path}");
    Ok((canonical, domain, scheme.to_string(), has_userinfo))
}

/// Redacts sensitive tokens (4–8+ digit OTPs, long numeric identifiers, URL
/// query parameters, and email local parts) so raw SMS content is never stored.
pub fn redact_sms_body(body: &str) -> String {
    let mut redacted_tokens = Vec::new();

    for token in body.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            if let Some(domain) = extract_domain(token) {
                redacted_tokens.push(format!("[URL:{domain}]"));
            } else {
                redacted_tokens.push("[URL]".to_string());
            }
            continue;
        }

        if token.contains('@') && token.contains('.') {
            redacted_tokens.push("[EMAIL]".to_string());
            continue;
        }

        let core = token.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        let digit_count = core.chars().filter(|c| c.is_ascii_digit()).count();
        if !core.is_empty() && digit_count == core.len() && core.len() >= 4 {
            redacted_tokens.push("[DIGITS]".to_string());
        } else {
            redacted_tokens.push(token.to_string());
        }
    }

    let joined = redacted_tokens.join(" ");
    const MAX_PREVIEW_CHARS: usize = 160;
    if joined.chars().count() > MAX_PREVIEW_CHARS {
        let truncated: String = joined.chars().take(MAX_PREVIEW_CHARS).collect();
        format!("{truncated}...")
    } else {
        joined
    }
}

const BANKING_KEYWORDS: &[&str] = &[
    "bank",
    "kyc",
    "account suspended",
    "account blocked",
    "verify your account",
    "netbanking",
    "credit card",
    "debit card",
];

const OTP_KEYWORDS: &[&str] = &[
    "otp",
    "one-time password",
    "verification code",
    "security code",
    "share your code",
    "do not share",
];

const DELIVERY_KEYWORDS: &[&str] = &[
    "package held",
    "parcel",
    "delivery failed",
    "customs fee",
    "redelivery",
    "courier",
    "incomplete address",
];

const URGENCY_KEYWORDS: &[&str] = &[
    "urgent",
    "immediately",
    "within 24 hours",
    "act now",
    "final warning",
    "suspended today",
];

const URL_SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "shorturl.at",
    "cutt.ly",
    "is.gd",
];

const SUSPICIOUS_TLDS: &[&str] = &[
    ".zip", ".mov", ".top", ".xyz", ".click", ".loan", ".gq", ".tk", ".ml", ".cf", ".work",
    ".support",
];

const TYPOSQUAT_PATTERNS: &[&str] = &[
    "paypa1",
    "g00gle",
    "arnazon",
    "micros0ft",
    "app1e",
    "faceb00k",
    "netf1ix",
    "secure-login",
    "verify-account",
    "bank-verify",
    "kyc-update",
];

const PHISHING_PATH_KEYWORDS: &[&str] = &[
    "/login",
    "/signin",
    "/verify",
    "/kyc",
    "/update",
    "/password",
    "/reset",
    "/otp",
    "/wallet",
    "/secure",
];

fn contains_any(lower_text: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|p| lower_text.contains(p))
}

fn is_ip_literal(domain: &str) -> bool {
    if domain.contains(':') {
        return true;
    }
    let parts: Vec<&str> = domain.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|part| part.parse::<u8>().is_ok())
}

/// Evaluates a standalone URL statically using structural phishing heuristics
/// and optional reputation signals, returning a [`RiskEngine`] assessment.
pub fn analyze_url(
    risk_engine: &RiskEngine,
    request: &UrlAnalysisRequest,
) -> Result<UrlAnalysisResponse, SmsEngineError> {
    let (canonical_url, domain, scheme, has_userinfo) = canonicalize_url_without_query(&request.url)?;
    let lower_path = canonical_url
        .strip_prefix(&format!("{scheme}://{domain}"))
        .unwrap_or("/");

    let mut indicators = Vec::new();
    let mut category = ThreatCategory::Benign;

    if request.is_blocklisted {
        category = ThreatCategory::MaliciousDomain;
        indicators.push(Indicator {
            code: "URL_BLOCKLISTED".to_string(),
            description: "Domain or URL matches a blocklisted threat intelligence entry".to_string(),
            weight: 55,
            source: request
                .upstream_source
                .clone()
                .unwrap_or_else(|| "blocklist".to_string()),
            severity: RiskLevel::High,
        });
    }

    if let Some(score) = request.upstream_reputation_score {
        let src = request
            .upstream_source
            .clone()
            .unwrap_or_else(|| "threat_intelligence".to_string());
        if score >= 70 {
            if matches!(category, ThreatCategory::Benign) {
                category = ThreatCategory::MaliciousUrl;
            }
            indicators.push(Indicator {
                code: "URL_UPSTREAM_HIGH_RISK".to_string(),
                description: format!("Upstream threat intelligence flagged URL ({score}/100)"),
                weight: 45,
                source: src,
                severity: RiskLevel::High,
            });
        } else if score >= 30 {
            if matches!(category, ThreatCategory::Benign) {
                category = ThreatCategory::MaliciousUrl;
            }
            indicators.push(Indicator {
                code: "URL_UPSTREAM_SUSPICIOUS".to_string(),
                description: format!("Upstream intelligence marked URL suspicious ({score}/100)"),
                weight: 25,
                source: src,
                severity: RiskLevel::Suspicious,
            });
        }
    }

    if scheme == "http" {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::MaliciousUrl;
        }
        indicators.push(Indicator {
            code: "URL_INSECURE_HTTP".to_string(),
            description: "Link uses unencrypted HTTP rather than HTTPS".to_string(),
            weight: 15,
            source: "url_scheme_check".to_string(),
            severity: RiskLevel::Low,
        });
    }

    if has_userinfo {
        category = ThreatCategory::MaliciousUrl;
        indicators.push(Indicator {
            code: "URL_CREDENTIAL_IN_AUTHORITY".to_string(),
            description: "URL contains embedded userinfo ('@'), commonly used to mask destination"
                .to_string(),
            weight: 35,
            source: "url_structure_check".to_string(),
            severity: RiskLevel::High,
        });
    }

    if is_ip_literal(&domain) {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::MaliciousDomain;
        }
        indicators.push(Indicator {
            code: "URL_IP_LITERAL_HOST".to_string(),
            description: "URL points directly to a raw IP address instead of a domain name"
                .to_string(),
            weight: 30,
            source: "url_host_check".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    if domain.contains("xn--") {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::MaliciousDomain;
        }
        indicators.push(Indicator {
            code: "URL_PUNYCODE_HOMOGRAPH".to_string(),
            description: "Domain uses punycode encoding (possible IDN homograph lookalike)"
                .to_string(),
            weight: 25,
            source: "url_host_check".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    let label_count = domain.split('.').count();
    if !is_ip_literal(&domain) && label_count >= 4 {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::MaliciousDomain;
        }
        indicators.push(Indicator {
            code: "URL_EXCESSIVE_SUBDOMAINS".to_string(),
            description: format!("Hostname contains {label_count} labels, often used for spoofing"),
            weight: 20,
            source: "url_host_check".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    if SUSPICIOUS_TLDS.iter().any(|tld| domain.ends_with(tld)) {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::MaliciousDomain;
        }
        indicators.push(Indicator {
            code: "URL_SUSPICIOUS_TLD".to_string(),
            description: "Domain uses a top-level domain frequently abused in phishing campaigns"
                .to_string(),
            weight: 20,
            source: "url_tld_check".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    if URL_SHORTENERS
        .iter()
        .any(|s| domain == *s || domain.ends_with(&format!(".{s}")))
    {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::MaliciousUrl;
        }
        indicators.push(Indicator {
            code: "URL_SHORTENER_REDIRECT".to_string(),
            description: "URL shortener obscures the final landing domain".to_string(),
            weight: 25,
            source: "url_shortener_check".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    if contains_any(&domain, TYPOSQUAT_PATTERNS) {
        category = ThreatCategory::MaliciousDomain;
        indicators.push(Indicator {
            code: "URL_TYPOSQUAT_PATTERN".to_string(),
            description: "Domain resembles a brand-impersonation or credential-lure hostname"
                .to_string(),
            weight: 35,
            source: "url_brand_check".to_string(),
            severity: RiskLevel::High,
        });
    }

    if contains_any(lower_path, PHISHING_PATH_KEYWORDS) {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::SmsPhishing;
        }
        indicators.push(Indicator {
            code: "URL_PHISHING_PATH_KEYWORD".to_string(),
            description: "URL path contains credential or verification lure keywords".to_string(),
            weight: 15,
            source: "url_path_check".to_string(),
            severity: RiskLevel::Low,
        });
    }

    let url_sha256 = sha256_hex(&canonical_url);
    let assessment = risk_engine.evaluate(category, &indicators);

    Ok(UrlAnalysisResponse {
        canonical_url,
        url_sha256,
        domain,
        indicators,
        assessment,
    })
}

/// Builds heuristic SMS phishing indicators and selects the primary category.
pub fn build_sms_indicators(
    request: &SmsAnalysisRequest,
    urls: &[String],
    domains: &[String],
) -> (Vec<Indicator>, ThreatCategory) {
    let lower_body = request.body.to_ascii_lowercase();
    let mut indicators = Vec::new();
    let mut category = ThreatCategory::Benign;

    if contains_any(&lower_body, BANKING_KEYWORDS) {
        category = ThreatCategory::FakeBanking;
        indicators.push(Indicator {
            code: "SMS_BANKING_LURE".to_string(),
            description: "Message contains banking or KYC verification lure phrasing".to_string(),
            weight: 30,
            source: "sms_heuristic_keywords".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    if contains_any(&lower_body, OTP_KEYWORDS) {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::OtpPhishing;
        }
        indicators.push(Indicator {
            code: "SMS_OTP_REFERENCE".to_string(),
            description: "Message references one-time passcodes or verification codes".to_string(),
            weight: 20,
            source: "sms_heuristic_otp".to_string(),
            severity: RiskLevel::Low,
        });
    }

    if contains_any(&lower_body, DELIVERY_KEYWORDS) {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::DeliveryScam;
        }
        indicators.push(Indicator {
            code: "SMS_DELIVERY_LURE".to_string(),
            description: "Message matches common parcel or customs-fee scam phrasing".to_string(),
            weight: 30,
            source: "sms_heuristic_delivery".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    if contains_any(&lower_body, URGENCY_KEYWORDS) {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::SmsPhishing;
        }
        indicators.push(Indicator {
            code: "SMS_URGENCY_PRESSURE".to_string(),
            description: "Message uses urgent deadline pressure typical of phishing".to_string(),
            weight: 20,
            source: "sms_heuristic_urgency".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    if !urls.is_empty() {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::SmsPhishing;
        }
        indicators.push(Indicator {
            code: "SMS_CONTAINS_URL".to_string(),
            description: format!("Message contains {} embedded link(s)", urls.len()),
            weight: 15,
            source: "sms_url_extractor".to_string(),
            severity: RiskLevel::Low,
        });
    }

    let uses_shortener = domains
        .iter()
        .any(|d| URL_SHORTENERS.iter().any(|s| d == s || d.ends_with(&format!(".{s}"))));
    if uses_shortener {
        if matches!(category, ThreatCategory::Benign) {
            category = ThreatCategory::MaliciousUrl;
        }
        indicators.push(Indicator {
            code: "SMS_SHORTENED_URL".to_string(),
            description: "Message uses a URL shortener that obscures the final destination"
                .to_string(),
            weight: 25,
            source: "sms_url_heuristic".to_string(),
            severity: RiskLevel::Suspicious,
        });
    }

    if let Some(score) = request.sender_reputation_score {
        if score >= 70 {
            if matches!(category, ThreatCategory::Benign) {
                category = ThreatCategory::SmsPhishing;
            }
            indicators.push(Indicator {
                code: "SMS_SENDER_HIGH_RISK".to_string(),
                description: format!("Sender reputation flagged high risk ({score}/100)"),
                weight: 35,
                source: "sender_reputation".to_string(),
                severity: RiskLevel::High,
            });
        } else if score >= 30 {
            if matches!(category, ThreatCategory::Benign) {
                category = ThreatCategory::SmsPhishing;
            }
            indicators.push(Indicator {
                code: "SMS_SENDER_SUSPICIOUS".to_string(),
                description: format!("Sender reputation marked suspicious ({score}/100)"),
                weight: 20,
                source: "sender_reputation".to_string(),
                severity: RiskLevel::Suspicious,
            });
        }
    }

    let has_url_or_urgency = indicators.iter().any(|i| {
        matches!(
            i.code.as_str(),
            "SMS_CONTAINS_URL"
                | "SMS_SHORTENED_URL"
                | "SMS_URGENCY_PRESSURE"
                | "SMS_SENDER_HIGH_RISK"
        )
    });
    if matches!(category, ThreatCategory::OtpPhishing) && !has_url_or_urgency {
        category = ThreatCategory::Benign;
    }

    (indicators, category)
}

impl SmsAnalyzer for DefaultSmsAnalyzer {
    fn analyze(&self, request: &SmsAnalysisRequest) -> Result<SmsAnalysisResult, SmsEngineError> {
        if request.body.len() > MAX_SMS_BODY_BYTES {
            return Err(SmsEngineError::PayloadTooLarge);
        }

        let urls = extract_urls(&request.body);
        let mut extracted_domains = Vec::new();
        for url in &urls {
            if let Some(domain) = extract_domain(url) {
                if !extracted_domains.contains(&domain) {
                    extracted_domains.push(domain);
                }
            }
        }

        let (indicators, category) = build_sms_indicators(request, &urls, &extracted_domains);
        let assessment = self.risk_engine.evaluate(category, &indicators);

        Ok(SmsAnalysisResult {
            message_sha256: sha256_hex(&request.body),
            sender_sha256: sha256_hex(&request.sender.trim().to_ascii_lowercase()),
            redacted_preview: redact_sms_body(&request.body),
            extracted_domains,
            indicators,
            assessment,
        })
    }
}

impl UrlAnalyzer for DefaultUrlAnalyzer {
    fn analyze_url(
        &self,
        request: &UrlAnalysisRequest,
    ) -> Result<UrlAnalysisResponse, SmsEngineError> {
        analyze_url(&self.risk_engine, request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_urls_and_domains_safely() {
        let text = "Visit https://Example.COM/login?token=secret or http://bit.ly/abc123.";
        let urls = extract_urls(text);
        assert_eq!(urls.len(), 2);
        assert_eq!(extract_domain(&urls[0]), Some("example.com".to_string()));
        assert_eq!(extract_domain(&urls[1]), Some("bit.ly".to_string()));
    }

    #[test]
    fn redacts_otp_email_and_url_query_params() {
        let body =
            "Your OTP is 482910. Email victim@example.com or click https://phish.test/reset?u=12345";
        let redacted = redact_sms_body(body);
        assert!(!redacted.contains("482910"));
        assert!(!redacted.contains("victim@example.com"));
        assert!(!redacted.contains("u=12345"));
        assert!(redacted.contains("[DIGITS]"));
        assert!(redacted.contains("[EMAIL]"));
        assert!(redacted.contains("[URL:phish.test]"));
    }

    #[test]
    fn detects_fake_banking_sms_as_high_risk() {
        let analyzer = DefaultSmsAnalyzer::default();
        let req = SmsAnalysisRequest {
            sender: "+14155550199".to_string(),
            body: "URGENT: Your bank account suspended today! Update KYC immediately at https://bit.ly/fix-kyc".to_string(),
            sender_reputation_score: Some(80),
        };

        let result = analyzer.analyze(&req);
        assert!(result.is_ok());
        if let Ok(res) = result {
            assert_eq!(res.assessment.category, ThreatCategory::FakeBanking);
            assert_eq!(res.assessment.level, RiskLevel::High);
            assert_eq!(res.message_sha256.len(), 64);
            assert_eq!(res.extracted_domains, vec!["bit.ly".to_string()]);
        }
    }

    #[test]
    fn rejects_oversized_sms_payload() {
        let analyzer = DefaultSmsAnalyzer::default();
        let req = SmsAnalysisRequest {
            sender: "TEST".to_string(),
            body: "a".repeat(MAX_SMS_BODY_BYTES + 1),
            sender_reputation_score: None,
        };
        assert_eq!(analyzer.analyze(&req), Err(SmsEngineError::PayloadTooLarge));
    }

    #[test]
    fn normal_otp_message_stays_low_risk() {
        let analyzer = DefaultSmsAnalyzer::default();
        let req = SmsAnalysisRequest {
            sender: "MYAPP".to_string(),
            body: "Your verification code is 991244. Do not share this OTP.".to_string(),
            sender_reputation_score: None,
        };
        let result = analyzer.analyze(&req);
        assert!(result.is_ok());
        if let Ok(res) = result {
            assert_eq!(res.assessment.level, RiskLevel::Low);
            assert_eq!(res.assessment.category, ThreatCategory::Benign);
            assert!(!res.redacted_preview.contains("991244"));
        }
    }

    #[test]
    fn url_analyzer_flags_multi_indicator_phishing_url_high() {
        let analyzer = DefaultUrlAnalyzer::default();
        let req = UrlAnalysisRequest {
            url: "http://user@secure-login.paypa1.verify.example.xyz/login?session=secret123"
                .to_string(),
            upstream_reputation_score: None,
            is_blocklisted: false,
            upstream_source: None,
        };

        let result = analyzer.analyze_url(&req);
        assert!(result.is_ok());
        if let Ok(res) = result {
            assert_eq!(res.assessment.level, RiskLevel::High);
            assert!(!res.canonical_url.contains("secret123"));
            assert!(!res.canonical_url.contains("user@"));
            assert_eq!(res.url_sha256.len(), 64);
            assert!(res
                .indicators
                .iter()
                .any(|i| i.code == "URL_CREDENTIAL_IN_AUTHORITY"));
            assert!(res
                .indicators
                .iter()
                .any(|i| i.code == "URL_TYPOSQUAT_PATTERN"));
            assert!(res
                .indicators
                .iter()
                .any(|i| i.code == "URL_SUSPICIOUS_TLD"));
        }
    }

    #[test]
    fn url_analyzer_flags_ip_literal_and_punycode() {
        let analyzer = DefaultUrlAnalyzer::default();
        let ip_res = analyzer.analyze_url(&UrlAnalysisRequest {
            url: "http://192.0.2.10/verify".to_string(),
            upstream_reputation_score: None,
            is_blocklisted: false,
            upstream_source: None,
        });
        assert!(ip_res.is_ok());
        if let Ok(res) = ip_res {
            assert!(res
                .indicators
                .iter()
                .any(|i| i.code == "URL_IP_LITERAL_HOST"));
        }

        let puny_res = analyzer.analyze_url(&UrlAnalysisRequest {
            url: "https://xn--exmple-cua.test/login".to_string(),
            upstream_reputation_score: None,
            is_blocklisted: false,
            upstream_source: None,
        });
        assert!(puny_res.is_ok());
        if let Ok(res) = puny_res {
            assert!(res
                .indicators
                .iter()
                .any(|i| i.code == "URL_PUNYCODE_HOMOGRAPH"));
        }
    }

    #[test]
    fn url_analyzer_allows_clean_https_url_and_rejects_non_http() {
        let analyzer = DefaultUrlAnalyzer::default();
        let clean = analyzer.analyze_url(&UrlAnalysisRequest {
            url: "https://docs.example/guide".to_string(),
            upstream_reputation_score: None,
            is_blocklisted: false,
            upstream_source: None,
        });
        assert!(clean.is_ok());
        if let Ok(res) = clean {
            assert_eq!(res.assessment.level, RiskLevel::Low);
            assert_eq!(res.assessment.score, 0);
        }

        let bad_scheme = analyzer.analyze_url(&UrlAnalysisRequest {
            url: "javascript:alert(1)".to_string(),
            upstream_reputation_score: None,
            is_blocklisted: false,
            upstream_source: None,
        });
        assert!(bad_scheme.is_err());
    }
}
