//! Threat intelligence feed adapters and HTTP lookup clients for Threatshield.
//!
//! Supported feed providers:
//! - Google Safe Browsing v4 (`threatMatches:find`)
//! - URLhaus (`v1/url/` lookup and `v1/urls/recent/` feed)
//! - PhishTank (`data.phishtank.com` verified online feed)
//! - VirusTotal v3 (optional `files/{hash}` and `urls/{id}` — never uploads
//!   private APK samples automatically)
//!
//! Honesty rules:
//! - Zero hardcoded API keys or credentials.
//! - When a required API key is absent, lookups/syncs return
//!   [`ThreatIntelError::NotConfigured`] rather than fabricating hits.
//! - All HTTP clients enforce explicit connection and request timeouts and
//!   reject non-HTTPS base URLs.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

/// Default per-request HTTP timeout for upstream intelligence providers.
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;

/// Default TCP/TLS connection timeout for upstream intelligence providers.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 5;

/// Boxed `Send` future used for object-safe async trait methods without
/// introducing extra macro dependencies.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by threat intelligence configuration, lookups, or sync.
#[derive(Debug, Error)]
pub enum ThreatIntelError {
    #[error("invalid feed base URL for {provider:?}: must start with https://")]
    InsecureBaseUrl { provider: FeedProvider },
    #[error("provider {provider:?} is not configured (missing required API key)")]
    NotConfigured { provider: FeedProvider },
    #[error("invalid timeout configuration: must be greater than zero")]
    InvalidTimeout,
    #[error("invalid lookup input: {0}")]
    InvalidInput(String),
    #[error("failed to construct HTTP client: {0}")]
    ClientBuild(#[source] reqwest::Error),
    #[error("upstream HTTP request failed for {provider:?}: {message}")]
    HttpRequest {
        provider: FeedProvider,
        message: String,
    },
    #[error("upstream {provider:?} returned unexpected status {status}")]
    UnexpectedStatus {
        provider: FeedProvider,
        status: u16,
    },
    #[error("failed to parse upstream response from {provider:?}: {message}")]
    ResponseParse {
        provider: FeedProvider,
        message: String,
    },
}

/// Supported external threat intelligence providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedProvider {
    GoogleSafeBrowsing,
    Urlhaus,
    PhishTank,
    VirusTotal,
}

impl FeedProvider {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::GoogleSafeBrowsing => "google_safe_browsing",
            Self::Urlhaus => "urlhaus",
            Self::PhishTank => "phishtank",
            Self::VirusTotal => "virustotal",
        }
    }

    pub fn default_base_url(&self) -> &'static str {
        match self {
            Self::GoogleSafeBrowsing => "https://safebrowsing.googleapis.com/v4",
            Self::Urlhaus => "https://urlhaus-api.abuse.ch/v1",
            Self::PhishTank => "https://data.phishtank.com/data",
            Self::VirusTotal => "https://www.virustotal.com/api/v3",
        }
    }
}

/// Type of normalized indicator received from a feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorType {
    Url,
    Domain,
    IpAddress,
    FileHashSha256,
    PhoneNumber,
    PackageName,
}

/// Metadata identifying a specific feed snapshot or delta version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedVersion {
    pub provider: FeedProvider,
    pub version: String,
    pub updated_at: DateTime<Utc>,
    pub record_count: u64,
}

/// Normalized indicator record ingested from an upstream intelligence feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatIndicatorRecord {
    pub indicator_type: IndicatorType,
    pub value: String,
    pub threat_label: String,
    pub confidence: u8,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: DateTime<Utc>,
    pub source: FeedProvider,
}

/// Batch update returned when synchronizing a threat intelligence source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedUpdate {
    pub version: FeedVersion,
    pub indicators: Vec<ThreatIndicatorRecord>,
    pub checksum_sha256: Option<String>,
    pub fetched_at: DateTime<Utc>,
}

/// Single-indicator reputation result returned by an online lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelLookupResult {
    pub provider: FeedProvider,
    pub malicious: bool,
    pub threat_label: Option<String>,
    pub confidence: u8,
    pub detection_count: u32,
    pub checked_at: DateTime<Utc>,
}

/// Shared configuration for building hardened threat-intelligence HTTP clients.
#[derive(Debug, Clone)]
pub struct IntelClientConfig {
    pub timeout: Duration,
    pub connect_timeout: Duration,
    pub user_agent: String,
}

impl Default for IntelClientConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            connect_timeout: Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS),
            user_agent: "threatshield-backend/0.1".to_string(),
        }
    }
}

impl IntelClientConfig {
    pub fn build_client(&self) -> Result<Client, ThreatIntelError> {
        if self.timeout.is_zero() || self.connect_timeout.is_zero() {
            return Err(ThreatIntelError::InvalidTimeout);
        }

        Client::builder()
            .timeout(self.timeout)
            .connect_timeout(self.connect_timeout)
            .user_agent(self.user_agent.clone())
            .build()
            .map_err(ThreatIntelError::ClientBuild)
    }
}

/// Per-provider configuration with redacted secret handling.
#[derive(Clone)]
pub struct SourceConfig {
    pub provider: FeedProvider,
    pub base_url: String,
    pub api_key: Option<String>,
    pub enabled: bool,
    pub client_config: IntelClientConfig,
}

impl fmt::Debug for SourceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceConfig")
            .field("provider", &self.provider)
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("enabled", &self.enabled)
            .field("client_config", &self.client_config)
            .finish()
    }
}

impl SourceConfig {
    pub fn new(
        provider: FeedProvider,
        base_url: impl Into<String>,
        api_key: Option<String>,
        enabled: bool,
        client_config: IntelClientConfig,
    ) -> Result<Self, ThreatIntelError> {
        let base_url = base_url.into();
        validate_https_url(provider, &base_url)?;
        if client_config.timeout.is_zero() || client_config.connect_timeout.is_zero() {
            return Err(ThreatIntelError::InvalidTimeout);
        }

        let normalized_key = api_key
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());

        Ok(Self {
            provider,
            base_url,
            api_key: normalized_key,
            enabled,
            client_config,
        })
    }
}

/// Validates that a provider endpoint uses HTTPS.
pub fn validate_https_url(provider: FeedProvider, url: &str) -> Result<(), ThreatIntelError> {
    if !url.trim_start().starts_with("https://") {
        return Err(ThreatIntelError::InsecureBaseUrl { provider });
    }
    Ok(())
}

/// Encodes a URL into the unpadded URL-safe base64 format required by
/// VirusTotal v3 `/urls/{id}`.
pub fn virustotal_url_id(url: &str) -> String {
    URL_SAFE_NO_PAD.encode(url.as_bytes())
}

/// Builds the Google Safe Browsing v4 `threatMatches:find` JSON payload.
pub fn build_safe_browsing_payload(urls: &[&str]) -> Value {
    let entries: Vec<Value> = urls.iter().map(|u| json!({ "url": u })).collect();
    json!({
        "client": {
            "clientId": "threatshield",
            "clientVersion": "0.1.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANDROID", "ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": entries
        }
    })
}

/// Parses a Google Safe Browsing v4 `threatMatches:find` JSON response.
pub fn parse_safe_browsing_response(body: &Value) -> IntelLookupResult {
    let matches = body.get("matches").and_then(Value::as_array);
    let count = matches.map(|m| m.len() as u32).unwrap_or(0);
    let label = matches
        .and_then(|m| m.first())
        .and_then(|entry| entry.get("threatType"))
        .and_then(Value::as_str)
        .map(|s| s.to_string());

    IntelLookupResult {
        provider: FeedProvider::GoogleSafeBrowsing,
        malicious: count > 0,
        threat_label: label,
        confidence: if count > 0 { 90 } else { 0 },
        detection_count: count,
        checked_at: Utc::now(),
    }
}

/// Parses a URLhaus `/v1/url/` response body.
pub fn parse_urlhaus_url_response(body: &Value) -> IntelLookupResult {
    let query_status = body
        .get("query_status")
        .and_then(Value::as_str)
        .unwrap_or("no_results");
    let malicious = query_status == "ok";
    let threat_label = if malicious {
        body.get("threat")
            .and_then(Value::as_str)
            .map(|s| s.to_string())
            .or_else(|| Some("malware_download".to_string()))
    } else {
        None
    };

    IntelLookupResult {
        provider: FeedProvider::Urlhaus,
        malicious,
        threat_label,
        confidence: if malicious { 85 } else { 0 },
        detection_count: if malicious { 1 } else { 0 },
        checked_at: Utc::now(),
    }
}

/// Parses a URLhaus `/v1/urls/recent/` JSON feed into normalized records.
pub fn parse_urlhaus_recent_feed(body: &Value) -> Vec<ThreatIndicatorRecord> {
    let now = Utc::now();
    let Some(urls) = body.get("urls").and_then(Value::as_array) else {
        return Vec::new();
    };

    urls.iter()
        .filter_map(|entry| {
            let url = entry.get("url").and_then(Value::as_str)?.trim();
            if url.is_empty() {
                return None;
            }
            let threat = entry
                .get("threat")
                .and_then(Value::as_str)
                .unwrap_or("malware_download")
                .to_string();
            Some(ThreatIndicatorRecord {
                indicator_type: IndicatorType::Url,
                value: url.to_string(),
                threat_label: threat,
                confidence: 80,
                first_seen: None,
                last_seen: now,
                source: FeedProvider::Urlhaus,
            })
        })
        .collect()
}

/// Parses a PhishTank online-valid JSON array feed into normalized records.
pub fn parse_phishtank_feed(body: &Value) -> Vec<ThreatIndicatorRecord> {
    let now = Utc::now();
    let Some(entries) = body.as_array() else {
        return Vec::new();
    };

    entries
        .iter()
        .filter_map(|entry| {
            let url = entry.get("url").and_then(Value::as_str)?.trim();
            if url.is_empty() {
                return None;
            }
            let verified = entry
                .get("verified")
                .and_then(Value::as_str)
                .map(|v| v.eq_ignore_ascii_case("yes"))
                .unwrap_or(false);
            if !verified {
                return None;
            }
            Some(ThreatIndicatorRecord {
                indicator_type: IndicatorType::Url,
                value: url.to_string(),
                threat_label: "phishing".to_string(),
                confidence: 85,
                first_seen: None,
                last_seen: now,
                source: FeedProvider::PhishTank,
            })
        })
        .collect()
}

/// Parses a VirusTotal v3 `files/{hash}` or `urls/{id}` JSON response.
pub fn parse_virustotal_response(body: &Value) -> IntelLookupResult {
    let stats = body
        .get("data")
        .and_then(|d| d.get("attributes"))
        .and_then(|a| a.get("last_analysis_stats"));

    let malicious_count = stats
        .and_then(|s| s.get("malicious"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let suspicious_count = stats
        .and_then(|s| s.get("suspicious"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let total_flagged = malicious_count.saturating_add(suspicious_count);
    let malicious = malicious_count >= 2 || (malicious_count >= 1 && suspicious_count >= 2);
    let confidence = if malicious_count >= 5 {
        95
    } else if malicious_count >= 2 {
        80
    } else if malicious_count == 1 {
        45
    } else {
        0
    };

    IntelLookupResult {
        provider: FeedProvider::VirusTotal,
        malicious,
        threat_label: if malicious {
            Some("virustotal_flagged".to_string())
        } else {
            None
        },
        confidence,
        detection_count: total_flagged,
        checked_at: Utc::now(),
    }
}

/// Common interface implemented by external threat intelligence feeds.
pub trait IntelligenceSource: Send + Sync {
    fn provider(&self) -> FeedProvider;
    fn is_enabled(&self) -> bool;
    fn base_url(&self) -> &str;
    fn fetch_updates<'a>(
        &'a self,
        since_version: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FeedUpdate, ThreatIntelError>>;
    fn lookup_url<'a>(
        &'a self,
        url: &'a str,
    ) -> BoxFuture<'a, Result<IntelLookupResult, ThreatIntelError>>;
}

/// Google Safe Browsing v4 adapter.
#[derive(Debug, Clone)]
pub struct SafeBrowsingSource {
    config: SourceConfig,
    client: Client,
}

impl SafeBrowsingSource {
    pub fn new(
        api_key: Option<String>,
        client_config: IntelClientConfig,
    ) -> Result<Self, ThreatIntelError> {
        let has_key = api_key.as_deref().is_some_and(|k| !k.trim().is_empty());
        let config = SourceConfig::new(
            FeedProvider::GoogleSafeBrowsing,
            FeedProvider::GoogleSafeBrowsing.default_base_url(),
            api_key,
            has_key,
            client_config.clone(),
        )?;
        let client = client_config.build_client()?;
        Ok(Self { config, client })
    }
}

impl IntelligenceSource for SafeBrowsingSource {
    fn provider(&self) -> FeedProvider {
        FeedProvider::GoogleSafeBrowsing
    }

    fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    fn base_url(&self) -> &str {
        &self.config.base_url
    }

    fn fetch_updates<'a>(
        &'a self,
        _since_version: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FeedUpdate, ThreatIntelError>> {
        let enabled = self.config.enabled;
        Box::pin(async move {
            if !enabled {
                return Err(ThreatIntelError::NotConfigured {
                    provider: FeedProvider::GoogleSafeBrowsing,
                });
            }
            // Safe Browsing v4 Lookup API operates on-demand via threatMatches:find.
            let now = Utc::now();
            Ok(FeedUpdate {
                version: FeedVersion {
                    provider: FeedProvider::GoogleSafeBrowsing,
                    version: now.format("lookup-%Y%m%d%H%M%S").to_string(),
                    updated_at: now,
                    record_count: 0,
                },
                indicators: Vec::new(),
                checksum_sha256: None,
                fetched_at: now,
            })
        })
    }

    fn lookup_url<'a>(
        &'a self,
        url: &'a str,
    ) -> BoxFuture<'a, Result<IntelLookupResult, ThreatIntelError>> {
        let client = self.client.clone();
        let base_url = self.config.base_url.clone();
        let api_key = self.config.api_key.clone();
        let target_url = url.trim().to_string();

        Box::pin(async move {
            let Some(key) = api_key else {
                return Err(ThreatIntelError::NotConfigured {
                    provider: FeedProvider::GoogleSafeBrowsing,
                });
            };
            if target_url.is_empty() {
                return Err(ThreatIntelError::InvalidInput(
                    "URL must not be empty".to_string(),
                ));
            }
            let endpoint = format!("{base_url}/threatMatches:find?key={key}");
            let payload = build_safe_browsing_payload(&[target_url.as_str()]);
            let resp = client
                .post(endpoint)
                .json(&payload)
                .send()
                .await
                .map_err(|e| ThreatIntelError::HttpRequest {
                    provider: FeedProvider::GoogleSafeBrowsing,
                    message: e.to_string(),
                })?;

            let status = resp.status().as_u16();
            if !resp.status().is_success() {
                return Err(ThreatIntelError::UnexpectedStatus {
                    provider: FeedProvider::GoogleSafeBrowsing,
                    status,
                });
            }

            let body: Value = resp
                .json()
                .await
                .map_err(|e| ThreatIntelError::ResponseParse {
                    provider: FeedProvider::GoogleSafeBrowsing,
                    message: e.to_string(),
                })?;

            Ok(parse_safe_browsing_response(&body))
        })
    }
}

/// URLhaus threat intelligence adapter.
#[derive(Debug, Clone)]
pub struct UrlhausSource {
    config: SourceConfig,
    client: Client,
}

impl UrlhausSource {
    pub fn new(
        auth_key: Option<String>,
        client_config: IntelClientConfig,
    ) -> Result<Self, ThreatIntelError> {
        let config = SourceConfig::new(
            FeedProvider::Urlhaus,
            FeedProvider::Urlhaus.default_base_url(),
            auth_key,
            true,
            client_config.clone(),
        )?;
        let client = client_config.build_client()?;
        Ok(Self { config, client })
    }
}

impl IntelligenceSource for UrlhausSource {
    fn provider(&self) -> FeedProvider {
        FeedProvider::Urlhaus
    }

    fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    fn base_url(&self) -> &str {
        &self.config.base_url
    }

    fn fetch_updates<'a>(
        &'a self,
        _since_version: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FeedUpdate, ThreatIntelError>> {
        let client = self.client.clone();
        let base_url = self.config.base_url.clone();
        let auth_key = self.config.api_key.clone();

        Box::pin(async move {
            let endpoint = format!("{base_url}/urls/recent/limit/200/");
            let mut req = client.get(endpoint);
            if let Some(key) = auth_key {
                req = req.header("Auth-Key", key);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| ThreatIntelError::HttpRequest {
                    provider: FeedProvider::Urlhaus,
                    message: e.to_string(),
                })?;

            let status = resp.status().as_u16();
            if !resp.status().is_success() {
                return Err(ThreatIntelError::UnexpectedStatus {
                    provider: FeedProvider::Urlhaus,
                    status,
                });
            }

            let body: Value = resp
                .json()
                .await
                .map_err(|e| ThreatIntelError::ResponseParse {
                    provider: FeedProvider::Urlhaus,
                    message: e.to_string(),
                })?;

            let indicators = parse_urlhaus_recent_feed(&body);
            let now = Utc::now();
            Ok(FeedUpdate {
                version: FeedVersion {
                    provider: FeedProvider::Urlhaus,
                    version: now.format("urlhaus-%Y%m%d%H%M%S").to_string(),
                    updated_at: now,
                    record_count: indicators.len() as u64,
                },
                indicators,
                checksum_sha256: None,
                fetched_at: now,
            })
        })
    }

    fn lookup_url<'a>(
        &'a self,
        url: &'a str,
    ) -> BoxFuture<'a, Result<IntelLookupResult, ThreatIntelError>> {
        let client = self.client.clone();
        let base_url = self.config.base_url.clone();
        let auth_key = self.config.api_key.clone();
        let target_url = url.trim().to_string();

        Box::pin(async move {
            if target_url.is_empty() {
                return Err(ThreatIntelError::InvalidInput(
                    "URL must not be empty".to_string(),
                ));
            }
            let endpoint = format!("{base_url}/url/");
            let mut req = client.post(endpoint).form(&[("url", target_url.as_str())]);
            if let Some(key) = auth_key {
                req = req.header("Auth-Key", key);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| ThreatIntelError::HttpRequest {
                    provider: FeedProvider::Urlhaus,
                    message: e.to_string(),
                })?;

            let status = resp.status().as_u16();
            if !resp.status().is_success() {
                return Err(ThreatIntelError::UnexpectedStatus {
                    provider: FeedProvider::Urlhaus,
                    status,
                });
            }

            let body: Value = resp
                .json()
                .await
                .map_err(|e| ThreatIntelError::ResponseParse {
                    provider: FeedProvider::Urlhaus,
                    message: e.to_string(),
                })?;

            Ok(parse_urlhaus_url_response(&body))
        })
    }
}

/// PhishTank verified-phishing feed adapter.
#[derive(Debug, Clone)]
pub struct PhishTankSource {
    config: SourceConfig,
    client: Client,
}

impl PhishTankSource {
    pub fn new(
        api_key: Option<String>,
        client_config: IntelClientConfig,
    ) -> Result<Self, ThreatIntelError> {
        let config = SourceConfig::new(
            FeedProvider::PhishTank,
            FeedProvider::PhishTank.default_base_url(),
            api_key,
            true,
            client_config.clone(),
        )?;
        let client = client_config.build_client()?;
        Ok(Self { config, client })
    }
}

impl IntelligenceSource for PhishTankSource {
    fn provider(&self) -> FeedProvider {
        FeedProvider::PhishTank
    }

    fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    fn base_url(&self) -> &str {
        &self.config.base_url
    }

    fn fetch_updates<'a>(
        &'a self,
        _since_version: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FeedUpdate, ThreatIntelError>> {
        let client = self.client.clone();
        let base_url = self.config.base_url.clone();
        let api_key = self.config.api_key.clone();

        Box::pin(async move {
            let endpoint = match api_key {
                Some(key) => format!("{base_url}/{key}/online-valid.json"),
                None => format!("{base_url}/online-valid.json"),
            };
            let resp = client
                .get(endpoint)
                .send()
                .await
                .map_err(|e| ThreatIntelError::HttpRequest {
                    provider: FeedProvider::PhishTank,
                    message: e.to_string(),
                })?;

            let status = resp.status().as_u16();
            if !resp.status().is_success() {
                return Err(ThreatIntelError::UnexpectedStatus {
                    provider: FeedProvider::PhishTank,
                    status,
                });
            }

            let body: Value = resp
                .json()
                .await
                .map_err(|e| ThreatIntelError::ResponseParse {
                    provider: FeedProvider::PhishTank,
                    message: e.to_string(),
                })?;

            let indicators = parse_phishtank_feed(&body);
            let now = Utc::now();
            Ok(FeedUpdate {
                version: FeedVersion {
                    provider: FeedProvider::PhishTank,
                    version: now.format("phishtank-%Y%m%d%H%M%S").to_string(),
                    updated_at: now,
                    record_count: indicators.len() as u64,
                },
                indicators,
                checksum_sha256: None,
                fetched_at: now,
            })
        })
    }

    fn lookup_url<'a>(
        &'a self,
        _url: &'a str,
    ) -> BoxFuture<'a, Result<IntelLookupResult, ThreatIntelError>> {
        // PhishTank is synced into local PostgreSQL/Redis rather than queried
        // per-request to avoid leaking user browsing URLs unnecessarily.
        Box::pin(async move {
            Err(ThreatIntelError::NotConfigured {
                provider: FeedProvider::PhishTank,
            })
        })
    }
}

/// Optional VirusTotal v3 adapter. Automatically disabled when no API key is
/// supplied. Only supports read-only reputation lookups by hash or URL — never
/// uploads private APK files!
#[derive(Debug, Clone)]
pub struct VirusTotalSource {
    config: SourceConfig,
    client: Client,
}

impl VirusTotalSource {
    pub fn new(
        api_key: Option<String>,
        client_config: IntelClientConfig,
    ) -> Result<Self, ThreatIntelError> {
        let has_key = api_key.as_deref().is_some_and(|k| !k.trim().is_empty());
        let config = SourceConfig::new(
            FeedProvider::VirusTotal,
            FeedProvider::VirusTotal.default_base_url(),
            api_key,
            has_key,
            client_config.clone(),
        )?;
        let client = client_config.build_client()?;
        Ok(Self { config, client })
    }

    /// Queries VirusTotal v3 for an existing file report by SHA-256 hex digest.
    /// Does NOT upload the file if unknown.
    pub async fn lookup_file_hash(
        &self,
        sha256_hex: &str,
    ) -> Result<IntelLookupResult, ThreatIntelError> {
        let Some(key) = &self.config.api_key else {
            return Err(ThreatIntelError::NotConfigured {
                provider: FeedProvider::VirusTotal,
            });
        };
        let normalized = sha256_hex.trim().to_ascii_lowercase();
        if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ThreatIntelError::InvalidInput(
                "SHA-256 digest must be 64 hexadecimal characters".to_string(),
            ));
        }
        let endpoint = format!("{}/files/{normalized}", self.config.base_url);
        let resp = self
            .client
            .get(endpoint)
            .header("x-apikey", key)
            .send()
            .await
            .map_err(|e| ThreatIntelError::HttpRequest {
                provider: FeedProvider::VirusTotal,
                message: e.to_string(),
            })?;

        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(IntelLookupResult {
                provider: FeedProvider::VirusTotal,
                malicious: false,
                threat_label: None,
                confidence: 0,
                detection_count: 0,
                checked_at: Utc::now(),
            });
        }
        if !resp.status().is_success() {
            return Err(ThreatIntelError::UnexpectedStatus {
                provider: FeedProvider::VirusTotal,
                status,
            });
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| ThreatIntelError::ResponseParse {
                provider: FeedProvider::VirusTotal,
                message: e.to_string(),
            })?;

        Ok(parse_virustotal_response(&body))
    }
}

impl IntelligenceSource for VirusTotalSource {
    fn provider(&self) -> FeedProvider {
        FeedProvider::VirusTotal
    }

    fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    fn base_url(&self) -> &str {
        &self.config.base_url
    }

    fn fetch_updates<'a>(
        &'a self,
        _since_version: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FeedUpdate, ThreatIntelError>> {
        let enabled = self.config.enabled;
        Box::pin(async move {
            if !enabled {
                return Err(ThreatIntelError::NotConfigured {
                    provider: FeedProvider::VirusTotal,
                });
            }
            let now = Utc::now();
            Ok(FeedUpdate {
                version: FeedVersion {
                    provider: FeedProvider::VirusTotal,
                    version: now.format("vt-lookup-%Y%m%d%H%M%S").to_string(),
                    updated_at: now,
                    record_count: 0,
                },
                indicators: Vec::new(),
                checksum_sha256: None,
                fetched_at: now,
            })
        })
    }

    fn lookup_url<'a>(
        &'a self,
        url: &'a str,
    ) -> BoxFuture<'a, Result<IntelLookupResult, ThreatIntelError>> {
        let client = self.client.clone();
        let base_url = self.config.base_url.clone();
        let api_key = self.config.api_key.clone();
        let target_url = url.trim().to_string();

        Box::pin(async move {
            let Some(key) = api_key else {
                return Err(ThreatIntelError::NotConfigured {
                    provider: FeedProvider::VirusTotal,
                });
            };
            if target_url.is_empty() {
                return Err(ThreatIntelError::InvalidInput(
                    "URL must not be empty".to_string(),
                ));
            }
            let url_id = virustotal_url_id(&target_url);
            let endpoint = format!("{base_url}/urls/{url_id}");
            let resp = client
                .get(endpoint)
                .header("x-apikey", key)
                .send()
                .await
                .map_err(|e| ThreatIntelError::HttpRequest {
                    provider: FeedProvider::VirusTotal,
                    message: e.to_string(),
                })?;

            let status = resp.status().as_u16();
            if status == 404 {
                return Ok(IntelLookupResult {
                    provider: FeedProvider::VirusTotal,
                    malicious: false,
                    threat_label: None,
                    confidence: 0,
                    detection_count: 0,
                    checked_at: Utc::now(),
                });
            }
            if !resp.status().is_success() {
                return Err(ThreatIntelError::UnexpectedStatus {
                    provider: FeedProvider::VirusTotal,
                    status,
                });
            }

            let body: Value = resp
                .json()
                .await
                .map_err(|e| ThreatIntelError::ResponseParse {
                    provider: FeedProvider::VirusTotal,
                    message: e.to_string(),
                })?;

            Ok(parse_virustotal_response(&body))
        })
    }
}

/// Snapshot describing provider registration state without leaking secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderStatus {
    pub provider: FeedProvider,
    pub enabled: bool,
    pub base_url: String,
}

/// Registry owning configured threat intelligence providers.
#[derive(Clone, Default)]
pub struct IntelligenceRegistry {
    sources: Vec<Arc<dyn IntelligenceSource>>,
}

impl fmt::Debug for IntelligenceRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let providers: Vec<ProviderStatus> = self.statuses();
        f.debug_struct("IntelligenceRegistry")
            .field("providers", &providers)
            .finish()
    }
}

impl IntelligenceRegistry {
    pub fn new(sources: Vec<Arc<dyn IntelligenceSource>>) -> Self {
        Self { sources }
    }

    pub fn sources(&self) -> &[Arc<dyn IntelligenceSource>] {
        &self.sources
    }

    pub fn statuses(&self) -> Vec<ProviderStatus> {
        self.sources
            .iter()
            .map(|src| ProviderStatus {
                provider: src.provider(),
                enabled: src.is_enabled(),
                base_url: src.base_url().to_string(),
            })
            .collect()
    }

    pub fn enabled_providers(&self) -> Vec<FeedProvider> {
        self.sources
            .iter()
            .filter(|src| src.is_enabled())
            .map(|src| src.provider())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_config_rejects_http_and_redacts_api_key() {
        let err = SourceConfig::new(
            FeedProvider::Urlhaus,
            "http://insecure.example.com",
            None,
            true,
            IntelClientConfig::default(),
        );
        assert!(matches!(err, Err(ThreatIntelError::InsecureBaseUrl { .. })));

        let cfg = SourceConfig::new(
            FeedProvider::VirusTotal,
            FeedProvider::VirusTotal.default_base_url(),
            Some("super-secret-api-key".to_string()),
            true,
            IntelClientConfig::default(),
        )
        .unwrap_or_else(|e| panic!("expected valid config: {e}"));

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-api-key"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn client_config_rejects_zero_timeout() {
        let cfg = IntelClientConfig {
            timeout: Duration::ZERO,
            connect_timeout: Duration::from_secs(5),
            user_agent: "test".to_string(),
        };
        assert!(matches!(
            cfg.build_client(),
            Err(ThreatIntelError::InvalidTimeout)
        ));
    }

    #[test]
    fn safe_browsing_payload_and_response_parser() {
        let payload = build_safe_browsing_payload(&["https://phish.example/login"]);
        let entries = payload["threatInfo"]["threatEntries"].as_array();
        assert_eq!(entries.map(|a| a.len()), Some(1));

        let hit = json!({
            "matches": [
                { "threatType": "SOCIAL_ENGINEERING" }
            ]
        });
        let parsed = parse_safe_browsing_response(&hit);
        assert!(parsed.malicious);
        assert_eq!(parsed.threat_label.as_deref(), Some("SOCIAL_ENGINEERING"));
        assert_eq!(parsed.detection_count, 1);

        let clean = parse_safe_browsing_response(&json!({}));
        assert!(!clean.malicious);
        assert_eq!(clean.confidence, 0);
    }

    #[test]
    fn urlhaus_and_phishtank_parsers_work_honestly() {
        let uh_hit = json!({ "query_status": "ok", "threat": "malware_download" });
        assert!(parse_urlhaus_url_response(&uh_hit).malicious);

        let uh_miss = json!({ "query_status": "no_results" });
        assert!(!parse_urlhaus_url_response(&uh_miss).malicious);

        let recent = json!({
            "urls": [
                { "url": "https://bad.example/a.apk", "threat": "malware_download" },
                { "url": "   ", "threat": "ignored" }
            ]
        });
        let recs = parse_urlhaus_recent_feed(&recent);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].value, "https://bad.example/a.apk");

        let pt = json!([
            { "url": "https://phish.example/1", "verified": "yes" },
            { "url": "https://unverified.example/2", "verified": "no" }
        ]);
        let pt_recs = parse_phishtank_feed(&pt);
        assert_eq!(pt_recs.len(), 1);
        assert_eq!(pt_recs[0].value, "https://phish.example/1");
    }

    #[test]
    fn virustotal_url_id_and_parser() {
        let id = virustotal_url_id("https://safe.example/");
        assert!(!id.contains('='));
        assert!(!id.contains('+'));
        assert!(!id.contains('/'));

        let body = json!({
            "data": {
                "attributes": {
                    "last_analysis_stats": { "malicious": 4, "suspicious": 1 }
                }
            }
        });
        let res = parse_virustotal_response(&body);
        assert!(res.malicious);
        assert_eq!(res.detection_count, 5);
        assert_eq!(res.confidence, 80);

        let single = json!({
            "data": {
                "attributes": {
                    "last_analysis_stats": { "malicious": 1, "suspicious": 0 }
                }
            }
        });
        assert!(!parse_virustotal_response(&single).malicious);
    }

    #[tokio::test]
    async fn unconfigured_providers_return_not_configured() {
        let client_cfg = IntelClientConfig::default();
        let sb = SafeBrowsingSource::new(None, client_cfg.clone())
            .unwrap_or_else(|e| panic!("sb init failed: {e}"));
        let vt = VirusTotalSource::new(Some("   ".to_string()), client_cfg.clone())
            .unwrap_or_else(|e| panic!("vt init failed: {e}"));
        let uh = UrlhausSource::new(None, client_cfg.clone())
            .unwrap_or_else(|e| panic!("uh init failed: {e}"));
        let pt = PhishTankSource::new(None, client_cfg)
            .unwrap_or_else(|e| panic!("pt init failed: {e}"));

        assert!(matches!(
            sb.lookup_url("https://test.example").await,
            Err(ThreatIntelError::NotConfigured { .. })
        ));
        assert!(matches!(
            vt.lookup_file_hash(&"a".repeat(64)).await,
            Err(ThreatIntelError::NotConfigured { .. })
        ));
        assert!(!sb.is_enabled());
        assert!(!vt.is_enabled());
        assert!(uh.is_enabled());
        assert!(pt.is_enabled());

        let registry = IntelligenceRegistry::new(vec![
            Arc::new(sb),
            Arc::new(uh),
            Arc::new(pt),
            Arc::new(vt),
        ]);
        assert_eq!(
            registry.enabled_providers(),
            vec![FeedProvider::Urlhaus, FeedProvider::PhishTank]
        );
    }
}
