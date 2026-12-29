//! Environment-based configuration loader for `threatshield-api`.
//!
//! Security rules:
//! - Zero hardcoded secrets or default signing keys.
//! - In `production`, `JWT_SECRET` (>= 32 bytes), `DATABASE_URL`, and `REDIS_URL`
//!   are strictly required.
//! - `Debug` output redacts all sensitive credentials.

use std::env;
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use thiserror::Error;
use threatshield_auth::{JwtConfig, MIN_JWT_SECRET_LEN};
use threatshield_database::{DatabaseConfig, RedisConfig};

/// Deployment environment classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEnv {
    Development,
    Staging,
    Production,
}

impl AppEnv {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Staging => "staging",
            Self::Production => "production",
        }
    }

    pub fn is_production(&self) -> bool {
        matches!(self, Self::Production)
    }
}

impl FromStr for AppEnv {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "development" | "dev" | "local" => Ok(Self::Development),
            "staging" | "stage" => Ok(Self::Staging),
            "production" | "prod" => Ok(Self::Production),
            other => Err(ConfigError::InvalidValue {
                key: "APP_ENV",
                reason: format!(
                    "unsupported value '{other}' (expected development, staging, or production)"
                ),
            }),
        }
    }
}

/// Optional API keys for external threat intelligence feeds.
#[derive(Clone, Default)]
pub struct ThreatIntelKeys {
    pub safe_browsing_api_key: Option<String>,
    pub urlhaus_auth_key: Option<String>,
    pub phishtank_api_key: Option<String>,
    pub virustotal_api_key: Option<String>,
    pub timeout_secs: u64,
}

impl fmt::Debug for ThreatIntelKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThreatIntelKeys")
            .field(
                "safe_browsing_api_key",
                &self.safe_browsing_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "urlhaus_auth_key",
                &self.urlhaus_auth_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "phishtank_api_key",
                &self.phishtank_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "virustotal_api_key",
                &self.virustotal_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

/// Optional S3-compatible object storage settings for quarantined APK samples.
#[derive(Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field(
                "access_key_id",
                &self.access_key_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Strongly typed API gateway configuration.
#[derive(Clone)]
pub struct AppConfig {
    pub env: AppEnv,
    pub bind_addr: SocketAddr,
    pub http_max_body_bytes: usize,
    pub max_upload_bytes: usize,
    pub http_request_timeout_secs: u64,
    pub rate_limit_per_minute: u64,
    pub cors_allowed_origins: Vec<String>,
    pub enable_metrics: bool,
    pub worker_queue_key: String,
    pub jwt: Option<JwtConfig>,
    pub database: Option<DatabaseConfig>,
    pub redis: Option<RedisConfig>,
    pub s3: Option<S3Config>,
    pub threat_intel: ThreatIntelKeys,
}

impl fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppConfig")
            .field("env", &self.env)
            .field("bind_addr", &self.bind_addr)
            .field("http_max_body_bytes", &self.http_max_body_bytes)
            .field("max_upload_bytes", &self.max_upload_bytes)
            .field("http_request_timeout_secs", &self.http_request_timeout_secs)
            .field("rate_limit_per_minute", &self.rate_limit_per_minute)
            .field("cors_allowed_origins", &self.cors_allowed_origins)
            .field("enable_metrics", &self.enable_metrics)
            .field("worker_queue_key", &self.worker_queue_key)
            .field("jwt", &self.jwt)
            .field(
                "database",
                &self
                    .database
                    .as_ref()
                    .map(|db| format!("configured(max_connections={})", db.max_connections)),
            )
            .field("redis", &self.redis.as_ref().map(|_| "configured"))
            .field("s3", &self.s3)
            .field("threat_intel", &self.threat_intel)
            .finish()
    }
}

/// Errors produced while loading or validating [`AppConfig`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    MissingRequired(&'static str),
    #[error("invalid value for environment variable {key}: {reason}")]
    InvalidValue { key: &'static str, reason: String },
}

impl AppConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|key| env::var(key).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let env_name = non_empty(&lookup, "APP_ENV").unwrap_or_else(|| "development".to_string());
        let app_env = AppEnv::from_str(&env_name)?;

        let host = non_empty(&lookup, "APP_HOST").unwrap_or_else(|| "0.0.0.0".to_string());
        let port = parse_optional::<u16, _>(&lookup, "APP_PORT")?.unwrap_or(8080);
        if port == 0 {
            return Err(ConfigError::InvalidValue {
                key: "APP_PORT",
                reason: "port must be between 1 and 65535".to_string(),
            });
        }
        let bind_addr = format!("{host}:{port}")
            .parse::<SocketAddr>()
            .map_err(|err| ConfigError::InvalidValue {
                key: "APP_HOST",
                reason: format!("invalid socket address '{host}:{port}': {err}"),
            })?;

        let http_max_body_bytes =
            parse_optional::<usize, _>(&lookup, "HTTP_MAX_BODY_BYTES")?.unwrap_or(25 * 1024 * 1024);
        if http_max_body_bytes == 0 {
            return Err(ConfigError::InvalidValue {
                key: "HTTP_MAX_BODY_BYTES",
                reason: "must be greater than zero".to_string(),
            });
        }

        let max_upload_bytes =
            parse_optional::<usize, _>(&lookup, "API_MAX_UPLOAD_BYTES")?.unwrap_or(50 * 1024 * 1024);
        if max_upload_bytes == 0 {
            return Err(ConfigError::InvalidValue {
                key: "API_MAX_UPLOAD_BYTES",
                reason: "must be greater than zero".to_string(),
            });
        }

        let http_request_timeout_secs =
            parse_optional::<u64, _>(&lookup, "HTTP_REQUEST_TIMEOUT_SECS")?.unwrap_or(30);
        if http_request_timeout_secs == 0 {
            return Err(ConfigError::InvalidValue {
                key: "HTTP_REQUEST_TIMEOUT_SECS",
                reason: "must be greater than zero".to_string(),
            });
        }

        let rate_limit_per_minute =
            parse_optional::<u64, _>(&lookup, "RATE_LIMIT_PER_MINUTE")?.unwrap_or(120);
        if rate_limit_per_minute == 0 {
            return Err(ConfigError::InvalidValue {
                key: "RATE_LIMIT_PER_MINUTE",
                reason: "must be greater than zero".to_string(),
            });
        }

        let cors_raw = non_empty(&lookup, "ALLOWED_ORIGINS")
            .or_else(|| non_empty(&lookup, "CORS_ALLOWED_ORIGINS"));
        let cors_allowed_origins = cors_raw
            .map(|raw| {
                raw.split(',')
                    .map(|origin| origin.trim().to_string())
                    .filter(|origin| !origin.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        if app_env.is_production() && cors_allowed_origins.iter().any(|o| o == "*") {
            return Err(ConfigError::InvalidValue {
                key: "ALLOWED_ORIGINS",
                reason: "wildcard '*' is forbidden in production".to_string(),
            });
        }

        let enable_metrics = non_empty(&lookup, "ENABLE_METRICS")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
            .unwrap_or(true);

        let worker_queue_key = non_empty(&lookup, "WORKER_QUEUE_KEY")
            .unwrap_or_else(|| "threatshield:queue:malware_scans".to_string());

        let jwt = load_jwt_config(app_env, &lookup)?;
        let database = load_database_config(app_env, &lookup)?;
        let redis = load_redis_config(app_env, &lookup)?;
        let s3 = load_s3_config(&lookup);

        let intel_timeout_secs =
            parse_optional::<u64, _>(&lookup, "THREAT_INTEL_TIMEOUT_SECS")?.unwrap_or(15);
        if intel_timeout_secs == 0 {
            return Err(ConfigError::InvalidValue {
                key: "THREAT_INTEL_TIMEOUT_SECS",
                reason: "must be greater than zero".to_string(),
            });
        }

        let safe_browsing_api_key = non_empty(&lookup, "GOOGLE_SAFE_BROWSING_API_KEY")
            .or_else(|| non_empty(&lookup, "SAFE_BROWSING_API_KEY"));

        let threat_intel = ThreatIntelKeys {
            safe_browsing_api_key,
            urlhaus_auth_key: non_empty(&lookup, "URLHAUS_AUTH_KEY"),
            phishtank_api_key: non_empty(&lookup, "PHISHTANK_API_KEY"),
            virustotal_api_key: non_empty(&lookup, "VIRUSTOTAL_API_KEY"),
            timeout_secs: intel_timeout_secs,
        };

        Ok(Self {
            env: app_env,
            bind_addr,
            http_max_body_bytes,
            max_upload_bytes,
            http_request_timeout_secs,
            rate_limit_per_minute,
            cors_allowed_origins,
            enable_metrics,
            worker_queue_key,
            jwt,
            database,
            redis,
            s3,
            threat_intel,
        })
    }
}

fn load_jwt_config<F>(app_env: AppEnv, lookup: &F) -> Result<Option<JwtConfig>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let secret = non_empty(lookup, "JWT_SECRET");
    match secret {
        None => {
            if app_env.is_production() {
                Err(ConfigError::MissingRequired("JWT_SECRET"))
            } else {
                Ok(None)
            }
        }
        Some(secret) => {
            if secret.len() < MIN_JWT_SECRET_LEN {
                return Err(ConfigError::InvalidValue {
                    key: "JWT_SECRET",
                    reason: format!("must be at least {MIN_JWT_SECRET_LEN} bytes"),
                });
            }
            let issuer =
                non_empty(lookup, "JWT_ISSUER").unwrap_or_else(|| "threatshield-api".to_string());
            let audience = non_empty(lookup, "JWT_AUDIENCE")
                .unwrap_or_else(|| "threatshield-mobile".to_string());
            let access_ttl_secs =
                parse_optional::<i64, _>(lookup, "JWT_ACCESS_TTL_SECS")?.unwrap_or(900);
            let refresh_ttl_secs =
                parse_optional::<i64, _>(lookup, "JWT_REFRESH_TTL_SECS")?.unwrap_or(604_800);

            let cfg = JwtConfig {
                secret,
                issuer,
                audience,
                access_ttl_secs,
                refresh_ttl_secs,
            };
            cfg.validate().map_err(|err| ConfigError::InvalidValue {
                key: "JWT_SECRET",
                reason: err.to_string(),
            })?;
            Ok(Some(cfg))
        }
    }
}

fn load_database_config<F>(
    app_env: AppEnv,
    lookup: &F,
) -> Result<Option<DatabaseConfig>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match non_empty(lookup, "DATABASE_URL") {
        None => {
            if app_env.is_production() {
                Err(ConfigError::MissingRequired("DATABASE_URL"))
            } else {
                Ok(None)
            }
        }
        Some(url) => {
            let max_connections =
                parse_optional::<u32, _>(lookup, "DATABASE_MAX_CONNECTIONS")?.unwrap_or(20);
            if max_connections == 0 {
                return Err(ConfigError::InvalidValue {
                    key: "DATABASE_MAX_CONNECTIONS",
                    reason: "must be greater than zero".to_string(),
                });
            }
            Ok(Some(DatabaseConfig {
                url,
                max_connections,
            }))
        }
    }
}

fn load_redis_config<F>(app_env: AppEnv, lookup: &F) -> Result<Option<RedisConfig>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match non_empty(lookup, "REDIS_URL") {
        None => {
            if app_env.is_production() {
                Err(ConfigError::MissingRequired("REDIS_URL"))
            } else {
                Ok(None)
            }
        }
        Some(url) => Ok(Some(RedisConfig { url })),
    }
}

fn load_s3_config<F>(lookup: &F) -> Option<S3Config>
where
    F: Fn(&str) -> Option<String>,
{
    let endpoint = non_empty(lookup, "S3_ENDPOINT")?;
    let bucket =
        non_empty(lookup, "S3_BUCKET").unwrap_or_else(|| "threatshield-quarantine".to_string());
    let region = non_empty(lookup, "S3_REGION").unwrap_or_else(|| "us-east-1".to_string());
    Some(S3Config {
        endpoint,
        bucket,
        region,
        access_key_id: non_empty(lookup, "S3_ACCESS_KEY_ID"),
        secret_access_key: non_empty(lookup, "S3_SECRET_ACCESS_KEY"),
    })
}

fn non_empty<F>(lookup: &F, key: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(key)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn parse_optional<T, F>(lookup: &F, key: &'static str) -> Result<Option<T>, ConfigError>
where
    T: FromStr,
    T::Err: fmt::Display,
    F: Fn(&str) -> Option<String>,
{
    match non_empty(lookup, key) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<T>()
            .map(Some)
            .map_err(|err| ConfigError::InvalidValue {
                key,
                reason: err.to_string(),
            }),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn map_lookup(entries: &[(&str, &str)]) -> HashMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn development_allows_optional_services_unset() {
        let env = map_lookup(&[("APP_ENV", "development"), ("APP_PORT", "8080")]);
        let cfg = AppConfig::from_lookup(|k| env.get(k).cloned())
            .unwrap_or_else(|e| panic!("expected valid dev config: {e}"));
        assert_eq!(cfg.env, AppEnv::Development);
        assert!(cfg.jwt.is_none());
        assert!(cfg.database.is_none());
        assert!(cfg.redis.is_none());
        assert!(cfg.s3.is_none());
        assert_eq!(cfg.rate_limit_per_minute, 120);
        assert!(cfg.enable_metrics);
    }

    #[test]
    fn production_requires_jwt_secret_and_datastores() {
        let missing_jwt = map_lookup(&[
            ("APP_ENV", "production"),
            ("DATABASE_URL", "postgres://user:pass@db:5432/threatshield"),
            ("REDIS_URL", "redis://redis:6379/0"),
        ]);
        assert_eq!(
            AppConfig::from_lookup(|k| missing_jwt.get(k).cloned()).unwrap_err(),
            ConfigError::MissingRequired("JWT_SECRET")
        );

        let short_jwt = map_lookup(&[
            ("APP_ENV", "production"),
            ("JWT_SECRET", "too-short"),
            ("DATABASE_URL", "postgres://user:pass@db:5432/threatshield"),
            ("REDIS_URL", "redis://redis:6379/0"),
        ]);
        assert!(matches!(
            AppConfig::from_lookup(|k| short_jwt.get(k).cloned()),
            Err(ConfigError::InvalidValue {
                key: "JWT_SECRET",
                ..
            })
        ));
    }

    #[test]
    fn production_rejects_wildcard_cors_and_redacts_debug() {
        let wildcard = map_lookup(&[
            ("APP_ENV", "production"),
            ("JWT_SECRET", "test_only_prod_secret_at_least_32_bytes_long!"),
            ("DATABASE_URL", "postgres://user:pass@db:5432/threatshield"),
            ("REDIS_URL", "redis://redis:6379/0"),
            ("ALLOWED_ORIGINS", "*"),
        ]);
        assert!(matches!(
            AppConfig::from_lookup(|k| wildcard.get(k).cloned()),
            Err(ConfigError::InvalidValue {
                key: "ALLOWED_ORIGINS",
                ..
            })
        ));

        let valid = map_lookup(&[
            ("APP_ENV", "production"),
            ("JWT_SECRET", "test_only_prod_secret_at_least_32_bytes_long!"),
            ("DATABASE_URL", "postgres://user:supersecretpass@db:5432/threatshield"),
            ("REDIS_URL", "redis://:redissecret@redis:6379/0"),
            ("S3_ENDPOINT", "https://s3.internal.example"),
            ("S3_ACCESS_KEY_ID", "s3_key_secret"),
            ("S3_SECRET_ACCESS_KEY", "s3_secret_value"),
            ("VIRUSTOTAL_API_KEY", "vt_secret_key"),
            ("ALLOWED_ORIGINS", "https://app.threatshield.example"),
        ]);
        let cfg = AppConfig::from_lookup(|k| valid.get(k).cloned())
            .unwrap_or_else(|e| panic!("expected valid prod config: {e}"));
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("test_only_prod_secret"));
        assert!(!dbg.contains("supersecretpass"));
        assert!(!dbg.contains("redissecret"));
        assert!(!dbg.contains("s3_key_secret"));
        assert!(!dbg.contains("s3_secret_value"));
        assert!(!dbg.contains("vt_secret_key"));
    }
}
