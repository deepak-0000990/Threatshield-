//! Bounded, read-only object storage reader for the isolated analysis worker.
//!
//! Security boundary:
//! - Reads APK bytes strictly into memory with hard byte limits (never executes
//!   or extracts archives to disk).
//! - Validates storage keys against path traversal (`..`, absolute paths, backslashes).
//! - Redacts credentials from `Debug` output.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;

/// Errors raised while fetching untrusted artifacts for static inspection.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Neither S3-compatible HTTP storage nor a local dev directory is configured.
    #[error("object storage is not configured")]
    NotConfigured,

    /// Storage key failed path-traversal validation.
    #[error("invalid storage key: {0}")]
    InvalidKey(String),

    /// Artifact exceeded configured maximum byte limit.
    #[error("artifact exceeded max size of {max_bytes} bytes")]
    TooLarge { max_bytes: usize },

    /// Artifact was not found in storage.
    #[error("artifact not found for key '{0}'")]
    NotFound(String),

    /// Upstream S3-compatible HTTP error.
    #[error("object storage HTTP error: {0}")]
    Http(String),

    /// Local filesystem read error (dev/test backend only).
    #[error("local storage I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Configuration for reading APK artifacts from S3-compatible HTTP storage or
/// an isolated local dev directory.
#[derive(Clone)]
pub struct ObjectStorageConfig {
    /// Base URL for S3-compatible HTTP endpoint (e.g. `http://minio:9000`).
    pub endpoint: Option<String>,
    /// Target bucket name holding quarantined APK uploads.
    pub bucket: Option<String>,
    /// Optional bearer token / access key (redacted in logs).
    pub bearer_token: Option<String>,
    /// Optional isolated local directory backend for development/testing.
    pub local_dir: Option<PathBuf>,
    /// HTTP request timeout in seconds.
    pub timeout_secs: u64,
    /// Hard maximum bytes read into memory per artifact.
    pub max_bytes: usize,
}

impl fmt::Debug for ObjectStorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectStorageConfig")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field(
                "bearer_token",
                &self.bearer_token.as_deref().map(|_| "[REDACTED]"),
            )
            .field("local_dir", &self.local_dir)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_bytes", &self.max_bytes)
            .finish()
    }
}

/// Strictly validates a storage object key to prevent path traversal or SSRF tricks.
pub fn validate_storage_key(raw: &str) -> Result<String, StorageError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StorageError::InvalidKey("key must not be empty".to_string()));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(StorageError::InvalidKey(
            "absolute paths are forbidden".to_string(),
        ));
    }
    if trimmed.contains("..") || trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(StorageError::InvalidKey(
            "key contains forbidden traversal or control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Read-only artifact fetcher enforcing strict size caps and key validation.
#[derive(Clone)]
pub struct ObjectReader {
    config: ObjectStorageConfig,
    client: Option<reqwest::Client>,
}

impl ObjectReader {
    /// Builds a new [`ObjectReader`] from validated configuration.
    pub fn new(config: ObjectStorageConfig) -> Result<Self, StorageError> {
        let client = if config.endpoint.is_some() && config.bucket.is_some() {
            let built = reqwest::Client::builder()
                .timeout(Duration::from_secs(config.timeout_secs.max(1)))
                .connect_timeout(Duration::from_secs(10))
                .build()
                .map_err(|err| StorageError::Http(format!("failed to build HTTP client: {err}")))?;
            Some(built)
        } else {
            None
        };

        Ok(Self { config, client })
    }

    /// Returns true if either S3-compatible HTTP or local dev storage is configured.
    pub fn is_configured(&self) -> bool {
        self.client.is_some() || self.config.local_dir.is_some()
    }

    /// Reads an object's bytes strictly up to `config.max_bytes`.
    pub async fn get_bytes(&self, key: &str) -> Result<Vec<u8>, StorageError> {
        let safe_key = validate_storage_key(key)?;

        if let (Some(client), Some(endpoint), Some(bucket)) = (
            self.client.as_ref(),
            self.config.endpoint.as_deref(),
            self.config.bucket.as_deref(),
        ) {
            return self
                .fetch_http(client, endpoint, bucket, &safe_key)
                .await;
        }

        if let Some(dir) = self.config.local_dir.as_deref() {
            return self.fetch_local(dir, &safe_key).await;
        }

        Err(StorageError::NotConfigured)
    }

    async fn fetch_http(
        &self,
        client: &reqwest::Client,
        endpoint: &str,
        bucket: &str,
        safe_key: &str,
    ) -> Result<Vec<u8>, StorageError> {
        let url = format!(
            "{}/{}/{}",
            endpoint.trim_end_matches('/'),
            bucket.trim_matches('/'),
            safe_key
        );

        let mut req = client.get(&url);
        if let Some(token) = self.config.bearer_token.as_deref() {
            req = req.bearer_auth(token);
        }

        let mut response = req
            .send()
            .await
            .map_err(|err| StorageError::Http(format!("request failed: {err}")))?;

        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(StorageError::NotFound(safe_key.to_string()));
        }
        if !status.is_success() {
            return Err(StorageError::Http(format!(
                "unexpected HTTP status {status}"
            )));
        }

        if let Some(content_len) = response.content_length() {
            if content_len > self.config.max_bytes as u64 {
                return Err(StorageError::TooLarge {
                    max_bytes: self.config.max_bytes,
                });
            }
        }

        let mut buf = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| StorageError::Http(format!("stream read failed: {err}")))?
        {
            if buf.len().saturating_add(chunk.len()) > self.config.max_bytes {
                return Err(StorageError::TooLarge {
                    max_bytes: self.config.max_bytes,
                });
            }
            buf.extend_from_slice(&chunk);
        }

        Ok(buf)
    }

    async fn fetch_local(&self, base_dir: &Path, safe_key: &str) -> Result<Vec<u8>, StorageError> {
        let target = base_dir.join(safe_key);
        let meta = tokio::fs::metadata(&target).await.map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                StorageError::NotFound(safe_key.to_string())
            } else {
                StorageError::Io(err)
            }
        })?;

        if meta.len() > self.config.max_bytes as u64 {
            return Err(StorageError::TooLarge {
                max_bytes: self.config.max_bytes,
            });
        }

        let bytes = tokio::fs::read(&target).await?;
        if bytes.len() > self.config.max_bytes {
            return Err(StorageError::TooLarge {
                max_bytes: self.config.max_bytes,
            });
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_storage_keys_against_traversal() {
        assert_eq!(
            validate_storage_key("quarantine/2026/sample.apk").ok(),
            Some("quarantine/2026/sample.apk".to_string())
        );
        assert!(validate_storage_key("").is_err());
        assert!(validate_storage_key("/etc/passwd").is_err());
        assert!(validate_storage_key("../secret.apk").is_err());
        assert!(validate_storage_key("a\\b.apk").is_err());
        assert!(validate_storage_key("foo\0bar").is_err());
    }

    #[test]
    fn storage_config_debug_redacts_token() {
        let cfg = ObjectStorageConfig {
            endpoint: Some("http://minio:9000".to_string()),
            bucket: Some("quarantine".to_string()),
            bearer_token: Some("super-secret-token".to_string()),
            local_dir: None,
            timeout_secs: 30,
            max_bytes: 1024,
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("super-secret-token"));
        assert!(rendered.contains("[REDACTED]"));
    }
}
