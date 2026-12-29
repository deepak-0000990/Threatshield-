//! Quarantine object store abstraction for submitted APK samples.
//!
//! Security rules:
//! - Objects are keyed strictly by lowercase SHA-256 hex digest (zero path traversal).
//! - Bytes are stored inertly as `application/octet-stream` and never executed.
//! - Size limits are enforced before upload.

use std::time::Duration;

use reqwest::Client;
use thiserror::Error;

use crate::config::S3Config;

#[derive(Debug, Error)]
pub enum ObjectStoreError {
    #[error("invalid storage key: must be a 64-character lowercase hex SHA-256 digest")]
    InvalidKey,
    #[error("object size {actual} exceeds configured limit {max}")]
    TooLarge { actual: usize, max: usize },
    #[error("object store HTTP error: {0}")]
    Http(String),
    #[error("object store returned unexpected status {0}")]
    UnexpectedStatus(u16),
}

/// S3-compatible HTTP object store client (e.g., MinIO or private S3 gateway).
///
/// Note: For production AWS S3 requiring SigV4 signing, place a SigV4-capable
/// private proxy in front of the bucket or add dedicated SigV4 signing in a
/// follow-up release.
#[derive(Debug, Clone)]
pub struct ObjectStore {
    client: Client,
    endpoint: String,
    bucket: String,
    max_bytes: usize,
}

impl ObjectStore {
    pub fn from_s3_config(cfg: &S3Config, max_bytes: usize) -> Result<Self, anyhow::Error> {
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(5))
            .user_agent("threatshield-api/0.1")
            .build()?;

        Ok(Self {
            client,
            endpoint: cfg.endpoint.trim_end_matches('/').to_string(),
            bucket: cfg.bucket.clone(),
            max_bytes,
        })
    }

    /// Uploads inert APK bytes keyed under `quarantine/<sha256_hex>`.
    pub async fn put_quarantine_sample(
        &self,
        sha256_hex: &str,
        bytes: Vec<u8>,
    ) -> Result<String, ObjectStoreError> {
        if sha256_hex.len() != 64 || !sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ObjectStoreError::InvalidKey);
        }
        if bytes.len() > self.max_bytes {
            return Err(ObjectStoreError::TooLarge {
                actual: bytes.len(),
                max: self.max_bytes,
            });
        }
        let normalized = sha256_hex.to_ascii_lowercase();
        let key = format!("quarantine/{normalized}");
        let url = format!("{}/{}/{}", self.endpoint, self.bucket, key);

        let resp = self
            .client
            .put(url)
            .header("content-type", "application/octet-stream")
            .body(bytes)
            .send()
            .await
            .map_err(|e| ObjectStoreError::Http(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(ObjectStoreError::UnexpectedStatus(resp.status().as_u16()));
        }

        Ok(key)
    }
}
