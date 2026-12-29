//! Redis caching, malware scan queue, worker telemetry, and rate-limiting helpers.
//!
//! Shared key contract across `threatshield-api` and `threatshield-worker`:
//! - Phone cache:      `threatshield:cache:phone:<e164>`
//! - Domain cache:     `threatshield:cache:domain:<domain>`
//! - URL cache:        `threatshield:cache:url:<sha256>`
//! - Malware queue:    `threatshield:queue:malware_scans`
//! - Worker heartbeat: `threatshield:worker:heartbeat_ts` (TTL 60s)
//! - Worker jobs:      `threatshield:worker:active_jobs` (TTL 60s)
//! - Rate limit:       `threatshield:ratelimit:<key>:<bucket>`

use redis::aio::ConnectionManager;
use serde::{de::DeserializeOwned, Serialize};

use crate::DatabaseError;

/// Key prefix for cached phone reputation lookups.
pub const CACHE_PREFIX_PHONE: &str = "threatshield:cache:phone:";
/// Key prefix for cached domain reputation lookups.
pub const CACHE_PREFIX_DOMAIN: &str = "threatshield:cache:domain:";
/// Key prefix for cached URL reputation lookups.
pub const CACHE_PREFIX_URL: &str = "threatshield:cache:url:";
/// Redis list key used for malware analysis job coordination.
pub const QUEUE_KEY_MALWARE_SCANS: &str = "threatshield:queue:malware_scans";
/// Redis key storing the latest worker Unix heartbeat timestamp (seconds).
pub const WORKER_KEY_HEARTBEAT_TS: &str = "threatshield:worker:heartbeat_ts";
/// Redis key storing the number of currently active worker scan jobs.
pub const WORKER_KEY_ACTIVE_JOBS: &str = "threatshield:worker:active_jobs";
/// Key prefix for fixed-window rate limiting buckets.
pub const RATELIMIT_PREFIX: &str = "threatshield:ratelimit:";
/// Default TTL in seconds for worker telemetry keys.
pub const WORKER_TELEMETRY_TTL_SECS: u64 = 60;

/// Builds the Redis cache key for a normalized E.164 phone number.
pub fn phone_cache_key(e164_number: &str) -> String {
    format!("{CACHE_PREFIX_PHONE}{e164_number}")
}

/// Builds the Redis cache key for a lowercase domain.
pub fn domain_cache_key(domain: &str) -> String {
    format!("{CACHE_PREFIX_DOMAIN}{}", domain.trim().to_ascii_lowercase())
}

/// Builds the Redis cache key for a canonical URL SHA-256 hex digest.
pub fn url_cache_key(url_sha256: &str) -> String {
    format!("{CACHE_PREFIX_URL}{}", url_sha256.trim().to_ascii_lowercase())
}

/// Builds the Redis fixed-window rate-limit key.
pub fn rate_limit_key(client_key: &str, bucket: u64) -> String {
    format!("{RATELIMIT_PREFIX}{client_key}:{bucket}")
}

/// Reads and JSON-deserializes a cached value from Redis.
pub async fn get_json_cache<T: DeserializeOwned>(
    conn: &mut ConnectionManager,
    key: &str,
) -> Result<Option<T>, DatabaseError> {
    let raw: Option<String> = redis::cmd("GET").arg(key).query_async(conn).await?;
    match raw {
        Some(json) => match serde_json::from_str::<T>(&json) {
            Ok(parsed) => Ok(Some(parsed)),
            Err(err) => {
                tracing::warn!(key = key, error = %err, "Failed to deserialize cached JSON entry");
                Ok(None)
            }
        },
        None => Ok(None),
    }
}

/// Serializes and writes a value to Redis with an explicit TTL in seconds.
pub async fn set_json_cache<T: Serialize>(
    conn: &mut ConnectionManager,
    key: &str,
    value: &T,
    ttl_secs: u64,
) -> Result<(), DatabaseError> {
    let payload = serde_json::to_string(value)
        .map_err(|err| DatabaseError::InvalidConfig(format!("cache serialization failed: {err}")))?;
    let _: () = redis::cmd("SET")
        .arg(key)
        .arg(payload)
        .arg("EX")
        .arg(ttl_secs)
        .query_async(conn)
        .await?;
    Ok(())
}

/// Enqueues a scan job identifier onto `threatshield:queue:malware_scans`.
pub async fn enqueue_scan_job(
    conn: &mut ConnectionManager,
    payload: &str,
) -> Result<i64, DatabaseError> {
    let len: i64 = redis::cmd("RPUSH")
        .arg(QUEUE_KEY_MALWARE_SCANS)
        .arg(payload)
        .query_async(conn)
        .await?;
    Ok(len)
}

/// Blocks up to `timeout_secs` waiting to pop the next job from `threatshield:queue:malware_scans`.
pub async fn dequeue_scan_job(
    conn: &mut ConnectionManager,
    timeout_secs: u64,
) -> Result<Option<String>, DatabaseError> {
    let popped: Option<(String, String)> = redis::cmd("BLPOP")
        .arg(QUEUE_KEY_MALWARE_SCANS)
        .arg(timeout_secs)
        .query_async(conn)
        .await?;
    Ok(popped.map(|(_, value)| value))
}

/// Worker liveness and load snapshot stored in Redis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerTelemetry {
    /// Unix epoch timestamp (seconds) of the last worker heartbeat.
    pub heartbeat_ts: Option<i64>,
    /// Number of currently running scan jobs reported by the worker.
    pub active_jobs: Option<i64>,
}

/// Updates worker heartbeat timestamp and active job count in Redis with a 60s TTL.
pub async fn write_worker_heartbeat(
    conn: &mut ConnectionManager,
    heartbeat_unix_secs: i64,
    active_jobs: u64,
) -> Result<(), DatabaseError> {
    let _: () = redis::cmd("SET")
        .arg(WORKER_KEY_HEARTBEAT_TS)
        .arg(heartbeat_unix_secs.to_string())
        .arg("EX")
        .arg(WORKER_TELEMETRY_TTL_SECS)
        .query_async(conn)
        .await?;
    let _: () = redis::cmd("SET")
        .arg(WORKER_KEY_ACTIVE_JOBS)
        .arg(active_jobs.to_string())
        .arg("EX")
        .arg(WORKER_TELEMETRY_TTL_SECS)
        .query_async(conn)
        .await?;
    Ok(())
}

/// Reads worker heartbeat timestamp and active job count from Redis.
pub async fn read_worker_telemetry(
    conn: &mut ConnectionManager,
) -> Result<WorkerTelemetry, DatabaseError> {
    let hb_raw: Option<String> = redis::cmd("GET")
        .arg(WORKER_KEY_HEARTBEAT_TS)
        .query_async(conn)
        .await?;
    let active_raw: Option<String> = redis::cmd("GET")
        .arg(WORKER_KEY_ACTIVE_JOBS)
        .query_async(conn)
        .await?;

    let heartbeat_ts = hb_raw.and_then(|v| v.parse::<i64>().ok());
    let active_jobs = active_raw.and_then(|v| v.parse::<i64>().ok());

    Ok(WorkerTelemetry {
        heartbeat_ts,
        active_jobs,
    })
}

/// Result of a fixed-window rate-limit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    /// Whether the request is permitted within the configured limit.
    pub allowed: bool,
    /// Current request count in the active window.
    pub current_count: u64,
    /// Maximum requests allowed per window.
    pub limit: u64,
    /// Remaining requests in the active window.
    pub remaining: u64,
}

/// Increments a fixed-window rate-limit counter on `threatshield:ratelimit:<key>:<bucket>`.
pub async fn check_rate_limit(
    conn: &mut ConnectionManager,
    client_key: &str,
    bucket: u64,
    limit: u64,
    window_secs: u64,
) -> Result<RateLimitDecision, DatabaseError> {
    let key = rate_limit_key(client_key, bucket);
    let count: i64 = redis::cmd("INCR").arg(&key).query_async(conn).await?;

    if count == 1 {
        let _: i64 = redis::cmd("EXPIRE")
            .arg(&key)
            .arg(window_secs)
            .query_async(conn)
            .await?;
    }

    let current_count = count.max(0) as u64;
    let allowed = current_count <= limit;
    let remaining = limit.saturating_sub(current_count);

    Ok(RateLimitDecision {
        allowed,
        current_count,
        limit,
        remaining,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_redis_key_contract() {
        assert_eq!(
            phone_cache_key("+15550100123"),
            "threatshield:cache:phone:+15550100123"
        );
        assert_eq!(
            domain_cache_key("Example.COM"),
            "threatshield:cache:domain:example.com"
        );
        assert_eq!(
            url_cache_key("ABCDEF"),
            "threatshield:cache:url:abcdef"
        );
        assert_eq!(
            QUEUE_KEY_MALWARE_SCANS,
            "threatshield:queue:malware_scans"
        );
        assert_eq!(WORKER_KEY_HEARTBEAT_TS, "threatshield:worker:heartbeat_ts");
        assert_eq!(WORKER_KEY_ACTIVE_JOBS, "threatshield:worker:active_jobs");
        assert_eq!(
            rate_limit_key("ip:127.0.0.1", 42),
            "threatshield:ratelimit:ip:127.0.0.1:42"
        );
    }
}
