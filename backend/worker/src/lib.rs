//! Isolated malware & privacy analysis worker library for Threatshield.
//!
//! Security boundary:
//! - Runs as a standalone process separate from `threatshield-api`.
//! - Never opens a public HTTP port and never executes untrusted APK code.
//! - Enforces bounded concurrency, strict upload size caps, and job timeouts.

pub mod queue;
pub mod storage;

use std::env;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use threatshield_malware_engine::{
    DefaultMalwareAnalyzer, MalwareAnalysisInput, MalwareAnalysisResult, MalwareAnalyzer,
    DEFAULT_MAX_APK_BYTES,
};
use threatshield_privacy_engine::{
    AppPrivacySnapshot, DefaultPrivacyAnalyzer, PrivacyAnalysisResult, PrivacyAnalyzer,
};
use threatshield_risk_engine::RiskAssessment;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::storage::ObjectStorageConfig;

/// Default maximum number of concurrent analysis jobs per worker container.
pub const DEFAULT_MAX_CONCURRENT_JOBS: usize = 2;

/// Default per-job analysis timeout in seconds.
pub const DEFAULT_JOB_TIMEOUT_SECS: u64 = 120;

/// Default health heartbeat log interval in seconds.
pub const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 30;

/// Default Redis `BLPOP` poll timeout in seconds.
pub const DEFAULT_POLL_TIMEOUT_SECS: u64 = 5;

/// Errors raised during worker configuration or job execution.
#[derive(Debug, Error)]
pub enum WorkerError {
    /// Environment variable contained an invalid value.
    #[error("invalid worker configuration for {key}: {reason}")]
    InvalidConfig { key: String, reason: String },

    /// Job exceeded the configured wall-clock timeout.
    #[error("scan job {job_id} timed out after {timeout_secs}s")]
    JobTimeout { job_id: Uuid, timeout_secs: u64 },

    /// Worker is shutting down and cannot acquire a concurrency slot.
    #[error("worker semaphore closed during shutdown")]
    Shutdown,
}

/// Environment-driven configuration for the isolated analysis worker.
///
/// Contains NO hardcoded secrets; connection URLs and credentials are redacted
/// from `Debug` output.
#[derive(Clone)]
pub struct WorkerConfig {
    /// Unique identifier for this worker replica.
    pub worker_id: String,
    /// Optional PostgreSQL URL (redacted in logs).
    pub database_url: Option<String>,
    /// Optional Redis URL for queue coordination (redacted in logs).
    pub redis_url: Option<String>,
    /// Maximum APK artifact size accepted for static inspection.
    pub max_apk_bytes: usize,
    /// Maximum concurrent jobs processed by this worker.
    pub max_concurrent_jobs: usize,
    /// Per-job timeout budget in seconds.
    pub job_timeout_secs: u64,
    /// Heartbeat reporting interval in seconds.
    pub heartbeat_interval_secs: u64,
    /// Redis `BLPOP` poll timeout in seconds.
    pub poll_timeout_secs: u64,
    /// Optional S3-compatible object storage endpoint.
    pub s3_endpoint: Option<String>,
    /// Optional S3-compatible bucket name.
    pub s3_bucket: Option<String>,
    /// Optional S3 bearer token / secret (redacted in logs).
    pub s3_bearer_token: Option<String>,
    /// Optional isolated local directory for dev/test artifact reads.
    pub local_storage_dir: Option<PathBuf>,
}

impl fmt::Debug for WorkerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerConfig")
            .field("worker_id", &self.worker_id)
            .field(
                "database_url",
                &self.database_url.as_deref().map(|_| "[REDACTED]"),
            )
            .field(
                "redis_url",
                &self.redis_url.as_deref().map(|_| "[REDACTED]"),
            )
            .field("max_apk_bytes", &self.max_apk_bytes)
            .field("max_concurrent_jobs", &self.max_concurrent_jobs)
            .field("job_timeout_secs", &self.job_timeout_secs)
            .field("heartbeat_interval_secs", &self.heartbeat_interval_secs)
            .field("poll_timeout_secs", &self.poll_timeout_secs)
            .field("s3_endpoint", &self.s3_endpoint)
            .field("s3_bucket", &self.s3_bucket)
            .field(
                "s3_bearer_token",
                &self.s3_bearer_token.as_deref().map(|_| "[REDACTED]"),
            )
            .field("local_storage_dir", &self.local_storage_dir)
            .finish()
    }
}

fn parse_env_usize(key: &str, default: usize) -> Result<usize, WorkerError> {
    match env::var(key) {
        Ok(raw) if !raw.trim().is_empty() => {
            let parsed = raw
                .trim()
                .parse::<usize>()
                .map_err(|_| WorkerError::InvalidConfig {
                    key: key.to_string(),
                    reason: "expected positive integer".to_string(),
                })?;
            if parsed == 0 {
                return Err(WorkerError::InvalidConfig {
                    key: key.to_string(),
                    reason: "value must be greater than zero".to_string(),
                });
            }
            Ok(parsed)
        }
        _ => Ok(default),
    }
}

fn parse_env_u64(key: &str, default: u64) -> Result<u64, WorkerError> {
    match env::var(key) {
        Ok(raw) if !raw.trim().is_empty() => {
            let parsed = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| WorkerError::InvalidConfig {
                    key: key.to_string(),
                    reason: "expected positive integer".to_string(),
                })?;
            if parsed == 0 {
                return Err(WorkerError::InvalidConfig {
                    key: key.to_string(),
                    reason: "value must be greater than zero".to_string(),
                });
            }
            Ok(parsed)
        }
        _ => Ok(default),
    }
}

fn opt_env(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.trim().is_empty())
}

impl WorkerConfig {
    /// Loads worker settings strictly from environment variables.
    pub fn from_env() -> Result<Self, WorkerError> {
        let worker_id = opt_env("WORKER_ID").unwrap_or_else(|| format!("worker-{}", Uuid::new_v4()));

        let poll_timeout_secs = match opt_env("WORKER_POLL_INTERVAL_MS") {
            Some(ms_raw) => {
                let ms = ms_raw
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| WorkerError::InvalidConfig {
                        key: "WORKER_POLL_INTERVAL_MS".to_string(),
                        reason: "expected positive integer milliseconds".to_string(),
                    })?;
                (ms / 1000).max(1)
            }
            None => DEFAULT_POLL_TIMEOUT_SECS,
        };

        Ok(Self {
            worker_id,
            database_url: opt_env("DATABASE_URL"),
            redis_url: opt_env("REDIS_URL"),
            max_apk_bytes: parse_env_usize("WORKER_MAX_APK_BYTES", DEFAULT_MAX_APK_BYTES)?,
            max_concurrent_jobs: parse_env_usize(
                "WORKER_CONCURRENCY",
                DEFAULT_MAX_CONCURRENT_JOBS,
            )?,
            job_timeout_secs: parse_env_u64("WORKER_JOB_TIMEOUT_SECS", DEFAULT_JOB_TIMEOUT_SECS)?,
            heartbeat_interval_secs: parse_env_u64(
                "WORKER_HEARTBEAT_INTERVAL_SECS",
                DEFAULT_HEARTBEAT_INTERVAL_SECS,
            )?,
            poll_timeout_secs,
            s3_endpoint: opt_env("S3_ENDPOINT"),
            s3_bucket: opt_env("S3_BUCKET"),
            s3_bearer_token: opt_env("S3_BEARER_TOKEN"),
            local_storage_dir: opt_env("WORKER_LOCAL_STORAGE_DIR").map(PathBuf::from),
        })
    }

    /// Converts object storage settings into an [`ObjectStorageConfig`].
    pub fn object_storage_config(&self) -> ObjectStorageConfig {
        ObjectStorageConfig {
            endpoint: self.s3_endpoint.clone(),
            bucket: self.s3_bucket.clone(),
            bearer_token: self.s3_bearer_token.clone(),
            local_dir: self.local_storage_dir.clone(),
            timeout_secs: self.job_timeout_secs.min(60),
            max_bytes: self.max_apk_bytes,
        }
    }
}

/// Supported isolated job payloads processed by `threatshield-worker`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScanJobKind {
    /// Passive static APK analysis (manifest, permissions, YARA, SHA-256).
    ApkStaticAnalysis { input: MalwareAnalysisInput },
    /// Deep privacy and spyware-risk audit from observed metadata.
    PrivacyAudit { snapshot: AppPrivacySnapshot },
}

/// Job envelope queued via Redis/PostgreSQL for isolated worker execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanJob {
    /// Unique identifier matching `scan_history.id`.
    pub job_id: Uuid,
    /// Optional owning user identifier (never required to run static analysis).
    pub user_id: Option<Uuid>,
    /// Optional originating device identifier.
    pub device_id: Option<Uuid>,
    /// Enqueue timestamp in UTC.
    pub enqueued_at: DateTime<Utc>,
    /// Typed analysis workload.
    pub workload: ScanJobKind,
}

/// Terminal execution state recorded for a [`ScanJob`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanJobStatus {
    Completed,
    Failed,
    TimedOut,
}

/// Typed output payload produced by a completed scan job.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScanJobOutput {
    ApkStatic(MalwareAnalysisResult),
    PrivacyAudit(PrivacyAnalysisResult),
}

/// Result envelope emitted by the worker back to the database/queue.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanJobResult {
    /// Matching job identifier.
    pub job_id: Uuid,
    /// Worker replica identifier that processed the job.
    pub worker_id: String,
    /// Completion status.
    pub status: ScanJobStatus,
    /// Unified risk assessment summary when completed.
    pub assessment: Option<RiskAssessment>,
    /// Engine-specific structured result when completed.
    pub output: Option<ScanJobOutput>,
    /// Sanitized error message when failed/timed out.
    pub error_message: Option<String>,
    /// Completion timestamp in UTC.
    pub completed_at: DateTime<Utc>,
}

/// Internal health snapshot logged periodically by the worker (no HTTP port).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerHealthStatus {
    /// Worker replica identifier.
    pub worker_id: String,
    /// Whether the worker is accepting new jobs.
    pub ready: bool,
    /// Number of currently running scan jobs.
    pub active_jobs: u64,
    /// Total jobs completed since process start.
    pub jobs_completed: u64,
    /// Total jobs failed or timed out since process start.
    pub jobs_failed: u64,
    /// Timestamp of this health report.
    pub reported_at: DateTime<Utc>,
}

/// Thread-safe health counters shared across worker tasks.
#[derive(Debug)]
pub struct WorkerMetrics {
    ready: AtomicBool,
    active_jobs: AtomicU64,
    jobs_completed: AtomicU64,
    jobs_failed: AtomicU64,
}

impl Default for WorkerMetrics {
    fn default() -> Self {
        Self {
            ready: AtomicBool::new(true),
            active_jobs: AtomicU64::new(0),
            jobs_completed: AtomicU64::new(0),
            jobs_failed: AtomicU64::new(0),
        }
    }
}

impl WorkerMetrics {
    /// Marks the worker as draining/unready during graceful shutdown.
    pub fn mark_draining(&self) {
        self.ready.store(false, Ordering::SeqCst);
    }

    /// Increments the active job gauge.
    pub fn increment_active(&self) {
        self.active_jobs.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrements the active job gauge safely without underflowing.
    pub fn decrement_active(&self) {
        let _ = self
            .active_jobs
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
    }

    /// Returns the number of currently active jobs.
    pub fn active_jobs(&self) -> u64 {
        self.active_jobs.load(Ordering::Relaxed)
    }

    /// Records a completed job.
    pub fn record_completed(&self) {
        self.jobs_completed.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a failed or timed-out job.
    pub fn record_failed(&self) {
        self.jobs_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Produces a serializable health snapshot.
    pub fn snapshot(&self, worker_id: &str) -> WorkerHealthStatus {
        WorkerHealthStatus {
            worker_id: worker_id.to_string(),
            ready: self.ready.load(Ordering::SeqCst),
            active_jobs: self.active_jobs.load(Ordering::Relaxed),
            jobs_completed: self.jobs_completed.load(Ordering::Relaxed),
            jobs_failed: self.jobs_failed.load(Ordering::Relaxed),
            reported_at: Utc::now(),
        }
    }
}

/// Isolated job runner enforcing concurrency limits and strict timeouts.
#[derive(Clone)]
pub struct WorkerRuntime {
    config: Arc<WorkerConfig>,
    semaphore: Arc<Semaphore>,
    metrics: Arc<WorkerMetrics>,
    malware_analyzer: Arc<DefaultMalwareAnalyzer>,
    privacy_analyzer: Arc<DefaultPrivacyAnalyzer>,
}

impl WorkerRuntime {
    /// Initializes a new [`WorkerRuntime`] with bounded concurrency.
    pub fn new(config: WorkerConfig) -> Self {
        let max_concurrent = config.max_concurrent_jobs;
        Self {
            config: Arc::new(config),
            semaphore: Arc::new(Semaphore::new(max_concurrent)),
            metrics: Arc::new(WorkerMetrics::default()),
            malware_analyzer: Arc::new(DefaultMalwareAnalyzer::default()),
            privacy_analyzer: Arc::new(DefaultPrivacyAnalyzer::default()),
        }
    }

    /// Returns a reference to the active [`WorkerConfig`].
    pub fn config(&self) -> &WorkerConfig {
        &self.config
    }

    /// Returns a handle to the shared metrics counters.
    pub fn metrics(&self) -> Arc<WorkerMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Returns the current health status snapshot.
    pub fn health_status(&self) -> WorkerHealthStatus {
        self.metrics.snapshot(&self.config.worker_id)
    }

    /// Marks the worker as draining before shutting down.
    pub fn mark_draining(&self) {
        self.metrics.mark_draining();
    }

    /// Executes a single static analysis [`ScanJob`] under timeout and
    /// concurrency limits. Never executes untrusted APK code.
    pub async fn process_job(&self, job: ScanJob) -> Result<ScanJobResult, WorkerError> {
        let _permit = self
            .semaphore
            .acquire()
            .await
            .map_err(|_| WorkerError::Shutdown)?;

        self.metrics.increment_active();
        let job_id = job.job_id;
        let worker_id = self.config.worker_id.clone();
        let timeout_secs = self.config.job_timeout_secs;
        let malware_analyzer = Arc::clone(&self.malware_analyzer);
        let privacy_analyzer = Arc::clone(&self.privacy_analyzer);

        let work = tokio::task::spawn_blocking(move || match job.workload {
            ScanJobKind::ApkStaticAnalysis { input } => {
                let res = malware_analyzer.analyze(&input);
                let assessment = res.assessment.clone();
                (assessment, ScanJobOutput::ApkStatic(res))
            }
            ScanJobKind::PrivacyAudit { snapshot } => {
                let res = privacy_analyzer.analyze(&snapshot);
                let assessment = res.assessment.clone();
                (assessment, ScanJobOutput::PrivacyAudit(res))
            }
        });

        let outcome = tokio::time::timeout(Duration::from_secs(timeout_secs), work).await;
        self.metrics.decrement_active();

        match outcome {
            Ok(Ok((assessment, output))) => {
                self.metrics.record_completed();
                Ok(ScanJobResult {
                    job_id,
                    worker_id,
                    status: ScanJobStatus::Completed,
                    assessment: Some(assessment),
                    output: Some(output),
                    error_message: None,
                    completed_at: Utc::now(),
                })
            }
            Ok(Err(join_err)) => {
                self.metrics.record_failed();
                Ok(ScanJobResult {
                    job_id,
                    worker_id,
                    status: ScanJobStatus::Failed,
                    assessment: None,
                    output: None,
                    error_message: Some(format!("analysis task panicked: {join_err}")),
                    completed_at: Utc::now(),
                })
            }
            Err(_) => {
                self.metrics.record_failed();
                Err(WorkerError::JobTimeout {
                    job_id,
                    timeout_secs,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use threatshield_malware_engine::{ApkManifestSummary, ValidatedApkMetadata};
    use threatshield_risk_engine::RiskLevel;

    #[test]
    fn worker_config_debug_redacts_urls() {
        let cfg = WorkerConfig {
            worker_id: "worker-test".to_string(),
            database_url: Some("postgres://u:secret@db/ts".to_string()),
            redis_url: Some("redis://:secret@redis/0".to_string()),
            max_apk_bytes: 1024,
            max_concurrent_jobs: 1,
            job_timeout_secs: 30,
            heartbeat_interval_secs: 15,
            poll_timeout_secs: 5,
            s3_endpoint: Some("http://minio:9000".to_string()),
            s3_bucket: Some("quarantine".to_string()),
            s3_bearer_token: Some("s3-secret".to_string()),
            local_storage_dir: None,
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("secret"));
        assert!(!rendered.contains("s3-secret"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn runtime_processes_static_apk_job() {
        let cfg = WorkerConfig {
            worker_id: "worker-unit".to_string(),
            database_url: None,
            redis_url: None,
            max_apk_bytes: DEFAULT_MAX_APK_BYTES,
            max_concurrent_jobs: 2,
            job_timeout_secs: 10,
            heartbeat_interval_secs: 30,
            poll_timeout_secs: 5,
            s3_endpoint: None,
            s3_bucket: None,
            s3_bearer_token: None,
            local_storage_dir: None,
        };
        let runtime = WorkerRuntime::new(cfg);

        let job = ScanJob {
            job_id: Uuid::new_v4(),
            user_id: None,
            device_id: None,
            enqueued_at: Utc::now(),
            workload: ScanJobKind::ApkStaticAnalysis {
                input: MalwareAnalysisInput {
                    artifact: ValidatedApkMetadata {
                        sha256: "c".repeat(64),
                        size_bytes: 2048,
                    },
                    manifest: ApkManifestSummary {
                        package_name: "com.example.safe".to_string(),
                        ..ApkManifestSummary::default()
                    },
                    yara_matches: Vec::new(),
                    archive_report: None,
                },
            },
        };

        let result = runtime.process_job(job).await;
        assert!(result.is_ok());
        if let Ok(res) = result {
            assert_eq!(res.status, ScanJobStatus::Completed);
            assert_eq!(res.worker_id, "worker-unit");
            assert_eq!(
                res.assessment.as_ref().map(|a| a.level),
                Some(RiskLevel::Low)
            );
        }

        let health = runtime.health_status();
        assert_eq!(health.jobs_completed, 1);
        assert_eq!(health.jobs_failed, 0);
        assert_eq!(health.active_jobs, 0);
        assert!(health.ready);
    }
}
