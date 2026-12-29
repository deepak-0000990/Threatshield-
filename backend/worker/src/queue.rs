//! Redis `BLPOP` consumer loop, PostgreSQL job claiming/completion, and
//! periodic worker telemetry heartbeats.
//!
//! Safety guarantees:
//! - Strictly static APK inspection via `threatshield-malware-engine`
//!   (validation, SHA-256, safe ZIP central-directory inspection, and
//!   lightweight YARA pattern matching). Never executes untrusted APKs.
//! - Enforces bounded concurrency (`Semaphore`) and per-job timeouts.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use redis::aio::ConnectionManager;
use serde_json::json;
use sqlx::PgPool;
use threatshield_database::cache::{dequeue_scan_job, write_worker_heartbeat};
use threatshield_database::models::{MalwareSignatureRow, ScanJobRow};
use threatshield_database::repositories::{
    claim_next_scan_job, complete_scan_job, create_notification, fail_scan_job,
    find_signature_by_sha256, insert_security_event, list_malware_signatures,
    CompleteScanJobParams, InsertSecurityEventParams,
};
use threatshield_malware_engine::{
    inspect_apk_zip, match_yara_rules, validate_apk_bytes, ApkManifestSummary,
    ApkValidationPolicy, DefaultMalwareAnalyzer, MalwareAnalysisInput, MalwareAnalyzer,
    YaraCondition, YaraPattern, YaraRule, ZipInspectionLimits,
};
use threatshield_risk_engine::{RecommendedAction, RiskLevel, ThreatCategory};
use tokio::sync::Semaphore;

use crate::storage::ObjectReader;
use crate::WorkerMetrics;

fn risk_level_str(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::Low => "low",
        RiskLevel::Suspicious => "suspicious",
        RiskLevel::High => "high",
    }
}

fn category_str(category: ThreatCategory) -> &'static str {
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

fn action_str(action: RecommendedAction) -> &'static str {
    match action {
        RecommendedAction::Allow => "allow",
        RecommendedAction::Warn => "warn",
        RecommendedAction::Quarantine => "quarantine",
        RecommendedAction::Block => "block",
        RecommendedAction::ReviewPermissions => "review_permissions",
    }
}

fn parse_severity(raw: &str) -> RiskLevel {
    match raw.trim().to_ascii_lowercase().as_str() {
        "high" => RiskLevel::High,
        "suspicious" => RiskLevel::Suspicious,
        _ => RiskLevel::Low,
    }
}

/// Converts database `yara` rows into declarative [`YaraRule`] matchers.
/// Supports JSON-encoded `YaraRule` payloads or plain literal ASCII signatures.
pub fn load_yara_rules_from_rows(rows: &[MalwareSignatureRow]) -> Vec<YaraRule> {
    let mut rules = Vec::new();
    for row in rows {
        if row.signature_type != "yara" {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<YaraRule>(&row.rule_body) {
            rules.push(parsed);
            continue;
        }
        let body = row.rule_body.trim();
        if !body.is_empty() {
            rules.push(YaraRule {
                rule_id: row.rule_id.clone(),
                rule_name: row.rule_name.clone(),
                malware_family: row.malware_family.clone(),
                severity: parse_severity(&row.severity),
                tags: Vec::new(),
                condition: YaraCondition::Any,
                patterns: vec![YaraPattern::Ascii(body.to_string())],
            });
        }
    }
    rules
}

/// Executes a single claimed `scan_jobs` row strictly using passive static analysis.
pub async fn execute_claimed_job(
    pool: &PgPool,
    storage: &ObjectReader,
    worker_id: &str,
    max_apk_bytes: usize,
    job: ScanJobRow,
) -> Result<(), String> {
    let bytes = match storage.get_bytes(&job.storage_key).await {
        Ok(b) => b,
        Err(err) => {
            let msg = format!("failed to fetch artifact from storage: {err}");
            let _ = fail_scan_job(pool, job.id, job.scan_id, worker_id, &msg).await;
            return Err(msg);
        }
    };

    let artifact = match validate_apk_bytes(&bytes, ApkValidationPolicy { max_bytes: max_apk_bytes })
    {
        Ok(meta) => meta,
        Err(err) => {
            let msg = format!("apk validation rejected artifact: {err}");
            let _ = fail_scan_job(pool, job.id, job.scan_id, worker_id, &msg).await;
            return Err(msg);
        }
    };

    if artifact.sha256 != job.sha256_hex {
        let msg = "artifact SHA-256 mismatch against queued job metadata".to_string();
        let _ = fail_scan_job(pool, job.id, job.scan_id, worker_id, &msg).await;
        return Err(msg);
    }

    let archive_report = match inspect_apk_zip(&bytes, ZipInspectionLimits::default()) {
        Ok(report) => Some(report),
        Err(err) => {
            let msg = format!("safe zip inspection failed: {err}");
            let _ = fail_scan_job(pool, job.id, job.scan_id, worker_id, &msg).await;
            return Err(msg);
        }
    };

    let known_malicious_hash = find_signature_by_sha256(pool, &artifact.sha256)
        .await
        .ok()
        .flatten()
        .is_some();

    let signature_rows = list_malware_signatures(pool, true, 1000)
        .await
        .unwrap_or_default();
    let yara_rules = load_yara_rules_from_rows(&signature_rows);
    let yara_matches = match_yara_rules(&yara_rules, &bytes);

    let input = MalwareAnalysisInput {
        artifact,
        manifest: ApkManifestSummary {
            package_name: job.storage_key.clone(),
            known_malicious_hash,
            ..ApkManifestSummary::default()
        },
        yara_matches,
        archive_report,
    };

    let analyzer = DefaultMalwareAnalyzer::default();
    let result = analyzer.analyze(&input);
    let assessment = &result.assessment;
    let level = risk_level_str(assessment.level);
    let category = category_str(assessment.category);
    let confidence = match assessment.confidence {
        threatshield_risk_engine::ConfidenceLevel::Low => "low",
        threatshield_risk_engine::ConfidenceLevel::Medium => "medium",
        threatshield_risk_engine::ConfidenceLevel::High => "high",
    };
    let action = action_str(assessment.recommended_action);

    let indicator_codes: Vec<&str> = result.indicators.iter().map(|i| i.code.as_str()).collect();
    let summary = json!({
        "sha256": result.sha256,
        "indicators": result.indicators,
        "yara_matches": result.yara_matches,
        "reasons": assessment.reasons,
        "score": assessment.score,
        "level": level,
        "category": category,
        "confidence": confidence,
        "recommended_action": action,
    });

    complete_scan_job(
        pool,
        &CompleteScanJobParams {
            job_id: job.id,
            scan_id: job.scan_id,
            worker_id: worker_id.to_string(),
            risk_score: assessment.score as i16,
            risk_level: level.to_string(),
            threat_category: category.to_string(),
            confidence_level: confidence.to_string(),
            recommended_action: action.to_string(),
            indicator_count: assessment.indicator_count as i32,
            result_summary: summary,
        },
    )
    .await
    .map_err(|err| format!("failed to persist completed scan result: {err}"))?;

    if matches!(assessment.level, RiskLevel::Suspicious | RiskLevel::High) {
        let event = insert_security_event(
            pool,
            &InsertSecurityEventParams {
                user_id: Some(job.user_id),
                device_id: None,
                event_type: "malware_detected".to_string(),
                threat_category: category.to_string(),
                risk_score: assessment.score as i16,
                risk_level: level.to_string(),
                confidence_level: confidence.to_string(),
                recommended_action: action.to_string(),
                indicator_sha256: Some(result.sha256.clone()),
                indicator_codes: json!(indicator_codes),
                reasons: json!(assessment.reasons),
                metadata: json!({
                    "scan_id": job.scan_id,
                    "worker_id": worker_id,
                }),
            },
        )
        .await;

        if matches!(assessment.level, RiskLevel::High) {
            let event_id = event.ok().map(|e| e.id);
            let _ = create_notification(
                pool,
                job.user_id,
                event_id,
                "high",
                "High-risk APK detected",
                &format!(
                    "Static analysis flagged scan {} with risk score {}/100 ({category}).",
                    job.scan_id, assessment.score
                ),
            )
            .await;
        }
    }

    Ok(())
}

/// Configuration parameters controlling the Redis/DB consumer loop.
#[derive(Debug, Clone, Copy)]
pub struct QueueLoopConfig {
    pub max_apk_bytes: usize,
    pub max_concurrent_jobs: usize,
    pub job_timeout_secs: u64,
    pub poll_timeout_secs: u64,
    pub heartbeat_interval_secs: u64,
}

/// Runs the isolated malware scan consumer loop with bounded concurrency,
/// periodic Redis heartbeats, and graceful shutdown draining.
#[allow(clippy::too_many_arguments)]
pub async fn run_worker_loop(
    pool: PgPool,
    mut redis_conn: ConnectionManager,
    storage: Arc<ObjectReader>,
    metrics: Arc<WorkerMetrics>,
    worker_id: String,
    cfg: QueueLoopConfig,
    shutdown: impl std::future::Future<Output = ()>,
) {
    let semaphore = Arc::new(Semaphore::new(cfg.max_concurrent_jobs.max(1)));
    let mut heartbeat_conn = redis_conn.clone();
    let heartbeat_metrics = Arc::clone(&metrics);
    let hb_interval_secs = cfg.heartbeat_interval_secs.max(5);
    let hb_worker_id = worker_id.clone();

    let heartbeat_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(hb_interval_secs));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let now_ts = Utc::now().timestamp();
            let active = heartbeat_metrics.active_jobs();
            if let Err(err) = write_worker_heartbeat(&mut heartbeat_conn, now_ts, active).await {
                tracing::warn!(
                    worker_id = %hb_worker_id,
                    error = %err,
                    "Failed to publish worker heartbeat to Redis"
                );
            } else {
                let snap = heartbeat_metrics.snapshot(&hb_worker_id);
                tracing::info!(
                    worker_id = %snap.worker_id,
                    ready = snap.ready,
                    active_jobs = active,
                    jobs_completed = snap.jobs_completed,
                    jobs_failed = snap.jobs_failed,
                    "Worker heartbeat published"
                );
            }
        }
    });

    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                metrics.mark_draining();
                tracing::info!(worker_id = %worker_id, "Shutdown requested; draining active jobs");
                break;
            }
            pop_res = dequeue_scan_job(&mut redis_conn, cfg.poll_timeout_secs.max(1)) => {
                match pop_res {
                    Ok(Some(signal)) => {
                        tracing::debug!(worker_id = %worker_id, queue_item = %signal, "Dequeued malware scan notification");
                    }
                    Ok(None) => {
                        // Periodic wakeup allows claiming jobs persisted in Postgres even if Redis dropped a wake signal.
                    }
                    Err(err) => {
                        tracing::warn!(worker_id = %worker_id, error = %err, "Redis BLPOP error; backing off briefly");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }

                let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                    continue;
                };

                match claim_next_scan_job(&pool, &worker_id).await {
                    Ok(Some(job)) => {
                        let task_pool = pool.clone();
                        let task_storage = Arc::clone(&storage);
                        let task_metrics = Arc::clone(&metrics);
                        let task_worker_id = worker_id.clone();
                        let max_apk_bytes = cfg.max_apk_bytes;
                        let timeout_secs = cfg.job_timeout_secs;

                        task_metrics.increment_active();
                        tokio::spawn(async move {
                            let _held_permit = permit;
                            let job_id = job.id;
                            let scan_id = job.scan_id;
                            let outcome = tokio::time::timeout(
                                Duration::from_secs(timeout_secs),
                                execute_claimed_job(
                                    &task_pool,
                                    &task_storage,
                                    &task_worker_id,
                                    max_apk_bytes,
                                    job,
                                ),
                            )
                            .await;

                            match outcome {
                                Ok(Ok(())) => {
                                    task_metrics.record_completed();
                                    tracing::info!(worker_id = %task_worker_id, %job_id, %scan_id, "Static APK scan completed");
                                }
                                Ok(Err(err)) => {
                                    task_metrics.record_failed();
                                    tracing::warn!(worker_id = %task_worker_id, %job_id, %scan_id, error = %err, "Static APK scan failed");
                                }
                                Err(_) => {
                                    task_metrics.record_failed();
                                    let msg = format!("job timed out after {timeout_secs}s");
                                    let _ = fail_scan_job(&task_pool, job_id, scan_id, &task_worker_id, &msg).await;
                                    tracing::warn!(worker_id = %task_worker_id, %job_id, %scan_id, timeout_secs, "Static APK scan timed out");
                                }
                            }
                            task_metrics.decrement_active();
                        });
                    }
                    Ok(None) => {
                        drop(permit);
                    }
                    Err(err) => {
                        drop(permit);
                        tracing::warn!(worker_id = %worker_id, error = %err, "Failed to claim scan job from PostgreSQL");
                    }
                }
            }
        }
    }

    // Drain all in-flight permits before exiting.
    let _ = semaphore
        .acquire_many(cfg.max_concurrent_jobs.max(1) as u32)
        .await;
    heartbeat_task.abort();
}

#[cfg(test)]
mod tests {
    use super::*;
    use threatshield_malware_engine::compute_sha256_hex;

    #[test]
    fn loads_json_and_literal_yara_rules() {
        let now = Utc::now();
        let json_rule = YaraRule {
            rule_id: "yara-json-1".to_string(),
            rule_name: "JsonRule".to_string(),
            malware_family: Some("Synthetic".to_string()),
            severity: RiskLevel::High,
            tags: vec!["test".to_string()],
            condition: YaraCondition::Any,
            patterns: vec![YaraPattern::Ascii("synthetic".to_string())],
        };
        let serialized = serde_json::to_string(&json_rule).unwrap_or_default();

        let rows = vec![
            MalwareSignatureRow {
                id: uuid::Uuid::new_v4(),
                rule_id: "yara-json-1".to_string(),
                rule_name: "JsonRule".to_string(),
                signature_type: "yara".to_string(),
                rule_body: serialized,
                rule_sha256: compute_sha256_hex(b"r1"),
                malware_family: Some("Synthetic".to_string()),
                severity: "high".to_string(),
                version: "1.0.0".to_string(),
                is_active: true,
                source_id: None,
                created_at: now,
                updated_at: now,
            },
            MalwareSignatureRow {
                id: uuid::Uuid::new_v4(),
                rule_id: "yara-lit-2".to_string(),
                rule_name: "LiteralRule".to_string(),
                signature_type: "yara".to_string(),
                rule_body: "marker-abc".to_string(),
                rule_sha256: compute_sha256_hex(b"r2"),
                malware_family: None,
                severity: "suspicious".to_string(),
                version: "1.0.0".to_string(),
                is_active: true,
                source_id: None,
                created_at: now,
                updated_at: now,
            },
            MalwareSignatureRow {
                id: uuid::Uuid::new_v4(),
                rule_id: "sha-ignored".to_string(),
                rule_name: "HashOnly".to_string(),
                signature_type: "sha256".to_string(),
                rule_body: "a".repeat(64),
                rule_sha256: compute_sha256_hex(b"r3"),
                malware_family: None,
                severity: "high".to_string(),
                version: "1.0.0".to_string(),
                is_active: true,
                source_id: None,
                created_at: now,
                updated_at: now,
            },
        ];

        let rules = load_yara_rules_from_rows(&rows);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].rule_id, "yara-json-1");
        assert_eq!(rules[1].rule_id, "yara-lit-2");
    }
}
