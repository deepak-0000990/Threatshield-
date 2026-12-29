//! Typed SQLx row models matching PostgreSQL migrations `0001` and `0002`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

// =============================================================================
// 1. users
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub email: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub display_name: Option<String>,
    pub role: String,
    pub is_active: bool,
    pub email_verified: bool,
    #[serde(skip_serializing)]
    pub refresh_token_hash: Option<String>,
    pub last_login_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 2. devices
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct DeviceRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub device_fingerprint: String,
    pub device_name: String,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub android_api_level: Option<i32>,
    pub app_version: String,
    pub is_active: bool,
    pub last_seen_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 3. user_settings
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct UserSettingsRow {
    pub user_id: Uuid,
    pub call_protection_enabled: bool,
    pub sms_protection_enabled: bool,
    pub malware_scan_enabled: bool,
    pub privacy_monitor_enabled: bool,
    pub dns_filtering_enabled: bool,
    pub auto_block_high_risk_calls: bool,
    pub alert_min_risk_level: String,
    pub share_anonymized_telemetry: bool,
    pub data_retention_days: i32,
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 4. intelligence_sources
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct IntelligenceSourceRow {
    pub id: Uuid,
    pub source_key: String,
    pub display_name: String,
    pub source_type: String,
    pub endpoint_url: Option<String>,
    pub is_enabled: bool,
    pub is_optional: bool,
    pub sync_interval_mins: i32,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 5. intelligence_updates
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct IntelligenceUpdateRow {
    pub id: Uuid,
    pub source_id: Uuid,
    pub feed_version: String,
    pub status: String,
    pub records_added: i32,
    pub records_updated: i32,
    pub records_removed: i32,
    pub payload_sha256: Option<String>,
    pub error_message: Option<String>,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

// =============================================================================
// 6. phone_reputation
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct PhoneReputationRow {
    pub id: Uuid,
    pub e164_number: String,
    pub country_code: Option<String>,
    pub threat_category: String,
    pub risk_score: i16,
    pub risk_level: String,
    pub confidence_level: String,
    pub report_count: i32,
    pub source_id: Option<Uuid>,
    pub first_seen_at: DateTime<Utc>,
    pub last_reported_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 7. domain_reputation
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct DomainReputationRow {
    pub id: Uuid,
    pub domain: String,
    pub threat_category: String,
    pub risk_score: i16,
    pub risk_level: String,
    pub confidence_level: String,
    pub report_count: i32,
    pub source_id: Option<Uuid>,
    pub is_blocklisted: bool,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 8. url_reputation
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct UrlReputationRow {
    pub id: Uuid,
    pub url_sha256: String,
    pub normalized_url: String,
    pub domain_id: Option<Uuid>,
    pub threat_category: String,
    pub risk_score: i16,
    pub risk_level: String,
    pub confidence_level: String,
    pub report_count: i32,
    pub source_id: Option<Uuid>,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 9. app_reputation
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct AppReputationRow {
    pub id: Uuid,
    pub package_name: String,
    pub version_code: Option<i64>,
    pub version_name: Option<String>,
    pub apk_sha256: String,
    pub signer_sha256: Option<String>,
    pub threat_category: String,
    pub risk_score: i16,
    pub risk_level: String,
    pub confidence_level: String,
    pub malware_family: Option<String>,
    pub indicator_summary: Value,
    pub source_id: Option<Uuid>,
    pub first_seen_at: DateTime<Utc>,
    pub last_analyzed_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 10. malware_signatures
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct MalwareSignatureRow {
    pub id: Uuid,
    pub rule_id: String,
    pub rule_name: String,
    pub signature_type: String,
    pub rule_body: String,
    pub rule_sha256: String,
    pub malware_family: Option<String>,
    pub severity: String,
    pub version: String,
    pub is_active: bool,
    pub source_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 11. threat_reports
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ThreatReportRow {
    pub id: Uuid,
    pub reporter_user_id: Option<Uuid>,
    pub device_id: Option<Uuid>,
    pub indicator_type: String,
    pub indicator_hash: String,
    pub indicator_display: Option<String>,
    pub threat_category: String,
    pub redacted_notes: Option<String>,
    pub moderation_status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 12. security_events
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct SecurityEventRow {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub device_id: Option<Uuid>,
    pub event_type: String,
    pub threat_category: String,
    pub risk_score: i16,
    pub risk_level: String,
    pub confidence_level: String,
    pub recommended_action: String,
    pub indicator_sha256: Option<String>,
    pub indicator_codes: Value,
    pub reasons: Value,
    pub metadata: Value,
    pub created_at: DateTime<Utc>,
}

// =============================================================================
// 13. scan_history
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ScanHistoryRow {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub device_id: Option<Uuid>,
    pub scan_type: String,
    pub status: String,
    pub target_sha256: String,
    pub target_label: Option<String>,
    pub file_size_bytes: Option<i64>,
    pub object_storage_key: Option<String>,
    pub worker_id: Option<String>,
    pub risk_score: Option<i16>,
    pub risk_level: Option<String>,
    pub threat_category: Option<String>,
    pub confidence_level: Option<String>,
    pub recommended_action: Option<String>,
    pub indicator_count: i32,
    pub result_summary: Value,
    pub error_message: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 14. audit_logs
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct AuditLogRow {
    pub id: Uuid,
    pub actor_user_id: Option<Uuid>,
    pub actor_type: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub outcome: String,
    pub request_id: Option<String>,
    pub client_ip_hash: Option<String>,
    pub details: Value,
    pub created_at: DateTime<Utc>,
}

// =============================================================================
// 15. refresh_tokens
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct RefreshTokenRow {
    pub id: Uuid,
    pub user_id: Uuid,
    #[serde(skip_serializing)]
    pub token_hash: String,
    pub family_id: Uuid,
    pub device_id: Option<Uuid>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub replaced_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

// =============================================================================
// 16. user_phone_lists
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct UserPhoneListRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub phone_e164: String,
    pub list_type: String,
    pub note: Option<String>,
    pub created_at: DateTime<Utc>,
}

// =============================================================================
// 17. scan_jobs
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ScanJobRow {
    pub id: Uuid,
    pub scan_id: Uuid,
    pub user_id: Uuid,
    pub storage_key: String,
    pub sha256_hex: String,
    pub file_size_bytes: i64,
    pub status: String,
    pub attempts: i32,
    pub error_message: Option<String>,
    pub locked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 18. notifications
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct NotificationRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub security_event_id: Option<Uuid>,
    pub severity: String,
    pub title: String,
    pub body: String,
    pub read_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

// =============================================================================
// Aggregate DTOs
// =============================================================================
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardOverview {
    pub total_events: i64,
    pub high_risk_events: i64,
    pub suspicious_events: i64,
    pub total_scans: i64,
    pub active_devices: i64,
    pub unread_notifications: i64,
    pub latest_feed_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelligenceVersionInfo {
    pub source_id: Uuid,
    pub source_key: String,
    pub display_name: String,
    pub feed_version: Option<String>,
    pub last_synced_at: Option<DateTime<Utc>>,
}
