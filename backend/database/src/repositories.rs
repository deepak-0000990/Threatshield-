//! Runtime SQLx repository functions for Threatshield PostgreSQL persistence.
//!
//! Uses runtime `sqlx::query` / `sqlx::query_as` bindings so builds do not
//! require an offline `.sqlx` query cache.

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::models::{
    AppReputationRow, AuditLogRow, DashboardOverview, DeviceRow, DomainReputationRow,
    IntelligenceUpdateRow, IntelligenceVersionInfo, MalwareSignatureRow, NotificationRow,
    PhoneReputationRow, RefreshTokenRow, ScanHistoryRow, ScanJobRow, SecurityEventRow,
    ThreatReportRow, UrlReputationRow, UserPhoneListRow, UserRow, UserSettingsRow,
};
use crate::DatabaseError;

// =============================================================================
// Users & Settings
// =============================================================================

/// Inserts a new user account (with lowercased email) and default settings.
pub async fn create_user(
    pool: &PgPool,
    email: &str,
    password_hash: &str,
    display_name: Option<&str>,
    role: &str,
) -> Result<UserRow, DatabaseError> {
    let normalized_email = email.trim().to_ascii_lowercase();
    let mut tx = pool.begin().await?;

    let user = sqlx::query_as::<_, UserRow>(
        r#"
        INSERT INTO users (email, password_hash, display_name, role)
        VALUES ($1, $2, $3, $4)
        RETURNING id, email, password_hash, display_name, role, is_active,
                  email_verified, refresh_token_hash, last_login_at, created_at, updated_at
        "#,
    )
    .bind(&normalized_email)
    .bind(password_hash)
    .bind(display_name)
    .bind(role)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO user_settings (user_id)
        VALUES ($1)
        ON CONFLICT (user_id) DO NOTHING
        "#,
    )
    .bind(user.id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(user)
}

/// Finds a user by normalized email address.
pub async fn find_user_by_email(
    pool: &PgPool,
    email: &str,
) -> Result<Option<UserRow>, DatabaseError> {
    let normalized_email = email.trim().to_ascii_lowercase();
    let row = sqlx::query_as::<_, UserRow>(
        r#"
        SELECT id, email, password_hash, display_name, role, is_active,
               email_verified, refresh_token_hash, last_login_at, created_at, updated_at
        FROM users
        WHERE email = $1
        "#,
    )
    .bind(&normalized_email)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Finds a user by primary UUID.
pub async fn find_user_by_id(pool: &PgPool, user_id: Uuid) -> Result<Option<UserRow>, DatabaseError> {
    let row = sqlx::query_as::<_, UserRow>(
        r#"
        SELECT id, email, password_hash, display_name, role, is_active,
               email_verified, refresh_token_hash, last_login_at, created_at, updated_at
        FROM users
        WHERE id = $1
        "#,
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Records the timestamp of the user's most recent successful login.
pub async fn touch_user_last_login(pool: &PgPool, user_id: Uuid) -> Result<(), DatabaseError> {
    sqlx::query("UPDATE users SET last_login_at = NOW() WHERE id = $1")
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Fetches a user's settings row, inserting defaults if missing.
pub async fn get_or_create_user_settings(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<UserSettingsRow, DatabaseError> {
    sqlx::query(
        r#"
        INSERT INTO user_settings (user_id)
        VALUES ($1)
        ON CONFLICT (user_id) DO NOTHING
        "#,
    )
    .bind(user_id)
    .execute(pool)
    .await?;

    let row = sqlx::query_as::<_, UserSettingsRow>(
        r#"
        SELECT user_id, call_protection_enabled, sms_protection_enabled,
               malware_scan_enabled, privacy_monitor_enabled, dns_filtering_enabled,
               auto_block_high_risk_calls, alert_min_risk_level,
               share_anonymized_telemetry, data_retention_days, updated_at
        FROM user_settings
        WHERE user_id = $1
        "#,
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

/// Parameters for updating user protection and privacy settings.
#[derive(Debug, Clone)]
pub struct UpdateUserSettingsParams {
    pub call_protection_enabled: bool,
    pub sms_protection_enabled: bool,
    pub malware_scan_enabled: bool,
    pub privacy_monitor_enabled: bool,
    pub dns_filtering_enabled: bool,
    pub auto_block_high_risk_calls: bool,
    pub alert_min_risk_level: String,
    pub share_anonymized_telemetry: bool,
    pub data_retention_days: i32,
}

/// Updates an existing user settings record (creating defaults first if needed).
pub async fn update_user_settings(
    pool: &PgPool,
    user_id: Uuid,
    params: &UpdateUserSettingsParams,
) -> Result<UserSettingsRow, DatabaseError> {
    let row = sqlx::query_as::<_, UserSettingsRow>(
        r#"
        INSERT INTO user_settings (
            user_id, call_protection_enabled, sms_protection_enabled,
            malware_scan_enabled, privacy_monitor_enabled, dns_filtering_enabled,
            auto_block_high_risk_calls, alert_min_risk_level,
            share_anonymized_telemetry, data_retention_days
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        ON CONFLICT (user_id) DO UPDATE SET
            call_protection_enabled = EXCLUDED.call_protection_enabled,
            sms_protection_enabled = EXCLUDED.sms_protection_enabled,
            malware_scan_enabled = EXCLUDED.malware_scan_enabled,
            privacy_monitor_enabled = EXCLUDED.privacy_monitor_enabled,
            dns_filtering_enabled = EXCLUDED.dns_filtering_enabled,
            auto_block_high_risk_calls = EXCLUDED.auto_block_high_risk_calls,
            alert_min_risk_level = EXCLUDED.alert_min_risk_level,
            share_anonymized_telemetry = EXCLUDED.share_anonymized_telemetry,
            data_retention_days = EXCLUDED.data_retention_days
        RETURNING user_id, call_protection_enabled, sms_protection_enabled,
                  malware_scan_enabled, privacy_monitor_enabled, dns_filtering_enabled,
                  auto_block_high_risk_calls, alert_min_risk_level,
                  share_anonymized_telemetry, data_retention_days, updated_at
        "#,
    )
    .bind(user_id)
    .bind(params.call_protection_enabled)
    .bind(params.sms_protection_enabled)
    .bind(params.malware_scan_enabled)
    .bind(params.privacy_monitor_enabled)
    .bind(params.dns_filtering_enabled)
    .bind(params.auto_block_high_risk_calls)
    .bind(&params.alert_min_risk_level)
    .bind(params.share_anonymized_telemetry)
    .bind(params.data_retention_days)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

// =============================================================================
// Refresh Tokens
// =============================================================================

/// Persists a hashed refresh token belonging to a rotation family.
pub async fn store_refresh_token(
    pool: &PgPool,
    user_id: Uuid,
    token_hash: &str,
    family_id: Uuid,
    device_id: Option<Uuid>,
    expires_at: DateTime<Utc>,
) -> Result<RefreshTokenRow, DatabaseError> {
    let row = sqlx::query_as::<_, RefreshTokenRow>(
        r#"
        INSERT INTO refresh_tokens (user_id, token_hash, family_id, device_id, expires_at)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING id, user_id, token_hash, family_id, device_id, expires_at,
                  revoked_at, replaced_by, created_at
        "#,
    )
    .bind(user_id)
    .bind(token_hash)
    .bind(family_id)
    .bind(device_id)
    .bind(expires_at)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

/// Looks up a refresh token record by its lowercase hex SHA-256 hash.
pub async fn find_refresh_token_by_hash(
    pool: &PgPool,
    token_hash: &str,
) -> Result<Option<RefreshTokenRow>, DatabaseError> {
    let row = sqlx::query_as::<_, RefreshTokenRow>(
        r#"
        SELECT id, user_id, token_hash, family_id, device_id, expires_at,
               revoked_at, replaced_by, created_at
        FROM refresh_tokens
        WHERE token_hash = $1
        "#,
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;

    Ok(row)
}

/// Atomically revokes an existing refresh token and inserts its replacement in the same family.
pub async fn rotate_refresh_token(
    pool: &PgPool,
    old_token_id: Uuid,
    user_id: Uuid,
    family_id: Uuid,
    device_id: Option<Uuid>,
    new_token_hash: &str,
    new_expires_at: DateTime<Utc>,
) -> Result<RefreshTokenRow, DatabaseError> {
    let mut tx = pool.begin().await?;

    let new_token = sqlx::query_as::<_, RefreshTokenRow>(
        r#"
        INSERT INTO refresh_tokens (user_id, token_hash, family_id, device_id, expires_at)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING id, user_id, token_hash, family_id, device_id, expires_at,
                  revoked_at, replaced_by, created_at
        "#,
    )
    .bind(user_id)
    .bind(new_token_hash)
    .bind(family_id)
    .bind(device_id)
    .bind(new_expires_at)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        UPDATE refresh_tokens
        SET revoked_at = NOW(), replaced_by = $2
        WHERE id = $1 AND revoked_at IS NULL
        "#,
    )
    .bind(old_token_id)
    .bind(new_token.id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(new_token)
}

/// Revokes every active refresh token in a family (used on token reuse detection or logout).
pub async fn revoke_refresh_token_family(
    pool: &PgPool,
    family_id: Uuid,
) -> Result<u64, DatabaseError> {
    let res = sqlx::query(
        r#"
        UPDATE refresh_tokens
        SET revoked_at = NOW()
        WHERE family_id = $1 AND revoked_at IS NULL
        "#,
    )
    .bind(family_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

/// Revokes all active refresh tokens belonging to a user.
pub async fn revoke_all_user_tokens(pool: &PgPool, user_id: Uuid) -> Result<u64, DatabaseError> {
    let res = sqlx::query(
        r#"
        UPDATE refresh_tokens
        SET revoked_at = NOW()
        WHERE user_id = $1 AND revoked_at IS NULL
        "#,
    )
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

// =============================================================================
// Devices
// =============================================================================

/// Parameters for registering or refreshing an Android device record.
#[derive(Debug, Clone)]
pub struct UpsertDeviceParams {
    pub user_id: Uuid,
    pub device_fingerprint: String,
    pub device_name: String,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub android_api_level: Option<i32>,
    pub app_version: String,
}

/// Upserts a device keyed by `(user_id, device_fingerprint)`.
pub async fn upsert_device(
    pool: &PgPool,
    params: &UpsertDeviceParams,
) -> Result<DeviceRow, DatabaseError> {
    let row = sqlx::query_as::<_, DeviceRow>(
        r#"
        INSERT INTO devices (
            user_id, device_fingerprint, device_name, manufacturer,
            model, android_api_level, app_version, is_active, last_seen_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE, NOW())
        ON CONFLICT (user_id, device_fingerprint) DO UPDATE SET
            device_name = EXCLUDED.device_name,
            manufacturer = EXCLUDED.manufacturer,
            model = EXCLUDED.model,
            android_api_level = EXCLUDED.android_api_level,
            app_version = EXCLUDED.app_version,
            is_active = TRUE,
            last_seen_at = NOW()
        RETURNING id, user_id, device_fingerprint, device_name, manufacturer,
                  model, android_api_level, app_version, is_active,
                  last_seen_at, created_at, updated_at
        "#,
    )
    .bind(params.user_id)
    .bind(&params.device_fingerprint)
    .bind(&params.device_name)
    .bind(params.manufacturer.as_deref())
    .bind(params.model.as_deref())
    .bind(params.android_api_level)
    .bind(&params.app_version)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

/// Lists all devices associated with a user, ordered by most recently seen.
pub async fn list_user_devices(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<Vec<DeviceRow>, DatabaseError> {
    let rows = sqlx::query_as::<_, DeviceRow>(
        r#"
        SELECT id, user_id, device_fingerprint, device_name, manufacturer,
               model, android_api_level, app_version, is_active,
               last_seen_at, created_at, updated_at
        FROM devices
        WHERE user_id = $1
        ORDER BY last_seen_at DESC
        "#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

// =============================================================================
// Call Reputation & User Phone Lists
// =============================================================================

/// Retrieves the reputation record for a normalized E.164 phone number.
pub async fn get_phone_reputation(
    pool: &PgPool,
    e164_number: &str,
) -> Result<Option<PhoneReputationRow>, DatabaseError> {
    let row = sqlx::query_as::<_, PhoneReputationRow>(
        r#"
        SELECT id, e164_number, country_code, threat_category, risk_score,
               risk_level, confidence_level, report_count, source_id,
               first_seen_at, last_reported_at, updated_at
        FROM phone_reputation
        WHERE e164_number = $1
        "#,
    )
    .bind(e164_number)
    .fetch_optional(pool)
    .await?;

    Ok(row)
}

/// Increments the community report count and updates risk metadata for a phone number.
pub async fn upsert_phone_report(
    pool: &PgPool,
    e164_number: &str,
    country_code: Option<&str>,
    threat_category: &str,
    risk_score: i16,
    risk_level: &str,
    confidence_level: &str,
) -> Result<PhoneReputationRow, DatabaseError> {
    let row = sqlx::query_as::<_, PhoneReputationRow>(
        r#"
        INSERT INTO phone_reputation (
            e164_number, country_code, threat_category, risk_score,
            risk_level, confidence_level, report_count, last_reported_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, 1, NOW())
        ON CONFLICT (e164_number) DO UPDATE SET
            report_count = phone_reputation.report_count + 1,
            threat_category = EXCLUDED.threat_category,
            risk_score = GREATEST(phone_reputation.risk_score, EXCLUDED.risk_score),
            risk_level = CASE
                WHEN GREATEST(phone_reputation.risk_score, EXCLUDED.risk_score) >= 70 THEN 'high'
                WHEN GREATEST(phone_reputation.risk_score, EXCLUDED.risk_score) >= 30 THEN 'suspicious'
                ELSE 'low'
            END,
            confidence_level = EXCLUDED.confidence_level,
            last_reported_at = NOW()
        RETURNING id, e164_number, country_code, threat_category, risk_score,
                  risk_level, confidence_level, report_count, source_id,
                  first_seen_at, last_reported_at, updated_at
        "#,
    )
    .bind(e164_number)
    .bind(country_code)
    .bind(threat_category)
    .bind(risk_score)
    .bind(risk_level)
    .bind(confidence_level)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

/// Checks if a normalized E.164 phone number is on the user's whitelist or blacklist.
pub async fn get_user_phone_list_entry(
    pool: &PgPool,
    user_id: Uuid,
    phone_e164: &str,
) -> Result<Option<UserPhoneListRow>, DatabaseError> {
    let row = sqlx::query_as::<_, UserPhoneListRow>(
        r#"
        SELECT id, user_id, phone_e164, list_type, note, created_at
        FROM user_phone_lists
        WHERE user_id = $1 AND phone_e164 = $2
        "#,
    )
    .bind(user_id)
    .bind(phone_e164)
    .fetch_optional(pool)
    .await?;

    Ok(row)
}

/// Adds or updates a personal whitelist/blacklist entry for a phone number.
pub async fn upsert_user_phone_list(
    pool: &PgPool,
    user_id: Uuid,
    phone_e164: &str,
    list_type: &str,
    note: Option<&str>,
) -> Result<UserPhoneListRow, DatabaseError> {
    let row = sqlx::query_as::<_, UserPhoneListRow>(
        r#"
        INSERT INTO user_phone_lists (user_id, phone_e164, list_type, note)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (user_id, phone_e164) DO UPDATE SET
            list_type = EXCLUDED.list_type,
            note = EXCLUDED.note
        RETURNING id, user_id, phone_e164, list_type, note, created_at
        "#,
    )
    .bind(user_id)
    .bind(phone_e164)
    .bind(list_type)
    .bind(note)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

/// Lists a user's personal phone allowlist/blocklist entries.
pub async fn list_user_phone_lists(
    pool: &PgPool,
    user_id: Uuid,
    list_type: Option<&str>,
) -> Result<Vec<UserPhoneListRow>, DatabaseError> {
    let rows = match list_type {
        Some(lt) => {
            sqlx::query_as::<_, UserPhoneListRow>(
                r#"
                SELECT id, user_id, phone_e164, list_type, note, created_at
                FROM user_phone_lists
                WHERE user_id = $1 AND list_type = $2
                ORDER BY created_at DESC
                "#,
            )
            .bind(user_id)
            .bind(lt)
            .fetch_all(pool)
            .await?
        }
        None => {
            sqlx::query_as::<_, UserPhoneListRow>(
                r#"
                SELECT id, user_id, phone_e164, list_type, note, created_at
                FROM user_phone_lists
                WHERE user_id = $1
                ORDER BY created_at DESC
                "#,
            )
            .bind(user_id)
            .fetch_all(pool)
            .await?
        }
    };

    Ok(rows)
}

/// Removes a phone number from the user's personal list. Returns true if deleted.
pub async fn delete_user_phone_list(
    pool: &PgPool,
    user_id: Uuid,
    phone_e164: &str,
) -> Result<bool, DatabaseError> {
    let res = sqlx::query(
        r#"
        DELETE FROM user_phone_lists
        WHERE user_id = $1 AND phone_e164 = $2
        "#,
    )
    .bind(user_id)
    .bind(phone_e164)
    .execute(pool)
    .await?;

    Ok(res.rows_affected() > 0)
}

// =============================================================================
// Domain & URL Reputation
// =============================================================================

/// Retrieves reputation metadata for a lowercase domain name.
pub async fn get_domain_reputation(
    pool: &PgPool,
    domain: &str,
) -> Result<Option<DomainReputationRow>, DatabaseError> {
    let normalized = domain.trim().to_ascii_lowercase();
    let row = sqlx::query_as::<_, DomainReputationRow>(
        r#"
        SELECT id, domain, threat_category, risk_score, risk_level,
               confidence_level, report_count, source_id, is_blocklisted,
               first_seen_at, last_seen_at, updated_at
        FROM domain_reputation
        WHERE domain = $1
        "#,
    )
    .bind(&normalized)
    .fetch_optional(pool)
    .await?;

    Ok(row)
}

/// Inserts or updates a domain reputation entry.
#[allow(clippy::too_many_arguments)]
pub async fn upsert_domain_reputation(
    pool: &PgPool,
    domain: &str,
    threat_category: &str,
    risk_score: i16,
    risk_level: &str,
    confidence_level: &str,
    is_blocklisted: bool,
    source_id: Option<Uuid>,
) -> Result<DomainReputationRow, DatabaseError> {
    let normalized = domain.trim().to_ascii_lowercase();
    let row = sqlx::query_as::<_, DomainReputationRow>(
        r#"
        INSERT INTO domain_reputation (
            domain, threat_category, risk_score, risk_level,
            confidence_level, report_count, source_id, is_blocklisted, last_seen_at
        )
        VALUES ($1, $2, $3, $4, $5, 1, $6, $7, NOW())
        ON CONFLICT (domain) DO UPDATE SET
            threat_category = EXCLUDED.threat_category,
            risk_score = GREATEST(domain_reputation.risk_score, EXCLUDED.risk_score),
            risk_level = EXCLUDED.risk_level,
            confidence_level = EXCLUDED.confidence_level,
            report_count = domain_reputation.report_count + 1,
            source_id = COALESCE(EXCLUDED.source_id, domain_reputation.source_id),
            is_blocklisted = domain_reputation.is_blocklisted OR EXCLUDED.is_blocklisted,
            last_seen_at = NOW()
        RETURNING id, domain, threat_category, risk_score, risk_level,
                  confidence_level, report_count, source_id, is_blocklisted,
                  first_seen_at, last_seen_at, updated_at
        "#,
    )
    .bind(&normalized)
    .bind(threat_category)
    .bind(risk_score)
    .bind(risk_level)
    .bind(confidence_level)
    .bind(source_id)
    .bind(is_blocklisted)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

/// Lists blocklisted domains for mobile offline DNS sync.
pub async fn list_blocked_domains(
    pool: &PgPool,
    limit: i64,
) -> Result<Vec<DomainReputationRow>, DatabaseError> {
    let rows = sqlx::query_as::<_, DomainReputationRow>(
        r#"
        SELECT id, domain, threat_category, risk_score, risk_level,
               confidence_level, report_count, source_id, is_blocklisted,
               first_seen_at, last_seen_at, updated_at
        FROM domain_reputation
        WHERE is_blocklisted = TRUE
        ORDER BY updated_at DESC
        LIMIT $1
        "#,
    )
    .bind(limit.clamp(1, 10_000))
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

/// Retrieves URL reputation by canonical lowercase SHA-256 hash.
pub async fn get_url_reputation(
    pool: &PgPool,
    url_sha256: &str,
) -> Result<Option<UrlReputationRow>, DatabaseError> {
    let row = sqlx::query_as::<_, UrlReputationRow>(
        r#"
        SELECT id, url_sha256, normalized_url, domain_id, threat_category,
               risk_score, risk_level, confidence_level, report_count,
               source_id, first_seen_at, last_seen_at, updated_at
        FROM url_reputation
        WHERE url_sha256 = $1
        "#,
    )
    .bind(url_sha256)
    .fetch_optional(pool)
    .await?;

    Ok(row)
}

/// Inserts or updates a URL reputation entry keyed by SHA-256 hash.
#[allow(clippy::too_many_arguments)]
pub async fn upsert_url_reputation(
    pool: &PgPool,
    url_sha256: &str,
    normalized_url: &str,
    domain_id: Option<Uuid>,
    threat_category: &str,
    risk_score: i16,
    risk_level: &str,
    confidence_level: &str,
    source_id: Option<Uuid>,
) -> Result<UrlReputationRow, DatabaseError> {
    let row = sqlx::query_as::<_, UrlReputationRow>(
        r#"
        INSERT INTO url_reputation (
            url_sha256, normalized_url, domain_id, threat_category,
            risk_score, risk_level, confidence_level, report_count, source_id, last_seen_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8, NOW())
        ON CONFLICT (url_sha256) DO UPDATE SET
            domain_id = COALESCE(EXCLUDED.domain_id, url_reputation.domain_id),
            threat_category = EXCLUDED.threat_category,
            risk_score = GREATEST(url_reputation.risk_score, EXCLUDED.risk_score),
            risk_level = EXCLUDED.risk_level,
            confidence_level = EXCLUDED.confidence_level,
            report_count = url_reputation.report_count + 1,
            source_id = COALESCE(EXCLUDED.source_id, url_reputation.source_id),
            last_seen_at = NOW()
        RETURNING id, url_sha256, normalized_url, domain_id, threat_category,
                  risk_score, risk_level, confidence_level, report_count,
                  source_id, first_seen_at, last_seen_at, updated_at
        "#,
    )
    .bind(url_sha256)
    .bind(normalized_url)
    .bind(domain_id)
    .bind(threat_category)
    .bind(risk_score)
    .bind(risk_level)
    .bind(confidence_level)
    .bind(source_id)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

// =============================================================================
// Malware Signatures, App Reputation, Scan History & Scan Jobs
// =============================================================================

/// Lists active malware signatures for the API and isolated worker.
pub async fn list_malware_signatures(
    pool: &PgPool,
    active_only: bool,
    limit: i64,
) -> Result<Vec<MalwareSignatureRow>, DatabaseError> {
    let clamped = limit.clamp(1, 5000);
    let rows = if active_only {
        sqlx::query_as::<_, MalwareSignatureRow>(
            r#"
            SELECT id, rule_id, rule_name, signature_type, rule_body, rule_sha256,
                   malware_family, severity, version, is_active, source_id,
                   created_at, updated_at
            FROM malware_signatures
            WHERE is_active = TRUE
            ORDER BY updated_at DESC
            LIMIT $1
            "#,
        )
        .bind(clamped)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query_as::<_, MalwareSignatureRow>(
            r#"
            SELECT id, rule_id, rule_name, signature_type, rule_body, rule_sha256,
                   malware_family, severity, version, is_active, source_id,
                   created_at, updated_at
            FROM malware_signatures
            ORDER BY updated_at DESC
            LIMIT $1
            "#,
        )
        .bind(clamped)
        .fetch_all(pool)
        .await?
    };

    Ok(rows)
}

/// Checks for an active SHA-256 malware signature matching the APK hash.
pub async fn find_signature_by_sha256(
    pool: &PgPool,
    sha256_hex: &str,
) -> Result<Option<MalwareSignatureRow>, DatabaseError> {
    let row = sqlx::query_as::<_, MalwareSignatureRow>(
        r#"
        SELECT id, rule_id, rule_name, signature_type, rule_body, rule_sha256,
               malware_family, severity, version, is_active, source_id,
               created_at, updated_at
        FROM malware_signatures
        WHERE is_active = TRUE
          AND signature_type = 'sha256'
          AND lower(trim(rule_body)) = lower($1)
        LIMIT 1
        "#,
    )
    .bind(sha256_hex)
    .fetch_optional(pool)
    .await?;

    Ok(row)
}

/// Fetches cached reputation for an APK SHA-256 hash.
pub async fn get_app_reputation(
    pool: &PgPool,
    apk_sha256: &str,
) -> Result<Option<AppReputationRow>, DatabaseError> {
    let row = sqlx::query_as::<_, AppReputationRow>(
        r#"
        SELECT id, package_name, version_code, version_name, apk_sha256,
               signer_sha256, threat_category, risk_score, risk_level,
               confidence_level, malware_family, indicator_summary, source_id,
               first_seen_at, last_analyzed_at, updated_at
        FROM app_reputation
        WHERE apk_sha256 = $1
        "#,
    )
    .bind(apk_sha256)
    .fetch_optional(pool)
    .await?;

    Ok(row)
}

/// Parameters for atomically creating a `scan_history` row and corresponding `scan_jobs` row.
#[derive(Debug, Clone)]
pub struct CreateScanWithJobParams {
    pub user_id: Uuid,
    pub device_id: Option<Uuid>,
    pub scan_type: String,
    pub target_sha256: String,
    pub target_label: Option<String>,
    pub file_size_bytes: i64,
    pub storage_key: String,
}

/// Atomically creates a queued scan history record and worker job envelope.
pub async fn create_scan_history_with_job(
    pool: &PgPool,
    params: &CreateScanWithJobParams,
) -> Result<(ScanHistoryRow, ScanJobRow), DatabaseError> {
    let mut tx = pool.begin().await?;

    let history = sqlx::query_as::<_, ScanHistoryRow>(
        r#"
        INSERT INTO scan_history (
            user_id, device_id, scan_type, status, target_sha256,
            target_label, file_size_bytes, object_storage_key
        )
        VALUES ($1, $2, $3, 'queued', $4, $5, $6, $7)
        RETURNING id, user_id, device_id, scan_type, status, target_sha256,
                  target_label, file_size_bytes, object_storage_key, worker_id,
                  risk_score, risk_level, threat_category, confidence_level,
                  recommended_action, indicator_count, result_summary,
                  error_message, started_at, completed_at, created_at, updated_at
        "#,
    )
    .bind(params.user_id)
    .bind(params.device_id)
    .bind(&params.scan_type)
    .bind(&params.target_sha256)
    .bind(params.target_label.as_deref())
    .bind(params.file_size_bytes)
    .bind(&params.storage_key)
    .fetch_one(&mut *tx)
    .await?;

    let job = sqlx::query_as::<_, ScanJobRow>(
        r#"
        INSERT INTO scan_jobs (scan_id, user_id, storage_key, sha256_hex, file_size_bytes, status)
        VALUES ($1, $2, $3, $4, $5, 'queued')
        RETURNING id, scan_id, user_id, storage_key, sha256_hex, file_size_bytes,
                  status, attempts, error_message, locked_at, created_at, updated_at
        "#,
    )
    .bind(history.id)
    .bind(params.user_id)
    .bind(&params.storage_key)
    .bind(&params.target_sha256)
    .bind(params.file_size_bytes)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok((history, job))
}

/// Retrieves a scan history record by UUID, optionally scoped to an owner user.
pub async fn get_scan_history_by_id(
    pool: &PgPool,
    scan_id: Uuid,
    user_id: Option<Uuid>,
) -> Result<Option<ScanHistoryRow>, DatabaseError> {
    let row = match user_id {
        Some(uid) => {
            sqlx::query_as::<_, ScanHistoryRow>(
                r#"
                SELECT id, user_id, device_id, scan_type, status, target_sha256,
                       target_label, file_size_bytes, object_storage_key, worker_id,
                       risk_score, risk_level, threat_category, confidence_level,
                       recommended_action, indicator_count, result_summary,
                       error_message, started_at, completed_at, created_at, updated_at
                FROM scan_history
                WHERE id = $1 AND user_id = $2
                "#,
            )
            .bind(scan_id)
            .bind(uid)
            .fetch_optional(pool)
            .await?
        }
        None => {
            sqlx::query_as::<_, ScanHistoryRow>(
                r#"
                SELECT id, user_id, device_id, scan_type, status, target_sha256,
                       target_label, file_size_bytes, object_storage_key, worker_id,
                       risk_score, risk_level, threat_category, confidence_level,
                       recommended_action, indicator_count, result_summary,
                       error_message, started_at, completed_at, created_at, updated_at
                FROM scan_history
                WHERE id = $1
                "#,
            )
            .bind(scan_id)
            .fetch_optional(pool)
            .await?
        }
    };

    Ok(row)
}

/// Lists recent scan history rows for a user.
pub async fn list_scan_history(
    pool: &PgPool,
    user_id: Uuid,
    limit: i64,
    offset: i64,
) -> Result<Vec<ScanHistoryRow>, DatabaseError> {
    let rows = sqlx::query_as::<_, ScanHistoryRow>(
        r#"
        SELECT id, user_id, device_id, scan_type, status, target_sha256,
               target_label, file_size_bytes, object_storage_key, worker_id,
               risk_score, risk_level, threat_category, confidence_level,
               recommended_action, indicator_count, result_summary,
               error_message, started_at, completed_at, created_at, updated_at
        FROM scan_history
        WHERE user_id = $1
        ORDER BY created_at DESC
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(user_id)
    .bind(limit.clamp(1, 200))
    .bind(offset.max(0))
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

/// Claims the next queued `scan_jobs` row using `FOR UPDATE SKIP LOCKED` and marks
/// the matching `scan_history` row as `running`.
pub async fn claim_next_scan_job(
    pool: &PgPool,
    worker_id: &str,
) -> Result<Option<ScanJobRow>, DatabaseError> {
    let mut tx = pool.begin().await?;

    let job = sqlx::query_as::<_, ScanJobRow>(
        r#"
        WITH candidate AS (
            SELECT id
            FROM scan_jobs
            WHERE status = 'queued'
            ORDER BY created_at ASC
            FOR UPDATE SKIP LOCKED
            LIMIT 1
        )
        UPDATE scan_jobs AS j
        SET status = 'processing',
            attempts = j.attempts + 1,
            locked_at = NOW()
        FROM candidate
        WHERE j.id = candidate.id
        RETURNING j.id, j.scan_id, j.user_id, j.storage_key, j.sha256_hex,
                  j.file_size_bytes, j.status, j.attempts, j.error_message,
                  j.locked_at, j.created_at, j.updated_at
        "#,
    )
    .fetch_optional(&mut *tx)
    .await?;

    if let Some(ref claimed) = job {
        sqlx::query(
            r#"
            UPDATE scan_history
            SET status = 'running', worker_id = $2, started_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(claimed.scan_id)
        .bind(worker_id)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(job)
}

/// Parameters recorded when a worker finishes a scan job successfully.
#[derive(Debug, Clone)]
pub struct CompleteScanJobParams {
    pub job_id: Uuid,
    pub scan_id: Uuid,
    pub worker_id: String,
    pub risk_score: i16,
    pub risk_level: String,
    pub threat_category: String,
    pub confidence_level: String,
    pub recommended_action: String,
    pub indicator_count: i32,
    pub result_summary: Value,
}

/// Marks a scan job and its parent `scan_history` record as completed.
pub async fn complete_scan_job(
    pool: &PgPool,
    params: &CompleteScanJobParams,
) -> Result<(), DatabaseError> {
    let mut tx = pool.begin().await?;

    sqlx::query(
        r#"
        UPDATE scan_jobs
        SET status = 'completed', error_message = NULL, locked_at = NULL
        WHERE id = $1
        "#,
    )
    .bind(params.job_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        UPDATE scan_history
        SET status = 'completed',
            worker_id = $2,
            risk_score = $3,
            risk_level = $4,
            threat_category = $5,
            confidence_level = $6,
            recommended_action = $7,
            indicator_count = $8,
            result_summary = $9,
            error_message = NULL,
            completed_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(params.scan_id)
    .bind(&params.worker_id)
    .bind(params.risk_score)
    .bind(&params.risk_level)
    .bind(&params.threat_category)
    .bind(&params.confidence_level)
    .bind(&params.recommended_action)
    .bind(params.indicator_count)
    .bind(&params.result_summary)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

/// Marks a scan job and its parent `scan_history` record as failed.
pub async fn fail_scan_job(
    pool: &PgPool,
    job_id: Uuid,
    scan_id: Uuid,
    worker_id: &str,
    error_message: &str,
) -> Result<(), DatabaseError> {
    let mut tx = pool.begin().await?;

    sqlx::query(
        r#"
        UPDATE scan_jobs
        SET status = 'failed', error_message = $2, locked_at = NULL
        WHERE id = $1
        "#,
    )
    .bind(job_id)
    .bind(error_message)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        UPDATE scan_history
        SET status = 'failed',
            worker_id = $2,
            error_message = $3,
            completed_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(scan_id)
    .bind(worker_id)
    .bind(error_message)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

// =============================================================================
// Threat Reports, Security Events, Notifications & Audit Logs
// =============================================================================

/// Submits a privacy-minimized community/user threat report.
#[allow(clippy::too_many_arguments)]
pub async fn create_threat_report(
    pool: &PgPool,
    reporter_user_id: Option<Uuid>,
    device_id: Option<Uuid>,
    indicator_type: &str,
    indicator_hash: &str,
    indicator_display: Option<&str>,
    threat_category: &str,
    redacted_notes: Option<&str>,
) -> Result<ThreatReportRow, DatabaseError> {
    let row = sqlx::query_as::<_, ThreatReportRow>(
        r#"
        INSERT INTO threat_reports (
            reporter_user_id, device_id, indicator_type, indicator_hash,
            indicator_display, threat_category, redacted_notes
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        RETURNING id, reporter_user_id, device_id, indicator_type, indicator_hash,
                  indicator_display, threat_category, redacted_notes,
                  moderation_status, created_at, updated_at
        "#,
    )
    .bind(reporter_user_id)
    .bind(device_id)
    .bind(indicator_type)
    .bind(indicator_hash)
    .bind(indicator_display)
    .bind(threat_category)
    .bind(redacted_notes)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

/// Parameters for persisting a privacy-minimized security event.
#[derive(Debug, Clone)]
pub struct InsertSecurityEventParams {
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
}

/// Inserts a security event row (never containing raw SMS body content).
pub async fn insert_security_event(
    pool: &PgPool,
    params: &InsertSecurityEventParams,
) -> Result<SecurityEventRow, DatabaseError> {
    let row = sqlx::query_as::<_, SecurityEventRow>(
        r#"
        INSERT INTO security_events (
            user_id, device_id, event_type, threat_category, risk_score,
            risk_level, confidence_level, recommended_action, indicator_sha256,
            indicator_codes, reasons, metadata
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        RETURNING id, user_id, device_id, event_type, threat_category, risk_score,
                  risk_level, confidence_level, recommended_action, indicator_sha256,
                  indicator_codes, reasons, metadata, created_at
        "#,
    )
    .bind(params.user_id)
    .bind(params.device_id)
    .bind(&params.event_type)
    .bind(&params.threat_category)
    .bind(params.risk_score)
    .bind(&params.risk_level)
    .bind(&params.confidence_level)
    .bind(&params.recommended_action)
    .bind(params.indicator_sha256.as_deref())
    .bind(&params.indicator_codes)
    .bind(&params.reasons)
    .bind(&params.metadata)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

/// Lists security events for a user, optionally filtered by `event_type` or `risk_level`.
pub async fn list_security_events(
    pool: &PgPool,
    user_id: Uuid,
    event_type: Option<&str>,
    risk_level: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<Vec<SecurityEventRow>, DatabaseError> {
    let rows = sqlx::query_as::<_, SecurityEventRow>(
        r#"
        SELECT id, user_id, device_id, event_type, threat_category, risk_score,
               risk_level, confidence_level, recommended_action, indicator_sha256,
               indicator_codes, reasons, metadata, created_at
        FROM security_events
        WHERE user_id = $1
          AND ($2::text IS NULL OR event_type = $2)
          AND ($3::text IS NULL OR risk_level = $3)
        ORDER BY created_at DESC
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(user_id)
    .bind(event_type)
    .bind(risk_level)
    .bind(limit.clamp(1, 200))
    .bind(offset.max(0))
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

/// Creates a notification entry for a user alert.
pub async fn create_notification(
    pool: &PgPool,
    user_id: Uuid,
    security_event_id: Option<Uuid>,
    severity: &str,
    title: &str,
    body: &str,
) -> Result<NotificationRow, DatabaseError> {
    let row = sqlx::query_as::<_, NotificationRow>(
        r#"
        INSERT INTO notifications (user_id, security_event_id, severity, title, body)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING id, user_id, security_event_id, severity, title, body, read_at, created_at
        "#,
    )
    .bind(user_id)
    .bind(security_event_id)
    .bind(severity)
    .bind(title)
    .bind(body)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

/// Lists notifications for a user, ordered newest first.
pub async fn list_notifications(
    pool: &PgPool,
    user_id: Uuid,
    unread_only: bool,
    limit: i64,
) -> Result<Vec<NotificationRow>, DatabaseError> {
    let rows = if unread_only {
        sqlx::query_as::<_, NotificationRow>(
            r#"
            SELECT id, user_id, security_event_id, severity, title, body, read_at, created_at
            FROM notifications
            WHERE user_id = $1 AND read_at IS NULL
            ORDER BY created_at DESC
            LIMIT $2
            "#,
        )
        .bind(user_id)
        .bind(limit.clamp(1, 200))
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query_as::<_, NotificationRow>(
            r#"
            SELECT id, user_id, security_event_id, severity, title, body, read_at, created_at
            FROM notifications
            WHERE user_id = $1
            ORDER BY created_at DESC
            LIMIT $2
            "#,
        )
        .bind(user_id)
        .bind(limit.clamp(1, 200))
        .fetch_all(pool)
        .await?
    };

    Ok(rows)
}

/// Appends an entry to the immutable `audit_logs` table.
#[allow(clippy::too_many_arguments)]
pub async fn insert_audit_log(
    pool: &PgPool,
    actor_user_id: Option<Uuid>,
    actor_type: &str,
    action: &str,
    resource_type: &str,
    resource_id: Option<&str>,
    outcome: &str,
    request_id: Option<&str>,
    client_ip_hash: Option<&str>,
    details: Value,
) -> Result<AuditLogRow, DatabaseError> {
    let row = sqlx::query_as::<_, AuditLogRow>(
        r#"
        INSERT INTO audit_logs (
            actor_user_id, actor_type, action, resource_type, resource_id,
            outcome, request_id, client_ip_hash, details
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        RETURNING id, actor_user_id, actor_type, action, resource_type,
                  resource_id, outcome, request_id, client_ip_hash, details, created_at
        "#,
    )
    .bind(actor_user_id)
    .bind(actor_type)
    .bind(action)
    .bind(resource_type)
    .bind(resource_id)
    .bind(outcome)
    .bind(request_id)
    .bind(client_ip_hash)
    .bind(details)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

// =============================================================================
// Threat Intelligence
// =============================================================================

/// Returns the latest successful feed version across enabled intelligence sources.
pub async fn get_latest_intelligence_version(
    pool: &PgPool,
) -> Result<Vec<IntelligenceVersionInfo>, DatabaseError> {
    let rows = sqlx::query_as::<_, (Uuid, String, String, Option<String>, Option<DateTime<Utc>>)>(
        r#"
        SELECT s.id,
               s.source_key,
               s.display_name,
               u.feed_version,
               s.last_synced_at
        FROM intelligence_sources AS s
        LEFT JOIN LATERAL (
            SELECT feed_version
            FROM intelligence_updates
            WHERE source_id = s.id AND status = 'succeeded'
            ORDER BY completed_at DESC NULLS LAST, started_at DESC
            LIMIT 1
        ) AS u ON TRUE
        WHERE s.is_enabled = TRUE
        ORDER BY s.source_key ASC
        "#,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(source_id, source_key, display_name, feed_version, last_synced_at)| {
                IntelligenceVersionInfo {
                    source_id,
                    source_key,
                    display_name,
                    feed_version,
                    last_synced_at,
                }
            },
        )
        .collect())
}

/// Lists recent intelligence feed synchronization runs.
pub async fn list_intelligence_updates(
    pool: &PgPool,
    limit: i64,
) -> Result<Vec<IntelligenceUpdateRow>, DatabaseError> {
    let rows = sqlx::query_as::<_, IntelligenceUpdateRow>(
        r#"
        SELECT id, source_id, feed_version, status, records_added,
               records_updated, records_removed, payload_sha256,
               error_message, started_at, completed_at
        FROM intelligence_updates
        ORDER BY started_at DESC
        LIMIT $1
        "#,
    )
    .bind(limit.clamp(1, 200))
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

/// Records the outcome of a threat intelligence synchronization run.
#[allow(clippy::too_many_arguments)]
pub async fn record_intelligence_update(
    pool: &PgPool,
    source_id: Uuid,
    feed_version: &str,
    status: &str,
    records_added: i32,
    records_updated: i32,
    records_removed: i32,
    payload_sha256: Option<&str>,
    error_message: Option<&str>,
) -> Result<IntelligenceUpdateRow, DatabaseError> {
    let mut tx = pool.begin().await?;

    let row = sqlx::query_as::<_, IntelligenceUpdateRow>(
        r#"
        INSERT INTO intelligence_updates (
            source_id, feed_version, status, records_added, records_updated,
            records_removed, payload_sha256, error_message, completed_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
        RETURNING id, source_id, feed_version, status, records_added,
                  records_updated, records_removed, payload_sha256,
                  error_message, started_at, completed_at
        "#,
    )
    .bind(source_id)
    .bind(feed_version)
    .bind(status)
    .bind(records_added)
    .bind(records_updated)
    .bind(records_removed)
    .bind(payload_sha256)
    .bind(error_message)
    .fetch_one(&mut *tx)
    .await?;

    if status == "succeeded" {
        sqlx::query("UPDATE intelligence_sources SET last_synced_at = NOW() WHERE id = $1")
            .bind(source_id)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;
    Ok(row)
}

// =============================================================================
// Dashboard Aggregations
// =============================================================================

/// Computes overview security counters for the authenticated user's dashboard.
pub async fn get_dashboard_overview(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<DashboardOverview, DatabaseError> {
    let (total_events, high_risk_events, suspicious_events): (i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT COUNT(*)::bigint,
               COUNT(*) FILTER (WHERE risk_level = 'high')::bigint,
               COUNT(*) FILTER (WHERE risk_level = 'suspicious')::bigint
        FROM security_events
        WHERE user_id = $1
        "#,
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;

    let total_scans: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM scan_history WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;

    let active_devices: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM devices WHERE user_id = $1 AND is_active = TRUE",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;

    let unread_notifications: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM notifications WHERE user_id = $1 AND read_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;

    let latest_feed_version: Option<String> = sqlx::query_scalar(
        r#"
        SELECT feed_version
        FROM intelligence_updates
        WHERE status = 'succeeded'
        ORDER BY completed_at DESC NULLS LAST, started_at DESC
        LIMIT 1
        "#,
    )
    .fetch_optional(pool)
    .await?;

    Ok(DashboardOverview {
        total_events,
        high_risk_events,
        suspicious_events,
        total_scans,
        active_devices,
        unread_notifications,
        latest_feed_version,
    })
}
