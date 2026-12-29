-- Threatshield Phase 1 Initial PostgreSQL Schema (PostgreSQL 16+)
--
-- PRIVACY & DATA RETENTION POLICY:
--   1. NO raw SMS message bodies, raw passwords, raw JWTs, or private user
--      media are stored anywhere in this schema. SMS analysis persists ONLY
--      SHA-256 content hashes, redacted/minimized excerpts (if explicitly
--      enabled by the user), extracted URL/domain hashes, and indicator codes.
--   2. Recommended scheduled retention jobs (implemented in later phases):
--        - security_events:      90 days (rolling purge by created_at)
--        - scan_history:        180 days (rolling purge by created_at)
--        - audit_logs:          365 days (append-only compliance retention)
--        - threat_reports:      anonymize reporter_user_id on account deletion
--   3. All user-owned profile/device rows cascade on account deletion to honor
--      data minimization and erasure requests.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Helper trigger function to maintain updated_at timestamps automatically.
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$;

-- =============================================================================
-- 1. users
-- =============================================================================
CREATE TABLE users (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email               TEXT NOT NULL UNIQUE,
    password_hash       TEXT NOT NULL,
    display_name        TEXT,
    role                TEXT NOT NULL DEFAULT 'user',
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    email_verified      BOOLEAN NOT NULL DEFAULT FALSE,
    refresh_token_hash  TEXT,
    last_login_at       TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_users_email_non_empty CHECK (char_length(trim(email)) > 3),
    CONSTRAINT chk_users_email_lowercase CHECK (email = lower(email)),
    CONSTRAINT chk_users_role CHECK (role IN ('user', 'analyst', 'admin'))
);

CREATE INDEX idx_users_active_email ON users (email) WHERE is_active = TRUE;

CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 2. devices
-- =============================================================================
CREATE TABLE devices (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_fingerprint  TEXT NOT NULL,
    device_name         TEXT NOT NULL,
    manufacturer        TEXT,
    model               TEXT,
    android_api_level   INTEGER,
    app_version         TEXT NOT NULL,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_devices_user_fingerprint UNIQUE (user_id, device_fingerprint),
    CONSTRAINT chk_devices_api_level CHECK (android_api_level IS NULL OR android_api_level BETWEEN 21 AND 50)
);

CREATE INDEX idx_devices_user_id ON devices (user_id);
CREATE INDEX idx_devices_active_last_seen ON devices (last_seen_at DESC) WHERE is_active = TRUE;

CREATE TRIGGER trg_devices_updated_at
    BEFORE UPDATE ON devices
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 3. user_settings
-- =============================================================================
-- Controls opt-in protection features, notification preferences, and privacy
-- minimization defaults (share_anonymized_telemetry defaults to FALSE).
CREATE TABLE user_settings (
    user_id                     UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    call_protection_enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    sms_protection_enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    malware_scan_enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    privacy_monitor_enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    dns_filtering_enabled       BOOLEAN NOT NULL DEFAULT FALSE,
    auto_block_high_risk_calls  BOOLEAN NOT NULL DEFAULT FALSE,
    alert_min_risk_level        TEXT NOT NULL DEFAULT 'suspicious',
    share_anonymized_telemetry  BOOLEAN NOT NULL DEFAULT FALSE,
    data_retention_days         INTEGER NOT NULL DEFAULT 90,
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_user_settings_alert_level CHECK (alert_min_risk_level IN ('low', 'suspicious', 'high')),
    CONSTRAINT chk_user_settings_retention CHECK (data_retention_days BETWEEN 7 AND 365)
);

CREATE TRIGGER trg_user_settings_updated_at
    BEFORE UPDATE ON user_settings
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 4. intelligence_sources
-- =============================================================================
-- Catalog of threat intelligence feeds (Google Safe Browsing, URLhaus,
-- PhishTank, VirusTotal optional, community reports).
CREATE TABLE intelligence_sources (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_key          TEXT NOT NULL UNIQUE,
    display_name        TEXT NOT NULL,
    source_type         TEXT NOT NULL,
    endpoint_url        TEXT,
    is_enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    is_optional         BOOLEAN NOT NULL DEFAULT FALSE,
    sync_interval_mins  INTEGER NOT NULL DEFAULT 60,
    last_synced_at      TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_intel_sources_type CHECK (
        source_type IN ('url_feed', 'domain_feed', 'malware_hash', 'phone_reputation', 'yara_rules', 'community')
    ),
    CONSTRAINT chk_intel_sources_interval CHECK (sync_interval_mins BETWEEN 5 AND 10080)
);

CREATE INDEX idx_intel_sources_enabled ON intelligence_sources (source_type) WHERE is_enabled = TRUE;

CREATE TRIGGER trg_intel_sources_updated_at
    BEFORE UPDATE ON intelligence_sources
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 5. intelligence_updates
-- =============================================================================
-- Immutable history of threat intelligence feed synchronization runs.
CREATE TABLE intelligence_updates (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_id           UUID NOT NULL REFERENCES intelligence_sources(id) ON DELETE CASCADE,
    feed_version        TEXT NOT NULL,
    status              TEXT NOT NULL,
    records_added       INTEGER NOT NULL DEFAULT 0,
    records_updated     INTEGER NOT NULL DEFAULT 0,
    records_removed     INTEGER NOT NULL DEFAULT 0,
    payload_sha256      TEXT,
    error_message       TEXT,
    started_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at        TIMESTAMPTZ,
    CONSTRAINT chk_intel_updates_status CHECK (status IN ('pending', 'running', 'succeeded', 'failed')),
    CONSTRAINT chk_intel_updates_counts CHECK (
        records_added >= 0 AND records_updated >= 0 AND records_removed >= 0
    ),
    CONSTRAINT chk_intel_updates_sha256 CHECK (
        payload_sha256 IS NULL OR payload_sha256 ~ '^[0-9a-f]{64}$'
    )
);

CREATE INDEX idx_intel_updates_source_started ON intelligence_updates (source_id, started_at DESC);
CREATE INDEX idx_intel_updates_status ON intelligence_updates (status) WHERE status IN ('pending', 'running', 'failed');

-- =============================================================================
-- 6. phone_reputation
-- =============================================================================
-- Reputation index for normalized E.164 phone numbers.
CREATE TABLE phone_reputation (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    e164_number         TEXT NOT NULL UNIQUE,
    country_code        TEXT,
    threat_category     TEXT NOT NULL DEFAULT 'benign',
    risk_score          SMALLINT NOT NULL DEFAULT 0,
    risk_level          TEXT NOT NULL DEFAULT 'low',
    confidence_level    TEXT NOT NULL DEFAULT 'low',
    report_count        INTEGER NOT NULL DEFAULT 0,
    source_id           UUID REFERENCES intelligence_sources(id) ON DELETE SET NULL,
    first_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_reported_at    TIMESTAMPTZ,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_phone_e164 CHECK (e164_number ~ '^\+[1-9][0-9]{6,14}$'),
    CONSTRAINT chk_phone_risk_score CHECK (risk_score BETWEEN 0 AND 100),
    CONSTRAINT chk_phone_risk_level CHECK (risk_level IN ('low', 'suspicious', 'high')),
    CONSTRAINT chk_phone_confidence CHECK (confidence_level IN ('low', 'medium', 'high')),
    CONSTRAINT chk_phone_category CHECK (
        threat_category IN ('benign', 'spam_call', 'fraud_call', 'sms_phishing', 'fake_banking', 'otp_phishing', 'delivery_scam')
    ),
    CONSTRAINT chk_phone_report_count CHECK (report_count >= 0)
);

CREATE INDEX idx_phone_reputation_risk ON phone_reputation (risk_level, risk_score DESC);
CREATE INDEX idx_phone_reputation_country ON phone_reputation (country_code) WHERE country_code IS NOT NULL;

CREATE TRIGGER trg_phone_reputation_updated_at
    BEFORE UPDATE ON phone_reputation
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 7. domain_reputation
-- =============================================================================
CREATE TABLE domain_reputation (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    domain              TEXT NOT NULL UNIQUE,
    threat_category     TEXT NOT NULL DEFAULT 'benign',
    risk_score          SMALLINT NOT NULL DEFAULT 0,
    risk_level          TEXT NOT NULL DEFAULT 'low',
    confidence_level    TEXT NOT NULL DEFAULT 'low',
    report_count        INTEGER NOT NULL DEFAULT 0,
    source_id           UUID REFERENCES intelligence_sources(id) ON DELETE SET NULL,
    is_blocklisted      BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_domain_lowercase CHECK (domain = lower(domain) AND char_length(domain) <= 253),
    CONSTRAINT chk_domain_risk_score CHECK (risk_score BETWEEN 0 AND 100),
    CONSTRAINT chk_domain_risk_level CHECK (risk_level IN ('low', 'suspicious', 'high')),
    CONSTRAINT chk_domain_confidence CHECK (confidence_level IN ('low', 'medium', 'high')),
    CONSTRAINT chk_domain_report_count CHECK (report_count >= 0)
);

CREATE INDEX idx_domain_reputation_blocklisted ON domain_reputation (domain) WHERE is_blocklisted = TRUE;
CREATE INDEX idx_domain_reputation_risk ON domain_reputation (risk_level, risk_score DESC);

CREATE TRIGGER trg_domain_reputation_updated_at
    BEFORE UPDATE ON domain_reputation
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 8. url_reputation
-- =============================================================================
-- Stores canonical URL SHA-256 hashes alongside normalized metadata so
-- potentially sensitive query parameters are never retained verbatim.
CREATE TABLE url_reputation (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    url_sha256          TEXT NOT NULL UNIQUE,
    normalized_url      TEXT NOT NULL,
    domain_id           UUID REFERENCES domain_reputation(id) ON DELETE SET NULL,
    threat_category     TEXT NOT NULL DEFAULT 'benign',
    risk_score          SMALLINT NOT NULL DEFAULT 0,
    risk_level          TEXT NOT NULL DEFAULT 'low',
    confidence_level    TEXT NOT NULL DEFAULT 'low',
    report_count        INTEGER NOT NULL DEFAULT 0,
    source_id           UUID REFERENCES intelligence_sources(id) ON DELETE SET NULL,
    first_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_url_sha256 CHECK (url_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_url_risk_score CHECK (risk_score BETWEEN 0 AND 100),
    CONSTRAINT chk_url_risk_level CHECK (risk_level IN ('low', 'suspicious', 'high')),
    CONSTRAINT chk_url_confidence CHECK (confidence_level IN ('low', 'medium', 'high')),
    CONSTRAINT chk_url_report_count CHECK (report_count >= 0)
);

CREATE INDEX idx_url_reputation_domain ON url_reputation (domain_id);
CREATE INDEX idx_url_reputation_risk ON url_reputation (risk_level, risk_score DESC);

CREATE TRIGGER trg_url_reputation_updated_at
    BEFORE UPDATE ON url_reputation
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 9. app_reputation
-- =============================================================================
-- Reputation entries keyed by APK SHA-256 digest and package metadata.
CREATE TABLE app_reputation (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    package_name        TEXT NOT NULL,
    version_code        BIGINT,
    version_name        TEXT,
    apk_sha256          TEXT NOT NULL UNIQUE,
    signer_sha256       TEXT,
    threat_category     TEXT NOT NULL DEFAULT 'benign',
    risk_score          SMALLINT NOT NULL DEFAULT 0,
    risk_level          TEXT NOT NULL DEFAULT 'low',
    confidence_level    TEXT NOT NULL DEFAULT 'low',
    malware_family      TEXT,
    indicator_summary   JSONB NOT NULL DEFAULT '[]'::jsonb,
    source_id           UUID REFERENCES intelligence_sources(id) ON DELETE SET NULL,
    first_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_analyzed_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_app_apk_sha256 CHECK (apk_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_app_signer_sha256 CHECK (signer_sha256 IS NULL OR signer_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_app_risk_score CHECK (risk_score BETWEEN 0 AND 100),
    CONSTRAINT chk_app_risk_level CHECK (risk_level IN ('low', 'suspicious', 'high')),
    CONSTRAINT chk_app_confidence CHECK (confidence_level IN ('low', 'medium', 'high')),
    CONSTRAINT chk_app_version_code CHECK (version_code IS NULL OR version_code >= 0)
);

CREATE INDEX idx_app_reputation_package ON app_reputation (package_name);
CREATE INDEX idx_app_reputation_risk ON app_reputation (risk_level, risk_score DESC);

CREATE TRIGGER trg_app_reputation_updated_at
    BEFORE UPDATE ON app_reputation
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 10. malware_signatures
-- =============================================================================
-- Versioned static signatures (SHA-256 hash rules and YARA rule metadata) used
-- exclusively by the isolated analysis worker.
CREATE TABLE malware_signatures (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id             TEXT NOT NULL UNIQUE,
    rule_name           TEXT NOT NULL,
    signature_type      TEXT NOT NULL,
    rule_body           TEXT NOT NULL,
    rule_sha256         TEXT NOT NULL,
    malware_family      TEXT,
    severity            TEXT NOT NULL,
    version             TEXT NOT NULL,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    source_id           UUID REFERENCES intelligence_sources(id) ON DELETE SET NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_sig_type CHECK (signature_type IN ('yara', 'sha256', 'permission_combo', 'manifest_heuristic')),
    CONSTRAINT chk_sig_severity CHECK (severity IN ('low', 'suspicious', 'high')),
    CONSTRAINT chk_sig_sha256 CHECK (rule_sha256 ~ '^[0-9a-f]{64}$')
);

CREATE INDEX idx_malware_signatures_active_type ON malware_signatures (signature_type) WHERE is_active = TRUE;

CREATE TRIGGER trg_malware_signatures_updated_at
    BEFORE UPDATE ON malware_signatures
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 11. threat_reports
-- =============================================================================
-- User- or analyst-submitted threat reports. Stores indicator references and
-- hashes only (NEVER raw SMS body text).
CREATE TABLE threat_reports (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    reporter_user_id    UUID REFERENCES users(id) ON DELETE SET NULL,
    device_id           UUID REFERENCES devices(id) ON DELETE SET NULL,
    indicator_type      TEXT NOT NULL,
    indicator_hash      TEXT NOT NULL,
    indicator_display   TEXT,
    threat_category     TEXT NOT NULL,
    redacted_notes      TEXT,
    moderation_status   TEXT NOT NULL DEFAULT 'pending',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_report_indicator_type CHECK (
        indicator_type IN ('phone', 'url', 'domain', 'apk_sha256', 'package_name', 'sms_pattern')
    ),
    CONSTRAINT chk_report_indicator_hash CHECK (indicator_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_report_moderation CHECK (
        moderation_status IN ('pending', 'verified', 'rejected', 'duplicate')
    ),
    CONSTRAINT chk_report_notes_len CHECK (redacted_notes IS NULL OR char_length(redacted_notes) <= 500)
);

CREATE INDEX idx_threat_reports_status_created ON threat_reports (moderation_status, created_at DESC)
    WHERE moderation_status = 'pending';
CREATE INDEX idx_threat_reports_indicator ON threat_reports (indicator_type, indicator_hash);

CREATE TRIGGER trg_threat_reports_updated_at
    BEFORE UPDATE ON threat_reports
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 12. security_events
-- =============================================================================
-- Privacy-minimized security event log for dashboard & threat alerts.
-- RETENTION: 90 days rolling purge. Never stores raw SMS bodies or secrets.
CREATE TABLE security_events (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID REFERENCES users(id) ON DELETE SET NULL,
    device_id           UUID REFERENCES devices(id) ON DELETE SET NULL,
    event_type          TEXT NOT NULL,
    threat_category     TEXT NOT NULL,
    risk_score          SMALLINT NOT NULL,
    risk_level          TEXT NOT NULL,
    confidence_level    TEXT NOT NULL,
    recommended_action  TEXT NOT NULL,
    indicator_sha256    TEXT,
    indicator_codes     JSONB NOT NULL DEFAULT '[]'::jsonb,
    reasons             JSONB NOT NULL DEFAULT '[]'::jsonb,
    metadata            JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_event_type CHECK (
        event_type IN ('call_screened', 'sms_analyzed', 'url_checked', 'malware_detected', 'spyware_alert', 'privacy_risk')
    ),
    CONSTRAINT chk_event_risk_score CHECK (risk_score BETWEEN 0 AND 100),
    CONSTRAINT chk_event_risk_level CHECK (risk_level IN ('low', 'suspicious', 'high')),
    CONSTRAINT chk_event_confidence CHECK (confidence_level IN ('low', 'medium', 'high')),
    CONSTRAINT chk_event_action CHECK (
        recommended_action IN ('allow', 'warn', 'quarantine', 'block', 'review_permissions')
    ),
    CONSTRAINT chk_event_indicator_sha256 CHECK (
        indicator_sha256 IS NULL OR indicator_sha256 ~ '^[0-9a-f]{64}$'
    )
);

CREATE INDEX idx_security_events_user_created ON security_events (user_id, created_at DESC);
CREATE INDEX idx_security_events_device_created ON security_events (device_id, created_at DESC);
CREATE INDEX idx_security_events_high_risk ON security_events (created_at DESC) WHERE risk_level = 'high';

-- =============================================================================
-- 13. scan_history
-- =============================================================================
-- Tracks APK static analysis, privacy audits, and URL/SMS scan jobs.
-- RETENTION: 180 days rolling purge. APKs are stored in isolated object storage
-- (referenced by object_key) and deleted per retention policy.
CREATE TABLE scan_history (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID REFERENCES users(id) ON DELETE SET NULL,
    device_id           UUID REFERENCES devices(id) ON DELETE SET NULL,
    scan_type           TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'queued',
    target_sha256       TEXT NOT NULL,
    target_label        TEXT,
    file_size_bytes     BIGINT,
    object_storage_key  TEXT,
    worker_id           TEXT,
    risk_score          SMALLINT,
    risk_level          TEXT,
    threat_category     TEXT,
    confidence_level    TEXT,
    recommended_action  TEXT,
    indicator_count     INTEGER NOT NULL DEFAULT 0,
    result_summary      JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_message       TEXT,
    started_at          TIMESTAMPTZ,
    completed_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_scan_type CHECK (scan_type IN ('apk_static', 'privacy_audit', 'url_scan', 'sms_heuristic', 'call_lookup')),
    CONSTRAINT chk_scan_status CHECK (status IN ('queued', 'running', 'completed', 'failed', 'expired')),
    CONSTRAINT chk_scan_target_sha256 CHECK (target_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_scan_file_size CHECK (file_size_bytes IS NULL OR file_size_bytes >= 0),
    CONSTRAINT chk_scan_risk_score CHECK (risk_score IS NULL OR risk_score BETWEEN 0 AND 100),
    CONSTRAINT chk_scan_risk_level CHECK (risk_level IS NULL OR risk_level IN ('low', 'suspicious', 'high')),
    CONSTRAINT chk_scan_confidence CHECK (confidence_level IS NULL OR confidence_level IN ('low', 'medium', 'high')),
    CONSTRAINT chk_scan_action CHECK (
        recommended_action IS NULL OR recommended_action IN ('allow', 'warn', 'quarantine', 'block', 'review_permissions')
    ),
    CONSTRAINT chk_scan_indicator_count CHECK (indicator_count >= 0)
);

CREATE INDEX idx_scan_history_user_created ON scan_history (user_id, created_at DESC);
CREATE INDEX idx_scan_history_status_queued ON scan_history (created_at ASC) WHERE status = 'queued';
CREATE INDEX idx_scan_history_target_sha256 ON scan_history (target_sha256);

CREATE TRIGGER trg_scan_history_updated_at
    BEFORE UPDATE ON scan_history
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 14. audit_logs
-- =============================================================================
-- Append-only security & administrative audit trail.
-- RETENTION: 365 days minimum compliance window. Never record secrets/tokens.
CREATE TABLE audit_logs (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_user_id       UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_type          TEXT NOT NULL,
    action              TEXT NOT NULL,
    resource_type       TEXT NOT NULL,
    resource_id         TEXT,
    outcome             TEXT NOT NULL,
    request_id          TEXT,
    client_ip_hash      TEXT,
    details             JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_audit_actor_type CHECK (actor_type IN ('user', 'admin', 'system', 'worker')),
    CONSTRAINT chk_audit_outcome CHECK (outcome IN ('success', 'denied', 'failure')),
    CONSTRAINT chk_audit_ip_hash CHECK (client_ip_hash IS NULL OR client_ip_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX idx_audit_logs_actor_created ON audit_logs (actor_user_id, created_at DESC);
CREATE INDEX idx_audit_logs_action_created ON audit_logs (action, created_at DESC);
CREATE INDEX idx_audit_logs_request_id ON audit_logs (request_id) WHERE request_id IS NOT NULL;
