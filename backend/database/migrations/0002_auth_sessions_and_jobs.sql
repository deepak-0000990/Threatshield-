-- Threatshield Phases 2-7 Schema Extension (PostgreSQL 16+)
-- Adds auth refresh token session tracking, personal phone lists, isolated
-- malware scan job coordination, and user notifications.
--
-- PRIVACY NOTE:
--   - `refresh_tokens` stores ONLY SHA-256 hashes of refresh tokens, never raw JWTs.
--   - `notifications` stores alert summaries only, never raw SMS bodies or secrets.

-- =============================================================================
-- 15. refresh_tokens
-- =============================================================================
CREATE TABLE refresh_tokens (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash          TEXT NOT NULL UNIQUE,
    family_id           UUID NOT NULL,
    device_id           UUID REFERENCES devices(id) ON DELETE SET NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    replaced_by         UUID REFERENCES refresh_tokens(id) ON DELETE SET NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_refresh_token_hash CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_refresh_expires_after_created CHECK (expires_at > created_at)
);

CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens (user_id);
CREATE INDEX idx_refresh_tokens_family_id ON refresh_tokens (family_id);
CREATE INDEX idx_refresh_tokens_active_expires ON refresh_tokens (expires_at) WHERE revoked_at IS NULL;

-- =============================================================================
-- 16. user_phone_lists
-- =============================================================================
CREATE TABLE user_phone_lists (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    phone_e164          TEXT NOT NULL,
    list_type           TEXT NOT NULL,
    note                TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_user_phone_lists_user_phone UNIQUE (user_id, phone_e164),
    CONSTRAINT chk_user_phone_lists_e164 CHECK (phone_e164 ~ '^\+[1-9][0-9]{6,14}$'),
    CONSTRAINT chk_user_phone_lists_type CHECK (list_type IN ('whitelist', 'blacklist')),
    CONSTRAINT chk_user_phone_lists_note_len CHECK (note IS NULL OR char_length(note) <= 240)
);

CREATE INDEX idx_user_phone_lists_user_type ON user_phone_lists (user_id, list_type);

-- =============================================================================
-- 17. scan_jobs
-- =============================================================================
CREATE TABLE scan_jobs (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id             UUID NOT NULL UNIQUE REFERENCES scan_history(id) ON DELETE CASCADE,
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    storage_key         TEXT NOT NULL,
    sha256_hex          TEXT NOT NULL,
    file_size_bytes     BIGINT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'queued',
    attempts            INTEGER NOT NULL DEFAULT 0,
    error_message       TEXT,
    locked_at           TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_scan_jobs_sha256 CHECK (sha256_hex ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_scan_jobs_file_size CHECK (file_size_bytes >= 0),
    CONSTRAINT chk_scan_jobs_status CHECK (status IN ('queued', 'processing', 'completed', 'failed')),
    CONSTRAINT chk_scan_jobs_attempts CHECK (attempts >= 0)
);

CREATE INDEX idx_scan_jobs_queued_created ON scan_jobs (created_at ASC) WHERE status = 'queued';
CREATE INDEX idx_scan_jobs_processing_locked ON scan_jobs (locked_at ASC) WHERE status = 'processing';
CREATE INDEX idx_scan_jobs_user_created ON scan_jobs (user_id, created_at DESC);

CREATE TRIGGER trg_scan_jobs_updated_at
    BEFORE UPDATE ON scan_jobs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 18. notifications
-- =============================================================================
CREATE TABLE notifications (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    security_event_id   UUID REFERENCES security_events(id) ON DELETE SET NULL,
    severity            TEXT NOT NULL,
    title               TEXT NOT NULL,
    body                TEXT NOT NULL,
    read_at             TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_notifications_severity CHECK (severity IN ('low', 'suspicious', 'high', 'info')),
    CONSTRAINT chk_notifications_title_len CHECK (char_length(title) BETWEEN 1 AND 160),
    CONSTRAINT chk_notifications_body_len CHECK (char_length(body) BETWEEN 1 AND 1000)
);

CREATE INDEX idx_notifications_user_created ON notifications (user_id, created_at DESC);
CREATE INDEX idx_notifications_user_unread ON notifications (user_id, created_at DESC) WHERE read_at IS NULL;
