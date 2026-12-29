# Threatshield System Architecture

## 1. Architectural Style

Threatshield uses a **modular monolith backend in Rust** paired with a **separate, isolated malware analysis worker** (`backend/worker`), and a **full modular Kotlin/Jetpack Compose Android client**.

This layout gives the backend strong compile-time module boundaries via a single Cargo workspace without premature distributed-systems overhead, while physically isolating untrusted file parsing (APK ZIP structures, manifests, YARA pattern matching) inside disposable, resource-limited worker containers that expose **no public HTTP port** and hold **no unnecessary secrets**.

```mermaid
flowchart TD
    subgraph Client["Android Device (Sandboxed OS)"]
        UI["Jetpack Compose UI (13 Screens + ViewModel)"]
        Net["Retrofit/OkHttp (Auth Refresh + ApiModels)"]
        Sync["WorkManager (ThreatIntelSyncWorker)"]
        CallSvc["CallScreeningService (:call-protection)"]
        SmsMod["LocalSmsAnalyzer (:sms-protection)"]
        ApkMod["SafeApkArchiveInspector (:malware-scanner)"]
        VpnSvc["DNS-Only VpnService + DnsPacketParser (:privacy-monitor)"]
        RoomDb["Room (incl. phone lists & reports) + DataStore (:local-threat-db)"]
    end

    subgraph Edge["Edge & Ingress"]
        Nginx["Nginx TLS Proxy (Rate Limit, Blocks /metrics)"]
    end

    subgraph Core["Threatshield Backend (Rust Modular Monolith)"]
        Api["threatshield-api (Axum 0.7 Live Routes, JWT, Rate Limit, /metrics)"]
        Auth["threatshield-auth (Argon2id + JWT Family Rotation)"]
        CallEng["threatshield-call-engine"]
        SmsEng["threatshield-sms-engine (+ UrlAnalyzer)"]
        MalEng["threatshield-malware-engine (Safe ZIP + YARA)"]
        PrivEng["threatshield-privacy-engine"]
        IntelEng["threatshield-threat-intelligence"]
        RiskEng["threatshield-risk-engine (0-100)"]
        DbCrate["threatshield-database (models, repositories, cache)"]
    end

    subgraph Isolated["Isolated Analysis Zone (internal: true)"]
        Worker["threatshield-worker (No HTTP Port, cap_drop ALL, Limits)"]
        Static["Safe Static Parser: SHA-256, Central Dir, YARA, No Exec"]
    end

    subgraph Data["Data, Observability & External Services"]
        PG["PostgreSQL 16 (18 Tables)"]
        RD["Redis 7 (Cache, Rate Limit, Queue, Heartbeat)"]
        S3["S3-Compatible Storage (MinIO Dev / Quarantined APKs)"]
        Mon["Prometheus + Grafana (5 Dashboards)"]
        Feeds["Safe Browsing / URLhaus / PhishTank / VirusTotal (opt)"]
    end

    UI --> RoomDb
    UI --> Net
    Sync --> Net
    Sync --> RoomDb
    CallSvc --> RoomDb
    SmsMod --> RoomDb
    ApkMod --> RoomDb
    VpnSvc --> RoomDb
    Net -->|"HTTPS /api/v1"| Nginx
    Nginx --> Api
    Api --> Auth
    Api --> CallEng
    Api --> SmsEng
    Api --> MalEng
    Api --> PrivEng
    Api --> IntelEng
    CallEng --> RiskEng
    SmsEng --> RiskEng
    MalEng --> RiskEng
    PrivEng --> RiskEng
    Api --> DbCrate
    DbCrate --> PG
    DbCrate --> RD
    Api --> S3
    RD -.->|"BLPOP threatshield:queue:malware_scans"| Worker
    Worker --> Static
    Worker --> S3
    Worker --> PG
    Mon -->|"Internal Scrape api:8080/metrics"| Api
    IntelEng --> Feeds
```

## 2. The 15 Logical Modules Mapped to Workspace Crates

| # | Logical Module | Workspace Crate / Component | Implemented Capability |
| --- | --- | --- | --- |
| 1 | API Gateway | `backend/api` (`threatshield-api`) + `infrastructure/nginx/threatshield.conf` | Live Axum 0.7 routes, Tower middleware (`TraceLayer`, `RequestId`, body limit, timeout, CORS), JWT Bearer extractor, Redis rate limiter, external `/metrics` denial |
| 2 | Authentication | `backend/auth` (`threatshield-auth`) | Argon2id password hashing/verification, password strength validation, JWT access/refresh claims, SHA-256 refresh-token family rotation & reuse detection |
| 3 | Device Management | `backend/api/src/routes/devices.rs` + `backend/database` (`devices`, `user_settings`) | `GET/POST /api/v1/devices`, `GET/PUT /api/v1/settings` |
| 4 | Call Protection | `backend/call-engine` + `backend/api/src/routes/calls.rs` + `android/call-protection` | E.164 normalization, reputation + prefix heuristics, user whitelist/blacklist (`user_phone_lists`), `CallScreeningService` + `CallProtectionRepository` |
| 5 | SMS Protection | `backend/sms-engine` + `backend/api/src/routes/sms.rs` + `android/sms-protection` | URL extractor, immediate privacy-first redaction (zero raw SMS persistence), banking/OTP/delivery phishing heuristics, `SmsProtectionHelper` |
| 6 | Malware Analysis | `backend/malware-engine` + `backend/worker` + `android/malware-scanner` | Pure-Rust safe ZIP central-directory/entry inspector (zip-bomb guard, no disk extraction/execution), lightweight YARA-style matcher (ASCII/UTF-16/hex), SHA-256, `SafeApkArchiveInspector` |
| 7 | Spyware Detection | `backend/privacy-engine` + Android `:app` (`SpywareDetection` screen) | Known spyware package/indicator database interface & capability heuristics (platform-bounded) |
| 8 | Privacy Analysis | `backend/privacy-engine` + `backend/api/src/routes/privacy.rs` + `android/privacy-monitor` | Suspicious permission-combination breakdown, RFC 1035 DNS-only `DnsPacketParser` + `ThreatshieldVpnService` (no TLS/HTTPS interception) |
| 9 | URL Reputation | `backend/sms-engine` (`UrlAnalyzer`) + `backend/api/src/routes/sms.rs` + `url_reputation`/`domain_reputation` | Standalone URL analyzer (typosquatting, suspicious TLDs, IP literals, punycode, credential-in-URL, phishing paths) + DB/Redis cache |
| 10 | Threat Intelligence | `backend/threat-intelligence` + `backend/api/src/routes/intelligence.rs` | Live `reqwest` adapters for Google Safe Browsing v4, URLhaus, PhishTank, and optional VirusTotal v3 (returns explicit `NotConfigured` if key absent) |
| 11 | Risk Scoring | `backend/risk-engine` (`threatshield-risk-engine`) | Pure, deterministic `0–100` multi-indicator risk engine shared across all analysis engines |
| 12 | Threat Reporting | `backend/api` + `backend/database` (`threat_reports`, `security_events`) | Community/user threat report ingestion, phone report aggregation, redacted security event logging |
| 13 | Notification Management | `backend/database` (`notifications` table) + `backend/api/src/routes/dashboard.rs` | Persistent per-user notification schema & retrieval tied to security events |
| 14 | Database Management | `backend/database` (`models.rs`, `repositories.rs`, `cache.rs`) + migrations `0001` & `0002` | Runtime SQLx PostgreSQL repositories (18 tables), Redis cache/queue/rate-limit/heartbeat helpers, migration runner |
| 15 | Background Job Processing | `backend/worker` (`src/queue.rs`, `src/storage.rs`, `main.rs`) + `scan_jobs` | Redis `BLPOP` consumer, DB job claiming/completion/failure, bounded semaphore, timeout, S3/dev-dir object reader, heartbeat telemetry, SIGINT/SIGTERM shutdown |

## 3. Unified Risk Scoring Engine (`threatshield-risk-engine`)

Every engine emits normalized `Indicator` records and delegates final classification to `RiskEngine::evaluate`.

- **Score Scale:** `0–100` (`u8`, clamped at `100`)
- **Thresholds (default `RiskThresholds`):**
  - `0–29`: `RiskLevel::Low`
  - `30–69`: `RiskLevel::Suspicious`
  - `70–100`: `RiskLevel::High`
- **Multi-Indicator Policy:** A **single indicator alone cannot classify `High` risk**. Fewer than 2 independent indicators/sources cap the score strictly below `high_min` (max `69` under defaults) with `ConfidenceLevel::Low`.
- **Output (`RiskAssessment`):** `score`, `level`, `category`, `confidence`, `reasons`, `recommended_action`, `indicator_count`.

## 4. Complete API Surface (`backend/api`)

All required `/api/v1` endpoints are implemented as live Axum 0.7 handlers (no remaining `501` stubs).

| Group | Routes | Purpose |
| --- | --- | --- |
| Probes & Metrics | `GET /health/live`, `GET /health/ready`, `GET /metrics` | Liveness, readiness, and internal Prometheus exposition (Nginx blocks external `/metrics`) |
| Auth | `POST /api/v1/auth/{register,login,refresh,logout}` | Argon2id signup/login, JWT pair, rotating refresh tokens with reuse detection |
| Devices & Settings | `GET/POST /api/v1/devices`, `GET/PUT /api/v1/settings` | Device enrollment and per-user protection/privacy settings |
| Calls | `POST /api/v1/calls/analyze`, `GET /api/v1/calls/reputation`, `POST /api/v1/calls/report`, `GET/POST/DELETE /api/v1/calls/lists` | Call screening analysis, phone reputation, reporting, whitelist/blacklist management |
| SMS & URLs | `POST /api/v1/sms/analyze`, `POST /api/v1/urls/analyze` | Redacted SMS phishing analysis (no raw body stored) & standalone URL reputation |
| Malware | `POST /api/v1/malware/scan`, `GET /api/v1/malware/scan/:scan_id`, `GET /api/v1/malware/signatures` | Magic-byte/size validation, SHA-256 lookup, S3 upload, async worker enqueue (`202 Accepted`), status polling |
| Privacy | `POST /api/v1/privacy/analyze`, `GET /api/v1/privacy/reports` | Permission-combination & spyware indicator evaluation with Android limitation metadata |
| Threat Intel | `GET /api/v1/intelligence/{version,updates}`, `POST /api/v1/intelligence/sync` | Feed version check, delta list, and configured-source sync trigger |
| Dashboard | `GET /api/v1/dashboard/{overview,threats,history}` | Aggregated threat stats, paginated security events, notifications, scan history |

## 5. Key Sequence Flows

### 5.1 Isolated Malware APK Static Scan Flow

```mermaid
sequenceDiagram
    participant App as "Android Client"
    participant API as "threatshield-api"
    participant S3 as "S3 Storage / MinIO"
    participant Redis as "Redis 7"
    participant Worker as "threatshield-worker (Isolated)"
    participant DB as "PostgreSQL 16"

    App->>API: "POST /api/v1/malware/scan (APK bytes or metadata)"
    API->>API: "Validate size limit & ZIP magic bytes (PK\\x03\\x04)"
    API->>DB: "Check known SHA-256 signature"
    API->>S3: "Upload quarantined artifact (encrypted, TTL policy)"
    API->>DB: "Insert scan_history + scan_jobs (status = queued)"
    API->>Redis: "RPUSH threatshield:queue:malware_scans"
    API-->>App: "202 Accepted (scan_id)"
    Worker->>Redis: "BLPOP threatshield:queue:malware_scans"
    Worker->>DB: "claim_next_scan_job (status = processing)"
    Worker->>S3: "Fetch APK bytes within strict size cap"
    Worker->>Worker: "Safe ZIP central-dir parse + YARA match + RiskEngine (no exec)"
    Worker->>DB: "complete_scan_job & update scan_history / app_reputation"
    App->>API: "GET /api/v1/malware/scan/:scan_id"
    API->>DB: "Read final RiskAssessment"
    API-->>App: "200 OK (score, level, category, confidence, reasons, action)"
```

### 5.2 Privacy-First SMS Phishing Analysis Flow

```mermaid
sequenceDiagram
    participant Sms as "Android LocalSmsAnalyzer"
    participant Room as "Room Offline DB"
    participant API as "threatshield-api"
    participant Eng as "sms-engine + risk-engine"
    participant DB as "PostgreSQL 16"

    Sms->>Sms: "Extract URLs (strip query params) & local heuristics"
    Sms->>Room: "Check cached domain/URL reputation offline"
    opt Online lookup allowed by user settings
        Sms->>API: "POST /api/v1/sms/analyze (redacted indicators + URLs only)"
        API->>Eng: "Redact immediately, score URLs & patterns via RiskEngine"
        API->>DB: "Log redacted security_events (no raw SMS text)"
        API-->>Sms: "Return RiskAssessment & RecommendedAction"
    end
    Sms-->>Sms: "Surface alert or allow locally"
```

## 6. Data, Redis & Metrics Contracts

### 6.1 PostgreSQL 16 (18 Tables)

- **`migrations/0001_initial_schema.sql` (14 tables):** `users`, `devices`, `user_settings`, `phone_reputation`, `url_reputation`, `domain_reputation`, `app_reputation`, `malware_signatures`, `threat_reports`, `security_events`, `scan_history`, `intelligence_sources`, `intelligence_updates`, `audit_logs`.
- **`migrations/0002_auth_sessions_and_jobs.sql` (4 tables):**
  - `refresh_tokens` — hashed tokens, `family_id` rotation/reuse tracking, device link, revocation timestamps.
  - `user_phone_lists` — per-user `whitelist` / `blacklist` E.164 entries (`UNIQUE(user_id, phone_e164)`).
  - `scan_jobs` — persistent async job queue metadata (`queued`, `processing`, `completed`, `failed`, attempts, locks, `storage_key`).
  - `notifications` — per-user threat alerts (`low`, `suspicious`, `high`, `info`) linked to `security_events`.

All tables use UUID primary keys, explicit foreign keys, `CHECK` constraints, `TIMESTAMPTZ`, and targeted indexes. **No table contains raw SMS content columns.**

### 6.2 Redis 7 Key Contract (`backend/database/src/cache.rs`)

| Purpose | Exact Key / Pattern |
| --- | --- |
| Phone cache | `threatshield:cache:phone:<e164>` |
| Domain cache | `threatshield:cache:domain:<domain>` |
| URL cache | `threatshield:cache:url:<sha256>` |
| Scan job queue | `threatshield:queue:malware_scans` (`RPUSH` / `BLPOP`) |
| Worker heartbeat | `threatshield:worker:heartbeat_ts` (60s TTL) |
| Worker active jobs | `threatshield:worker:active_jobs` (60s TTL) |
| Rate limiting | `threatshield:ratelimit:<key>:<bucket>` (`INCR` + `EXPIRE`) |

### 6.3 Prometheus Metrics Contract (`backend/api/src/metrics.rs`)

- `threatshield_http_requests_total`
- `threatshield_http_request_duration_seconds`
- `threatshield_auth_attempts_total`
- `threatshield_scans_submitted_total`
- `threatshield_threats_detected_total`
- `threatshield_rate_limited_total`
- `threatshield_worker_heartbeat_timestamp_seconds`
- `threatshield_worker_active_jobs`
- `threatshield_db_up`
- `threatshield_redis_up`

Nginx explicitly sets `deny all;` on `location = /metrics` so Prometheus scrapes `api:8080/metrics` internally only.

## 7. Android Client Architecture (`android/`)

Six Gradle modules under `com.threatshield.*`:

- `:app` — `ThreatshieldApp`, `MainActivity`, `Theme.kt` (dark navy `#070D1A`/`#0F1A2E`, green `#22C55E`, amber `#F59E0B`, red `#EF4444`), `ThreatshieldRoute.kt` (**13 implemented screens**: `Splash`, `Onboarding`, `PermissionSetup`, `SecurityDashboard`, `CallProtection`, `SmsProtection`, `MalwareScanner`, `SpywareDetection`, `PrivacyMonitor`, `NetworkProtection`, `ThreatHistory`, `ScanReports`, `Settings`), `ThreatshieldViewModel`, `ThreatshieldRepository`, `ThreatIntelSyncWorker` (`WorkManager`), Retrofit/OkHttp (`ThreatshieldApi.kt`, `ApiModels.kt`, `AuthInterceptor.kt`, `TokenRefreshAuthenticator.kt`), `network_security_config.xml`.
- `:call-protection` — `ThreatshieldCallScreeningService` + `CallProtectionRepository` + JUnit tests.
- `:sms-protection` — `LocalSmsAnalyzer` + `SmsProtectionHelper` + JUnit tests.
- `:malware-scanner` — `SafeApkArchiveInspector` (pure-JVM ZIP entry/zip-bomb guard, no execution) + `ApkMetadataInspector` + JUnit tests.
- `:privacy-monitor` — `PrivacyRiskEvaluator` + `DnsPacketParser` (minimal RFC 1035 DNS-only parser + synthetic `NXDOMAIN`) + `ThreatshieldVpnService` + JUnit tests.
- `:local-threat-db` — Room `ThreatDatabase` (phone reputation, domain blocklist, app reputation, threat history, user phone lists, scan reports) + `ThreatPreferencesRepository` (DataStore).

## 8. Infrastructure, Monitoring & Testing

- **Containers:** Multi-stage non-root `Dockerfile.api` and `Dockerfile.worker` (no `EXPOSE`), `docker-compose.yml` (hardened prod stack with isolated `worker_internal` network and optional S3/intel env vars), and `docker-compose.dev.yml` (local Postgres 16 + Redis 7 + MinIO S3 stack).
- **Monitoring:** `infrastructure/monitoring/prometheus.yml`, `alerts.yml` (API/DB/Redis down, stale worker heartbeat > 120s, elevated 5xx, auth failure/rate-limit spikes), and 5 Grafana dashboards (`overview.json`, `backend.json`, `security-analysis.json`, `infrastructure.json`, `deployments.json`).
- **CI/CD:** 5 workflows in `.github/workflows/` (`ci-backend.yml` validating both SQL migrations & all 18 tables, `ci-android.yml`, `security-scan.yml`, `docker-build.yml`, `deploy-production.yml`) plus `infrastructure/deployment/{deploy,rollback,healthcheck}.sh`.
- **Verification & Fixtures:** `scripts/validate-configs.py`, `tests/fixtures/` (synthetic RFC 2606 data + safe APK fixture generator), `tests/api/test_api_contract.py` (`--offline-static` & `--base-url`), and `tests/security/test_static_security.py`.
