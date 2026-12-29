# Threatshield Technical Decisions (ADR Summary)

This document captures the Architecture Decision Records (ADRs) guiding Threatshield across Phases 1–12.

---

## ADR-001: Standardized Repository Name (`Threatshield` at Root)

- **Decision:** Standardize on **Threatshield** and place `backend/`, `android/`, `infrastructure/`, `.github/workflows/`, `docs/`, `scripts/`, and `tests/` directly at the repository root (replacing earlier `sentinelshield/` drafts).
- **Consequences:** Consistent namespaces (`threatshield-*` in Rust, `com.threatshield.*` in Kotlin) and unified CI path filters.

## ADR-002: Rust Modular Monolith + Isolated Worker Binary

- **Decision:** Keep the core backend in one Rust Cargo workspace (Axum 0.7, Tokio, SQLx 0.8 runtime queries, Tower, Reqwest 0.12, Tracing) with strict crate boundaries, plus one physically separate isolated worker binary (`backend/worker`).
- **Consequences:** Compile-time contract sharing without microservice drift, while isolating untrusted APK parsing inside disposable containers.

## ADR-003: Pure-Rust Safe ZIP/YARA Static Analysis (Never Execute APKs)

- **Decision:** Inspect APK bytes in-memory using a bounds-checked pure-Rust ZIP central-directory/entry parser (with entry-count and compression-ratio zip-bomb guards) and a lightweight YARA-style literal/UTF-16/hex matcher inside `backend/malware-engine` and `android/malware-scanner` (`SafeApkArchiveInspector`). Run remote analysis only in `backend/worker` on an `internal: true` network with `cap_drop: [ALL]`, `no-new-privileges`, `read_only`, and zero public HTTP ports. **Never extract to executable paths or execute untrusted APKs.**
- **Consequences:** Dramatically reduces parser blast radius and removes unsafe external shelling from core services.

## ADR-004: Multi-Indicator Risk Scoring Engine (`0–100`)

- **Decision:** Centralize scoring in `threatshield-risk-engine` (`0–29` Low, `30–69` Suspicious, `70–100` High). Enforce a **hard multi-indicator policy**: a single indicator alone cannot classify `High` risk (capped strictly below `high_min`, max `69` under defaults, with `ConfidenceLevel::Low`).
- **Consequences:** Consistent, explainable verdicts across Call, SMS, URL, Malware, and Privacy engines.

## ADR-005: Privacy-First Data Minimization (No Raw SMS Persistence)

- **Decision:** Run URL extraction and query-stripping redaction on-device first (`:sms-protection`) and immediately on ingress (`backend/sms-engine`). All 18 PostgreSQL tables intentionally omit raw SMS message body columns.
- **Consequences:** Reduces breach liability and aligns with Play policy expectations for SMS handling.

## ADR-006: DNS-Only `VpnService` with Minimal RFC 1035 Parser (No TLS Interception)

- **Decision:** Implement `DnsPacketParser.kt` in `:privacy-monitor` to parse IPv4/UDP DNS queries with compressed-label safety checks and return synthetic `NXDOMAIN` responses for blocked domains. **Never** install a custom root CA or intercept private HTTPS/TLS traffic.
- **Consequences:** Protects user privacy and avoids breaking certificate-pinned banking/messaging apps.

## ADR-007: Argon2id + Short-Lived JWTs + Refresh-Token Family Rotation

- **Decision:** Hash passwords with Argon2id (OS CSPRNG salt) and password-strength validation. Issue short-lived JWT access tokens and rotating refresh tokens stored only as SHA-256 hashes in `refresh_tokens` with `family_id` tracking so token reuse revokes the entire family.
- **Consequences:** Limits replay impact and keeps zero plaintext tokens/passwords at rest.

## ADR-008: Runtime SQLx Queries Over Compile-Time `query!` Macros

- **Decision:** Use runtime `sqlx::query` / `sqlx::query_as` with explicit `FromRow` models in `backend/database/src/models.rs` and `repositories.rs` instead of compile-time `query!` macros.
- **Consequences:** Avoids requiring a live DB or checked-in `.sqlx` offline cache for builds; schema/column alignment is verified by CI migration checks and static audits.

## ADR-009: PostgreSQL 16 (18 Tables) + Redis 7 + S3-Compatible Storage (MinIO in Dev)

- **Decision:** PostgreSQL 16 stores relational truth (14 core tables + `refresh_tokens`, `user_phone_lists`, `scan_jobs`, `notifications`); Redis 7 handles caching, rate limiting, `threatshield:queue:malware_scans`, and worker heartbeats; S3-compatible object storage (MinIO via `docker-compose.dev.yml` locally) holds encrypted, short-TTL quarantined APKs.
- **Consequences:** Proven, self-hostable stack without cloud vendor lock-in.

## ADR-010: Honest Threat-Intelligence Degradation (`NotConfigured` Over Fake Hits)

- **Decision:** `threatshield-threat-intelligence` implements real `reqwest` adapters for Google Safe Browsing v4, URLhaus, PhishTank, and optional VirusTotal v3 (hash/URL lookups only — private APKs are **never** auto-uploaded). Missing optional API keys return structured `IntelError::NotConfigured`, never fabricated threat hits.
- **Consequences:** Safe operation out of the box without API keys and zero false confidence.

## ADR-011: Internal-Only Prometheus `/metrics` & Dedicated Grafana Dashboards

- **Decision:** Serve Prometheus text metrics at `/metrics` directly from `threatshield-api` with live DB/Redis/worker heartbeat gauges, block external access via Nginx `deny all;`, and ship 4 focused Grafana dashboards (`backend`, `security-analysis`, `infrastructure`, `deployments`) plus `overview`.
- **Consequences:** Full operational visibility without exposing internal telemetry to the public internet.

## ADR-012: Gated Immutable-Tag Deployments & Safe Synthetic Test Fixtures

- **Decision:** Build separate GHCR images tagged by git SHA/semver, scan with Trivy before push, require CI + 18-table migration checks + GitHub Environment `production` approval before SSH deploy, auto-rollback on failed health checks, and keep `tests/fixtures/` strictly limited to RFC 2606 domains and synthetic non-malicious APK/SMS/phone fixtures.
- **Consequences:** Reproducible releases and safe testing in any environment.
