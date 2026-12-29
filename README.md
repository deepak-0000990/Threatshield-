<<<<<<< HEAD
# Threatshield

**Threatshield** is a Rust-based Android anti-malware, anti-spyware, call/SMS phishing defense, and privacy protection platform.

> **Repository Naming Note:** Earlier design drafts referenced a nested `sentinelshield/` root folder. This repository standardizes on the project name **Threatshield** directly at the repository root so backend, Android, infrastructure, CI/CD, tests, and documentation share one clean workspace.

## Implementation Status & Honest Toolchain Disclosure

All **12 roadmap phases** are **implemented in source and statically verified** (pending live compilation, runtime integration execution, and VPS deployment once toolchains are installed or CI runs).

| Tool | Local Environment Status | Impact |
| --- | --- | --- |
| `git` | Available | Repository & version control ready |
| `python` 3.14 | Available | Runs `scripts/validate-configs.py`, `tests/api/test_api_contract.py --offline-static`, and `tests/security/test_static_security.py` |
| `node` | Available | Runs the standalone zero-dependency `web/` dashboard (`server.mjs`) and its `node --test` suite |
| `rustc` / `cargo` (1.82+) | **Not installed locally** | Rust builds, `clippy`, and `cargo test` have **not** been run locally; run in CI or after installing `rustup` |
| `docker` / Compose | **Not installed locally** | Container builds, MinIO dev stack, & local orchestration must run on a Docker host or CI |
| `java` (JDK 17) / `gradle` / Android SDK | **Not installed locally** | Android lint, unit tests, and APK builds must run in Android Studio or CI |

> **Verification Honesty:** No Rust compilation, Gradle APK build, Docker image build, or live VPS deployment test has been claimed as passing on this workstation. Local verification covers config hygiene, static security audits, and API contract checks via Python 3 stdlib scripts.

## Key Capabilities

- **Call Protection:** On-device `CallScreeningService` backed by local Room reputation + whitelist/blacklist precedence (`whitelist > blacklist > high-risk reputation > unknown`) and live `/api/v1/calls/*` endpoints.
- **SMS Phishing & URL Defense:** Privacy-first on-device heuristic & URL extraction (raw SMS bodies are **never** persisted to backend databases; only redacted/hashed indicators are analyzed and logged), plus standalone `UrlAnalyzer` with typosquatting, punycode, IP-literal, and phishing-path checks.
- **Static Malware Analysis:** Pure-Rust safe ZIP central-directory/entry inspector with zip-bomb guards (no disk extraction, **zero execution**), lightweight YARA-style rule matcher (ASCII/UTF-16/hex patterns), SHA-256 hashing, manifest/permission scoring, and S3/Redis-queued processing in **isolated, disposable, resource-limited workers** (`backend/worker`).
- **Spyware & Privacy Monitoring:** Permission-combination scoring, known spyware metadata indicators, detailed risk breakdowns, and honest platform-bounded visibility into device risks.
- **DNS-Level Network Protection:** Android `VpnService` wired with a minimal RFC 1035 DNS-only IPv4/UDP packet parser (`DnsPacketParser.kt`) emitting synthetic `NXDOMAIN` responses for blocked domains — **with zero private TLS/HTTPS interception**.
- **Threat Intelligence Aggregation:** Live `reqwest` adapters for Google Safe Browsing v4, URLhaus, PhishTank, and optional VirusTotal v3 (hash/URL lookup only — private APKs are **never** auto-uploaded to public scanners). Returns explicit `NotConfigured` status when optional keys are absent rather than fabricated results.
- **Explainable Multi-Indicator Risk Scoring:** Unified `0–100` scoring engine (`0–29` Low, `30–69` Suspicious, `70–100` High) that enforces a multi-indicator requirement before classifying `High` risk and returns category, confidence, human-readable reasons, and recommended actions.
- **Production Operations & Observability:** Live Prometheus `/metrics` (blocked externally via Nginx `deny all;`), 4 dedicated Grafana dashboards (`backend`, `security-analysis`, `infrastructure`, `deployments`) + `overview`, MinIO local dev stack, immutable-tag CI/CD deploys with automatic rollback.

## Architecture at a Glance

```mermaid
flowchart TD
    Android["Android Client (Kotlin + Compose + Room + WorkManager + DNS-Only VPN)"]
    Nginx["Nginx Reverse Proxy (TLS, Rate Limit, Blocks /metrics)"]
    Api["Threatshield API (Rust / Axum 0.7 Live Handlers + JWT + Rate Limit)"]
    Pg["PostgreSQL 16 (18 Tables: 0001 + 0002 Migrations)"]
    Redis["Redis 7 (Cache, Rate Limit, Queue, Worker Heartbeat)"]
    S3["S3-Compatible Storage (MinIO Dev / Encrypted Quarantined APKs)"]
    Worker["Isolated Malware Worker (Safe ZIP + YARA, No HTTP Port)"]
    Intel["Threat Intel Feeds (Safe Browsing, URLhaus, PhishTank, VirusTotal opt)"]

    Android -->|"HTTPS / JSON (/api/v1)"| Nginx
    Nginx --> Api
    Api --> Pg
    Api --> Redis
    Api --> S3
    Api -.->|"RPUSH threatshield:queue:malware_scans"| Redis
    Redis -.->|"BLPOP ScanJob"| Worker
    Worker --> S3
    Worker --> Pg
    Api --> Intel
```

For full module mappings, API endpoints, exact Redis/Prometheus contracts, and data flows, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Repository Structure

```text
.
├── .dockerignore
├── .env.example                 # Template env vars (S3, rate limit, intel keys, no real secrets)
├── .gitignore
├── Cargo.toml                   # Rust workspace (10 crates, edition 2021, MSRV 1.82)
├── README.md
├── .github/workflows/           # CI (18-table DB checks), security scans, Docker build, gated deploy
│   ├── ci-backend.yml
│   ├── ci-android.yml
│   ├── security-scan.yml
│   ├── docker-build.yml
│   └── deploy-production.yml
├── android/                     # Kotlin + Jetpack Compose modular Android app (6 modules)
│   ├── app/                     # Retrofit/OkHttp auth refresh, ViewModel, WorkManager sync, 13 screens
│   ├── call-protection/         # CallScreeningService + CallProtectionRepository + JUnit tests
│   ├── sms-protection/          # LocalSmsAnalyzer + SmsProtectionHelper + JUnit tests
│   ├── malware-scanner/         # SafeApkArchiveInspector + ApkMetadataInspector + JUnit tests
│   ├── privacy-monitor/         # PrivacyRiskEvaluator + DnsPacketParser + VpnService + JUnit tests
│   └── local-threat-db/         # Room offline DB (incl. phone lists & scan reports) + DataStore repo
├── backend/                     # Rust modular monolith + isolated worker
│   ├── api/                     # threatshield-api (Axum 0.7 live routes, JWT/rate-limit, /metrics)
│   ├── auth/                    # threatshield-auth (Argon2id + JWT + token-family rotation)
│   ├── call-engine/             # threatshield-call-engine (E.164 + reputation heuristics)
│   ├── sms-engine/              # threatshield-sms-engine (SMS redaction + standalone UrlAnalyzer)
│   ├── malware-engine/          # threatshield-malware-engine (safe ZIP inspector + YARA matcher)
│   ├── privacy-engine/          # threatshield-privacy-engine (permission combos + spyware DB)
│   ├── threat-intelligence/     # threatshield-threat-intelligence (Safe Browsing/URLhaus/PhishTank/VT)
│   ├── risk-engine/             # threatshield-risk-engine (0-100 multi-indicator engine)
│   ├── database/                # threatshield-database + models/repositories/cache + 2 SQL migrations
│   └── worker/                  # threatshield-worker (Redis BLPOP + S3 reader + isolated analysis)
├── docs/                        # Architecture, ADRs, roadmap, security & Android limits
│   ├── ARCHITECTURE.md
│   ├── TECH_DECISIONS.md
│   ├── ROADMAP.md
│   ├── SECURITY_MODEL.md
│   └── ANDROID_LIMITATIONS.md
├── infrastructure/
│   ├── docker/                  # Dockerfile.api, Dockerfile.worker, docker-compose.yml, docker-compose.dev.yml
│   ├── nginx/                   # threatshield.conf (TLS, headers, upload limits, deny /metrics)
│   ├── monitoring/              # Prometheus config/alerts + 5 Grafana dashboards
│   └── deployment/              # deploy.sh, rollback.sh, healthcheck.sh
├── scripts/
│   └── validate-configs.py      # Local Python validator for YAML/JSON/Dockerfile/Nginx/metrics hygiene
├── tests/                       # Safe RFC 2606 fixtures, API contract & static security audit suites
│   ├── README.md
│   ├── fixtures/                # spam_numbers, phishing_urls, sms_samples, privacy_apps, safe APK gen
│   ├── api/                     # test_api_contract.py (--offline-static / --base-url)
│   └── security/                # test_static_security.py + SECURITY_TEST_PLAN.md
└── web/                         # Standalone zero-dependency Node 24 ES-modules web dashboard
    ├── README.md
    ├── package.json             # Zero external npm dependencies
    ├── server.mjs               # Static server + /api/* & /health/* reverse proxy with strict CSP
    ├── Dockerfile               # Minimal non-root nginx:1.27-alpine static image
    ├── nginx.conf               # Proxies /api/v1/ & /health/ to api:8080 (denies /metrics)
    ├── public/                  # Semantic HTML5, dark-navy CSS3, ES2022 SPA modules (11 views)
    └── tests/                   # analyzers.test.mjs & server.smoke.mjs (node --test)
```

## Local Verification (Works Today Without Rust/Docker/Android SDK)

```powershell
python scripts/validate-configs.py
python tests/api/test_api_contract.py --offline-static
python tests/security/test_static_security.py

# Web dashboard (zero external dependencies, Node.js 24+)
node --check web/server.mjs web/public/js/api.js web/public/js/local-analyzers.js web/public/js/components.js web/public/js/app.js
node --test web/tests/analyzers.test.mjs web/tests/server.smoke.mjs
```

## Build, Dev Stack & Test Commands (Once Toolchains Are Installed)

```powershell
# Local Dev Stack (PostgreSQL 16 + Redis 7 + MinIO S3-compatible storage)
docker compose -f infrastructure/docker/docker-compose.dev.yml up -d

# Backend (requires Rust 1.82+)
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Live API Contract Smoke Check (when API is running)
python tests/api/test_api_contract.py --base-url http://127.0.0.1:8080

# Android (requires JDK 17 + Android SDK)
cd android
./gradlew lint testDebugUnitTest assembleDebug

# Production Compose Validation (requires Docker)
docker compose -f infrastructure/docker/docker-compose.yml config
```

## Prerequisites & Environment Configuration

1. **Rust Toolchain (MSRV 1.82+):** `rustup`, `cargo`, `rustfmt`, `clippy`, and `cargo-audit`.
2. **Docker Engine & Compose v2:** Required for PostgreSQL 16, Redis 7, MinIO dev stack, Nginx, Prometheus, Grafana, and isolated worker testing.
3. **Android Development Kit:** JDK 17, Android Studio / Android SDK (matching `android/gradle/libs.versions.toml`), and Gradle wrapper.
4. **Python 3.11+:** Runs local validators, test suites, and safe fixture generator.

Copy `.env.example` to `.env` (never commit `.env`) and populate strong generated secrets (`JWT_SECRET`, `DATABASE_URL`, `REDIS_URL`), optional S3 settings (`S3_ENDPOINT`, `S3_BUCKET`, `S3_REGION`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`), rate/upload settings (`RATE_LIMIT_PER_MINUTE`, `ALLOWED_ORIGINS`, `API_MAX_UPLOAD_BYTES`), and optional threat-intelligence keys (`GOOGLE_SAFE_BROWSING_API_KEY`, `URLHAUS_AUTH_KEY`, `PHISHTANK_API_KEY`, `VIRUSTOTAL_API_KEY`).

## Documentation Index

- [Architecture & Module Mapping](docs/ARCHITECTURE.md) — System design, 15 logical modules, 20+ API routes, 18-table PostgreSQL schema, Redis & Prometheus contracts, sequence flows.
- [Technical Decisions (ADRs)](docs/TECH_DECISIONS.md) — Modular monolith rationale, pure-Rust safe APK parsing, worker isolation, DNS-only VPN, privacy choices.
- [12-Phase Roadmap](docs/ROADMAP.md) — Full 12-phase breakdown with honest source-complete vs. toolchain-pending status.
- [Security Model](docs/SECURITY_MODEL.md) — Threat model, worker sandboxing, auth/JWT family rotation, secret hygiene, privacy controls, CI/CD & static security gates.
- [Android Platform Limitations](docs/ANDROID_LIMITATIONS.md) — Honest documentation of OS sandboxing, Play policy restrictions, DNS-only VPN/SMS/Call limits, and spyware detection bounds.
- [Tests & Safe Fixtures](tests/README.md) — Offline contract checks, static security audits, and synthetic RFC 2606 fixtures.
- [Web Dashboard](web/README.md) — Standalone zero-dependency Node 24 ES-modules SPA, reverse proxy, Docker/Nginx config, and `node --test` suite.
=======
# Threatshield-
>>>>>>> afa97072791081d75b8f190836b1c4bf89123e67
