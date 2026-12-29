# Threatshield Security Model

## 1. Security Objectives

1. **Protect Users Without Over-Collecting Data:** Zero raw SMS persistence, DNS-only VPN filtering (no TLS/HTTPS interception), and redacted structured logging.
2. **Contain Untrusted Input Parsing:** Treat every APK, ZIP header, DNS packet, URL, SMS string, phone number, and external feed payload as hostile.
3. **Prevent False-Confidence Failures:** Enforce multi-indicator risk scoring, fail closed on auth/config errors, and return explicit `NotConfigured` when optional threat-intel API keys are absent.
4. **Defense in Depth Across Deployment:** Isolate the malware worker, drop Linux capabilities, run non-root containers, block external `/metrics`, scan images before push, and gate production deploys.

## 2. Trust Boundaries

```mermaid
flowchart TD
    Untrusted["Untrusted Zone: Public Internet, APKs, Calls, SMS, DNS, External Feeds"]
    Edge["Edge Boundary: Nginx TLS, Rate Limit, Body Cap, Deny /metrics"]
    App["Application Boundary: threatshield-api (JWT Bearer, Redis Rate Limit, Validated DTOs)"]
    Data["Data Boundary: PostgreSQL 16 (18 Tables), Redis 7, Encrypted S3"]
    Internal["Telemetry Boundary: Prometheus -> api:8080/metrics -> Grafana"]
    Sandbox["Strict Sandbox Boundary: threatshield-worker (No Ingress, cap_drop ALL, Limits)"]

    Untrusted -->|"TLS Only"| Edge
    Edge --> App
    App --> Data
    App -.->|"RPUSH Job Metadata Only"| Sandbox
    Sandbox -->|"Scoped S3 Read + DB Result Write"| Data
    Internal -.->|"Internal Network Only"| App
```

## 3. Threat Model (STRIDE Summary)

| Threat | Vector | Control / Mitigation |
| --- | --- | --- |
| **Spoofing** | Credential stuffing or stolen refresh tokens | Argon2id + password strength validation, short-lived JWT access tokens (`TokenKind::Access`), SHA-256 hashed rotating refresh tokens with `family_id` reuse detection revoking the entire family |
| **Tampering** | Malicious APK, crafted DNS packet, SQLi, mutable images | Pure-Rust bounds-checked ZIP central-dir inspector (zip-bomb guards), compressed-label-safe RFC 1035 DNS parser, parameterized runtime SQLx queries, `CHECK` constraints, immutable GHCR tags (git SHA/semver) |
| **Repudiation** | Unattributed auth/admin/sync/report actions | `audit_logs` table, structured JSON tracing with propagated `RequestId`, `threatshield_auth_attempts_total` metrics |
| **Information Disclosure** | Raw SMS/OTP leakage, public `/metrics`, private APK uploads, leaked secrets | Zero raw SMS DB columns, immediate SMS redaction, Nginx `deny all;` on `/metrics`, no secrets in repo/Dockerfiles, private APKs **never** auto-uploaded to public scanners, `network_security_config.xml` forbidding cleartext |
| **Denial of Service** | Zip bombs, oversized uploads, API floods, stalled workers | Nginx rate limiting & `client_max_body_size`, Tower body/timeout limits, Redis fixed-window rate limiter (`threatshield_rate_limited_total`), worker bounded semaphore/timeouts/CPU/mem limits, stale heartbeat alerts (>120s) |
| **Elevation of Privilege** | Parser exploit inside malware analyzer | Isolated `threatshield-worker` with no public HTTP port, non-root `threatshield` user, `cap_drop: [ALL]`, `no-new-privileges`, `read_only` rootfs where safe, zero APK execution |

## 4. Malware Analysis Worker Isolation Policy

1. **Static Analysis Only:** Pure-Rust ZIP central-directory/entry inspection (`SafeApkArchiveInspector` on Android, `threatshield-malware-engine` on backend), SHA-256 hashing, manifest/permission checks, and YARA-style literal/UTF-16/hex pattern matching. **Never extract untrusted APKs to executable locations or execute APK/DEX/native code.**
2. **Network Isolation:** `worker` runs on an `internal: true` Docker network with zero published HTTP ports and zero inbound internet exposure.
3. **Least Privilege:** Non-root user `threatshield`, `cap_drop: [ALL]`, `no-new-privileges: true`, explicit `mem_limit`/`cpus` caps, bounded concurrency semaphore, and per-job timeouts.
4. **Private Sample Handling:** Quarantined APKs live in S3-compatible storage (MinIO in dev) with TTL expiration and are **never** uploaded to VirusTotal or any public scanner. Only hashes/URLs may be queried if optional VirusTotal lookup is configured.

## 5. Secrets, Privacy & Logging Policy

- All secrets (`JWT_SECRET`, `DATABASE_URL`, `REDIS_URL`, S3 keys, registry tokens, VPS SSH keys, threat-intel keys) come exclusively from environment variables or GitHub Secrets; `.env.example` holds placeholders only.
- Production API fails fast if `JWT_SECRET` is missing or too short.
- **Never log:** passwords, Argon2 hashes, JWT access/refresh tokens, API keys, raw SMS bodies, or personal contact lists.
- `tests/security/test_static_security.py` continuously checks for zero hardcoded secrets, zero raw SMS SQL columns, zero `.unwrap()`/`.expect()` in non-test Rust code, zero APK execution patterns, Dockerfile non-root/no-`EXPOSE` worker rules, zero TLS interception flags in `VpnService`, and zero private APK uploads in CI workflows.

## 6. CI/CD Supply-Chain & Deployment Security

- `.github/workflows/ci-backend.yml`: `cargo fmt --check`, `cargo clippy -- -D warnings`, unit/integration tests, applies **both** SQL migrations and verifies all **18 tables**, runs `cargo audit`.
- `.github/workflows/security-scan.yml`: CodeQL (`rust`, `java-kotlin`, `actions`), Trivy FS & container scans (fail on CRITICAL), `cargo-audit`, Gitleaks secret scan.
- `.github/workflows/docker-build.yml`: Multi-stage builds, non-root `threatshield` verification, Trivy scan before GHCR push, immutable SHA/semver tags.
- `.github/workflows/deploy-production.yml`: Runs only on trusted `main` pipelines (never untrusted PRs), requires GitHub Environment `production` approval, validates Compose config, applies migrations safely, verifies API/DB/Redis/worker health, and auto-rolls back on failure.
