# Threatshield Security Test Plan

This document defines the security verification layers for Threatshield, distinguishing checks runnable immediately with Python 3 from checks requiring Rust, Docker, or Android toolchains.

## 1. Threat Model Focus Areas

| Area | Security Invariant | Verification Layer |
| --- | --- | --- |
| Secrets & Credentials | No real API keys, tokens, PEM private keys, or non-parameterized compose passwords in repo | `tests/security/test_static_security.py` + CI secret scan |
| SMS Privacy | Raw SMS bodies are analyzed transiently in memory and NEVER stored in SQL migrations, logs, or API responses | `test_static_security.py` + Rust/Android SMS unit tests using `tests/fixtures/sms_samples.json` |
| Panic Safety (Rust) | Zero `.unwrap()` / `.expect()` calls in non-test production Rust crates | `test_static_security.py` + `cargo clippy --all-targets -- -D warnings` |
| Malware Sandboxing | Untrusted APKs are validated passively (`PK\x03\x04`, size cap, zip-bomb guard, SHA-256, static manifest/YARA inspection) — NEVER executed in API, worker, or Android | `test_static_security.py` + `generate_safe_apk_fixture.py` + worker container tests |
| Container Isolation | Non-root `USER`, zero baked secrets, `threatshield-worker` has no `EXPOSE` port and runs on an internal-only Docker network | `test_static_security.py` + `scripts/validate-configs.py` |
| Network Privacy | Android `VpnService` is strictly DNS-level (RFC 1035 parser); zero HTTPS/TLS MITM interception or cleartext traffic in release | `test_static_security.py` + `DnsPacketParser` JUnit tests |
| Supply Chain / CI | CI workflows never upload private APKs to public malware scanners | `test_static_security.py` |
| Auth & Abuse Controls | Argon2id password hashing, JWT Bearer verification, refresh-token rotation + family reuse revocation, Redis rate limiting | Live API tests (`test_api_contract.py --base-url ...`) |

## 2. Automated Static Checks (Runnable Locally Now)

Requires only Python 3 stdlib:

```bash
python tests/security/test_static_security.py
python tests/api/test_api_contract.py --offline-static
python tests/fixtures/generate_safe_apk_fixture.py --self-test
```

## 3. Dynamic & Toolchain-Gated Checks (Pending Toolchain Installation / CI)

These checks have NOT been executed in environments lacking `rustc`/`cargo`, `docker`, or `java`/`gradle`/Android SDK:

1. **Authentication & Authorization**
   - Register weak password -> rejected (`400`/`422`).
   - Protected `/api/v1/*` routes without Bearer token -> `401`.
   - Refresh token rotation: replaying an already-rotated refresh token revokes the entire token family (`401`).
   - Audit log records login/logout/reuse events without storing tokens or passwords.
2. **SMS & URL Privacy Verification**
   - Submit every sample in `tests/fixtures/sms_samples.json` to `POST /api/v1/sms/analyze`.
   - Assert every `must_redact_substrings` entry (OTP digits, query params, emails) is absent from `redacted_preview` and DB rows.
   - Verify no raw URL query strings are persisted in `url_reputation`.
3. **Malware Upload & Worker Isolation**
   - Generate safe fixtures: `python tests/fixtures/generate_safe_apk_fixture.py --output-dir tests/fixtures/generated`.
   - Upload `invalid_not_a_zip.apk` -> rejected (`400`/`415`/`422`).
   - Upload `safe_benign_fixture.apk` -> returns `202 Accepted` with `scan_id`, processed asynchronously by `worker`.
   - Upload oversized payload (> `API_MAX_UPLOAD_BYTES`) -> rejected (`413`).
   - Confirm worker container cannot reach public ingress and exposes zero listening ports (`docker exec` / `ss -tulpn`).
4. **Rate Limiting & Metrics Exposure**
   - Exceed `RATE_LIMIT_PER_MINUTE` on `/api/v1/auth/login` -> returns `429 Too Many Requests` and increments `threatshield_rate_limited_total`.
   - Request `/metrics` through Nginx public listener -> `403 Forbidden` (`deny all;`).
   - Scrape `http://api:8080/metrics` internally -> `200 OK` Prometheus text format.
5. **Android Security Verification**
   - Run `./gradlew testDebugUnitTest lintDebug` in `android/`.
   - Confirm `network_security_config.xml` blocks cleartext traffic in release builds.
   - Confirm `DnsPacketParser` rejects malformed packets and never opens TLS sockets.
   - Confirm `ThreatshieldCallScreeningService` accesses no call audio.

## 4. Reporting Policy

Never include live malware, real phishing URLs, real phone numbers, or production credentials in test fixtures or bug reports. Use RFC 2606 domains (`.example`, `.invalid`, `.test`), RFC 5737 documentation IPs (`192.0.2.0/24`), and fictional phone ranges (`+15550100xxx`, `+441632960xxx`).
