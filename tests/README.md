# Threatshield Test Suite

This directory holds safe synthetic fixtures, offline contract validators, static security audits, and optional live HTTP smoke tests.

> **Environment honesty:** Static Python tests require only Python 3 stdlib and can run anywhere. Rust (`cargo`), Docker, and Android (`gradle`/SDK) test layers require those toolchains to be installed (or executed in GitHub Actions CI).

## Layout

- `fixtures/` — Non-malicious, synthetic test data:
  - `spam_numbers.json`: benign, whitelisted, blacklisted, spam, and fraud E.164 cases (`+15550100xxx`, `+441632960xxx`).
  - `phishing_urls.json`: safe, suspicious, phishing, and malicious-domain cases strictly using RFC 2606 domains (`.example`, `.invalid`, `.test`, `example.com`, `example.org`) and RFC 5737 test IP (`192.0.2.10`).
  - `sms_samples.json`: benign, OTP, fake banking, delivery scam, and urgency lures with expected redaction checks.
  - `privacy_apps.json`: Android permission-combination cases (benign flashlight, tracker, single-indicator guardrail, high-risk spyware combo).
  - `generate_safe_apk_fixture.py`: builds tiny harmless ZIP (`PK\x03\x04`) marker archives and an invalid non-ZIP file (no DEX, native code, or malware).
- `api/test_api_contract.py` — Offline static route/DTO contract checker (`--offline-static`) and optional live HTTP smoke suite (`--base-url`).
- `security/test_static_security.py` — Repository-wide static security audit (secrets, SQL raw SMS columns, Rust panics, APK execution bans, Dockerfile hardening, VPN MITM bans, CI scanner bans).
- `security/SECURITY_TEST_PLAN.md` — Full security verification matrix across static and dynamic layers.

## Quick Start (Python 3 Only — Works Now)

```bash
# 1. Verify safe synthetic APK fixture generator in a temp directory
python tests/fixtures/generate_safe_apk_fixture.py --self-test

# 2. Verify all 20 /api/v1 endpoints, /health/*, /metrics, zero 501 stubs, and Rust↔Kotlin DTO alignment
python tests/api/test_api_contract.py --offline-static

# 3. Run static security audit across the repository
python tests/security/test_static_security.py
```

## Optional Live API Smoke Tests (When Stack Is Running)

Start the dev stack (requires Docker):

```bash
docker compose -f infrastructure/docker/docker-compose.dev.yml up -d
# Apply migrations 0001 + 0002, then start api & worker
python tests/api/test_api_contract.py --base-url http://127.0.0.1:8080
```

If no server is reachable, `--base-url` exits cleanly after reporting `SKIPPED`.

To generate local APK marker files for manual upload tests (do not commit generated binaries):

```bash
python tests/fixtures/generate_safe_apk_fixture.py --output-dir tests/fixtures/generated
```

## Backend Tests (When Rust Toolchain Is Installed)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Android Tests (When JDK + Gradle + Android SDK Are Installed)

```bash
cd android
./gradlew testDebugUnitTest lintDebug
```

## Config Validation

```bash
python scripts/validate-configs.py
```
