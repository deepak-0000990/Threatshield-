#!/usr/bin/env python3
"""
Threatshield Infrastructure & CI/CD Configuration Validator.

Validates JSON, YAML, Dockerfiles, Docker Compose security controls (prod & dev),
GitHub Actions workflows, Nginx config (including /metrics deny rule), Prometheus
metric alignment across alerts & Grafana dashboards, and shell scripts without
requiring Docker, Rust, or Gradle to be installed locally.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    print("ERROR: PyYAML is required to validate YAML files.", file=sys.stderr)
    sys.exit(2)


ROOT = Path(__file__).resolve().parent.parent

REQUIRED_WORKFLOWS = [
    ".github/workflows/ci-backend.yml",
    ".github/workflows/ci-android.yml",
    ".github/workflows/security-scan.yml",
    ".github/workflows/docker-build.yml",
    ".github/workflows/deploy-production.yml",
]

REQUIRED_YAML_FILES = [
    *REQUIRED_WORKFLOWS,
    "infrastructure/docker/docker-compose.yml",
    "infrastructure/docker/docker-compose.dev.yml",
    "infrastructure/monitoring/prometheus.yml",
    "infrastructure/monitoring/alerts.yml",
    "infrastructure/monitoring/grafana/provisioning/datasources/prometheus.yml",
]

REQUIRED_JSON_FILES = [
    "infrastructure/monitoring/grafana/dashboards/overview.json",
    "infrastructure/monitoring/grafana/dashboards/backend.json",
    "infrastructure/monitoring/grafana/dashboards/security-analysis.json",
    "infrastructure/monitoring/grafana/dashboards/infrastructure.json",
    "infrastructure/monitoring/grafana/dashboards/deployments.json",
]

REQUIRED_DOCKERFILES = [
    "infrastructure/docker/Dockerfile.api",
    "infrastructure/docker/Dockerfile.worker",
]

REQUIRED_SHELL_SCRIPTS = [
    "infrastructure/deployment/deploy.sh",
    "infrastructure/deployment/rollback.sh",
    "infrastructure/deployment/healthcheck.sh",
]

REQUIRED_TABLES_18 = [
    "users",
    "devices",
    "user_settings",
    "phone_reputation",
    "url_reputation",
    "domain_reputation",
    "app_reputation",
    "malware_signatures",
    "threat_reports",
    "security_events",
    "scan_history",
    "intelligence_sources",
    "intelligence_updates",
    "audit_logs",
    "refresh_tokens",
    "user_phone_lists",
    "scan_jobs",
    "notifications",
]

REQUIRED_METRICS = [
    "threatshield_http_requests_total",
    "threatshield_http_request_duration_seconds",
    "threatshield_auth_attempts_total",
    "threatshield_scans_submitted_total",
    "threatshield_threats_detected_total",
    "threatshield_rate_limited_total",
    "threatshield_worker_heartbeat_timestamp_seconds",
    "threatshield_worker_active_jobs",
    "threatshield_db_up",
    "threatshield_redis_up",
]

SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "Potential AWS access key"),
    (r"ghp_[0-9A-Za-z]{36}", "Potential GitHub personal access token"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Embedded private key"),
    (
        r"(?i)postgres://[^:\s]+:(?!threatshield_ci_only_password|YOUR_|\$\{)[^@\s]{12,}@",
        "Potential hardcoded DB password",
    ),
]


class Validator:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.passed: list[str] = []

    def ok(self, msg: str) -> None:
        self.passed.append(msg)

    def fail(self, msg: str) -> None:
        self.errors.append(msg)

    def check_exists(self, rel: str) -> Path | None:
        p = ROOT / rel
        if not p.is_file():
            self.fail(f"Missing required file: {rel}")
            return None
        return p

    def validate_yaml_files(self) -> dict[str, object]:
        parsed: dict[str, object] = {}
        for rel in REQUIRED_YAML_FILES:
            p = self.check_exists(rel)
            if not p:
                continue
            try:
                data = yaml.safe_load(p.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    self.fail(f"YAML root must be a mapping: {rel}")
                else:
                    parsed[rel] = data
                    self.ok(f"YAML syntax valid: {rel}")
            except yaml.YAMLError as exc:
                self.fail(f"YAML parse error in {rel}: {exc}")
        return parsed

    def validate_json_files(self) -> None:
        for rel in REQUIRED_JSON_FILES:
            p = self.check_exists(rel)
            if not p:
                continue
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if not isinstance(data, dict) or not data.get("panels"):
                    self.fail(f"Grafana dashboard missing 'panels': {rel}")
                else:
                    self.ok(f"JSON syntax valid ({len(data['panels'])} panels): {rel}")
            except json.JSONDecodeError as exc:
                self.fail(f"JSON parse error in {rel}: {exc}")

    def validate_dockerfiles(self) -> None:
        for rel in REQUIRED_DOCKERFILES:
            p = self.check_exists(rel)
            if not p:
                continue
            content = p.read_text(encoding="utf-8")
            from_stages = re.findall(r"(?im)^FROM\s+", content)
            if len(from_stages) < 2:
                self.fail(f"{rel}: must be a multi-stage Dockerfile (>= 2 FROM stages)")
            if "rust:1.82-bookworm" not in content:
                self.fail(f"{rel}: expected rust:1.82-bookworm builder stage")
            if "debian:bookworm-slim" not in content:
                self.fail(f"{rel}: expected debian:bookworm-slim runtime stage")

            user_matches = re.findall(r"(?im)^USER\s+(\S+)", content)
            if not user_matches or user_matches[-1].lower() in {"root", "0", "0:0"}:
                self.fail(f"{rel}: must run as non-root USER")
            elif user_matches[-1] != "threatshield":
                self.fail(f"{rel}: expected final USER threatshield, got {user_matches[-1]}")

            if not re.search(r"(?im)^HEALTHCHECK\s+", content):
                self.fail(f"{rel}: missing HEALTHCHECK instruction")

            if rel.endswith("Dockerfile.worker") and re.search(r"(?im)^EXPOSE\s+", content):
                self.fail(f"{rel}: isolated worker must NOT expose any HTTP port")

            if rel.endswith("Dockerfile.api") and not re.search(r"(?im)^EXPOSE\s+8080\b", content):
                self.fail(f"{rel}: API Dockerfile should EXPOSE 8080")

            if re.search(r"(?im)^(ENV|ARG)\s+.*(SECRET|PASSWORD|TOKEN|API_KEY)=", content):
                self.fail(f"{rel}: potential secret baked into ENV/ARG")

            self.ok(f"Dockerfile hygiene valid: {rel}")

    def validate_dockerignore(self) -> None:
        p = self.check_exists(".dockerignore")
        if not p:
            return
        text = p.read_text(encoding="utf-8")
        for token in (".env", "target/", "*.apk", "android/"):
            if token not in text:
                self.fail(f".dockerignore missing expected exclusion: {token}")
        self.ok("Dockerignore hygiene valid: .dockerignore")

    def validate_compose(self, parsed_yaml: dict[str, object]) -> None:
        rel = "infrastructure/docker/docker-compose.yml"
        data = parsed_yaml.get(rel)
        if isinstance(data, dict):
            services = data.get("services", {})
            networks = data.get("networks", {})
            required_services = {"postgres", "redis", "api", "worker", "nginx", "prometheus", "grafana"}
            missing = required_services - set(services.keys())
            if missing:
                self.fail(f"{rel}: missing services: {sorted(missing)}")
            else:
                worker = services["worker"]
                if worker.get("ports"):
                    self.fail(f"{rel}: worker service must NOT publish ports")
                if "no-new-privileges:true" not in worker.get("security_opt", []):
                    self.fail(f"{rel}: worker must set security_opt no-new-privileges:true")
                if "ALL" not in worker.get("cap_drop", []):
                    self.fail(f"{rel}: worker must set cap_drop: [ALL]")
                if not worker.get("read_only"):
                    self.fail(f"{rel}: worker should set read_only: true")
                if not worker.get("mem_limit") or not worker.get("cpus"):
                    self.fail(f"{rel}: worker must define mem_limit and cpus")

                worker_nets = worker.get("networks", [])
                if worker_nets != ["worker_internal"]:
                    self.fail(f"{rel}: worker should attach only to worker_internal, got {worker_nets}")
                if not networks.get("worker_internal", {}).get("internal"):
                    self.fail(f"{rel}: worker_internal network must have internal: true")

                api = services["api"]
                if "no-new-privileges:true" not in api.get("security_opt", []):
                    self.fail(f"{rel}: api must set security_opt no-new-privileges:true")
                if "ALL" not in api.get("cap_drop", []):
                    self.fail(f"{rel}: api must set cap_drop: [ALL]")
                if not api.get("mem_limit") or not api.get("cpus"):
                    self.fail(f"{rel}: api must define mem_limit and cpus")
                api_env = api.get("environment", {})
                for key in ("S3_ENDPOINT", "S3_BUCKET", "RATE_LIMIT_PER_MINUTE", "ALLOWED_ORIGINS", "API_MAX_UPLOAD_BYTES", "GOOGLE_SAFE_BROWSING_API_KEY", "URLHAUS_AUTH_KEY", "PHISHTANK_API_KEY", "VIRUSTOTAL_API_KEY"):
                    if key not in api_env:
                        self.fail(f"{rel}: api missing optional env passthrough: {key}")

                redis = services["redis"]
                if "REDIS_PASSWORD" not in redis.get("environment", {}):
                    self.fail(f"{rel}: redis must set REDIS_PASSWORD in environment")
                if len(redis.get("networks", [])) != len(set(redis.get("networks", []))):
                    self.fail(f"{rel}: redis has duplicate network entries")

                self.ok(f"Compose security & isolation valid: {rel}")

        dev_rel = "infrastructure/docker/docker-compose.dev.yml"
        dev_data = parsed_yaml.get(dev_rel)
        if isinstance(dev_data, dict):
            dev_services = set(dev_data.get("services", {}).keys())
            for svc in ("postgres", "redis", "minio"):
                if svc not in dev_services:
                    self.fail(f"{dev_rel}: missing dev service: {svc}")
            self.ok(f"Dev compose stack valid (postgres, redis, minio): {dev_rel}")

    def validate_workflows(self, parsed_yaml: dict[str, object]) -> None:
        sec_text = (ROOT / ".github/workflows/security-scan.yml").read_text(encoding="utf-8") if (ROOT / ".github/workflows/security-scan.yml").is_file() else ""
        if "NEVER upload private APK" not in sec_text:
            self.fail("security-scan.yml must document policy never to upload private APK samples")
        for needle in ("codeql-action", "trivy-action", "audit-check", "gitleaks"):
            if needle not in sec_text:
                self.fail(f"security-scan.yml missing expected scanner: {needle}")

        deploy = parsed_yaml.get(".github/workflows/deploy-production.yml")
        if isinstance(deploy, dict):
            deploy_job = deploy.get("jobs", {}).get("deploy", {})
            if deploy_job.get("environment", {}).get("name") != "production":
                self.fail("deploy-production.yml must gate deploy job with environment 'production'")
            deploy_text = (ROOT / ".github/workflows/deploy-production.yml").read_text(encoding="utf-8")
            for secret in (
                "REGISTRY_USERNAME",
                "REGISTRY_TOKEN",
                "VPS_HOST",
                "VPS_USERNAME",
                "VPS_SSH_KEY",
                "DATABASE_URL",
                "REDIS_URL",
                "JWT_SECRET",
            ):
                if f"secrets.{secret}" not in deploy_text:
                    self.fail(f"deploy-production.yml missing secret reference: {secret}")
            if "rollback" not in deploy_text.lower():
                self.fail("deploy-production.yml must reference rollback behavior")

        docker_text = (ROOT / ".github/workflows/docker-build.yml").read_text(encoding="utf-8") if (ROOT / ".github/workflows/docker-build.yml").is_file() else ""
        for needle in ("ghcr.io", "trivy-action", "Dockerfile.api", "Dockerfile.worker", "threatshield"):
            if needle not in docker_text:
                self.fail(f"docker-build.yml missing expected reference: {needle}")

        ci_android_text = (ROOT / ".github/workflows/ci-android.yml").read_text(encoding="utf-8") if (ROOT / ".github/workflows/ci-android.yml").is_file() else ""
        for needle in ("java-version: \"17\"", "setup-android", "setup-gradle", "assembleDebug", "assembleRelease"):
            if needle not in ci_android_text:
                self.fail(f"ci-android.yml missing expected step: {needle}")

        ci_backend_text = (ROOT / ".github/workflows/ci-backend.yml").read_text(encoding="utf-8") if (ROOT / ".github/workflows/ci-backend.yml").is_file() else ""
        for needle in ("cargo fmt", "cargo clippy", "cargo test", "postgres:16-alpine", "audit-check"):
            if needle not in ci_backend_text:
                self.fail(f"ci-backend.yml missing expected step: {needle}")
        for tbl in REQUIRED_TABLES_18:
            if tbl not in ci_backend_text:
                self.fail(f"ci-backend.yml missing required 18-table check entry: {tbl}")

        self.ok("Workflow policy & 18-table migration checks valid (5 workflows)")

    def validate_monitoring_metrics(self) -> None:
        alerts_text = (ROOT / "infrastructure/monitoring/alerts.yml").read_text(encoding="utf-8") if (ROOT / "infrastructure/monitoring/alerts.yml").is_file() else ""
        dash_text = "\n".join(
            (ROOT / rel).read_text(encoding="utf-8")
            for rel in REQUIRED_JSON_FILES
            if (ROOT / rel).is_file()
        )
        combined = alerts_text + "\n" + dash_text
        missing = [m for m in REQUIRED_METRICS if m not in combined]
        if missing:
            self.fail(f"Prometheus metrics missing from alerts/dashboards: {missing}")
            return
        if "threatshield_worker_heartbeat_timestamp_seconds) > 120" not in alerts_text:
            self.fail("alerts.yml should alert on worker heartbeat stale > 120s")
        self.ok(f"Prometheus metric alignment valid ({len(REQUIRED_METRICS)}/10 required metrics referenced)")

    def validate_nginx(self) -> None:
        rel = "infrastructure/nginx/threatshield.conf"
        p = self.check_exists(rel)
        if not p:
            return
        text = p.read_text(encoding="utf-8")
        for needle in (
            "ssl_protocols",
            "Strict-Transport-Security",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "limit_req_zone",
            "client_max_body_size",
            "proxy_pass http://threatshield_api",
            "location = /metrics",
            "deny all;",
        ):
            if needle not in text:
                self.fail(f"{rel}: missing expected directive: {needle}")
        if text.count("{") != text.count("}"):
            self.fail(f"{rel}: unbalanced curly braces")
        self.ok(f"Nginx config & /metrics deny rule valid: {rel}")

    def validate_shell_scripts(self) -> None:
        for rel in REQUIRED_SHELL_SCRIPTS:
            p = self.check_exists(rel)
            if not p:
                continue
            text = p.read_text(encoding="utf-8")
            if not text.startswith("#!/usr/bin/env bash"):
                self.fail(f"{rel}: missing bash shebang")
            if "set -euo pipefail" not in text:
                self.fail(f"{rel}: missing 'set -euo pipefail'")
            self.ok(f"Shell script hygiene valid: {rel}")

    def scan_for_secrets(self) -> None:
        targets = [
            ".dockerignore",
            *REQUIRED_YAML_FILES,
            *REQUIRED_JSON_FILES,
            *REQUIRED_DOCKERFILES,
            *REQUIRED_SHELL_SCRIPTS,
            "infrastructure/nginx/threatshield.conf",
        ]
        hits = 0
        for rel in targets:
            p = ROOT / rel
            if not p.is_file():
                continue
            text = p.read_text(encoding="utf-8")
            for pattern, label in SECRET_PATTERNS:
                if re.search(pattern, text):
                    self.fail(f"Secret scan hit ({label}) in {rel}")
                    hits += 1
        if hits == 0:
            self.ok(f"Secret pattern scan clean across {len(targets)} files")


def main() -> int:
    v = Validator()
    parsed = v.validate_yaml_files()
    v.validate_json_files()
    v.validate_dockerfiles()
    v.validate_dockerignore()
    v.validate_compose(parsed)
    v.validate_workflows(parsed)
    v.validate_monitoring_metrics()
    v.validate_nginx()
    v.validate_shell_scripts()
    v.scan_for_secrets()

    print("=== Threatshield Infrastructure Config Validation ===")
    for item in v.passed:
        print(f"  [PASS] {item}")
    for err in v.errors:
        print(f"  [FAIL] {err}", file=sys.stderr)

    print(f"\nSummary: {len(v.passed)} passed, {len(v.errors)} failed.")
    return 1 if v.errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
