#!/usr/bin/env python3
"""Threatshield static security audit (Python 3 stdlib only).

Checks:
  1. Zero hardcoded real secrets across repository text files.
  2. Zero raw SMS body column names in SQL migrations.
  3. Zero .unwrap() / .expect() calls in non-test Rust production code.
  4. Zero Command::new / Runtime.getRuntime().exec / dynamic APK execution
     patterns in API, malware engine, worker, or Android malware code.
  5. Non-root USER and no hardcoded secrets in Dockerfiles; worker has no EXPOSE.
  6. Zero HTTPS/TLS MITM interception patterns in Android VpnService and no
     cleartext traffic allowed in main AndroidManifest.xml.
  7. Zero private APK uploads to public malware scanners in .github/workflows/.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Iterable, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
SKIP_DIRS = {".git", "target", "build", ".gradle", "__pycache__", "node_modules"}
TEXT_SUFFIXES = {
    ".rs", ".kt", ".java", ".py", ".yml", ".yaml", ".json", ".toml", ".sql",
    ".xml", ".sh", ".conf", ".pro", ".kts", ".md", ".txt", ".properties",
}

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("github_pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt_literal", re.compile(r"\beyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b")),
]

RAW_SMS_COLUMN_PAT = re.compile(
    r"^\s*(sms_body|raw_sms|raw_sms_body|message_body|raw_body|sms_text|raw_message|sms_content|raw_content)\s+[A-Z]",
    re.IGNORECASE | re.MULTILINE,
)

FORBIDDEN_PUBLIC_SCANNERS = re.compile(
    r"(virustotal\.com/api/v3/files|hybrid-analysis\.com|koodous\.com|joesandbox\.com|any\.run|metadefender\.opswat\.com)",
    re.IGNORECASE,
)


def iter_repo_files() -> Iterable[Path]:
    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.name.startswith("Dockerfile") or path.suffix.lower() in TEXT_SUFFIXES:
            yield path


def strip_rust_tests_and_strings(source: str) -> str:
    """Return Rust source with #[cfg(test)] blocks, comments, and strings blanked."""
    chars = list(source)
    n = len(chars)
    i = 0

    def blank(start: int, end: int) -> None:
        for idx in range(start, min(end, n)):
            if chars[idx] != "\n":
                chars[idx] = " "

    # First pass: blank comments and string literals so brace matching is reliable.
    while i < n:
        ch = chars[i]
        if ch == "/" and i + 1 < n and chars[i + 1] == "/":
            start = i
            while i < n and chars[i] != "\n":
                i += 1
            blank(start, i)
        elif ch == "/" and i + 1 < n and chars[i + 1] == "*":
            start = i
            i += 2
            while i + 1 < n and not (chars[i] == "*" and chars[i + 1] == "/"):
                i += 1
            i = min(i + 2, n)
            blank(start, i)
        elif ch == '"':
            start = i
            i += 1
            while i < n:
                if chars[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if chars[i] == '"':
                    i += 1
                    break
                i += 1
            blank(start, i)
        elif ch == "r" and i + 1 < n and chars[i + 1] in {'#', '"'}:
            hashes = 0
            j = i + 1
            while j < n and chars[j] == "#":
                hashes += 1
                j += 1
            if j < n and chars[j] == '"':
                start = i
                end_delim = '"' + ("#" * hashes)
                close = "".join(chars[j + 1 :]).find(end_delim)
                i = n if close == -1 else j + 1 + close + len(end_delim)
                blank(start, i)
            else:
                i += 1
        elif ch == "'" and i + 2 < n and (chars[i + 2] == "'" or (chars[i + 1] == "\\" and i + 3 < n)):
            # Skip char literal (avoid breaking on lifetimes like 'a)
            start = i
            if chars[i + 1] == "\\":
                end = "".join(chars[i + 2 : i + 8]).find("'")
                if end != -1:
                    i = i + 2 + end + 1
                    blank(start, i)
                    continue
            elif chars[i + 2] == "'":
                i += 3
                blank(start, i)
                continue
            i += 1
        else:
            i += 1

    cleaned = "".join(chars)

    # Second pass: remove #[cfg(test)] mod ... { ... } blocks.
    out = list(cleaned)
    for m in re.finditer(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]", cleaned):
        pos = m.end()
        brace = cleaned.find("{", pos)
        semi = cleaned.find(";", pos)
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth = 0
        idx = brace
        while idx < len(cleaned):
            if cleaned[idx] == "{":
                depth += 1
            elif cleaned[idx] == "}":
                depth -= 1
                if depth == 0:
                    for k in range(m.start(), idx + 1):
                        if out[k] != "\n":
                            out[k] = " "
                    break
            idx += 1

    return "".join(out)


def check_secrets() -> List[str]:
    findings: List[str] = []
    for path in iter_repo_files():
        rel = path.relative_to(REPO_ROOT)
        # Skip this scanner itself where regex descriptions appear
        if rel == Path("tests/security/test_static_security.py"):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for label, pat in SECRET_PATTERNS:
            for m in pat.finditer(text):
                line = text[: m.start()].count("\n") + 1
                findings.append(f"{rel}:{line}: potential secret ({label})")

        # Check compose files for hardcoded password literals (excluding env substitutions)
        if path.name.startswith("docker-compose") and path.suffix in {".yml", ".yaml"}:
            for idx, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                m = re.match(r"^[A-Z_]*(?:PASSWORD|SECRET|API_KEY|PRIVATE_KEY)\s*[:=]\s*(.+)$", stripped)
                if m:
                    val = m.group(1).strip().strip('"').strip("'")
                    if val and not val.startswith("${") and "change-me" not in val.lower() and "placeholder" not in val.lower() and "dev-only" not in val.lower():
                        findings.append(f"{rel}:{idx}: non-parameterized secret value in compose file")
    return findings


def check_sql_no_raw_sms_columns() -> List[str]:
    findings: List[str] = []
    mig_dir = REPO_ROOT / "backend" / "database" / "migrations"
    if not mig_dir.exists():
        return [f"missing migrations directory: {mig_dir}"]
    for sql_file in sorted(mig_dir.glob("*.sql")):
        text = sql_file.read_text(encoding="utf-8")
        # Strip SQL -- line comments
        no_comments = re.sub(r"--[^\n]*", "", text)
        for m in RAW_SMS_COLUMN_PAT.finditer(no_comments):
            line = no_comments[: m.start()].count("\n") + 1
            findings.append(f"{sql_file.relative_to(REPO_ROOT)}:{line}: raw SMS body column '{m.group(1)}'")
    return findings


def check_rust_no_panics() -> List[str]:
    findings: List[str] = []
    backend_dir = REPO_ROOT / "backend"
    if not backend_dir.exists():
        return [f"missing backend directory: {backend_dir}"]
    panic_pat = re.compile(r"\.(unwrap|expect)\s*\(")
    for rs_file in sorted(backend_dir.rglob("*.rs")):
        raw = rs_file.read_text(encoding="utf-8")
        prod = strip_rust_tests_and_strings(raw)
        for m in panic_pat.finditer(prod):
            line = prod[: m.start()].count("\n") + 1
            findings.append(f"{rs_file.relative_to(REPO_ROOT)}:{line}: .{m.group(1)}() in non-test Rust code")
    return findings


def check_no_apk_execution() -> List[str]:
    findings: List[str] = []
    rust_exec_pat = re.compile(r"\b(?:std::process::|tokio::process::)?Command::new\s*\(")
    for subdir in ("api", "malware-engine", "worker"):
        target = REPO_ROOT / "backend" / subdir / "src"
        if not target.exists():
            continue
        for rs_file in sorted(target.rglob("*.rs")):
            prod = strip_rust_tests_and_strings(rs_file.read_text(encoding="utf-8"))
            for m in rust_exec_pat.finditer(prod):
                line = prod[: m.start()].count("\n") + 1
                findings.append(f"{rs_file.relative_to(REPO_ROOT)}:{line}: forbidden process execution '{m.group(0)}'")

    kt_exec_pat = re.compile(
        r"\b(Runtime\.getRuntime\s*\(\s*\)\s*\.exec|ProcessBuilder\s*\(|DexClassLoader\s*\(|PathClassLoader\s*\(|InMemoryDexClassLoader\s*\(|System\.load\s*\()"
    )
    for target in (
        REPO_ROOT / "android" / "malware-scanner" / "src" / "main",
        REPO_ROOT / "android" / "app" / "src" / "main",
    ):
        if not target.exists():
            continue
        for kt_file in sorted(target.rglob("*.kt")):
            text = re.sub(r"//[^\n]*", "", kt_file.read_text(encoding="utf-8"))
            text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
            for m in kt_exec_pat.finditer(text):
                line = text[: m.start()].count("\n") + 1
                findings.append(f"{kt_file.relative_to(REPO_ROOT)}:{line}: forbidden dynamic/exec call '{m.group(1)}'")
    return findings


def check_dockerfiles() -> List[str]:
    findings: List[str] = []
    docker_dir = REPO_ROOT / "infrastructure" / "docker"
    if not docker_dir.exists():
        return [f"missing docker directory: {docker_dir}"]

    for df in sorted(docker_dir.glob("Dockerfile*")):
        rel = df.relative_to(REPO_ROOT)
        lines = df.read_text(encoding="utf-8").splitlines()
        users = [l.strip() for l in lines if re.match(r"^\s*USER\s+", l, re.IGNORECASE)]
        if not users:
            findings.append(f"{rel}: missing non-root USER directive")
        else:
            last_user = users[-1].split(None, 1)[1].strip().split(":")[0]
            if last_user in {"root", "0"}:
                findings.append(f"{rel}: final USER must not be root ({last_user})")

        if "worker" in df.name.lower():
            for idx, line in enumerate(lines, 1):
                if re.match(r"^\s*EXPOSE\s+", line, re.IGNORECASE):
                    findings.append(f"{rel}:{idx}: isolated worker Dockerfile must not contain EXPOSE")

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if re.match(r"^(?:ENV|ARG)\s+[A-Z_]*(?:PASSWORD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)\s*=\s*\S+", stripped, re.IGNORECASE):
                findings.append(f"{rel}:{idx}: secret value baked into Dockerfile ENV/ARG")
    return findings


def check_vpn_no_mitm() -> List[str]:
    findings: List[str] = []
    mitm_pat = re.compile(
        r"\b(SSLContext|X509TrustManager|ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier|checkServerTrusted|decryptHttps|interceptTls|decrypt_https|intercept_tls)\b"
    )
    pm_dir = REPO_ROOT / "android" / "privacy-monitor" / "src" / "main"
    if pm_dir.exists():
        for kt_file in sorted(pm_dir.rglob("*.kt")):
            text = re.sub(r"//[^\n]*", "", kt_file.read_text(encoding="utf-8"))
            text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
            for m in mitm_pat.finditer(text):
                line = text[: m.start()].count("\n") + 1
                findings.append(f"{kt_file.relative_to(REPO_ROOT)}:{line}: TLS/MITM pattern '{m.group(1)}' in VPN module")

    manifest = REPO_ROOT / "android" / "app" / "src" / "main" / "AndroidManifest.xml"
    if manifest.exists():
        text = manifest.read_text(encoding="utf-8")
        if re.search(r'android:usesCleartextTraffic\s*=\s*"true"', text):
            findings.append(f"{manifest.relative_to(REPO_ROOT)}: usesCleartextTraffic=\"true\" is forbidden")
    return findings


def check_ci_no_public_apk_upload() -> List[str]:
    findings: List[str] = []
    wf_dir = REPO_ROOT / ".github" / "workflows"
    if not wf_dir.exists():
        return findings
    for wf in sorted(wf_dir.glob("*.yml")):
        text = wf.read_text(encoding="utf-8")
        for m in FORBIDDEN_PUBLIC_SCANNERS.finditer(text):
            line = text[: m.start()].count("\n") + 1
            findings.append(f"{wf.relative_to(REPO_ROOT)}:{line}: reference to public malware scanner '{m.group(1)}'")
    return findings


def main() -> int:
    checks = [
        ("Zero hardcoded real secrets", check_secrets),
        ("Zero raw SMS body columns in SQL migrations", check_sql_no_raw_sms_columns),
        ("Zero .unwrap()/.expect() in non-test Rust prod code", check_rust_no_panics),
        ("Zero Command::new / APK exec patterns in API & malware code", check_no_apk_execution),
        ("Dockerfile non-root USER, no secrets, isolated worker", check_dockerfiles),
        ("Zero TLS/HTTPS MITM patterns in Android VpnService", check_vpn_no_mitm),
        ("Zero private APK uploads to public scanners in CI", check_ci_no_public_apk_upload),
    ]

    print("=== Threatshield Static Security Audit ===")
    failed = False
    for name, fn in checks:
        hits = fn()
        if hits:
            failed = True
            print(f"  [FAIL] {name} ({len(hits)} issue(s))")
            for hit in hits:
                print(f"         - {hit}")
        else:
            print(f"  [PASS] {name}")

    if failed:
        print("\nRESULT: FAILED static security audit.")
        return 1
    print("\nRESULT: PASSED all static security checks.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
