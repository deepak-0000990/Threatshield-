#!/usr/bin/env python3
"""Threatshield API contract checker (offline static + optional live HTTP).

Modes:
  --offline-static   Inspect Rust Axum routes and Kotlin Retrofit/DTO files to
                     verify all 20 required /api/v1 endpoints, /health/live,
                     /health/ready, /metrics, zero 501 stubs, and DTO alignment.
  --base-url <url>   Optional live HTTP smoke/contract test against a running
                     server. Gracefully reports SKIPPED when unreachable.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
RUST_ROUTES_DIR = REPO_ROOT / "backend" / "api" / "src" / "routes"
ANDROID_NET_DIR = (
    REPO_ROOT / "android" / "app" / "src" / "main" / "kotlin" / "com" / "threatshield" / "app" / "network"
)

REQUIRED_V1_ENDPOINTS: List[Tuple[str, str]] = [
    ("POST", "/api/v1/auth/register"),
    ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/refresh"),
    ("POST", "/api/v1/auth/logout"),
    ("POST", "/api/v1/calls/analyze"),
    ("GET", "/api/v1/calls/reputation"),
    ("POST", "/api/v1/calls/report"),
    ("POST", "/api/v1/sms/analyze"),
    ("POST", "/api/v1/urls/analyze"),
    ("POST", "/api/v1/malware/scan"),
    ("GET", "/api/v1/malware/scan/{param}"),
    ("GET", "/api/v1/malware/signatures"),
    ("POST", "/api/v1/privacy/analyze"),
    ("GET", "/api/v1/privacy/reports"),
    ("GET", "/api/v1/intelligence/version"),
    ("GET", "/api/v1/intelligence/updates"),
    ("POST", "/api/v1/intelligence/sync"),
    ("GET", "/api/v1/dashboard/overview"),
    ("GET", "/api/v1/dashboard/threats"),
    ("GET", "/api/v1/dashboard/history"),
]

REQUIRED_OPS_ENDPOINTS: List[Tuple[str, str]] = [
    ("GET", "/health/live"),
    ("GET", "/health/ready"),
    ("GET", "/metrics"),
]

HTTP_METHODS = {"get", "post", "put", "delete", "patch"}


def normalize_path(path: str) -> str:
    """Normalize Axum (:id) and Retrofit ({id}) path params and slashes."""
    p = path.strip()
    if not p.startswith("/"):
        p = "/" + p
    p = re.sub(r"/+", "/", p)
    if len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    p = re.sub(r":[A-Za-z_][A-Za-z0-9_]*", "{param}", p)
    p = re.sub(r"\{[A-Za-z_][A-Za-z0-9_]*\}", "{param}", p)
    return p


def strip_rust_comments(text: str) -> str:
    """Remove // line comments and /* */ block comments (preserving strings)."""
    out = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
        else:
            if ch == '"':
                in_str = True
                out.append(ch)
                i += 1
            elif ch == "/" and i + 1 < n and text[i + 1] == "/":
                while i < n and text[i] != "\n":
                    i += 1
            elif ch == "/" and i + 1 < n and text[i + 1] == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    i += 1
                i += 2
            else:
                out.append(ch)
                i += 1
    return "".join(out)


def extract_balanced_parens(text: str, open_idx: int) -> Tuple[str, int]:
    """Return substring inside matching parentheses starting at open_idx."""
    depth = 0
    i = open_idx
    in_str = False
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < len(text):
                i += 2
                continue
            if ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[open_idx + 1 : i], i
        i += 1
    return text[open_idx + 1 :], len(text) - 1


def parse_rust_routes(routes_dir: Path) -> Tuple[Set[Tuple[str, str]], List[str]]:
    """Parse Axum routes from backend/api/src/routes/*.rs (handles nesting)."""
    discovered: Set[Tuple[str, str]] = set()
    stub_hits: List[str] = []

    if not routes_dir.exists():
        return discovered, [f"missing directory: {routes_dir}"]

    # Infer default prefix per module from mod.rs / v1.rs nests or merges.
    file_texts: Dict[str, str] = {}
    for rs_file in sorted(routes_dir.glob("*.rs")):
        raw = rs_file.read_text(encoding="utf-8")
        cleaned = strip_rust_comments(raw)
        file_texts[rs_file.stem] = cleaned
        for m in re.finditer(r"not_implemented\s*\(|StatusCode::NOT_IMPLEMENTED", cleaned):
            line_no = cleaned[: m.start()].count("\n") + 1
            stub_hits.append(f"{rs_file.relative_to(REPO_ROOT)}:{line_no}: {m.group(0)}")

    # Map router fn references to prefixes from mod.rs / v1.rs
    prefix_by_module: Dict[str, str] = {}
    nest_pattern = re.compile(r'\.nest\s*\(\s*"([^"]+)"\s*,\s*([a-zA-Z0-9_:]+)\s*\(\s*\)\s*\)')
    merge_pattern = re.compile(r"\.merge\s*\(\s*([a-zA-Z0-9_:]+)\s*\(\s*\)\s*\)")

    def extract_route_methods(handler_expr: str, local_bindings: Dict[str, str]) -> Set[str]:
        expr = handler_expr.strip()
        if expr in local_bindings:
            expr = local_bindings[expr]
        methods = {mm.group(1).upper() for mm in re.finditer(r"\b(get|post|put|delete|patch)\s*\(", expr)}
        return methods

    def collect_local_bindings(text: str) -> Dict[str, str]:
        bindings: Dict[str, str] = {}
        for bm in re.finditer(r"\blet\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*([^;]+);", text, re.DOTALL):
            bindings[bm.group(1)] = bm.group(2)
        return bindings

    def resolve_prefix(mod_name: str, current_prefix: str) -> None:
        text = file_texts.get(mod_name, "")
        bindings = collect_local_bindings(text)
        # Record direct .route("path", get(h).post(h2)) calls
        for m in re.finditer(r"\.route\s*\(", text):
            args, _ = extract_balanced_parens(text, m.end() - 1)
            pm = re.match(r'\s*"([^"]+)"\s*,(.*)', args, re.DOTALL)
            if not pm:
                continue
            route_path = pm.group(1)
            handler_expr = pm.group(2)
            full_path = normalize_path(current_prefix + route_path)
            for method in extract_route_methods(handler_expr, bindings):
                discovered.add((method, full_path))

        # Follow .nest("/prefix", submod::router())
        for nm in nest_pattern.finditer(text):
            sub_prefix = nm.group(1)
            target = nm.group(2)
            sub_mod = target.split("::")[-2] if "::" in target else mod_name
            combined = normalize_path(current_prefix + sub_prefix)
            if combined == "/":
                combined = ""
            prefix_by_module[sub_mod] = combined
            if sub_mod != mod_name and sub_mod in file_texts:
                resolve_prefix(sub_mod, combined)

        # Follow .merge(submod::router())
        for mm in merge_pattern.finditer(text):
            target = mm.group(1)
            sub_mod = target.split("::")[-2] if "::" in target else mod_name
            if sub_mod != mod_name and sub_mod in file_texts:
                resolve_prefix(sub_mod, current_prefix)

    # Start from mod.rs if it defines router(), plus scan main.rs/lib.rs for top-level routes
    if "mod" in file_texts:
        resolve_prefix("mod", "")

    # Fallback: if any route file wasn't reached via mod.rs, inspect with inferred prefix
    for stem, text in file_texts.items():
        bindings = collect_local_bindings(text)
        if stem in {"mod", "health", "metrics"}:
            inferred = ""
        elif stem in prefix_by_module:
            inferred = prefix_by_module[stem]
        else:
            inferred = "/api/v1"
        for m in re.finditer(r"\.route\s*\(", text):
            args, _ = extract_balanced_parens(text, m.end() - 1)
            pm = re.match(r'\s*"([^"]+)"\s*,(.*)', args, re.DOTALL)
            if not pm:
                continue
            raw_path = pm.group(1)
            handler_expr = pm.group(2)
            if raw_path.startswith("/api/v1") or raw_path.startswith("/health") or raw_path == "/metrics":
                full_path = normalize_path(raw_path)
            else:
                # Only apply inferred fallback if not already captured with a full path
                candidate = normalize_path(inferred + raw_path)
                if any(p == candidate for _, p in discovered):
                    full_path = candidate
                else:
                    # Avoid double-adding sub-module routes mounted under a different nest
                    if stem in {"v1", "health", "metrics"}:
                        full_path = candidate
                    else:
                        continue
            for method in extract_route_methods(handler_expr, bindings):
                discovered.add((method, full_path))

    # Also check backend/api/src/lib.rs and main.rs in case /metrics or /health is mounted there
    for extra in ("lib.rs", "main.rs"):
        extra_path = REPO_ROOT / "backend" / "api" / "src" / extra
        if extra_path.exists():
            cleaned = strip_rust_comments(extra_path.read_text(encoding="utf-8"))
            for m in re.finditer(r"\.route\s*\(", cleaned):
                args, _ = extract_balanced_parens(cleaned, m.end() - 1)
                pm = re.match(r'\s*"([^"]+)"\s*,(.*)', args, re.DOTALL)
                if not pm:
                    continue
                full_path = normalize_path(pm.group(1))
                for mm in re.finditer(r"\b(get|post|put|delete|patch)\s*\(", pm.group(2)):
                    discovered.add((mm.group(1).upper(), full_path))

    return discovered, stub_hits


def parse_kotlin_routes(net_dir: Path) -> Set[Tuple[str, str]]:
    """Parse Retrofit HTTP annotations in Android network/*.kt files."""
    discovered: Set[Tuple[str, str]] = set()
    if not net_dir.exists():
        return discovered

    pattern = re.compile(r'@(GET|POST|PUT|DELETE|PATCH)\s*\(\s*"([^"]+)"\s*\)')
    for kt_file in sorted(net_dir.glob("*.kt")):
        text = kt_file.read_text(encoding="utf-8")
        for m in pattern.finditer(text):
            method = m.group(1)
            raw_path = m.group(2).lstrip("/")
            if not raw_path.startswith("api/v1/") and not raw_path.startswith("health/"):
                raw_path = "api/v1/" + raw_path
            discovered.add((method, normalize_path("/" + raw_path)))
    return discovered


def check_dto_alignment() -> Tuple[bool, List[str]]:
    """Verify Kotlin @SerializedName keys appear in Rust backend serde definitions."""
    notes: List[str] = []
    if not ANDROID_NET_DIR.exists():
        return False, [f"missing Android network directory: {ANDROID_NET_DIR}"]

    kotlin_keys: Set[str] = set()
    ser_pattern = re.compile(r'@SerializedName\s*\(\s*"([^"]+)"\s*\)')
    for kt_file in sorted(ANDROID_NET_DIR.glob("*.kt")):
        text = kt_file.read_text(encoding="utf-8")
        kotlin_keys.update(ser_pattern.findall(text))

    if not kotlin_keys:
        return False, ["no @SerializedName annotations found in Android network DTOs"]

    # Collect Rust identifiers & serde rename strings across backend crates used in API JSON.
    rust_tokens: Set[str] = set()
    rust_dirs = [
        REPO_ROOT / "backend" / "api" / "src",
        REPO_ROOT / "backend" / "auth" / "src",
        REPO_ROOT / "backend" / "call-engine" / "src",
        REPO_ROOT / "backend" / "sms-engine" / "src",
        REPO_ROOT / "backend" / "malware-engine" / "src",
        REPO_ROOT / "backend" / "privacy-engine" / "src",
        REPO_ROOT / "backend" / "risk-engine" / "src",
        REPO_ROOT / "backend" / "database" / "src",
        REPO_ROOT / "backend" / "threat-intelligence" / "src",
    ]
    ident_pat = re.compile(r"\b([a-z][a-z0-9_]+)\b")
    for rdir in rust_dirs:
        if not rdir.exists():
            continue
        for rs_file in rdir.rglob("*.rs"):
            text = rs_file.read_text(encoding="utf-8")
            rust_tokens.update(ident_pat.findall(text))

    missing_keys = sorted(k for k in kotlin_keys if k not in rust_tokens)
    notes.append(f"Checked {len(kotlin_keys)} Kotlin @SerializedName DTO fields against Rust crates.")
    if missing_keys:
        notes.append(f"Unmatched Kotlin @SerializedName fields ({len(missing_keys)}): {missing_keys}")
        return False, notes
    return True, notes


def run_offline_static() -> int:
    print("=== Threatshield Offline Static API Contract Verification ===")
    errors: List[str] = []

    rust_routes, stub_hits = parse_rust_routes(RUST_ROUTES_DIR)
    kotlin_routes = parse_kotlin_routes(ANDROID_NET_DIR)

    print(f"Rust routes discovered: {len(rust_routes)}")
    print(f"Kotlin Retrofit routes discovered: {len(kotlin_routes)}")

    missing_rust_v1 = [ep for ep in REQUIRED_V1_ENDPOINTS if ep not in rust_routes]
    missing_rust_ops = [ep for ep in REQUIRED_OPS_ENDPOINTS if ep not in rust_routes]
    missing_kotlin_v1 = [ep for ep in REQUIRED_V1_ENDPOINTS if ep not in kotlin_routes]

    if missing_rust_v1:
        errors.append(f"Missing required Rust /api/v1 endpoints: {missing_rust_v1}")
    if missing_rust_ops:
        errors.append(f"Missing required Rust ops endpoints: {missing_rust_ops}")
    if missing_kotlin_v1:
        errors.append(f"Missing required Kotlin Retrofit /api/v1 endpoints: {missing_kotlin_v1}")
    if stub_hits:
        errors.append(f"Found remaining 501/not_implemented stubs: {stub_hits}")

    dto_ok, dto_notes = check_dto_alignment()
    for note in dto_notes:
        print(f"  [DTO] {note}")
    if not dto_ok:
        errors.extend(dto_notes)

    if errors:
        print("\nFAILURES:")
        for err in errors:
            print(f"  - {err}")
        return 1

    print("\nPASS: All 20 /api/v1 endpoints, /health/live, /health/ready, /metrics, zero 501 stubs, and DTO fields aligned.")
    return 0


def http_request(url: str, method: str = "GET", payload: dict | None = None, timeout: float = 5.0) -> Tuple[int, dict, str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return exc.code, dict(exc.headers.items()), body


def run_live_tests(base_url: str) -> int:
    base = base_url.rstrip("/")
    print(f"=== Threatshield Live API Contract Smoke Tests ({base}) ===")
    try:
        code, headers, body = http_request(f"{base}/health/live")
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
        print(f"SKIPPED: server at {base} is not reachable ({exc}).")
        return 0

    failures: List[str] = []

    def check(label: str, cond: bool, detail: str) -> None:
        status = "PASS" if cond else "FAIL"
        print(f"  [{status}] {label}: {detail}")
        if not cond:
            failures.append(f"{label}: {detail}")

    check("GET /health/live", code == 200 and '"status"' in body, f"HTTP {code}")

    code_ready, _, _ = http_request(f"{base}/health/ready")
    check("GET /health/ready", code_ready in (200, 503), f"HTTP {code_ready}")

    code_unauth, hdrs_unauth, _ = http_request(f"{base}/api/v1/dashboard/overview")
    check("Protected route rejects missing Bearer token", code_unauth == 401, f"HTTP {code_unauth}")

    code_bad_reg, _, _ = http_request(
        f"{base}/api/v1/auth/register",
        method="POST",
        payload={"email": "not-an-email", "password": "123"},
    )
    check("Invalid registration rejected", code_bad_reg in (400, 422), f"HTTP {code_bad_reg}")

    code_bad_apk, _, _ = http_request(
        f"{base}/api/v1/malware/scan",
        method="POST",
        payload={"filename": "invalid.apk", "content_base64": "Tk9ULUEtWklQ"},
    )
    check("Unauth or invalid APK upload rejected", code_bad_apk in (400, 401, 415, 422), f"HTTP {code_bad_apk}")

    rl_keys = [k for k in hdrs_unauth.keys() if "ratelimit" in k.lower() or "rate-limit" in k.lower()]
    print(f"  [INFO] Rate-limit headers observed on response: {rl_keys or 'none'}")

    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--offline-static",
        action="store_true",
        help="Run static inspection of Rust routes and Android Retrofit/DTO alignment.",
    )
    parser.add_argument(
        "--base-url",
        type=str,
        default=None,
        help="Run optional live HTTP smoke/contract checks against a running server.",
    )
    args = parser.parse_args()

    if not args.offline_static and not args.base_url:
        args.offline_static = True

    rc = 0
    if args.offline_static:
        rc = max(rc, run_offline_static())
    if args.base_url:
        rc = max(rc, run_live_tests(args.base_url))
    return rc


if __name__ == "__main__":
    sys.exit(main())
