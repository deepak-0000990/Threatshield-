#!/usr/bin/env python3
"""Generate harmless, non-executable synthetic APK/ZIP test fixtures.

SAFETY:
  - Creates ONLY tiny plain-text marker entries inside a standard ZIP archive
    (starting with PK\\x03\\x04). Contains ZERO bytecode, DEX, native libs,
    malware, or executable content.
  - Also generates a clearly invalid non-ZIP file for negative upload testing.
  - Defaults to in-memory self-test (no binary artifacts left on disk). Pass
    `--output-dir tests/fixtures/generated` only when you explicitly need files
    for manual/live integration testing.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Dict, Tuple

ZIP_MAGIC = b"PK\x03\x04"

SAFE_MANIFEST_MARKER = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<!-- HARMLESS SYNTHETIC TEST FIXTURE - NOT A REAL ANDROID APK -->\n'
    '<manifest package="com.example.threatshield.safefixture">\n'
    '  <uses-permission android:name="android.permission.INTERNET" />\n'
    "</manifest>\n"
)

SUSPICIOUS_MARKER_MANIFEST = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<!-- HARMLESS SYNTHETIC TEST FIXTURE - PERMISSION MARKERS ONLY -->\n'
    '<manifest package="com.example.threatshield.markeronly">\n'
    '  <uses-permission android:name="android.permission.READ_SMS" />\n'
    '  <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW" />\n'
    '  <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />\n'
    "</manifest>\n"
)

NON_ZIP_INVALID_BYTES = (
    b"NOT-A-ZIP-FIXTURE\n"
    b"Threatshield negative test payload for magic-byte rejection.\n"
)


def build_zip_bytes(entries: Dict[str, bytes]) -> bytes:
    """Build a deterministic harmless ZIP archive in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(entries.keys()):
            info = zipfile.ZipInfo(filename=name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, entries[name])
    return buf.getvalue()


def create_fixture_payloads() -> Dict[str, Tuple[bytes, bool]]:
    """Return mapping of filename -> (bytes, is_valid_zip)."""
    safe_apk = build_zip_bytes(
        {
            "AndroidManifest.xml": SAFE_MANIFEST_MARKER.encode("utf-8"),
            "META-INF/README.txt": b"Harmless Threatshield safe APK fixture.\n",
            "res/values/marker.txt": b"BENIGN_MARKER_ONLY\n",
        }
    )
    marker_apk = build_zip_bytes(
        {
            "AndroidManifest.xml": SUSPICIOUS_MARKER_MANIFEST.encode("utf-8"),
            "META-INF/README.txt": b"Harmless Threatshield permission-marker fixture.\n",
            "assets/test_marker.txt": b"THREATSHIELD_STATIC_SCAN_MARKER_SAFE\n",
        }
    )
    return {
        "safe_benign_fixture.apk": (safe_apk, True),
        "safe_permission_markers.apk": (marker_apk, True),
        "invalid_not_a_zip.apk": (NON_ZIP_INVALID_BYTES, False),
    }


def verify_payload(name: str, data: bytes, expect_valid_zip: bool) -> Dict[str, object]:
    """Validate magic bytes, ZIP structure, and SHA-256 metadata."""
    starts_with_pk = data[:4] == ZIP_MAGIC
    if starts_with_pk != expect_valid_zip:
        raise AssertionError(
            f"{name}: expected ZIP magic={expect_valid_zip}, got {starts_with_pk}"
        )

    entries = []
    if expect_valid_zip:
        with zipfile.ZipFile(io.BytesIO(data), mode="r") as zf:
            bad = zf.testzip()
            if bad is not None:
                raise AssertionError(f"{name}: corrupted ZIP entry {bad}")
            entries = zf.namelist()
            if "AndroidManifest.xml" not in entries:
                raise AssertionError(f"{name}: missing AndroidManifest.xml marker")

    return {
        "filename": name,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "zip_magic": starts_with_pk,
        "entries": entries,
    }


def write_fixtures(output_dir: Path) -> Dict[str, Dict[str, object]]:
    """Write generated fixtures and metadata JSON into output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    metadata: Dict[str, Dict[str, object]] = {}
    for name, (data, expect_valid_zip) in create_fixture_payloads().items():
        meta = verify_payload(name, data, expect_valid_zip)
        (output_dir / name).write_bytes(data)
        metadata[name] = meta
    (output_dir / "metadata.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
    )
    return metadata


def run_self_test() -> int:
    """Generate and verify all safe fixtures inside a temporary directory."""
    with tempfile.TemporaryDirectory(prefix="threatshield_apk_fixture_") as tmp:
        metadata = write_fixtures(Path(tmp))
    print(json.dumps({"self_test": "passed", "fixtures": metadata}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Optional directory to write fixtures (e.g. tests/fixtures/generated).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Generate and verify fixtures in a temporary directory, then clean up.",
    )
    args = parser.parse_args()

    if args.output_dir is None or args.self_test:
        return run_self_test()

    metadata = write_fixtures(args.output_dir)
    print(json.dumps({"written_to": str(args.output_dir), "fixtures": metadata}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
