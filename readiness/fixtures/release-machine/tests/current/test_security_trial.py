#!/usr/bin/env python3
"""Approved security-trial check for the cibuildwheel readiness drill.

This script is the real body of ``CIBW_TEST_COMMAND`` for the approved
targets. The recording test-command double enters it with a binding file that
pairs the observed interpreter, the confirmed dependency input and the wheel
under verification. The script independently re-hashes the local artifacts,
inspects the synthetic wheel metadata, and writes a JSON receipt. It exits
non-zero when the three-way binding does not hold.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
import zipfile
from pathlib import Path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    binding_file = os.environ.get("READINESS_BINDING_FILE")
    result_file = os.environ.get("READINESS_RESULT_FILE")
    root = Path(os.environ.get("READINESS_ROOT", "."))
    if not binding_file:
        print("test_security_trial: missing READINESS_BINDING_FILE", file=sys.stderr)
        return 2

    binding = json.loads(Path(binding_file).read_text(encoding="utf-8"))
    checks: list[dict[str, object]] = []

    def record_check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})

    wheel_relative = str(binding["wheel"]["relative_path"])
    wheel_path = root / wheel_relative
    wheel_hash = sha256_file(wheel_path) if wheel_path.is_file() else ""
    record_check(
        "wheel-sha256",
        wheel_hash == binding["wheel"]["sha256"],
        f"{wheel_relative} sha256={wheel_hash[:16]}…",
    )

    for requirement_relative, expected_hash in binding["dependency"]["content_sha256"].items():
        requirement_path = root / str(requirement_relative)
        actual_hash = sha256_file(requirement_path) if requirement_path.is_file() else ""
        record_check(
            f"dependency-input:{requirement_relative}",
            actual_hash == expected_hash,
            f"sha256={actual_hash[:16]}…",
        )

    observed_version = platform.python_version()
    expected_version = str(binding["interpreter"]["version"])
    record_check(
        "interpreter-version",
        observed_version == expected_version,
        f"running={observed_version} expected={expected_version}",
    )

    try:
        with zipfile.ZipFile(wheel_path) as archive:
            metadata = archive.read("security_demo-1.4.2.dist-info/METADATA").decode("utf-8")
            package_init = archive.read("security_demo/__init__.py").decode("utf-8")
        record_check(
            "wheel-metadata-version", "Version: 1.4.2" in metadata, "METADATA Version: 1.4.2"
        )
        record_check(
            "wheel-package-version",
            '__version__ = "1.4.2"' in package_init,
            "security_demo.__version__ == 1.4.2",
        )
    except (OSError, zipfile.BadZipFile, KeyError) as exc:
        record_check("wheel-inspection", False, f"cannot inspect wheel: {exc}")

    passed = all(bool(check["ok"]) for check in checks)
    receipt = {
        "schema": "cibuildwheel-readiness-test-receipt/v1",
        "target_id": binding["target_id"],
        "approval_id": binding["approval_id"],
        "status": "passed" if passed else "failed",
        "observed_interpreter": {
            "executable": sys.executable,
            "version": observed_version,
            "implementation": platform.python_implementation(),
            "machine": platform.machine(),
        },
        "binding_fingerprint": binding["binding_fingerprint"],
        "checks": checks,
    }
    if result_file:
        receipt_path = Path(result_file)
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(
            json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    print(
        f"[security-trial] {binding['target_id']} ({binding['approval_id']}): "
        f"{'PASS' if passed else 'FAIL'} — {len(checks)} binding checks"
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
