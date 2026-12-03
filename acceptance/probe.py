#!/usr/bin/env python3
"""Local build-subprocess probe for FB-20261204-WORK-58401.

This process stands in for the build subprocess that cibuildwheel hands the
resolved environment to (the same ``dict`` produced by
``ParsedEnvironment.as_dictionary``). It reads the environment it actually
received and prints one JSON observation:

* ``selected_target`` — the machine-owned build target as seen by the child;
* ``protection_status`` — the release-machine protection switches;
* ``ordinary_parameters`` — matrix-supplied ordinary parameters;
* ``fingerprint`` — a stable hash of the reported values, so the runner can
  prove the child observed exactly the resolved values.

The probe is intentionally stdlib-only and never imports cibuildwheel, so its
observation is an independent process view.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

PROTECTED_KEYS = (
    "MACHINE_BUILD_TARGET",
    "BUILD_PROTECTION_ENABLED",
    "WHEEL_SIGNING_POLICY",
    "REPRODUCIBLE_BUILD",
)

ORDINARY_KEYS = (
    "MATRIX_PROFILE",
    "BUILD_JOBS",
    "ORDINARY_BASE",
    "ORDINARY_DERIVED",
    "NORMAL_CONFIG",
    "ORDINARY_PARENT",
    "MATRIX_TARGET_OVERRIDE",
)

REPORT_KEYS = PROTECTED_KEYS + ORDINARY_KEYS


def build_observation() -> dict[str, object]:
    values = {key: os.environ.get(key, "") for key in REPORT_KEYS}
    fingerprint_source = json.dumps(values, sort_keys=True, separators=(",", ":"))
    fingerprint = hashlib.sha256(fingerprint_source.encode("utf-8")).hexdigest()

    return {
        "probe": "acceptance/probe.py",
        "pid": os.getpid(),
        "cwd": str(Path.cwd()),
        "selected_target": values["MACHINE_BUILD_TARGET"],
        "protection_status": {key: values[key] for key in PROTECTED_KEYS},
        "ordinary_parameters": {key: values[key] for key in ORDINARY_KEYS},
        "values": values,
        "fingerprint": fingerprint,
    }


def main() -> int:
    print(json.dumps(build_observation(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
