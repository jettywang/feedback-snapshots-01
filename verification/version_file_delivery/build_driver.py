"""Subprocess build driver for the version-file delivery scenario.

Invokes the setuptools PEP 517 backend directly (no ``build``/``pip``
dependency) so the scenario runs in the feedback virtualenv that only has
pytest + the editable setuptools-scm/vcs-versioning installs.

Usage:
    python build_driver.py wheel <out_dir> [config_settings_json]
    python build_driver.py editable <out_dir> [config_settings_json]

Prints ``VF_BUILD_RESULT ok <wheel_name>`` on success and exits 0, or prints
the traceback and ``VF_BUILD_RESULT failed`` and exits 2 on failure.
"""

from __future__ import annotations

import json
import sys
import traceback

from setuptools.build_meta import build_editable, build_wheel


def main() -> int:
    kind = sys.argv[1]
    out_dir = sys.argv[2]
    settings = json.loads(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3] else None

    try:
        if kind == "wheel":
            wheel_name = build_wheel(out_dir, config_settings=settings)
        elif kind == "editable":
            wheel_name = build_editable(out_dir, config_settings=settings)
        else:  # pragma: no cover - guarded by the runner
            raise ValueError(f"unknown build kind: {kind!r}")
    except BaseException:
        traceback.print_exc()
        print("VF_BUILD_RESULT failed", flush=True)
        return 2

    print(f"VF_BUILD_RESULT ok {wheel_name}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
