#!/usr/bin/env python3
"""Build a wheel in-process with the ambient setuptools (no build isolation).

The lab virtualenv (the workspace .venv) already provides setuptools, wheel
and the editable setuptools-scm, so calling the backend directly exercises
the real finalize_options hook and writes the real *.dist-info/METADATA.

Usage: python build_wheel.py PROJECT_DIR WHEEL_DIR
Prints the produced wheel file name on stdout.
"""
from __future__ import annotations

import sys
from pathlib import Path

from setuptools.build_meta import build_wheel


def main() -> int:
    project_dir = Path(sys.argv[1]).resolve()
    wheel_dir = Path(sys.argv[2]).resolve()
    wheel_dir.mkdir(parents=True, exist_ok=True)
    produced = build_wheel(str(wheel_dir))
    print(produced)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
