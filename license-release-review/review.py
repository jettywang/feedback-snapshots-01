#!/usr/bin/env python3
"""Executable entry point for the offline license-approval review prototype.

Usage:
    ./review.py selftest
    ./review.py drill
    ./review.py review --manifest fixtures/batches/order_original.json
    ./review.py trace --manifest fixtures/batches/order_original.json \
        --artifact-id art-dual-ambiguous-headers
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKSPACE_SRC = HERE.parent / "src"

for path in (str(WORKSPACE_SRC), str(HERE)):
    if Path(path).is_dir() and path not in sys.path:
        sys.path.insert(0, path)

from license_review.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
