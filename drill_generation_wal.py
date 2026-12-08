#!/usr/bin/env python3
"""Standalone entry point for the SS-261208-W18 generation-WAL recovery drill.

Usage:
    .venv/bin/python drill_generation_wal.py                 # 32 MiB drill
    .venv/bin/python drill_generation_wal.py --size-mib 2     # fast variant
    .venv/bin/python drill_generation_wal.py --root /tmp/x   # custom workspace
"""

from __future__ import annotations

import os
import sys

WORKSPACE_ROOT = os.path.dirname(os.path.abspath(__file__))
if WORKSPACE_ROOT not in sys.path:
    sys.path.insert(0, WORKSPACE_ROOT)

from generation_recovery.drill import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
