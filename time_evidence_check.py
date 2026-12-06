#!/usr/bin/env python3
"""Runnable local check for the three Windows registry time sources.

Builds deterministic normal-fixture hives (same-second distinct FILETIME
ticks + same-display-second application times from different encodings),
reads them with python-registry, verifies raw counts/types/precision and
writes JSON + Markdown evidence reports.

Usage:
    .venv/bin/python time_evidence_check.py
    .venv/bin/python time_evidence_check.py /path/to/SOFTWARE /path/to/SYSTEM
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from time_evidence.evidence import main

if __name__ == "__main__":
    raise SystemExit(main())
