"""Pytest bootstrap: make the cibw_forensics package importable."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
