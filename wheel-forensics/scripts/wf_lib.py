"""Shared helpers for the wheel-install forensics fixture.

This package is intentionally stdlib-only apart from the checkout of the
``installer`` library that lives in the repository root (``../../src``).
Every script in ``scripts/`` adds that source tree to ``sys.path`` so the
real ``installer.records`` / ``installer`` code is reused instead of
re-implementing PEP 376 parsing.
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
FORENSICS_DIR = SCRIPT_DIR.parent
REPO_ROOT = FORENSICS_DIR.parent
SRC_DIR = REPO_ROOT / "src"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

DIST_NAME = "forensicdemo"
DIST_VERSION = "1.0.0"
DIST_INFO = f"{DIST_NAME}-{DIST_VERSION}.dist-info"
WHEEL_FILENAME = f"{DIST_NAME}-{DIST_VERSION}-py3-none-any.whl"

# The single planted, controlled bytecode-generation failure.
FAILURE_SOURCE_REL = "fdpkg/broken.py"

# pyc header is 16 bytes for every supported Python (3.7+):
#   4 bytes magic, 4 bytes PEP 552 flags, 8 bytes validation field.
PYC_HEADER_SIZE = 16
PYC_FLAG_HASH_BASED = 0b0001


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path, chunk_size: int = 1 << 20) -> str:
    """Return the lowercase hex SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def record_hash_field(data: bytes) -> str:
    """Build a PEP 376 RECORD hash field (``sha256=<urlsafe-b64-nopad>``)."""
    encoded = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii")
    return "sha256=" + encoded.rstrip("=")


def load_record_rows(record_path: str | Path) -> list[tuple[str, str, str]]:
    """Parse a RECORD file with ``installer.records.parse_record_file``."""
    from installer.records import parse_record_file

    text = Path(record_path).read_text(encoding="utf-8")
    return list(parse_record_file(text.splitlines()))


def find_installed_record(install_root: str | Path) -> Path:
    """Locate the single ``*.dist-info/RECORD`` inside an install root."""
    root = Path(install_root)
    candidates = sorted(root.glob("*.dist-info/RECORD"))
    if not candidates:
        raise FileNotFoundError(f"No *.dist-info/RECORD under {root}")
    return candidates[0]


def parse_pyc_header(data: bytes) -> dict[str, Any]:
    """Parse a 16-byte .pyc header (PEP 3147 / PEP 552)."""
    if len(data) < PYC_HEADER_SIZE:
        raise ValueError(f"pyc payload shorter than {PYC_HEADER_SIZE} bytes")
    magic = data[:4]
    (flags,) = struct.unpack("<I", data[4:8])
    header: dict[str, Any] = {
        "magic_hex": magic.hex(),
        "flags": flags,
        "hash_based": bool(flags & PYC_FLAG_HASH_BASED),
    }
    if flags & PYC_FLAG_HASH_BASED:
        header["source_hash_first8_hex"] = data[8:16].hex()
        header["validation_mode"] = "checked-hash"
    else:
        source_mtime, source_size = struct.unpack("<II", data[8:16])
        header["source_mtime_epoch_seconds"] = source_mtime
        header["source_size"] = source_size
        header["validation_mode"] = "timestamp"
    return header


def write_json(path: str | Path, payload: Any) -> Path:
    """Write JSON with stable formatting and a trailing newline."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    return target


def rel_posix(path: str | Path, base: str | Path) -> str:
    """Return ``path`` relative to ``base`` using POSIX separators."""
    return Path(path).resolve().relative_to(Path(base).resolve()).as_posix()
