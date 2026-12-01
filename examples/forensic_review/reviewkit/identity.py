"""Stable identifiers and hashing for forensic review records.

The identity scheme is deliberately deterministic: re-running the same
investigator checklist (same review id and item ids) reproduces the same
``record_id`` and ``page_uid``.  That is what lets a confirmation ledger
survive a missing-page recovery and lets duplicate citations be matched to
one stable read object.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from zoneinfo import ZoneInfo

SCHEMA_RECORD = "forensic-review/record/v1"
SCHEMA_FAILURE = "forensic-review/failure/v1"
SCHEMA_PAGE_OBJECT = "forensic-review/page-object/v1"
SCHEMA_CONFIRMATION = "forensic-review/confirmation/v1"

ID_SEPARATOR = "\x1f"


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    """Return the SHA-256 hex digest of UTF-8 encoded extracted text."""
    return sha256_hex(text.encode("utf-8"))


def stable_id(prefix: str, *parts: str) -> str:
    """Build a compact, deterministic, prefixed id from identity parts."""
    digest = hashlib.sha256(ID_SEPARATOR.join(parts).encode("utf-8")).hexdigest()[:16]
    return f"{prefix}_{digest}"


def page_uid(source_id: str, page_number: int) -> str:
    """Identity of one physical page in one original document.

    Depends on the original document's stable evidence id and the actual
    1-based page number inside the PDF -- not on which checklist row cited it
    or when the review ran.
    """
    return stable_id("pg", source_id, str(int(page_number)))


def record_id(review_id: str, item_id: str, source_id: str, page_number: int) -> str:
    """Identity of one checklist selection within one review round.

    Adds the selection scope (the review batch and the investigator's stable
    item id) on top of the source/page identity.  Repeated citations of the
    same page therefore differ here while sharing ``page_uid``.
    """
    return stable_id("rec", review_id, item_id, source_id, str(int(page_number)))


def now_iso(tz: str | None = "Asia/Shanghai") -> str:
    """Return a timezone-aware ISO-8601 timestamp (defaults to the review TZ)."""
    moment = datetime.now(ZoneInfo(tz)) if tz else datetime.now().astimezone()
    return moment.isoformat(timespec="seconds")


def short_hash(digest: str, length: int = 12) -> str:
    """Shorten a hex digest for human-facing previews."""
    return digest[:length]
