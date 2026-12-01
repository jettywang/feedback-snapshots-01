"""pdfplumber-backed page reading with source/page/selection provenance.

Every successful read produces a machine record whose ``extraction.text`` is
the verbatim result of ``pdfplumber.Page.extract_text()`` -- the ordinary
text-extraction API stays the source of truth.  Missing files, out-of-range
pages and unreadable PDFs become failure items instead of raising, so one
bad checklist row never aborts the review.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pdfplumber

from .identity import (
    SCHEMA_FAILURE,
    SCHEMA_RECORD,
    now_iso,
    page_uid as make_page_uid,
    record_id as make_record_id,
    sha256_hex,
    sha256_text,
)
from .checklist import Selection

ERROR_SOURCE_FILE_NOT_FOUND = "SOURCE_FILE_NOT_FOUND"
ERROR_SOURCE_PATH_IS_DIRECTORY = "SOURCE_PATH_IS_DIRECTORY"
ERROR_SOURCE_UNREADABLE = "SOURCE_UNREADABLE"
ERROR_PAGE_OUT_OF_RANGE = "PAGE_OUT_OF_RANGE"
ERROR_PDF_UNREADABLE = "PDF_UNREADABLE"

FAILURE_CODES = (
    ERROR_SOURCE_FILE_NOT_FOUND,
    ERROR_SOURCE_PATH_IS_DIRECTORY,
    ERROR_SOURCE_UNREADABLE,
    ERROR_PAGE_OUT_OF_RANGE,
    ERROR_PDF_UNREADABLE,
)


@dataclass
class Outcome:
    """Result of reading one checklist row: exactly one of record/failure."""

    record: dict[str, Any] | None
    failure: dict[str, Any] | None


class Reader:
    """Read checklist selections through pdfplumber.

    Successfully read physical pages are cached by ``page_uid`` within one
    run, so repeated citations reuse the same stable read object (same text
    hash and read timestamp) while each checklist row still gets its own
    selection-scoped record.
    """

    def __init__(self, docs_root: str | Path, extract_kwargs: dict[str, Any] | None = None) -> None:
        self.docs_root = Path(docs_root)
        self.extract_kwargs: dict[str, Any] = dict(extract_kwargs or {})
        self._page_cache: dict[str, dict[str, Any]] = {}
        self._fingerprint_cache: dict[str, tuple[str, int]] = {}

    def resolve_path(self, file_value: str) -> Path:
        candidate = Path(file_value)
        return candidate if candidate.is_absolute() else (self.docs_root / candidate)

    def _fingerprint(self, path: Path) -> tuple[str, int]:
        key = str(path)
        if key not in self._fingerprint_cache:
            raw = path.read_bytes()
            self._fingerprint_cache[key] = (sha256_hex(raw), len(raw))
        return self._fingerprint_cache[key]

    def _failure(
        self,
        selection: Selection,
        review_id: str,
        code: str,
        message: str,
        *,
        resolved_path: Path | None = None,
        total_pages: int | None = None,
        occurred_at: str | None = None,
    ) -> dict[str, Any]:
        return {
            "schema": SCHEMA_FAILURE,
            "status": "failed",
            "seq": selection.seq,
            "review_id": review_id,
            "selection": selection.to_dict(),
            "failure": {
                "code": code,
                "message": message,
                "resolved_path": str(resolved_path.resolve()) if resolved_path is not None else None,
                "requested_page": selection.page,
                "total_pages": total_pages,
                "occurred_at": occurred_at or now_iso(),
            },
        }

    def read(self, selection: Selection, review_id: str, *, at: str | None = None) -> Outcome:
        """Read one checklist selection; never raise for expected lookup errors."""
        timestamp = at or now_iso()
        path = self.resolve_path(selection.file)

        if not path.exists():
            return Outcome(
                None,
                self._failure(
                    selection,
                    review_id,
                    ERROR_SOURCE_FILE_NOT_FOUND,
                    f"原档不存在: {selection.file} (解析为 {path})",
                    resolved_path=path,
                    occurred_at=timestamp,
                ),
            )
        if path.is_dir():
            return Outcome(
                None,
                self._failure(
                    selection,
                    review_id,
                    ERROR_SOURCE_PATH_IS_DIRECTORY,
                    f"清单路径是目录而不是 PDF 文件: {path}",
                    resolved_path=path,
                    occurred_at=timestamp,
                ),
            )

        try:
            source_sha, source_size = self._fingerprint(path)
        except OSError as exc:
            return Outcome(
                None,
                self._failure(
                    selection,
                    review_id,
                    ERROR_SOURCE_UNREADABLE,
                    f"原档无法读取字节: {type(exc).__name__}: {exc}",
                    resolved_path=path,
                    occurred_at=timestamp,
                ),
            )

        page_uid_value = make_page_uid(selection.source_id, selection.page)
        cached_page = self._page_cache.get(page_uid_value)
        if cached_page is not None:
            return Outcome(self._build_record(selection, review_id, cached_page, timestamp), None)

        try:
            with pdfplumber.open(path) as pdf:
                total_pages = len(pdf.pages)
                if selection.page < 1 or selection.page > total_pages:
                    return Outcome(
                        None,
                        self._failure(
                            selection,
                            review_id,
                            ERROR_PAGE_OUT_OF_RANGE,
                            f"请求第 {selection.page} 页，但原档《{selection.file}》实际只有 {total_pages} 页",
                            resolved_path=path,
                            total_pages=total_pages,
                            occurred_at=timestamp,
                        ),
                    )
                page = pdf.pages[selection.page - 1]
                actual_page_number = int(page.page_number)
                text = page.extract_text(**self.extract_kwargs) or ""
        except Exception as exc:  # pdfminer/pdfplumber raise several parser errors
            return Outcome(
                None,
                self._failure(
                    selection,
                    review_id,
                    ERROR_PDF_UNREADABLE,
                    f"pdfplumber 无法解析 PDF: {type(exc).__name__}: {exc}",
                    resolved_path=path,
                    occurred_at=timestamp,
                ),
            )

        if actual_page_number != selection.page:
            # pdfplumber page_number is 1-based and follows document order;
            # a mismatch would indicate an unexpected indexing change.
            return Outcome(
                None,
                self._failure(
                    selection,
                    review_id,
                    ERROR_PDF_UNREADABLE,
                    f"pdfplumber 实际页号 {actual_page_number} 与请求页 {selection.page} 不一致",
                    resolved_path=path,
                    total_pages=total_pages,
                    occurred_at=timestamp,
                ),
            )

        page_object = {
            "page_uid": page_uid_value,
            "source_id": selection.source_id,
            "source_path": str(path.resolve()),
            "source_sha256": source_sha,
            "source_size": source_size,
            "page_number": actual_page_number,
            "total_pages": total_pages,
            "text": text,
            "char_count": len(text),
            "content_sha256": sha256_text(text),
            "engine_version": pdfplumber.__version__,
            "extract_settings": dict(self.extract_kwargs),
            "read_at": timestamp,
        }
        self._page_cache[page_uid_value] = page_object
        return Outcome(self._build_record(selection, review_id, page_object, timestamp), None)

    @staticmethod
    def _build_record(
        selection: Selection,
        review_id: str,
        page_object: dict[str, Any],
        timestamp: str,
    ) -> dict[str, Any]:
        record_identity = make_record_id(
            review_id, selection.item_id, selection.source_id, selection.page
        )
        return {
            "schema": SCHEMA_RECORD,
            "status": "ok",
            "seq": selection.seq,
            "review_id": review_id,
            "selection": selection.to_dict(),
            "identity": {
                "record_id": record_identity,
                "page_uid": page_object["page_uid"],
                "review_id": review_id,
                "item_id": selection.item_id,
                "source_id": selection.source_id,
                "source_sha256": page_object["source_sha256"],
                "page_number": page_object["page_number"],
            },
            "provenance": {
                "source_path": page_object["source_path"],
                "source_size": page_object["source_size"],
                "source_sha256": page_object["source_sha256"],
                "pdf_page_number": page_object["page_number"],
                "pdf_total_pages": page_object["total_pages"],
                "engine": "pdfplumber",
                "engine_version": page_object["engine_version"],
                "extract_settings": page_object["extract_settings"],
                "read_at": page_object["read_at"],
                "record_assembled_at": timestamp,
            },
            "extraction": {
                "text": page_object["text"],
                "char_count": page_object["char_count"],
                "content_sha256": page_object["content_sha256"],
            },
            "duplicate_of": None,
            "same_page_seqs": [],
            "confirmation": None,
        }


def verify_record(record: dict[str, Any], docs_root: str | Path | None = None) -> dict[str, Any]:
    """Re-open the original PDF and re-check one machine record against it.

    This is the "stable cross-verification" hook: it recomputes the source
    file hash and the verbatim pdfplumber text hash.  Returns a structured
    verification report; ``ok`` is True only when every check passes.
    """
    identity = record["identity"]
    extraction = record["extraction"]
    provenance = record["provenance"]

    path = Path(provenance.get("source_path") or "")
    if not path.is_absolute() and docs_root is not None:
        path = Path(docs_root) / record["selection"]["file"]
    checks: dict[str, bool] = {}
    details: dict[str, Any] = {}

    checks["source_exists"] = path.exists()
    if not checks["source_exists"]:
        details["reason"] = f"原档缺失: {path}"
        return {
            "record_id": identity["record_id"],
            "page_uid": identity["page_uid"],
            "ok": False,
            "checks": checks,
            "details": details,
            "verified_at": now_iso(),
        }

    raw = path.read_bytes()
    current_source_sha = sha256_hex(raw)
    checks["source_sha256_match"] = current_source_sha == identity["source_sha256"]
    details["source_sha256"] = current_source_sha

    try:
        with pdfplumber.open(path) as pdf:
            total = len(pdf.pages)
            page_number = identity["page_number"]
            checks["page_in_range"] = 1 <= page_number <= total
            if checks["page_in_range"]:
                text = pdf.pages[page_number - 1].extract_text(
                    **provenance.get("extract_settings") or {}
                ) or ""
                checks["text_identical"] = text == extraction["text"]
                checks["content_sha256_match"] = sha256_text(text) == extraction["content_sha256"]
                details["content_sha256"] = sha256_text(text)
                details["total_pages"] = total
            else:
                details["total_pages"] = total
    except Exception as exc:  # noqa: BLE001 - verification reports rather than raises
        checks["pdf_readable"] = False
        details["error"] = f"{type(exc).__name__}: {exc}"
        return {
            "record_id": identity["record_id"],
            "page_uid": identity["page_uid"],
            "ok": False,
            "checks": checks,
            "details": details,
            "verified_at": now_iso(),
        }

    checks["pdf_readable"] = True
    return {
        "record_id": identity["record_id"],
        "page_uid": identity["page_uid"],
        "ok": all(checks.values()),
        "checks": checks,
        "details": details,
        "verified_at": now_iso(),
    }


def verify_records(records: list[dict[str, Any]], docs_root: str | Path | None = None) -> list[dict[str, Any]]:
    """Verify every successful record in checklist order."""
    return [verify_record(record, docs_root) for record in records if record.get("status") == "ok"]
