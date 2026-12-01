"""End-to-end review run: checklist -> records/failures/page objects -> files."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .checklist import Checklist, load_checklist
from .identity import SCHEMA_PAGE_OBJECT, now_iso
from .ledger import ConfirmationLedger
from .reader import Reader, verify_records
from .report import render_comparison, render_preview, write_json, write_jsonl


@dataclass
class RunResult:
    review_id: str
    checklist: Checklist
    records: list[dict[str, Any]]
    page_objects: list[dict[str, Any]]
    failures: list[dict[str, Any]]
    stats: dict[str, Any]
    generated_at: str
    out_dir: Path | None = None
    verification: list[dict[str, Any]] | None = None

    def record_by_seq(self, seq: int) -> dict[str, Any]:
        for record in self.records:
            if record["seq"] == seq and record.get("status") == "ok":
                return record
        raise KeyError(f"no successful record with seq={seq}")


def _build_page_object(record: dict[str, Any]) -> dict[str, Any]:
    identity = record["identity"]
    provenance = record["provenance"]
    extraction = record["extraction"]
    return {
        "schema": SCHEMA_PAGE_OBJECT,
        "page_uid": identity["page_uid"],
        "source_id": identity["source_id"],
        "source_path": provenance["source_path"],
        "source_sha256": identity["source_sha256"],
        "source_size": provenance["source_size"],
        "page_number": identity["page_number"],
        "pdf_total_pages": provenance["pdf_total_pages"],
        "text": extraction["text"],
        "char_count": extraction["char_count"],
        "content_sha256": extraction["content_sha256"],
        "engine": provenance["engine"],
        "engine_version": provenance["engine_version"],
        "extract_settings": provenance["extract_settings"],
        "read_at": provenance["read_at"],
        "citations": [],
    }


def run_review(
    checklist: str | Path | Checklist,
    out_dir: str | Path | None = None,
    *,
    docs_root: str | Path | None = None,
    ledger: ConfirmationLedger | None = None,
    extract_kwargs: dict[str, Any] | None = None,
    at: str | None = None,
    write_artifacts: bool = True,
    verify: bool = True,
) -> RunResult:
    """Process a checklist in submitted order and (optionally) write artifacts.

    Artifacts written into ``out_dir``:

    * ``records.jsonl``      -- one unified machine record per checklist row
      (``status=ok`` or ``status=failed``), in checklist order;
    * ``page_objects.jsonl`` -- one stable read object per distinct physical
      page (shared by repeated citations), with citation links;
    * ``failures.jsonl``     -- the saved failure items only;
    * ``preview.md``         -- investigator-facing preview in list order;
    * ``comparison.md``      -- preview <-> machine-record comparison;
    * ``run_summary.json``  -- counts, ordering index and artifact manifest;
    * ``verification_report.json`` -- re-opening the PDFs to cross-check.
    """
    generated_at = at or now_iso()
    if isinstance(checklist, Checklist):
        cl = checklist
        if docs_root is not None:
            cl = Checklist(
                review_id=cl.review_id,
                title=cl.title,
                investigator=cl.investigator,
                submitted_at=cl.submitted_at,
                docs_root=Path(docs_root).resolve(),
                selections=cl.selections,
                source=cl.source,
                raw=cl.raw,
            )
    else:
        cl = load_checklist(checklist, docs_root=docs_root)

    reader = Reader(cl.docs_root, extract_kwargs=extract_kwargs)
    records: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    page_objects_by_uid: dict[str, dict[str, Any]] = {}
    first_seen: dict[str, tuple[int, str]] = {}
    citation_seqs: dict[str, list[int]] = {}

    for selection in cl.selections:
        outcome = reader.read(selection, cl.review_id, at=generated_at)
        if outcome.failure is not None:
            failures.append(outcome.failure)
            records.append(outcome.failure)
            continue

        record = outcome.record
        assert record is not None
        page_uid_value = record["identity"]["page_uid"]
        citation_seqs.setdefault(page_uid_value, []).append(selection.seq)

        if page_uid_value not in page_objects_by_uid:
            page_objects_by_uid[page_uid_value] = _build_page_object(record)
            first_seen[page_uid_value] = (selection.seq, selection.item_id)
        page_objects_by_uid[page_uid_value]["citations"].append(
            {
                "seq": selection.seq,
                "item_id": selection.item_id,
                "record_id": record["identity"]["record_id"],
            }
        )

        if page_uid_value in first_seen and first_seen[page_uid_value][0] != selection.seq:
            first_seq, first_item = first_seen[page_uid_value]
            record["duplicate_of"] = {"seq": first_seq, "item_id": first_item}

        if ledger is not None:
            record["confirmation"] = ledger.attach(record)

        records.append(record)

    for record in records:
        if record.get("status") == "ok":
            record["same_page_seqs"] = list(citation_seqs[record["identity"]["page_uid"]])

    page_objects = list(page_objects_by_uid.values())

    confirmed_records = [r for r in records if r.get("status") == "ok" and r.get("confirmation")]
    confirmed_recheck_ok = sum(
        1 for r in confirmed_records if r["confirmation"].get("page_object_stable")
    )
    source_hash_drift = sum(
        1
        for r in confirmed_records
        if not r["confirmation"].get("recheck", {}).get("source_hash_matches", True)
    )
    duplicate_citations = sum(
        1 for r in records if r.get("status") == "ok" and r.get("duplicate_of")
    )
    failure_codes: dict[str, int] = {}
    for failure in failures:
        code = failure["failure"]["code"]
        failure_codes[code] = failure_codes.get(code, 0) + 1

    verification = verify_records(records, cl.docs_root) if verify else None
    verification_ok = all(item["ok"] for item in verification) if verification is not None else None

    stats = {
        "review_id": cl.review_id,
        "generated_at": generated_at,
        "checklist": str(cl.source) if cl.source else None,
        "docs_root": str(cl.docs_root),
        "selections_total": len(cl.selections),
        "pages_read_ok": sum(1 for r in records if r.get("status") == "ok"),
        "failures": len(failures),
        "failure_codes": failure_codes,
        "unique_physical_pages": len(page_objects),
        "duplicate_citations": duplicate_citations,
        "confirmed": len(confirmed_records),
        "confirmed_recheck_ok": confirmed_recheck_ok,
        "confirmed_source_hash_drift": source_hash_drift,
        "verification_all_ok": verification_ok,
        "order_index": [
            {
                "seq": record["seq"],
                "item_id": record["selection"]["item_id"],
                "status": record["status"],
                "record_id": record.get("identity", {}).get("record_id"),
                "page_uid": record.get("identity", {}).get("page_uid"),
                "failure_code": record.get("failure", {}).get("code"),
            }
            for record in records
        ],
    }

    result = RunResult(
        review_id=cl.review_id,
        checklist=cl,
        records=records,
        page_objects=page_objects,
        failures=failures,
        stats=stats,
        generated_at=generated_at,
        out_dir=Path(out_dir) if out_dir is not None else None,
        verification=verification,
    )

    if write_artifacts and out_dir is not None:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        write_jsonl(out / "records.jsonl", records)
        write_jsonl(out / "page_objects.jsonl", page_objects)
        write_jsonl(out / "failures.jsonl", failures)
        write_text = render_preview(cl, records, stats, generated_at=generated_at)
        (out / "preview.md").write_text(write_text, encoding="utf-8")
        (out / "comparison.md").write_text(render_comparison(records), encoding="utf-8")
        write_json(out / "run_summary.json", stats)
        if verification is not None:
            write_json(out / "verification_report.json", verification)

    return result


def read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    target = Path(path)
    rows: list[dict[str, Any]] = []
    for line in target.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows
