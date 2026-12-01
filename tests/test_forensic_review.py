"""Tests for the forensic page-selection review kit (examples/forensic_review).

These tests exercise the contract described in the task:

* pdfplumber text output stays byte-compatible with ``Page.extract_text()``;
* every record traces back to the original file (path + sha256) and the real
  1-based PDF page number;
* identity is layered as ``page_uid`` (source + actual page) and
  ``record_id`` (review selection + checklist item);
* checklist order is preserved and repeated citations stay separate rows
  sharing one stable page object;
* missing pages/files are saved as failure items without aborting the run;
* after a missing page is recovered, previously confirmed records survive in
  the durable ledger and re-attach to the re-run.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_DIR = REPO_ROOT / "examples" / "forensic_review"
if str(EXAMPLE_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLE_DIR))

import pdfplumber  # noqa: E402

from reviewkit.checklist import load_checklist  # noqa: E402
from reviewkit.fixtures import (  # noqa: E402
    write_example_checklist,
    write_example_docs,
    write_pdf,
)
from reviewkit.identity import page_uid, record_id  # noqa: E402
from reviewkit.ledger import ConfirmationLedger  # noqa: E402
from reviewkit.runner import read_jsonl, run_review  # noqa: E402


def _write_scenario(root: Path, *, beta_recovered: bool = False) -> Path:
    docs = root / "docs"
    write_example_docs(docs, beta_recovered=beta_recovered)
    checklist_path = root / "checklist.json"
    write_example_checklist(checklist_path)
    return checklist_path


def test_identity_ids_are_deterministic_and_layered() -> None:
    uid_a = page_uid("EVID-ALPHA", 1)
    uid_b = page_uid("EVID-ALPHA", 1)
    uid_other_page = page_uid("EVID-ALPHA", 2)
    uid_other_doc = page_uid("EVID-BETA", 1)
    assert uid_a == uid_b and uid_a.startswith("pg_")
    assert uid_a != uid_other_page != uid_other_doc

    rec_one = record_id("REVIEW-1", "SEL-001", "EVID-ALPHA", 1)
    rec_dup = record_id("REVIEW-1", "SEL-004", "EVID-ALPHA", 1)
    rec_other_review = record_id("REVIEW-2", "SEL-001", "EVID-ALPHA", 1)
    assert rec_one != rec_dup and rec_one != rec_other_review
    assert rec_one == record_id("REVIEW-1", "SEL-001", "EVID-ALPHA", 1)


def test_record_text_is_plain_pdfplumber_extract(tmp_path: Path) -> None:
    pdf_path = write_pdf(
        tmp_path / "tiny.pdf",
        [["TOKEN-TINY-1", "second line"], ["TOKEN-TINY-2"]],
    )
    checklist = {
        "review_id": "TINY-REVIEW",
        "title": "tiny",
        "investigator": "tester",
        "submitted_at": "2026-12-02T09:00:00+08:00",
        "docs_root": ".",
        "selections": [
            {"item_id": "T1", "source_id": "SRC-TINY", "file": "tiny.pdf", "page": 1},
            {"item_id": "T2", "source_id": "SRC-TINY", "file": "tiny.pdf", "page": 2},
        ],
    }
    checklist_path = tmp_path / "checklist.json"
    checklist_path.write_text(json.dumps(checklist), encoding="utf-8")

    result = run_review(checklist_path, tmp_path / "out", at="2026-12-02T09:00:00+08:00")
    with pdfplumber.open(pdf_path) as pdf:
        assert result.record_by_seq(1)["extraction"]["text"] == pdf.pages[0].extract_text()
        assert result.record_by_seq(2)["extraction"]["text"] == pdf.pages[1].extract_text()

    record = result.record_by_seq(1)
    assert record["provenance"]["pdf_page_number"] == 1
    assert record["provenance"]["pdf_total_pages"] == 2
    assert record["provenance"]["engine"] == "pdfplumber"
    assert record["identity"]["source_sha256"] == __import__("hashlib").sha256(
        pdf_path.read_bytes()
    ).hexdigest()
    assert record["identity"]["page_uid"] == page_uid("SRC-TINY", 1)
    assert record["identity"]["record_id"] == record_id("TINY-REVIEW", "T1", "SRC-TINY", 1)


def test_order_duplicates_and_failure_items(tmp_path: Path) -> None:
    checklist_path = _write_scenario(tmp_path)
    result = run_review(checklist_path, tmp_path / "run1", at="2026-12-02T09:05:00+08:00")

    assert [r["seq"] for r in result.records] == list(range(1, 10))
    assert result.stats["pages_read_ok"] == 7
    assert result.stats["failures"] == 2
    assert result.stats["unique_physical_pages"] == 5
    assert result.stats["duplicate_citations"] == 2

    by_code = {f["failure"]["code"]: f for f in result.failures}
    assert set(by_code) == {"PAGE_OUT_OF_RANGE", "SOURCE_FILE_NOT_FOUND"}
    assert by_code["PAGE_OUT_OF_RANGE"]["selection"]["item_id"] == "SEL-006"
    assert by_code["PAGE_OUT_OF_RANGE"]["failure"]["total_pages"] == 2
    assert by_code["SOURCE_FILE_NOT_FOUND"]["selection"]["item_id"] == "SEL-009"

    sel1 = result.record_by_seq(1)
    sel4 = result.record_by_seq(4)
    sel2 = result.record_by_seq(2)
    sel8 = result.record_by_seq(8)
    assert sel4["identity"]["page_uid"] == sel1["identity"]["page_uid"]
    assert sel4["extraction"]["content_sha256"] == sel1["extraction"]["content_sha256"]
    assert sel4["identity"]["record_id"] != sel1["identity"]["record_id"]
    assert sel4["duplicate_of"] == {"seq": 1, "item_id": "SEL-001"}
    assert sel8["duplicate_of"] == {"seq": 2, "item_id": "SEL-002"}
    assert sel1["same_page_seqs"] == [1, 4]
    assert sel2["same_page_seqs"] == [2, 8]

    page_objects = read_jsonl(tmp_path / "run1" / "page_objects.jsonl")
    assert len(page_objects) == 5
    alpha_p1 = next(p for p in page_objects if p["page_uid"] == sel1["identity"]["page_uid"])
    assert [c["seq"] for c in alpha_p1["citations"]] == [1, 4]
    assert "ALPHA-P1-7K2Q-2026" in alpha_p1["text"]

    failures_on_disk = read_jsonl(tmp_path / "run1" / "failures.jsonl")
    assert {f["seq"] for f in failures_on_disk} == {6, 9}
    assert (tmp_path / "run1" / "preview.md").exists()
    assert (tmp_path / "run1" / "comparison.md").exists()
    summary = json.loads((tmp_path / "run1" / "run_summary.json").read_text(encoding="utf-8"))
    assert [row["seq"] for row in summary["order_index"]] == list(range(1, 10))


def test_confirmation_survives_missing_page_recovery(tmp_path: Path) -> None:
    checklist_path = _write_scenario(tmp_path, beta_recovered=False)
    out1 = tmp_path / "run1"
    ledger_path = tmp_path / "confirmations.json"

    run1 = run_review(checklist_path, out1, at="2026-12-02T09:05:00+08:00")
    ledger = ConfirmationLedger(ledger_path)
    confirmed = {}
    for seq, reviewer_note in {
        1: ("复核员·林", "A-1 核对一致"),
        2: ("复核员·林", "B-1 日志核对"),
        4: ("复核员·林", "重复页对证一致"),
    }.items():
        reviewer, note = reviewer_note
        entry = ledger.confirm(
            run1.record_by_seq(seq), reviewer, note=note, at="2026-12-02T10:00:00+08:00"
        )
        confirmed[seq] = entry

    assert len(ledger) == 3
    assert ledger_path.exists()
    assert (tmp_path / "confirmations.events.jsonl").exists()

    # Recover the missing beta page (2-page beta -> 3-page beta).
    write_example_docs(tmp_path / "docs", beta_recovered=True)

    # A fresh ledger instance loads the persisted store (new session/process).
    reloaded = ConfirmationLedger(ledger_path)
    assert reloaded.all() == ledger.all()

    run2 = run_review(
        checklist_path,
        tmp_path / "run2",
        ledger=reloaded,
        at="2026-12-02T11:50:00+08:00",
    )
    assert run2.stats["failures"] == 1  # only the never-provided gamma row
    recovered = run2.record_by_seq(6)
    assert "BETA-P3-6C2D-2026" in recovered["extraction"]["text"]
    assert recovered["provenance"]["pdf_total_pages"] == 3

    # Previously confirmed records are preserved with their original sign-off.
    for seq in (1, 2, 4):
        old = confirmed[seq]
        new_record = run2.record_by_seq(seq)
        attached = new_record["confirmation"]
        assert attached is not None
        assert attached["confirmed_at"] == old["confirmed_at"] == "2026-12-02T10:00:00+08:00"
        assert attached["reviewer"] == "复核员·林"
        assert attached["note"] == old["note"]
        assert attached["record_id"] == old["record_id"]
        assert attached["page_object_stable"] is True

    # Beta's whole-file sha changes when the page is appended, but the page
    # object identity and extracted-text hash stay stable.
    beta_seq2 = run2.record_by_seq(2)
    assert beta_seq2["confirmation"]["recheck"]["source_hash_matches"] is False
    assert beta_seq2["confirmation"]["recheck"]["content_hash_matches"] is True

    # The ledger snapshot itself was not mutated by attaching confirmations.
    assert set(reloaded.all().keys()) == {entry["record_id"] for entry in confirmed.values()}
    assert len(reloaded) == 3

    # Confirming the newly recovered record merges into the same ledger and
    # leaves the earlier entries untouched.
    new_entry = reloaded.confirm(
        recovered, "复核员·林", note="恢复后补认 B-3", at="2026-12-02T11:46:00+08:00"
    )
    assert len(reloaded) == 4
    assert reloaded.get(new_entry["record_id"])["confirmed_at"] == "2026-12-02T11:46:00+08:00"
    for seq, old_entry in confirmed.items():
        rid = old_entry["record_id"]
        assert reloaded.get(rid) == old_entry

    # A final run renders every confirmation and verifies all records vs files.
    run3 = run_review(checklist_path, tmp_path / "final", ledger=reloaded, at="2026-12-02T11:55:00+08:00")
    assert run3.stats["confirmed"] == 4
    assert run3.stats["confirmed_recheck_ok"] == 4
    assert run3.stats["verification_all_ok"] is True
    final_records = read_jsonl(tmp_path / "final" / "records.jsonl")
    attached_by_seq = {r["seq"]: r.get("confirmation") for r in final_records if r["status"] == "ok"}
    assert attached_by_seq[1]["confirmed_at"] == "2026-12-02T10:00:00+08:00"
    assert attached_by_seq[6]["confirmed_at"] == "2026-12-02T11:46:00+08:00"


def test_missing_source_file_restored_with_identical_bytes(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    checklist = {
        "review_id": "SRC-RESTORE",
        "title": "source restore",
        "investigator": "tester",
        "submitted_at": "2026-12-02T09:00:00+08:00",
        "docs_root": "docs",
        "selections": [
            {"item_id": "G1", "source_id": "EVID-GAMMA", "file": "gamma.pdf", "page": 1}
        ],
    }
    checklist_path = tmp_path / "checklist.json"
    checklist_path.write_text(json.dumps(checklist), encoding="utf-8")

    run1 = run_review(checklist_path, tmp_path / "run1")
    assert run1.failures[0]["failure"]["code"] == "SOURCE_FILE_NOT_FOUND"

    gamma = write_pdf(docs / "gamma.pdf", [["GAMMA RESTORED TOKEN GAMMA-P1"]])
    run2 = run_review(checklist_path, tmp_path / "run2")
    assert run2.stats["failures"] == 0
    record = run2.record_by_seq(1)
    assert "GAMMA-P1" in record["extraction"]["text"]
    assert record["identity"]["source_sha256"] == __import__("hashlib").sha256(
        gamma.read_bytes()
    ).hexdigest()
    assert record["identity"]["record_id"] == record_id("SRC-RESTORE", "G1", "EVID-GAMMA", 1)


def test_demo_end_to_end_self_checks(tmp_path: Path) -> None:
    import demo

    outcome = demo.run_demo(tmp_path / "demo", verbose=False)
    assert all(check["ok"] for check in outcome["checks"])
    output = outcome["output_dir"]
    for name in (
        "preview.md",
        "comparison.md",
        "records.jsonl",
        "page_objects.jsonl",
        "failures.jsonl",
        "run_summary.json",
        "verification_report.json",
        "confirmations.json",
        "confirmations.events.jsonl",
        "run1_initial/records.jsonl",
        "run2_recovered/records.jsonl",
        "demo_checks.json",
    ):
        assert (output / name).exists(), name

    final_summary = json.loads((output / "run_summary.json").read_text(encoding="utf-8"))
    assert final_summary["pages_read_ok"] == 8
    assert final_summary["failures"] == 1
    assert final_summary["confirmed"] == 5
    assert final_summary["verification_all_ok"] is True

    ledger_store = json.loads((output / "confirmations.json").read_text(encoding="utf-8"))
    assert len(ledger_store["confirmations"]) == 5
    timestamps = {entry["confirmed_at"] for entry in ledger_store["confirmations"].values()}
    assert "2026-12-02T10:05:00+08:00" in timestamps
    assert "2026-12-02T11:46:00+08:00" in timestamps

    preview = (output / "preview.md").read_text(encoding="utf-8")
    assert "SEL-006" in preview and "BETA-P3-6C2D-2026" in preview
    assert "PAGE_OUT_OF_RANGE" in (output / "run1_initial" / "preview.md").read_text(encoding="utf-8")
    comparison = (output / "comparison.md").read_text(encoding="utf-8")
    assert "record_id" in comparison and "page_uid" in comparison


def test_cli_run_and_confirm_smoke(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from reviewkit.cli import main

    checklist_path = _write_scenario(tmp_path / "cli")
    out_dir = tmp_path / "cli" / "out"
    ledger_path = tmp_path / "cli" / "ledger.json"

    rc = main(
        [
            "run",
            "-c", str(checklist_path),
            "-o", str(out_dir),
            "--ledger", str(ledger_path),
            "--at", "2026-12-02T09:05:00+08:00",
        ]
    )
    assert rc == 0
    assert (out_dir / "records.jsonl").exists()

    rc = main(
        [
            "confirm",
            "-r", str(out_dir / "records.jsonl"),
            "--seq", "1",
            "--ledger", str(ledger_path),
            "--reviewer", "CLI 复核员",
            "--at", "2026-12-02T10:00:00+08:00",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert "CLI 复核员" in captured.out
    store = json.loads(ledger_path.read_text(encoding="utf-8"))
    assert len(store["confirmations"]) == 1
