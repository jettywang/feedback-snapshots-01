"""Internal audit plugin for the supplier-JUnit DLP acceptance.

The auditor shares the exact same ``TestReport`` objects as the public JUnit
consumer.  It performs two reads of the complete original captures:

1. ``pytest_runtest_logreport`` -- every report is snapshotted as soon as it
   is produced, i.e. *before* the public XML is written at session finish
   (``audit-before.jsonl``);
2. ``pytest_sessionfinish`` with ``trylast`` -- after the public ``LogXML`` has
   serialized ``public-supplier.xml``, the same retained report objects are
   snapshotted again (``audit-after.jsonl``) and their hashes compared.

It also feeds the retained reports through a second, unredacted
:class:`_pytest.junitxml.LogXML` instance to produce
``internal-audit.xml`` -- the complete raw report material through the real
consumption chain.  The verifier parses the two XML materials and the JSONL
instance records.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest

from _pytest.junitxml import LogXML
from _pytest.reports import TestReport

_STATE: dict[str, Any] = {}


def _out_dir() -> Path:
    raw = os.environ.get("DLP_OUT_DIR")
    if raw:
        return Path(raw)
    return Path(__file__).resolve().parent.parent / "out"


def _snapshot(report: TestReport) -> dict[str, Any]:
    return {
        "python_id": id(report),
        "nodeid": report.nodeid,
        "when": report.when,
        "outcome": report.outcome,
        "location": list(report.location) if report.location is not None else None,
        "duration": float(getattr(report, "duration", 0.0)),
        "longreprtext": report.longreprtext,
        "sections": [[heading, content] for heading, content in report.sections],
        "caplog": report.caplog,
        "capstdout": report.capstdout,
        "capstderr": report.capstderr,
        "user_properties": [[str(name), str(value)] for name, value in report.user_properties],
    }


def _payload_hash(snapshot: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(snapshot, sort_keys=True, ensure_ascii=False, default=str).encode(
            "utf-8"
        )
    ).hexdigest()


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")


def pytest_configure(config: pytest.Config) -> None:
    out_dir = _out_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    _STATE["out_dir"] = out_dir
    _STATE["reports"] = []
    _STATE["before_records"] = []
    _STATE["before_handle"] = (out_dir / "audit-before.jsonl").open(
        "w", encoding="utf-8"
    )


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    if not isinstance(report, TestReport):
        return
    snapshot = _snapshot(report)
    record = dict(snapshot)
    record["sha256"] = _payload_hash(snapshot)
    _STATE["reports"].append(report)
    _STATE["before_records"].append(record)
    handle = _STATE["before_handle"]
    handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    handle.flush()


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session: pytest.Session) -> None:
    out_dir: Path = _STATE["out_dir"]
    before_handle = _STATE.pop("before_handle", None)
    if before_handle is not None:
        before_handle.close()

    # Second read: re-snapshot the very same report objects after the public
    # writer has produced the supplier XML.
    after_records: list[dict[str, Any]] = []
    index_records: list[dict[str, Any]] = []
    for report in _STATE["reports"]:
        snapshot = _snapshot(report)
        digest = _payload_hash(snapshot)
        record = dict(snapshot)
        record["sha256"] = digest
        after_records.append(record)
        index_records.append(
            {
                "python_id": id(report),
                "nodeid": report.nodeid,
                "when": report.when,
                "outcome": report.outcome,
                "sha256": digest,
            }
        )
    _write_jsonl(out_dir / "audit-after.jsonl", after_records)

    # Complete original report material through the real JUnit consumer,
    # without any authorization policy (constructed without config).
    internal_path = out_dir / "internal-audit.xml"
    internal = LogXML(
        str(internal_path),
        prefix=None,
        suite_name="internal-audit-raw",
        logging="all",
        report_duration="total",
        family="xunit2",
        log_passing_tests=True,
    )
    internal.pytest_sessionstart()
    for report in _STATE["reports"]:
        internal.pytest_runtest_logreport(report)
    internal.pytest_sessionfinish()

    public_path = out_dir / "public-supplier.xml"
    public_info = {
        "path": str(public_path),
        "exists": public_path.exists(),
        "size": public_path.stat().st_size if public_path.exists() else 0,
        "sha256": (
            hashlib.sha256(public_path.read_bytes()).hexdigest()
            if public_path.exists()
            else None
        ),
    }
    index = {
        "plugin": "dlp-internal-audit",
        "report_instance_count": len(_STATE["reports"]),
        "before_material": "audit-before.jsonl",
        "after_material": "audit-after.jsonl",
        "raw_junit_material": "internal-audit.xml",
        "public_junit_material": "public-supplier.xml",
        "public_xml_after_write": public_info,
        "records": index_records,
    }
    (out_dir / "audit-instance-index.json").write_text(
        json.dumps(index, indent=2, ensure_ascii=False), encoding="utf-8"
    )


def pytest_unconfigure(config: pytest.Config) -> None:
    handle = _STATE.pop("before_handle", None)
    if handle is not None:
        handle.close()
