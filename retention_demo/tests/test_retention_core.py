"""Unit tests for the retention engine (phase decisions, cap, concurrency)."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pytest_retention import core  # noqa: E402


def _dead_pid() -> int:
    true_bin = shutil.which("true") or "/usr/bin/true"
    proc = __import__("subprocess").Popen([true_bin])
    dead_pid = proc.pid
    proc.wait()
    return dead_pid


def _seed_history(root: core.RetentionRoot, count: int, start_epoch: float = 1_700_000_000.0):
    dead_pid = _dead_pid()
    ids = []
    for index in range(count):
        sid = f"hist-{index:03d}-seed"
        path = root.sessions_dir / sid
        (path / "cases").mkdir(parents=True)
        owner = {
            "session_id": sid, "job_id": f"j{index}", "holder": "h",
            "os_user": os.getlogin() if hasattr(os, "getlogin") else "u",
            "uid": os.getuid(), "pid": dead_pid, "ppid": 1,
            "hostname": "host", "started_at": core.utc_now_iso(),
            "started_epoch": start_epoch + index * 60,
        }
        core.write_json_atomic(path / core.OWNER_FILENAME, owner)
        (path / core.LOCK_FILENAME).touch()
        core.write_json_atomic(path / core.MANIFEST_FILENAME, {"session_id": sid})
        ids.append(sid)
    return ids


def test_holder_info_prefers_job_env(monkeypatch):
    monkeypatch.setenv("BUILD_JOB_ID", "job-123")
    monkeypatch.setenv("RETENTION_HOLDER", "oncall-alice")
    info = core.job_holder_info()
    assert info["job_id"] == "job-123"
    assert info["holder"] == "oncall-alice"
    assert info["pid"] == os.getpid()


def test_session_handle_holds_active_lock(tmp_path):
    root = core.RetentionRoot(tmp_path / "retention")
    session = root.create_session({"job_id": "j", "holder": "h", "pid": os.getpid()})
    try:
        assert core.lock_is_held(session.path / core.LOCK_FILENAME)
        classified = root.classify_session(session.path, session.session_id)
        assert classified["active"] is True
        assert classified["lock_held"] is True
        assert classified["protected"] is True
        assert "active_lock" in classified["protect_reasons"]
        assert "current_session" in classified["protect_reasons"]
    finally:
        session.close_lock()
    assert core.lock_is_held(session.path / core.LOCK_FILENAME) is False


def test_prune_cap_evicts_oldest(tmp_path):
    root = core.RetentionRoot(tmp_path / "retention", max_sessions=4)
    ids = _seed_history(root, 6)
    report = root.prune_sessions()
    assert report["cap"] == 4
    assert report["total_before"] == 6
    assert report["removed_count"] == 2
    assert [item["session_id"] for item in report["removed"]] == ids[:2]
    remaining = {p.name for p in root.sessions_dir.iterdir() if p.is_dir()}
    assert remaining == set(ids[2:])


def test_prune_skips_active_locked_session_but_still_enforces_cap(tmp_path):
    root = core.RetentionRoot(tmp_path / "retention", max_sessions=2)
    ids = _seed_history(root, 3)
    live = root.create_session()
    try:
        report = root.prune_sessions(current_session_id=live.session_id)
        # total=4, cap=2 -> need 2 removals; the live locked session is protected.
        assert report["removed_count"] == 2
        removed_ids = {item["session_id"] for item in report["removed"]}
        assert removed_ids == set(ids[:2])
        assert live.path.is_dir()
        protected_ids = {item["session_id"] for item in report["protected"]}
        assert live.session_id in protected_ids
        assert any("active_lock" in r["reasons"] for r in report["protected"]
                   if r["session_id"] == live.session_id)
        remaining = {p.name for p in root.sessions_dir.iterdir() if p.is_dir()}
        assert live.session_id in remaining and ids[2] in remaining
    finally:
        live.close_lock()


def test_prune_skips_foreign_owner(tmp_path, monkeypatch):
    root = core.RetentionRoot(tmp_path / "retention", max_sessions=1)
    ids = _seed_history(root, 2)
    monkeypatch.setattr(core.os, "getuid", lambda: 999999)
    report = root.prune_sessions()
    assert report["removed_count"] == 0
    assert all((root.sessions_dir / sid).is_dir() for sid in ids)
    assert all(any(item["session_id"] == sid and "foreign_owner_uid" in item["reasons"]
                   for item in report["protected"]) for sid in ids)


def test_decide_case_policy():
    failed_teardown = core.CaseRecord(nodeid="t::test_x", case_dir=Path("/none"))
    failed_teardown.phases = {"setup": "passed", "call": "passed", "teardown": "failed"}
    keep, reason = core.decide_case(failed_teardown, "failed")
    assert keep is True and reason == "failure_in_teardown"

    failed_setup = core.CaseRecord(nodeid="t::s", case_dir=Path("/none"))
    failed_setup.phases = {"setup": "failed"}
    assert core.decide_case(failed_setup, "failed") == (True, "failure_in_setup")

    passed = core.CaseRecord(nodeid="t::p", case_dir=Path("/none"))
    passed.phases = {"setup": "passed", "call": "passed", "teardown": "passed"}
    assert core.decide_case(passed, "failed") == (False, None)
    assert core.decide_case(passed, "all")[0] is True
    assert core.decide_case(failed_teardown, "none") == (False, None)


def test_finalize_keeps_teardown_evidence_and_reclaims_pass(tmp_path):
    root = core.RetentionRoot(tmp_path / "retention")
    session = root.create_session()
    teardown_dir = session.path / "cases" / "teardown"
    teardown_dir.mkdir(parents=True)
    (teardown_dir / "evidence.txt").write_text("boom evidence")
    pass_dir = session.path / "cases" / "pass"
    pass_dir.mkdir(parents=True)
    (pass_dir / "out.bin").write_bytes(b"data")

    teardown_rec = core.CaseRecord("t::test_teardown", teardown_dir)
    teardown_rec.phases = {"teardown": "failed"}
    teardown_rec.longrepr = {"teardown": "Traceback ... RuntimeError"}
    pass_rec = core.CaseRecord("t::test_pass", pass_dir)
    pass_rec.phases = {"call": "passed"}

    manifest = core.finalize_session(session, [teardown_rec, pass_rec], "failed", 1)
    assert manifest["counts"] == {"cases_total": 2, "cases_kept": 1, "cases_removed": 1}
    assert teardown_dir.is_dir()
    assert (teardown_dir / core.DECISION_FILENAME).is_file()
    decision = json.loads((teardown_dir / core.DECISION_FILENAME).read_text())
    assert decision["reason"] == "failure_in_teardown"
    assert decision["job_id"] == session.owner["job_id"]
    assert (teardown_dir / core.KEEP_FILENAME).is_file()
    assert (teardown_dir / "failure-teardown.txt").read_text().startswith("Phase: teardown")
    assert not pass_dir.exists()
    assert session.path.is_dir()  # retained because of the kept case
    session.close_lock()


def test_finalize_removes_clean_session_directory(tmp_path):
    root = core.RetentionRoot(tmp_path / "retention")
    session = root.create_session()
    case_dir = session.path / "cases" / "ok"
    case_dir.mkdir(parents=True)
    rec = core.CaseRecord("t::test_ok", case_dir)
    rec.phases = {"setup": "passed", "call": "passed", "teardown": "passed"}
    manifest = core.finalize_session(session, [rec], "failed", 0)
    assert manifest["session_dir_retained"] is False
    assert not session.path.exists()
    log_lines = (root.root / "session-log.jsonl").read_text().strip().splitlines()
    assert any(json.loads(line)["event"] == "session_finalized" for line in log_lines)


def test_slugify_and_safe_rmtree_guard(tmp_path):
    assert core.slugify("a/b::c[d]") == "a_b__c_d"
    root = core.RetentionRoot(tmp_path / "retention")
    outside = tmp_path / "outside"
    outside.mkdir()
    with pytest.raises(ValueError):
        root._safe_rmtree(outside)
