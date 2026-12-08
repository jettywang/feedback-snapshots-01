"""Acceptance tests for generation-attributed WAL recovery (SS-261208-W18).

Run with the project virtualenv from the workspace root::

    .venv/bin/python -m pytest tests/ -v
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import apsw
import pytest

from generation_recovery.drill import run_drill
from generation_recovery.identity import read_main_header, read_wal_header
from generation_recovery.service import GenerationMaintenanceService


def _check_map(report: dict) -> dict[str, bool]:
    return {item["name"]: bool(item["ok"]) for item in report["checks"]}


def test_header_parsers_discriminate_page_size_and_salt(tmp_path: Path) -> None:
    database = tmp_path / "headers.db"
    connection = apsw.Connection(str(database))
    assert connection.execute("pragma page_size=4096").fetchall() == []
    assert connection.execute("pragma journal_mode=wal").fetchone()[0] == "wal"
    connection.execute("create table t(id integer primary key, v blob)")
    connection.execute("begin")
    for i in range(20):
        connection.execute("insert into t values(?,?)", (i, bytes([i % 256]) * 500))
    connection.execute("commit")

    main_header = read_main_header(database)
    wal_header = read_wal_header(database.with_name("headers.db-wal"))
    assert main_header["page_size"] == 4096
    assert main_header["read_version"] == 2  # WAL mode marker
    assert wal_header is not None
    assert wal_header["page_size"] == 4096
    assert len(wal_header["salt"]) == 2
    assert wal_header["frame_count"] >= 1
    connection.close()


def test_full_drill_small_reproduces_and_recovers(tmp_path: Path) -> None:
    root = tmp_path / "drill-small"
    report = run_drill(root, size_mib=2, max_recovery_seconds=5.0, echo=False)
    checks = _check_map(report)

    assert report["success"], "failed checks: " + json.dumps(
        [c for c in report["checks"] if not c["ok"]], ensure_ascii=False, indent=2
    )
    expected_checks = [
        "two_generations_have_distinct_logical_values",
        "page_size_axis_equal_4096",
        "long_lived_old_reader_sees_old_version",
        "handoff_process_abnormal_exit_code_42",
        "crash_state_main_is_new_generation",
        "crash_state_sidecar_wal_is_old_generation",
        "incident_reproduced_rows_returned",
        "incident_reproduced_wrong_generation_wal_pages",
        "incident_silent_integrity_ok",
        "old_reader_survives_crash_and_keeps_old_snapshot",
        "recovery_main_generation_new",
        "recovery_sidecar_generation_old",
        "recovery_handoff_ledger_corroborates_incomplete_handoff",
        "recovery_detects_cross_generation_pairing",
        "recovery_quarantines_foreign_sidecars",
        "recovery_installs_new_generation_wal",
        "recovery_new_version_logically_consistent",
        "recovery_within_time_budget",
        "old_reader_lifecycle_not_interrupted_by_recovery",
        "vfs_old_endpoint_matches_old_digest",
        "vfs_new_endpoint_matches_new_digest",
        "vfs_routes_same_named_files_to_distinct_generation_dirs",
        "canonical_path_after_recovery_serves_new",
    ]
    for name in expected_checks:
        assert checks.get(name) is True, f"missing/failed check: {name}: {checks.get(name)}"

    recovery = report["recovery"]
    assert recovery["main_gid"] == "gen-new"
    assert recovery["sidecar_gid"] == "gen-old"
    assert recovery["digest_matches"] is True
    assert recovery["integrity_check"] == "ok"
    assert recovery["elapsed_seconds"] < 5.0

    naive = report["naive_view"]
    assert naive["meta_tag"] == "OLD"
    assert naive["kv_digest"] == report["old_reader"]["digest"]
    assert naive["kv_digest"] != recovery["expected_digest"]

    audit = report["handle_audit"]
    vfs_mains = [r for r in audit["vfs_open_identities"] if r["kind"] == "main"]
    gids = {r["gid"] for r in vfs_mains}
    assert {"gen-old", "gen-new"} <= gids
    inodes = {(r["gid"], r["ino"]) for r in vfs_mains}
    assert len({ino for _, ino in inodes}) == 2

    report_file = root / "drill-report.json"
    assert report_file.exists()
    saved = json.loads(report_file.read_text())
    assert saved["success"] is True

    quarantine = root / "quarantine" / "drill-recovery"
    quarantined = sorted(p.name for p in quarantine.glob("*"))
    assert any(name.endswith("app.db-wal.foreign-gen-old") for name in quarantined)
    assert any(name.endswith("app.db-shm.foreign-gen-old") for name in quarantined)


@pytest.mark.skipif(
    os.environ.get("GENWAL_SKIP_32MIB") == "1",
    reason="32 MiB timing drill disabled via GENWAL_SKIP_32MIB=1",
)
def test_recovery_32mib_under_2_seconds(tmp_path: Path) -> None:
    report = run_drill(tmp_path / "drill-32mib", size_mib=32, max_recovery_seconds=2.0, echo=False)
    checks = _check_map(report)
    assert checks["recovery_within_time_budget"], (
        f"recovery took {report['recovery']['elapsed_seconds']:.3f}s; "
        f"failures: {[c for c in report['checks'] if not c['ok']]}"
    )
    assert report["success"]
    assert report["recovery"]["elapsed_seconds"] < 2.0
    # The fixture really is in the 32 MiB class.
    assert report["recovery"]["canonical_wal"]["size"] >= 32 * 1024 * 1024 * 0.9
    assert report["recovery"]["handoff_ledger"]["target_gid"] == "gen-new"


def test_page_size_mismatch_is_flagged_and_repaired(tmp_path: Path) -> None:
    root = tmp_path / "mismatch"
    service = GenerationMaintenanceService(root)
    try:
        old = service.build_generation(
            "gen-old",
            tag="OLD",
            seed=1,
            row_count=64,
            payload_size=1200,
            page_size=2048,
        )
        new = service.build_generation(
            "gen-new",
            tag="NEW",
            seed=2,
            row_count=64,
            payload_size=1200,
            page_size=4096,
        )
        service.deploy_to_live("gen-old")

        old_reader = apsw.Connection(str(root / "live" / "app.db"))
        old_reader.execute("begin")
        assert old_reader.execute("select v from meta where k='gen_tag'").fetchone()[0] == "OLD"

        staged = service.stage_main_for_handoff("gen-new")
        os.replace(staged, root / "live" / "app.db")  # main-only swap, no handoff exit

        report = service.recover(run_id="mismatch")
        assert report.main_gid == "gen-new"
        assert report.sidecar_gid == "gen-old"
        assert report.page_size_match is False  # 4096 main vs 2048 old WAL
        assert report.digest_matches is True
        assert report.expected_digest == new.digest
        assert report.recovered_tag == "NEW"

        old_digest, _ = logical_digest_assert(old_reader)
        assert old_digest == old.digest
        old_reader.close()

        quarantine = root / "quarantine" / "mismatch"
        names = {p.name for p in quarantine.glob("*")}
        assert any("wal.foreign-gen-old" in name for name in names)
        assert any("shm.foreign-gen-old" in name for name in names)
    finally:
        service.close()


def logical_digest_assert(connection: apsw.Connection):
    from generation_recovery.identity import logical_digest

    return logical_digest(connection)
