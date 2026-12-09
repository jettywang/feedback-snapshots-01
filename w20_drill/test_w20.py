"""Tests for the SS-261208-W20 shadow recovery drill.

Run with the workspace virtualenv::

    .venv/bin/python -m pytest w20_drill -q

The subprocess scenario test exercises the real fault-injection schedule
(independent child processes, ``os._exit`` near the shadow update, parallel
writer, independent reopen verification) on a small database.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import w20_drill as W
from w20_drill import protocol as P
from w20_drill import drill as D


@pytest.fixture()
def small_master(tmp_path: Path) -> Path:
    db = tmp_path / "master.db"
    base = tmp_path / "base-only.db"
    D.build_master_database(
        db,
        base_ref_path=base,
        target_bytes=0,
        groups=8,
        initial_rows=4000,
        pad_len=24,
        chunk_rows=500,
    )
    return db


def _open_with_vtable(db_path: Path):
    conn = P.open_database(str(db_path))
    P.register_modules(conn, which=("recovery",))
    rows = list(conn.execute("SELECT grp, record_count, amount_total, point_seq FROM group_summary ORDER BY grp"))
    return conn, rows


def test_master_baseline_three_way_agrees(small_master: Path) -> None:
    conn, rows = _open_with_vtable(small_master)
    store = P.RecoveryStore(conn)
    check = store.three_way_check(rows)
    assert check["all_three_agree"], check["checks"]
    meta = store.meta()
    assert meta == (1, 1)
    conn.close()


def test_apply_confirm_advances_single_logical_point(small_master: Path) -> None:
    conn = P.open_database(str(small_master))
    store = P.RecoveryStore(conn)
    seq = store.next_seq()
    assert seq == 2
    batch = D._batch_rows(W.DRILL_GROUP_SAFE, 120, rid_start=9_000_000)
    conn.execute("BEGIN")
    conn.execute("SAVEPOINT w20_sp")
    conn.executemany("INSERT INTO rec(rid, grp, amt, pad) VALUES (?, ?, ?, ?)", batch)
    proposal = store.insert_proposal(seq, "drill", len(batch), "test")
    assert proposal["base_cnt"] == 4000 + 120
    conn.execute("RELEASE SAVEPOINT w20_sp")
    conn.execute("COMMIT")
    result = store.confirm_proposal(seq)
    assert result["action"] == "promoted"

    P.register_modules(conn, which=("recovery",))
    rows = list(conn.execute("SELECT grp, record_count, amount_total, point_seq FROM group_summary ORDER BY grp"))
    check = store.three_way_check(rows)
    assert check["all_three_agree"], check["checks"]
    assert all(r[3] == 2 for r in rows)
    drill = [r for r in rows if r[0] == W.DRILL_GROUP_SAFE]
    assert len(drill) == 1 and drill[0][1] == 120
    conn.close()


def test_savepoint_rollback_undoes_base_and_proposal(small_master: Path) -> None:
    conn = P.open_database(str(small_master))
    store = P.RecoveryStore(conn)
    before_digest = store.published_digest()
    seq = store.next_seq()
    batch = D._batch_rows(W.DRILL_GROUP_SAFE, 300, rid_start=9_100_000)

    conn.execute("BEGIN")
    conn.execute("SAVEPOINT w20_sp")
    conn.executemany("INSERT INTO rec(rid, grp, amt, pad) VALUES (?, ?, ?, ?)", batch)
    store.insert_proposal(seq, "drill", len(batch), "rolled back")
    assert conn.execute("SELECT COUNT(*) FROM rec WHERE grp = ?", (W.DRILL_GROUP_SAFE,)).fetchone()[0] == 300
    conn.execute("ROLLBACK TO SAVEPOINT w20_sp")
    conn.execute("RELEASE SAVEPOINT w20_sp")
    conn.execute("COMMIT")

    assert conn.execute("SELECT COUNT(*) FROM rec WHERE grp = ?", (W.DRILL_GROUP_SAFE,)).fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM point_log WHERE state = 'proposed'").fetchone()[0] == 0
    report = store.recover()
    assert report.actions == ["clean_verified"]
    assert report.published_after == 1
    assert store.published_digest() == before_digest

    P.register_modules(conn, which=("recovery",))
    rows = list(conn.execute("SELECT grp, record_count, amount_total, point_seq FROM group_summary ORDER BY grp"))
    assert store.three_way_check(rows)["all_three_agree"]
    assert not [r for r in rows if r[0] == W.DRILL_GROUP_SAFE]
    conn.close()


def test_recovery_rebuilds_stale_proposal_with_parallel_write(small_master: Path) -> None:
    # Simulate crash after apply commit (proposal durable, unconfirmed) and a
    # parallel raw write committing in the publish gap.
    conn = P.open_database(str(small_master))
    store = P.RecoveryStore(conn)
    seq = store.next_seq()
    batch = D._batch_rows(W.DRILL_GROUP_SAFE, 250, rid_start=9_200_000)
    conn.execute("BEGIN")
    conn.executemany("INSERT INTO rec(rid, grp, amt, pad) VALUES (?, ?, ?, ?)", batch)
    store.insert_proposal(seq, "drill", len(batch), "crash candidate")
    conn.execute("COMMIT")
    conn.execute(
        "INSERT INTO rec(rid, grp, amt, pad) VALUES (8_999_999, ?, 7, 'parallel')",
        (W.PARALLEL_GROUP,),
    )

    report = store.recover()
    assert report.ok
    assert any("rebuilt" in action for action in report.actions)
    assert report.published_after > seq

    P.register_modules(conn, which=("recovery",))
    rows = list(conn.execute("SELECT grp, record_count, amount_total, point_seq FROM group_summary ORDER BY grp"))
    check = store.three_way_check(rows)
    assert check["all_three_agree"], check["checks"]
    groups = {r[0]: r for r in rows}
    assert groups[W.DRILL_GROUP_SAFE][1] == 250
    assert groups[W.PARALLEL_GROUP][1] == 1 and groups[W.PARALLEL_GROUP][2] == 7
    conn.close()

    # A brand-new connection (independent reopen) sees the recovered point.
    conn2, rows2 = _open_with_vtable(small_master)
    store2 = P.RecoveryStore(conn2)
    check2 = store2.three_way_check(rows2)
    assert check2["all_three_agree"], check2["checks"]
    conn2.close()


def test_space_measurement_and_benchmark(small_master: Path) -> None:
    base_ref = small_master.parent / "base-only.db"
    space = D.measure_space(small_master, base_ref if base_ref.exists() else None)
    assert space["pass"] is True
    assert space["measured_incremental_bytes"] < W.INCREMENTAL_STATE_BUDGET_BYTES

    bench = D.run_benchmark(small_master, rounds=1, iterations=200, warmup=20)
    assert bench["pass"] is True
    assert bench["p99_overhead_max_ms"] <= W.P99_OVERHEAD_BUDGET_MS
    assert len(bench["rounds"]) == 1


def test_subprocess_crash_scenarios_pass(tmp_path: Path) -> None:
    """Full schedule with real child processes and os._exit fault injection."""
    work = tmp_path / "drill-work"
    master = work / "master.db"
    D.build_master_database(
        master,
        base_ref_path=work / "base-only.db",
        target_bytes=0,
        groups=8,
        initial_rows=3000,
        pad_len=16,
        chunk_rows=500,
    )

    s0 = D.run_scenario_s0(work, master)
    assert s0["pass"], json.dumps(s0, indent=2, default=str)[:4000]

    s1 = D.run_scenario_safe_crash(work, master, name="s1-txn", fault="inside_txn")
    assert s1["pass"], json.dumps(s1, indent=2, default=str)[:6000]
    assert s1["writer_returncode"] == D.EXIT_CRASH_TXN

    s2 = D.run_scenario_safe_crash(work, master, name="s2-apply", fault="after_apply")
    assert s2["pass"], json.dumps(s2, indent=2, default=str)[:6000]
    assert s2["writer_returncode"] == D.EXIT_CRASH_APPLY
    assert s2["reader_summary"]["distinct_point_seqs"] == [1]

    s3 = D.run_scenario_legacy(work, master)
    assert s3["pass"], json.dumps(s3, indent=2, default=str)[:6000]
    assert s3["writer_returncode"] == D.EXIT_CRASH_LEGACY
    assert s3["reopen_verification"]["exact_batch_delta"] is True
    assert s3["reader_summary"]["live_inconsistency_samples"] >= 1


def test_cli_run_all_quick(tmp_path: Path) -> None:
    report_path = tmp_path / "report.json"
    code, report = D.execute_run_all(
        tmp_path / "run",
        target_mib=1,
        bench_rounds=1,
        bench_iterations=120,
        report_path=report_path,
        setup_initial_rows=2000,
        setup_pad_len=24,
        setup_chunk_rows=20_000,
    )
    assert code == 0, report["acceptance"]
    assert report_path.exists()
    assert report["overall_pass"] is True
    # The small build crossed the requested (1 MiB) target via grow chunks.
    assert report["setup"]["size_reached_target"] is True
    assert report["setup"]["db_bytes"] >= 1024 * 1024 * 0.98
