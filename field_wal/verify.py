"""Independent post-drill verifier.

Runs in a fresh process after the drill exits and checks, from the real
on-disk state rather than from the maintenance report:

* ``PRAGMA journal_mode`` and SQLite header format versions for every site;
* per-database receipt state and the crash/busy recovery history;
* every confirmed write id present exactly once (no loss, no duplication)
  and the marker generation matching the expected current value;
* held-reader old-snapshot reads versus fresh current reads;
* the frozen main-file-only copy that proves the WAL tail was newer than the
  main file;
* healthy small-read latency under the 200 ms budget.

Writes ``report.json`` and ``report.md`` into the workdir and exits 0 only
when every check passes.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .receipts import ReceiptStore, now_iso, probe_journal_mode

LATENCY_THRESHOLD_MS = 200.0
LATENCY_SAMPLES = 60
WRITE_LATENCY_SAMPLES = 20
SQLITE_UTILS_SAMPLES = 20
CLI_SAMPLES = 8


def _percentile(values: list[float], ratio: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round(ratio * (len(ordered) - 1))))
    return ordered[index]


def _stats(samples_ms: list[float]) -> dict[str, float]:
    return {
        "n": len(samples_ms),
        "min_ms": round(min(samples_ms), 3),
        "median_ms": round(_percentile(samples_ms, 0.50), 3),
        "p95_ms": round(_percentile(samples_ms, 0.95), 3),
        "max_ms": round(max(samples_ms), 3),
        "threshold_ms": LATENCY_THRESHOLD_MS,
        "pass_max_under_threshold": max(samples_ms) < LATENCY_THRESHOLD_MS,
    }


def benchmark_latency(db_path: Path) -> dict[str, Any]:
    connection = sqlite3.connect(str(db_path), timeout=2.0)
    queries = [
        ("marker_point", "SELECT value, gen FROM kv WHERE key = 'marker'"),
        ("write_log_count", "SELECT COUNT(*) FROM write_log"),
        ("write_log_ids", "SELECT write_id FROM write_log ORDER BY write_id LIMIT 10"),
    ]
    raw_samples: list[float] = []
    try:
        for name, sql in queries:  # warmup
            connection.execute(sql).fetchall()
        for index in range(LATENCY_SAMPLES):
            name, sql = queries[index % len(queries)]
            started = time.perf_counter()
            connection.execute(sql).fetchall()
            raw_samples.append((time.perf_counter() - started) * 1000.0)
    finally:
        connection.close()

    sqlite_utils_samples: list[float] = []
    sqlite_utils_error: str | None = None
    try:
        import sqlite_utils

        db = sqlite_utils.Database(str(db_path))
        try:
            for _ in range(3):  # warmup
                db["kv"].get("marker")
            for _ in range(SQLITE_UTILS_SAMPLES):
                started = time.perf_counter()
                db["kv"].get("marker")
                sqlite_utils_samples.append((time.perf_counter() - started) * 1000.0)
        finally:
            db.close()
    except Exception as exc:  # pragma: no cover - environment issue
        sqlite_utils_error = f"{type(exc).__name__}: {exc}"

    cli_samples: list[float] = []
    cli_error: str | None = None
    sqlite3_bin = shutil.which("sqlite3")
    if sqlite3_bin:
        for _ in range(CLI_SAMPLES):
            started = time.perf_counter()
            completed = subprocess.run(
                [sqlite3_bin, str(db_path), "SELECT value FROM kv WHERE key='marker';"],
                capture_output=True, text=True, timeout=10,
            )
            cli_samples.append((time.perf_counter() - started) * 1000.0)
            if completed.returncode != 0:
                cli_error = completed.stderr.strip() or "sqlite3 CLI failed"
                break
    else:
        cli_error = "sqlite3 CLI not found; CLI timing skipped"

    # Small-write latency gate on a dedicated probe table so the exactly-once
    # accounting for write_log is untouched.  Autocommit inserts measure the
    # full statement path including the WAL commit hand-off.
    write_samples: list[float] = []
    write_error: str | None = None
    write_conn = sqlite3.connect(str(db_path), timeout=2.0, isolation_level=None)
    try:
        write_conn.execute("PRAGMA busy_timeout=2000")
        write_conn.execute(
            "CREATE TABLE IF NOT EXISTS latency_probe ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "created_at TEXT NOT NULL, payload TEXT NOT NULL)"
        )
        for index in range(WRITE_LATENCY_SAMPLES):
            payload = f"latency-probe-{time.time_ns()}-{index}"
            started = time.perf_counter()
            write_conn.execute(
                "INSERT INTO latency_probe(created_at, payload) VALUES (?, ?)",
                (now_iso(), payload),
            )
            write_samples.append((time.perf_counter() - started) * 1000.0)
        started = time.perf_counter()
        write_conn.execute(
            "UPDATE latency_probe SET payload = ? WHERE id = "
            "(SELECT MAX(id) FROM latency_probe)",
            ("latency-probe-update",),
        )
        write_samples.append((time.perf_counter() - started) * 1000.0)
    except sqlite3.Error as exc:
        write_error = f"{type(exc).__name__}: {exc}"
    finally:
        write_conn.close()

    gate_samples = raw_samples + sqlite_utils_samples
    gate_stats = _stats(gate_samples) if gate_samples else None
    write_stats = _stats(write_samples) if write_samples else None
    return {
        "raw_sqlite3": _stats(raw_samples),
        "sqlite_utils": _stats(sqlite_utils_samples) if sqlite_utils_samples else None,
        "sqlite3_cli": _stats(cli_samples) if cli_samples else None,
        "small_writes": write_stats,
        "sqlite_utils_error": sqlite_utils_error,
        "cli_error": cli_error,
        "write_error": write_error,
        # The 200 ms SLO gates actual small-query return time inside the
        # application stack (raw sqlite3 and sqlite-utils reads); the CLI
        # samples additionally include process startup and are evidence only.
        "gate": gate_stats,
        "combined": _stats(gate_samples + cli_samples),
        "pass": bool(gate_samples) and gate_stats["max_ms"] < LATENCY_THRESHOLD_MS
        and sqlite_utils_error is None,
        "write_pass": bool(write_samples) and write_stats is not None
        and write_stats["max_ms"] < LATENCY_THRESHOLD_MS and write_error is None,
    }


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def verify_workdir(workdir: str | Path) -> dict[str, Any]:
    workdir = Path(workdir)
    evidence = workdir / "evidence"
    state_dir = workdir / "state"
    manifest = _load_json(evidence / "manifest.json")
    if manifest is None:
        raise FileNotFoundError(f"manifest missing under {workdir}")
    expectations = _load_json(evidence / "expectations.json") or {}
    expected_sites = expectations.get("sites", {})

    checks: list[dict[str, Any]] = []

    def add(check_id: str, ok: bool, detail: str, **extra: Any) -> None:
        checks.append({"id": check_id, "ok": bool(ok), "detail": detail, **extra})

    store = ReceiptStore(state_dir)
    events = store.read_events()
    event_kinds = [event.get("event") for event in events]

    site_reports: dict[str, Any] = {}

    for site in manifest["sites"]:
        site_id = site["id"]
        short = site["short"]
        db_path = Path(site["path"])
        exp = expected_sites.get(site_id, {})
        expected_write_ids = exp.get(
            "write_ids",
            [site["seed_write_id"], site["chaos_write_id"], site["snapshot_write_id"]],
        )
        expected_final = exp.get("marker_final", {"value": "gen-3", "gen": 3})
        report: dict[str, Any] = {"id": site_id, "path": str(db_path)}

        # 1. Real PRAGMA + header + sqlite-utils view after reopen.
        probe = probe_journal_mode(db_path, busy_timeout_ms=2000)
        report["pragma_probe"] = probe
        add(
            f"pragma_wal_{site_id}",
            probe.get("journal_mode") == "wal" and probe.get("ok"),
            f"fresh PRAGMA journal_mode={probe.get('journal_mode')!r} "
            f"header=({probe.get('header_write_version')},{probe.get('header_read_version')})",
        )
        su_mode = None
        su_marker = None
        try:
            import sqlite_utils

            db = sqlite_utils.Database(str(db_path))
            try:
                su_mode = db.journal_mode
                su_marker = db["kv"].get("marker")
            finally:
                db.close()
            add(f"sqlite_utils_sees_wal_{site_id}", su_mode == "wal",
                f"sqlite-utils Database.journal_mode={su_mode!r}; marker={su_marker}")
        except Exception as exc:
            add(f"sqlite_utils_sees_wal_{site_id}", False,
                f"sqlite-utils read failed: {type(exc).__name__}: {exc}")

        # 2. Durable per-database receipt.
        receipt = store.load_receipt(site_id)
        report["receipt_state"] = receipt.get("state") if receipt else None
        receipt_ok = (
            receipt is not None
            and receipt.get("schema") == "field-wal-receipt/1"
            and receipt.get("state") == "confirmed"
            and receipt.get("target_journal_mode") == "wal"
            and isinstance(receipt.get("verification"), dict)
            and receipt["verification"].get("journal_mode") == "wal"
        )
        add(f"receipt_confirmed_{site_id}", receipt_ok,
            f"receipt state={report['receipt_state']} "
            f"receipt_id={receipt.get('receipt_id') if receipt else None}")

        # 3. Recovery history specific to the scenario.
        if site_id == "site-a":
            errors = [a.get("error") or "" for a in (receipt or {}).get("attempts", [])]
            saw_busy = any("locked" in text.lower() or "busy" in text.lower() for text in errors)
            saw_success = any(a.get("ok") for a in (receipt or {}).get("attempts", []))
            add(f"busy_then_confirmed_{site_id}", saw_busy and saw_success,
                f"attempt errors included lock/busy={saw_busy}; "
                f"successful attempt={saw_success}; attempts={len(errors)}")
        if site_id == "site-b":
            recovery = (receipt or {}).get("recovery") or {}
            reconciled = (
                recovery.get("kind") == "wal_durable_without_confirmed_receipt"
                and recovery.get("previous_state") == "switching"
            )
            reconcile_attempt = any(
                a.get("phase") == "reconcile_fresh_readback"
                and a.get("observed") == "wal"
                for a in (receipt or {}).get("attempts", [])
            )
            fault_event = any(
                e.get("event") == "fault_crash_before_receipt" and e.get("db_id") == site_id
                for e in events
            )
            add(f"crash_receipt_gap_reconciled_{site_id}",
                reconciled and reconcile_attempt and fault_event,
                f"recovery={recovery.get('kind')} previous={recovery.get('previous_state')}; "
                f"reconcile_attempt={reconcile_attempt}; fault_event={fault_event}")

        # 4. Confirmed writes exactly once + current marker.
        conn = sqlite3.connect(str(db_path), timeout=2.0)
        try:
            rows = conn.execute(
                "SELECT write_id, COUNT(*) AS c FROM write_log GROUP BY write_id"
            ).fetchall()
            counts = {write_id: count for write_id, count in rows}
            marker_row = conn.execute(
                "SELECT value, gen FROM kv WHERE key = 'marker'"
            ).fetchone()
            live_marker = {"value": marker_row[0], "gen": marker_row[1]} if marker_row else None
        finally:
            conn.close()
        report["live_marker"] = live_marker
        report["write_counts"] = counts
        missing = [wid for wid in expected_write_ids if wid not in counts]
        duplicated = [wid for wid, count in counts.items() if count != 1]
        unexpected = sorted(wid for wid in counts if wid not in expected_write_ids)
        writes_ok = (
            not missing and not duplicated and not unexpected
            and set(counts) == set(expected_write_ids)
            and live_marker == expected_final
        )
        add(
            f"writes_exactly_once_{site_id}",
            writes_ok,
            f"expected={expected_write_ids} observed={sorted(counts)} "
            f"missing={missing} duplicated={duplicated} unexpected={unexpected}; "
            f"live_marker={live_marker} expected_final={expected_final}",
        )

        # 5. Old snapshot vs current value from the drill evidence.
        chaos_reader = _load_json(evidence / f"reader-old-{short}.json") or {}
        chaos_writer = _load_json(evidence / f"writer-write-indep-{short}.json") or {}
        snap_reader = _load_json(evidence / f"reader-snap-{short}-reader.json") or {}
        snap_writer = _load_json(evidence / f"writer-snap-{short}-writer.json") or {}
        old_snapshot = chaos_reader.get("initial_read")
        old_reread = chaos_reader.get("final_reread")
        mid_snapshot = snap_reader.get("initial_read")
        mid_reread = snap_reader.get("final_reread")
        chaos_readback = (chaos_writer.get("readback") or {}).get("marker")
        snap_readback = (snap_writer.get("readback") or {}).get("marker")
        report["snapshot_evidence"] = {
            "chaos_old_read": old_snapshot,
            "chaos_reader_final_reread": old_reread,
            "chaos_writer_readback": chaos_readback,
            "snap_reader_old_read": mid_snapshot,
            "snap_reader_final_reread": mid_reread,
            "snap_writer_readback": snap_readback,
            "current_live": live_marker,
        }
        snapshot_ok = (
            old_snapshot == {"value": "gen-1", "gen": 1}
            and old_reread == {"value": "gen-1", "gen": 1}
            and chaos_writer.get("phase") == "committed"
            and chaos_readback == {"value": "gen-2", "gen": 2}
            and mid_snapshot == {"value": "gen-2", "gen": 2}
            and mid_reread == {"value": "gen-2", "gen": 2}
            and snap_writer.get("phase") == "committed"
            and snap_readback == expected_final
            and live_marker == expected_final
            and old_snapshot != live_marker
        )
        add(
            f"old_snapshot_vs_current_{site_id}",
            snapshot_ok,
            f"old={old_snapshot} (held-tx reread {old_reread}); "
            f"mid={mid_snapshot} (reread {mid_reread}); "
            f"current={live_marker}",
        )

        # 6. Latency budget on healthy small reads.
        latency = benchmark_latency(db_path)
        report["latency"] = latency
        add(
            f"small_read_under_200ms_{site_id}",
            latency["pass"],
            f"app-read gate max={latency['gate']['max_ms']}ms "
            f"p95={latency['gate']['p95_ms']}ms median={latency['gate']['median_ms']}ms "
            f"(raw+sqlite-utils, threshold {LATENCY_THRESHOLD_MS:g}ms); "
            f"sqlite3 CLI max={latency['sqlite3_cli']['max_ms'] if latency['sqlite3_cli'] else None}ms "
            f"(startup included, evidence only); "
            f"sqlite_utils_error={latency.get('sqlite_utils_error')}; "
            f"cli_error={latency.get('cli_error')}",
            latency=latency["gate"],
        )
        add(
            f"small_write_under_200ms_{site_id}",
            latency["write_pass"],
            f"small-write (latency_probe insert/update) max="
            f"{latency['small_writes']['max_ms'] if latency['small_writes'] else None}ms "
            f"p95={latency['small_writes']['p95_ms'] if latency['small_writes'] else None}ms "
            f"median={latency['small_writes']['median_ms'] if latency['small_writes'] else None}ms "
            f"(threshold {LATENCY_THRESHOLD_MS:g}ms); write_error={latency.get('write_error')}",
            latency=latency.get("small_writes"),
        )

        site_reports[site_id] = report

    # 7. Frozen main-file-only copy for site-b: the classic WAL-tail symptom.
    copy_dir = evidence / "main-copy-site-b"
    copy_db = copy_dir / "main_only_copy.db"
    copy_observation = _load_json(copy_dir / "observation.json") or {}
    copy_marker = None
    copy_ids: list[str] = []
    copy_check_error = None
    if copy_db.exists():
        copy_conn = sqlite3.connect(str(copy_db), timeout=2.0)
        try:
            row = copy_conn.execute("SELECT value, gen FROM kv WHERE key='marker'").fetchone()
            copy_marker = {"value": row[0], "gen": row[1]} if row else None
            copy_ids = [r[0] for r in copy_conn.execute(
                "SELECT write_id FROM write_log ORDER BY write_id")]
        except sqlite3.Error as exc:
            copy_check_error = f"{type(exc).__name__}: {exc}"
        finally:
            copy_conn.close()
    stale_ok = (
        copy_check_error is None
        and copy_marker == {"value": "gen-1", "gen": 1}
        and copy_ids == [manifest["sites"][1]["seed_write_id"]]
        and copy_observation.get("copy_only_read") == {"value": "gen-1", "gen": 1}
        and copy_observation.get("live_read_at_copy_time") == {"value": "gen-2", "gen": 2}
    )
    add(
        "main_file_only_copy_misses_wal_tail_site-b",
        stale_ok,
        f"main-only copy reads marker={copy_marker} write_ids={copy_ids} "
        f"(frozen stale main); observation={copy_observation.get('copy_only_read')} vs "
        f"live-at-time={copy_observation.get('live_read_at_copy_time')}; error={copy_check_error}",
    )

    ok = all(check["ok"] for check in checks)
    report = {
        "schema": "field-wal-verification-report/1",
        "generated_at": now_iso(),
        "workdir": str(workdir.resolve()),
        "ok": ok,
        "total_checks": len(checks),
        "passed_checks": sum(1 for check in checks if check["ok"]),
        "failed_checks": [check["id"] for check in checks if not check["ok"]],
        "checks": checks,
        "sites": site_reports,
        "event_kinds": event_kinds,
    }
    (workdir / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    _write_markdown_report(workdir / "report.md", report)
    return report


def _write_markdown_report(path: Path, report: dict[str, Any]) -> None:
    lines: list[str] = []
    lines.append("# WAL 切换演练验收报告")
    lines.append("")
    lines.append(f"- 生成时间：{report['generated_at']}")
    lines.append(f"- 工作目录：`{report['workdir']}`")
    verdict = "✅ 全部通过" if report["ok"] else "❌ 存在失败项"
    lines.append(f"- 结论：**{verdict}**（{report['passed_checks']}/{report['total_checks']} 项检查通过）")
    if report["failed_checks"]:
        lines.append(f"- 失败项：`{', '.join(report['failed_checks'])}`")
    lines.append("")
    lines.append("## 逐库核对")
    lines.append("")
    lines.append("| 库 | 真实 PRAGMA | 回执状态 | 旧快照读取 | 重开当前值 | 写入编号 | 小读 max / 小写 max |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for site_id, site in report["sites"].items():
        probe = site["pragma_probe"]
        snap = site["snapshot_evidence"]
        latency = site["latency"]["gate"]
        writes_latency = site["latency"].get("small_writes") or {}
        cli_latency = site["latency"].get("sqlite3_cli") or {}
        ids = ", ".join(sorted(site["write_counts"]))
        lines.append(
            f"| {site_id} | `{probe.get('journal_mode')}` "
            f"(header {probe.get('header_write_version')},{probe.get('header_read_version')}) "
            f"| {site['receipt_state']} | {snap['chaos_old_read']} / "
            f"同事务复读 {snap['chaos_reader_final_reread']} "
            f"| {snap['current_live']} | {ids} "
            f"| 读 {latency['max_ms']:.3f}ms / 写 {writes_latency.get('max_ms', 0):.3f}ms "
            f"(CLI {cli_latency.get('max_ms', 0):.2f}ms) |"
        )
    lines.append("")
    lines.append("## 检查明细")
    lines.append("")
    for check in report["checks"]:
        icon = "✅" if check["ok"] else "❌"
        lines.append(f"- {icon} `{check['id']}`：{check['detail']}")
    lines.append("")
    lines.append("## 判据映射")
    lines.append("")
    lines.append(
        "- 第一库长读事务期间切换：pragma 报 `database is locked`，"
        "回执如实记录 `busy`；读者退出后重试切换并 `confirmed`。"
    )
    lines.append(
        "- 第二库切换已在数据库层生效、确认回执未写即进程退出（rc=137）："
        "重开真实 `PRAGMA journal_mode=wal`，重试仅补回执（`reconciled`）。"
    )
    lines.append(
        "- 旧读者持有快照期间的独立写入：WAL 下写提交成功，"
        "同事务旧读者仍读 `gen-1`/`gen-2`，新连接读当前 `gen-2`/`gen-3`。"
    )
    lines.append(
        "- 已确认写入：`write_log.write_id` 主键去重，"
        "期望编号各恰好一行，无缺失、无重复、无多余。"
    )
    lines.append(
        "- 主文件落后于 WAL：仅复制主文件得到冻结旧值 `gen-1`（只有 seed 行），"
        "现场经 SQLite 读取可见 WAL 内已确认写入。"
    )
    lines.append(
        f"- 健康小读/小写 SLO：应用栈小读（sqlite3 直连 + sqlite-utils 点读）"
        f"与专用探针表小写采样，单次最大均 < {LATENCY_THRESHOLD_MS:g} ms；"
        "sqlite3 CLI 采样含进程启动，仅作旁证。"
    )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="field_wal.verify")
    parser.add_argument("--workdir", default="field_drill_work",
                        help="drill workdir containing evidence/ and state/")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = verify_workdir(args.workdir)
    except Exception as exc:
        print(f"verify: FATAL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    for check in report["checks"]:
        print(f"[{'PASS' if check['ok'] else 'FAIL'}] {check['id']} :: {check['detail']}",
              flush=True)
    print(f"VERIFY {'PASS' if report['ok'] else 'FAIL'} "
          f"({report['passed_checks']}/{report['total_checks']})", flush=True)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
