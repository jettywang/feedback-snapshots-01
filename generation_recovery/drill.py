"""End-to-end drill for generation-attributed WAL recovery.

The drill reproduces the incident from SS-261208-W18 and verifies the fix:

1. Build two ~32 MiB WAL generations (OLD and NEW) at the same logical path
   shape, each with one committed bulk transaction and distinct logical
   digests.
2. Deploy the OLD generation at the canonical ``live/app.db`` path (hard
   linked to the preserved generation store) and keep a long-lived reader
   with an open snapshot for the whole drill.
3. A child process performs the faulty handoff: it replaces only the main
   file (``os.replace`` of the staged NEW main over ``live/app.db``) and then
   dies via ``os._exit(42)`` before any sidecar handoff.  The OLD
   ``-wal``/``-shm`` remain at the shared path.
4. A fresh read-only reopen (child process) reproduces the silent mixed
   view: rows come from the OLD generation's WAL through the NEW main path
   and the NEW digest does not match, while ``integrity_check`` is ok.
5. ``GenerationMaintenanceService.recover`` identifies both generations via
   page headers, WAL salts, real inodes and content hashes, quarantines the
   foreign sidecars and installs the NEW generation's own WAL.
6. Verify page-size axes, real file-object/handle identities (process fd
   audit + routing VFS records) and logical digests for OLD (pinned reader
   and VFS endpoint) and NEW (recovered canonical path and VFS endpoint).
7. Assert the old reader was never closed/interrupted and that recovery of
   the 32 MiB library stays under 2 seconds.

Run::

    .venv/bin/python drill_generation_wal.py                # 32 MiB drill
    .venv/bin/python drill_generation_wal.py --size-mib 2  # fast smoke
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import apsw

from .identity import (
    file_identity,
    logical_digest,
    meta_value,
    read_main_header,
    read_wal_header,
    sha256_file,
)
from .service import GenerationMaintenanceService

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
DRILL_MODULE = "generation_recovery.drill"


# --------------------------------------------------------------------------- #
# Subprocess workers (invoked via ``python -m generation_recovery.drill ...``)
# --------------------------------------------------------------------------- #


def handoff_worker(root: str) -> int:
    """Faulty handoff: swap the main file only, record incomplete state, abort."""
    root_path = Path(root)
    staged_main = root_path / "staging" / "app.db"
    live_main = root_path / "live" / "app.db"
    if not staged_main.exists():
        raise FileNotFoundError(f"staged new main missing: {staged_main}")

    staged_sha = sha256_file(staged_main)
    os.replace(staged_main, live_main)  # the only completed handoff step

    # The maintenance protocol leaves a handoff ledger so recovery can tell
    # which generation the half-swapped canonical main was meant to be.
    # The process dies before the sidecar handoff / manifest commit / verify.
    ledger_dir = root_path / "handoff"
    ledger_dir.mkdir(parents=True, exist_ok=True)
    ledger = {
        "handoff_id": f"handoff-{os.getpid()}",
        "status": "incomplete_after_main_swap",
        "target_gid": "gen-new",
        "previous_gid": "gen-old",
        "canonical_main": str(live_main),
        "staged_main_sha256": staged_sha,
        "live_main_sha256_after_swap": sha256_file(live_main),
        "steps": {
            "stage_generation_ready": True,
            "main_file_swapped": True,
            "wal_sidecar_handover": False,
            "shm_sidecar_handover": False,
            "generation_manifest_committed": False,
            "logical_digest_verified": False,
        },
        "abort": "os._exit(42) before sidecar handoff",
        "recorded_at_unix": time.time(),
    }
    (ledger_dir / "handoff.json").write_text(json.dumps(ledger, indent=2, ensure_ascii=False))

    sys.stderr.write(
        "[handoff] main file swapped at %s and ledger written; sidecar handoff/manifest "
        "pending; process aborting (simulated crash)\n" % live_main
    )
    sys.stderr.flush()
    # Abrupt exit: no atexit, no sqlite close, no sidecar handoff.
    os._exit(42)
    return 42  # pragma: no cover


def naive_reopen_worker(root: str) -> int:
    """Fresh-process reopen of the collision state using stock APSW."""
    root_path = Path(root)
    database = root_path / "live" / "app.db"
    connection = apsw.Connection(str(database), apsw.SQLITE_OPEN_READONLY)
    result: dict[str, Any] = {}
    result["meta_generation"] = meta_value(connection, "generation")
    result["meta_tag"] = meta_value(connection, "gen_tag")
    result["meta_seed"] = meta_value(connection, "seed")
    digest, rows = logical_digest(connection)
    result["kv_digest"] = digest
    result["rows"] = rows
    result["integrity_check"] = connection.execute("pragma integrity_check").fetchone()[0]
    result["page_size"] = connection.execute("pragma page_size").fetchone()[0]
    result["journal_mode"] = connection.execute("pragma journal_mode").fetchone()[0]
    print("NAIVE_RESULT " + json.dumps(result, ensure_ascii=False, sort_keys=True))
    connection.close()
    return 0


def _child_environment() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(WORKSPACE_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUNBUFFERED"] = "1"
    return env


def _rel_display(path: str, root: Path) -> str:
    """Display ``path`` relative to ``root`` when possible, else absolute."""
    try:
        return str(Path(path).resolve().relative_to(root))
    except (ValueError, OSError):
        return path


def _run_worker(phase: str, root: Path, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-m", DRILL_MODULE, phase, str(root)]
    return subprocess.run(
        command,
        cwd=str(WORKSPACE_ROOT),
        env=_child_environment(),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


# --------------------------------------------------------------------------- #
# Main drill
# --------------------------------------------------------------------------- #


class DrillRecorder:
    def __init__(self, echo: bool = True) -> None:
        self.echo = echo
        self.checks: list[dict[str, Any]] = []
        self.lines: list[str] = []

    def log(self, message: str = "") -> None:
        self.lines.append(message)
        if self.echo:
            print(message, flush=True)

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        marker = "[PASS]" if ok else "[FAIL]"
        line = f"{marker} {name}" + (f" -- {detail}" if detail else "")
        self.log(line)
        return bool(ok)

    @property
    def success(self) -> bool:
        return all(item["ok"] for item in self.checks)


def run_drill(
    root: str | os.PathLike[str] | None = None,
    *,
    size_mib: int = 32,
    max_recovery_seconds: float = 2.0,
    echo: bool = True,
) -> dict[str, Any]:
    recorder = DrillRecorder(echo=echo)
    log = recorder.log
    check = recorder.check

    if root is None:
        base_tmp = os.environ.get("TMPDIR") or "/tmp"
        root_path = Path(base_tmp) / "genwal-drill"
    else:
        root_path = Path(root)
    # Resolve symlinks (macOS /tmp -> /private/tmp) so every identity path
    # produced by the service (which resolves its root) compares equal.
    root_path = root_path.resolve()
    if root_path.exists():
        shutil.rmtree(root_path)
    root_path.mkdir(parents=True, exist_ok=True)

    started = time.monotonic()
    report: dict[str, Any] = {
        "question_id": "SS-261208-W18",
        "root": str(root_path),
        "size_mib": size_mib,
        "max_recovery_seconds": max_recovery_seconds,
        "checks": recorder.checks,
        "output": recorder.lines,
    }

    log("=" * 78)
    log("APSW 代次 WAL 交接恢复演练 / generation-aware WAL handoff drill")
    log(f"root: {root_path}")
    log(f"target fixture: {size_mib} MiB; recovery budget: {max_recovery_seconds}s")
    log(f"apsw {apsw.apswversion()} / sqlite {apsw.sqlite_lib_version()} / python {sys.version.split()[0]}")
    log("=" * 78)

    service = GenerationMaintenanceService(root_path)
    old_reader: apsw.Connection | None = None
    old_version_conn: apsw.Connection | None = None
    new_version_conn: apsw.Connection | None = None
    try:
        # ------------------------------------------------------------- 1. build
        row_count = max(64, int(size_mib * 1024 * 1024 / 4096))
        payload_size = 3800
        log(
            f"\n[1/7] 构建两代数据库 (rows={row_count}, payload={payload_size}B, "
            f"~{row_count * (24 + 4096) / 1024 / 1024:.1f} MiB WAL/代)"
        )
        build_started = time.monotonic()
        old_manifest = service.build_generation(
            "gen-old",
            tag="OLD",
            seed=1,
            row_count=row_count,
            payload_size=payload_size,
            page_size=4096,
        )
        new_manifest = service.build_generation(
            "gen-new",
            tag="NEW",
            seed=2,
            row_count=row_count,
            payload_size=payload_size,
            page_size=4096,
        )
        report["build_seconds"] = round(time.monotonic() - build_started, 3)
        log(
            f"  OLD digest={old_manifest.digest[:24]}... wal={old_manifest.wal_header['size']}B "
            f"frames={old_manifest.wal_header['frame_count']} salt={old_manifest.wal_salt}"
        )
        log(
            f"  NEW digest={new_manifest.digest[:24]}... wal={new_manifest.wal_header['size']}B "
            f"frames={new_manifest.wal_header['frame_count']} salt={new_manifest.wal_salt}"
        )

        total_generation_bytes = (
            old_manifest.files["main"]["size"]
            + old_manifest.files["wal"]["size"]
            + new_manifest.files["main"]["size"]
            + new_manifest.files["wal"]["size"]
        )
        report["generation_bytes_total"] = total_generation_bytes
        check(
            "fixture_at_least_32mib",
            old_manifest.wal_header["size"] >= size_mib * 1024 * 1024 * 0.9,
            f"OLD WAL {old_manifest.wal_header['size'] / 1024 / 1024:.2f} MiB " f"(target {size_mib} MiB)",
        )
        check(
            "two_generations_have_distinct_logical_values",
            old_manifest.digest != new_manifest.digest,
            f"old={old_manifest.digest[:16]} new={new_manifest.digest[:16]}",
        )
        check(
            "page_size_axis_equal_4096",
            old_manifest.page_size == new_manifest.page_size == 4096
            and old_manifest.wal_header["page_size"] == new_manifest.wal_header["page_size"] == 4096,
            "same page size + same page numbers is exactly why name/path alone cannot bind WAL",
        )

        # ------------------------------------------------- 2. deploy old + reader
        log("\n[2/7] 将 OLD 代部署到规范路径 live/app.db (硬链接保留代次存储同一 inode)")
        deployed = service.deploy_to_live("gen-old")
        log(
            "  deployed identities: "
            + ", ".join(f"{Path(item['path']).name}:dev={item['dev']}ino={item['ino']}" for item in deployed)
        )

        old_reader = apsw.Connection(str(root_path / "live" / "app.db"))
        old_reader.execute("begin")  # pin a long-lived read snapshot
        old_reader_tag = meta_value(old_reader, "gen_tag")
        old_reader_digest_before, old_reader_rows = logical_digest(old_reader)
        check(
            "long_lived_old_reader_sees_old_version",
            old_reader_tag == "OLD" and old_reader_digest_before == old_manifest.digest,
            f"tag={old_reader_tag} rows={old_reader_rows} digest={old_reader_digest_before[:16]}",
        )
        report["old_reader"] = {
            "tag": old_reader_tag,
            "digest": old_reader_digest_before,
            "rows": old_reader_rows,
            "open_before_handoff": True,
        }

        staged_main = service.stage_main_for_handoff("gen-new")
        log(f"  staged NEW main for handoff: {staged_main} ({staged_main.stat().st_size}B)")

        # --------------------------------------------------- 3. crash handoff
        log("\n[3/7] 子进程执行交接：只换主文件，随后异常退出 (os._exit(42))")
        handoff_proc = _run_worker("handoff", root_path)
        report["handoff_worker"] = {
            "returncode": handoff_proc.returncode,
            "stderr": handoff_proc.stderr.strip()[-500:],
            "stdout": handoff_proc.stdout.strip()[-500:],
        }
        log(f"  child return code={handoff_proc.returncode}")
        if handoff_proc.stderr.strip():
            log("  child stderr: " + handoff_proc.stderr.strip().splitlines()[-1])
        check("handoff_process_abnormal_exit_code_42", handoff_proc.returncode == 42, f"rc={handoff_proc.returncode}")

        live_main_identity = file_identity(root_path / "live" / "app.db")
        live_wal_identity = file_identity(root_path / "live" / "app.db-wal")
        live_main_sha = sha256_file(root_path / "live" / "app.db")
        live_main_header = read_main_header(root_path / "live" / "app.db")
        live_wal_header = read_wal_header(root_path / "live" / "app.db-wal")
        report["crash_state"] = {
            "live_main": live_main_identity,
            "live_wal": live_wal_identity,
            "live_main_sha256": live_main_sha,
            "live_main_page_size": live_main_header["page_size"],
            "live_wal_page_size": live_wal_header["page_size"] if live_wal_header else None,
            "live_wal_salt": live_wal_header["salt"] if live_wal_header else None,
        }
        check(
            "crash_state_main_is_new_generation",
            live_main_sha == new_manifest.main_sha256,
            f"live main sha matches gen-new ({live_main_identity['size']}B, ino={live_main_identity['ino']})",
        )
        check(
            "crash_state_sidecar_wal_is_old_generation",
            live_wal_identity["ino"] == old_manifest.files["wal"]["ino"]
            and tuple(live_wal_header["salt"]) == tuple(old_manifest.wal_salt),
            f"live/app.db-wal ino={live_wal_identity['ino']} salt={live_wal_header['salt']} "
            f"== gen-old ino={old_manifest.files['wal']['ino']} salt={old_manifest.wal_salt}",
        )
        check(
            "crash_state_page_sizes_numeric_equal",
            live_main_header["page_size"] == live_wal_header["page_size"] == 4096,
            "same page size does NOT prove same generation; salt/inode/digest do",
        )

        # --------------------------------------------- 4. naive reopen reproduces
        log("\n[4/7] 事故重放：新进程用 stock APSW 直接重开同一路径 (只读探针)")
        naive_proc = _run_worker("naive", root_path)
        report["naive_worker"] = {
            "returncode": naive_proc.returncode,
            "stderr": naive_proc.stderr.strip()[-800:],
        }
        naive_result: dict[str, Any] | None = None
        for line in naive_proc.stdout.splitlines():
            if line.startswith("NAIVE_RESULT "):
                naive_result = json.loads(line.split(" ", 1)[1])
        if naive_result is None:
            log("  naive stdout: " + naive_proc.stdout[-1200:])
            log("  naive stderr: " + naive_proc.stderr[-1200:])
        check(
            "naive_reopen_probe_ran",
            naive_result is not None and naive_proc.returncode == 0,
            f"rc={naive_proc.returncode}",
        )
        if naive_result is not None:
            report["naive_view"] = naive_result
            log(
                f"  naive reopen: tag={naive_result['meta_tag']} generation={naive_result['meta_generation']} "
                f"rows={naive_result['rows']} integrity={naive_result['integrity_check']}"
            )
            log(f"  naive kv digest={naive_result['kv_digest'][:24]}...")
            log(f"  expected NEW  ={new_manifest.digest[:24]}...")
            log(f"  expected OLD  ={old_manifest.digest[:24]}...")
            check(
                "incident_reproduced_rows_returned",
                naive_result["rows"] == old_manifest.kv_rows,
                f"reopen returns {naive_result['rows']} rows without error",
            )
            check(
                "incident_reproduced_wrong_generation_wal_pages",
                naive_result["kv_digest"] == old_manifest.digest
                and naive_result["kv_digest"] != new_manifest.digest
                and naive_result["meta_tag"] == "OLD",
                "new main path serves same-numbered pages from OLD WAL -> mixed/wrong view; "
                "NEW digest mismatch reproduced",
            )
            check(
                "incident_silent_integrity_ok",
                naive_result["integrity_check"] == "ok",
                "SQLite reports ok even though the generation pairing is wrong",
            )

        # Old reader must still be alive and consistent immediately after crash.
        old_digest_after_crash, _ = logical_digest(old_reader)
        check(
            "old_reader_survives_crash_and_keeps_old_snapshot",
            old_digest_after_crash == old_manifest.digest and meta_value(old_reader, "gen_tag") == "OLD",
            "the historical reader was never closed and still reads OLD",
        )

        # ------------------------------------------------------- 5. recovery
        log("\n[5/7] 恢复服务执行代次识别、侧文件隔离与正确 WAL 重装")
        recovery = service.recover(run_id="drill-recovery")
        recovery_dict = recovery.to_dict()
        report["recovery"] = recovery_dict
        for action in recovery.actions:
            log("  action: " + json.dumps(action, ensure_ascii=False, default=str)[:240])
        log(
            f"  identification: main={recovery.main_gid} ({recovery.main_identification}); "
            f"sidecar={recovery.sidecar_gid} ({recovery.sidecar_identification}); "
            f"page_size_match={recovery.page_size_match}; consistent={recovery.pairing_consistent}"
        )
        if recovery.handoff_ledger:
            log(
                f"  handoff ledger: status={recovery.handoff_ledger.get('status')} "
                f"target={recovery.handoff_ledger.get('target_gid')} "
                f"steps={recovery.handoff_ledger.get('steps')}"
            )
        log(
            f"  recovered: tag={recovery.recovered_tag} rows={recovery.recovered_row_count} "
            f"digest={recovery.recovered_digest[:24]}... integrity={recovery.integrity_check}"
        )
        log(f"  recovery elapsed (detect+repair+open+logical verify): {recovery.elapsed_seconds:.3f}s")

        check(
            "recovery_main_generation_new",
            recovery.main_gid == "gen-new",
            f"identified via {recovery.main_identification}",
        )
        check(
            "recovery_sidecar_generation_old",
            recovery.sidecar_gid == "gen-old",
            f"identified via {recovery.sidecar_identification}",
        )
        check(
            "recovery_handoff_ledger_corroborates_incomplete_handoff",
            recovery.handoff_ledger is not None
            and recovery.handoff_ledger.get("target_gid") == "gen-new"
            and recovery.handoff_ledger.get("status") == "incomplete_after_main_swap"
            and recovery.handoff_ledger["steps"]["main_file_swapped"] is True
            and recovery.handoff_ledger["steps"]["wal_sidecar_handover"] is False,
            "the crashed handoff left an incomplete ledger recording the NEW target and pending sidecars",
        )
        check(
            "recovery_detects_cross_generation_pairing",
            not recovery.pairing_consistent,
            "canonical main (NEW) paired with foreign WAL (OLD)",
        )
        check(
            "recovery_quarantines_foreign_sidecars",
            sum(1 for action in recovery.actions if action["action"] == "quarantine_sidecar") == 2,
            "old -wal and -shm moved to quarantine (evidence preserved, never deleted)",
        )
        check(
            "recovery_installs_new_generation_wal",
            any(
                action["action"] == "install_correct_wal" and action["gid"] == "gen-new" for action in recovery.actions
            ),
            "gen-new own WAL installed beside canonical main",
        )
        check(
            "recovery_new_version_logically_consistent",
            recovery.digest_matches and recovery.recovered_tag == "NEW" and recovery.integrity_check == "ok",
            f"recovered digest matches NEW manifest: {recovery.digest_matches}",
        )
        check(
            "recovery_within_time_budget",
            recovery.elapsed_seconds < max_recovery_seconds,
            f"{recovery.elapsed_seconds:.3f}s < {max_recovery_seconds}s (fixture "
            f"{old_manifest.wal_header['size'] / 1024 / 1024:.1f} MiB/gen WAL)",
        )

        # The long-lived old reader is still usable after all recovery file ops.
        old_digest_post_recovery, _ = logical_digest(old_reader)
        check(
            "old_reader_lifecycle_not_interrupted_by_recovery",
            old_digest_post_recovery == old_manifest.digest,
            "recovery never closed/killed the historical reader; its snapshot still yields OLD",
        )
        report["old_reader_after_recovery_digest"] = old_digest_post_recovery

        # --------------------------------------------- 6. dual version endpoints
        log("\n[6/7] 通过代次路由 VFS 提供一致的旧/新版本，并用真实句柄核对")
        old_version_conn = service.open_version("gen-old", read_only=True)
        new_version_conn = service.open_version("gen-new", read_only=True)
        old_vfs_digest, old_vfs_rows = logical_digest(old_version_conn)
        new_vfs_digest, new_vfs_rows = logical_digest(new_version_conn)
        check(
            "vfs_old_endpoint_matches_old_digest",
            old_vfs_digest == old_manifest.digest,
            f"rows={old_vfs_rows} digest={old_vfs_digest[:16]}",
        )
        check(
            "vfs_new_endpoint_matches_new_digest",
            new_vfs_digest == new_manifest.digest,
            f"rows={new_vfs_rows} digest={new_vfs_digest[:16]}",
        )
        check(
            "old_and_new_endpoints_are_different_views",
            old_vfs_digest != new_vfs_digest and old_vfs_digest == old_digest_post_recovery,
        )

        audit = service.audit_handles()
        report["handle_audit"] = audit
        vfs_ids = audit["vfs_open_identities"]
        vfs_main_old = [item for item in vfs_ids if item["gid"] == "gen-old" and item["kind"] == "main"]
        vfs_main_new = [item for item in vfs_ids if item["gid"] == "gen-new" and item["kind"] == "main"]
        vfs_wal_old = [item for item in vfs_ids if item["gid"] == "gen-old" and item["kind"] == "wal"]
        vfs_wal_new = [item for item in vfs_ids if item["gid"] == "gen-new" and item["kind"] == "wal"]
        check(
            "vfs_routes_same_named_files_to_distinct_generation_dirs",
            bool(vfs_main_old)
            and bool(vfs_main_new)
            and vfs_main_old[0]["ino"] != vfs_main_new[0]["ino"]
            and bool(vfs_wal_old)
            and bool(vfs_wal_new)
            and vfs_wal_old[0]["ino"] != vfs_wal_new[0]["ino"],
            f"old main ino={vfs_main_old[0]['ino'] if vfs_main_old else '?'} vs "
            f"new main ino={vfs_main_new[0]['ino'] if vfs_main_new else '?'}; "
            f"old wal ino={vfs_wal_old[0]['ino'] if vfs_wal_old else '?'} vs "
            f"new wal ino={vfs_wal_new[0]['ino'] if vfs_wal_new else '?'}",
        )

        fd_matches = audit["open_fd_generation_matches"]
        fd_old_main = [item for item in fd_matches if item["ino"] == old_manifest.files["main"]["ino"]]
        fd_old_wal = [item for item in fd_matches if item["ino"] == old_manifest.files["wal"]["ino"]]
        fd_new_store_main = [item for item in fd_matches if item["ino"] == new_manifest.files["main"]["ino"]]
        check(
            "real_handle_audit_old_reader_main_inode_still_open",
            bool(fd_old_main),
            "; ".join(f"fd={m['fd']}->{_rel_display(m['path'], root_path)}" for m in fd_old_main)
            or "no matching fd (sandbox /dev/fd restriction?)",
        )
        check(
            "real_handle_audit_old_reader_wal_inode_still_open",
            bool(fd_old_wal),
            "; ".join(f"fd={m['fd']}->{_rel_display(m['path'], root_path)}" for m in fd_old_wal)
            or "no matching fd (sandbox /dev/fd restriction?)",
        )
        check(
            "real_handle_audit_new_generation_handles_present",
            bool(fd_new_store_main) or bool(vfs_main_new),
            f"fd matches for gen-new main: {len(fd_new_store_main)}; vfs records: {len(vfs_main_new)}",
        )

        # Canonical recovered path is itself a consistent NEW database for a
        # stock connection (already opened inside recovery as service.recovered).
        recovered_tag = meta_value(service.recovered, "gen_tag") if service.recovered else None
        check(
            "canonical_path_after_recovery_serves_new",
            recovered_tag == "NEW",
            f"live/app.db via stock APSW -> tag={recovered_tag}",
        )

        # ------------------------------------------------------- 7. evidence dump
        log("\n[7/7] 证据汇总 / evidence")
        quarantine_files = (
            sorted(p.name for p in (root_path / "quarantine" / "drill-recovery").glob("*"))
            if (root_path / "quarantine" / "drill-recovery").exists()
            else []
        )
        log("  quarantine: " + ", ".join(quarantine_files))
        log("  generation manifests:")
        for gid, manifest in (("gen-old", old_manifest), ("gen-new", new_manifest)):
            log(
                f"    {gid}: page_size={manifest.page_size} main_sha={manifest.main_sha256[:16]} "
                f"wal_salt={manifest.wal_salt} digest={manifest.digest[:16]}"
            )
        elapsed_total = time.monotonic() - started
        report["total_drill_seconds"] = round(elapsed_total, 3)
        report["success"] = recorder.success

        report_path = root_path / "drill-report.json"
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str))
        log(f"\nreport written: {report_path}")
        log("-" * 78)
        if recorder.success:
            log("DRILL RESULT: PASS -- 两代数据库及其侧文件已按代次归属区分；")
            log("  旧读者全程存活并提供 OLD；恢复后的规范路径与 VFS 新端点提供一致 NEW；")
            log(f"  32 MiB 代次恢复耗时 {recovery.elapsed_seconds:.3f}s (< {max_recovery_seconds}s)。")
        else:
            failed = [item["name"] for item in recorder.checks if not item["ok"]]
            log("DRILL RESULT: FAIL -- failed checks: " + ", ".join(failed))
        log("=" * 78)
        return report
    finally:
        if old_version_conn is not None:
            old_version_conn.close()
        if new_version_conn is not None:
            new_version_conn.close()
        if old_reader is not None:
            old_reader.close()
        service.close()


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=f"python -m {DRILL_MODULE}",
        description="Generation-aware WAL handoff recovery drill (SS-261208-W18).",
    )
    parser.add_argument("--root", default=None, help="drill workspace root (default: $TMPDIR/genwal-drill)")
    parser.add_argument("--size-mib", type=int, default=32, help="target generation size in MiB (default 32)")
    parser.add_argument(
        "--max-recovery-seconds",
        type=float,
        default=2.0,
        help="recovery latency budget in seconds (default 2.0)",
    )
    parser.add_argument("--quiet", action="store_true", help="suppress per-check output")
    args = parser.parse_args(argv)
    report = run_drill(
        args.root,
        size_mib=args.size_mib,
        max_recovery_seconds=args.max_recovery_seconds,
        echo=not args.quiet,
    )
    return 0 if report.get("success") else 1


def main(argv: list[str] | None = None) -> int:
    """Entry point for both ``-m generation_recovery.drill`` and the root script."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] in ("handoff", "naive"):
        phase, root = arguments[0], arguments[1]
        if phase == "handoff":
            return handoff_worker(root)  # does not return (os._exit)
        return naive_reopen_worker(root)
    return run_cli(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
