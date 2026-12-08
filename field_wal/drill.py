"""End-to-end fault drill for the two-site WAL journal-mode migration.

The orchestrator drives real operating-system processes and file barriers:

Phase 0  initialize two sqlite-utils databases in default DELETE mode with a
         ``marker`` generation row and primary-keyed ``write_log`` rows.
Phase 1  start a long-lived snapshot reader on site-a (holds a read txn).
Phase 2  run the batch maintainer with a crash injection targeted at site-b:
         site-a reports busy (lock) and keeps a truthful ``busy`` receipt;
         site-b switches to WAL and is verified, then the process exits with
         137 before its confirmed receipt is written.
Phase 3  start an old-snapshot reader on site-b; launch barrier-synchronized
         independent writers on both sites *while old readers are alive*;
         release site-a's reader only after its writer has issued its DML and
         is parked before COMMIT (DELETE-mode writer waits on the reader);
         site-b's writer commits inside WAL against the held snapshot.
         Capture the main-file-only stale copy for site-b, then release the
         readers and record their same-transaction re-reads.
Phase 4  retry the maintainer: site-a switches now that its reader is gone;
         site-b is reconciled from its real PRAGMA and only its missing
         receipt is completed.
Phase 5  run the maintainer once more: both receipts already confirmed and
         receipt bytes stay unchanged (idempotent no-op).
Phase 6  uniform WAL snapshot round on both sites (gen-2 snapshot held while
         gen-3 is committed) with new exactly-once write ids.
Phase 7  run ``field_wal.verify`` as a fresh process and return its report.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from .receipts import (
    ReceiptStore,
    atomic_write_json,
    now_iso,
    probe_journal_mode,
    sha256_file,
)
from .sites import initialize_sites, load_manifest, workdir_layout
from .verify import verify_workdir

ROOT = Path(__file__).resolve().parent.parent
MODULE = "field_wal"


class DrillError(RuntimeError):
    pass


class DrillReporter:
    def __init__(self, log_path: Path):
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = open(log_path, "w", encoding="utf-8")

    def log(self, message: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {message}"
        print(line, flush=True)
        self._handle.write(line + "\n")
        self._handle.flush()
        os.fsync(self._handle.fileno())

    def close(self) -> None:
        self._handle.close()


def _child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    pythonpath = str(ROOT)
    if env.get("PYTHONPATH"):
        pythonpath = pythonpath + os.pathsep + env["PYTHONPATH"]
    env["PYTHONPATH"] = pythonpath
    env["PYTHONHASHSEED"] = "0"
    if extra:
        env.update(extra)
    return env


def _run_module(
    module: str,
    args: list[str],
    log_path: Path,
    *,
    env_extra: dict[str, str] | None = None,
    timeout: float = 120.0,
) -> subprocess.CompletedProcess[str]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "wb") as log_handle:
        completed = subprocess.run(
            [sys.executable, "-m", module, *args],
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            cwd=str(ROOT),
            env=_child_env(env_extra),
            timeout=timeout,
            check=False,
        )
    return completed


def _spawn_child(args: list[str], log_path: Path) -> tuple[subprocess.Popen[bytes], Any]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_handle = open(log_path, "wb")
    process = subprocess.Popen(
        [sys.executable, "-m", f"{MODULE}.children", *args],
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        cwd=str(ROOT),
        env=_child_env(),
    )
    return process, log_handle


def _wait_for_json(path: Path, *, timeout: float = 20.0, expect_key: str | None = None) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        if path.exists():
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
                if expect_key is None or expect_key in payload:
                    return payload
            except json.JSONDecodeError as exc:
                last_error = exc
        time.sleep(0.1)
    raise DrillError(f"timed out waiting for JSON evidence {path} (last={last_error})")


def _wait_process(process: subprocess.Popen[bytes], timeout: float = 30.0) -> int:
    try:
        return process.wait(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        process.kill()
        raise DrillError(f"child process pid={process.pid} did not exit within {timeout}s") from exc


def _touch(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(now_iso(), encoding="utf-8")


def _marker_of(db_path: Path) -> dict[str, Any]:
    connection = sqlite3.connect(str(db_path), timeout=2.0)
    try:
        row = connection.execute("SELECT value, gen FROM kv WHERE key='marker'").fetchone()
        return {"value": row[0], "gen": row[1]}
    finally:
        connection.close()


def _write_ids_of(db_path: Path) -> list[str]:
    connection = sqlite3.connect(str(db_path), timeout=2.0)
    try:
        return [row[0] for row in connection.execute(
            "SELECT write_id FROM write_log ORDER BY write_id")]
    finally:
        connection.close()


def run_drill(workdir: str | Path, *, keep: bool = False) -> dict[str, Any]:
    workdir = Path(workdir).resolve()
    run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
    manifest = initialize_sites(workdir, run_id, reset=not keep)
    layout = workdir_layout(workdir)
    reporter = DrillReporter(layout["logs"] / "drill.log")
    try:
        reporter.log(f"=== WAL receipt drill start run_id={run_id} workdir={workdir} ===")
        evidence = layout["evidence"]
        logs = layout["logs"]
        state_dir = layout["state"]
        store = ReceiptStore(state_dir)

        sites = {site["id"]: site for site in manifest["sites"]}
        site_a = sites["site-a"]
        site_b = sites["site-b"]
        path_a = Path(site_a["path"])
        path_b = Path(site_b["path"])

        phase_records: list[dict[str, Any]] = []

        def record_phase(name: str, **details: Any) -> None:
            entry = {"phase": name, "at": now_iso(), **details}
            phase_records.append(entry)
            reporter.log(f"phase {name}: {json.dumps(details, ensure_ascii=False)[:600]}")

        # ---- Phase 0: baseline modes are delete --------------------------------
        mode_a0 = probe_journal_mode(path_a)
        mode_b0 = probe_journal_mode(path_b)
        if mode_a0.get("journal_mode") != "delete" or mode_b0.get("journal_mode") != "delete":
            raise DrillError(f"baseline modes not delete: A={mode_a0} B={mode_b0}")
        record_phase("0_setup", run_id=run_id,
                     initial_modes={"site-a": mode_a0.get("journal_mode"),
                                   "site-b": mode_b0.get("journal_mode")},
                     seed_write_ids=[site_a["seed_write_id"], site_b["seed_write_id"]])

        # ---- Phase 1: long reader on site-a ------------------------------------
        reporter.log("phase 1: start long snapshot reader on site-a")
        reader_a, reader_a_log = _spawn_child(
            ["reader", "--db", str(path_a), "--label", "old-a",
             "--evidence-dir", str(evidence), "--hold-timeout", "120"],
            logs / "child-reader-old-a.log",
        )
        reader_a_state = _wait_for_json(evidence / "reader-old-a.json", expect_key="initial_read")
        if reader_a_state["initial_read"] != {"value": "gen-1", "gen": 1}:
            raise DrillError(f"site-a old reader baseline mismatch: {reader_a_state['initial_read']}")
        record_phase("1_long_reader_site_a", pid=reader_a.pid,
                     old_snapshot=reader_a_state["initial_read"])

        # ---- Phase 2: first batch; A busy, B switch + crash before receipt ----
        reporter.log("phase 2: maintainer apply #1 with crash injection on site-b")
        apply_args = [
            "apply", "--state-dir", str(state_dir),
            "--db", f"site-a={path_a}", "--db", f"site-b={path_b}",
            "--busy-timeout-ms", "250", "--attempts", "2", "--retry-delay-ms", "150",
            "--summary-out", str(evidence / "apply-1-summary.json"),
        ]
        apply1 = _run_module(
            "field_wal.maintain", apply_args, logs / "apply-1.log",
            env_extra={"FIELD_WAL_FAULT": "crash-after-switch:site-b"}, timeout=90,
        )
        apply1_log = (logs / "apply-1.log").read_text(encoding="utf-8", errors="replace")
        reporter.log(f"apply#1 exit code={apply1.returncode}")
        if apply1.returncode != 137:
            raise DrillError(
                f"expected injected crash exit 137, got {apply1.returncode}; "
                f"log tail:\n{apply1_log[-2000:]}"
            )
        if "FAULT_INJECTED crash-after-switch db=site-b" not in apply1_log:
            raise DrillError("fault injection marker missing from apply-1 log")

        receipt_a1 = store.load_receipt("site-a")
        receipt_b1 = store.load_receipt("site-b")
        if receipt_a1 is None or receipt_a1.get("state") != "busy":
            raise DrillError(f"site-a receipt should be busy after lock failure: "
                             f"{None if receipt_a1 is None else receipt_a1.get('state')}")
        if not any("locked" in (a.get("error") or "").lower()
                   for a in receipt_a1.get("attempts", [])):
            raise DrillError("site-a busy receipt lacks the locked error")
        if receipt_b1 is None or receipt_b1.get("state") != "switching":
            raise DrillError(f"site-b receipt must remain switching (no receipt sent): "
                             f"{None if receipt_b1 is None else receipt_b1.get('state')}")
        if receipt_b1.get("confirmed_at") is not None:
            raise DrillError("site-b receipt must not be confirmed before the crash")

        mode_a_after = probe_journal_mode(path_a)
        mode_b_after = probe_journal_mode(path_b)
        if mode_a_after.get("journal_mode") != "delete":
            raise DrillError(f"site-a must still be delete while reader holds txn: {mode_a_after}")
        if mode_b_after.get("journal_mode") != "wal":
            raise DrillError(f"site-b must already be wal after crashed switch: {mode_b_after}")
        record_phase(
            "2_first_batch_faults",
            apply1_exit=apply1.returncode,
            site_a_receipt_state=receipt_a1["state"],
            site_a_lock_errors=[a.get("error") for a in receipt_a1["attempts"]],
            site_b_receipt_state=receipt_b1["state"],
            site_a_real_mode=mode_a_after.get("journal_mode"),
            site_b_real_mode=mode_b_after.get("journal_mode"),
        )

        # ---- Phase 3: independent writes while old readers are alive ----------
        reporter.log("phase 3: start old reader on site-b and barrier writers")
        reader_b, reader_b_log = _spawn_child(
            ["reader", "--db", str(path_b), "--label", "old-b",
             "--evidence-dir", str(evidence), "--hold-timeout", "120"],
            logs / "child-reader-old-b.log",
        )
        reader_b_state = _wait_for_json(evidence / "reader-old-b.json", expect_key="initial_read")
        if reader_b_state["initial_read"] != {"value": "gen-1", "gen": 1}:
            raise DrillError(f"site-b old reader baseline mismatch: {reader_b_state['initial_read']}")

        writer_a, writer_a_log = _spawn_child(
            ["writer", "--db", str(path_a), "--label", "write-indep-a",
             "--evidence-dir", str(evidence), "--write-id", site_a["chaos_write_id"],
             "--gen", "2", "--value", "gen-2", "--site", "site-a", "--seq", "2",
             "--note", "independent write during long reader", "--run-id", run_id,
             "--busy-timeout-ms", "20000", "--barrier", "--barrier-timeout", "30"],
            logs / "child-writer-indep-a.log",
        )
        writer_b, writer_b_log = _spawn_child(
            ["writer", "--db", str(path_b), "--label", "write-indep-b",
             "--evidence-dir", str(evidence), "--write-id", site_b["chaos_write_id"],
             "--gen", "2", "--value", "gen-2", "--site", "site-b", "--seq", "2",
             "--note", "independent write against WAL snapshot", "--run-id", run_id,
             "--busy-timeout-ms", "20000", "--barrier", "--barrier-timeout", "30"],
            logs / "child-writer-indep-b.log",
        )

        barrier_a = _wait_for_json(evidence / "writer-write-indep-a.barrier", timeout=20)
        barrier_b = _wait_for_json(evidence / "writer-write-indep-b.barrier", timeout=20)
        reporter.log(f"barriers reached: A={barrier_a.get('stage')} B={barrier_b.get('stage')}")

        # Site-a ordering: writer has executed DML but is parked pre-COMMIT;
        # release the long reader first so the DELETE-mode commit can proceed.
        reporter.log("phase 3a: release site-a old reader, then proceed site-a writer")
        _touch(evidence / "release-old-a")
        reader_a_rc = _wait_process(reader_a, timeout=30)
        reader_a_state = _wait_for_json(evidence / "reader-old-a.json", expect_key="final_reread")
        reader_a_log.close()
        if reader_a_rc != 0 or reader_a_state.get("final_reread") != {"value": "gen-1", "gen": 1}:
            raise DrillError(f"site-a reader release failed rc={reader_a_rc} state={reader_a_state}")

        _touch(evidence / "proceed-write-indep-a")
        writer_a_rc = _wait_process(writer_a, timeout=30)
        writer_a_state = _wait_for_json(evidence / "writer-write-indep-a.json",
                                        expect_key="phase")
        writer_a_log.close()
        if writer_a_rc != 0 or writer_a_state.get("phase") != "committed":
            raise DrillError(f"site-a chaos writer failed rc={writer_a_rc}: {writer_a_state}")
        if writer_a_state["readback"]["marker"] != {"value": "gen-2", "gen": 2}:
            raise DrillError(f"site-a writer readback mismatch: {writer_a_state['readback']}")

        # Site-b ordering: WAL lets the writer commit while the old reader holds
        # its snapshot; proceed the writer but keep the reader alive.
        reporter.log("phase 3b: proceed site-b WAL writer while old reader stays open")
        _touch(evidence / "proceed-write-indep-b")
        writer_b_rc = _wait_process(writer_b, timeout=30)
        writer_b_state = _wait_for_json(evidence / "writer-write-indep-b.json",
                                        expect_key="phase")
        writer_b_log.close()
        if writer_b_rc != 0 or writer_b_state.get("phase") != "committed":
            raise DrillError(f"site-b chaos writer failed rc={writer_b_rc}: {writer_b_state}")
        if writer_b_state["readback"]["marker"] != {"value": "gen-2", "gen": 2}:
            raise DrillError(f"site-b writer readback mismatch: {writer_b_state['readback']}")

        # Freeze the main-file-only copy BEFORE the site-b reader closes (WAL
        # tail with the confirmed gen-2 write is still separate from main).
        copy_dir = layout["copy_b"]
        copy_db = copy_dir / "main_only_copy.db"
        shutil.copy2(path_b, copy_db)
        source_files = {}
        for name in ("site-b.db", "site-b.db-wal", "site-b.db-shm"):
            candidate = path_b.parent / name
            if candidate.exists():
                stat = candidate.stat()
                source_files[name] = {"size": stat.st_size, "mtime": stat.st_mtime}
        copy_marker = _marker_of(copy_db)
        copy_ids = _write_ids_of(copy_db)
        live_marker_b = _marker_of(path_b)
        live_ids_b = _write_ids_of(path_b)
        copy_observation = {
            "at": now_iso(),
            "source_db": str(path_b),
            "copy_path": str(copy_db),
            "copy_only_read": copy_marker,
            "copy_only_write_ids": copy_ids,
            "live_read_at_copy_time": live_marker_b,
            "live_write_ids_at_copy_time": live_ids_b,
            "source_files": source_files,
            "note": "copy of the main file only; the -wal tail was deliberately not copied",
        }
        atomic_write_json(copy_dir / "observation.json", copy_observation)
        reporter.log(f"main-only copy site-b: copy={copy_marker}/{copy_ids} "
                     f"live={live_marker_b}/{live_ids_b}")
        if copy_marker != {"value": "gen-1", "gen": 1} or copy_ids != [site_b["seed_write_id"]]:
            raise DrillError("main-only copy did not show the expected stale main state")
        if live_marker_b != {"value": "gen-2", "gen": 2} or site_b["chaos_write_id"] not in live_ids_b:
            raise DrillError("live site-b did not show the committed WAL write")

        # Now release the site-b reader; its same-tx re-read must still be gen-1.
        reporter.log("phase 3c: release site-b old reader and verify its snapshot")
        _touch(evidence / "release-old-b")
        reader_b_rc = _wait_process(reader_b, timeout=30)
        reader_b_state = _wait_for_json(evidence / "reader-old-b.json", expect_key="final_reread")
        reader_b_log.close()
        if reader_b_rc != 0 or reader_b_state.get("final_reread") != {"value": "gen-1", "gen": 1}:
            raise DrillError(
                f"site-b old snapshot must stay gen-1 after gen-2 commit: "
                f"rc={reader_b_rc} state={reader_b_state}")

        record_phase(
            "3_chaos_writes",
            site_a={"old_snapshot": reader_a_state.get("initial_read"),
                    "reader_final_reread": reader_a_state.get("final_reread"),
                    "writer": writer_a_state["readback"],
                    "commit_ms": writer_a_state.get("commit_ms")},
            site_b={"old_snapshot": reader_b_state.get("initial_read"),
                    "reader_final_reread": reader_b_state.get("final_reread"),
                    "writer": writer_b_state["readback"],
                    "commit_ms": writer_b_state.get("commit_ms")},
            main_copy=copy_observation,
        )

        # ---- Phase 4: retry apply; A switches, B reconciles receipt -----------
        reporter.log("phase 4: maintainer apply #2 (retry / reconcile)")
        apply2 = _run_module(
            "field_wal.maintain",
            ["apply", "--state-dir", str(state_dir),
             "--db", f"site-a={path_a}", "--db", f"site-b={path_b}",
             "--busy-timeout-ms", "1000", "--attempts", "3", "--retry-delay-ms", "300",
             "--summary-out", str(evidence / "apply-2-retry-summary.json")],
            logs / "apply-2-retry.log", timeout=120,
        )
        apply2_log = (logs / "apply-2-retry.log").read_text(encoding="utf-8", errors="replace")
        reporter.log(f"apply#2 exit code={apply2.returncode}")
        if apply2.returncode != 0:
            raise DrillError(f"apply#2 failed rc={apply2.returncode}:\n{apply2_log[-3000:]}")
        summary2 = json.loads((evidence / "apply-2-retry-summary.json").read_text(encoding="utf-8"))
        outcomes2 = {item["db_id"]: item for item in summary2["databases"]}
        if outcomes2["site-a"]["outcome"] != "switched":
            raise DrillError(f"site-a expected switched, got {outcomes2['site-a']}")
        if outcomes2["site-b"]["outcome"] != "reconciled":
            raise DrillError(f"site-b expected reconciled, got {outcomes2['site-b']}")
        receipt_a2 = store.load_receipt("site-a")
        receipt_b2 = store.load_receipt("site-b")
        if receipt_a2["state"] != "confirmed" or receipt_b2["state"] != "confirmed":
            raise DrillError("both receipts must be confirmed after retry")
        if receipt_b2.get("recovery", {}).get("kind") != "wal_durable_without_confirmed_receipt":
            raise DrillError("site-b receipt missing crash-recovery annotation")
        record_phase("4_retry_reconcile", outcomes=outcomes2,
                     receipt_a_state=receipt_a2["state"],
                     receipt_b_state=receipt_b2["state"],
                     receipt_b_recovery=receipt_b2.get("recovery"))

        # ---- Phase 5: idempotent re-run leaves receipts byte-identical -------
        reporter.log("phase 5: maintainer apply #3 (idempotent no-op)")
        hashes_before = {
            site_id: sha256_file(store.receipt_path(site_id)) for site_id in ("site-a", "site-b")
        }
        apply3 = _run_module(
            "field_wal.maintain",
            ["apply", "--state-dir", str(state_dir),
             "--db", f"site-a={path_a}", "--db", f"site-b={path_b}",
             "--busy-timeout-ms", "1000", "--attempts", "3",
             "--summary-out", str(evidence / "apply-3-idempotent-summary.json")],
            logs / "apply-3-idempotent.log", timeout=120,
        )
        apply3_log = (logs / "apply-3-idempotent.log").read_text(encoding="utf-8", errors="replace")
        if apply3.returncode != 0:
            raise DrillError(f"apply#3 failed rc={apply3.returncode}:\n{apply3_log[-3000:]}")
        summary3 = json.loads((evidence / "apply-3-idempotent-summary.json").read_text(encoding="utf-8"))
        outcomes3 = {item["db_id"]: item for item in summary3["databases"]}
        if any(item["outcome"] != "already_confirmed" for item in summary3["databases"]):
            raise DrillError(f"all sites must be already_confirmed on rerun: {summary3}")
        hashes_after = {
            site_id: sha256_file(store.receipt_path(site_id)) for site_id in ("site-a", "site-b")
        }
        if hashes_before != hashes_after:
            raise DrillError(f"receipt bytes changed on no-op rerun: {hashes_before} -> {hashes_after}")
        record_phase("5_idempotent_rerun", outcomes=outcomes3,
                     receipt_sha256_unchanged=hashes_before == hashes_after)

        # ---- Phase 6: uniform WAL snapshot round gen-2 -> gen-3 on both -------
        reporter.log("phase 6: final WAL snapshot round on both sites")
        snapshot_round: dict[str, Any] = {}
        for site_id in ("site-a", "site-b"):
            site = sites[site_id]
            short = site["short"]
            db_path = Path(site["path"])
            reader_label = f"snap-{short}-reader"
            writer_label = f"snap-{short}-writer"
            reader_proc, reader_log = _spawn_child(
                ["reader", "--db", str(db_path), "--label", reader_label,
                 "--evidence-dir", str(evidence), "--hold-timeout", "60"],
                logs / f"child-reader-{reader_label}.log",
            )
            snap_reader = _wait_for_json(evidence / f"reader-{reader_label}.json",
                                         expect_key="initial_read")
            if snap_reader["initial_read"] != {"value": "gen-2", "gen": 2}:
                raise DrillError(f"{site_id} snapshot reader expected gen-2, "
                                 f"got {snap_reader['initial_read']}")
            writer_proc, writer_log = _spawn_child(
                ["writer", "--db", str(db_path), "--label", writer_label,
                 "--evidence-dir", str(evidence), "--write-id", site["snapshot_write_id"],
                 "--gen", "3", "--value", "gen-3", "--site", site_id, "--seq", "3",
                 "--note", "final WAL snapshot probe", "--run-id", run_id,
                 "--busy-timeout-ms", "10000"],
                logs / f"child-writer-{writer_label}.log",
            )
            snap_writer = _wait_for_json(evidence / f"writer-{writer_label}.json",
                                         expect_key="phase")
            writer_rc = _wait_process(writer_proc, timeout=30)
            writer_log.close()
            if writer_rc != 0 or snap_writer.get("phase") != "committed":
                raise DrillError(f"{site_id} snapshot writer failed rc={writer_rc}: {snap_writer}")
            if snap_writer["readback"]["marker"] != {"value": "gen-3", "gen": 3}:
                raise DrillError(f"{site_id} snapshot writer readback mismatch: {snap_writer['readback']}")

            _touch(evidence / f"release-{reader_label}")
            reader_rc = _wait_process(reader_proc, timeout=30)
            snap_reader = _wait_for_json(evidence / f"reader-{reader_label}.json",
                                         expect_key="final_reread")
            reader_log.close()
            if reader_rc != 0 or snap_reader.get("final_reread") != {"value": "gen-2", "gen": 2}:
                raise DrillError(
                    f"{site_id} held snapshot must remain gen-2 after gen-3 commit: "
                    f"rc={reader_rc} state={snap_reader}")
            snapshot_round[site_id] = {
                "old_read": snap_reader["initial_read"],
                "reread_in_tx": snap_reader["final_reread"],
                "new_write_readback": snap_writer["readback"]["marker"],
                "write_id": site["snapshot_write_id"],
            }
            reporter.log(f"phase 6 {site_id}: old={snap_reader['initial_read']} "
                         f"reread={snap_reader['final_reread']} new={snap_writer['readback']['marker']}")
        record_phase("6_snapshot_round", sites=snapshot_round)

        # ---- Expectations for the independent verifier -----------------------
        expectations = {
            "schema": "field-wal-drill-expectations/1",
            "run_id": run_id,
            "written_at": now_iso(),
            "sites": {
                site_id: {
                    "write_ids": [sites[site_id]["seed_write_id"],
                                  sites[site_id]["chaos_write_id"],
                                  sites[site_id]["snapshot_write_id"]],
                    "marker_final": {"value": "gen-3", "gen": 3},
                    "chaos_old": {"value": "gen-1", "gen": 1},
                    "chaos_current_at_copy": {"value": "gen-2", "gen": 2},
                }
                for site_id in ("site-a", "site-b")
            },
        }
        atomic_write_json(evidence / "expectations.json", expectations)

        # ---- Phase 7: fresh-process verification ------------------------------
        reporter.log("phase 7: independent verifier in a fresh process")
        verify_proc = _run_module(
            "field_wal.verify", ["--workdir", str(workdir)],
            logs / "verify.log", timeout=180,
        )
        verify_log = (logs / "verify.log").read_text(encoding="utf-8", errors="replace")
        reporter.log(f"verify exit code={verify_proc.returncode}")
        report_path = workdir / "report.json"
        report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else None
        if verify_proc.returncode != 0 or report is None or not report.get("ok"):
            failed = report.get("failed_checks") if report else "no report"
            raise DrillError(f"verification failed rc={verify_proc.returncode} "
                             f"failed={failed};\nverify log tail:\n{verify_log[-4000:]}")

        result = {
            "schema": "field-wal-drill-result/1",
            "ok": True,
            "run_id": run_id,
            "workdir": str(workdir),
            "phases": phase_records,
            "verify": {
                "passed_checks": report["passed_checks"],
                "total_checks": report["total_checks"],
                "failed_checks": report["failed_checks"],
                "report_json": str(report_path),
                "report_markdown": str(workdir / "report.md"),
            },
        }
        atomic_write_json(workdir / "drill-result.json", result)
        reporter.log(f"=== DRILL PASS: {report['passed_checks']}/{report['total_checks']} checks; "
                     f"report at {workdir / 'report.md'} ===")
        return result
    finally:
        reporter.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="field_wal.drill")
    sub = parser.add_subparsers(dest="command")
    run_parser = sub.add_parser("run", help="run the full fault drill")
    run_parser.add_argument("--workdir", default="field_drill_work",
                             help="directory for sites, receipts, evidence and reports")
    run_parser.add_argument("--keep", action="store_true",
                            help="do not delete an existing workdir first")
    return parser


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    # Convenience: `python -m field_wal.drill [--workdir DIR]` runs the drill.
    if not raw or raw[0] not in {"run", "-h", "--help"}:
        raw = ["run", *raw]
    args = build_parser().parse_args(raw)
    if args.command == "run":
        try:
            result = run_drill(args.workdir, keep=args.keep)
        except DrillError as exc:
            print(f"DRILL FAILED: {exc}", file=sys.stderr, flush=True)
            return 1
        print(json.dumps({"drill": "ok", "run_id": result["run_id"],
                          "workdir": result["workdir"],
                          "checks": f"{result['verify']['passed_checks']}/"
                                    f"{result['verify']['total_checks']}",
                          "report_markdown": result["verify"]["report_markdown"]},
                         ensure_ascii=False, indent=2), flush=True)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
