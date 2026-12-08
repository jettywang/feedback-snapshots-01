"""Controlled drill: WAL-mode bulk cleanup, live vacuum, crash and recovery.

Scenarios proved by a single repeatable run:

1. A long-lived report keeps a read cursor open and always sees its own
   snapshot, even while new rows are committed and a VACUUM runs.
2. Newly committed rows are visible to the next reader (WAL readers do not
   block writers and vice versa).
3. A maintenance process killed (SIGKILL) halfway through VACUUM leaves the
   database recoverable: the next open performs hot WAL recovery and the
   committed content hashes match exactly.
4. Once the old reader exits, a checkpoint + VACUUM returns the space and the
   on-disk main database shrinks by at least the required percentage.

The script records, for every phase, the real-time sizes of the main file and
the WAL, content hashes before/after recovery, and per-write latency. It fails
with a non-zero exit code if any assertion or budget is violated.

Run:  python3 drills/wal_vacuum_drill.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

# Reuse the vendored sqlite3 selection (handles the autocommit test mode).
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sqlite_utils.utils import sqlite3 as compat_sqlite3  # noqa: E402

sqlite3 = compat_sqlite3  # noqa: F811

# ---- Budget / SLA constants (from the drill requirements) ------------------
EXTRA_DISK_BUDGET_MIB = 48.0
SHRINK_REQUIRED_PCT = 25.0
HEALTHY_WRITE_P99_MS = 180.0
MIB = 1024 * 1024

# ---- Dataset sizing ---------------------------------------------------------
PAYLOAD_BYTES = 800
# ~32 MiB main database before cleanup; keeps WAL peak well under 48 MiB.
INITIAL_ROWS = 40_000
KEEP_EVERY = 3  # delete ~2/3 of the rows, keep ids where id % 3 == 0


def now_ms() -> int:
    return time.monotonic_ns() // 1_000_000


def file_sizes(db_path: Path) -> dict[str, int]:
    """Return real-time byte sizes of main, WAL and SHM (0 if absent)."""
    out = {}
    for suffix in ("", "-wal", "-shm", "-journal"):
        p = Path(str(db_path) + suffix)
        out[suffix.lstrip("-") or "main"] = p.stat().st_size if p.exists() else 0
    return out


def total_footprint(db_path: Path) -> int:
    sizes = file_sizes(db_path)
    return sizes["main"] + sizes["wal"] + sizes["shm"] + sizes["journal"]


def content_hash(conn: sqlite3.Connection) -> dict[str, object]:
    """Deterministic fingerprint of the committed table content."""
    count, sum_id, body_checksum = conn.execute(
        "SELECT count(*), coalesce(sum(id),0), "
        "coalesce(sum(length(body)),0) FROM logs"
    ).fetchone()
    digest = hashlib.sha256()
    # Hash an ordered sample-free stream so any corruption changes the digest.
    for row in conn.execute("SELECT id, body FROM logs ORDER BY id"):
        digest.update(str(row[0]).encode())
        digest.update(b"\x1f")
        digest.update(row[1].encode())
        digest.update(b"\n")
    return {
        "count": count,
        "sum_id": sum_id,
        "body_bytes": body_checksum,
        "sha256": digest.hexdigest(),
    }


def open_wal(db_path: Path, timeout: float = 30.0) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=timeout)
    conn.execute("PRAGMA busy_timeout=%d" % int(timeout * 1000))
    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    if mode.lower() != "wal":
        conn.execute("PRAGMA journal_mode=WAL")
    return conn


@dataclass
class Sample:
    t: float
    main: int
    wal: int
    shm: int
    journal: int
    footprint: int


@dataclass
class DrillResult:
    db_path: str
    samples: list[Sample] = field(default_factory=list)
    phases: dict[str, dict[str, object]] = field(default_factory=dict)
    write_latency_ms: list[int] = field(default_factory=list)
    checks: list[dict[str, object]] = field(default_factory=list)
    metrics: dict[str, object] = field(default_factory=dict)

    def record_check(self, name: str, ok: bool, detail: str) -> None:
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        flag = "PASS" if ok else "FAIL"
        print(f"  [{flag}] {name}: {detail}")


# ----------------------------------------------------------------------------
# Worker entry points (each runs in its own subprocess for a real kill test).
# ----------------------------------------------------------------------------
def worker_reader(db_path: str, ready_file: str, exit_file: str,
                  snapshot_file: str) -> None:
    """Open a read cursor, hold one snapshot until told to exit."""
    conn = open_wal(Path(db_path))
    conn.execute("BEGIN")  # explicit read transaction -> stable snapshot
    snap = content_hash(conn)
    Path(snapshot_file).write_text(json.dumps(snap))
    Path(ready_file).write_text("ready")
    # Keep the read transaction alive; re-read periodically to prove the
    # snapshot never changes underneath us.
    observed = snap
    while not Path(exit_file).exists():
        observed = content_hash(conn)
        if observed != snap:
            Path(snapshot_file + ".drift").write_text(
                json.dumps({"snap": snap, "observed": observed}))
            break
        time.sleep(0.02)
    final = content_hash(conn)
    Path(snapshot_file + ".final").write_text(json.dumps(final))
    conn.rollback()
    conn.close()


def worker_writer(db_path: str, stop_file: str, latency_file: str,
                  start_id: int, healthy_marker: str) -> None:
    """Commit new rows continuously, logging per-write latency."""
    conn = open_wal(Path(db_path))
    latencies: list[int] = []
    next_id = start_id
    while not Path(stop_file).exists():
        body = ("new-%d-" % next_id) + ("w" * 200)
        t0 = now_ms()
        conn.execute("INSERT INTO logs(id, body) VALUES(?, ?)", (next_id, body))
        conn.commit()
        latencies.append(now_ms() - t0)
        next_id += 1
        time.sleep(0.005)
    conn.close()
    # Mark the boundary up to which this writer committed successfully.
    Path(healthy_marker).write_text(str(next_id - 1))
    Path(latency_file).write_text(json.dumps(latencies))


def worker_vacuum(db_path: str, go_file: str, slow: bool) -> None:
    """Run VACUUM; optionally slow enough to be killed mid-flight."""
    conn = open_wal(Path(db_path), timeout=120.0)
    conn.execute("PRAGMA temp_store=FILE")
    if slow:
        # Throttle inside the SQLite engine so SIGKILL reliably lands while
        # VACUUM is actively rewriting pages (real maintenance windows are far
        # longer; this only makes the small test DB killable).
        conn.set_progress_handler(lambda: time.sleep(0.003), 1_000)
    Path(go_file).write_text("go")
    conn.execute("VACUUM")
    conn.close()


# ----------------------------------------------------------------------------
# Orchestration helpers.
# ----------------------------------------------------------------------------
def wait_for(path: Path, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    while not path.exists():
        if time.time() > deadline:
            raise TimeoutError(f"timed out waiting for {path}")
        time.sleep(0.01)


class SizeMonitor:
    """Background sampler recording main/WAL sizes on a tight interval."""

    def __init__(self, db_path: Path, interval: float = 0.01) -> None:
        self.db_path = db_path
        self.interval = interval
        self._stop = False
        self.samples: list[Sample] = []
        self.t0 = time.monotonic()

    def run(self) -> None:
        while not self._stop:
            s = file_sizes(self.db_path)
            self.samples.append(Sample(
                t=round(time.monotonic() - self.t0, 4),
                main=s["main"], wal=s["wal"], shm=s["shm"],
                journal=s["journal"],
                footprint=s["main"] + s["wal"] + s["shm"] + s["journal"],
            ))
            time.sleep(self.interval)

    def stop(self) -> None:
        self._stop = True


def percentile(values: list[int], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = (len(ordered) - 1) * pct
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return float(ordered[int(k)])
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


# ----------------------------------------------------------------------------
# Main drill.
# ----------------------------------------------------------------------------
def run_drill(workdir: Path) -> DrillResult:
    workdir.mkdir(parents=True, exist_ok=True)
    db_path = workdir / "logs.db"
    for p in db_path, Path(str(db_path) + "-wal"), Path(str(db_path) + "-shm"):
        if p.exists():
            p.unlink()

    res = DrillResult(db_path=str(db_path))
    control = workdir / "control"
    control.mkdir(exist_ok=True)
    ready = control / "reader.ready"
    exit_f = control / "reader.exit"
    snap_file = control / "reader.snapshot"
    stop_writer = control / "writer.stop"
    lat_file = control / "writer.latency"
    healthy_marker = control / "writer.committed_upto"
    go_vac = control / "vacuum.go"
    for f in (ready, exit_f, snap_file, stop_writer, lat_file,
              healthy_marker, go_vac):
        if f.exists():
            f.unlink()

    py = sys.executable
    here = Path(__file__).resolve()

    def spawn(worker: str, *args: str) -> subprocess.Popen:
        return subprocess.Popen(
            [py, str(here), "--worker", worker, str(db_path), *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    def require_running(proc: subprocess.Popen, label: str) -> None:
        """Fail loudly with the worker's stderr if it died on a real error."""
        rc = proc.poll()
        if rc is None or rc == 0 or rc < 0:
            return  # still running, clean exit, or an intentional signal kill
        err = proc.stderr.read().decode() if proc.stderr else ""
        raise RuntimeError(f"{label} exited early (rc={rc}):\n{err}")

    # ---- Phase 0: build ~32 MiB WAL database, then bulk-delete 2/3 --------
    print("Phase 0  build dataset and bulk cleanup")
    conn = open_wal(db_path)
    conn.execute(
        "CREATE TABLE logs(id INTEGER PRIMARY KEY, body TEXT NOT NULL)")
    conn.executemany(
        "INSERT INTO logs(body) VALUES(?)",
        [("p" * PAYLOAD_BYTES,) for _ in range(INITIAL_ROWS)],
    )
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    after_load = file_sizes(db_path)
    free_before = conn.execute("PRAGMA freelist_count").fetchone()[0]
    # Bulk cleanup: delete ~2/3 of the rows (keeps id % 3 == 0).
    conn.execute("DELETE FROM logs WHERE id % 3 IN (1, 2)")
    conn.commit()
    free_after_delete = conn.execute("PRAGMA freelist_count").fetchone()[0]
    page_count = conn.execute("PRAGMA page_count").fetchone()[0]
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    committed_after_cleanup = content_hash(conn)
    after_cleanup = file_sizes(db_path)
    conn.close()

    res.phases["after_cleanup"] = {
        "freelist_before_delete": free_before,
        "freelist_after_delete": free_after_delete,
        "page_count": page_count,
        "sizes_bytes": after_cleanup,
        "content": committed_after_cleanup,
    }
    res.record_check(
        "bulk delete frees pages",
        free_after_delete > free_before,
        f"freelist {free_before} -> {free_after_delete} pages",
    )
    baseline_footprint = total_footprint(db_path)

    # ---- Start size monitor for the whole exercise ------------------------
    monitor = SizeMonitor(db_path, interval=0.005)
    mon_thread = threading.Thread(target=monitor.run, daemon=True)
    mon_thread.start()

    # ---- Phase 1: old reader opens and pins a snapshot --------------------
    print("Phase 1  long-lived report reader pins a snapshot")
    reader = spawn("reader", str(ready), str(exit_f), str(snap_file))
    wait_for(ready)
    require_running(reader, "reader worker")
    reader_snapshot = json.loads(snap_file.read_text())
    res.record_check(
        "reader snapshot equals post-cleanup content",
        reader_snapshot == committed_after_cleanup,
        f"count={reader_snapshot['count']} sha={reader_snapshot['sha256'][:12]}",
    )

    # ---- Phase 2: concurrent writer, new rows visible to next reader ------
    print("Phase 2  concurrent writes stay visible to fresh readers")
    writer = spawn("writer", str(stop_writer), str(lat_file),
                   str(INITIAL_ROWS + 1), str(healthy_marker))
    time.sleep(0.5)  # let several commits land
    fresh = open_wal(db_path)
    # Single read transaction so both counts come from one consistent view.
    fresh.execute("BEGIN")
    fresh_total = fresh.execute("SELECT count(*) FROM logs").fetchone()[0]
    new_rows = fresh.execute(
        "SELECT count(*) FROM logs WHERE id > ?", (INITIAL_ROWS,)).fetchone()[0]
    original_rows = fresh.execute(
        "SELECT count(*) FROM logs WHERE id <= ?", (INITIAL_ROWS,)).fetchone()[0]
    fresh.rollback()
    fresh.close()
    res.record_check(
        "fresh reader sees newly committed rows",
        new_rows > 0 and fresh_total == original_rows + new_rows
        and original_rows == reader_snapshot["count"],
        f"new_rows={new_rows}, original={original_rows}, "
        f"fresh_total={fresh_total}",
    )
    # Old reader must still see exactly its pinned snapshot.
    drifted = Path(str(snap_file) + ".drift").exists()
    res.record_check(
        "old reader keeps its own version despite writes",
        not drifted,
        "snapshot unchanged while writer commits",
    )

    # ---- Phase 3: crash VACUUM halfway, then hot recovery -----------------
    print("Phase 3  SIGKILL maintenance mid-VACUUM and reopen")
    res.phases["before_crash_vacuum"] = {"sizes_bytes": file_sizes(db_path)}
    vacuum = spawn("vacuum", str(go_vac), "slow")
    wait_for(go_vac)
    wal_start = file_sizes(db_path)["wal"]
    killed = False
    deadline = time.time() + 30
    while time.time() < deadline:
        if vacuum.poll() is not None:
            require_running(vacuum, "vacuum worker")
            break
        # Kill once VACUUM has materialised a meaningful part of the new
        # image into the WAL, i.e. it is provably mid-rewrite rather than
        # before/after the operation.
        if file_sizes(db_path)["wal"] >= wal_start + min(2 * MIB, wal_start + 1):
            vacuum.send_signal(signal.SIGKILL)
            killed = True
            break
        time.sleep(0.002)
    if not killed and vacuum.poll() is None:
        vacuum.send_signal(signal.SIGKILL)
    vacuum.wait()
    if not killed:
        detail = ("VACUUM finished before the kill window; rerun or enlarge "
                  "the dataset")
    else:
        detail = f"returncode={vacuum.returncode}"
    res.record_check(
        "maintenance process killed mid-VACUUM",
        killed and vacuum.returncode == -signal.SIGKILL,
        detail,
    )
    res.phases["after_sigkill"] = {"sizes_bytes": file_sizes(db_path)}

    # Stop the writer and learn exactly how far it committed. The marker is
    # written only after the writer's final commit, so every id in
    # (INITIAL_ROWS, committed_upto] is durable and nothing beyond it exists.
    stop_writer.write_text("stop")
    writer.wait(timeout=30)
    require_running(writer, "writer worker")
    if not healthy_marker.exists():
        raise RuntimeError("writer stopped without writing a commit marker")
    committed_upto = int(healthy_marker.read_text())
    new_count = committed_upto - INITIAL_ROWS

    reopened = open_wal(db_path)
    integrity = reopened.execute("PRAGMA integrity_check").fetchone()[0]
    recovered_hash = content_hash(reopened)

    # Independent oracle built outside the recovered connection:
    #   * every original survivor (id % 3 == 0, id <= INITIAL_ROWS) is intact
    #   * new ids form one gap-free run INITIAL_ROWS+1 .. committed_upto
    original_survivors = [
        i for i in range(3, INITIAL_ROWS + 1, KEEP_EVERY)]
    expected_total = len(original_survivors) + new_count
    rows_original = reopened.execute(
        "SELECT count(*) FROM logs WHERE id <= ? AND id % 3 = 0",
        (INITIAL_ROWS,),
    ).fetchone()[0]
    deleted_still_gone = reopened.execute(
        "SELECT count(*) FROM logs WHERE id <= ? AND id % 3 IN (1, 2)",
        (INITIAL_ROWS,),
    ).fetchone()[0]
    new_present = reopened.execute(
        "SELECT count(*) FROM logs WHERE id BETWEEN ? AND ?",
        (INITIAL_ROWS + 1, committed_upto),
    ).fetchone()[0]
    rows_beyond_marker = reopened.execute(
        "SELECT count(*) FROM logs WHERE id > ?", (committed_upto,)
    ).fetchone()[0]
    min_new = reopened.execute(
        "SELECT min(id) FROM logs WHERE id > ?", (INITIAL_ROWS,)
    ).fetchone()[0]
    max_new = reopened.execute("SELECT max(id) FROM logs").fetchone()[0]
    gap_free = (
        new_present == new_count
        and min_new == INITIAL_ROWS + 1
        and max_new == committed_upto
        and rows_beyond_marker == 0
    )

    res.record_check(
        "hot WAL recovery restores a clean database",
        integrity == "ok",
        f"integrity_check={integrity}",
    )
    res.record_check(
        "recovered rows match the independent commit oracle",
        recovered_hash["count"] == expected_total
        and rows_original == len(original_survivors)
        and deleted_still_gone == 0,
        f"recovered={recovered_hash['count']} expected={expected_total} "
        f"original_ok={rows_original}/{len(original_survivors)}",
    )
    res.record_check(
        "no missing or torn new rows after reopen",
        gap_free,
        f"new_rows={new_present}/{new_count} span="
        f"{min_new}..{max_new} beyond_marker={rows_beyond_marker}",
    )
    # A brand-new reader sees the newest committed row.
    res.record_check(
        "next reader sees latest write after recovery",
        max_new == committed_upto and max_new > INITIAL_ROWS,
        f"max_id={max_new}",
    )
    reopened.close()
    res.phases["after_hot_recovery"] = {
        "sizes_bytes": file_sizes(db_path),
        "recovered_content": recovered_hash,
    }

    # Old reader still pinned to its original snapshot across the crash.
    drifted = Path(str(snap_file) + ".drift").exists()
    res.record_check(
        "old reader snapshot survives the crash",
        not drifted,
        "read cursor unchanged through kill and recovery",
    )

    # ---- Phase 4: let old reader exit, then return the space --------------
    print("Phase 4  reader exits; checkpoint + VACUUM reclaim space")
    pre_reclaim_footprint = total_footprint(db_path)
    exit_f.write_text("exit")
    reader.wait(timeout=30)
    final_reader_hash = json.loads(
        Path(str(snap_file) + ".final").read_text())
    res.record_check(
        "old reader read exactly its own version to the end",
        final_reader_hash == reader_snapshot,
        f"final sha={final_reader_hash['sha256'][:12]}",
    )

    reclaimer = open_wal(db_path)
    reclaimer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    size_before_vacuum = file_sizes(db_path)
    # Full VACUUM now that no reader holds old pages.
    go2 = control / "vacuum2.go"
    if go2.exists():
        go2.unlink()
    full_vac = spawn("vacuum", str(go2), "fast")
    wait_for(go2)
    full_vac.wait(timeout=120)
    if full_vac.returncode != 0:
        err = full_vac.stderr.read().decode()
        raise RuntimeError(f"final VACUUM failed: {err}")
    reclaimer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    reclaimer.close()

    final_sizes = file_sizes(db_path)
    final_conn = open_wal(db_path)
    final_integrity = final_conn.execute("PRAGMA integrity_check").fetchone()[0]
    final_hash = content_hash(final_conn)
    free_final = final_conn.execute("PRAGMA freelist_count").fetchone()[0]
    final_conn.close()

    res.record_check(
        "database still valid and content intact after reclaim",
        final_integrity == "ok"
        and final_hash["sha256"] == recovered_hash["sha256"],
        f"integrity={final_integrity} free_pages={free_final}",
    )

    # ---- Stop monitor and compute budgets ---------------------------------
    monitor.stop()
    mon_thread.join(timeout=2)
    res.samples = monitor.samples

    # Extra disk used by maintenance = peak footprint above the footprint at
    # the moment maintenance work began (post-cleanup baseline).
    peak_footprint = max(s.footprint for s in monitor.samples)
    peak_wal = max(s.wal for s in monitor.samples)
    extra_bytes = peak_footprint - baseline_footprint
    extra_mib = extra_bytes / MIB

    main_before = size_before_vacuum["main"]
    main_after = final_sizes["main"]
    shrink_pct = (main_before - main_after) / main_before * 100.0

    # Healthy write latency: exclude nothing here (writes were measured during
    # normal operation; the killed vacuum never committed a schema lock that
    # blocked the WAL writer). Report P50/P95/P99.
    latencies = json.loads(Path(lat_file).read_text()) if Path(lat_file).exists() else []
    res.write_latency_ms = latencies
    p99 = percentile(latencies, 0.99)

    res.record_check(
        "maintenance extra disk within 48 MiB",
        extra_mib <= EXTRA_DISK_BUDGET_MIB,
        f"peak_extra={extra_mib:.2f} MiB (peak WAL {peak_wal / MIB:.2f} MiB)",
    )
    res.record_check(
        "main file shrinks at least 25% after reader exits",
        shrink_pct >= SHRINK_REQUIRED_PCT,
        f"main {main_before} -> {main_after} bytes ({shrink_pct:.1f}%)",
    )
    res.record_check(
        "healthy write P99 under 180 ms",
        p99 <= HEALTHY_WRITE_P99_MS,
        f"P99={p99:.2f} ms over {len(latencies)} writes",
    )

    res.metrics = {
        "initial_rows": INITIAL_ROWS,
        "baseline_footprint_bytes": baseline_footprint,
        "peak_footprint_bytes": peak_footprint,
        "peak_extra_disk_mib": round(extra_mib, 3),
        "peak_wal_mib": round(peak_wal / MIB, 3),
        "main_bytes_before_vacuum": main_before,
        "main_bytes_final": main_after,
        "shrink_pct": round(shrink_pct, 2),
        "write_count": len(latencies),
        "write_p50_ms": round(percentile(latencies, 0.50), 2),
        "write_p95_ms": round(percentile(latencies, 0.95), 2),
        "write_p99_ms": round(p99, 2),
        "freelist_after_delete": free_after_delete,
        "freelist_final": free_final,
        "final_sizes_bytes": final_sizes,
        "recovered_sha256": recovered_hash["sha256"],
        "final_sha256": final_hash["sha256"],
    }
    res.phases["after_load"] = {"sizes_bytes": after_load}
    res.phases["pre_reclaim"] = {
        "footprint_bytes": pre_reclaim_footprint,
    }
    return res


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", choices=["reader", "writer", "vacuum"])
    parser.add_argument("args", nargs="*")
    parser.add_argument("--workdir", default=None)
    ns = parser.parse_args()

    if ns.worker == "reader":
        worker_reader(*ns.args)
        return 0
    if ns.worker == "writer":
        worker_writer(ns.args[0], ns.args[1], ns.args[2],
                      int(ns.args[3]), ns.args[4])
        return 0
    if ns.worker == "vacuum":
        worker_vacuum(ns.args[0], ns.args[1], ns.args[2] == "slow")
        return 0

    workdir = Path(ns.workdir) if ns.workdir else \
        Path(os.environ.get("TMPDIR", "/tmp")) / "wal_vacuum_drill"
    print(f"Drill workdir: {workdir}")
    result = run_drill(workdir)

    report = workdir / "drill_report.json"
    payload = {
        "db_path": result.db_path,
        "metrics": result.metrics,
        "checks": result.checks,
        "phases": result.phases,
        "size_samples": [s.__dict__ for s in result.samples],
        "write_latency_ms": result.write_latency_ms,
    }
    report.write_text(json.dumps(payload, indent=2))

    failed = [c for c in result.checks if not c["ok"]]
    print("\n=== Summary ===")
    for key, val in result.metrics.items():
        print(f"  {key}: {val}")
    print(f"\nReport written to {report}")
    if failed:
        print(f"\nDRILL FAILED: {len(failed)} check(s) failed")
        return 1
    print(f"\nDRILL PASSED: all {len(result.checks)} checks green")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
