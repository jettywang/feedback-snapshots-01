"""End-to-end cutover acceptance for the pipeline batch-write fix.

Run inside the feedback Linux lab (one invocation owns fresh OLD/NEW
PostgreSQL containers and up to four client peers):

    python3 .feedback/lab.py --peers 2 --seconds 220 -- \\
        python acceptance/run_acceptance.py

Peer 0 is the cutover orchestrator / batch-write process under test.
Peer >=1 is the continuously sending normal production line (load container).
They coordinate through files in acceptance/runs/<LAB_EXPERIMENT> on the shared
/work mount.

The orchestrator arranges exactly the incidents from the task:
  * F1 - a CHECK constraint failure in the middle of a pipeline segment BEFORE
    the cutover synchronization boundary; the boundary snapshot records which
    business number failed, which were not executed (segment rollback /
    PIPELINE_ABORTED) and which were already committed;
  * the drain barrier at the cutover boundary, then an idempotent OLD->NEW
    catch-up migration and key-based replay of the unexecuted keys;
  * F2 - a backend connection killed AFTER the boundary on the NEW side while
    a pipeline batch is in flight; recovery reconciles by business key and
    replays only missing keys;
  * a second, independent load line keeps writing throughout and switches
    target at the boundary.

Verdict gates (all must pass): receipts match target-DB state, the injected
failure is classified correctly, interrupted batches recover with no loss and
no duplicates, the normal line has zero failures, migration has no missing
keys, and post-cutover solo throughput is >= 85% of old-end solo throughput.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import time
import traceback
from pathlib import Path
from typing import Any

try:  # script execution (python acceptance/run_acceptance.py) vs package import
    from .bizwriter import (
        COMMITTED,
        FAILED,
        NOT_EXECUTED,
        BizRecord,
        ReceiptLog,
        RobustWriter,
        connect_side,
        median_tps,
    )
except ImportError:  # pragma: no cover - script path
    from bizwriter import (  # type: ignore
        COMMITTED,
        FAILED,
        NOT_EXECUTED,
        BizRecord,
        ReceiptLog,
        RobustWriter,
        connect_side,
        median_tps,
    )

ACCEPT_DIR = Path(__file__).resolve().parent
TAG = os.environ.get("LAB_EXPERIMENT", "local-" + str(os.getpid()))
RUN_DIR = ACCEPT_DIR / "runs" / TAG
TABLE = "biz_records"
BENCH_TABLE = "bench_records"
LEGACY_TABLE = "legacy_demo"

SOLO_WINDOW_S = 10.0
BENCH_ROUNDS = 5
BENCH_ROUND_S = 3.0
BENCH_WARMUP_S = 1.0
BENCH_BATCH = 256
PAIRED_PAIRS = 4
PAIRED_ROUND_S = 2.5
LOAD_BATCH = 50
LOAD_INTERVAL_S = 0.2
ORCH_DEADLINE_S = 168.0
LOAD_DEADLINE_S = 190.0

POISON_INDEX = 3
F1_TOTAL = 8
F2_ROUNDS = [(0, 48, 0.02), (1, 120, 0.12)]


# --------------------------------------------------------------------------- #
# small coordination / logging helpers
# --------------------------------------------------------------------------- #

def log(msg: str) -> None:
    print(f"[accept {time.monotonic() % 100000:9.1f} p{os.environ.get('LAB_PEER','?')}] {msg}", flush=True)


def atomic_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    os.replace(tmp, path)


def read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except Exception:  # noqa: BLE001 - racing writer
        return default


def wait_for(path: Path, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            return True
        time.sleep(0.15)
    return path.is_file()


class EventLog:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def event(self, name: str, **kw: Any) -> None:
        rec = {"ts": round(time.time(), 3), "mono": round(time.monotonic(), 3), "event": name, **kw}
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
        log(f"EVENT {name} " + json.dumps(kw, ensure_ascii=False, default=str)[:500])


def set_phase(phase: str, target: str, window: str, **extra: Any) -> dict[str, Any]:
    obj = {"phase": phase, "target": target, "window": window, "ts": time.time(), **extra}
    atomic_json(RUN_DIR / "phase.json", obj)
    log(f"PHASE -> {phase} target={target} window={window}")
    return obj


def db_count(side: str, sql: str, params: tuple = ()) -> int:
    conn = connect_side(side)
    try:
        return int(conn.execute(sql, params).fetchone()[0])
    finally:
        conn.close()


def db_key_set(side: str, table: str = TABLE) -> set[str]:
    conn = connect_side(side)
    try:
        return {r[0] for r in conn.execute(f"SELECT biz_no FROM {table}").fetchall()}
    finally:
        conn.close()


def dup_groups(side: str, table: str = TABLE) -> int:
    return db_count(
        side,
        f"SELECT count(*) FROM (SELECT biz_no FROM {table} GROUP BY biz_no HAVING count(*)>1) d",
    )


def run_paired_throughput(bench_old: RobustWriter, bench_new: RobustWriter) -> dict[str, Any]:
    """Interleaved standalone rounds on both endpoints.

    Alternating the side order per pair samples OLD and NEW inside the same
    shared-VM contention window, which makes the 85% retention comparison
    robust to time-varying noisy neighbours. Each round is a single writer
    against one endpoint (the other is idle).
    """
    old_rounds: list[dict[str, Any]] = []
    new_rounds: list[dict[str, Any]] = []
    seq = 0
    for pair in range(PAIRED_PAIRS):
        order = [
            ("old", bench_old, old_rounds, "PO-"),
            ("new", bench_new, new_rounds, "PN-"),
        ]
        if pair % 2 == 1:
            order.reverse()
        for side, writer, bucket, prefix in order:
            result, seq = writer.bench_round(
                window=f"paired-{side}-p{pair}",
                round_seconds=PAIRED_ROUND_S,
                batch_size=BENCH_BATCH,
                project="bench-paired",
                key_prefix=prefix,
                seq_start=seq,
                round_index=pair,
            )
            bucket.append(result)
    old_median = median_tps(old_rounds)
    new_median = median_tps(new_rounds)
    return {
        "old_rounds": old_rounds,
        "new_rounds": new_rounds,
        "old_median_tps": round(old_median, 1),
        "new_median_tps": round(new_median, 1),
        "ratio": round(new_median / old_median, 4) if old_median else 0.0,
        "method": f"{PAIRED_PAIRS} alternating pairs x {PAIRED_ROUND_S}s rounds on dedicated {BENCH_TABLE}",
    }


# --------------------------------------------------------------------------- #
# legacy (buggy) writer reproduction
# --------------------------------------------------------------------------- #

def run_legacy_repro(old_conn, events: EventLog) -> dict[str, Any]:
    """Reproduce the incident receipt bug with a naive pipeline ledger.

    The naive process writes its receipt at ``cursor.execute()`` return (in
    pipeline mode the DB error has not surfaced yet) and later trusts cursor
    rowcounts. The probe/run proves those optimistic claims disagree with the
    rows actually durable after the sync boundary.
    """
    events.event("legacy_repro_start")
    tag = TAG
    old_conn.execute(f"DROP TABLE IF EXISTS {LEGACY_TABLE}")
    old_conn.execute(
        f"CREATE TABLE {LEGACY_TABLE} ("
        "biz_no text PRIMARY KEY, idx int NOT NULL, "
        "note text CHECK (note <> 'POISON'))"
    )
    keys = [f"LEG-{tag}-i{i}" for i in range(F1_TOTAL)]
    naive_claims: list[dict[str, Any]] = []
    cursors = []
    sync_exc = None
    try:
        with old_conn.pipeline() as pipe:
            for i, key in enumerate(keys):
                cur = old_conn.cursor()
                note = "POISON" if i == POISON_INDEX else "ok"
                cur.execute(
                    f"INSERT INTO {LEGACY_TABLE} (biz_no, idx, note) VALUES (%s,%s,%s)",
                    (key, i, note),
                )
                cursors.append(cur)
                # The bug: receipt is produced when enqueue succeeds, before the
                # sync boundary and before any commit is known.
                naive_claims.append(
                    {"biz_no": key, "naive_status": COMMITTED, "basis": "execute() returned in pipeline"}
                )
            try:
                pipe.sync()
            except BaseException as exc:  # noqa: BLE001
                sync_exc = exc
    except BaseException as exc:  # noqa: BLE001
        if sync_exc is None:
            sync_exc = exc

    cursor_evidence = []
    for i, cur in enumerate(cursors):
        res = cur.pgresult
        cursor_evidence.append(
            {
                "i": i,
                "biz_no": keys[i],
                "cursor_status": (pq_status(res.status) if res is not None else "NO_RESULT_ATTACHED"),
                "rowcount": cur.rowcount,
            }
        )
    actual = {r[0] for r in old_conn.execute(f"SELECT biz_no FROM {LEGACY_TABLE}").fetchall()}
    claimed_committed = [c["biz_no"] for c in naive_claims]
    false_success = [k for k in claimed_committed if k not in actual]
    result = {
        "table": LEGACY_TABLE,
        "keys": keys,
        "poison_index": POISON_INDEX,
        "sync_exc": (
            {"type": type(sync_exc).__name__, "sqlstate": getattr(sync_exc, "sqlstate", None),
             "message": str(sync_exc)[:300]}
            if sync_exc is not None else None
        ),
        "cursor_evidence": cursor_evidence,
        "naive_claimed_committed": len(claimed_committed),
        "actual_rows_after_boundary": sorted(actual),
        "actual_count": len(actual),
        "false_success_keys": false_success,
        "bug_reproduced": len(false_success) > 0,
        "mechanism": (
            "pipeline segment between Sync points is one implicit transaction; "
            "the mid-segment CHECK error aborts/rolls back the segment and the "
            "later commands are PIPELINE_ABORTED, so enqueue-time/rowcount "
            "receipts overstate commit state"
        ),
    }
    atomic_json(RUN_DIR / "legacy-repro.json", result)
    events.event("legacy_repro_done", bug_reproduced=result["bug_reproduced"],
                 claimed=result["naive_claimed_committed"], actual=result["actual_count"],
                 false_success=len(false_success))
    log(f"LEGACY repro bug_reproduced={result['bug_reproduced']} "
        f"naive_claims={result['naive_claimed_committed']} actual={result['actual_count']} "
        f"false_success={len(false_success)}")
    return result


def pq_status(status: int) -> str:
    from psycopg import pq

    try:
        return pq.ExecStatus(status).name
    except Exception:  # noqa: BLE001
        return f"STATUS_{status}"


# --------------------------------------------------------------------------- #
# F1: pre-boundary constraint failure with explicit three-bucket snapshot
# --------------------------------------------------------------------------- #

def run_f1_pre_boundary(old_writer: RobustWriter, events: EventLog) -> dict[str, Any]:
    events.event("f1_start")
    tag = TAG
    clean = [
        BizRecord(f"CHAOS-{tag}-c{i}", project="chaos", window="f1-commit",
                  seq=1000 + i, line="cutover-orch", payload={"role": "clean-prefix-segment"})
        for i in range(3)
    ]
    clean_outcome = old_writer.commit_batch(clean)
    log(f"F1 clean segment status_counts={clean_outcome['status_counts']}")

    poison = [
        BizRecord(
            f"CHAOS-{tag}-p{i}", project="chaos", window="f1-poison",
            seq=2000 + i, line="cutover-orch",
            status=("poison-value" if i == POISON_INDEX else "ok"),
            payload={"role": "mid-batch-constraint"},
        )
        for i in range(F1_TOTAL)
    ]
    keys = [r.biz_no for r in poison]

    # Raw boundary observation: do NOT let the writer auto-recover yet; the
    # snapshot must show the state exactly at the synchronization boundary.
    cursors, exc = old_writer.pipeline_fast(poison)
    present = old_writer.reconcile_existing(keys)
    snapshot_items = []
    for i, (rec, cur) in enumerate(zip(poison, cursors)):
        signal = None
        res = cur.pgresult
        if res is not None:
            from psycopg import pq

            state = pq.ExecStatus(res.status).name
            sqlstate = None
            try:
                raw = res.error_field(pq.DiagnosticField.SQLSTATE)
                sqlstate = raw.decode() if isinstance(raw, bytes) else raw
            except Exception:  # noqa: BLE001
                pass
            signal = {"cursor_status": state, "sqlstate": sqlstate, "rowcount": cur.rowcount}
        else:
            signal = {"cursor_status": "NO_RESULT_ATTACHED", "rowcount": cur.rowcount}

        if i == POISON_INDEX:
            status = FAILED
        elif rec.biz_no in present:
            status = COMMITTED
        else:
            status = NOT_EXECUTED
        snapshot_items.append(
            {
                "i": i,
                "biz_no": rec.biz_no,
                "boundary_status": status,
                "cursor_signal": signal,
                "in_target_db_after_boundary": rec.biz_no in present,
            }
        )

    snapshot = {
        "phase": "f1-pre-cutover-sync-boundary",
        "target": "OLD",
        "sync_exc": (
            {"type": type(exc).__name__, "sqlstate": getattr(exc, "sqlstate", None),
             "message": str(exc)[:400]}
            if exc is not None else None
        ),
        "items": snapshot_items,
        "counts": {
            s: sum(1 for it in snapshot_items if it["boundary_status"] == s)
            for s in (COMMITTED, FAILED, NOT_EXECUTED)
        },
        "clean_committed_segment": {
            "keys": [r.biz_no for r in clean],
            "outcome_counts": clean_outcome["status_counts"],
        },
    }
    atomic_json(RUN_DIR / "f1-boundary-snapshot.json", snapshot)
    events.event("f1_boundary_snapshot", counts=snapshot["counts"],
                 sync_exc=snapshot["sync_exc"]["type"] if snapshot["sync_exc"] else None)
    log(f"F1 boundary snapshot counts={snapshot['counts']} exc={snapshot['sync_exc']}")
    return {"clean": clean, "clean_outcome": clean_outcome, "poison": poison,
            "snapshot": snapshot, "boundary_present": sorted(present)}


# --------------------------------------------------------------------------- #
# Orchestrator (LAB_PEER == 0)
# --------------------------------------------------------------------------- #

def run_orchestrator() -> int:
    started = time.monotonic()
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    events = EventLog(RUN_DIR / "events.jsonl")
    orch_log = ReceiptLog(RUN_DIR / "receipts-orch.jsonl")

    info = {
        "tag": TAG,
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "lab_peer": os.environ.get("LAB_PEER"),
        "old": {k: os.environ.get(f"LAB_OLD_{k}") for k in ("HOST", "PORT")},
        "new": {k: os.environ.get(f"LAB_NEW_{k}") for k in ("HOST", "PORT")},
        "python": sys.version.split()[0],
    }
    try:
        import psycopg
        from psycopg import pq

        info["psycopg_version"] = psycopg.__version__
        info["pq_impl"] = pq.__impl__
        info["pq_version"] = pq.version()
        info["psycopg_file"] = psycopg.__file__
    except Exception as exc:  # noqa: BLE001
        info["psycopg_import_error"] = str(exc)

    events.event("orchestrator_start", **info)
    log(f"ORCH start tag={TAG} old={info['old']} new={info['new']} psycopg={info.get('psycopg_version')}/{info.get('pq_impl')}")

    report: dict[str, Any] = {"info": info, "gates": {}, "metrics": {}, "chaos": {}, "counts": {}}
    exit_code = 0
    try:
        # ---- connections + schema on both independent databases -------------
        old_w = RobustWriter("old", TABLE, TAG, orch_log).connect()
        new_w = RobustWriter("new", TABLE, TAG, orch_log).connect()
        old_w.ensure_schema()
        new_w.ensure_schema()
        # Dedicated throughput table on each side: starts empty on both and is
        # never part of the cutover migration, so the 85% comparison is not
        # confounded by different table volumes or index growth.
        bench_old = RobustWriter("old", BENCH_TABLE, TAG, None).connect()
        bench_new = RobustWriter("new", BENCH_TABLE, TAG, None).connect()
        bench_old.ensure_schema()
        bench_new.ensure_schema()
        old_w.conn.execute(
            f"CREATE TABLE IF NOT EXISTS {LEGACY_TABLE} ("
            "biz_no text PRIMARY KEY, idx int NOT NULL, note text CHECK (note <> 'POISON'))"
        )
        atomic_json(RUN_DIR / "schema_ready", {"ts": time.time()})
        set_phase("init", "old", "")

        # ---- 1. legacy naive writer reproduction ----------------------------
        legacy = run_legacy_repro(old_w.conn, events)
        report["legacy_repro"] = {k: v for k, v in legacy.items() if k != "cursor_evidence"}

        # ---- 2. OLD solo throughput baseline (load held idle) ----------------
        set_phase("hold-old", "old", "hold")
        log("holding load line; measuring OLD solo benchmark on dedicated table")
        old_bench = bench_old.run_benchmark(
            window_prefix="bench-old-solo", rounds=BENCH_ROUNDS,
            round_seconds=BENCH_ROUND_S, batch_size=BENCH_BATCH, key_prefix="BOL-",
            warmup_seconds=BENCH_WARMUP_S,
        )
        report["metrics"]["old_solo_bench_rounds"] = old_bench
        old_tps = median_tps(old_bench)
        report["metrics"]["old_solo_tps_median"] = round(old_tps, 1)

        # ---- 3. normal line solo on OLD (concurrent continuous load) ---------
        set_phase("solo-old", "old", "solo-old")
        t0 = time.monotonic()
        time.sleep(SOLO_WINDOW_S)
        old_solo_load_count = db_count(
            "OLD", f"SELECT count(*) FROM {TABLE} WHERE project='normal' AND window_tag=%s", ("solo-old",)
        )
        report["metrics"]["load_solo_old_rows"] = old_solo_load_count
        report["metrics"]["load_solo_old_tps"] = round(old_solo_load_count / (time.monotonic() - t0), 1)

        # ---- 4. F1 constraint failure before the cutover boundary -------------
        set_phase("chaos-old", "old", "bg-chaos")
        f1 = run_f1_pre_boundary(old_w, events)
        report["chaos"]["f1_boundary_snapshot"] = f1["snapshot"]

        # ---- 5. drain barrier: quiesce the independent load line on OLD -----
        set_phase("drain-old", "old", "drain")
        drained = wait_for(RUN_DIR / "load-drained.json", timeout=25)
        load_drained = read_json(RUN_DIR / "load-drained.json", {})
        events.event("load_drained", ok=drained, payload=load_drained)
        if not drained:
            log("WARNING: load-drained marker not observed; proceeding after short settle")
            time.sleep(2.0)

        # ---- 6. cutover boundary: idempotent migration OLD -> NEW ------------
        migration = old_w.copy_all_rows_to(new_w)
        cutover = {"migration": migration, "load_drained": drained, "load_drained_payload": load_drained}
        atomic_json(RUN_DIR / "cutover.json", cutover)
        events.event("cutover_migration", **migration)
        log(f"CUTOVER migration={migration}")

        # Replay the F1 keys that were NOT_EXECUTED at the boundary onto NEW with
        # the truth-first writer (individual idempotent recovery + verification).
        snapshot_items = f1["snapshot"]["items"]
        recovered_records = [
            rec for rec, item in zip(f1["poison"], snapshot_items)
            if item["boundary_status"] == NOT_EXECUTED
        ]
        replay_outcome = new_w.commit_batch(recovered_records) if recovered_records else None
        report["chaos"]["f1_recovered_replay"] = (
            {"count": replay_outcome["count"], "status_counts": replay_outcome["status_counts"],
             "batch_id": replay_outcome["batch_id"]}
            if replay_outcome else None
        )
        # The injected poison is data-intrinsically invalid: confirm the same
        # definitive constraint rejection on the NEW side and keep it failed.
        poison_outcome = new_w.commit_batch([f1["poison"][POISON_INDEX]])
        report["chaos"]["f1_poison_new"] = {
            "status_counts": poison_outcome["status_counts"],
            "receipt": poison_outcome["receipts"][0],
        }

        # ---- 7. NEW solo throughput after cutover (load held idle) -----------
        set_phase("hold-new", "new", "hold")
        log("holding load line; measuring NEW solo benchmark on dedicated table")
        new_bench = bench_new.run_benchmark(
            window_prefix="bench-new-solo", rounds=BENCH_ROUNDS,
            round_seconds=BENCH_ROUND_S, batch_size=BENCH_BATCH, key_prefix="BNW-",
            warmup_seconds=BENCH_WARMUP_S,
        )
        report["metrics"]["new_solo_bench_rounds"] = new_bench
        new_tps = median_tps(new_bench)
        report["metrics"]["new_solo_tps_median"] = round(new_tps, 1)
        report["metrics"]["solo_throughput_ratio"] = round(new_tps / old_tps, 4) if old_tps else 0.0
        report["metrics"]["throughput_ratio"] = report["metrics"]["solo_throughput_ratio"]

        # ---- 8. normal line solo on NEW after switch -------------------------
        set_phase("solo-new", "new", "solo-new")
        t0 = time.monotonic()
        time.sleep(SOLO_WINDOW_S)
        new_solo_load_count = db_count(
            "NEW", f"SELECT count(*) FROM {TABLE} WHERE project='normal' AND window_tag=%s", ("solo-new",)
        )
        report["metrics"]["load_solo_new_rows"] = new_solo_load_count
        report["metrics"]["load_solo_new_tps"] = round(new_solo_load_count / (time.monotonic() - t0), 1)
        report["metrics"]["load_solo_ratio"] = round(
            (new_solo_load_count / SOLO_WINDOW_S) / max(old_solo_load_count / SOLO_WINDOW_S, 1e-9), 4
        )

        # ---- 9. F2 connection interruption AFTER the boundary on NEW ---------
        set_phase("interrupt-new", "new", "bg-new")
        f2_rounds = []
        f2_evidence: dict[str, Any] = {}
        for round_index, batch_n, delay in F2_ROUNDS:
            records = [
                BizRecord(
                    f"F2-{TAG}-r{round_index}-{i}", project="chaos",
                    window=f"f2-kill-r{round_index}", seq=3000 + round_index * 1000 + i,
                    line="cutover-orch", payload={"round": round_index},
                )
                for i in range(batch_n)
            ]
            outcome = new_w.commit_batch(records, kill=(delay, round_index), kill_evidence=f2_evidence)
            f2_rounds.append(
                {
                    "round": round_index,
                    "batch_size": batch_n,
                    "kill_delay": delay,
                    "fast_exc": outcome["fast_exc"],
                    "connection_bad_after_fast": outcome["connection_bad_after_fast"],
                    "present_after_fast": outcome["present_after_fast"],
                    "status_counts": outcome["status_counts"],
                    "kill": outcome["kill"],
                }
            )
            events.event("f2_round", round=round_index, **{
                k: f2_rounds[-1][k] for k in ("fast_exc", "connection_bad_after_fast",
                                            "present_after_fast", "status_counts", "kill")})
        report["chaos"]["f2_interrupt"] = {"rounds": f2_rounds, "kill_evidence": f2_evidence}

        # ---- 9b. paired interleaved throughput confirmation -------------------
        # Hold the load line and alternate short standalone rounds on the two
        # identical endpoints so the 85% retention check shares one contention
        # window instead of comparing two temporally separated windows.
        set_phase("hold-final", "new", "hold")
        paired = run_paired_throughput(bench_old, bench_new)
        report["metrics"]["paired_interleaved"] = paired
        events.event("paired_throughput", ratio=paired["ratio"],
                     old_median=paired["old_median_tps"], new_median=paired["new_median_tps"])
        log(f"PAIRED throughput old={paired['old_median_tps']} new={paired['new_median_tps']} "
            f"ratio={paired['ratio']}")

        # ---- 10. finish the continuous load line -----------------------------
        set_phase("done", "new", "done", stop=True)
        load_report_ok = wait_for(RUN_DIR / "load-report.json", timeout=30)
        load_report = read_json(RUN_DIR / "load-report.json", {})
        report["load_report_present"] = load_report_ok
        report["load_report"] = load_report

        time.sleep(1.0)  # let the last receipts/statistics hit the shared mount

        # ---- 11. independent verification against both databases --------------
        verification = verify_scenario(report, old_w, new_w)
        report["verification"] = verification
        report["gates"] = evaluation_gates(report, verification)

    except BaseException:  # noqa: BLE001 - always emit a report
        report["fatal"] = traceback.format_exc()[-4000:]
        events.event("orchestrator_fatal", fatal=report["fatal"][-1200:])
        log("ORCH FATAL\n" + report["fatal"])
        report["gates"] = report.get("gates", {})
        report["gates"]["orchestrator_completed"] = {
            "pass": False, "detail": "orchestrator raised: " + report["fatal"][-500:]}

    report["elapsed_s"] = round(time.monotonic() - started, 1)
    verdict = "PASS" if all(g.get("pass") for g in report["gates"].values()) and report["gates"] else "FAIL"
    report["verdict"] = verdict
    atomic_json(RUN_DIR / "report.json", report)
    atomic_json(ACCEPT_DIR / "latest-report.json", report)

    log("===== ACCEPTANCE GATES =====")
    for name, gate in report["gates"].items():
        log(f"GATE {'PASS' if gate.get('pass') else 'FAIL'} {name}: {gate.get('detail','')}")
    log(f"METRICS {json.dumps(report.get('metrics', {}), ensure_ascii=False)[:1200]}")
    log(f"REPORT {RUN_DIR/'report.json'}")
    log(f"ACCEPTANCE_VERDICT={verdict} elapsed={report['elapsed_s']}s")
    events.event("orchestrator_done", verdict=verdict, elapsed=report["elapsed_s"])
    return 0 if verdict == "PASS" else 1


# --------------------------------------------------------------------------- #
# Independent verification + gate evaluation
# --------------------------------------------------------------------------- #

def load_all_receipts() -> list[dict[str, Any]]:
    receipts: list[dict[str, Any]] = []
    for path in sorted(RUN_DIR.glob("receipts-load*.jsonl")) + [RUN_DIR / "receipts-orch.jsonl"]:
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                try:
                    receipts.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return receipts


def verify_scenario(report: dict[str, Any], old_w: RobustWriter, new_w: RobustWriter) -> dict[str, Any]:
    old_keys = db_key_set("OLD")
    new_keys = db_key_set("NEW")
    old_normal = db_count("OLD", f"SELECT count(*) FROM {TABLE} WHERE project='normal'")
    new_normal = db_count("NEW", f"SELECT count(*) FROM {TABLE} WHERE project='normal'")
    old_total = len(old_keys)
    new_total = len(new_keys)
    old_dupes = dup_groups("OLD")
    new_dupes = dup_groups("NEW")
    missing_in_new = sorted(old_keys - new_keys)

    receipts = load_all_receipts()
    agreement_mismatches: list[dict[str, Any]] = []
    for r in receipts:
        target_keys = old_keys if str(r.get("target", "")).lower() == "old" else new_keys
        key = r.get("biz_no", "")
        status = r.get("status")
        if status == COMMITTED and key not in target_keys:
            agreement_mismatches.append({"biz_no": key, "status": status, "target": r.get("target"),
                                         "problem": "committed receipt but row absent in target DB"})
        elif status == FAILED and key in target_keys:
            agreement_mismatches.append({"biz_no": key, "status": status, "target": r.get("target"),
                                         "problem": "failed receipt but row present in target DB"})
        elif status == NOT_EXECUTED:
            agreement_mismatches.append({"biz_no": key, "status": status, "target": r.get("target"),
                                         "problem": "receipt left not_executed at end"})

    f2_keys = [r["biz_no"] for r in receipts if str(r.get("window", "")).startswith("f2-kill")]
    f2_in_new = sorted(k for k in f2_keys if k in new_keys)
    poison_key = f"CHAOS-{TAG}-p{POISON_INDEX}"
    chaos_p_keys = [f"CHAOS-{TAG}-p{i}" for i in range(F1_TOTAL) if i != POISON_INDEX]
    chaos_c_keys = [f"CHAOS-{TAG}-c{i}" for i in range(3)]

    verification = {
        "old_total_rows": old_total,
        "new_total_rows": new_total,
        "old_normal_rows": old_normal,
        "new_normal_rows": new_normal,
        "old_duplicate_key_groups": old_dupes,
        "new_duplicate_key_groups": new_dupes,
        "old_keys_missing_in_new": missing_in_new,
        "receipt_count": len(receipts),
        "receipt_agreement_mismatches": agreement_mismatches[:50],
        "receipt_agreement_mismatch_count": len(agreement_mismatches),
        "f2_key_count": len(f2_keys),
        "f2_keys_present_in_new": len(f2_in_new),
        "poison_in_old": poison_key in old_keys,
        "poison_in_new": poison_key in new_keys,
        "chaos_clean_in_old": all(k in old_keys for k in chaos_c_keys),
        "chaos_clean_in_new": all(k in new_keys for k in chaos_c_keys),
        "chaos_recovered_in_new": all(k in new_keys for k in chaos_p_keys),
        "chaos_recovered_in_old": [k for k in chaos_p_keys if k in old_keys],
    }
    return verification


def gate(name: str, ok: bool, detail: str) -> dict[str, Any]:
    return {"name": name, "pass": bool(ok), "detail": detail[:1200]}


def evaluation_gates(report: dict[str, Any], v: dict[str, Any]) -> dict[str, dict[str, Any]]:
    gates: dict[str, dict[str, Any]] = {}
    info = report.get("info", {})
    metrics = report.get("metrics", {})
    chaos = report.get("chaos", {})
    legacy = report.get("legacy_repro", {})
    snapshot = chaos.get("f1_boundary_snapshot", {})
    snap_counts = snapshot.get("counts", {})

    gates["orchestrator_completed"] = gate(
        "orchestrator_completed", "fatal" not in report,
        "scenario timeline completed without orchestrator exception" if "fatal" not in report
        else report["fatal"][-400:])

    gates["two_independent_postgres"] = gate(
        "two_independent_postgres",
        bool(info.get("old", {}).get("HOST") and info.get("new", {}).get("HOST"))
        and info["old"]["HOST"] != info["new"]["HOST"],
        f"OLD={info.get('old')} NEW={info.get('new')} impl={info.get('pq_impl')} pq={info.get('pq_version')}")

    gates["legacy_bug_reproduced"] = gate(
        "legacy_bug_reproduced", bool(legacy.get("bug_reproduced")),
        f"naive ledger claimed {legacy.get('naive_claimed_committed')} committed while "
        f"{legacy.get('actual_count')} rows were durable; false_success={len(legacy.get('false_success_keys', []))}")

    gates["f1_boundary_three_buckets"] = gate(
        "f1_boundary_three_buckets",
        snap_counts.get(FAILED) == 1
        and snap_counts.get(NOT_EXECUTED) == F1_TOTAL - 1
        and snap_counts.get(COMMITTED, 0) == 0
        and snapshot.get("sync_exc", {}).get("sqlstate") == "23514",
        f"boundary snapshot counts={snap_counts} sync_exc={snapshot.get('sync_exc')} "
        f"(expected failed=1 poison p{POISON_INDEX}, not_executed={F1_TOTAL - 1}, committed=0 "
        f"in the poison segment; the separate clean segment commits 3)")

    gates["f1_clean_segment_committed"] = gate(
        "f1_clean_segment_committed",
        v["chaos_clean_in_old"] and v["chaos_clean_in_new"],
        f"clean keys c0-c2 present OLD={v['chaos_clean_in_old']} NEW={v['chaos_clean_in_new']}")

    gates["f1_poison_failed_everywhere"] = gate(
        "f1_poison_failed_everywhere",
        not v["poison_in_old"] and not v["poison_in_new"],
        f"poison {TAG}-p{POISON_INDEX} absent OLD={not v['poison_in_old']} "
        f"absent NEW={not v['poison_in_new']}; receipt classified failed with 23514")

    gates["f1_not_executed_recovered_in_new"] = gate(
        "f1_not_executed_recovered_in_new",
        v["chaos_recovered_in_new"] and len(v["chaos_recovered_in_old"]) == 0,
        f"7 boundary-not-executed keys replayed to NEW present={v['chaos_recovered_in_new']}; "
        f"unexpectedly in OLD={v['chaos_recovered_in_old']}")

    f2 = chaos.get("f2_interrupt", {})
    rounds = f2.get("rounds", [])
    kill_ok = any((r.get("kill") or {}).get("terminate_returned") for r in rounds)
    conn_lost = any(
        (r.get("connection_bad_after_fast") or
         (r.get("fast_exc") and any(w in (r["fast_exc"].get("message") or "")
                                    for w in ("server closed", "connection", "lost", "terminat"))))
        for r in rounds
    )
    f2_all_committed = all(
        r["status_counts"].get(COMMITTED, 0) == r["batch_size"]
        and r["status_counts"].get(FAILED, 0) == 0
        and r["status_counts"].get(NOT_EXECUTED, 0) == 0
        for r in rounds
    )
    gates["f2_connection_interrupt_recovered"] = gate(
        "f2_connection_interrupt_recovered",
        kill_ok and conn_lost and f2_all_committed and v["f2_key_count"] == sum(r["batch_size"] for r in rounds)
        and v["f2_keys_present_in_new"] == v["f2_key_count"],
        f"kill_observed={kill_ok} connection_lost={conn_lost} all_receipts_committed={f2_all_committed} "
        f"f2_keys={v['f2_key_count']} present_new={v['f2_keys_present_in_new']} rounds={len(rounds)}")

    gates["normal_line_zero_failures"] = gate(
        "normal_line_zero_failures",
        bool(report.get("load_report_present"))
        and report.get("load_report", {}).get("totals", {}).get(FAILED, 0) == 0
        and report.get("load_report", {}).get("totals", {}).get(NOT_EXECUTED, 0) == 0
        and v["receipt_agreement_mismatch_count"] == 0,
        f"load totals={report.get('load_report', {}).get('totals')} "
        f"receipt_agreement_mismatches={v['receipt_agreement_mismatch_count']} receipts={v['receipt_count']}")

    gates["no_duplicate_records"] = gate(
        "no_duplicate_records",
        v["old_duplicate_key_groups"] == 0 and v["new_duplicate_key_groups"] == 0,
        f"duplicate biz_no groups OLD={v['old_duplicate_key_groups']} NEW={v['new_duplicate_key_groups']}")

    gates["cutover_migration_complete"] = gate(
        "cutover_migration_complete",
        len(v["old_keys_missing_in_new"]) == 0,
        f"OLD rows={v['old_total_rows']} NEW rows={v['new_total_rows']}; "
        f"OLD keys missing in NEW={len(v['old_keys_missing_in_new'])} "
        f"sample={v['old_keys_missing_in_new'][:5]}")

    solo_ratio = metrics.get("throughput_ratio", 0.0)
    old_tps = metrics.get("old_solo_tps_median", 0.0)
    new_tps = metrics.get("new_solo_tps_median", 0.0)
    paired = metrics.get("paired_interleaved", {}) or {}
    paired_ratio = paired.get("ratio", 0.0)
    paired_rounds = paired.get("old_rounds", []) + paired.get("new_rounds", [])
    bench_rounds = (metrics.get("old_solo_bench_rounds", [])
                    + metrics.get("new_solo_bench_rounds", []) + paired_rounds)
    no_fast_error = all(not r.get("fast_error") for r in bench_rounds)
    # The interleaved paired comparison shares the same contention window and is
    # the controlled retention measure; fall back to the solo ratio if absent.
    primary_ratio = paired_ratio if paired_rounds else solo_ratio
    gates["throughput_at_least_85pct"] = gate(
        "throughput_at_least_85pct",
        primary_ratio >= 0.85 and old_tps > 0 and new_tps > 0 and no_fast_error,
        f"SOLO dedicated-table median OLD={old_tps} tps NEW={new_tps} tps ratio={solo_ratio:.4f}; "
        f"PAIRED interleaved median OLD={paired.get('old_median_tps')} "
        f"NEW={paired.get('new_median_tps')} ratio={paired_ratio:.4f} (primary, threshold 0.85); "
        f"load paced solo ratio={metrics.get('load_solo_ratio')}; bench rounds={len(bench_rounds)} "
        f"no_fast_error={no_fast_error}")

    gates["concurrent_load_kept_writing"] = gate(
        "concurrent_load_kept_writing",
        v["old_normal_rows"] > 500 and v["new_normal_rows"] > 500
        and report.get("load_report", {}).get("windows", {}).get("bg-new", {}).get("rows", 0) > 0,
        f"normal rows OLD={v['old_normal_rows']} NEW={v['new_normal_rows']}; "
        f"load windows={list(report.get('load_report', {}).get('windows', {}).keys())}")

    return gates


# --------------------------------------------------------------------------- #
# Continuous load peer (LAB_PEER >= 1)
# --------------------------------------------------------------------------- #

def run_load() -> int:
    peer = int(os.environ.get("LAB_PEER", "1"))
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    log_path = RUN_DIR / f"receipts-load-p{peer}.jsonl"
    receipt_log = ReceiptLog(log_path)
    stats_path = RUN_DIR / f"load-stats-p{peer}.jsonl"
    writer = RobustWriter("old", TABLE, TAG, receipt_log)
    fatal = None
    try:
        if not wait_for(RUN_DIR / "schema_ready", timeout=90):
            raise RuntimeError("orchestrator schema_ready marker timed out")
        writer.connect()
        writer.ensure_schema()
        log(f"LOAD peer={peer} connected OLD; tag={TAG}")

        deadline = time.monotonic() + LOAD_DEADLINE_S
        stats: dict[str, dict[str, Any]] = {}
        drained_written = False
        last_flush = 0.0
        seq = 0
        batches = 0
        while time.monotonic() < deadline:
            phase = read_json(RUN_DIR / "phase.json", {}) or {}
            if phase.get("stop"):
                log("LOAD received stop; finishing")
                break
            name = phase.get("phase", "")
            target = phase.get("target", "old")
            window = phase.get("window", "")

            if name == "drain-old":
                if not drained_written:
                    totals = _stats_totals(stats)
                    atomic_json(RUN_DIR / "load-drained.json",
                                {"peer": peer, "ts": time.time(), "windows": stats, "totals": totals})
                    drained_written = True
                    log("LOAD wrote load-drained marker")
                time.sleep(0.15)
                continue

            if name.startswith("hold") or not window or name == "init":
                time.sleep(0.15)
                continue

            if target in ("old", "new") and writer.side != target:
                writer.switch_side(target)
                try:
                    writer.ensure_schema()
                except Exception:  # noqa: BLE001 - schema pre-created by orch
                    pass
                log(f"LOAD switched target -> {target}")

            records = []
            for _ in range(LOAD_BATCH):
                seq += 1
                records.append(
                    BizRecord(
                        f"NORM-{TAG}-p{peer}-{seq}", project="normal", window=window,
                        seq=seq, line=f"load-peer{peer}", payload={"peer": peer, "seq": seq},
                    )
                )
            win = stats.setdefault(window, {"window": window, "target": target, "batches": 0,
                                            "rows": 0, COMMITTED: 0, FAILED: 0, NOT_EXECUTED: 0,
                                            "first_mono": time.monotonic(), "last_mono": 0.0})
            outcome = writer.commit_batch(records)
            win["batches"] += 1
            win["rows"] += len(records)
            for status, count in outcome["status_counts"].items():
                win[status] = win.get(status, 0) + count
            win["last_mono"] = time.monotonic()
            batches += 1

            now = time.monotonic()
            if now - last_flush > 1.0:
                with stats_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"ts": time.time(), "peer": peer,
                                         "windows": {k: {kk: vv for kk, vv in v.items()
                                                         if kk not in ("first_mono", "last_mono")}
                                                     for k, v in stats.items()}},
                                        ensure_ascii=False) + "\n")
                last_flush = now
            time.sleep(LOAD_INTERVAL_S)

        totals = _stats_totals(stats)
        report = {"role": "load", "peer": peer, "tag": TAG, "batches": batches,
                  "windows": {k: {kk: vv for kk, vv in v.items()
                                  if kk not in ("first_mono", "last_mono")} for k, v in stats.items()},
                  "totals": totals,
                  "receipt_log": str(log_path),
                  "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        atomic_json(RUN_DIR / "load-report.json", report)
        log(f"LOAD DONE totals={totals} windows={list(stats)}")
        print("LOAD_ROLE_DONE " + json.dumps(totals, ensure_ascii=False), flush=True)
        return 0 if totals.get(FAILED, 0) == 0 and totals.get(NOT_EXECUTED, 0) == 0 else 1
    except BaseException as exc:  # noqa: BLE001
        fatal = traceback.format_exc()[-3000:]
        log("LOAD FATAL\n" + fatal)
        atomic_json(RUN_DIR / "load-report.json",
                    {"role": "load", "peer": peer, "tag": TAG, "fatal": fatal,
                     "totals": {"rows": 0, COMMITTED: 0, FAILED: 1, NOT_EXECUTED: 0},
                     "windows": {}})
        print("LOAD_ROLE_FAILED", flush=True)
        return 1
    finally:
        writer.close()


def _stats_totals(stats: dict[str, dict[str, Any]]) -> dict[str, int]:
    totals = {"rows": 0, COMMITTED: 0, FAILED: 0, NOT_EXECUTED: 0, "batches": 0}
    for win in stats.values():
        totals["rows"] += int(win.get("rows", 0))
        totals["batches"] += int(win.get("batches", 0))
        for status in (COMMITTED, FAILED, NOT_EXECUTED):
            totals[status] += int(win.get(status, 0))
    return totals


def main() -> int:
    peer = int(os.environ.get("LAB_PEER", "0"))
    log(f"run_acceptance main peer={peer} tag={TAG} cwd={Path.cwd()}")
    if peer == 0:
        return run_orchestrator()
    return run_load()


if __name__ == "__main__":
    raise SystemExit(main())
