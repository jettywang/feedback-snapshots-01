"""Focused probe: exact psycopg pipeline outcome mapping on real PostgreSQL 17.

Runs inside the feedback Linux lab (see .feedback/lab.py) with LAB_OLD_* and
LAB_NEW_* pointing at two independent Postgres containers. Not part of the
acceptance verdict; used to pin down wire semantics before building the writer.
"""
from __future__ import annotations

import json
import os
import threading
import time
import traceback

import psycopg
from psycopg import pq

TAG = os.environ.get("LAB_EXPERIMENT", "localprobe")
RUN_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "runs")
os.makedirs(RUN_DIR, exist_ok=True)
REPORT: dict = {"tag": TAG, "checks": []}


def log(msg: str) -> None:
    print(f"[probe {time.monotonic() % 1000:8.2f}] {msg}", flush=True)


def endpoint(side: str) -> dict:
    return dict(
        host=os.environ[f"LAB_{side}_HOST"],
        port=int(os.environ[f"LAB_{side}_PORT"]),
        user=os.environ["LAB_USER"],
        password=os.environ["LAB_PASSWORD"],
        dbname=os.environ["LAB_DB"],
        connect_timeout=8,
    )


def connect(side: str, *, autocommit: bool = True) -> psycopg.Connection:
    return psycopg.connect(**endpoint(side), autocommit=autocommit)


def record(name: str, payload: dict) -> None:
    REPORT["checks"].append({"name": name, **payload})
    log(f"CHECK {name}: {json.dumps(payload, ensure_ascii=False)[:1200]}")


def sqlstate_of(exc: BaseException) -> str | None:
    return getattr(exc, "sqlstate", None)


def table_name(prefix: str) -> str:
    return "probe_" + prefix + "_" + TAG[-18:].replace("-", "_")


def probe_mid_batch_constraint() -> None:
    log("== probe 1: mid-batch CHECK failure, whole batch queued before sync ==")
    conn = connect("OLD")
    tbl = table_name("mid")
    conn.execute(f"DROP TABLE IF EXISTS {tbl}")
    conn.execute(
        f"CREATE TABLE {tbl} ("
        "biz_no text PRIMARY KEY, idx int NOT NULL, "
        "note text CHECK (note <> 'POISON'))"
    )
    keys = [f"{TAG}-m{i}" for i in range(8)]
    cursors: list[psycopg.Cursor] = []
    pipe = conn.pipeline()
    pipe.__enter__()
    sync_exc: BaseException | None = None
    try:
        for i, key in enumerate(keys):
            cur = conn.cursor()
            note = "POISON" if i == 3 else "ok"
            cur.execute(
                f"INSERT INTO {tbl} (biz_no, idx, note) VALUES (%s, %s, %s)",
                (key, i, note),
            )
            cursors.append(cur)
        try:
            pipe.sync()
        except BaseException as exc:  # noqa: BLE001 - probe observes everything
            sync_exc = exc
            log(f"sync raised {type(exc).__name__} sqlstate={sqlstate_of(exc)}: {str(exc)[:200]}")
    finally:
        try:
            pipe.__exit__(
                type(sync_exc) if sync_exc is not None else None,
                sync_exc,
                sync_exc.__traceback__ if sync_exc is not None else None,
            )
        except BaseException as exc:  # noqa: BLE001
            log(f"pipe exit raised {type(exc).__name__}: {str(exc)[:200]}")

    per_item = []
    for i, cur in enumerate(cursors):
        res = cur.pgresult
        if res is None:
            status = "NO_RESULT_ATTACHED"
            state = None
        else:
            status = pq.ExecStatus(res.status).name
            try:
                state = res.error_field(pq.DiagnosticField.SQLSTATE)
                if isinstance(state, bytes):
                    state = state.decode()
            except Exception:  # noqa: BLE001
                state = None
        per_item.append({"i": i, "key": keys[i], "cursor_status": status, "sqlstate": state})
        log(f"  item {i} {keys[i]} -> {status} sqlstate={state} rowcount={cur.rowcount}")

    rows = conn.execute(f"SELECT biz_no, idx FROM {tbl} ORDER BY idx").fetchall()
    landed = [r[0] for r in rows]
    log(f"landed rows: {landed}")
    record(
        "mid_batch_constraint",
        {
            "sync_exc_type": type(sync_exc).__name__ if sync_exc else None,
            "sync_exc_sqlstate": sqlstate_of(sync_exc) if sync_exc else None,
            "sync_exc_msg": str(sync_exc)[:300] if sync_exc else None,
            "per_item": per_item,
            "landed_keys": landed,
            "committed_before_failure": keys[:3],
            "poison_key": keys[3],
            "later_keys": keys[4:],
        },
    )
    conn.close()


def probe_abort_recovery_pattern() -> None:
    log("== probe 2: error then next statement sees PipelineAborted; sync restores ==")
    conn = connect("OLD")
    observations: dict = {}
    with conn.pipeline() as pipe:
        c1 = conn.execute("select 1 as x")
        try:
            conn.execute("select * from no_such_probe_table_xyz").fetchone()
        except BaseException as exc:  # noqa: BLE001
            observations["error_stmt"] = f"{type(exc).__name__}:{sqlstate_of(exc)}"
            log(f"error statement raised {observations['error_stmt']}")
        try:
            conn.execute("select 'aborted' as x").fetchone()
        except BaseException as exc:  # noqa: BLE001
            observations["next_stmt"] = f"{type(exc).__name__}:{sqlstate_of(exc)}"
            log(f"next statement raised {observations['next_stmt']}")
        try:
            pipe.sync()
            observations["sync"] = "ok"
        except BaseException as exc:  # noqa: BLE001
            observations["sync"] = f"{type(exc).__name__}:{sqlstate_of(exc)}"
            log(f"sync raised {observations['sync']}")
        c2 = conn.execute("select 2 as x")
        try:
            observations["after_sync_value"] = c2.fetchone()[0]
        except BaseException as exc:  # noqa: BLE001
            observations["after_sync"] = f"{type(exc).__name__}:{sqlstate_of(exc)}"
        observations["c1_value"] = c1.fetchone()[0]
    record("abort_recovery", observations)
    conn.close()


def probe_connection_kill() -> None:
    log("== probe 3: terminate writer backend mid-pipeline, reconcile by key ==")
    writer = connect("NEW")
    ctrl = connect("NEW")
    tbl = table_name("kill")
    writer.execute(f"DROP TABLE IF EXISTS {tbl}")
    writer.execute(f"CREATE TABLE {tbl} (biz_no text PRIMARY KEY, idx int NOT NULL)")
    n = 120
    keys = [f"{TAG}-k{i}" for i in range(n)]
    writer_pid = writer.info.backend_pid
    log(f"writer backend pid={writer_pid}")
    outcome: dict = {"writer_pid": writer_pid}

    def worker() -> None:
        try:
            with writer.pipeline() as pipe:
                for i in range(n):
                    cur = writer.cursor()
                    cur.execute(
                        f"INSERT INTO {tbl} (biz_no, idx) VALUES (%s, %s)",
                        (keys[i], i),
                    )
                time.sleep(0.10)
                pipe.sync()
            outcome["writer_exc"] = None
        except BaseException as exc:  # noqa: BLE001
            outcome["writer_exc"] = f"{type(exc).__module__}.{type(exc).__name__}: {str(exc)[:220]}"
            outcome["writer_sqlstate"] = sqlstate_of(exc)
            log(f"writer thread caught {outcome['writer_exc']}")

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    time.sleep(0.05)
    try:
        killed = ctrl.execute("SELECT pg_terminate_backend(%s)", (writer_pid,)).fetchone()[0]
        outcome["terminate_returned"] = bool(killed)
        log(f"pg_terminate_backend -> {killed}")
    except BaseException as exc:  # noqa: BLE001
        outcome["terminate_exc"] = f"{type(exc).__name__}: {exc}"
    thread.join(timeout=30)
    outcome["thread_alive"] = thread.is_alive()
    time.sleep(0.5)

    recon = connect("NEW")
    existing = {
        r[0]
        for r in recon.execute(
            f"SELECT biz_no FROM {tbl} WHERE biz_no = ANY(%s)", (keys,)
        ).fetchall()
    }
    outcome["landed_count"] = len(existing)
    outcome["missing_count"] = n - len(existing)
    outcome["missing_sample"] = [k for k in keys if k not in existing][:10]

    missing = [k for k in keys if k not in existing]
    if missing:
        with recon.pipeline() as pipe:
            for i, key in enumerate(keys):
                if key in existing:
                    continue
                recon.execute(
                    f"INSERT INTO {tbl} (biz_no, idx) VALUES (%s, %s) "
                    "ON CONFLICT (biz_no) DO NOTHING",
                    (key, i),
                )
            pipe.sync()
    after_count = recon.execute(f"SELECT count(*) FROM {tbl}").fetchone()[0]
    dupes = recon.execute(
        f"SELECT count(*) FROM (SELECT biz_no FROM {tbl} GROUP BY biz_no HAVING count(*)>1) d"
    ).fetchone()[0]
    outcome["after_replay_count"] = after_count
    outcome["duplicate_key_groups"] = dupes
    record("connection_kill_reconcile", outcome)
    try:
        recon.close()
    except Exception:  # noqa: BLE001
        pass
    try:
        ctrl.close()
    except Exception:  # noqa: BLE001
        pass
    try:
        writer.close()
    except Exception:  # noqa: BLE001
        pass


def main() -> int:
    log(
        f"psycopg={psycopg.__version__} impl={pq.__impl__} pq_version={pq.version()} "
        f"file={psycopg.__file__}"
    )
    log(
        f"OLD={os.environ['LAB_OLD_HOST']}:{os.environ['LAB_OLD_PORT']} "
        f"NEW={os.environ['LAB_NEW_HOST']}:{os.environ['LAB_NEW_PORT']} "
        f"peer={os.environ.get('LAB_PEER')} experiment={TAG}"
    )
    REPORT["psycopg_version"] = psycopg.__version__
    REPORT["impl"] = pq.__impl__
    REPORT["pq_version"] = pq.version()
    REPORT["psycopg_file"] = psycopg.__file__
    try:
        probe_mid_batch_constraint()
        probe_abort_recovery_pattern()
        probe_connection_kill()
    except BaseException:  # noqa: BLE001
        REPORT["fatal"] = traceback.format_exc()[-3000:]
        log("FATAL\n" + REPORT["fatal"])
    out_path = os.path.join(RUN_DIR, "probe-semantics.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(REPORT, fh, ensure_ascii=False, indent=2)
    log(f"wrote {out_path}")
    print("PROBE_SEMANTICS_DONE", flush=True)
    return 0 if "fatal" not in REPORT else 1


if __name__ == "__main__":
    raise SystemExit(main())
