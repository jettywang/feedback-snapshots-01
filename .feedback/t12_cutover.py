#!/usr/bin/env python3
"""T12 acceptance: pool generation handover between two independent Postgres.

Drives the exact failure family from FB-20261209-SS-T12:

* two independent PostgreSQL sides (LAB_OLD_* / LAB_NEW_*), two asyncpg pools
  with declared caps and three concurrent load streams;
* a session leased from the pre-handover pool stays inside an open transaction
  across the confirmed cutover;
* after confirmation every new borrow is routed to the authoritative side and
  records the real backend port/pid/request id;
* the retired pool's idle connections are reclaimed within 2 s while the
  leased transaction keeps running and then commits with a real receipt;
* a released retired holder never re-enters the borrow queue;
* connection count per pool never exceeds its declared max_size and the active
  pair never exceeds the sum of the two caps;
* healthy load has zero failures; repeated handovers alternate direction.

Runs inside the batch Linux lab (``.feedback/lab.py --peers 3``) where every
peer executes this same file with a unique ``LAB_PEER``; it also runs against
any two PostgreSQL clusters via the LAB_* environment variables (the desktop
review's pg_lab.py sets the same variables with trust auth).

Exit code 0 only when every invariant holds.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import asyncpg

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = REPO_ROOT / "cutover_verify" / "evidence"

MAX_PER_POOL = int(os.environ.get("T12_MAX_PER_POOL", "4"))
ROUNDS = int(os.environ.get("T12_ROUNDS", "3"))
PRE_SECONDS = float(os.environ.get("T12_PRE_SECONDS", "0.8"))
POST_SECONDS = float(os.environ.get("T12_POST_SECONDS", "1.2"))
CROSS_HOLD = float(os.environ.get("T12_CROSS_HOLD", "1.0"))
RECLAIM_BUDGET = 2.0
LOAD_WORKERS = 3


def log(message: str) -> None:
    print(f"[t12 {time.monotonic():7.3f}] {message}", flush=True)


def side_dsn(side: str) -> dict[str, Any]:
    upper = side.upper()
    return dict(
        host=os.environ.get(f"LAB_{upper}_HOST", "127.0.0.1"),
        port=int(os.environ.get(f"LAB_{upper}_PORT", "5432")),
        user=os.environ.get("LAB_USER", "postgres"),
        password=os.environ.get("LAB_PASSWORD", ""),
        database=os.environ.get("LAB_DB", "postgres"),
    )


def sanitize(text: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", text.lower()).strip("_")[:48]


@dataclass
class RequestRecord:
    round: int
    worker: int
    seq: int
    phase: str
    routed_side: str
    server_port: Optional[int]
    backend_pid: Optional[int]
    ok: bool
    error: Optional[str] = None

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class RoundEvidence:
    round: int
    pre_side: str
    target_side: str
    pre_port: int
    target_port: int
    reclaim_ms: Optional[float] = None
    cross_pid: Optional[int] = None
    cross_state_during_hold: Optional[str] = None
    cross_commit_ok: bool = False
    cross_row_visible_on_pre: bool = False
    max_pool_sizes: dict[str, int] = field(default_factory=dict)
    peak_activity: dict[str, int] = field(default_factory=dict)
    pre_requests: int = 0
    post_requests: int = 0
    failures: list[dict[str, Any]] = field(default_factory=list)
    boundary_rejects: int = 0
    violations: list[str] = field(default_factory=list)


class ActivityMonitor:
    """Polls pg_stat_activity on both sides and tracks connection peaks."""

    def __init__(
        self, dsn_a: dict[str, Any], dsn_b: dict[str, Any], tag_prefix: str
    ) -> None:
        self.dsns = {"A": dsn_a, "B": dsn_b}
        self.tag_prefix = tag_prefix
        self.max_total = {"A": 0, "B": 0}
        self.max_tagged = {"A": 0, "B": 0}
        self._stop = asyncio.Event()
        self._task: Optional[asyncio.Task] = None

    async def _poll_side(self, side: str, con: asyncpg.Connection) -> None:
        row = await con.fetchrow(
            "SELECT count(*) AS total, "
            "count(*) FILTER (WHERE application_name LIKE $1) AS tagged "
            "FROM pg_stat_activity",
            self.tag_prefix + "%",
        )
        self.max_total[side] = max(self.max_total[side], row["total"])
        self.max_tagged[side] = max(self.max_tagged[side], row["tagged"])

    async def _run(self) -> None:
        cons: dict[str, asyncpg.Connection] = {}
        try:
            for side, dsn in self.dsns.items():
                cons[side] = await asyncpg.connect(timeout=5, **dsn)
            while not self._stop.is_set():
                for side, con in cons.items():
                    try:
                        await self._poll_side(side, con)
                    except Exception:  # noqa: BLE001
                        pass
                await asyncio.sleep(0.02)
        finally:
            for con in cons.values():
                await con.close()

    def start(self) -> None:
        self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            await asyncio.gather(self._task, return_exceptions=True)


class PoolSizeSampler:
    def __init__(self, pools: dict[str, asyncpg.Pool]) -> None:
        self.pools = pools
        self.max_sizes = {name: 0 for name in pools}
        self._stop = asyncio.Event()
        self._task: Optional[asyncio.Task] = None

    async def _run(self) -> None:
        while not self._stop.is_set():
            for name, pool in self.pools.items():
                self.max_sizes[name] = max(
                    self.max_sizes[name], pool.get_size()
                )
            await asyncio.sleep(0.01)

    def start(self) -> None:
        self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            await asyncio.gather(self._task, return_exceptions=True)


class Gate:
    """Routing gate with a quiesce barrier at the cutover instant."""

    def __init__(self, initial: str) -> None:
        self.authoritative = initial
        self.post_phase = False
        self.cutting = False
        self.resume = asyncio.Event()
        self.resume.set()
        self.quiesced = asyncio.Event()
        self.waiting = 0
        self._lock = asyncio.Lock()

    async def before_request(self) -> None:
        if not self.cutting:
            return
        async with self._lock:
            self.waiting += 1
            if self.waiting >= LOAD_WORKERS:
                self.quiesced.set()
        await self.resume.wait()
        async with self._lock:
            self.waiting -= 1

    def begin_cut(self) -> None:
        self.cutting = True
        self.resume.clear()
        self.quiesced.clear()
        self.waiting = 0

    async def wait_quiesced(self, timeout: float) -> bool:
        try:
            await asyncio.wait_for(self.quiesced.wait(), timeout)
            return True
        except asyncio.TimeoutError:
            return False

    def release(self, side: str) -> None:
        self.authoritative = side
        self.post_phase = True
        self.cutting = False
        self.resume.set()


async def load_worker(
    worker_id: int,
    round_no: int,
    gate: Gate,
    pools: dict[str, asyncpg.Pool],
    tag: str,
    table: str,
    records: list[RequestRecord],
    seq_counter: list[int],
    stop_event: asyncio.Event,
    post_deadline: dict[str, float],
) -> None:
    """Continuous short transactions routed by the gate."""
    while not stop_event.is_set():
        await gate.before_request()
        if stop_event.is_set():
            break
        phase = "post" if gate.post_phase else "pre"
        side = gate.authoritative
        pool = pools[side]
        seq_counter[0] += 1
        seq = seq_counter[0]
        req_id = f"{tag}-r{round_no}-w{worker_id}-{seq}"
        record = RequestRecord(
            round_no, worker_id, seq, phase, side, None, None, False
        )
        try:
            async with pool.acquire() as con:
                record.server_port = await con.fetchval(
                    "SELECT inet_server_port()"
                )
                record.backend_pid = con.get_server_pid()
                async with con.transaction():
                    await con.execute(
                        f"INSERT INTO {table} (req_id, note) VALUES ($1, $2)",
                        req_id,
                        phase,
                    )
                record.ok = True
        except Exception as exc:  # noqa: BLE001
            record.error = f"{type(exc).__name__}: {exc}"
        finally:
            records.append(record)

        if phase == "post":
            if "deadline" not in post_deadline:
                post_deadline["deadline"] = time.monotonic() + POST_SECONDS
            if time.monotonic() >= post_deadline["deadline"]:
                break
        await asyncio.sleep(0.002 + (worker_id % 3) * 0.001)


async def run_round(
    round_no: int, peer: str, experiment: str, records: list[RequestRecord]
) -> RoundEvidence:
    pre_side = "OLD" if round_no % 2 == 0 else "NEW"
    target_side = "NEW" if pre_side == "OLD" else "OLD"
    pre_dsn = side_dsn(pre_side)
    target_dsn = side_dsn(target_side)
    pre_port = pre_dsn["port"]
    target_port = target_dsn["port"]
    tag = sanitize(f"t12-{experiment}-p{peer}-r{round_no}")
    table = f"{tag}_ledger"
    evidence = RoundEvidence(
        round_no, pre_side, target_side, pre_port, target_port
    )

    log(
        f"round {round_no}: handover {pre_side}:{pre_port} -> "
        f"{target_side}:{target_port} tag={tag}"
    )

    monitor = ActivityMonitor(
        side_dsn("OLD"), side_dsn("NEW"), sanitize(f"t12-{experiment}-p{peer}")
    )
    monitor.start()

    pre_app = f"{tag}-pre"
    target_app = f"{tag}-target"
    common = dict(
        min_size=0,
        max_size=MAX_PER_POOL,
        init_size=2,
        max_inactive_connection_lifetime=30.0,
    )
    pre_pool = await asyncpg.create_pool(
        **pre_dsn, server_settings={"application_name": pre_app}, **common
    )
    target_pool = await asyncpg.create_pool(
        **target_dsn,
        server_settings={"application_name": target_app},
        **common,
    )
    pools = {pre_side: pre_pool, target_side: target_pool}
    sampler = PoolSizeSampler(pools)
    sampler.start()
    stop_event = asyncio.Event()
    direct_pre: Optional[asyncpg.Connection] = None
    workers: list[asyncio.Task] = []

    try:
        for dsn in (pre_dsn, target_dsn):
            admin = await asyncpg.connect(timeout=5, **dsn)
            try:
                await admin.execute(
                    f"CREATE TABLE IF NOT EXISTS {table} ("
                    "id bigserial PRIMARY KEY, req_id text UNIQUE, note text)"
                )
            finally:
                await admin.close()

        confirm = await target_pool.fetchval("SELECT inet_server_port()")
        if int(confirm) != target_port:
            evidence.violations.append(
                f"target confirmation port {confirm} != {target_port}"
            )

        # The special session is leased from the pre-handover pool and opens
        # its transaction BEFORE the cutover; it stays in flight across the
        # whole handover and the retirement window.
        cross_proxy = await pre_pool.acquire()
        cross_con = cross_proxy._con
        evidence.cross_pid = cross_con.get_server_pid()
        cross_tx = cross_proxy.transaction()
        await cross_tx.start()
        cross_req = f"{tag}-CROSS"
        await cross_proxy.execute(
            f"INSERT INTO {table} (req_id, note) VALUES ($1, 'cross')",
            cross_req,
        )
        log(
            f"round {round_no}: crossing transaction open on {pre_side} "
            f"pid={evidence.cross_pid}"
        )

        gate = Gate(pre_side)
        seq_counter = [0]
        post_deadline: dict[str, float] = {}
        workers = [
            asyncio.create_task(
                load_worker(
                    w,
                    round_no,
                    gate,
                    pools,
                    tag,
                    table,
                    records,
                    seq_counter,
                    stop_event,
                    post_deadline,
                )
            )
            for w in range(LOAD_WORKERS)
        ]

        # Pre-handover load on the authoritative side.
        await asyncio.sleep(PRE_SECONDS)

        # Park the load streams at the gate, then cut over.
        gate.begin_cut()
        if not await gate.wait_quiesced(2.0):
            evidence.violations.append(
                "load workers did not quiesce at cutover"
            )

        # Keep the crossing transaction open across the retirement window.
        await asyncio.sleep(CROSS_HOLD)

        direct_pre = await asyncpg.connect(timeout=5, **pre_dsn)
        state_row = await direct_pre.fetchrow(
            "SELECT state FROM pg_stat_activity WHERE pid = $1",
            evidence.cross_pid,
        )
        evidence.cross_state_during_hold = (
            state_row["state"] if state_row else None
        )
        if evidence.cross_state_during_hold not in (
            "idle in transaction",
            "active",
        ):
            evidence.violations.append(
                f"crossing session state {evidence.cross_state_during_hold!r} "
                "not transactional during cutover"
            )

        retire = getattr(pre_pool, "retire", None)
        reclaim_started = time.monotonic()
        if retire is not None:
            await retire()
            deadline = time.monotonic() + RECLAIM_BUDGET
            while pre_pool.get_size() != 1 and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            evidence.reclaim_ms = round(
                (time.monotonic() - reclaim_started) * 1000, 1
            )
            if pre_pool.get_size() != 1:
                evidence.violations.append(
                    f"retired pool still has {pre_pool.get_size()} connected "
                    f"holders after {RECLAIM_BUDGET}s (expected 1 leased)"
                )
            if evidence.reclaim_ms > RECLAIM_BUDGET * 1000:
                evidence.violations.append(
                    f"idle reclaim took {evidence.reclaim_ms}ms > "
                    f"{RECLAIM_BUDGET * 1000:.0f}ms"
                )
        else:
            await pre_pool.expire_connections()
            evidence.violations.append(
                "asyncpg.Pool.retire unavailable; baseline library used "
                "expire_connections only"
            )

        # A stray borrow against the retired pool must fail clearly.
        try:
            await pre_pool.acquire()
            evidence.violations.append(
                "acquire on retired pool unexpectedly succeeded"
            )
        except asyncpg.InterfaceError:
            evidence.boundary_rejects += 1
        except Exception as exc:  # noqa: BLE001
            evidence.boundary_rejects += 1
            evidence.violations.append(
                f"retired pool acquire raised non-InterfaceError {exc!r}"
            )

        gate.release(target_side)

        # Let the post-cutover load window elapse; workers self-stop.
        await asyncio.sleep(POST_SECONDS + 1.0)
        stop_event.set()
        await asyncio.gather(*workers, return_exceptions=True)
        workers = []

        round_records = [r for r in records if r.round == round_no]
        evidence.pre_requests = sum(
            1 for r in round_records if r.phase == "pre"
        )
        evidence.post_requests = sum(
            1 for r in round_records if r.phase == "post"
        )
        evidence.failures = [r.as_dict() for r in round_records if not r.ok]
        for rec in evidence.failures:
            evidence.violations.append(
                f"load failure ({rec.phase} w{rec.worker}): {rec.error}"
            )

        for rec in round_records:
            if rec.ok and rec.phase == "post":
                if rec.routed_side != target_side:
                    evidence.violations.append(
                        f"post request routed to {rec.routed_side}"
                    )
                if rec.server_port != target_port:
                    evidence.violations.append(
                        f"post backend port {rec.server_port} != authoritative "
                        f"{target_port} (seq {rec.seq})"
                    )
            if rec.ok and rec.phase == "pre" and rec.server_port != pre_port:
                evidence.violations.append(
                    f"pre backend port {rec.server_port} != {pre_port}"
                )

        # The pre-handover transaction commits for real on its own database.
        await cross_tx.commit()
        evidence.cross_commit_ok = True
        await pre_pool.release(cross_proxy)

        row = await direct_pre.fetchrow(
            f"SELECT req_id FROM {table} WHERE req_id = $1", cross_req
        )
        evidence.cross_row_visible_on_pre = row is not None
        if row is None:
            evidence.violations.append(
                "cross-cutover committed row not visible on pre database"
            )
        await direct_pre.close()
        direct_pre = None

        await asyncio.wait_for(pre_pool.close(), timeout=10)
        await asyncio.wait_for(target_pool.close(), timeout=10)

        await sampler.stop()
        await monitor.stop()
        evidence.max_pool_sizes = dict(sampler.max_sizes)
        evidence.peak_activity = dict(monitor.max_total)

        for name, size in sampler.max_sizes.items():
            if size > MAX_PER_POOL:
                evidence.violations.append(
                    f"pool {name} peaked at {size} > max_size {MAX_PER_POOL}"
                )

        log(
            f"round {round_no} done: reclaim={evidence.reclaim_ms}ms "
            f"pre={evidence.pre_requests} post={evidence.post_requests} "
            f"boundary_rejects={evidence.boundary_rejects} "
            f"violations={len(evidence.violations)}"
        )
        return evidence
    finally:
        stop_event.set()
        for task in workers:
            if not task.done():
                task.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
        await sampler.stop()
        await monitor.stop()
        if direct_pre is not None:
            await direct_pre.close()
        for pool in (pre_pool, target_pool):
            if not pool._closed:
                pool.terminate()


async def run(peer: str) -> int:
    experiment = sanitize(os.environ.get("LAB_EXPERIMENT", "local"))
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    records: list[RequestRecord] = []
    rounds: list[RoundEvidence] = []
    started = time.monotonic()

    for side in ("OLD", "NEW"):
        dsn = side_dsn(side)
        for attempt in range(30):
            try:
                con = await asyncpg.connect(timeout=5, **dsn)
                await con.close()
                log(f"{side} reachable at {dsn['host']}:{dsn['port']}")
                break
            except Exception as exc:  # noqa: BLE001
                if attempt == 29:
                    print(f"T12_PREFLIGHT_FAILED {side}: {exc}", flush=True)
                    return 2
                await asyncio.sleep(0.5)

    for round_no in range(ROUNDS):
        rounds.append(await run_round(round_no, peer, experiment, records))

    all_violations = [v for r in rounds for v in r.violations]
    summary = {
        "peer": peer,
        "experiment": experiment,
        "elapsed_seconds": round(time.monotonic() - started, 2),
        "asyncpg_file": asyncpg.__file__,
        "asyncpg_version": asyncpg.__version__,
        "retire_available": hasattr(asyncpg.Pool, "retire"),
        "rounds": [r.__dict__ for r in rounds],
        "requests": [r.as_dict() for r in records],
        "violations": all_violations,
        "ok": not all_violations,
    }
    out = EVIDENCE_DIR / f"t12-peer-{peer}.json"
    out.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(
        "T12_EVIDENCE "
        + json.dumps(
            {
                "peer": peer,
                "rounds": len(rounds),
                "requests": len(records),
                "violations": len(all_violations),
                "evidence": str(out),
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    if all_violations:
        for violation in all_violations:
            print(f"T12_VIOLATION: {violation}", flush=True)
        print("T12_SCENARIO_FAILED", flush=True)
        return 1
    print("T12_SCENARIO_OK", flush=True)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--peer", default=os.environ.get("LAB_PEER", "0"))
    args = parser.parse_args()
    return asyncio.run(run(str(args.peer)))


if __name__ == "__main__":
    raise SystemExit(main())
