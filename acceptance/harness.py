"""Shared orchestration helpers for the multi-container acceptance window.

All three writer containers mount the same worktree at ``/work`` and share the
two PostgreSQL authorities.  Coordination markers and JSON artifacts are
written under ``acceptance/.state/<LAB_EXPERIMENT>/`` using atomic renames.
The databases themselves are the source of truth; markers only schedule the
drill phases.
"""

from __future__ import annotations

import json
import os
import pathlib
import random
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Optional

from ledger.coordinator import DualBackendCoordinator
from ledger.identity import RunIdentity, Side, new_batch_id
from ledger.models import Flow
from ledger.backend import LedgerBackend

WORKSPACE = pathlib.Path(__file__).resolve().parents[1]
STATE_DIR = WORKSPACE / "acceptance" / ".state" / os.environ.get(
    "LAB_EXPERIMENT", "local-run"
)
FAULTS_DIR = STATE_DIR / "faults"
STATS_DIR = STATE_DIR / "stats"
REPORTS_DIR = STATE_DIR / "reports"

N_FLOWS = 4
ACCOUNTS = [
    "acct-alpha",
    "acct-beta",
    "acct-gamma",
    "acct-delta",
    "acct-epsilon",
    "acct-zeta",
]

WAVE_BATCHES = int(os.environ.get("ACCEPT_BATCHES", "12"))
WORKER_THREADS = int(os.environ.get("ACCEPT_THREADS", "2"))
MARKER_TIMEOUT = float(os.environ.get("ACCEPT_MARKER_TIMEOUT", "200"))


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def ensure_dirs() -> None:
    for directory in (STATE_DIR, FAULTS_DIR, STATS_DIR, REPORTS_DIR):
        directory.mkdir(parents=True, exist_ok=True)


def state_path(name: str) -> pathlib.Path:
    path = STATE_DIR / name
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def write_json(name: str, payload: Any) -> pathlib.Path:
    path = state_path(name)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str),
                   encoding="utf-8")
    os.replace(tmp, path)
    return path


def read_json(name: str, default: Any = None) -> Any:
    path = state_path(name)
    if not path.is_file():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def write_marker(name: str, payload: Optional[dict[str, Any]] = None) -> pathlib.Path:
    return write_json(f"markers/{name}.json", {"at": now_iso(), **(payload or {})})


def marker_exists(name: str) -> bool:
    return state_path(f"markers/{name}.json").is_file()


def wait_marker(name: str, timeout: float = MARKER_TIMEOUT,
                interval: float = 0.25) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    path = state_path(f"markers/{name}.json")
    while time.monotonic() < deadline:
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                time.sleep(interval)
        time.sleep(interval)
    raise TimeoutError(f"timed out waiting for marker {name} at {path}")


def wait_all_markers(names: list[str], timeout: float = MARKER_TIMEOUT) -> None:
    deadline = time.monotonic() + timeout
    pending = set(names)
    while pending and time.monotonic() < deadline:
        for name in list(pending):
            if marker_exists(name):
                pending.discard(name)
        if pending:
            time.sleep(0.3)
    if pending:
        raise TimeoutError(f"timed out waiting for markers: {sorted(pending)}")


def wait_for_file(path: pathlib.Path, timeout: float = 90.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                time.sleep(0.2)
        time.sleep(0.25)
    raise TimeoutError(f"timed out waiting for artifact {path}")


def make_flows(
    batch_id: str,
    seed: int,
    n: int = N_FLOWS,
    *,
    account_prefix: str | None = None,
) -> list[Flow]:
    """Deterministic-but-unique settlement lines for a batch.

    Normal load batches share the hot ``acct-*`` pool to create real row-lock
    contention.  Fault batches pass a unique ``account_prefix`` so their
    deliberately left-prepared transactions never hold account locks that a
    later drill step needs (cross-phase lock isolation).
    """

    flows: list[Flow] = []
    for seq in range(n):
        if account_prefix:
            account = f"{account_prefix}-{seq}"
        else:
            account = ACCOUNTS[(seed + seq) % len(ACCOUNTS)]
        amount = (((seed * 31 + seq * 17) % 21) - 10) * 100
        if amount == 0:
            amount = 100 * (seq + 1)
        flows.append(
            Flow(
                flow_id=f"{batch_id}-f{seq:02d}",
                account=account,
                amount=amount,
                seq=seq,
            )
        )
    return flows


RETRY_SQLSTATES = {
    "40P01",  # deadlock detected
    "40001",  # serialization failure
    "55P03",  # lock not available
    "08006",  # connection failure
    "08001",  # unable to establish connection
    "08004",  # server rejected connection
    "57P01",  # admin shutdown
    "57P02",  # crash shutdown
    "57P03",  # cannot connect now
}
RETRY_MESSAGE_MARKERS = (
    "deadlock detected",
    "could not serialize access",
    "lock not available",
    "connection already closed",
    "server closed the connection",
    "terminating connection",
    "connection refused",
    "cannot connect",
    "the database system is",
)
MAX_BATCH_ATTEMPTS = 6


def is_retryable_failure(exc: BaseException) -> bool:
    """Classify transient concurrency/connection failures worth a batch retry."""

    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        sqlstate = getattr(current, "sqlstate", None)
        if sqlstate in RETRY_SQLSTATES:
            return True
        message = str(current).lower()
        if any(marker in message for marker in RETRY_MESSAGE_MARKERS):
            return True
        current = getattr(current, "orig", None) or getattr(current, "__cause__", None) \
            or getattr(current, "__context__", None)
    return False


def build_backends() -> tuple[LedgerBackend, LedgerBackend]:
    old = LedgerBackend.from_env(Side.OLD)
    new = LedgerBackend.from_env(Side.NEW)
    return old, new


def run_worker(
    peer: int,
    wave: int,
    batches: int = WAVE_BATCHES,
    threads: int = WORKER_THREADS,
    *,
    label: str = "worker",
) -> dict[str, Any]:
    """Run a real concurrent writer load against both authorities.

    Each batch goes through the full dual-backend two-phase commit.  Threads
    inside the container plus the three peer containers give genuine
    multi-process/multi-thread concurrency and row-lock contention on the
    shared accounts.
    """

    ensure_dirs()
    run = RunIdentity.from_env(peer=peer)
    old, new = build_backends()
    old.ensure_schema()
    new.ensure_schema()
    coordinator = DualBackendCoordinator(old, new, run=run)

    results: list[dict[str, Any]] = []

    def one_batch(index: int) -> dict[str, Any]:
        seq = wave * 10000 + index
        started = time.monotonic()
        last_error = ""
        for attempt in range(MAX_BATCH_ATTEMPTS):
            # A fresh global batch identity per attempt: a deadlock victim's
            # failed attempt only leaves PLANNED journal rows (its tx is rolled
            # back by the coordinator), so retrying with a new id cannot reuse
            # a GID or confuse recovery attribution.
            batch_id = new_batch_id(run, seq + attempt * 100000)
            flows = make_flows(batch_id, seed=peer * 1000 + wave * 100 + index)
            try:
                outcome = coordinator.submit(flows, batch_id=batch_id, seq=seq)
                record = {
                    "peer": peer,
                    "wave": wave,
                    "index": index,
                    "batch_id": batch_id,
                    "ok": True,
                    "flows": len(flows),
                    "gids": outcome.gids,
                    "attempts": attempt + 1,
                    "retries": attempt,
                    "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
                }
                print(
                    f"[{label}] peer={peer} wave={wave} batch={index:02d} "
                    f"OK {batch_id} {record['elapsed_ms']}ms"
                    + (f" retries={attempt}" if attempt else ""),
                    flush=True,
                )
                return record
            except Exception as exc:  # noqa: BLE001 - recorded for the verdict
                last_error = f"{type(exc).__name__}: {str(exc)[:600]}"
                if attempt + 1 < MAX_BATCH_ATTEMPTS and is_retryable_failure(exc):
                    delay = min(0.05 * (2**attempt) + random.random() * 0.05, 1.0)
                    print(
                        f"[{label}] peer={peer} wave={wave} batch={index:02d} "
                        f"retry {attempt + 1}/{MAX_BATCH_ATTEMPTS} after "
                        f"{type(exc).__name__} ({delay:.2f}s)",
                        flush=True,
                    )
                    time.sleep(delay)
                    continue
                break
        record = {
            "peer": peer,
            "wave": wave,
            "index": index,
            "batch_id": batch_id,
            "ok": False,
            "flows": len(flows),
            "attempts": attempt + 1,
            "retries": attempt,
            "error": last_error,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }
        print(
            f"[{label}] peer={peer} wave={wave} batch={index:02d} "
            f"FAIL {batch_id} {last_error}",
            flush=True,
        )
        return record

    try:
        with ThreadPoolExecutor(max_workers=threads, thread_name_prefix=f"w{peer}") as pool:
            futures = [pool.submit(one_batch, i) for i in range(batches)]
            for future in as_completed(futures):
                results.append(future.result())
    finally:
        old.dispose()
        new.dispose()

    results.sort(key=lambda r: r["index"])
    succeeded = sum(1 for r in results if r["ok"])
    stats = {
        "peer": peer,
        "wave": wave,
        "label": label,
        "batches": batches,
        "threads": threads,
        "attempts": len(results),
        "succeeded": succeeded,
        "failed": len(results) - succeeded,
        "success_rate": succeeded / len(results) if results else 0.0,
        "results": results,
        "generated_at": now_iso(),
    }
    write_json(f"stats/peer{peer}-wave{wave}.json", stats)
    print(
        f"[{label}] peer={peer} wave={wave} DONE "
        f"{succeeded}/{len(results)} committed",
        flush=True,
    )
    return stats
