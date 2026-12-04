#!/usr/bin/env python3
"""Reviewable experiment: handoff between normal context exit and registered exit cleanup.

The trial runs the following sequence inside one short local process (the
``worker`` mode), using the real installed ``filelock`` backend for every real
lock and a recording release double for the controlled failure:

  1. ``normal-context-exit`` -- a lock on ``same-path.lock`` (holder generation
     H1) is acquired with ``with lock:`` and released by the context manager;
  2. ``reacquire-same-path`` -- a brand-new lock object (holder generation H2,
     a different ``_holder_id`` / generation token / descriptor) takes the same
     path while H1's object is still retained in the backend registry;
  3. ``controlled-error`` -- a release double is registered in the cleanup
     roster whose release raises :class:`ControlledReleaseError`;
  4. ``registered-sweep`` -- the atexit-registered handoff ledger sweeps the
     roster.  Identity/state is checked per target before release; one failing
     target is isolated and booked as ``unconfirmed`` for a human; the remaining
     held locks (H2 on the reused path and H3 on another path) are disposed via
     the same exit-cleanup entry point the backend registers with ``atexit``.

The driver (``run`` mode) spawns the worker, preserves every record under the
run directory, then independently probes the OS lock state from a separate
process and evaluates the invariants from the artifacts.

Usage (from the repository root):
    .venv/bin/python experiments/lock_shutdown_handoff/experiment.py run
    .venv/bin/python experiments/lock_shutdown_handoff/experiment.py worker \
        --run-dir experiments/lock_shutdown_handoff/evidence
"""

from __future__ import annotations

import argparse
import atexit
import contextlib
import contextvars
import errno
import json
import os
import platform
import subprocess
import sys
import threading
import time
import traceback
import uuid
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

EXPERIMENT_DIR = Path(__file__).resolve().parent
DEFAULT_EVIDENCE_DIR = EXPERIMENT_DIR / "evidence"
LOCK_PATHNAME = "same-path.lock"
SIBLING_PATHNAME = "sibling-other.lock"
DOUBLE_PATHNAME = "controlled-double.lock"
CONTROLLED_ERROR_CODE = "CONTROLLED_RELEASE_DOUBLE_FAILURE"
LEDGER_SCHEMA = "lock-shutdown-handoff-ledger/1"

# Module-global strong references keep the lock objects alive in the backend's
# WeakValueDictionary registry until the real interpreter-exit sweep runs.
ROSTER: list[Any] = []


class ControlledReleaseError(RuntimeError):
    """The controlled failure emitted by the release double."""

    def __init__(self, resource_ref: str, attempt: int) -> None:
        self.code = CONTROLLED_ERROR_CODE
        self.resource_ref = resource_ref
        self.attempt = attempt
        super().__init__(
            f"{CONTROLLED_ERROR_CODE}: release double for {resource_ref} "
            f"failed on attempt {attempt} (injected by the handoff experiment)"
        )


# ---------------------------------------------------------------------------
# Recording
# ---------------------------------------------------------------------------


class Recorder:
    """Append-only JSONL call/resource trace with monotonic sequence numbers."""

    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_APPEND, 0o644)
        self._seq = 0
        self._t0 = time.perf_counter()
        self.records: list[dict[str, Any]] = []

    def event(self, kind: str, **fields: Any) -> dict[str, Any]:
        self._seq += 1
        record: dict[str, Any] = {
            "seq": self._seq,
            "kind": kind,
            "t_rel_ms": round((time.perf_counter() - self._t0) * 1000, 3),
            "ts": datetime.now().isoformat(timespec="milliseconds"),
            "pid": os.getpid(),
            "tid": threading.get_ident(),
        }
        record.update(fields)
        self.records.append(record)
        line = json.dumps(record, ensure_ascii=False, default=str) + "\n"
        with contextlib.suppress(OSError):
            os.write(self._fd, line.encode("utf-8"))
        return record


def exc_doc(exc: BaseException) -> dict[str, Any]:
    return {
        "type": f"{type(exc).__module__}.{type(exc).__name__}",
        "message": str(exc),
        "code": getattr(exc, "code", None),
        "traceback": "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)),
    }


def fd_identity(fd: int) -> dict[str, Any] | None:
    with contextlib.suppress(OSError):
        stat_result = os.fstat(fd)
        return {"fd": fd, "st_dev": stat_result.st_dev, "st_ino": stat_result.st_ino, "st_nlink": stat_result.st_nlink}
    return None


def lock_snapshot(lock: Any) -> dict[str, Any]:
    """Real holding state straight from the lock's own context (identity-based)."""
    context = getattr(lock, "_context", None)
    fd = getattr(context, "lock_file_fd", None)
    identity = getattr(context, "lock_file_fd_identity", None)
    return {
        "holder_id": getattr(lock, "_holder_id", None),
        "python_id": id(lock),
        "path": getattr(lock, "lock_file", None),
        "fd": fd,
        "fd_identity": list(identity) if identity else None,
        "lock_counter": getattr(context, "lock_counter", None),
        "held": fd is not None,
        "creator_pid": getattr(lock, "_creator_pid", None),
    }


def resource_record(key: str, label: str, lock: Any, generation_token: str) -> dict[str, Any]:
    snapshot = lock_snapshot(lock)
    path_stat: dict[str, Any] | None = None
    with contextlib.suppress(OSError):
        stat_result = os.stat(snapshot["path"])
        path_stat = {
            "st_dev": stat_result.st_dev,
            "st_ino": stat_result.st_ino,
            "st_mode": stat_result.st_mode,
            "st_nlink": stat_result.st_nlink,
            "size": stat_result.st_size,
        }
    return {
        "key": key,
        "label": label,
        "role": "real-lock",
        "generation_token": generation_token,
        "pid": os.getpid(),
        "tid": threading.get_ident(),
        "path_stat": path_stat,
        **snapshot,
    }


def probe_path_free(path: Path) -> dict[str, Any]:
    """Independent stdlib-only probe: can a fresh flock be acquired right now?"""
    import fcntl

    try:
        fd = os.open(str(path), os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return {"path": str(path), "free": True, "reason": "lock path absent"}
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK}:
                return {"path": str(path), "free": False, "errno": exc.errno}
            raise
        identity = fd_identity(fd)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return {"path": str(path), "free": True, "probe_fd": fd, "fd_identity": identity}
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


# ---------------------------------------------------------------------------
# Instrumentation of the real backend (worker process only)
# ---------------------------------------------------------------------------


def install_instrumentation(rec: Recorder) -> dict[str, Any]:
    import fcntl as fcntl_module

    import filelock
    from filelock._core._lock import BaseFileLock
    from filelock._core._release import LockRelease
    from filelock._native._unix import UnixFileLock

    actor_var: contextvars.ContextVar[str] = contextvars.ContextVar("handoff_actor", default="scenario-main")

    def safe_args(method_name: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
        if method_name == "release":
            return {"force": bool(args[0]) if args else bool(kwargs.get("force", False))}
        if method_name == "__exit__":
            exc_type = args[0] if args else kwargs.get("exc_type")
            return {"body_exc_type": getattr(exc_type, "__name__", None) if exc_type else None}
        if method_name == "_release_abandoned_holds":
            value = kwargs.get("exited_only", args[0] if args else False)
            return {"exited_only": bool(value)}
        return {"args": [repr(arg) for arg in args], "kwargs": {key: repr(value) for key, value in kwargs.items()}}

    def wrap_method(cls: type[Any], method_name: str, event_method: str, actor_override: str | None = None) -> None:
        original = getattr(cls, method_name)

        def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
            before = lock_snapshot(self) if hasattr(self, "_context") else None
            token = None
            if actor_override is not None and actor_var.get() != "handoff-ledger":
                token = actor_var.set(actor_override)
            try:
                rec.event(
                    "method-call",
                    method=event_method,
                    actor=actor_var.get(),
                    args=safe_args(method_name, args, kwargs),
                    before=before,
                )
                started = time.perf_counter()
                try:
                    result = original(self, *args, **kwargs)
                except BaseException as exc:  # recorded then re-raised unchanged
                    rec.event(
                        "method-error",
                        method=event_method,
                        actor=actor_var.get(),
                        error=exc_doc(exc),
                        after=lock_snapshot(self) if hasattr(self, "_context") else None,
                        duration_ms=round((time.perf_counter() - started) * 1000, 3),
                    )
                    raise
                rec.event(
                    "method-return",
                    method=event_method,
                    actor=actor_var.get(),
                    after=lock_snapshot(self) if hasattr(self, "_context") else None,
                    duration_ms=round((time.perf_counter() - started) * 1000, 3),
                )
                return result
            finally:
                if token is not None:
                    actor_var.reset(token)

        setattr(cls, method_name, wrapper)

    # Normal context departure and the backend's own exit-cleanup entry point.
    wrap_method(LockRelease, "__exit__", "LockRelease.__exit__", actor_override="normal-context-exit")
    wrap_method(LockRelease, "release", "LockRelease.release")
    wrap_method(
        BaseFileLock,
        "_release_abandoned_holds",
        "BaseFileLock._release_abandoned_holds",
        actor_override="backend-exit-cleanup",
    )
    # The physical Unix flock release (LOCK_UN + close happens inside the caller).
    wrap_method(UnixFileLock, "_release", "UnixFileLock._release")

    # Raw OS calls, recorded with the descriptor's device/inode identity.
    real_flock = fcntl_module.flock
    flag_values = [
        (getattr(fcntl_module, name), name)
        for name in ("LOCK_SH", "LOCK_EX", "LOCK_NB", "LOCK_UN")
        if hasattr(fcntl_module, name)
    ]

    def decode_flags(flags: int) -> str:
        names = [name for value, name in flag_values if flags & value]
        return "|".join(names) if names else f"flags={flags}"

    def recorded_flock(fd: int, flags: int) -> Any:
        rec.event(
            "syscall-call",
            syscall="fcntl.flock",
            fd=fd,
            flags=flags,
            flags_decoded=decode_flags(flags),
            fd_identity=fd_identity(fd),
        )
        try:
            result = real_flock(fd, flags)
        except OSError as exc:
            rec.event("syscall-error", syscall="fcntl.flock", fd=fd, errno=exc.errno, error=str(exc))
            raise
        rec.event("syscall-return", syscall="fcntl.flock", fd=fd)
        return result

    fcntl_module.flock = recorded_flock

    real_close = os.close

    def recorded_close(fd: int) -> None:
        rec.event("syscall-call", syscall="os.close", fd=fd, fd_identity=fd_identity(fd))
        real_close(fd)

    os.close = recorded_close

    return {"actor_var": actor_var, "filelock_version": filelock.__version__, "filelock_file": filelock.__file__}


# ---------------------------------------------------------------------------
# Cleanup roster + confirmation ledger (the registered handoff under trial)
# ---------------------------------------------------------------------------


class RealLockTarget:
    """A real filelock object disposed through the backend's exit entry."""

    kind = "real-lock"

    def __init__(self, key: str, label: str, lock: Any, resource: dict[str, Any]) -> None:
        self.key = key
        self.label = label
        self.lock = lock
        self.resource = resource

    def snapshot(self) -> dict[str, Any]:
        snapshot = lock_snapshot(self.lock)
        return {
            "held": snapshot["held"],
            "holder_id": snapshot["holder_id"],
            "fd": snapshot["fd"],
            "fd_identity": snapshot["fd_identity"],
            "path": snapshot["path"],
        }

    def release(self) -> None:
        # Identical entry point to filelock._core._shutdown._release_live_locks.
        self.lock._release_abandoned_holds(exited_only=True)


class FailingReleaseDouble:
    """A release test double that always raises the controlled error."""

    kind = "release-double"

    def __init__(self, key: str, label: str, resource_ref: str, intended_path: str, rec: Recorder) -> None:
        self.key = key
        self.label = label
        self.resource_ref = resource_ref
        self.intended_path = intended_path
        self.rec = rec
        self.release_calls = 0
        self._creator_pid = os.getpid()
        self.resource = {
            "key": key,
            "label": label,
            "role": "release-double",
            "resource_ref": resource_ref,
            "path": intended_path,
            "holder_id": f"double:{key}",
            "generation_token": f"token-double-{uuid.uuid4().hex[:8]}",
            "pid": os.getpid(),
            "tid": threading.get_ident(),
        }

    def snapshot(self) -> dict[str, Any]:
        return {
            "held": True,
            "double": True,
            "release_calls": self.release_calls,
            "resource_ref": self.resource_ref,
            "note": "double has no backend confirmation; outcome stays unconfirmed",
        }

    def release(self) -> None:
        self.release_calls += 1
        self.rec.event(
            "double-release-call",
            key=self.key,
            call_index=self.release_calls,
            resource_ref=self.resource_ref,
        )
        raise ControlledReleaseError(self.resource_ref, self.release_calls)


class HandoffLedger:
    """Per-target identity-checked sweep with fault isolation and a human ledger."""

    def __init__(self, rec: Recorder, actor_var: contextvars.ContextVar[str], run_dir: Path) -> None:
        self.rec = rec
        self.actor_var = actor_var
        self.run_dir = run_dir
        self.targets: list[Any] = []
        self.entries: list[dict[str, Any]] = []
        self.swept = False
        self.doc: dict[str, Any] | None = None

    def add(self, target: Any) -> None:
        self.targets.append(target)

    def on_process_exit(self) -> None:
        # Registered with atexit; the explicit phase runs the same routine first
        # so the short process is deterministic and the ledger is observable.
        if self.swept:
            self.rec.event("atexit-ledger-backstop-skip", reason="sweep already completed in the staged phase")
            return
        self.run_sweep()

    def run_sweep(self) -> dict[str, Any]:
        if self.swept and self.doc is not None:
            return self.doc
        self.swept = True
        token = self.actor_var.set("handoff-ledger")
        self.rec.event("registered-sweep-start", actor="handoff-ledger", order=[target.key for target in self.targets])
        try:
            for target in self.targets:
                self._process_target(target)
        finally:
            self.actor_var.reset(token)

        counts = dict(Counter(entry["status"] for entry in self.entries))
        self.doc = {
            "schema": LEDGER_SCHEMA,
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "pid": os.getpid(),
            "counts": counts,
            "entries": self.entries,
            "human_unconfirmed": [entry for entry in self.entries if entry["status"] == "unconfirmed"],
        }
        ledger_path = self.run_dir / "ledger.json"
        ledger_path.write_text(json.dumps(self.doc, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        self.rec.event("registered-sweep-end", counts=counts, ledger_path=str(ledger_path))
        return self.doc

    def _process_target(self, target: Any) -> None:
        entry: dict[str, Any] = {
            "key": target.key,
            "label": target.label,
            "kind": target.kind,
            "resource": getattr(target, "resource", None),
        }
        try:
            before = target.snapshot()
            entry["before"] = before
            self.rec.event("sweep-target-begin", key=target.key, label=target.label, before=before)

            if target.kind == "real-lock" and not before.get("held"):
                # The real holder identity has no live descriptor: the object was
                # already released through the context path. Never redeliver.
                entry["status"] = "already-released-before-sweep"
                entry["disposition"] = (
                    "identity/state check found no live descriptor for this holder; "
                    "the registered sweep issued no release call"
                )
            else:
                try:
                    target.release()
                except ControlledReleaseError as exc:
                    entry["status"] = "unconfirmed"
                    entry["error"] = exc_doc(exc)
                    entry["human_action"] = {
                        "severity": "needs-human-confirmation",
                        "resource_ref": target.resource.get("resource_ref") if target.resource else None,
                        "intended_path": getattr(target, "intended_path", None) or (target.resource or {}).get("path"),
                        "controlled_code": CONTROLLED_ERROR_CODE,
                        "instruction": (
                            "释放替身报错且未取得后端确认；人工核对该资源的真实持有身份与 OS 锁状态后，"
                            "再决定手工释放或重启持有进程；本项不得自动标记为已释放。"
                        ),
                    }
                    self.rec.event("sweep-target-unconfirmed", key=target.key, error=exc_doc(exc))
                except Exception as exc:  # isolate one target so siblings still run
                    entry["status"] = "error-unconfirmed"
                    entry["error"] = exc_doc(exc)
                    entry["human_action"] = {
                        "severity": "needs-human-confirmation",
                        "instruction": "清理目标抛出非受控异常；保留现场并人工核对资源。",
                    }
                    self.rec.event("sweep-target-error", key=target.key, error=exc_doc(exc))
                else:
                    after = target.snapshot()
                    entry["after"] = after
                    if target.kind == "real-lock" and after.get("held"):
                        entry["status"] = "release-attempted-still-held-unconfirmed"
                        entry["human_action"] = {
                            "severity": "needs-human-confirmation",
                            "instruction": "release returned but the holder still reports a live descriptor; retry or inspect.",
                        }
                        self.rec.event("sweep-target-unconfirmed", key=target.key, after=after)
                    else:
                        entry["status"] = "confirmed-released"
                        entry["disposition"] = "release entry returned and the live descriptor/identity is gone"
                        self.rec.event("sweep-target-confirmed", key=target.key, after=after)
        except Exception as exc:  # the ledger loop itself must never abort the roster
            entry["status"] = "sweep-internal-error-unconfirmed"
            entry["error"] = exc_doc(exc)
            self.rec.event("sweep-target-internal-error", key=target.key, error=exc_doc(exc))

        self.entries.append(entry)
        self.rec.event("sweep-target-end", key=target.key, status=entry["status"])


# ---------------------------------------------------------------------------
# Evidence evaluation (shared by the worker self-check and the driver)
# ---------------------------------------------------------------------------


def evaluate_evidence(
    *,
    trace: list[dict[str, Any]],
    ledger: dict[str, Any],
    probes: dict[str, dict[str, Any]],
    include_atexit_checks: bool = True,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(check_id: str, ok: bool, detail: Any) -> None:
        checks.append({"id": check_id, "ok": bool(ok), "detail": detail})

    ordered = sorted(trace, key=lambda record: record["seq"])

    def records(kind: str | None = None, **fields: Any) -> list[dict[str, Any]]:
        result = []
        for record in ordered:
            if kind is not None and record.get("kind") != kind:
                continue
            if all(record.get(key) == value for key, value in fields.items()):
                result.append(record)
        return result

    phases = [record.get("phase_id") for record in ordered if record.get("kind") == "phase"]
    expected_phases = [
        "1-normal-context-exit",
        "2-reacquire-same-path",
        "3-controlled-error",
        "4-registered-sweep",
    ]
    add("phase-sequence", phases == expected_phases, {"observed": phases, "expected": expected_phases})

    resources = {record["key"]: record for record in records("resource-acquired")}
    old_resource = resources.get("old-same-path-h1")
    new_resource = resources.get("new-same-path-h2")
    sibling_resource = resources.get("sibling-q-h3")
    add(
        "resource-identities-captured",
        all(resource is not None for resource in (old_resource, new_resource, sibling_resource)),
        {
            key: {
                "holder_id": resource.get("holder_id") if resource else None,
                "generation_token": resource.get("generation_token") if resource else None,
                "path": resource.get("path") if resource else None,
                "fd": resource.get("fd") if resource else None,
                "fd_identity": resource.get("fd_identity") if resource else None,
            }
            for key, resource in (
                ("old-h1", old_resource),
                ("new-h2", new_resource),
                ("sibling-h3", sibling_resource),
            )
        },
    )
    add(
        "same-path-reacquire-has-new-identity",
        bool(
            old_resource
            and new_resource
            and old_resource["path"] == new_resource["path"]
            and old_resource["holder_id"] != new_resource["holder_id"]
            and old_resource["generation_token"] != new_resource["generation_token"]
        ),
        {
            "path": old_resource and old_resource.get("path"),
            "old_holder_id": old_resource and old_resource.get("holder_id"),
            "new_holder_id": new_resource and new_resource.get("holder_id"),
            "old_token": old_resource and old_resource.get("generation_token"),
            "new_token": new_resource and new_resource.get("generation_token"),
        },
    )
    add(
        "sibling-uses-a-distinct-path",
        bool(sibling_resource and old_resource and sibling_resource["path"] != old_resource["path"]),
        {"same_path": old_resource and old_resource.get("path"), "sibling_path": sibling_resource and sibling_resource.get("path")},
    )

    sweep_start = next((record["seq"] for record in ordered if record.get("kind") == "registered-sweep-start"), None)
    sweep_end = next((record["seq"] for record in ordered if record.get("kind") == "registered-sweep-end"), None)

    backend_calls = records("method-call", method="UnixFileLock._release")

    def backend_calls_for(holder_id: Any) -> list[dict[str, Any]]:
        return [call for call in backend_calls if (call.get("before") or {}).get("holder_id") == holder_id]

    old_calls = backend_calls_for(old_resource and old_resource.get("holder_id"))
    new_calls = backend_calls_for(new_resource and new_resource.get("holder_id"))
    sibling_calls = backend_calls_for(sibling_resource and sibling_resource.get("holder_id"))

    add(
        "old-h1-physical-release-exactly-once-in-context",
        len(old_calls) == 1
        and old_calls[0].get("actor") == "normal-context-exit"
        and (sweep_start is None or old_calls[0]["seq"] < sweep_start),
        {"count": len(old_calls), "actors": [call.get("actor") for call in old_calls], "seqs": [call["seq"] for call in old_calls]},
    )
    add(
        "new-h2-physical-release-exactly-once-by-ledger",
        len(new_calls) == 1
        and new_calls[0].get("actor") == "handoff-ledger"
        and sweep_start is not None
        and sweep_end is not None
        and sweep_start < new_calls[0]["seq"] < sweep_end,
        {"count": len(new_calls), "actors": [call.get("actor") for call in new_calls], "seqs": [call["seq"] for call in new_calls]},
    )
    add(
        "sibling-h3-physical-release-exactly-once-by-ledger",
        len(sibling_calls) == 1
        and sibling_calls[0].get("actor") == "handoff-ledger"
        and sweep_start is not None
        and sweep_end is not None
        and sweep_start < sibling_calls[0]["seq"] < sweep_end,
        {"count": len(sibling_calls), "actors": [call.get("actor") for call in sibling_calls], "seqs": [call["seq"] for call in sibling_calls]},
    )
    add(
        "old-h1-is-never-cleaned-again",
        len(old_calls) == 1,
        {"total_backend_release_calls_tagged_old_holder": len(old_calls)},
    )

    backend_atexit_visits = records(
        "method-call",
        method="BaseFileLock._release_abandoned_holds",
        actor="backend-exit-cleanup",
    )
    visited_holders = {
        (call.get("before") or {}).get("holder_id")
        for call in backend_atexit_visits
        if (call.get("before") or {}).get("holder_id") is not None
    }
    expected_holders = {
        resource.get("holder_id")
        for resource in (old_resource, new_resource, sibling_resource)
        if resource is not None
    }
    if include_atexit_checks:
        add(
            "real-atexit-sweep-visits-all-retained-objects",
            expected_holders <= visited_holders,
            {"visited_holder_ids": sorted(visited_holders, key=str), "expected_holder_ids": sorted(expected_holders, key=str)},
        )

    entries = {entry["key"]: entry for entry in ledger.get("entries", [])}
    old_entry = entries.get("old-same-path-h1")
    new_entry = entries.get("new-same-path-h2")
    sibling_entry = entries.get("sibling-q-h3")
    double_entry = entries.get("failing-double-d1")

    add(
        "ledger-marks-old-as-already-released-by-identity",
        bool(old_entry and old_entry.get("status") == "already-released-before-sweep"),
        {"status": old_entry and old_entry.get("status"), "disposition": old_entry and old_entry.get("disposition")},
    )
    add(
        "ledger-confirms-new-and-sibling",
        bool(
            new_entry
            and sibling_entry
            and new_entry.get("status") == "confirmed-released"
            and sibling_entry.get("status") == "confirmed-released"
        ),
        {
            "new": new_entry and new_entry.get("status"),
            "sibling": sibling_entry and sibling_entry.get("status"),
        },
    )
    add(
        "controlled-double-is-booked-unconfirmed-for-human",
        bool(
            double_entry
            and double_entry.get("status") == "unconfirmed"
            and (double_entry.get("error") or {}).get("code") == CONTROLLED_ERROR_CODE
            and double_entry.get("human_action")
        ),
        {
            "status": double_entry and double_entry.get("status"),
            "error_type": double_entry and (double_entry.get("error") or {}).get("type"),
            "resource_ref": double_entry and (double_entry.get("resource") or {}).get("resource_ref"),
            "human_action_present": bool(double_entry and double_entry.get("human_action")),
        },
    )
    add(
        "ledger-has-exactly-one-unconfirmed-item",
        ledger.get("counts", {}).get("unconfirmed") == 1
        and len(ledger.get("human_unconfirmed", [])) == 1,
        {"counts": ledger.get("counts")},
    )

    double_error_seq = next(
        (record["seq"] for record in ordered if record.get("kind") == "sweep-target-unconfirmed" and record.get("key") == "failing-double-d1"),
        None,
    )
    sibling_begin = next(
        (record["seq"] for record in ordered if record.get("kind") == "sweep-target-begin" and record.get("key") == "sibling-q-h3"),
        None,
    )
    sibling_end_record = next(
        (record for record in ordered if record.get("kind") == "sweep-target-end" and record.get("key") == "sibling-q-h3"),
        None,
    )
    sibling_end = sibling_end_record["seq"] if sibling_end_record else None
    add(
        "sweep-continues-to-sibling-after-double-error",
        bool(double_error_seq and sibling_begin is not None and sibling_end is not None
             and double_error_seq < sibling_begin
             and sibling_entry and sibling_entry.get("status") == "confirmed-released"),
        {
            "double_error_seq": double_error_seq,
            "sibling_begin_seq": sibling_begin,
            "sibling_end_seq": sibling_end,
        },
    )

    add("os-probe-same-path-free", bool(probes.get("same-path", {}).get("free")), probes.get("same-path"))
    add("os-probe-sibling-path-free", bool(probes.get("sibling", {}).get("free")), probes.get("sibling"))

    return {"ok": all(check["ok"] for check in checks), "checks": checks}


# ---------------------------------------------------------------------------
# Worker (the short local process that stages the sequence)
# ---------------------------------------------------------------------------


def post_backend_observer(rec: Recorder) -> Callable[[], None]:
    def observer() -> None:
        try:
            import filelock._core._shutdown as shutdown_module

            live = []
            for key, lock in list(shutdown_module.LIVE_LOCKS.items()):
                snapshot = lock_snapshot(lock)
                live.append(
                    {
                        "registry_key": key,
                        "holder_id": snapshot["holder_id"],
                        "creator_pid": snapshot["creator_pid"],
                        "held": snapshot["held"],
                        "path": snapshot["path"],
                    }
                )
            rec.event("post-backend-atexit-observer", live_locks=live)
        except BaseException as exc:  # observer must never perturb shutdown
            rec.event("post-backend-observer-error", error=exc_doc(exc))

    return observer


def say(rec: Recorder, message: str) -> None:
    print(message, flush=True)
    rec.event("transcript", message=message)


def run_worker(run_dir: Path) -> int:
    run_dir.mkdir(parents=True, exist_ok=True)
    rec = Recorder(run_dir / "trace.jsonl")
    rec.event(
        "worker-start",
        argv=sys.argv,
        python=sys.version.split()[0],
        python_executable=sys.executable,
        platform=platform.platform(),
        pid=os.getpid(),
        run_dir=str(run_dir),
    )

    # Registered before importing filelock: under CPython's LIFO atexit order
    # this observer runs after the backend's own _release_live_locks callback.
    atexit.register(post_backend_observer(rec))

    import filelock
    from filelock import FileLock

    instrumentation = install_instrumentation(rec)
    actor_var = instrumentation["actor_var"]
    rec.event(
        "filelock-imported",
        version=instrumentation["filelock_version"],
        file=instrumentation["filelock_file"],
        has_fcntl=filelock.has_fcntl,
    )

    locks_dir = run_dir / "locks"
    locks_dir.mkdir(parents=True, exist_ok=True)
    path_same = locks_dir / LOCK_PATHNAME
    path_sibling = locks_dir / SIBLING_PATHNAME
    path_double = locks_dir / DOUBLE_PATHNAME

    # ---- Phase 1: normal context exit releases holder generation H1 --------
    rec.event("phase", phase_id="1-normal-context-exit", order=1)
    say(rec, f"[phase 1] 正常离开上下文：with FileLock({path_same.name!r}) 取得第一代 H1，离开 with 时由 __exit__ -> release 正常释放")
    old_lock = FileLock(str(path_same))
    ROSTER.append(old_lock)
    old_token = f"gen-old-h1-{uuid.uuid4().hex[:8]}"
    with old_lock:
        old_resource = resource_record("old-same-path-h1", "同路径第一代持有 H1（上下文正常释放）", old_lock, old_token)
        rec.event("resource-acquired", **old_resource)
        say(
            rec,
            f"[resource] H1 key=old-same-path-h1 holder_id={old_resource['holder_id']} "
            f"token={old_token} fd={old_resource['fd']} identity={(old_resource['fd_identity'] and tuple(old_resource['fd_identity']))} "
            f"path={old_resource['path']}",
        )
    rec.event("phase-complete", phase_id="1-normal-context-exit", after=lock_snapshot(old_lock))
    say(rec, f"[phase 1] 上下文已退出：H1 is_locked={old_lock.is_locked}（描述符已清空，实际 flock LOCK_UN + close 见 trace）")

    # ---- Phase 2: re-acquire the SAME path as a new holder generation H2 --
    rec.event("phase", phase_id="2-reacquire-same-path", order=2)
    say(rec, f"[phase 2] 同一路径 {path_same.name!r} 重新取得另一把锁 H2（新对象、新持有身份；H1 对象仍被 ROSTER 保留在 LIVE_LOCKS）")
    new_lock = FileLock(str(path_same))
    ROSTER.append(new_lock)
    new_token = f"gen-new-h2-{uuid.uuid4().hex[:8]}"
    new_lock.acquire()
    new_resource = resource_record("new-same-path-h2", "同路径第二代持有 H2（注册清理时处置）", new_lock, new_token)
    rec.event("resource-acquired", **new_resource)
    say(
        rec,
        f"[resource] H2 key=new-same-path-h2 holder_id={new_resource['holder_id']} "
        f"token={new_token} fd={new_resource['fd']} identity={(new_resource['fd_identity'] and tuple(new_resource['fd_identity']))} "
        f"path={new_resource['path']}  <- 与 H1 同路径；holder_id 不同即真实持有身份不同",
    )
    assert new_resource["holder_id"] != old_resource["holder_id"]

    # A second, independent still-held lock on another path: the sibling that
    # must be disposed even when another roster target errors.
    sibling_lock = FileLock(str(path_sibling))
    ROSTER.append(sibling_lock)
    sibling_token = f"gen-sibling-h3-{uuid.uuid4().hex[:8]}"
    sibling_lock.acquire()
    sibling_resource = resource_record("sibling-q-h3", "另一路径 Q 上仍持有的锁 H3", sibling_lock, sibling_token)
    rec.event("resource-acquired", **sibling_resource)
    say(
        rec,
        f"[resource] H3 key=sibling-q-h3 holder_id={sibling_resource['holder_id']} "
        f"token={sibling_token} fd={sibling_resource['fd']} identity={(sibling_resource['fd_identity'] and tuple(sibling_resource['fd_identity']))} "
        f"path={sibling_resource['path']}",
    )

    # ---- Phase 3: one controlled error from a release double ----------------
    rec.event("phase", phase_id="3-controlled-error", order=3)
    double = FailingReleaseDouble(
        key="failing-double-d1",
        label="受控错误释放替身 D1",
        resource_ref=f"double://release-target/{DOUBLE_PATHNAME}?id=ctrl-{uuid.uuid4().hex[:8]}",
        intended_path=str(path_double),
        rec=rec,
    )
    ROSTER.append(double)
    rec.event("controlled-double-registered", resource=double.resource)
    say(
        rec,
        f"[phase 3] 注册释放替身 D1 resource_ref={double.resource['resource_ref']}；"
        f"其 release() 将抛出 {CONTROLLED_ERROR_CODE}（受控、可复现）",
    )

    # ---- Phase 4: the registered-exit handoff sweep + confirmation ledger ---
    rec.event("phase", phase_id="4-registered-sweep", order=4)
    say(rec, "[phase 4] 执行注册式退出清理交接：逐目标凭真实持有状态判断，单项报错隔离并记账，其余对象继续处置")
    ledger = HandoffLedger(rec, actor_var, run_dir)
    ledger.add(RealLockTarget("old-same-path-h1", "H1 旧对象（已正常释放，验证不被再次清理）", old_lock, old_resource))
    ledger.add(RealLockTarget("new-same-path-h2", "H2 同路径新持有（应被本次清理释放）", new_lock, new_resource))
    ledger.add(double)
    ledger.add(RealLockTarget("sibling-q-h3", "H3 另一路径仍持有（替身报错后仍须正确处置）", sibling_lock, sibling_resource))
    atexit.register(ledger.on_process_exit)
    ledger_doc = ledger.run_sweep()

    say(rec, "[ledger] 确认账状态：")
    for entry in ledger_doc["entries"]:
        extra = ""
        if entry["status"] == "unconfirmed":
            extra = f" error={entry['error']['type']}: {entry['error']['message']}"
        say(rec, f"[ledger]   - {entry['key']:<24} {entry['status']}{extra}")
    say(rec, f"[ledger] 留给人工的未确认项：{len(ledger_doc['human_unconfirmed'])} 条（见 ledger.json.human_unconfirmed）")

    probes = {
        "same-path": probe_path_free(path_same),
        "sibling": probe_path_free(path_sibling),
    }
    say(rec, f"[os-probe] same-path free={probes['same-path']['free']} sibling free={probes['sibling']['free']}")

    # The backend's own atexit pass runs only after this process leaves main;
    # the driver re-runs the full evaluation on the complete trace.
    evaluation = evaluate_evidence(
        trace=rec.records,
        ledger=ledger_doc,
        probes=probes,
        include_atexit_checks=False,
    )
    worker_result = {
        "ok": evaluation["ok"],
        "checks": evaluation["checks"],
        "probe_results": probes,
        "resources": [old_resource, new_resource, sibling_resource, double.resource],
        "ledger_counts": ledger_doc["counts"],
    }
    (run_dir / "worker_result.json").write_text(
        json.dumps(worker_result, ensure_ascii=False, indent=2, default=str), encoding="utf-8"
    )
    failed = [check["id"] for check in evaluation["checks"] if not check["ok"]]
    rec.event("worker-self-check", ok=evaluation["ok"], failed_checks=failed)
    if failed:
        print(f"WORKER SELF-CHECK FAILED: {failed}", file=sys.stderr, flush=True)
        for check in evaluation["checks"]:
            if not check["ok"]:
                print(f"  FAIL {check['id']}: {json.dumps(check['detail'], ensure_ascii=False, default=str)}", file=sys.stderr, flush=True)
        return 4
    say(rec, "[self-check] 进程内全部不变量通过；进程退出时后端自带 atexit 清扫仍会被观测并写入 trace")
    return 0


# ---------------------------------------------------------------------------
# Driver: spawn the worker, independently verify artifacts, write the report
# ---------------------------------------------------------------------------


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def build_report(
    *,
    run_dir: Path,
    proc: subprocess.CompletedProcess[str],
    trace: list[dict[str, Any]],
    ledger: dict[str, Any],
    worker_result: dict[str, Any],
    verification: dict[str, Any],
) -> str:
    lines: list[str] = []
    add = lines.append
    add("# 文件锁关停交接试验报告")
    add("")
    add(f"- 生成时间：{datetime.now().isoformat(timespec='seconds')}")
    add(f"- 运行目录：`{run_dir}`")
    try:
        script_display = str(Path(__file__).resolve().relative_to(Path.cwd()))
    except ValueError:
        script_display = str(Path(__file__).resolve())
    add(f"- 驱动命令：`{sys.executable} {script_display} run`")
    add(f"- Worker PID：{next((r['pid'] for r in trace if r.get('kind') == 'worker-start'), '?')}")
    add(f"- Python：{verification['driver']['python']}（{verification['driver']['platform']}）")
    version_event = next((r for r in trace if r.get("kind") == "filelock-imported"), {})
    add(f"- filelock 版本/位置：`{version_event.get('version')}` @ `{version_event.get('file')}`")
    add(f"- Worker 退出码：`{proc.returncode}`；stderr 长度：`{len(proc.stderr)}` 字节")
    add("")
    overall = "PASS（试验按预期完成；其中 1 条受控替身项按设计保留为人工未确认）" if verification["ok"] else "FAIL"
    add(f"## 结论：{overall}")
    add("")
    add("交接语义（对照仓库实现）：")
    add("")
    add("- 正常离开上下文：`BaseFileLock.__enter__`/`LockRelease.__exit__` → `LockRelease.release()` → "
        "`UnixFileLock._release()` 执行 `fcntl.flock(LOCK_UN)` 并关闭描述符，上下文代次 H1 的 `lock_file_fd` 清空。")
    add("- 注册式退出清理：`filelock._core._shutdown` 在导入时 `atexit.register(_release_live_locks)`，"
        "退出时遍历 `LIVE_LOCKS`（以 `id(lock)` 为键的弱值字典），对每个同进程对象调用 "
        "`BaseFileLock._release_abandoned_holds(exited_only=True)`。")
    add("- 真实持有身份：释放判断基于对象自身的 `_holder_id`/`lock_file_fd` 与 `(st_dev, st_ino)` 描述符身份；"
        "路径注册表仅在 `registry[key] == self._holder_id` 时摘除（`_core/_release.py` 的 `_drop_registry_entry`）。"
        "因此 H1 正常释放后，同路径新取得的 H2 是另一身份，退出清扫不会按路径误清 H2，也不会把 H1 再清一次。")
    add("- 故障隔离与确认账：本试验的注册式台账对每个目标先做身份/状态快照，再调用同一退出清理入口；"
        "替身报错被单项捕获并写入 `ledger.json` 的 `human_unconfirmed`，清扫继续处理后续 H3。")
    add("")
    add("## 目标与资源标识")
    add("")
    add("| 键 | 角色 | 路径/资源引用 | holder 身份 | 代次令牌 | fd | dev,inode | 台账状态 |")
    add("| --- | --- | --- | --- | --- | --- | --- | --- |")
    entry_by_key = {entry["key"]: entry for entry in ledger.get("entries", [])}
    for resource in worker_result.get("resources", []):
        key = resource.get("key")
        entry = entry_by_key.get(key, {})
        identity = resource.get("fd_identity")
        identity_text = f"{identity[0]},{identity[1]}" if identity else (
            (resource.get("path_stat") or {}).get("st_ino") and f"path-ino={(resource.get('path_stat') or {}).get('st_ino')}"
            or "—"
        )
        holder = resource.get("holder_id")
        add(
            f"| `{key}` | {resource.get('role')} | `{resource.get('path') or resource.get('resource_ref')}` "
            f"| `{holder}` | `{resource.get('generation_token')}` | {resource.get('fd', '—')} "
            f"| {identity_text} | `{entry.get('status', '—')}` |"
        )
    add("")
    add("## 核验项")
    add("")
    add("| 检查 | 结果 | 证据摘要 |")
    add("| --- | --- | --- |")
    for check in verification["checks"]:
        detail = json.dumps(check["detail"], ensure_ascii=False, default=str)
        if len(detail) > 220:
            detail = detail[:217] + "..."
        add(f"| `{check['id']}` | {'✅' if check['ok'] else '❌'} | `{detail.replace('|', '\\|')}` |")
    add("")
    add("## 人工遗留项（真正未确认）")
    add("")
    if verification.get("human_followups"):
        for item in verification["human_followups"]:
            action = item.get("human_action", {})
            error = item.get("error", {})
            add(f"- **{item['key']} / {item.get('label')}**：状态 `{item['status']}`")
            add(f"  - 资源：`{(item.get('resource') or {}).get('resource_ref') or (item.get('resource') or {}).get('path')}`")
            add(f"  - 错误：`{error.get('type')}` — {error.get('message')}")
            add(f"  - 处置要求：{action.get('instruction')}")
    else:
        add("- 无")
    add("")
    add("## 实际调用时间线（节选）")
    add("")
    add("```jsonl")
    interesting_kinds = {
        "phase",
        "resource-acquired",
        "controlled-double-registered",
        "double-release-call",
        "method-call",
        "sweep-target-begin",
        "sweep-target-unconfirmed",
        "sweep-target-confirmed",
        "sweep-target-end",
        "registered-sweep-start",
        "registered-sweep-end",
        "worker-self-check",
        "post-backend-atexit-observer",
    }
    for record in trace:
        if record.get("kind") not in interesting_kinds:
            continue
        if record.get("kind") == "method-call" and record.get("method") not in {
            "LockRelease.__exit__",
            "UnixFileLock._release",
            "BaseFileLock._release_abandoned_holds",
        }:
            continue
        summary = {
            "seq": record["seq"],
            "t_ms": record["t_rel_ms"],
            "kind": record["kind"],
        }
        for field in ("phase_id", "method", "actor", "key", "status", "flags_decoded"):
            if field in record:
                summary[field] = record[field]
        if record.get("kind") == "method-call":
            before = record.get("before") or {}
            summary["holder_id"] = before.get("holder_id")
            summary["fd"] = before.get("fd")
        if record.get("kind") == "post-backend-atexit-observer":
            summary["live_locks"] = record.get("live_locks")
        add(json.dumps(summary, ensure_ascii=False, default=str))
    add("```")
    add("")
    add("## 复现方式")
    add("")
    add("```sh")
    add("# 仓库根目录下，使用已安装 editable filelock 的虚拟环境")
    add(".venv/bin/python experiments/lock_shutdown_handoff/experiment.py run")
    add("")
    add("# 或运行仓库内的自动化复核用例")
    add(".venv/bin/python -m pytest -q -o addopts= tests/core/test_shutdown_handoff_ledger.py")
    add("```")
    add("")
    add("产物：`trace.jsonl`（全部调用与资源标识）、`ledger.json`（确认账）、`worker_result.json`（进程内自检）、"
        "`verification.json`（驱动独立核验）、`transcript.txt`（完整文字记录）、`report.md`（本报告）。")
    add("")
    return "\n".join(lines) + "\n"


def run_experiment(run_dir: str | Path | None = None) -> dict[str, Any]:
    target_dir = Path(run_dir) if run_dir is not None else DEFAULT_EVIDENCE_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, str(Path(__file__).resolve()), "worker", "--run-dir", str(target_dir)]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=90)
    transcript = proc.stdout
    if proc.stderr:
        transcript += "\n\n[worker stderr]\n" + proc.stderr
    (target_dir / "transcript.txt").write_text(transcript, encoding="utf-8")

    artifacts = {
        "run_dir": str(target_dir),
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }
    if proc.returncode != 0 or not (target_dir / "ledger.json").exists():
        artifacts["ok"] = False
        artifacts["failure"] = "worker did not complete the staged sequence"
        return artifacts

    trace = read_jsonl(target_dir / "trace.jsonl")
    ledger = json.loads((target_dir / "ledger.json").read_text(encoding="utf-8"))
    worker_result = json.loads((target_dir / "worker_result.json").read_text(encoding="utf-8"))

    locks_dir = target_dir / "locks"
    probes = {
        "same-path": probe_path_free(locks_dir / LOCK_PATHNAME),
        "sibling": probe_path_free(locks_dir / SIBLING_PATHNAME),
    }
    evaluation = evaluate_evidence(trace=trace, ledger=ledger, probes=probes)
    checks = list(evaluation["checks"])
    checks.append(
        {
            "id": "worker-self-checks-passed",
            "ok": bool(worker_result.get("ok")),
            "detail": {"worker_ok": worker_result.get("ok"), "failed": [c["id"] for c in worker_result.get("checks", []) if not c["ok"]]},
        }
    )
    checks.append(
        {
            "id": "worker-stderr-clean",
            "ok": not proc.stderr.strip(),
            "detail": {"stderr_bytes": len(proc.stderr), "stderr_tail": proc.stderr[-400:]},
        }
    )
    verification = {
        "ok": all(check["ok"] for check in checks),
        "checks": checks,
        "probes": probes,
        "human_followups": ledger.get("human_unconfirmed", []),
        "driver": {"python": sys.version.split()[0], "platform": platform.platform(), "cwd": str(Path.cwd())},
    }
    (target_dir / "verification.json").write_text(json.dumps(verification, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    report = build_report(
        run_dir=target_dir,
        proc=proc,
        trace=trace,
        ledger=ledger,
        worker_result=worker_result,
        verification=verification,
    )
    (target_dir / "report.md").write_text(report, encoding="utf-8")
    artifacts.update({"ok": verification["ok"], "verification": verification, "ledger": ledger, "worker_result": worker_result})
    return artifacts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="File-lock shutdown handoff reviewable experiment")
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_parser = subparsers.add_parser("run", help="spawn the worker and verify the evidence")
    run_parser.add_argument("--out", default=str(DEFAULT_EVIDENCE_DIR), help="run/evidence directory")
    worker_parser = subparsers.add_parser("worker", help="run the staged sequence in this process")
    worker_parser.add_argument("--run-dir", required=True, help="directory for trace and ledger artifacts")
    args = parser.parse_args(argv)

    if args.command == "worker":
        return run_worker(Path(args.run_dir))

    result = run_experiment(Path(args.out))
    print(result.get("stdout", ""), end="")
    print(f"\n[driver] evidence directory: {result['run_dir']}")
    print(f"[driver] report: {Path(result['run_dir']) / 'report.md'}")
    if result["ok"]:
        print("[driver] VERDICT: PASS")
        return 0
    print("[driver] VERDICT: FAIL")
    if result.get("failure"):
        print(f"[driver] failure: {result['failure']}")
    for check in result.get("verification", {}).get("checks", []):
        if not check["ok"]:
            print(f"[driver] failed check: {check['id']} :: {json.dumps(check['detail'], ensure_ascii=False, default=str)}")
    if result.get("stderr"):
        print("[driver] worker stderr tail:\n" + result["stderr"][-2000:])
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
