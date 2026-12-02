"""Retention engine: layout, phase decisions, concurrency-safe pruning.

Directory layout under the retention root (``PYTEST_RETENTION_ROOT``)::

    <root>/
      sessions/
        <session-id>/                # one directory per pytest invocation
          owner.json                 # ownership + job-holder attribution
          session.lock               # exclusive flock held for process lifetime
          manifest.json              # written at session exit (decision summary)
          cases/
            <case-id>/               # one evidence workspace per test using
              ...                    # the ``evidence_dir`` fixture
              decision.json          # keep/remove decision + reason + holder
              KEEP.txt               # human-readable evidence hand-off note
              failure-<phase>.txt    # captured traceback for failed phases
      sync/                          # marker-driven cross-process barriers
      prune-log.jsonl                # append-only audit of pruning actions
      last-prune-report.json         # newest prune report

The retention rule is deliberately explicit:

* A case directory is kept when the test failed (or errored) in any of the
  three phases ``setup``, ``call`` or ``teardown`` (policy ``failed``).
* Passing case directories are reclaimed at session exit.
* A session that has no retained case is removed entirely at session exit.
* History pruning enforces ``max_sessions`` (hard ceiling on session dirs).
* Pruning never removes a directory that is owned by another OS user or that
  belongs to a still-active process.  Activity is detected with an advisory
  ``flock`` on ``session.lock`` (released by the kernel on exit/crash) plus a
  PID liveness check for unfinished sessions.
"""

from __future__ import annotations

import dataclasses
import fcntl
import getpass
import json
import os
import secrets
import shutil
import socket
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SESSION_DIRNAME = "sessions"
SYNC_DIRNAME = "sync"
LOCK_FILENAME = "session.lock"
OWNER_FILENAME = "owner.json"
MANIFEST_FILENAME = "manifest.json"
DECISION_FILENAME = "decision.json"
KEEP_FILENAME = "KEEP.txt"
PRUNE_LOCK_FILENAME = ".prune.lock"
PRUNE_LOG_FILENAME = "prune-log.jsonl"
LATEST_PRUNE_FILENAME = "last-prune-report.json"

PHASES = ("setup", "call", "teardown")
FAILED_OUTCOMES = {"failed", "error"}

JOB_ID_ENV_VARS = (
    "RETENTION_JOB_ID",
    "BUILD_JOB_ID",
    "CI_JOB_ID",
    "BUILD_ID",
    "JOB_ID",
)
HOLDER_ENV_VARS = (
    "RETENTION_HOLDER",
    "BUILD_HOLDER",
    "CI_JOB_OWNER",
    "BUILD_USER",
    "USER",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def job_holder_info() -> dict[str, Any]:
    """Return the ownership/attribution record for the current process."""
    job_id = next(
        (os.environ[name] for name in JOB_ID_ENV_VARS if os.environ.get(name)),
        f"local-job-{os.getpid()}",
    )
    holder = next(
        (os.environ[name] for name in HOLDER_ENV_VARS if os.environ.get(name)),
        getpass.getuser(),
    )
    related_env = {
        name: os.environ[name]
        for name in ("BUILD_URL", "CI_PIPELINE_URL", "CI_JOB_URL", "BUILD_NUMBER")
        if os.environ.get(name)
    }
    return {
        "job_id": job_id,
        "holder": holder,
        "os_user": getpass.getuser(),
        "uid": os.getuid(),
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "hostname": socket.gethostname(),
        "started_at": utc_now_iso(),
        "started_epoch": time.time(),
        "related_env": related_env,
    }


def write_json_atomic(path: Path, payload: Any) -> None:
    """Write JSON via a temp file + atomic replace (safe for concurrent readers)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    tmp.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp, path)


def append_jsonl(path: Path, entry: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")


def slugify(nodeid: str, max_len: int = 96) -> str:
    """Turn a pytest node id into a filesystem-safe directory name."""
    chars = [ch if (ch.isalnum() or ch in "-_.") else "_" for ch in nodeid]
    slug = "".join(chars).strip("_")
    return slug[-max_len:] if len(slug) > max_len else slug


def pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # The process exists but belongs to another user.
        return True
    except OSError:
        return False
    return True


def lock_is_held(lock_path: Path) -> bool:
    """Return True if some process holds an exclusive flock on ``lock_path``."""
    try:
        handle = lock_path.open("a+")
    except FileNotFoundError:
        return False
    try:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if getattr(exc, "errno", None) in (11, 35):  # EAGAIN / EWOULDBLOCK
                return True
            return False
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        return False
    finally:
        handle.close()


class _FileLock:
    """Blocking exclusive flock used to serialize pruning across processes."""

    def __init__(self, path: Path):
        self.path = path
        self._handle: Any = None

    def __enter__(self) -> "_FileLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = self.path.open("a+")
        fcntl.flock(self._handle.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
        finally:
            self._handle.close()
            self._handle = None


@dataclasses.dataclass
class CaseRecord:
    """Per-test evidence workspace and the phase outcomes observed for it."""

    nodeid: str
    case_dir: Path
    phases: dict[str, str] = dataclasses.field(default_factory=dict)
    longrepr: dict[str, str] = dataclasses.field(default_factory=dict)
    decision: str | None = None
    reason: str | None = None
    removed: bool = False
    removal_error: str | None = None

    def failed_phases(self) -> list[str]:
        return [phase for phase in PHASES if self.phases.get(phase) in FAILED_OUTCOMES]


@dataclasses.dataclass
class SessionHandle:
    root: "RetentionRoot"
    session_id: str
    path: Path
    owner: dict[str, Any]
    lock_handle: Any

    def close_lock(self) -> None:
        if self.lock_handle is not None:
            try:
                fcntl.flock(self.lock_handle.fileno(), fcntl.LOCK_UN)
            finally:
                self.lock_handle.close()
                self.lock_handle = None


class RetentionRoot:
    """Manages the retention tree and the concurrency-safe history cap."""

    def __init__(self, root: str | Path, max_sessions: int = 5):
        self.root = Path(root)
        self.sessions_dir = self.root / SESSION_DIRNAME
        self.sync_dir = self.root / SYNC_DIRNAME
        self.max_sessions = max(1, int(max_sessions))
        self.sessions_dir.mkdir(parents=True, exist_ok=True)
        self.sync_dir.mkdir(parents=True, exist_ok=True)

    def create_session(self, holder: dict[str, Any] | None = None) -> SessionHandle:
        holder_info = holder or job_holder_info()
        session_id = (
            f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')}"
            f"-{os.getpid()}-{secrets.token_hex(3)}"
        )
        path = self.sessions_dir / session_id
        (path / "cases").mkdir(parents=True, exist_ok=True)
        owner = {"session_id": session_id, **holder_info}
        write_json_atomic(path / OWNER_FILENAME, owner)
        lock_handle = (path / LOCK_FILENAME).open("a+")
        # Held open for the whole pytest process lifetime; the kernel releases
        # the flock even if the process is killed with SIGKILL.
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return SessionHandle(root=self, session_id=session_id, path=path, owner=owner,
                              lock_handle=lock_handle)

    def classify_session(self, path: Path,
                         current_session_id: str | None = None) -> dict[str, Any]:
        owner: dict[str, Any] | None = None
        owner_path = path / OWNER_FILENAME
        if owner_path.is_file():
            try:
                owner = json.loads(owner_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                owner = None

        lock_path = path / LOCK_FILENAME
        held = lock_is_held(lock_path) if lock_path.is_file() else False

        pid = int(owner.get("pid", -1)) if owner else -1
        alive = pid_is_alive(pid) if pid > 0 else False

        try:
            stat_result = path.stat()
            owned_by_current_user = stat_result.st_uid == os.getuid()
        except FileNotFoundError:
            owned_by_current_user = False

        finished = (path / MANIFEST_FILENAME).is_file()
        # A lock held is the authoritative liveness signal for our sessions.
        # The PID fallback only protects an *unfinished* session whose owner
        # process is still alive (e.g. a session created but not yet finalized).
        active = held or (alive and owner is not None and not finished)

        reasons: list[str] = []
        if path.name == current_session_id:
            reasons.append("current_session")
        if held:
            reasons.append("active_lock")
        elif alive and owner is not None and not finished:
            reasons.append("owner_pid_alive")
        if not owned_by_current_user:
            reasons.append("foreign_owner_uid")

        age_key = float(owner.get("started_epoch", 0.0)) if owner else 0.0
        if not age_key:
            try:
                age_key = path.stat().st_mtime
            except FileNotFoundError:
                age_key = 0.0

        return {
            "session_id": path.name,
            "path": str(path),
            "owner": owner,
            "owned_by_current_user": owned_by_current_user,
            "lock_held": held,
            "owner_pid_alive": alive,
            "finished": finished,
            "active": active,
            "protected": active or not owned_by_current_user,
            "protect_reasons": reasons,
            "age_key": age_key,
        }

    def _safe_rmtree(self, path: Path) -> None:
        sessions_root = self.sessions_dir.resolve()
        target = path.resolve()
        if target != sessions_root and sessions_root not in target.parents:
            raise ValueError(f"refusing to delete path outside {sessions_root}: {target}")
        shutil.rmtree(target)

    def prune_sessions(self, current_session_id: str | None = None,
                       max_sessions: int | None = None) -> dict[str, Any]:
        """Enforce the session-count cap.

        Under the global prune lock so two jobs finishing simultaneously make
        a single consistent decision.  Only unprotected, current-user-owned
        session directories are eligible; the oldest are evicted first.
        """
        cap = int(self.max_sessions if max_sessions is None else max_sessions)
        cap = max(1, cap)
        with _FileLock(self.root / PRUNE_LOCK_FILENAME):
            paths = [
                path for path in self.sessions_dir.iterdir()
                if path.is_dir() and not path.name.startswith(".")
            ]
            classified = [self.classify_session(path, current_session_id) for path in paths]
            total_before = len(classified)
            need_remove = max(0, total_before - cap)

            eligible = [item for item in classified if not item["protected"]]
            eligible.sort(key=lambda item: (item["age_key"], item["session_id"]))

            removed: list[dict[str, Any]] = []
            errors: list[dict[str, Any]] = []
            for candidate in eligible:
                if len(removed) >= need_remove:
                    break
                target = Path(candidate["path"])
                try:
                    self._safe_rmtree(target)
                except OSError as exc:
                    errors.append({
                        "session_id": candidate["session_id"],
                        "path": candidate["path"],
                        "error": str(exc),
                    })
                    continue
                entry = {
                    "session_id": candidate["session_id"],
                    "path": candidate["path"],
                    "age_key": candidate["age_key"],
                    "removed_at": utc_now_iso(),
                }
                removed.append(entry)
                append_jsonl(self.root / PRUNE_LOG_FILENAME, {"event": "prune_remove", **entry})

            protected = [
                {
                    "session_id": item["session_id"],
                    "path": item["path"],
                    "reasons": item["protect_reasons"],
                    "active": item["active"],
                    "owned_by_current_user": item["owned_by_current_user"],
                }
                for item in classified if item["protected"]
            ]
            eligible_ids = {item["session_id"] for item in eligible}
            removed_ids = {item["session_id"] for item in removed}
            kept_eligible = sorted(eligible_ids - removed_ids)

            remaining = sorted(
                path.name for path in self.sessions_dir.iterdir() if path.is_dir()
            )
            report = {
                "at": utc_now_iso(),
                "root": str(self.root),
                "cap": cap,
                "total_before": total_before,
                "need_remove": need_remove,
                "removed_count": len(removed),
                "removed": removed,
                "protected": protected,
                "kept_eligible": kept_eligible,
                "errors": errors,
                "remaining": remaining,
                "cap_reachable": len(removed) == need_remove,
            }
            write_json_atomic(self.root / LATEST_PRUNE_FILENAME, report)
            append_jsonl(self.root / PRUNE_LOG_FILENAME, {
                "event": "prune_report",
                "at": report["at"],
                "cap": cap,
                "total_before": total_before,
                "removed_count": len(removed),
                "protected_count": len(protected),
                "cap_reachable": report["cap_reachable"],
            })
            return report


def decide_case(rec: CaseRecord, policy: str) -> tuple[bool, str | None]:
    """Return ``(keep, reason)`` for a case under the configured policy."""
    failed = rec.failed_phases()
    if policy == "all":
        return True, f"failure_in_{failed[0]}" if failed else "retained_by_policy_all"
    if policy == "none":
        return False, None
    # Default policy "failed": only spaces with real phase failures survive.
    if failed:
        return True, f"failure_in_{failed[0]}"
    return False, None


KEEP_NOTE_TEMPLATE = """\
This temporary test workspace is RETAINED for the current regression job holder.

Reason: {reason}
Pytest node: {nodeid}
Failed phase(s): {failed_phases}
Job id:      {job_id}
Job holder:  {holder}
OS user:     {os_user}
Host:        {hostname}
Session pid: {pid}
Session:     {session_id}
Retained at: {decided_at}

Inspect the evidence files in this directory (and failure-<phase>.txt traces),
then remove the whole session directory once the investigation is finished.
Do NOT let concurrent collection jobs clean this directory: it is owned by an
active job until this session exits.
"""


def finalize_session(session: SessionHandle, records: list[CaseRecord],
                     policy: str, exitstatus: int) -> dict[str, Any]:
    """Apply per-case keep/remove decisions and write session manifest.

    Returns the manifest.  When the session ends up with zero retained cases
    under the ``failed``/``none`` policies the whole session directory is
    removed after appending a compact line to ``session-log.jsonl``.
    """
    decided_at = utc_now_iso()
    case_summaries: list[dict[str, Any]] = []
    kept_count = 0
    removed_case_count = 0

    for rec in records:
        keep, reason = decide_case(rec, policy)
        rec.decision = "keep" if keep else "remove"
        rec.reason = reason

        if keep:
            kept_count += 1
            decision_payload = {
                "nodeid": rec.nodeid,
                "decision": "keep",
                "reason": reason,
                "failed_phases": rec.failed_phases(),
                "phase_outcomes": dict(rec.phases),
                "policy": policy,
                "job_id": session.owner.get("job_id"),
                "holder": session.owner.get("holder"),
                "os_user": session.owner.get("os_user"),
                "hostname": session.owner.get("hostname"),
                "pid": session.owner.get("pid"),
                "session_id": session.session_id,
                "decided_at": decided_at,
                "case_dir": str(rec.case_dir),
            }
            write_json_atomic(rec.case_dir / DECISION_FILENAME, decision_payload)
            note = KEEP_NOTE_TEMPLATE.format(
                reason=reason or "unknown",
                nodeid=rec.nodeid,
                failed_phases=", ".join(rec.failed_phases()) or "(none)",
                job_id=session.owner.get("job_id", ""),
                holder=session.owner.get("holder", ""),
                os_user=session.owner.get("os_user", ""),
                hostname=session.owner.get("hostname", ""),
                pid=session.owner.get("pid", ""),
                session_id=session.session_id,
                decided_at=decided_at,
            )
            (rec.case_dir / KEEP_FILENAME).write_text(note, encoding="utf-8")
            for phase, traceback_text in rec.longrepr.items():
                (rec.case_dir / f"failure-{phase}.txt").write_text(
                    f"Phase: {phase}\nNode: {rec.nodeid}\n\n{traceback_text}\n",
                    encoding="utf-8",
                )
        else:
            try:
                shutil.rmtree(rec.case_dir)
                rec.removed = True
                removed_case_count += 1
            except OSError as exc:
                # If we cannot reclaim a directory, conservatively keep it and
                # record why so the holder can investigate the cleanup failure.
                rec.removal_error = str(exc)
                rec.decision = "keep_after_remove_error"
                kept_count += 1
                write_json_atomic(rec.case_dir / DECISION_FILENAME, {
                    "nodeid": rec.nodeid,
                    "decision": "keep",
                    "reason": "case_cleanup_failed",
                    "removal_error": str(exc),
                    "decided_at": decided_at,
                })

        case_summaries.append({
            "nodeid": rec.nodeid,
            "case_dir": str(rec.case_dir),
            "decision": rec.decision,
            "reason": rec.reason,
            "failed_phases": rec.failed_phases(),
            "phase_outcomes": dict(rec.phases),
            "removed": rec.removed,
            "removal_error": rec.removal_error,
        })

    manifest = {
        "session_id": session.session_id,
        "owner": session.owner,
        "exitstatus": exitstatus,
        "policy": policy,
        "finalized_at": utc_now_iso(),
        "counts": {
            "cases_total": len(records),
            "cases_kept": kept_count,
            "cases_removed": removed_case_count,
        },
        "cases": case_summaries,
    }
    write_json_atomic(session.path / MANIFEST_FILENAME, manifest)
    append_jsonl(session.root.root / "session-log.jsonl", {
        "event": "session_finalized",
        "session_id": session.session_id,
        "job_id": session.owner.get("job_id"),
        "holder": session.owner.get("holder"),
        "exitstatus": exitstatus,
        "policy": policy,
        "cases_total": len(records),
        "cases_kept": kept_count,
        "cases_removed": removed_case_count,
        "session_dir": str(session.path),
        "session_dir_retained": kept_count > 0,
        "at": manifest["finalized_at"],
    })

    session_retained = kept_count > 0
    if not session_retained:
        # Nothing worth investigating in this session: release the lock and
        # remove the whole session directory.  The session-log line above is
        # the durable record that it ran.
        session.close_lock()
        try:
            session.root._safe_rmtree(session.path)
        except OSError:
            # Leave the directory if removal fails; the cap pruner will retry
            # once the process is gone and the lock is released.
            session_retained = True
            manifest["session_dir_retained"] = True
            write_json_atomic(session.path / MANIFEST_FILENAME, manifest)
        else:
            manifest["session_dir_retained"] = False
    else:
        manifest["session_dir_retained"] = True

    return manifest
