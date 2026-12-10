"""WAL notification sinks.

A notifier is the "notification script" invoked from inside the APSW WAL hook
while SQLite is finishing a commit.  Sinks must be idempotent on
``request_id`` because recovery and notification retries may redeliver the same
event.  A failing sink raises :class:`NotificationError`; the service records
that as ``COMMITTED_NOTIFY_FAILED`` without rolling back the committed write.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Iterable, Protocol

from .state import NotificationEvent


class NotificationError(RuntimeError):
    """The WAL notification side effect failed."""


class Notifier(Protocol):
    def notify(self, event: NotificationEvent) -> None:
        """Deliver one notification.  Raise :class:`NotificationError` on failure."""


class InMemoryNotifier:
    """Deterministic in-process sink used by tests and latency benchmarks.

    ``fail_once`` request ids fail their first delivery and succeed afterwards
    (modelling the one-off notification fault in the incident).  ``fail_always``
    ids fail every delivery (modelling a persistently broken notification
    script).
    """

    def __init__(
        self,
        *,
        fail_once: Iterable[str] = (),
        fail_always: Iterable[str] = (),
        error_message: str = "notification script failed",
    ) -> None:
        self.events: list[NotificationEvent] = []
        self.delivered: set[str] = set()
        self._fail_once: set[str] = set(fail_once)
        self._fail_always: set[str] = set(fail_always)
        self._error_message = error_message
        self._lock = threading.Lock()

    def notify(self, event: NotificationEvent) -> None:
        with self._lock:
            self.events.append(event)
            request_id = event.request_id
            if request_id in self._fail_always:
                raise NotificationError(
                    f"{self._error_message} for request {request_id} (persistent)"
                )
            if request_id in self._fail_once:
                self._fail_once.discard(request_id)
                raise NotificationError(
                    f"{self._error_message} for request {request_id} (injected first failure)"
                )
            self.delivered.add(request_id)


class JsonlNotifier:
    """Append-only, idempotent JSON-lines notification log.

    The log is durable across processes, so a request whose WAL hook delivered
    before a hard crash is recognised as already delivered when recovery runs.
    """

    def __init__(self, path: str | os.PathLike[str], *, fail_ids: Iterable[str] = ()) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seen: set[str] = set()
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                request_id = record.get("request_id")
                if isinstance(request_id, str):
                    self._seen.add(request_id)
        self._fail_ids: set[str] = set(fail_ids)
        self._lock = threading.Lock()

    def notify(self, event: NotificationEvent) -> None:
        with self._lock:
            if event.request_id in self._fail_ids:
                raise NotificationError(
                    f"notification log sink refuses request {event.request_id}"
                )
            if event.request_id in self._seen:
                return
            record = {
                "request_id": event.request_id,
                "biz_key": event.biz_key,
                "amount": event.amount,
                "dbname": event.dbname,
                "wal_frames": event.wal_frames,
                "ts": event.at or time.time(),
            }
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
                handle.flush()
            self._seen.add(event.request_id)

    def records(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
        return out


class CommandNotifier:
    """Run an external notification script per event.

    The command is an argv list; the request id, business key and amount are
    appended as positional arguments.  A non-zero exit or timeout raises
    :class:`NotificationError`, exactly like a failing notification script in
    production.  This sink is intentionally not used in the P99 benchmark
    because process spawn dominates the measured write path.
    """

    def __init__(
        self,
        argv: list[str],
        *,
        timeout_seconds: float = 10.0,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> None:
        if not argv:
            raise ValueError("argv must not be empty")
        self.argv = list(argv)
        self.timeout_seconds = timeout_seconds
        self.env = env
        self.cwd = cwd

    def notify(self, event: NotificationEvent) -> None:
        command = [
            *self.argv,
            event.request_id,
            event.biz_key,
            str(event.amount),
            str(event.wal_frames),
        ]
        try:
            completed = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self.timeout_seconds,
                env=self.env,
                cwd=self.cwd,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise NotificationError(
                f"notification script timed out after {self.timeout_seconds}s"
            ) from exc
        except OSError as exc:
            raise NotificationError(f"notification script could not start: {exc}") from exc
        if completed.returncode != 0:
            stderr = completed.stderr.decode("utf-8", "replace").strip()[:300]
            raise NotificationError(
                f"notification script exited {completed.returncode} for "
                f"{event.request_id}: {stderr}"
            )
