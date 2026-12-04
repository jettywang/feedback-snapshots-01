"""A lock routing each acquisition to the backend the ledger's handoff currently approves."""

from __future__ import annotations

import os
import threading
import time
import uuid
from types import TracebackType

from filelock import Timeout
from filelock._soft import SoftFileLock

from ._journal import RECORD_ABORT, RECORD_ACQUIRE, RECORD_INTENT, RECORD_RELEASE, Backend
from ._state import HandoffCoordinator, HandoffState


class _Hold:
    __slots__ = ("backend", "grant", "lock")

    def __init__(self, backend: Backend, grant: str, lock: object) -> None:
        self.backend = backend
        self.grant = grant
        self.lock = lock


class HandoffGrant:
    """Context manager that releases the hold whose acquisition returned it."""

    def __init__(self, lock: HandoffFileLock) -> None:
        self._lock = lock

    def __enter__(self) -> HandoffFileLock:
        return self._lock

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._lock.release()


class HandoffFileLock:
    """
    Routes every acquisition to the backend the ledger's handoff state approves: the legacy file
    lock before the switch, the SQLite database lock after it. While the handoff is in its
    candidate phase, a new acquisition waits for the approval or the rollback instead of taking
    either backend.

    Each hold releases through the backend that granted it, so a job that entered on the legacy
    backend finishes the old way even when the switch completes while it holds the lock.

    :param ledger: path of the resource the lock protects
    :param timeout: default wait in seconds, including time spent waiting out the candidate phase.
        A negative value waits indefinitely.
    :param blocking: whether to wait when the lock or the handoff decision is unavailable
    :param poll_interval: seconds between re-checks while waiting out the candidate phase
    """

    def __init__(
        self,
        ledger: str | os.PathLike[str],
        timeout: float = -1,
        *,
        blocking: bool = True,
        poll_interval: float = 0.05,
    ) -> None:
        self._coordinator = HandoffCoordinator(ledger, poll_interval=poll_interval)
        self._timeout = timeout
        self._blocking = blocking
        self._poll_interval = poll_interval
        self._holds: list[_Hold] = []
        self._holder = f"{os.getpid()}:{threading.get_ident()}:{uuid.uuid4().hex[:8]}"

    @property
    def coordinator(self) -> HandoffCoordinator:
        """The coordinator driving this ledger's handoff."""
        return self._coordinator

    @property
    def is_locked(self) -> bool:
        """Whether this instance holds at least one level."""
        return bool(self._holds)

    @property
    def held_backends(self) -> list[str]:
        """The granting backend of each held level, innermost last."""
        return [hold.backend for hold in self._holds]

    def acquire(self, timeout: float | None = None, *, blocking: bool | None = None) -> HandoffGrant:
        """
        Acquire the lock on the backend the handoff currently approves.

        :param timeout: wait in seconds, or ``None`` for the instance default
        :param blocking: whether to wait, or ``None`` for the instance default
        :returns: a context manager that releases this hold
        :raises Timeout: the handoff stayed undecided or the backend stayed contended past the deadline
        """
        timeout = self._timeout if timeout is None else timeout
        blocking = self._blocking if blocking is None else blocking
        deadline = None if timeout < 0 else time.monotonic() + timeout
        while True:
            with self._coordinator.guarded() as journal:
                state = self._coordinator.state
                if state is not HandoffState.CANDIDATE:
                    backend: Backend = "sqlite" if state is HandoffState.SWITCHED else "legacy"
                    intent = None
                    if backend == "legacy":
                        # Announced under the guard, so an approval either sees this intent and
                        # waits for it, or ran first and routed this acquisition to SQLite.
                        intent = uuid.uuid4().hex
                        journal.append(RECORD_INTENT, intent=intent, backend=backend, holder=self._holder)
                    break
            if not blocking or (deadline is not None and time.monotonic() >= deadline):
                raise Timeout(str(self._coordinator.layout.ledger)) from None
            time.sleep(self._poll_interval)
        remaining = -1 if deadline is None else max(deadline - time.monotonic(), 0.0)
        grant = uuid.uuid4().hex
        try:
            lock = self._acquire_backend(backend, remaining, blocking=blocking)
        except BaseException:
            if intent is not None:
                with self._coordinator.guarded() as journal:
                    journal.append(RECORD_ABORT, intent=intent)
            raise
        with self._coordinator.guarded() as journal:
            journal.append(RECORD_ACQUIRE, grant=grant, backend=backend, intent=intent, holder=self._holder)
        self._holds.append(_Hold(backend, grant, lock))
        return HandoffGrant(self)

    def _acquire_backend(self, backend: Backend, timeout: float, *, blocking: bool) -> object:
        layout = self._coordinator.layout
        if backend == "legacy":
            lock = SoftFileLock(str(layout.legacy_lock), is_singleton=False)
            lock.acquire(timeout=timeout, blocking=blocking)
            return lock
        # Deferred: sqlite3 is an optional dependency of the package.
        from filelock._sqlite import ReadWriteLock

        lock = ReadWriteLock(str(layout.sqlite_db), is_singleton=False)
        try:
            lock.acquire_write(timeout=timeout, blocking=blocking)
        except BaseException:
            lock.close()
            raise
        return lock

    def release(self) -> None:
        """
        Release the most recent hold through the backend that granted it, then record the release
        so an approval can see the legacy backend drain.

        :raises RuntimeError: this instance holds no level
        """
        try:
            hold = self._holds.pop()
        except IndexError:
            msg = f"Cannot release a lock on {self._coordinator.layout.ledger} that is not held"
            raise RuntimeError(msg) from None
        try:
            hold.lock.release()  # type: ignore[attr-defined]  # both backends expose release()
        finally:
            if hold.backend == "sqlite":
                hold.lock.close()  # type: ignore[attr-defined]  # ReadWriteLock exposes close()
        with self._coordinator.guarded() as journal:
            journal.append(RECORD_RELEASE, grant=hold.grant, backend=hold.backend)

    def close(self) -> None:
        """Release every remaining hold. Safe to call when nothing is held."""
        while self._holds:
            self.release()

    def __enter__(self) -> HandoffFileLock:
        self.acquire()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.release()


__all__ = [
    "HandoffFileLock",
    "HandoffGrant",
]
