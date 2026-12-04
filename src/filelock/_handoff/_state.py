"""The recoverable state machine driving one ledger's move to the SQLite backend."""

from __future__ import annotations

import json
import os
import time
from contextlib import contextmanager
from enum import Enum
from typing import TYPE_CHECKING, Any, Final

from filelock import FileLock, Timeout

from ._journal import RECORD_PRECHECK, RECORD_TRANSITION, HandoffJournal, HandoffLayout

if TYPE_CHECKING:
    from collections.abc import Callable, Generator


class HandoffState(Enum):
    """Which backend may grant the ledger's lock, and how the handoff can still move."""

    #: The legacy file lock grants. The initial state of every ledger.
    LEGACY = "legacy"
    #: The precheck failed; its cause is the state's basis. The legacy file lock still grants.
    PRECHECK_FAILED = "precheck_failed"
    #: The switch is proposed but not approved. New requests wait; a rollback returns to LEGACY.
    CANDIDATE = "candidate"
    #: The switch is approved. The SQLite backend grants; legacy holds still release the old way.
    SWITCHED = "switched"


class HandoffCoordinator:
    """
    Drives one ledger through precheck, candidacy and the approved switch to the SQLite backend.

    The state and its basis live beside the ledger, so a coordinator that finds them resumes the
    handoff where a previous one left it: a failed precheck can be re-run, a candidacy can be
    approved or rolled back, and an approved switch is final.

    :param ledger: path of the resource the lock protects
    :param guard_timeout: seconds to wait for the transition guard
    :param poll_interval: seconds between re-checks while waiting
    """

    def __init__(
        self,
        ledger: str | os.PathLike[str],
        *,
        guard_timeout: float = 10.0,
        poll_interval: float = 0.05,
    ) -> None:
        self.layout = HandoffLayout(ledger)
        self.journal = HandoffJournal(self.layout)
        self.guard_timeout = guard_timeout
        self.poll_interval = poll_interval

    @contextmanager
    def guarded(self) -> Generator[HandoffJournal]:
        """Serialize state reads, transition writes and journal appends for this ledger."""
        with FileLock(str(self.layout.guard_lock), timeout=self.guard_timeout, is_singleton=False):
            yield self.journal

    @property
    def state(self) -> HandoffState:
        """The persisted state; ``LEGACY`` while no transition ever completed."""
        return HandoffState(self._payload().get("state", HandoffState.LEGACY.value))

    @property
    def basis(self) -> dict[str, Any] | None:  # simplint: ignore[imprecise-annotation]  # JSON is heterogeneous
        """The recorded grounds of the current state, or ``None`` before any transition."""
        return self._payload().get("basis")

    def _payload(self) -> dict[str, Any]:  # simplint: ignore[imprecise-annotation]
        try:
            return json.loads(self.layout.state_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def _write_state(self, state: HandoffState, basis: dict[str, Any]) -> None:  # simplint: ignore[imprecise-annotation]
        payload = {"state": state.value, "basis": basis, "time": time.time()}
        temp = self.layout.state_file.with_name(f"{self.layout.state_file.name}.{os.getpid()}.tmp")
        temp.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        os.replace(temp, self.layout.state_file)

    def run_precheck(self, check: Callable[[HandoffLayout], None] | None = None) -> bool:
        """
        Verify the SQLite backend can grant on this ledger.

        A failure becomes the basis of the ``PRECHECK_FAILED`` state and leaves the legacy backend
        in charge; a success re-arms a failed handoff back to ``LEGACY``.

        :param check: probe to run instead of the default SQLite open-and-grant probe
        :returns: whether the precheck passed
        """
        error: dict[str, str] | None = None
        try:
            (self._default_check if check is None else check)(self.layout)
        except Exception as exc:  # the probe's failure is data: it becomes the recorded basis
            error = {"error": type(exc).__name__, "detail": str(exc)}
        with self.guarded() as journal:
            if self.state not in (HandoffState.LEGACY, HandoffState.PRECHECK_FAILED):
                msg = f"cannot run a precheck from state {self.state.value!r}"
                raise RuntimeError(msg)
            record = journal.append(RECORD_PRECHECK, ok=error is None, detail=error)
            if error is not None:
                self._write_state(HandoffState.PRECHECK_FAILED, {"precheck_seq": record["seq"], **error})
                return False
            if self.state is HandoffState.PRECHECK_FAILED:
                self._write_state(HandoffState.LEGACY, {"precheck_seq": record["seq"]})
            return True

    @staticmethod
    def _default_check(layout: HandoffLayout) -> None:
        # Deferred: sqlite3 is an optional dependency of the package.
        from filelock._sqlite import ReadWriteLock

        lock = ReadWriteLock(str(layout.sqlite_db), is_singleton=False)
        try:
            lock.acquire_write(blocking=False)
            lock.release()
        finally:
            lock.close()

    def propose(self) -> None:
        """
        Enter the candidate phase on the basis of the last passed precheck. New requests now wait
        for the approval or the rollback; holders keep finishing on the legacy backend.

        :raises RuntimeError: the handoff is not in ``LEGACY``, or no precheck has passed
        """
        with self.guarded() as journal:
            if self.state is not HandoffState.LEGACY:
                msg = f"cannot propose a switch from state {self.state.value!r}"
                raise RuntimeError(msg)
            precheck = journal.last_precheck()
            if precheck is None or not precheck["ok"]:
                msg = "cannot propose a switch before a precheck passes"
                raise RuntimeError(msg)
            basis = {"precheck_seq": precheck["seq"]}
            record = journal.append(RECORD_TRANSITION, state=HandoffState.CANDIDATE.value, basis=basis)
            self._write_state(HandoffState.CANDIDATE, {**basis, "transition_seq": record["seq"]})

    def approve(self, timeout: float = -1) -> None:
        """
        Approve the switch once every legacy intent and hold has finished. The drained journal is
        the basis of the ``SWITCHED`` state; new requests then observe the switch and take the
        SQLite backend.

        :param timeout: seconds to wait for the legacy backend to drain; negative waits forever
        :raises RuntimeError: the handoff is not in the candidate phase
        :raises Timeout: a legacy intent or hold is still open at the deadline
        """
        deadline: Final[float | None] = None if timeout < 0 else time.monotonic() + timeout
        while True:
            with self.guarded() as journal:
                if self.state is not HandoffState.CANDIDATE:
                    msg = f"cannot approve a switch from state {self.state.value!r}"
                    raise RuntimeError(msg)
                if not journal.unresolved_legacy():
                    records = journal.records()
                    basis = {
                        "precheck_seq": (self.basis or {}).get("precheck_seq"),
                        "drained_through_seq": records[-1]["seq"] if records else 0,
                    }
                    record = journal.append(RECORD_TRANSITION, state=HandoffState.SWITCHED.value, basis=basis)
                    self._write_state(HandoffState.SWITCHED, {**basis, "transition_seq": record["seq"]})
                    return
            if deadline is not None and time.monotonic() >= deadline:
                raise Timeout(str(self.layout.ledger)) from None
            time.sleep(self.poll_interval)

    def rollback(self, reason: str) -> None:
        """
        Abandon the candidacy and hand the ledger back to the legacy backend, with *reason* as the
        basis. Requests waiting out the candidate phase then acquire the legacy lock.

        :param reason: why the switch is rolled back
        :raises RuntimeError: the handoff is not in the candidate phase
        """
        with self.guarded() as journal:
            if self.state is not HandoffState.CANDIDATE:
                msg = f"cannot roll back a switch from state {self.state.value!r}"
                raise RuntimeError(msg)
            basis = {"reason": reason, "rolled_back_from": HandoffState.CANDIDATE.value}
            record = journal.append(RECORD_TRANSITION, state=HandoffState.LEGACY.value, basis=basis)
            self._write_state(HandoffState.LEGACY, {**basis, "transition_seq": record["seq"]})


__all__ = [
    "HandoffCoordinator",
    "HandoffState",
]
