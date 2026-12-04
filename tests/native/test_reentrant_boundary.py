"""Repeatable regressions for the synchronous reentrant boundary.

A native :class:`~filelock.UnixFileLock` couples two pieces of state: the Python reentrancy bookkeeping
(``lock_counter`` and the held descriptor slot) and the real operating-system descriptor carrying the
``flock``. Every test below drives the lock through its public entry point while an instrumented stand-in
fails at one precise boundary:

* before the lock file is opened the first time (no resource can exist yet);
* after the descriptor and the native lock are held but before the acquisition commits;
* at the final ``os.close`` once the kernel lock is already released.

A second, independent holder competes for the same path in its own thread so the tests answer the question
the contract leaves open after a failure: may the next request keep using the original holder, or must it
rebuild a valid lock state? The operating-system descriptor count is recorded separately from the Python
counter, which lets the stacked-failure cases expose an implementation that only clears its bookkeeping
while leaking the underlying resource.
"""

from __future__ import annotations

import os
import threading
from contextlib import suppress
from errno import EIO
from typing import TYPE_CHECKING, Final, TypedDict

import pytest
from capabilities import CAPABILITIES

from filelock import (
    CloseErrorPolicy,
    Timeout,
    UnixFileLock,
)
from tests.capability_marks import NEEDS_FCNTL
from tests.core.thread_helpers import THREAD_WAIT, WorkerThread
from tests.descriptor_helpers import descriptors_on

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from pytest_mock import MockerFixture
    from typing_extensions import Unpack

_OPEN_ERROR: Final[OSError] = OSError(EIO, "stand-in open failure")
_HOOK_ERROR: Final[RuntimeError] = RuntimeError("stand-in reentrant-state failure")
_CLOSE_ERROR: Final[OSError] = OSError(EIO, "stand-in close failure")

NEEDS_FD_DIRECTORY: Final[pytest.MarkDecorator] = pytest.mark.skipif(
    not CAPABILITIES["fd-directory"], reason="counting the real descriptors needs a /dev/fd view"
)


class _InstrumentedLockOptions(TypedDict, total=False):
    """Keyword options the stand-in forwards to the native lock constructor."""

    close_error_policy: CloseErrorPolicy
    on_acquired: Callable[[int], None]


class InstrumentedUnixFileLock(UnixFileLock):
    """Native lock that keeps an independent ledger of the descriptors the operating system still holds."""

    def __init__(self, lock_file: str | os.PathLike[str], **kwargs: Unpack[_InstrumentedLockOptions]) -> None:
        super().__init__(lock_file, **kwargs)
        # The process-wide os.open patch also observes contender threads on the same path, so the ledger keeps
        # only descriptors opened by the thread that drives this stand-in.
        self._owner_thread = threading.current_thread()
        self.opened_fds: list[int] = []
        self.closed_fds: list[int] = []
        self.open_hooks: list[Callable[[str, int], None]] = []
        self.close_hooks: list[Callable[[int], None]] = []
        self._real_open = os.open
        self._real_close = os.close

    def instrument(self, mocker: MockerFixture) -> None:
        real_open = self._real_open
        real_close = self._real_close
        target = os.fspath(self.lock_file)

        def tracked_open(path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
            for hook in self.open_hooks:
                hook(os.fspath(path), flags)
            fd = real_open(path, flags, mode, dir_fd=dir_fd)
            if os.fspath(path) == target and threading.current_thread() is self._owner_thread:
                self.opened_fds.append(fd)
            return fd

        def tracked_close(fd: int) -> None:
            for hook in self.close_hooks:
                hook(fd)
            if fd in self.opened_fds and fd not in self.closed_fds:
                self.closed_fds.append(fd)
            real_close(fd)

        mocker.patch("os.open", side_effect=tracked_open, autospec=True)
        mocker.patch("os.close", side_effect=tracked_close, autospec=True)

    @property
    def ledger_open_count(self) -> int:
        return len([fd for fd in self.opened_fds if fd not in self.closed_fds])


def _contend_when_held(lock_path: str) -> tuple[WorkerThread, threading.Event]:
    """Start a second local holder that reaches the public entry point while another holder owns the path."""
    acquired = threading.Event()

    def worker() -> None:
        with UnixFileLock(lock_path, timeout=THREAD_WAIT):
            acquired.set()
            acquired.wait(THREAD_WAIT)

    thread = WorkerThread(target=worker, name="reentrant-boundary-contender")
    thread.start()
    # The holder already owns the lock, so the contender must block rather than enter immediately.
    assert not acquired.wait(0.1)
    return thread, acquired


def _release_contender(thread: WorkerThread, acquired: threading.Event) -> None:
    assert acquired.wait(THREAD_WAIT)
    acquired.set()
    thread.join(THREAD_WAIT)
    assert not thread.is_alive()


@NEEDS_FCNTL  # pragma: needs fcntl
def test_same_holder_reentrant_acquire_reuses_one_descriptor(tmp_path: Path, mocker: MockerFixture) -> None:
    lock_path = tmp_path / "reentrant.lock"
    lock = InstrumentedUnixFileLock(lock_path)
    lock.instrument(mocker)

    with lock:
        first_fd = lock._context.lock_file_fd
        assert (lock.is_locked, lock.lock_counter) == (True, 1)
        with lock:
            # Reentry must not open a second descriptor or take the lock again.
            assert (lock.is_locked, lock.lock_counter) == (True, 2)
            assert lock._context.lock_file_fd == first_fd
        assert (lock.is_locked, lock.lock_counter) == (True, 1)

    assert (lock.is_locked, lock.lock_counter) == (False, 0)
    assert lock.opened_fds == [first_fd]
    assert lock.closed_fds == [first_fd]
    assert lock.ledger_open_count == 0

    # The released path is reusable by a later, ordinary reentrant acquire of the same holder.
    with lock:
        assert (lock.is_locked, lock.lock_counter) == (True, 1)
        assert lock._context.lock_file_fd is not None
    assert not lock.is_locked
    assert lock.ledger_open_count == 0


@NEEDS_FCNTL  # pragma: needs fcntl
def test_failure_before_first_open_leaves_no_holder_and_is_contestable(tmp_path: Path, mocker: MockerFixture) -> None:
    lock_path = tmp_path / "before-open.lock"
    lock = InstrumentedUnixFileLock(lock_path)
    lock.instrument(mocker)
    first_attempt = True

    def fail_first_open(path: str, _flags: int) -> None:
        nonlocal first_attempt
        if first_attempt and os.fspath(path) == os.fspath(lock_path):
            first_attempt = False
            raise _OPEN_ERROR

    lock.open_hooks.append(fail_first_open)
    with pytest.raises(OSError, match="stand-in open failure"):
        lock.acquire(timeout=0)

    assert (lock.is_locked, lock.lock_counter) == (False, 0)
    assert lock.opened_fds == []
    assert lock.ledger_open_count == 0

    # Nothing was ever held, so a competing local holder takes the path immediately through the public API.
    contender = UnixFileLock(lock_path, timeout=0)
    with contender:
        assert contender.is_locked
        with pytest.raises(Timeout):
            lock.acquire(blocking=False)
    with lock:
        assert lock.is_locked


@NEEDS_FCNTL  # pragma: needs fcntl
@NEEDS_FD_DIRECTORY
def test_failure_after_handle_acquired_rolls_back_and_reopens_contention(
    tmp_path: Path, mocker: MockerFixture
) -> None:  # pragma: needs fd-directory
    lock_path = tmp_path / "after-handle.lock"
    held_fd: list[int] = []
    thread_box: list[tuple[WorkerThread, threading.Event]] = []
    hook_failed = False

    def fail_after_native_lock(fd: int) -> None:
        nonlocal hook_failed
        if hook_failed:
            return
        hook_failed = True
        # The descriptor is open and flock is already held when the reentrant-state update fails.
        held_fd.append(fd)
        assert lock.is_locked
        # A second local holder reaches the public entry point while this native lock is still held.
        thread_box.append(_contend_when_held(str(lock_path)))
        raise _HOOK_ERROR

    lock = InstrumentedUnixFileLock(lock_path, on_acquired=fail_after_native_lock)
    lock.instrument(mocker)

    with pytest.raises(RuntimeError, match="stand-in reentrant-state failure"):
        lock.acquire(timeout=0)

    thread, acquired = thread_box[0]
    try:
        # Rollback must clear both the Python bookkeeping and the real descriptor.
        assert (lock.is_locked, lock.lock_counter) == (False, 0)
        assert held_fd
        assert lock.closed_fds == held_fd
        assert lock.ledger_open_count == 0
        assert descriptors_on(lock_path.stat()) == 0

        # The kernel lock is gone: the waiting contender now wins instead of timing out.
        _release_contender(thread, acquired)
    finally:
        acquired.set()
        thread.join(THREAD_WAIT)

    with lock:
        assert (lock.is_locked, lock.lock_counter) == (True, 1)
    assert lock.ledger_open_count == 0


@NEEDS_FCNTL  # pragma: needs fcntl
@NEEDS_FD_DIRECTORY
@pytest.mark.parametrize("policy", ["default", "suppress", "raise"])
def test_close_failure_clears_python_state_but_keeps_the_descriptor(
    tmp_path: Path, mocker: MockerFixture, policy: CloseErrorPolicy
) -> None:  # pragma: needs fd-directory
    lock_path = tmp_path / "close-failure.lock"
    lock = InstrumentedUnixFileLock(lock_path, close_error_policy=policy)
    lock.instrument(mocker)
    lock.acquire()
    held_fd = lock._context.lock_file_fd
    assert held_fd is not None

    def fail_lock_close(fd: int) -> None:
        if fd == held_fd:
            raise _CLOSE_ERROR

    lock.close_hooks.append(fail_lock_close)
    if policy == "raise":
        with pytest.raises(OSError, match="stand-in close failure"):
            lock.release()
    else:
        # The default policy treats a post-unlock close error as best-effort and suppresses it.
        lock.release()

    try:
        # flock was released before close ran: the reentrancy counter is zero even though the fd survives.
        assert (lock.is_locked, lock.lock_counter) == (False, 0)
        assert lock.ledger_open_count == 1
        assert descriptors_on(lock_path.stat()) == 1

        # The old hold is gone, so the next request rebuilds a fresh descriptor rather than reusing the leaked fd.
        with lock:
            assert lock.is_locked
            assert lock._context.lock_file_fd != held_fd
        with UnixFileLock(lock_path, timeout=0) as contender:
            assert contender.is_locked
    finally:
        # Return the leaked descriptor to the kernel so the process does not carry it past the test.
        with suppress(OSError):
            lock._real_close(held_fd)


@NEEDS_FCNTL  # pragma: needs fcntl
@NEEDS_FD_DIRECTORY
def test_handle_and_close_failures_stack_without_hiding_the_descriptor(
    tmp_path: Path, mocker: MockerFixture
) -> None:  # pragma: needs fd-directory
    lock_path = tmp_path / "stacked-failure.lock"
    held_fd: list[int] = []

    def fail_after_native_lock(fd: int) -> None:
        held_fd.append(fd)
        raise _HOOK_ERROR

    lock = InstrumentedUnixFileLock(lock_path, close_error_policy="raise", on_acquired=fail_after_native_lock)
    lock.instrument(mocker)

    def fail_rollback_close(fd: int) -> None:
        if fd == held_fd[0]:
            raise _CLOSE_ERROR

    lock.close_hooks.append(fail_rollback_close)
    with pytest.raises(BaseExceptionGroup) as info:
        lock.acquire(timeout=0)

    assert {type(error) for error in info.value.exceptions} == {RuntimeError, OSError}
    try:
        # The Python counter is back to zero, but the real descriptor must not silently vanish from the ledger.
        assert (lock.is_locked, lock.lock_counter) == (False, 0)
        assert lock.opened_fds == held_fd
        assert lock.closed_fds == []
        assert lock.ledger_open_count == 1
        assert descriptors_on(lock_path.stat()) == 1

        # Despite the leaked descriptor, flock was rolled back so another holder can still acquire the path.
        with UnixFileLock(lock_path, timeout=0) as contender:
            assert contender.is_locked
    finally:
        with suppress(OSError):
            lock._real_close(held_fd[0])


@NEEDS_FCNTL  # pragma: needs fcntl
def test_contender_blocks_until_the_holder_releases_then_reuses_the_path(tmp_path: Path) -> None:
    lock_path = tmp_path / "contention-timing.lock"
    holder = UnixFileLock(lock_path)
    holder.acquire()
    thread, acquired = _contend_when_held(str(lock_path))
    try:
        assert not acquired.wait(0.1)

        # A non-blocking request from yet another public-entry holder is refused while the lock is live.
        with pytest.raises(Timeout):
            UnixFileLock(lock_path).acquire(blocking=False)

        holder.release()
        # The contender observes the release as a real, contestable moment rather than reusing the old holder.
        _release_contender(thread, acquired)

        # After the contender leaves, the original holder rebuilds a valid hold from scratch.
        with holder:
            assert (holder.is_locked, holder.lock_counter) == (True, 1)
    finally:
        acquired.set()
        thread.join(THREAD_WAIT)
    assert not holder.is_locked
