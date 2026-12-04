from __future__ import annotations

import asyncio
import itertools
from contextvars import ContextVar
from typing import TYPE_CHECKING, Final

import pytest

from filelock import BaseAsyncFileLock

if TYPE_CHECKING:
    from pathlib import Path

# The backend runs in a shielded inner task, so the requesting job is published here before each acquire.
current_job: Final[ContextVar[object]] = ContextVar("current_job")


class ContendedBackendLock(BaseAsyncFileLock):
    """In-memory async backend whose acquisition is driven entirely by events, never by timed sleeps.

    Hold ownership contract exercised here:

    * a backend does not hold the lock until it assigns ``lock_file_fd``; returning without one only reports the
      lock as contended and the poll loop tries again,
    * once the descriptor is assigned the instance counts as holding the lock even while acquisition has not yet
      returned, so a cancellation landing in that window is responsible for rolling the hold back,
    * every rollback or explicit release goes through ``_release``; nothing else clears the descriptor.
    """

    def __init__(self, lock_file: Path) -> None:
        super().__init__(lock_file, run_in_executor=False)
        self.backend_held: bool = False
        self.backend_granted: Final[asyncio.Event] = asyncio.Event()
        self.acquire_entered: Final[asyncio.Event] = asyncio.Event()
        self.lock_landed: Final[asyncio.Event] = asyncio.Event()
        self.allow_confirmation: Final[asyncio.Event] = asyncio.Event()
        self.release_calls: int = 0
        self.holders: list[object] = []
        self._hold_tokens: Final[itertools.count[int]] = itertools.count()

    async def _acquire(self) -> None:  # ty: ignore[incompatible-method-override]  # coroutine backends are supported
        self.acquire_entered.set()
        # Without the grant the backend returns as a contended flock would: no descriptor, so nothing is held yet.
        if not self.backend_granted.is_set():
            return
        token = next(self._hold_tokens)
        self.holders.append(current_job.get())
        self.backend_held = True
        self._context.lock_file_fd = token + 1
        self.lock_landed.set()
        # The descriptor is already owned here; wait for the event that lets acquisition confirm to its caller.
        await self.allow_confirmation.wait()

    async def _release(self) -> None:  # ty: ignore[incompatible-method-override]  # coroutine backends are supported
        self.release_calls += 1
        self.backend_held = False
        self._context.lock_file_fd = None


@pytest.mark.asyncio
async def test_cancel_before_the_backend_lands_the_lock_lets_the_next_waiter_acquire(tmp_path: Path) -> None:
    lock = ContendedBackendLock(tmp_path / "a")

    async def acquire_first() -> None:
        current_job.set(first_acquire)
        await lock.acquire(poll_interval=0)

    first_acquire = asyncio.create_task(acquire_first())
    await lock.acquire_entered.wait()

    second_started: Final[asyncio.Event] = asyncio.Event()

    async def acquire_next() -> None:
        second_started.set()
        current_job.set(second_acquire)
        await lock.acquire(poll_interval=0)

    second_acquire = asyncio.create_task(acquire_next())
    await second_started.wait()
    await asyncio.sleep(0)
    gate = lock._async_context.transition_gate
    assert len(gate._queue) == 2 and not gate._queue[1].done()
    # The first job has not landed a descriptor, so neither the backend nor the instance records a hold.
    assert (lock.is_locked, lock.backend_held, lock.release_calls, lock.holders) == (False, False, 0, [])

    first_acquire.cancel("cancel before landing")
    with pytest.raises(asyncio.CancelledError) as info:
        await first_acquire
    assert info.value.args == ("cancel before landing",)

    # A pre-landing cancel leaves nothing to release: the backend never owned the lock.
    assert (lock.is_locked, lock.lock_counter, lock.backend_held, lock.release_calls) == (False, 0, False, 0)

    # The next waiter follows the normal admission flow once the backend grants the lock.
    lock.backend_granted.set()
    lock.allow_confirmation.set()
    await second_acquire

    # The second job landed its own descriptor rather than inheriting the canceled job's absent hold.
    assert lock.holders == [second_acquire]
    assert (lock.is_locked, lock.lock_counter, lock.backend_held, lock.release_calls) == (True, 1, True, 0)
    await lock.release()
    assert (lock.is_locked, lock.lock_counter, lock.backend_held, lock.release_calls) == (False, 0, False, 1)


@pytest.mark.asyncio
async def test_cancel_after_landing_but_before_confirmation_rolls_back_for_the_next_waiter(
    tmp_path: Path,
) -> None:
    lock = ContendedBackendLock(tmp_path / "a")

    async def acquire_first() -> None:
        current_job.set(first_acquire)
        await lock.acquire(poll_interval=0)

    first_acquire = asyncio.create_task(acquire_first())
    await lock.acquire_entered.wait()

    second_started: Final[asyncio.Event] = asyncio.Event()

    async def acquire_next() -> None:
        second_started.set()
        current_job.set(second_acquire)
        await lock.acquire(poll_interval=0)

    second_acquire = asyncio.create_task(acquire_next())
    await second_started.wait()
    await asyncio.sleep(0)
    assert len(lock._async_context.transition_gate._queue) == 2

    # Granting the lock lands the descriptor: the backend already holds it although the caller is not confirmed yet.
    lock.backend_granted.set()
    await lock.lock_landed.wait()
    assert lock.holders == [first_acquire]
    assert (lock.is_locked, lock.lock_counter, lock.backend_held, lock.release_calls) == (True, 1, True, 0)

    first_acquire.cancel("cancel after landing")
    lock.allow_confirmation.set()
    with pytest.raises(asyncio.CancelledError) as info:
        await first_acquire
    assert info.value.args == ("cancel after landing",)

    # Cancellation between landing and confirmation owns the rollback and releases the descriptor exactly once.
    assert (lock.is_locked, lock.lock_counter, lock.backend_held, lock.release_calls) == (False, 0, False, 1)

    # The next waiter takes a fresh hold through the ordinary acquire flow, rather than inheriting the rollback.
    await second_acquire
    assert lock.holders == [first_acquire, second_acquire]
    assert (lock.is_locked, lock.lock_counter, lock.backend_held, lock.release_calls) == (True, 1, True, 1)
    await lock.release()
    assert (lock.is_locked, lock.lock_counter, lock.backend_held, lock.release_calls) == (False, 0, False, 2)
