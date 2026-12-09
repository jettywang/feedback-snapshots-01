"""Offline race oracle for asyncpg pool generation handover (T12).

Drives the REAL ``asyncpg.pool.Pool`` / ``PoolConnectionHolder`` state
machine with a scriptable fake backend (no sockets/PostgreSQL needed).  It
stretches the asynchronous reset completion point and interleaves release
with a waiting acquirer and pool close/retire, then asserts the handover
invariants:

* no acquirer ever receives a proxy whose session is torn down underneath it;
* a shutting/retiring pool fails queued acquirers with a clear error instead
  of handing out an exiting holder;
* a live generation expiry closes the stale session at reset completion and
  recycles the holder via a fresh connection;
* holders never reference a closed connection as live.

Exit code is non-zero if any bad handoff is observed.
"""

from __future__ import annotations

import asyncio
import random
import sys
from typing import Any, Optional

import asyncpg.pool as apg_pool
from asyncpg import connection as apg_connection
from asyncpg import exceptions as apg_exceptions
from asyncpg import protocol as apg_protocol

BAD: list[str] = []
STATS = {"iterations": 0, "bad": 0, "clear_reject": 0, "reacquired": 0}


def bad(msg: str) -> None:
    BAD.append(msg)
    STATS["bad"] += 1
    print(f"[BAD] {msg}", flush=True)


class FakeProtocol:
    def __init__(self) -> None:
        self.queries_count = 0

    def _is_cancelling(self) -> bool:
        return False

    async def _wait_for_cancellation(self, budget: Optional[float]):
        return budget


class FakeCon:
    """Minimal Connection stand-in implementing the pool lifecycle surface."""

    _next_pid = 9000

    def __init__(self, backend: "FakeBackend", side: str) -> None:
        FakeCon._next_pid += 1
        self.pid = FakeCon._next_pid
        self.side = side
        self._backend = backend
        self._protocol = FakeProtocol()
        self._proxy: Any = None
        self._pool_holder = None
        self.closed = False
        self.close_events: list[str] = []

    def _set_proxy(self, proxy: Any) -> None:
        if proxy is not None and self._proxy is not None:
            raise AssertionError("double proxy")
        self._proxy = proxy

    def _on_release(self) -> None:
        pass

    def is_closed(self) -> bool:
        return self.closed

    def get_server_pid(self) -> int:
        return self.pid

    async def _reset(self) -> None:
        self.close_events.append("reset")
        await asyncio.sleep(0)

    async def reset(self, *, timeout: Optional[float] = None) -> None:
        await self._reset()

    async def close(self, *, timeout: Optional[float] = None) -> None:
        self.close_events.append("close-call")
        await asyncio.sleep(0)
        self._do_cleanup("close")

    def terminate(self) -> None:
        self.close_events.append("terminate")
        self._do_cleanup("terminate")

    def _do_cleanup(self, how: str) -> None:
        if self.closed:
            return
        self.closed = True
        self.close_events.append(f"cleanup-{how}")
        holder = self._pool_holder() if self._pool_holder is not None else None
        if holder is not None and holder._con is self:
            holder._release_on_close()


class FakeBackend:
    def __init__(self, side: str) -> None:
        self.side = side
        self.created: list[FakeCon] = []

    async def connect(self, *args: Any, **kwargs: Any) -> FakeCon:
        con = FakeCon(self, self.side)
        self.created.append(con)
        return con


class FakePool(apg_pool.Pool):
    __slots__ = ("_fake_backend",)

    def __init__(
        self, backend: FakeBackend, *args: Any, **kwargs: Any
    ) -> None:
        super().__init__(*args, **kwargs)
        self._fake_backend = backend

    async def _get_new_connection(self):  # type: ignore[override]
        return await self._fake_backend.connect()


def make_pool(
    backend: FakeBackend, max_size: int = 1, *, reset_hook=None
) -> FakePool:
    return FakePool(
        backend,
        "postgres://fake",
        min_size=0,
        max_size=max_size,
        max_queries=50000,
        max_inactive_connection_lifetime=0.0,
        connect=backend.connect,
        reset=reset_hook,
        loop=asyncio.get_event_loop(),
        connection_class=apg_connection.Connection,
        record_class=apg_protocol.Record,
    )


async def init_pool(pool: FakePool) -> None:
    await pool._async__init__()


def proxy_invalidated(proxy: Any) -> Optional[str]:
    if proxy is None:
        return None
    if proxy._con is None:
        return "proxy detached (_con=None) without explicit release"
    con = proxy._con
    if getattr(con, "closed", False):
        return f"proxy wraps closed FakeCon pid={getattr(con, 'pid', '?')}"
    return None


async def scenario_close_race(
    rng: random.Random, iteration: int, use_retire: bool
) -> None:
    STATS["iterations"] += 1
    backend = FakeBackend("old")
    reset_entered = asyncio.Event()
    release_reset = asyncio.Event()
    state = {"armed": False}

    async def slow_reset(con):
        if state["armed"]:
            reset_entered.set()
            await release_reset.wait()

    pool = make_pool(backend, max_size=1, reset_hook=slow_reset)
    await init_pool(pool)
    tasks: list[asyncio.Task] = []
    try:
        async with pool.acquire() as warm:
            assert warm is not None
        state["armed"] = True

        proxy = await pool._acquire(None)
        held_con = proxy._con
        rel_task = asyncio.create_task(pool.release(proxy))
        tasks.append(rel_task)
        await asyncio.wait_for(reset_entered.wait(), 5)

        acq_task = asyncio.create_task(pool._acquire(None))
        tasks.append(acq_task)
        await asyncio.sleep(rng.uniform(0.001, 0.02))

        if use_retire and hasattr(pool, "retire"):
            shutdown_task = asyncio.create_task(pool.retire())
        else:
            shutdown_task = asyncio.create_task(pool.close())
        tasks.append(shutdown_task)
        await asyncio.sleep(rng.uniform(0.001, 0.02))

        release_reset.set()
        for _ in range(rng.randint(1, 8)):
            await asyncio.sleep(rng.uniform(0, 0.005))

        acq_proxy = None
        try:
            acq_proxy = await asyncio.wait_for(acq_task, timeout=3)
        except BaseException as exc:  # noqa: BLE001
            if isinstance(exc, apg_exceptions.InterfaceError):
                STATS["clear_reject"] += 1
            elif isinstance(exc, asyncio.CancelledError):
                pass
            else:
                bad(
                    f"iter {iteration} retire={use_retire}: acquirer error {exc!r}"
                )

        try:
            await asyncio.wait_for(rel_task, timeout=3)
        except BaseException as exc:  # noqa: BLE001
            bad(
                f"iter {iteration} retire={use_retire}: release raised {exc!r}"
            )

        if acq_proxy is not None:
            STATS["reacquired"] += 1
            problem = proxy_invalidated(acq_proxy)
            if problem:
                bad(
                    f"iter {iteration} retire={use_retire}: handed exiting "
                    f"session: {problem} (held pid={held_con.pid})"
                )
            else:
                try:
                    await pool.release(acq_proxy)
                except BaseException as exc:  # noqa: BLE001
                    bad(
                        f"iter {iteration}: release of raced acquirer failed {exc!r}"
                    )

        try:
            await asyncio.wait_for(shutdown_task, timeout=5)
        except BaseException as exc:  # noqa: BLE001
            bad(f"iter {iteration}: shutdown raised {exc!r}")

        await asyncio.sleep(0.02)
        if not pool._closed:
            try:
                await asyncio.wait_for(pool.close(), timeout=3)
            except Exception:  # noqa: BLE001
                pass

        for con in backend.created:
            if not con.closed:
                bad(
                    f"iter {iteration}: FakeCon pid={con.pid} left open after shutdown"
                )
        for ch in pool._holders:
            if ch._con is not None and getattr(ch._con, "closed", False):
                bad(
                    f"iter {iteration}: holder references closed con pid={ch._con.pid}"
                )
    finally:
        release_reset.set()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if not pool._closed:
            try:
                pool.terminate()
            except Exception:
                pass


async def scenario_generation_during_reset(
    rng: random.Random, iteration: int
) -> None:
    """A live pool advances generation while reset is blocked."""
    STATS["iterations"] += 1
    backend = FakeBackend("old")
    entered = asyncio.Event()
    go = asyncio.Event()

    async def slow_reset(con):
        entered.set()
        await go.wait()

    pool = make_pool(backend, max_size=1, reset_hook=slow_reset)
    await init_pool(pool)
    try:
        proxy = await pool._acquire(None)
        old_con = proxy._con
        rel = asyncio.create_task(pool.release(proxy))
        await asyncio.wait_for(entered.wait(), 5)
        await pool.expire_connections()
        go.set()
        await asyncio.wait_for(rel, 3)
        await asyncio.sleep(0.01)
        if not old_con.closed:
            bad(
                f"gen-during-reset iter {iteration}: stale con still open after release"
            )
        async with pool.acquire() as fresh:
            new_con = fresh._con
            if new_con is old_con:
                bad(
                    f"gen-during-reset iter {iteration}: reused stale connection"
                )
            if getattr(new_con, "closed", False):
                bad(f"gen-during-reset iter {iteration}: acquired closed con")
        await pool.close()
    finally:
        if not pool._closed:
            pool.terminate()


async def main() -> int:
    rng = random.Random(20261209)
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 120
    print(f"asyncpg pool module: {apg_pool.__file__}", flush=True)
    for i in range(rounds):
        try:
            await asyncio.wait_for(
                scenario_close_race(rng, i, use_retire=False), timeout=25
            )
            if hasattr(apg_pool.Pool, "retire"):
                await asyncio.wait_for(
                    scenario_close_race(rng, i, use_retire=True), timeout=25
                )
            if i % 5 == 0:
                await asyncio.wait_for(
                    scenario_generation_during_reset(rng, i), timeout=25
                )
        except asyncio.TimeoutError:
            bad(f"iteration {i}: scenario timed out (possible deadlock)")
        except Exception as exc:  # noqa: BLE001
            bad(f"iteration {i}: harness error {exc!r}")
    print("RACE_CHECK_STATS", STATS, flush=True)
    if BAD:
        print(f"RACE_CHECK_FAILED {len(BAD)} bad handoffs", flush=True)
        return 1
    print("RACE_CHECK_OK", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
