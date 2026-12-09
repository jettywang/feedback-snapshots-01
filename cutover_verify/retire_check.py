"""Deterministic checks for Pool.retire() handover semantics (T12).

Uses the fake backend from race_check (real Pool state machine, no sockets).
"""

import asyncio
import sys

import race_check as rc


async def main() -> int:
    failures: list[str] = []

    # --- Idle reclaimed immediately; leased session survives until release.
    backend = rc.FakeBackend("old")
    pool = rc.make_pool(backend, max_size=2)
    await rc.init_pool(pool)
    try:
        # Warm both holder slots with distinct live connections by checking
        # both out before returning either to the LIFO queue.
        w1 = await pool._acquire(None)
        w2 = await pool._acquire(None)
        c1_warm = w1._con
        c2_warm = w2._con
        assert c1_warm is not c2_warm
        await pool.release(w1)
        await pool.release(w2)

        # Lease one slot; the other stays idle in the queue.
        leased = await pool._acquire(None)
        leased_con = leased._con
        idle_holder = next(h for h in pool._holders if h._in_use is None)
        idle_con = idle_holder._con
        assert idle_con is not None and not idle_con.closed

        await pool.retire()

        if not idle_con.closed:
            failures.append("idle connection not closed by retire()")
        if leased_con.closed:
            failures.append("leased connection was closed by retire()")
        if pool.get_size() != 1:
            failures.append(
                f"expected pool size 1 during lease, got {pool.get_size()}"
            )
        try:
            await pool._acquire(None)
            failures.append("acquire after retire did not fail")
        except rc.apg_exceptions.InterfaceError:
            pass

        await pool.release(leased)
        await asyncio.wait_for(pool.close(), timeout=5)
        if not leased_con.closed:
            failures.append("leased connection not closed after release+close")
        if not pool._closed:
            failures.append("pool not marked closed")
    finally:
        if not pool._closed:
            pool.terminate()

    # --- Retire with zero leases closes everything and is idempotent.
    backend2 = rc.FakeBackend("new")
    pool2 = rc.make_pool(backend2, max_size=3)
    await rc.init_pool(pool2)
    try:
        async with pool2.acquire() as w:
            assert w is not None
        await pool2.retire()
        await pool2.retire()  # second call awaits the drain, must not raise
        await asyncio.sleep(0.05)
        if not pool2._closed:
            failures.append("retire() without leases did not close pool")
        if any(not c.closed for c in backend2.created):
            failures.append("not all connections closed after retire")
    finally:
        if not pool2._closed:
            pool2.terminate()

    if failures:
        for f in failures:
            print("[RETIRE_BAD]", f, flush=True)
        print("RETIRE_CHECK_FAILED", len(failures), flush=True)
        return 1
    print("RETIRE_CHECK_OK", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
