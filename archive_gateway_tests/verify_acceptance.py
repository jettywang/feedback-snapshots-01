"""End-to-end acceptance check for the dual-route archive gateway.

Run with the project environment::

    python -m archive_gateway_tests.verify_acceptance

It reproduces the incident and asserts every acceptance criterion:

1. a healthy download spanning routing switches arrives whole and matches
   its manifest SHA-256 (response head + tail framing verified),
2. a cancelled read releases its quota slot and stays out of the limiter,
3. healthy small-request P99 stays within 1.15x of an unloaded baseline even
   while the large-download lane is fully parked,
4. after three tighten/loosen switches temporary memory does not grow,
5. filesystem calls are audited (open/getmember/read/close).
"""

from __future__ import annotations

import gc
import hashlib
import statistics
import tempfile
import time
from pathlib import Path

import anyio
from litestar.testing import AsyncTestClient

from archive_gateway.app import create_app
from archive_gateway.build_data import build
from archive_gateway.envelope import parse_envelope

P99_TOLERANCE = 1.15
SWITCH_CYCLES = 3


def rss_bytes() -> int:
    import resource

    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024


async def _collect_stream(client, url: str):
    async with client.stream("GET", url) as response:
        body = b"".join([chunk async for chunk in response.aiter_bytes()])
    return response, body


async def _switch(client, mode: str) -> None:
    await client.post("/admin/mode", json={"mode": mode})


async def _wait_until(predicate, *, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        await anyio.sleep(0.05)
    return False


async def _park_backend_slot(backend, member: str):
    """Hold one large-lane slot directly on the backend, bypassing the
    test HTTP client's serial request portal. The first chunk is delivered,
    then the read parks on the backend's blocking gate until drained."""
    scope = anyio.CancelScope()
    with scope:
        stream = await backend.open_member(
            member, kind="large", generation=0, cancel_scope=scope
        )
        try:
            await stream.read_chunk()
            await stream.read_all()
        except anyio.get_cancelled_exc_class():
            pass
        finally:
            await stream.aclose(cancelled=scope.cancel_called)


async def _measure_p99(client, names: list[str], count: int) -> float:
    """P99 latency of healthy small reads over one measurement round.

    Garbage collection is paused for the window so an unrelated collector
    sweep cannot be mistaken for a routing-induced regression.
    """
    gc.collect()
    gc.disable()
    try:
        latencies: list[float] = []
        for index in range(count):
            name = names[index % len(names)]
            start = time.perf_counter()
            response = await client.get(f"/small/{name}")
            latencies.append(time.perf_counter() - start)
            if response.status_code != 200:
                raise RuntimeError(f"small request returned {response.status_code}")
        return statistics.quantiles(latencies, n=100)[98]
    finally:
        gc.enable()


async def _median_p99(client, names: list[str], count: int, rounds: int) -> float:
    return statistics.median(
        [await _measure_p99(client, names, count) for _ in range(rounds)]
    )


async def main() -> int:
    failures: list[str] = []
    workdir = Path(tempfile.mkdtemp(prefix="gateway-accept-"))
    build(workdir, large_mb=4, small_count=30, small_kb=4)
    app = create_app(data_dir=str(workdir), large_quota=4, small_quota=16)
    backend_a = app.state["gateway"].backends["a"]

    async with AsyncTestClient(app=app) as client:
        # Pin routing to backend a so injected pressure is deterministic.
        await _switch(client, "a")
        manifest = (await client.get("/manifest")).json()
        small_names = sorted(key for key in manifest if key.startswith("small/"))
        assert small_names, "test archive has no small members"

        # -- 1. small-request P99 baseline (unloaded) --------------------
        # Warm up caches/threads, then take several rounds and use the
        # median P99 so a single cold-start outlier cannot dominate.
        sample_count = 150
        await _measure_p99(client, small_names, 50)
        baseline_p99 = await _median_p99(client, small_names, sample_count, rounds=5)

        # -- 2. healthy download survives concurrent routing switches ---
        # No blocking gate: the read pins its backend snapshot at dispatch.
        async def switch_mid_download():
            await anyio.sleep(0.01)
            for mode in ("a", "both", "b", "both"):
                await _switch(client, mode)

        async with anyio.create_task_group() as tg:
            tg.start_soon(switch_mid_download)
            response, raw = await _collect_stream(client, "/files/large.bin")

        envelope = parse_envelope(raw)
        expected = manifest["large.bin"]
        head_ok = raw.startswith(b"GW1\n")
        tail_ok = raw.rstrip().endswith(b"}") and b'"sha256"' in raw
        digest_ok = (
            len(envelope.body) == expected["size"]
            and hashlib.sha256(envelope.body).hexdigest() == expected["sha256"]
            and envelope.sha256 == expected["sha256"]
        )
        print(
            f"[1] download across switches: status={response.status_code} "
            f"head={head_ok} tail={tail_ok} digest_match={digest_ok} "
            f"pinned_backend={envelope.backend} generation={envelope.generation}"
        )
        if not (response.status_code == 200 and head_ok and tail_ok and digest_ok):
            failures.append("healthy download was incomplete or mis-framed")

        # -- 3. cancelled reads free quota -------------------------------
        # Park after the first chunk so reads hold slots but remain open.
        backend_a.block_reads()

        async with anyio.create_task_group() as tg:
            for _ in range(backend_a.large_quota):
                tg.start_soon(_park_backend_slot, backend_a, "large.bin")
            # Wait until every large slot is actually occupied before draining.
            filled = await _wait_until(
                lambda: backend_a.large_limiter.borrowed_tokens >= backend_a.large_quota,
                timeout=10.0,
            )
            borrowed_full = backend_a.large_limiter.borrowed_tokens
            drain = await client.post("/admin/drain", json={"backend": "a"})
            cancelled_count = len(drain.json()["cancelled"])
            await anyio.sleep(0.3)
            tg.cancel_scope.cancel()
        backend_a.unblock_reads()
        freed = backend_a.large_limiter.borrowed_tokens == 0
        print(
            f"[2] cancellation: all_slots_filled={filled} "
            f"full_borrowed={borrowed_full} "
            f"cancelled={cancelled_count} borrowed_after={backend_a.large_limiter.borrowed_tokens}"
        )
        if not (filled and borrowed_full == backend_a.large_quota and cancelled_count and freed):
            failures.append("cancelled reads kept occupying quota")

        # -- 4. small requests unaffected while large lane is parked -----
        backend_a.block_reads()
        loaded_rounds: list[float] = []

        async with anyio.create_task_group() as tg:
            for _ in range(backend_a.large_quota):
                tg.start_soon(_park_backend_slot, backend_a, "large.bin")
            await _wait_until(
                lambda: backend_a.large_limiter.borrowed_tokens >= backend_a.large_quota
            )
            # Warm up under load, then median of three steady-state rounds.
            try:
                await _measure_p99(client, small_names, 50)
                loaded_rounds = [
                    await _measure_p99(client, small_names, sample_count)
                    for _ in range(5)
                ]
            except RuntimeError as exc:
                failures.append(f"small request impacted: {exc}")
            tg.cancel_scope.cancel()
        backend_a.unblock_reads()
        loaded_p99 = statistics.median(loaded_rounds) if loaded_rounds else float("inf")
        ratio = loaded_p99 / baseline_p99
        print(
            f"[3] small P99 baseline={baseline_p99 * 1000:.3f}ms "
            f"loaded={loaded_p99 * 1000:.3f}ms ratio={ratio:.3f} "
            f"budget={P99_TOLERANCE} rounds={[round(r * 1000, 3) for r in loaded_rounds]}"
        )
        if ratio > P99_TOLERANCE:
            failures.append(f"P99 ratio {ratio:.3f} exceeds {P99_TOLERANCE}")

        # -- 5. three switch cycles do not grow temporary memory ---------
        gc.collect()
        rss_before = rss_bytes()
        history_before = len(app.state["gateway"].history)
        for _cycle in range(SWITCH_CYCLES):
            for mode in ("a", "both", "b", "both"):
                await _switch(client, mode)
        gc.collect()
        rss_after = rss_bytes()
        history_after = len(app.state["gateway"].history)
        growth = rss_after - rss_before
        print(
            f"[4] RSS before={rss_before} after={rss_after} growth={growth} "
            f"history {history_before}->{history_after} (cap=64)"
        )
        # ru_maxrss is a high-water mark; reject growth beyond allocator slack
        # and any unbounded switch-history accumulation.
        if growth > 8 * 1024 * 1024 or history_after > 64:
            failures.append("temporary memory grew across switches")

        # -- 6. filesystem call audit ------------------------------------
        await client.get(f"/small/{small_names[0]}")
        audit = (await client.get("/admin/audit")).json()
        ops = {entry["op"] for entries in audit.values() for entry in entries}
        print(f"[5] audited filesystem ops: {sorted(ops)}")
        if not {"open", "getmember", "read", "close"}.issubset(ops):
            failures.append("filesystem audit missing expected calls")

    print("\nacceptance:", "PASS" if not failures else "FAIL")
    for item in failures:
        print(" -", item)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(anyio.run(main))
