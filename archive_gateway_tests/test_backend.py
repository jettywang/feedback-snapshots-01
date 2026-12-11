"""Quota accounting, cancellation, fault injection and syscall audit."""

from __future__ import annotations

import anyio
import pytest

from archive_gateway.backend import (
    BackendDisabled,
    MemberNotFound,
    QuotaExhausted,
)


@pytest.mark.anyio
async def test_full_read_matches_manifest(gateway_state):
    state = gateway_state
    entry = state.manifest["large.bin"]
    scope = anyio.CancelScope()
    with scope:
        _, stream = await state.router.open_read(
            "large.bin", kind="large", cancel_scope=scope
        )
        data = await stream.read_all()
        await stream.aclose()
    assert len(data) == entry.size
    import hashlib

    assert hashlib.sha256(data).hexdigest() == entry.sha256


@pytest.mark.anyio
async def test_slot_released_after_full_read(gateway_state):
    state = gateway_state
    backend = state.backends["a"]
    before = backend.large_limiter.borrowed_tokens
    scope = anyio.CancelScope()
    with scope:
        stream = await backend.open_member(
            "large.bin", kind="large", generation=0, cancel_scope=scope
        )
        assert backend.large_limiter.borrowed_tokens == before + 1
        await stream.read_all()
        await stream.aclose()
    assert backend.large_limiter.borrowed_tokens == before
    assert backend.active_reads() == []


@pytest.mark.anyio
async def test_client_cancellation_releases_quota(gateway_state):
    state = gateway_state
    backend = state.backends["a"]
    # Make each chunk slow so the read is still in flight when we cancel.
    backend.inject_fault(delay=0.05)
    scope = anyio.CancelScope()

    async def consume_partial():
        with scope:
            _, stream = await state.router.open_read(
                "large.bin", kind="large", cancel_scope=scope
            )
            async for _ in stream:
                break
            scope.cancel()
            # aclose must still run even after cancellation.
            await stream.aclose(cancelled=True)

    await consume_partial()
    assert backend.large_limiter.borrowed_tokens == 0
    assert backend.active_reads() == []
    assert backend.counters["cancelled"] >= 1
    backend.inject_fault(delay=0.0)


@pytest.mark.anyio
async def test_drain_cancels_inflight_and_frees_quota(gateway_state):
    state = gateway_state
    backend = state.backends["a"]
    backend.block_reads()
    result: dict[str, object] = {}

    async def slow_read():
        scope = anyio.CancelScope()
        with scope:
            stream = await backend.open_member(
                "large.bin", kind="large", generation=0, cancel_scope=scope
            )
            result["read_id"] = stream._read.id
            try:
                await stream.read_all()
            finally:
                # Shielded cleanup settles counters and returns the slot even
                # though the scope was cancelled out from under this task.
                if await stream.aclose(cancelled=scope.cancel_called):
                    result["cancelled"] = True

    try:
        async with anyio.create_task_group() as tg:
            tg.start_soon(slow_read)
            await anyio.sleep(0.1)
            assert len(backend.active_reads()) == 1
            assert backend.large_limiter.borrowed_tokens == 1
            cancelled = backend.drain()
            assert cancelled == [result["read_id"]]
            await anyio.sleep(0.1)
            tg.cancel_scope.cancel()
    finally:
        backend.unblock_reads()

    assert result.get("cancelled") is True
    assert backend.large_limiter.borrowed_tokens == 0
    assert backend.active_reads() == []
    assert backend.counters["cancelled"] >= 1


@pytest.mark.anyio
async def test_quota_exhaustion_returns_timeout(gateway_state):
    state = gateway_state
    backend = state.backends["a"]
    backend.acquire_timeout = 0.1
    backend.block_reads()
    ready = anyio.Event()
    holder_count = 0

    async def hold_slot():
        nonlocal holder_count
        scope = anyio.CancelScope()
        with scope:
            stream = await backend.open_member(
                "large.bin", kind="large", generation=0, cancel_scope=scope
            )
            holder_count += 1
            if holder_count == backend.large_quota:
                ready.set()
            try:
                await stream.read_all()
            finally:
                await stream.aclose(cancelled=scope.cancel_called)

    try:
        async with anyio.create_task_group() as tg:
            for _ in range(backend.large_quota):
                tg.start_soon(hold_slot)
            await ready.wait()
            assert backend.large_limiter.borrowed_tokens == backend.large_quota

            async def overflow():
                scope = anyio.CancelScope()
                with scope, pytest.raises(QuotaExhausted):
                    await backend.open_member(
                        "large.bin", kind="large", generation=0, cancel_scope=scope
                    )

            await overflow()
            tg.cancel_scope.cancel()
    finally:
        backend.unblock_reads()

    assert backend.counters["timeout"] >= 1
    assert backend.large_limiter.borrowed_tokens == 0


@pytest.mark.anyio
async def test_hard_fault_skips_to_healthy_backend(gateway_state):
    state = gateway_state
    state.backends["a"].inject_fault(fail=True)
    scope = anyio.CancelScope()
    with scope:
        snapshot, stream = await state.router.open_read(
            "large.bin", kind="large", cancel_scope=scope
        )
        try:
            assert snapshot.backend.name == "b"
        finally:
            await stream.aclose()
    state.backends["a"].inject_fault(fail=False)


@pytest.mark.anyio
async def test_unknown_member_raises_and_frees_slot(gateway_state):
    state = gateway_state
    backend = state.backends["a"]
    scope = anyio.CancelScope()
    with scope, pytest.raises(MemberNotFound):
        await backend.open_member(
            "missing.bin", kind="small", generation=0, cancel_scope=scope
        )
    assert backend.small_limiter.borrowed_tokens == 0


def test_audit_records_filesystem_calls(gateway_state):
    import asyncio

    state = gateway_state

    async def scenario():
        scope = anyio.CancelScope()
        with scope:
            stream = await state.backends["a"].open_member(
                "large.bin", kind="small", generation=0, cancel_scope=scope
            )
            await stream.read_all()
            await stream.aclose()

    asyncio.run(scenario())
    ops = [record.op for record in state.backends["a"].snapshot_audit()]
    assert "open" in ops and "getmember" in ops
    assert "read" in ops and "close" in ops
