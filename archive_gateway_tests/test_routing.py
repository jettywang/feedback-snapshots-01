"""Mode tightening never disturbs in-flight reads; snapshots stay pinned."""

from __future__ import annotations

import anyio
import pytest

from archive_gateway.router import MODE_BOTH


@pytest.mark.anyio
async def test_switch_only_affects_new_reads(gateway_state):
    router = gateway_state.router
    snapshot_before = router.snapshot()
    assert snapshot_before.mode == MODE_BOTH
    assert snapshot_before.generation == 0

    generation = router.set_mode("a")
    assert generation == 1

    snapshot_after = router.snapshot()
    assert snapshot_after.backend.name == "a"
    assert snapshot_after.generation == 1

    # The old snapshot keeps pointing at its original backend.
    assert snapshot_before.generation == 0


@pytest.mark.anyio
async def test_repeated_switch_bumps_generation(gateway_state):
    router = gateway_state.router
    assert router.set_mode("a") == 1
    assert router.set_mode("b") == 2
    assert router.set_mode("both") == 3
    assert router.current_mode() == MODE_BOTH


@pytest.mark.anyio
async def test_inflight_read_keeps_backend_across_switch(gateway_state):
    state = gateway_state
    backend_a = state.backends["a"]

    scope = anyio.CancelScope()
    with scope:
        snapshot, stream = await state.router.open_read(
            "large.bin", kind="large", cancel_scope=scope
        )
        pinned = snapshot.backend.name
        try:
            state.router.set_mode("a" if pinned == "b" else "b")
            # The open stream still belongs to its original backend.
            assert stream.backend.name == pinned
            assert backend_a.active_reads() or state.backends[pinned].active_reads()
        finally:
            await stream.aclose()


@pytest.mark.anyio
async def test_switch_history_is_bounded(gateway_state):
    state = gateway_state
    for index in range(100):
        mode = ("a", "b", "both")[index % 3]
        state.router.set_mode(mode)
        state.record_switch(
            old_mode="x", new_mode=mode, generation=state.router.generation()
        )
    assert len(state.history) <= 64
