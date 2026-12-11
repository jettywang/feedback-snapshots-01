"""Fast deterministic tests for the R074 media-fallback experiment package.

The real-network acceptance (uvicorn + httpx + raw sockets + P99) lives in
``experiments/r074_media_fallback/check_r074.py``; these tests exercise the
recovery gate, plan/type pinning, corpus delivery and disconnect convergence
directly without binding a port or requiring pytest-asyncio.
"""

import asyncio
from pathlib import Path
import sys

import pytest

_WORKSPACE = Path(__file__).resolve().parents[2]
if str(_WORKSPACE) not in sys.path:
    sys.path.insert(0, str(_WORKSPACE))

from experiments.r074_media_fallback import CANDIDATE_GENERATION  # noqa: E402
from experiments.r074_media_fallback import corpus_payload  # noqa: E402
from experiments.r074_media_fallback import LEGACY_GENERATION  # noqa: E402
from experiments.r074_media_fallback import MEDIA_DOWNLOAD_LEGACY  # noqa: E402
from experiments.r074_media_fallback import MEDIA_DOWNLOAD_V2  # noqa: E402
from experiments.r074_media_fallback import SiteState  # noqa: E402
from experiments.r074_media_fallback import StreamProfile  # noqa: E402
from experiments.r074_media_fallback.r074_pipeline import CandidateFailure  # noqa: E402
from experiments.r074_media_fallback.r074_pipeline import DownloadStream  # noqa: E402
from experiments.r074_media_fallback.r074_pipeline import (  # noqa: E402
    generation_from_accept,
)


def run(coro):
    return asyncio.run(coro)


async def _drain(stream: DownloadStream) -> bytes:
    chunks = []
    async for chunk in stream:
        chunks.append(chunk)
    return b''.join(chunks)


def test_gate_setup_failure_falls_back_in_process():
    async def scenario():
        state = SiteState()
        state.gate.switch(CANDIDATE_GENERATION)
        state.gate.configure(fail_setup=True, chunk_count=3, chunk_size=64)

        plan = await state.gate.prepare_plan('R-UNIT-1', None)

        assert plan.generation == LEGACY_GENERATION
        assert plan.media_type == MEDIA_DOWNLOAD_LEGACY
        assert plan.fell_back_from == CANDIDATE_GENERATION
        assert state.gate.mode == LEGACY_GENERATION
        assert state.gate.counters['fallbacks'] == 1
        assert state.gate.counters['failures_candidate'] == 1

        profile = StreamProfile(chunk_count=3, chunk_size=64)
        stream = DownloadStream(plan, state, receive=None)
        body = await _drain(stream)
        await stream.close()
        assert body == corpus_payload('R-UNIT-1', LEGACY_GENERATION, profile)
        assert stream.task.status == 'completed'
        return state

    run(scenario())


def test_legacy_stream_pins_type_and_delivers_full_corpus():
    async def scenario():
        state = SiteState()
        profile = StreamProfile(chunk_count=5, chunk_size=96, chunk_delay=0.0)
        state.gate.configure(chunk_count=5, chunk_size=96, chunk_delay=0.0)
        plan = await state.gate.prepare_plan('R-UNIT-2', None)
        assert plan.media_type == MEDIA_DOWNLOAD_LEGACY

        stream = DownloadStream(plan, state, receive=None)
        body = await _drain(stream)
        await stream.close()

        assert body == corpus_payload('R-UNIT-2', LEGACY_GENERATION, profile)
        assert stream.task.bytes_delivered == len(body)
        assert state.active_count() == 0
        assert state.history[-1]['status'] == 'completed'

    run(scenario())


def test_midstream_candidate_failure_is_honest_and_trips_gate():
    async def scenario():
        state = SiteState()
        state.gate.switch(CANDIDATE_GENERATION)
        state.gate.configure(
            chunk_count=10,
            chunk_size=64,
            chunk_delay=0.0,
            fail_setup=False,
            fail_after_chunks=1,
        )
        plan = await state.gate.prepare_plan('R-UNIT-3', None)
        assert plan.media_type == MEDIA_DOWNLOAD_V2

        stream = DownloadStream(plan, state, receive=None)
        received = b''
        with pytest.raises(CandidateFailure):
            async for chunk in stream:
                received += chunk
        await stream.close()

        assert received.startswith(b'R074-V2/2\n')
        assert stream.task.status == 'failed'
        assert state.gate.mode == LEGACY_GENERATION
        assert state.gate.counters['failures_candidate'] >= 1

    run(scenario())


def test_disconnect_watcher_cancels_conversion_within_bound():
    async def scenario():
        state = SiteState()
        state.gate.configure(chunk_count=200, chunk_size=128, chunk_delay=0.02)
        plan = await state.gate.prepare_plan('R-UNIT-4', None)

        disconnect_event = asyncio.Event()

        async def fake_receive():
            await disconnect_event.wait()
            return {'type': 'http.disconnect'}

        stream = DownloadStream(plan, state, receive=fake_receive)

        async def consume_until_end():
            async for _chunk in stream:
                pass

        consumer = asyncio.create_task(consume_until_end())
        await asyncio.sleep(0.15)
        assert stream.task.status == 'running'

        started = asyncio.get_running_loop().time()
        disconnect_event.set()
        await asyncio.wait_for(consumer, timeout=2.0)
        await stream.close()
        elapsed = asyncio.get_running_loop().time() - started

        assert elapsed <= 2.0
        assert stream.task.status == 'cancelled'
        assert state.active_count() == 0
        consumer.cancel()

    run(scenario())


def test_explicit_accept_generation_selection():
    assert generation_from_accept(MEDIA_DOWNLOAD_V2) == CANDIDATE_GENERATION
    assert generation_from_accept(MEDIA_DOWNLOAD_LEGACY) == LEGACY_GENERATION
    assert generation_from_accept('application/json') is None
