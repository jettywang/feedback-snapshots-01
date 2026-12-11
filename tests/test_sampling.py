"""Tests for the runtime-switchable outbound request sampler."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

import pytest
from yarl import URL

import aiohttp
from aiohttp import ClientSession, TCPConnector, web
from aiohttp.sampling import (
    EVENT_CONNECTION_REUSECONN,
    EVENT_DNS_CACHE_HIT,
    EVENT_REQUEST_END,
    EVENT_REQUEST_EXCEPTION,
    EVENT_REQUEST_HEADERS_SENT,
    EVENT_REQUEST_START,
    EVENT_RESPONSE_CHUNK_RECEIVED,
    SAMPLE_FULL,
    SAMPLE_OFF,
    SAMPLE_PARTIAL,
    BoundedSampleQueue,
    CallbackSampleExporter,
    InMemorySampleExporter,
    RequestSampler,
    SampleEvent,
    SamplingTraceConfig,
    SamplingTraceContext,
)
from aiohttp.tracing import (
    TraceConnectionReuseconnParams,
    TraceDnsCacheHitParams,
    TraceRequestEndParams,
    TraceRequestExceptionParams,
    TraceRequestStartParams,
)


class TestBoundedSampleQueue:
    def test_invalid_capacity(self) -> None:
        with pytest.raises(ValueError):
            BoundedSampleQueue(0)

    def test_evicts_oldest_instead_of_blocking(self) -> None:
        queue = BoundedSampleQueue(2)

        def event(seq: int) -> SampleEvent:
            return SampleEvent(seq, 1, "k", 0.0, "GET", "u", 0, "")

        queue.put(event(1))
        queue.put(event(2))
        queue.put(event(3))

        assert queue.dropped_queue_full == 1
        assert queue.depth == 2
        assert [event.seq for event in queue.drain_batch(10)] == [2, 3]
        assert queue.depth == 0

    def test_drain_batch_respects_limit(self) -> None:
        queue = BoundedSampleQueue(5)
        for seq in range(5):
            queue.put(SampleEvent(seq, 1, "k", 0.0, "GET", "u", 0, ""))
        batch = queue.drain_batch(2)
        assert [event.seq for event in batch] == [0, 1]
        assert queue.depth == 3


class TestRequestSamplerDecision:
    async def test_off_level_admits_nothing(self) -> None:
        sampler = RequestSampler(InMemorySampleExporter(), level=SAMPLE_OFF)
        try:
            assert sampler.begin_request("GET", "http://x/") is None
            stats = sampler.stats()
            assert stats.seen == 1
            assert stats.sampled == 0
            assert stats.dropped_unsampled == 1
        finally:
            await sampler.aclose()

    async def test_partial_zero_rate_admits_nothing(self) -> None:
        sampler = RequestSampler(
            InMemorySampleExporter(), level=SAMPLE_PARTIAL, sample_rate=0.0
        )
        try:
            assert all(
                sampler.begin_request("GET", "http://x/") is None for _ in range(10)
            )
        finally:
            await sampler.aclose()

    async def test_full_level_admits_every_request(self) -> None:
        exporter = InMemorySampleExporter()
        sampler = RequestSampler(exporter, level=SAMPLE_FULL)
        try:
            ids = [sampler.begin_request("GET", f"http://x/{i}") for i in range(5)]
            assert ids == [1, 2, 3, 4, 5]
            assert sampler.stats().sampled == 5
        finally:
            await sampler.aclose()

    async def test_invalid_level_and_rate_rejected(self) -> None:
        with pytest.raises(ValueError):
            RequestSampler(InMemorySampleExporter(), level=99)
        with pytest.raises(ValueError):
            RequestSampler(InMemorySampleExporter(), sample_rate=1.5)

    async def test_level_switch_only_affects_new_requests(self) -> None:
        sampler = RequestSampler(InMemorySampleExporter(), level=SAMPLE_FULL)
        try:
            trace_id = sampler.begin_request("GET", "http://x/")
            assert trace_id is not None
            sampler.set_level(SAMPLE_OFF)
            assert sampler.begin_request("GET", "http://x/") is None
            sampler.set_level(SAMPLE_FULL)
            assert sampler.begin_request("GET", "http://x/") is not None
            # the first request's record keeps its FULL level
            sampler.record_event(
                trace_id,
                EVENT_RESPONSE_CHUNK_RECEIVED,
                method="GET",
                url="http://x/",
                size=4,
            )
            with pytest.raises(ValueError):
                sampler.set_level(7)
        finally:
            await sampler.aclose()


class TestCorrelation:
    async def test_terminal_emitted_exactly_once(self) -> None:
        sampler = RequestSampler(InMemorySampleExporter(), level=SAMPLE_FULL)
        try:
            trace_id = sampler.begin_request("GET", "http://x/")
            sampler.record_terminal(
                trace_id, EVENT_REQUEST_END, method="GET", url="http://x/"
            )
            # a second terminal of any kind is a duplicate, not unattributable
            sampler.record_terminal(
                trace_id,
                EVENT_REQUEST_EXCEPTION,
                method="GET",
                url="http://x/",
            )
            stats = sampler.stats()
            assert stats.duplicate_terminals == 1
            assert stats.unattributable_terminals == 0
        finally:
            await sampler.aclose()

    async def test_unknown_terminal_is_unattributable(self) -> None:
        sampler = RequestSampler(InMemorySampleExporter(), level=SAMPLE_FULL)
        try:
            sampler.record_terminal(
                123456, EVENT_REQUEST_END, method="GET", url="http://x/"
            )
            stats = sampler.stats()
            assert stats.unattributable_terminals == 1
            assert stats.duplicate_terminals == 0
        finally:
            await sampler.aclose()

    async def test_late_body_event_after_terminal_stays_attributable(self) -> None:
        sampler = RequestSampler(InMemorySampleExporter(), level=SAMPLE_FULL)
        try:
            trace_id = sampler.begin_request("GET", "http://x/")
            sampler.record_terminal(
                trace_id, EVENT_REQUEST_END, method="GET", url="http://x/"
            )
            sampler.record_event(
                trace_id,
                EVENT_RESPONSE_CHUNK_RECEIVED,
                method="GET",
                url="http://x/",
                size=12,
            )
            stats = sampler.stats()
            assert stats.unattributable_events == 0
            assert stats.in_flight == 0
        finally:
            await sampler.aclose()

    async def test_evicted_finalized_record_marks_late_event_unattributable(
        self,
    ) -> None:
        sampler = RequestSampler(
            InMemorySampleExporter(), level=SAMPLE_FULL, max_records=2
        )
        try:
            ids = []
            for index in range(4):
                trace_id = sampler.begin_request("GET", f"http://x/{index}")
                sampler.record_terminal(
                    trace_id,
                    EVENT_REQUEST_END,
                    method="GET",
                    url=f"http://x/{index}",
                )
                ids.append(trace_id)
            sampler.record_event(
                ids[0],
                EVENT_RESPONSE_CHUNK_RECEIVED,
                method="GET",
                url="http://x/0",
                size=1,
            )
            assert sampler.stats().unattributable_events == 1
        finally:
            await sampler.aclose()

    async def test_partial_level_skips_chunk_events(self) -> None:
        exporter = InMemorySampleExporter()
        sampler = RequestSampler(exporter, level=SAMPLE_PARTIAL, sample_rate=1.0)
        try:
            trace_id = sampler.begin_request("GET", "http://x/")
            sampler.record_event(
                trace_id,
                EVENT_RESPONSE_CHUNK_RECEIVED,
                method="GET",
                url="http://x/",
                size=9,
            )
            sampler.record_event(
                trace_id,
                EVENT_REQUEST_HEADERS_SENT,
                method="GET",
                url="http://x/",
            )
            sampler.record_terminal(
                trace_id, EVENT_REQUEST_END, method="GET", url="http://x/"
            )
        finally:
            await sampler.aclose()
        kinds = {event.kind for event in exporter.events}
        assert EVENT_RESPONSE_CHUNK_RECEIVED not in kinds
        assert EVENT_REQUEST_HEADERS_SENT in kinds
        assert EVENT_REQUEST_END in kinds

    async def test_full_level_keeps_chunk_events(self) -> None:
        exporter = InMemorySampleExporter()
        sampler = RequestSampler(exporter, level=SAMPLE_FULL)
        try:
            trace_id = sampler.begin_request("GET", "http://x/")
            sampler.record_event(
                trace_id,
                EVENT_RESPONSE_CHUNK_RECEIVED,
                method="GET",
                url="http://x/",
                size=9,
            )
            sampler.record_terminal(
                trace_id, EVENT_REQUEST_END, method="GET", url="http://x/"
            )
        finally:
            await sampler.aclose()
        kinds = {event.kind for event in exporter.events}
        assert EVENT_RESPONSE_CHUNK_RECEIVED in kinds


class TestBackpressure:
    async def test_slow_exporter_never_blocks_request_path(self) -> None:
        gate = asyncio.Event()

        async def slow_export(events: list[SampleEvent]) -> None:
            await gate.wait()

        sampler = RequestSampler(
            CallbackSampleExporter(slow_export),
            level=SAMPLE_FULL,
            queue_capacity=4,
            max_batch_size=2,
        )
        loop = asyncio.get_running_loop()
        try:
            start = loop.time()
            for index in range(20):
                trace_id = sampler.begin_request("GET", f"http://x/{index}")
                sampler.record_terminal(
                    trace_id,
                    EVENT_REQUEST_END,
                    method="GET",
                    url=f"http://x/{index}",
                )
            elapsed = loop.time() - start
            stats = sampler.stats()
            assert elapsed < 0.05
            assert stats.queue_depth == 4
            assert stats.dropped_queue_full > 0
        finally:
            gate.set()
            await sampler.aclose()

    async def test_failing_exporter_is_contained_and_counted(self) -> None:
        def boom(events: list[SampleEvent]) -> None:
            raise RuntimeError("sink unavailable")

        sampler = RequestSampler(
            CallbackSampleExporter(boom), level=SAMPLE_FULL
        )
        try:
            trace_id = sampler.begin_request("GET", "http://x/")
            sampler.record_terminal(
                trace_id, EVENT_REQUEST_END, method="GET", url="http://x/"
            )
            await asyncio.sleep(0.05)
            assert sampler.stats().export_failures == 2
        finally:
            await sampler.aclose()

    async def test_queued_events_drain_on_close(self) -> None:
        exporter = InMemorySampleExporter()
        sampler = RequestSampler(exporter, level=SAMPLE_FULL, queue_capacity=8)
        for index in range(6):
            trace_id = sampler.begin_request("GET", f"http://x/{index}")
            sampler.record_terminal(
                trace_id,
                EVENT_REQUEST_END,
                method="GET",
                url=f"http://x/{index}",
            )
        await sampler.aclose()
        assert sampler.stats().queue_depth == 0
        assert exporter.events

    async def test_close_is_idempotent(self) -> None:
        sampler = RequestSampler(InMemorySampleExporter())
        await sampler.aclose()
        await sampler.aclose()

    async def test_requests_after_close_admit_nothing(self) -> None:
        exporter = InMemorySampleExporter()
        sampler = RequestSampler(exporter, level=SAMPLE_FULL)
        await sampler.aclose()
        assert sampler.begin_request("GET", "http://x/") is None
        assert exporter.events == []
        assert sampler.stats().sampled == 0


class TestTraceConfigWiring:
    def test_factory_produces_context_without_trace_id(self) -> None:
        sampler = RequestSampler(InMemorySampleExporter())
        config = SamplingTraceConfig(sampler)
        ctx = config.trace_config_ctx(trace_request_ctx="abc")
        assert isinstance(ctx, SamplingTraceContext)
        assert ctx.trace_id is None
        assert ctx.trace_request_ctx == "abc"
        assert config.sampler is sampler

    def test_does_not_clobber_traceconfig_signal_attributes(self) -> None:
        sampler = RequestSampler(InMemorySampleExporter())
        config = SamplingTraceConfig(sampler)
        # The base class stores signals at _on_*; handler methods must not
        # overwrite them, otherwise signals end up referencing themselves.
        for signal_name in (
            "on_request_start",
            "on_request_end",
            "on_response_chunk_received",
        ):
            signal = getattr(config, signal_name)
            assert signal is not config
            assert len(signal) == 1

    async def test_full_lifecycle_through_real_signals(self) -> None:
        exporter = InMemorySampleExporter()
        sampler = RequestSampler(exporter, level=SAMPLE_FULL)
        config = SamplingTraceConfig(sampler)
        config.freeze()
        ctx = config.trace_config_ctx()
        session = object()
        start_params = TraceRequestStartParams("GET", URL("http://x/"), {})
        await config.on_request_start.send(session, ctx, start_params)
        await config.on_request_headers_sent.send(
            session,
            ctx,
            type(start_params)("GET", URL("http://x/"), {}),
        )
        await config.on_connection_reuseconn.send(
            session, ctx, TraceConnectionReuseconnParams()
        )
        await config.on_dns_cache_hit.send(
            session, ctx, TraceDnsCacheHitParams("x")
        )
        end_params = TraceRequestEndParams("GET", URL("http://x/"), {}, object())
        await config.on_request_end.send(session, ctx, end_params)
        await sampler.aclose()

        kinds = [event.kind for event in exporter.events]
        assert EVENT_REQUEST_START in kinds
        assert EVENT_REQUEST_HEADERS_SENT in kinds
        assert EVENT_CONNECTION_REUSECONN in kinds
        assert EVENT_DNS_CACHE_HIT in kinds
        assert kinds.count(EVENT_REQUEST_END) == 1
        assert sampler.stats().duplicate_terminals == 0
        assert sampler.stats().unattributable_terminals == 0

    async def test_exception_terminal_is_correlated(self) -> None:
        exporter = InMemorySampleExporter()
        sampler = RequestSampler(exporter, level=SAMPLE_FULL)
        config = SamplingTraceConfig(sampler)
        config.freeze()
        ctx = config.trace_config_ctx()
        await config.on_request_start.send(
            object(),
            ctx,
            TraceRequestStartParams("GET", URL("http://x/"), {}),
        )
        await config.on_request_exception.send(
            object(),
            ctx,
            TraceRequestExceptionParams(
                "GET", URL("http://x/"), {}, RuntimeError("boom")
            ),
        )
        await sampler.aclose()
        assert any(
            event.kind == EVENT_REQUEST_EXCEPTION for event in exporter.events
        )
        stats = sampler.stats()
        assert stats.duplicate_terminals == 0
        assert stats.unattributable_terminals == 0


@pytest.fixture
async def server_and_session() -> AsyncIterator[
    tuple[web.AppRunner, ClientSession, RequestSampler, InMemorySampleExporter]
]:
    async def big(request: web.Request) -> web.Response:
        return web.Response(body=b"z" * 8192)

    async def ok(request: web.Request) -> web.Response:
        return web.Response(body=b"ok")

    app = web.Application()
    app.router.add_get("/big", big)
    app.router.add_get("/ok", ok)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    port = runner.addresses[0][1]
    base_url = f"http://127.0.0.1:{port}"

    exporter = InMemorySampleExporter()
    sampler = RequestSampler(exporter, level=SAMPLE_FULL, queue_capacity=64)
    connector = TCPConnector(limit=4)
    session = ClientSession(
        connector=connector, trace_configs=[SamplingTraceConfig(sampler)]
    )
    try:
        yield runner, session, sampler, exporter
    finally:
        await session.close()
        await sampler.aclose()
        await runner.cleanup()


class TestSessionIntegration:
    async def test_half_read_close_keeps_terminal_attributable(
        self,
        server_and_session: tuple[
            web.AppRunner, ClientSession, RequestSampler, InMemorySampleExporter
        ],
    ) -> None:
        runner, session, sampler, exporter = server_and_session
        port = runner.addresses[0][1]
        for _ in range(10):
            async with session.get(f"http://127.0.0.1:{port}/big") as response:
                chunk = await response.content.read(64)
                assert len(chunk) == 64
                response.close()

        await sampler.wait_until_drained()
        stats = sampler.stats()
        assert stats.duplicate_terminals == 0
        assert stats.unattributable_terminals == 0
        assert stats.unattributable_events == 0
        assert stats.in_flight == 0
        terminals = [
            event
            for event in exporter.events
            if event.kind == EVENT_REQUEST_END
        ]
        assert len(terminals) == 10

    async def test_mixed_traffic_and_level_toggles_stay_correct(
        self,
        server_and_session: tuple[
            web.AppRunner, ClientSession, RequestSampler, InMemorySampleExporter
        ],
    ) -> None:
        runner, session, sampler, exporter = server_and_session
        port = runner.addresses[0][1]
        base_url = f"http://127.0.0.1:{port}"

        async def half_read() -> None:
            async with session.get(base_url + "/big") as response:
                chunk = await response.content.read(64)
                assert len(chunk) == 64
                response.close()

        async def normal() -> bytes:
            async with session.get(base_url + "/ok") as response:
                return await response.read()

        for index in range(24):
            await half_read()
            if index % 4 == 0:
                assert await normal() == b"ok"

        sampler.set_level(SAMPLE_OFF)
        assert await normal() == b"ok"
        sampler.set_level(SAMPLE_PARTIAL)
        assert await normal() == b"ok"
        sampler.set_level(SAMPLE_FULL)
        assert await normal() == b"ok"

        await sampler.wait_until_drained()
        stats = sampler.stats()
        assert stats.duplicate_terminals == 0
        assert stats.unattributable_terminals == 0
        assert stats.unattributable_events == 0
        assert stats.export_failures == 0
        assert stats.in_flight == 0
        assert stats.queue_depth <= stats.queue_capacity

        terminals = [
            event
            for event in exporter.events
            if event.kind in (EVENT_REQUEST_END, EVENT_REQUEST_EXCEPTION)
        ]
        # every exported trace id (request that saw request_start) has exactly
        # one terminal; OFF-level requests never appear in the exporter at all
        sampled_starts = [
            event for event in exporter.events if event.kind == EVENT_REQUEST_START
        ]
        sampled_ids = {event.trace_id for event in sampled_starts}
        assert len(terminals) == len(sampled_ids)

    async def test_off_level_produces_no_events(
        self,
        server_and_session: tuple[
            web.AppRunner, ClientSession, RequestSampler, InMemorySampleExporter
        ],
    ) -> None:
        runner, session, sampler, exporter = server_and_session
        port = runner.addresses[0][1]
        sampler.set_level(SAMPLE_OFF)
        async with session.get(f"http://127.0.0.1:{port}/ok") as response:
            assert await response.read() == b"ok"
        await sampler.aclose()
        assert exporter.events == []

    async def test_failed_connection_emits_correlated_exception_terminal(
        self,
        server_and_session: tuple[
            web.AppRunner, ClientSession, RequestSampler, InMemorySampleExporter
        ],
    ) -> None:
        _, session, sampler, exporter = server_and_session
        # Port 1 has no listener, so the connect attempt fails and the
        # session must emit exactly one attributable request_exception.
        with pytest.raises(aiohttp.ClientConnectorError):
            await session.get(
                "http://127.0.0.1:1/boom",
                timeout=aiohttp.ClientTimeout(total=2),
            )
        await sampler.wait_until_drained()
        stats = sampler.stats()
        assert stats.duplicate_terminals == 0
        assert stats.unattributable_terminals == 0
        assert stats.unattributable_events == 0
        assert stats.in_flight == 0
        kinds = [event.kind for event in exporter.events]
        assert kinds.count(EVENT_REQUEST_EXCEPTION) == 1
        assert EVENT_REQUEST_END not in kinds
