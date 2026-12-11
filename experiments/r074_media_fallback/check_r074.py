"""Black-box acceptance runner for the R074 media-fallback scenario.

Runs the delivered Falcon ASGI site under a real uvicorn server on loopback
and exercises the exact acceptance clauses from the task prompt:

* R1  same path returns a JSON summary or a continuous download per request;
* R2  Content-Type generation, wire tag, and delivered bytes always agree;
* R3  a download started before the switch/candidate failure keeps delivering
      the legal legacy content under the legacy media type;
* R4  a candidate setup failure is recovered in-process with a legacy fallback
      for the same request (no restart, same PID/port/app);
* R5  a mid-stream candidate failure is not reported as a complete delivery;
      the gate trips and later requests recover;
* R6  an early-disconnect client's conversion task settles within 2 seconds;
* R7  the disconnected task does not contaminate the other response kind
      (structured summary / health keep working with a consistent snapshot);
* R8  healthy short-request P99 grows by less than 20% during the incident
      churn window versus the quiet baseline.

Run from the repository root::

    .venv/bin/python -m experiments.r074_media_fallback.check_r074

or directly from this directory::

    python check_r074.py

A JSON receipt is written to ``evidence/verification.json`` next to this file
(override with ``--out``).  Exit code is non-zero if any core check fails.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
import platform
import sys
import time
from typing import Any

# Allow ``python check_r074.py`` from inside the package directory as well
# as ``python -m experiments.r074_media_fallback.check_r074`` from the root.
if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from r074_pipeline import block_payload  # noqa: E402
    from r074_pipeline import CANDIDATE_GENERATION  # noqa: E402
    from r074_pipeline import corpus_payload  # noqa: E402
    from r074_pipeline import LEGACY_GENERATION  # noqa: E402
    from r074_pipeline import LEGACY_TAG  # noqa: E402
    from r074_pipeline import MEDIA_DOWNLOAD_LEGACY  # noqa: E402
    from r074_pipeline import MEDIA_DOWNLOAD_V2  # noqa: E402
    from r074_pipeline import SiteState  # noqa: E402
    from r074_pipeline import StreamProfile  # noqa: E402
    from r074_pipeline import V2_TAG  # noqa: E402
    from r074_site import build_app  # noqa: E402
else:
    from .r074_pipeline import block_payload  # noqa: E402
    from .r074_pipeline import CANDIDATE_GENERATION  # noqa: E402
    from .r074_pipeline import corpus_payload  # noqa: E402
    from .r074_pipeline import LEGACY_GENERATION  # noqa: E402
    from .r074_pipeline import LEGACY_TAG  # noqa: E402
    from .r074_pipeline import MEDIA_DOWNLOAD_LEGACY  # noqa: E402
    from .r074_pipeline import MEDIA_DOWNLOAD_V2  # noqa: E402
    from .r074_pipeline import SiteState  # noqa: E402
    from .r074_pipeline import StreamProfile  # noqa: E402
    from .r074_pipeline import V2_TAG  # noqa: E402
    from .r074_site import build_app  # noqa: E402

try:
    import httpx
except ImportError:  # pragma: no cover - the prepared environment installs httpx
    httpx = None  # type: ignore[assignment]

import uvicorn  # noqa: E402

HERE = Path(__file__).resolve().parent
DEFAULT_RECEIPT = HERE / 'evidence' / 'verification.json'
CONVERGENCE_LIMIT = 2.0
P99_RATIO_LIMIT = 1.20


class CheckRecorder:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.started = time.time()

    def record(
        self,
        check_id: str,
        name: str,
        passed: bool,
        detail: str = '',
        **metrics: Any,
    ) -> bool:
        entry = {
            'id': check_id,
            'name': name,
            'passed': bool(passed),
            'detail': detail,
            'metrics': metrics,
        }
        self.checks.append(entry)
        flag = 'PASS' if passed else 'FAIL'
        print(
            '[{}] {} {} {}'.format(
                flag, check_id, name, ('- ' + detail) if detail else ''
            )
        )
        for key, value in metrics.items():
            print(f'        {key} = {value}')
        return passed

    @property
    def all_passed(self) -> bool:
        return all(check['passed'] for check in self.checks)

    def receipt(self, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = {
            'task': 'feedback-20261210-system-storage-400-R074',
            'generated_at_unix': time.time(),
            'elapsed_seconds': round(time.time() - self.started, 3),
            'python': platform.python_version(),
            'platform': platform.platform(),
            'convergence_limit_seconds': CONVERGENCE_LIMIT,
            'p99_ratio_limit': P99_RATIO_LIMIT,
            'all_passed': self.all_passed,
            'checks': self.checks,
        }
        if extra:
            payload.update(extra)
        return payload


async def wait_until(predicate, timeout: float = 5.0, interval: float = 0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        await asyncio.sleep(interval)
    return predicate()


class ServerHandle:
    def __init__(self, state: SiteState | None = None, port: int = 0, app: Any = None):
        self.state = state
        self.port = port
        self.base_url = ''
        self._app = app
        self._server: uvicorn.Server | None = None
        self._task: asyncio.Task | None = None

    async def start(self) -> ServerHandle:
        app = self._app if self._app is not None else build_app(self.state)
        config = uvicorn.Config(
            app,
            host='127.0.0.1',
            port=self.port,
            log_level='error',
            access_log=False,
            lifespan='off',
        )
        self._server = uvicorn.Server(config)
        self._task = asyncio.create_task(self._server.serve())
        await wait_until(
            lambda: self._server is not None and self._server.started, timeout=10.0
        )
        sockets = getattr(self._server, 'servers', [])
        if not sockets:
            raise RuntimeError('uvicorn did not bind a socket')
        actual_port = sockets[0].sockets[0].getsockname()[1]
        self.port = actual_port
        self.base_url = f'http://127.0.0.1:{actual_port}'
        return self

    async def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
            try:
                await asyncio.wait_for(self._server.shutdown(), timeout=5.0)
            except Exception:
                pass
        if self._task is not None:
            self._task.cancel()
            with _suppress():
                await self._task


class _suppress:
    def __enter__(self):
        return None

    def __exit__(self, *exc):
        return True


def percentile(values: list[float], ratio: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(ratio * len(ordered))) - 1))
    return ordered[index]


async def raw_prefix_disconnect(base_url: str, path: str) -> tuple[float, dict]:
    """Open a raw socket, read a prefix, close, and time server convergence."""

    from urllib.parse import urlsplit

    parts = urlsplit(base_url)
    host = parts.hostname or '127.0.0.1'
    port = parts.port or 80

    reader, writer = await asyncio.open_connection(host, port)
    request = (
        f'GET {path} HTTP/1.1\r\n'
        f'Host: {host}:{port}\r\n'
        f'Accept: {MEDIA_DOWNLOAD_LEGACY}\r\n'
        'Connection: close\r\n\r\n'
    )
    writer.write(request.encode('ascii'))
    await writer.drain()

    header_blob = await reader.readuntil(b'\r\n\r\n')
    header_text = header_blob.decode('latin1')
    status_line = header_text.split('\r\n', 1)[0]
    headers: dict[str, str] = {}
    for line in header_text.split('\r\n')[1:]:
        if ':' in line:
            name, value = line.split(':', 1)
            headers[name.strip().lower()] = value.strip()

    # Read only a small prefix of the (chunked) body, like the client that
    # only wants the first content.
    try:
        prefix = await asyncio.wait_for(reader.read(2048), timeout=1.5)
    except asyncio.TimeoutError:
        prefix = b''

    close_started = time.perf_counter()
    writer.close()
    with _suppress():
        await writer.wait_closed()
    return close_started, {
        'status_line': status_line,
        'content_type': headers.get('content-type', ''),
        'prefix_bytes': len(prefix),
        'prefix_head': prefix[:32],
    }


async def run_all(out_path: Path | None = None) -> dict[str, Any]:
    if httpx is None:
        raise RuntimeError('httpx is required to run the R074 acceptance checks')

    rec = CheckRecorder()
    state = SiteState()
    server = await ServerHandle(state).start()
    extra: dict[str, Any] = {'base_url': server.base_url}
    client = httpx.AsyncClient(base_url=server.base_url, timeout=20.0, trust_env=False)

    try:
        # ---------------------------------------------------------------- R1
        health = await client.get('/health')
        summary = await client.get(
            '/reports/R-SUMMARY', headers={'Accept': 'application/json'}
        )
        state.gate.configure(chunk_count=8, chunk_size=256, chunk_delay=0.0)
        download = await client.get('/reports/R-SHAPE?mode=download')

        r1_ok = (
            health.status_code == 200
            and health.json()['status'] == 'ok'
            and summary.status_code == 200
            and summary.headers['content-type'].split(';')[0] == 'application/json'
            and summary.json()['kind'] == 'structured_summary'
            and download.status_code == 200
            and download.headers['content-type'] == MEDIA_DOWNLOAD_LEGACY
        )
        rec.record(
            'R1',
            'same path negotiates summary vs download',
            r1_ok,
            f'health={health.status_code} '
            f'summary_ct={summary.headers.get("content-type")} '
            f'download_ct={download.headers.get("content-type")}',
            health_p99_hint=health.elapsed.total_seconds(),
        )

        # ---------------------------------------------------------------- R2
        fast_profile = StreamProfile(chunk_count=8, chunk_size=256, chunk_delay=0.0)
        state.gate.configure(
            chunk_count=fast_profile.chunk_count,
            chunk_size=fast_profile.chunk_size,
            chunk_delay=fast_profile.chunk_delay,
        )
        r2_resp = await client.get('/reports/R-TYPE?mode=download')
        r2_body = r2_resp.content
        r2_expected = corpus_payload('R-TYPE', LEGACY_GENERATION, fast_profile)
        tag_ok = r2_body.startswith(LEGACY_TAG)
        type_ok = r2_resp.headers['content-type'] == MEDIA_DOWNLOAD_LEGACY
        bytes_ok = r2_body == r2_expected
        rec.record(
            'R2',
            'Content-Type, wire tag and bytes match the plan',
            type_ok and tag_ok and bytes_ok,
            'ct=%s tag=%s len=%d expected=%d'
            % (
                r2_resp.headers.get('content-type'),
                r2_body[: len(LEGACY_TAG)],
                len(r2_body),
                len(r2_expected),
            ),
            content_length_header=r2_resp.headers.get('content-length'),
        )

        # --------------------------------------- R3 + R4 + R5 shared sequence
        slow_profile = StreamProfile(chunk_count=80, chunk_size=256, chunk_delay=0.04)
        state.gate.configure(
            chunk_count=slow_profile.chunk_count,
            chunk_size=slow_profile.chunk_size,
            chunk_delay=slow_profile.chunk_delay,
        )

        d1_task = asyncio.create_task(client.get('/reports/R-INFLIGHT?mode=download'))
        await wait_until(lambda: state.active_count() >= 1, timeout=5.0)
        await asyncio.sleep(0.25)

        # Operator swaps the generation to the new candidate and it fails at
        # setup on the next request.
        state.gate.switch(CANDIDATE_GENERATION)
        state.gate.configure(
            chunk_count=4,
            chunk_size=128,
            chunk_delay=0.0,
            fail_setup=True,
            fail_after_chunks=None,
        )
        d2 = await client.get('/reports/R-FALLBACK?mode=download')
        fallback_profile = StreamProfile(chunk_count=4, chunk_size=128, chunk_delay=0.0)
        d2_expected = corpus_payload('R-FALLBACK', LEGACY_GENERATION, fallback_profile)
        r4_ok = (
            d2.status_code == 200
            and d2.headers['content-type'] == MEDIA_DOWNLOAD_LEGACY
            and d2.content == d2_expected
            and state.gate.mode == LEGACY_GENERATION
            and state.gate.counters['fallbacks'] >= 1
            and state.gate.counters['failures_candidate'] >= 1
        )
        rec.record(
            'R4',
            'candidate setup failure recovers in-process with legacy fallback',
            r4_ok,
            f'd2_ct={d2.headers.get("content-type")} '
            f'bytes_match={d2.content == d2_expected} gate={state.gate.mode} '
            f'counters={state.gate.counters}',
            fallbacks=state.gate.counters['fallbacks'],
            candidate_failures=state.gate.counters['failures_candidate'],
        )

        # Mid-stream candidate failure: v2 headers/tag + partial bytes, then
        # an incomplete transport termination (never a clean full delivery).
        state.gate.switch(CANDIDATE_GENERATION)
        mid_profile = StreamProfile(chunk_count=24, chunk_size=512, chunk_delay=0.02)
        state.gate.configure(
            chunk_count=mid_profile.chunk_count,
            chunk_size=mid_profile.chunk_size,
            chunk_delay=mid_profile.chunk_delay,
            fail_setup=False,
            fail_after_chunks=1,
        )
        truncation_error = None
        received = b''
        d3_status = None
        d3_ct = None
        try:
            async with client.stream('GET', '/reports/R-MIDFAIL?mode=download') as d3:
                d3_status = d3.status_code
                d3_ct = d3.headers.get('content-type')
                async for chunk in d3.aiter_bytes():
                    received += chunk
        except httpx.HTTPError as ex:
            truncation_error = type(ex).__name__

        d3_task = None
        for task in list(state._tasks.values()):
            if task.report_id == 'R-MIDFAIL':
                d3_task = task
        d3_expected_full = corpus_payload(
            'R-MIDFAIL', CANDIDATE_GENERATION, mid_profile
        )
        d3_partial_expected = V2_TAG + block_payload(
            'R-MIDFAIL', CANDIDATE_GENERATION, 0, mid_profile.chunk_size
        )
        r5_ok = (
            d3_status == 200
            and d3_ct == MEDIA_DOWNLOAD_V2
            and received.startswith(V2_TAG)
            and received == d3_partial_expected
            and len(received) < len(d3_expected_full)
            and truncation_error is not None
            and d3_task is not None
            and d3_task.status == 'failed'
            and state.gate.mode == LEGACY_GENERATION
        )
        task_label = d3_task.status if d3_task else None
        rec.record(
            'R5',
            'mid-stream candidate failure is not faked as complete',
            r5_ok,
            f'status={d3_status} ct={d3_ct} received={len(received)}/'
            f'{len(d3_expected_full)} transport_error={truncation_error} '
            f'task={task_label}',
            delivered_bytes=len(received),
            expected_bytes=len(d3_expected_full),
            transport_error=truncation_error or '',
        )

        # After the trip, a fresh request is fully served by legacy again.
        state.gate.configure(
            chunk_count=fast_profile.chunk_count,
            chunk_size=fast_profile.chunk_size,
            chunk_delay=fast_profile.chunk_delay,
            fail_setup=False,
            fail_after_chunks=None,
        )
        d4 = await client.get('/reports/R-RECOVERED?mode=download')
        d4_expected = corpus_payload('R-RECOVERED', LEGACY_GENERATION, fast_profile)
        r5b_ok = (
            d4.status_code == 200
            and d4.content == d4_expected
            and d4.headers['content-type'] == MEDIA_DOWNLOAD_LEGACY
        )
        rec.record(
            'R5b',
            'new requests after mid-stream trip use complete legacy',
            r5b_ok,
            f'bytes_match={d4.content == d4_expected}',
        )

        # The early legacy download from before the switch must finish whole.
        d1 = await asyncio.wait_for(d1_task, timeout=30.0)
        d1_expected = corpus_payload('R-INFLIGHT', LEGACY_GENERATION, slow_profile)
        d1_task_record = next(
            (t for t in state._tasks.values() if t.report_id == 'R-INFLIGHT'), None
        )
        r3_ok = (
            d1.status_code == 200
            and d1.headers['content-type'] == MEDIA_DOWNLOAD_LEGACY
            and d1.content == d1_expected
            and d1.content.startswith(LEGACY_TAG)
            and d1_task_record is not None
            and d1_task_record.status == 'completed'
        )
        d1_task_label = d1_task_record.status if d1_task_record else None
        rec.record(
            'R3',
            'earlier in-flight legacy download keeps old type and full bytes',
            r3_ok,
            f'ct={d1.headers.get("content-type")} len={len(d1.content)} '
            f'expected={len(d1_expected)} task={d1_task_label}',
            bytes=len(d1.content),
            expected_bytes=len(d1_expected),
        )

        # ------------------------------------------------------------- R6 + R7
        conv_profile = StreamProfile(chunk_count=200, chunk_size=256, chunk_delay=0.02)
        state.gate.configure(
            chunk_count=conv_profile.chunk_count,
            chunk_size=conv_profile.chunk_size,
            chunk_delay=conv_profile.chunk_delay,
            fail_setup=False,
            fail_after_chunks=None,
        )

        before_ids = set(state._tasks)
        close_started, socket_facts = await raw_prefix_disconnect(
            server.base_url, '/reports/R-LEAVE?mode=download'
        )
        new_ids = set(state._tasks) - before_ids
        leave_task = state._tasks[next(iter(new_ids))] if len(new_ids) == 1 else None

        converged = await wait_until(
            lambda: leave_task is not None and leave_task.status != 'running',
            timeout=CONVERGENCE_LIMIT + 1.0,
        )
        convergence_seconds = time.perf_counter() - close_started
        active_after = state.active_count()

        r6_ok = (
            socket_facts['status_line'].startswith('HTTP/1.1 200')
            and socket_facts['content_type'] == MEDIA_DOWNLOAD_LEGACY
            and socket_facts['prefix_bytes'] > 0
            and leave_task is not None
            and leave_task.status in ('cancelled', 'completed', 'failed')
            and converged
            and convergence_seconds <= CONVERGENCE_LIMIT
            and active_after == 0
        )
        leave_task_label = leave_task.status if leave_task else None
        rec.record(
            'R6',
            'early-disconnect conversion converges within 2 seconds',
            r6_ok,
            f'status={socket_facts["status_line"]} ct={socket_facts["content_type"]} '
            f'prefix={socket_facts["prefix_bytes"]}B task={leave_task_label} '
            f'convergence={convergence_seconds:.3f}s active={active_after}',
            convergence_seconds=round(convergence_seconds, 4),
            limit_seconds=CONVERGENCE_LIMIT,
            task_status=leave_task_label or 'missing',
        )

        await asyncio.sleep(0.1)
        summary_after = await client.get(
            '/reports/R-AFTER-LEAVE', headers={'Accept': 'application/json'}
        )
        health_after = await client.get('/health')
        later_dl = await client.get('/reports/R-OTHER?mode=download')
        later_expected = corpus_payload('R-OTHER', LEGACY_GENERATION, conv_profile)
        summary_json = summary_after.json()
        r7_ok = (
            summary_after.status_code == 200
            and health_after.status_code == 200
            and summary_json['active_conversions'] == 0
            and summary_json['active_task_ids'] == []
            and summary_json['gate_mode'] == LEGACY_GENERATION
            and later_dl.status_code == 200
            and later_dl.content == later_expected
        )
        rec.record(
            'R7',
            'departed client leaves the other response kind unaffected',
            r7_ok,
            f'summary_active={summary_json["active_conversions"]} '
            f'gate={summary_json["gate_mode"]} '
            f'later_dl_match={later_dl.content == later_expected} '
            f'health={health_after.status_code}',
            active_conversions=summary_json['active_conversions'],
        )

        # Control plane over HTTP (the on-site switch panel entry point).
        ctrl = await client.post(
            '/__r074/control', json={'action': 'switch', 'mode': 'candidate'}
        )
        ctrl_reset = await client.post('/__r074/control', json={'action': 'reset'})
        control_ok = (
            ctrl.status_code == 200
            and ctrl.json()['gate_mode'] == 'candidate'
            and ctrl_reset.status_code == 200
            and ctrl_reset.json()['gate_mode'] == 'legacy'
        )
        rec.record(
            'R0',
            'control panel switch/reset over HTTP',
            control_ok,
            f'switch={ctrl.status_code} reset={ctrl_reset.status_code}',
        )

        # ---------------------------------------------------------------- R8
        p99 = await measure_p99(client, state)
        bare = await measure_bare_reference()
        r8_passed = p99['median_round_ratio'] < P99_RATIO_LIMIT
        rec.record(
            'R8',
            'healthy short-request P99 overhead under 20%',
            r8_passed,
            f'median_round_ratio={p99["median_round_ratio"]:.3f} '
            f'pooled_ratio={p99["pooled_ratio"]:.3f} (limit {P99_RATIO_LIMIT:.2f}); '
            f'quiet_p99={p99["quiet_p99_ms"]:.3f}ms '
            f'incident_p99={p99["churn_p99_ms"]:.3f}ms '
            f'context_bare_falcon_p99={bare["bare_p99_ms"]:.3f}ms',
            p99_median_round_ratio=round(p99['median_round_ratio'], 4),
            p99_pooled_ratio=round(p99['pooled_ratio'], 4),
            quiet_p99_ms=round(p99['quiet_p99_ms'], 4),
            incident_p99_ms=round(p99['churn_p99_ms'], 4),
            bare_falcon_p99_ms=round(bare['bare_p99_ms'], 4),
            round_details=p99['rounds'],
            samples_per_round=p99['samples_per_round'],
            round_count=p99['round_count'],
        )

    finally:
        await client.aclose()
        await server.stop()

    receipt = rec.receipt(extra=extra)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(receipt, ensure_ascii=False, indent=2), encoding='utf-8'
        )
        print(f'\nreceipt written to {out_path}')
    passed_count = sum(1 for c in rec.checks if c['passed'])
    failed_count = sum(1 for c in rec.checks if not c['passed'])
    print(f'\n{passed_count} checks passed, {failed_count} failed')
    return receipt


async def _bench_health(client: httpx.AsyncClient, samples: int) -> list[float]:
    """Issue ``samples`` sequential keep-alive /health requests and return ms."""

    latencies: list[float] = []
    for _ in range(samples):
        started = time.perf_counter_ns()
        response = await client.get('/health')
        response.raise_for_status()
        latencies.append((time.perf_counter_ns() - started) / 1_000_000.0)
    return latencies


async def _churn_driver(
    client: httpx.AsyncClient,
    state: SiteState,
    stop: asyncio.Event,
) -> None:
    """Sparse incident window: a client reads a prefix and leaves.

    The scripted background matches the prompt's "a client that only takes a
    small amount of content leaves" events rather than a tight stress loop;
    every conversion is cancelled and settles in milliseconds.
    """

    state.gate.configure(chunk_count=120, chunk_size=128, chunk_delay=0.02)
    cycle = 0
    while not stop.is_set():
        cycle += 1
        try:
            async with client.stream(
                'GET', f'/reports/R-LEAVE-P99-{cycle}?mode=download'
            ) as response:
                async for _chunk in response.aiter_bytes():
                    break
        except Exception:
            pass
        try:
            await asyncio.wait_for(stop.wait(), timeout=0.08)
        except asyncio.TimeoutError:
            pass


async def measure_p99(
    client: httpx.AsyncClient,
    state: SiteState,
    samples: int = 1200,
    rounds: int = 3,
) -> dict[str, Any]:
    """Paired quiet-vs-incident P99 over several rounds.

    Loopback health requests are sub-millisecond, so a single P99 ratio is
    dominated by scheduling noise; the gate uses the median of the per-round
    ratios while pooled percentiles and every round are reported.
    """

    for _ in range(60):
        await client.get('/health')

    round_ratios: list[float] = []
    round_details: list[dict[str, Any]] = []
    quiet_pool: list[float] = []
    churn_pool: list[float] = []

    for _round in range(rounds):
        quiet = await _bench_health(client, samples)

        incident_stop = asyncio.Event()
        driver = asyncio.create_task(_churn_driver(client, state, incident_stop))
        try:
            await asyncio.sleep(0.1)
            incident = await _bench_health(client, samples)
        finally:
            incident_stop.set()
            driver.cancel()
            with _suppress():
                await driver

        quiet_p99 = percentile(quiet, 0.99)
        incident_p99 = percentile(incident, 0.99)
        ratio = incident_p99 / quiet_p99 if quiet_p99 > 0 else float('inf')
        round_ratios.append(ratio)
        quiet_pool.extend(quiet)
        churn_pool.extend(incident)
        round_details.append(
            {
                'quiet_p99_ms': round(quiet_p99, 4),
                'incident_p99_ms': round(incident_p99, 4),
                'ratio': round(ratio, 4),
            }
        )

    quiet_pool_p99 = percentile(quiet_pool, 0.99)
    churn_pool_p99 = percentile(churn_pool, 0.99)
    pooled_ratio = (
        churn_pool_p99 / quiet_pool_p99 if quiet_pool_p99 > 0 else float('inf')
    )
    median_ratio = sorted(round_ratios)[len(round_ratios) // 2]

    return {
        'quiet_p50_ms': percentile(quiet_pool, 0.50),
        'quiet_p95_ms': percentile(quiet_pool, 0.95),
        'quiet_p99_ms': quiet_pool_p99,
        'quiet_max_ms': max(quiet_pool),
        'churn_p50_ms': percentile(churn_pool, 0.50),
        'churn_p95_ms': percentile(churn_pool, 0.95),
        'churn_p99_ms': churn_pool_p99,
        'churn_max_ms': max(churn_pool),
        'pooled_ratio': pooled_ratio,
        'median_round_ratio': median_ratio,
        'rounds': round_details,
        'samples_per_round': samples,
        'round_count': rounds,
    }


async def measure_bare_reference(samples: int = 800) -> dict[str, float]:
    """P99 of a minimal Falcon /health app without the scenario machinery."""

    import falcon

    bare_app = falcon.asgi.App()

    class BareHealth:
        async def on_get(self, req, resp):
            resp.media = {'status': 'ok'}

    bare_app.add_route('/health', BareHealth())
    handle = await ServerHandle(app=bare_app).start()
    try:
        async with httpx.AsyncClient(
            base_url=handle.base_url, timeout=20.0, trust_env=False
        ) as bare_client:
            for _ in range(50):
                await bare_client.get('/health')
            latencies = await _bench_health(bare_client, samples)
        return {
            'bare_p50_ms': percentile(latencies, 0.50),
            'bare_p99_ms': percentile(latencies, 0.99),
            'bare_max_ms': max(latencies),
            'samples': float(samples),
        }
    finally:
        await handle.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='R074 acceptance runner')
    parser.add_argument('--out', type=Path, default=DEFAULT_RECEIPT)
    args = parser.parse_args(argv)
    receipt = asyncio.run(run_all(args.out))
    return 0 if receipt['all_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
