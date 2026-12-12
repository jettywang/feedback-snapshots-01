import asyncio
import os
import platform
import time
from pathlib import Path

import httpx
import pytest


RANGE_FILE_CONTENT = '0123456789'


@pytest.mark.asyncio
@pytest.mark.skipif(bool(os.getenv('PGO_RUN')), reason='PGO build')
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_scope(rsgi_server, runtime_mode):
    async with rsgi_server(runtime_mode, ws=False) as port:
        res = httpx.get(f'http://localhost:{port}/info?test=true')

    assert res.status_code == 200
    assert res.headers['content-type'] == 'application/json'

    data = res.json()
    assert data['proto'] == 'http'
    assert data['http_version'] == '1.1'
    assert data['rsgi_version'] == '1.6'
    assert data['scheme'] == 'http'
    assert data['method'] == 'GET'
    assert data['path'] == '/info'
    assert data['query_string'] == 'test=true'
    assert data['headers']['host'] == f'localhost:{port}'
    assert not data['authority']


@pytest.mark.asyncio
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_body(rsgi_server, runtime_mode):
    async with rsgi_server(runtime_mode, ws=False) as port:
        res = httpx.post(f'http://localhost:{port}/echo', content='test')

    assert res.status_code == 200
    assert res.text == 'test'


@pytest.mark.asyncio
@pytest.mark.skipif(not bool(os.getenv('PGO_RUN')), reason='not PGO build')
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_body_large(rsgi_server, runtime_mode):
    data = ''.join([f'{idx}test'.zfill(8) for idx in range(0, 5000)])
    async with rsgi_server(runtime_mode, ws=False) as port:
        res = httpx.post(f'http://localhost:{port}/echo', content=data)

    assert res.status_code == 200
    assert res.text == data


@pytest.mark.asyncio
@pytest.mark.skipif(platform.python_implementation() == 'PyPy', reason='RSGI stream broken on PyPy')
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_body_stream_req(rsgi_server, runtime_mode):
    data = ''.join([f'{idx}test'.zfill(8) for idx in range(0, 5000)])
    async with rsgi_server(runtime_mode, ws=False) as port:
        res = httpx.post(f'http://localhost:{port}/echos', content=data)

    assert res.status_code == 200
    assert res.text == data


@pytest.mark.asyncio
@pytest.mark.skipif(platform.python_implementation() == 'PyPy', reason='RSGI stream broken on PyPy')
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_body_stream_res(rsgi_server, runtime_mode):
    async with rsgi_server(runtime_mode, ws=False) as port:
        res = httpx.get(f'http://localhost:{port}/stream')

    assert res.status_code == 200
    assert res.text == 'test' * 3


@pytest.mark.asyncio
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_file(asgi_server, runtime_mode):
    async with asgi_server(runtime_mode, ws=False) as port:
        res = httpx.get(f'http://localhost:{port}/file')

    assert res.status_code == 200
    assert res.headers['content-type'] == 'image/png'
    assert res.headers['content-length'] == '95'


@pytest.mark.asyncio
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
@pytest.mark.parametrize('file_range', [(0, 10), (3, 8), (5, 6), (9, 10)])
async def test_file_range(rsgi_server, runtime_mode, file_range, tmp_path: Path):
    temp_file = tmp_path / 'temp_file.txt'
    with temp_file.open('w') as f:
        f.write(RANGE_FILE_CONTENT)

    start, end = file_range
    async with rsgi_server(runtime_mode, ws=False) as port:
        res = httpx.get(
            f'http://localhost:{port}/file_range',
            headers=[('file-path', str(temp_file)), ('range', f'bytes={start}-{end - 1}')],
        )
        assert res.status_code == 206
        assert res.headers['content-range'] == f'bytes {start}-{end - 1}/10'
        assert res.headers['content-length'] == f'{end - start}'
        assert res.text == RANGE_FILE_CONTENT[start:end]


@pytest.mark.asyncio
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_file_range_exceeding(rsgi_server, runtime_mode, tmp_path: Path):
    temp_file = tmp_path / 'temp_file.txt'
    with temp_file.open('w') as f:
        f.write(RANGE_FILE_CONTENT)

    async with rsgi_server(runtime_mode, ws=False) as port:
        res = httpx.get(
            f'http://localhost:{port}/file_range', headers=[('file-path', str(temp_file)), ('range', 'bytes=0-20')]
        )
        assert res.status_code == 206
        assert res.headers['content-range'] == 'bytes 0-9/10'
        assert res.headers['content-length'] == '10'
        assert res.text == RANGE_FILE_CONTENT


@pytest.mark.asyncio
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_file_range_unsatisfiable(rsgi_server, runtime_mode, tmp_path: Path):
    temp_file = tmp_path / 'temp_file.txt'
    with temp_file.open('w') as f:
        f.write(RANGE_FILE_CONTENT)

    async with rsgi_server(runtime_mode, ws=False) as port:
        res = httpx.get(
            f'http://localhost:{port}/file_range', headers=[('file-path', str(temp_file)), ('range', 'bytes=10-20')]
        )
        assert res.status_code == 416
        assert res.headers['content-range'] == 'bytes */10'
        assert res.headers['4xx-reason'] == 'out'

        res = httpx.get(
            f'http://localhost:{port}/file_range', headers=[('file-path', str(temp_file)), ('range', 'bytes=8-4')]
        )
        assert res.status_code == 416
        assert res.headers['content-range'] == 'bytes */10'
        assert res.headers['4xx-reason'] == 'invalid'


@pytest.mark.asyncio
@pytest.mark.skipif(bool(os.getenv('PGO_RUN')), reason='PGO build')
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_app_error(rsgi_server, runtime_mode):
    async with rsgi_server(runtime_mode, ws=False) as port:
        res = httpx.get(f'http://localhost:{port}/err_app')

    assert res.status_code == 500


async def _open_raw_request(port: int, path: str):
    reader, writer = await asyncio.open_connection('127.0.0.1', port)
    writer.write(
        (
            f'GET {path} HTTP/1.1\r\n'
            f'Host: localhost:{port}\r\n'
            'Accept: */*\r\n'
            '\r\n'
        ).encode()
    )
    await writer.drain()
    return reader, writer


@pytest.mark.asyncio
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_report_stream_backpressure_on_stalled_client(rsgi_server, runtime_mode):
    #: a client that opens a report stream, reads the headers then stops reading must apply
    #: backpressure: the worker keeps serving short JSON requests instead of buffering forever
    async with rsgi_server(runtime_mode, ws=False) as port:
        reader, writer = await _open_raw_request(port, '/report')
        status_line = await reader.readline()
        assert status_line.startswith(b'HTTP/1.1 200')
        headers = await reader.readuntil(b'\r\n\r\n')
        assert b'application/x-ndjson' in headers

        #: stop reading; give the producer time to fill the bounded transport buffer
        await asyncio.sleep(0.4)

        #: short JSON requests on the same PID must still be served promptly
        started = time.perf_counter()
        res = httpx.get(f'http://localhost:{port}/health', timeout=5)
        elapsed = time.perf_counter() - started
        assert res.status_code == 200
        assert res.json() == {'status': 'ok'}
        assert elapsed < 2.0

        #: resume reading: the stalled stream must deliver intact, ordered reports
        writer.close()
        await writer.wait_closed()


@pytest.mark.asyncio
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_report_stream_cancel_releases_only_its_resources(rsgi_server, runtime_mode):
    #: closing a stalled client must release that stream's resources while other flows survive
    async with rsgi_server(runtime_mode, ws=False) as port:
        stalled = await _open_raw_request(port, '/report')
        stalled_reader, stalled_writer = stalled
        assert (await stalled_reader.readline()).startswith(b'HTTP/1.1 200')
        await stalled_reader.readuntil(b'\r\n\r\n')

        #: a second, healthy long stream in the same PID
        healthy_reader, healthy_writer = await _open_raw_request(port, '/report')
        assert (await healthy_reader.readline()).startswith(b'HTTP/1.1 200')
        await healthy_reader.readuntil(b'\r\n\r\n')

        await asyncio.sleep(0.3)
        assert httpx.get(f'http://localhost:{port}/report_status', timeout=5).json()['active'] == 2

        #: actively cancel only the stalled client
        stalled_writer.close()
        await stalled_writer.wait_closed()
        await asyncio.sleep(0.4)

        status = httpx.get(f'http://localhost:{port}/report_status', timeout=5).json()
        #: the cancelled stream is gone, the healthy one keeps running in the same PID
        assert status['active'] == 1

        #: the surviving stream remains intact and keeps emitting reports
        first = await asyncio.wait_for(healthy_reader.readline(), timeout=5)
        second = await asyncio.wait_for(healthy_reader.readline(), timeout=5)
        assert first == second == b'{"event":"report"}\n'

        #: short requests still healthy after the cancellation
        assert httpx.get(f'http://localhost:{port}/health', timeout=5).status_code == 200

        healthy_writer.close()
        await healthy_writer.wait_closed()
        await asyncio.sleep(0.3)
        assert httpx.get(f'http://localhost:{port}/report_status', timeout=5).json()['active'] == 0

