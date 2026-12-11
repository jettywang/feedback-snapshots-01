import hashlib
import os

import pytest

import falcon
from falcon import asgi
from falcon import testing
from falcon.asgi.multipart import MultipartForm
from falcon.media.multipart import MultipartParseOptions


@pytest.mark.parametrize(
    'body',
    [
        b'',
        b'\x00',
        b'\x00\xff',
        b'catsup',
        b'\xde\xad\xbe\xef' * 512,
        testing.rand_string(1, 2048),
        os.urandom(100 * 2**20),
    ],
    ids=['empty', 'null', 'null-ff', 'normal', 'long', 'random', 'random-large'],
)
@pytest.mark.parametrize('extra_body', [True, False])
@pytest.mark.parametrize('set_content_length', [True, False])
@pytest.mark.slow
def test_read_all(body, extra_body, set_content_length):
    if extra_body and not set_content_length:
        pytest.skip(
            'extra_body ignores set_content_length so we only need to test '
            'one of the parameter permutations'
        )

    expected_body = body if isinstance(body, bytes) else body.encode()

    def stream():
        stream_body = body
        content_length = None

        if extra_body:
            # NOTE(kgriffs): Test emitting more data than expected to the app
            content_length = len(expected_body)
            stream_body += b'\x00' if isinstance(stream_body, bytes) else '~'
        elif set_content_length:
            content_length = len(expected_body)

        return _stream(stream_body, content_length=content_length)

    async def test_iteration():
        s = stream()

        chunks = [chunk async for chunk in s]
        if not (expected_body or extra_body):
            assert not chunks

        assert b''.join(chunks) == expected_body
        assert await s.read() == b''
        assert await s.readall() == b''
        assert not [chunk async for chunk in s]
        assert s.tell() == len(expected_body)
        assert s.eof

    async def test_readall_a():
        s = stream()
        assert await s.readall() == expected_body
        assert await s.read() == b''
        assert await s.readall() == b''
        assert not [chunk async for chunk in s]
        assert s.tell() == len(expected_body)
        assert s.eof

    async def test_readall_b():
        s = stream()
        assert await s.read() == expected_body
        assert await s.readall() == b''
        assert await s.read() == b''
        assert not [chunk async for chunk in s]
        assert s.tell() == len(expected_body)
        assert s.eof

    async def test_readall_c():
        s = stream()
        body = await s.read(1)
        body += await s.read(None)
        assert body == expected_body
        assert s.tell() == len(expected_body)
        assert s.eof

    async def test_readall_d():
        s = stream()
        assert not s.closed

        if expected_body:
            assert not s.eof
        elif set_content_length:
            assert s.eof
        else:
            # NOTE(kgriffs): Stream doesn't know if there is more data
            #   coming or not until the first read.
            assert not s.eof

        assert s.tell() == 0

        assert await s.read(-2) == b''
        assert await s.read(-3) == b''
        assert await s.read(-100) == b''

        assert await s.read(-1) == expected_body
        assert await s.read(-1) == b''
        assert await s.readall() == b''
        assert await s.read() == b''
        assert not [chunk async for chunk in s]

        assert await s.read(-2) == b''

        assert s.tell() == len(expected_body)
        assert s.eof

        assert not s.closed
        s.close()
        assert s.closed

    for t in (
        test_iteration,
        test_readall_a,
        test_readall_b,
        test_readall_c,
        test_readall_d,
    ):
        falcon.async_to_sync(t)


@pytest.mark.parametrize('content_length', [None, 0, 2, 3, 7])
@pytest.mark.parametrize('read_method', ['read', 'readall', 'iterate', 'exhaust'])
async def test_tell_with_preloaded_body(content_length, read_method):
    emitter = testing.ASGIRequestEventEmitter(b'defg', chunk_size=2)
    stream = asgi.BoundedStream(
        emitter,
        first_event={'type': 'http.request', 'body': b'abc', 'more_body': True},
        content_length=content_length,
    )
    expected = b'abcdefg'[:content_length]

    assert stream.tell() == 0
    assert await stream.read(0) == b''
    assert stream.tell() == 0

    if read_method == 'read':
        first = await stream.read(1)
        assert first == expected[:1]
        assert stream.tell() == len(first)
        assert first + await stream.read() == expected
    elif read_method == 'readall':
        assert await stream.readall() == expected
    elif read_method == 'iterate':
        assert b''.join([chunk async for chunk in stream]) == expected
    else:
        await stream.exhaust()

    assert stream.tell() == len(expected)
    assert await stream.read() == b''
    assert stream.tell() == len(expected)
    assert stream.eof


def test_filelike():
    s = asgi.BoundedStream(testing.ASGIRequestEventEmitter())

    for __ in range(2):
        with pytest.raises(OSError):
            s.fileno()

        assert not s.isatty()
        assert s.readable()
        assert not s.seekable()
        assert not s.writable()

        s.close()

    assert s.closed

    # NOTE(kgriffs): Closing an already-closed stream is a noop.
    s.close()
    assert s.closed

    async def test_iteration():
        with pytest.raises(ValueError):
            await s.read()

        with pytest.raises(ValueError):
            await s.readall()

        with pytest.raises(ValueError):
            await s.exhaust()

        with pytest.raises(ValueError):
            async for chunk in s:
                pass

    falcon.async_to_sync(test_iteration)


async def test_iterate_streaming_request():
    events = iter(
        (
            {'type': 'http.request', 'body': b'Hello, ', 'more_body': True},
            {'type': 'http.request', 'body': b'World', 'more_body': True},
            {'type': 'http.request', 'body': b'!\n', 'more_body': True},
            {'type': 'http.request', 'body': b'', 'more_body': False},
            {'type': 'http.disconnect'},
        )
    )

    async def receive():
        event = next(events)
        assert event['type'] != 'http.disconnect', (
            'would hang until the client times out'
        )
        return event

    s = asgi.BoundedStream(receive)

    assert b''.join([chunk async for chunk in s]) == b'Hello, World!\n'


@pytest.mark.parametrize(
    'body',
    [
        b'',
        b'\x00',
        b'\x00\xff',
        b'catsup',
        b'\xde\xad\xbe\xef' * 512,
        testing.rand_string(1, 2048).encode(),
    ],
    ids=['empty', 'null', 'null-ff', 'normal', 'long', 'random'],
)
@pytest.mark.parametrize('chunk_size', [1, 2, 10, 64, 100, 1000, 10000])
def test_read_chunks(body, chunk_size):
    def stream():
        return _stream(body)

    async def test_nonmixed():
        s = stream()

        assert await s.read(0) == b''

        chunks = []

        while not s.eof:
            chunks.append(await s.read(chunk_size))

        assert b''.join(chunks) == body

    async def test_mixed_a():
        s = stream()

        chunks = []

        chunks.append(await s.read(chunk_size))
        chunks.append(await s.read(chunk_size))
        chunks.append(await s.readall())
        chunks.append(await s.read(chunk_size))

        assert b''.join(chunks) == body

    async def test_mixed_b():
        s = stream()

        chunks = []

        chunks.append(await s.read(chunk_size))
        chunks.append(await s.read(-1))

        assert b''.join(chunks) == body

    async def test_mixed_iter():
        s = stream()

        chunks = [await s.read(chunk_size)]
        chunks += [data async for data in s]

        assert b''.join(chunks) == body

    for t in (test_nonmixed, test_mixed_a, test_mixed_b, test_mixed_iter):
        falcon.async_to_sync(t)
        falcon.async_to_sync(t)


def test_exhaust_with_disconnect():
    async def t():
        emitter = testing.ASGIRequestEventEmitter(
            b'123456789' * 2,
            # NOTE(kgriffs): This must be small enough to create several events
            chunk_size=3,
        )
        s = asgi.BoundedStream(emitter)

        assert await s.read(1) == b'1'
        assert await s.read(2) == b'23'
        emitter.disconnect(exhaust_body=False)
        await s.exhaust()
        assert await s.read(1) == b''
        assert await s.read(100) == b''
        assert s.eof

    falcon.async_to_sync(t)


async def test_exhaust():
    emitter = testing.ASGIRequestEventEmitter(b'123456798' * 1024)
    stream = asgi.BoundedStream(emitter)

    assert await stream.read(1) == b'1'
    assert await stream.read(6) == b'234567'
    assert await stream.read(101) == b'98' + b'123456798' * 11

    await stream.exhaust()

    assert await stream.read(1) == b''
    assert await stream.read(6) == b''
    assert await stream.read(101) == b''
    assert stream.eof


def test_iteration_already_started():
    body = testing.rand_string(1, 2048).encode()
    s = _stream(body)

    async def t():
        stream_iter = s.__aiter__()

        chunks = [await stream_iter.__anext__()]

        with pytest.raises(ValueError):
            stream_iter2 = s.__aiter__()
            await stream_iter2.__anext__()

        while True:
            try:
                chunks.append(await stream_iter.__anext__())
            except StopAsyncIteration:
                break

        assert b''.join(chunks) == body

    falcon.async_to_sync(t)


def _stream(body, content_length=None):
    emitter = testing.ASGIRequestEventEmitter(body)
    return asgi.BoundedStream(emitter, content_length=content_length)


@pytest.mark.parametrize(
    'body',
    [
        b'',
        b'x',
        b'catsup',
        b'\xde\xad\xbe\xef' * 512,
        testing.rand_string(1, 2048).encode(),
    ],
    ids=['empty', 'one', 'short', 'binary', 'random'],
)
@pytest.mark.parametrize('chunk_size', [1, 2, 7, 64, 4096])
@pytest.mark.parametrize('set_content_length', [True, False])
async def test_peek_does_not_consume(body, chunk_size, set_content_length):
    content_length = len(body) if set_content_length else None
    emitter = testing.ASGIRequestEventEmitter(body, chunk_size=chunk_size)
    stream = asgi.BoundedStream(emitter, content_length=content_length)

    peek_size = max(1, min(len(body) + 1, chunk_size * 3 + 1))
    prefix = await stream.peek(peek_size)

    expected_prefix = body[:peek_size]
    assert prefix == expected_prefix
    assert stream.tell() == 0

    # The peeked prefix must be delivered again by the read() path.
    assert await stream.read(1) == body[:1]
    assert await stream.readall() == body[1:]

    stream2 = asgi.BoundedStream(
        testing.ASGIRequestEventEmitter(body, chunk_size=chunk_size),
        content_length=content_length,
    )
    assert await stream2.peek(peek_size) == expected_prefix
    assert b''.join([chunk async for chunk in stream2]) == body
    assert stream2.tell() == len(body)
    assert stream2.eof


async def test_peek_default_window_is_bounded():
    body = b'a' * (asgi.stream.DEFAULT_PEEK_SIZE + 4096)
    stream = _stream(body)

    prefix = await stream.peek()
    assert len(prefix) == asgi.stream.DEFAULT_PEEK_SIZE
    assert prefix == b'a' * asgi.stream.DEFAULT_PEEK_SIZE
    assert stream.tell() == 0

    assert await stream.readall() == body


async def test_peek_zero_size():
    stream = _stream(b'abcdef')
    assert await stream.peek(0) == b''
    assert stream.tell() == 0
    assert await stream.readall() == b'abcdef'


async def test_peek_after_eof():
    stream = _stream(b'abc')
    assert await stream.readall() == b'abc'
    assert stream.eof
    assert await stream.peek(10) == b''


def test_peek_closed_raises():
    stream = _stream(b'abc')
    stream.close()

    async def t():
        with pytest.raises(ValueError):
            await stream.peek(10)

    falcon.async_to_sync(t)


async def test_peek_with_preloaded_first_event():
    emitter = testing.ASGIRequestEventEmitter(b'defg', chunk_size=2)
    stream = asgi.BoundedStream(
        emitter,
        first_event={'type': 'http.request', 'body': b'abc', 'more_body': True},
        content_length=7,
    )

    assert await stream.peek(10) == b'abcdefg'
    assert stream.tell() == 0
    assert await stream.readall() == b'abcdefg'
    assert stream.tell() == 7
    assert stream.eof


async def test_peek_unknown_length_stops_at_terminal_event():
    events = iter(
        (
            {'type': 'http.request', 'body': b'Hello, ', 'more_body': True},
            {'type': 'http.request', 'body': b'World', 'more_body': True},
            {'type': 'http.request', 'body': b'!', 'more_body': False},
        )
    )

    async def receive():
        return next(events)

    stream = asgi.BoundedStream(receive)
    assert await stream.peek(100) == b'Hello, World!'
    assert await stream.read() == b'Hello, World!'


async def test_peek_handles_empty_and_bodyless_events():
    events = iter(
        (
            {'type': 'http.request', 'body': b'', 'more_body': True},
            {'type': 'http.request', 'more_body': True},
            {'type': 'http.request', 'body': b'data', 'more_body': False},
        )
    )

    async def receive():
        return next(events)

    stream = asgi.BoundedStream(receive)
    assert await stream.peek(10) == b'data'
    assert await stream.readall() == b'data'


async def test_peek_with_disconnect_event():
    events = iter(
        (
            {'type': 'http.request', 'body': b'12345', 'more_body': True},
            {'type': 'http.disconnect'},
        )
    )

    async def receive():
        return next(events)

    stream = asgi.BoundedStream(receive, content_length=100)
    assert await stream.peek(10) == b'12345'
    assert stream.tell() == 0

    # Peek retained the prefix; the following read delivers it and ends EOF.
    assert await stream.readall() == b'12345'
    assert stream.eof


async def test_peek_oversized_event_truncated_to_content_length():
    async def receive():
        return {'type': 'http.request', 'body': b'abcdef', 'more_body': False}

    stream = asgi.BoundedStream(receive, content_length=3)
    assert await stream.peek(10) == b'abc'
    assert await stream.readall() == b'abc'


async def test_read_size_with_oversized_event_respects_size():
    # Regression test for the over-long event accounting in BoundedStream.read.
    async def receive():
        return {'type': 'http.request', 'body': b'abcdef', 'more_body': False}

    stream = asgi.BoundedStream(receive, content_length=3)
    assert await stream.read(2) == b'ab'
    assert await stream.read() == b'c'
    assert stream.eof


def test_audit_peek_then_multipart_app_consumes_all():
    boundary = b'r072testboundary'
    machine = b'MACHINE-PEEK'
    payload = bytes(index % 251 for index in range(4096))

    def build_body():
        crlf = b'\r\n'
        body = b'--' + boundary + crlf
        body += b'Content-Disposition: form-data; name="machine"' + crlf + crlf
        body += machine + crlf
        body += b'--' + boundary + crlf
        body += b'Content-Disposition: form-data; name="payload"' + crlf
        body += b'Content-Type: application/octet-stream' + crlf + crlf
        body += payload + crlf
        body += b'--' + boundary + b'--' + crlf
        return body

    body = build_body()

    class AuditMiddleware:
        def __init__(self):
            self.seen_machine = None
            self.peeked = 0

        async def process_request(self, req, resp):
            prefix = await req.stream.peek(4096)
            self.peeked = len(prefix)

            async def prefix_source():
                yield prefix

            form = MultipartForm(
                prefix_source(),
                boundary,
                len(prefix),
                MultipartParseOptions(),
            )
            async for part in form:
                if part.name == 'machine':
                    self.seen_machine = await part.get_text()
                    break

    audit = AuditMiddleware()

    class Report:
        async def on_post(self, req, resp):
            form = await req.get_media()
            machine = None
            payload_chunks: list[bytes] = []
            async for part in form:
                if part.name == 'machine':
                    machine = await part.get_text()
                elif part.name == 'payload':
                    async for chunk in part.stream:
                        payload_chunks.append(chunk)
            payload_data = b''.join(payload_chunks)
            resp.media = {
                'machine': machine,
                'payload_sha256': hashlib.sha256(payload_data).hexdigest(),
                'payload_bytes': len(payload_data),
            }

    app = asgi.App(middleware=[audit])
    app.add_route('/reports', Report())

    client = testing.TestClient(app)
    response = client.simulate_post(
        '/reports',
        body=body,
        headers={'Content-Type': f'multipart/form-data; boundary={boundary.decode()}'},
    )

    assert response.status_code == 200
    assert response.json['machine'] == machine.decode()
    assert response.json['payload_bytes'] == len(payload)
    assert response.json['payload_sha256'] == hashlib.sha256(payload).hexdigest()
    assert audit.seen_machine == machine.decode()
    assert 0 < audit.peeked <= 4096
