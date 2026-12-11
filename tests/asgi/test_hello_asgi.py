import asyncio
import io
import os
import tempfile

import pytest

import falcon
from falcon import testing
import falcon.asgi

try:
    import aiofiles
except ImportError:
    aiofiles = None  # type: ignore[assignment]

SIZE_1_KB = 1024


@pytest.fixture
def client():
    return testing.TestClient(falcon.asgi.App())


class DataReaderWithoutClose:
    def __init__(self, data):
        self._stream = io.BytesIO(data)
        self.close_called = False

    async def read(self, num_bytes):
        return self._stream.read(num_bytes)


class DataReader(DataReaderWithoutClose):
    async def close(self):
        self.close_called = True


class HelloResource:
    sample_status = '200 OK'
    sample_unicode = 'Hello World! \x80 - ' + testing.rand_string(0, 5)
    sample_utf8 = sample_unicode.encode('utf-8')

    def __init__(self, mode):
        self.called = False
        self.mode = mode

    async def on_get(self, req, resp):
        self.called = True
        self.req, self.resp = req, resp

        resp.status = falcon.HTTP_200

        if 'stream' in self.mode:
            if 'filelike' in self.mode:
                stream = DataReader(self.sample_utf8)
            else:

                async def data_emitter():
                    for b in self.sample_utf8:
                        yield bytes([b])

                if 'stream_genfunc' in self.mode:
                    stream = data_emitter
                elif 'stream_nongenfunc' in self.mode:
                    stream = 42
                else:
                    stream = data_emitter()

            if 'stream_len' in self.mode:
                stream_len = len(self.sample_utf8)
            else:
                stream_len = None

            if 'use_helper' in self.mode:
                resp.set_stream(stream, stream_len)
            else:
                resp.stream = stream
                resp.content_length = stream_len

        if 'body' in self.mode:
            if 'bytes' in self.mode:
                resp.text = self.sample_utf8
            else:
                resp.text = self.sample_unicode

        if 'data' in self.mode:
            resp.data = self.sample_utf8

    async def on_head(self, req, resp):
        await self.on_get(req, resp)


class ClosingFilelikeHelloResource:
    sample_status = '200 OK'
    sample_unicode = 'Hello World! \x80' + testing.rand_string(0, 0)

    sample_utf8 = sample_unicode.encode('utf-8')

    def __init__(self, stream_factory):
        self.called = False
        self.stream = stream_factory(self.sample_utf8)
        self.stream_len = len(self.sample_utf8)

    async def on_get(self, req, resp):
        self.called = True
        self.req, self.resp = req, resp
        resp.status = falcon.HTTP_200
        resp.set_stream(self.stream, self.stream_len)


class ClosingStreamResource:
    class Emitter:
        def __init__(self, value, divisor):
            self._value = value
            self._divisor = divisor
            self._remainder = None

            self.closed = False

        async def close(self):
            self.closed = True

        def __aiter__(self):
            if self._remainder is None:
                quotient, self._remainder = divmod(self._value, self._divisor)
                assert quotient >= 0

            return self

        async def __anext__(self):
            if self._value == 0:
                raise StopAsyncIteration

            if self._value >= self._divisor:
                self._value -= self._divisor
                return f'{self._divisor}\n'.encode()

            self._value = 0
            return f'{self._remainder}\n'.encode()

    def __init__(self):
        self.stream = None

    async def on_get(self, req, resp):
        self.stream = None

        value = req.get_param_as_int('value', default=10)
        divisor = req.get_param_as_int('divisor', default=3)
        self.stream = resp.stream = self.Emitter(value, divisor)


class AIOFilesHelloResource:
    def __init__(self):
        self.sample_utf8 = testing.rand_string(8 * SIZE_1_KB, 16 * SIZE_1_KB).encode()

        fh, self.tempfile_name = tempfile.mkstemp()
        with open(fh, 'wb') as f:
            f.write(self.sample_utf8)

        self._aiofiles = None

    @property
    def aiofiles_closed(self):
        return not self._aiofiles or self._aiofiles.closed

    def cleanup(self):
        os.remove(self.tempfile_name)

    async def on_get(self, req, resp):
        self._aiofiles = await aiofiles.open(self.tempfile_name, 'rb')
        resp.stream = self._aiofiles


class NoStatusResource:
    async def on_get(self, req, resp):
        pass


class PartialCoroutineResource:
    def on_get(self, req, resp):
        pass

    async def on_post(self, req, resp):
        pass


class TestHelloWorld:
    def test_env_headers_list_of_tuples(self):
        env = testing.create_environ(headers=[('User-Agent', 'Falcon-Test')])
        assert env['HTTP_USER_AGENT'] == 'Falcon-Test'

    def test_root_route(self, client):
        doc = {'message': 'Hello world!'}
        resource = testing.SimpleTestResourceAsync(json=doc)
        client.app.add_route('/', resource)

        result = client.simulate_get()
        assert result.json == doc

    def test_no_route(self, client):
        result = client.simulate_get('/seenoevil')
        assert result.status_code == 404

    @pytest.mark.parametrize(
        'path,resource,get_body',
        [
            ('/body', HelloResource('body'), lambda r: r.text.encode('utf-8')),
            ('/bytes', HelloResource('body, bytes'), lambda r: r.text),
            ('/data', HelloResource('data'), lambda r: r.data),
        ],
    )
    def test_body(self, client, path, resource, get_body):
        client.app.add_route(path, resource)

        result = client.simulate_get(path)
        resp = resource.resp

        content_length = int(result.headers['content-length'])
        assert content_length == len(resource.sample_utf8)

        assert result.status == resource.sample_status
        assert resp.status == resource.sample_status
        assert get_body(resp) == resource.sample_utf8
        assert result.content == resource.sample_utf8

    def test_no_body_on_head(self, client):
        resource = HelloResource('body')
        client.app.add_route('/body', resource)
        result = client.simulate_head('/body')

        assert not result.content
        assert result.status_code == 200
        assert resource.called
        assert result.headers['content-length'] == str(len(HelloResource.sample_utf8))

    def test_stream_chunked(self, client):
        resource = HelloResource('stream')
        client.app.add_route('/chunked-stream', resource)

        result = client.simulate_get('/chunked-stream')

        assert result.content == resource.sample_utf8
        assert 'content-length' not in result.headers

    def test_stream_known_len(self, client):
        resource = HelloResource('stream, stream_len')
        client.app.add_route('/stream', resource)

        result = client.simulate_get('/stream')
        assert resource.called

        expected_len = int(resource.resp.content_length)
        actual_len = int(result.headers['content-length'])
        assert actual_len == expected_len
        assert len(result.content) == expected_len
        assert result.content == resource.sample_utf8

    def test_filelike(self, client):
        resource = HelloResource('stream, stream_len, filelike')
        client.app.add_route('/filelike', resource)

        result = client.simulate_get('/filelike')
        assert resource.called

        expected_len = int(resource.resp.content_length)
        actual_len = int(result.headers['content-length'])
        assert actual_len == expected_len
        assert len(result.content) == expected_len

        result = client.simulate_get('/filelike')
        assert resource.called

        expected_len = int(resource.resp.content_length)
        actual_len = int(result.headers['content-length'])
        assert actual_len == expected_len
        assert len(result.content) == expected_len

    def test_genfunc_error(self, client):
        resource = HelloResource('stream, stream_len, stream_genfunc')
        client.app.add_route('/filelike', resource)

        with pytest.raises(TypeError):
            client.simulate_get('/filelike')

    def test_nongenfunc_error(self, client):
        resource = HelloResource('stream, stream_len, stream_nongenfunc')
        client.app.add_route('/filelike', resource)

        with pytest.raises(TypeError):
            client.simulate_get('/filelike')

    @pytest.mark.parametrize(
        'stream_factory,assert_closed',
        [
            (DataReader, True),  # Implements close()
            (DataReaderWithoutClose, False),
        ],
    )
    def test_filelike_closing(self, client, stream_factory, assert_closed):
        resource = ClosingFilelikeHelloResource(stream_factory)
        client.app.add_route('/filelike-closing', resource)

        result = client.simulate_get('/filelike-closing')
        assert resource.called

        expected_len = int(resource.resp.content_length)
        actual_len = int(result.headers['content-length'])
        assert actual_len == expected_len
        assert len(result.content) == expected_len

        if assert_closed:
            assert resource.stream.close_called

    @pytest.mark.skipif(aiofiles is None, reason='aiofiles is required for this test')
    async def test_filelike_closing_aiofiles(self):
        resource = AIOFilesHelloResource()
        try:
            app = falcon.asgi.App()
            app.add_route('/filelike-closing', resource)

            # NOTE: Use the streamed-result simulation so that the
            #   conductor does not emit an immediate client disconnect,
            #   which would (correctly) cut the streaming response short.
            async with testing.ASGIConductor(app) as conductor:
                async with conductor.simulate_get_stream('/filelike-closing') as result:
                    assert result.status_code == 200
                    assert 'content-length' not in result.headers

                    content = b''
                    while len(content) < len(resource.sample_utf8):
                        content += await result.stream.read()

                    assert content == resource.sample_utf8

            assert resource.aiofiles_closed

        finally:
            resource.cleanup()

    def test_filelike_using_helper(self, client):
        resource = HelloResource('stream, stream_len, filelike, use_helper')
        client.app.add_route('/filelike-helper', resource)

        result = client.simulate_get('/filelike-helper')
        assert resource.called

        expected_len = int(resource.resp.content_length)
        actual_len = int(result.headers['content-length'])
        assert actual_len == expected_len
        assert len(result.content) == expected_len

    @pytest.mark.parametrize(
        'value,divisor,text,error',
        [
            (10, 3, '3\n3\n3\n1\n', None),
            (10, 7, '7\n3\n', None),
            (10, 17, '10\n', None),
            (20, 0, '', ZeroDivisionError),
        ],
    )
    def test_closing_stream(self, client, value, divisor, text, error):
        resource = ClosingStreamResource()
        client.app.add_route('/stream', resource)

        if error:
            with pytest.raises(error):
                client.simulate_get(
                    '/stream', params={'value': value, 'divisor': divisor}
                )
        else:
            result = client.simulate_get(
                '/stream', params={'value': value, 'divisor': divisor}
            )
            assert result.status_code == 200
            assert result.text == text

        assert resource.stream.closed

    def test_status_not_set(self, client):
        client.app.add_route('/nostatus', NoStatusResource())

        result = client.simulate_get('/nostatus')

        assert not result.content
        assert result.status_code == 200

    def test_coroutine_required(self, client, util):
        with util.disable_asgi_non_coroutine_wrapping():
            with pytest.raises(TypeError) as exinfo:
                client.app.add_route('/', PartialCoroutineResource())

            assert 'responder must be a non-blocking async coroutine' in str(
                exinfo.value
            )

    def test_noncoroutine_required(self):
        wsgi_app = falcon.App()

        with pytest.raises(TypeError) as exinfo:
            wsgi_app.add_route('/', PartialCoroutineResource())

        assert 'responder must be a regular synchronous method' in str(exinfo.value)


class TestStreamClientDisconnect:
    @staticmethod
    def _create_app(resource):
        app = falcon.asgi.App()
        app.add_route('/', resource)
        return app

    @staticmethod
    async def _simulate(app, req_event_emitter, resp_event_collector):
        return asyncio.create_task(
            app(
                testing.create_scope(),
                req_event_emitter,
                resp_event_collector,
            )
        )

    async def test_asyncgen_disconnect(self):
        yielded = []

        class SomeResource:
            async def on_get(self, req, resp):
                async def emitter():
                    for index in range(1000):
                        yielded.append(index)
                        yield b'chunk\n'
                        await asyncio.sleep(0.001)

                resp.stream = emitter()

        app = self._create_app(SomeResource())
        req_event_emitter = testing.ASGIRequestEventEmitter(b'')
        resp_event_collector = testing.ASGIResponseEventCollector()

        task = await self._simulate(app, req_event_emitter, resp_event_collector)

        # NOTE: Wait until the streaming is well underway.
        while len(resp_event_collector.body_chunks) < 3:
            await asyncio.sleep(0.001)

        req_event_emitter.disconnect()
        await asyncio.wait_for(task, timeout=5)

        # NOTE: Iteration stopped soon after the disconnect instead of
        #   running to completion.
        assert 0 < len(yielded) < 1000

        # NOTE: The disconnect itself is the terminal state of the request;
        #   no final EOF body event is emitted afterwards.
        last_event = resp_event_collector.events[-1]
        assert last_event['type'] == 'http.response.body'
        assert last_event['more_body']

        # NOTE: The disconnect watcher does not outlive the request.
        await asyncio.sleep(0.01)
        other_tasks = [
            t for t in asyncio.all_tasks() if t is not asyncio.current_task()
        ]
        assert not other_tasks

    async def test_filelike_disconnect(self):
        class SlowReader:
            def __init__(self):
                self.close_calls = 0
                self.remaining = 1000

            async def read(self, size):
                if self.remaining <= 0:
                    return b''

                self.remaining -= 1
                await asyncio.sleep(0.001)
                return b'chunk\n'

            async def close(self):
                self.close_calls += 1

        reader = SlowReader()

        class SomeResource:
            async def on_get(self, req, resp):
                resp.stream = reader

        app = self._create_app(SomeResource())
        req_event_emitter = testing.ASGIRequestEventEmitter(b'')
        resp_event_collector = testing.ASGIResponseEventCollector()

        task = await self._simulate(app, req_event_emitter, resp_event_collector)

        # NOTE: Wait until the streaming is well underway.
        while len(resp_event_collector.body_chunks) < 3:
            await asyncio.sleep(0.001)

        req_event_emitter.disconnect()
        await asyncio.wait_for(task, timeout=5)

        # NOTE: The stream is closed exactly once, and the remaining data
        #   is not delivered.
        assert reader.close_calls == 1
        assert reader.remaining > 0

        last_event = resp_event_collector.events[-1]
        assert last_event['type'] == 'http.response.body'
        assert last_event['more_body']

    async def test_completion_releases_disconnect_watcher(self):
        class SlowReader:
            def __init__(self):
                self.close_calls = 0
                self.remaining = 3

            async def read(self, size):
                if self.remaining <= 0:
                    return b''

                self.remaining -= 1
                await asyncio.sleep(0.001)
                return b'chunk\n'

            async def close(self):
                self.close_calls += 1

        reader = SlowReader()

        class SomeResource:
            async def on_get(self, req, resp):
                resp.stream = reader

        app = self._create_app(SomeResource())
        req_event_emitter = testing.ASGIRequestEventEmitter(b'')
        resp_event_collector = testing.ASGIResponseEventCollector()

        task = await self._simulate(app, req_event_emitter, resp_event_collector)

        # NOTE: No disconnect is ever simulated; the request must still
        #   complete promptly instead of waiting on the disconnect watcher.
        await asyncio.wait_for(task, timeout=5)

        assert reader.close_calls == 1
        assert b''.join(resp_event_collector.body_chunks) == b'chunk\n' * 3
        assert resp_event_collector.events[-1] == {'type': 'http.response.body'}
        assert resp_event_collector.more_body is False

    async def test_stream_error_releases_disconnect_watcher(self):
        class SomeResource:
            async def on_get(self, req, resp):
                async def emitter():
                    yield b'chunk\n'
                    raise ValueError('stream failed')

                resp.stream = emitter()

        app = self._create_app(SomeResource())
        req_event_emitter = testing.ASGIRequestEventEmitter(b'')
        resp_event_collector = testing.ASGIResponseEventCollector()

        task = await self._simulate(app, req_event_emitter, resp_event_collector)

        # NOTE: A missing watcher cleanup would surface as a TimeoutError
        #   here instead of the original error.
        with pytest.raises(ValueError, match='stream failed'):
            await asyncio.wait_for(task, timeout=5)
