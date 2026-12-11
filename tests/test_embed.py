import asyncio
import os
import sys

import httpx
import pytest

from granian._granian import BUILD_GIL
from granian.constants import Interfaces
from granian.server.embed import Server as EmbeddedGranian


IS_WIN = sys.platform == 'win32'


async def app(scope, protocol):
    protocol.response_str(200, [], 'hello')


@pytest.fixture(scope='function')
def loop():
    return asyncio.new_event_loop()


@pytest.fixture(scope='function')
def embed_server(server_port):
    return EmbeddedGranian(app, port=server_port)


@pytest.mark.skipif(not BUILD_GIL, reason='free-threaded Python')
def test_embed_server(loop, server_port, embed_server):
    data = {}

    async def client():
        await asyncio.sleep(1.5)

        h = httpx.AsyncClient()
        try:
            data['res'] = await h.get(f'http://localhost:{server_port}')
        finally:
            embed_server.stop()

    server_task = loop.create_task(embed_server.serve())
    loop.run_until_complete(client())

    assert data['res'].status_code == 200
    assert data['res'].text == 'hello'

    loop.run_until_complete(server_task)


class _GenerationApp:
    """Application factory whose generations can block or fail their startup."""

    def __init__(self, state, generation):
        self.state = state
        self.generation = generation

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'lifespan':
            while True:
                message = await receive()
                if message['type'] == 'lifespan.startup':
                    self.state.startup_started.append(self.generation)
                    if self.generation in self.state.fail_generations:
                        await send({'type': 'lifespan.startup.failed', 'message': 'rejected generation'})
                        return
                    await send({'type': 'lifespan.startup.complete'})
                elif message['type'] == 'lifespan.shutdown':
                    await send({'type': 'lifespan.shutdown.complete'})
                    return

        if scope['path'] == '/hold':
            self.state.held_started.set()
            await self.state.hold_release.wait()
            body = b'held'
        else:
            body = f'g{self.generation}'.encode()
        headers = [(b'content-length', str(len(body)).encode())]
        await send({'type': 'http.response.start', 'status': 200, 'headers': headers})
        await send({'type': 'http.response.body', 'body': body})


class _GenerationState:
    def __init__(self):
        self.generation = 0
        self.fail_generations = set()
        self.startup_started = []
        self.held_started = None
        self.hold_release = None


@pytest.fixture(scope='function')
def uds_path(tmp_path):
    return tmp_path / 'granian.sock'


async def _start(factory, path, **kwargs):
    server = EmbeddedGranian(factory, factory=True, interface=Interfaces.ASGI, uds=path, **kwargs)
    return server, asyncio.ensure_future(server.serve())


async def _wait_ready(path, target='/', timeout=5.0):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        try:
            return await _request_async(path, target)
        except Exception:
            await asyncio.sleep(0.02)
    raise RuntimeError('embedded server never became ready')


def _request(path, target='/'):
    client = httpx.Client(transport=httpx.HTTPTransport(uds=str(path)), timeout=5)
    try:
        response = client.get(f'http://granian{target}')
        return response.status_code, response.text
    finally:
        client.close()


async def _request_async(path, target='/'):
    return await asyncio.to_thread(_request, path, target)


def _inode(path):
    return os.stat(path).st_ino


@pytest.mark.skipif(not BUILD_GIL, reason='free-threaded Python')
@pytest.mark.skipif(IS_WIN, reason='no UDS on win')
def test_embed_uds_failed_candidate_keeps_generation(loop, uds_path):
    state = _GenerationState()

    def factory():
        state.generation += 1
        return _GenerationApp(state, state.generation)

    async def scenario():
        server, task = await _start(factory, uds_path)
        status, body = await _wait_ready(uds_path)
        assert (status, body) == (200, 'g1')
        initial_inode = _inode(uds_path)

        state.fail_generations = {2}
        receipt = await server.reconfigure()
        assert receipt.generation == 1
        assert receipt.inode == initial_inode
        assert server.generation == 1
        assert _inode(uds_path) == initial_inode

        # The rejected candidate must not have replaced the advertised listener.
        assert (await _request_async(uds_path)) == (200, 'g1')

        state.fail_generations.clear()
        receipt = await server.reconfigure()
        assert receipt.generation == 2
        assert receipt.inode == _inode(uds_path)
        # The rejected candidate still consumed a factory build: the next generation is g3.
        assert (await _request_async(uds_path)) == (200, 'g3')

        server.stop()
        await task

    loop.run_until_complete(scenario())


@pytest.mark.skipif(not BUILD_GIL, reason='free-threaded Python')
@pytest.mark.skipif(IS_WIN, reason='no UDS on win')
def test_embed_uds_publish_keeps_inflight(loop, uds_path):
    state = _GenerationState()
    state.hold_release = asyncio.Event()
    state.held_started = asyncio.Event()

    def factory():
        state.generation += 1
        return _GenerationApp(state, state.generation)

    async def scenario():
        server, task = await _start(factory, uds_path, workers_kill_timeout=1)
        await _wait_ready(uds_path)
        old_inode = _inode(uds_path)
        held = asyncio.ensure_future(_request_async(uds_path, '/hold'))
        await asyncio.wait_for(state.held_started.wait(), timeout=5)

        receipt = await server.reconfigure()
        assert receipt.generation == 2
        assert receipt.inode == _inode(uds_path)
        assert receipt.inode != old_inode

        # A new connection reaches the new generation while the old one still serves.
        assert (await _request_async(uds_path)) == (200, 'g2')
        state.hold_release.set()
        assert (await asyncio.wait_for(held, 10)) == (200, 'held')

        await server.wait_drained()
        assert not [worker for worker in server.wrks if not worker.is_alive()]

        server.stop()
        await task
        assert not uds_path.exists()

    loop.run_until_complete(scenario())
