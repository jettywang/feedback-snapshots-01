import socket

import eventlet
import pytest
from eventlet import Timeout
from eventlet.event import Event

from nameko.constants import (
    HTTP_WORKER_POOL_KEY, MAX_WORKERS_CONFIG_KEY,
    WORKER_POOL_QUEUE_LIMITS_CONFIG_KEY
)
from nameko.extensions import Entrypoint
from nameko.testing.utils import get_extension
from nameko.web.handlers import http


worker_release = Event()
internal_release = Event()
started = []


@pytest.fixture(autouse=True)
def reset_state():
    global worker_release, internal_release
    worker_release = Event()
    internal_release = Event()
    del started[:]


class InternalEntrypoint(Entrypoint):
    pass


class ExampleService(object):
    name = 'exampleservice'

    @http('GET', '/slow')
    def do_slow(self, request):
        started.append('slow')
        worker_release.wait()
        return 'done'

    @http('GET', '/fast')
    def do_fast(self, request):
        return 'ok'

    @InternalEntrypoint.decorator
    def internal_task(self):
        started.append('internal')
        internal_release.wait()
        return 'done'


def make_request(port, path='/slow'):
    sock = socket.create_connection(('127.0.0.1', port))
    sock.sendall(
        'GET {} HTTP/1.1\r\nHost: localhost\r\n\r\n'.format(path).encode())
    return sock


def wait_for(predicate, timeout=5):
    with Timeout(timeout):
        while not predicate():
            eventlet.sleep(0.01)


def metrics_for(container, method_name):
    key = 'HttpRequestHandler.{}'.format(method_name)
    return container.worker_metrics.snapshot()[key]


def test_disconnect_releases_worker(
    container_factory, web_config, web_config_port, web_session
):
    container = container_factory(ExampleService, web_config)
    container.start()

    sock = make_request(web_config_port)
    wait_for(lambda: started == ['slow'])
    assert metrics_for(container, 'do_slow')['active'] == 1

    # client goes away before the worker completes
    sock.close()

    wait_for(lambda: metrics_for(container, 'do_slow')['active'] == 0)

    metrics = metrics_for(container, 'do_slow')
    assert metrics['completed'] == 1
    (receipt,) = metrics['receipts']
    assert receipt['outcome'] == 'client_disconnected'
    assert receipt['pool'] == HTTP_WORKER_POOL_KEY

    # the server is unaffected
    assert web_session.get('/fast').text == 'ok'
    assert metrics_for(container, 'do_fast')['completed'] == 1


def test_disconnect_does_not_disturb_internal_workers(
    container_factory, web_config, web_config_port
):
    container = container_factory(ExampleService, web_config)
    container.start()

    internal_dep = get_extension(
        container, InternalEntrypoint, method_name='internal_task')
    container.spawn_worker(internal_dep, [], {})
    wait_for(lambda: started == ['internal'])

    sock = make_request(web_config_port)
    wait_for(lambda: started == ['internal', 'slow'])
    sock.close()
    wait_for(lambda: metrics_for(container, 'do_slow')['active'] == 0)

    # the internal worker is still running and completes normally
    internal_key = 'InternalEntrypoint.internal_task'
    snapshot = container.worker_metrics.snapshot()
    assert snapshot[internal_key]['active'] == 1

    internal_release.send(None)
    wait_for(
        lambda: container.worker_metrics.snapshot()
        [internal_key]['active'] == 0)

    (receipt,) = container.worker_metrics.snapshot()[internal_key]['receipts']
    assert receipt['outcome'] == 'completed'


def test_burst_of_disconnects_counts_accurately(
    container_factory, web_config, web_config_port, web_session
):
    container = container_factory(ExampleService, web_config)
    container.start()

    socks = [make_request(web_config_port) for _ in range(5)]
    wait_for(lambda: metrics_for(container, 'do_slow')['active'] == 5)

    for sock in socks:
        sock.close()

    wait_for(lambda: metrics_for(container, 'do_slow')['active'] == 0)

    metrics = metrics_for(container, 'do_slow')
    assert metrics['started'] == 5
    assert metrics['completed'] == 5
    outcomes = [r['outcome'] for r in metrics['receipts']]
    assert outcomes == ['client_disconnected'] * 5

    assert web_session.get('/fast').text == 'ok'


def test_disconnect_while_queued(
    container_factory, web_config, web_config_port, web_session
):
    web_config[MAX_WORKERS_CONFIG_KEY] = 1
    container = container_factory(ExampleService, web_config)
    container.start()

    # occupy the single http worker
    sock1 = make_request(web_config_port)
    wait_for(lambda: started == ['slow'])

    # this request queues behind the full pool, then its client leaves
    sock2 = make_request(web_config_port)
    wait_for(lambda: container.worker_pool_stats()['http']['queued'] == 1)
    sock2.close()

    # release the first worker; the queued worker gets a slot but its
    # client is gone, so it is killed instead of running to completion
    worker_release.send(None)
    wait_for(lambda: metrics_for(container, 'do_slow')['active'] == 0)

    metrics = metrics_for(container, 'do_slow')
    assert metrics['completed'] == 2
    outcomes = sorted(r['outcome'] for r in metrics['receipts'])
    assert outcomes == ['client_disconnected', 'completed']

    sock1.close()
    assert web_session.get('/fast').text == 'ok'


def test_queue_limit_returns_503(
    container_factory, web_config, web_config_port, web_session
):
    web_config[MAX_WORKERS_CONFIG_KEY] = 1
    web_config[WORKER_POOL_QUEUE_LIMITS_CONFIG_KEY] = {
        HTTP_WORKER_POOL_KEY: 1,
    }
    container = container_factory(ExampleService, web_config)
    container.start()

    sock1 = make_request(web_config_port)
    wait_for(lambda: started == ['slow'])

    # one queued request is within the limit
    sock2 = make_request(web_config_port)
    wait_for(lambda: container.worker_pool_stats()['http']['queued'] == 1)

    # the next request exceeds the queue limit and is rejected fast
    response = web_session.get('/slow')
    assert response.status_code == 503

    # rejected requests are not counted as active
    assert metrics_for(container, 'do_slow')['active'] == 2

    worker_release.send(None)
    wait_for(lambda: metrics_for(container, 'do_slow')['active'] == 0)
    sock1.close()
    sock2.close()
