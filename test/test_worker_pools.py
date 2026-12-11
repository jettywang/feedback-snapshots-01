import eventlet
import pytest
from eventlet import Timeout, spawn
from eventlet.event import Event

from nameko.constants import (
    HTTP_WORKER_POOL_KEY, MAX_WORKERS_CONFIG_KEY,
    WORKER_POOL_QUEUE_LIMITS_CONFIG_KEY, WORKER_POOL_SIZES_CONFIG_KEY
)
from nameko.containers import ServiceContainer
from nameko.exceptions import ConfigurationError, WorkerQueueFull
from nameko.extensions import DependencyProvider, Entrypoint
from nameko.testing.utils import get_extension


class SpamDependency(DependencyProvider):
    def get_dependency(self, worker_ctx):
        return None


class HttpEntrypoint(Entrypoint):
    worker_pool_key = HTTP_WORKER_POOL_KEY


class InternalEntrypoint(Entrypoint):
    pass


http_entrypoint = HttpEntrypoint.decorator
internal_entrypoint = InternalEntrypoint.decorator

web_release = Event()
task_release = Event()


@pytest.fixture(autouse=True)
def reset_events():
    global web_release, task_release
    web_release = Event()
    task_release = Event()


class Service(object):
    name = 'service'

    spam = SpamDependency()

    @http_entrypoint
    def web(self, arg):
        web_release.wait()
        return arg

    @internal_entrypoint
    def task(self, arg):
        task_release.wait()
        return arg


def get_http(container):
    return get_extension(container, HttpEntrypoint, method_name='web')


def get_internal(container):
    return get_extension(container, InternalEntrypoint, method_name='task')


def wait_for(predicate, timeout=5):
    with Timeout(timeout):
        while not predicate():
            eventlet.sleep(0.01)


def entrypoint_metrics(container, entrypoint):
    key = container.worker_metrics.entrypoint_key(entrypoint)
    return container.worker_metrics.snapshot()[key]


class TestPoolIsolation(object):

    def test_http_workers_use_dedicated_pool(self):
        container = ServiceContainer(
            Service, config={MAX_WORKERS_CONFIG_KEY: 1})

        http_dep = get_http(container)
        internal_dep = get_internal(container)

        # occupy the only http worker slot
        container.spawn_worker(http_dep, ['web'], {})
        # an internal worker still runs immediately on its own pool
        internal_ctx = container.spawn_worker(internal_dep, ['task'], {})

        wait_for(lambda: len(container._worker_threads) == 2)

        stats = container.worker_pool_stats()
        assert stats['http']['running'] == 1
        assert stats['default']['running'] == 1

        web_release.send(None)
        task_release.send(None)
        wait_for(lambda: not container._worker_threads)
        assert internal_ctx  # worker context was returned, not queued

    def test_pool_size_from_config(self):
        container = ServiceContainer(Service, config={
            WORKER_POOL_SIZES_CONFIG_KEY: {HTTP_WORKER_POOL_KEY: 3},
        })
        get_http(container)  # ensure extension is bound
        pool = container._get_worker_pool(HTTP_WORKER_POOL_KEY)
        assert pool.size == 3
        # default pool still uses max_workers
        assert container._get_worker_pool(None).size == 10

    def test_pool_size_defaults_to_max_workers(self):
        container = ServiceContainer(
            Service, config={MAX_WORKERS_CONFIG_KEY: 2})
        pool = container._get_worker_pool(HTTP_WORKER_POOL_KEY)
        assert pool.size == 2


class TestResizeWorkerPool(object):

    def test_resize_releases_queued_workers(self):
        container = ServiceContainer(Service, config={
            WORKER_POOL_SIZES_CONFIG_KEY: {HTTP_WORKER_POOL_KEY: 1},
        })
        http_dep = get_http(container)

        container.spawn_worker(http_dep, ['first'], {})
        wait_for(lambda: container.worker_pool_stats()['http']['running'] == 1)

        # second spawn queues behind the full pool
        gt = spawn(container.spawn_worker, http_dep, ['second'], {})
        wait_for(lambda: container.worker_pool_stats()['http']['queued'] == 1)
        assert not gt.dead

        # hot-resize: the queued worker is released, in-flight continues
        container.resize_worker_pool(HTTP_WORKER_POOL_KEY, 2)
        wait_for(lambda: gt.dead)
        wait_for(
            lambda: container.worker_pool_stats()['http']['running'] == 2)

        assert container.worker_pool_stats()['http']['size'] == 2
        web_release.send(None)
        wait_for(lambda: not container._worker_threads)

    def test_shrink_keeps_inflight_workers(self):
        container = ServiceContainer(Service, config={
            WORKER_POOL_SIZES_CONFIG_KEY: {HTTP_WORKER_POOL_KEY: 2},
        })
        http_dep = get_http(container)

        container.spawn_worker(http_dep, ['one'], {})
        container.spawn_worker(http_dep, ['two'], {})
        wait_for(lambda: container.worker_pool_stats()['http']['running'] == 2)

        container.resize_worker_pool(HTTP_WORKER_POOL_KEY, 1)
        # both in-flight workers keep running
        assert container.worker_pool_stats()['http']['running'] == 2

        web_release.send(None)
        wait_for(lambda: not container._worker_threads)

    def test_resize_rejects_invalid_size(self):
        container = ServiceContainer(Service, config={})
        with pytest.raises(ConfigurationError):
            container.resize_worker_pool(HTTP_WORKER_POOL_KEY, 0)


class TestQueueLimit(object):

    def test_spawn_beyond_limit_fails_fast(self):
        container = ServiceContainer(Service, config={
            WORKER_POOL_SIZES_CONFIG_KEY: {HTTP_WORKER_POOL_KEY: 1},
            WORKER_POOL_QUEUE_LIMITS_CONFIG_KEY: {HTTP_WORKER_POOL_KEY: 1},
        })
        http_dep = get_http(container)

        container.spawn_worker(http_dep, ['running'], {})
        wait_for(lambda: container.worker_pool_stats()['http']['running'] == 1)

        # one queued spawn is within the limit
        gt = spawn(container.spawn_worker, http_dep, ['queued'], {})
        wait_for(lambda: container.worker_pool_stats()['http']['queued'] == 1)

        # the next spawn exceeds the limit and fails fast
        with pytest.raises(WorkerQueueFull):
            container.spawn_worker(http_dep, ['rejected'], {})

        # failed spawn left no trace in the counts
        metrics = entrypoint_metrics(container, http_dep)
        assert metrics['active'] == 2
        assert metrics['started'] == 2

        web_release.send(None)
        wait_for(lambda: gt.dead)
        wait_for(lambda: not container._worker_threads)

    def test_limit_is_hot_tunable(self):
        container = ServiceContainer(Service, config={
            WORKER_POOL_SIZES_CONFIG_KEY: {HTTP_WORKER_POOL_KEY: 1},
        })
        http_dep = get_http(container)

        container.spawn_worker(http_dep, ['running'], {})
        wait_for(lambda: container.worker_pool_stats()['http']['running'] == 1)

        container.set_worker_pool_queue_limit(HTTP_WORKER_POOL_KEY, 0)
        with pytest.raises(WorkerQueueFull):
            container.spawn_worker(http_dep, ['rejected'], {})

        container.set_worker_pool_queue_limit(HTTP_WORKER_POOL_KEY, None)
        gt = spawn(container.spawn_worker, http_dep, ['queued'], {})
        wait_for(lambda: container.worker_pool_stats()['http']['queued'] == 1)

        web_release.send(None)
        wait_for(lambda: gt.dead)
        wait_for(lambda: not container._worker_threads)


class TestWorkerMetrics(object):

    def test_completion_counts_and_receipt(self):
        container = ServiceContainer(Service, config={})
        http_dep = get_http(container)

        worker_ctx = container.spawn_worker(http_dep, ['web'], {})
        web_release.send(None)
        wait_for(lambda: not container._worker_threads)

        metrics = entrypoint_metrics(container, http_dep)
        assert metrics['active'] == 0
        assert metrics['started'] == 1
        assert metrics['completed'] == 1

        (receipt,) = metrics['receipts']
        assert receipt['outcome'] == 'completed'
        assert receipt['call_id'] == worker_ctx.call_id
        assert receipt['pool'] == HTTP_WORKER_POOL_KEY
        assert receipt['duration'] is not None
        assert receipt['finished_at'] >= receipt['started_at']

    def test_error_receipt(self):
        container = ServiceContainer(Service, config={})
        internal_dep = get_internal(container)

        class Boom(Exception):
            pass

        container.spawn_worker(internal_dep, ['task'], {})
        task_release.send(None)
        wait_for(lambda: not container._worker_threads)

        # make the worker raise instead
        Service.boom = internal_entrypoint(lambda self: 1 / 0)
        try:
            container2 = ServiceContainer(Service, config={})
            boom_dep = get_extension(
                container2, InternalEntrypoint, method_name='boom')
            container2.spawn_worker(boom_dep, [], {})
            wait_for(lambda: not container2._worker_threads)

            metrics = entrypoint_metrics(container2, boom_dep)
            assert metrics['completed'] == 1
            (receipt,) = metrics['receipts']
            assert receipt['outcome'] == 'error'
            assert receipt['exc_type'] == 'ZeroDivisionError'
        finally:
            del Service.boom

    def test_counts_are_per_entrypoint(self):
        container = ServiceContainer(Service, config={})
        http_dep = get_http(container)
        internal_dep = get_internal(container)

        container.spawn_worker(http_dep, ['web'], {})
        container.spawn_worker(internal_dep, ['task'], {})
        container.spawn_worker(internal_dep, ['task'], {})

        wait_for(lambda: len(container._worker_threads) == 3)

        assert entrypoint_metrics(container, http_dep)['active'] == 1
        assert entrypoint_metrics(container, internal_dep)['active'] == 2

        web_release.send(None)
        task_release.send(None)
        wait_for(lambda: not container._worker_threads)

        assert entrypoint_metrics(container, http_dep)['completed'] == 1
        assert entrypoint_metrics(container, internal_dep)['completed'] == 2


class TestKillWorker(object):

    def test_kill_worker_records_reason_and_releases_slot(self):
        container = ServiceContainer(Service, config={})
        http_dep = get_http(container)

        worker_ctx = container.spawn_worker(http_dep, ['web'], {})
        wait_for(lambda: len(container._worker_threads) == 1)

        assert container.kill_worker(
            worker_ctx, reason='client_disconnected')
        wait_for(lambda: not container._worker_threads)

        metrics = entrypoint_metrics(container, http_dep)
        assert metrics['active'] == 0
        assert metrics['completed'] == 1
        (receipt,) = metrics['receipts']
        assert receipt['outcome'] == 'client_disconnected'

    def test_kill_worker_leaves_other_workers_alone(self):
        container = ServiceContainer(Service, config={})
        http_dep = get_http(container)
        internal_dep = get_internal(container)

        web_ctx = container.spawn_worker(http_dep, ['web'], {})
        container.spawn_worker(internal_dep, ['task'], {})
        wait_for(lambda: len(container._worker_threads) == 2)

        container.kill_worker(web_ctx, reason='client_disconnected')
        wait_for(lambda: len(container._worker_threads) == 1)

        # the internal worker is still running and completes normally
        assert entrypoint_metrics(container, internal_dep)['active'] == 1
        task_release.send(None)
        wait_for(lambda: not container._worker_threads)

        (receipt,) = entrypoint_metrics(container, internal_dep)['receipts']
        assert receipt['outcome'] == 'completed'

    def test_kill_unknown_worker_is_noop(self):
        container = ServiceContainer(Service, config={})
        assert not container.kill_worker(object(), reason='gone')


class TestNeighborLatencyDuringResize(object):
    """ The neighboring (internal) entrypoint must stay fast while the http
    pool is adjusted: P99 below 200ms and fewer than 32 extra queued items
    between two consecutive adjustments.
    """

    def test_internal_workers_unaffected_by_http_adjustments(self):
        container = ServiceContainer(Service, config={
            WORKER_POOL_SIZES_CONFIG_KEY: {HTTP_WORKER_POOL_KEY: 4},
        })
        http_dep = get_http(container)
        internal_dep = get_internal(container)

        # occupy the http pool with slow requests
        for _ in range(4):
            container.spawn_worker(http_dep, ['web'], {})
        wait_for(lambda: container.worker_pool_stats()['http']['running'] == 4)

        # first adjustment
        container.resize_worker_pool(HTTP_WORKER_POOL_KEY, 1)

        # internal workers flow through their own pool between adjustments
        task_release.send(None)
        for _ in range(20):
            ctx = container.spawn_worker(internal_dep, ['task'], {})
            wait_for(lambda: ctx not in container._worker_threads)

        # second adjustment
        container.resize_worker_pool(HTTP_WORKER_POOL_KEY, 8)

        metrics = entrypoint_metrics(container, internal_dep)
        assert metrics['completed'] == 20
        assert metrics['queue_delay']['p99_ms'] <= 200
        assert metrics['duration']['p99_ms'] <= 200

        stats = container.worker_pool_stats()
        assert stats['default']['queued'] < 32

        web_release.send(None)
        wait_for(lambda: not container._worker_threads)
