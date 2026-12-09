from __future__ import annotations

import threading
import time
from queue import Empty as QueueEmpty

import pytest

from kombu import Connection, pools
from kombu.pools import ProducerPool


def _memory_connection(label):
    return Connection(f'memory://cutover-{label}')


def _drain(queue_name, count, timeout=2.0):
    connection = Connection('memory://cutover-consumer')
    try:
        simple = connection.SimpleQueue(queue_name)
        messages = []
        deadline = time.monotonic() + timeout
        while len(messages) < count and time.monotonic() < deadline:
            try:
                message = simple.get(block=True, timeout=0.1)
            except QueueEmpty:
                continue
            messages.append(message.payload)
            message.ack()
        simple.close()
        return messages
    finally:
        connection.close()


class test_ProducerPoolCutover:
    def test_cutover_rotates_independent_generation(self):
        old = _memory_connection('old')
        new = _memory_connection('new')
        old_connections = old.Pool(limit=3)
        pool = ProducerPool(old_connections, limit=3)

        generation = pool.cutover(new)

        assert isinstance(generation, ProducerPool)
        assert pool.active_generation is generation
        assert pool.generations == (pool, generation)
        assert pool.connections is old_connections
        assert generation.connections.connection is new
        assert generation.limit == 3
        assert generation.connections.limit == 3
        stats = pool.generation_stats()
        assert 'cutover-new' in stats[1]['endpoint']
        assert stats[0]['active'] is False
        assert stats[1]['active'] is True

    def test_cutover_accepts_url_and_connections_pool(self):
        pool = ProducerPool(Connection('memory://cutover-init').Pool(limit=2),
                            limit=2)
        generation = pool.cutover('memory://cutover-url-new')
        assert generation.connections.connection.hostname == 'cutover-url-new'

        other = Connection('memory://cutover-explicit').Pool(limit=5)
        second = pool.cutover(connections=other, limit=5)
        assert second.connections is other
        assert second.limit == 5
        assert pool.active_generation is second

    def test_cutover_requires_endpoint(self):
        pool = ProducerPool(Connection('memory://cutover-none').Pool(limit=1),
                            limit=1)
        with pytest.raises(TypeError, match='cutover'):
            pool.cutover()

    def test_new_traffic_does_not_wait_for_long_old_borrows(self):
        limit = 3
        old = _memory_connection('block-old')
        new = _memory_connection('block-new')
        pool = ProducerPool(old.Pool(limit=limit), limit=limit)

        held = [pool.acquire(block=True) for _ in range(limit)]
        assert len(pool._dirty) == limit
        assert {p.__connection__.hostname for p in held} == {'cutover-block-old'}

        pool.cutover(new)

        started = time.monotonic()
        with pool.acquire(block=True, timeout=2) as producer:
            elapsed = time.monotonic() - started
            assert producer.__connection__.hostname == 'cutover-block-new'
            assert elapsed < 1.0
        # The exhausted original generation is untouched by the new borrow.
        assert len(pool._dirty) == limit
        assert pool._resource.qsize() == 0

        for producer in held:
            producer.release()
        pool.force_close_all()

    def test_late_returns_route_to_original_generation(self):
        limit = 2
        pool = ProducerPool(_memory_connection('return-old').Pool(limit=limit),
                            limit=limit)
        held = [pool.acquire() for _ in range(limit)]
        held_ids = {id(p) for p in held}

        generation = pool.cutover(_memory_connection('return-new'))
        with pool.acquire() as fresh:
            assert fresh.__connection__.hostname == 'cutover-return-new'

        for producer in held:
            producer.release()

        # Old borrowers are back in the original generation's idle queue.
        assert pool._dirty == set()
        assert pool._resource.qsize() == limit
        queued_old = list(pool._resource.queue)
        assert {id(p) for p in queued_old} <= held_ids
        # They never entered the new generation's queue or dirty set.
        assert all(id(p) not in held_ids for p in generation._resource.queue)
        assert not any(id(p) in held_ids for p in generation._dirty)
        assert generation._dirty == set()

        # New borrows after the late returns still come from the new endpoint.
        with pool.acquire() as producer:
            assert producer.__connection__.hostname == 'cutover-return-new'
        pool.force_close_all()

    def test_old_borrow_completes_on_original_endpoint_after_cutover(self):
        run = 'cutover-deliver'
        old_q = f'{run}-old-q'
        new_q = f'{run}-new-q'
        limit = 2
        pool = ProducerPool(_memory_connection('deliver-old').Pool(limit=limit),
                            limit=limit)
        held = [pool.acquire() for _ in range(limit)]
        pool.cutover(_memory_connection('deliver-new'))

        for index, producer in enumerate(held):
            producer.publish({'where': 'old', 'i': index}, routing_key=old_q)

        with pool.acquire() as producer:
            assert producer.__connection__.hostname == 'cutover-deliver-new'
            producer.publish({'where': 'new'}, routing_key=new_q)

        for producer in held:
            producer.release()

        old_messages = _drain(old_q, limit)
        new_messages = _drain(new_q, 1)
        assert sorted(m['i'] for m in old_messages) == [0, 1]
        assert all(m['where'] == 'old' for m in old_messages)
        assert new_messages == [{'where': 'new'}]
        pool.force_close_all()

    def test_concurrent_short_traffic_routes_to_current_generation(self):
        run = 'cutover-concurrent'
        queue = f'{run}-q'
        pool = ProducerPool(
            _memory_connection('concurrent-old').Pool(limit=4), limit=4)
        held = [pool.acquire() for _ in range(4)]
        pool.cutover(_memory_connection('concurrent-new'))

        errors = []
        endpoints = []
        endpoint_lock = threading.Lock()
        latencies = []

        def worker(worker_id):
            for seq in range(20):
                start = time.monotonic()
                try:
                    with pool.acquire(block=True, timeout=5) as producer:
                        endpoint = producer.__connection__.hostname
                        producer.publish(
                            {'worker': worker_id, 'seq': seq},
                            routing_key=queue,
                        )
                    with endpoint_lock:
                        endpoints.append(endpoint)
                        latencies.append((time.monotonic() - start) * 1000)
                except BaseException as exc:  # pragma: no cover - failure path
                    errors.append(repr(exc))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
            assert not thread.is_alive()

        assert not errors, errors
        assert len(endpoints) == 160
        assert set(endpoints) == {'cutover-concurrent-new'}
        assert sorted(latencies)[int(0.99 * len(latencies)) - 1] < 90.0

        for producer in held:
            producer.release()
        messages = _drain(queue, 160)
        assert len(messages) == 160
        pool.force_close_all()

    def test_connection_peak_bounded_by_sum_of_generation_limits(self):
        limit = 3
        pool = ProducerPool(
            _memory_connection('budget-old').Pool(limit=limit), limit=limit)
        held_old = [pool.acquire() for _ in range(limit)]
        pool.cutover(_memory_connection('budget-new'))
        held_new = [pool.acquire() for _ in range(limit)]

        for stats in pool.generation_stats():
            tracked = (stats['connections_checked_out'] or 0) + (
                stats['connections_idle'] or 0)
            assert tracked <= stats['connections_limit'] == limit
        assert sum(s['connections_limit'] for s in pool.generation_stats()) == 2 * limit

        for producer in held_new + held_old:
            producer.release()
        for stats in pool.generation_stats():
            assert stats['producers_checked_out'] == 0
        pool.force_close_all()

    def test_force_close_all_closes_every_generation(self):
        pool = ProducerPool(
            _memory_connection('close-old').Pool(limit=2), limit=2)
        generation = pool.cutover(_memory_connection('close-new'))
        with pool.acquire():
            pass
        pool.force_close_all()
        assert pool._closed is True
        assert generation._closed is True
        assert generation.connections._closed is True

    def test_resize_propagates_to_generations(self):
        pool = ProducerPool(
            _memory_connection('resize-old').Pool(limit=4), limit=4)
        generation = pool.cutover(_memory_connection('resize-new'))
        pool.resize(2)
        assert pool.limit == 2
        assert generation.limit == 2
        pool.force_close_all()

    def test_global_producers_group_cutover(self):
        pools.reset()
        try:
            old = Connection('memory://cutover-global-old')
            new = Connection('memory://cutover-global-new')
            pool = pools.producers[old]
            assert isinstance(pool, ProducerPool)
            pool.cutover(new)
            with pool.acquire(block=True, timeout=2) as producer:
                assert producer.__connection__.hostname == 'cutover-global-new'
        finally:
            pools.reset()


class test_CutoverWithMockEndpoint:
    def test_cutover_uses_supplied_connection_pool(self):
        from unittest.mock import Mock

        connections = Mock()
        connections.acquire.return_value = Mock()
        pool = ProducerPool(connections, limit=2)

        new_connections = Mock()
        generation = pool.cutover(connections=new_connections, limit=7)

        assert generation.connections is new_connections
        assert generation.limit == 7
        assert pool.active_generation is generation
        # The original pool and its mock connection pool are untouched.
        assert pool.connections is connections
        assert len(pool._rotated_generations) == 1

    def test_cutover_calls_endpoint_pool_factory(self):
        from unittest.mock import Mock

        pool = ProducerPool(Mock(), limit=2)
        endpoint = Mock()
        endpoint.Pool.return_value = Mock(name='new-conn-pool')

        generation = pool.cutover(endpoint)

        endpoint.Pool.assert_called_once_with(limit=2)
        assert generation.connections is endpoint.Pool.return_value
