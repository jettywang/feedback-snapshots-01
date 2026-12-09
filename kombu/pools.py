"""Public resource pools."""

from __future__ import annotations

import os
import threading
import time
from itertools import chain

from .connection import Connection, Resource
from .messaging import Producer
from .utils.collections import EqualityDict
from .utils.compat import register_after_fork
from .utils.functional import lazy

__all__ = ('ProducerPool', 'PoolGroup', 'register_group',
           'connections', 'producers', 'get_limit', 'set_limit', 'reset')
_limit = [10]
_groups = []
use_global_limit = object()
disable_limit_protection = os.environ.get('KOMBU_DISABLE_LIMIT_PROTECTION')


def _endpoint_key(endpoint):
    """Return a stable, readable identity for a broker endpoint generation.

    Accepts a :class:`~kombu.Connection`, a connection pool (whose template
    connection is stored as ``.connection``), or any duck-typed object.
    """
    if endpoint is None:
        return None
    if isinstance(endpoint, Connection):
        template = endpoint
    else:
        # A connection pool exposes its template Connection as ``.connection``.
        template = getattr(endpoint, 'connection', endpoint)
        if not isinstance(template, Connection):
            template = endpoint
    as_uri = getattr(template, 'as_uri', None)
    if callable(as_uri):
        try:
            uri = as_uri(include_password=False)
        except Exception:
            uri = None
        if isinstance(uri, str) and uri:
            return uri
    hostname = getattr(template, 'hostname', None)
    if hostname:
        port = getattr(template, 'port', None)
        return f'{hostname}:{port}' if port else str(hostname)
    return repr(endpoint)


def _after_fork_cleanup_group(group):
    group.clear()


class ProducerPool(Resource):
    """Pool of :class:`kombu.Producer` instances.

    The pool is bound to the connection pool supplied as ``connections`` and
    hence to one broker endpoint.  A confirmed endpoint switch is handled
    with :meth:`cutover`: it rotates to an independent new generation (its
    own connection and producer capacity) while the original generation keeps
    serving the producers that were already checked out.  New borrows are
    always served by the current generation, and the release closure attached
    to every borrowed producer routes a late return back to the generation it
    came from, so old objects never consume the new pool's effective capacity
    and are never re-exposed to new requests.

    Example::

        old = Connection('amqp://lab:lab@old-broker:5672//')
        pool = ProducerPool(old.Pool(limit=4), limit=4)
        held = [pool.acquire() for _ in range(4)]  # long-lived borrows

        # The application confirms the new broker is the current endpoint.
        pool.cutover('amqp://lab:lab@new-broker:5672//')

        with pool.acquire() as producer:          # served by the new gen
            producer.publish({'ok': True}, routing_key='short')

        for producer in held:                     # old borrowers finish on
            producer.publish({'old': True}, routing_key='legacy')
            producer.release()                    # returns to the old gen only
    """

    Producer = Producer
    close_after_fork = True

    def __init__(self, connections, *args, **kwargs):
        self.connections = connections
        self.Producer = kwargs.pop('Producer', None) or self.Producer
        # This pool itself is generation 0 and keeps the Resource state
        # (idle queue + dirty set) for the endpoint it was created with.
        self._generation_lock = threading.Lock()
        self._rotated_generations = []
        self._generation_label = _endpoint_key(connections)
        self._generation_created_at = time.monotonic()
        super().__init__(*args, **kwargs)

    def _acquire_connection(self):
        return self.connections.acquire(block=True)

    def create_producer(self):
        conn = self._acquire_connection()
        try:
            return self.Producer(conn)
        except BaseException:
            conn.release()
            raise

    def new(self):
        return lazy(self.create_producer)

    def setup(self):
        if self.limit:
            for _ in range(self.limit):
                self._resource.put_nowait(self.new())

    def close_resource(self, resource):
        pass

    def prepare(self, p):
        if callable(p):
            p = p()
        if p._channel is None:
            conn = self._acquire_connection()
            try:
                p.revive(conn)
            except BaseException:
                conn.release()
                raise
        return p

    def release(self, resource):
        if resource.__connection__:
            resource.__connection__.release()
        resource.channel = None
        super().release(resource)

    def acquire(self, block=False, timeout=None):
        """Acquire a producer from the current endpoint generation.

        With no cutover this is the ordinary single-generation
        :class:`~kombu.resource.Resource` acquire.  After :meth:`cutover`
        new borrows are delegated to the newest generation.  Producers
        borrowed earlier keep the release binding created by their own
        generation's ``acquire``, which is what isolates late returns.
        """
        generations = self._rotated_generations
        if generations:
            return generations[-1].acquire(block=block, timeout=timeout)
        return super().acquire(block=block, timeout=timeout)

    def cutover(self, endpoint=None, connections=None, limit=None,
                *, label=None, Producer=None):
        """Confirm a broker endpoint switch and rotate to a new generation.

        Arguments:
        ---------
            endpoint: New endpoint as a :class:`~kombu.Connection`, a URL
                string, or any object exposing ``Pool(limit=...)``.  Ignored
                when ``connections`` is given.
            connections: An existing connection pool for the new endpoint.
                When omitted a private :class:`~kombu.connection.ConnectionPool`
                is created from ``endpoint``.
            limit: Capacity of the new generation.  Defaults to this pool's
                configured limit, so each generation is bounded by the same
                per-pool budget and the combined connection peak stays within
                the sum of the two pools' configured limits.
            label: Optional human-readable endpoint label for
                :meth:`generation_stats`.
            Producer: Producer class/factory for the new generation.  Defaults
                to this pool's ``Producer``.

        Returns:
        -------
            ProducerPool: The new active generation pool.  The calling pool
            remains the previous generation and keeps serving (and accepting
            returns from) its already-checked-out producers.
        """
        with self._generation_lock:
            generation_limit = self.limit if limit is None else limit
            if connections is None:
                if endpoint is None:
                    raise TypeError(
                        'cutover() requires an endpoint (a Connection or URL) '
                        'or an explicit connections= pool')
                if isinstance(endpoint, str):
                    endpoint = Connection(endpoint)
                pool_factory = getattr(endpoint, 'Pool', None)
                if not callable(pool_factory):
                    raise TypeError(
                        'cutover() endpoint must be a Connection/URL or a '
                        'connection pool, not {!r}'.format(type(endpoint)))
                connections = pool_factory(limit=generation_limit)
                endpoint_label = label or _endpoint_key(endpoint)
            else:
                endpoint_label = label or _endpoint_key(connections)

            generation = type(self)(
                connections,
                limit=generation_limit,
                Producer=Producer if Producer is not None else self.Producer,
            )
            generation._generation_label = endpoint_label
            generation._generation_created_at = time.monotonic()
            self._rotated_generations.append(generation)
            return generation

    def switch_endpoint(self, endpoint=None, **kwargs):
        """Alias for :meth:`cutover`."""
        return self.cutover(endpoint=endpoint, **kwargs)

    @property
    def active_generation(self):
        """The generation currently serving new borrows.

        This pool itself before the first :meth:`cutover`, otherwise the
        newest rotated generation.
        """
        generations = self._rotated_generations
        return generations[-1] if generations else self

    @property
    def generations(self):
        """All endpoint generations, oldest first (this pool included)."""
        return (self, *self._rotated_generations)

    def generation_stats(self):
        """Snapshot of capacity and occupancy for every generation.

        ``producers_checked_out`` is the number of producers still borrowed
        from that generation; a late release only moves the count back on the
        generation it belonged to.
        """
        active = self.active_generation
        stats = []
        for index, generation in enumerate(self.generations):
            conn_pool = getattr(generation, 'connections', None)
            conn_queue = getattr(getattr(conn_pool, '_resource', None),
                                 'queue', None)
            stats.append({
                'generation': index,
                'endpoint': getattr(generation, '_generation_label', None),
                'active': generation is active,
                'limit': generation.limit,
                'producers_checked_out': len(generation._dirty),
                'producers_idle': generation._resource.qsize(),
                'connections_limit': getattr(conn_pool, 'limit', None),
                'connections_checked_out': len(
                    getattr(conn_pool, '_dirty', ())),
                'connections_idle': (
                    len(conn_queue) if conn_queue is not None else None),
            })
        return stats

    def force_close_all(self, close_pool=True):
        # Rotated generations own their private connection pools; close them
        # as well so a cutover pool does not leak the new endpoint's sockets.
        for generation in self._rotated_generations:
            try:
                generation.force_close_all(close_pool=close_pool)
            except Exception:
                pass
            conn_pool = getattr(generation, 'connections', None)
            if conn_pool is not None:
                try:
                    conn_pool.force_close_all(close_pool=close_pool)
                except Exception:
                    pass
        return super().force_close_all(close_pool=close_pool)

    def resize(self, limit, force=False, ignore_errors=False, reset=False):
        result = super().resize(
            limit, force=force, ignore_errors=ignore_errors, reset=reset)
        for generation in self._rotated_generations:
            generation.resize(
                limit, force=force, ignore_errors=ignore_errors, reset=reset)
        return result


class PoolGroup(EqualityDict):
    """Collection of resource pools."""

    def __init__(self, limit=None, close_after_fork=True):
        self.limit = limit
        self.close_after_fork = close_after_fork
        if self.close_after_fork and register_after_fork is not None:
            register_after_fork(self, _after_fork_cleanup_group)

    def create(self, resource, limit):
        raise NotImplementedError('PoolGroups must define ``create``')

    def __missing__(self, resource):
        limit = self.limit
        if limit is use_global_limit:
            limit = get_limit()
        k = self[resource] = self.create(resource, limit)
        return k


def register_group(group):
    """Register group (can be used as decorator)."""
    _groups.append(group)
    return group


class Connections(PoolGroup):
    """Collection of connection pools."""

    def create(self, connection, limit):
        return connection.Pool(limit=limit)


connections = register_group(Connections(limit=use_global_limit))


class Producers(PoolGroup):
    """Collection of producer pools."""

    def create(self, connection, limit):
        return ProducerPool(connections[connection], limit=limit)


producers = register_group(Producers(limit=use_global_limit))


def _all_pools():
    return chain(*((g.values() if g else iter([])) for g in _groups))


def get_limit():
    """Get current connection pool limit."""
    return _limit[0]


def set_limit(limit, force=False, reset_after=False, ignore_errors=False):
    """Set new connection pool limit."""
    # bool subclasses int; limit=True would silently become pool size 1
    # (and limit=False would become 0 via `limit or 0` below).
    if isinstance(limit, bool):
        raise TypeError("limit must be an int, not bool")
    limit = limit or 0
    glimit = _limit[0] or 0
    if limit != glimit:
        _limit[0] = limit
        for pool in _all_pools():
            pool.resize(limit)
    return limit


def reset(*args, **kwargs):
    """Reset all pools by closing open resources."""
    for pool in _all_pools():
        try:
            pool.force_close_all()
        except Exception:
            pass
    for group in _groups:
        group.clear()
