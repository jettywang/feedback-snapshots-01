"""Huey storage backend backed by one or two independent Redis sides.

``SplitStorage`` is a normal ``BaseStorage`` implementation, except that it
owns two physical backends.  Queue, schedule and task results live on the
**authoritative** side, which the drill promotes from old to new mid-run.  Revocation metadata (``r:<id>`` instance keys and ``rt:<task>`` class keys)
is written to, read from and cleared on *both* sides, so the two ends can be
inspected independently and revocation state is never silently merged by a
bulk copy.

The resulting layout matches ``RedisStorage`` key-for-key, so the same task
code runs unchanged against either the drill's storage or a stock one.
"""

from huey.constants import EmptyData
from huey.storage import BaseStorage

REVOKE = 'revoke'
RESULT = 'result'


class SplitStorage(BaseStorage):
    priority = True

    def __init__(self, name, old, new):
        super(SplitStorage, self).__init__(name)
        self.name = name
        self.sides = {'old': old, 'new': new}
        self.authority = 'old'
        # RedisStorage-style physical names, identical on both servers.
        self.queue_key = 'huey.redis.%s' % name
        self.schedule_key = 'huey.schedule.%s' % name
        self.result_key = 'huey.results.%s' % name
        self.counter_key = 'huey.counters.%s' % name

    # -- topology ----------------------------------------------------------
    def side(self, which=None):
        return self.sides[which or self.authority]

    def other(self):
        return self.sides['new' if self.authority == 'old' else 'old']

    def promote(self, which):
        if which not in self.sides:
            raise ValueError('unknown side %r' % (which,))
        self.authority = which

    def close(self):
        for client in self.sides.values():
            client.close()

    @staticmethod
    def classify(key):
        # Instance keys are 'r:<id>'; class keys are 'rt:<module>.<name>'.
        # Anything else is an ordinary result/task key.
        if key.startswith('rt:') or key.startswith('r:'):
            return REVOKE
        return RESULT

    def _write_sides(self, key):
        return tuple(self.sides.values()) if self.classify(key) == REVOKE \
            else (self.side(),)

    # -- queue -------------------------------------------------------------
    def enqueue(self, data, priority=None):
        if priority not in (None, 0):
            raise NotImplementedError('SplitStorage uses a single FIFO list.')
        self.side().lpush(self.queue_key, data)

    def dequeue(self):
        reply = self.side().brpop(self.queue_key, 1)
        if reply is None or reply is EmptyData:
            return None
        if isinstance(reply, (list, tuple)):
            return reply[-1]
        return reply

    def queue_size(self):
        return int(self.side().llen(self.queue_key))

    def enqueued_items(self, limit=None):
        if limit:
            return self.side().lrange(self.queue_key, -limit, -1)[::-1]
        return self.side().lrange(self.queue_key, 0, -1)[::-1]

    def flush_queue(self):
        self.side().delete(self.queue_key)

    # -- schedule ----------------------------------------------------------
    @staticmethod
    def _ts(ts):
        return ts.timestamp() if hasattr(ts, 'timestamp') else float(ts)

    def add_to_schedule(self, data, ts):
        self.side().zadd(self.schedule_key, {data: self._ts(ts)})

    def read_schedule(self, ts):
        stamp = self._ts(ts)
        members = self.side().zrangebyscore(self.schedule_key, '-inf', stamp)
        if not members:
            return []
        removed = int(self.side().zremrangebyscore(self.schedule_key,
                                                   '-inf', stamp))
        return members if removed == len(members) else []

    def schedule_size(self):
        return int(self.side().zcard(self.schedule_key))

    def scheduled_items(self, limit=None):
        members = self.side().zrangebyscore(self.schedule_key, '-inf', '+inf')
        return members if not limit else members[:limit]

    def flush_schedule(self):
        self.side().delete(self.schedule_key)

    # -- key/value ---------------------------------------------------------
    def put_data(self, key, value, is_result=False):
        for client in self._write_sides(key):
            client.hset(self.result_key, key, value)

    def peek_data(self, key):
        for client in self._write_sides(key):
            val = client.hget(self.result_key, key)
            if val is not None:
                return val
        return EmptyData

    def peek_many(self, keys):
        result = {}
        for key in keys:
            for client in self._write_sides(key):
                val = client.hget(self.result_key, key)
                if val is not None:
                    result[key] = val
                    break
        return result

    def pop_data(self, key):
        value = self.peek_data(key)
        if value is not EmptyData:
            self.delete_data(key)
        return value

    def delete_data(self, key):
        existing = self.peek_data(key) is not EmptyData
        for client in self._write_sides(key):
            client.hdel(self.result_key, key)
        return existing

    def has_data_for_key(self, key):
        return self.peek_data(key) is not EmptyData

    def result_store_size(self):
        return int(self.side().hlen(self.result_key))

    def result_items(self):
        flat = self.side().hgetall(self.result_key) or []
        it = iter(flat)
        return {k.decode('utf-8', 'replace'): v for k, v in zip(it, it)}

    def flush_results(self):
        for client in self.sides.values():
            client.delete(self.result_key)

    # -- counters ----------------------------------------------------------
    def incr(self, key, amount=1):
        return int(self.side().hincrby(self.counter_key, key, amount))

    def delete_counter(self, key):
        self.side().hdel(self.counter_key, key)

    def flush_counters(self):
        self.side().delete(self.counter_key)
