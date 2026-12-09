"""Small dependency-free Redis client built on ``huey.storage.BaseStorage``.

The lab image ships neither ``redis-py`` nor the fence/network helpers, so the
cutover drill provides a real RESP2 client and an in-process fake server that
share one implementation.  Both satisfy the subset of the storage API that
``Huey`` needs (queue lists, the schedule sorted-set, and the result hash), and
``SplitStorage`` composes two of them so a single ``Huey`` instance can be told
to promote a different physical backend without changing the task API.
"""

import threading


class RespError(Exception):
    pass


class RespTimeout(RespError):
    pass


class RespConnectionError(RespError):
    pass


def _enc(value):
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode('utf-8')
    if isinstance(value, bool):
        return b'1' if value else b'0'
    if isinstance(value, (int, float)):
        return repr(value).encode('utf-8')
    raise TypeError('cannot encode %r' % type(value))


# ---------------------------------------------------------------------------
# Real Redis over a socket
# ---------------------------------------------------------------------------


class _Socket(object):
    def __init__(self, host, port, timeout=None, password=None, db=0):
        self.host = host
        self.port = int(port)
        self.timeout = timeout
        self.password = password
        self.db = db
        self._sock = None
        self._reader = None

    def _connect(self):
        if self._sock is not None:
            return
        import socket
        try:
            sock = socket.create_connection((self.host, self.port),
                                            timeout=self.timeout)
            sock.settimeout(self.timeout)
        except OSError as exc:
            raise RespConnectionError('connect %s:%s: %s'
                                      % (self.host, self.port, exc))
        self._sock = sock
        self._reader = sock.makefile('rb')
        if self.password:
            self.command('AUTH', self.password)
        if self.db:
            self.command('SELECT', self.db)

    def close(self):
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None
        self._reader = None

    def command(self, *args):
        self._connect()
        import socket
        try:
            self._sock.sendall(self._pack(args))
            return self._read()
        except socket.timeout:
            self.close()
            raise RespTimeout('timeout reading %s:%s'
                              % (self.host, self.port))
        except RespError:
            self.close()
            raise
        except OSError as exc:
            self.close()
            raise RespConnectionError('read %s:%s: %s'
                                      % (self.host, self.port, exc))

    @staticmethod
    def _pack(args):
        parts = [b'*%d\r\n' % len(args)]
        for arg in args:
            data = _enc(arg)
            parts.append(b'$%d\r\n%s\r\n' % (len(data), data))
        return b''.join(parts)

    def _read(self):
        line = self._reader.readline()
        if not line:
            raise RespConnectionError('closed by server')
        line = line.rstrip(b'\r\n')
        prefix, payload = line[:1], line[1:]
        if prefix == b'+':
            return payload
        if prefix == b'-':
            raise RespError(payload.decode('utf-8', 'replace'))
        if prefix == b':':
            return int(payload)
        if prefix == b'$':
            length = int(payload)
            if length == -1:
                return None
            data = self._reader.read(length + 2)
            if not data or len(data) < length + 2:
                raise RespConnectionError('short read')
            return data[:-2]
        if prefix == b'*':
            count = int(payload)
            if count == -1:
                return None
            return [self._read() for _ in range(count)]
        raise RespError('unknown reply %r' % line)


class RedisClient(object):
    """The handful of commands ``RedisStorage`` issues, as plain methods."""

    def __init__(self, host='127.0.0.1', port=6379, timeout=3, **kwargs):
        self._wire = _Socket(host, port, timeout, kwargs.get('password'),
                             kwargs.get('db', 0))
        self.kind = 'real'

    def close(self):
        self._wire.close()

    # -- evaluate by command name so callers can stay generic ---------------
    def call(self, name, *args):
        return self._wire.command(name, *args)

    def lpush(self, key, *values):
        return self.call('LPUSH', key, *values)

    def rpush(self, key, *values):
        return self.call('RPUSH', key, *values)

    def rpop(self, key):
        return self.call('RPOP', key)

    def llen(self, key):
        return self.call('LLEN', key)

    def lrange(self, key, start, stop):
        return self.call('LRANGE', key, start, stop)

    def brpop(self, key, timeout=0):
        # Redis treats 0 as "block forever"; the drill always passes a small
        # read timeout so a torn-down worker cannot hang the run.
        return self.call('BRPOP', key, timeout)

    def zadd(self, key, mapping):
        args = ['ZADD', key]
        for member, score in mapping.items():
            args.extend((score, member))
        return self.call(*args)

    def zcard(self, key):
        return self.call('ZCARD', key)

    def zrangebyscore(self, key, low, high):
        return self.call('ZRANGEBYSCORE', key, low, high)

    def zremrangebyscore(self, key, low, high):
        return self.call('ZREMRANGEBYSCORE', key, low, high)

    def hset(self, key, field, value):
        return self.call('HSET', key, field, value)

    def hget(self, key, field):
        return self.call('HGET', key, field)

    def hmget(self, key, *fields):
        return self.call('HMGET', key, *fields)

    def hdel(self, key, *fields):
        return self.call('HDEL', key, *fields)

    def hexists(self, key, field):
        return self.call('HEXISTS', key, field)

    def hlen(self, key):
        return self.call('HLEN', key)

    def hgetall(self, key):
        return self.call('HGETALL', key)

    def delete(self, *keys):
        return self.call('DEL', *keys)

    def ping(self):
        return self.call('PING')


# ---------------------------------------------------------------------------
# In-process fake server (same RESP surface, no sockets)
# ---------------------------------------------------------------------------


class FakeServer(object):
    def __init__(self):
        self._lock = threading.RLock()
        self.lists = {}
        self.hashes = {}
        self.zsets = {}
        self._ztie = 0

    def execute(self, name, args):
        name = name.upper()
        handler = getattr(self, '_cmd_' + name.lower(), None)
        if handler is None:
            raise RespError('unsupported command %s' % name)
        with self._lock:
            return handler(*args)

    def _cmd_ping(self):
        return b'PONG'

    def _cmd_lpush(self, key, *values):
        lst = self.lists.setdefault(_enc(key), [])
        for value in values:
            lst.insert(0, _enc(value))
        return len(lst)

    def _cmd_rpush(self, key, *values):
        lst = self.lists.setdefault(_enc(key), [])
        lst.extend(_enc(value) for value in values)
        return len(lst)

    def _cmd_rpop(self, key):
        lst = self.lists.get(_enc(key))
        if not lst:
            return None
        return lst.pop()

    def _cmd_llen(self, key):
        return len(self.lists.get(_enc(key), ()))

    def _cmd_lrange(self, key, start, stop):
        lst = self.lists.get(_enc(key), [])
        start, stop = int(start), int(stop)
        if stop == -1:
            return lst[start:]
        return lst[start:stop + 1]

    def _cmd_brpop(self, key, timeout=0):
        # Non-blocking by design in the fake server: the worker polls.
        return self._cmd_rpop(key)

    def _cmd_zadd(self, key, *parts):
        zset = self.zsets.setdefault(_enc(key), {})
        it = iter(parts)
        added = 0
        for member, score in zip(it, it):
            member = _enc(member)
            if member not in zset:
                added += 1
            zset[member] = float(score)
        return added

    def _cmd_zcard(self, key):
        return len(self.zsets.get(_enc(key), ()))

    def _cmd_zrangebyscore(self, key, low, high):
        zset = self.zsets.get(_enc(key), {})
        low = float('-inf') if low in ('-inf', b'-inf') else float(low)
        high = float('inf') if high in ('+inf', b'+inf', 'inf') else float(high)
        return [m for m, s in sorted(zset.items(), key=lambda i: (i[1], i[0]))
                if low <= s <= high]

    def _cmd_zremrangebyscore(self, key, low, high):
        zset = self.zsets.get(_enc(key), {})
        low = float('-inf') if low in ('-inf', b'-inf') else float(low)
        high = float('inf') if high in ('+inf', b'+inf', 'inf') else float(high)
        doomed = [m for m, s in zset.items() if low <= s <= high]
        for member in doomed:
            del zset[member]
        return len(doomed)

    def _cmd_hset(self, key, field, value):
        h = self.hashes.setdefault(_enc(key), {})
        h[_enc(field)] = _enc(value)
        return 1

    def _cmd_hget(self, key, field):
        return self.hashes.get(_enc(key), {}).get(_enc(field))

    def _cmd_hmget(self, key, *fields):
        h = self.hashes.get(_enc(key), {})
        return [h.get(_enc(f)) for f in fields]

    def _cmd_hdel(self, key, *fields):
        h = self.hashes.get(_enc(key))
        if not h:
            return 0
        removed = 0
        for f in fields:
            if _enc(f) in h:
                del h[_enc(f)]
                removed += 1
        return removed

    def _cmd_hexists(self, key, field):
        return int(_enc(field) in self.hashes.get(_enc(key), {}))

    def _cmd_hlen(self, key):
        return len(self.hashes.get(_enc(key), ()))

    def _cmd_hgetall(self, key):
        h = self.hashes.get(_enc(key), {})
        flat = []
        for field, value in h.items():
            flat.extend((field, value))
        return flat

    def _cmd_del(self, *keys):
        count = 0
        for key in keys:
            key = _enc(key)
            count += int(key in self.lists)
            count += int(key in self.hashes)
            count += int(key in self.zsets)
            self.lists.pop(key, None)
            self.hashes.pop(key, None)
            self.zsets.pop(key, None)
        return count


class FakeClient(object):
    def __init__(self, server):
        self.server = server
        self.kind = 'fake'

    def close(self):
        pass

    def call(self, name, *args):
        return self.server.execute(name, args)

    # Reuse the exact method bodies from RedisClient by delegation.
    def __getattr__(self, name):
        if name in ('lpush', 'rpush', 'rpop', 'llen', 'lrange', 'brpop', 'zadd',
                    'zcard', 'zrangebyscore', 'zremrangebyscore', 'hset',
                    'hget', 'hmget', 'hdel', 'hexists', 'hlen', 'hgetall',
                    'delete', 'ping'):
            return getattr(RedisClient, name).__get__(self, FakeClient)
        raise AttributeError(name)
