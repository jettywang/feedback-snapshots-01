import pytest
import socket
from durus import __main__
from durus.client_storage import ClientStorage
from durus.connection import Connection
from durus.error import ReadConflictError, DurusKeyError, WriteConflictError
from durus.error import ProtocolError
from durus.persistent import Persistent
from durus.persistent_dict import PersistentDict
from durus.serialize import pack_record
from durus.storage_server import STATUS_INVALID, wait_for_server
from durus.utils import int8_to_str, BytesIO, as_bytes, join_bytes
from os import unlink, devnull
import os
from os.path import exists
from subprocess import Popen
from tempfile import mktemp
from time import sleep
import sys


class FakeSocket(object):
    def __init__(self, *args):
        self.io = BytesIO(join_bytes(as_bytes(a) for a in args))

    def recv(self, n):
        sys.stdout.write('recv %s\n' % n)
        return self.io.read(n)

    def sendall(self, s):
        sys.stdout.write('sendall %r\n' % s)

    def write(self, s):
        sys.stdout.write('write %r\n' % s)


class TestClient:
    address = ('localhost', 9123)

    def setup_method(self, method):
        self.filename = mktemp()
        cmd = [
            sys.executable,
            __main__.__file__,
            '-s',
            '--file=%s' % self.filename,
        ]
        if isinstance(self.address, tuple):
            cmd.append('--port=%s' % self.address[1])
        else:
            cmd.append('--address=%s' % self.address)
        cmd.append('--logginglevel=1')
        output = open(devnull, 'w')
        # output = sys.__stdout__
        Popen(cmd, stdout=output, stderr=output)
        wait_for_server(address=self.address, sleeptime=1, maxtries=10)

    def teardown_method(self, method):
        __main__.stop_durus(self.address)
        if exists(self.filename):
            unlink(self.filename)
        prepack = self.filename + '.prepack'
        if exists(prepack):
            unlink(prepack)
        logfile = self.filename + '.log'
        if exists(logfile):
            unlink(logfile)

    def test_client_storage(self):
        b = ClientStorage(address=self.address)
        c = ClientStorage(address=self.address)
        oid = b.new_oid()
        assert oid == int8_to_str(0), repr(oid)
        oid = b.new_oid()
        assert oid == int8_to_str(1), repr(oid)
        oid = b.new_oid()
        assert oid == int8_to_str(2), repr(oid)
        with pytest.raises(KeyError):
            b.load(int8_to_str(0))
        record = pack_record(int8_to_str(0), as_bytes('ok'), as_bytes(''))
        b.begin()
        b.store(int8_to_str(0), record)
        assert b.end() is None
        b.load(int8_to_str(0))
        assert b.sync() == []
        b.begin()
        b.store(
            int8_to_str(1),
            pack_record(int8_to_str(1), as_bytes('no'), as_bytes('')),
        )
        b.end()
        assert len(list(b.gen_oid_record())) == 1
        records = b.bulk_load([int8_to_str(0), int8_to_str(1)])
        assert len(list(records)) == 2
        records = b.bulk_load(
            [int8_to_str(0), int8_to_str(1), int8_to_str(2)]
        )
        with pytest.raises(DurusKeyError):
            list(records)
        b.pack()
        assert len(list(b.gen_oid_record())) == 1
        with pytest.raises(ReadConflictError):
            c.load(int8_to_str(0))
        with pytest.raises(ReadConflictError):
            c.load(int8_to_str(0))
        assert set(c.sync()) == set([int8_to_str(0), int8_to_str(1)])
        assert record == c.load(int8_to_str(0))
        b.close()
        c.close()

    def test_oid_reuse(self):
        # Requires ShelfStorage oid reuse pack semantics
        s1 = ClientStorage(address=self.address)
        s1.oid_pool_size = 1
        c1 = Connection(s1)
        r1 = c1.get_root()
        s2 = ClientStorage(address=self.address)
        s2.oid_pool_size = 1
        c2 = Connection(s2)
        r2 = c2.get_root()
        r1['a'] = PersistentDict()
        r1['b'] = PersistentDict()
        c1.commit()
        c2.abort()
        a_oid = r1['a']._p_oid
        assert 'a' in r1 and 'b' in r1 and len(r1['b']) == 0
        assert 'a' in r2 and 'b' in r2 and len(r2['b']) == 0
        del r2['a']  # remove only reference to a
        c2.commit()
        c2.pack()  # force relinquished oid back into availability
        sleep(0.5)  # Give time for pack to complete
        c2.abort()
        assert c2.get(a_oid) is None
        c1.abort()
        assert c1.get(a_oid)._p_is_ghost()
        r2['b']['new'] = Persistent()
        r2['b']['new'].bogus = 1
        c2.commit()
        assert c2.get(a_oid) is r2['b']['new']
        c1.abort()
        assert c1.get(a_oid).__class__ == PersistentDict
        r1['b']['new'].bogus
        assert c1.get(a_oid).__class__ == Persistent
        s1.close()

    def test_oid_reuse_with_invalidation(self):
        connection = Connection(ClientStorage(address=self.address))
        root = connection.get_root()
        root['x'] = Persistent()
        connection.commit()
        connection = Connection(ClientStorage(address=self.address))
        root = connection.get_root()
        root['x'] = Persistent()
        connection.commit()
        connection.pack()
        sleep(1)  # Make sure pack finishes.
        connection = Connection(ClientStorage(address=self.address))
        root = connection.get_root()
        root['x'] = Persistent()
        connection.commit()

    def test_write_conflict(self):
        s1 = ClientStorage(address=self.address)
        c1 = Connection(s1)
        r1 = c1.get_root()
        s1.s = FakeSocket('\0\0\0\0', STATUS_INVALID)
        r1._p_note_change()
        with pytest.raises(WriteConflictError):
            c1.commit()

    def _start_logged_server(self, logfile):
        cmd = [
            sys.executable,
            __main__.__file__,
            '-s',
            '--file=%s' % self.filename,
        ]
        if isinstance(self.address, tuple):
            cmd.append('--port=%s' % self.address[1])
        else:
            cmd.append('--address=%s' % self.address)
        cmd.append('--logginglevel=20')
        cmd.append('--logfile=%s' % logfile)
        Popen(cmd, stdout=open(devnull, 'w'),
              stderr=open(devnull, 'w'))
        wait_for_server(address=self.address, sleeptime=1, maxtries=10)

    def test_reconnect_after_server_restart(self):
        # Two clients: a stale reader and a writer of a cross-OID group.
        stale = Connection(ClientStorage(address=self.address))
        writer = Connection(ClientStorage(address=self.address))
        old_group = PersistentDict()
        old_group['a'] = Persistent()
        old_group['a'].v = 'old-a'
        old_group['b'] = Persistent()
        old_group['b'].v = 'old-b'
        stale.get_root()['group'] = old_group
        stale.commit()
        writer.abort()
        # The stale client materializes the complete old group.
        assert stale.get_root()['group']['a'].v == 'old-a'
        assert stale.get_root()['group']['b'].v == 'old-b'
        old_group_oid = old_group._p_oid

        # A cross-OID commit replaces the whole group on the writer.
        new_group = PersistentDict()
        new_group['a'] = Persistent()
        new_group['a'].v = 'new-a'
        new_group['b'] = Persistent()
        new_group['b'].v = 'new-b'
        writer.get_root()['group'] = new_group
        writer.commit()
        new_group_oid = new_group._p_oid

        # Stop the server near commit completion and reopen it with a log.
        assert __main__.stop_durus(self.address)
        logfile = self.filename + '.log'
        self._start_logged_server(logfile)

        # An unrelated normal write is committed in between.
        third = Connection(ClientStorage(address=self.address))
        third.get_root()['marker'] = 'unrelated'
        third.commit()
        third.abort()

        # The old client reconnects and must see the complete new group.
        stale.reconnect()
        group = stale.get_root()['group']
        assert group._p_oid == new_group_oid != old_group_oid
        assert group['a'].v == 'new-a'
        assert group['b'].v == 'new-b'
        assert stale.get_root()['marker'] == 'unrelated'
        with open(logfile) as f:
            log_text = f.read()
        assert 'Committed' in log_text
        assert 'Ready on' in log_text

    def test_reconnect_discards_uncommitted_changes(self):
        stale = Connection(ClientStorage(address=self.address))
        stale.get_root()['keep'] = Persistent()
        stale.commit()
        stale.get_root()['uncommitted'] = Persistent()
        assert stale.changed
        assert __main__.stop_durus(self.address)
        self._start_logged_server(self.filename + '.log')
        stale.reconnect()
        assert stale.changed == {}
        assert 'uncommitted' not in stale.get_root()
        assert 'keep' in stale.get_root()

    def test_repeated_reconnects_keep_cache_stable(self):
        stale = Connection(
            ClientStorage(address=self.address), cache_size=1000)
        stale.get_root()['group'] = PersistentDict()
        stale.commit()
        counts = []
        for index in range(3):
            group = stale.get_root()['group']
            group['item%s' % index] = Persistent()
            writer = Connection(ClientStorage(address=self.address))
            writer.abort()
            writer.get_root()['tick'] = index
            writer.commit()
            assert __main__.stop_durus(self.address)
            self._start_logged_server(self.filename + '.log')
            stale.reconnect()
            stale.cache.objects.clear_dead()
            counts.append(stale.get_cache_count())
        assert counts[-1] <= counts[0]

    def test_reconnect_recovery_time_small_database(self):
        # Build a roughly 32 MiB database and assert reconnect recovery is
        # fast: only the root is reloaded, the rest stays ghosted.
        from time import time
        connection = Connection(
            ClientStorage(address=self.address), cache_size=100000)
        root = connection.get_root()
        blob = PersistentDict()
        root['blobs'] = blob
        target_bytes = 32 * 1024 * 1024
        chunk = 128 * 1024
        written = 0
        index = 0
        # Random payloads do not compress, so the on-disk database really
        # reaches the target size rather than collapsing repeated bytes.
        while written < target_bytes:
            item = Persistent()
            item.payload = os.urandom(chunk)
            blob[index] = item
            written += chunk
            index += 1
        connection.commit()
        # Warm the cache by touching the whole graph.
        for item in blob.values():
            assert item.payload
        assert __main__.stop_durus(self.address)
        self._start_logged_server(self.filename + '.log')
        start = time()
        connection.reconnect()
        elapsed = time() - start
        assert elapsed < 2.0, elapsed
        # The graph still resolves fully against the reopened server.
        assert len(connection.get_root()['blobs']) == index

    def test_end_protocol_error(self):
        s1 = ClientStorage(address=self.address)
        c1 = Connection(s1)
        r1 = c1.get_root()
        s1.s = FakeSocket('\0\0\0\0?')
        r1._p_note_change()
        with pytest.raises(ProtocolError):
            c1.commit()

    def test_pack_protocol_error(self):
        s1 = ClientStorage(address=self.address)
        s1.s = FakeSocket('?')
        with pytest.raises(ProtocolError):
            s1.pack()

    def test_load_protocol_error(self):
        s1 = ClientStorage(address=self.address)
        c1 = Connection(s1)
        s1.s = FakeSocket('?')
        with pytest.raises(ProtocolError):
            s1.load(int8_to_str(0))

    def test_close(self):
        s1 = ClientStorage(address=self.address)
        s1.close()


@pytest.mark.skipif(
    not hasattr(socket, 'AF_UNIX'), reason='requires AF_UNIX socket support'
)
class TestUnixDomainSocket(TestClient):
    address = '/tmp/test.durus_server'
