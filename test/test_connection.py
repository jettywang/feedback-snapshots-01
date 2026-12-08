import pytest
from durus import __main__
from durus.client_storage import ClientStorage
from durus.connection import Connection, touch_every_reference
from durus.connection import ObjectDictionary
from durus.error import ConflictError, WriteConflictError
from durus.persistent import Persistent, PersistentBase, GHOST
from durus.persistent import ConnectionBase
from durus.persistent_dict import PersistentDict
from durus.storage import get_reference_index, get_census, MemoryStorage
from durus.storage import gen_referring_oid_record, Storage
from durus.storage_server import wait_for_server
from durus.utils import int8_to_str, as_bytes, next
from os import unlink, devnull
from os.path import exists
from subprocess import Popen
from tempfile import mktemp
import gc
import sys


class RestartableStorage(MemoryStorage):
    """Model StorageServer invalidation semantics in a single process.

    The committed records survive ``restart()`` (as they do in an on-disk
    file), but the per-connection invalidation sets are wiped, exactly as
    they are when a real storage server process exits and is reopened.
    """

    def __init__(self):
        MemoryStorage.__init__(self)
        self.connections = {}
        self.active = None
        self.reconnect_calls = 0

    def register(self, connection):
        self.connections[connection] = set()

    def restart(self):
        self.connections = {}

    def reconnect(self):
        # A real server gives the new socket a fresh per-client invalidation
        # set; the reconnecting Connection is re-registered as that client.
        current = self.active
        self.reconnect_calls += 1
        self.restart()
        if current is not None:
            self.connections[current] = set()
            self.active = current

    def sync(self):
        invalid = self.connections.setdefault(self.active, set())
        result = list(invalid)
        invalid.clear()
        return result

    def pending_invalidations(self):
        """Oids the active client would receive on a sync()/commit()."""
        return list(self.connections.setdefault(self.active, set()))

    def end(self, handle_invalidations=None):
        committer = self.active
        oids = list(self.transaction)
        MemoryStorage.end(self, handle_invalidations)
        for connection, invalid in self.connections.items():
            if connection is not committer:
                invalid.update(oids)


class RestartableConnection(Connection):
    """Tells RestartableStorage which client connection is active."""

    def __init__(self, storage, **kwargs):
        storage.active = self
        storage.register(self)
        Connection.__init__(self, storage, **kwargs)

    def commit(self):
        # ClientStorage.end() delivers this client's pending invalidations
        # before applying the transaction; mirror that server round trip.
        self.storage.active = self
        if self.changed:
            self._handle_invalidations(self.storage.pending_invalidations())
        Connection.commit(self)

    def begin(self):
        # Connection.commit() calls storage.begin(); keep this client as the
        # active one so end() routes invalidations to the other connections.
        self.storage.active = self
        self.storage.begin()

    def abort(self):
        self.storage.active = self
        Connection.abort(self)

    def reconnect(self):
        self.storage.active = self
        Connection.reconnect(self)

    def _sync(self):
        self.storage.active = self
        Connection._sync(self)

    def get_stored_pickle(self, oid):
        self.storage.active = self
        return Connection.get_stored_pickle(self, oid)

    def load_state(self, obj):
        self.storage.active = self
        return Connection.load_state(self, obj)

    def get(self, oid):
        self.storage.active = self
        return Connection.get(self, oid)


class TestConnection:
    def _get_storage(self):
        return MemoryStorage()

    def test_connection(self):
        self.conn = conn = Connection(self._get_storage())
        self.root = root = conn.get_root()
        assert root._p_is_ghost() == False
        assert root is conn.get(int8_to_str(0))
        assert root is conn.get(0)
        assert conn is root._p_connection
        assert conn.get(int8_to_str(1)) == None
        conn.abort()
        conn.commit()
        assert root._p_is_ghost() == False
        root['a'] = Persistent()
        assert root._p_is_unsaved() == True
        assert root['a']._p_is_unsaved() == True
        root['a'].f = 2
        assert list(conn.changed.values()) == [root]
        conn.commit()
        assert root._p_is_saved()
        assert list(conn.changed.values()) == []
        root['a'] = Persistent()
        assert list(conn.changed.values()) == [root]
        root['b'] = Persistent()
        root['a'].a = 'a'
        root['b'].b = 'b'
        conn.commit()
        root['a'].a = 'a'
        root['b'].b = 'b'
        conn.abort()
        conn.shrink_cache()
        root['b'].b = 'b'
        del conn

    def test_shrink(self):
        storage = self._get_storage()
        self.conn = conn = Connection(storage, cache_size=3)
        self.root = root = conn.get_root()
        root['a'] = Persistent()
        root['b'] = Persistent()
        root['c'] = Persistent()
        assert self.root._p_is_unsaved()
        conn.commit()
        root['a'].a = 1
        conn.commit()
        root['b'].b = 1
        root['c'].c = 1
        root['d'] = Persistent()
        root['e'] = Persistent()
        root['f'] = Persistent()
        conn.commit()
        root['f'].f = 1
        root['g'] = Persistent()
        conn.commit()
        conn.pack()

    def test_storage_tools(self):
        connection = Connection(self._get_storage())
        root = connection.get_root()
        root['a'] = Persistent()
        root['b'] = Persistent()
        connection.commit()
        index = get_reference_index(connection.get_storage())
        assert index == {
            int8_to_str(1): [int8_to_str(0)],
            int8_to_str(2): [int8_to_str(0)],
        }
        census = get_census(connection.get_storage())
        assert census == {
            as_bytes('PersistentDict'): 1,
            as_bytes('Persistent'): 2,
        }
        references = list(
            gen_referring_oid_record(connection.get_storage(), int8_to_str(1))
        )
        assert references == [
            (int8_to_str(0), connection.get_storage().load(int8_to_str(0)))
        ]

        class Fake(object):
            pass

        s = Fake()
        s.__class__ = Storage
        with pytest.raises(RuntimeError):
            s.__init__()
        with pytest.raises(NotImplementedError):
            s.load(None)
        with pytest.raises(NotImplementedError):
            s.begin()
        with pytest.raises(NotImplementedError):
            s.store(None, None)
        with pytest.raises(NotImplementedError):
            s.end()
        with pytest.raises(NotImplementedError):
            s.sync()
        g = s.gen_oid_record()
        with pytest.raises(NotImplementedError):
            next(g)

    def test_touch_every_reference(self):
        connection = Connection(self._get_storage())
        root = connection.get_root()
        root['a'] = Persistent()
        root['b'] = Persistent()
        from durus.persistent_list import PersistentList

        root['b'].c = PersistentList()
        connection.commit()
        touch_every_reference(connection, 'PersistentList')
        assert root['b']._p_is_unsaved()
        assert root['b'].c._p_is_unsaved()
        assert not root._p_is_unsaved()
        assert len(list(connection.get_cache())) == 4

    def test_alternative_root(self):
        connection = Connection(self._get_storage(), root_class=Persistent)
        root = connection.get_root()
        assert isinstance(root, Persistent)
        connection2 = Connection(connection.storage, root_class=None)


class TestReconnect:
    """A reopened server cannot supply missed invalidations.  reconnect()
    must align the client view with the single committed snapshot instead
    of exposing a mix of old and new objects."""

    def _group(self, tag):
        group = PersistentDict()
        group['a'] = Persistent()
        group['a'].v = tag + '-a'
        group['b'] = Persistent()
        group['b'].v = tag + '-b'
        return group

    def _group_view(self, connection):
        group = connection.get_root()['group']
        return group._p_oid, group['a'].v, group['b'].v

    def _setup(self):
        storage = RestartableStorage()
        stale = RestartableConnection(storage, cache_size=1000)
        writer = RestartableConnection(storage, cache_size=1000)
        stale.get_root()['group'] = self._group('old')
        stale.commit()
        writer.abort()
        # The stale client materializes the whole old group and keeps it.
        assert self._group_view(stale)[1:] == ('old-a', 'old-b')
        old_group_oid = stale.get_root()['group']._p_oid
        return storage, stale, writer, old_group_oid

    def test_independent_snapshot_reads_complete_old_group(self):
        storage, stale, writer, old_group_oid = self._setup()
        writer.get_root()['group'] = self._group('new')
        writer.commit()
        # Before the restart the snapshot stays a consistent old group.
        assert self._group_view(stale) == (
            old_group_oid, 'old-a', 'old-b')

    def test_reconnect_reads_complete_new_group(self):
        storage, stale, writer, old_group_oid = self._setup()
        writer.get_root()['group'] = self._group('new')
        writer.commit()
        new_group_oid = writer.get_root()['group']._p_oid
        storage.restart()
        # An unrelated, normal write lands between restart and reconnect.
        other = RestartableConnection(storage)
        other.get_root()['marker'] = 'unrelated'
        other.commit()
        other.abort()
        stale.reconnect()
        assert self._group_view(stale) == (
            new_group_oid, 'new-a', 'new-b')
        assert stale.get_root()['marker'] == 'unrelated'
        assert storage.reconnect_calls == 1

    def test_unconfirmed_changes_leave_no_orphan(self):
        storage, stale, writer, old_group_oid = self._setup()
        writer.get_root()['group'] = self._group('new')
        writer.commit()
        storage.restart()
        stale.get_root()['local_edit'] = Persistent()
        assert stale.changed
        stale.reconnect()
        assert stale.changed == {}
        assert 'local_edit' not in stale.get_root()
        root_oid = stale.get_root()._p_oid
        assert b'local_edit' not in storage.load(root_oid)

    def test_cache_is_ghostified_except_root_on_reconnect(self):
        storage, stale, writer, old_group_oid = self._setup()
        writer.get_root()['group'] = self._group('new')
        writer.commit()
        storage.restart()
        stale.reconnect()
        root = stale.get_root()
        gc.collect()
        stale.cache.objects.clear_dead()
        materialized = [
            oid for oid in list(stale.cache.objects)
            if stale.cache.get(oid)._p_status != GHOST
        ]
        assert materialized == [root._p_oid]

    def test_repeated_reconnects_do_not_grow_cache(self):
        storage, stale, writer, old_group_oid = self._setup()
        writer.get_root()['group'] = self._group('new')
        writer.commit()
        storage.restart()
        stale.reconnect()
        counts = [stale.get_cache_count()]
        for index in range(3):
            # Materialize the graph again before each new server generation.
            assert self._group_view(stale)[1:] == ('new-a', 'new-b')
            other = RestartableConnection(storage)
            other.get_root()['tick'] = index
            other.commit()
            other.abort()
            storage.restart()
            stale.reconnect()
            counts.append(stale.get_cache_count())
        assert counts[-1] <= counts[0]
        assert all(
            later <= earlier + 1
            for earlier, later in zip(counts, counts[1:]))

    def test_write_transaction_after_reconnect_conflicts_or_reads_new(self):
        storage, stale, writer, old_group_oid = self._setup()
        writer.get_root()['group'] = self._group('new')
        writer.commit()
        new_group_oid = writer.get_root()['group']._p_oid
        storage.restart()
        stale.reconnect()
        # Another writer changes an oid the reconnected client has loaded.
        other = RestartableConnection(storage)
        other.get_root()['later'] = 'change'
        other.commit()
        list(stale.get_root())
        stale.get_root()._p_note_change()
        with pytest.raises(WriteConflictError):
            stale.commit()
        # After aborting, the same connection reads the complete new state.
        stale.abort()
        assert stale.get_root()['later'] == 'change'
        assert self._group_view(stale) == (
            new_group_oid, 'new-a', 'new-b')


class TestConnectionClientStorage(TestConnection):
    address = ('localhost', 9123)

    def _get_storage(self):
        return ClientStorage(port=self.port)

    def setup_method(self, method):
        self.port = 9123
        self.filename = mktemp()
        cmd = [
            sys.executable,
            __main__.__file__,
            '-s',
            '--file=%s' % self.filename,
        ]
        cmd.append('--port=%s' % self.address[1])
        output = open(devnull, 'w')
        x = Popen(cmd, stdout=output, stderr=output)
        wait_for_server(address=self.address, sleeptime=1)

    def teardown_method(self, method):
        __main__.stop_durus(('localhost', self.port))
        if exists(self.filename):
            unlink(self.filename)
        pack_name = self.filename + '.pack'
        if exists(pack_name):
            unlink(pack_name)

    def test_conflict(self):
        b = Connection(self._get_storage())
        c = Connection(self._get_storage())
        rootb = b.get(int8_to_str(0))
        rootb['b'] = Persistent()
        rootc = c.get(int8_to_str(0))
        rootc['c'] = Persistent()
        c.commit()
        with pytest.raises(ConflictError):
            b.commit()
        with pytest.raises(KeyError):
            rootb.__getitem__('c')
        transaction_serial = b.transaction_serial
        b.abort()
        assert b.get_transaction_serial() > transaction_serial
        assert rootb._p_is_ghost()
        rootc['d'] = Persistent()
        c.commit()
        rootb['d']

    def test_fine_conflict(self):
        c1 = Connection(self._get_storage())
        c2 = Connection(self._get_storage())
        c1.get_root()['A'] = Persistent()
        c1.get_root()['A'].a = 1
        c1.get_root()['B'] = Persistent()
        c1.commit()
        c2.abort()
        # c1 has A loaded.
        assert not c1.get_root()['A']._p_is_ghost()
        c1.get_root()['B'].b = 1
        c2.get_root()['A'].a = 2
        c2.commit()
        # Even though A has been changed by c2,
        # c1 has not accessed an attribute of A since
        # the last c1.commit(), so we don't want a ConflictError.
        c1.commit()
        assert c1.get_root()['A']._p_is_ghost()
        c1.get_root()['A'].a  # accessed!
        c1.get_root()['B'].b = 1
        c2.get_root()['A'].a = 2
        c2.commit()
        with pytest.raises(WriteConflictError):
            c1.commit()

    def _scenario(self):
        c1 = Connection(self._get_storage())
        c2 = Connection(self._get_storage())
        c1.get_root()['A'] = Persistent()
        c1.get_root()['B'] = Persistent()
        c1.get_root()['A'].a = 1
        c1.commit()
        c2.abort()
        c1.cache.recent_objects.discard(c1.get_root()['A'])
        # Imagine c1 has been running for a while, and
        # cache management, for example, has caused the
        # cache reference to be weak.
        return c1, c2

    def test_conflict_from_invalid_removable_previously_accessed(self):
        c1, c2 = self._scenario()
        A = c1.get_root()['A']
        A.a  # access A in c1.  This will lead to conflict.
        A_oid = A._p_oid
        A = None  # forget about it
        # Lose the reference to A.
        c1.get_root()._p_set_status_ghost()
        # Commit a new A in c2.
        c2.get_root()['A'].a = 2
        c2.commit()
        c1.get_root()['B'].b = 1  # touch B in c1
        # Conflict because A has been accessed in c1, but it is invalid.
        with pytest.raises(ConflictError):
            c1.commit()

    def test_no_conflict_from_invalid_removable_not_previously_accessed(self):
        c1, c2 = self._scenario()
        c1.get_root()._p_set_status_ghost()
        # Commit a new A in c2.
        c2.get_root()['A'].a = 2
        c2.commit()
        c1.get_root()['B'].b = 1  # touch B in c1
        # A was not accessed before the reference was lost,
        # so there is no conflict.
        c1.commit()

    def test_persistentbase_refs(self):
        refs = getattr(sys, 'gettotalrefcount', None)
        if refs is None:
            return
        before = 0
        after = 0
        before = refs()
        PersistentBase()
        after = refs()
        assert after - before == 0, after - before

    def test_connectionbase_refs(self):
        refs = getattr(sys, 'gettotalrefcount', None)
        if refs is None:
            return
        before = 0
        after = 0
        before = refs()
        ConnectionBase()
        after = refs()
        assert after - before == 0, after - before


class TestObjectDictionary:
    def test_a(self):
        d = ObjectDictionary()
        assert len(d) == 0
        key = 'ok'
        x = Persistent()
        x.key = key
        d[key] = x
        assert d.get(key) is not None
        assert len(d) == 1
        assert list(d) == [key]
        assert key in d
        x = 1
        assert len(d) == 0
        assert d.get(key) is None
        assert list(d) == []

    def test_b(self):
        d = ObjectDictionary()
        assert len(d) == 0
        key = 'ok'
        x = Persistent()
        x.key = key
        d[key] = x
        assert d.get(key) is not None
        assert len(d) == 1
        assert list(d) == [key]
        del d[key]
        assert len(d) == 0
        assert d.get(key) is None
        assert list(d) == []

    def test_call_callback(self):
        d = ObjectDictionary()
        assert len(d) == 0
        key = 'ok'
        x = Persistent()
        x.key = key
        d[key] = x
        d.callback(x)
        assert key in d.dead
        assert key in d.mapping
