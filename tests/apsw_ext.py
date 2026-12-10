import apsw
import datetime
import os
import shutil
import tempfile
import unittest

from playhouse.apsw_ext import *
from playhouse.pool import PooledAPSWDatabase
from .base import ModelTestCase
from .base import TestModel


database = APSWDatabase(':memory:')


class User(TestModel):
    username = TextField()


class Message(TestModel):
    user = ForeignKeyField(User)
    message = TextField()
    pub_date = DateTimeField()
    published = BooleanField()


class VTSource(object):
    def Create(self, db, modulename, dbname, tablename, *args):
        schema = 'CREATE TABLE x(value)'
        return schema, VTable()
    Connect = Create
class VTable(object):
    def BestIndex(self, *args):
        return
    def Open(self):
        return VTCursor()
    def Disconnect(self): pass
    Destroy = Disconnect
class VTCursor(object):
    def Filter(self, *a):
        self.val = 0
    def Eof(self): return False
    def Rowid(self):
        return self.val
    def Column(self, col):
        return self.val
    def Next(self):
        self.val += 1
    def Close(self): pass


class TestAPSWExtension(ModelTestCase):
    database = database
    requires = [User, Message]

    def test_db_register_module(self):
        database.register_module('series', VTSource())
        database.execute_sql('create virtual table foo using series()')
        curs = database.execute_sql('select * from foo limit 5;')
        self.assertEqual([v for v, in curs], [0, 1, 2, 3, 4])
        database.unregister_module('series')

    def test_db_register_function(self):
        @database.func()
        def title(s):
            return s.title()

        curs = self.database.execute_sql('SELECT title(?)', ('heLLo',))
        self.assertEqual(curs.fetchone()[0], 'Hello')

    def test_db_register_aggregate(self):
        @database.aggregate()
        class First(object):
            def __init__(self):
                self._value = None

            def step(self, value):
                if self._value is None:
                    self._value = value

            def finalize(self):
                return self._value

        with database.atomic():
            for i in range(10):
                User.create(username='u%s' % i)

        query = User.select(fn.First(User.username)).order_by(User.username)
        self.assertEqual(query.scalar(), 'u0')

    def test_db_register_collation(self):
        @database.collation()
        def reverse(lhs, rhs):
            lhs, rhs = lhs.lower(), rhs.lower()
            if lhs < rhs:
                return 1
            return -1 if rhs > lhs else 0

        with database.atomic():
            for i in range(3):
                User.create(username='u%s' % i)

        query = (User
                 .select(User.username)
                 .order_by(User.username.collate('reverse')))
        self.assertEqual([u.username for u in query], ['u2', 'u1', 'u0'])

    def test_db_pragmas(self):
        test_db = APSWDatabase(':memory:', pragmas=(
            ('cache_size', '1337'),
        ))
        test_db.connect()

        cs = test_db.execute_sql('PRAGMA cache_size;').fetchone()[0]
        self.assertEqual(cs, 1337)

    def test_select_insert(self):
        for user in ('u1', 'u2', 'u3'):
            User.create(username=user)

        self.assertEqual([x.username for x in User.select()], ['u1', 'u2', 'u3'])

        dt = datetime.datetime(2012, 1, 1, 11, 11, 11)
        Message.create(user=User.get(User.username == 'u1'), message='herps', pub_date=dt, published=True)
        Message.create(user=User.get(User.username == 'u2'), message='derps', pub_date=dt, published=False)

        m1 = Message.get(Message.message == 'herps')
        self.assertEqual(m1.user.username, 'u1')
        self.assertEqual(m1.pub_date, dt)
        self.assertEqual(m1.published, True)

        m2 = Message.get(Message.message == 'derps')
        self.assertEqual(m2.user.username, 'u2')
        self.assertEqual(m2.pub_date, dt)
        self.assertEqual(m2.published, False)

    def test_update_delete(self):
        u1 = User.create(username='u1')
        u2 = User.create(username='u2')

        u1.username = 'u1-modified'
        u1.save()

        self.assertEqual(User.select().count(), 2)
        self.assertEqual(User.get(User.username == 'u1-modified').id, u1.id)

        u1.delete_instance()
        self.assertEqual(User.select().count(), 1)

    def test_transaction_handling(self):
        dt = datetime.datetime(2012, 1, 1, 11, 11, 11)

        def do_ctx_mgr_error():
            with self.database.transaction():
                User.create(username='u1')
                raise ValueError

        self.assertRaises(ValueError, do_ctx_mgr_error)
        self.assertEqual(User.select().count(), 0)

        def do_ctx_mgr_success():
            with self.database.transaction():
                u = User.create(username='test')
                Message.create(message='testing', user=u, pub_date=dt, published=1)

        do_ctx_mgr_success()
        self.assertEqual(User.select().count(), 1)
        self.assertEqual(Message.select().count(), 1)

        def create_error():
            with self.database.atomic():
                u = User.create(username='test')
                Message.create(message='testing', user=u, pub_date=dt,
                               published=1)
                raise ValueError

        self.assertRaises(ValueError, create_error)
        self.assertEqual(User.select().count(), 1)

        def create_success():
            with self.database.atomic():
                u = User.create(username='test')
                Message.create(message='testing', user=u, pub_date=dt,
                               published=1)

        create_success()
        self.assertEqual(User.select().count(), 2)
        self.assertEqual(Message.select().count(), 2)

    def test_exists_regression(self):
        User.create(username='u1')
        self.assertTrue(User.select().where(User.username == 'u1').exists())
        self.assertFalse(User.select().where(User.username == 'ux').exists())


class _SyncCountFile(apsw.VFSFile):
    """VFS file wrapper that counts WAL sync boundaries."""
    def __init__(self, inherit_from, filename, flags, counter):
        super(_SyncCountFile, self).__init__(inherit_from, filename, flags)
        self._counter = counter
        if isinstance(filename, apsw.URIFilename):
            self._name = filename.filename()
        else:
            self._name = os.fspath(filename)

    def xSync(self, flags):
        self._counter['syncs'] += 1
        if self._name.endswith('-wal'):
            self._counter['wal_syncs'] += 1
        return super(_SyncCountFile, self).xSync(flags)


class _SyncCountVFS(apsw.VFS):
    """Wrap the default VFS so commit-time fsyncs of the WAL are observable."""
    def __init__(self, name, counter):
        self._vfs_name = name
        self._counter = counter
        super(_SyncCountVFS, self).__init__(name, '')

    @property
    def vfs_name(self):
        return self._vfs_name

    def xFullPathname(self, name):
        return os.path.abspath(name)

    def xOpen(self, name, flags):
        return _SyncCountFile('', name, flags, self._counter)


class TestDurabilityPromises(unittest.TestCase):
    """
    Regression coverage for FB-20261209-SS-W28: a connection reused across
    write paths with different durability promises must run each write at
    the level it promised, and the session rule must not leak across the
    borrow boundary.
    """
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix='peewee-w28-')
        self.path = os.path.join(self.tmpdir, 'durability.db')

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _database(self, **kwargs):
        return APSWDatabase(self.path, pragmas={'journal_mode': 'wal'},
                            **kwargs)

    def test_normalize_durability_levels(self):
        normalize = APSWDatabase.normalize_durability
        self.assertEqual(normalize('full'), 2)
        self.assertEqual(normalize('FULL'), 2)
        self.assertEqual(normalize('normal'), 1)
        self.assertEqual(normalize('off'), 0)
        self.assertEqual(normalize(2), 2)
        self.assertEqual(normalize(1), 1)
        self.assertEqual(normalize(0), 0)
        self.assertRaises(ValueError, normalize, 'fastest')

    def test_scope_pins_and_restores_session_level(self):
        db = self._database()
        db.connect()
        # A previous temporary-statistics session left NORMAL on the conn.
        db.execute_sql('PRAGMA synchronous = 1;')
        self.assertEqual(db.pragma('synchronous'), 1)

        with db.durability('full'):
            self.assertEqual(db.pragma('synchronous'), 2)
        # The borrowed session is returned to its prior rule.
        self.assertEqual(db.pragma('synchronous'), 1)

        # Nested scopes save/restore the enclosing level.
        with db.durability('full'):
            self.assertEqual(db.pragma('synchronous'), 2)
            with db.durability('normal'):
                self.assertEqual(db.pragma('synchronous'), 1)
            self.assertEqual(db.pragma('synchronous'), 2)
        self.assertEqual(db.pragma('synchronous'), 1)
        db.close()

    def test_atomic_durability_kwarg(self):
        db = self._database()

        class Confirmation(Model):
            receipt = TextField(unique=True)
            seq = IntegerField()

            class Meta:
                database = db

        db.create_tables([Confirmation])
        db.execute_sql('PRAGMA synchronous = 1;')

        with db.atomic(durability='full'):
            self.assertEqual(db.pragma('synchronous'), 2)
            Confirmation.create(receipt='receipt-1', seq=1)

        self.assertEqual(db.pragma('synchronous'), 1)
        row = Confirmation.get(Confirmation.receipt == 'receipt-1')
        self.assertEqual(row.seq, 1)
        db.close()

    def test_atomic_synchronous_alias(self):
        db = self._database()

        class Confirmation(Model):
            receipt = TextField(unique=True)

            class Meta:
                database = db

        db.create_tables([Confirmation])
        db.execute_sql('PRAGMA synchronous = 1;')
        with db.atomic(synchronous='full'):
            self.assertEqual(db.pragma('synchronous'), 2)
            Confirmation.create(receipt='alias-1')
        self.assertEqual(db.pragma('synchronous'), 1)
        self.assertTrue(Confirmation.select().where(
            Confirmation.receipt == 'alias-1').exists())
        db.close()

    def test_formal_commit_syncs_wal_after_temp_session(self):
        counter = {'syncs': 0, 'wal_syncs': 0}
        vfs = _SyncCountVFS('w28-fixed-%d' % os.getpid(), counter)
        db = APSWDatabase(self.path, pragmas={'journal_mode': 'wal'},
                          vfs=vfs.vfs_name)

        class Confirmation(Model):
            receipt = TextField(unique=True)

            class Meta:
                database = db

        db.create_tables([Confirmation])
        # The reused session carries the temporary path's NORMAL rule.
        db.execute_sql('PRAGMA synchronous = 1;')

        before = counter['wal_syncs']
        with db.atomic(durability='full'):
            Confirmation.create(receipt='formal-1')
        # FULL in WAL mode fsyncs the WAL at the formal commit boundary.
        self.assertGreaterEqual(counter['wal_syncs'] - before, 1)
        self.assertEqual(db.pragma('synchronous'), 1)

        before = counter['wal_syncs']
        with db.durability('normal'):
            with db.atomic():
                for index in range(50):
                    Confirmation.create(receipt='temp-%d' % index)
        # A NORMAL batch commits without a per-commit WAL sync.
        self.assertEqual(counter['wal_syncs'] - before, 0)
        db.close()

    def test_legacy_leaked_normal_formal_commit_has_no_sync(self):
        # Reproduce the reported failure mechanism using only the old
        # pattern: a formal write on a session still carrying temp rules.
        counter = {'syncs': 0, 'wal_syncs': 0}
        vfs = _SyncCountVFS('w28-legacy-%d' % os.getpid(), counter)
        db = APSWDatabase(self.path, pragmas={'journal_mode': 'wal'},
                          vfs=vfs.vfs_name)

        class Confirmation(Model):
            receipt = TextField(unique=True)

            class Meta:
                database = db

        db.create_tables([Confirmation])
        db.execute_sql('PRAGMA synchronous = 1;')

        before = counter['wal_syncs']
        with db.atomic():
            Confirmation.create(receipt='legacy-formal')
        # No durability promise is enforced, so the formal commit inherits
        # NORMAL and never reaches the WAL sync boundary.
        self.assertEqual(counter['wal_syncs'] - before, 0)
        db.close()

    def test_pooled_apsw_connection_honors_durability(self):
        pool = PooledAPSWDatabase(self.path, max_connections=2,
                                  pragmas={'journal_mode': 'wal'})

        class Confirmation(Model):
            receipt = TextField(unique=True)

            class Meta:
                database = pool

        pool.create_tables([Confirmation])
        for index in range(20):
            with pool.connection_context():
                with pool.atomic(durability='full'):
                    Confirmation.create(receipt='pool-%d' % index)

        self.assertEqual(Confirmation.select().count(), 20)
        self.assertGreaterEqual(len(pool._connections) + len(pool._in_use), 1)
        pool.close_all()
