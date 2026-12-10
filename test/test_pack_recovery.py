"""Tests for interrupted packs and the compact reopen index."""
import os
import pytest
from durus.connection import Connection
from durus.file_storage import FileStorage
from durus.file_storage import recover_handoff
from durus.persistent import Persistent
from durus.utils import int8_to_str


def build(path, count=20, size=200):
    store = FileStorage(path)
    connection = Connection(store)
    root = connection.get_root()
    data = {}
    for j in range(count):
        instance = Persistent()
        instance.value = b'v' * size + str(j).encode()
        root['k%s' % j] = instance
        connection.commit()
        data[instance._p_oid] = instance.value
    store.close()
    return data


def check(path, expected):
    store = FileStorage(path)
    connection = Connection(store)
    for oid, value in expected.items():
        instance = connection.get(oid)
        assert instance is not None, oid
        assert instance.value == value, oid
    ids = sorted(oid for oid, record in store.gen_oid_record())
    store.close()
    return ids


def crash(store, steps=2):
    packer = store.get_packer()
    for j, step in enumerate(packer):
        if j >= steps:
            break
    store.shelf.get_file().file.close()
    packer.close()


class TestPackRecovery:
    def test_crash_during_base_then_resume(self, tmp_path):
        path = str(tmp_path / 'db')
        expected = build(path)
        store = FileStorage(path)
        crash(store, steps=2)
        # The acknowledged objects are visible after reopening.
        assert len(check(path, expected)) == len(expected) + 1
        store = FileStorage(path)
        store.pack()
        store.close()
        assert check(path, expected) == check(path, expected)

    def test_crash_after_handoff(self, tmp_path, monkeypatch):
        path = str(tmp_path / 'db')
        expected = build(path)
        store = FileStorage(path)
        connection = Connection(store)
        root = connection.get_root()
        packer = store.get_packer()
        next(packer)
        # A commit while packing must survive a crash at the handoff.
        late = Persistent()
        late.value = b'late'
        root['late'] = late
        connection.commit()
        expected[late._p_oid] = late.value
        import durus.file_storage as module

        def die(file_path, keep_journal=False):
            raise RuntimeError('simulated crash')

        monkeypatch.setattr(module, 'recover_handoff', die)
        with pytest.raises(RuntimeError):
            for step in packer:
                pass
        store.shelf.get_file().file.close()
        packer.close()
        monkeypatch.undo()
        # Reopening replays the retained journal.
        first = check(path, expected)
        second = check(path, expected)
        assert first == second

    def test_crash_during_replay(self, tmp_path, monkeypatch):
        path = str(tmp_path / 'db')
        expected = build(path)
        store = FileStorage(path)
        connection = Connection(store)
        root = connection.get_root()
        packer = store.get_packer()
        next(packer)
        late = Persistent()
        late.value = b'late'
        root['late'] = late
        connection.commit()
        expected[late._p_oid] = late.value
        import durus.file_storage as module

        real = module.recover_handoff

        def partial(file_path, keep_journal=False):
            old = open(file_path + '.prepack', 'rb')
            data = old.read()
            old.close()
            new = open(file_path, 'ab')
            new.write(data[16:80])
            new.flush()
            os.fsync(new.fileno())
            new.close()
            raise RuntimeError('simulated crash')

        monkeypatch.setattr(module, 'recover_handoff', partial)
        with pytest.raises(RuntimeError):
            for step in packer:
                pass
        store.shelf.get_file().file.close()
        packer.close()
        monkeypatch.setattr(module, 'recover_handoff', real)
        first = check(path, expected)
        second = check(path, expected)
        assert first == second

    def test_removed_oids_are_not_reused(self, tmp_path):
        path = str(tmp_path / 'db')
        expected = build(path, count=6)
        store = FileStorage(path)
        connection = Connection(store)
        root = connection.get_root()
        removed = root['k0']._p_oid
        del root['k0']
        connection.commit()
        store.pack()
        assert store.shelf.get_position(removed) is None
        new_oid = store.new_oid()
        assert int8_to_str(0) < new_oid
        assert new_oid != removed
        store.close()

    def test_index_covers_clean_close(self, tmp_path):
        path = str(tmp_path / 'db')
        expected = build(path, count=10)
        assert os.path.exists(path + '.idx')
        index = os.path.getsize(path + '.idx')
        assert index > 128
        store = FileStorage(path)
        assert store.shelf.get_base_index() is not None
        # Only the journal tail is read when reopening.
        assert store.shelf.index_covered_size == os.path.getsize(path)
        store.close()
        assert check(path, expected)

    def test_stale_index_is_ignored(self, tmp_path):
        path = str(tmp_path / 'db')
        expected = build(path, count=5)
        # An index describing a different file must not be trusted.
        other = str(tmp_path / 'other')
        build(other, count=5)
        os.replace(other + '.idx', path + '.idx')
        store = FileStorage(path)
        assert store.shelf.get_base_index() is None
        assert len(list(store.gen_oid_record())) == len(expected) + 1
        store.close()

    def test_pack_preserves_view(self, tmp_path):
        path = str(tmp_path / 'db')
        expected = build(path, count=8)
        before = check(path, expected)
        store = FileStorage(path)
        store.pack()
        store.close()
        after = check(path, expected)
        assert before == after
