import pytest
from durus.file import File
from durus.shelf import Shelf
from durus.utils import ShortRead, int8_to_str, BytesIO, as_bytes


class TestShelf:
    def test_a(self):
        f = File()
        s = Shelf(f)
        name1 = s.next_name()
        name2 = s.next_name()
        assert name1 != name2
        r = s.store([(name1, name1 + name1), (name2, name2 + name2)])
        assert s.get_value(name1) == name1 + name1, (
            name1,
            s.get_value(name1),
        )
        assert s.get_value(name2) == name2 + name2
        f.seek(0)
        other = Shelf(f)
        names = sorted(other.__iter__())
        index = sorted(other.iterindex())
        items = sorted(other.items())
        assert names == [name1, name2], (name1, name2, names)
        assert items == [(n, n + n) for n in names]
        assert index == [(n, other.get_position(n)) for n in names]

    def test_b(self):
        s = Shelf()
        assert s.get_value(as_bytes('okokokok')) is None
        with pytest.raises(ValueError):
            s.get_value(as_bytes('okok'))

    def test_c(self):
        f = File()
        s = Shelf(f)
        f.seek(0)
        p = Shelf(f)
        f.seek(0)
        q = Shelf(f)

    def test_d(self):
        s = BytesIO(as_bytes('nope'))
        with pytest.raises(AssertionError):
            Shelf(s, readonly=True)
        s = BytesIO(as_bytes('SHELF-1\nbogus'))
        with pytest.raises(ShortRead):
            Shelf(s, readonly=True)

    def test_e(self):
        f = File()
        n1 = int8_to_str(0)
        n2 = int8_to_str(1)
        s = Shelf(f, items=[(n1, 'record1'), (n2, 'record2')])


class TestShelfCrashRecovery:
    record1 = as_bytes('record-one')
    record2 = as_bytes('record-two')

    def _frame_bounds(self, filename):
        from struct import calcsize, unpack

        data = open(filename, 'rb').read()
        header_size = calcsize('>8sQQ')
        footer_size = calcsize('>8sQQQI')
        starts = [
            i for i in range(len(data)) if data.startswith(b'SHLF2TXN', i)
        ]
        ends = []
        for start in starts:
            serial, length = unpack(
                '>QQ', data[start + 8:start + 8 + 16])
            ends.append(start + header_size + length + footer_size)
        return data, starts, ends

    def _sample_shelf(self, filename):
        s = Shelf(filename)
        name0, name1, name2 = s.next_name(), s.next_name(), s.next_name()
        s.store([(name0, self.record1)])
        s.store([(name1, self.record1), (name2, self.record2)])
        s.close()
        return name0, name1, name2

    def _visible(self, filename, readonly):
        s = Shelf(filename, readonly=readonly)
        try:
            return sorted(s.memory_index)
        finally:
            s.close()

    def test_truncated_tail_is_invisible_as_a_group(self, tmp_path):
        filename = str(tmp_path / 'data')
        name0, name1, name2 = self._sample_shelf(filename)
        data, starts, ends = self._frame_bounds(filename)
        for cut in range(starts[1], ends[1] + 1):
            path = str(tmp_path / ('cut-%d' % cut))
            with open(path, 'wb') as f:
                f.write(data[:cut])
            expected = [name0]
            if cut >= ends[1]:
                expected = [name0, name1, name2]
            assert self._visible(path, readonly=True) == expected, cut
            assert self._visible(path, readonly=False) == expected, cut

    def test_truncated_tail_does_not_hide_earlier_transaction(
            self, tmp_path):
        filename = str(tmp_path / 'data')
        name0, name1, name2 = self._sample_shelf(filename)
        data, starts, ends = self._frame_bounds(filename)
        path = str(tmp_path / 'partial')
        with open(path, 'wb') as f:
            f.write(data[:ends[1] - 1])
        assert self._visible(path, readonly=True) == [name0]
        # Opening for writing truncates the partial tail; the next commit
        # must not be confused by it and must not resurrect its records.
        s = Shelf(path)
        s.store([(name1, self.record2)])
        s.close()
        s = Shelf(path, readonly=True)
        try:
            assert sorted(s.memory_index) == [name0, name1]
            assert s.get_value(name1) == self.record2
            assert s.get_value(name2) is None
        finally:
            s.close()

    def test_two_readers_agree_regardless_of_order(self, tmp_path):
        filename = str(tmp_path / 'data')
        name0, name1, name2 = self._sample_shelf(filename)
        data, starts, ends = self._frame_bounds(filename)
        path = str(tmp_path / 'partial')
        with open(path, 'wb') as f:
            f.write(data[:ends[1] - 3])
        first = Shelf(path, readonly=True)
        second = Shelf(path, readonly=True)
        try:
            assert sorted(first.memory_index) == sorted(second.memory_index)
            assert sorted(first.memory_index) == [name0]
        finally:
            first.close()
            second.close()
        first = Shelf(path, readonly=True)
        second = Shelf(path, readonly=True)
        try:
            assert sorted(second.memory_index) == [name0]
        finally:
            first.close()
            second.close()

    def test_checksum_detects_damaged_committed_transaction(self, tmp_path):
        filename = str(tmp_path / 'data')
        name0, name1, name2 = self._sample_shelf(filename)
        data, starts, ends = self._frame_bounds(filename)
        damaged = bytearray(data)
        damaged[starts[1] + 20] ^= 0xff
        path = str(tmp_path / 'damaged')
        with open(path, 'wb') as f:
            f.write(damaged)
        assert self._visible(path, readonly=True) == [name0]

    def test_legacy_transactions_remain_readable(self, tmp_path):
        from durus.utils import write, write_int8

        path = str(tmp_path / 'legacy')
        name0, name1 = int8_to_str(0), int8_to_str(1)
        f = File(path)
        f.seek(0)
        Shelf.generate_shelf(f, [(name0, self.record1)])
        # Finish initialization and append one legacy (unframed) transaction
        # that adds name1 and updates name0.
        shelf = Shelf(f)
        start = f.tell()
        write_int8(f, 0)
        write_int8(f, len(name1) + len(self.record2))
        write(f, name1)
        write(f, self.record2)
        write_int8(f, len(name0) + len(self.record2))
        write(f, name0)
        write(f, self.record2)
        end = f.tell()
        f.seek(start)
        write_int8(f, end - start - 8)
        f.flush()
        f.close()
        shelf.close()
        s = Shelf(path, readonly=True)
        try:
            assert sorted(s.memory_index) == [name0, name1]
            assert s.get_value(name0) == self.record2
        finally:
            s.close()

    def test_synchronous_commit(self, tmp_path, monkeypatch):
        filename = str(tmp_path / 'data')
        s = Shelf(filename, synchronous=True)
        name = s.next_name()
        calls = []
        monkeypatch.setattr(
            s.file, 'fsync', lambda: calls.append(True))
        s.store([(name, self.record1)])
        assert calls, "synchronous commit must fsync"
        s.close()
        s = Shelf(filename, readonly=True)
        try:
            assert s.get_value(name) == self.record1
        finally:
            s.close()

    def test_async_commit_does_not_fsync(self, tmp_path, monkeypatch):
        filename = str(tmp_path / 'data')
        s = Shelf(filename)
        name = s.next_name()
        calls = []
        monkeypatch.setattr(
            s.file, 'fsync', lambda: calls.append(True))
        s.store([(name, self.record1)])
        assert not calls
        s.close()
        s = Shelf(filename, readonly=True)
        try:
            assert s.get_value(name) == self.record1
        finally:
            s.close()

    def test_failed_store_rolls_back_the_whole_group(self, tmp_path,
                                                     monkeypatch):
        import durus.shelf as shelf_module

        filename = str(tmp_path / 'data')
        s = Shelf(filename)
        name0, name1 = s.next_name(), s.next_name()
        s.store([(name0, self.record1)])
        real_write = shelf_module.write
        calls = []
        def failing_write(file, data):
            calls.append(len(data))
            if len(calls) == 3:
                raise IOError("disk full")
            return real_write(file, data)
        monkeypatch.setattr(shelf_module, 'write', failing_write)
        with pytest.raises(IOError):
            s.store([(name1, self.record1), (name0, self.record2)])
        monkeypatch.setattr(shelf_module, 'write', real_write)
        # The failed group must not be visible, and the file must be usable.
        assert s.get_value(name0) == self.record1
        assert s.get_value(name1) is None
        s.store([(name1, self.record2)])
        s.close()
        s = Shelf(filename, readonly=True)
        try:
            assert s.get_value(name0) == self.record1
            assert s.get_value(name1) == self.record2
        finally:
            s.close()
