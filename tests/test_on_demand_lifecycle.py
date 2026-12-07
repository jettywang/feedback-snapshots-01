# Tests for loading sheets on demand and releasing the Book's resources.
from unittest import TestCase

import pytest

import xlrd
from xlrd import XLRDError
from xlrd.sheet import Sheet

from .helpers import from_sample

SAMPLE = 'profiles.xls'


class CallerOwnedStream(object):
    """A caller-owned, mmap-like byte source that counts close() calls."""

    def __init__(self, path):
        with open(path, 'rb') as f:
            self._data = f.read()
        self.closes = 0

    def __len__(self):
        return len(self._data)

    def __getitem__(self, item):
        return self._data[item]

    def close(self):
        self.closes += 1


class TestOnDemandLifecycle(TestCase):

    def test_path_only_read_pages_are_copied(self):
        book = xlrd.open_workbook(
            from_sample(SAMPLE), on_demand=True, logfile=None
        )
        self.assertEqual(
            [book.sheet_loaded(i) for i in range(book.nsheets)],
            [False] * book.nsheets,
        )
        sheet = book.sheet_by_index(0)
        self.assertEqual(sheet.cell_value(0, 0), 'PROFIL')
        # Reading page 0 did not load any other page.
        self.assertEqual(
            [book.sheet_loaded(i) for i in range(book.nsheets)],
            [True, False, False, False, False],
        )
        book.release_resources()

    def test_bytes_only_read_pages_are_copied(self):
        with open(from_sample(SAMPLE), 'rb') as f:
            contents = f.read()
        book = xlrd.open_workbook(
            file_contents=contents, on_demand=True, logfile=None
        )
        self.assertEqual(
            [book.sheet_loaded(i) for i in range(book.nsheets)],
            [False] * book.nsheets,
        )
        sheet = book.sheet_by_index(0)
        self.assertEqual(sheet.cell_value(0, 0), 'PROFIL')
        self.assertEqual(
            [book.sheet_loaded(i) for i in range(book.nsheets)],
            [True, False, False, False, False],
        )
        book.release_resources()

    def test_unload_then_reload(self):
        book = xlrd.open_workbook(
            from_sample(SAMPLE), on_demand=True, logfile=None
        )
        first = book.sheet_by_index(0)
        self.assertEqual(first.cell_value(0, 0), 'PROFIL')
        book.unload_sheet(0)
        self.assertFalse(book.sheet_loaded(0))
        second = book.sheet_by_index(0)
        self.assertIsNot(second, first)
        self.assertEqual(second.cell_value(0, 0), 'PROFIL')
        book.release_resources()

    def test_release_is_idempotent_and_keeps_copies(self):
        book = xlrd.open_workbook(
            from_sample(SAMPLE), on_demand=True, use_mmap=True, logfile=None
        )
        sheet = book.sheet_by_index(0)
        book.release_resources()
        self.assertIsNone(book.mem)
        self.assertIsNone(book.filestr)
        # Second release must not close the already-closed mmap again.
        book.release_resources()
        self.assertIsNone(book.mem)
        self.assertIsNone(book.filestr)
        # The loaded copy is still readable; an unread page is not.
        self.assertTrue(book.sheet_loaded(0))
        self.assertEqual(sheet.cell_value(0, 0), 'PROFIL')
        self.assertFalse(book.sheet_loaded(1))
        with pytest.raises(XLRDError, match='after releasing resources'):
            book.sheet_by_index(1)

    def test_caller_keeps_ownership_of_file_contents(self):
        stream = CallerOwnedStream(from_sample(SAMPLE))
        book = xlrd.open_workbook(
            file_contents=stream, on_demand=True, logfile=None
        )
        book.sheet_by_index(0)
        book.release_resources()
        book.release_resources()
        # The library must not close a resource it does not own.
        self.assertEqual(stream.closes, 0)
        # The caller can close it exactly once, safely.
        stream.close()
        self.assertEqual(stream.closes, 1)

    def test_incomplete_read_leaves_page_unloaded(self):
        book = xlrd.open_workbook(
            from_sample(SAMPLE), on_demand=True, use_mmap=False, logfile=None
        )
        real_read = Sheet.read

        def incomplete_read(sheet, bk):
            bk.get_record_parts()  # consume part of the stream, then fail
            raise XLRDError('simulated incomplete read')

        Sheet.read = incomplete_read
        try:
            with pytest.raises(XLRDError, match='simulated incomplete read'):
                book.sheet_by_index(1)
        finally:
            Sheet.read = real_read

        # The failed page is not archived as a partial copy.
        self.assertFalse(book.sheet_loaded(1))
        # A different page can still be read afterwards.
        self.assertEqual(book.sheet_by_index(0).cell_value(0, 0), 'PROFIL')
        self.assertTrue(book.sheet_loaded(0))
        self.assertFalse(book.sheet_loaded(1))

        book.release_resources()
        # An archived copy is readable; an unread page reports the release,
        # and neither state is mistaken for the other.
        self.assertEqual(book.sheet_by_index(0).cell_value(0, 0), 'PROFIL')
        with pytest.raises(XLRDError, match='after releasing resources'):
            book.sheet_by_index(1)
