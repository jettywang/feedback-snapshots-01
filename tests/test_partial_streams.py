"""Regression tests for partial minidump stream availability.

These tests build tiny synthetic dumps.  They deliberately do not depend on
real Windows dumps so they can run anywhere.
"""

import asyncio
import io
import os
import struct

import pytest

from minidump.aminidumpfile import AMinidumpFile
from minidump.minidumpfile import MinidumpFile

STREAM_SYSTEM_INFO = 7
STREAM_THREAD_LIST = 3
STREAM_EXCEPTION = 6


def _header(n_streams, dir_rva):
    # 32-byte header: 4-byte signature, version/implementation (4),
    # stream count (4), directory RVA (4), checksum/timestamp/flags (12),
    # followed by 4 bytes of padding before the first directory entry.
    return (b'MDMP' + struct.pack('<HHIIIII', 1, 0, n_streams, dir_rva, 0, 0, 0)
            + b'\x00' * 4)


def _directory(stream_type, rva, size):
    return struct.pack('<III', stream_type, size, rva)


def _system_info(build=19045):
    b = io.BytesIO()
    b.write(struct.pack('<HHH', 9, 6, 0))
    b.write(struct.pack('<BB', 2, 1))
    b.write(struct.pack('<III', 10, 0, build))
    b.write(struct.pack('<II', 2, 0))
    b.write(struct.pack('<HH', 0, 0))
    b.write(struct.pack('<QQ', 0, 0))
    return b.getvalue()


def _thread_record(thread_id, ctx_rva=0, ctx_size=0):
    return (struct.pack('<IIIIQ', thread_id, 0, 0, 0, 0x7ff000)
            + struct.pack('<QII', 0, 0, 0)
            + struct.pack('<II', ctx_size, ctx_rva))


def _thread_list(records):
    return struct.pack('<I', len(records)) + b''.join(records)


def _exception_record(thread_id, ctx_rva=0, ctx_size=0):
    b = io.BytesIO()
    b.write(struct.pack('<II', thread_id, 0))
    b.write(struct.pack('<IIQQII', 0xC0000005, 0, 0, 0x401000, 2, 0))
    b.write(struct.pack('<Q', 1) * 15)
    b.write(struct.pack('<II', ctx_size, ctx_rva))
    return b.getvalue()


def _context_bytes():
    return b'\xAA' * 0x8f0


def _build(path, side=1, truncate_exception=False, bad_context=False,
           missing_exception=False):
    sp = _system_info(19045 if side == 1 else 22621)
    tid = 0x1111 if side == 1 else 0x2222
    threads = _thread_list([_thread_record(tid)])
    ctx = _context_bytes()
    exc = _exception_record(tid, ctx_rva=0x2000, ctx_size=len(ctx))
    n = 3
    dir_size = 32 + 12 * n
    sys_rva = dir_size
    tl_rva = sys_rva + len(sp)
    if missing_exception:
        dirs = [_directory(STREAM_SYSTEM_INFO, sys_rva, len(sp)),
                _directory(STREAM_THREAD_LIST, tl_rva, len(threads)),
                _directory(STREAM_EXCEPTION, tl_rva + len(threads), len(exc))]
        blob = _header(n, 32) + b''.join(dirs) + sp + threads
        open(path, 'wb').write(blob)
        return
    ctx_rva = tl_rva + len(threads)
    exc_rva = ctx_rva + len(ctx)
    exc = _exception_record(tid, ctx_rva=ctx_rva, ctx_size=len(ctx))
    dirs = [_directory(STREAM_SYSTEM_INFO, sys_rva, len(sp)),
            _directory(STREAM_THREAD_LIST, tl_rva, len(threads)),
            _directory(STREAM_EXCEPTION, exc_rva, len(exc))]
    blob = _header(n, 32) + b''.join(dirs) + sp + threads + ctx + exc
    if truncate_exception:
        blob = blob[:exc_rva + 90]
    if bad_context:
        raw = bytearray(blob)
        raw[exc_rva + 160:exc_rva + 164] = struct.pack('<I', 0x7fffffff)
        blob = bytes(raw)
    open(path, 'wb').write(blob)


def test_complete_dump_reports_each_stream(tmp_path):
    path = str(tmp_path / 'good.dmp')
    _build(path)
    mf = MinidumpFile.parse(path)
    try:
        assert mf.status == 'complete'
        assert mf.sysinfo.complete
        assert mf.exception.status == 'complete'
        assert mf.exception.context_status == 'complete'
        assert mf.exception.exception_records[0].ThreadId == 0x1111
        for thread in mf.threads.threads:
            assert thread.ThreadId == 0x1111
    finally:
        mf.close()


def test_missing_exception_tail_is_partial_and_has_no_record(tmp_path):
    path = str(tmp_path / 'bad.dmp')
    _build(path, side=2, truncate_exception=True)
    mf = MinidumpFile.parse(path)
    try:
        assert mf.status == 'partial'
        # The system description is genuinely present and must stay readable.
        assert mf.sysinfo.complete
        assert mf.sysinfo.OperatingSystem == 'Windows 11 - 22H2'
        assert mf.exception.status in ('partial', 'unavailable')
        assert mf.exception.exception_records == []
        report = mf.get_stream_report(
            mf.directories[2].StreamType)
        assert report.status in ('partial', 'unavailable')
        assert report.errors
    finally:
        mf.close()


def test_missing_context_is_reported_and_not_fabricated(tmp_path):
    path = str(tmp_path / 'badctx.dmp')
    _build(path, side=2, bad_context=True)
    mf = MinidumpFile.parse(path)
    try:
        assert mf.status == 'partial'
        assert mf.exception.status == 'complete'
        assert mf.exception.context_status == 'partial'
        assert mf.exception.exception_records[0].ThreadId == 0x2222
        assert mf.exception.get_context(0, mf.get_reader()) is None
        assert mf.exception.get_context(0, mf.get_reader(), parse=True) is None
    finally:
        mf.close()


def test_interleaved_open_never_borrows_previous_dump(tmp_path):
    good1 = str(tmp_path / 'a.dmp'); _build(good1)
    bad = str(tmp_path / 'b.dmp'); _build(bad, side=2, truncate_exception=True)
    good2 = str(tmp_path / 'c.dmp'); _build(good2)
    first = MinidumpFile.parse(good1)
    second = MinidumpFile.parse(bad)
    third = MinidumpFile.parse(good2)
    try:
        assert [o.status for o in (first, second, third)] == \
            ['complete', 'partial', 'complete']
        assert first.exception.exception_records[0].ThreadId == 0x1111
        assert second.exception.exception_records == []
        assert second.exception.get_context(0, second.get_reader()) is None
        assert third.exception.exception_records[0].ThreadId == 0x1111
    finally:
        for obj in (first, second, third):
            obj.close()


def test_async_matches_sync_and_is_isolated(tmp_path):
    good = str(tmp_path / 'a.dmp'); _build(good)
    bad = str(tmp_path / 'b.dmp'); _build(bad, side=2, truncate_exception=True)

    async def load_all():
        a = await AMinidumpFile.parse(good)
        b = await AMinidumpFile.parse(bad)
        return a, b

    a, b = asyncio.run(load_all())
    try:
        assert a.status == 'complete'
        assert b.status == 'partial'
        assert a.exception.exception_records[0].ThreadId == 0x1111
        assert b.exception.exception_records == []
        assert b.exception.get_context(0, b.get_reader()) is None
    finally:
        for obj in (a, b):
            obj.close()
