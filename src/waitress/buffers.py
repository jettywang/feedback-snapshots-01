##############################################################################
#
# Copyright (c) 2001-2004 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE.
#
##############################################################################
"""Buffers"""

import threading
from io import BytesIO

# copy_bytes controls the size of temp. strings for shuffling data around.
COPY_BYTES = 1 << 18  # 256K

# The maximum number of bytes to buffer in a simple string.
STRBUF_LIMIT = 8192


class SpoolAborted(Exception):
    """Raised when a spool quota wait is interrupted by a disconnect."""


class SpoolQuota:
    """A process-wide budget for bytes stored in temporary files.

    A single instance is shared by every output buffer of every channel.
    Output buffers only acquire quota for the bytes they spill onto disk,
    so small responses that stay in memory never contend for it. A slow
    client whose socket stops draining makes its task block here instead of
    growing a temp file without bound, and disconnecting the client releases
    the channel's reservation so healthy traffic is never held up by a peer
    that went away.
    """
    def __init__(self, limit):
        self.limit = limit
        self.used = 0
        self.lock = threading.Condition()

    def acquire(self, num_bytes):
        if num_bytes <= 0:
            return
        with self.lock:
            while self.used + num_bytes > self.limit:
                self.lock.wait()
            self.used += num_bytes

    def acquire_unless(self, num_bytes, aborted, poll_interval=1.0):
        """Acquire quota, but stop waiting once ``aborted()`` returns True.

        Returns the bytes acquired (0 when the wait was interrupted). The
        callback lets a task thread bail out promptly when its client
        disconnects instead of queuing behind unrelated slow transfers. The
        wait is bounded by ``poll_interval`` so the abort condition is
        re-evaluated even if no explicit wake-up is delivered.
        """
        if num_bytes <= 0:
            return num_bytes
        with self.lock:
            while self.used + num_bytes > self.limit:
                if aborted():
                    return 0
                self.lock.wait(poll_interval)
                if aborted():
                    return 0
            self.used += num_bytes
            return num_bytes

    def release(self, num_bytes):
        if num_bytes <= 0:
            return
        with self.lock:
            if num_bytes > self.used:
                num_bytes = self.used
            self.used -= num_bytes
            self.lock.notify_all()

    def wake_all(self):
        """Wake every waiter so it can re-check its channel's liveness."""
        with self.lock:
            self.lock.notify_all()

    def set_limit(self, limit):
        """Apply a new budget at runtime.

        Existing reservations are not reclaimed forcibly, but every waiter
        re-evaluates against the new limit on its next wakeup, so transfers
        already in flight stop growing against the old, larger budget and
        release what they hold as their sockets drain.
        """
        with self.lock:
            self.limit = limit
            self.lock.notify_all()


class FileBasedBuffer:
    remain = 0

    def __init__(self, file, from_buffer=None):
        self.file = file
        if from_buffer is not None:
            from_file = from_buffer.getfile()
            read_pos = from_file.tell()
            from_file.seek(0)
            while True:
                data = from_file.read(COPY_BYTES)
                if not data:
                    break
                file.write(data)
            self.remain = int(file.tell() - read_pos)
            from_file.seek(read_pos)
            file.seek(read_pos)

    def __len__(self):
        return self.remain

    def __bool__(self):
        return True

    def append(self, s):
        file = self.file
        read_pos = file.tell()
        file.seek(0, 2)
        file.write(s)
        file.seek(read_pos)
        self.remain = self.remain + len(s)

    def get(self, numbytes=-1, skip=False):
        file = self.file
        if not skip:
            read_pos = file.tell()
        if numbytes < 0:
            # Read all
            res = file.read()
        else:
            res = file.read(numbytes)
        if skip:
            self.remain -= len(res)
        else:
            file.seek(read_pos)
        return res

    def skip(self, numbytes, allow_prune=0):
        if self.remain < numbytes:
            raise ValueError(
                "Can't skip %d bytes in buffer of %d bytes" % (numbytes, self.remain)
            )
        self.file.seek(numbytes, 1)
        self.remain = self.remain - numbytes

    def newfile(self):
        raise NotImplementedError()

    def prune(self):
        file = self.file
        read_pos = file.tell()
        if read_pos == 0:
            # Nothing has been consumed yet.
            return
        # Record the full on-disk size before touching the cursor, so the
        # spool accounting can derive how many bytes were reclaimed.
        file.seek(0, 2)
        disk_size = file.tell()
        # The cursor sits just past the last byte the reader consumed; the
        # bytes from read_pos to EOF are still pending and must be preserved.
        file.seek(read_pos)
        pending = file.read()
        file.seek(0)
        file.write(pending)
        file.truncate()
        file.seek(0)
        self.remain = len(pending)
        return disk_size

    def getfile(self):
        return self.file

    def close(self):
        if hasattr(self.file, "close"):
            self.file.close()
        self.remain = 0


class TempfileBasedBuffer(FileBasedBuffer):
    def __init__(self, from_buffer=None):
        FileBasedBuffer.__init__(self, self.newfile(), from_buffer)

    def newfile(self):
        from tempfile import TemporaryFile

        return TemporaryFile("w+b")


class BytesIOBasedBuffer(FileBasedBuffer):
    def __init__(self, from_buffer=None):
        if from_buffer is not None:
            FileBasedBuffer.__init__(self, BytesIO(), from_buffer)
        else:
            # Shortcut. :-)
            self.file = BytesIO()

    def newfile(self):
        return BytesIO()


def _is_seekable(fp):
    if hasattr(fp, "seekable"):
        return fp.seekable()
    return hasattr(fp, "seek") and hasattr(fp, "tell")


class ReadOnlyFileBasedBuffer(FileBasedBuffer):
    # used as wsgi.file_wrapper

    def __init__(self, file, block_size=32768):
        self.file = file
        self.block_size = block_size  # for __iter__

        # This is for the benefit of anyone that is attempting to wrap this
        # wsgi.file_wrapper in a WSGI middleware and wants to seek, this is
        # useful for instance for support Range requests
        if _is_seekable(self.file):
            if hasattr(self.file, "seekable"):
                self.seekable = self.file.seekable

            self.seek = self.file.seek
            self.tell = self.file.tell

    def prepare(self, size=None):
        if _is_seekable(self.file):
            start_pos = self.file.tell()
            self.file.seek(0, 2)
            end_pos = self.file.tell()
            self.file.seek(start_pos)
            fsize = end_pos - start_pos
            if size is None:
                self.remain = fsize
            else:
                self.remain = min(fsize, size)
        return self.remain

    def get(self, numbytes=-1, skip=False):
        # never read more than self.remain (it can be user-specified)
        if numbytes == -1 or numbytes > self.remain:
            numbytes = self.remain
        file = self.file
        if not skip:
            read_pos = file.tell()
        res = file.read(numbytes)
        if skip:
            self.remain -= len(res)
        else:
            file.seek(read_pos)
        return res

    def __iter__(self):  # called by task if self.filelike has no seek/tell
        return self

    def next(self):
        val = self.file.read(self.block_size)
        if not val:
            raise StopIteration
        return val

    __next__ = next  # py3

    def append(self, s):
        raise NotImplementedError


class OverflowableBuffer:
    """
    This buffer implementation has four stages:
    - No data
    - Bytes-based buffer
    - BytesIO-based buffer
    - Temporary file storage
    The first two stages are fastest for simple transfers.
    """

    overflowed = False
    buf = None
    strbuf = b""  # Bytes-based buffer.

    def __init__(self, overflow, spool_quota=None, abort_check=None):
        # overflow is the maximum to be stored in a StringIO buffer.
        self.overflow = overflow
        # shared process-wide budget for temp file usage; may be None
        # (e.g. request body input buffers, which do not share the budget)
        self.spool_quota = spool_quota
        # optional callable returning True once the owning channel is gone,
        # used to break out of a quota wait instead of blocking forever
        self.abort_check = abort_check
        # number of bytes currently held against the spool quota
        self.spooled = 0
        # quota reserved by reserve_spool_for_append() but not yet consumed
        # by the buffer transition or append that requested it
        self._pending_spool = 0

    def _acquire_spool(self, num_bytes):
        if self.spool_quota is None or num_bytes <= 0:
            return num_bytes
        if self.abort_check is None:
            self.spool_quota.acquire(num_bytes)
            return num_bytes
        return self.spool_quota.acquire_unless(num_bytes, self.abort_check)

    def _release_spool(self, num_bytes=None):
        if num_bytes is None:
            num_bytes = self.spooled
        num_bytes = min(num_bytes, self.spooled)
        if num_bytes and self.spool_quota is not None:
            self.spool_quota.release(num_bytes)
            self.spooled -= num_bytes

    def transfer_pending_spool(self, target):
        """Move an unconsumed up-front reservation to another buffer.

        Used when the channel rotates to a new output buffer after the
        reservation was made against the previous one, so the quota is not
        stranded on a buffer that never receives the data.
        """
        if self._pending_spool:
            target._pending_spool += self._pending_spool
            self._pending_spool = 0

    def __len__(self):
        buf = self.buf
        if buf is not None:
            # use buf.__len__ rather than len(buf) FBO of not getting
            # OverflowError on Python 2
            return buf.__len__()
        else:
            return self.strbuf.__len__()

    def __bool__(self):
        # use self.__len__ rather than len(self) FBO of not getting
        # OverflowError on Python 2
        return self.__len__() > 0

    def _create_buffer(self):
        strbuf = self.strbuf
        if len(strbuf) >= self.overflow:
            self._set_large_buffer()
        else:
            self._set_small_buffer()
        buf = self.buf
        if strbuf:
            buf.append(self.strbuf)
            self.strbuf = b""
        return buf

    def _set_small_buffer(self):
        oldbuf = self.buf
        self.buf = BytesIOBasedBuffer(oldbuf)

        # Attempt to close the old buffer
        if hasattr(oldbuf, "close"):
            oldbuf.close()

        self.overflowed = False
        self._release_spool()

    def _set_large_buffer(self):
        oldbuf = self.buf
        size = oldbuf.__len__() if oldbuf is not None else len(self.strbuf)
        if self._pending_spool >= size:
            # the bytes were reserved up-front, outside the outbuf lock
            self._pending_spool -= size
        else:
            acquired = self._acquire_spool(size - self._pending_spool)
            if acquired != size - self._pending_spool:
                raise SpoolAborted
            self._pending_spool = 0
        self.buf = TempfileBasedBuffer(oldbuf)

        # Attempt to close the old buffer
        if hasattr(oldbuf, "close"):
            oldbuf.close()

        self.overflowed = True
        self.spooled += size

    def reserve_spool_for_append(self, num_bytes):
        """Reserve any disk quota that appending ``num_bytes`` will need.

        Called *outside* the channel's outbuf lock so a blocked quota wait
        can never hold up the mainloop (which needs that lock to notice the
        client disconnecting). The reservation is consumed by the matching
        :meth:`append` call.
        """
        if self.spool_quota is None or num_bytes <= 0:
            return
        if self.overflowed:
            # every byte appended to an existing temp file hits disk
            need = num_bytes
        else:
            # only the slice that pushes the in-memory buffer past the
            # overflow threshold will be spilled
            current = (
                self.buf.__len__() if self.buf is not None else len(self.strbuf)
            )
            headroom = self.overflow - current
            need = max(0, num_bytes - max(0, headroom))
        if need:
            acquired = self._acquire_spool(need)
            if acquired != need:
                raise SpoolAborted
            self._pending_spool += acquired

    def append(self, s):
        buf = self.buf
        if buf is None:
            strbuf = self.strbuf
            if len(strbuf) + len(s) < STRBUF_LIMIT:
                self.strbuf = strbuf + s
                return
            buf = self._create_buffer()
        if self.overflowed and self.spool_quota is not None:
            if self._pending_spool >= len(s):
                # quota was reserved up-front by reserve_spool_for_append()
                self._pending_spool -= len(s)
                self.spooled += len(s)
            else:
                acquired = self._acquire_spool(len(s))
                if acquired != len(s):
                    raise SpoolAborted
                self.spooled += acquired
        buf.append(s)
        # use buf.__len__ rather than len(buf) FBO of not getting
        # OverflowError on Python 2
        sz = buf.__len__()
        if not self.overflowed:
            if sz >= self.overflow:
                self._set_large_buffer()

    def get(self, numbytes=-1, skip=False):
        buf = self.buf
        if buf is None:
            strbuf = self.strbuf
            if not skip:
                return strbuf
            buf = self._create_buffer()
        return buf.get(numbytes, skip)

    def skip(self, numbytes, allow_prune=False):
        buf = self.buf
        if buf is None:
            if allow_prune and numbytes == len(self.strbuf):
                # We could slice instead of converting to
                # a buffer, but that would eat up memory in
                # large transfers.
                self.strbuf = b""
                return
            buf = self._create_buffer()
        buf.skip(numbytes, allow_prune)

    def prune(self):
        """
        A potentially expensive operation that removes all data
        already retrieved from the buffer.
        """
        buf = self.buf
        if buf is None:
            self.strbuf = b""
            return
        if self.overflowed and hasattr(buf, "getfile"):
            file = buf.getfile()
            # snapshot the physical on-disk size, then let the inner prune
            # rewrite the file using its own consumption cursor
            saved_pos = file.tell()
            file.seek(0, 2)
            before = file.tell()
            file.seek(saved_pos)
            buf.prune()
            file.seek(0, 2)
            after = file.tell()
            # leave the read cursor at the start of the remaining data
            file.seek(0)
            # release exactly the bytes physically removed from disk; this is
            # non-blocking because it only ever returns quota
            pruned = before - after
            if pruned > 0:
                self._release_spool(pruned)
        else:
            buf.prune()
        if self.overflowed:
            # use buf.__len__ rather than len(buf) FBO of not getting
            # OverflowError on Python 2
            sz = buf.__len__()
            if sz < self.overflow:
                # Revert to a faster buffer.
                self._set_small_buffer()

    def getfile(self):
        buf = self.buf
        if buf is None:
            buf = self._create_buffer()
        return buf.getfile()

    def close(self):
        buf = self.buf
        if buf is not None:
            # Reconcile any drift between the logical spooled counter and
            # the bytes physically on disk, using only the non-blocking
            # release() path. On close everything this buffer holds is freed
            # regardless, so the reservation must return in full.
            if self.overflowed and hasattr(buf, "getfile"):
                try:
                    file = buf.getfile()
                    file.seek(0, 2)
                    on_disk = file.tell()
                    if on_disk > self.spooled:
                        self.spooled = on_disk
                except (OSError, ValueError):
                    pass
            buf.close()
        # Drop everything this buffer ever reserved against the shared
        # budget. This never blocks: prune() already released bytes reclaimed
        # while streaming, so spooled only covers what is still held, and
        # _pending_spool covers reservations whose append never happened
        # (e.g. an abort).
        self._release_spool()
        if self._pending_spool:
            self._release_spool(self._pending_spool)
            self._pending_spool = 0
