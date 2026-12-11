"""Archive backends with bounded read quotas and per-read accounting.

Each :class:`ArchiveBackend` owns a tar archive on disk and two
:class:`anyio.CapacityLimiter` instances:

* ``large_limiter`` bounds streamed (full download) reads,
* ``small_limiter`` bounds short, fully-buffered reads so ordinary small
  requests never queue behind a pile of slow large downloads.

A slot is acquired *before* the tar member is opened and is always released
when the read finishes - normally, on error or on client cancellation - so a
cancelled file read never keeps occupying quota.
"""

from __future__ import annotations

import tarfile
import time
from collections import deque
from dataclasses import dataclass, field
from types import TracebackType
from typing import AsyncIterator

import anyio

DEFAULT_CHUNK_SIZE = 64 * 1024


class ArchiveError(Exception):
    """Base class for archive backend errors."""


class MemberNotFound(ArchiveError):
    """Raised when a member does not exist in the archive."""


class QuotaExhausted(ArchiveError):
    """Raised when no read slot can be acquired within the timeout."""


class BackendDisabled(ArchiveError):
    """Raised when a backend is injected with a failure."""


@dataclass
class CallRecord:
    """One recorded filesystem interaction, used for the syscall audit."""

    ts: float
    backend: str
    member: str
    op: str
    path: str


@dataclass
class ActiveRead:
    """A read currently occupying a backend slot."""

    id: int
    backend: str
    member: str
    kind: str
    started_at: float
    cancel_scope: anyio.CancelScope
    generation: int


@dataclass
class _Fault:
    """Runtime fault-injection state for a backend."""

    fail: bool = False
    delay: float = 0.0


@dataclass
class ArchiveBackend:
    """A single tar archive exposed through bounded asynchronous reads."""

    name: str
    path: str
    large_quota: int = 4
    small_quota: int = 16
    acquire_timeout: float = 5.0
    chunk_size: int = DEFAULT_CHUNK_SIZE
    audit_depth: int = 256
    small_threads: int = 32

    large_limiter: anyio.CapacityLimiter = field(init=False)
    small_limiter: anyio.CapacityLimiter = field(init=False)
    small_thread_limiter: anyio.CapacityLimiter = field(init=False)
    _fault: _Fault = field(default_factory=_Fault, init=False)
    _audit: deque[CallRecord] = field(init=False)
    _active: dict[int, ActiveRead] = field(init=False, default_factory=dict)
    _next_read_id: int = field(default=0, init=False)
    _block: anyio.Event | None = field(default=None, init=False)
    counters: dict[str, int] = field(init=False, default_factory=dict)

    def __post_init__(self) -> None:
        self.large_limiter = anyio.CapacityLimiter(self.large_quota)
        self.small_limiter = anyio.CapacityLimiter(self.small_quota)
        # Dedicated worker pool for the small lane so parked large-lane reads
        # can never starve ordinary short requests of a worker thread.
        self.small_thread_limiter = anyio.CapacityLimiter(self.small_threads)
        self._audit = deque(maxlen=self.audit_depth)
        self.counters.update(
            started=0,
            completed=0,
            failed=0,
            cancelled=0,
            timeout=0,
            bytes_out=0,
        )

    # -- fault injection --------------------------------------------------
    def inject_fault(self, *, fail: bool | None = None, delay: float | None = None) -> None:
        if fail is not None:
            self._fault.fail = fail
        if delay is not None:
            self._fault.delay = max(0.0, float(delay))

    def block_reads(self) -> None:
        """Hold every subsequent chunk until :meth:`unblock_reads`."""
        if self._block is None:
            self._block = anyio.Event()

    def unblock_reads(self) -> None:
        block = self._block
        self._block = None
        if block is not None:
            block.set()

    @property
    def fault(self) -> _Fault:
        return self._fault

    # -- introspection ----------------------------------------------------
    def snapshot_audit(self) -> list[CallRecord]:
        return list(self._audit)

    def active_reads(self) -> list[ActiveRead]:
        return list(self._active.values())

    def stats(self) -> dict[str, object]:
        return {
            "name": self.name,
            "path": self.path,
            "fault": {"fail": self._fault.fail, "delay": self._fault.delay},
            "large": {
                "quota": self.large_limiter.total_tokens,
                "borrowed": self.large_limiter.borrowed_tokens,
                "available": self.large_limiter.available_tokens,
            },
            "small": {
                "quota": self.small_limiter.total_tokens,
                "borrowed": self.small_limiter.borrowed_tokens,
                "available": self.small_limiter.available_tokens,
            },
            "active": [
                {
                    "id": read.id,
                    "member": read.member,
                    "kind": read.kind,
                    "generation": read.generation,
                    "age": round(time.monotonic() - read.started_at, 3),
                }
                for read in self._active.values()
            ],
            "counters": dict(self.counters),
        }

    # -- internals --------------------------------------------------------
    def _record(self, member: str, op: str) -> None:
        self._audit.append(
            CallRecord(ts=time.time(), backend=self.name, member=member, op=op, path=self.path)
        )

    def _open_tar(self, member: str) -> tarfile.TarFile:
        self._record(member, "open")
        if self._fault.fail:
            raise BackendDisabled(f"backend {self.name!r} is failing injected faults")
        return tarfile.open(self.path, mode="r:")

    def _extract_member(self, tar: tarfile.TarFile, member: str) -> tarfile.TarInfo:
        self._record(member, "getmember")
        try:
            info = tar.getmember(member)
        except KeyError as exc:
            raise MemberNotFound(str(exc)) from exc
        if not info.isfile():
            raise MemberNotFound(f"{member!r} is not a regular file")
        return info

    def _register(
        self, member: str, kind: str, scope: anyio.CancelScope, generation: int
    ) -> ActiveRead:
        self._next_read_id += 1
        read = ActiveRead(
            id=self._next_read_id,
            backend=self.name,
            member=member,
            kind=kind,
            started_at=time.monotonic(),
            cancel_scope=scope,
            generation=generation,
        )
        self._active[read.id] = read
        self.counters["started"] += 1
        return read

    def _unregister(self, read: ActiveRead) -> None:
        self._active.pop(read.id, None)

    def drain(self, read_id: int | None = None) -> list[int]:
        """Cancel in-flight reads. Returns the cancelled read ids."""
        cancelled: list[int] = []
        for read in list(self._active.values()):
            if read_id is not None and read.id != read_id:
                continue
            read.cancel_scope.cancel()
            cancelled.append(read.id)
        return cancelled

    # -- public read API --------------------------------------------------
    async def open_member(
        self,
        member: str,
        *,
        kind: str,
        generation: int,
        cancel_scope: anyio.CancelScope,
    ) -> "_MemberStream":
        """Acquire a quota slot and open ``member`` for reading."""
        if self._fault.fail:
            raise BackendDisabled(f"backend {self.name!r} is failing injected faults")
        limiter = self.large_limiter if kind == "large" else self.small_limiter
        try:
            with anyio.fail_after(self.acquire_timeout):
                await limiter.acquire()
        except TimeoutError as exc:
            self.counters["timeout"] += 1
            raise QuotaExhausted(
                f"backend {self.name!r} {kind} quota exhausted"
            ) from exc

        stream = _MemberStream(
            backend=self,
            member=member,
            kind=kind,
            generation=generation,
            limiter=limiter,
            cancel_scope=cancel_scope,
            chunk_size=self.chunk_size,
        )
        try:
            await stream._start()
        except BaseException:
            # Opening failed: give the slot back immediately.
            limiter.release()
            raise
        return stream


class _MemberStream:
    """An open tar member bound to one acquired quota slot.

    The slot is released exactly once, in :meth:`aclose`, whether the stream
    was consumed fully, the client disconnected (``CancelledError`` /
    ``GeneratorExit``) or the tar raised midway through.
    """

    def __init__(
        self,
        *,
        backend: ArchiveBackend,
        member: str,
        kind: str,
        generation: int,
        limiter: anyio.CapacityLimiter,
        cancel_scope: anyio.CancelScope,
        chunk_size: int,
    ) -> None:
        self.backend = backend
        self.member = member
        self.kind = kind
        self.generation = generation
        self._limiter = limiter
        self._scope = cancel_scope
        self._chunk_size = chunk_size
        # Small reads get a dedicated worker pool; large reads keep the
        # default pool so parked downloads cannot starve short requests.
        self._thread_limiter = (
            backend.small_thread_limiter if kind == "small" else None
        )
        self._tar: tarfile.TarFile | None = None
        self._extractor = None
        self._read: ActiveRead | None = None
        self._released = False
        self._closed = False
        self.bytes_sent = 0

    async def _start(self) -> None:
        backend = self.backend
        if backend.fault.delay:
            await anyio.sleep(backend.fault.delay)
        try:
            self._tar = await anyio.to_thread.run_sync(
                backend._open_tar, self.member, limiter=self._thread_limiter
            )
            info = await anyio.to_thread.run_sync(
                backend._extract_member,
                self._tar,
                self.member,
                limiter=self._thread_limiter,
            )
        except (BackendDisabled, MemberNotFound):
            backend.counters["failed"] += 1
            raise
        except tarfile.TarError as exc:
            backend.counters["failed"] += 1
            raise ArchiveError(str(exc)) from exc

        self.size = info.size
        self._extractor = self._tar.extractfile(info)
        self._read = backend._register(
            self.member, self.kind, self._scope, self.generation
        )

    async def read_chunk(self) -> bytes:
        if self._closed:
            return b""
        assert self._extractor is not None
        backend = self.backend
        block = backend._block
        # Only the large-download lane parks on the gate; short small-lane
        # reads always flow so ordinary requests never queue behind them.
        if block is not None and self.kind == "large" and self.bytes_sent:
            await block.wait()
        try:
            chunk = await anyio.to_thread.run_sync(
                self._extractor.read, self._chunk_size, limiter=self._thread_limiter
            )
        except anyio.get_cancelled_exc_class():
            await self.aclose(cancelled=True)
            raise
        except BaseException:
            await self.aclose(failed=True)
            raise
        backend._record(self.member, "read")
        if not chunk:
            await self.aclose()
            return b""
        self.bytes_sent += len(chunk)
        backend.counters["bytes_out"] += len(chunk)
        return chunk

    async def read_all(self) -> bytes:
        parts: list[bytes] = []
        while True:
            chunk = await self.read_chunk()
            if not chunk:
                return b"".join(parts)
            parts.append(chunk)

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self

    async def __anext__(self) -> bytes:
        chunk = await self.read_chunk()
        if not chunk:
            raise StopAsyncIteration
        return chunk

    async def aclose(self, *, failed: bool = False, cancelled: bool = False) -> bool:
        """Close the read and release its slot.

        Returns ``True`` when the read had been cancelled before closing.
        Cleanup runs inside a shielded scope so it always completes even if
        the caller's scope is already cancelled.
        """
        if self._closed:
            return self._scope.cancel_called
        self._closed = True
        backend = self.backend
        was_cancelled = cancelled or self._scope.cancel_called
        # Cleanup must finish even when the surrounding scope is already
        # cancelled (client disconnect / admin drain), otherwise the slot
        # would leak and the counters would never settle.
        with anyio.CancelScope(shield=True):
            try:
                if self._extractor is not None:
                    await anyio.to_thread.run_sync(
                        self._extractor.close, limiter=self._thread_limiter
                    )
                if self._tar is not None:
                    backend._record(self.member, "close")
                    await anyio.to_thread.run_sync(
                        self._tar.close, limiter=self._thread_limiter
                    )
            finally:
                if self._read is not None:
                    backend._unregister(self._read)
                    if failed:
                        backend.counters["failed"] += 1
                    elif was_cancelled:
                        backend.counters["cancelled"] += 1
                    else:
                        backend.counters["completed"] += 1
                self._release_slot()
        return bool(was_cancelled)

    def _release_slot(self) -> None:
        if self._released:
            return
        self._released = True
        self._limiter.release()

    async def __aenter__(self) -> "_MemberStream":
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> bool | None:
        cancelled = exc_type is not None and issubclass(
            exc_type, (anyio.get_cancelled_exc_class(), GeneratorExit)
        )
        failed = exc_type is not None and not cancelled
        await self.aclose(failed=failed, cancelled=cancelled)
        return None