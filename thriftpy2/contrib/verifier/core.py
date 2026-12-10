"""Offline verifier for recorded Apache Thrift Compact messages.

The verifier decodes Compact recordings without any socket or server.  Each
request owns an independent :class:`~thriftpy2.contrib.verifier.transport.
RecordTransport` built from its own bytes, so requests can overlap freely
without sharing read state.

A request always ends in exactly one terminal state:

* :attr:`VerifyStatus.COMPLETE`  - one full message was decoded and no bytes
  were left over;
* :attr:`VerifyStatus.TRUNCATED` - the recording ended in the middle of a
  message (including an empty recording), or the bytes are not a valid
  Compact message;
* :attr:`VerifyStatus.CANCELLED` - the caller cancelled the request before a
  full message had been decoded.

Cancelled and truncated requests never produce a payload: an empty recording
is reported as truncated rather than as a successful empty message.
"""

from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import Enum
from threading import Event
from typing import TYPE_CHECKING, Any

from ...protocol.compact import TCompactProtocol
from ...protocol.exc import TProtocolException
from ...thrift import TException, TPayload
from ...transport.base import TTransportException
from ...transport.memory import TMemoryBuffer
from .transport import ReadCancelled, RecordTransport

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


class VerifyStatus(Enum):
    """Terminal state of a single verification request."""

    COMPLETE = "complete"
    TRUNCATED = "truncated"
    CANCELLED = "cancelled"


@dataclass(eq=False)
class VerifyResult:
    """Outcome of verifying one Compact recording."""

    status: VerifyStatus
    name: str | None = None
    seqid: int | None = None
    message_type: int | None = None
    payload: TPayload | None = None
    digest: str | None = None
    bytes_consumed: int = 0
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status is VerifyStatus.COMPLETE


def build_compact_record(payload: TPayload, name: str, message_type: int,
                         seqid: int) -> bytes:
    """Serialize one Compact message for use as an offline recording."""
    transport = TMemoryBuffer()
    protocol = TCompactProtocol(transport)
    protocol.write_message_begin(name, message_type, seqid)
    protocol.write_struct(payload)
    protocol.write_message_end()
    return transport.getvalue()


class OfflineCompactVerifier:
    """Verify Compact recordings concurrently, with request isolation."""

    def __init__(self, max_workers: int = 32) -> None:
        self._max_workers = max_workers
        self._executor: ThreadPoolExecutor | None = None

    # -- single request -------------------------------------------------

    def verify(self, record: bytes, payload_factory: Callable[[], TPayload],
               cancel_event: Event | None = None,
               on_read: Callable[[int], None] | None = None
               ) -> VerifyResult:
        """Verify one recording on the calling thread.

        ``cancel_event``, when set before the message is fully decoded,
        forces a :attr:`VerifyStatus.CANCELLED` result.  ``on_read`` is
        invoked with the running byte offset after every transport read,
        which lets callers cancel a request partway through its message.
        """
        return self._verify(record, payload_factory,
                            None if cancel_event is None
                            else cancel_event.is_set,
                            on_read)

    def _verify(self, record: bytes,
                payload_factory: Callable[[], TPayload],
                is_cancelled: Callable[[], bool] | None,
                on_read: Callable[[int], None] | None = None
                ) -> VerifyResult:
        transport = RecordTransport(record, is_cancelled, on_read)
        try:
            return self._decode(transport, record, payload_factory)
        finally:
            transport.close()

    def _decode(self, transport: RecordTransport, record: bytes,
                payload_factory: Callable[[], TPayload]) -> VerifyResult:
        protocol = TCompactProtocol(transport)
        try:
            name, message_type, seqid = protocol.read_message_begin()
            payload = payload_factory()
            protocol.read_struct(payload)
            protocol.read_message_end()
        except ReadCancelled:
            return VerifyResult(VerifyStatus.CANCELLED,
                                bytes_consumed=transport.consumed,
                                error="read cancelled before message end")
        except (TTransportException, TProtocolException, TException,
                EOFError, ValueError) as exc:
            # An end-of-file mid-message means the recording is truncated.
            # Any other decode failure means the bytes are not a valid
            # Compact message, which is likewise not a success.
            return VerifyResult(VerifyStatus.TRUNCATED,
                                bytes_consumed=transport.consumed,
                                error=str(exc) or exc.__class__.__name__)

        if transport.remaining:
            return VerifyResult(
                VerifyStatus.TRUNCATED,
                name=name, seqid=seqid, message_type=message_type,
                bytes_consumed=transport.consumed,
                error=(f"{transport.remaining} trailing byte(s) after "
                       "message end"))

        return VerifyResult(
            VerifyStatus.COMPLETE,
            name=name, seqid=seqid, message_type=message_type,
            payload=payload,
            digest=hashlib.sha256(record).hexdigest(),
            bytes_consumed=transport.consumed)

    # -- batched, overlapping requests ----------------------------------

    def verify_many(
        self,
        records: Sequence[bytes],
        payload_factory: Callable[[], TPayload],
        cancel_events: Sequence[Event | None] | None = None,
        on_reads: Sequence[Callable[[int], None] | None] | None = None,
    ) -> list[VerifyResult]:
        """Verify recordings with up to ``max_workers`` overlapping reads.

        Results are returned in the same order as ``records``.  Each request
        gets its own transport, so no request can observe another's bytes.
        """
        if cancel_events is not None and \
                len(cancel_events) != len(records):
            raise ValueError("cancel_events must match records in length")
        if on_reads is not None and len(on_reads) != len(records):
            raise ValueError("on_reads must match records in length")

        executor = self._get_executor()
        futures = [
            executor.submit(
                self._verify, record, payload_factory,
                None if cancel_events is None
                else (None if cancel_events[index] is None
                      else cancel_events[index].is_set),
                None if on_reads is None else on_reads[index])
            for index, record in enumerate(records)
        ]
        # The pool is created lazily but kept alive for later requests; only
        # close()/context-exit tears it down, so workers (and their stacks)
        # are not repeatedly allocated on every batch.
        return [future.result() for future in futures]

    def _new_executor(self) -> ThreadPoolExecutor:
        executor = ThreadPoolExecutor(max_workers=self._max_workers)
        # Start every worker up front so pool growth is never charged to a
        # verification request's steady-state memory budget.
        barrier = Event()
        for _ in range(self._max_workers):
            executor.submit(barrier.wait)
        barrier.set()
        return executor

    def _get_executor(self) -> ThreadPoolExecutor:
        if self._executor is None:
            self._executor = self._new_executor()
        return self._executor

    def _close_executor(self) -> None:
        if self._executor is not None:
            self._executor.shutdown(wait=True)
            self._executor = None

    def __enter__(self) -> OfflineCompactVerifier:
        self._executor = self._new_executor()
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self._close_executor()

    def close(self) -> None:
        """Release the shared worker pool.  Pending reads finish first."""
        self._close_executor()
