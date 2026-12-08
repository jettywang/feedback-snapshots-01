"""Budgeted archive receiver: aligns the two memory/value boundaries.

The receiver drives :class:`msgpack.Unpacker` in feed/pump mode so segment
arrival is explicit:

* transient ``OutOfData`` while a legal large value is incomplete simply means
  "feed the next segment and keep waiting";
* a declared length above ``ArchiveLimits.max_value_bytes`` raises
  :class:`RecordValueTooLarge` at header time (both backends enforce this after
  the early-check alignment patch; the pure-Python backend always did);
* accumulation that would exceed ``ArchiveLimits.max_input_bytes`` surfaces as
  :class:`InputBufferBudgetExceeded` (msgpack ``BufferFull``);
* definitive EOF with a partially received declared value raises
  :class:`ArchiveTruncated` instead of ending iteration silently.

Records that completed before the failing one were already delivered to the
caller; the error carries ``records_delivered`` so the prefix is never lost.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from msgpack import OutOfData

from .policy import (
    ArchiveBudgetError,
    ArchiveLimits,
    ArchiveTruncated,
    RecordValueTooLarge,
    classify_unpack_error,
    pending_input_bytes,
    select_backend,
)
from .source import iter_chunk_batches


@dataclass
class FeedRunResult:
    backend: str
    delivered: list[dict] = field(default_factory=list)
    delivered_count: int = 0
    bytes_fed: int = 0
    feed_calls: int = 0
    batches: int = 0
    input_live_peak_bytes: int = 0
    input_capacity_peak_bytes: int = 0
    pending_at_end_bytes: int = 0
    error: ArchiveBudgetError | None = None
    slow_batches_slept_seconds: float = 0.0

    @property
    def error_kind(self) -> str | None:
        return self.error.kind if self.error is not None else None


class BudgetedArchiveReader:
    """Thin policy-aware wrapper around a msgpack streaming unpacker."""

    def __init__(self, limits: ArchiveLimits | None = None, backend: str = "auto") -> None:
        self.limits = limits or ArchiveLimits.default()
        module, self.backend = select_backend(backend)
        self._unpacker = module.Unpacker(
            max_buffer_size=self.limits.max_input_bytes,
            max_bin_len=self.limits.max_value_bytes,
            max_str_len=self.limits.max_value_bytes,
            max_ext_len=self.limits.max_value_bytes,
            max_array_len=self.limits.max_container_items,
            max_map_len=self.limits.max_container_items,
            read_size=self.limits.read_size,
        )
        self.records_delivered = 0
        self.bytes_fed = 0
        self.feed_calls = 0
        self.input_live_peak = 0
        self.input_capacity_peak = 0
        self.error: ArchiveBudgetError | None = None

    def _sample_pending(self) -> int:
        pending = pending_input_bytes(self._unpacker, self.backend)
        if pending > self.input_live_peak:
            self.input_live_peak = pending
        capacity = getattr(self._unpacker, "buf_size", None)
        if capacity is None:  # pure-Python bytearray: logical length is the held size
            capacity = len(getattr(self._unpacker, "_buffer", b""))
        if capacity > self.input_capacity_peak:
            self.input_capacity_peak = capacity
        return pending

    def feed(self, chunk: bytes) -> None:
        self.bytes_fed += len(chunk)
        self.feed_calls += 1
        try:
            self._unpacker.feed(chunk)
        except Exception as exc:  # noqa: BLE001 - translated to the budget hierarchy
            mapped = classify_unpack_error(exc, records_delivered=self.records_delivered)
            if mapped is not None:
                self.error = mapped
                raise mapped from exc
            raise
        self._sample_pending()

    def drain(self):
        """Yield every complete record currently decodable from the buffer."""
        while True:
            try:
                record = self._unpacker.unpack()
            except OutOfData:
                self._sample_pending()
                return
            except Exception as exc:  # noqa: BLE001 - translated to the budget hierarchy
                mapped = classify_unpack_error(exc, records_delivered=self.records_delivered)
                if mapped is not None:
                    self.error = mapped
                    raise mapped from exc
                raise
            self.records_delivered += 1
            self._sample_pending()
            yield record

    def finish(self) -> list[dict]:
        """Call after the final segment: deliver a trailing record or fail."""
        if self.error is not None:
            raise self.error
        try:
            record = self._unpacker.unpack()
        except OutOfData:
            pending = self._sample_pending()
            if pending > 0:
                error = ArchiveTruncated(
                    pending_bytes=pending,
                    records_delivered=self.records_delivered,
                )
                self.error = error
                raise error
            return []
        except Exception as exc:  # noqa: BLE001 - translated to the budget hierarchy
            mapped = classify_unpack_error(exc, records_delivered=self.records_delivered)
            if mapped is not None:
                self.error = mapped
                raise mapped from exc
            raise
        self.records_delivered += 1
        self._sample_pending()
        return [record]

    def pending_bytes(self) -> int:
        return pending_input_bytes(self._unpacker, self.backend)


def run_feed_schedule(
    path: str | Path,
    *,
    backend: str = "auto",
    limits: ArchiveLimits | None = None,
    chunk_size: int | None = None,
    batch_chunks: int | None = 32,
    on_batch: Callable[[int, int, BudgetedArchiveReader], None] | None = None,
    slow_batch_seconds: float = 0.0,
) -> FeedRunResult:
    """Pump *path* through the budgeted receiver in segmented batches."""
    limits = limits or ArchiveLimits.default()
    if chunk_size is not None and chunk_size != limits.chunk_size:
        # chunk_size is the *source segment* size; read_size stays the
        # unpacker's internal initial-buffer tuning (a tiny initial capacity
        # makes geometric growth overshoot and adds realloc-transient peaks).
        limits = ArchiveLimits(
            max_value_bytes=limits.max_value_bytes,
            max_input_bytes=limits.max_input_bytes,
            max_container_items=limits.max_container_items,
            chunk_size=chunk_size,
            read_size=limits.read_size,
        )
    reader = BudgetedArchiveReader(limits=limits, backend=backend)
    result = FeedRunResult(backend=reader.backend)
    slept = 0.0
    try:
        for batch_index, chunks in iter_chunk_batches(path, limits.chunk_size, batch_chunks):
            result.batches += 1
            for chunk in chunks:
                reader.feed(chunk)
                for record in reader.drain():
                    result.delivered.append(record)
            if on_batch is not None:
                on_batch(batch_index, len(chunks), reader)
            if slow_batch_seconds:
                time.sleep(slow_batch_seconds)
                slept += slow_batch_seconds
        for record in reader.finish():
            result.delivered.append(record)
    except ArchiveBudgetError as exc:
        result.error = exc
    result.delivered_count = reader.records_delivered
    result.bytes_fed = reader.bytes_fed
    result.feed_calls = reader.feed_calls
    result.input_live_peak_bytes = reader.input_live_peak
    result.input_capacity_peak_bytes = reader.input_capacity_peak
    result.pending_at_end_bytes = reader.pending_bytes()
    result.slow_batches_slept_seconds = round(slept, 6)
    return result
