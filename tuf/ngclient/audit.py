# Copyright 2025, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Download and verification audit support.

Maintenance tooling often has to answer a concrete question after a TUF
update run: "which materials were actually downloaded and verified?".
The standard :class:`~tuf.ngclient.fetcher.FetcherInterface` only exposes a
stream of bytes, so this module adds a small, opt-in audit layer on top of it.

The design keeps three concerns separate:

* :class:`AuditFetcher` wraps *any* user supplied
  :class:`~tuf.ngclient.fetcher.FetcherInterface`. Callers keep their own
  network stack; the wrapper only records what happens.
* :class:`FetchTracker` stores one :class:`FetchRecord` per material and keeps
  the raw (possibly sensitive) location private. Several materials can be in
  flight at the same time and each one carries its own capacity budget.
* :meth:`FetchTracker.report` produces public :class:`AuditEntry` objects that
  only reveal locations whose host is explicitly allow-listed.

A record always retains the number of bytes that were observed and whether the
material was written, even when an exception aborts the run. That lets an
audit distinguish a fully received but unverified payload from one that was
verified but never persisted.

The module also ships :class:`InMemoryFetcher`, a dependency-free fetcher that
serves bytes from a dictionary. It is handy for offline tests and for the
two small sample materials exposed by :meth:`InMemoryFetcher.with_samples`.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import IntEnum
from typing import IO, Protocol
from urllib.parse import urlsplit

from tuf.api import exceptions
from tuf.ngclient.fetcher import FetcherInterface

__all__ = [
    "AuditEntry",
    "AuditFetcher",
    "FetchError",
    "FetchRecord",
    "FetchStage",
    "FetchTracker",
    "InMemoryFetcher",
]


class FetchStage(IntEnum):
    """Lifecycle stage reached by a material.

    Stages are ordered so that a later stage always compares greater than an
    earlier one. ``DOWNLOADING`` is the initial stage: a record exists but no
    byte has necessarily arrived yet.
    """

    DOWNLOADING = 1
    RECEIVED = 2
    VERIFIED = 3
    PERSISTED = 4


@dataclass(frozen=True)
class FetchError:
    """Public, type-only description of a failure.

    The original exception message may contain sensitive location data, so the
    report keeps the exception type name and a generic message instead of the
    raw ``str(exc)``.
    """

    type: str
    message: str


@dataclass
class FetchRecord:
    """Internal, mutable state for a single material.

    Args:
        key: Stable, caller chosen identifier of the material.
        url: Raw location the bytes are fetched from. Kept private.
        max_length: Capacity budget in bytes for this material.
        bytes_received: Number of bytes observed so far.
        stage: Furthest lifecycle stage reached.
        written: Whether the bytes were written to their final destination.
        error: Failure description, or ``None`` when no error was recorded.
    """

    key: str
    url: str
    max_length: int
    bytes_received: int = 0
    stage: FetchStage = FetchStage.DOWNLOADING
    written: bool = False
    error: FetchError | None = None

    @property
    def is_complete(self) -> bool:
        """``True`` when the whole payload was received without error."""
        return self.error is None and self.stage >= FetchStage.RECEIVED

    @property
    def is_verified(self) -> bool:
        """``True`` when verification succeeded."""
        return self.error is None and self.stage >= FetchStage.VERIFIED

    @property
    def over_budget(self) -> bool:
        """``True`` when observed bytes exceed the capacity budget."""
        return self.bytes_received > self.max_length


@dataclass(frozen=True)
class AuditEntry:
    """Public, location-filtered view of a :class:`FetchRecord`.

    Args:
        key: Stable identifier of the material.
        location: Sanitized location. Only allow-listed hosts keep host and
            scheme; otherwise just the URL path is exposed.
        max_length: Capacity budget in bytes.
        bytes_received: Number of bytes observed.
        complete: Whether the full payload was received.
        verified: Whether verification succeeded.
        written: Whether bytes were written to their final destination.
        error: Failure description when applicable.
    """

    key: str
    location: str
    max_length: int
    bytes_received: int
    complete: bool
    verified: bool
    written: bool
    error: FetchError | None


class FetchTracker:
    """Collects and reports download/verification events per material.

    A tracker is intentionally lightweight: it holds an insertion ordered
    mapping of records. A single tracker can follow many materials in one
    request, each with its own budget, but it does not add locking: share one
    tracker across threads only with external synchronization.
    """

    def __init__(
        self, *, allowed_hosts: frozenset[str] | set[str] = frozenset()
    ) -> None:
        self._records: dict[str, FetchRecord] = {}
        # Store as frozenset so the allow-list cannot mutate under us.
        self._allowed_hosts = frozenset(allowed_hosts)

    def begin(self, key: str, url: str, max_length: int) -> FetchRecord:
        """Register a material and return its fresh record.

        Re-using a key replaces any previous record, so a retry starts from a
        clean state.
        """
        if max_length < 0:
            raise ValueError("max_length must be non-negative")
        record = FetchRecord(key=key, url=url, max_length=max_length)
        self._records[key] = record
        return record

    def _require(self, key: str) -> FetchRecord:
        try:
            return self._records[key]
        except KeyError:
            raise KeyError(f"No tracked material with key {key!r}") from None

    def add_bytes(self, key: str, count: int) -> FetchRecord:
        """Account for ``count`` newly observed bytes."""
        record = self._require(key)
        record.bytes_received += count
        return record

    def mark_received(self, key: str) -> FetchRecord:
        """Mark the material as fully received."""
        record = self._require(key)
        record.stage = max(record.stage, FetchStage.RECEIVED)
        return record

    def mark_verified(self, key: str) -> FetchRecord:
        """Mark the material as verified."""
        record = self._require(key)
        record.stage = max(record.stage, FetchStage.VERIFIED)
        return record

    def mark_written(self, key: str) -> FetchRecord:
        """Mark the material as written to its final destination."""
        record = self._require(key)
        record.written = True
        record.stage = max(record.stage, FetchStage.PERSISTED)
        return record

    def fail(self, key: str, error: Exception) -> FetchRecord:
        """Record a failure without dropping the observed byte count."""
        record = self._require(key)
        record.error = FetchError(
            type=type(error).__name__, message="download or verification failed"
        )
        return record

    def get(self, key: str) -> FetchRecord:
        """Return the internal record for ``key`` (location not filtered)."""
        return self._require(key)

    def records(self) -> tuple[FetchRecord, ...]:
        """Return all internal records in insertion order."""
        return tuple(self._records.values())

    def _public_location(self, url: str) -> str:
        parts = urlsplit(url)
        if parts.hostname and parts.hostname in self._allowed_hosts:
            # Expose scheme + host + path but never query/fragment.
            host = parts.netloc
            path = parts.path or "/"
            return f"{parts.scheme}://{host}{path}"
        # Private by default: reveal only the path portion.
        return parts.path

    def report(self) -> tuple[AuditEntry, ...]:
        """Return location-filtered, report-ready entries."""
        return tuple(
            AuditEntry(
                key=record.key,
                location=self._public_location(record.url),
                max_length=record.max_length,
                bytes_received=record.bytes_received,
                complete=record.is_complete,
                verified=record.is_verified,
                written=record.written,
                error=record.error,
            )
            for record in self._records.values()
        )


class VerifyCallback(Protocol):
    """Verifier callable: receives an open binary file, raises on mismatch."""

    def __call__(self, target_file: IO[bytes]) -> None: ...


class AuditFetcher(FetcherInterface):
    """Fetcher wrapper that records downloads into a :class:`FetchTracker`.

    The wrapper delegates the actual network work to an arbitrary inner
    :class:`~tuf.ngclient.fetcher.FetcherInterface`, so callers keep using
    their preferred fetcher. Every chunk is counted against the material's
    own ``max_length`` budget and every failure is recorded before being
    re-raised.
    """

    def __init__(self, inner: FetcherInterface, tracker: FetchTracker):
        self._inner = inner
        self._tracker = tracker

    @property
    def tracker(self) -> FetchTracker:
        """The tracker receiving all events from this fetcher."""
        return self._tracker

    def _fetch(self, url: str) -> Iterator[bytes]:
        # Delegate to the wrapped fetcher. fetch() normalizes non
        # DownloadErrors into DownloadError, matching FetcherInterface.
        return self._inner.fetch(url)

    @contextmanager
    def download_file(
        self, url: str, max_length: int, *, key: str | None = None
    ) -> Iterator[IO[bytes]]:
        """Download while tracking bytes, budget and failure state.

        Args:
            url: Location of the file.
            max_length: Upper bound of file size in bytes; also the budget.
            key: Optional tracker key. Defaults to the URL path.

        Raises:
            exceptions.DownloadError: An error occurred during download.
            exceptions.DownloadLengthMismatchError: Bytes exceed ``max_length``.
            exceptions.DownloadHTTPError: An HTTP error code was received.
        """
        material_key = key if key is not None else urlsplit(url).path
        record = self._tracker.begin(material_key, url, max_length)

        with tempfile.TemporaryFile() as temp_file:
            try:
                chunks = self.fetch(url)
                for chunk in chunks:
                    self._tracker.add_bytes(material_key, len(chunk))
                    if record.bytes_received > max_length:
                        raise exceptions.DownloadLengthMismatchError(
                            f"Downloaded {record.bytes_received} bytes"
                            f" exceeding the maximum allowed length"
                            f" of {max_length}"
                        )
                    temp_file.write(chunk)
                self._tracker.mark_received(material_key)
                temp_file.seek(0)
                yield temp_file
            except Exception as error:
                # Preserve known byte count and written state on the way out.
                self._tracker.fail(material_key, error)
                raise

    def download_verify(
        self,
        url: str,
        max_length: int,
        verifier: VerifyCallback,
        destination: str | None = None,
        *,
        key: str | None = None,
    ) -> FetchRecord:
        """Download, verify and optionally persist one material.

        This is the convenience entry point for maintenance code that wants a
        fully audited fetch without driving the tracker manually. The
        ``verifier`` callable receives the open, fully received file and must
        raise on a mismatch. When ``destination`` is given, the verified bytes
        are copied there and the record is marked written.

        Args:
            url: Location of the file.
            max_length: Capacity budget in bytes.
            verifier: Callable taking the open binary file and raising on
                verification failure.
            destination: Optional path to persist verified bytes to.
            key: Optional tracker key. Defaults to the URL path.

        Raises:
            exceptions.DownloadError: Download failed.
            exceptions.RepositoryError: Verification failed (via ``verifier``).
            OSError: Persistence failed.
        """
        material_key = key if key is not None else urlsplit(url).path
        with self.download_file(url, max_length, key=material_key) as dl_file:
            verifier(dl_file)
            self._tracker.mark_verified(material_key)

            if destination is not None:
                dl_file.seek(0)
                with open(destination, "wb") as out:
                    shutil.copyfileobj(dl_file, out)
                self._tracker.mark_written(material_key)

        return self._tracker.get(material_key)


@dataclass(frozen=True)
class _Sample:
    name: str
    data: bytes


# Two deliberately small, distinct materials used by with_samples().
_SMALL_SAMPLES = (
    _Sample(name="alpha.txt", data=b"alpha sample payload\n"),
    _Sample(name="beta.txt", data=b"beta sample payload\n"),
)


class InMemoryFetcher(FetcherInterface):
    """Fetcher that serves files from an in-memory dictionary.

    No network or file access happens. URLs are matched by their path, making
    the fetcher deterministic and safe for offline tests. Use
    :meth:`with_samples` to get an instance pre-loaded with two small files.
    """

    def __init__(self, files: dict[str, bytes] | None = None):
        self.files: dict[str, bytes] = dict(files) if files else {}

    @classmethod
    def with_samples(cls) -> InMemoryFetcher:
        """Return a fetcher pre-loaded with two small sample materials."""
        return cls({sample.name: sample.data for sample in _SMALL_SAMPLES})

    def add(self, path: str, data: bytes) -> None:
        """Add or replace an in-memory material."""
        self.files[path] = data

    def _fetch(self, url: str) -> Iterator[bytes]:
        path = urlsplit(url).path.lstrip("/")
        if path not in self.files:
            raise exceptions.DownloadHTTPError(
                f"No in-memory material for {path!r}", 404
            )
        yield self.files[path]
