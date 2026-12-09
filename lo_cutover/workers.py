"""Concurrent upload/download/migration/cancel workload loops.

The loops are plain functions driven by a :class:`threading.Event`, so they
run as independent database clients (each service call opens its own
psycopg connection to a PostgreSQL backend).  They are also usable as
``multiprocessing`` targets because all durable state lives in the two
PostgreSQL clusters.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import random
import threading
import time
from typing import Callable, Optional

from .content import iter_pattern
from .errors import CredentialUnavailable
from .service import AttachmentCutover, AttachmentRecord


@dataclass(frozen=True)
class IssuedCredential:
    credential: str
    sha256: str
    length: int
    cluster: str
    seed: int


class CredentialRegistry:
    """Thread-safe in-memory ledger of credentials issued by the load."""

    def __init__(self) -> None:
        self._items: list[IssuedCredential] = []
        self._lock = threading.Lock()

    def add(self, record: AttachmentRecord, seed: int) -> IssuedCredential:
        item = IssuedCredential(
            credential=record.credential, sha256=record.sha256,
            length=record.length, cluster=record.cluster, seed=seed,
        )
        with self._lock:
            self._items.append(item)
        return item

    def all(self) -> list[IssuedCredential]:
        with self._lock:
            return list(self._items)

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)

    def sample(self, rng: random.Random) -> Optional[IssuedCredential]:
        with self._lock:
            if not self._items:
                return None
            return rng.choice(self._items)


@dataclass
class WorkerStats:
    uploads: int = 0
    upload_failures: int = 0
    downloads_ok: int = 0
    downloads_bad: int = 0
    unavailable: int = 0
    cancels_ok: int = 0
    cancel_failures: int = 0
    migrated_copied: int = 0
    migrated_skipped: int = 0
    migration_failures: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add_error(self, where: str, exc: BaseException) -> None:
        with self._lock:
            self.errors.append(f"{where}: {type(exc).__name__}: {exc}")


def upload_loop(
    service: AttachmentCutover,
    registry: CredentialRegistry,
    stop: threading.Event,
    stats: WorkerStats,
    *,
    sizes: tuple[int, ...] = (4 * 1024, 64 * 1024, 256 * 1024, 1024 * 1024),
    rate_sleep: float = 0.01,
    seed_base: int = 1000,
    max_iterations: int | None = None,
) -> None:
    """Continuously stream deterministic attachments through the current authority."""
    rng = random.Random(seed_base)
    iteration = 0
    while not stop.is_set():
        if max_iterations is not None and iteration >= max_iterations:
            break
        iteration += 1
        size = rng.choice(sizes)
        seed = rng.randrange(1, 1 << 31)
        started = time.perf_counter()
        try:
            record = service.upload(
                iter_pattern(seed, size, service.chunk_size), cluster="auto"
            )
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            registry.add(record, seed)
            with stats._lock:
                stats.uploads += 1
                stats.latencies_ms.append(elapsed_ms)
        except Exception as exc:  # keep the load running; the audit reports it
            with stats._lock:
                stats.upload_failures += 1
            stats.add_error("upload", exc)
        if rate_sleep:
            stop.wait(rate_sleep)


def download_loop(
    service: AttachmentCutover,
    registry: CredentialRegistry,
    stop: threading.Event,
    stats: WorkerStats,
    *,
    rate_sleep: float = 0.005,
    seed_base: int = 2000,
    max_iterations: int | None = None,
) -> None:
    """Continuously re-stream random issued credentials and verify digests."""
    rng = random.Random(seed_base)
    iteration = 0
    while not stop.is_set():
        if max_iterations is not None and iteration >= max_iterations:
            break
        iteration += 1
        item = registry.sample(rng)
        if item is None:
            stop.wait(0.02)
            continue
        try:
            record = service.verify_credential(item.credential)
            if record.sha256 != item.sha256 or record.length != item.length:
                with stats._lock:
                    stats.downloads_bad += 1
                stats.add_error("download-verify", AssertionError(
                    f"{item.credential} ledger digest differs from service record"))
            else:
                with stats._lock:
                    stats.downloads_ok += 1
        except CredentialUnavailable as exc:
            with stats._lock:
                stats.unavailable += 1
            stats.add_error("download-unavailable", exc)
        except Exception as exc:
            with stats._lock:
                stats.downloads_bad += 1
            stats.add_error("download", exc)
        if rate_sleep:
            stop.wait(rate_sleep)


def migration_loop(
    service: AttachmentCutover,
    stop: threading.Event,
    stats: WorkerStats,
    *,
    interval: float = 0.05,
) -> None:
    """Repeatedly copy newly committed OLD attachments to NEW with verification."""
    while not stop.is_set():
        try:
            batch = service.migrate_all()
            with stats._lock:
                stats.migrated_copied += batch.copied
                stats.migrated_skipped += batch.skipped
                stats.migration_failures += batch.failed
            for cred, error in batch.errors[:5]:
                stats.add_error(f"migrate:{cred}", RuntimeError(error))
        except Exception as exc:
            with stats._lock:
                stats.migration_failures += 1
            stats.add_error("migration-loop", exc)
        stop.wait(interval)


def cancel_chaos_loop(
    service: AttachmentCutover,
    stop: threading.Event,
    stats: WorkerStats,
    *,
    interval: float = 0.15,
    seed_base: int = 3000,
) -> None:
    """Repeatedly abort segmented uploads and prove the half is not downloadable."""
    rng = random.Random(seed_base)
    while not stop.is_set():
        size = rng.choice((256 * 1024, 512 * 1024, 1024 * 1024))
        try:
            credential = service.simulate_cancelled_upload(
                size=size, chunks_before_cancel=3, seed=rng.randrange(1 << 30),
                cluster="old",
            )
            try:
                service.resolve(credential)
            except CredentialUnavailable:
                with stats._lock:
                    stats.cancels_ok += 1
            else:
                with stats._lock:
                    stats.cancel_failures += 1
                stats.add_error("cancel", AssertionError(
                    f"cancelled credential {credential} resolved to an object"))
        except Exception as exc:
            with stats._lock:
                stats.cancel_failures += 1
            stats.add_error("cancel-chaos", exc)
        stop.wait(interval)


def run_threads(targets: list[Callable[..., None]], *, join_timeout: float = 10.0) -> list[threading.Thread]:
    threads = [threading.Thread(target=target, daemon=True) for target in targets]
    for thread in threads:
        thread.start()
    return threads


def stop_threads(threads: list[threading.Thread], stop: threading.Event,
                 join_timeout: float = 15.0) -> None:
    stop.set()
    deadline = time.monotonic() + join_timeout
    for thread in threads:
        remaining = max(0.0, deadline - time.monotonic())
        thread.join(timeout=remaining)
