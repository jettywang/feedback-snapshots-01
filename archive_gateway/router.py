"""Routing table with runtime tightening and generation snapshots.

A :class:`ArchiveRouter` fronts two backends.  Tightening the route only
changes which backend *new* reads use: every read captures an immutable
:class:`RouteSnapshot` at dispatch time and keeps using that backend (and its
generation) for its whole lifetime, so a switch can never truncate or
re-route an in-flight healthy download.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

from archive_gateway.backend import ArchiveBackend, BackendDisabled

MODE_BOTH = "both"
MODE_A = "a"
MODE_B = "b"
MODES = (MODE_BOTH, MODE_A, MODE_B)


class UnknownMode(ValueError):
    """Raised when an admin request names an unknown routing mode."""


class NoHealthyBackend(RuntimeError):
    """Raised when the current mode has no backend to serve a read."""


@dataclass(frozen=True)
class RouteSnapshot:
    """Immutable routing decision captured for one read."""

    backend: ArchiveBackend
    mode: str
    generation: int


class ArchiveRouter:
    """Thread-safe mode holder and backend selector."""

    def __init__(self, backend_a: ArchiveBackend, backend_b: ArchiveBackend) -> None:
        self._backends = {"a": backend_a, "b": backend_b}
        self._lock = threading.Lock()
        self._mode = MODE_BOTH
        self._generation = 0
        self._rr = 0

    @property
    def backends(self) -> dict[str, ArchiveBackend]:
        return dict(self._backends)

    def current_mode(self) -> str:
        return self._mode

    def generation(self) -> int:
        return self._generation

    def set_mode(self, mode: str) -> int:
        """Switch routing mode and bump the generation.

        Already dispatched reads keep their own snapshot; only subsequent
        reads observe the new mode.
        """
        if mode not in MODES:
            raise UnknownMode(f"unknown mode {mode!r}; expected one of {MODES}")
        with self._lock:
            if mode != self._mode:
                self._mode = mode
                self._generation += 1
            return self._generation

    def _candidates(self, mode: str) -> list[ArchiveBackend]:
        if mode == MODE_A:
            return [self._backends["a"]]
        if mode == MODE_B:
            return [self._backends["b"]]
        return [self._backends["a"], self._backends["b"]]

    def snapshot(self) -> RouteSnapshot:
        """Capture an immutable backend decision for a new read."""
        with self._lock:
            mode = self._mode
            generation = self._generation
            candidates = self._candidates(mode)
            if mode == MODE_BOTH:
                # Round-robin keeps the two healthy routes evenly loaded.
                chosen = candidates[self._rr % len(candidates)]
                self._rr += 1
            else:
                chosen = candidates[0]
        return RouteSnapshot(backend=chosen, mode=mode, generation=generation)

    async def open_read(
        self,
        member: str,
        *,
        kind: str,
        cancel_scope,
    ) -> tuple[RouteSnapshot, object]:
        """Select a backend for ``member`` and open the read there.

        In ``both`` mode a backend injected with a hard failure is skipped
        once so a healthy route still serves the request.
        """
        first = self.snapshot()
        candidates = [first.backend]
        if first.mode == MODE_BOTH:
            other = self._backends["b"] if first.backend.name == "a" else self._backends["a"]
            candidates.append(other)

        last_error: Exception | None = None
        snapshot = first
        for backend in candidates:
            if backend is not first.backend:
                snapshot = RouteSnapshot(
                    backend=backend, mode=first.mode, generation=first.generation
                )
            try:
                stream = await backend.open_member(
                    member,
                    kind=kind,
                    generation=snapshot.generation,
                    cancel_scope=cancel_scope,
                )
                return snapshot, stream
            except BackendDisabled as exc:
                last_error = exc
                continue
        raise NoHealthyBackend(str(last_error)) from last_error
