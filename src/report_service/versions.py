from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Generic, TypeVar

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class GeneratorVersion(Generic[T]):
    """
    An immutable, numbered registration of a report generator implementation.

    A version never changes once registered: switching the *effective* version only
    changes which registration new jobs are pinned to, it never mutates an existing
    one.

    :var str label: stable, human readable name of the version (e.g. ``"v1"``)
    :var int revision: monotonically increasing ordinal assigned at registration time
    :var Callable generator: the synchronous generator callable bound to this version
    :var dict settings: immutable snapshot of the shared settings captured when this
        version became effective
    """

    label: str
    revision: int
    generator: Callable[..., object]
    settings: frozenset[tuple[str, object]]

    @property
    def settings_dict(self) -> dict[str, object]:
        return dict(self.settings)


class VersionRegistry:
    """
    Holds every generator version ever activated and the currently effective one.

    The registry is the single source of truth for "which version should a newly
    accepted job run". Old registrations are retained on purpose so that a job pinned
    to an earlier revision keeps resolving to exactly the callable and settings that
    were effective when the job was created.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._revisions: dict[int, GeneratorVersion[object]] = {}
        self._labels: dict[str, GeneratorVersion[object]] = {}
        self._next_revision = 1
        self._effective: GeneratorVersion[object] | None = None

    def register(
        self,
        label: str,
        generator: Callable[..., object],
        *,
        settings: dict[str, object] | None = None,
        activate: bool = True,
    ) -> GeneratorVersion[object]:
        """
        Register a generator version and optionally make it the effective version.

        Re-registering the same label always produces a new revision (the callable or
        its settings may have changed), which is what makes a rollback auditable.
        """
        if not isinstance(label, str) or not label:
            raise ValueError("version label must be a non-empty string")

        snapshot = frozenset((settings if settings is not None else {}).items())
        with self._lock:
            version = GeneratorVersion(
                label=label,
                revision=self._next_revision,
                generator=generator,
                settings=snapshot,
            )
            self._next_revision += 1
            self._revisions[version.revision] = version
            self._labels[label] = version
            if activate or self._effective is None:
                self._effective = version

        return version

    def activate(self, label_or_revision: str | int) -> GeneratorVersion[object]:
        """Switch the effective version without touching existing registrations."""
        with self._lock:
            if isinstance(label_or_revision, int):
                try:
                    version = self._revisions[label_or_revision]
                except KeyError:
                    raise KeyError(
                        f"no generator version with revision {label_or_revision}"
                    ) from None
            else:
                try:
                    version = self._labels[label_or_revision]
                except KeyError:
                    raise KeyError(
                        f"no generator version labelled {label_or_revision!r}"
                    ) from None

            self._effective = version
            return version

    @property
    def effective(self) -> GeneratorVersion[object]:
        """Return the version that newly accepted jobs must be pinned to."""
        with self._lock:
            if self._effective is None:
                raise RuntimeError(
                    "no effective generator version has been registered yet"
                )

            return self._effective

    def resolve(self, revision: int) -> GeneratorVersion[object]:
        """Resolve a pinned job back to the exact version registration it was made on."""
        with self._lock:
            try:
                return self._revisions[revision]
            except KeyError:
                raise KeyError(
                    f"job pinned to unknown generator revision {revision}"
                ) from None

    @property
    def revisions(self) -> tuple[GeneratorVersion[object], ...]:
        with self._lock:
            return tuple(self._revisions.values())
