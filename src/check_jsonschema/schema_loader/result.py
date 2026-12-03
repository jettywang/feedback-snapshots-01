from __future__ import annotations

import dataclasses
import typing as t

from ..cachedownloader import Origin


@dataclasses.dataclass(frozen=True)
class LoadedSource:
    """The bytes which were actually used for one schema document."""

    uri: str
    content: bytes
    origin: Origin
    dialect: str | None


@dataclasses.dataclass(frozen=True)
class LoadedSchema:
    """The result of one schema-loading operation.

    ``source`` describes the main schema document. ``references`` maps remote
    reference URIs to the exact bytes and dialect which were used for them.
    ``cache_policy`` records which fallback convention governed this load.
    """

    schema: dict[str, t.Any]
    dialect: str | None
    source: LoadedSource
    references: dict[str, LoadedSource]
    cache_policy: str
    fallback_used: bool
