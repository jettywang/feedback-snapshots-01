from abc import ABC
from threading import Lock
from typing import Any, Callable, Dict, Generic, Optional, Tuple, TypeVar

from .records import Schema

T = TypeVar("T")


class DecoderFactory(ABC):
    """Provides functionality to an :py:class:`~mcap.reader.McapReader` to decode message contents.
    McapReader classes can be instantiated with a set of DecoderFactories,
    which are used within :py:meth:`~mcap.reader.McapReader.iter_decoded_messages`.
    """

    def decoder_for(
        self, message_encoding: str, schema: Optional[Schema]
    ) -> Optional[Callable[[bytes], Any]]:
        """If the message encoding and schema arguments can be decoded by this decoder factory,
        returns a callable to decode message bytes."""
        return None


class SchemaDecoderCache(Generic[T]):
    """Cache fully resolved schema artifacts for a :class:`DecoderFactory`.

    MCAP schema IDs are local to a single file: two archives handled by one
    factory can both assign ID ``1`` to different definitions. A cache slot is
    therefore addressed by the local schema ID but reused only when the stored
    schema identity (name and definition bytes) matches the schema being
    resolved. The identity comes from the actual definition, never from the
    local number alone.

    An artifact is published only after ``build`` returns successfully. If the
    schema is incomplete or its dynamic compilation fails, no entry is written
    and no partially built decoder or type is retained, so a failed schema
    cannot poison a later archive that happens to use the same local ID.

    Each ID keeps at most one entry; a changed definition replaces it. Resolution
    for the same ID is serialized so concurrent importers never publish two
    competing artifacts for one schema, while the identity check stays lock-free
    on the cache-hit path.
    """

    def __init__(self) -> None:
        self._entries: Dict[int, Tuple[str, bytes, T]] = {}
        self._slot_locks: Dict[int, Lock] = {}
        self._locks_guard = Lock()

    def get(self, schema: Schema) -> Optional[T]:
        """Return the cached artifact for ``schema`` if its definition matches."""
        cached = self._entries.get(schema.id)
        if cached is not None and cached[0] == schema.name and cached[1] == schema.data:
            return cached[2]
        return None

    def resolve(self, schema: Schema, build: Callable[[], T]) -> T:
        """Return the cached artifact for ``schema``, building and caching it on a miss.

        ``build`` is called only when no entry matches the schema identity. Any
        exception from ``build`` propagates without caching anything.
        """
        cached = self.get(schema)
        if cached is not None:
            return cached

        with self._slot_lock(schema.id):
            cached = self.get(schema)
            if cached is not None:
                return cached
            resolved = build()
            self._entries[schema.id] = (schema.name, schema.data, resolved)
            return resolved

    def __len__(self) -> int:
        return len(self._entries)

    def _slot_lock(self, schema_id: int) -> Lock:
        with self._locks_guard:
            lock = self._slot_locks.get(schema_id)
            if lock is None:
                lock = Lock()
                self._slot_locks[schema_id] = lock
            return lock
