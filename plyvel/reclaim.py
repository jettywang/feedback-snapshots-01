"""Generation-aware, prefix-bounded reclamation for Plyvel databases.

A single LevelDB database can host several logical namespaces that share
one ordered byte-string key space.  Within a namespace, keys may belong to
different *generations*.  When an old generation is decommissioned, its
keys must be reclaimed without ever touching:

* keys of newer generations that reuse the same prefix, or
* keys of neighbouring namespaces, including boundary keys that sort
  immediately before or after the authorized range.

The layout implemented here is::

    <namespace prefix><generation tag (4 bytes, big endian unsigned)><local key>

The fixed-width generation tag means every generation occupies a disjoint,
deterministic byte range inside the namespace range, so the old generation
can be identified exactly rather than "everything that looks old".

All scans are streaming and run against a LevelDB snapshot, so concurrent
writers never make the scan observe a torn view.  Deletes are applied in
small write batches; every key is re-checked against the *authorized key
range* right before it is deleted, which makes the operation safe to run
repeatedly and impossible to widen beyond the requested namespace and
generation.
"""

from __future__ import unicode_literals

import argparse
import json
import os
import sys

import plyvel


GENERATION_TAG_BYTES = 4


#
# Key geometry
#


def prefix_successor(prefix):
    """Return the smallest key that sorts strictly after *prefix*.

    This mirrors LevelDB's own "prefix successor" rule: increment the last
    byte that is not ``0xff`` and truncate the remainder.  If *prefix*
    consists entirely of ``0xff`` bytes (or is empty), no finite successor
    exists and ``None`` is returned: the range then extends to the end of
    the key space.
    """
    if not prefix:
        return None

    mutable = bytearray(prefix)
    index = len(mutable) - 1
    while index >= 0:
        if mutable[index] == 0xFF:
            index -= 1
            continue
        mutable[index] += 1
        return bytes(mutable[:index + 1])
    return None


def encode_generation(generation):
    """Encode a generation number as a fixed-width big-endian tag."""
    if not isinstance(generation, int):
        raise TypeError("generation must be an int")
    if not 0 <= generation <= 0xFFFFFFFF:
        raise ValueError("generation must fit in %d unsigned bytes"
                         % GENERATION_TAG_BYTES)
    return generation.to_bytes(GENERATION_TAG_BYTES, "big")


def make_key(namespace_prefix, generation, local_key):
    """Build a physical database key for a namespace/generation pair."""
    if not isinstance(namespace_prefix, (bytes, bytearray)):
        raise TypeError("namespace_prefix must be bytes")
    if not isinstance(local_key, (bytes, bytearray)):
        raise TypeError("local_key must be bytes")
    return bytes(namespace_prefix) + encode_generation(generation) + \
        bytes(local_key)


def split_key(namespace_prefix, key):
    """Split a physical key into its generation and local key.

    Returns ``None`` when *key* does not belong to *namespace_prefix* or is
    too short to carry a generation tag.
    """
    prefix = bytes(namespace_prefix)
    if not key.startswith(prefix):
        return None
    tagged = key[len(prefix):]
    if len(tagged) < GENERATION_TAG_BYTES:
        return None
    generation = int.from_bytes(tagged[:GENERATION_TAG_BYTES], "big")
    return generation, bytes(tagged[GENERATION_TAG_BYTES:])


def generation_range(namespace_prefix, generation):
    """Return the ``(start, stop)`` bounds for one generation.

    ``start`` is inclusive and ``stop`` is exclusive; ``stop`` is ``None``
    when the generation reaches the end of the key space (only possible for
    degenerate all-``0xff`` prefixes combined with the highest generation).
    """
    start = bytes(namespace_prefix) + encode_generation(generation)
    return start, prefix_successor(start)


def namespace_range(namespace_prefix):
    """Return the inclusive-start, exclusive-stop bounds of a namespace."""
    return bytes(namespace_prefix), prefix_successor(bytes(namespace_prefix))


#
# Authorization
#


class AuthorizationError(ValueError):
    """Raised when an operation would touch a key outside its mandate."""


def is_within_range(key, start, stop):
    """Return whether ``start <= key < stop`` under byte ordering."""
    if key < start:
        return False
    if stop is not None and not key < stop:
        return False
    return True


class GenerationNamespace(object):
    """A namespace whose keys carry explicit generation tags."""

    def __init__(self, db, prefix):
        if not isinstance(prefix, (bytes, bytearray)):
            raise TypeError("prefix must be bytes")
        if not prefix:
            raise ValueError("namespace prefix must not be empty")
        self.db = db
        self.prefix = bytes(prefix)
        self.start, self.stop = namespace_range(self.prefix)

    def make_key(self, generation, local_key):
        return make_key(self.prefix, generation, local_key)

    def put(self, generation, local_key, value, sync=False):
        self.db.put(self.make_key(generation, local_key), value, sync=sync)

    def get(self, generation, local_key, default=None):
        return self.db.get(self.make_key(generation, local_key),
                           default=default)

    def delete(self, generation, local_key, sync=False):
        self.db.delete(self.make_key(generation, local_key), sync=sync)

    def split(self, key):
        return split_key(self.prefix, key)

    def generation_range(self, generation):
        return generation_range(self.prefix, generation)

    def authorize(self, key, generation):
        """Raise unless *key* is exactly a key of *generation* here."""
        parsed = self.split(key)
        if parsed is None:
            raise AuthorizationError(
                "key %r is outside namespace %r" % (key, self.prefix))
        key_generation, _ = parsed
        if key_generation != generation:
            raise AuthorizationError(
                "key %r belongs to generation %d, not authorized "
                "generation %d" % (key, key_generation, generation))
        start, stop = self.generation_range(generation)
        if not is_within_range(key, start, stop):
            raise AuthorizationError(
                "key %r is outside the authorized generation range" % (key,))
        return True

    def snapshot_iterator(self, start=None, stop=None, snapshot=None):
        """Return a forward iterator over a stable snapshot view."""
        owns_snapshot = snapshot is None
        if owns_snapshot:
            snapshot = self.db.snapshot()
        try:
            iterator = snapshot.iterator(
                start=start if start is not None else self.start,
                stop=stop,
                include_start=True,
                include_stop=False,
                fill_cache=False,
            )
        except Exception:
            if owns_snapshot:
                snapshot.close()
            raise
        return iterator, snapshot, owns_snapshot

    def scan_generations(self, generations=None):
        """Stream every key in the namespace, grouped by generation.

        Yields ``(generation, local_key, value)`` tuples in key order.  The
        scan is backed by a snapshot that is released when the generator is
        closed, and only one key/value pair is held at a time, so memory use
        stays flat regardless of namespace size.
        """
        iterator, snapshot, owns_snapshot = self.snapshot_iterator(
            start=self.start, stop=self.stop)
        try:
            for key, value in iterator:
                parsed = self.split(key)
                if parsed is None:
                    # A neighbour key can only appear if our stop bound was
                    # None and the prefix itself was all 0xff; stop anyway.
                    break
                generation, local_key = parsed
                if generations is not None and generation not in generations:
                    continue
                yield generation, local_key, value
        finally:
            iterator.close()
            if owns_snapshot:
                snapshot.close()

    def count_generations(self):
        """Return ``{generation: key_count}`` with constant retained state."""
        counts = {}
        for generation, _local_key, _value in self.scan_generations():
            counts[generation] = counts.get(generation, 0) + 1
        return counts


def reclaim_generation(db, namespace_prefix, generation, *,
                       batch_size=256, compact=True, dry_run=False):
    """Delete every key of one authorized generation, and nothing else.

    The scan runs on a snapshot so concurrent writes are isolated from it.
    Each candidate key is independently authorized before deletion, which
    means a re-run after a partial run (or after a process restart) simply
    finds nothing left to delete: the result is idempotent.

    Returns a statistics dict with the number of scanned, deleted and
    rejected keys.  ``rejected`` must always be zero; a non-zero value
    indicates an authorization failure and aborts the operation.
    """
    namespace = GenerationNamespace(db, namespace_prefix)
    range_start, range_stop = namespace.generation_range(generation)

    stats = {"scanned": 0, "deleted": 0, "rejected": 0, "batches": 0,
             "dry_run": bool(dry_run)}

    iterator, snapshot, owns_snapshot = namespace.snapshot_iterator(
        start=range_start, stop=range_stop)
    try:
        pending = []
        for key, _value in iterator:
            stats["scanned"] += 1
            try:
                namespace.authorize(key, generation)
            except AuthorizationError:
                stats["rejected"] += 1
                raise
            if not dry_run:
                pending.append(key)
                if len(pending) >= batch_size:
                    _delete_batch(db, pending)
                    stats["batches"] += 1
                    stats["deleted"] += len(pending)
                    pending = []
        if pending and not dry_run:
            _delete_batch(db, pending)
            stats["batches"] += 1
            stats["deleted"] += len(pending)
    finally:
        iterator.close()
        if owns_snapshot:
            snapshot.close()

    if compact and not dry_run and stats["deleted"]:
        # Compaction is bounded to the exact reclaimed generation range, so
        # neighbour SSTables are never rewritten. A no-op re-run has nothing
        # to reclaim, so skip compaction entirely for idempotent reruns.
        db.compact_range(start=range_start, stop=range_stop)
        stats["compacted"] = True
    else:
        stats["compacted"] = False

    return stats


def _delete_batch(db, keys):
    batch = db.write_batch()
    try:
        for key in keys:
            batch.delete(key)
        batch.write()
    finally:
        # WriteBatch has no close(); dropping the reference frees it.
        del batch


def disk_usage(path):
    """Sum the on-disk size of every LevelDB data file in *path*."""
    total = 0
    for name in os.listdir(path):
        full = os.path.join(path, name)
        if os.path.isfile(full):
            total += os.path.getsize(full)
    return total


def verify_generations(db, namespace_prefix, expected):
    """Assert the per-generation key counts match *expected*.

    *expected* maps generation numbers to key counts.  Returns the observed
    counts so callers can diff repeated runs.
    """
    namespace = GenerationNamespace(db, namespace_prefix)
    observed = namespace.count_generations()
    for generation, count in expected.items():
        if observed.get(generation, 0) != count:
            raise AssertionError(
                "namespace %r generation %d: expected %d live keys, got %d"
                % (bytes(namespace_prefix), generation, count,
                   observed.get(generation, 0)))
    return observed


#
# Command line interface
#


def _open_db(path):
    return plyvel.DB(path, create_if_missing=False)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Generation-aware Plyvel reclamation tool")
    sub = parser.add_subparsers(dest="command", required=True)

    reclaim = sub.add_parser("reclaim", help="reclaim one old generation")
    reclaim.add_argument("db_path")
    reclaim.add_argument("namespace_prefix",
                         help="namespace prefix as hex, e.g. 6e7331")
    reclaim.add_argument("generation", type=lambda x: int(x, 0))
    reclaim.add_argument("--batch-size", type=int, default=256)
    reclaim.add_argument("--dry-run", action="store_true")
    reclaim.add_argument("--no-compact", action="store_true")

    scan = sub.add_parser("scan", help="count keys per generation")
    scan.add_argument("db_path")
    scan.add_argument("namespace_prefix",
                      help="namespace prefix as hex, e.g. 6e7331")

    args = parser.parse_args(argv)
    prefix = bytes.fromhex(args.namespace_prefix)
    db = _open_db(args.db_path)
    try:
        if args.command == "reclaim":
            stats = reclaim_generation(
                db, prefix, args.generation,
                batch_size=args.batch_size, dry_run=args.dry_run,
                compact=not args.no_compact)
        else:
            namespace = GenerationNamespace(db, prefix)
            stats = namespace.count_generations()
        print(json.dumps(stats, sort_keys=True))
    finally:
        db.close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
