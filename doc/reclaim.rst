=============================
Generation-aware reclamation
=============================

.. module:: plyvel.reclaim

The :mod:`plyvel.reclaim` module safely removes an *old generation* of keys
from one namespace of a shared LevelDB database, without touching newer
generations that reuse the same prefix or keys in neighbouring namespaces.

Key layout
==========

Each physical key is laid out as::

    <namespace prefix><generation tag><local key>

The generation tag is a fixed-width, 4-byte big-endian unsigned integer, so
every generation occupies a disjoint and deterministic byte range inside the
namespace range. Range boundaries use a LevelDB-compatible *prefix
successor* (:func:`prefix_successor`); prefixes consisting entirely of
``0xff`` bytes correctly produce an open-ended range.

Safety properties
=================

* Reclamation is scoped to a single namespace *and* generation. Every
  candidate key is independently authorized with
  :meth:`GenerationNamespace.authorize` before it is deleted, so a key from
  another generation or a neighbouring namespace can never be removed.
* Scans run on a LevelDB snapshot and stream one key at a time, so
  concurrent writers never expose a torn view and memory use stays flat
  regardless of database size.
* Deletes are applied through small write batches and the operation is
  idempotent: re-running it after a partial run or a process restart simply
  finds nothing left to delete.
* Range compaction is bounded to the exact reclaimed generation range, so
  neighbour SSTables are never rewritten.

Example
=======

.. code-block:: python

    import plyvel
    from plyvel.reclaim import GenerationNamespace, reclaim_generation

    db = plyvel.DB("/path/to/db", create_if_missing=True)
    namespace = GenerationNamespace(db, b"ns1")
    namespace.put(generation=7, local_key=b"a", value=b"old")
    namespace.put(generation=8, local_key=b"a", value=b"new")

    # Reclaim generation 7 only; generation 8 and other namespaces survive.
    stats = reclaim_generation(db, b"ns1", generation=7)

A command line interface is available as ``python -m plyvel.reclaim``;
namespace prefixes are passed as hexadecimal byte strings.
