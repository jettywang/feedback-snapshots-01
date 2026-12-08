# encoding: UTF-8
"""Tests for generation-aware, prefix-bounded reclamation.

The scenario under test is a single Plyvel database with three namespaces.
One namespace runs two generations on the same prefix (an old generation
that is decommissioned and a new generation that replaces it), while two
neighbour namespaces keep writing the whole time.  Reclaiming the old
generation must:

* only ever delete keys of the authorized namespace *and* generation;
* keep new-generation keys and neighbour boundary keys intact, also under
  concurrent writes, range compaction and a process-level reopen;
* be idempotent (repeated runs converge and then stop changing anything);
* shrink on-disk usage below 75% of the un-compacted usage;
* keep the extra RSS of the recovery scans below 16 MiB.
"""

from __future__ import unicode_literals

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading

import pytest

import plyvel
from plyvel import reclaim
from plyvel.reclaim import (
    AuthorizationError,
    GenerationNamespace,
    disk_usage,
    encode_generation,
    generation_range,
    make_key,
    namespace_range,
    prefix_successor,
    reclaim_generation,
    verify_generations,
)


# Three adjacent namespaces: "ns1" is the reclaimed one, "ns0" and "ns2"
# are the neighbours whose boundary keys must survive.
NS_LEFT = b"ns0"
NS_TARGET = b"ns1"
NS_RIGHT = b"ns2"
NAMESPACES = (NS_LEFT, NS_TARGET, NS_RIGHT)

OLD_GEN = 7
NEW_GEN = 8

# Local keys that stress both ends of every prefix range, including the
# all-0x00 and all-0xff byte strings that break naive boundary math.
BOUNDARY_LOCAL_KEYS = (
    b"",
    b"\x00",
    b"\x00" * 8,
    b"\xff",
    b"\xff" * 8,
    b"boundary-middle",
)


@pytest.fixture
def db_dir(request):
    path = tempfile.mkdtemp(prefix="plyvel-reclaim-")
    request.addfinalizer(lambda: shutil.rmtree(path, ignore_errors=True))
    return path


@pytest.fixture
def db(db_dir):
    database = plyvel.DB(db_dir, create_if_missing=True,
                         error_if_exists=True)
    yield database
    database.close()


def open_database(path, **kwargs):
    options = dict(create_if_missing=True)
    options.update(kwargs)
    return plyvel.DB(path, **options)


def populate_namespace(database, prefix, generations, local_keys):
    namespace = GenerationNamespace(database, prefix)
    for generation in generations:
        for index, local_key in enumerate(local_keys):
            namespace.put(
                generation, local_key,
                b"v-%d-%s-%d" % (generation, local_key or b"empty", index))
    return namespace


#
# Key geometry
#


def test_prefix_successor_basic_and_all_ff():
    assert prefix_successor(b"ns1") == b"ns2"
    assert prefix_successor(b"a\x00") == b"a\x01"
    assert prefix_successor(b"a\xff") == b"b"
    assert prefix_successor(b"\xff") is None
    assert prefix_successor(b"\xff\xff") is None
    assert prefix_successor(b"") is None


def test_generation_tag_is_fixed_width():
    assert encode_generation(0) == b"\x00\x00\x00\x00"
    assert encode_generation(1) == b"\x00\x00\x00\x01"
    assert encode_generation(0xFFFFFFFF) == b"\xff\xff\xff\xff"
    with pytest.raises(ValueError):
        encode_generation(0x100000000)
    with pytest.raises(TypeError):
        encode_generation("7")


def test_generation_ranges_are_disjoint_and_prefix_bounded():
    old_start, old_stop = generation_range(NS_TARGET, OLD_GEN)
    new_start, new_stop = generation_range(NS_TARGET, NEW_GEN)
    namespace_start, namespace_stop = namespace_range(NS_TARGET)

    assert old_start == NS_TARGET + encode_generation(OLD_GEN)
    assert old_stop == new_start  # adjacent, no gap and no overlap
    assert new_start < new_stop <= namespace_stop
    assert old_start >= namespace_start
    assert old_stop <= namespace_stop

    # Every encoded target key sorts inside the namespace bounds.
    for local_key in BOUNDARY_LOCAL_KEYS:
        key = make_key(NS_TARGET, OLD_GEN, local_key)
        assert namespace_start <= key
        assert key < namespace_stop
        assert old_start <= key < old_stop

    # Neighbour boundary keys sort strictly outside the target namespace.
    left_neighbour = make_key(NS_LEFT, NEW_GEN, b"\xff" * 8)
    right_neighbour = make_key(NS_RIGHT, OLD_GEN, b"\x00")
    assert left_neighbour < namespace_start
    assert right_neighbour >= namespace_stop


def test_all_ff_prefix_has_open_ended_range():
    exotic = b"\xff\xff"
    start, stop = namespace_range(exotic)
    assert start == exotic
    assert stop is None  # no finite successor: scan runs to key-space end

    database_dir = tempfile.mkdtemp(prefix="plyvel-exotic-")
    try:
        database = open_database(database_dir)
        try:
            namespace = GenerationNamespace(database, exotic)
            namespace.put(OLD_GEN, b"\xff" * 4, b"edge")
            namespace.put(NEW_GEN, b"\x00", b"new-edge")
            seen = list(namespace.scan_generations())
            assert len(seen) == 2
            stats = reclaim_generation(database, exotic, OLD_GEN)
            assert stats["deleted"] == 1 and stats["rejected"] == 0
            assert namespace.get(NEW_GEN, b"\x00") == b"new-edge"
            assert namespace.get(OLD_GEN, b"\xff" * 4) is None
        finally:
            database.close()
    finally:
        shutil.rmtree(database_dir, ignore_errors=True)


#
# Authorization
#


def test_authorize_rejects_other_generations_and_neighbours(db):
    namespace = GenerationNamespace(db, NS_TARGET)
    own_old = namespace.make_key(OLD_GEN, b"k")
    own_new = namespace.make_key(NEW_GEN, b"k")
    neighbour = make_key(NS_RIGHT, OLD_GEN, b"k")

    assert namespace.authorize(own_old, OLD_GEN) is True
    with pytest.raises(AuthorizationError):
        namespace.authorize(own_new, OLD_GEN)
    with pytest.raises(AuthorizationError):
        namespace.authorize(neighbour, OLD_GEN)
    with pytest.raises(AuthorizationError):
        namespace.authorize(NS_TARGET + b"short", OLD_GEN)


def test_empty_namespace_prefix_rejected():
    with pytest.raises(ValueError):
        GenerationNamespace(object(), b"")


#
# Core reclamation semantics
#


def _seed_three_namespaces(database, local_keys=BOUNDARY_LOCAL_KEYS):
    populate_namespace(database, NS_LEFT, (OLD_GEN, NEW_GEN), local_keys)
    populate_namespace(database, NS_TARGET, (OLD_GEN, NEW_GEN), local_keys)
    populate_namespace(database, NS_RIGHT, (OLD_GEN, NEW_GEN), local_keys)


def _snapshot_counts(database):
    return {prefix: GenerationNamespace(database, prefix).count_generations()
            for prefix in NAMESPACES}


def test_reclaim_only_deletes_authorized_generation(db):
    _seed_three_namespaces(db)
    before = _snapshot_counts(db)

    stats = reclaim_generation(db, NS_TARGET, OLD_GEN)

    after = _snapshot_counts(db)
    n_local = len(BOUNDARY_LOCAL_KEYS)
    assert stats["scanned"] == n_local
    assert stats["deleted"] == n_local
    assert stats["rejected"] == 0

    # Target namespace: old generation gone, new generation untouched.
    assert after[NS_TARGET].get(OLD_GEN, 0) == 0
    assert after[NS_TARGET][NEW_GEN] == before[NS_TARGET][NEW_GEN]

    # Both neighbours fully untouched, including both generations.
    assert after[NS_LEFT] == before[NS_LEFT]
    assert after[NS_RIGHT] == before[NS_RIGHT]


def test_neighbour_boundary_keys_survive(db):
    _seed_three_namespaces(db)
    reclaim_generation(db, NS_TARGET, OLD_GEN)

    left = GenerationNamespace(db, NS_LEFT)
    right = GenerationNamespace(db, NS_RIGHT)
    for local_key in BOUNDARY_LOCAL_KEYS:
        for generation in (OLD_GEN, NEW_GEN):
            assert left.get(generation, local_key) is not None
            assert right.get(generation, local_key) is not None

    # The exact keys sorting immediately before/after the target range.
    target_start, target_stop = namespace_range(NS_TARGET)
    predecessor = make_key(NS_LEFT, NEW_GEN, b"\xff" * 8)
    successor = make_key(NS_RIGHT, OLD_GEN, b"\x00")
    assert predecessor < target_start and db.get(predecessor) is not None
    assert successor >= target_stop and db.get(successor) is not None


def test_new_generation_keys_survive_including_range_ends(db):
    _seed_three_namespaces(db)
    target = GenerationNamespace(db, NS_TARGET)
    reclaim_generation(db, NS_TARGET, OLD_GEN)

    for local_key in BOUNDARY_LOCAL_KEYS:
        assert target.get(NEW_GEN, local_key) is not None
        assert target.get(OLD_GEN, local_key) is None


def test_dry_run_changes_nothing(db):
    _seed_three_namespaces(db)
    before = _snapshot_counts(db)
    stats = reclaim_generation(db, NS_TARGET, OLD_GEN, dry_run=True)
    assert stats["deleted"] == 0
    assert stats["compacted"] is False
    assert _snapshot_counts(db) == before


def test_reclaim_is_idempotent(db):
    _seed_three_namespaces(db)
    first = reclaim_generation(db, NS_TARGET, OLD_GEN)
    assert first["deleted"] == len(BOUNDARY_LOCAL_KEYS)

    second = reclaim_generation(db, NS_TARGET, OLD_GEN)
    third = reclaim_generation(db, NS_TARGET, OLD_GEN)
    assert second["scanned"] == 0 and second["deleted"] == 0
    assert third == second

    # Re-running with the neighbouring generations must also be a no-op.
    for prefix in (NS_LEFT, NS_RIGHT):
        stats = reclaim_generation(db, prefix, OLD_GEN, compact=False)
        # Nothing authorized there was reclaimed yet; exercise and confirm
        # normal deletion, then prove a repeat run converges.
        assert stats["deleted"] == len(BOUNDARY_LOCAL_KEYS)
        again = reclaim_generation(db, prefix, OLD_GEN, compact=False)
        assert again["scanned"] == 0 and again["deleted"] == 0


def test_verify_generations_reports_and_checks_counts(db):
    _seed_three_namespaces(db)
    observed = verify_generations(
        db, NS_TARGET,
        {OLD_GEN: len(BOUNDARY_LOCAL_KEYS),
         NEW_GEN: len(BOUNDARY_LOCAL_KEYS)})
    assert observed == {
        OLD_GEN: len(BOUNDARY_LOCAL_KEYS),
        NEW_GEN: len(BOUNDARY_LOCAL_KEYS)}

    reclaim_generation(db, NS_TARGET, OLD_GEN)
    # The old generation is gone; expecting it to be present must fail.
    with pytest.raises(AssertionError):
        verify_generations(db, NS_TARGET,
                           {OLD_GEN: len(BOUNDARY_LOCAL_KEYS)})
    # Explicitly expecting zero old-generation keys is fine.
    verify_generations(db, NS_TARGET,
                       {OLD_GEN: 0, NEW_GEN: len(BOUNDARY_LOCAL_KEYS)})


def test_concurrent_writes_are_isolated_by_snapshot(db):
    _seed_three_namespaces(db)
    target = GenerationNamespace(db, NS_TARGET)
    stop = threading.Event()
    errors = []

    def writer():
        counter = 0
        try:
            while not stop.is_set():
                # Keep writing the *new* generation and both neighbours,
                # including fresh boundary keys, while reclaim runs.
                target.put(NEW_GEN, b"concurrent-%d" % counter, b"n")
                GenerationNamespace(db, NS_LEFT).put(
                    NEW_GEN, b"concurrent-%d" % counter, b"l")
                GenerationNamespace(db, NS_RIGHT).put(
                    OLD_GEN, b"concurrent-%d" % counter, b"r")
                counter += 1
        except Exception as exc:  # pragma: no cover - failure reporter
            errors.append(exc)

    thread = threading.Thread(target=writer)
    thread.start()
    try:
        stats = reclaim_generation(db, NS_TARGET, OLD_GEN)
    finally:
        stop.set()
        thread.join()

    assert not errors
    assert stats["rejected"] == 0
    assert target.count_generations().get(OLD_GEN, 0) == 0

    # All concurrent new-generation writes are still present.
    new_keys = [key for _gen, key, _v in target.scan_generations(
        generations={NEW_GEN})]
    assert any(key.startswith(b"concurrent-") for key in new_keys)
    for local_key in BOUNDARY_LOCAL_KEYS:
        assert target.get(NEW_GEN, local_key) is not None

    # Neighbour writes, including the oldest boundary keys, are intact.
    left = GenerationNamespace(db, NS_LEFT)
    right = GenerationNamespace(db, NS_RIGHT)
    assert left.get(NEW_GEN, b"\xff" * 8) is not None
    assert right.get(OLD_GEN, b"\x00") is not None
    assert any(
        key.startswith(b"concurrent-")
        for _g, key, _v in right.scan_generations(generations={OLD_GEN}))


def test_reopen_after_reclaim_keeps_results(db_dir):
    database = open_database(db_dir)
    _seed_three_namespaces(database)
    reclaim_generation(database, NS_TARGET, OLD_GEN)
    database.close()

    # Simulate an ops process restarting and re-running the recovery.
    database = open_database(db_dir, create_if_missing=False)
    try:
        rerun = reclaim_generation(database, NS_TARGET, OLD_GEN)
        assert rerun["scanned"] == 0 and rerun["deleted"] == 0

        counts = {prefix: GenerationNamespace(database, prefix)
                  .count_generations() for prefix in NAMESPACES}
        target = GenerationNamespace(database, NS_TARGET)
        for local_key in BOUNDARY_LOCAL_KEYS:
            assert target.get(OLD_GEN, local_key) is None
            assert target.get(NEW_GEN, local_key) is not None
        for prefix in (NS_LEFT, NS_RIGHT):
            assert counts[prefix] == {
                OLD_GEN: len(BOUNDARY_LOCAL_KEYS),
                NEW_GEN: len(BOUNDARY_LOCAL_KEYS)}
    finally:
        database.close()


def test_repeated_full_runs_converge_after_restart(db_dir):
    database = open_database(db_dir)
    _seed_three_namespaces(database)
    database.close()

    digests = []
    for _ in range(3):
        database = open_database(db_dir, create_if_missing=False)
        try:
            reclaim_generation(database, NS_TARGET, OLD_GEN)
            digest = {}
            for prefix in NAMESPACES:
                namespace = GenerationNamespace(database, prefix)
                digest[prefix] = sorted(
                    (generation, local_key)
                    for generation, local_key, _v
                    in namespace.scan_generations())
            digests.append(digest)
        finally:
            database.close()

    assert digests[0] == digests[1] == digests[2]


#
# Compaction and disk usage
#


def test_compaction_shrinks_disk_usage_below_75_percent(db_dir):
    # Enough data to force several SSTables; the old generation owns the
    # bulk of the bytes so reclaiming it must visibly shrink the database.
    old_keys = 3000
    new_keys = 250
    value = b"x" * 512

    database = open_database(db_dir)
    try:
        target = GenerationNamespace(database, NS_TARGET)
        for index in range(old_keys):
            target.put(OLD_GEN, b"bulk-%06d" % index, value)
        for index in range(new_keys):
            target.put(NEW_GEN, b"keep-%06d" % index, value)
        for prefix in (NS_LEFT, NS_RIGHT):
            neighbour = GenerationNamespace(database, prefix)
            for index in range(new_keys):
                neighbour.put(NEW_GEN, b"nbr-%06d" % index, value)
        database.compact_range()
    finally:
        database.close()

    uncompacted_usage = disk_usage(db_dir)

    database = open_database(db_dir, create_if_missing=False)
    try:
        stats = reclaim_generation(database, NS_TARGET, OLD_GEN)
        assert stats["compacted"] is True
        assert stats["deleted"] == old_keys
    finally:
        database.close()

    reclaimed_usage = disk_usage(db_dir)
    assert reclaimed_usage < 0.75 * uncompacted_usage, (
        reclaimed_usage, uncompacted_usage)

    # The retained new-generation and neighbour data is still readable.
    database = open_database(db_dir, create_if_missing=False)
    try:
        target = GenerationNamespace(database, NS_TARGET)
        assert target.get(NEW_GEN, b"keep-000000") == value
        assert target.get(OLD_GEN, b"bulk-000000") is None
        for prefix in (NS_LEFT, NS_RIGHT):
            assert GenerationNamespace(database, prefix).get(
                NEW_GEN, b"nbr-000000") == value
    finally:
        database.close()


#
# Recovery memory budget
#


def _worker_script():
    return os.path.join(os.path.dirname(__file__), "reclaim_workers",
                        "scan_worker.py")


def test_recovery_scan_extra_rss_under_16_mib(db_dir):
    # A data set whose raw size dwarfs the RSS budget, proving the scan is
    # streaming rather than materializing the namespaces.
    keys_per_generation = 4000
    value = b"m" * 1024

    database = open_database(
        db_dir, lru_cache_size=1 * 1024 * 1024, write_buffer_size=1 << 20)
    try:
        for prefix in NAMESPACES:
            namespace = GenerationNamespace(database, prefix)
            for generation in (OLD_GEN, NEW_GEN):
                for index in range(keys_per_generation):
                    namespace.put(generation, b"rss-%06d" % index, value)
        database.compact_range()
    finally:
        database.close()

    prefixes = ",".join(prefix.hex() for prefix in NAMESPACES)
    env = dict(os.environ)
    common = [sys.executable, _worker_script(), db_dir, prefixes]

    baseline = subprocess.run(
        common + ["--lru-cache-mb", "1", "--baseline"], check=True,
        capture_output=True, text=True, env=env)
    scanning = subprocess.run(
        common + ["--lru-cache-mb", "1"], check=True, capture_output=True,
        text=True, env=env)

    baseline_payload = json.loads(baseline.stdout)
    scanning_payload = json.loads(scanning.stdout)

    # Sanity: the worker really streamed every key of all three namespaces.
    assert scanning_payload["seen"] == 6 * keys_per_generation
    assert baseline_payload["seen"] == 0

    extra_rss = scanning_payload["peak_rss"] - baseline_payload["peak_rss"]
    # Peak RSS never shrinks within one process; compare two fresh processes
    # with identical cache settings and tolerate scheduler noise the other
    # way by clamping the difference at zero.
    assert max(extra_rss, 0) < 16 * 1024 * 1024, extra_rss
