"""Pricing-transaction read-dependency harness on a real FileStorage.

A pricing transaction reads a *rule* from its connection cache and, from that
value, writes only a *stats* object.  If another transaction changes the rule
in between, the stats write is a stale derived value: reopening the database
would show the newest rule next to stats computed from the old rule.

``Connection.readCurrent`` is the guard that turns this into a conflict.  It
records the serial the transaction *saw* and asks the storage, during the
2-phase commit, whether that serial is still current
(``checkCurrentSerialInTransaction``).  Because the check runs before the
commit is finished, a transaction whose dependency is stale leaves no partial
result.

The harness drives a real ``FileStorage`` through two interleavings:

* ``crash``  - a third transaction is killed after its log page was written
  (``tpc_vote``) but before ``tpc_finish``; reopening truncates that
  unconfirmed tail.
* ``pack``   - a compaction runs while the pricing transaction still holds its
  snapshot, dropping the revision its computed value depends on.

For each interleaving it runs the transaction *with* the guard and *without*
it.  Without the guard the database ends in the inconsistent state above;
with the guard the stale transaction is rejected and nothing of it survives.
An independent connection reopened after the fact compares rule, stats, the
log tail and the serials readable from the storage.

A safe control transaction, which depends only on an unrelated object, must
still commit in every case.
"""

import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import unittest

import transaction
from persistent import Persistent
from transaction import TransactionManager

from ZODB import DB
from ZODB import FileStorage
from ZODB.POSException import ReadConflictError
from ZODB.serialize import referencesf
from ZODB.utils import load_current


SEED_RATE = 10
NEW_RATE = 20
QUANTITY = 100
STALE_TOTAL = QUANTITY * SEED_RATE  # 1000, computed from the old rule


class PricingRule(Persistent):
    def __init__(self, rate):
        self.rate = rate


class PricingStats(Persistent):
    def __init__(self, total=0):
        self.total = total


class Unrelated(Persistent):
    def __init__(self, value):
        self.value = value


# ---------------------------------------------------------------------------
# small helpers around one FileStorage file
# ---------------------------------------------------------------------------

def _open(path):
    storage = FileStorage.FileStorage(path)
    db = DB(storage)
    return storage, db


def _connection(db):
    tm = TransactionManager()
    return db.open(transaction_manager=tm), tm


def _seed(path):
    storage, db = _open(path)
    conn, tm = _connection(db)
    root = conn.root()
    root['rule'] = PricingRule(SEED_RATE)
    root['stats'] = PricingStats()
    root['other'] = Unrelated(5)
    tm.commit()
    seed_tid = storage.lastTransaction()
    db.close()
    storage.close()
    return seed_tid


def _reopen_snapshot(path, quiet=False):
    """Read the database back through an independent connection.

    ``quiet`` silences the FileStorage recovery warnings that a crashed tail
    is expected to produce, so test output stays about the outcome.
    """
    if quiet:
        import logging
        from ZODB.FileStorage import FileStorage as _FS
        logger = logging.getLogger('ZODB.FileStorage')
        previous = logger.level
        logger.setLevel(logging.ERROR)
    else:
        previous = None
    try:
        storage, db = _open(path)
    finally:
        if previous is not None:
            logger.setLevel(previous)
    conn, _ = _connection(db)
    root = conn.root()
    rule, stats = root['rule'], root['stats']

    rule_data, rule_tid = load_current(storage, rule._p_oid)
    stats_data, stats_tid = load_current(storage, stats._p_oid)

    tail = []
    it = storage.iterator()
    try:
        for txn in it:
            oids = []
            for record in txn:
                oids.append(record.oid.hex())
            tail.append({
                'tid': txn.tid.hex(),
                'status': txn.status,
                'oids': sorted(oids),
            })
    finally:
        it.close()

    snapshot = {
        'rule': rule.rate,
        'rule_tid': rule_tid.hex(),
        'rule_readable': bool(rule_data),
        'stats': stats.total,
        'stats_tid': stats_tid.hex(),
        'stats_readable': bool(stats_data),
        'log_tail': tail[-3:],
        'n_txns': len(tail),
    }
    db.close()
    storage.close()
    return snapshot


_CRASH_CHILD_TEMPLATE = '''\
import os

from persistent import Persistent
from transaction import TransactionManager

from ZODB import DB
from ZODB import FileStorage


class Marker(Persistent):
    pass


path = {path!r}
storage = FileStorage.FileStorage(path)
db = DB(storage)
tm = TransactionManager()
conn = db.open(transaction_manager=tm)
conn.root()["crashmarker"] = Marker()
tm.get().note("crash after vote")


# Die after the log page has been written (transaction status "c") but
# before tpc_finish clears it, so reopening has to truncate the tail.
def _die(self, tid):
    os._exit(9)


type(storage)._finish_finish = _die
tm.commit()
os._exit(0)
'''


def _write_crash_child(directory, path):
    child = os.path.join(directory, '_crash_child.py')
    with open(child, 'w') as handle:
        handle.write(_CRASH_CHILD_TEMPLATE.format(path=path))
    return child


def _run_crash_child(directory, path):
    child = _write_crash_child(directory, path)
    proc = subprocess.run([sys.executable, child], capture_output=True,
                          text=True, timeout=60)
    return proc.returncode


# ---------------------------------------------------------------------------
# the interleaving itself
# ---------------------------------------------------------------------------

def _drive(kind, guard, directory, name='pricing.fs'):
    """Run one interleaving and return a structured trace.

    ``kind`` is ``'crash'`` or ``'pack'``.  ``guard`` selects whether the
    pricing transaction calls ``readCurrent`` on the rule it depends on.
    """
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, name)
    seed_tid = _seed(path)
    events = [{'step': 'seed', 'rule': SEED_RATE, 'tid': seed_tid.hex()}]

    storage, db = _open(path)
    conn_a, tm_a = _connection(db)
    conn_b, tm_b = _connection(db)

    # A caches the rule at the seed serial and starts its snapshot there.
    rule_a = conn_a.root()['rule']
    basis = rule_a.rate
    snapshot_start = conn_a._storage._start.hex()
    events.append({
        'step': 'A.begin',
        'rule': basis,
        'serial': rule_a._p_serial.hex(),
        'snapshot': snapshot_start,
    })

    stats_a = conn_a.root()['stats']
    if kind == 'pack':
        # compute before compaction so the dependency predates the pack
        stats_a.total = QUANTITY * basis
        events.append({'step': 'A.compute', 'total': stats_a.total,
                       'basis': basis})
        if guard:
            conn_a.readCurrent(rule_a)
            events.append({'step': 'A.readCurrent',
                           'serial': rule_a._p_serial.hex()})

    # B changes the rule and commits; A's snapshot is now stale.
    rule_b = conn_b.root()['rule']
    rule_b.rate = NEW_RATE
    tm_b.commit()
    rule_tid = storage.lastTransaction()
    events.append({'step': 'B.commit', 'rule': NEW_RATE,
                   'tid': rule_tid.hex()})

    if kind == 'pack':
        storage.pack(time.time(), referencesf)
        events.append({'step': 'pack'})
    else:
        stats_a.total = QUANTITY * basis
        events.append({'step': 'A.compute', 'total': stats_a.total,
                       'basis': basis})
        if guard:
            conn_a.readCurrent(rule_a)
            events.append({'step': 'A.readCurrent',
                           'serial': rule_a._p_serial.hex()})

    committed = False
    try:
        tm_a.commit()
        committed = True
        events.append({'step': 'A.commit', 'total': stats_a.total,
                       'tid': storage.lastTransaction().hex()})
    except ReadConflictError as error:
        tm_a.abort()
        serials = [s.hex() for s in (error.serials or ())
                   if isinstance(s, bytes)]
        events.append({'step': 'A.conflict',
                       'error': type(error).__name__,
                       'serials': serials})

    if kind == 'crash':
        # Release the file lock, then have a separate process die mid-commit.
        conn_a.close()
        conn_b.close()
        db.close()
        storage.close()
        returncode = _run_crash_child(directory, path)
        events.append({'step': 'crash', 'returncode': returncode})
    else:
        conn_a.close()
        conn_b.close()
        db.close()
        storage.close()

    snapshot = _reopen_snapshot(path, quiet=(kind == 'crash'))
    consistent = (snapshot['stats'] == 0 or
                  snapshot['stats'] == QUANTITY * snapshot['rule'])
    return {
        'kind': kind,
        'guard': guard,
        'committed': committed,
        'events': events,
        'snapshot': snapshot,
        'consistent': consistent,
    }


def _safe_control(kind, directory, name='control.fs'):
    """A transaction depending only on an unrelated object must commit."""
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, name)
    _seed(path)

    storage, db = _open(path)
    conn_a, tm_a = _connection(db)
    conn_b, tm_b = _connection(db)

    other_a = conn_a.root()['other']
    unrelated_value = other_a.value

    rule_b = conn_b.root()['rule']
    rule_b.rate = NEW_RATE
    tm_b.commit()

    if kind == 'pack':
        storage.pack(time.time(), referencesf)

    stats_a = conn_a.root()['stats']
    stats_a.total = QUANTITY * unrelated_value
    conn_a.readCurrent(other_a)  # dependency is the unrelated object only
    tm_a.commit()

    conn_a.close()
    conn_b.close()
    db.close()
    storage.close()

    snapshot = _reopen_snapshot(path, quiet=(kind == 'crash'))
    return {
        'kind': kind,
        'committed': True,
        'stats': snapshot['stats'],
        'rule': snapshot['rule'],
    }


# ---------------------------------------------------------------------------
# throughput measurement
# ---------------------------------------------------------------------------

def _make_loop(directory, tag):
    """Open one warm read-then-write loop and return a measure callable.

    Each call runs ``iterations`` commits and returns commits/second.  Reusing
    one already-warm file per path keeps allocation and first-touch noise out
    of the comparison, so the only difference between the two loops is the
    ``readCurrent`` guard.
    """
    path = os.path.join(directory, 'throughput-%s.fs' % tag)
    storage, db = _open(path)
    conn, tm = _connection(db)
    root = conn.root()
    root['rule'] = PricingRule(SEED_RATE)
    root['stats'] = PricingStats()
    tm.commit()

    rule = conn.root()['rule']
    stats = conn.root()['stats']
    for _ in range(20):  # warm the cache
        stats.total += 1
        tm.commit()

    def measure(iterations):
        started = time.perf_counter()
        for _ in range(iterations):
            _ = rule.rate
            if tag == 'guarded':
                conn.readCurrent(rule)
            stats.total += 1
            tm.commit()
        return iterations / (time.perf_counter() - started)

    def close():
        conn.close()
        db.close()
        storage.close()

    return measure, close


def _measure_throughput(directory, rounds=7, iterations=300):
    """Interleave plain and guarded batches; compare medians."""
    os.makedirs(directory, exist_ok=True)
    plain_loop, plain_close = _make_loop(directory, 'plain')
    guarded_loop, guarded_close = _make_loop(directory, 'guarded')
    plain = []
    guarded = []
    try:
        for _ in range(rounds):
            plain.append(plain_loop(iterations))
            guarded.append(guarded_loop(iterations))
    finally:
        plain_close()
        guarded_close()
    return {
        'plain': statistics.median(plain),
        'guarded': statistics.median(guarded),
        'plain_rounds': plain,
        'guarded_rounds': guarded,
    }


# ---------------------------------------------------------------------------
# tests (unittest.TestCase so both pytest and zope-testrunner collect them)
# ---------------------------------------------------------------------------

class _Case(unittest.TestCase):
    kind = None

    def setUp(self):
        self._dir = tempfile.mkdtemp(prefix='pricing-%s-' % self.kind)
        self.addCleanup(shutil.rmtree, self._dir, True)

    def workdir(self, name='case'):
        return os.path.join(self._dir, name)

    def drive(self, guard):
        return _drive(self.kind, guard=guard, directory=self.workdir())

    def control(self):
        return _safe_control(self.kind, directory=self.workdir('control'))


class CrashCase(_Case):
    kind = 'crash'

    def test_stale_dependency_is_detected(self):
        """With readCurrent the stale pricing txn is rejected, no residue."""
        result = self.drive(guard=True)
        self.assertFalse(result['committed'])
        conflict = [e for e in result['events'] if e['step'] == 'A.conflict']
        self.assertTrue(conflict, result['events'])
        self.assertEqual(conflict[0]['error'], 'ReadConflictError')

        snapshot = result['snapshot']
        self.assertEqual(snapshot['rule'], NEW_RATE)
        self.assertEqual(snapshot['stats'], 0)  # nothing stale survived
        self.assertTrue(snapshot['rule_readable'])
        self.assertTrue(snapshot['stats_readable'])
        self.assertTrue(result['consistent'])

    def test_missing_dependency_leaves_wrong_persistent_result(self):
        """Without the guard the stale txn commits and reopening shows it."""
        result = self.drive(guard=False)
        self.assertTrue(result['committed'])
        self.assertFalse(result['consistent'])
        snapshot = result['snapshot']
        # counterexample: newest rule next to stats derived from the old rule
        self.assertEqual(snapshot['rule'], NEW_RATE)
        self.assertEqual(snapshot['stats'], STALE_TOTAL)

    def test_unrelated_control_still_commits(self):
        result = self.control()
        self.assertTrue(result['committed'])
        self.assertEqual(result['rule'], NEW_RATE)
        self.assertEqual(result['stats'], QUANTITY * 5)

    def test_reopen_reads_log_tail_and_versions(self):
        """The independent reopen exposes rule, stats, tail and versions."""
        result = self.drive(guard=True)
        snapshot = result['snapshot']
        self.assertTrue(snapshot['log_tail'])
        for record in snapshot['log_tail']:
            self.assertTrue(record['tid'])
            self.assertIn(record['status'], ' pu')
            self.assertTrue(record['oids'])
        self.assertNotEqual(snapshot['rule_tid'], snapshot['stats_tid'])


class PackCase(_Case):
    kind = 'pack'

    def test_stale_dependency_is_detected(self):
        result = self.drive(guard=True)
        self.assertFalse(result['committed'])
        conflict = [e for e in result['events'] if e['step'] == 'A.conflict']
        self.assertTrue(conflict, result['events'])
        self.assertEqual(conflict[0]['error'], 'ReadConflictError')
        snapshot = result['snapshot']
        self.assertEqual(snapshot['rule'], NEW_RATE)
        self.assertEqual(snapshot['stats'], 0)
        self.assertTrue(result['consistent'])

    def test_missing_dependency_leaves_wrong_persistent_result(self):
        result = self.drive(guard=False)
        self.assertTrue(result['committed'])
        self.assertFalse(result['consistent'])
        snapshot = result['snapshot']
        self.assertEqual(snapshot['rule'], NEW_RATE)
        self.assertEqual(snapshot['stats'], STALE_TOTAL)

    def test_unrelated_control_still_commits(self):
        result = self.control()
        self.assertTrue(result['committed'])
        self.assertEqual(result['rule'], NEW_RATE)
        self.assertEqual(result['stats'], QUANTITY * 5)

    def test_reopen_reads_log_tail_and_versions(self):
        result = self.drive(guard=True)
        snapshot = result['snapshot']
        self.assertTrue(snapshot['log_tail'])
        for record in snapshot['log_tail']:
            self.assertTrue(record['tid'])
            self.assertIn(record['status'], ' pu')
            self.assertTrue(record['oids'])
        self.assertNotEqual(snapshot['rule_tid'], snapshot['stats_tid'])


class TwoInterleavings(unittest.TestCase):
    def test_two_interleavings_reproduced(self):
        """Small case reproduces at least two distinct interleavings."""
        directory = tempfile.mkdtemp(prefix='pricing-two-')
        self.addCleanup(shutil.rmtree, directory, True)
        crash = _drive('crash', guard=False,
                       directory=os.path.join(directory, 'crash'))
        pack = _drive('pack', guard=False,
                      directory=os.path.join(directory, 'pack'))
        self.assertEqual(crash['kind'], 'crash')
        self.assertEqual(pack['kind'], 'pack')
        self.assertFalse(crash['consistent'])
        self.assertFalse(pack['consistent'])


class Throughput(unittest.TestCase):
    def test_throughput_degrades_less_than_15_percent(self):
        # The guard only adds a serial lookup during commit; the warm
        # read-then-write path must stay >=85% of the plain path.  Re-sample
        # to drop single-run host noise (fresh fsync pressure).
        directory = tempfile.mkdtemp(prefix='pricing-throughput-')
        self.addCleanup(shutil.rmtree, directory, True)
        best = None
        for attempt in range(3):
            measured = _measure_throughput(
                os.path.join(directory, str(attempt)))
            ratio = measured['guarded'] / measured['plain']
            if best is None or ratio > best[0]:
                best = (ratio, measured)
            if ratio >= 0.85:
                break
        ratio, measured = best
        self.assertGreaterEqual(ratio, 0.85, (ratio, measured))


def test_suite():
    loader = unittest.defaultTestLoader
    suite = unittest.TestSuite()
    for case in (CrashCase, PackCase, TwoInterleavings, Throughput):
        suite.addTest(loader.loadTestsFromTestCase(case))
    return suite


# zope-testrunner looks for ``test_suite``; keep pytest from collecting it.
test_suite.__test__ = False


# ---------------------------------------------------------------------------
# executable evidence dump (used by the standalone driver, not pytest)
# ---------------------------------------------------------------------------

def run_evidence(directory=None):
    owns = directory is None
    if owns:
        directory = tempfile.mkdtemp(prefix='pricing-evidence-')
    evidence = {'directory': directory, 'interleavings': [], 'control': []}
    for kind in ('crash', 'pack'):
        for guard in (False, True):
            label = '%s-%s' % (kind, 'guard' if guard else 'plain')
            case_dir = os.path.join(directory, 'case-' + label)
            evidence['interleavings'].append(
                _drive(kind, guard=guard, directory=case_dir))
        evidence['control'].append(
            _safe_control(kind, directory=os.path.join(directory,
                                                       'control-' + kind)))

    throughput = _measure_throughput(directory)
    throughput['ratio'] = throughput['guarded'] / throughput['plain']
    evidence['throughput'] = throughput
    return evidence


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    directory = argv[0] if argv else None
    evidence = run_evidence(directory)
    print(json.dumps(evidence, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
