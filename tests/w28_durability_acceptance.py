#!/usr/bin/env python
"""
FB-20261209-SS-W28 acceptance drill.

The scenario: a Peewee service on APSW + SQLite/WAL has two write paths
with different durability promises -- high-throughput temporary stats
(NORMAL session rule) and formal confirmations (FULL, crash-safe). The
same borrowed connection is reused across both paths, so a formal write
can inherit the temporary session's ``synchronous=NORMAL`` rule and return
a success receipt without the WAL being synced.

This runner exercises the fixed library contract end to end and checks the
acceptance gates from the task:

  1. Every ledgered formal receipt is visible, record by record, after the
     two writer processes are SIGKILLed (abnormal restart) and the database
     is reopened by a fresh process.
  2. Each formal commit actually crosses the WAL sync boundary (counted
     through a wrapping APSW VFS); temp batches stay on the cheap rule.
  2b. A write-back crash VFS withholds unsynced bytes and the writer exits
     abruptly: the leaked-NORMAL formal write is lost on reopen while the
     scoped FULL formal write survives (a direct power-loss discriminator).
  3. Two parallel writer processes and a long-lived reader pinned to a pre
     write snapshot keep working.
  4. Temporary-stat throughput with the scoped durability path retains at
     least 90% of the legacy NORMAL baseline.
  5. A 32 MiB database reopens (open + recovery + count) in under 2 seconds.

Run from the repository root with the project interpreter:

    .venv/bin/python tests/w28_durability_acceptance.py

Exit code 0 means every gate passed. Worker subcommands are internal and are
spawned by the orchestrator with the same interpreter.
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import apsw  # noqa: E402
from peewee import Model, TextField, IntegerField  # noqa: E402
from playhouse.apsw_ext import APSWDatabase  # noqa: E402

GATE_THROUGHPUT_RATIO = 0.90
GATE_REOPEN_SECONDS = 2.0
BIG_ROWS = 4200
BIG_PAD = 'x' * 8000
MIB = 1024 * 1024

SCRIPT = Path(__file__).resolve()


# ---------------------------------------------------------------------------
# Sync-counting VFS (wraps the default OS VFS; only xSync is observed).
# ---------------------------------------------------------------------------

class SyncCountFile(apsw.VFSFile):
    def __init__(self, inherit_from, filename, flags, counter):
        super(SyncCountFile, self).__init__(inherit_from, filename, flags)
        self._counter = counter
        if isinstance(filename, apsw.URIFilename):
            self._name = filename.filename()
        else:
            self._name = os.fspath(filename)

    def xSync(self, flags):
        self._counter['syncs'] += 1
        if self._name.endswith('-wal'):
            self._counter['wal_syncs'] += 1
        return super(SyncCountFile, self).xSync(flags)


class SyncCountVFS(apsw.VFS):
    def __init__(self, name, counter):
        self._vfs_name = name
        self._counter = counter
        super(SyncCountVFS, self).__init__(name, '')

    @property
    def vfs_name(self):
        return self._vfs_name

    def xFullPathname(self, name):
        return os.path.abspath(name)

    def xOpen(self, name, flags):
        return SyncCountFile('', name, flags, self._counter)


# ---------------------------------------------------------------------------
# Power-loss crash VFS: xWrite bytes are held back until xSync forwards them
# to the real file. When the writer process exits abruptly, every commit
# that never reached an xSync exists only in the discarded in-memory
# buffers -- modelling loss of unsynced writes after a power failure.
# ---------------------------------------------------------------------------

class CrashBackedFile(apsw.VFSFile):
    def __init__(self, inherit_from, filename, flags):
        super(CrashBackedFile, self).__init__(inherit_from, filename, flags)
        self._dirty = {}
        if isinstance(filename, apsw.URIFilename):
            self._name = filename.filename()
        else:
            self._name = os.fspath(filename)

    def xWrite(self, data, offset):
        self._dirty[offset] = bytes(data)

    def xSync(self, flags):
        for offset in sorted(self._dirty):
            super(CrashBackedFile, self).xWrite(self._dirty[offset], offset)
        self._dirty.clear()
        return super(CrashBackedFile, self).xSync(flags)

    def xRead(self, amount, offset):
        data = bytearray(super(CrashBackedFile, self).xRead(amount, offset))
        end = offset + amount
        for dirty_offset, chunk in self._dirty.items():
            chunk_end = dirty_offset + len(chunk)
            start = max(dirty_offset, offset)
            stop = min(chunk_end, end)
            if stop > start:
                data[start - offset:stop - offset] = chunk[start - dirty_offset:
                                                             stop - dirty_offset]
        return bytes(data)

    def xFileSize(self):
        size = super(CrashBackedFile, self).xFileSize()
        for offset, chunk in self._dirty.items():
            size = max(size, offset + len(chunk))
        return size

    def xTruncate(self, newsize):
        try:
            super(CrashBackedFile, self).xTruncate(newsize)
        except Exception:
            pass
        for offset in list(self._dirty):
            if offset >= newsize:
                del self._dirty[offset]


class CrashBackedVFS(apsw.VFS):
    def __init__(self, name):
        self._vfs_name = name
        super(CrashBackedVFS, self).__init__(name, '')

    @property
    def vfs_name(self):
        return self._vfs_name

    def xFullPathname(self, name):
        return os.path.abspath(name)

    def xOpen(self, name, flags):
        return CrashBackedFile('', name, flags)


# ---------------------------------------------------------------------------
# Schema / models.
# ---------------------------------------------------------------------------

def make_models(db):
    class FormalConfirmation(Model):
        receipt = TextField(primary_key=True)
        worker = TextField()
        seq = IntegerField()
        payload = TextField()

        class Meta:
            database = db
            table_name = 'formal'

    class TempStat(Model):
        bucket = TextField()
        n = IntegerField()
        payload = TextField()

        class Meta:
            database = db
            table_name = 'temp_stat'

    return FormalConfirmation, TempStat


def write_json(path, payload):
    Path(path).write_text(json.dumps(payload, ensure_ascii=False, indent=1))


def read_json(path, default=None):
    p = Path(path)
    if not p.exists():
        return default
    return json.loads(p.read_text())


def append_jsonl(path, record):
    with open(path, 'a', encoding='utf-8') as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + '\n')
        handle.flush()
        os.fsync(handle.fileno())


def read_jsonl(path):
    p = Path(path)
    if not p.exists():
        return []
    rows = []
    for line in p.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


# ---------------------------------------------------------------------------
# Worker: initialise the drill database.
# ---------------------------------------------------------------------------

def cmd_init(cfg):
    db_path = cfg['drill_db']
    for suffix in ('', '-wal', '-shm'):
        try:
            os.remove(db_path + suffix)
        except OSError:
            pass
    db = APSWDatabase(db_path, timeout=15, pragmas={'journal_mode': 'wal'})
    Formal, Temp = make_models(db)
    db.create_tables([Formal, Temp])
    Formal.create(receipt='SEED-0', worker='seed', seq=0, payload='seed')
    for i in range(200):
        Temp.create(bucket='seed', n=i, payload='s' * 16)
    db.close()
    print(json.dumps({'initialized': db_path}))


# ---------------------------------------------------------------------------
# Worker: old-snapshot reader that holds a read transaction across the drill.
# ---------------------------------------------------------------------------

def cmd_reader(cfg):
    db = APSWDatabase(cfg['drill_db'], timeout=15,
                      pragmas={'journal_mode': 'wal'})
    db.connect()
    db.execute_sql('BEGIN')
    base_formal = db.execute_sql('SELECT COUNT(*) FROM formal').fetchone()[0]
    base_temp = db.execute_sql('SELECT COUNT(*) FROM temp_stat').fetchone()[0]
    baseline = {'formal': base_formal, 'temp': base_temp}
    write_json(cfg['reader_baseline'], baseline)
    Path(cfg['reader_ready']).touch()

    deadline = time.time() + cfg['reader_hold_seconds']
    observations = []
    while time.time() < deadline and not Path(cfg['reader_release']).exists():
        formal = db.execute_sql('SELECT COUNT(*) FROM formal').fetchone()[0]
        temp = db.execute_sql('SELECT COUNT(*) FROM temp_stat').fetchone()[0]
        observations.append({'formal': formal, 'temp': temp,
                             't': round(time.time(), 3)})
        time.sleep(0.25)

    final_formal = db.execute_sql('SELECT COUNT(*) FROM formal').fetchone()[0]
    final_temp = db.execute_sql('SELECT COUNT(*) FROM temp_stat').fetchone()[0]
    final = {'formal': final_formal, 'temp': final_temp,
             'snapshot_unchanged': (final_formal == base_formal and
                                    final_temp == base_temp),
             'observations': observations}
    write_json(cfg['reader_final'], final)
    db.rollback()
    db.close()
    print(json.dumps({'reader': final}))
    return 0 if final['snapshot_unchanged'] else 3


# ---------------------------------------------------------------------------
# Worker: one parallel writer process running both write paths on one reused
# connection.
# ---------------------------------------------------------------------------

def cmd_writer(cfg, worker_id):
    ledger = cfg['ledger'][worker_id]
    evidence = cfg['sync_evidence'][worker_id]
    counter = {'syncs': 0, 'wal_syncs': 0}
    vfs = SyncCountVFS('w28writer-%s-%d' % (worker_id, os.getpid()), counter)
    db = APSWDatabase(cfg['drill_db'], timeout=15,
                      pragmas={'journal_mode': 'wal'}, vfs=vfs.vfs_name)
    Formal, Temp = make_models(db)

    # The temporary statistics path installs its low-durability session rule
    # on the borrowed connection and never resets it itself.
    db.execute_sql('PRAGMA synchronous = 1;')

    batch = cfg['temp_batch']
    max_rounds = cfg.get('writer_max_rounds', 100000)
    completed = 0
    try:
        # The workload runs until the orchestrator SIGKILLs the process; an
        # abnormal restart must be able to interrupt it at any round.
        for seq in range(1, max_rounds + 1):
            # High-throughput temporary statistics at the NORMAL promise.
            with db.atomic(durability='normal'):
                for j in range(batch):
                    Temp.create(bucket='b%d' % (j % 16), n=j,
                                payload='T' * 32)

            # Formal confirmation at the FULL promise, on the very same
            # reused session that carries the temp rule.
            receipt = '%s-%06d' % (worker_id, seq)
            before = counter['wal_syncs']
            with db.atomic(durability='full'):
                Formal.create(receipt=receipt, worker=worker_id, seq=seq,
                              payload='F' * 128)
            wal_delta = counter['wal_syncs'] - before

            record = {'receipt': receipt, 'worker': worker_id, 'seq': seq,
                      'wal_sync_delta': wal_delta, 'ts': time.time()}
            append_jsonl(ledger, record)
            append_jsonl(evidence, record)
            completed = seq
    except Exception as exc:  # Report any real concurrency/IO failure.
        write_json(cfg['writer_status'][worker_id],
                   {'worker': worker_id, 'completed': completed,
                    'error': repr(exc)})
        raise

    write_json(cfg['writer_status'][worker_id],
               {'worker': worker_id, 'completed': completed, 'error': None})
    db.close()
    print(json.dumps({'writer': worker_id, 'completed': completed}))
    return 0


# ---------------------------------------------------------------------------
# Worker: fresh-process reopen and per-receipt reconciliation input.
# ---------------------------------------------------------------------------

def cmd_reopen_drill(cfg):
    t0 = time.perf_counter()
    db = APSWDatabase(cfg['drill_db'], timeout=15,
                      pragmas={'journal_mode': 'wal'})
    db.connect()
    journal_mode = db.execute_sql('PRAGMA journal_mode').fetchone()[0]
    rows = db.execute_sql('SELECT receipt FROM formal').fetchall()
    receipts = sorted(r[0] for r in rows)
    formal_count = len(receipts)
    temp_count = db.execute_sql('SELECT COUNT(*) FROM temp_stat').fetchone()[0]
    elapsed = time.perf_counter() - t0
    db.close()
    result = {'journal_mode': journal_mode, 'formal_count': formal_count,
             'temp_count': temp_count, 'receipts': receipts,
             'open_query_seconds': round(elapsed, 4)}
    write_json(cfg['reopen_drill'], result)
    print(json.dumps({'reopen_formal': formal_count,
                      'temp': temp_count, 'seconds': result['open_query_seconds']}))
    return 0


# ---------------------------------------------------------------------------
# Worker: contrast the legacy leaked-session pattern with the scoped fix.
# ---------------------------------------------------------------------------

def cmd_gap(cfg):
    path = os.path.join(cfg['workdir'], 'gap.db')
    for suffix in ('', '-wal', '-shm'):
        try:
            os.remove(path + suffix)
        except OSError:
            pass

    def run_pattern(pattern):
        counter = {'syncs': 0, 'wal_syncs': 0}
        vfs = SyncCountVFS('w28gap-%s-%d' % (pattern, os.getpid()), counter)
        db = APSWDatabase(path, timeout=15, pragmas={'journal_mode': 'wal'},
                          vfs=vfs.vfs_name)
        Formal, _ = make_models(db)
        db.create_tables([Formal])
        db.execute_sql('PRAGMA synchronous = 1;')  # temp rule leaks
        before = counter['wal_syncs']
        if pattern == 'legacy':
            with db.atomic():
                Formal.create(receipt='gap-legacy', worker='gap', seq=1,
                              payload='x')
        else:
            with db.atomic(durability='full'):
                Formal.create(receipt='gap-fixed', worker='gap', seq=2,
                              payload='x')
        delta = counter['wal_syncs'] - before
        db.close()
        return delta

    legacy_delta = run_pattern('legacy')
    fixed_delta = run_pattern('fixed')
    result = {'legacy_leaked_normal_wal_sync_delta': legacy_delta,
              'scoped_full_wal_sync_delta': fixed_delta,
              'bug_reproduced': legacy_delta == 0,
              'fix_syncs_formal_commit': fixed_delta >= 1}
    write_json(cfg['gap'], result)
    print(json.dumps(result))
    return 0 if result['bug_reproduced'] and result['fix_syncs_formal_commit'] else 4


# ---------------------------------------------------------------------------
# Worker: power-loss drill. The writer uses the write-back crash VFS and
# exits abruptly; a fresh default-VFS process reopens the real files.
# ---------------------------------------------------------------------------

PL_LEGACY_RECEIPT = 'PL-LEGACY-SHOULD-BE-LOST'
PL_FIXED_RECEIPT = 'PL-FIXED-MUST-SURVIVE'


def cmd_powerloss_writer(cfg, pattern):
    path = cfg['powerloss_' + pattern + '_db']
    vfs = CrashBackedVFS('w28pl-%s-%d' % (pattern, os.getpid()))
    db = APSWDatabase(path, timeout=15, pragmas={'journal_mode': 'wal'},
                      vfs=vfs.vfs_name)

    class PlFormal(Model):
        receipt = TextField(primary_key=True)

        class Meta:
            database = db
            table_name = 'pl_formal'

    db.create_tables([PlFormal])
    # The reused session carries the temporary path's NORMAL rule.
    db.execute_sql('PRAGMA synchronous = 1;')
    if pattern == 'legacy':
        with db.atomic():
            PlFormal.create(receipt=PL_LEGACY_RECEIPT)
    else:
        with db.atomic(durability='full'):
            PlFormal.create(receipt=PL_FIXED_RECEIPT)
    # Abrupt exit: unsynced CrashBackedVFS buffers are discarded, exactly
    # like losing the last unsynced writes in a power-failure drill.
    sys.stdout.flush()
    os._exit(137)


def cmd_powerloss_reader(cfg, pattern):
    path = cfg['powerloss_' + pattern + '_db']
    conn = apsw.Connection(path)  # Default OS VFS reads the persisted files.
    journal_mode = conn.execute('PRAGMA journal_mode').fetchone()[0]
    try:
        receipts = [row[0] for row in
                    conn.execute('SELECT receipt FROM pl_formal')]
    except Exception as exc:
        receipts = ['ERROR:%r' % exc]
    conn.close()
    result = {'pattern': pattern, 'journal_mode': journal_mode,
              'receipts': receipts}
    write_json(cfg['powerloss_' + pattern + '_result'], result)
    print(json.dumps(result))
    return 0


# ---------------------------------------------------------------------------
# Worker: temporary-stat throughput, legacy vs scoped, interleaved in one
# process so both modes face the same machine load.
# ---------------------------------------------------------------------------

def _bench_once(workdir, mode, repeat, rows, batch):
    path = os.path.join(workdir, 'bench-%s-%d.db' % (mode, repeat))
    for suffix in ('', '-wal', '-shm'):
        try:
            os.remove(path + suffix)
        except OSError:
            pass
    db = APSWDatabase(path, timeout=15, pragmas={'journal_mode': 'wal'})

    class TempStat(Model):
        bucket = TextField()
        n = IntegerField()
        payload = TextField()

        class Meta:
            database = db
            table_name = 'temp_stat'

    db.create_tables([TempStat])
    # Both patterns run with the temporary NORMAL session rule ambient.
    db.execute_sql('PRAGMA synchronous = 1;')

    t0 = time.perf_counter()
    for start in range(0, rows, batch):
        end = min(start + batch, rows)
        if mode == 'base':
            ctx = db.atomic()
        else:
            ctx = db.atomic(durability='normal')
        with ctx:
            for index in range(start, end):
                TempStat.create(bucket='b%d' % (index % 16), n=index,
                                payload='temporary-stat-payload')
    elapsed = time.perf_counter() - t0
    db.close()
    return {'seconds': round(elapsed, 4),
            'rows_per_second': round(rows / elapsed, 1)}


def cmd_bench_compare(cfg):
    rows = cfg['bench_rows']
    batch = cfg['bench_batch']
    repeats = cfg['bench_repeats']
    runs = {'base': [], 'fixed': []}
    # Alternate modes so transient machine load affects both equally.
    for repeat in range(repeats):
        for mode in ('base', 'fixed'):
            runs[mode].append(_bench_once(cfg['workdir'], mode, repeat,
                                          rows, batch))
    base_tps = sorted(r['rows_per_second'] for r in runs['base'])
    fixed_tps = sorted(r['rows_per_second'] for r in runs['fixed'])
    base_med = base_tps[len(base_tps) // 2]
    fixed_med = fixed_tps[len(fixed_tps) // 2]
    result = {
        'rows': rows, 'batch': batch, 'runs': runs,
        'base_median_tps': base_med, 'fixed_median_tps': fixed_med,
        'ratio_median': round(fixed_med / base_med, 4) if base_med else 0,
        'ratio_best': round(max(fixed_tps) / max(base_tps), 4)
        if base_tps else 0,
    }
    write_json(cfg['bench_compare'], result)
    print(json.dumps({'ratio_median': result['ratio_median'],
                      'ratio_best': result['ratio_best'],
                      'base_median': base_med, 'fixed_median': fixed_med}))
    return 0


# ---------------------------------------------------------------------------
# Worker: build / reopen a ~32 MiB database.
# ---------------------------------------------------------------------------

def cmd_make_big(cfg):
    path = cfg['big_db']
    for suffix in ('', '-wal', '-shm'):
        try:
            os.remove(path + suffix)
        except OSError:
            pass
    db = APSWDatabase(path, timeout=30, pragmas={'journal_mode': 'wal'})

    class BigRow(Model):
        pad = TextField()

        class Meta:
            database = db

    db.create_tables([BigRow])
    db.execute_sql('PRAGMA synchronous = 1;')
    chunk_size = 100
    for start in range(0, BIG_ROWS, chunk_size):
        count = min(chunk_size, BIG_ROWS - start)
        rows = [{'pad': BIG_PAD} for _ in range(count)]
        with db.atomic():
            BigRow.insert_many(rows).execute()
    db.execute_sql('PRAGMA wal_checkpoint(TRUNCATE);')
    db.close()
    size = os.path.getsize(path)
    result = {'path': path, 'bytes': size, 'mib': round(size / MIB, 2),
              'rows': BIG_ROWS}
    write_json(cfg['big_built'], result)
    print(json.dumps(result))
    return 0 if size >= 32 * MIB else 5


def cmd_reopen_big(cfg):
    path = cfg['big_db']
    t0 = time.perf_counter()
    conn = apsw.Connection(path)
    journal_mode = conn.execute('PRAGMA journal_mode').fetchone()[0]
    count = conn.execute('SELECT COUNT(*) FROM bigrow').fetchone()[0]
    open_seconds = time.perf_counter() - t0
    # Full scan reads the overflow pages too, exercising recovery-scale I/O.
    t1 = time.perf_counter()
    payload_bytes = conn.execute('SELECT SUM(length(pad)) FROM bigrow').fetchone()[0]
    scan_seconds = time.perf_counter() - t1
    conn.close()
    result = {'journal_mode': journal_mode, 'count': count,
              'payload_bytes': payload_bytes,
              'open_query_seconds': round(open_seconds, 4),
              'full_scan_seconds': round(scan_seconds, 4)}
    write_json(cfg['big_reopen'], result)
    print(json.dumps(result))
    return 0 if open_seconds < GATE_REOPEN_SECONDS and count == BIG_ROWS else 6


# ---------------------------------------------------------------------------
# Orchestration.
# ---------------------------------------------------------------------------

def spawn_worker(workdir, role, *extra):
    log = open(Path(workdir) / ('worker-%s%s.stdout.log' %
                                (role, ('-' + extra[0] if extra else ''))), 'wb')
    err = open(Path(workdir) / ('worker-%s%s.stderr.log' %
                                (role, ('-' + extra[0] if extra else ''))), 'wb')
    cmd = [sys.executable, str(SCRIPT), 'worker', role,
           str(Path(workdir) / 'config.json')] + list(extra)
    proc = subprocess.Popen(cmd, stdout=log, stderr=err, cwd=str(REPO_ROOT))
    return proc, log, err


def run_acceptance():
    workdir = tempfile.mkdtemp(prefix='w28-accept-', dir=os.environ.get('TMPDIR'))
    workdir = str(Path(workdir).resolve())
    cfg = {
        'workdir': workdir,
        'drill_db': os.path.join(workdir, 'drill.db'),
        'big_db': os.path.join(workdir, 'big32.db'),
        'reader_baseline': os.path.join(workdir, 'reader-baseline.json'),
        'reader_final': os.path.join(workdir, 'reader-final.json'),
        'reader_ready': os.path.join(workdir, 'reader.ready'),
        'reader_release': os.path.join(workdir, 'reader.release'),
        'reader_hold_seconds': 60,
        'ledger': {'A': os.path.join(workdir, 'ledger-A.jsonl'),
                   'B': os.path.join(workdir, 'ledger-B.jsonl')},
        'sync_evidence': {'A': os.path.join(workdir, 'sync-A.jsonl'),
                          'B': os.path.join(workdir, 'sync-B.jsonl')},
        'writer_status': {'A': os.path.join(workdir, 'writer-A.json'),
                          'B': os.path.join(workdir, 'writer-B.json')},
        'reopen_drill': os.path.join(workdir, 'reopen-drill.json'),
        'gap': os.path.join(workdir, 'gap.json'),
        'powerloss_legacy_db': os.path.join(workdir, 'powerloss-legacy.db'),
        'powerloss_fixed_db': os.path.join(workdir, 'powerloss-fixed.db'),
        'powerloss_legacy_result': os.path.join(workdir, 'powerloss-legacy.json'),
        'powerloss_fixed_result': os.path.join(workdir, 'powerloss-fixed.json'),
        'bench_compare': os.path.join(workdir, 'bench-compare.json'),
        'bench_rows': 30000,
        'bench_batch': 1000,
        'bench_repeats': 5,
        'big_built': os.path.join(workdir, 'big-built.json'),
        'big_reopen': os.path.join(workdir, 'big-reopen.json'),
        'temp_batch': 200,
        'writer_max_rounds': 100000,
        'kill_delay_seconds': 3.5,
        'crash_deadline': 30.0,
    }
    write_json(Path(workdir) / 'config.json', cfg)
    report = {'workdir': workdir, 'gates': {}, 'metrics': {}}
    failures = []

    def gate(name, ok, detail):
        report['gates'][name] = {'pass': bool(ok), 'detail': detail}
        print(('[PASS] ' if ok else '[FAIL] ') + name + ': ' + json.dumps(detail, ensure_ascii=False))
        if not ok:
            failures.append(name)

    print('W28 acceptance workdir: %s' % workdir)

    # 0. Schema + seed.
    init_proc = subprocess.run(
        [sys.executable, str(SCRIPT), 'worker', 'init',
         str(Path(workdir) / 'config.json')],
        cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60)
    if init_proc.returncode != 0:
        print(init_proc.stdout)
        print(init_proc.stderr)
        return _finish(report, failures, workdir, fatal='init failed')

    # 1. Old snapshot reader first.
    reader, r_out, r_err = spawn_worker(workdir, 'reader')
    ready = False
    deadline = time.time() + 20
    while time.time() < deadline:
        if Path(cfg['reader_ready']).exists():
            ready = True
            break
        if reader.poll() is not None:
            break
        time.sleep(0.1)
    gate('reader_ready', ready, {'ready_file': Path(cfg['reader_ready']).exists()})
    if not ready:
        print(r_err.name and Path(r_err.name).read_text()[-2000:])
        return _finish(report, failures, workdir, fatal='reader did not take snapshot')

    # 2. Two parallel writer processes on the shared WAL database.
    wA, a_out, a_err = spawn_worker(workdir, 'writer', 'A')
    wB, b_out, b_err = spawn_worker(workdir, 'writer', 'B')
    start = time.time()
    kill_info = {'fired_at_seconds': None, 'alive_at_kill': {}}

    # A watchdog kills both writer processes with SIGKILL after a fixed
    # window. The writers loop until killed, so the drill is deterministic
    # even when the host is heavily oversubscribed by parallel jobs.
    def watchdog_kill():
        time.sleep(cfg['kill_delay_seconds'])
        kill_info['fired_at_seconds'] = round(time.time() - start, 3)
        for wid, proc in (('A', wA), ('B', wB)):
            alive = proc.poll() is None
            kill_info['alive_at_kill'][wid] = alive
            if alive:
                proc.send_signal(signal.SIGKILL)

    watchdog = threading.Thread(target=watchdog_kill, daemon=True)
    watchdog.start()
    for proc in (wA, wB):
        try:
            proc.wait(timeout=cfg['crash_deadline'])
        except subprocess.TimeoutExpired:
            proc.kill()
    watchdog.join(timeout=2)
    rcs = {'A': wA.returncode, 'B': wB.returncode}
    wall_seconds = round(time.time() - start, 3)
    for handle in (a_out, a_err, b_out, b_err, r_out, r_err):
        handle.close()
    report['metrics']['writer_kill_returncodes'] = rcs
    report['metrics']['writer_kill_info'] = kill_info
    report['metrics']['drill_wall_seconds'] = wall_seconds
    both_killed = (all(rc == -9 for rc in rcs.values()) and
                    all(kill_info['alive_at_kill'].values()))
    gate('writers_killed_abnormally', both_killed,
         {'returncodes': rcs, 'kill_delay_seconds': cfg['kill_delay_seconds'],
          'kill_info': kill_info, 'wall_seconds': wall_seconds})

    # Scanner for real concurrency failures in worker logs.
    log_problems = {}
    for wid, err_handle in (('A', a_err), ('B', b_err)):
        text = Path(err_handle.name).read_text(errors='replace') if err_handle.name else ''
        bad = [line for line in text.splitlines()
               if ('Traceback' in line or 'database is locked' in line or
                   'OperationalError' in line or 'BusyError' in line)]
        log_problems[wid] = bad[-5:]
    gate('writers_no_concurrency_errors',
         all(not lines for lines in log_problems.values()), log_problems)

    ledger = read_jsonl(cfg['ledger']['A']) + read_jsonl(cfg['ledger']['B'])
    report['metrics']['ledgered_formal_receipts'] = len(ledger)
    sync_bad = [r['receipt'] for r in ledger if r.get('wal_sync_delta', 0) < 1]
    gate('every_formal_commit_reached_wal_sync', not sync_bad,
         {'ledgered': len(ledger), 'without_sync': sync_bad[:10],
          'without_sync_count': len(sync_bad)})

    # 3. Fresh-process reopen + per-record reconciliation.
    reopen = subprocess.run(
        [sys.executable, str(SCRIPT), 'worker', 'reopen-drill',
         str(Path(workdir) / 'config.json')],
        cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60)
    if reopen.returncode != 0:
        print(reopen.stdout)
        print(reopen.stderr)
        gate('fresh_process_reopen', False, {'stderr': reopen.stderr[-1000:]})
    else:
        rd = read_json(cfg['reopen_drill'])
        reopened = set(rd['receipts'])
        missing = [r['receipt'] for r in ledger if r['receipt'] not in reopened]
        report['metrics']['reopen'] = {k: rd[k] for k in
                                       ('journal_mode', 'formal_count', 'temp_count',
                                        'open_query_seconds')}
        gate('wal_mode_after_reopen', rd['journal_mode'] == 'wal',
             {'journal_mode': rd['journal_mode']})
        gate('formal_receipts_visible_after_abnormal_restart', not missing,
             {'ledgered': len(ledger), 'reopened_formal': rd['formal_count'],
              'missing': missing[:20], 'missing_count': len(missing)})
        gate('reopen_fast_drill_db', rd['open_query_seconds'] < 2.0,
             {'open_query_seconds': rd['open_query_seconds']})

    # 4. Release the old snapshot reader and collect its verdict.
    Path(cfg['reader_release']).touch()
    try:
        reader.wait(timeout=20)
        reader_rc = reader.returncode
    except subprocess.TimeoutExpired:
        reader.kill()
        reader_rc = -9
    r_final = read_json(cfg['reader_final'], {})
    gate('old_snapshot_reader_unchanged',
         reader_rc == 0 and r_final.get('snapshot_unchanged') is True,
         {'returncode': reader_rc,
          'baseline': read_json(cfg['reader_baseline']),
          'final': {k: v for k, v in r_final.items() if k != 'observations'}})

    # 5. Root-cause contrast: legacy leak vs scoped fix.
    gap = subprocess.run(
        [sys.executable, str(SCRIPT), 'worker', 'gap',
         str(Path(workdir) / 'config.json')],
        cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60)
    gap_data = read_json(cfg['gap'], {})
    if gap.returncode != 0 and not gap_data:
        print(gap.stdout)
        print(gap.stderr[-2000:])
        gate('legacy_pattern_reproduces_missing_sync', False,
             {'worker_returncode': gap.returncode, 'stderr': gap.stderr[-1000:]})
        gate('scoped_full_pattern_syncs_formal', False,
             {'worker_returncode': gap.returncode})
    else:
        gate('legacy_pattern_reproduces_missing_sync',
             gap_data.get('bug_reproduced') is True, gap_data)
        gate('scoped_full_pattern_syncs_formal',
             gap_data.get('fix_syncs_formal_commit') is True, gap_data)

    # 5b. Decisive power-loss drill with the write-back crash VFS.
    powerloss = {}
    for pattern, expected_survive in (('legacy', False), ('fixed', True)):
        writer = subprocess.run(
            [sys.executable, str(SCRIPT), 'worker', 'powerloss-writer',
             str(Path(workdir) / 'config.json'), pattern],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120)
        reader = subprocess.run(
            [sys.executable, str(SCRIPT), 'worker', 'powerloss-reader',
             str(Path(workdir) / 'config.json'), pattern],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120)
        result = read_json(cfg['powerloss_' + pattern + '_result'], {})
        powerloss[pattern] = {'writer_rc': writer.returncode,
                             'reader_rc': reader.returncode, **result}
        if reader.returncode != 0 or not result:
            print(reader.stdout)
            print(reader.stderr[-2000:])
    report['metrics']['powerloss'] = powerloss
    legacy_receipts = powerloss.get('legacy', {}).get('receipts', [])
    fixed_receipts = powerloss.get('fixed', {}).get('receipts', [])
    gate('powerloss_legacy_temp_rule_loses_formal',
         legacy_receipts == [],
         {'receipts_after_restart': legacy_receipts,
          'writer_rc': powerloss.get('legacy', {}).get('writer_rc')})
    gate('powerloss_scoped_full_formal_survives',
         PL_FIXED_RECEIPT in fixed_receipts,
         {'receipts_after_restart': fixed_receipts,
          'writer_rc': powerloss.get('fixed', {}).get('writer_rc')})

    # 6. Throughput retention for temporary stats (interleaved comparison).
    bench = subprocess.run(
        [sys.executable, str(SCRIPT), 'worker', 'bench-compare',
         str(Path(workdir) / 'config.json')],
        cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=600)
    bench_data = read_json(cfg['bench_compare'], {})
    if bench.returncode != 0 or not bench_data:
        print(bench.stdout)
        print(bench.stderr[-2000:])
        gate('temp_stats_throughput_at_least_90pct', False,
             {'worker_returncode': bench.returncode,
              'stderr': bench.stderr[-1000:]})
    else:
        report['metrics']['throughput'] = bench_data
        ratio = bench_data.get('ratio_median', 0)
        gate('temp_stats_throughput_at_least_90pct',
             ratio >= GATE_THROUGHPUT_RATIO,
             {'ratio_median': ratio,
              'ratio_best': bench_data.get('ratio_best'),
              'base_median_tps': bench_data.get('base_median_tps'),
              'fixed_median_tps': bench_data.get('fixed_median_tps')})

    # 7. 32 MiB reopen budget.
    built = subprocess.run(
        [sys.executable, str(SCRIPT), 'worker', 'make32',
         str(Path(workdir) / 'config.json')],
        cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=300)
    if built.returncode != 0:
        print(built.stdout)
        print(built.stderr[-2000:])
        gate('build_32mib_db', False, {'stderr': built.stderr[-1000:]})
    else:
        big_built = read_json(cfg['big_built'])
        gate('build_32mib_db', big_built.get('bytes', 0) >= 32 * MIB, big_built)
        t_wall = time.perf_counter()
        reopen_big = subprocess.run(
            [sys.executable, str(SCRIPT), 'worker', 'reopen32',
             str(Path(workdir) / 'config.json')],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120)
        wall = round(time.perf_counter() - t_wall, 3)
        if reopen_big.returncode != 0:
            print(reopen_big.stdout)
            print(reopen_big.stderr[-2000:])
            gate('reopen_32mib_under_2s', False, {'stderr': reopen_big.stderr[-1000:]})
        else:
            big_reopen = read_json(cfg['big_reopen'])
            big_reopen['subprocess_wall_seconds'] = wall
            report['metrics']['big_reopen'] = big_reopen
            gate('reopen_32mib_under_2s',
                 big_reopen['open_query_seconds'] < GATE_REOPEN_SECONDS and
                 big_reopen['count'] == BIG_ROWS, big_reopen)

    return _finish(report, failures, workdir)


def _finish(report, failures, workdir, fatal=None):
    report['all_gates_passed'] = not failures and fatal is None
    report['failures'] = failures
    if fatal:
        report['fatal'] = fatal
    write_json(Path(workdir) / 'acceptance-report.json', report)
    print('\n================ W28 ACCEPTANCE REPORT ================')
    print(json.dumps(report['metrics'], ensure_ascii=False, indent=1))
    print('Gates: %d passed, %d failed: %s' %
          (len(report['gates']) - len(failures), len(failures), failures))
    print('Report: %s' % (Path(workdir) / 'acceptance-report.json'))
    print('W28 ACCEPTANCE:', 'PASS' if report['all_gates_passed'] else 'FAIL')
    return 0 if report['all_gates_passed'] else 1


def main(argv):
    if len(argv) >= 2 and argv[1] == 'worker':
        role = argv[2]
        cfg = read_json(argv[3])
        if role == 'init':
            return cmd_init(cfg)
        if role == 'reader':
            return cmd_reader(cfg)
        if role == 'writer':
            return cmd_writer(cfg, argv[4])
        if role == 'reopen-drill':
            return cmd_reopen_drill(cfg)
        if role == 'gap':
            return cmd_gap(cfg)
        if role == 'powerloss-writer':
            return cmd_powerloss_writer(cfg, argv[4])
        if role == 'powerloss-reader':
            return cmd_powerloss_reader(cfg, argv[4])
        if role == 'bench-compare':
            return cmd_bench_compare(cfg)
        if role == 'make32':
            return cmd_make_big(cfg)
        if role == 'reopen32':
            return cmd_reopen_big(cfg)
        raise SystemExit('unknown worker role: %s' % role)
    return run_acceptance()


if __name__ == '__main__':
    sys.exit(main(sys.argv))
