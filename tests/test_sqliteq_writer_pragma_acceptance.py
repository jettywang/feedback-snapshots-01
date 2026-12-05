"""后台 writer 的 PRAGMA 启动 / 暂停 / 重连验收演练。

任务 FB-20261205-WORK-58518
===========================

维护账本使用 Peewee 的 ``SqliteQueueDatabase``：非 SELECT 写入进入后台
Writer 线程的队列；Writer 每次建立连接时，Peewee 都会在
``SqliteDatabase._add_conn_hooks`` -> ``_set_pragmas`` 中，对*真实的那条
连接*应用配置的 PRAGMA。暂停会关闭 Writer 连接并重置线程本地状态，恢复时
Writer 会另建一条全新连接（见 ``playhouse/sqliteq.py`` 的 ``Writer.run`` /
``loop`` / ``wait_unpause``）。

值班侧已有“读连接”的 PRAGMA 验收；本模块补齐后台 Writer 自己的三段验收，
并把证据落盘：

1. 启动：Writer 首条连接在 Writer 线程内回读 ``foreign_keys`` /
   ``busy_timeout``，验收方再独立检查被记录的同一连接对象；随后的第一项
   写入必须落在同一条连接上（连接身份绑定）。
2. 暂停：暂停期间的写入按 sqliteq 现有队列约定以 ``WriterPaused`` 结束；
   验收检查只执行 ``PRAGMA`` 读语句，不提交任何业务值。
3. 重连：先让新连接应用一组不合格参数（模拟批准值未生效），恢复验收判定
   失败；闸门关闭不合格连接、拦截队列待办并给出处理结果；随后用正确参数
   再次恢复，验收通过，写入落盘，由全新读者核对行。

反例（``test_read_connection_standin_cannot_pass``）：读连接的 PRAGMA 可以
完全正确，但它不是 Writer 实际使用的连接；用读连接替身冒充 Writer 连接的
验收必须失败；参数不合格的替身同样必须被拒。

运行方式::

    .venv/bin/python -m pytest -q -o addopts= \\
        tests/test_sqliteq_writer_pragma_acceptance.py
    .venv/bin/python runtests.py test_sqliteq_writer_pragma_acceptance
    .venv/bin/python -m tests.test_sqliteq_writer_pragma_acceptance

证据默认写入 ``acceptance_evidence/sqliteq_writer_pragma_acceptance.json``。
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import sqlite3
import sys
import tempfile
import threading
import time
import traceback
import unittest
from pathlib import Path
from queue import Empty as QueueEmpty

import peewee
from peewee import CharField, DateTimeField, Model, SqliteDatabase, TextField
from playhouse.sqliteq import (
    PAUSE,
    QUERY,
    SHUTDOWN,
    UNPAUSE,
    ShutdownException,
    SqliteQueueDatabase,
    Writer,
    WriterPaused,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EVIDENCE_PATH = (
    REPO_ROOT / 'acceptance_evidence' / 'sqliteq_writer_pragma_acceptance.json'
)

CASE_ID = 'FB-20261205-WORK-58518'
PRAGMA_KEYS = ('foreign_keys', 'busy_timeout')

# 值班批准的本地安全参数（Peewee / SQLite 现有的两项 PRAGMA）。
APPROVED_PRAGMAS = {'foreign_keys': 1, 'busy_timeout': 5000}
# 演练“新连接实际设置与批准值不符”时注入的不合格参数。
FAULTY_PRAGMAS = {'foreign_keys': 0, 'busy_timeout': 123}

QUEUE_TIMEOUT = 30.0
CHECKPOINT_TIMEOUT = 30.0
WAIT_REPORT_TIMEOUT = 15.0
WAIT_STATE_TIMEOUT = 15.0


class WriterAcceptanceError(RuntimeError):
    """Writer 连接验收未通过：参数不符或连接身份未绑定。"""


class WriterConnectionRejected(WriterAcceptanceError):
    """恢复验收失败后，队列待办被验收闸门拦截的处理结果。"""

    def __init__(self, report):
        self.report = report
        detail = report.get('mismatches') or \
            report.get('verdict_detail', {}).get('mismatches') or []
        rendered = '; '.join(
            '%s: approved=%r actual=%r' % (m['pragma'], m['approved'], m['actual'])
            for m in detail
        ) or '新连接 PRAGMA 与批准值不符'
        super().__init__('Writer 新连接未通过 PRAGMA 验收，待办未在该连接执行: %s'
                         % rendered)


# ---------------------------------------------------------------------------
# 维护账本模型
# ---------------------------------------------------------------------------

_placeholder_db = SqliteDatabase(None)


class MaintenanceLedgerEntry(Model):
    """维护账本条目：本次验收演练的业务表。"""

    action = CharField(max_length=64)
    note = TextField(null=True)
    created_at = DateTimeField(default=_dt.datetime.now)

    class Meta:
        database = _placeholder_db
        table_name = 'maintenance_ledger_entry'


def create_ledger_schema(db_path: Path) -> None:
    """用独立的建表连接初始化临时库（含队列约定的 WAL）。"""
    setup_db = SqliteDatabase(
        str(db_path),
        pragmas=[
            ('journal_mode', 'wal'),
            ('foreign_keys', APPROVED_PRAGMAS['foreign_keys']),
            ('busy_timeout', APPROVED_PRAGMAS['busy_timeout']),
        ],
    )
    try:
        MaintenanceLedgerEntry.bind(setup_db)
        setup_db.create_tables([MaintenanceLedgerEntry], safe=True)
    finally:
        setup_db.close()


# ---------------------------------------------------------------------------
# PRAGMA 读取与验收判定
# ---------------------------------------------------------------------------

def read_pragmas(conn) -> dict:
    """在给定 DB-API 连接上回读两项受检 PRAGMA（只读检查，不写业务值）。"""
    cursor = conn.cursor()
    try:
        values = {}
        for key in PRAGMA_KEYS:
            row = cursor.execute('PRAGMA %s' % key).fetchone()
            values[key] = row[0] if row is not None else None
        return values
    finally:
        cursor.close()


def evaluate_pragmas(actual: dict, approved: dict = APPROVED_PRAGMAS):
    """比对实际值与批准值，返回 (是否全部符合, 不一致明细)。"""
    mismatches = []
    for key in PRAGMA_KEYS:
        expected = approved[key]
        observed = actual.get(key)
        if observed != expected:
            mismatches.append({
                'pragma': key,
                'approved': expected,
                'actual': observed,
            })
    return (not mismatches), mismatches


def inspect_connection(conn) -> dict:
    """记录一条连接的身份与它上面的实际 PRAGMA 参数。"""
    return {
        'conn_id': id(conn),
        'thread_ident': threading.get_ident(),
        'thread_name': threading.current_thread().name,
        'pragmas': read_pragmas(conn),
    }


def accept_writer_connection(inspected_conn, expected_writer_conn_id: int,
                              approved: dict = APPROVED_PRAGMAS) -> dict:
    """Writer 连接验收闸门：参数符合批准值 *且* 就是 Writer 实际连接。"""
    report = inspect_connection(inspected_conn)
    pragma_ok, mismatches = evaluate_pragmas(report['pragmas'], approved)
    binding_ok = id(inspected_conn) == expected_writer_conn_id
    report['pragma_ok'] = pragma_ok
    report['binding_ok'] = binding_ok
    report['mismatches'] = mismatches
    if not pragma_ok:
        raise WriterAcceptanceError(
            'PRAGMA 与批准值不符: %s' % json.dumps(mismatches, ensure_ascii=False))
    if not binding_ok:
        raise WriterAcceptanceError(
            '连接身份未绑定: 受检连接 id=%s（线程 %s）不是 Writer 实际连接 '
            'id=%s；读连接替身即使 PRAGMA 正确也不能通过 Writer 验收'
            % (report['conn_id'], report['thread_name'], expected_writer_conn_id))
    return report


def fetch_ledger_rows(conn) -> list:
    """从给定连接读取账本行（供读端 / 全新读者核对持久状态）。"""
    cursor = conn.cursor()
    try:
        cursor.execute(
            'SELECT id, action, note, created_at '
            'FROM maintenance_ledger_entry ORDER BY id')
        columns = [desc[0] for desc in cursor.description]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]
    finally:
        cursor.close()


# ---------------------------------------------------------------------------
# 可控队列控制点：验收闸门 + 带验收检查的 Writer / QueueDatabase
# ---------------------------------------------------------------------------

class AcceptanceGate:
    """演练线程与 Writer 线程之间的控制点（报告、裁决、状态、剖面脚本）。"""

    def __init__(self):
        self._cond = threading.Condition()
        self.state = 'created'
        self.pending_profile = 'approved'
        self.profile_sequence = []
        self.last_applied = None
        self.reports = {}
        self.report_events = {}
        self.verdict_events = {}
        self.verdicts = {}
        self.last_generation = None
        self.drains = []
        self.parked_after_rejection = threading.Event()
        self.writer_thread_ident = None
        self.writer_thread_name = None

    def set_state(self, state):
        with self._cond:
            self.state = state
            self._cond.notify_all()

    def wait_state(self, state, timeout=WAIT_STATE_TIMEOUT):
        deadline = time.monotonic() + timeout
        with self._cond:
            while self.state != state:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not self._cond.wait(remaining):
                    raise TimeoutError(
                        '等待控制点状态 %r 超时，当前状态=%r' % (state, self.state))
        return self.state

    def set_next_profile(self, profile):
        """指定下一条新建 Writer 连接应用的参数剖面。"""
        self.pending_profile = profile

    def consume_profile(self):
        profile = self.pending_profile
        self.pending_profile = 'approved'  # 一次性注入，默认回到批准值
        self.profile_sequence.append(profile)
        return profile

    def mark_writer_thread(self):
        self.writer_thread_ident = threading.get_ident()
        self.writer_thread_name = threading.current_thread().name

    def checkpoint(self, conn):
        """Writer 在每条（重新）连接建立后、处理队列前调用的验收点。"""
        with self._cond:
            generation = len(self.reports) + 1
            report_event = threading.Event()
            verdict_event = threading.Event()
            self.report_events[generation] = report_event
            self.verdict_events[generation] = verdict_event
        report = {
            'generation': generation,
            'conn_id': id(conn),
            'thread_ident': threading.get_ident(),
            'thread_name': threading.current_thread().name,
            'writer_read_pragmas': read_pragmas(conn),
        }
        self.reports[generation] = report
        self.last_generation = generation
        report_event.set()
        if not verdict_event.wait(CHECKPOINT_TIMEOUT):
            raise TimeoutError('Writer 等待验收裁决超时 generation=%s' % generation)
        return self.verdicts.get(generation)

    def wait_report(self, generation, timeout=WAIT_REPORT_TIMEOUT):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            event = self.report_events.get(generation)
            if event is not None and event.wait(0.2):
                return self.reports[generation]
            time.sleep(0.01)
        raise TimeoutError('等待 Writer 验收报告超时 generation=%s' % generation)

    def attach_report_data(self, generation, **data):
        self.reports[generation].update(data)

    def submit_verdict(self, generation, verdict, detail=None):
        self.verdicts[generation] = verdict
        if detail is not None:
            self.reports[generation]['verdict_detail'] = detail
        self.verdict_events[generation].set()

    def record_drain(self, drained):
        self.drains.append(drained)


class AcceptanceWriter(Writer):
    """在库存 Writer 生命周期上加“连接验收闸门”的后台 Writer。

    队列约定（QUERY/PAUSE/UNPAUSE/SHUTDOWN、AsyncCursor 回执、暂停时
    ``WriterPaused``）全部沿用 ``playhouse.sqliteq.Writer``；只在每条新连接
    建立后插入验收检查：未获批准则关闭不合格连接、排空并拦截待办，回到暂停
    等待状态，绝不把队列项放到不合格连接上执行。
    """

    def __init__(self, database, queue, gate):
        super().__init__(database, queue)
        self.gate = gate

    def run(self):
        conn = self.database.connection()
        self.gate.mark_writer_thread()
        try:
            # 启动建立的第一条连接同样必须先过验收点。
            conn = self._accept_new_connection(conn)
            while True:
                try:
                    if conn is None:  # 暂停后：等待 UNPAUSE
                        self.gate.set_state('waiting-unpause')
                        if not self.wait_unpause():
                            # 暂停期间到达的 QUERY 已按库存约定以 WriterPaused 回执。
                            continue
                        conn = self.database.connection()  # 恢复 => 全新连接
                        conn = self._accept_new_connection(conn)
                    else:
                        conn = self.loop(conn)
                except ShutdownException:
                    return
        finally:
            if conn is not None:
                self.database._close(conn)
                self.database._state.reset()

    def _accept_new_connection(self, conn):
        """新连接验收点：批准则放行进入队列循环；拒绝则关连接、拦待办并回到暂停。"""
        verdict = self.gate.checkpoint(conn)
        if verdict == 'approved':
            self.gate.set_state('running')
            return conn

        generation = self.gate.last_generation
        report = dict(self.gate.reports[generation])
        self.gate.set_state('rejected-closing')
        self.database._close(conn)
        self.database._state.reset()
        self._drain_after_rejection(report)
        self.gate.set_state('parked-after-rejection')
        self.gate.parked_after_rejection.set()
        return None

    def _drain_after_rejection(self, report):
        """验收失败后处理队列中的待办：不执行，按验收失败回执。"""
        drained = []
        while True:
            try:
                op, obj = self.queue.get_nowait()
            except QueueEmpty:
                break
            if op is QUERY:
                obj.set_result(None, WriterConnectionRejected(report))
                drained.append({'op': 'QUERY', 'sql': getattr(obj, 'sql', None)})
            elif op is SHUTDOWN:
                raise ShutdownException()
            else:
                if hasattr(obj, 'set'):
                    obj.set()
                op_name = {PAUSE: 'PAUSE', UNPAUSE: 'UNPAUSE'}.get(op, str(op))
                drained.append({'op': op_name})
        self.gate.record_drain(drained)


class LedgerQueueDatabase(SqliteQueueDatabase):
    """带连接留痕、参数剖面注入和验收 Writer 的队列数据库。"""

    def __init__(self, database, gate, **kwargs):
        self.gate = gate
        self.connection_log = []   # 本 DB 实例建立过的全部连接
        self.close_log = []        # 关闭记录
        self.execution_log = []    # Writer 真正执行 _execute 时的连接绑定记录
        super().__init__(database, **kwargs)

        original_execute = self._execute  # 库存 Parent.execute_sql 绑定方法
        db = self

        def tracked_execute(sql, params=None):
            conn = db._state.conn  # 调用线程（Writer 线程）的当前连接
            db.execution_log.append({
                'seq': len(db.execution_log) + 1,
                'sql': sql,
                'params': list(params) if params is not None else None,
                'conn_id': id(conn) if conn is not None else None,
                'thread_ident': threading.get_ident(),
                'thread_name': threading.current_thread().name,
            })
            return original_execute(sql, params)

        self._execute = tracked_execute

    def start(self):
        with self._qlock:
            if not self._is_stopped:
                return False

            def run_writer():
                AcceptanceWriter(self, self._write_queue, self.gate).run()

            self._writer = self._thread_helper.thread(run_writer)
            self._writer.start()
            self._is_stopped = False
            return True

    def _connect(self):
        conn = super()._connect()  # 内部已调用 _add_conn_hooks -> 本类 _set_pragmas
        record = {
            'seq': len(self.connection_log) + 1,
            'profile': self.gate.profile_sequence[-1]
            if self.gate.profile_sequence else None,
            'conn_id': id(conn),
            'thread_ident': threading.get_ident(),
            'thread_name': threading.current_thread().name,
            'observed_pragmas': read_pragmas(conn),
            '_conn': conn,
        }
        self.connection_log.append(record)
        return conn

    def _close(self, conn):
        self.close_log.append({
            'conn_id': id(conn),
            'thread_ident': threading.get_ident(),
            'thread_name': threading.current_thread().name,
        })
        return super()._close(conn)

    def _set_pragmas(self, conn):
        # 控制点：按演练剖面在“真实新连接”上应用 PRAGMA。
        profile = self.gate.consume_profile()
        values = dict(FAULTY_PRAGMAS) if profile == 'faulty' else dict(APPROVED_PRAGMAS)
        cursor = conn.cursor()
        try:
            cursor.execute('PRAGMA journal_mode = wal;')  # 队列库约定
            for key, value in values.items():
                cursor.execute('PRAGMA %s = %s;' % (key, value))
        finally:
            cursor.close()
        self.gate.last_applied = {'profile': profile, 'pragmas': values}


# ---------------------------------------------------------------------------
# 读连接替身反例控制
# ---------------------------------------------------------------------------

def run_standin_control(db_path: Path) -> dict:
    """单独演练：读连接替身 / 不合格替身都不能通过 Writer 验收。"""
    create_ledger_schema(db_path)

    # 值班的普通读连接：参数完全符合批准值。
    read_db = SqliteDatabase(
        str(db_path),
        pragmas=[('foreign_keys', APPROVED_PRAGMAS['foreign_keys']),
                 ('busy_timeout', APPROVED_PRAGMAS['busy_timeout'])],
    )
    read_conn = read_db.connection()
    read_report = inspect_connection(read_conn)
    read_pragma_ok, read_mismatches = evaluate_pragmas(read_report['pragmas'])

    gate = AcceptanceGate()
    qdb = LedgerQueueDatabase(
        str(db_path), gate=gate, autostart=False,
        pragmas={'foreign_keys': APPROVED_PRAGMAS['foreign_keys'],
                 'busy_timeout': APPROVED_PRAGMAS['busy_timeout']},
        results_timeout=QUEUE_TIMEOUT,
    )
    controls = []
    try:
        qdb.start()
        writer_report = gate.wait_report(1)
        writer_record = qdb.connection_log[0]
        independent = read_pragmas(writer_record['_conn'])
        ok, mismatches = evaluate_pragmas(independent)
        gate.attach_report_data(1, acceptance_read_pragmas=independent,
                                mismatches=mismatches)
        gate.submit_verdict(1, 'approved' if ok else 'rejected')
        gate.wait_state('running')
        writer_conn_id = writer_report['conn_id']

        # 反例 A：拿值班读连接冒充 Writer 连接（其 PRAGMA 全部正确）。
        try:
            accept_writer_connection(read_conn, writer_conn_id)
        except WriterAcceptanceError as exc:
            controls.append({
                'name': 'read-connection-standin',
                'standin_conn_id': id(read_conn),
                'writer_conn_id': writer_conn_id,
                'pragma_report': read_report['pragmas'],
                'pragma_matches': read_pragma_ok and not read_mismatches,
                'binding_matches': id(read_conn) == writer_conn_id,
                'verdict': 'REJECTED',
                'error': str(exc),
            })
        else:
            controls.append({
                'name': 'read-connection-standin',
                'verdict': 'ACCEPTED',
                'error': '读连接替身竟然通过了 Writer 验收（严重）',
            })

        # 反例 B：参数不合格的假 Writer 连接。
        fake_conn = sqlite3.connect(str(db_path), timeout=10)
        try:
            fake_cursor = fake_conn.cursor()
            fake_cursor.execute('PRAGMA foreign_keys = 0;')
            fake_cursor.execute('PRAGMA busy_timeout = 10;')
            fake_cursor.close()
            fake_report = inspect_connection(fake_conn)
            fake_ok, fake_mismatches = evaluate_pragmas(fake_report['pragmas'])
            try:
                accept_writer_connection(fake_conn, writer_conn_id)
            except WriterAcceptanceError as exc:
                controls.append({
                    'name': 'faulty-pragma-standin',
                    'standin_conn_id': id(fake_conn),
                    'writer_conn_id': writer_conn_id,
                    'pragma_report': fake_report['pragmas'],
                    'pragma_matches': fake_ok,
                    'mismatches': fake_mismatches,
                    'binding_matches': id(fake_conn) == writer_conn_id,
                    'verdict': 'REJECTED',
                    'error': str(exc),
                })
            else:
                controls.append({
                    'name': 'faulty-pragma-standin',
                    'verdict': 'ACCEPTED',
                    'error': '不合格替身竟然通过了验收（严重）',
                })
        finally:
            fake_conn.close()

        # 正例对照：真正的 Writer 连接应当通过同一道验收。
        real_report = accept_writer_connection(writer_record['_conn'],
                                              writer_conn_id)
        real_accepted = bool(real_report['pragma_ok'] and real_report['binding_ok'])
    finally:
        qdb.stop()
        read_db.close()

    return {
        'read_side': read_report,
        'read_pragma_matches': read_pragma_ok and not read_mismatches,
        'writer_conn_id': qdb.connection_log[0]['conn_id'],
        'writer_thread': {'ident': gate.writer_thread_ident,
                          'name': gate.writer_thread_name},
        'controls': controls,
        'real_writer_connection_accepted': real_accepted,
    }


# ---------------------------------------------------------------------------
# 主演练：一次写入 -> 暂停请求 -> 不合格恢复 -> 成功恢复
# ---------------------------------------------------------------------------

INSERT_LEDGER_SQL = (
    'INSERT INTO maintenance_ledger_entry '
    '(action, note, created_at) VALUES (?, ?, ?)'
)


def run_rehearsal(db_path: Path, evidence_path: Path | None = None,
                   emit=None) -> dict:
    emit = emit or (lambda message: None)
    started = time.monotonic()
    events = []
    assertions = []

    def log(phase, event, **detail):
        item = {'t_seconds': round(time.monotonic() - started, 3),
                'phase': phase, 'event': event}
        item.update(detail)
        events.append(item)
        emit('[%7.3fs] %-10s %s %s' % (
            item['t_seconds'], phase, event,
            '' if not detail else json.dumps(detail, ensure_ascii=False,
                                             default=str)))

    def expect(name, condition, detail=''):
        assertions.append({'name': name, 'ok': bool(condition), 'detail': detail})
        if not condition:
            raise AssertionError('验收断言失败 %s: %s' % (name, detail))

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    create_ledger_schema(db_path)
    log('setup', '临时库与账本表就绪', db=str(db_path))

    # --- 读端：值班既有读连接的 PRAGMA 验收 --------------------------------
    read_db = SqliteDatabase(
        str(db_path),
        pragmas=[('foreign_keys', APPROVED_PRAGMAS['foreign_keys']),
                 ('busy_timeout', APPROVED_PRAGMAS['busy_timeout'])],
    )
    read_conn = read_db.connection()
    read_report = inspect_connection(read_conn)
    read_ok, read_mismatches = evaluate_pragmas(read_report['pragmas'])
    expect('读连接 PRAGMA 符合批准值', read_ok, read_mismatches)
    log('read-side', '值班读连接 PRAGMA 验收通过',
        conn_id=read_report['conn_id'], pragmas=read_report['pragmas'],
        thread=read_report['thread_name'])
    rows_at_start = fetch_ledger_rows(read_conn)
    expect('演练开始时账本为空', rows_at_start == [], rows_at_start)
    row_snapshots = [{'phase': 'before-first-write', 'rows': rows_at_start}]

    # --- 后台 Writer 启动验收 ----------------------------------------------
    gate = AcceptanceGate()
    qdb = LedgerQueueDatabase(
        str(db_path), gate=gate, autostart=False,
        pragmas={'foreign_keys': APPROVED_PRAGMAS['foreign_keys'],
                 'busy_timeout': APPROVED_PRAGMAS['busy_timeout']},
        results_timeout=QUEUE_TIMEOUT,
    )
    MaintenanceLedgerEntry.bind(qdb)
    qdb.start()
    log('writer-start', '后台 Writer 线程已启动')

    gen1 = gate.wait_report(1)
    rec1 = qdb.connection_log[0]
    ind1 = read_pragmas(rec1['_conn'])
    ok1, mm1 = evaluate_pragmas(ind1)
    writer_read1 = gen1['writer_read_pragmas']
    expect('启动连接 Writer 线程回读参数符合批准值',
           evaluate_pragmas(writer_read1)[0], writer_read1)
    expect('启动连接验收方独立复核符合批准值', ok1, mm1)
    expect('启动报告连接与连接留痕一致', gen1['conn_id'] == rec1['conn_id'])
    gate.attach_report_data(1, acceptance_read_pragmas=ind1, mismatches=mm1)
    gate.submit_verdict(1, 'approved' if ok1 else 'rejected')
    gate.wait_state('running')
    log('writer-start', '启动验收通过，Writer 进入队列处理',
        writer_conn_id=gen1['conn_id'], writer_pragmas=writer_read1,
        acceptance_pragmas=ind1, profile=rec1['profile'])

    # 节拍一：可控控制点下的第一次业务写入。
    baseline = MaintenanceLedgerEntry.create(
        action='startup-baseline',
        note='启动验收通过后，Writer 实际连接上的第一项账本写入',
    )
    baseline_exec = qdb.execution_log[-1]
    expect('首次写入返回主键', baseline.id is not None, baseline.id)
    expect('首次写入执行在刚通过检查的连接上',
           baseline_exec['conn_id'] == gen1['conn_id'],
           {'write_conn_id': baseline_exec['conn_id'],
            'inspected_conn_id': gen1['conn_id']})
    expect('首次写入由 Writer 线程执行',
           baseline_exec['thread_ident'] == gate.writer_thread_ident,
           {'exec_thread': baseline_exec['thread_name'],
            'writer_thread': gate.writer_thread_name})
    rows_after_baseline = fetch_ledger_rows(read_conn)
    row_snapshots.append({'phase': 'after-first-write', 'rows': rows_after_baseline})
    expect('读端能看到首次写入的行',
           [r['action'] for r in rows_after_baseline] == ['startup-baseline'],
           rows_after_baseline)
    log('first-write', '第一次写入完成并被读端看到',
        row_id=baseline.id, executed_conn_id=baseline_exec['conn_id'],
        binding_match=baseline_exec['conn_id'] == gen1['conn_id'])

    gen_evidence = [{
        'generation': 1,
        'role': 'startup-approved',
        'profile': rec1['profile'],
        'connection_id': gen1['conn_id'],
        'writer_thread': {'ident': gen1['thread_ident'],
                          'name': gen1['thread_name']},
        'applied_pragmas': gate.last_applied['pragmas'],
        'writer_read_pragmas': writer_read1,
        'acceptance_read_pragmas': ind1,
        'mismatches': mm1,
        'verdict': 'approved',
        'next_write': {
            'action': 'startup-baseline',
            'model': 'MaintenanceLedgerEntry.create',
            'sql': baseline_exec['sql'],
            'executed_connection_id': baseline_exec['conn_id'],
            'binding_match': baseline_exec['conn_id'] == gen1['conn_id'],
            'row_id': baseline.id,
        },
    }]

    # --- 暂停：关闭 Writer 连接，暂停期间的请求按队列约定结束 ---------------
    qdb.pause()
    expect('暂停后旧 Writer 连接已关闭留痕',
           any(c['conn_id'] == gen1['conn_id'] for c in qdb.close_log),
           qdb.close_log)
    log('pause', 'Writer 已暂停并关闭启动连接',
        closed_conn_ids=[c['conn_id'] for c in qdb.close_log])

    paused_outcome = {'action': 'paused-request', 'raised': None, 'message': None}
    try:
        MaintenanceLedgerEntry.create(
            action='paused-request',
            note='暂停期间到达的请求，按 sqliteq 约定应以 WriterPaused 结束',
        )
    except WriterPaused as exc:
        paused_outcome['raised'] = type(exc).__name__
        paused_outcome['message'] = str(exc)
    expect('暂停期间写入以现有队列约定 WriterPaused 结束',
           paused_outcome['raised'] == 'WriterPaused', paused_outcome)
    rows_during_pause = fetch_ledger_rows(read_conn)
    row_snapshots.append({'phase': 'during-pause', 'rows': rows_during_pause})
    expect('暂停期间失败请求未提交业务值，账本仍只有首行',
           [r['action'] for r in rows_during_pause] == ['startup-baseline'],
           rows_during_pause)
    log('pause', '暂停期间请求按队列约定结束', outcome=paused_outcome['raised'])

    # --- 节拍三：一次设置不合格的恢复 + 待办处理结果 -----------------------
    gate.set_next_profile('faulty')
    qdb.unpause()  # 库存 API：Writer 取出 UNPAUSE 后即回执，随后另建新连接
    gen2 = gate.wait_report(2)
    rec2 = qdb.connection_log[1]
    ind2 = read_pragmas(rec2['_conn'])  # 验收方独立复核新连接真实设置
    ok2, mm2 = evaluate_pragmas(ind2)
    expect('演练注入确实造成参数不符', not ok2 and len(mm2) == 2, mm2)
    expect('Writer 线程回读同样观察到不符',
           not evaluate_pragmas(gen2['writer_read_pragmas'])[0],
           gen2['writer_read_pragmas'])

    # 新连接已停在验收点（尚未处理队列）：此刻放入一项待办写入。
    pending_params = ['bad-resume-pending',
                      '不合格恢复窗口中的待办，必须被拦截',
                      _dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')]
    pending_cursor = qdb.execute_sql(INSERT_LEDGER_SQL, pending_params,
                                     timeout=QUEUE_TIMEOUT)
    log('bad-resume', '不合格新连接已建立，待办已入队等待验收裁决',
        new_conn_id=gen2['conn_id'], actual_pragmas=ind2, mismatches=mm2)

    gate.attach_report_data(2, acceptance_read_pragmas=ind2, mismatches=mm2)
    gate.submit_verdict(2, 'rejected',
                        detail={'reason': '新连接实际 PRAGMA 与批准值不符'})
    expect('Writer 完成不合格连接关闭与待办排空',
           gate.parked_after_rejection.wait(WAIT_STATE_TIMEOUT),
           'state=%s' % gate.state)

    pending_result = {'sql': INSERT_LEDGER_SQL, 'params': pending_params}
    try:
        pending_cursor.fetchone()
    except WriterConnectionRejected as exc:
        pending_result.update({
            'outcome': 'rejected',
            'error_type': type(exc).__name__,
            'error': str(exc),
            'mismatches': exc.report.get('mismatches', mm2),
            'committed': False,
        })
    else:
        pending_result.update({'outcome': 'committed-unexpectedly',
                               'committed': True})
    expect('待办在不合格连接上被拦截并给出处理结果',
           pending_result['outcome'] == 'rejected'
           and pending_result['error_type'] == 'WriterConnectionRejected',
           pending_result)
    expect('验收失败后不合格连接已关闭',
           any(c['conn_id'] == gen2['conn_id'] for c in qdb.close_log),
           qdb.close_log)
    expect('闸门记录了待办排空处理',
           any(d and d[0].get('op') == 'QUERY' for d in gate.drains),
           gate.drains)

    # 失败恢复后 Writer 应回到暂停等待；再发请求仍按 WriterPaused 结束。
    parked_probe = {'raised': None}
    try:
        MaintenanceLedgerEntry.create(
            action='after-failed-resume-probe',
            note='失败恢复后 Writer 仍处于暂停等待的探针',
        )
    except WriterPaused as exc:
        parked_probe['raised'] = type(exc).__name__
    expect('恢复失败后 Writer 未放行写入（仍按暂停约定拒绝）',
           parked_probe['raised'] == 'WriterPaused', parked_probe)

    rows_after_bad_resume = fetch_ledger_rows(read_conn)
    row_snapshots.append({'phase': 'after-failed-resume',
                          'rows': rows_after_bad_resume})
    expect('不合格恢复及其待办均未产生业务行',
           [r['action'] for r in rows_after_bad_resume] == ['startup-baseline'],
           rows_after_bad_resume)
    log('bad-resume', '恢复验收失败，待办被拦截，Writer 回到暂停',
        decision='rejected', pending=pending_result['outcome'],
        parked_probe=parked_probe['raised'])

    gen_evidence.append({
        'generation': 2,
        'role': 'failed-reconnect-rejected',
        'profile': rec2['profile'],
        'connection_id': gen2['conn_id'],
        'writer_thread': {'ident': gen2['thread_ident'],
                          'name': gen2['thread_name']},
        'applied_pragmas': gate.last_applied['pragmas'],
        'writer_read_pragmas': gen2['writer_read_pragmas'],
        'acceptance_read_pragmas': ind2,
        'mismatches': mm2,
        'verdict': 'rejected',
        'resume_failure_observed': True,
        'pending_todo': pending_result,
        'post_rejection_probe': parked_probe,
        'drain_records': gate.drains[-1] if gate.drains else None,
    })

    # --- 节拍四：用正确设置再次恢复并成功写入 -------------------------------
    gate.set_next_profile('approved')
    qdb.unpause()
    gen3 = gate.wait_report(3)
    rec3 = qdb.connection_log[2]
    ind3 = read_pragmas(rec3['_conn'])
    ok3, mm3 = evaluate_pragmas(ind3)
    writer_read3 = gen3['writer_read_pragmas']
    expect('再次恢复的新连接参数符合批准值（Writer 回读）',
           evaluate_pragmas(writer_read3)[0], writer_read3)
    expect('再次恢复的新连接参数符合批准值（验收独立复核）', ok3, mm3)
    expect('第三次连接身份与留痕一致', gen3['conn_id'] == rec3['conn_id'])
    gate.attach_report_data(3, acceptance_read_pragmas=ind3, mismatches=mm3)
    gate.submit_verdict(3, 'approved')
    gate.wait_state('running')
    log('good-resume', '正确参数恢复验收通过',
        writer_conn_id=gen3['conn_id'], pragmas=ind3)

    recovered = MaintenanceLedgerEntry.create(
        action='good-resume-write',
        note='用正确设置再次恢复后，新 Writer 连接上的第一项写入',
    )
    recovered_exec = qdb.execution_log[-1]
    expect('恢复后写入返回主键', recovered.id is not None, recovered.id)
    expect('恢复后写入执行在刚通过检查的新连接上',
           recovered_exec['conn_id'] == gen3['conn_id'],
           {'write_conn_id': recovered_exec['conn_id'],
            'inspected_conn_id': gen3['conn_id']})
    rows_after_good_resume = fetch_ledger_rows(read_conn)
    row_snapshots.append({'phase': 'after-successful-resume',
                          'rows': rows_after_good_resume})
    expect('成功恢复后读端看到两行且顺序正确',
           [r['action'] for r in rows_after_good_resume]
           == ['startup-baseline', 'good-resume-write'],
           rows_after_good_resume)
    log('good-resume', '恢复后写入落盘并被读端看到',
        row_id=recovered.id, executed_conn_id=recovered_exec['conn_id'],
        binding_match=recovered_exec['conn_id'] == gen3['conn_id'])

    gen_evidence.append({
        'generation': 3,
        'role': 'approved-reconnect',
        'profile': rec3['profile'],
        'connection_id': gen3['conn_id'],
        'writer_thread': {'ident': gen3['thread_ident'],
                          'name': gen3['thread_name']},
        'applied_pragmas': gate.last_applied['pragmas'],
        'writer_read_pragmas': writer_read3,
        'acceptance_read_pragmas': ind3,
        'mismatches': mm3,
        'verdict': 'approved',
        'next_write': {
            'action': 'good-resume-write',
            'model': 'MaintenanceLedgerEntry.create',
            'sql': recovered_exec['sql'],
            'executed_connection_id': recovered_exec['conn_id'],
            'binding_match': recovered_exec['conn_id'] == gen3['conn_id'],
            'row_id': recovered.id,
        },
    })

    # --- 全新读者：独立连接核对持久化的行 -----------------------------------
    new_reader = sqlite3.connect(str(db_path), timeout=10)
    try:
        new_reader_report = inspect_connection(new_reader)
        new_rows = fetch_ledger_rows(new_reader)
    finally:
        new_reader.close()
    expect('全新读者看到且仅看到两条已批准写入的行',
           [r['action'] for r in new_rows]
           == ['startup-baseline', 'good-resume-write'], new_rows)
    log('new-reader', '全新读者核对到持久行', rows=new_rows,
        reader_conn_id=new_reader_report['conn_id'])

    read_final_rows = fetch_ledger_rows(read_conn)

    # --- 反例：读连接替身单独检查 -------------------------------------------
    standin = run_standin_control(db_path.parent / 'standin_ledger.db')
    read_ctrl = next(c for c in standin['controls']
                     if c['name'] == 'read-connection-standin')
    faulty_ctrl = next(c for c in standin['controls']
                       if c['name'] == 'faulty-pragma-standin')
    expect('读连接替身被 Writer 验收拒绝（身份不绑定）',
           read_ctrl['verdict'] == 'REJECTED'
           and read_ctrl['pragma_matches'] is True
           and read_ctrl['binding_matches'] is False,
           read_ctrl)
    expect('参数不合格替身被拒绝',
           faulty_ctrl['verdict'] == 'REJECTED'
           and faulty_ctrl['pragma_matches'] is False, faulty_ctrl)
    expect('真正 Writer 连接通过同一道验收',
           standin['real_writer_connection_accepted'] is True, standin)
    log('standin-control', '读连接替身反例演练完成',
        read_standin=read_ctrl['verdict'],
        faulty_standin=faulty_ctrl['verdict'])

    # --- 收尾：停止 Writer，关闭读连接 --------------------------------------
    qdb.stop()
    read_db.close()
    log('teardown', 'Writer 已停止，读连接已关闭')

    overall = 'PASS' if all(item['ok'] for item in assertions) else 'FAIL'
    evidence = {
        'case_id': CASE_ID,
        'title': 'SqliteQueueDatabase 后台 writer 启动/暂停/重连 PRAGMA 验收演练',
        'generated_at': _dt.datetime.now().isoformat(timespec='seconds'),
        'environment': {
            'python': sys.version.split()[0],
            'sqlite': sqlite3.sqlite_version,
            'peewee': getattr(peewee, '__version__', 'unknown'),
        },
        'temp_db_path': str(db_path),
        'approved_pragmas': APPROVED_PRAGMAS,
        'faulty_pragmas_injection': FAULTY_PRAGMAS,
        'check_scope': {
            'pragma_keys': list(PRAGMA_KEYS),
            'read_check_is_read_only': True,
            'note': '验收检查只执行 PRAGMA 读语句；业务值仅来自账本写入节拍。',
        },
        'read_side': {
            'role': 'duty-read-connection',
            'database_class': 'peewee.SqliteDatabase',
            'connection_id': read_report['conn_id'],
            'thread': {'ident': read_report['thread_ident'],
                       'name': read_report['thread_name']},
            'parameters': read_report['pragmas'],
            'pragma_matches_approved': read_ok,
            'row_snapshots': row_snapshots,
            'final_rows': read_final_rows,
        },
        'writer_side': {
            'database_class': 'tests.test_sqliteq_writer_pragma_acceptance.'
                              'LedgerQueueDatabase',
            'writer_class': 'AcceptanceWriter(playhouse.sqliteq.Writer)',
            'writer_thread': {'ident': gate.writer_thread_ident,
                              'name': gate.writer_thread_name},
            'connection_lifecycle': [
                {'seq': r['seq'], 'profile': r['profile'],
                 'connection_id': r['conn_id'],
                 'thread': r['thread_name'],
                 'observed_pragmas': r['observed_pragmas']}
                for r in qdb.connection_log
            ],
            'close_log': qdb.close_log,
            'execute_binding_log': qdb.execution_log,
        },
        'writer_generations': gen_evidence,
        'pause_phase': {
            'pause_returned': True,
            'paused_request': paused_outcome,
            'convention': 'playhouse.sqliteq.Writer.wait_unpause 对暂停期间 '
                          'QUERY 回执 WriterPaused',
            'rows_after_pause': rows_during_pause,
        },
        'new_reader': {
            'reader': 'fresh sqlite3.connect (independent new reader)',
            'connection_id': new_reader_report['conn_id'],
            'observed_pragmas': new_reader_report['pragmas'],
            'rows': new_rows,
            'row_actions': [r['action'] for r in new_rows],
        },
        'standin_negative_control': standin,
        'timeline': events,
        'assertions': assertions,
        'overall': overall,
    }

    if evidence_path is not None:
        evidence_path = Path(evidence_path)
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        evidence_path.write_text(
            json.dumps(evidence, ensure_ascii=False, indent=2, default=str),
            encoding='utf-8')
        emit('证据已保存: %s' % evidence_path)
    return evidence


# ---------------------------------------------------------------------------
# 验收用例（pytest 与仓库 runtests.py / unittest 均可收集）
# ---------------------------------------------------------------------------

class TestSqliteqWriterPragmaAcceptance(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory(prefix='pw-writer-accept-')
        self.tmp_path = Path(self._tmpdir.name)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_full_writer_lifecycle_rehearsal(self):
        evidence = run_rehearsal(
            self.tmp_path / 'maintenance_ledger.db',
            evidence_path=DEFAULT_EVIDENCE_PATH,
        )
        self.assertEqual(evidence['overall'], 'PASS', [
            a for a in evidence['assertions'] if not a['ok']])

        saved = json.loads(DEFAULT_EVIDENCE_PATH.read_text(encoding='utf-8'))
        self.assertEqual(saved['overall'], 'PASS')

        generations = {g['generation']: g for g in evidence['writer_generations']}
        self.assertEqual(generations[1]['verdict'], 'approved')
        self.assertTrue(generations[1]['next_write']['binding_match'])
        self.assertEqual(generations[2]['verdict'], 'rejected')
        self.assertEqual(generations[2]['pending_todo']['outcome'], 'rejected')
        self.assertEqual(generations[2]['pending_todo']['error_type'],
                         'WriterConnectionRejected')
        self.assertEqual(generations[3]['verdict'], 'approved')
        self.assertTrue(generations[3]['next_write']['binding_match'])

        self.assertEqual(
            evidence['pause_phase']['paused_request']['raised'], 'WriterPaused')
        self.assertEqual(evidence['new_reader']['row_actions'],
                         ['startup-baseline', 'good-resume-write'])

        standin = evidence['standin_negative_control']
        read_ctrl = next(c for c in standin['controls']
                         if c['name'] == 'read-connection-standin')
        self.assertEqual(read_ctrl['verdict'], 'REJECTED')
        self.assertTrue(read_ctrl['pragma_matches'])
        self.assertFalse(read_ctrl['binding_matches'])
        self.assertTrue(standin['real_writer_connection_accepted'])

        # 三次 Writer 连接身份互不相同（暂停/失败恢复确实另建连接）。
        conn_ids = [g['connection_id'] for g in evidence['writer_generations']]
        self.assertEqual(len(set(conn_ids)), 3)

    def test_read_connection_standin_cannot_pass(self):
        control = run_standin_control(self.tmp_path / 'standin_ledger.db')
        by_name = {c['name']: c for c in control['controls']}
        self.assertEqual(by_name['read-connection-standin']['verdict'], 'REJECTED')
        self.assertTrue(by_name['read-connection-standin']['pragma_matches'])
        self.assertFalse(by_name['read-connection-standin']['binding_matches'])
        self.assertEqual(by_name['faulty-pragma-standin']['verdict'], 'REJECTED')
        self.assertFalse(by_name['faulty-pragma-standin']['pragma_matches'])
        self.assertTrue(control['real_writer_connection_accepted'])

    def test_pragma_evaluation_detects_each_approved_value(self):
        ok, mismatches = evaluate_pragmas(APPROVED_PRAGMAS)
        self.assertTrue(ok)
        self.assertEqual(mismatches, [])

        bad = dict(APPROVED_PRAGMAS)
        bad['foreign_keys'] = 0
        ok, mismatches = evaluate_pragmas(bad)
        self.assertFalse(ok)
        self.assertEqual([m['pragma'] for m in mismatches], ['foreign_keys'])

        bad = dict(APPROVED_PRAGMAS)
        bad['busy_timeout'] = 123
        ok, mismatches = evaluate_pragmas(bad)
        self.assertFalse(ok)
        self.assertEqual([m['pragma'] for m in mismatches], ['busy_timeout'])


# ---------------------------------------------------------------------------
# 直接运行入口：演练并保存证据
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        description='SqliteQueueDatabase Writer PRAGMA 启动/暂停/重连验收演练')
    parser.add_argument('--evidence', type=Path,
                        default=DEFAULT_EVIDENCE_PATH,
                        help='JSON 证据输出路径')
    parser.add_argument('--db-dir', type=Path, default=None,
                        help='临时数据库目录（默认在系统临时目录新建）')
    args = parser.parse_args(argv)

    db_dir = args.db_dir or Path(tempfile.mkdtemp(prefix='sqliteq-writer-accept-'))
    db_path = db_dir / 'maintenance_ledger.db'
    try:
        evidence = run_rehearsal(db_path, evidence_path=args.evidence, emit=print)
    except Exception:
        traceback.print_exc()
        print('\n演练失败，临时数据库保留在: %s' % db_path, file=sys.stderr)
        return 1

    print('\n==== 验收结论: %s ====' % evidence['overall'])
    print('证据文件: %s' % args.evidence)
    print('临时数据库: %s' % db_path)
    print('读端连接 id=%s 参数=%s' % (
        evidence['read_side']['connection_id'],
        evidence['read_side']['parameters']))
    for gen in evidence['writer_generations']:
        print('Writer 第%s代连接 id=%s 剖面=%s 裁决=%s' % (
            gen['generation'], gen['connection_id'], gen['profile'],
            gen['verdict']))
    print('新读者看到的行: %s' % evidence['new_reader']['row_actions'])
    return 0 if evidence['overall'] == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
