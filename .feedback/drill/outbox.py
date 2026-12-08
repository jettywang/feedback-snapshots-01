'''SQLite outbox that makes every publish request independently checkable.

One database per sender keeps the shared virtiofs worktree free of cross-host
write contention. A row is the durable record of one business id; its state is
the answer the request receives, so a process killed before the staging confirm
can be replayed and settled instead of lost or double-counted.
ever_returned keeps the first-pass return visible after a later replay confirms.
'''
from __future__ import annotations

import sqlite3
import time

STATE_PENDING = 'pending'
STATE_INFLIGHT = 'inflight'
STATE_CONFIRMED = 'confirmed'
STATE_RETURNED = 'returned'
STATE_NACKED = 'nacked'

TERMINAL = (STATE_CONFIRMED, STATE_RETURNED, STATE_NACKED)


class Outbox:

    def __init__(self, path: str) -> None:
        self.conn = sqlite3.connect(path, timeout=30)
        self.conn.execute('PRAGMA journal_mode=WAL')
        self.conn.execute('PRAGMA synchronous=FULL')
        self.conn.execute('''
            CREATE TABLE IF NOT EXISTS publishes (
                biz_id        TEXT PRIMARY KEY,
                sender        TEXT NOT NULL,
                role          TEXT NOT NULL DEFAULT '',
                batch_no      INTEGER NOT NULL,
                routing_key   TEXT NOT NULL,
                body          BLOB NOT NULL,
                state         TEXT NOT NULL,
                ever_returned INTEGER NOT NULL DEFAULT 0,
                attempts      INTEGER NOT NULL DEFAULT 0,
                updated_at    REAL NOT NULL,
                detail        TEXT NOT NULL DEFAULT ''
            )''')
        self.conn.commit()

    def add_pending(self, biz_id: str, sender: str, role: str, batch_no: int,
                    routing_key: str, body: bytes) -> None:
        self.conn.execute(
            '''INSERT OR IGNORE INTO publishes
               (biz_id, sender, role, batch_no, routing_key, body, state,
                attempts, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)''',
            (biz_id, sender, role, batch_no, routing_key, body,
             STATE_PENDING, time.time()))
        self.conn.commit()

    def next_work(self) -> list[sqlite3.Row]:
        self.conn.row_factory = sqlite3.Row
        return self.conn.execute(
            '''SELECT * FROM publishes
               WHERE state IN (?, ?) ORDER BY batch_no''',
            (STATE_PENDING, STATE_INFLIGHT)).fetchall()

    def mark_inflight(self, biz_id: str) -> None:
        self.conn.execute(
            '''UPDATE publishes SET state=?, attempts=attempts+1, updated_at=?
               WHERE biz_id=? AND state IN (?, ?)''',
            (STATE_INFLIGHT, time.time(), biz_id, STATE_PENDING,
             STATE_INFLIGHT))
        self.conn.commit()

    def mark_terminal(self, biz_id: str, state: str, detail: str) -> None:
        if state not in TERMINAL:
            raise ValueError(f'not a terminal state: {state}')
        if state == STATE_RETURNED:
            self.conn.execute(
                '''UPDATE publishes SET state=?, ever_returned=1, detail=?,
                   updated_at=? WHERE biz_id=?''',
                (state, detail, time.time(), biz_id))
        else:
            self.conn.execute(
                'UPDATE publishes SET state=?, detail=?, updated_at=? WHERE biz_id=?',
                (state, detail, time.time(), biz_id))
        self.conn.commit()

    def reopen_inflight(self) -> int:
        cur = self.conn.execute(
            '''UPDATE publishes SET state=?, updated_at=? WHERE state=?''',
            (STATE_PENDING, time.time(), STATE_INFLIGHT))
        self.conn.commit()
        return cur.rowcount

    def replay_returned(self) -> int:
        '''Return first-pass returns to work after the binding is added.

        ever_returned stays 1 so the original return remains a checkable result
        instead of being overwritten by the confirming replay.
        '''
        cur = self.conn.execute(
            '''UPDATE publishes SET state=?, detail=detail || ' | replayed',
               updated_at=? WHERE state=?''',
            (STATE_PENDING, time.time(), STATE_RETURNED))
        self.conn.commit()
        return cur.rowcount

    def counts(self) -> dict[str, int]:
        rows = self.conn.execute(
            'SELECT state, COUNT(*) FROM publishes GROUP BY state').fetchall()
        result = {state: 0 for state in TERMINAL}
        result[STATE_PENDING] = 0
        result[STATE_INFLIGHT] = 0
        for state, count in rows:
            result[state] = count
        result['total'] = sum(count for _, count in rows)
        return result

    def rows(self) -> list[sqlite3.Row]:
        self.conn.row_factory = sqlite3.Row
        return self.conn.execute(
            'SELECT * FROM publishes ORDER BY sender, batch_no').fetchall()

    def close(self) -> None:
        self.conn.close()
