'''Durable seen-set backing the single ingestor that owns takeover delivery.

claim() is the idempotency gate: the first staging delivery of a business id
inserts its row and wins, every later delivery is a duplicate. Rows not yet
forwarded can be reset on an ingestor reconnect, so a message whose forward had
no confirmed outcome is redelivered and retried instead of being skipped.
'''
from __future__ import annotations

import sqlite3
import time


class SeenStore:

    def __init__(self, path: str) -> None:
        self.conn = sqlite3.connect(path, timeout=30)
        self.conn.execute('PRAGMA journal_mode=WAL')
        self.conn.execute('PRAGMA synchronous=FULL')
        self.conn.execute('''
            CREATE TABLE IF NOT EXISTS seen (
                biz_id     TEXT PRIMARY KEY,
                forwarded  INTEGER NOT NULL DEFAULT 0,
                claimed_at REAL NOT NULL
            )''')
        self.conn.commit()

    def claim(self, biz_id: str) -> bool:
        cursor = self.conn.execute(
            'INSERT OR IGNORE INTO seen (biz_id, forwarded, claimed_at) '
            'VALUES (?, 0, ?)', (biz_id, time.time()))
        self.conn.commit()
        return cursor.rowcount == 1

    def mark_forwarded(self, biz_id: str) -> None:
        self.conn.execute(
            'UPDATE seen SET forwarded=1 WHERE biz_id=?', (biz_id, ))
        self.conn.commit()

    def seed_forwarded(self, biz_ids) -> int:
        '''Register ids already sitting in the target takeover queue.

        The consolidation seeds these from the confirmed outbox ledger instead
        of reading the queue, so the target queue is never consumed and its
        messages cannot be drained away by the migration itself.
        '''
        rows = [(biz_id, time.time()) for biz_id in biz_ids]
        before = self.count_forwarded()
        self.conn.executemany(
            'INSERT OR IGNORE INTO seen (biz_id, forwarded, claimed_at) '
            'VALUES (?, 1, ?)', rows)
        self.conn.commit()
        return self.count_forwarded() - before

    def release_unforwarded(self) -> int:
        '''Drop claims that never reached takeover, making redelivery retryable.'''
        cursor = self.conn.execute(
            'DELETE FROM seen WHERE forwarded=0')
        self.conn.commit()
        return cursor.rowcount

    def count_forwarded(self) -> int:
        return self.conn.execute(
            'SELECT COUNT(*) FROM seen WHERE forwarded=1').fetchone()[0]

    def close(self) -> None:
        self.conn.close()
