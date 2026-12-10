# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Regression tests for FB-20261209-SS-W32.

Two processing coroutines share one aiosqlite worker connection while a
read-only session observes the WAL database.  Parallel savepoint withdrawal
must stay isolated per logical unit: each task's committed result survives
process reopen, a rolled-back savepoint never removes another task's
confirmed rows, and the reader's open snapshot stays consistent.
"""

import asyncio
import sqlite3
import tempfile
from pathlib import Path
from unittest import IsolatedAsyncioTestCase

import aiosqlite


def prepare_database(path: Path) -> None:
    with sqlite3.connect(path) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA busy_timeout=5000")
        db.execute(
            "CREATE TABLE item ("
            "id TEXT PRIMARY KEY, task TEXT NOT NULL, "
            "seq INTEGER NOT NULL, note TEXT)"
        )
        db.execute(
            "INSERT INTO item(id, task, seq, note) "
            "VALUES ('seed', 'seed', 0, 'baseline')"
        )
        db.commit()


class W32SavepointIsolationTest(IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.db = Path(self._td.name) / "w32.db"
        prepare_database(self.db)

    async def test_two_tasks_share_connection_with_independent_results(self) -> None:
        bad_a = {3, 17}
        bad_b = {5, 11}
        per_task = 24

        db = await aiosqlite.connect(self.db)
        try:

            async def worker(task: str, bad: set[int]) -> None:
                for seq in range(per_task):
                    row_id = f"{task}-{seq}"
                    async with db.transaction():
                        async with db.savepoint(f"request-{task}-{seq}") as sp:
                            await db.execute(
                                "INSERT INTO item(id, task, seq, note) "
                                "VALUES (?, ?, ?, ?)",
                                (row_id, task, seq, f"{task}-{seq}"),
                            )
                            if seq in bad:
                                await sp.rollback()
                        await db.commit()
                    await asyncio.sleep(0)

            await asyncio.gather(
                worker("A", bad_a),
                worker("B", bad_b),
            )
        finally:
            await db.close()

        with sqlite3.connect(self.db) as reopened:
            ids = {row[0] for row in reopened.execute("SELECT id FROM item")}

        expected = {"seed"}
        for task, bad in (("A", bad_a), ("B", bad_b)):
            expected.update(
                f"{task}-{seq}" for seq in range(per_task) if seq not in bad
            )
        retracted = {
            f"{task}-{seq}" for task, bad in (("A", bad_a), ("B", bad_b)) for seq in bad
        }
        self.assertEqual(ids, expected)
        self.assertFalse(ids & retracted)

    async def test_contended_units_never_cross_savepoint_scopes(self) -> None:
        iterations = 40
        started = asyncio.Event()
        release = asyncio.Event()

        db = await aiosqlite.connect(self.db)
        try:

            async def worker(task: str) -> None:
                for seq in range(iterations):
                    async with db.transaction():
                        if seq == 0 and task == "A":
                            started.set()
                            await release.wait()
                        async with db.savepoint() as sp:
                            await db.execute(
                                "INSERT INTO item(id, task, seq, note) "
                                "VALUES (?, ?, ?, ?)",
                                (f"{task}-{seq}", task, seq, "x"),
                            )
                            if seq % 7 == 0:
                                await sp.rollback()
                        await db.commit()

            task_a = asyncio.ensure_future(worker("A"))
            task_b = asyncio.ensure_future(worker("B"))
            await started.wait()
            # Let B queue up behind A's first unit while A holds the guard.
            await asyncio.sleep(0.02)
            release.set()
            await asyncio.gather(task_a, task_b)
        finally:
            await db.close()

        with sqlite3.connect(self.db) as reopened:
            ids = {row[0] for row in reopened.execute("SELECT id FROM item")}

        for task in ("A", "B"):
            for seq in range(iterations):
                row_id = f"{task}-{seq}"
                if seq % 7 == 0:
                    self.assertNotIn(row_id, ids)
                else:
                    self.assertIn(row_id, ids)

    async def test_failed_unit_does_not_remove_other_confirmed_rows(self) -> None:
        db = await aiosqlite.connect(self.db)
        try:
            await db.execute(
                "INSERT INTO item(id, task, seq, note) VALUES "
                "('B-confirmed', 'B', 1, 'already acknowledged')"
            )
            await db.commit()

            with self.assertRaises(RuntimeError):
                async with db.transaction():
                    await db.execute(
                        "INSERT INTO item(id, task, seq, note) "
                        "VALUES ('A-doomed', 'A', 1, 'rolled back')"
                    )
                    raise RuntimeError("internal failure after writes")

            # A savepoint failure inside a surviving unit only retracts that step.
            async with db.transaction():
                await db.execute(
                    "INSERT INTO item(id, task, seq, note) "
                    "VALUES ('A-keep', 'A', 2, 'retained')"
                )
                try:
                    async with db.savepoint():
                        await db.execute(
                            "INSERT INTO item(id, task, seq, note) "
                            "VALUES ('A-step-doomed', 'A', 3, 'retracted')"
                        )
                        raise ValueError("step failed")
                except ValueError:
                    pass
                await db.commit()
        finally:
            await db.close()

        with sqlite3.connect(self.db) as reopened:
            ids = {row[0] for row in reopened.execute("SELECT id FROM item")}

        self.assertIn("B-confirmed", ids)
        self.assertIn("A-keep", ids)
        self.assertNotIn("A-doomed", ids)
        self.assertNotIn("A-step-doomed", ids)

    async def test_readonly_reader_keeps_old_wal_snapshot(self) -> None:
        reader = await aiosqlite.connect(f"file:{self.db}?mode=ro", uri=True)
        try:
            await reader.execute("BEGIN")
            async with reader.execute("SELECT COUNT(*) FROM item") as cursor:
                self.assertEqual(await cursor.fetchone(), (1,))

            writer = await aiosqlite.connect(self.db)
            try:
                for index in range(20):
                    async with writer.transaction():
                        await writer.execute(
                            "INSERT INTO item(id, task, seq, note) "
                            "VALUES (?, 'W', ?, 'new')",
                            (f"W-{index}", index),
                        )
                        await writer.commit()
            finally:
                await writer.close()

            async with reader.execute("SELECT COUNT(*) FROM item") as cursor:
                self.assertEqual(await cursor.fetchone(), (1,))
            async with reader.execute("SELECT id FROM item") as cursor:
                old_view = {row[0] for row in await cursor.fetchall()}
            self.assertEqual(old_view, {"seed"})
        finally:
            await reader.close()

        fresh = await aiosqlite.connect(f"file:{self.db}?mode=ro", uri=True)
        try:
            async with fresh.execute("SELECT COUNT(*) FROM item") as cursor:
                self.assertEqual(await cursor.fetchone(), (21,))
        finally:
            await fresh.close()

    async def test_nested_transaction_guard_is_reentrant(self) -> None:
        db = await aiosqlite.connect(self.db)
        try:
            async with db.transaction():
                await db.execute(
                    "INSERT INTO item(id, task, seq, note) "
                    "VALUES ('outer', 'A', 1, 'outer')"
                )
                async with db.transaction():
                    await db.execute(
                        "INSERT INTO item(id, task, seq, note) "
                        "VALUES ('inner', 'A', 2, 'inner')"
                    )
                async with db.savepoint("step") as sp:
                    await db.execute(
                        "INSERT INTO item(id, task, seq, note) "
                        "VALUES ('step', 'A', 3, 'step')"
                    )
                    await sp.rollback()
                await db.commit()
        finally:
            await db.close()

        with sqlite3.connect(self.db) as reopened:
            ids = {row[0] for row in reopened.execute("SELECT id FROM item")}
        self.assertEqual(ids, {"seed", "outer", "inner"})

    async def test_explicit_commit_inside_managed_unit_is_honored(self) -> None:
        db = await aiosqlite.connect(self.db)
        try:
            async with db.transaction():
                await db.execute(
                    "INSERT INTO item(id, task, seq, note) "
                    "VALUES ('early', 'A', 1, 'committed explicitly')"
                )
                await db.commit()
        finally:
            await db.close()

        with sqlite3.connect(self.db) as reopened:
            row = reopened.execute(
                "SELECT note FROM item WHERE id = 'early'"
            ).fetchone()
        self.assertEqual(row, ("committed explicitly",))

    async def test_clean_context_exit_commits_without_explicit_commit(self) -> None:
        db = await aiosqlite.connect(self.db)
        try:
            async with db.transaction():
                await db.execute(
                    "INSERT INTO item(id, task, seq, note) "
                    "VALUES ('auto-commit', 'A', 1, 'committed on exit')"
                )
            self.assertFalse(db._conn.in_transaction)

            with self.assertRaises(RuntimeError):
                async with db.transaction():
                    await db.execute(
                        "INSERT INTO item(id, task, seq, note) "
                        "VALUES ('auto-rollback', 'A', 2, 'undone on error')"
                    )
                    raise RuntimeError("abort unit")
        finally:
            await db.close()

        with sqlite3.connect(self.db) as reopened:
            ids = {row[0] for row in reopened.execute("SELECT id FROM item")}
        self.assertIn("auto-commit", ids)
        self.assertNotIn("auto-rollback", ids)
