# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Regression tests for FB-20261209-SS-W30: cancelled commit waits and the
transaction outcomes recovered after a WAL crash.

The tests exercise the public :mod:`aiosqlite.outcomes` ledger as well as the
tracked commit hooks in :class:`aiosqlite.core.Connection`.  A deterministic
sqlite3 connection factory holds the worker inside ``commit`` so a caller
timeout can be scheduled in the exact window described by the issue.
"""

from __future__ import annotations

import asyncio
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import IsolatedAsyncioTestCase

import aiosqlite
from aiosqlite import CommitState, OutcomeLedger, TxState

REPO_ROOT = Path(__file__).resolve().parents[2]
ACCEPTANCE_SCRIPT = REPO_ROOT / ".feedback" / "w30" / "w30_acceptance.py"


class Gate:
    """Blocking gate shared with a :class:`GatedConnection` factory."""

    def __init__(self, mode: str = "before") -> None:
        self.mode = mode
        self.entered = threading.Event()
        self.release = threading.Event()
        self.armed = False

    def reset(self) -> None:
        self.entered.clear()
        self.release.clear()
        self.armed = True


class GatedConnection(sqlite3.Connection):
    """sqlite3 connection whose commit can block on the worker thread."""

    gate: Gate | None = None

    def commit(self) -> None:  # type: ignore[override]
        gate = type(self).gate
        if gate is not None and gate.armed:
            if gate.mode == "before":
                gate.entered.set()
                gate.release.wait(10)
                super().commit()
            else:
                super().commit()
                gate.entered.set()
                gate.release.wait(10)
        else:
            super().commit()


async def wait_for_event(event: threading.Event, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if event.is_set():
            return True
        await asyncio.sleep(0.005)
    return event.is_set()


class OutcomeLedgerTest(IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.db_path = str(Path(self._td.name) / "w30.db")
        GatedConnection.gate = None

    async def _make_ledger(
        self, gate: Gate | None = None, *, durable_intents: bool = True
    ) -> OutcomeLedger:
        kwargs: dict[str, Any] = {"durable_intents": durable_intents}
        if gate is not None:
            GatedConnection.gate = gate
            kwargs["factory"] = GatedConnection
        ledger = await OutcomeLedger.open(self.db_path, **kwargs)
        await ledger.db.execute(
            "create table entries ("
            "request_id text primary key, seq integer, content text, updated_by text)"
        )
        await ledger.db.commit()
        return ledger

    async def test_cancelled_wait_does_not_revoke_committed_transaction(self) -> None:
        gate = Gate(mode="before")
        ledger = await self._make_ledger(gate, durable_intents=False)
        self.addCleanup(ledger.close)
        self.addCleanup(gate.release.set)

        gate.reset()
        handle = ledger.submit(
            "r1",
            [(
                "insert into entries(request_id, seq, content, updated_by) "
                "values (?, ?, ?, ?)",
                ("r1", 1, "first-value", "r1"),
            )],
            group_id="group-r1",
        )
        self.assertTrue(await wait_for_event(gate.entered))

        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(handle.wait(), timeout=0.2)

        self.assertEqual(handle.peek_state(), TxState.WAIT_CANCELLED)
        self.assertTrue(handle.wait_cancelled)
        # The durable verdict is not knowable through the blocked queue, but
        # the in-memory commit handle is registered and still pending.
        outcome = ledger.db.get_commit_outcome("ledger:r1")
        self.assertIsNotNone(outcome)
        assert outcome is not None
        self.assertEqual(outcome.state, CommitState.PENDING)

        gate.armed = False
        gate.release.set()
        assert handle.task is not None
        receipt = await asyncio.wait_for(handle.task, timeout=5)
        self.assertEqual(receipt.state, TxState.COMMITTED)
        self.assertTrue(receipt.applied)
        self.assertEqual(handle.peek_state(), TxState.COMMITTED)
        self.assertEqual(await ledger.state("r1"), TxState.COMMITTED)

        # A second, independent connection sees the committed first write.
        other = await aiosqlite.connect(self.db_path)
        self.addCleanup(other.close)
        rows = await other.execute_fetchall("select content from entries where request_id = 'r1'")
        self.assertEqual([tuple(r) for r in rows], [("first-value",)])

    async def test_core_commit_outcome_survives_task_cancellation(self) -> None:
        gate = Gate(mode="before")
        GatedConnection.gate = gate
        db = await aiosqlite.connect(self.db_path, factory=GatedConnection)
        self.addCleanup(db.close)
        self.addCleanup(gate.release.set)
        await db.execute("create table t (v text)")
        await db.commit()
        await db.execute("insert into t values ('durable')")

        gate.reset()
        task = asyncio.create_task(db.commit(receipt_id="core-commit"))
        self.assertTrue(await wait_for_event(gate.entered))
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

        outcome = db.get_commit_outcome("core-commit")
        self.assertIsNotNone(outcome)
        assert outcome is not None
        gate.armed = False
        gate.release.set()
        await outcome.wait(timeout=5)
        self.assertEqual(outcome.state, CommitState.COMMITTED)

        # Reopen through the driver directly: the cancelled waiter did not
        # roll the commit back.
        check = sqlite3.connect(self.db_path)
        self.addCleanup(check.close)
        self.assertEqual(check.execute("select v from t").fetchall(), [("durable",)])

    async def test_three_states_are_distinct_and_reconcilable(self) -> None:
        ledger = await self._make_ledger()
        self.addCleanup(ledger.close)

        await ledger.write(
            "r1",
            [("insert into entries values (?, ?, ?, ?)", ("r1", 1, "first", "r1"))],
            group_id="g1",
        )
        await ledger.write(
            "r2",
            [("insert into entries values (?, ?, ?, ?)", ("r2", 2, "second", "r2"))],
            group_id="g2",
        )
        # r3: durable pending intent, group never committed (crash tail).
        await ledger._mark_intent("r3", "g3", None, "pending", time.time())
        await ledger.db.commit()
        await ledger.db.execute(
            "insert into entries values (?, ?, ?, ?)", ("r3", 3, "missing", "r3")
        )
        await ledger.db.rollback()

        self.assertEqual(await ledger.state("r1"), TxState.COMMITTED)
        self.assertEqual(await ledger.state("r2"), TxState.COMMITTED)
        self.assertEqual(await ledger.state("r3"), TxState.NOT_COMMITTED)

        report = await ledger.reconcile(attempted=["r1", "r2", "r3", "ghost"])
        states = {r.request_id: r.state for r in report.committed}
        self.assertEqual(set(states), {"r1", "r2"})
        self.assertEqual([r.request_id for r in report.pending], ["r3"])
        self.assertEqual(report.missing, ["ghost"])
        self.assertEqual(report.state_for("r3"), TxState.NOT_COMMITTED)

    async def test_confirmed_retry_is_not_replayed_and_spares_other_request(self) -> None:
        ledger = await self._make_ledger()
        self.addCleanup(ledger.close)

        await ledger.write(
            "r1",
            [("insert into entries values (?, ?, ?, ?)", ("r1", 1, "first-value", "r1"))],
        )
        await ledger.write(
            "r2",
            [("insert into entries values (?, ?, ?, ?)", ("r2", 2, "second-value", "r2"))],
        )

        mutating_retry = [
            (
                "insert into entries values (?, ?, ?, ?) on conflict(request_id) do update set "
                "seq = excluded.seq, content = excluded.content, updated_by = excluded.updated_by",
                ("r1", 99, "retry-overwrite", "r1-retry"),
            )
        ]
        receipt = await ledger.write("r1", mutating_retry)
        self.assertTrue(receipt.replayed)
        self.assertFalse(receipt.applied)

        rows = await ledger.db.execute_fetchall(
            "select request_id, seq, content, updated_by from entries order by request_id"
        )
        self.assertEqual(
            [tuple(r) for r in rows],
            [
                ("r1", 1, "first-value", "r1"),
                ("r2", 2, "second-value", "r2"),
            ],
        )

    async def test_failed_group_is_atomic_and_has_no_success(self) -> None:
        ledger = await OutcomeLedger.open(self.db_path)
        self.addCleanup(ledger.close)
        await ledger.db.execute("create table grp (id text primary key, v text not null)")
        await ledger.db.commit()

        with self.assertRaises(sqlite3.IntegrityError):
            await ledger.write(
                "bad",
                [
                    ("insert into grp(id, v) values (?, ?)", ("a", "ok")),
                    ("insert into grp(id, v) values (?, ?)", ("b", None)),
                ],
            )

        rows = await ledger.db.execute_fetchall("select id from grp")
        self.assertEqual([tuple(r) for r in rows], [])
        self.assertEqual(await ledger.state("bad"), TxState.ROLLED_BACK)

    async def test_ten_reopens_do_not_grow_fds(self) -> None:
        if not Path(f"/proc/{os.getpid()}/fd").is_dir():
            self.skipTest("/proc/self/fd unavailable on this platform")
        ledger = await OutcomeLedger.open(self.db_path)
        await ledger.close()
        gc_collect()

        def fd_count() -> int:
            return len(os.listdir(f"/proc/{os.getpid()}/fd"))

        before = fd_count()
        for _ in range(10):
            reopen = await OutcomeLedger.open(self.db_path)
            await reopen.db.execute("select 1")
            await reopen.close()
            gc_collect()
        await asyncio.sleep(0.1)
        self.assertLessEqual(fd_count(), before)

    async def test_p99_healthy_small_writes_under_45ms(self) -> None:
        ledger = await OutcomeLedger.open(self.db_path)
        self.addCleanup(ledger.close)
        await ledger.db.execute("create table perf (id integer primary key, v text)")
        await ledger.db.commit()

        latencies: list[float] = []
        for i in range(120):
            t0 = time.perf_counter()
            await ledger.write(
                f"perf-{i}",
                [("insert into perf(v) values (?)", (f"v{i}",))],
            )
            latencies.append((time.perf_counter() - t0) * 1000.0)
        latencies.sort()
        p99 = latencies[max(0, int(0.99 * len(latencies)) - 1)]
        self.assertLess(p99, 45.0, f"P99 ledger write latency {p99:.2f}ms exceeds 45ms")

    def test_end_to_end_acceptance_script(self) -> None:
        if not ACCEPTANCE_SCRIPT.exists():
            self.skipTest(f"acceptance script missing: {ACCEPTANCE_SCRIPT}")
        proc = subprocess.run(
            [
                sys.executable,
                str(ACCEPTANCE_SCRIPT),
                "all",
                "--skip-perf",
                "--skip-fd",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(REPO_ROOT),
            env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        )
        self.assertEqual(
            proc.returncode,
            0,
            msg=f"acceptance failed\nstdout={proc.stdout[-3000:]}\nstderr={proc.stderr[-3000:]}",
        )
        self.assertIn("W30_ACCEPTANCE_OK", proc.stdout)


def gc_collect() -> None:
    import gc

    gc.collect()


if __name__ == "__main__":
    unittest.main()
