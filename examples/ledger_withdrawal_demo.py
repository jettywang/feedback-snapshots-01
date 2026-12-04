#!/usr/bin/env python3
"""本地账本「排队等待期间撤回写批准」的三任务显式事件演示。

场景（对应反馈 FB-20261205-WORK-58471 的验收证据）
--------------------------------------------------
后台维护一份本地账本（``ledger.json`` + 追加式 ``journal.jsonl``），多个短任务同时读写。
演示严格区分三个各自独立的代次域：

1. **读许可代次** ``RP-n``：读者任务向资格登记处领取读许可，只代表该读者本次读取的资格；
   读许可在共享读锁内保护账本读取，读取窗口结束后正常释放。
2. **写入请求 / 书面批准代次** ``<W>-AP-n`` 与撤回代次 ``<W>-RV-n``：写任务排队前已拿到
   书面批准；排队时生成队列记录 ``Q-n``，绑定的是请求自己的批准代次。等待期间批准被撤回，
   只作废该写请求的批准代次，不触碰任何读许可，也不影响另一个未改变的写申请。
3. **实际写资格代次** ``GT-n``：写任务**真实取得写锁之后**、任何存储变更之前，在入锁检查点
   复核携带的批准代次是否仍为当前有效代次；通过才签发 ``GT-n`` 并提交账本，被撤回则判定
   ``DENIED``、不签发写资格、不写入存储，随后释放写锁。

真实互斥与队列仲裁直接使用仓库内的 :class:`filelock.SoftReadWriteLock`（生成日志快照、
``writer`` 槽位先到先得、等待写者阻止新读者、读者清空后队首写者获授权），并通过仓库的
``GenerationLog`` / ``OsFiles`` 可观测契约同步编排，保证「撤回发生在 W1 确已入队之后、
R 仍持读之时」。

三个短任务（三个线程，编排器为主线程，不计入任务数）：

- ``R``   已有读者：先获读许可 ``RP-1`` 与共享读锁（获取顺序 #1），读到期初账本后保持
  读取窗口，收到放行信号后正常结束；
- ``W1``  排队后被撤回的写者：持 ``W1-AP-1`` 批准入队（获取顺序 #2 是真实写锁授予），
  等待期间收到 ``W1-RV-1`` 撤回；入锁检查点判定 ``DENIED``，不产生任何账本变更；
- ``W2``  未改变申请的写者：持有效批准 ``W2-AP-1`` 排在 W1 之后；W1 退出后按既有队列策略
  获得写锁（获取顺序 #3），检查点 ``GRANTED`` 并签发 ``GT-1``，提交 +15。

运行
----
.. code-block:: shell

    .venv/bin/python examples/ledger_withdrawal_demo.py \
        --workdir examples/ledger-demo-run
    .venv/bin/python examples/ledger_withdrawal_demo.py --json

输出包含逐事件流（序号 / 相对毫秒 / 任务 / 事件类型 / 说明 / 字段），并在工作目录写出
``events.jsonl``、``report.txt``、``report.json`` 与最终 ``ledger.json`` / ``journal.jsonl``。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import threading
import time
import traceback
from contextlib import suppress
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Final

# Allow running the script straight from a checkout without an editable install.
_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_ROOT = _REPO_ROOT / "src"
if _SRC_ROOT.is_dir() and str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from filelock import SoftReadWriteLock  # noqa: E402
from filelock._soft._read_write._generations import GenerationLog  # noqa: E402
from filelock._soft._read_write._storage import OsFiles  # noqa: E402

WAIT_TIMEOUT: Final[float] = 20.0
POLL_INTERVAL: Final[float] = 0.01
SEED_BALANCE: Final[int] = 100
W1_AMOUNT: Final[int] = 40
W2_AMOUNT: Final[int] = 15


@dataclass(frozen=True, slots=True)
class Event:
    """One explicit, ordered observability event."""

    seq: int
    elapsed_ms: int
    task: str
    kind: str
    message: str
    fields: dict[str, Any]


class Trace:
    """Thread-safe ordered event log; mirrors every line to ``events.jsonl``."""

    def __init__(self, jsonl_path: Path | None = None, *, echo: bool = False) -> None:
        self._lock = threading.Lock()
        self._start = time.monotonic()
        self._seq = 0
        self.events: list[Event] = []
        self._jsonl = jsonl_path.open("a", encoding="utf-8") if jsonl_path is not None else None
        self.echo = echo

    def emit(self, task: str, kind: str, message: str, **fields: Any) -> Event:
        with self._lock:
            self._seq += 1
            event = Event(
                seq=self._seq,
                elapsed_ms=int((time.monotonic() - self._start) * 1000),
                task=task,
                kind=kind,
                message=message,
                fields=fields,
            )
            self.events.append(event)
            if self._jsonl is not None:
                self._jsonl.write(json.dumps(asdict(event), ensure_ascii=False, sort_keys=True) + "\n")
                self._jsonl.flush()
            if self.echo:
                print(format_event(event), flush=True)
            return event

    def close(self) -> None:
        with self._lock:
            if self._jsonl is not None:
                self._jsonl.close()
                self._jsonl = None


def format_value(value: Any) -> str:
    if isinstance(value, (dict, list, tuple, set, frozenset)):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    if value is None:
        return "-"
    return str(value)


def format_event(event: Event) -> str:
    head = f"{event.seq:03d} +{event.elapsed_ms:07d}ms [{event.task:<5}] {event.kind:<28}"
    if not event.fields:
        return f"{head} {event.message}"
    extra = " ".join(f"{key}={format_value(value)}" for key, value in event.fields.items())
    return f"{head} {event.message} | {extra}"


@dataclass(slots=True)
class ReadPermit:
    permit_id: str
    task: str
    domain_generation: int
    state: str = "ACTIVE"  # ACTIVE -> RELEASED


@dataclass(slots=True)
class WriteRequest:
    request_id: str
    amount: int
    note: str
    approval_gen: str
    approval_state: str = "APPROVED"  # APPROVED -> WITHDRAWN
    revocation_count: int = 0
    revocation_gen: str | None = None
    queue_seq: str | None = None
    queue_state: str | None = None
    checkpoint_id: str | None = None
    verdict: str | None = None
    grant_gen: str | None = None
    outcome: str | None = None


@dataclass(frozen=True, slots=True)
class Checkpoint:
    checkpoint_id: str
    task: str
    request_id: str
    stage: str
    carried_approval_gen: str
    verdict: str  # GRANTED / DENIED
    revocation_gen: str | None
    grant_gen: str | None
    lock_generation: int | None
    message: str


@dataclass(frozen=True, slots=True)
class AcquisitionRecord:
    order: int
    task: str
    mode: str
    lock_generation: int | None
    protocol_generation: int | None


@dataclass(slots=True)
class Gates:
    reader_holding: threading.Event = field(default_factory=threading.Event)
    release_reader: threading.Event = field(default_factory=threading.Event)
    w1_done: threading.Event = field(default_factory=threading.Event)
    w2_done: threading.Event = field(default_factory=threading.Event)


@dataclass(slots=True)
class ScenarioResult:
    workdir: Path
    success: bool
    events: list[Event]
    acquisitions: list[AcquisitionRecord]
    checkpoints: list[Checkpoint]
    final_state: dict[str, Any]
    journal: list[dict[str, Any]]
    checks: list[tuple[str, bool, str]]
    errors: list[str]
    outcomes: dict[str, str]
    report_text: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "workdir": str(self.workdir),
            "success": self.success,
            "outcomes": self.outcomes,
            "errors": self.errors,
            "acquisitions": [asdict(item) for item in self.acquisitions],
            "checkpoints": [asdict(item) for item in self.checkpoints],
            "final_state": self.final_state,
            "journal": self.journal,
            "checks": [{"name": name, "passed": ok, "detail": detail} for name, ok, detail in self.checks],
            "events": [asdict(event) for event in self.events],
        }


class QualificationRegistry:
    """Business qualification state with three independent generation domains.

    - read permits: ``RP-<n>`` (their own domain, never touched by write withdrawal)
    - write requests: immutable approval generation ``<id>-AP-<rev>`` plus the
      withdrawal generation ``<id>-RV-<rev>`` that supersedes it
    - write grants: ``GT-<n>``, issued only by a GRANTED lock-entry checkpoint
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.read_permits: dict[str, ReadPermit] = {}
        self.write_requests: dict[str, WriteRequest] = {}
        self.checkpoints: list[Checkpoint] = []
        self._read_sequence = 0
        self._queue_sequence = 0
        self._checkpoint_sequence = 0
        self._grant_sequence = 0

    def issue_read_permit(self, task: str) -> ReadPermit:
        with self._lock:
            self._read_sequence += 1
            permit = ReadPermit(
                permit_id=f"RP-{self._read_sequence}", task=task, domain_generation=self._read_sequence
            )
            self.read_permits[permit.permit_id] = permit
            return permit

    def release_read_permit(self, permit_id: str) -> ReadPermit:
        with self._lock:
            permit = self.read_permits[permit_id]
            permit.state = "RELEASED"
            return permit

    def approve_write(self, request_id: str, amount: int, note: str) -> WriteRequest:
        with self._lock:
            if request_id in self.write_requests:
                msg = f"write request {request_id} already exists"
                raise ValueError(msg)
            request = WriteRequest(
                request_id=request_id,
                amount=amount,
                note=note,
                approval_gen=f"{request_id}-AP-1",
            )
            self.write_requests[request_id] = request
            return request

    def enqueue(self, request_id: str) -> str:
        with self._lock:
            request = self.write_requests[request_id]
            self._queue_sequence += 1
            request.queue_seq = f"Q-{self._queue_sequence}"
            request.queue_state = "QUEUED"
            return request.queue_seq

    def withdraw(self, request_id: str) -> str:
        """Revoke only this write request's approval generation."""
        with self._lock:
            request = self.write_requests[request_id]
            if request.approval_state != "APPROVED":
                msg = f"write request {request_id} is not approvable/withdrawable"
                raise RuntimeError(msg)
            request.revocation_count += 1
            request.revocation_gen = f"{request_id}-RV-{request.revocation_count}"
            request.approval_state = "WITHDRAWN"
            return request.revocation_gen

    def check_at_lock_entry(
        self, request_id: str, *, task: str, lock_generation: int | None
    ) -> Checkpoint:
        """Re-validate the request's own approval generation at real write-lock entry.

        This is the qualification checkpoint: it runs after ``acquire_write`` succeeds and
        before the protected ledger is mutated. A withdrawal that happened while queued is
        observed here, so a request approved before queueing cannot persist after revocation.
        """
        with self._lock:
            request = self.write_requests[request_id]
            self._checkpoint_sequence += 1
            checkpoint_id = f"CK-{self._checkpoint_sequence}"
            stage = "after-real-write-lock-acquired"
            if request.approval_state == "WITHDRAWN":
                decision = Checkpoint(
                    checkpoint_id=checkpoint_id,
                    task=task,
                    request_id=request_id,
                    stage=stage,
                    carried_approval_gen=request.approval_gen,
                    verdict="DENIED",
                    revocation_gen=request.revocation_gen,
                    grant_gen=None,
                    lock_generation=lock_generation,
                    message=(
                        "真实入锁检查点：携带的批准代次已被撤回代次取代，资格不成立；"
                        "不签发写资格、不触碰账本"
                    ),
                )
                request.checkpoint_id = checkpoint_id
                request.verdict = "DENIED"
                request.outcome = "denied-at-real-lock-checkpoint"
            else:
                self._grant_sequence += 1
                grant_gen = f"GT-{self._grant_sequence}"
                decision = Checkpoint(
                    checkpoint_id=checkpoint_id,
                    task=task,
                    request_id=request_id,
                    stage=stage,
                    carried_approval_gen=request.approval_gen,
                    verdict="GRANTED",
                    revocation_gen=None,
                    grant_gen=grant_gen,
                    lock_generation=lock_generation,
                    message=(
                        "真实入锁检查点：该请求自己的批准代次仍是当前有效代次；"
                        "签发本次实际写资格代次并允许提交"
                    ),
                )
                request.checkpoint_id = checkpoint_id
                request.verdict = "GRANTED"
                request.grant_gen = grant_gen
                request.outcome = "granted-at-real-lock-checkpoint"
            self.checkpoints.append(decision)
            return decision


class LedgerStore:
    """File-backed local ledger: atomic JSON state plus an append-only journal."""

    def __init__(self, workdir: Path) -> None:
        self.workdir = workdir
        self.state_path = workdir / "ledger.json"
        self.journal_path = workdir / "journal.jsonl"
        if not self.state_path.exists():
            opening = {
                "seq": 1,
                "task": "seed",
                "kind": "opening",
                "amount": SEED_BALANCE,
                "note": "期初余额",
                "approval_gen": None,
                "grant_gen": None,
            }
            self._write_state(
                {"ledger": "local-ledger", "revision": 0, "balance": SEED_BALANCE, "entries": [opening]}
            )
            self._append_journal({"event": "seed", **opening})

    def read_state(self) -> dict[str, Any]:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def read_journal(self) -> list[dict[str, Any]]:
        if not self.journal_path.exists():
            return []
        return [
            json.loads(line)
            for line in self.journal_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def commit(
        self, *, task: str, amount: int, note: str, approval_gen: str, grant_gen: str
    ) -> dict[str, Any]:
        # Caller holds the exclusive SoftReadWriteLock and has passed the entry checkpoint.
        state = self.read_state()
        entry = {
            "seq": len(state["entries"]) + 1,
            "task": task,
            "kind": "credit",
            "amount": amount,
            "note": note,
            "approval_gen": approval_gen,
            "grant_gen": grant_gen,
        }
        state["revision"] += 1
        state["balance"] += amount
        state["entries"].append(entry)
        self._append_journal({"event": "commit", **entry})
        self._write_state(state)
        return state

    def _append_journal(self, record: dict[str, Any]) -> None:
        with self.journal_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def _write_state(self, state: dict[str, Any]) -> None:
        temporary = self.state_path.with_name(self.state_path.name + ".tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(state, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, self.state_path)


class AcquisitionLog:
    """Records the true lock grant order with its protocol generation."""

    def __init__(self, trace: Trace) -> None:
        self._trace = trace
        self._lock = threading.Lock()
        self._next = 0
        self.records: list[AcquisitionRecord] = []

    def record(
        self, task: str, mode: str, lock_generation: int | None, protocol_generation: int | None
    ) -> AcquisitionRecord:
        with self._lock:
            self._next += 1
            record = AcquisitionRecord(
                order=self._next,
                task=task,
                mode=mode,
                lock_generation=lock_generation,
                protocol_generation=protocol_generation,
            )
            self.records.append(record)
        mode_cn = "读" if mode == "read" else "写"
        self._trace.emit(
            task,
            "LOCK_ACQUIRED",
            f"真实{mode_cn}锁获取成功，进入该任务自己的持锁区间（获取顺序 #{record.order}）",
            order=record.order,
            mode=mode,
            lock_generation=lock_generation if lock_generation is not None else "-",
            protocol_generation=protocol_generation if protocol_generation is not None else "-",
        )
        return record


def lock_snapshot(lock_path: Path):
    """Observable head of the repository's generation log (test helper contract)."""
    return GenerationLog(OsFiles(str(lock_path)), str(lock_path), f"{lock_path}.rw").latest()


def holder_record_count(lock_path: Path) -> int:
    directory = Path(f"{lock_path}.rw", "holders")
    if not directory.is_dir():
        return 0
    return sum(1 for path in directory.iterdir() if path.is_file())


def wait_until(
    predicate: Callable[[], bool], *, label: str, timeout: float = WAIT_TIMEOUT, interval: float = 0.01
) -> None:
    deadline = time.monotonic() + timeout
    last_error: BaseException | None = None
    while time.monotonic() < deadline:
        try:
            if predicate():
                return
        except Exception as exc:  # protocol files can be mid-commit while observed
            last_error = exc
        time.sleep(interval)
    msg = f"timed out waiting for {label}; last observation error: {last_error!r}"
    raise TimeoutError(msg)


def reset_workdir(workdir: Path) -> None:
    for name in ("ledger.json", "ledger.json.tmp", "journal.jsonl", "events.jsonl", "report.txt", "report.json"):
        with suppress(FileNotFoundError):
            (workdir / name).unlink()
    shutil.rmtree(workdir / "ledger.lock.rw", ignore_errors=True)


def run_scenario(workdir: str | os.PathLike[str], *, echo: bool = False) -> ScenarioResult:
    """Run the deterministic three-task withdrawal scenario and return the full record."""
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    reset_workdir(workdir)

    trace = Trace(workdir / "events.jsonl", echo=echo)
    registry = QualificationRegistry()
    acquisitions = AcquisitionLog(trace)
    store = LedgerStore(workdir)
    lock_path = workdir / "ledger.lock"
    gates = Gates()
    errors: list[str] = []
    outcomes: dict[str, str] = {}
    read_permit_state_at_withdrawal = "UNKNOWN"

    trace.emit(
        "ORCH",
        "SCENARIO_START",
        "三任务本地账本演示：R 已有读取正常结束；W1 排队期间撤回、入锁复核被拒；W2 申请未变照常完成",
        workdir=str(workdir),
        lock_path=str(lock_path),
        mechanism="filelock.SoftReadWriteLock 生成日志仲裁 + 读许可/写请求/写资格三代次独立",
    )

    def make_task_lock() -> SoftReadWriteLock:
        # Each contender owns its own lock handle; arbitration between threads/processes
        # happens through the shared generation-log protocol directory (the library's
        # own worker/contention pattern uses one instance per contender).
        return SoftReadWriteLock(
            str(lock_path),
            timeout=WAIT_TIMEOUT,
            blocking=True,
            is_singleton=False,
            heartbeat_interval=30.0,
            stale_threshold=90.0,
            poll_interval=POLL_INTERVAL,
        )

    def reader_task() -> None:
        task_lock: SoftReadWriteLock | None = None
        permit = registry.issue_read_permit("R")
        trace.emit(
            "R",
            "READ_PERMIT_ISSUED",
            "读者领取属于读许可代次域的许可（与写请求代次互不隶属）",
            permit_id=permit.permit_id,
            read_generation=permit.domain_generation,
            state=permit.state,
        )
        try:
            task_lock = make_task_lock()
            with task_lock.read_lock(timeout=WAIT_TIMEOUT):
                try:
                    snapshot = lock_snapshot(lock_path)
                    protocol_generation = snapshot.generation
                except Exception:
                    protocol_generation = None
                acquisitions.record("R", "read", task_lock.generation, protocol_generation)
                state = store.read_state()
                trace.emit(
                    "R",
                    "LEDGER_READ",
                    "已有读者在共享读锁内读到账本快照，读取工作正常进行",
                    read_permit=permit.permit_id,
                    revision=state["revision"],
                    balance=state["balance"],
                    entry_count=len(state["entries"]),
                    lock_generation=task_lock.generation,
                )
                gates.reader_holding.set()
                if not gates.release_reader.wait(timeout=WAIT_TIMEOUT):
                    raise TimeoutError("orchestrator did not signal the reader release gate")
                trace.emit(
                    "R",
                    "READ_WINDOW_END",
                    "读取工作已完成，按编排信号结束读取窗口并退出共享读锁",
                    read_permit=permit.permit_id,
                )
            registry.release_read_permit(permit.permit_id)
            outcomes["R"] = "read-completed-normally"
            trace.emit(
                "R",
                "READ_TASK_DONE",
                "短任务 R 结束：已有读取正常完成，排队期间的写批准撤回未影响该读许可",
                read_permit=permit.permit_id,
                state="RELEASED",
                outcome=outcomes["R"],
            )
        except BaseException as exc:  # surface in the result instead of killing the process
            errors.append(f"R task failed: {type(exc).__name__}: {exc}\n{traceback.format_exc()}")
            trace.emit("R", "TASK_ERROR", "读者任务异常", error=repr(exc))
            gates.reader_holding.set()
        finally:
            if task_lock is not None:
                task_lock.close()

    def writer_task(task_id: str, amount: int, note: str) -> None:
        done_gate = gates.w1_done if task_id == "W1" else gates.w2_done
        task_lock: SoftReadWriteLock | None = None
        try:
            request = registry.approve_write(task_id, amount, note)
            trace.emit(
                task_id,
                "WRITE_REQUEST_APPROVED",
                "写任务在排队前取得书面批准，批准携带该请求自己的代次",
                request_id=task_id,
                approval_gen=request.approval_gen,
                amount=amount,
            )
            queue_seq = registry.enqueue(task_id)
            trace.emit(
                task_id,
                "WRITE_QUEUE_RECORDED",
                "排队记录落账，绑定请求代次并进入真实锁等待队列",
                request_id=task_id,
                queue_seq=queue_seq,
                approval_gen=request.approval_gen,
                queue_state="QUEUED",
            )
            task_lock = make_task_lock()
            with task_lock.write_lock(timeout=WAIT_TIMEOUT):
                try:
                    snapshot = lock_snapshot(lock_path)
                    protocol_generation = snapshot.generation
                except Exception:
                    protocol_generation = None
                acquisitions.record(task_id, "write", task_lock.generation, protocol_generation)
                decision = registry.check_at_lock_entry(
                    task_id, task=task_id, lock_generation=task_lock.generation
                )
                trace.emit(
                    task_id,
                    "QUALIFICATION_CHECKPOINT",
                    decision.message,
                    checkpoint_id=decision.checkpoint_id,
                    stage=decision.stage,
                    request_id=task_id,
                    carried_approval_gen=decision.carried_approval_gen,
                    verdict=decision.verdict,
                    revocation_gen=decision.revocation_gen or "-",
                    grant_gen=decision.grant_gen or "-",
                    lock_generation=decision.lock_generation if decision.lock_generation is not None else "-",
                )
                if decision.verdict == "DENIED":
                    outcomes[task_id] = "aborted-at-qualification-checkpoint"
                    trace.emit(
                        task_id,
                        "WRITE_ABORTED_NO_MUTATION",
                        "入锁资格检查拒绝：撤回已在真实入锁点生效，立即释放写锁且不写账本",
                        checkpoint_id=decision.checkpoint_id,
                        approval_gen=decision.carried_approval_gen,
                        revocation_gen=decision.revocation_gen,
                        mutation="skipped",
                    )
                else:
                    state = store.commit(
                        task=task_id,
                        amount=amount,
                        note=note,
                        approval_gen=request.approval_gen,
                        grant_gen=decision.grant_gen or "",
                    )
                    outcomes[task_id] = "committed"
                    trace.emit(
                        task_id,
                        "LEDGER_COMMITTED",
                        "资格检查通过并持有写资格代次；在写锁临界区内原子提交账本并追加日志",
                        checkpoint_id=decision.checkpoint_id,
                        grant_gen=decision.grant_gen,
                        revision=state["revision"],
                        balance=state["balance"],
                        entry_seq=state["entries"][-1]["seq"],
                    )
            trace.emit(
                task_id,
                "LOCK_RELEASED",
                "写锁已释放，队列按既有策略把写资格交给下一个申请者",
                mode="write",
            )
            trace.emit(task_id, "WRITE_TASK_DONE", f"短任务 {task_id} 结束", outcome=outcomes.get(task_id))
        except BaseException as exc:
            errors.append(f"{task_id} task failed: {type(exc).__name__}: {exc}\n{traceback.format_exc()}")
            trace.emit(task_id, "TASK_ERROR", "写者任务异常", error=repr(exc))
        finally:
            if task_lock is not None:
                task_lock.close()
            done_gate.set()

    reader_thread = threading.Thread(target=reader_task, name="ledger-R-reader", daemon=True)
    w1_thread = threading.Thread(
        target=writer_task,
        args=("W1", W1_AMOUNT, "W1 排队等待期间批准被撤回的入账（该变更不应落账）"),
        name="ledger-W1-withdrawn",
        daemon=True,
    )
    w2_thread = threading.Thread(
        target=writer_task,
        args=("W2", W2_AMOUNT, "W2 申请未改变、批准持续有效（按既有策略正常入账）"),
        name="ledger-W2-surviving",
        daemon=True,
    )

    orchestration_error: BaseException | None = None
    started_threads: list[threading.Thread] = []
    try:
        reader_thread.start()
        started_threads.append(reader_thread)
        if not gates.reader_holding.wait(timeout=WAIT_TIMEOUT):
            raise TimeoutError("R did not reach the holding point")
        wait_until(lambda: bool(lock_snapshot(lock_path).readers), label="R read claim in generation log")
        snapshot = lock_snapshot(lock_path)
        trace.emit(
            "ORCH",
            "READER_POSITIONED",
            "R 已在真实共享读锁内，代次日志 readers 槽位可观测；此时尚无写者",
            lock_generation=snapshot.generation,
            readers=[token[:10] for token in sorted(snapshot.readers)],
        )

        w1_thread.start()
        started_threads.append(w1_thread)
        wait_until(lambda: lock_snapshot(lock_path).writer is not None, label="W1 writer claim in generation log")
        snapshot = lock_snapshot(lock_path)
        trace.emit(
            "ORCH",
            "WRITER_QUEUED_OBSERVED",
            "W1 已在真实锁队列中（generation 日志 writer 槽位）；撤回就发生在这段等待期间",
            lock_generation=snapshot.generation,
            writer_token=snapshot.writer[:12] if snapshot.writer else "-",
            readers=[token[:10] for token in sorted(snapshot.readers)],
            queued_request="W1",
        )

        revocation_gen = registry.withdraw("W1")
        read_permit_state_at_withdrawal = registry.read_permits["RP-1"].state
        trace.emit(
            "ORCH",
            "APPROVAL_WITHDRAWN",
            "撤回 W1 的书面批准：生成该请求自己的撤回代次，批准代次随即失效",
            request_id="W1",
            approval_gen="W1-AP-1",
            revocation_gen=revocation_gen,
            reason="排队期间业务方失去该变更批准",
            scope="write-request-generation-only",
        )
        trace.emit(
            "ORCH",
            "WITHDRAWAL_SCOPE_CHECK",
            "撤回作用域核对：读者许可属于独立代次域，状态未被并入写申请状态、仍为 ACTIVE",
            read_permit="RP-1",
            read_permit_state=read_permit_state_at_withdrawal,
            affected_write_requests=["W1"],
            unaffected_read_permits=["RP-1"],
            unaffected_pending_requests=[],
        )

        w2_thread.start()
        started_threads.append(w2_thread)
        wait_until(
            lambda: holder_record_count(lock_path) >= 3,
            label="R/W1/W2 participant holder records",
        )
        trace.emit(
            "ORCH",
            "ALL_TASKS_POSITIONED",
            "三个短任务同时在场：R 持读；W1（已撤回）为队首写者槽位；W2（有效）在其后排队",
            holder_records=holder_record_count(lock_path),
            queue_order=["Q-1:W1=W1-AP-1", "Q-2:W2=W2-AP-1"],
        )

        trace.emit("ORCH", "READER_RELEASE_SIGNAL", "编排器放行读取窗口：让已有读取正常结束，锁按既有策略仲裁")
        gates.release_reader.set()

        reader_thread.join(timeout=WAIT_TIMEOUT + 5)
        if reader_thread.is_alive():
            raise TimeoutError("R thread still alive after release signal")
        if not gates.w1_done.wait(timeout=WAIT_TIMEOUT):
            raise TimeoutError("W1 did not finish after the reader drained")
        w1_thread.join(timeout=5)
        if not gates.w2_done.wait(timeout=WAIT_TIMEOUT):
            raise TimeoutError("W2 did not finish after W1 released")
        w2_thread.join(timeout=5)
        if w1_thread.is_alive() or w2_thread.is_alive():
            raise TimeoutError("writer threads still alive after their done gates")
    except BaseException as exc:  # noqa: BLE001 - recorded as scenario failure for the report/test
        orchestration_error = exc
        errors.append(f"orchestration failed: {type(exc).__name__}: {exc}\n{traceback.format_exc()}")
        gates.release_reader.set()
        for thread in started_threads:
            thread.join(timeout=3)

    try:
        final_state = store.read_state()
        journal = store.read_journal()
        final_lock = SoftReadWriteLock(
            str(lock_path),
            is_singleton=False,
            heartbeat_interval=30.0,
            stale_threshold=90.0,
            poll_interval=POLL_INTERVAL,
        )
        try:
            with final_lock.read_lock(timeout=WAIT_TIMEOUT):
                guarded_state = store.read_state()
            trace.emit(
                "ORCH",
                "FINAL_STORAGE_READ",
                "全部任务结束后，另开读许可在共享读锁内复核最终存储状态",
                revision=guarded_state["revision"],
                balance=guarded_state["balance"],
            )
        finally:
            final_lock.close()
    except BaseException as exc:  # noqa: BLE001
        errors.append(f"final verification failed: {type(exc).__name__}: {exc}")
        final_state = {"revision": None, "balance": None, "entries": []}
        journal = []

    checks: list[tuple[str, bool, str]] = []

    def check(name: str, passed: bool, detail: str) -> None:
        checks.append((name, passed, detail))
        trace.emit("ORCH", "INVARIANT_CHECK", ("校验通过：" if passed else "校验失败：") + name,
                   passed=passed, detail=detail)

    check(
        "reader-completed-normally",
        outcomes.get("R") == "read-completed-normally" and not any(item.startswith("R task") for item in errors),
        f"R outcome={outcomes.get('R')!r}; read permit RP-1 released={registry.read_permits['RP-1'].state}",
    )
    w1_request = registry.write_requests.get("W1")
    w2_request = registry.write_requests.get("W2")
    journal_task_events = [record.get("task") for record in journal if record.get("event") in {"seed", "commit"}]
    check(
        "withdrawn-writer-never-persisted",
        w1_request is not None
        and outcomes.get("W1") == "aborted-at-qualification-checkpoint"
        and w1_request.approval_state == "WITHDRAWN"
        and w1_request.grant_gen is None
        and "W1" not in journal_task_events
        and all(record.get("amount") != W1_AMOUNT for record in journal),
        f"W1 outcome={outcomes.get('W1')!r}, approval={w1_request.approval_state if w1_request else '-'}, "
        f"grant={w1_request.grant_gen if w1_request else '-'}, journal_tasks={journal_task_events}",
    )
    check(
        "unchanged-writer-completes-per-policy",
        w2_request is not None
        and outcomes.get("W2") == "committed"
        and w2_request.approval_state == "APPROVED"
        and w2_request.grant_gen == "GT-1"
        and journal_task_events == ["seed", "W2"],
        f"W2 outcome={outcomes.get('W2')!r}, grant={w2_request.grant_gen if w2_request else '-'}, "
        f"journal_tasks={journal_task_events}",
    )
    expected_entries = [("seed", SEED_BALANCE), ("W2", W2_AMOUNT)]
    actual_entries = [(entry.get("task"), entry.get("amount")) for entry in final_state.get("entries", [])]
    check(
        "final-storage-state-is-seed-plus-W2-only",
        final_state.get("revision") == 1
        and final_state.get("balance") == SEED_BALANCE + W2_AMOUNT
        and actual_entries == expected_entries,
        f"revision={final_state.get('revision')}, balance={final_state.get('balance')}, entries={actual_entries}",
    )
    acquisition_order = [(record.task, record.mode) for record in acquisitions.records]
    check(
        "acquisition-order-R-read-W1-write-denied-W2-write-granted",
        acquisition_order == [("R", "read"), ("W1", "write"), ("W2", "write")],
        f"order={acquisition_order}",
    )
    checkpoints_by_task = {item.task: item for item in registry.checkpoints}
    w1_checkpoint = checkpoints_by_task.get("W1")
    w2_checkpoint = checkpoints_by_task.get("W2")
    check(
        "checkpoints-use-each-own-generation",
        w1_checkpoint is not None
        and w1_checkpoint.checkpoint_id == "CK-1"
        and w1_checkpoint.verdict == "DENIED"
        and w1_checkpoint.carried_approval_gen == "W1-AP-1"
        and w1_checkpoint.revocation_gen == "W1-RV-1"
        and w1_checkpoint.grant_gen is None
        and w2_checkpoint is not None
        and w2_checkpoint.checkpoint_id == "CK-2"
        and w2_checkpoint.verdict == "GRANTED"
        and w2_checkpoint.carried_approval_gen == "W2-AP-1"
        and w2_checkpoint.grant_gen == "GT-1",
        "W1: CK-1 W1-AP-1 -> W1-RV-1 DENIED(no grant); W2: CK-2 W2-AP-1 -> GRANTED GT-1",
    )

    def event_seq(task: str, kind: str) -> int | None:
        for event in trace.events:
            if event.task == task and event.kind == kind:
                return event.seq
        return None

    w1_acquired = event_seq("W1", "LOCK_ACQUIRED")
    w1_checkpoint_seq = event_seq("W1", "QUALIFICATION_CHECKPOINT")
    w1_aborted = event_seq("W1", "WRITE_ABORTED_NO_MUTATION")
    w1_committed = event_seq("W1", "LEDGER_COMMITTED")
    check(
        "W1-checkpoint-runs-at-real-lock-entry-before-any-mutation",
        w1_acquired is not None
        and w1_checkpoint_seq is not None
        and w1_aborted is not None
        and w1_acquired < w1_checkpoint_seq < w1_aborted
        and w1_committed is None,
        f"event seqs: LOCK_ACQUIRED={w1_acquired}, CHECKPOINT={w1_checkpoint_seq}, "
        f"ABORTED={w1_aborted}, COMMITTED={w1_committed}",
    )
    check(
        "withdrawal-never-merged-readers-into-request-state",
        read_permit_state_at_withdrawal == "ACTIVE"
        and registry.read_permits["RP-1"].state == "RELEASED"
        and "RP-1" not in registry.write_requests,
        f"RP-1 state at withdrawal={read_permit_state_at_withdrawal}; final={registry.read_permits['RP-1'].state}; "
        "read permits and write requests are separate registries",
    )
    if orchestration_error is not None:
        check("orchestration-completed", False, repr(orchestration_error))
    else:
        check("orchestration-completed", True, "all three tasks reached their recorded outcomes")

    success = not errors and all(passed for _, passed, _ in checks)
    result = ScenarioResult(
        workdir=workdir,
        success=success,
        events=list(trace.events),
        acquisitions=list(acquisitions.records),
        checkpoints=list(registry.checkpoints),
        final_state=final_state,
        journal=journal,
        checks=checks,
        errors=errors,
        outcomes=outcomes,
        report_text="",
    )
    result.report_text = render_report(result)
    (workdir / "report.txt").write_text(result.report_text, encoding="utf-8")
    (workdir / "report.json").write_text(
        json.dumps(result.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    trace.emit(
        "ORCH",
        "SCENARIO_COMPLETE",
        "演示完成：资格检查点、获取顺序与最终存储状态已记录",
        success=success,
    )
    # The completion event belongs to the record too; rewrite the report with it included.
    result.events = list(trace.events)
    result.report_text = render_report(result)
    (workdir / "report.txt").write_text(result.report_text, encoding="utf-8")
    (workdir / "report.json").write_text(
        json.dumps(result.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    trace.close()
    return result


def render_transcript(events: list[Event]) -> str:
    return "\n".join(format_event(event) for event in events)


def render_summary(result: ScenarioResult) -> str:
    lines: list[str] = []
    lines.append("=" * 86)
    lines.append("记录一 · 资格检查点（qualification checkpoints；写任务均在真实入锁后的第一个检查点复核）")
    lines.append("-" * 86)
    for checkpoint in result.checkpoints:
        verdict_cn = "拒绝 DENIED（不签发写资格）" if checkpoint.verdict == "DENIED" else "通过 GRANTED（签发写资格）"
        lines.append(
            f"  {checkpoint.checkpoint_id}  任务={checkpoint.task:<2}  请求={checkpoint.request_id}  "
            f"检查点代次链: 携带批准 {checkpoint.carried_approval_gen}"
        )
        if checkpoint.revocation_gen:
            lines.append(
                f"        撤回代次 {checkpoint.revocation_gen} 已取代该批准 -> {verdict_cn}；"
                f"grant_gen=-；lock.generation={checkpoint.lock_generation}"
            )
        else:
            lines.append(
                f"        无撤回、批准代次仍当前 -> {verdict_cn}；grant_gen={checkpoint.grant_gen}；"
                f"lock.generation={checkpoint.lock_generation}"
            )
    lines.append("")
    lines.append("记录二 · 各自的获取顺序（SoftReadWriteLock 生成日志的真实授予顺序）")
    lines.append("-" * 86)
    roles = {
        "R": "已有读者（读许可 RP-1，读取正常结束）",
        "W1": "排队期间被撤回的写者（入锁检查点拒绝，未写入）",
        "W2": "未改变申请的写者（检查点通过，提交 +15）",
    }
    for acquisition in result.acquisitions:
        lines.append(
            f"  #{acquisition.order}  任务={acquisition.task:<2} 模式={acquisition.mode:<5}  "
            f"持锁协议代次 lock.generation={acquisition.lock_generation}  "
            f"观测快照 generation={acquisition.protocol_generation}  角色={roles[acquisition.task]}"
        )
    lines.append(
        "  顺序说明：R 先获共享读锁并完成读取；W1 先占位 writer 槽位、等待期间被撤回，"
        "R 放行后 W1 真实获写锁却在代次检查点被拒并释放；W2 按既有队列策略随后获写资格并提交。"
    )
    lines.append("")
    lines.append("记录三 · 最终存储状态（工作目录下 ledger.json / journal.jsonl）")
    lines.append("-" * 86)
    lines.append("  ledger.json =")
    for line in json.dumps(result.final_state, ensure_ascii=False, indent=2).splitlines():
        lines.append(f"    {line}")
    lines.append("  journal.jsonl =")
    for record in result.journal:
        lines.append(f"    {json.dumps(record, ensure_ascii=False)}")
    lines.append("")
    lines.append("不变量校验")
    lines.append("-" * 86)
    for name, passed, detail in result.checks:
        lines.append(f"  [{'PASS' if passed else 'FAIL'}] {name}")
        lines.append(f"         {detail}")
    if result.errors:
        lines.append("")
        lines.append("错误记录:")
        for error in result.errors:
            lines.append(f"  {error}")
    lines.append("=" * 86)
    lines.append(
        "结论：三个短任务按显式事件完成等待期间撤回演示——撤回只作废 W1 的写请求代次，"
        "R 的读许可与读取正常结束，W1 在真实入锁检查点被拒且存储无其变更，"
        "未改变的 W2 凭自己的有效代次按队列策略完成提交；最终账本 balance="
        f"{result.final_state.get('balance')}（期初 {SEED_BALANCE} + W2 {W2_AMOUNT}，W1 的 {W1_AMOUNT} 未入账）。"
        if result.success
        else "结论：演示存在未通过的校验或任务错误，详见上方 FAIL 与错误记录。"
    )
    return "\n".join(lines)


def render_report(result: ScenarioResult) -> str:
    header = [
        "本地账本 · 排队等待期间撤回写批准 —— 三个短任务 + 显式事件演示",
        f"工作目录: {result.workdir}",
        f"事件总数: {len(result.events)}    整体成功: {result.success}",
        "事件流格式: 序号 +相对毫秒 [任务] 事件类型 | 说明 | 字段",
        "-" * 86,
        render_transcript(result.events),
        "",
        render_summary(result),
    ]
    return "\n".join(header)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="三任务演示：本地账本写任务排队期间撤回，在真实入锁点复核三代次资格"
    )
    parser.add_argument(
        "--workdir",
        default=str(Path(os.environ.get("TMPDIR", "/tmp")) / "ledger-withdrawal-demo"),
        help="账本、事件日志与报告目录（默认 $TMPDIR/ledger-withdrawal-demo）",
    )
    parser.add_argument("--json", action="store_true", help="向 stdout 输出结构化 JSON 报告")
    args = parser.parse_args(argv)

    result = run_scenario(args.workdir, echo=not args.json)
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(render_summary(result))
        print(f"\n完整事件流与报告已写入: {Path(args.workdir) / 'report.txt'}")
    return 0 if result.success else 1


if __name__ == "__main__":
    raise SystemExit(main())
