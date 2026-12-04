"""End-to-end verification of the three-task withdrawal-during-queue demo.

The demo itself lives at ``examples/ledger_withdrawal_demo.py`` and drives the real
``filelock.SoftReadWriteLock`` generation-log arbitration together with the business
generation registry (read permits / write approvals+revocations / write grants).
These tests assert the acceptance evidence from FB-20261205-WORK-58471:

* the withdrawn writer is re-qualified at the real lock-entry checkpoint and never persists;
* the existing reader finishes normally and its own generation domain is untouched;
* the unchanged writer completes in the true acquisition order;
* the recorded checkpoints, acquisition order and final storage state are exact.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
DEMO_PATH = REPO_ROOT / "examples" / "ledger_withdrawal_demo.py"


def _load_demo_module():
    spec = importlib.util.spec_from_file_location("ledger_withdrawal_demo", DEMO_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["ledger_withdrawal_demo"] = module
    spec.loader.exec_module(module)
    return module


demo = _load_demo_module()

pytestmark = pytest.mark.requires_hard_links


def test_generation_domains_stay_independent() -> None:
    registry = demo.QualificationRegistry()

    permit = registry.issue_read_permit("R")
    assert permit.permit_id == "RP-1"
    assert permit.state == "ACTIVE"

    request = registry.approve_write("W1", 40, "queued then withdrawn")
    assert request.approval_gen == "W1-AP-1"
    assert registry.enqueue("W1") == "Q-1"

    assert registry.withdraw("W1") == "W1-RV-1"
    denied = registry.check_at_lock_entry("W1", task="W1", lock_generation=4)
    assert denied.checkpoint_id == "CK-1"
    assert denied.verdict == "DENIED"
    assert denied.carried_approval_gen == "W1-AP-1"
    assert denied.revocation_gen == "W1-RV-1"
    assert denied.grant_gen is None
    # The write withdrawal never reaches the separate read-permit generation domain.
    assert permit.state == "ACTIVE"
    registry.release_read_permit("RP-1")
    assert permit.state == "RELEASED"

    registry.approve_write("W2", 15, "unchanged application")
    registry.enqueue("W2")
    granted = registry.check_at_lock_entry("W2", task="W2", lock_generation=6)
    assert granted.checkpoint_id == "CK-2"
    assert granted.verdict == "GRANTED"
    assert granted.carried_approval_gen == "W2-AP-1"
    assert granted.grant_gen == "GT-1"
    assert granted.revocation_gen is None


def test_three_task_scenario_records_checkpoints_order_and_final_state(tmp_path: Path) -> None:
    workdir = tmp_path / "ledger-demo"
    result = demo.run_scenario(workdir)

    assert result.success, "\n".join(result.errors) or result.report_text
    assert result.errors == []

    # 记录二：真实锁获取顺序 R(read) -> W1(write, denied) -> W2(write, granted)。
    assert [(item.task, item.mode) for item in result.acquisitions] == [
        ("R", "read"),
        ("W1", "write"),
        ("W2", "write"),
    ]
    assert [item.order for item in result.acquisitions] == [1, 2, 3]
    assert all(item.lock_generation is not None and item.lock_generation >= 1 for item in result.acquisitions)

    # 记录一：资格检查点携带各自代次，撤回在真实入锁点生效。
    checkpoints = {item.task: item for item in result.checkpoints}
    assert set(checkpoints) == {"W1", "W2"}
    withdrawn = checkpoints["W1"]
    assert withdrawn.checkpoint_id == "CK-1"
    assert withdrawn.stage == "after-real-write-lock-acquired"
    assert withdrawn.verdict == "DENIED"
    assert withdrawn.carried_approval_gen == "W1-AP-1"
    assert withdrawn.revocation_gen == "W1-RV-1"
    assert withdrawn.grant_gen is None
    granted = checkpoints["W2"]
    assert granted.checkpoint_id == "CK-2"
    assert granted.verdict == "GRANTED"
    assert granted.carried_approval_gen == "W2-AP-1"
    assert granted.grant_gen == "GT-1"
    assert granted.revocation_gen is None

    # 记录三：最终存储只有期初 100 与未改变 W2 的 +15；被撤回 W1 的 +40 从未落账。
    assert result.final_state["revision"] == 1
    assert result.final_state["balance"] == 115
    assert [(entry["task"], entry["amount"]) for entry in result.final_state["entries"]] == [
        ("seed", 100),
        ("W2", 15),
    ]
    journal_tasks = [record["task"] for record in result.journal if record.get("event") in {"seed", "commit"}]
    assert journal_tasks == ["seed", "W2"]
    assert all(record.get("amount") != 40 for record in result.journal)

    # 显式事件顺序：W1 入锁 -> 入锁检查点 -> 拒绝中止；W1 没有提交事件。
    task_kind_seq = {(event.task, event.kind): event.seq for event in result.events}
    assert task_kind_seq[("W1", "LOCK_ACQUIRED")] < task_kind_seq[("W1", "QUALIFICATION_CHECKPOINT")]
    assert task_kind_seq[("W1", "QUALIFICATION_CHECKPOINT")] < task_kind_seq[("W1", "WRITE_ABORTED_NO_MUTATION")]
    assert ("W1", "LEDGER_COMMITTED") not in task_kind_seq
    assert task_kind_seq[("R", "READ_TASK_DONE")] < task_kind_seq[("W2", "LEDGER_COMMITTED")]

    # 撤回发生在 W1 已被代次日志观测到入队之后、读者放行之前；作用域核对时读许可仍 ACTIVE。
    orchestration_seq = {event.kind: event.seq for event in result.events if event.task == "ORCH"}
    assert (
        orchestration_seq["WRITER_QUEUED_OBSERVED"]
        < orchestration_seq["APPROVAL_WITHDRAWN"]
        < orchestration_seq["WITHDRAWAL_SCOPE_CHECK"]
        < orchestration_seq["READER_RELEASE_SIGNAL"]
    )
    scope_event = next(event for event in result.events if event.kind == "WITHDRAWAL_SCOPE_CHECK")
    assert scope_event.fields["read_permit"] == "RP-1"
    assert scope_event.fields["read_permit_state"] == "ACTIVE"

    # 内置不变量全部通过，且报告 / JSONL 落盘可解析。
    assert result.checks
    assert all(passed for _, passed, _ in result.checks)
    assert (workdir / "report.txt").is_file()
    assert (workdir / "report.json").is_file()
    report_json = json.loads((workdir / "report.json").read_text(encoding="utf-8"))
    assert report_json["success"] is True
    jsonl_events = [
        json.loads(line)
        for line in (workdir / "events.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(jsonl_events) == len(result.events)
    assert all(event["seq"] == index + 1 for index, event in enumerate(jsonl_events))


def test_scenario_is_repeatable_in_fresh_directories(tmp_path: Path) -> None:
    first = demo.run_scenario(tmp_path / "run-a")
    second = demo.run_scenario(tmp_path / "run-b")
    assert first.success and second.success
    assert first.final_state["balance"] == second.final_state["balance"] == 115
    granted_second = [cp.grant_gen for cp in second.checkpoints if cp.verdict == "GRANTED"]
    assert granted_second == ["GT-1"]


def test_cli_main_writes_the_record_and_returns_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    workdir = tmp_path / "cli-ledger"
    exit_code = demo.main(["--workdir", str(workdir)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "SCENARIO_START" in captured.out
    report = (workdir / "report.txt").read_text(encoding="utf-8")
    assert "记录一 · 资格检查点" in report
    assert "记录二 · 各自的获取顺序" in report
    assert "记录三 · 最终存储状态" in report
    assert "W1-RV-1" in report and "GT-1" in report
    assert "balance=115" in report
