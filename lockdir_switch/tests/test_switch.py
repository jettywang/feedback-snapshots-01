"""lockdir_switch 核心行为测试：核对、等待判定、幂等收窄、故障续跑。"""

from __future__ import annotations

import contextlib
import grp
import io
import json
import os
from pathlib import Path

import filelock
import pytest

from lockdir_switch.cli import main as cli_main
from lockdir_switch.config import parse_mode
from lockdir_switch.inspect import inspect_directory
from lockdir_switch.config import MigrationConfig


def current_group_name() -> str:
    return grp.getgrgid(os.getegid()).gr_name


def make_locks(tmp_path: Path, mode: int = 0o777) -> tuple[Path, Path]:
    locks = tmp_path / "locks"
    locks.mkdir()
    os.chmod(locks, mode)
    marker = locks / "jobs.lock"
    marker.write_text("x")
    os.chmod(marker, 0o644)
    return locks, marker


def base_config(locks: Path, state_path: Path | None = None, **overrides) -> MigrationConfig:
    data = dict(
        lock_dir=locks,
        service_account=os.environ.get("USER", "apple"),
        service_group=current_group_name(),
        state_path=state_path,
    )
    data.update(overrides)
    return MigrationConfig(**data)


def run_cli_json(argv: list[str]) -> tuple[int, dict]:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = cli_main(argv)
    text = buffer.getvalue()
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = {"_raw": text}
    return code, payload


def test_parse_mode_forms():
    assert parse_mode("0750") == 0o750
    assert parse_mode("750") == 0o750
    assert parse_mode("0o640") == 0o640
    assert parse_mode(0o755) == 0o755


def test_inspect_detects_held_then_free(tmp_path):
    locks, marker = make_locks(tmp_path)
    config = base_config(locks)

    holder = filelock.FileLock(str(marker), timeout=0)
    holder.acquire()
    try:
        report = inspect_directory(config)
        assert report.held_markers == ["jobs.lock"]
        assert report.markers[0].hold_state == "held"
        assert report.lock_dir_fact.mode_octal == "0777"
    finally:
        holder.release()

    report = inspect_directory(config)
    assert report.held_markers == []
    assert report.markers[0].hold_state == "free"


def test_preflight_reports_wait_without_changing(tmp_path):
    locks, marker = make_locks(tmp_path)
    state = tmp_path / "state.json"
    holder = filelock.FileLock(str(marker), timeout=0)
    holder.acquire()
    try:
        code, payload = run_cli_json([
            "preflight", "--lock-dir", str(locks),
            "--service-account", os.environ.get("USER", "apple"),
            "--service-group", current_group_name(),
            "--grace-seconds", "600", "--json",
        ])
        assert code == 2
        assert payload["decision"]["verdict"] == "WAIT_HOLDERS"
        assert payload["report"]["held_markers"] == ["jobs.lock"]
        assert payload["decision"]["grace"]["deadline"]
    finally:
        holder.release()

    assert format(os.stat(locks).st_mode & 0o7777, "04o") == "0777"
    assert format(os.stat(marker).st_mode & 0o7777, "04o") == "0644"
    assert not state.exists()  # 预检不写状态


def test_migrate_happy_path_readback(tmp_path):
    locks, marker = make_locks(tmp_path)
    state = tmp_path / "state" / "run.json"
    code, payload = run_cli_json([
        "migrate", "--lock-dir", str(locks),
        "--service-account", os.environ.get("USER", "apple"),
        "--service-group", current_group_name(),
        "--state-path", str(state), "--json",
    ])
    assert code == 0, payload
    assert payload["result"]["completed"] is True
    assert payload["decision"]["verdict"] == "SWITCH_COMPLETED"
    assert format(os.stat(locks).st_mode & 0o7777, "04o") == "0750"
    assert format(os.stat(marker).st_mode & 0o7777, "04o") == "0640"
    assert os.stat(locks).st_gid == grp.getgrnam(current_group_name()).gr_gid
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved["stage"] == "completed"


def test_perm_failure_checkpoint_then_resume(tmp_path):
    locks, marker = make_locks(tmp_path)
    state = tmp_path / "run.json"
    cli_args = [
        "migrate", "--lock-dir", str(locks),
        "--service-account", os.environ.get("USER", "apple"),
        "--service-group", current_group_name(),
        "--state-path", str(state), "--json",
    ]

    code, payload = run_cli_json([*cli_args, "--inject-fault", "perm-error"])
    assert code == 3
    assert payload["result"]["permission_error"]["error_type"] == "PermissionError"
    assert payload["decision"]["verdict"] == "PERMISSION_FAILED"
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved["stage"] == "failed_permission"
    assert format(os.stat(locks).st_mode & 0o7777, "04o") == "0777"

    # 同一状态文件、同一套检查续跑（去掉故障注入）
    code2, payload2 = run_cli_json(cli_args)
    assert code2 == 0, payload2
    assert payload2["result"]["completed"] is True
    assert format(os.stat(locks).st_mode & 0o7777, "04o") == "0750"
    assert format(os.stat(marker).st_mode & 0o7777, "04o") == "0640"
    saved2 = json.loads(state.read_text(encoding="utf-8"))
    assert saved2["stage"] == "completed"
    assert len(saved2["attempts"]) == 2
    assert saved2["attempts"][0]["ok"] is False
    assert saved2["attempts"][-1]["ok"] is True


def test_migrate_waits_for_holder_then_continues(tmp_path):
    locks, marker = make_locks(tmp_path)
    state = tmp_path / "run.json"
    args = [
        "migrate", "--lock-dir", str(locks),
        "--service-account", os.environ.get("USER", "apple"),
        "--service-group", current_group_name(),
        "--grace-seconds", "600", "--state-path", str(state), "--json",
    ]
    holder = filelock.FileLock(str(marker), timeout=0)
    holder.acquire()
    try:
        code, payload = run_cli_json(args)
        assert code == 2
        assert payload["decision"]["verdict"] == "WAIT_HOLDERS"
        assert format(os.stat(locks).st_mode & 0o7777, "04o") == "0777"
    finally:
        holder.release()

    code, payload = run_cli_json(args)
    assert code == 0, payload
    assert payload["decision"]["verdict"] == "SWITCH_COMPLETED"


def test_dry_run_changes_nothing(tmp_path):
    locks, _marker = make_locks(tmp_path)
    state = tmp_path / "run.json"
    code, payload = run_cli_json([
        "migrate", "--lock-dir", str(locks),
        "--service-account", os.environ.get("USER", "apple"),
        "--service-group", current_group_name(),
        "--state-path", str(state), "--dry-run", "--json",
    ])
    assert code == 0
    assert payload["dry_run"] is True
    assert not state.exists()
    assert format(os.stat(locks).st_mode & 0o7777, "04o") == "0777"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
