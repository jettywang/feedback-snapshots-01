"""迁移运行的 JSON 检查点。

状态文件原子写入（临时文件 + os.replace）。执行中断（包括设置权限报错后
进程退出）后，重跑 ``migrate`` 会加载同一状态，并重新执行 inspect 的同一套
核对，按读回的实际权限决定哪些路径需要补做，从而继续而不是从头盲改。
"""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .model import to_jsonable, now_iso, parse_iso

STAGE_CREATED = "created"
STAGE_WAITING = "waiting_holders"
STAGE_APPLYING = "applying_permissions"
STAGE_COMPLETED = "completed"
STAGE_FAILED_PERMISSION = "failed_permission"
STAGE_FAILED = "failed"


class StateError(RuntimeError):
    pass


@dataclass
class RunState:
    run_id: str
    lock_dir: str
    state_path: str
    created_at: str
    started_at: str
    config: dict[str, Any]
    stage: str = STAGE_CREATED
    updated_at: str = ""
    grace_seconds: int = 3600
    completed_at: str | None = None
    attempts: list[dict[str, Any]] = field(default_factory=list)
    applied: list[dict[str, Any]] = field(default_factory=list)
    last_error: dict[str, Any] | None = None

    def grace_deadline(self):
        started = parse_iso(self.started_at)
        if started is None:
            return None
        import datetime as _dt

        return started + _dt.timedelta(seconds=int(self.grace_seconds))

    def add_attempt(self, record: dict[str, Any]) -> None:
        record.setdefault("at", now_iso())
        self.attempts.append(record)
        self.updated_at = now_iso()

    def to_dict(self) -> dict[str, Any]:
        return to_jsonable(self)


def new_state(state_path: Path, config_dict: dict[str, Any], grace_seconds: int, lock_dir: str) -> RunState:
    timestamp = now_iso()
    return RunState(
        run_id=uuid.uuid4().hex[:12],
        lock_dir=lock_dir,
        state_path=str(state_path),
        created_at=timestamp,
        started_at=timestamp,
        config=config_dict,
        stage=STAGE_CREATED,
        updated_at=timestamp,
        grace_seconds=grace_seconds,
    )


def load_state(path: Path) -> RunState | None:
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise StateError(f"状态文件 {path} 无法读取：{type(exc).__name__}: {exc}") from exc
    try:
        return RunState(
            run_id=raw["run_id"],
            lock_dir=raw["lock_dir"],
            state_path=raw.get("state_path", str(path)),
            created_at=raw["created_at"],
            started_at=raw["started_at"],
            config=raw.get("config", {}),
            stage=raw.get("stage", STAGE_CREATED),
            updated_at=raw.get("updated_at", ""),
            grace_seconds=int(raw.get("grace_seconds", 3600)),
            completed_at=raw.get("completed_at"),
            attempts=raw.get("attempts", []),
            applied=raw.get("applied", []),
            last_error=raw.get("last_error"),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise StateError(f"状态文件 {path} 内容结构不完整：{exc}") from exc


def save_state(state: RunState) -> None:
    path = Path(state.state_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(state.to_dict(), ensure_ascii=False, indent=2, sort_keys=False)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
