"""数据结构与 JSON 序列化辅助。"""

from __future__ import annotations

import dataclasses
import datetime as _dt
from pathlib import Path
from typing import Any


def now() -> _dt.datetime:
    """当前本地时间（带时区）。"""
    return _dt.datetime.now().astimezone()


def now_iso() -> str:
    return now().isoformat(timespec="seconds")


def parse_iso(value: str | None) -> _dt.datetime | None:
    if not value:
        return None
    try:
        parsed = _dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed


def to_jsonable(obj: Any) -> Any:
    """把 dataclass / Path / datetime 递归转成可 json.dump 的结构。"""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {key: to_jsonable(value) for key, value in dataclasses.asdict(obj).items()}
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, _dt.datetime):
        return obj.isoformat(timespec="seconds")
    if isinstance(obj, dict):
        return {str(key): to_jsonable(value) for key, value in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [to_jsonable(value) for value in obj]
    return obj


@dataclasses.dataclass
class PrincipalInfo:
    """账号/组解析结果。"""

    name: str
    exists: bool
    uid: int | None = None
    gid: int | None = None
    reason: str | None = None


@dataclasses.dataclass
class PathFact:
    """单个文件系统路径的实际读回事实。"""

    path: str
    exists: bool
    kind: str  # dir / file / symlink / missing
    owner: str | None = None
    uid: int | None = None
    group: str | None = None
    gid: int | None = None
    mode_octal: str | None = None
    mode_string: str | None = None
    size: int | None = None
    listing: str | None = None
    acl_text: str | None = None
    error: str | None = None


@dataclasses.dataclass
class MarkerFact:
    """一个标记（锁）文件的核对结果。"""

    name: str
    path: str
    fact: PathFact
    hold_state: str  # free / held / unknown
    holder_pids: list[int] = dataclasses.field(default_factory=list)
    holder_detail: str | None = None
    probe_error: str | None = None


@dataclasses.dataclass
class GraceInfo:
    """历史持有者兼容窗口。"""

    grace_seconds: int
    started_at: str | None
    deadline: str | None
    remaining_seconds: float | None
    expired: bool
    forecast: bool  # True 表示预检时尚未开跑，deadline 是“若现在开始”的预测


@dataclasses.dataclass
class Decision:
    """预检/续跑的统一结论，值班人与维护者都按它决定下一步。"""

    verdict: str
    exit_code: int
    can_apply: bool
    reasons: list[str] = dataclasses.field(default_factory=list)
    next_action: str = ""
    completion_hint: str = ""
    grace: GraceInfo | None = None


@dataclasses.dataclass
class TargetPlan:
    """一个待收窄路径的目标值。"""

    path: str
    kind: str
    current_uid: int | None
    current_gid: int | None
    current_mode: int | None
    target_uid: int
    target_gid: int
    target_mode: int
    needs_chown: bool
    needs_chmod: bool
