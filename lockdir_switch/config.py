"""迁移配置：目标服务账号、权限位、历史持有者兼容窗口等。

所有字段都可由 JSON 配置文件提供，CLI 参数覆盖配置文件；
``grace_seconds`` 即“兼容历史持有者的一段时间”，默认 3600 秒，可任意配置。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_DIR_MODE = 0o750
DEFAULT_FILE_MODE = 0o640
DEFAULT_GRACE_SECONDS = 3600
DEFAULT_POLL_INTERVAL = 1.0
DEFAULT_MARKER_GLOBS = ("*.lock", "*.lck")

OVERRIDE_KEYS = (
    "lock_dir",
    "service_account",
    "service_group",
    "dir_mode",
    "file_mode",
    "grace_seconds",
    "poll_interval",
    "state_path",
    "marker_globs",
    "extra_markers",
    "inject_fault",
    "allow_active_holders",
)


def parse_mode(value: str | int) -> int:
    """把 ``0750`` / ``750`` / ``0o750`` / ``0o640`` 解析为权限整数。"""
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if text.startswith("0o") or text.startswith("0O"):
        return int(text[2:], 8)
    if text.startswith("0x") or text.startswith("0X"):
        return int(text[2:], 16)
    if len(text) == 4 and text.startswith("0"):
        return int(text, 8)
    if text and all(ch in "01234567" for ch in text):
        return int(text, 8)
    return int(text)  # 最后按十进制兜底（少见）


@dataclass
class MigrationConfig:
    lock_dir: Path
    service_account: str
    service_group: str | None = None
    dir_mode: int = DEFAULT_DIR_MODE
    file_mode: int = DEFAULT_FILE_MODE
    grace_seconds: int = DEFAULT_GRACE_SECONDS
    poll_interval: float = DEFAULT_POLL_INTERVAL
    state_path: Path | None = None
    marker_globs: tuple[str, ...] = DEFAULT_MARKER_GLOBS
    extra_markers: tuple[str, ...] = ()
    inject_fault: str | None = None  # 演练用：perm-error
    allow_active_holders: bool = False
    config_path: Path | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "lock_dir": str(self.lock_dir),
            "service_account": self.service_account,
            "service_group": self.service_group,
            "dir_mode": format(self.dir_mode, "04o"),
            "file_mode": format(self.file_mode, "04o"),
            "grace_seconds": self.grace_seconds,
            "poll_interval": self.poll_interval,
            "state_path": str(self.state_path) if self.state_path else None,
            "marker_globs": list(self.marker_globs),
            "extra_markers": list(self.extra_markers),
            "inject_fault": self.inject_fault,
            "allow_active_holders": self.allow_active_holders,
        }

    def resolved_state_path(self) -> Path:
        """状态文件默认放在锁目录同级：``<parent>/.<name>.switch-state.json``。"""
        if self.state_path is not None:
            return self.state_path
        return self.lock_dir.parent / f".{self.lock_dir.name}.switch-state.json"


def _coerce(raw: dict[str, Any]) -> dict[str, Any]:
    data = dict(raw)
    if "dir_mode" in data and data["dir_mode"] is not None and not isinstance(data["dir_mode"], int):
        data["dir_mode"] = parse_mode(data["dir_mode"])
    if "file_mode" in data and data["file_mode"] is not None and not isinstance(data["file_mode"], int):
        data["file_mode"] = parse_mode(data["file_mode"])
    if "lock_dir" in data and data["lock_dir"] is not None:
        data["lock_dir"] = Path(os.path.expanduser(str(data["lock_dir"])))
    if "state_path" in data and data["state_path"] is not None:
        data["state_path"] = Path(os.path.expanduser(str(data["state_path"])))
    for key in ("marker_globs", "extra_markers"):
        if key in data and data[key] is not None:
            data[key] = tuple(data[key])
    return data


def load_config_file(path: str | Path) -> dict[str, Any]:
    with Path(path).expanduser().open("r", encoding="utf-8") as handle:
        raw = json.load(handle)
    if not isinstance(raw, dict):
        raise ValueError(f"配置文件 {path} 顶层必须是 JSON 对象")
    return _coerce(raw)


def build_config(args: Any) -> MigrationConfig:
    """从 argparse 结果构造配置：配置文件打底，CLI 显式参数覆盖。"""
    data: dict[str, Any] = {}
    config_file = getattr(args, "config", None)
    if config_file:
        data.update(load_config_file(config_file))

    for key in OVERRIDE_KEYS:
        if not hasattr(args, key):
            continue
        value = getattr(args, key)
        if value is None:
            continue
        if key in ("marker_globs", "extra_markers"):
            if value:  # argparse append 的空列表表示未提供
                data[key] = tuple(value)
        else:
            data[key] = value

    if "lock_dir" not in data or data["lock_dir"] is None:
        raise ValueError("必须通过 --lock-dir 或配置文件指定锁目录")
    if "service_account" not in data or not data["service_account"]:
        raise ValueError("必须通过 --service-account 或配置文件指定目标服务账号")

    data["lock_dir"] = Path(data["lock_dir"]).expanduser()
    if "state_path" in data and data["state_path"] is not None:
        data["state_path"] = Path(data["state_path"]).expanduser()
    for mode_key in ("dir_mode", "file_mode"):
        if mode_key in data and not isinstance(data[mode_key], int):
            data[mode_key] = parse_mode(data[mode_key])
    if "grace_seconds" in data:
        data["grace_seconds"] = int(data["grace_seconds"])
        if data["grace_seconds"] < 0:
            raise ValueError("grace_seconds 不能为负数")
    if "poll_interval" in data:
        data["poll_interval"] = float(data["poll_interval"])
    data.setdefault("marker_globs", DEFAULT_MARKER_GLOBS)
    data.setdefault("extra_markers", ())
    data.setdefault("dir_mode", DEFAULT_DIR_MODE)
    data.setdefault("file_mode", DEFAULT_FILE_MODE)
    data.setdefault("grace_seconds", DEFAULT_GRACE_SECONDS)
    data.setdefault("poll_interval", DEFAULT_POLL_INTERVAL)
    data.setdefault("service_group", None)
    data.setdefault("state_path", None)
    data.setdefault("inject_fault", None)
    data.setdefault("allow_active_holders", False)
    data["config_path"] = Path(config_file).expanduser() if config_file else None
    return MigrationConfig(**data)
