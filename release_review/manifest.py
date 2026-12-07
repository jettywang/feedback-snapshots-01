"""加载团队本地清单（材料记录 + 主样式引用绑定）。

清单是唯一的授权与身份来源：解析出的导入文本只负责提供“名字和位置”，
具体能绑定哪一份本地材料，完全由 ``bindings`` 中
``主样式 + 导入名 -> 记录`` 的精确条目决定。本模块不提供“按文件名全局
查找同名材料”的解析路径，从机制上杜绝两个目录同名文件串绑。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MANIFEST_REL = Path("registry/materials-manifest.json")


class ManifestError(ValueError):
    """清单结构或引用关系不合法。"""


@dataclass(frozen=True)
class MaterialRecord:
    raw: dict[str, Any]

    @property
    def record_id(self) -> str:
        return self.raw["record_id"]

    @property
    def import_name(self) -> str:
        return self.raw["import_name"]

    @property
    def local_path(self) -> str:
        return self.raw["local_path"]

    @property
    def approval_status(self) -> str:
        return self.raw.get("approval_status", "unknown")

    @property
    def version(self) -> str:
        return str(self.raw.get("version", ""))

    @property
    def content_sha256(self) -> str | None:
        return self.raw.get("content_sha256")

    def public(self) -> dict[str, Any]:
        return dict(self.raw)


@dataclass(frozen=True)
class Binding:
    raw: dict[str, Any]

    @property
    def binding_id(self) -> str:
        return self.raw.get("binding_id", "")

    @property
    def main_stylesheet(self) -> str:
        return self.raw["main_stylesheet"]

    @property
    def import_spec(self) -> str:
        return self.raw["import_spec"]

    @property
    def record_id(self) -> str:
        return self.raw["record_id"]

    def public(self) -> dict[str, Any]:
        return dict(self.raw)


@dataclass
class Manifest:
    root: Path
    raw: dict[str, Any]
    records: dict[str, MaterialRecord] = field(default_factory=dict)
    bindings: list[Binding] = field(default_factory=list)
    binding_index: dict[tuple[str, str], Binding] = field(default_factory=dict)
    bindings_by_main: dict[str, list[Binding]] = field(default_factory=dict)

    def binding_for(self, main_rel: str, import_url: str) -> Binding | None:
        return self.binding_index.get((main_rel.replace("\\", "/"), import_url))

    def same_name_groups(self) -> dict[str, list[str]]:
        groups: dict[str, list[str]] = {}
        for record in self.records.values():
            groups.setdefault(record.import_name, []).append(record.record_id)
        return {name: ids for name, ids in groups.items() if len(ids) > 1}

    def main_stylesheets(self) -> list[str]:
        """清单中出现过的全部主样式（去重、保序）。"""
        seen: list[str] = []
        for binding in self.bindings:
            if binding.main_stylesheet not in seen:
                seen.append(binding.main_stylesheet)
        return seen


def load_manifest(scene_root: str | Path, manifest_rel: Path = MANIFEST_REL) -> Manifest:
    root = Path(scene_root)
    manifest_path = root / manifest_rel
    if not manifest_path.is_file():
        raise ManifestError(f"本地清单不存在: {manifest_path}")
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError(f"本地清单 JSON 无法解析: {manifest_path}: {exc}") from exc

    if not isinstance(raw, dict) or not isinstance(raw.get("records"), list):
        raise ManifestError("清单缺少 records 数组")
    if not isinstance(raw.get("bindings"), list):
        raise ManifestError("清单缺少 bindings 数组")

    manifest = Manifest(root=root, raw=raw)
    for index, record_raw in enumerate(raw["records"]):
        if not isinstance(record_raw, dict) or "record_id" not in record_raw:
            raise ManifestError(f"records[{index}] 缺少 record_id")
        record = MaterialRecord(record_raw)
        if record.record_id in manifest.records:
            raise ManifestError(f"记录 ID 重复: {record.record_id}")
        manifest.records[record.record_id] = record

    for index, binding_raw in enumerate(raw["bindings"]):
        if not isinstance(binding_raw, dict):
            raise ManifestError(f"bindings[{index}] 不是对象")
        for key in ("main_stylesheet", "import_spec", "record_id"):
            if key not in binding_raw:
                raise ManifestError(f"bindings[{index}] 缺少 {key}")
        binding = Binding(binding_raw)
        if binding.record_id not in manifest.records:
            raise ManifestError(
                f"绑定 {binding.binding_id or index} 引用了不存在的记录 "
                f"{binding.record_id}"
            )
        key = (binding.main_stylesheet.replace("\\", "/"), binding.import_spec)
        if key in manifest.binding_index:
            raise ManifestError(
                f"主样式 {key[0]} 的导入 {key[1]} 存在重复绑定"
            )
        manifest.binding_index[key] = binding
        manifest.bindings.append(binding)
        manifest.bindings_by_main.setdefault(key[0], []).append(binding)

    return manifest
