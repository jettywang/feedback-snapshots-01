"""基础数据结构与确定性哈希工具。"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

LICENSE = "license"
EXCEPTION = "exception"

KIND_LABEL = {LICENSE: "许可证", EXCEPTION: "例外"}


def canonical_json(obj: Any) -> str:
    """返回确定性的 JSON 文本（键排序、无多余空白、不转义非 ASCII）。"""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def short_id(prefix: str, payload: Any, length: int = 16) -> str:
    return f"{prefix}-{sha256_text(canonical_json(payload))[:length]}"


def normalize_surface(text: str) -> str:
    """词表表面文本的规范化形式：折叠空白并小写（与分词器大小写不敏感一致）。"""
    return " ".join(str(text).lower().split())


def display_path(path: str | Path) -> str:
    """尽量输出相对于当前工作目录的路径，便于报告在仓库内复现与比对。"""
    resolved = Path(path).resolve()
    try:
        return str(resolved.relative_to(Path.cwd()))
    except ValueError:
        return str(resolved)


@dataclass(frozen=True)
class VocabEntry:
    """词表中的一个规范符号（许可证或例外）及其别名。"""

    kind: str
    key: str
    aliases: tuple[str, ...] = ()
    deprecated: bool = False
    note: str = ""

    @classmethod
    def from_dict(cls, kind: str, data: dict[str, Any]) -> "VocabEntry":
        aliases = tuple(str(a).strip() for a in data.get("aliases", []) if str(a).strip())
        return cls(
            kind=kind,
            key=str(data["key"]).strip(),
            aliases=aliases,
            deprecated=bool(data.get("deprecated", False)),
            note=str(data.get("note", "")),
        )

    def surfaces(self) -> Iterable[tuple[str, str]]:
        """产出 (表面文本, 命中方式)；规范主键自身也是一个注册表面。"""
        yield self.key, "key"
        for alias in self.aliases:
            yield alias, "alias"

    def registry_records(self) -> list[dict[str, str]]:
        """参与解析的注册记录：每个主键/别名一条，正是分词器装入自动机的集合。"""
        records = []
        for surface, via in self.surfaces():
            records.append(
                {
                    "kind": self.kind,
                    "canonical": self.key,
                    "surface": " ".join(surface.split()),
                    "surface_norm": normalize_surface(surface),
                    "via": via,
                    "deprecated": str(self.deprecated).lower(),
                }
            )
        return records


@dataclass
class Vocab:
    """一份带版本身份的词表。"""

    vocab_id: str
    version: str
    released: str
    path: Path
    licenses: list[VocabEntry] = field(default_factory=list)
    exceptions: list[VocabEntry] = field(default_factory=list)
    maintainer: str = ""
    description: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def ref(self) -> str:
        return f"{self.vocab_id}@{self.version}"

    def entries(self) -> list[VocabEntry]:
        return [*self.licenses, *self.exceptions]

    def registry_records(self) -> list[dict[str, str]]:
        records: list[dict[str, str]] = []
        for entry in self.entries():
            records.extend(entry.registry_records())
        records.sort(key=lambda r: (r["kind"], r["canonical"].lower(), r["surface_norm"]))
        return records

    def symbol_set_id(self) -> str:
        """绑定“真正参与解析的符号与例外集合”的内容指纹。"""
        return short_id("symset", self.registry_records(), length=16)

    def content_sha256(self) -> str:
        return sha256_file(self.path)

    def manifest(self) -> dict[str, Any]:
        """版本绑定清单：文件哈希 + 符号集合指纹 + 全部注册记录。"""
        return {
            "vocab_ref": self.ref,
            "vocab_id": self.vocab_id,
            "version": self.version,
            "released": self.released,
            "path": display_path(self.path),
            "vocab_file_sha256": self.content_sha256(),
            "symbol_set_id": self.symbol_set_id(),
            "entry_count": len(self.entries()),
            "surface_count": len(self.registry_records()),
            "registry": self.registry_records(),
        }


@dataclass(frozen=True)
class SurfaceHit:
    """某个表面文本在某份词表中的解析去向。"""

    surface: str
    surface_norm: str
    kind: str
    canonical: str
    via: str
