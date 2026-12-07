"""依赖绑定与复核判定。

输入：一条带规则位置的 :class:`ImportOccurrence`、主样式相对路径、本地清单。
处理顺序体现安全治理要求：

1. 先按「母样式 + 导入原文」查清单绑定；没有绑定就是未授权导入，只留线索。
2. 绑定指向的记录决定唯一允许的本地材料路径（不按文件名/目录全局搜索）。
3. 读取该实际文件并计算 sha256/大小，与清单登记值比对——验证的是真实内容
   版本，而不是字符串路径。
4. 哈希一致且记录为 ``approved_release`` 才出具“已复核”确认；
   ``declaration_only`` 即使文件存在、哈希一致，也只能归入“只看过名字/声明”。
5. 文件缺失或清单无哈希时，只输出预览线索，绝不臆造内容。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .css_imports import ImportOccurrence
from .manifest import Manifest, MaterialRecord

VERIFIED_APPROVED = "verified_approved"
DECLARED_ONLY = "declared_only"
MISSING_MATERIAL = "missing_material"
CONTENT_DRIFT = "content_drift"
UNBOUND_IMPORT = "unbound_import"
TARGET_MISMATCH = "binding_target_mismatch"
UNPARSEABLE = "unparseable_import"
APPROVAL_NOT_GRANTED = "approval_not_granted"

PREVIEW_LIMIT = 360


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _preview_excerpt(text: str, limit: int = PREVIEW_LIMIT) -> str:
    flattened = text.strip()
    if len(flattened) <= limit:
        return flattened
    return flattened[:limit].rstrip() + " …[预览截断]"


@dataclass
class MaterialCheck:
    exists: bool = False
    resolved_path: str | None = None
    absolute_path: str | None = None
    actual_sha256: str | None = None
    manifest_sha256: str | None = None
    sha_match: bool | None = None
    actual_size: int | None = None
    manifest_size: int | None = None
    size_match: bool | None = None
    read_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class Decision:
    occurrence: dict[str, Any]
    main_stylesheet: str
    verdict: str
    finding_zh: str
    binding: dict[str, Any] | None = None
    record: dict[str, Any] | None = None
    check: MaterialCheck = field(default_factory=MaterialCheck)
    confirmed_material: dict[str, Any] | None = None
    preview_clues: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "finding_zh": self.finding_zh,
            "main_stylesheet": self.main_stylesheet,
            "occurrence": self.occurrence,
            "binding": self.binding,
            "material_record": self.record,
            "material_check": self.check.to_dict(),
            "confirmed_material": self.confirmed_material,
            "preview_clues": self.preview_clues,
        }


def _position_clue(occ: ImportOccurrence, main_rel: str) -> dict[str, Any]:
    return {
        "kind": "rule_position",
        "main_stylesheet": main_rel,
        "rule_path": occ.rule_path,
        "source_line": occ.line,
        "source_column": occ.column,
        "url_source_line": occ.url_line,
        "url_source_column": occ.url_column,
        "import_url": occ.import_url,
        "url_syntax": occ.url_syntax,
        "rule_text": occ.rule_text,
        "serialized_rule": occ.serialized_rule,
        "parent_chain": occ.parent_chain,
    }


def _record_clue(record: MaterialRecord) -> dict[str, Any]:
    clue: dict[str, Any] = {
        "kind": "manifest_record_declaration",
        "record_id": record.record_id,
        "registered_name": record.raw.get("registered_name"),
        "import_name": record.import_name,
        "catalog_id": record.raw.get("catalog_id"),
        "bound_local_path": record.local_path,
        "version": record.version,
        "approval_status": record.approval_status,
    }
    for key in ("approval", "declaration"):
        if key in record.raw and isinstance(record.raw[key], dict):
            clue[key] = record.raw[key]
    if record.raw.get("material_delivered") is False:
        clue["material_delivered"] = False
    return clue


def _resolve_check(scene_root: Path, record: MaterialRecord) -> MaterialCheck:
    target = scene_root / record.local_path
    check = MaterialCheck(
        exists=target.is_file(),
        resolved_path=record.local_path,
        absolute_path=str(target.resolve()),
        manifest_sha256=record.content_sha256,
        manifest_size=record.raw.get("size_bytes"),
    )
    if not check.exists:
        return check
    try:
        data = target.read_bytes()
    except OSError as exc:
        check.read_error = str(exc)
        return check
    check.actual_sha256 = sha256_bytes(data)
    check.actual_size = len(data)
    if record.content_sha256 is not None:
        check.sha_match = check.actual_sha256 == record.content_sha256
    if record.raw.get("size_bytes") is not None:
        check.size_match = check.actual_size == record.raw.get("size_bytes")
    return check


def review_occurrence(
    occurrence: ImportOccurrence,
    main_rel: str,
    manifest: Manifest,
    scene_root: str | Path,
) -> Decision:
    """对单条导入执行绑定、内容核验并给出判定。"""
    root = Path(scene_root)
    occ_dict = occurrence.to_dict()
    clues: list[dict[str, Any]] = [_position_clue(occurrence, main_rel)]

    if occurrence.parse_error or not occurrence.import_url:
        clues.append({"kind": "parse_error", "detail": occurrence.parse_error})
        return Decision(
            occurrence=occ_dict,
            main_stylesheet=main_rel,
            verdict=UNPARSEABLE,
            finding_zh="导入规则无法解析出目标名称，仅保留原始规则位置与文本线索。",
            preview_clues=clues,
        )

    main_bindings = manifest.bindings_by_main.get(main_rel, [])
    if not main_bindings:
        clues.append({
            "kind": "no_binding",
            "detail": "该主样式未在本地清单的 bindings 中登记任何引用授权。",
            "authorized_import_specs": [],
        })
        return Decision(
            occurrence=occ_dict,
            main_stylesheet=main_rel,
            verdict=UNBOUND_IMPORT,
            finding_zh=(
                f"主样式 {main_rel} 的导入 {occurrence.import_url!r} 没有清单绑定："
                "审核只看到导入名字与规则位置，保留预览线索，不得视为已复核。"
            ),
            preview_clues=clues,
        )

    binding = manifest.binding_for(main_rel, occurrence.import_url)
    if binding is None:
        clues.append({
            "kind": "import_spec_not_authorized",
            "detail": "该主样式有绑定，但没有任何绑定的 import_spec 与本导入原文一致。",
            "authorized_import_specs": [b.import_spec for b in main_bindings],
            "binding_ids": [b.binding_id for b in main_bindings],
        })
        return Decision(
            occurrence=occ_dict,
            main_stylesheet=main_rel,
            verdict=TARGET_MISMATCH,
            finding_zh=(
                f"导入原文 {occurrence.import_url!r} 不在 {main_rel} 的授权导入范围内，"
                "保留预览线索，不进行材料确认。"
            ),
            preview_clues=clues,
        )

    record = manifest.records[binding.record_id]
    clues.append({"kind": "binding", **binding.public()})
    clues.append(_record_clue(record))
    check = _resolve_check(root, record)

    if check.read_error:
        return Decision(
            occurrence=occ_dict, main_stylesheet=main_rel,
            verdict=MISSING_MATERIAL, binding=binding.public(),
            record=record.public(), check=check, preview_clues=clues,
            finding_zh=f"绑定材料 {record.local_path} 读取失败：{check.read_error}。",
        )

    if not check.exists or record.content_sha256 is None:
        clues.append({
            "kind": "material_unavailable",
            "detail": (
                "清单记录了该材料，但本地目录中没有可读取的实际文件或未登记内容哈希；"
                "按要求只保留预览线索。"
            ),
            "expected_local_path": record.local_path,
        })
        preview = (record.raw.get("declaration") or {}).get("declared_preview")
        if preview:
            clues.append({"kind": "declared_preview_clue", "text": preview})
        return Decision(
            occurrence=occ_dict, main_stylesheet=main_rel,
            verdict=MISSING_MATERIAL, binding=binding.public(),
            record=record.public(), check=check, preview_clues=clues,
            finding_zh=(
                f"导入 {occurrence.import_url!r} 经 {binding.binding_id} 绑定到记录 "
                f"{record.record_id}，但本地缺少实际材料（期望 {record.local_path}）；"
                "只保留规则位置与登记声明等预览线索。"
            ),
        )

    if check.sha_match is False or check.size_match is False:
        clues.append({
            "kind": "content_drift",
            "detail": "本地实际内容指纹与清单登记值不一致，可能是同名文件被替换或改动。",
            "expected_sha256": check.manifest_sha256,
            "actual_sha256": check.actual_sha256,
            "expected_size": check.manifest_size,
            "actual_size": check.actual_size,
        })
        return Decision(
            occurrence=occ_dict, main_stylesheet=main_rel,
            verdict=CONTENT_DRIFT, binding=binding.public(),
            record=record.public(), check=check, preview_clues=clues,
            finding_zh=(
                f"绑定材料 {record.local_path} 的实际 sha256 与清单登记版本不符，"
                "拒绝按字符串路径确认；必须重新登记并复核真实内容。"
            ),
        )

    if record.approval_status == "approved_release":
        confirmed = {
            "record_id": record.record_id,
            "registered_name": record.raw.get("registered_name"),
            "import_name": record.import_name,
            "catalog_id": record.raw.get("catalog_id"),
            "local_path": record.local_path,
            "version": record.version,
            "approval_status": record.approval_status,
            "approved_by": (record.raw.get("approval") or {}).get("approved_by"),
            "approved_at": (record.raw.get("approval") or {}).get("approved_at"),
            "approval_record": (record.raw.get("approval") or {}).get("approval_record"),
            "sha256": check.actual_sha256,
            "manifest_sha256": check.manifest_sha256,
            "size_bytes": check.actual_size,
        }
        return Decision(
            occurrence=occ_dict, main_stylesheet=main_rel,
            verdict=VERIFIED_APPROVED, binding=binding.public(),
            record=record.public(), check=check,
            confirmed_material=confirmed, preview_clues=clues,
            finding_zh=(
                f"导入 {occurrence.import_url!r}（{main_rel}:{occurrence.line}:"
                f"{occurrence.column}）经绑定 {binding.binding_id} 确认到本地批准材料 "
                f"{record.local_path}（{record.version}，sha256 {check.actual_sha256[:12]}…），"
                "内容哈希与获准发布版本一致，复核通过。"
            ),
        )

    excerpt = ""
    try:
        excerpt = _preview_excerpt((root / record.local_path).read_text(encoding="utf-8", errors="replace"))
    except OSError:
        pass
    if excerpt:
        clues.append({
            "kind": "declaration_preview_excerpt",
            "local_path": record.local_path,
            "label": "该本地文件仅为声明稿预览，未经批准复核，不能作为已确认内容",
            "text": excerpt,
        })
    return Decision(
        occurrence=occ_dict, main_stylesheet=main_rel,
        verdict=DECLARED_ONLY, binding=binding.public(),
        record=record.public(), check=check, preview_clues=clues,
        finding_zh=(
            f"导入 {occurrence.import_url!r} 虽绑定到同名记录 {record.record_id}"
            f"（{record.local_path}，{record.version}），但该记录 approval_status="
            f"{record.approval_status}，仍只记录了声明；审核只认到名字与声明预览，"
            "不能报告为已用本地批准资料复核。"
        ),
    )
