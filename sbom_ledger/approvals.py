"""维护人审批台账：JSONL 追加日志，决策 ID 由判断内容派生。

“审批判断可重做”的含义：

- 同一份差异、同一种决定、同一审批人与理由，重新执行 approve 会得到相同
  ``decision_id``，且不会重复入账（幂等）；
- ``replay`` 重新计算差异并逐条校验台账记录是否仍指向真实变更；
- 解析器只接受台账中与差异严格对应的审批，不接受自由文本式的“口头批准”。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .model import canonical_json, normalize_surface, short_id
from .diff import VocabDiff

MAPPING_APPROVAL = "mapping_approval"
LEGACY_BRIDGE = "legacy_bridge"

DECISION_ADOPT_TARGET = "adopt_target"
DECISION_PIN_SOURCE = "pin_source"

VALID_MAPPING_DECISIONS = {DECISION_ADOPT_TARGET, DECISION_PIN_SOURCE}


class ApprovalLedgerError(ValueError):
    pass


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_decision_id(record: dict[str, Any]) -> str:
    """从判断内容（剔除序号、时间戳、ID 自身）派生决策 ID。"""
    identity_keys = {
        "record_type",
        "vocab_from",
        "vocab_to",
        "group_id",
        "change_ids",
        "decision",
        "surface",
        "kind",
        "target_canonical",
        "approver",
        "rationale",
    }
    identity = {k: record[k] for k in sorted(identity_keys) if k in record}
    return short_id("dec", identity, length=16)


def make_mapping_decision(
    *,
    vocab_from: str,
    vocab_to: str,
    group_id: str,
    change_ids: list[str],
    decision: str,
    approver: str,
    rationale: str,
    decided_at: str | None = None,
) -> dict[str, Any]:
    if decision not in VALID_MAPPING_DECISIONS:
        raise ApprovalLedgerError(f"未知映射审批决定: {decision!r}")
    record: dict[str, Any] = {
        "record_type": MAPPING_APPROVAL,
        "vocab_from": vocab_from,
        "vocab_to": vocab_to,
        "group_id": group_id,
        "change_ids": sorted(change_ids),
        "decision": decision,
        "approver": approver,
        "rationale": rationale,
        "decided_at": decided_at or _now_iso(),
    }
    record["decision_id"] = compute_decision_id(record)
    return record


def make_bridge_decision(
    *,
    vocab_from: str,
    vocab_to: str,
    surface: str,
    kind: str,
    target_canonical: str,
    approver: str,
    rationale: str,
    decided_at: str | None = None,
) -> dict[str, Any]:
    record = {
        "record_type": LEGACY_BRIDGE,
        "vocab_from": vocab_from,
        "vocab_to": vocab_to,
        "surface": surface,
        "surface_norm": normalize_surface(surface),
        "kind": kind,
        "target_canonical": target_canonical,
        "approver": approver,
        "rationale": rationale,
        "decided_at": decided_at or _now_iso(),
    }
    record["decision_id"] = compute_decision_id(record)
    return record


def load_ledger(path: str | Path) -> list[dict[str, Any]]:
    path = Path(path)
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ApprovalLedgerError(f"{path}:{lineno} 不是合法 JSON: {exc}") from exc
        if not isinstance(record, dict) or "decision_id" not in record:
            raise ApprovalLedgerError(f"{path}:{lineno} 缺少 decision_id")
        expected = compute_decision_id(record)
        if expected != record["decision_id"]:
            raise ApprovalLedgerError(
                f"{path}:{lineno} decision_id 校验失败：记录内容被改动或 ID 派生不一致"
            )
        records.append(record)
    return records


def append_decision(path: str | Path, record: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """追加一条审批；相同判断内容（同 decision_id）幂等不重复写入。

    返回 (台账中的记录, 是否新写入)。
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = load_ledger(path)
    for old in existing:
        if old["decision_id"] == record["decision_id"]:
            return old, False

    record = dict(record)
    record.setdefault("decided_at", _now_iso())
    record["ledger_seq"] = len(existing) + 1
    record["decision_id"] = compute_decision_id(record)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    return record, True


def ledger_sha256(path: str | Path) -> str | None:
    path = Path(path)
    if not path.exists():
        return None
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


@dataclass
class ApprovalIndex:
    mapping_by_group: dict[str, dict[str, Any]]
    mapping_by_change: dict[str, dict[str, Any]]
    bridge_by_surface: dict[str, dict[str, Any]]
    records: list[dict[str, Any]]

    @classmethod
    def build(cls, records: list[dict[str, Any]]) -> "ApprovalIndex":
        mapping_by_group: dict[str, dict[str, Any]] = {}
        mapping_by_change: dict[str, dict[str, Any]] = {}
        bridge_by_surface: dict[str, dict[str, Any]] = {}
        for record in records:
            if record["record_type"] == MAPPING_APPROVAL:
                mapping_by_group[record["group_id"]] = record
                for change_id in record.get("change_ids", []):
                    mapping_by_change[change_id] = record
            elif record["record_type"] == LEGACY_BRIDGE:
                bridge_by_surface[record.get("surface_norm") or normalize_surface(record["surface"])] = record
        return cls(mapping_by_group, mapping_by_change, bridge_by_surface, records)


def verify_ledger(
    records: list[dict[str, Any]],
    diff: VocabDiff,
    *,
    new_vocab: Any | None = None,
) -> list[str]:
    """把台账每条审批与重新计算的差异/词表核对，返回问题列表（空列表表示通过）。"""
    issues: list[str] = []
    seen_ids: set[str] = set()
    groups_by_id = {g["group_id"]: g for g in diff.groups}
    changes_by_id = diff.by_id()

    for record in records:
        did = record["decision_id"]
        if did in seen_ids:
            issues.append(f"审批 {did} 在台账中重复")
        seen_ids.add(did)

        if record["record_type"] == MAPPING_APPROVAL:
            if record.get("vocab_from") != diff.old_ref or record.get("vocab_to") != diff.new_ref:
                issues.append(
                    f"审批 {did} 的词表版本 {record.get('vocab_from')} -> "
                    f"{record.get('vocab_to')} 与当前差异 {diff.old_ref} -> {diff.new_ref} 不一致"
                )
            group = groups_by_id.get(record.get("group_id"))
            if group is None:
                issues.append(f"审批 {did} 引用的变更组 {record.get('group_id')} 在差异中不存在")
                continue
            if set(record.get("change_ids", [])) != set(group["change_ids"]):
                issues.append(
                    f"审批 {did} 的 change_ids 与变更组 {group['group_id']} 成员不一致"
                )
            for cid in record.get("change_ids", []):
                if cid not in changes_by_id:
                    issues.append(f"审批 {did} 引用的变更 {cid} 不存在")
            if record.get("decision") not in VALID_MAPPING_DECISIONS:
                issues.append(f"审批 {did} 的决定非法: {record.get('decision')!r}")

        elif record["record_type"] == LEGACY_BRIDGE:
            if record.get("vocab_to") != diff.new_ref:
                issues.append(f"桥接审批 {did} 的目标词表与当前差异不一致")
            norm = record.get("surface_norm") or normalize_surface(record.get("surface", ""))
            removed = diff.by_surface().get(norm)
            if removed is None or removed.type != "alias_removed":
                issues.append(
                    f"桥接审批 {did} 的表面 {record.get('surface')!r} 不是当前差异中的移除别名"
                )
            if new_vocab is not None:
                target_hits = [
                    e for e in new_vocab.entries()
                    if e.key == record.get("target_canonical") and e.kind == record.get("kind")
                ]
                if not target_hits:
                    issues.append(
                        f"桥接审批 {did} 的目标 {record.get('kind')}:{record.get('target_canonical')} "
                        "在目标词表中不存在"
                    )
        else:
            issues.append(f"审批 {did} 的记录类型未知: {record.get('record_type')!r}")

    return issues


def ledger_canonical_bytes(records: list[dict[str, Any]]) -> bytes:
    return canonical_json(records).encode("utf-8")
