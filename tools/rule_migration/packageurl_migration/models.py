# Copyright (c) the purl authors
# SPDX-License-Identifier: MIT

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

# Status labels used on migration receipt items.
STATUS_UNCHANGED = "unchanged"
STATUS_IMPROVED = "improved"
STATUS_REGRESSED = "regressed"
STATUS_CHANGED = "changed"
STATUS_INCOMPARABLE = "incomparable"

REVIEWABLE_STATUSES = (
    STATUS_REGRESSED,
    STATUS_CHANGED,
    STATUS_INCOMPARABLE,
)

# Review states tracked separately from the immutable receipts.
REVIEW_PENDING = "pending"
REVIEW_CONFIRMED = "confirmed"

INCOMPARABLE_UNKNOWN_TYPE = "unknown-type"
INCOMPARABLE_UNPARSEABLE = "unparseable-purl"


def _canonical_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_of(data: Any) -> str:
    return hashlib.sha256(_canonical_json(data).encode("utf-8")).hexdigest()


@dataclass
class TypeRule:
    """One type rule as understood by the offline migration validator."""

    type: str
    type_name: str = ""
    namespace_requirement: str = "optional"  # required | optional | prohibited
    namespace_case_sensitive: bool = True
    name_case_sensitive: bool = True
    version_case_sensitive: bool = True
    allowed_qualifiers: list[str] = field(default_factory=list)
    name_pattern: Optional[str] = None  # optional anchored regex on the purl name
    note: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TypeRule":
        return cls(
            type=data["type"],
            type_name=data.get("type_name", ""),
            namespace_requirement=data.get("namespace_requirement", "optional"),
            namespace_case_sensitive=data.get("namespace_case_sensitive", True),
            name_case_sensitive=data.get("name_case_sensitive", True),
            version_case_sensitive=data.get("version_case_sensitive", True),
            allowed_qualifiers=sorted(data.get("allowed_qualifiers", []) or []),
            name_pattern=data.get("name_pattern"),
            note=data.get("note", ""),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def fingerprint(self) -> str:
        return sha256_of(self.to_dict())


@dataclass
class RuleSet:
    """An immutable generation of validation rules."""

    generation: str
    created_at: str
    rules: dict[str, TypeRule]
    source_dir: str = ""
    note: str = ""

    @classmethod
    def load(cls, ruleset_dir: str | Path) -> "RuleSet":
        ruleset_dir = Path(ruleset_dir)
        manifest = json.loads((ruleset_dir / "ruleset.json").read_text(encoding="utf-8"))
        types_dir = ruleset_dir / "types"
        rules: dict[str, TypeRule] = {}
        for path in sorted(types_dir.glob("*.json")):
            rule = TypeRule.from_dict(json.loads(path.read_text(encoding="utf-8")))
            if rule.type in rules:
                raise ValueError(f"Duplicate type rule {rule.type!r} in {ruleset_dir}")
            rules[rule.type] = rule
        return cls(
            generation=manifest["generation"],
            created_at=manifest["created_at"],
            rules=rules,
            source_dir=str(ruleset_dir),
            note=manifest.get("note", ""),
        )

    def to_snapshot(self) -> dict[str, Any]:
        return {
            "generation": self.generation,
            "created_at": self.created_at,
            "note": self.note,
            "source_dir": self.source_dir,
            "rule_fingerprints": {
                purl_type: rule.fingerprint() for purl_type, rule in sorted(self.rules.items())
            },
        }

    def fingerprint(self) -> str:
        return sha256_of(self.to_snapshot())


@dataclass
class Coordinate:
    """One existing, previously approved purl coordinate from the ledger."""

    item_id: str
    purl: str
    approved_at: str
    approved_by: str
    approved_under_generation: str
    approved_finding: dict[str, Any]
    note: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Coordinate":
        return cls(
            item_id=data["item_id"],
            purl=data["purl"],
            approved_at=data["approved_at"],
            approved_by=data["approved_by"],
            approved_under_generation=data["approved_under_generation"],
            approved_finding=dict(data["approved_finding"]),
            note=data.get("note", ""),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_ledger(path: str | Path) -> list[Coordinate]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = [Coordinate.from_dict(entry) for entry in data["coordinates"]]
    ids = [item.item_id for item in items]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate item_id values in ledger")
    return items


@dataclass
class ReceiptItem:
    item_id: str
    purl: str
    change_status: str
    review_state: str
    old_generation: str
    new_generation: str
    old_rule_fingerprint: Optional[str]
    new_rule_fingerprint: Optional[str]
    old_outcome: dict[str, Any]
    new_outcome: dict[str, Any]
    incomparable_reason: Optional[str] = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class MigrationReceipt:
    """Immutable migration receipt, one per generation transition per run."""

    receipt_id: str
    old_generation: str
    new_generation: str
    old_ruleset_fingerprint: str
    new_ruleset_fingerprint: str
    strict: bool
    created_at: str
    items: list[ReceiptItem]
    summary: dict[str, int]
    digest: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data

    @classmethod
    def from_file(cls, path: str | Path) -> "MigrationReceipt":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "MigrationReceipt":
        items = [ReceiptItem(**entry) for entry in data["items"]]
        return cls(
            receipt_id=data["receipt_id"],
            old_generation=data["old_generation"],
            new_generation=data["new_generation"],
            old_ruleset_fingerprint=data["old_ruleset_fingerprint"],
            new_ruleset_fingerprint=data["new_ruleset_fingerprint"],
            strict=data["strict"],
            created_at=data["created_at"],
            items=items,
            summary=dict(data["summary"]),
            digest=data["digest"],
        )

    def unsigned_dict(self) -> dict[str, Any]:
        data = self.to_dict()
        data.pop("digest")
        return data

    def compute_digest(self) -> str:
        return sha256_of(self.unsigned_dict())

    def verify_digest(self) -> bool:
        return self.compute_digest() == self.digest
