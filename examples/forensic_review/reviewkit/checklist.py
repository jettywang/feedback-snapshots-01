"""Loader and validator for the investigator-submitted selection checklist.

The checklist is an ordered JSON document.  Order is the investigator's
viewing order and is preserved end-to-end (preview, JSONL records and
summary all follow ``seq``); duplicate references to the same page are kept
as separate rows.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class ChecklistError(ValueError):
    """Raised when the submitted checklist is malformed."""


@dataclass(frozen=True)
class Selection:
    """One row of the investigator's checklist."""

    seq: int
    item_id: str
    source_id: str
    file: str
    page: int
    reason: str = ""
    tags: tuple[str, ...] = field(default_factory=tuple)
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "item_id": self.item_id,
            "source_id": self.source_id,
            "file": self.file,
            "page": self.page,
            "reason": self.reason,
            "tags": list(self.tags),
            "note": self.note,
        }


@dataclass(frozen=True)
class Checklist:
    review_id: str
    title: str
    investigator: str
    submitted_at: str
    docs_root: Path
    selections: tuple[Selection, ...]
    source: Path | None = None
    raw: dict[str, Any] = field(default_factory=dict, compare=False)

    @property
    def item_ids(self) -> list[str]:
        return [item.item_id for item in self.selections]


def _as_int(value: Any, what: str) -> int:
    if isinstance(value, bool):  # bool is a subclass of int; reject it
        raise ChecklistError(f"{what} must be an integer, got boolean")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ChecklistError(f"{what} must be an integer, got {value!r}") from exc


def parse_checklist(data: dict[str, Any], *, base_dir: Path, docs_root_override: str | Path | None = None) -> Checklist:
    if not isinstance(data, dict):
        raise ChecklistError("checklist root must be a JSON object")

    review_id = str(data.get("review_id") or "").strip()
    if not review_id:
        raise ChecklistError("checklist missing required 'review_id'")

    rows = data.get("selections")
    if not isinstance(rows, list) or not rows:
        raise ChecklistError("checklist must contain a non-empty 'selections' list")

    docs_root_value = docs_root_override if docs_root_override is not None else data.get("docs_root", "docs")
    docs_root = Path(docs_root_value)
    if not docs_root.is_absolute():
        docs_root = (base_dir / docs_root).resolve()

    selections: list[Selection] = []
    seen_item_ids: set[str] = set()
    for index, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            raise ChecklistError(f"selection row {index} must be an object")
        item_id = str(row.get("item_id") or f"SEL-{index:03d}").strip()
        if item_id in seen_item_ids:
            raise ChecklistError(f"duplicate item_id {item_id!r} in checklist; item ids must be stable and unique")
        seen_item_ids.add(item_id)

        source_id = str(row.get("source_id") or f"SRC-{index:03d}").strip()
        file_value = row.get("file")
        if not file_value or not isinstance(file_value, str):
            raise ChecklistError(f"selection {item_id!r} missing required 'file'")
        page = _as_int(row.get("page"), f"selection {item_id!r} 'page'")
        if page < 1:
            raise ChecklistError(f"selection {item_id!r} 'page' is 1-based and must be >= 1, got {page}")

        tags = row.get("tags", [])
        if tags is None:
            tags = []
        if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
            raise ChecklistError(f"selection {item_id!r} 'tags' must be a list of strings")

        selections.append(
            Selection(
                seq=index,
                item_id=item_id,
                source_id=source_id,
                file=file_value,
                page=page,
                reason=str(row.get("reason") or ""),
                tags=tuple(tags),
                note=str(row.get("note") or ""),
            )
        )

    return Checklist(
        review_id=review_id,
        title=str(data.get("title") or review_id),
        investigator=str(data.get("investigator") or ""),
        submitted_at=str(data.get("submitted_at") or ""),
        docs_root=docs_root,
        selections=tuple(selections),
        raw=data,
    )


def load_checklist(path: str | Path, *, docs_root: str | Path | None = None) -> Checklist:
    """Load and validate a checklist JSON file."""
    checklist_path = Path(path).expanduser().resolve()
    try:
        data = json.loads(checklist_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ChecklistError(f"checklist file not found: {checklist_path}") from exc
    except json.JSONDecodeError as exc:
        raise ChecklistError(f"checklist is not valid JSON: {checklist_path} ({exc})") from exc
    checklist = parse_checklist(data, base_dir=checklist_path.parent, docs_root_override=docs_root)
    object.__setattr__(checklist, "source", checklist_path)
    return checklist
