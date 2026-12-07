"""Approval-carry-over decision table for defined-name scope.

Historical approvals are keyed by (name, bound range). A prior approval may be
carried over only when the new workbook still maps the same spelling to the
same range under the same *effective scope kind*:

* local scope is effective only when the scope sheet, taken from the current
  <sheets> order, is the same sheet, and its range still matches; and
* global scope is effective when there is no local definition for the
  spelling on that sheet, and the global range still matches.

A localSheetId that happened to be numerically identical is not evidence.
This module makes that rule executable so it can be tested against the
samples rather than restated in prose.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, Optional, Tuple

from .audit import AuditResult, NameEntry

Status = str

CARRY = "carry"
RECONFIRM = "reconfirm"
REVOKE = "revoke"


@dataclass(frozen=True)
class Approval:
    name: str
    sheet: str
    range_text: str
    scope_kind: str  # "local" or "global"


@dataclass(frozen=True)
class Decision:
    approval: Approval
    status: Status
    effective_scope: str
    effective_range: Optional[str]
    reason: str


def _entry_scope(result: AuditResult, entry: NameEntry) -> str:
    if entry.local_sheet_id is None:
        return "global"
    return f"local:{result.sheets[entry.local_sheet_id].name}"


def decide(
    result: AuditResult, approvals: Iterable[Approval]
) -> Dict[Tuple[str, str], Decision]:
    decisions: Dict[Tuple[str, str], Decision] = {}
    for approval in approvals:
        if result.sheet_by_name(approval.sheet) is None:
            decisions[(approval.name, approval.sheet)] = Decision(
                approval, REVOKE, "none", None, "the approved sheet no longer exists"
            )
            continue
        entry = result.resolve(approval.name, approval.sheet)
        key = (approval.name, approval.sheet)
        if entry is None:
            decisions[key] = Decision(
                approval, REVOKE, "none", None, "no global fallback for this spelling"
            )
            continue

        scope = _entry_scope(result, entry)
        same_kind = scope.split(":", 1)[0] == approval.scope_kind
        same_sheet = scope in ("global", f"local:{approval.sheet}")
        same_range = entry.text == approval.range_text

        if same_kind and same_sheet and same_range:
            decisions[key] = Decision(
                approval,
                CARRY,
                scope,
                entry.text,
                "same effective scope sheet and same range",
            )
        elif not same_range:
            decisions[key] = Decision(
                approval,
                RECONFIRM,
                scope,
                entry.text,
                "the resolved range changed; the class decision may no longer apply",
            )
        elif not same_sheet:
            decisions[key] = Decision(
                approval,
                RECONFIRM,
                scope,
                entry.text,
                f"scope identity changed from {approval.sheet!r} to {scope}",
            )
        elif not same_kind:
            decisions[key] = Decision(
                approval,
                RECONFIRM,
                scope,
                entry.text,
                "the binding changed between a local and the global definition",
            )
        else:  # pragma: no cover - kept explicit for future scope kinds
            decisions[key] = Decision(
                approval, RECONFIRM, scope, entry.text, "scope metadata differs"
            )
    return decisions


def render(decisions: Dict[Tuple[str, str], Decision]) -> str:
    lines = [
        "| name | sheet | prior scope | current scope | current range | decision |",
        "|---|---|---|---|---|---|",
    ]
    for decision in decisions.values():
        approval = decision.approval
        lines.append(
            f"| {approval.name} | {approval.sheet} | {approval.scope_kind} "
            f"| {decision.effective_scope} | {decision.effective_range or '-'} "
            f"| {decision.status} |"
        )
    return "\n".join(lines)
