# Copyright (c) the purl authors
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from .engine import compare_outcomes, validate_purl
from .models import (
    REVIEW_CONFIRMED,
    REVIEW_PENDING,
    REVIEWABLE_STATUSES,
    Coordinate,
    MigrationReceipt,
    ReceiptItem,
    RuleSet,
    STATUS_CHANGED,
    STATUS_IMPROVED,
    STATUS_INCOMPARABLE,
    STATUS_REGRESSED,
    STATUS_UNCHANGED,
    sha256_of,
)

RECEIPTS_DIRNAME = "receipts"
REVIEW_LOG_FILENAME = "review-log.json"
RECEIPT_PREFIX = "RCP-"


def next_receipt_id(work_dir: Path) -> str:
    receipts_dir = work_dir / RECEIPTS_DIRNAME
    highest = 0
    if receipts_dir.exists():
        for path in receipts_dir.glob(f"{RECEIPT_PREFIX}*.json"):
            suffix = path.stem[len(RECEIPT_PREFIX) :]
            if suffix.isdigit():
                highest = max(highest, int(suffix))
    return f"{RECEIPT_PREFIX}{highest + 1:04d}"


def _default_review_state(change_status: str) -> str:
    return REVIEW_PENDING if change_status in REVIEWABLE_STATUSES else REVIEW_CONFIRMED


def build_receipt(
    ledger: list[Coordinate],
    old_ruleset: RuleSet,
    new_ruleset: RuleSet,
    receipt_id: str,
    created_at: str,
    strict: bool = False,
) -> MigrationReceipt:
    items: list[ReceiptItem] = []
    summary: dict[str, int] = {}
    review_summary = {REVIEW_PENDING: 0, REVIEW_CONFIRMED: 0}

    for coordinate in ledger:
        old_outcome = validate_purl(coordinate.purl, old_ruleset.rules, strict=strict)
        new_outcome = validate_purl(coordinate.purl, new_ruleset.rules, strict=strict)
        change_status, incomparable_reason = compare_outcomes(old_outcome, new_outcome)
        review_state = _default_review_state(change_status)

        old_fingerprint = old_ruleset.rules.get(old_outcome.rule_type or "")
        new_fingerprint = new_ruleset.rules.get(new_outcome.rule_type or "")

        detail = _explain(coordinate, old_outcome, new_outcome, change_status)

        items.append(
            ReceiptItem(
                item_id=coordinate.item_id,
                purl=coordinate.purl,
                change_status=change_status,
                review_state=review_state,
                old_generation=old_ruleset.generation,
                new_generation=new_ruleset.generation,
                old_rule_fingerprint=old_fingerprint.fingerprint() if old_fingerprint else None,
                new_rule_fingerprint=new_fingerprint.fingerprint() if new_fingerprint else None,
                old_outcome=old_outcome.to_dict(),
                new_outcome=new_outcome.to_dict(),
                incomparable_reason=incomparable_reason,
                detail=detail,
            )
        )
        summary[change_status] = summary.get(change_status, 0) + 1
        review_summary[review_state] += 1

    summary[f"review_{REVIEW_PENDING}"] = review_summary[REVIEW_PENDING]
    summary[f"review_{REVIEW_CONFIRMED}"] = review_summary[REVIEW_CONFIRMED]
    summary["total"] = len(items)

    receipt = MigrationReceipt(
        receipt_id=receipt_id,
        old_generation=old_ruleset.generation,
        new_generation=new_ruleset.generation,
        old_ruleset_fingerprint=old_ruleset.fingerprint(),
        new_ruleset_fingerprint=new_ruleset.fingerprint(),
        strict=strict,
        created_at=created_at,
        items=items,
        summary=summary,
        digest="",
    )
    receipt.digest = receipt.compute_digest()
    return receipt


def _explain(coordinate, old_outcome, new_outcome, change_status) -> str:
    if change_status == STATUS_UNCHANGED:
        return (
            f"Findings identical under {coordinate.approved_under_generation} "
            f"and the new generation; original basis remains authoritative."
        )
    if change_status == STATUS_IMPROVED:
        return "Findings weakened or cleared under the new generation."
    if change_status == STATUS_REGRESSED:
        return "New findings are stricter than the recorded approval basis; re-review required."
    if change_status == STATUS_CHANGED:
        return "Findings changed at the same severity level; re-review required."
    return (
        "No comparable rule or parseable purl in both generations; the source of the gap "
        "is stated and the original basis is retained."
    )


def write_receipt(receipt: MigrationReceipt, work_dir: Path) -> Path:
    receipts_dir = work_dir / RECEIPTS_DIRNAME
    receipts_dir.mkdir(parents=True, exist_ok=True)
    target = receipts_dir / f"{receipt.receipt_id}.json"
    if target.exists():
        raise FileExistsError(f"Receipt already exists: {target}")
    target.write_text(
        json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return target


def load_receipt(path: str | Path) -> MigrationReceipt:
    return MigrationReceipt.from_file(path)


def load_review_log(work_dir: Path) -> dict[str, Any]:
    log_path = work_dir / REVIEW_LOG_FILENAME
    if not log_path.exists():
        return {"entries": []}
    return json.loads(log_path.read_text(encoding="utf-8"))


def _write_review_log(work_dir: Path, log: dict[str, Any]) -> Path:
    log_path = work_dir / REVIEW_LOG_FILENAME
    log_path.write_text(
        json.dumps(log, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return log_path


def confirm_items(
    work_dir: Path,
    receipt_id: str,
    item_ids: set[str],
    confirmed_by: str,
    confirmed_at: str,
    note: str = "",
) -> dict[str, Any]:
    """Mark pending items confirmed. Receipts themselves are never rewritten."""
    receipt_path = work_dir / RECEIPTS_DIRNAME / f"{receipt_id}.json"
    receipt = load_receipt(receipt_path)
    known = {item.item_id: item for item in receipt.items}
    unknown = sorted(item_ids - set(known))
    if unknown:
        raise KeyError(f"Unknown item ids for {receipt_id}: {', '.join(unknown)}")

    effective_states = effective_review_state(receipt, work_dir)
    already_confirmed = sorted(
        item_id for item_id in item_ids if effective_states[item_id] == REVIEW_CONFIRMED
    )
    pending = sorted(item_ids - set(already_confirmed))

    log = load_review_log(work_dir)
    for item_id in pending:
        item = known[item_id]
        entry = {
            "entry_id": f"{receipt_id}:{item_id}",
            "receipt_id": receipt_id,
            "item_id": item_id,
            "purl": item.purl,
            "from_state": REVIEW_PENDING,
            "to_state": REVIEW_CONFIRMED,
            "confirmed_by": confirmed_by,
            "confirmed_at": confirmed_at,
            "note": note,
            "receipt_digest": receipt.digest,
        }
        entry["digest"] = sha256_of({k: v for k, v in entry.items() if k != "digest"})
        log["entries"].append(entry)
    _write_review_log(work_dir, log)

    return {
        "receipt_id": receipt_id,
        "confirmed": pending,
        "already_confirmed": already_confirmed,
        "review_log": str(work_dir / REVIEW_LOG_FILENAME),
    }


def effective_review_state(receipt: MigrationReceipt, work_dir: Path) -> dict[str, str]:
    """Merge immutable receipt states with the append-only review log."""
    states = {item.item_id: item.review_state for item in receipt.items}
    log = load_review_log(work_dir)
    for entry in log["entries"]:
        if entry["receipt_id"] == receipt.receipt_id and entry["item_id"] in states:
            states[entry["item_id"]] = entry["to_state"]
    return states


@dataclass
class RollbackLine:
    item_id: str
    purl: str
    change_status: str
    replayed_generation: str
    recorded_outcome_signature: str
    replayed_outcome_signature: str
    matches: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "purl": self.purl,
            "change_status": self.change_status,
            "replayed_generation": self.replayed_generation,
            "recorded_outcome_signature": self.recorded_outcome_signature,
            "replayed_outcome_signature": self.replayed_outcome_signature,
            "matches": self.matches,
        }


def rollback_verify(
    receipt: MigrationReceipt,
    ruleset: RuleSet,
    work_dir: Path,
    strict: Optional[bool] = None,
) -> dict[str, Any]:
    """Replay a generation against the receipt and reconcile every item."""
    if ruleset.generation not in (receipt.old_generation, receipt.new_generation):
        raise ValueError(
            f"Ruleset generation {ruleset.generation!r} is neither side of receipt "
            f"{receipt.receipt_id} ({receipt.old_generation!r} -> {receipt.new_generation!r})"
        )
    strict = receipt.strict if strict is None else strict
    use_old = ruleset.generation == receipt.old_generation
    lines: list[RollbackLine] = []

    for item in receipt.items:
        recorded = item.old_outcome if use_old else item.new_outcome
        replayed = validate_purl(item.purl, ruleset.rules, strict=strict)
        lines.append(
            RollbackLine(
                item_id=item.item_id,
                purl=item.purl,
                change_status=item.change_status,
                replayed_generation=ruleset.generation,
                recorded_outcome_signature=recorded["signature"],
                replayed_outcome_signature=replayed.signature(),
                matches=recorded["signature"] == replayed.signature(),
            )
        )

    review_states = effective_review_state(receipt, work_dir)
    all_match = all(line.matches for line in lines)
    digest_ok = receipt.verify_digest()
    return {
        "receipt_id": receipt.receipt_id,
        "receipt_digest_ok": digest_ok,
        "replayed_generation": ruleset.generation,
        "strict": strict,
        "all_items_match": all_match,
        "review_states": review_states,
        "items": [line.to_dict() for line in lines],
    }
