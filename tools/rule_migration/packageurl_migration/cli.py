# Copyright (c) the purl authors
# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .migration import (
    RECEIPTS_DIRNAME,
    build_receipt,
    confirm_items,
    effective_review_state,
    load_receipt,
    next_receipt_id,
    rollback_verify,
    write_receipt,
)
from .models import (
    REVIEW_PENDING,
    RuleSet,
    load_ledger,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _print_json(payload) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))


def cmd_snapshot(args: argparse.Namespace) -> int:
    ruleset = RuleSet.load(args.ruleset_dir)
    snapshot = ruleset.to_snapshot()
    snapshot["fingerprint"] = ruleset.fingerprint()
    _print_json(snapshot)
    return 0


def cmd_migrate(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir)
    old_ruleset = RuleSet.load(args.old_ruleset)
    new_ruleset = RuleSet.load(args.new_ruleset)
    ledger = load_ledger(args.ledger)
    receipt_id = next_receipt_id(work_dir)
    created_at = args.created_at or _utc_now()

    receipt = build_receipt(
        ledger=ledger,
        old_ruleset=old_ruleset,
        new_ruleset=new_ruleset,
        receipt_id=receipt_id,
        created_at=created_at,
        strict=args.strict,
    )
    path = write_receipt(receipt, work_dir)
    _print_json(
        {
            "receipt_id": receipt.receipt_id,
            "path": str(path),
            "old_generation": receipt.old_generation,
            "new_generation": receipt.new_generation,
            "old_ruleset_fingerprint": receipt.old_ruleset_fingerprint,
            "new_ruleset_fingerprint": receipt.new_ruleset_fingerprint,
            "digest": receipt.digest,
            "summary": receipt.summary,
        }
    )
    return 0


def cmd_confirm(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir)
    receipt = load_receipt(work_dir / RECEIPTS_DIRNAME / f"{args.receipt}.json")
    item_ids = set(args.items or [])
    if args.all_pending:
        states = effective_review_state(receipt, work_dir)
        item_ids.update(
            item.item_id
            for item in receipt.items
            if states.get(item.item_id) == REVIEW_PENDING
        )
    if not item_ids:
        print("No items to confirm", file=sys.stderr)
        return 2
    result = confirm_items(
        work_dir=work_dir,
        receipt_id=args.receipt,
        item_ids=item_ids,
        confirmed_by=args.by,
        confirmed_at=args.at or _utc_now(),
        note=args.note or "",
    )
    _print_json(result)
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir)
    receipt = load_receipt(work_dir / RECEIPTS_DIRNAME / f"{args.receipt}.json")
    data = receipt.to_dict()
    data["digest_verified"] = receipt.verify_digest()
    data["effective_review_states"] = effective_review_state(receipt, work_dir)
    _print_json(data)
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir)
    receipt = load_receipt(work_dir / RECEIPTS_DIRNAME / f"{args.receipt}.json")
    ruleset = RuleSet.load(args.ruleset)
    report = rollback_verify(receipt=receipt, ruleset=ruleset, work_dir=work_dir)
    _print_json(report)
    return 0 if report["all_items_match"] and report["receipt_digest_ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="purl-rule-migration",
        description="Offline comparison and migration receipts for PURL validation rules.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    snapshot = sub.add_parser("snapshot", help="Print a deterministic rule-set snapshot.")
    snapshot.add_argument("ruleset_dir")
    snapshot.set_defaults(func=cmd_snapshot)

    migrate = sub.add_parser("migrate", help="Compare two rule generations and emit a receipt.")
    migrate.add_argument("--old-ruleset", required=True)
    migrate.add_argument("--new-ruleset", required=True)
    migrate.add_argument("--ledger", required=True)
    migrate.add_argument("--work-dir", required=True)
    migrate.add_argument("--strict", action="store_true")
    migrate.add_argument("--created-at")
    migrate.set_defaults(func=cmd_migrate)

    confirm = sub.add_parser("confirm", help="Mark pending receipt items as confirmed.")
    confirm.add_argument("--receipt", required=True)
    confirm.add_argument("--work-dir", required=True)
    confirm.add_argument("--items", nargs="*")
    confirm.add_argument("--all-pending", action="store_true")
    confirm.add_argument("--by", required=True)
    confirm.add_argument("--at")
    confirm.add_argument("--note", default="")
    confirm.set_defaults(func=cmd_confirm)

    show = sub.add_parser("show", help="Print one receipt with effective review states.")
    show.add_argument("--receipt", required=True)
    show.add_argument("--work-dir", required=True)
    show.set_defaults(func=cmd_show)

    rollback = sub.add_parser(
        "rollback",
        help="Replay a rule generation and reconcile item signatures against a receipt.",
    )
    rollback.add_argument("--receipt", required=True)
    rollback.add_argument("--ruleset", required=True)
    rollback.add_argument("--work-dir", required=True)
    rollback.set_defaults(func=cmd_rollback)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
