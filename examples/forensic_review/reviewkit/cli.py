"""Command line interface for the forensic page-selection review kit.

Examples
--------
Run a checklist and write all artifacts::

    python -m reviewkit.cli run \
        --checklist work/checklist.json \
        --out output/run2 \
        --ledger output/confirmations.json

Confirm a record from a written ``records.jsonl``::

    python -m reviewkit.cli confirm \
        --records output/run1_initial/records.jsonl \
        --seq 1 \
        --ledger output/confirmations.json \
        --reviewer "复核员·周砚" --note "A-1 与原档一致"
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .ledger import ConfirmationLedger
from .report import print_comparison
from .runner import read_jsonl, run_review


def _cmd_run(args: argparse.Namespace) -> int:
    ledger = ConfirmationLedger(args.ledger) if args.ledger else None
    result = run_review(
        args.checklist,
        args.out,
        docs_root=args.docs_root,
        ledger=ledger,
        at=args.at,
    )
    stats = result.stats
    print(
        f"[run] review={stats['review_id']} total={stats['selections_total']} "
        f"ok={stats['pages_read_ok']} failed={stats['failures']} "
        f"unique_pages={stats['unique_physical_pages']} duplicates={stats['duplicate_citations']}"
    )
    for failure in result.failures:
        print(
            f"  [failure] seq={failure['seq']} {failure['selection']['item_id']} "
            f"{failure['failure']['code']}: {failure['failure']['message']}"
        )
    if args.compare:
        print_comparison(result.records, sys.stdout)
    if args.out:
        print(f"[run] artifacts written to {Path(args.out).resolve()}")
    return 0 if stats["failures"] == 0 or args.allow_failures else 0


def _cmd_confirm(args: argparse.Namespace) -> int:
    records = read_jsonl(args.records)
    target = None
    for record in records:
        if record.get("status") != "ok":
            continue
        if args.record_id and record["identity"]["record_id"] == args.record_id:
            target = record
            break
        if args.seq is not None and record["seq"] == args.seq:
            target = record
            break
    if target is None:
        print(f"[confirm] no matching successful record in {args.records}", file=sys.stderr)
        return 2
    ledger_path = args.ledger or (Path(args.records).parent / "confirmations.json")
    ledger = ConfirmationLedger(ledger_path)
    entry = ledger.confirm(
        target,
        args.reviewer,
        note=args.note or "",
        verdict=args.verdict,
        at=args.at,
    )
    print(json.dumps(entry, ensure_ascii=False, indent=2))
    print(f"[confirm] ledger: {ledger.store_path} ({len(ledger)} entries)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reviewkit",
        description="Forensic PDF page-selection review with provenance and confirmation ledger.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="process an investigator checklist")
    run_parser.add_argument("-c", "--checklist", required=True, help="path to checklist JSON")
    run_parser.add_argument("-o", "--out", required=True, help="artifact output directory")
    run_parser.add_argument("--docs-root", default=None, help="override documents root")
    run_parser.add_argument("--ledger", default=None, help="confirmation store JSON (optional)")
    run_parser.add_argument("--at", default=None, help="fixed ISO timestamp for the run")
    run_parser.add_argument("--compare", action="store_true", help="print preview/record comparison")
    run_parser.add_argument("--allow-failures", action="store_true", help="exit 0 even with failures")
    run_parser.set_defaults(func=_cmd_run)

    confirm_parser = subparsers.add_parser("confirm", help="sign off one record")
    confirm_parser.add_argument("-r", "--records", required=True, help="records.jsonl of a run")
    confirm_parser.add_argument("--seq", type=int, default=None, help="checklist seq to confirm")
    confirm_parser.add_argument("--record-id", default=None, help="record_id to confirm")
    confirm_parser.add_argument("--ledger", default=None, help="confirmation store JSON path")
    confirm_parser.add_argument("--reviewer", required=True, help="reviewer name/id")
    confirm_parser.add_argument("--note", default="", help="confirmation note")
    confirm_parser.add_argument("--verdict", default="confirmed", help="verdict label")
    confirm_parser.add_argument("--at", default=None, help="fixed confirmation timestamp")
    confirm_parser.set_defaults(func=_cmd_confirm)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
