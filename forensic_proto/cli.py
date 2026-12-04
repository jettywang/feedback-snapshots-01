"""Command line entry point for the license-expression forensic prototype.

Examples (run from the repository root)::

    python -m forensic_proto.cli audit --snapshot baseline
    python -m forensic_proto.cli audit --snapshot swapped-attribution
    python -m forensic_proto.cli verify \
        --report forensic_proto/out/baseline/forensic_report.json
    python -m forensic_proto.cli symbols --snapshot baseline
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .case import CaseBundle
from .engine import audit_snapshot, build_simple_table
from .report import (
    read_report_json,
    render_report_markdown,
    write_report_json,
    write_simple_table_files,
    write_verification_json,
)
from .verify import verify_report

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_CASE = PACKAGE_DIR / "case_data"
DEFAULT_OUT_ROOT = PACKAGE_DIR / "out"


def _print_verification_summary(verification: dict) -> None:
    print(
        f"[verify] {verification['passed_count']}/{verification['check_count']} checks passed "
        f"-> ok={verification['ok']}"
    )
    for check in verification["checks"]:
        marker = "PASS" if check["ok"] else "FAIL"
        print(f"  [{marker}] {check['id']}: {check['title']}")
        if not check["ok"]:
            print(f"         detail: {json.dumps(check['detail'], ensure_ascii=False)[:800]}")


def run_audit(case_dir: Path, snapshot: str, out_dir: Path) -> int:
    case = CaseBundle(case_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1) analyze from the real library pipeline.
    report = audit_snapshot(case, snapshot)

    # 2) write the report to disk ...
    report_path = write_report_json(report, out_dir)
    print(f"[audit:{snapshot}] report written: {report_path}")

    # 3) ... read it back and verify from the re-read object.
    reloaded = read_report_json(report_path)
    verification = verify_report(reloaded, case)
    verification_path = write_verification_json(verification, out_dir)
    print(f"[audit:{snapshot}] verification written: {verification_path}")

    markdown_path = out_dir / "forensic_report.md"
    markdown_path.write_text(
        render_report_markdown(reloaded, verification), encoding="utf-8"
    )
    print(f"[audit:{snapshot}] markdown report: {markdown_path}")

    table_paths = write_simple_table_files(reloaded["simple_symbol_table"], out_dir)
    for path in table_paths:
        print(f"[audit:{snapshot}] simple symbol table: {path}")

    _print_verification_summary(verification)
    return 0 if verification["ok"] else 1


def cmd_audit(args: argparse.Namespace) -> int:
    out_dir = Path(args.out) if args.out else DEFAULT_OUT_ROOT / args.snapshot
    return run_audit(Path(args.case), args.snapshot, out_dir)


def cmd_verify(args: argparse.Namespace) -> int:
    report_path = Path(args.report)
    report = read_report_json(report_path)
    case_root = args.case or report.get("case", {}).get("case_root") or DEFAULT_CASE
    case = CaseBundle(case_root)
    verification = verify_report(report, case)
    out_dir = Path(args.out) if args.out else report_path.parent
    path = write_verification_json(verification, out_dir)
    print(f"[verify] verification written: {path}")
    _print_verification_summary(verification)
    return 0 if verification["ok"] else 1


def cmd_symbols(args: argparse.Namespace) -> int:
    case = CaseBundle(args.case)
    table = build_simple_table(case, args.snapshot)
    out_dir = Path(args.out) if args.out else DEFAULT_OUT_ROOT / args.snapshot
    paths = write_simple_table_files(table, out_dir)
    print(f"[symbols] position-free plain symbol table for snapshot {args.snapshot}:")
    for row in table["symbols"]:
        print(
            f"  {row['order']:>2}. {row['symbol_key']:<28} "
            f"{row['symbol_type']:<16} count={row['occurrence_record_count']} "
            f"branches={','.join(row['branches']) or '-'}"
        )
    for path in paths:
        print(f"[symbols] written: {path}")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    failures = 0
    for snapshot in ("baseline", "swapped-attribution"):
        out_dir = DEFAULT_OUT_ROOT / snapshot
        code = run_audit(Path(args.case), snapshot, out_dir)
        failures += code != 0
    print("[demo] artifacts under", DEFAULT_OUT_ROOT)
    return 1 if failures else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forensic_proto",
        description="license-expression WITH-exception pairing forensic prototype",
    )
    parser.add_argument("--case", default=str(DEFAULT_CASE), help="case bundle directory")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_case(subparser: argparse.ArgumentParser) -> None:
        subparser.add_argument("--case", default=str(DEFAULT_CASE), help="case bundle directory")

    p_audit = sub.add_parser("audit", help="scan a snapshot, write+re-read report and verify")
    add_case(p_audit)
    p_audit.add_argument("--snapshot", default="baseline")
    p_audit.add_argument("--out", default=None)
    p_audit.set_defaults(func=cmd_audit)

    p_verify = sub.add_parser("verify", help="re-read a report JSON and run all checks")
    add_case(p_verify)
    p_verify.add_argument("--report", required=True)
    p_verify.add_argument("--out", default=None)
    p_verify.set_defaults(func=cmd_verify)

    p_symbols = sub.add_parser("symbols", help="emit the position-free plain symbol table")
    add_case(p_symbols)
    p_symbols.add_argument("--snapshot", default="baseline")
    p_symbols.add_argument("--out", default=None)
    p_symbols.set_defaults(func=cmd_symbols)

    p_demo = sub.add_parser("demo", help="run baseline and swapped audits")
    add_case(p_demo)
    p_demo.set_defaults(func=cmd_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
