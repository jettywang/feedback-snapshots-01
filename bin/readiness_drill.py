#!/usr/bin/env python3
"""Offline readiness drill for cibuildwheel's wheel-test integration.

Examples (from the repository root, using the project virtualenv):

    .venv/bin/python bin/readiness_drill.py all
    .venv/bin/python bin/readiness_drill.py rehearse --workdir readiness/drill-run
    .venv/bin/python bin/readiness_drill.py resume   --workdir readiness/drill-run
    .venv/bin/python bin/readiness_drill.py verify   --workdir readiness/drill-run

The ``all`` command runs the fault-injected rehearsal (target A completes,
target B aborts during its second-target test-requires install, the legacy
test directory is detected as a stale control), then resumes target B from
the same dependency input and independently verifies the evidence chain.
Everything is local and offline; no pip or network access is performed.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cibuildwheel.readiness import (
    DrillOutcome,
    ResumeResult,
    resume_run,
    run_rehearsal,
    verify_evidence,
)

DEFAULT_WORKDIR = REPO_ROOT / "readiness" / "drill-run"


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--workdir",
        default=str(DEFAULT_WORKDIR),
        help="Drill release-root/evidence directory (default: readiness/drill-run).",
    )
    common.add_argument(
        "--template",
        default=None,
        help="Fixture release-root template (default: readiness/fixtures/release-machine).",
    )

    parser = argparse.ArgumentParser(
        description="Offline cibuildwheel security-trial readiness drill with recording doubles.",
        allow_abbrev=False,
        parents=[common],
    )
    subparsers = parser.add_subparsers(dest="command")

    rehearse = subparsers.add_parser(
        "rehearse", parents=[common], help="Run the fault-injected acceptance rehearsal."
    )
    rehearse.add_argument(
        "--no-fault", action="store_true", help="Run both targets without injection."
    )

    subparsers.add_parser(
        "resume", parents=[common], help="Resume a rehearsed run from the unconfirmed stage."
    )
    subparsers.add_parser(
        "verify", parents=[common], help="Independently verify the evidence in a workdir."
    )
    subparsers.add_parser(
        "all", parents=[common], help="Rehearse with fault, resume, then verify (default)."
    )
    return parser


def print_report(workdir: Path) -> None:
    report_path = workdir / ".readiness" / "report.txt"
    if report_path.is_file():
        print(report_path.read_text(encoding="utf-8"), end="")
    else:
        print(f"no report found at {report_path}", file=sys.stderr)


def cmd_verify(workdir: Path) -> int:
    report = verify_evidence(workdir / ".readiness")
    for check in report.checks:
        mark = "PASS" if check.ok else "FAIL"
        print(f"[{mark}] {check.name}: {check.detail}")
    print(f"\nverify: {'OK' if report.ok else 'BROKEN'} ({len(report.checks)} checks)")
    return 0 if report.ok else 1


def cmd_rehearse(workdir: Path, template: str | None, no_fault: bool) -> int:
    outcome: DrillOutcome = run_rehearsal(
        workdir,
        template_dir=template,
        inject_failure=not no_fault,
    )
    print_report(workdir)
    if not outcome.scenario_matched or not outcome.verification.ok:
        print("rehearse: scenario expectation NOT matched", file=sys.stderr)
        return 1
    print("rehearse: scenario matched; evidence verified.", file=sys.stderr)
    return 0


def cmd_resume(workdir: Path) -> int:
    result: ResumeResult = resume_run(workdir)
    print_report(workdir)
    if result.restart_required or not result.verification.ok:
        print("resume: one or more targets require a full restart; see report.", file=sys.stderr)
        return 1
    if any(outcome.status != "ready-for-security-test" for outcome in result.targets.values()):
        print("resume: not every target reached qualification.", file=sys.stderr)
        return 1
    print(
        f"resume: targets {', '.join(result.resumed)} recovered from the same dependency input.",
        file=sys.stderr,
    )
    return 0


def cmd_all(workdir: Path, template: str | None) -> int:
    rehearse_code = cmd_rehearse(workdir, template, no_fault=False)
    if rehearse_code != 0:
        return rehearse_code
    print("\n##### RESUME FROM THE SAME DEPENDENCY INPUT #####\n")
    resume_code = cmd_resume(workdir)
    if resume_code != 0:
        return resume_code
    print("\n##### INDEPENDENT VERIFY #####\n")
    return cmd_verify(workdir)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    workdir = Path(args.workdir)
    command = args.command or "all"

    if command == "rehearse":
        return cmd_rehearse(workdir, args.template, args.no_fault)
    if command == "resume":
        return cmd_resume(workdir)
    if command == "verify":
        return cmd_verify(workdir)
    if command == "all":
        return cmd_all(workdir, args.template)
    parser.error(f"unknown command {command!r}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
