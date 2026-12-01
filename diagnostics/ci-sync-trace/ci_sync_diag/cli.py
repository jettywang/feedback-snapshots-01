"""Command line entry point for the ci-sync-trace diagnostic.

Examples
--------
``diagnostics/ci-sync-trace/run_diagnostic.sh``
    Run the full matrix (both check orders x four scenarios).

``python -m ci_sync_diag.cli --orders alpha-first --scenarios env-hint-switch``
    Run a single order/scenario from the ``ci-sync-trace`` directory.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = TOOL_DIR.parents[1]  # workspace root containing pipenv/ and .venv/

# Make the repository checkout's pipenv importable even if the caller's default
# python lacks the editable install.  The wrapper script prefers .venv/bin/python.
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from .diagnose import CLASSIFICATION_LABELS  # noqa: E402
from .fixtures import build_template  # noqa: E402
from .ledger import Ledger, new_run_id  # noqa: E402
from .report import build_report_payload, write_report_files  # noqa: E402
from .runner import ORDER_PROJECTS, SCENARIOS, run_case  # noqa: E402


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="ci_sync_diag",
        description="Rerunnable pipenv sync cross-project attribution diagnostic.",
    )
    parser.add_argument(
        "--out",
        default=str(TOOL_DIR / "runs"),
        help="Directory where timestamped run artifacts are written (default: ./runs).",
    )
    parser.add_argument(
        "--orders",
        choices=("both", "alpha-first", "beta-first"),
        default="both",
        help="Project check order(s) to run (default: both, for the order-swap check).",
    )
    parser.add_argument(
        "--scenarios",
        default="all",
        help="Comma-separated subset of: " + ",".join(SCENARIOS) + " (default: all).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if any case classification differs from the injected expectation.",
    )
    parser.add_argument(
        "--no-latest-copy",
        action="store_true",
        help="Do not refresh LATEST_REPORT.md / latest-run.json in the tool directory.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    orders = (
        ["alpha-first", "beta-first"] if args.orders == "both" else [args.orders]
    )
    if args.scenarios == "all":
        scenarios = list(SCENARIOS)
    else:
        scenarios = [item.strip() for item in args.scenarios.split(",") if item.strip()]
        unknown = [s for s in scenarios if s not in SCENARIOS]
        if unknown:
            print(f"Unknown scenario(s): {unknown}; valid: {SCENARIOS}", file=sys.stderr)
            return 2

    run_id = new_run_id()
    run_dir = Path(args.out).expanduser().resolve() / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    ledger = Ledger(run_dir=run_dir, run_id=run_id)

    print(f"[ci-sync-trace] run_id={run_id}", flush=True)
    print(f"[ci-sync-trace] run_dir={run_dir}", flush=True)
    print(f"[ci-sync-trace] python={sys.executable} ({sys.version.split()[0]})", flush=True)

    template_root = build_template(run_dir, sys.executable)
    print(f"[ci-sync-trace] pristine fixture template={template_root}", flush=True)

    cases = []
    for order in orders:
        origin_id, intruder_id = ORDER_PROJECTS[order]
        print(f"[ci-sync-trace] === order={order}: origin={origin_id} intruder={intruder_id} ===", flush=True)
        for scenario in scenarios:
            case_id = f"{order}--{scenario}"
            print(f"[ci-sync-trace] --- case {case_id} ---", flush=True)
            case = run_case(
                ledger,
                run_dir=run_dir,
                template_fixtures_root=template_root,
                order=order,
                scenario=scenario,
                harness_python=sys.executable,
            )
            cases.append(case)
            chain_status = case["chain"].get("status")
            calls = len(case["install_calls"])
            print(
                f"[ci-sync-trace]     chain={chain_status} install_calls={calls} "
                f"events={len(case['events'])}",
                flush=True,
            )

    payload = build_report_payload(run_id=run_id, run_dir=run_dir, argv=sys.argv, cases=cases)
    md_path, csv_path, json_path = write_report_files(run_dir, payload)
    ledger.write_json("cases-raw.json", cases)

    if not args.no_latest_copy:
        latest_md = TOOL_DIR / "LATEST_REPORT.md"
        shutil.copyfile(md_path, latest_md)
        (TOOL_DIR / "latest-run.json").write_text(
            json.dumps(
                {
                    "run_id": run_id,
                    "run_dir": str(run_dir),
                    "report_md": str(md_path),
                    "table_csv": str(csv_path),
                    "report_json": str(json_path),
                    "events_jsonl": str(run_dir / "events.jsonl"),
                    "expectation_summary": payload["expectation_summary"],
                    "attribution_all_attributable": payload["attribution"]["all_attributable"],
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )

    print("\n[ci-sync-trace] ===== diagnostic table =====", flush=True)
    for diag in payload["cases"]:
        label = CLASSIFICATION_LABELS.get(diag["classification"], diag["classification"])
        match = "OK " if diag["expectation_matches"] else "MISMATCH"
        print(
            f"[{match}] {diag['case_id']:<34} -> {diag['classification']:<22} {label}",
            flush=True,
        )
    print(f"\n[ci-sync-trace] report : {md_path}", flush=True)
    print(f"[ci-sync-trace] csv    : {csv_path}", flush=True)
    print(f"[ci-sync-trace] events : {run_dir / 'events.jsonl'}", flush=True)

    if args.strict:
        if payload["expectation_summary"]["mismatches"] or not payload["attribution"]["all_attributable"]:
            print("[ci-sync-trace] STRICT check failed.", file=sys.stderr, flush=True)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
