"""Command line entry point that runs scenarios and prints PASS/FAIL evidence."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import traceback
from pathlib import Path
from typing import Any

from . import checks, metrics, scenarios
from .workload import wal_size

SCENARIOS = ("convergence", "busy", "crash", "latency", "all")


def _fresh_dir(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)


def _run_one(name: str, db_path: str, out_dir: Path) -> dict[str, Any]:
    log = metrics.MetricLog(str(out_dir / f"{name}.events.jsonl"))
    if name == "convergence":
        result = scenarios.convergence_scenario(db_path, log)
        records = log.read()
        check_results = checks.convergence_checks(result, records)
    elif name == "busy":
        result = scenarios.busy_checkpoint_scenario(db_path, log)
        check_results = checks.busy_checks(result)
    elif name == "crash":
        result = scenarios.crash_scenario(db_path, log)
        check_results = checks.crash_checks(result)
    elif name == "latency":
        result = scenarios.latency_scenario(db_path, log)
        check_results = checks.latency_checks(result)
    else:  # pragma: no cover - guarded by argparse choices
        raise ValueError(name)

    document = {
        "scenario": name,
        "db_path": db_path,
        "final_wal_bytes": wal_size(db_path),
        "result": result,
        "checks": [item.as_dict() for item in check_results],
        "all_passed": all(item.passed for item in check_results),
    }
    with open(out_dir / f"{name}.result.json", "w") as handle:
        json.dump(document, handle, indent=2, sort_keys=True)
    return document


def _print_document(document: dict[str, Any]) -> None:
    print(f"\n=== scenario: {document['scenario']} ===")
    for item in document["checks"]:
        verdict = "PASS" if item["passed"] else "FAIL"
        print(f"  [{verdict}] {item['name']}  -- {item['detail']}")
    print(f"  -> overall: {'PASS' if document['all_passed'] else 'FAIL'}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="APSW WAL convergence verification harness")
    parser.add_argument("scenario", choices=SCENARIOS)
    parser.add_argument(
        "--out",
        default=None,
        help="directory for JSONL events and result documents (default: ./wal_runs/<scenario>)",
    )
    parser.add_argument(
        "--keep-db",
        action="store_true",
        help="keep the database directory instead of removing it before a run",
    )
    args = parser.parse_args(argv)

    chosen = ["convergence", "busy", "crash", "latency"] if args.scenario == "all" else [args.scenario]
    base_out = Path(args.out) if args.out else Path("wal_runs")
    overall_ok = True

    for name in chosen:
        out_dir = base_out if args.scenario != "all" and args.out else base_out / name
        data_dir = out_dir / "data"
        if not args.keep_db:
            _fresh_dir(out_dir)
            data_dir.mkdir(parents=True)
        else:
            out_dir.mkdir(parents=True, exist_ok=True)
            data_dir.mkdir(parents=True, exist_ok=True)
        db_path = str(data_dir / "app.db")

        try:
            document = _run_one(name, db_path, out_dir)
        except Exception:
            print(f"scenario {name} raised an exception:", file=sys.stderr)
            traceback.print_exc()
            overall_ok = False
            continue
        _print_document(document)
        overall_ok = overall_ok and document["all_passed"]

    print("\nArtifacts under:", str(base_out))
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
