"""End-to-end verification entry point.

    .venv/bin/python -m archive_budget_lab.verify            # regenerate corpus + full matrix
    .venv/bin/python -m archive_budget_lab.verify --offline    # reuse evidence/comparison.json
    .venv/bin/python -m archive_budget_lab.verify --no-regen     # keep existing sample files

Exits non-zero if any hard acceptance criterion fails.
"""

from __future__ import annotations

import argparse
import json
import sys

from .compare import run_matrix
from .criteria import evaluate
from .samples import EVIDENCE_DIR, build_all, load_manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="archive two-budget acceptance verification")
    parser.add_argument("--offline", action="store_true",
                        help="evaluate the existing evidence/comparison.json without rerunning")
    parser.add_argument("--no-regen", action="store_true",
                        help="do not regenerate the sample corpus before the matrix")
    args = parser.parse_args(argv)

    if args.offline:
        report = json.loads((EVIDENCE_DIR / "comparison.json").read_text())
    else:
        if not args.no_regen:
            manifest = build_all()
            print(
                f"corpus: {manifest['total_data_mib']} MiB "
                f"(ceiling 64 MiB, within={manifest['corpus_within_64_mib']})"
            )
        else:
            load_manifest()
        report = run_matrix(regenerate=False)

    result = evaluate(report)
    print("\n" + "=" * 78)
    for check in result["checks"]:
        mark = "PASS" if check["pass"] else "FAIL"
        print(f"[{mark}] {check['id']}: {check['title']}")
        print(f"       {check['detail']}")
    print("=" * 78)
    print(
        f"ACCEPTANCE {'PASS' if result['overall_pass'] else 'FAIL'} "
        f"({result['passed']}/{result['total_checks']} checks; "
        f"hard_failed={result['hard_failed']})"
    )
    print(f"evidence: {EVIDENCE_DIR / 'criteria.json'}")
    print(f"report:   {EVIDENCE_DIR / 'acceptance-report.md'}")
    print(f"table:    {EVIDENCE_DIR / 'comparison.md'}")
    return 0 if result["overall_pass"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
