"""Standalone verifier: re-analyze an archive and exit non-zero on any failed check."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cibw_forensics.analyze import DEFAULT_ARCHIVE, analyze_archive


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify the cibuildwheel repair lineage investigation archive")
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    analysis = analyze_archive(args.archive)
    failed = [check for check in analysis["checks"] if not check["ok"]]
    if not args.quiet:
        for check in analysis["checks"]:
            mark = "PASS" if check["ok"] else "FAIL"
            print(f"[{mark}] {check['id']:<32} {check['title']}")
        verdict = analysis["verdict"]["released_object"]
        print("\nReleased ancestor:", verdict["rel"], verdict["sha256"])
        look = analysis["verdict"].get("same_name_lookalike")
        if look:
            print("Same-name pending candidate:", look["rel"], look["sha256"])
        print(
            f"\nVERIFICATION {'PASSED' if analysis['all_checks_pass'] else 'FAILED'}: "
            f"{len(analysis['checks']) - len(failed)}/{len(analysis['checks'])} checks ok"
        )
    return 0 if analysis["all_checks_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
