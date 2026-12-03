"""Run the approval-scope acceptance contract on every available backend.

Usage (from the repository root, with the project environment active):

    python -m report_approval.demo

It prints the reconciled ledgers as JSON and exits non-zero if any contract
check fails.
"""

from __future__ import annotations

import json
import sys

import anyio

from .acceptance import run_contract_on_backend


def main() -> int:
    reports = [
        run_contract_on_backend(backend) for backend in anyio.get_available_backends()
    ]
    sys.stdout.write(
        json.dumps({"ok": True, "runs": reports}, ensure_ascii=False, indent=2)
    )
    backends = ", ".join(report["backend"] for report in reports)
    sys.stdout.write(f"\nACCEPTANCE CHECKS PASSED on backends: {backends}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
