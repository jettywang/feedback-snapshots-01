"""Run the batch launch-chain acceptance matrix on asyncio and Trio.

Usage::

    python -m batch_service.demo

Exits with status 0 only when every check passes on both backends.  A JSON copy
of the report is written to ``$TMPDIR/batch_service_acceptance_report.json``
(or the current directory when ``TMPDIR`` is unset).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from .acceptance import render_text_with_journals, run_matrix_with_journals


def main() -> int:
    report, journals = run_matrix_with_journals()
    text = render_text_with_journals(report, journals)
    print(text)

    report_path = (
        Path(os.environ.get("TMPDIR") or ".") / "batch_service_acceptance_report.json"
    )
    try:
        report_path.write_text(
            json.dumps(report.to_dict(journals), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"\nJSON report written to: {report_path}")
    except OSError as exc:  # best-effort artifact
        print(f"\nCould not write JSON report: {exc}", file=sys.stderr)

    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
