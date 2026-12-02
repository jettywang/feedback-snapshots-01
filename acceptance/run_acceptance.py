#!/usr/bin/env python3
"""Run the end-to-end supplier-JUnit DLP acceptance chain.

Steps:
1. clean ``acceptance/out``;
2. run the scenario suite with the real pytest JUnit consumer
   (``--junitxml=public-supplier.xml`` + ``junit_logging=all``) and three local
   plugins from ``acceptance/dlp_chain``:
   - ``authorization_plugin``: per-instance/per-phase grant decisions via the
     ``pytest_junit_export_authorize`` hook;
   - ``audit_plugin``: internal auditor reading raw reports before/after the
     public write and emitting ``audit-before/after.jsonl`` +
     ``internal-audit.xml``;
   - ``retry_plugin``: one-shot same-nodeid retry of the marked case;
3. run ``dlp_chain/verify.py`` to parse the two material types and compare
   instances, statistics and public fields.

The scenario is expected to fail (business + cleanup failures); pytest exit
codes 0/1 are accepted from the test run; the verifier verdict is the gate.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ACCEPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = ACCEPT_DIR.parent
CHAIN_DIR = ACCEPT_DIR / "dlp_chain"
OUT_DIR = ACCEPT_DIR / "out"
SUITE_DIR = ACCEPT_DIR / "suite"


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for artifact in OUT_DIR.glob("*"):
        if artifact.is_file():
            artifact.unlink()

    env = os.environ.copy()
    env["PYTHONPATH"] = str(CHAIN_DIR) + os.pathsep + env.get("PYTHONPATH", "")
    env["DLP_OUT_DIR"] = str(OUT_DIR)
    env["DLP_GRANT_PATH"] = str(CHAIN_DIR / "supplier-grant.json")

    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-o",
        "addopts=",
        "-o",
        "minversion=0",
        "-p",
        "no:hypothesispytest",
        "-p",
        "retry_plugin",
        "-p",
        "authorization_plugin",
        "-p",
        "audit_plugin",
        "--junitxml",
        str(OUT_DIR / "public-supplier.xml"),
        "-o",
        "junit_logging=all",
        "-o",
        "junit_family=xunit2",
        str(SUITE_DIR),
    ]

    console_log = OUT_DIR / "pytest-console.log"
    with console_log.open("w", encoding="utf-8") as log_handle:
        proc = subprocess.run(
            cmd,
            cwd=REPO_ROOT,
            env=env,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
        )

    console_text = console_log.read_text(encoding="utf-8", errors="replace")
    tail = "\n".join(console_text.splitlines()[-25:])
    print(tail)
    print(f"\n[run_acceptance] pytest exit code: {proc.returncode} "
          f"(failures are expected; full log: {console_log})")
    if proc.returncode not in (0, 1):
        print("[run_acceptance] unexpected pytest exit code")

    sys.path.insert(0, str(CHAIN_DIR))
    import contextlib
    import io

    import verify as dlp_verify  # noqa: E402

    report_buffer = io.StringIO()
    with contextlib.redirect_stdout(report_buffer):
        passed = dlp_verify.verify(OUT_DIR)
    report_text = report_buffer.getvalue()
    (OUT_DIR / "verification.log").write_text(report_text, encoding="utf-8")
    print(report_text)
    return 0 if passed and proc.returncode in (0, 1) else 1


if __name__ == "__main__":
    raise SystemExit(main())
