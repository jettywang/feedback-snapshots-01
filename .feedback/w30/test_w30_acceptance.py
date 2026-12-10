"""Pytest wrapper around the W30 executable acceptance specification.

The detailed scenario lives in ``w30_acceptance.py``; this module makes it
collectable by pytest and runs the complete crash/reopen/retry/P99/FD
verification in isolated subprocesses.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "w30_acceptance.py"
REPO_ROOT = HERE.parents[1]


def _load_script_module():
    spec = importlib.util.spec_from_file_location("w30_acceptance", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_acceptance_script_all_phases_pass() -> None:
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "all"],
        capture_output=True,
        text=True,
        timeout=240,
        cwd=str(REPO_ROOT),
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
    )
    assert proc.returncode == 0, (
        f"w30 acceptance failed rc={proc.returncode}\n"
        f"stdout tail:\n{proc.stdout[-4000:]}\nstderr tail:\n{proc.stderr[-4000:]}"
    )
    assert "W30_ACCEPTANCE_OK" in proc.stdout
    assert '"ok": true' in proc.stdout


def test_percentile_and_fd_counter_helpers() -> None:
    module = _load_script_module()
    assert module.percentile([1.0, 2.0, 3.0, 4.0], 99) == 4.0
    assert module.percentile([], 99) == 0.0
    fd_count = module.count_fds()
    assert fd_count is None or fd_count > 0


def test_reopen_checks_cover_required_distinct_results() -> None:
    module = _load_script_module()
    checks = set()
    # The reopen phase emits its check names in the human summary; run just
    # writer+reopen through the orchestrator with perf/fd skipped and inspect
    # the machine-readable result embedded in stdout.
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "all", "--skip-perf", "--skip-fd"],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=str(REPO_ROOT),
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    report = module.read_result_line(proc.stdout)
    assert report is not None and report["ok"] is True
    reopen = report["phases"]["reopen"]
    required = {
        "r1_wait_was_cancelled",
        "r1_committed_after_cancel",
        "r3_group_has_no_success",
        "three_results_distinct",
        "r1_retry_short_circuited",
        "r2_content_unaffected_by_r1_retry",
    }
    checks.update(reopen["checks"])
    assert required <= set(reopen["checks"]), required - set(reopen["checks"])
    assert all(reopen["checks"].values())
