"""Automated gate for the reviewable shutdown-handoff experiment.

The experiment itself lives under ``experiments/lock_shutdown_handoff/`` and
runs the staged sequence in a short child process (normal context exit,
same-path re-acquisition with a new holder identity, one controlled release
double error, then the registered-exit sweep with a confirmation ledger).

This test drives that same experiment into ``tmp_path`` and asserts the
independently evaluated invariants: the old holder is never physically
released twice, the new same-path holder and the sibling lock are disposed, the
backend's real atexit sweep visits the retained objects as no-ops, and the
single failing double stays booked as a human-unconfirmed item.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPERIMENT_SCRIPT = REPO_ROOT / "experiments" / "lock_shutdown_handoff" / "experiment.py"


def _load_experiment_module():
    spec = importlib.util.spec_from_file_location("shutdown_handoff_experiment", EXPERIMENT_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.timeout(60)
def test_shutdown_handoff_experiment_ledger(tmp_path: Path) -> None:
    experiment = _load_experiment_module()
    result = experiment.run_experiment(run_dir=tmp_path / "handoff-run")

    assert result["ok"], json.dumps(
        {
            "failure": result.get("failure"),
            "stderr": result.get("stderr", "")[-2000:],
            "checks": [check for check in result.get("verification", {}).get("checks", []) if not check["ok"]],
        },
        ensure_ascii=False,
        indent=2,
        default=str,
    )

    verification = result["verification"]
    failed = [check["id"] for check in verification["checks"] if not check["ok"]]
    assert failed == [], failed

    # The controlled double is the one deliberately unresolved item: it must be
    # handed to a human rather than silently swallowed or marked released.
    followups = verification["human_followups"]
    assert [item["key"] for item in followups] == ["failing-double-d1"]
    assert followups[0]["status"] == "unconfirmed"
    assert followups[0]["error"]["code"] == "CONTROLLED_RELEASE_DOUBLE_FAILURE"
    assert followups[0]["human_action"]["severity"] == "needs-human-confirmation"

    # The preserved artifacts are all present and parseable.
    run_dir = Path(result["run_dir"])
    artifact_names = (
        "trace.jsonl",
        "ledger.json",
        "worker_result.json",
        "verification.json",
        "transcript.txt",
        "report.md",
    )
    for name in artifact_names:
        assert (run_dir / name).is_file(), name
    trace = [json.loads(line) for line in (run_dir / "trace.jsonl").read_text().splitlines() if line.strip()]
    assert any(record.get("kind") == "post-backend-atexit-observer" for record in trace)
