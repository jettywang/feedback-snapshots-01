# mypy: allow-untyped-defs
"""Acceptance for the embedded in-process security self-check host.

The deployment routine under test runs two pytest sessions inside one Python
process.  The first session fails either during initialisation/collection or
during the test stage; the second is configured differently and has to pass.
These tests assert that after the failed first session the host's standard
streams and logging handlers are fully restored, and that each group's report
stays on its own side rather than only one channel being correct.
"""

from __future__ import annotations

import sys

import pytest
from _pytest.pytester import Pytester


def _line(result: Pytester.RunResult, prefix: str) -> str:
    matches = [line for line in result.stdout.lines if line.startswith(prefix)]
    assert matches, f"no output line starting with {prefix!r}"
    return matches[0]


@pytest.mark.parametrize(
    ("failure_stage", "first_exit"),
    [("init", "2"), ("test", "1")],
)
def test_host_survives_failed_first_group(
    pytester: Pytester, failure_stage: str, first_exit: str
) -> None:
    script = pytester.copy_example("inprocess_recovery/security_selfcheck_host.py")

    result = pytester.run(sys.executable, script, failure_stage)

    assert result.ret == 0

    # Host side: the host still owns stdout/stderr and can write to both.
    result.stdout.fnmatch_lines(["HOST_STREAM_MARKER stdout"])
    result.stderr.fnmatch_lines(["HOST_STREAM_MARKER stderr"])

    # Report side: exit codes and per-group reports are owned by the host.
    assert _line(result, f"FIRST_GROUP_EXIT={first_exit}")
    assert _line(result, "SECOND_GROUP_EXIT=0")
    assert _line(result, f"FIRST_FAILURE_STAGE={failure_stage}")
    assert _line(result, "OWNERSHIP_ASSERTIONS_PASSED")


def test_init_failure_has_no_test_stage_report(pytester: Pytester) -> None:
    script = pytester.copy_example("inprocess_recovery/security_selfcheck_host.py")

    result = pytester.run(sys.executable, script, "init")

    assert result.ret == 0
    first_reports = _line(result, "FIRST_GROUP_REPORTS=")
    second_reports = _line(result, "SECOND_GROUP_REPORTS=")

    # The init-stage failure is a collection error, never a runtest report.
    assert "collect:test_first_group.py:failed" in first_reports
    assert "'test:" not in first_reports
    assert (
        "test:test_second_group.py::test_healthy_backend:call:passed" in second_reports
    )
    assert _line(result, "OWNERSHIP_ASSERTIONS_PASSED")


def test_test_stage_failure_is_isolated_from_second_group(
    pytester: Pytester,
) -> None:
    script = pytester.copy_example("inprocess_recovery/security_selfcheck_host.py")

    result = pytester.run(sys.executable, script, "test")

    assert result.ret == 0
    first_reports = _line(result, "FIRST_GROUP_REPORTS=")
    second_reports = _line(result, "SECOND_GROUP_REPORTS=")

    assert (
        "test:test_first_group.py::test_security_violation:call:failed" in first_reports
    )
    assert (
        "test:test_second_group.py::test_healthy_backend:call:passed" in second_reports
    )
    # The first group's failure cannot leak into the second group's reports.
    assert ":failed" not in second_reports
    assert ":error" not in second_reports
    assert _line(result, "OWNERSHIP_ASSERTIONS_PASSED")
