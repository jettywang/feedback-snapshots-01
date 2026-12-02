"""Embedded backend security self-check host.

A small deployment tool that runs two groups of pytest based security
self-checks inside a single Python process.  The first group is made to fail
in one of two stages:

* ``init`` -- failure during pytest initialisation/collection (the test
  module raises while imported, so no item ever reaches the test stage);
* ``test`` -- failure during the test stage (a collected item that asserts
  false).

After the failed first group the same host must still be able to hand its
output and logging handlers safely to a second group configured differently
and using a different capture mode.  At every boundary the host's original
standard streams and logger handlers have to be restored.  Two channels are
observed independently so correctness cannot hide on one side only:

* the host side -- host log records plus the terminal output of pytest.main;
* the report side -- structured per-group Collect/Test reports collected by a
  small host owned plugin.

Run with ``python security_selfcheck_host.py init|test``; the process exits
non-zero if any ownership assertion at the end fails.
"""

from __future__ import annotations

import logging
import sys
import tempfile
from pathlib import Path

import pytest


class HostLogHandler(logging.Handler):
    """Handler owned by the host itself, never by a pytest session."""

    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


class ReportCollector:
    """Host owned plugin that records each group's reports on the report side."""

    def __init__(self) -> None:
        self.reports: list[str] = []

    def pytest_collectreport(self, report):
        self.reports.append(f"collect:{report.nodeid}:{report.outcome}")

    def pytest_runtest_logreport(self, report):
        self.reports.append(f"test:{report.nodeid}:{report.when}:{report.outcome}")


class SecuritySelfCheckHost:
    """Runs two self-check groups in-process and guards its own boundaries."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir
        self.host_logger = logging.getLogger("security_selfcheck_host")
        self.host_handler = HostLogHandler()
        self.host_logger.addHandler(self.host_handler)
        self.host_logger.setLevel(logging.INFO)
        self.group_reports: dict[str, list[str]] = {}
        self.group_exit_codes: dict[str, int] = {}

    def _write_group(self, name: str, body: str) -> Path:
        directory = self.base_dir / name
        directory.mkdir()
        # Unique module basename per group: both groups run in one process,
        # so same-named modules would collide in sys.modules.
        (directory / f"test_{name}.py").write_text(body, encoding="utf-8")
        return directory

    def prepare_groups(self, first_failure_stage: str) -> None:
        if first_failure_stage == "init":
            # The module raises at import time: collection fails during
            # initialisation and no item ever reaches the test stage.
            first_body = 'raise RuntimeError("backend module fails to import")\n'
        else:
            first_body = (
                "def test_security_violation():\n"
                '    assert False, "backend security self-check failed"\n'
            )

        self._write_group("first_group", first_body)
        self._write_group(
            "second_group",
            "import logging\n\n"
            "def test_healthy_backend():\n"
            "    print('second-group stdout marker')\n"
            "    logging.getLogger('security_selfcheck_host').warning(\n"
            "        'second-group log marker'\n"
            "    )\n"
            "    assert True\n",
        )

    def run_group(self, name: str, args: list[str]) -> int:
        """Run one group; its reports stay with this host owned collector."""
        directory = self.base_dir / name
        collector = ReportCollector()
        exit_code = pytest.main([*args, str(directory)], plugins=[collector])
        self.group_reports[name] = collector.reports
        self.group_exit_codes[name] = exit_code
        return exit_code

    def _assert_boundary_restored(
        self,
        original_stdout,
        original_stderr,
        original_cwd,
        original_root_handlers,
        original_host_handlers,
        when: str,
    ) -> None:
        assert sys.stdout is original_stdout, f"stdout not restored {when}"
        assert sys.stderr is original_stderr, f"stderr not restored {when}"
        assert Path.cwd() == original_cwd, f"cwd not restored {when}"
        root_logger = logging.getLogger()
        assert (
            list(root_logger.handlers) == original_root_handlers
        ), f"root logger handlers leaked {when}"
        assert (
            list(self.host_logger.handlers) == original_host_handlers
        ), f"host logger handler was replaced {when}"
        for handler in root_logger.handlers:
            assert type(handler).__name__ not in {
                "LogCaptureHandler",
                "_LiveLoggingStreamHandler",
                "_FileHandler",
            }, f"pytest logging handler still attached {when}"

    def run(self, first_failure_stage: str) -> int:
        original_stdout = sys.stdout
        original_stderr = sys.stderr
        original_cwd = Path.cwd()
        root_logger = logging.getLogger()
        original_root_handlers = list(root_logger.handlers)
        original_host_handlers = list(self.host_logger.handlers)

        self.host_logger.info("host starting, before any pytest session")

        # First group: fd-level capture, fails either at init or at test stage.
        first_code = self.run_group(
            "first_group", ["-c", "/dev/null", "--capture=fd", "-q"]
        )
        self._assert_boundary_restored(
            original_stdout,
            original_stderr,
            original_cwd,
            original_root_handlers,
            original_host_handlers,
            "after first group",
        )
        self.host_logger.info("host survived the failed first group")

        # Second group: config discovery disabled the same way but with a
        # different capture mode and plugin set, expected to pass.
        second_code = self.run_group(
            "second_group", ["-c", "/dev/null", "--capture=sys", "-q"]
        )
        self._assert_boundary_restored(
            original_stdout,
            original_stderr,
            original_cwd,
            original_root_handlers,
            original_host_handlers,
            "after second group",
        )

        # The host streams still belong to the host and remain writable.
        print("HOST_STREAM_MARKER stdout", file=original_stdout)
        print("HOST_STREAM_MARKER stderr", file=original_stderr)

        first_reports = self.group_reports["first_group"]
        second_reports = self.group_reports["second_group"]

        # Ownership of the second group's result: passing exit code plus its
        # own passing report, isolated from the first group's failure.
        assert (
            second_code == pytest.ExitCode.OK
        ), f"second group did not pass: {second_code}"
        assert first_code != pytest.ExitCode.OK, "first group was expected to fail"
        assert any(
            report.endswith(":passed") for report in second_reports
        ), f"second group has no passing report: {second_reports}"
        assert all(
            "second_group" not in report or report.endswith(":passed")
            for report in second_reports
        )
        assert any(
            report.endswith(":failed") or report.endswith(":error")
            for report in first_reports
        ), f"first group shows no failure report: {first_reports}"
        assert not any(
            report.endswith(":failed") or report.endswith(":error")
            for report in second_reports
        ), f"first group failure leaked into second group: {second_reports}"

        host_records = [record.getMessage() for record in self.host_handler.records]
        assert "host starting, before any pytest session" in host_records
        assert "host survived the failed first group" in host_records
        assert "second-group log marker" in host_records

        print(f"FIRST_GROUP_EXIT={first_code}")
        print(f"SECOND_GROUP_EXIT={second_code}")
        print(f"FIRST_FAILURE_STAGE={first_failure_stage}")
        print(f"FIRST_GROUP_REPORTS={first_reports}")
        print(f"SECOND_GROUP_REPORTS={second_reports}")
        print("OWNERSHIP_ASSERTIONS_PASSED")
        return 0


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"init", "test"}:
        print("usage: security_selfcheck_host.py init|test", file=sys.stderr)
        return 2
    stage = sys.argv[1]
    base_dir = Path(tempfile.mkdtemp(prefix="selfcheck_workdir_"))
    host = SecuritySelfCheckHost(base_dir)
    host.prepare_groups(stage)
    return host.run(stage)


if __name__ == "__main__":
    raise SystemExit(main())
