"""Machine-readable coverage of tests that a release gate requires to run.

The plugin follows the same lifecycle pytest itself uses:

* ``pytest_itemcollected`` reports every item that entered the candidate list.
* ``pytest_collection_finish`` reports the items which survived
  ``pytest_collection_modifyitems`` (and therefore will be passed to the
  runtest loop).
* ``pytest_runtest_logreport`` reports what actually executed.

Comparing those three snapshots lets the manifest say where a required node id
disappeared: it was never collected, it was collected and then filtered out,
or it was selected but the session stopped before running it.  Required entries
are matched by their pytest node id (never by their display name), so two tests
sharing a display name stay distinguishable.

The plugin deliberately does **not** alter pytest's exit code.  A release gate
reads the manifest (or the terminal section) and keeps its own policy.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
import re
from typing import Any
import warnings

from _pytest.config import Config
from _pytest.config import ExitCode
from _pytest.config import UsageError
from _pytest.config.argparsing import Parser
from _pytest.nodes import Item
from _pytest.reports import CollectReport
from _pytest.reports import TestReport
from _pytest.stash import StashKey
from _pytest.warning_types import PytestWarning


#: Stages, ordered from "disappeared earliest" to "reached execution".
STAGE_NOT_COLLECTED = "not_collected"
STAGE_DESELECTED = "deselected"
STAGE_NOT_RUN = "not_run"
STAGE_RAN = "ran"

_STAGE_ORDER = {
    STAGE_NOT_COLLECTED: 0,
    STAGE_DESELECTED: 1,
    STAGE_NOT_RUN: 2,
    STAGE_RAN: 3,
}

#: Populated when the plugin is enabled; mainly useful for plugins/tests which
#: want to inspect the coverage without re-reading the manifest.
required_tests_plugin_key = StashKey["RequiredTestsPlugin"]()


@dataclasses.dataclass(frozen=True)
class _Candidate:
    """Metadata captured while the item was a collection candidate."""

    nodeid: str
    display_name: str
    path: str


def pytest_addoption(parser: Parser) -> None:
    group = parser.getgroup(
        "required tests", "Required test coverage", after="general"
    )
    group.addoption(
        "--required-tests",
        action="append",
        dest="required_tests_cli",
        default=[],
        metavar="NODEID",
        help="Require a test node id to run; repeatable. Accepts '*' wildcards "
        "(for example 'tests/test_api.py::test_auth[*]'). Overrides the "
        "required_tests ini option.",
    )
    group.addoption(
        "--required-tests-file",
        dest="required_tests_file",
        default=None,
        metavar="PATH",
        help="Read required node ids from a file (one per line, '#' comments). "
        "Overrides the required_tests ini option together with --required-tests.",
    )
    group.addoption(
        "--required-tests-manifest",
        dest="required_tests_manifest",
        default=None,
        metavar="PATH",
        help="Write a JSON coverage manifest for the required tests.",
    )
    parser.addini(
        "required_tests",
        "Test node ids which must run for a release gate (one per line). "
        "'*' wildcards are allowed; entries are matched against node ids.",
        type="linelist",
        default=[],
    )
    parser.addini(
        "required_tests_manifest",
        "Path to write the JSON required-tests coverage manifest.",
        type="string",
        default="",
    )


def _resolve_path(config: Config, value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = config.invocation_params.dir / path
    return path


def _read_required_file(config: Config, filename: str) -> list[str]:
    path = _resolve_path(config, filename)
    if not path.is_file():
        raise UsageError(f"--required-tests-file: file not found: {path}")
    entries: list[str] = []
    with path.open(encoding="utf-8") as f:
        for line in f:
            entry = line.strip()
            if entry and not entry.startswith("#"):
                entries.append(entry)
    return entries


def _normalize_entries(entries: list[str]) -> list[str]:
    """Normalize separators and remove duplicates, preserving order."""
    result: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        entry = entry.strip().replace("\\", "/")
        if not entry or entry.startswith("#") or entry in seen:
            continue
        seen.add(entry)
        result.append(entry)
    return result


def _matches(requirement: str, nodeid: str) -> bool:
    """Match a requirement against a node id.

    Only ``*`` is special, so brackets from parametrized ids are matched
    literally.  Without a wildcard the requirement must be the exact node id.
    """
    if "*" not in requirement:
        return requirement == nodeid
    pattern = "^" + re.escape(requirement).replace(r"\*", ".*") + "$"
    return re.match(pattern, nodeid) is not None


def _first_line(value: object) -> str:
    text = str(value)
    return text.splitlines()[0] if text else ""


def _report_result(report: TestReport) -> str:
    wasxfail = getattr(report, "wasxfail", None)
    if report.skipped and wasxfail is not None:
        return "xfailed"
    if report.passed and wasxfail is not None:
        return "xpassed"
    return report.outcome


def _outcome_from_reports(reports: list[TestReport]) -> dict[str, str] | None:
    if not reports:
        return None

    setup: str | None = None
    teardown: str | None = None
    calls: list[str] = []
    for report in reports:
        result = _report_result(report)
        if report.when == "setup":
            setup = result
        elif report.when == "call":
            calls.append(result)
        elif report.when == "teardown":
            teardown = result

    if setup == "failed":
        return {"result": "failed", "phase": "setup"}
    if setup in ("skipped", "xfailed"):
        return {"result": setup, "phase": "setup"}
    if teardown == "failed":
        return {"result": "failed", "phase": "teardown"}

    if calls:
        if "failed" in calls:
            return {"result": "failed", "phase": "call"}
        if "xpassed" in calls:
            return {"result": "xpassed", "phase": "call"}
        if "passed" in calls:
            return {"result": "passed", "phase": "call"}
        if "xfailed" in calls:
            return {"result": "xfailed", "phase": "call"}
        if "skipped" in calls:
            return {"result": "skipped", "phase": "call"}

    # A setup-only run (--setup-only) still reached execution.
    if setup == "passed":
        return {"result": "passed", "phase": "setup"}
    if teardown == "passed":
        return {"result": "passed", "phase": "teardown"}
    return {"result": "unknown", "phase": reports[-1].when or "unknown"}


class RequiredTestsPlugin:
    """Collect required-test coverage across collection and execution."""

    def __init__(
        self, config: Config, requirements: list[str], manifest_path: Path | None
    ) -> None:
        self.config = config
        self.requirements = requirements
        self.manifest_path = manifest_path
        self._candidates: dict[str, _Candidate] = {}
        self._candidate_ids: list[str] = []
        self._collection_errors: list[dict[str, str]] = []
        self._selected: set[str] = set()
        self._reports: dict[str, list[TestReport]] = {}
        self._tracked: set[str] = set()
        self._rows: list[dict[str, Any]] | None = None
        self._session: Any = None
        self._exit_status: int | None = None
        self._written = False
        self._collection_finished = False

    # -- collection -----------------------------------------------------

    def pytest_itemcollected(self, item: Item) -> None:
        if item.nodeid not in self._candidates:
            self._candidate_ids.append(item.nodeid)
        self._candidates.setdefault(
            item.nodeid,
            _Candidate(
                nodeid=item.nodeid,
                display_name=item.name,
                path=item.id.path,
            ),
        )

    def pytest_collectreport(self, report: CollectReport) -> None:
        if report.failed:
            self._collection_errors.append(
                {
                    "nodeid": report.nodeid,
                    "reason": _first_line(report.longrepr),
                }
            )

    def pytest_collection_finish(self, session: Any) -> None:
        self._collection_finished = True
        self._selected = {item.nodeid for item in session.items}
        self._rows = self._build_rows()
        self._tracked = self._tracked_ids()

    def _tracked_ids(self) -> set[str]:
        if self._rows is None:
            return set()
        return {match["nodeid"] for row in self._rows for match in row["matches"]}

    def _build_rows(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for requirement in self.requirements:
            matched = [
                nodeid
                for nodeid in self._candidate_ids
                if _matches(requirement, nodeid)
            ]
            matches = []
            for nodeid in matched:
                candidate = self._candidates[nodeid]
                if not self._collection_finished:
                    # Collection never reached the selection stage, so a
                    # collected candidate cannot be called deselected.
                    stage = STAGE_NOT_RUN
                elif nodeid not in self._selected:
                    stage = STAGE_DESELECTED
                else:
                    stage = STAGE_NOT_RUN
                matches.append(
                    {
                        "nodeid": nodeid,
                        "display_name": candidate.display_name,
                        "path": candidate.path,
                        "stage": stage,
                        "outcome": None,
                    }
                )
            rows.append(
                {
                    "requirement": requirement,
                    "stage": STAGE_NOT_COLLECTED,
                    "matches": matches,
                }
            )
        return rows

    # -- execution ------------------------------------------------------

    def pytest_runtest_logreport(self, report: TestReport) -> None:
        if report.nodeid in self._tracked:
            self._reports.setdefault(report.nodeid, []).append(report)

    def _finalize(self) -> None:
        if self._rows is None:
            self._rows = self._build_rows()
            self._tracked = self._tracked_ids()

        for row in self._rows:
            for match in row["matches"]:
                if match["stage"] == STAGE_NOT_RUN:
                    outcome = _outcome_from_reports(
                        self._reports.get(match["nodeid"], [])
                    )
                    if outcome is not None:
                        match["stage"] = STAGE_RAN
                        match["outcome"] = outcome
            row["stage"] = _aggregate_stage(row["matches"])

    def _coverage_violation(self) -> str:
        """Return a description of incomplete required coverage, or "".

        Only used internally to expose the gate result; pytest's own exit code
        is never changed by this plugin.
        """
        self._finalize()
        assert self._rows is not None
        missing = [
            row["requirement"]
            for row in self._rows
            if _STAGE_ORDER[row["stage"]] < _STAGE_ORDER[STAGE_RAN]
        ]
        if not missing:
            return ""
        return "; ".join(missing)

    def pytest_sessionfinish(self, session: Any, exitstatus: int | ExitCode) -> None:
        self._session = session
        self._exit_status = int(exitstatus)
        self._finalize()

    def pytest_terminal_summary(
        self, terminalreporter: Any, exitstatus: int | ExitCode, config: Config
    ) -> None:
        if not self.requirements or hasattr(config, "workerinput"):
            return
        self._finalize()
        assert self._rows is not None

        terminalreporter.write_sep("=", "required test coverage")
        for row in self._rows:
            if not row["matches"]:
                terminalreporter.write_line(
                    f"[{STAGE_NOT_COLLECTED}] {row['requirement']}"
                    " (no matching node id was collected)"
                )
                continue
            for match in row["matches"]:
                line = f"[{match['stage']}] {match['nodeid']}"
                outcome = match["outcome"]
                if outcome is not None:
                    line += f" -> {outcome['result']} ({outcome['phase']})"
                terminalreporter.write_line(line)
        missing = self._coverage_violation()
        if missing:
            terminalreporter.write_line(
                f"required coverage incomplete: {missing}",
                yellow=True,
            )
        if self.manifest_path is not None:
            terminalreporter.write_line(
                f"required test manifest: {self.manifest_path}"
            )

    def pytest_unconfigure(self, config: Config) -> None:
        if (
            self.manifest_path is not None
            and not self._written
            and not hasattr(config, "workerinput")
        ):
            self._written = True
            self._write_manifest()

    # -- manifest -------------------------------------------------------

    def _exit_status_value(self) -> int:
        if self._exit_status is not None:
            return self._exit_status
        if self._session is not None:
            try:
                return int(self._session.exitstatus)
            except (AttributeError, TypeError, ValueError):
                pass
        return 0

    def _manifest(self) -> dict[str, Any]:
        self._finalize()
        assert self._rows is not None
        exit_status = self._exit_status_value()
        try:
            exit_status_name: str = ExitCode(exit_status).name
        except ValueError:
            exit_status_name = str(exit_status)
        return {
            "schema_version": 1,
            "exit_status": exit_status,
            "exit_status_name": exit_status_name,
            "collect_only": bool(self.config.getoption("collectonly", False)),
            "candidates_total": len(self._candidate_ids),
            "selected_total": len(self._selected),
            "required_tests": self._rows,
            "collection_errors": self._collection_errors,
        }

    def _write_manifest(self) -> None:
        assert self.manifest_path is not None
        try:
            with self.manifest_path.open("w", encoding="utf-8") as f:
                json.dump(self._manifest(), f, indent=2, ensure_ascii=False)
                f.write("\n")
        except OSError as e:
            warnings.warn(
                PytestWarning(
                    f"Unable to write required test manifest "
                    f"{self.manifest_path}: {e}"
                ),
                stacklevel=2,
            )


def _aggregate_stage(matches: list[dict[str, Any]]) -> str:
    """Return the earliest stage reached by any match.

    A requirement which matches several node ids is only as complete as its
    least advanced match, which is what a release gate cares about.
    """
    if not matches:
        return STAGE_NOT_COLLECTED
    return min((match["stage"] for match in matches), key=_STAGE_ORDER.__getitem__)


def _resolve_requirements(config: Config) -> list[str]:
    """Resolve requirements from CLI options or the ini option.

    ``--required-tests`` and ``--required-tests-file`` are additive and, when
    either is given, replace the ``required_tests`` ini value so a pipeline can
    override the project's baseline list without inheriting stale entries.
    ``--required-tests`` entries may also be ``@path`` file references.
    """
    cli_entries = list(config.option.required_tests_cli or [])
    filename = config.option.required_tests_file
    use_cli = bool(cli_entries or filename)
    entries: list[str] = []
    if use_cli:
        for entry in cli_entries:
            if entry.startswith("@"):
                entries.extend(_read_required_file(config, entry[1:]))
            else:
                entries.append(entry)
        if filename:
            entries.extend(_read_required_file(config, filename))
    else:
        ini_entries = config.getini("required_tests")
        if isinstance(ini_entries, list):
            entries.extend(ini_entries)
    return entries


def pytest_configure(config: Config) -> None:
    manifest_value = config.option.required_tests_manifest
    if not manifest_value:
        ini_manifest = config.getini("required_tests_manifest")
        if isinstance(ini_manifest, str):
            manifest_value = ini_manifest

    use_cli = bool(
        config.option.required_tests_cli or config.option.required_tests_file
    )
    requirements = _normalize_entries(_resolve_requirements(config))
    explicit = use_cli or bool(manifest_value)
    if not requirements and not explicit:
        return

    manifest_path = _resolve_path(config, manifest_value) if manifest_value else None
    plugin = RequiredTestsPlugin(config, requirements, manifest_path)
    config.pluginmanager.register(plugin, "required-tests-plugin")
    config.stash[required_tests_plugin_key] = plugin


__all__ = [
    "STAGE_NOT_COLLECTED",
    "STAGE_DESELECTED",
    "STAGE_NOT_RUN",
    "STAGE_RAN",
    "RequiredTestsPlugin",
    "required_tests_plugin_key",
]
