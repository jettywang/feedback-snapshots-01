# mypy: disallow-untyped-defs
from __future__ import annotations

import dataclasses
from datetime import datetime
from datetime import timedelta
import hashlib
import json
from typing import Any
from typing import TYPE_CHECKING

from _pytest import nodes
from _pytest.cacheprovider import Cache
from _pytest.config import Config
from _pytest.config import ExitCode
from _pytest.config import hookimpl
from _pytest.config.argparsing import Parser
from _pytest.main import Session
from _pytest.nodeid import NodeId
from _pytest.reports import TestReport


if TYPE_CHECKING:
    from typing_extensions import Self

    from _pytest.terminal import TerminalReporter

STEPWISE_CACHE_DIR = "cache/stepwise"
STEPWISE_COVERAGE_CACHE_DIR = "cache/stepwise_coverage"

# Possible values of ``StepwiseCoverageInfo.invalidation_reason``.  Release
# tooling consumes these strings to decide whether previously collected
# coverage may be trusted, so keep them stable and machine readable.
INVALIDATION_CONFIG_CHANGED = "config-changed"
INVALIDATION_COLLECTION_CHANGED = "collection-changed"
INVALIDATION_RESET = "reset"
INVALIDATION_CACHE_ERROR = "cache-error"

# Classification of a nodeid with respect to a whole stepwise cycle.
STATUS_RUN = "run"
STATUS_INHERITED = "inherited"
STATUS_NOT_RUN = "not-run"


def pytest_addoption(parser: Parser) -> None:
    group = parser.getgroup("general")
    group.addoption(
        "--sw",
        "--stepwise",
        action="store_true",
        default=False,
        dest="stepwise",
        help="Exit on test failure and continue from last failing test next time",
    )
    group.addoption(
        "--sw-skip",
        "--stepwise-skip",
        action="store_true",
        default=False,
        dest="stepwise_skip",
        help="Ignore the first failing test but stop on the next failing test. "
        "Implicitly enables --stepwise.",
    )
    group.addoption(
        "--sw-reset",
        "--stepwise-reset",
        action="store_true",
        default=False,
        dest="stepwise_reset",
        help="Resets stepwise state, restarting the stepwise workflow. "
        "Implicitly enables --stepwise.",
    )


def pytest_configure(config: Config) -> None:
    # --stepwise-skip/--stepwise-reset implies stepwise.
    if config.option.stepwise_skip or config.option.stepwise_reset:
        config.option.stepwise = True
    if config.getoption("stepwise"):
        config.pluginmanager.register(StepwisePlugin(config), "stepwiseplugin")


def pytest_sessionfinish(session: Session) -> None:
    if not session.config.getoption("stepwise"):
        assert session.config.cache is not None
        if hasattr(session.config, "workerinput"):
            # Do not update cache if this process is a xdist worker to prevent
            # race conditions (#10641).
            return


def _config_fingerprint(config: Config) -> str:
    """Hash the configuration that defines the collected test universe.

    Two runs only share inheritable coverage when they target the same
    project (rootpath) and the same collection-shaping configuration. Only
    options that change *which* nodeids are collected are part of the
    fingerprint; behavioural flags that merely change pass/fail outcomes (for
    example a custom ``--fail`` toggle) are intentionally excluded, so fixing
    a test and re-running keeps the state. The collected nodeid set itself is
    compared separately. Any change in the covered inputs produces a different
    fingerprint and invalidates the inherited state.
    """
    inipath = config.inipath
    if inipath is not None:
        try:
            ini_contents = inipath.read_bytes()
        except OSError:
            ini_contents = b""
        ini_source = str(inipath)
    else:
        ini_contents = b""
        ini_source = None

    selection_options: dict[str, Any] = {}
    for name in (
        "rootdir",
        "inifilename",
        "keyword",
        "markexpr",
        "ignore",
        "ignore_glob",
        "confcutdir",
        "noconftest",
        "importmode",
        "pyargs",
        "keepduplicates",
        "collect_in_virtualenv",
        "continue_on_collection_errors",
    ):
        selection_options[name] = config.getoption(name, default=None)

    payload = {
        "rootpath": str(config.rootpath),
        "ini_source": ini_source,
        "ini_contents_hash": hashlib.sha256(ini_contents).hexdigest(),
        # The raw invocation arguments are deliberately not hashed: the
        # collected nodeid set is compared separately, and behavioural flags
        # (for example a custom ``--fail`` toggle) must not invalidate a cycle.
        "selection_options": selection_options,
    }
    encoded = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclasses.dataclass
class StepwiseCacheInfo:
    # The nodeid of the last failed test.
    last_failed: NodeId | None

    # The number of tests in the last time --stepwise was run.
    # We use this information as a simple way to invalidate the cache information, avoiding
    # confusing behavior in case the cache is stale.
    last_test_count: int | None

    # The date when the cache was last updated, for information purposes only.
    last_cache_date_str: str

    # Nodeids collected by the previous run, in collection order.  This is the
    # authoritative record used to inherit coverage across stepwise runs,
    # instead of relying on the test count alone.
    collected_nodeids: list[str] = dataclasses.field(default_factory=list)

    # Nodeids that have actually executed at least once during the current
    # stepwise cycle, either in this run or inherited from previous runs.
    run_nodeids: list[str] = dataclasses.field(default_factory=list)

    # Fingerprint of the project/invocation/ini configuration of the last run.
    config_fingerprint: str | None = None

    @property
    def last_cache_date(self) -> datetime:
        return datetime.fromisoformat(self.last_cache_date_str)

    @classmethod
    def empty(cls) -> Self:
        return cls(
            last_failed=None,
            last_test_count=None,
            last_cache_date_str=datetime.now().isoformat(),
        )

    def update_date_to_now(self) -> None:
        self.last_cache_date_str = datetime.now().isoformat()


@dataclasses.dataclass
class StepwiseCoverageInfo:
    # Whether the coverage accumulated in this run may be combined with the
    # previous run's coverage.  ``False`` when the project/configuration or the
    # collected nodeid set changed, or the state was explicitly reset.
    coverage_valid: bool

    # Machine readable reason why inherited coverage was discarded, or None
    # when the inherited state is still valid.
    invalidation_reason: str | None

    # Human readable explanation of the invalidation decision.
    invalidation_message: str | None

    # Nodeids actually executed during the current run, in run order.
    run_nodeids: list[str]

    # Nodeids inherited from the previous run's cache without re-executing.
    inherited_nodeids: list[str]

    # Nodeids that were never executed during the whole stepwise cycle.
    not_run_nodeids: list[str]

    # The full collected nodeid set of the current run, in collection order.
    collected_nodeids: list[str]

    # Fingerprint of the current run's configuration.
    config_fingerprint: str

    # Exit status of the session that produced the report.
    exit_status: int | None

    # The stage the session had reached when it stopped: ``complete`` when the
    # whole collection ran, ``interrupted`` when a failure halted the run.
    stop_stage: str

    last_cache_date_str: str

    def as_dict(self) -> dict[str, Any]:
        data = dataclasses.asdict(self)
        # Convenience per-nodeid classification, mapping every collected nodeid
        # to one of the STATUS_* constants for release tooling.
        classification: dict[str, str] = {}
        for nodeid in self.run_nodeids:
            classification[nodeid] = STATUS_RUN
        for nodeid in self.inherited_nodeids:
            classification[nodeid] = STATUS_INHERITED
        for nodeid in self.not_run_nodeids:
            classification[nodeid] = STATUS_NOT_RUN
        data["classification"] = classification
        return data


class StepwisePlugin:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.session: Session | None = None
        self.report_status: list[str] = []
        assert config.cache is not None
        self.cache: Cache = config.cache
        self.skip: bool = config.getoption("stepwise_skip")
        self.reset: bool = config.getoption("stepwise_reset")

        # Nodeids actually executed during this run, in execution order.
        self.run_this_session: list[str] = []
        # The current run's full collection, in collection order.
        self.current_collected: list[str] = []
        # Whether inherited coverage had to be discarded for this run. These
        # are initialized before loading the cache, because a cache that cannot
        # be read already marks the state invalid.
        self.coverage_valid = True
        self.invalidation_reason: str | None = None
        self.invalidation_message: str | None = None
        self.stop_stage = "complete"

        self.cached_info = self._load_cached_info()

    def _load_cached_info(self) -> StepwiseCacheInfo:
        cached_dict: dict[str, Any] | None = self.cache.get(STEPWISE_CACHE_DIR, None)
        if cached_dict:
            try:
                last_failed: str | None = cached_dict["last_failed"]
                return StepwiseCacheInfo(
                    NodeId.parse(last_failed) if last_failed is not None else None,
                    cached_dict["last_test_count"],
                    cached_dict["last_cache_date_str"],
                    collected_nodeids=list(cached_dict.get("collected_nodeids", [])),
                    run_nodeids=list(cached_dict.get("run_nodeids", [])),
                    config_fingerprint=cached_dict.get("config_fingerprint"),
                )
            except (KeyError, TypeError) as e:
                error = f"{type(e).__name__}: {e}"
                self.report_status.append(f"error reading cache, discarding ({error})")
                self.coverage_valid = False
                self.invalidation_reason = INVALIDATION_CACHE_ERROR
                self.invalidation_message = f"cache could not be read ({error})"

        # Cache not found or error during load, return a new cache.
        return StepwiseCacheInfo.empty()

    def _invalidate(self, reason: str, message: str) -> None:
        """Declare that coverage from previous runs cannot be inherited."""
        self.coverage_valid = False
        self.invalidation_reason = reason
        self.invalidation_message = message
        self.report_status.append(message)
        # The stepwise continuation point is part of the discarded state.
        self.cached_info.last_failed = None
        # Previously executed nodeids no longer describe this test universe.
        self.cached_info.run_nodeids = []

    def pytest_sessionstart(self, session: Session) -> None:
        self.session = session

    @hookimpl(trylast=True)
    def pytest_collection_modifyitems(
        self, config: Config, items: list[nodes.Item]
    ) -> None:
        last_test_count = self.cached_info.last_test_count
        self.cached_info.last_test_count = len(items)

        self.current_collected = [str(item.id) for item in items]
        # Capture the previous run's fingerprint *before* overwriting it,
        # otherwise the comparison below would always see the current value.
        previous_fingerprint = self.cached_info.config_fingerprint
        current_fingerprint = _config_fingerprint(config)
        self.cached_info.config_fingerprint = current_fingerprint

        if self.reset:
            self.report_status.append("resetting state, not skipping.")
            self._invalidate(
                INVALIDATION_RESET,
                "stepwise state reset, coverage cannot be inherited.",
            )
            self.cached_info.last_failed = None
            return

        # Compare against the nodeids actually collected last time, in their
        # collected order, rather than only comparing test counts.  This is the
        # authoritative check: a different collection (a changed test file, or
        # a -k/-m filter) describes a different test universe, so coverage from
        # the previous run cannot be inherited.  It is evaluated before the
        # configuration fingerprint on purpose.
        previous_collected = self.cached_info.collected_nodeids
        if previous_collected and previous_collected != self.current_collected:
            added = [
                nodeid
                for nodeid in self.current_collected
                if nodeid not in previous_collected
            ]
            removed = [
                nodeid
                for nodeid in previous_collected
                if nodeid not in self.current_collected
            ]
            details = []
            if added:
                details.append(f"{len(added)} added")
            if removed:
                details.append(f"{len(removed)} removed")
            self._invalidate(
                INVALIDATION_COLLECTION_CHANGED,
                "collected nodeids changed ("
                + ", ".join(details)
                + "), coverage cannot be inherited.",
            )
            return

        # A project switch or any other configuration change means the previous
        # collection was produced under different settings: nothing can be
        # inherited even when the collected nodeids happen to match.
        if (
            previous_fingerprint is not None
            and previous_fingerprint != current_fingerprint
        ):
            self._invalidate(
                INVALIDATION_CONFIG_CHANGED,
                "project or configuration changed, coverage cannot be inherited.",
            )
            return

        if not self.cached_info.last_failed:
            self.report_status.append("no previously failed tests, not skipping.")
            return

        if last_test_count is not None and last_test_count != len(items):
            self.report_status.append(
                f"test count changed, not skipping (now {len(items)} tests, previously {last_test_count})."
            )
            self.cached_info.last_failed = None
            return

        # Check all item nodes until we find a match on last failed.
        failed_index = None
        for index, item in enumerate(items):
            if item.id == self.cached_info.last_failed:
                failed_index = index
                break

        # If the previously failed test was not found among the test items,
        # do not skip any tests.
        if failed_index is None:
            self.report_status.append("previously failed test not found, not skipping.")
        else:
            cache_age = datetime.now() - self.cached_info.last_cache_date
            # Round up to avoid showing microseconds.
            cache_age = timedelta(seconds=int(cache_age.total_seconds()))
            self.report_status.append(
                f"skipping {failed_index} already passed items (cache from {cache_age} ago,"
                f" use --sw-reset to discard)."
            )
            deselected = items[:failed_index]
            del items[:failed_index]
            config.hook.pytest_deselected(items=deselected)

    def pytest_runtest_logreport(self, report: TestReport) -> None:
        # Record every test outcome once, including setup/teardown errors
        # which never reach the "call" phase.
        if report.when == "call" or (report.when == "setup" and report.failed):
            nodeid = str(report.id)
            if nodeid not in self.run_this_session:
                self.run_this_session.append(nodeid)

        if report.failed:
            if self.skip:
                # Remove test from the failed ones (if it exists) and unset the skip option
                # to make sure the following tests will not be skipped.
                if report.id == self.cached_info.last_failed:
                    self.cached_info.last_failed = None

                self.skip = False
            else:
                # Mark test as the last failing and interrupt the test session.
                self.cached_info.last_failed = report.id
                assert self.session is not None
                self.session.shouldstop = (
                    "Test failed, continuing from this test next run."
                )

        else:
            # If the test was actually run and did pass.
            if report.when == "call":
                # Remove test from the failed ones, if exists.
                if report.id == self.cached_info.last_failed:
                    self.cached_info.last_failed = None

    def pytest_report_collectionfinish(self) -> list[str] | None:
        if self.config.get_verbosity() >= 0 and self.report_status:
            return [f"stepwise: {x}" for x in self.report_status]
        return None

    def _build_coverage_info(self, exit_status: int) -> StepwiseCoverageInfo:
        collected = self.current_collected
        run_now = list(self.run_this_session)

        if self.coverage_valid:
            inherited_set = set(self.cached_info.run_nodeids)
        else:
            inherited_set = set()

        run_now_set = set(run_now)
        # A nodeid is only inherited when it was not re-executed in this run.
        inherited_nodeids = [
            nodeid
            for nodeid in collected
            if nodeid in inherited_set and nodeid not in run_now_set
        ]
        covered = run_now_set | set(inherited_nodeids)
        not_run_nodeids = [
            nodeid for nodeid in collected if nodeid not in covered
        ]

        interrupted = exit_status == ExitCode.INTERRUPTED
        return StepwiseCoverageInfo(
            coverage_valid=self.coverage_valid,
            invalidation_reason=self.invalidation_reason,
            invalidation_message=self.invalidation_message,
            run_nodeids=run_now,
            inherited_nodeids=inherited_nodeids,
            not_run_nodeids=not_run_nodeids,
            collected_nodeids=list(collected),
            config_fingerprint=_config_fingerprint(self.config),
            exit_status=exit_status,
            stop_stage="interrupted" if interrupted else "complete",
            last_cache_date_str=datetime.now().isoformat(),
        )

    def pytest_terminal_summary(
        self, terminalreporter: TerminalReporter, exitstatus: int, config: Config
    ) -> None:
        coverage = self._build_coverage_info(exitstatus)
        line = (
            f"stepwise coverage: {len(coverage.run_nodeids)} run, "
            f"{len(coverage.inherited_nodeids)} inherited, "
            f"{len(coverage.not_run_nodeids)} not-run"
        )
        if not coverage.coverage_valid:
            line += f" [coverage invalid: {coverage.invalidation_reason}]"
        terminalreporter.write_sep("-", line)

    def pytest_sessionfinish(self, exitstatus: int = 0) -> None:
        if hasattr(self.config, "workerinput"):
            # Do not update cache if this process is a xdist worker to prevent
            # race conditions (#10641).
            return

        coverage = self._build_coverage_info(exitstatus)

        # Merge this run's executed nodeids with still-valid inherited ones,
        # keeping collection order as the canonical ordering.  When coverage
        # was invalidated the inherited set has already been cleared, so the
        # cycle starts from scratch while the remaining regression can keep
        # running from the current collection.
        if self.coverage_valid:
            previously_run = set(self.cached_info.run_nodeids)
            run_this_session = set(self.run_this_session)
            accumulated = [
                nodeid
                for nodeid in self.current_collected
                if nodeid in previously_run or nodeid in run_this_session
            ]
        else:
            accumulated = list(self.run_this_session)
        self.cached_info.run_nodeids = accumulated
        self.cached_info.collected_nodeids = list(self.current_collected)

        self.cached_info.update_date_to_now()
        last_failed = self.cached_info.last_failed
        self.cache.set(
            STEPWISE_CACHE_DIR,
            {
                "last_failed": str(last_failed) if last_failed is not None else None,
                "last_test_count": self.cached_info.last_test_count,
                "last_cache_date_str": self.cached_info.last_cache_date_str,
                "collected_nodeids": self.cached_info.collected_nodeids,
                "run_nodeids": self.cached_info.run_nodeids,
                "config_fingerprint": self.cached_info.config_fingerprint,
            },
        )
        # Machine-readable report for release pipelines: the three coverage
        # classes, the collected nodeid order, the stop stage and an explicit
        # validity flag with the invalidation reason.
        self.cache.set(STEPWISE_COVERAGE_CACHE_DIR, coverage.as_dict())
