"""Pytest plugin wiring the retention engine into a regression job.

Activation (any of):

* ``conftest.py`` contains ``pytest_plugins = ["pytest_retention.plugin"]``
* pytest is started with ``-p pytest_retention.plugin``
* the package is installed and registered as a pytest entry point

Configuration precedence: CLI option > environment variable > ini option > default.

Environment variables:
    PYTEST_RETENTION_ROOT          retention root (default: $TMPDIR/pytest-evidence-retention)
    PYTEST_RETENTION_MAX_SESSIONS  session directory cap (default: 5)
    PYTEST_RETENTION_POLICY        failed | all | none (default: failed)
    PYTEST_RETENTION_SYNC_DIR      shared marker-barrier directory
    PYTEST_RETENTION_FINISH_SIGNAL file written after session finalize + prune
    RETENTION_JOB_ID / BUILD_JOB_ID / CI_JOB_ID / JOB_ID
    RETENTION_HOLDER / BUILD_USER / USER

The plugin tracks ``setup``/``call``/``teardown`` report outcomes per node and
makes the ``evidence_dir`` fixture available; at ``pytest_sessionfinish`` it
writes keep decisions + holder attribution, reclaims passing case dirs, runs
the concurrency-safe cap prune and optionally publishes a finish signal.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from . import core
from .sync import SyncGate

MARKER_SYNC_POINT = "sync_point"
MARKER_DESC = (
    "Mark a test as a named cross-process synchronization point. The demo "
    "tests combine this marker with the ``sync`` fixture and file barriers."
)


@dataclass
class Settings:
    root: Path
    max_sessions: int
    policy: str
    sync_dir: Path | None
    finish_signal: Path | None
    sync_timeout: float


@dataclass
class PluginState:
    settings: Settings
    root: core.RetentionRoot
    session: core.SessionHandle
    records: dict[str, core.CaseRecord] = field(default_factory=dict)
    phase_outcomes: dict[str, dict[str, str]] = field(default_factory=dict)
    longreprs: dict[str, dict[str, str]] = field(default_factory=dict)
    manifest: dict[str, Any] | None = None
    prune_report: dict[str, Any] | None = None


_STATE: PluginState | None = None


def _resolve(cli_value: Any, env_name: str, ini_value: Any, default: Any) -> Any:
    if cli_value is not None:
        return cli_value
    env_value = os.environ.get(env_name)
    if env_value not in (None, ""):
        return env_value
    if ini_value not in (None, ""):
        return ini_value
    return default


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup(
        "retention", "Explicit evidence retention for shared regression hosts"
    )
    group.addoption(
        "--retention-root",
        action="store",
        default=None,
        help="Root directory for retained pytest evidence sessions.",
    )
    group.addoption(
        "--retention-max-sessions",
        action="store",
        type=int,
        default=None,
        help="Maximum number of session directories kept under the root.",
    )
    group.addoption(
        "--retention-policy",
        action="store",
        default=None,
        choices=("failed", "all", "none"),
        help="Retention policy: failed (default), all, or none.",
    )
    parser.addini(
        "retention_root",
        "Default retention root for evidence session directories.",
        default="",
    )
    parser.addini(
        "retention_max_sessions",
        "Maximum number of session directories retained under the root.",
        default="5",
    )
    parser.addini(
        "retention_policy",
        "Evidence retention policy: failed | all | none.",
        default="failed",
    )


def pytest_configure(config: pytest.Config) -> None:
    global _STATE

    root_value = _resolve(
        config.getoption("--retention-root"),
        "PYTEST_RETENTION_ROOT",
        config.getini("retention_root"),
        str(Path(os.environ.get("TMPDIR", "/tmp")) / "pytest-evidence-retention"),
    )
    max_sessions_value = _resolve(
        config.getoption("--retention-max-sessions"),
        "PYTEST_RETENTION_MAX_SESSIONS",
        config.getini("retention_max_sessions"),
        "5",
    )
    policy = str(_resolve(
        config.getoption("--retention-policy"),
        "PYTEST_RETENTION_POLICY",
        config.getini("retention_policy"),
        "failed",
    )).strip()
    if policy not in ("failed", "all", "none"):
        raise pytest.UsageError(f"retention policy must be failed|all|none, got {policy!r}")

    sync_env = os.environ.get("PYTEST_RETENTION_SYNC_DIR")
    signal_env = os.environ.get("PYTEST_RETENTION_FINISH_SIGNAL")
    timeout_env = os.environ.get("RETENTION_SYNC_TIMEOUT", "90")
    try:
        sync_timeout = float(timeout_env)
    except ValueError:
        sync_timeout = 90.0

    settings = Settings(
        root=Path(root_value),
        max_sessions=max(1, int(max_sessions_value)),
        policy=policy,
        sync_dir=Path(sync_env) if sync_env else None,
        finish_signal=Path(signal_env) if signal_env else None,
        sync_timeout=sync_timeout,
    )

    retention_root = core.RetentionRoot(settings.root, max_sessions=settings.max_sessions)
    holder = core.job_holder_info()
    session = retention_root.create_session(holder)
    _STATE = PluginState(settings=settings, root=retention_root, session=session)
    config._retention_state = _STATE  # type: ignore[attr-defined]

    config.addinivalue_line("markers", f"{MARKER_SYNC_POINT}(name): {MARKER_DESC}")


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    if _STATE is None:
        return
    if report.when not in core.PHASES:
        return
    outcomes = _STATE.phase_outcomes.setdefault(report.nodeid, {})
    outcomes[report.when] = report.outcome
    if report.outcome in core.FAILED_OUTCOMES:
        text = getattr(report, "longreprtext", "") or ""
        if text:
            _STATE.longreprs.setdefault(report.nodeid, {})[report.when] = text


@pytest.fixture
def evidence_dir(request: pytest.FixtureRequest) -> Path:
    """Per-test evidence workspace under the current session directory.

    The directory survives session exit exactly when the test failed in
    setup/call/teardown (under the default ``failed`` policy); passing
    workspaces are reclaimed automatically.
    """
    if _STATE is None:  # pragma: no cover - defensive
        raise RuntimeError("pytest_retention plugin is not configured")
    nodeid = request.node.nodeid
    base = _STATE.session.path / "cases" / core.slugify(nodeid)
    case_dir = base
    suffix = 0
    while case_dir.exists():
        suffix += 1
        case_dir = base.with_name(f"{base.name}-{suffix}")
    case_dir.mkdir(parents=True, exist_ok=True)

    record = core.CaseRecord(nodeid=nodeid, case_dir=case_dir)
    _STATE.records[nodeid] = record
    _STATE.phase_outcomes.setdefault(nodeid, {})
    return case_dir


@pytest.fixture
def sync() -> SyncGate:
    """Marker-driven cross-process barrier gate (shared ``sync/`` tree)."""
    if _STATE is None:  # pragma: no cover - defensive
        raise RuntimeError("pytest_retention plugin is not configured")
    sync_dir = _STATE.settings.sync_dir or _STATE.root.sync_dir
    return SyncGate(sync_dir, timeout=_STATE.settings.sync_timeout)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    state = _STATE
    if state is None:
        return

    for record in state.records.values():
        record.phases = dict(state.phase_outcomes.get(record.nodeid, {}))
        record.longrepr = dict(state.longreprs.get(record.nodeid, {}))

    manifest = core.finalize_session(
        state.session,
        list(state.records.values()),
        policy=state.settings.policy,
        exitstatus=exitstatus,
    )
    state.manifest = manifest

    prune_report = state.root.prune_sessions(
        current_session_id=state.session.session_id,
        max_sessions=state.settings.max_sessions,
    )
    state.prune_report = prune_report

    if state.settings.finish_signal is not None:
        signal_payload = {
            "event": "retention_session_finished",
            "session_id": state.session.session_id,
            "session_dir": str(state.session.path),
            "session_dir_retained": manifest.get("session_dir_retained", True),
            "exitstatus": exitstatus,
            "policy": state.settings.policy,
            "counts": manifest.get("counts", {}),
            "prune": prune_report,
            "at": core.utc_now_iso(),
        }
        core.write_json_atomic(state.settings.finish_signal, signal_payload)

    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    if reporter is not None:
        counts = manifest.get("counts", {})
        reporter.write_line(
            f"[retention] session={state.session.session_id} "
            f"policy={state.settings.policy} exit={exitstatus} "
            f"cases kept={counts.get('cases_kept', 0)} "
            f"removed={counts.get('cases_removed', 0)}; "
            f"history cap={prune_report['cap']} "
            f"pruned={prune_report['removed_count']} "
            f"protected={len(prune_report['protected'])}; "
            f"root={state.settings.root}"
        )
