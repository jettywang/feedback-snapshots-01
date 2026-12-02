"""One-shot retry for the same-named acceptance case.

Models the rerun behavior of plugins such as pytest-rerunfailures inside the
real runtest chain: the same ``Item`` (hence the same nodeid) is driven
through :func:`_pytest.runner.runtestprotocol` a second time, producing brand
new setup/call/teardown ``TestReport`` instances.  The attempt number is
stamped on the item so the scenario and its fixtures can emit
attempt-specific markers.

Only items carrying the ``retry_once`` marker are retried, and only once.
"""

from __future__ import annotations

import pytest

from _pytest.runner import runtestprotocol


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "retry_once: retry the marked item once after a failed execution "
        "(DLP acceptance same-nodeid rerun)",
    )


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_protocol(item: pytest.Item, nextitem: pytest.Item | None):
    if item.get_closest_marker("retry_once") is None:
        # Let the default runner protocol handle unmarked items.  The hook is
        # firstresult, so returning None continues to the built-in impl.
        return None

    ihook = item.ihook
    ihook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)

    item._dlp_attempt = 1  # type: ignore[attr-defined]
    first_reports = runtestprotocol(item, nextitem=nextitem)
    if any(report.failed for report in first_reports):
        item._dlp_attempt = 2  # type: ignore[attr-defined]
        runtestprotocol(item, nextitem=nextitem)

    ihook.pytest_runtest_logfinish(nodeid=item.nodeid, location=item.location)
    return True
