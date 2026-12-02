"""Tests for the per-instance/per-phase JUnit export redaction boundary.

These tests exercise the real report consumption chain: a policy plugin
implements ``pytest_junit_export_authorize`` and the built-in JUnit XML
reporter applies the decisions while serializing.  The original TestReport
objects stay untouched, which an in-conftest audit sink verifies.
"""

from __future__ import annotations

import json
from pathlib import Path
import xml.etree.ElementTree as ET

from _pytest.junit_redaction import RedactionBoundary
from _pytest.junit_redaction import RedactionRule
from _pytest.junit_redaction import ReportExportDecision
from _pytest.pytester import Pytester
from _pytest.reports import TestReport
import pytest


def _make_report(
    nodeid: str,
    when: str,
    sections: list[tuple[str, str]] | None = None,
    outcome: str = "passed",
) -> TestReport:
    return TestReport(
        nodeid=nodeid,
        location=("test_dlp.py", 1, "test_dlp"),
        keywords={},
        outcome=outcome,  # type: ignore[arg-type]
        longrepr=None,
        when=when,  # type: ignore[arg-type]
        sections=sections or [],
    )


def _policy_for_node(report: TestReport) -> ReportExportDecision:
    rules: tuple[RedactionRule, ...] = ()
    if report.when in ("call", "teardown"):
        rules = (
            RedactionRule.create("call", r"CALL-SECRET-[A-Z0-9-]+", "[REDACTED_CALL]"),
            RedactionRule.create(
                "teardown", r"TEARDOWN-SECRET-[A-Z0-9-]+", "[REDACTED_TEARDOWN]"
            ),
        )
    return ReportExportDecision(
        nodeid=report.nodeid, when=report.when, rules=rules,
        visibility="redact" if rules else "public",
    )


class TestRedactionBoundaryUnit:
    def test_rule_replaces_every_match(self) -> None:
        rule = RedactionRule.create("secret", r"TOKEN-[A-Z]+", "[REDACTED]")
        assert rule.apply("a TOKEN-ABC and TOKEN-XYZ") == (
            "a [REDACTED] and [REDACTED]"
        )

    def test_decision_is_bound_to_concrete_instance_and_phase(self) -> None:
        boundary = RedactionBoundary(_policy_for_node)

        setup = _make_report(
            "test_dlp.py::test_x",
            "setup",
            [("Captured stdout setup", "setup public line\n")],
        )
        call = _make_report(
            "test_dlp.py::test_x",
            "call",
            [
                ("Captured stdout setup", "setup public line\n"),
                ("Captured stdout call", "call has CALL-SECRET-ALPHA-1\n"),
            ],
            outcome="failed",
        )
        teardown = _make_report(
            "test_dlp.py::test_x",
            "teardown",
            [
                ("Captured stdout setup", "setup public line\n"),
                ("Captured stdout call", "call has CALL-SECRET-ALPHA-1\n"),
                ("Captured stdout teardown", "tear has TEARDOWN-SECRET-BETA-2\n"),
            ],
            outcome="failed",
        )

        setup_decision = boundary.observe(setup)
        call_decision = boundary.observe(call)
        teardown_decision = boundary.observe(teardown)

        assert setup_decision is not None and not setup_decision.rules
        assert call_decision is not None and call_decision.rules
        assert teardown_decision is not None and teardown_decision.rules
        # Occurrence ids are unique per real report instance.
        assert [d.occurrence for d in boundary.decisions] == [1, 2, 3]

        channels = boundary.capture_channels(teardown)
        assert "setup public line" in channels.stdout
        assert "CALL-SECRET-ALPHA-1" not in channels.stdout
        assert "TEARDOWN-SECRET-BETA-2" not in channels.stdout
        assert channels.stdout.count("[REDACTED_CALL]") == 1
        assert channels.stdout.count("[REDACTED_TEARDOWN]") == 1

        assert boundary.redact_text(call, "CALL-SECRET-ALPHA-1") == "[REDACTED_CALL]"
        assert boundary.redact_text(teardown, "TEARDOWN-SECRET-BETA-2") == (
            "[REDACTED_TEARDOWN]"
        )

    def test_rerun_same_nodeid_keeps_distinct_instance_decisions(self) -> None:
        boundary = RedactionBoundary(_policy_for_node)
        nodeid = "test_dlp.py::test_retry"

        # Attempt 1 stream.
        call1 = _make_report(
            nodeid,
            "call",
            [("Captured stdout call", "attempt1 CALL-SECRET-R1-1\n")],
            outcome="failed",
        )
        tear1 = _make_report(
            nodeid,
            "teardown",
            [
                ("Captured stdout call", "attempt1 CALL-SECRET-R1-1\n"),
                ("Captured stdout teardown", "attempt1 TEARDOWN-SECRET-R1-9\n"),
            ],
            outcome="failed",
        )
        boundary.observe(call1)
        tear1_decision = boundary.observe(tear1)

        # Attempt 2 is a brand new report object with the same nodeid and the
        # item's accumulated section list now contains both attempts.
        call2 = _make_report(
            nodeid,
            "call",
            [
                ("Captured stdout call", "attempt1 CALL-SECRET-R1-1\n"),
                ("Captured stdout teardown", "attempt1 TEARDOWN-SECRET-R1-9\n"),
                ("Captured stdout call", "attempt2 CALL-SECRET-R2-2\n"),
            ],
        )
        tear2 = _make_report(
            nodeid,
            "teardown",
            [
                ("Captured stdout call", "attempt1 CALL-SECRET-R1-1\n"),
                ("Captured stdout teardown", "attempt1 TEARDOWN-SECRET-R1-9\n"),
                ("Captured stdout call", "attempt2 CALL-SECRET-R2-2\n"),
                ("Captured stdout teardown", "attempt2 TEARDOWN-SECRET-R2-8\n"),
            ],
        )
        call2_decision = boundary.observe(call2)
        tear2_decision = boundary.observe(tear2)

        assert call2_decision is not None and tear2_decision is not None
        assert call2_decision.occurrence != tear1_decision.occurrence
        assert tear2_decision.occurrence > call2_decision.occurrence
        channels = boundary.capture_channels(tear2)
        for secret in (
            "CALL-SECRET-R1-1",
            "TEARDOWN-SECRET-R1-9",
            "CALL-SECRET-R2-2",
            "TEARDOWN-SECRET-R2-8",
        ):
            assert secret not in channels.stdout
        assert channels.stdout.count("[REDACTED_CALL]") == 2
        assert channels.stdout.count("[REDACTED_TEARDOWN]") == 2

    def test_no_policy_keeps_raw_aggregation(self) -> None:
        boundary = RedactionBoundary()
        report = _make_report(
            "test_dlp.py::test_x",
            "teardown",
            [("Captured stdout call", "CALL-SECRET-RAW\n")],
        )
        assert boundary.observe(report) is None
        channels = boundary.capture_channels(report)
        assert channels.stdout == "CALL-SECRET-RAW\n"
        assert boundary.redact_text(report, "CALL-SECRET-RAW") == "CALL-SECRET-RAW"


_POLICY_CONFTEST = '''
import json
from pathlib import Path

import pytest

from _pytest.junit_redaction import ReportExportDecision
from _pytest.junit_redaction import RedactionRule

_AUDIT = Path(__file__).parent / "raw-audit.jsonl"
_fh = None


def pytest_configure(config):
    global _fh
    _fh = _AUDIT.open("w", encoding="utf-8")


def pytest_unconfigure(config):
    if _fh is not None:
        _fh.close()


def pytest_runtest_logreport(report):
    if not hasattr(report, "sections"):
        return
    _fh.write(json.dumps({
        "id": id(report),
        "nodeid": report.nodeid,
        "when": report.when,
        "outcome": report.outcome,
        "longreprtext": report.longreprtext,
        "sections": report.sections,
    }) + "\\n")
    _fh.flush()


def pytest_junit_export_authorize(report):
    rules = ()
    if report.when in ("call", "teardown"):
        rules = (
            RedactionRule.create("call", r"CALL-SECRET-[A-Z0-9-]+", "[REDACTED_CALL]"),
            RedactionRule.create(
                "teardown", r"TEARDOWN-SECRET-[A-Z0-9-]+", "[REDACTED_TEARDOWN]"
            ),
        )
    return ReportExportDecision(
        nodeid=report.nodeid,
        when=report.when,
        rules=rules,
        visibility="redact" if rules else "public",
    )
'''


_STACKED_TEST = '''
import logging

import pytest

logger = logging.getLogger("dlp")
SETUP_PUBLIC = "PUBLIC-SETUP-TRACE-OK"
CALL_SECRET = "CALL-SECRET-ALPHA-111"
TEARDOWN_SECRET = "TEARDOWN-SECRET-ALPHA-222"


@pytest.fixture
def vault():
    print(f"setup trace {SETUP_PUBLIC}")
    logger.warning("setup log %s", SETUP_PUBLIC)
    yield
    print(f"teardown trace {TEARDOWN_SECRET}")
    logger.warning("teardown log %s", TEARDOWN_SECRET)
    raise RuntimeError(f"cleanup failed with {TEARDOWN_SECRET}")


def test_stacked(vault):
    print(f"call trace {CALL_SECRET}")
    logger.warning("call log %s", CALL_SECRET)
    assert False, f"business assertion failed with {CALL_SECRET}"
'''


class TestJunitRedactionChain:
    def test_stacked_failure_redacts_all_positions_but_audit_keeps_raw(
        self, pytester: Pytester
    ) -> None:
        pytester.makeconftest(_POLICY_CONFTEST)
        pytester.makepyfile(test_dlp_stack=_STACKED_TEST)
        xml_path = pytester.path / "junit.xml"

        result = pytester.runpytest(
            "-p",
            "no:hypothesispytest",
            "-o",
            "junit_logging=all",
            f"--junitxml={xml_path}",
            "test_dlp_stack.py",
        )
        assert result.ret == 1

        raw_xml = xml_path.read_text(encoding="utf-8")
        assert "CALL-SECRET-ALPHA-111" not in raw_xml
        assert "TEARDOWN-SECRET-ALPHA-222" not in raw_xml
        assert "PUBLIC-SETUP-TRACE-OK" in raw_xml
        assert "[REDACTED_CALL]" in raw_xml
        assert "[REDACTED_TEARDOWN]" in raw_xml
        assert "business assertion failed" in raw_xml
        assert "cleanup failed" in raw_xml

        root = ET.fromstring(raw_xml)
        suite = root.find("testsuite")
        assert suite is not None
        assert suite.get("tests") == "2"
        assert suite.get("failures") == "1"
        assert suite.get("errors") == "1"
        testcases = suite.findall("testcase")
        assert len(testcases) == 2
        assert len(root.findall(".//failure")) == 1
        assert len(root.findall(".//error")) == 1

        # Every parsed attribute and text node is clean too.
        field_text = "\n".join(
            [v for el in root.iter() for v in el.attrib.values()]
            + [el.text or "" for el in root.iter()]
        )
        assert "CALL-SECRET-ALPHA-111" not in field_text
        assert "TEARDOWN-SECRET-ALPHA-222" not in field_text

        # The internal audit sink still read the complete original captures.
        audit_lines = [
            json.loads(line)
            for line in (pytester.path / "raw-audit.jsonl").read_text().splitlines()
        ]
        audit_raw = json.dumps(audit_lines, ensure_ascii=False)
        assert "CALL-SECRET-ALPHA-111" in audit_raw
        assert "TEARDOWN-SECRET-ALPHA-222" in audit_raw
        assert "PUBLIC-SETUP-TRACE-OK" in audit_raw
        # Distinct report instances were observed (setup/call/teardown).
        assert len({record["id"] for record in audit_lines}) == len(audit_lines) == 3

    def test_without_authorization_hook_output_is_unchanged(
        self, pytester: Pytester
    ) -> None:
        pytester.makepyfile(
            test_plain='''
def test_plain():
    print("PLAIN-SECRET-visible")
    assert False, "plain failure PLAIN-SECRET-visible"
'''
        )
        xml_path = pytester.path / "junit.xml"
        result = pytester.runpytest(
            "-p",
            "no:hypothesispytest",
            "-o",
            "junit_logging=all",
            f"--junitxml={xml_path}",
            "test_plain.py",
        )
        assert result.ret == 1
        raw_xml = xml_path.read_text(encoding="utf-8")
        # No policy hook => the historical, unfiltered report is written.
        assert "PLAIN-SECRET-visible" in raw_xml


_RETRY_CONFTEST = _POLICY_CONFTEST + '''

from _pytest.runner import runtestprotocol


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_protocol(item, nextitem):
    if item.name != "test_retry_same":
        return None
    ihook = item.ihook
    ihook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
    item._dlp_attempt = 1
    reports = runtestprotocol(item, nextitem=nextitem)
    if any(report.failed for report in reports):
        item._dlp_attempt = 2
        runtestprotocol(item, nextitem=nextitem)
    ihook.pytest_runtest_logfinish(nodeid=item.nodeid, location=item.location)
    return True
'''

_RETRY_TEST = '''
import pytest

CALL_SECRETS = {1: "CALL-SECRET-RETRY-R1-AA", 2: "CALL-SECRET-RETRY-R2-BB"}
TEAR_SECRETS = {1: "TEARDOWN-SECRET-RETRY-R1-CC", 2: "TEARDOWN-SECRET-RETRY-R2-DD"}


@pytest.fixture
def cleanup(request):
    attempt = getattr(request.node, "_dlp_attempt", 1)
    yield
    print(f"teardown attempt={attempt} key={TEAR_SECRETS[attempt]}")
    if attempt == 1:
        raise RuntimeError(f"retry cleanup failure {TEAR_SECRETS[1]}")


def test_retry_same(request, cleanup):
    attempt = getattr(request.node, "_dlp_attempt", 1)
    print(f"call attempt={attempt} token={CALL_SECRETS[attempt]}")
    if attempt == 1:
        raise AssertionError(f"retry business failure {CALL_SECRETS[1]}")
'''


class TestJunitRedactionRerun:
    def test_same_nodeid_rerun_uses_fresh_instance_decisions(
        self, pytester: Pytester
    ) -> None:
        pytester.makeconftest(_RETRY_CONFTEST)
        pytester.makepyfile(test_retry_scenario=_RETRY_TEST)
        xml_path = pytester.path / "junit.xml"

        result = pytester.runpytest(
            "-p",
            "no:hypothesispytest",
            "-o",
            "junit_logging=all",
            f"--junitxml={xml_path}",
            "test_retry_scenario.py",
        )
        assert result.ret == 1

        raw_xml = xml_path.read_text(encoding="utf-8")
        for secret in (
            "CALL-SECRET-RETRY-R1-AA",
            "CALL-SECRET-RETRY-R2-BB",
            "TEARDOWN-SECRET-RETRY-R1-CC",
            "TEARDOWN-SECRET-RETRY-R2-DD",
        ):
            assert secret not in raw_xml

        root = ET.fromstring(raw_xml)
        suite = root.find("testsuite")
        assert suite is not None
        # attempt1 call failure + attempt1 teardown error + attempt2 passing call
        assert suite.get("tests") == "3"
        assert suite.get("failures") == "1"
        assert suite.get("errors") == "1"
        testcases = suite.findall("testcase")
        assert [tc.get("name") for tc in testcases] == ["test_retry_same"] * 3

        # The final (attempt 2) testcase carries the accumulated section blob
        # from both attempts; every occurrence is redacted per its own instance.
        final_out = testcases[-1].find("system-out")
        assert final_out is not None and final_out.text is not None
        assert "CALL-SECRET-RETRY" not in final_out.text
        assert "TEARDOWN-SECRET-RETRY" not in final_out.text
        assert final_out.text.count("[REDACTED_CALL]") == 2
        assert final_out.text.count("[REDACTED_TEARDOWN]") == 2

        audit_raw = (pytester.path / "raw-audit.jsonl").read_text(encoding="utf-8")
        for secret in (
            "CALL-SECRET-RETRY-R1-AA",
            "CALL-SECRET-RETRY-R2-BB",
            "TEARDOWN-SECRET-RETRY-R1-CC",
            "TEARDOWN-SECRET-RETRY-R2-DD",
        ):
            assert secret in audit_raw
