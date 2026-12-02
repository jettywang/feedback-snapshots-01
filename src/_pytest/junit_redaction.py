# mypy: allow-untyped-defs
"""Per-instance, per-phase export redaction boundary for JUnit XML reports.

The supplier-facing JUnit report is serialized by :mod:`_pytest.junitxml` from
the same :class:`~_pytest.reports.TestReport` objects that internal audit
plugins observe through ``pytest_runtest_logreport``.  This module is the
leak-prevention boundary between those shared, complete report objects and the
public XML file:

* an :class:`ExportAuthorizationPolicy` decides, for each *concrete*
  ``TestReport`` execution instance and its ``when`` phase (``setup``,
  ``call`` or ``teardown``), which text may be exported;
* :class:`RedactionBoundary` applies those decisions while serializing
  strings only.  It never mutates the reports, so audit plugins keep reading
  the full original captures;
* captured sections are attributed to the exact report occurrence (phase)
  that produced them.  A merged ``system-out`` blob can therefore keep
  ``setup`` content public while redacting ``call``/``teardown`` content,
  even when a same-nodeid rerun has accumulated earlier attempts' sections
  on the item.

Decisions are never looked up or reused by display name, nodeid string or
section heading: the policy is invoked anew for every report instance and the
boundary binds each decision to that exact object.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import re
from typing import TYPE_CHECKING
from typing import Protocol
import weakref

if TYPE_CHECKING:
    from _pytest.reports import TestReport


CAPTURE_CHANNELS: tuple[str, ...] = ("log", "stdout", "stderr")

# Section headings built by TestReport.from_item_and_call look like
# ``Captured stdout call`` / ``Captured log teardown`` / ``Captured stderr setup``.
_CAPTURE_HEADING_RE = re.compile(
    r"^Captured (?P<channel>log|stdout|stderr)(?:\s+(?P<phase>[A-Za-z_]+))?$"
)


@dataclass(frozen=True)
class RedactionRule:
    """One secret pattern and the placeholder that replaces its matches."""

    name: str
    pattern: re.Pattern[str]
    placeholder: str

    @classmethod
    def create(
        cls,
        name: str,
        pattern: str | re.Pattern[str],
        placeholder: str,
    ) -> RedactionRule:
        compiled = re.compile(pattern) if isinstance(pattern, str) else pattern
        return cls(name=name, pattern=compiled, placeholder=placeholder)

    def apply(self, text: str) -> str:
        if not text:
            return text
        return self.pattern.sub(self.placeholder, text)


@dataclass
class ReportExportDecision:
    """The export authorization for one concrete report occurrence.

    A report occurrence is one :class:`~_pytest.reports.TestReport` object,
    i.e. one phase of one real test execution (including each rerun attempt,
    which creates new report objects for the same nodeid).
    """

    nodeid: str
    when: str
    rules: tuple[RedactionRule, ...] = ()
    visibility: str = "public"
    reason: str = ""
    #: Boundary-local monotonic id of the report occurrence this decision belongs to.
    occurrence: int = 0

    @property
    def restricted(self) -> bool:
        return bool(self.rules)

    def redact(self, text: str) -> str:
        for rule in self.rules:
            text = rule.apply(text)
        return text


class ExportAuthorizationPolicy(Protocol):
    """Decide how one concrete test report instance may be exported."""

    def authorize(self, report: TestReport) -> ReportExportDecision | None:
        """Return a decision for ``report`` or ``None`` for unchanged export."""


@dataclass(frozen=True)
class CaptureChannels:
    """Redacted aggregate capture text for the three JUnit channels."""

    log: str
    stdout: str
    stderr: str


@dataclass
class _SectionOwner:
    """A captured section paired with the decision of its originating occurrence."""

    heading: str
    channel: str | None
    phase: str | None
    occurrence: int
    decision: ReportExportDecision | None


def parse_capture_heading(heading: str) -> tuple[str | None, str | None]:
    """Split a ``Captured <channel> [<phase>]`` heading.

    Returns ``(channel, phase)``; either may be ``None`` for headings that do
    not belong to the standard capture channels.
    """
    match = _CAPTURE_HEADING_RE.match(heading)
    if match is None:
        return None, None
    return match.group("channel"), match.group("phase")


class RedactionBoundary:
    """Apply per-instance/per-phase authorization at the XML serialization edge.

    The boundary is owned by a single :class:`~_pytest.junitxml.LogXML` reporter
    and observes every ``TestReport`` that reporter consumes, in hook order.
    """

    def __init__(
        self,
        policy: Callable[[TestReport], ReportExportDecision | None] | None = None,
    ) -> None:
        self._policy = policy
        self._occurrence_seq = 0
        #: Exact report object -> (occurrence id, decision).  Weak keys keep
        #: the boundary from extending report lifetimes.
        self._decisions: weakref.WeakKeyDictionary[
            TestReport, tuple[int, ReportExportDecision | None]
        ] = weakref.WeakKeyDictionary()
        #: Reporter key (node id, xdist worker node) -> previous sections snapshot.
        self._previous_sections: dict[
            tuple[object, object], tuple[tuple[str, str], ...]
        ] = {}
        #: Reporter key -> owned section ledger, in stream order.
        self._section_ledger: dict[tuple[object, object], list[_SectionOwner]] = {}
        #: Every decision stamped with its occurrence, for audit/evidence.
        self.decisions: list[ReportExportDecision] = []

    def observe(self, report: TestReport) -> ReportExportDecision | None:
        """Register one consumed report instance and its authorization.

        Must be called once per ``TestReport`` before its XML fields are
        serialized.  Returns the decision bound to this exact instance.
        """
        decision = self._policy(report) if self._policy is not None else None
        self._occurrence_seq += 1
        occurrence = self._occurrence_seq
        if decision is not None:
            decision.occurrence = occurrence
            self.decisions.append(decision)
        self._decisions[report] = (occurrence, decision)

        key = (report.id, getattr(report, "node", None))
        current_sections = tuple(report.sections)
        previous_sections = self._previous_sections.get(key)
        ledger = self._section_ledger.setdefault(key, [])

        if (
            previous_sections is not None
            and current_sections[: len(previous_sections)] == previous_sections
        ):
            # Reports for one item grow the item's accumulated section list by
            # exactly the sections of the phase that just ran (and by the next
            # attempt's phases on a same-nodeid rerun).
            new_sections = current_sections[len(previous_sections) :]
        else:
            # First report for this key, or an unexpected stream order: own the
            # whole snapshot with this occurrence rather than dropping sections.
            new_sections = current_sections
            if previous_sections is not None:
                ledger.clear()

        for heading, _content in new_sections:
            channel, phase = parse_capture_heading(heading)
            ledger.append(
                _SectionOwner(
                    heading=heading,
                    channel=channel,
                    phase=phase,
                    occurrence=occurrence,
                    decision=decision,
                )
            )

        self._previous_sections[key] = current_sections
        return decision

    def decision_for(self, report: TestReport) -> ReportExportDecision | None:
        entry = self._decisions.get(report)
        return entry[1] if entry is not None else None

    def redact_text(self, report: TestReport, text: str) -> str:
        """Redact arbitrary serialized text using the report's own decision."""
        decision = self.decision_for(report)
        if decision is None:
            return text
        return decision.redact(text)

    def capture_channels(self, report: TestReport) -> CaptureChannels:
        """Return the aggregate capture channels for ``report``.

        The aggregation mirrors :attr:`BaseReport.caplog` /
        :attr:`BaseReport.capstdout` / :attr:`BaseReport.capstderr` (log lines
        joined with newlines, stdout/stderr concatenated), but every section is
        redacted with the decision of the concrete report occurrence that
        emitted it.  Content from earlier phases or earlier rerun attempts is
        therefore protected by its own authorization, never by a reused
        name-based decision.
        """
        entry = self._decisions.get(report)
        current_decision = entry[1] if entry is not None else None
        key = (report.id, getattr(report, "node", None))
        ledger = self._section_ledger.get(key, [])

        log_parts: list[str] = []
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []

        for index, (heading, content) in enumerate(report.sections):
            channel, _phase = parse_capture_heading(heading)
            owner = (
                ledger[index]
                if index < len(ledger) and ledger[index].heading == heading
                else None
            )
            decision = owner.decision if owner is not None else current_decision
            redacted = decision.redact(content) if decision is not None else content

            if channel == "log":
                log_parts.append(redacted)
            elif channel == "stdout":
                stdout_parts.append(redacted)
            elif channel == "stderr":
                stderr_parts.append(redacted)
            # Headings outside the standard channels are not exported by the
            # JUnit capture writer, matching the cap* prefix properties.

        return CaptureChannels(
            log="\n".join(log_parts),
            stdout="".join(stdout_parts),
            stderr="".join(stderr_parts),
        )
