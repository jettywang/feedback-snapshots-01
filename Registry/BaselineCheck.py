#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Offline Windows baseline checking with explicit three-way evidence states.

A baseline review of an offline Registry collection can reach three
fundamentally different conclusions for one (key path, value name) item:

1. ``confirmed_absent`` -- the path is inside a collection scope that was
   covered completely, the checker actually walked ``Registry.open`` and the
   value read path, and the record is genuinely not configured.  The
   baseline default may safely be applied (``apply_baseline_default``).
2. ``not_covered`` -- the source's declared collection scope does not cover
   the path (for example a partial export that only captured one policy
   branch).  A raw "key/value not found" from such a source is not evidence
   of absence; the item must be sent for manual review.
3. ``unreadable`` -- the key and value were located (``Registry.open`` and
   the value lookup succeeded) but the current parser could not decode the
   record, or navigation hit a parse-level structure error.  The item must
   be sent for manual review.

A present value is always a value: a RegDWord ``0`` and a RegSZ empty
string ``""`` are reported with their real payload and never collapse into
"missing" or trigger the baseline default.

Every result carries a trace of the calls actually made -- coverage match,
``Registry.open`` attempt with the resolved key path or exception, the
value lookup, and the actual value read with its decoded payload -- so a
batch report can be audited back to the source, the queried path and the
bytes/value that came out.

The entry point is :class:`BaselineChecker` with :meth:`BaselineChecker.check_batch`;
the command line entry is ``python -m Registry.BaselineCheck job.json``.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import os
import sys
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Optional, Sequence

from .Registry import (
    Registry,
    RegistryKeyNotFoundException,
    RegistryValueNotFoundException,
)
from . import RegistryParse

REPORT_FORMAT = "python-registry-baseline-check/1"


class CheckStatus(str, Enum):
    """The three evidence states plus the ordinary "value read" state."""

    VALUE_PRESENT = "value_present"
    CONFIRMED_ABSENT = "confirmed_absent"
    NOT_COVERED = "not_covered"
    UNREADABLE = "unreadable"


class Disposition(str, Enum):
    """What the batch consumer should do with the item."""

    USE_READ_VALUE = "use_read_value"
    APPLY_BASELINE_DEFAULT = "apply_baseline_default"
    MANUAL_REVIEW = "manual_review"


class Verdict(str, Enum):
    """Final baseline conclusion for one item/source pair."""

    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    OBSERVED = "observed"
    DEFAULT_APPLIED = "default_applied"
    REVIEW_REQUIRED = "review_required"


class ReviewReason(str, Enum):
    COLLECTION_NOT_COVERED = "collection_not_covered"
    VALUE_PARSE_ERROR = "value_parse_error"
    NAVIGATION_PARSE_ERROR = "navigation_parse_error"
    LOOKUP_ERROR = "value_lookup_error"


# Backwards-friendly string aliases for callers that do not use the enums.
STATUS_VALUE_PRESENT = CheckStatus.VALUE_PRESENT.value
STATUS_CONFIRMED_ABSENT = CheckStatus.CONFIRMED_ABSENT.value
STATUS_NOT_COVERED = CheckStatus.NOT_COVERED.value
STATUS_UNREADABLE = CheckStatus.UNREADABLE.value

REVIEW_STATUSES = frozenset(
    {CheckStatus.NOT_COVERED.value, CheckStatus.UNREADABLE.value}
)


def normalize_path(path: Any) -> tuple:
    """Normalize a Registry key path to a tuple of lower-cased segments.

    Backslashes and forward slashes are accepted, leading/trailing
    separators and empty segments are dropped.  The hive name is not part of
    the ``Registry.open`` coordinate system and callers should pass paths
    exactly as they would to :meth:`Registry.Registry.open`.
    """
    if path is None:
        return ()
    text = str(path).replace("/", "\\")
    segments = [segment.strip() for segment in text.split("\\")]
    return tuple(segment.lower() for segment in segments if segment != "")


def normalize_value_name(name: Any) -> str:
    """Normalize a value name; ``"(default)"`` means the unnamed default value."""
    if name is None:
        return ""
    text = str(name)
    if text == "(default)":
        return ""
    return text


def jsonable(value: Any) -> Any:
    """Convert parser outputs (bytes, datetimes, enums) to JSON-safe data."""
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (bytes, bytearray)):
        return {
            "__registry_bytes_b64__": base64.b64encode(bytes(value)).decode("ascii"),
        }
    if isinstance(value, datetime.datetime):
        return value.isoformat()
    if isinstance(value, Mapping):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [jsonable(item) for item in value]
    return value


@dataclass
class CoverageMatch:
    """Result of matching a rule path against a source's declared scope."""

    covered: bool
    matched_prefix: Optional[str] = None

    def to_dict(self) -> dict:
        return {"covered": self.covered, "matched_prefix": self.matched_prefix}


@dataclass
class CoverageScope:
    """The collection scope a read-only source declares.

    ``prefixes`` are key-path roots that the collection covered completely
    (the collector walked the whole subtree).  A rule path whose segments
    start with one of these prefixes is inside the verified scope, so a
    subsequent not-found is a genuine absence.  Paths outside every prefix
    are "collection not covered" and a raw missing result must be reviewed.
    """

    prefixes: Sequence[str] = field(default_factory=tuple)
    note: str = ""

    def __post_init__(self) -> None:
        self._segments = tuple(
            (normalize_path(prefix), prefix)
            for prefix in self.prefixes
            if normalize_path(prefix)
        )

    def matches(self, path: Any) -> CoverageMatch:
        target = normalize_path(path)
        for segments, display in self._segments:
            if len(target) >= len(segments) and target[: len(segments)] == segments:
                return CoverageMatch(True, display.replace("/", "\\"))
        return CoverageMatch(False, None)

    def to_dict(self) -> dict:
        return {"prefixes": list(self.prefixes), "note": self.note}


@dataclass
class BaselineRule:
    """One batch baseline item.

    Attributes:
        id: stable rule identifier (shared across sources).
        path: key path in ``Registry.open`` coordinates, e.g.
            ``SOFTWARE\\Policies\\Example``.
        value: value name; ``""`` or ``"(default)"`` addresses the default
            value of the key.
        default: baseline default to apply when the item is confirmed absent
            inside a covered scope.
        expected: optional expected value used for the compliant /
            non_compliant conclusion.
        operator: comparison used with ``expected``: ``equals`` (default),
            ``not_equals`` or ``in``.
        description: human readable requirement note.
    """

    id: str
    path: str
    value: str = ""
    default: Any = None
    expected: Any = None
    operator: str = "equals"
    description: str = ""

    def __post_init__(self) -> None:
        self.value = normalize_value_name(self.value)
        if self.operator not in ("equals", "eq", "==", "not_equals", "ne", "!=", "in", "not_in"):
            raise ValueError("unsupported baseline operator: %r" % (self.operator,))
        if self.operator in ("eq", "=="):
            self.operator = "equals"
        elif self.operator in ("ne", "!="):
            self.operator = "not_equals"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "BaselineRule":
        return cls(
            id=str(data["id"]),
            path=str(data["path"]),
            value=data.get("value", data.get("value_name", "")),
            default=data.get("default", data.get("default_value")),
            expected=data.get("expected", data.get("expected_value")),
            operator=data.get("operator", "equals"),
            description=data.get("description", ""),
        )

    def compare(self, actual: Any) -> bool:
        if self.operator == "equals":
            return actual == self.expected
        if self.operator == "not_equals":
            return actual != self.expected
        if self.operator == "in":
            return actual in self.expected
        if self.operator == "not_in":
            return actual not in self.expected
        raise ValueError("unsupported baseline operator: %r" % (self.operator,))

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "path": self.path,
            "value": self.value,
            "default": jsonable(self.default),
            "expected": jsonable(self.expected),
            "operator": self.operator,
            "description": self.description,
        }


@dataclass
class CheckResult:
    """The batch-usable conclusion for one (rule, source) pair."""

    rule_id: str
    source_id: str
    status: str
    disposition: str
    needs_review: bool
    path: str
    value_name: str
    coverage: dict
    trace: list
    review_reason: Optional[str] = None
    detail: Optional[str] = None
    key_path: Optional[str] = None
    found: bool = False
    actual_value: Any = None
    actual_type: Optional[str] = None
    default_value: Any = None
    effective_value: Any = None
    expected_value: Any = None
    compliance_match: Optional[bool] = None
    verdict: str = Verdict.REVIEW_REQUIRED.value
    error: Optional[dict] = None

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "source_id": self.source_id,
            "status": self.status,
            "disposition": self.disposition,
            "needs_review": self.needs_review,
            "review_reason": self.review_reason,
            "detail": self.detail,
            "path": self.path,
            "value_name": self.value_name,
            "resolved_key_path": self.key_path,
            "found": self.found,
            "actual_value": jsonable(self.actual_value),
            "actual_type": self.actual_type,
            "default_value": jsonable(self.default_value),
            "effective_value": jsonable(self.effective_value),
            "expected_value": jsonable(self.expected_value),
            "compliance_match": self.compliance_match,
            "verdict": self.verdict,
            "coverage": self.coverage,
            "error": self.error,
            "trace": self.trace,
        }


@dataclass
class BaselineReport:
    """Batch result: every rule evaluated against every source."""

    results: Sequence[CheckResult] = field(default_factory=list)
    report_format: str = REPORT_FORMAT

    def to_dict(self) -> dict:
        return {
            "report_format": self.report_format,
            "summary": self.summary(),
            "results": [result.to_dict() for result in self.results],
        }

    def to_json(self, indent: Optional[int] = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent, default=str)

    def summary(self) -> dict:
        by_status = {status.value: 0 for status in CheckStatus}
        by_verdict = {verdict.value: 0 for verdict in Verdict}
        sources: dict = {}
        for result in self.results:
            by_status[result.status] = by_status.get(result.status, 0) + 1
            by_verdict[result.verdict] = by_verdict.get(result.verdict, 0) + 1
            source_summary = sources.setdefault(
                result.source_id,
                {
                    "source_id": result.source_id,
                    "total": 0,
                    "value_present": 0,
                    "confirmed_absent": 0,
                    "not_covered": 0,
                    "unreadable": 0,
                    "needs_review": 0,
                    "defaults_applied": 0,
                },
            )
            source_summary["total"] += 1
            source_summary[result.status] = source_summary.get(result.status, 0) + 1
            if result.needs_review:
                source_summary["needs_review"] += 1
            if result.disposition == Disposition.APPLY_BASELINE_DEFAULT.value:
                source_summary["defaults_applied"] += 1
        return {
            "total": len(self.results),
            "by_status": by_status,
            "by_verdict": by_verdict,
            "needs_review": sum(1 for r in self.results if r.needs_review),
            "defaults_applied": sum(
                1 for r in self.results
                if r.disposition == Disposition.APPLY_BASELINE_DEFAULT.value
            ),
            "values_read": sum(
                1 for r in self.results if r.status == CheckStatus.VALUE_PRESENT.value
            ),
            "sources": list(sources.values()),
        }

    def for_source(self, source_id: str) -> list:
        return [result for result in self.results if result.source_id == source_id]

    def review_results(self) -> list:
        return [result for result in self.results if result.needs_review]

    def defaulted_results(self) -> list:
        return [
            result for result in self.results
            if result.disposition == Disposition.APPLY_BASELINE_DEFAULT.value
        ]

    def present_results(self) -> list:
        return [
            result for result in self.results
            if result.status == CheckStatus.VALUE_PRESENT.value
        ]


class RegistryHiveSource(object):
    """Read-only offline source backed by a :class:`Registry.Registry` hive.

    The checker only depends on the small ``open_key(path)`` protocol, so
    test doubles and alternative readers can be passed anywhere this class
    is accepted.  This adapter is the production binding to python-registry:
    ``open_key`` delegates directly to :meth:`Registry.Registry.open`, i.e.
    the real ``Registry.open`` / ``find_key`` / ``subkey`` traversal.
    """

    def __init__(
        self,
        registry: Optional[Registry] = None,
        path: Optional[str] = None,
        source_id: Optional[str] = None,
        coverage: Optional[CoverageScope] = None,
        note: str = "",
    ) -> None:
        if registry is None:
            if path is None:
                raise ValueError("RegistryHiveSource requires a registry or a hive path")
            registry = Registry(path)
        self.registry = registry
        self.path = path
        self.source_id = source_id or self._default_source_id(path, registry)
        self.coverage = coverage or CoverageScope()
        self.note = note

    @staticmethod
    def _default_source_id(path: Optional[str], registry: Registry) -> str:
        if path:
            return os.path.basename(str(path))
        hive_name = ""
        try:
            hive_name = registry.hive_name()
        except Exception:
            hive_name = ""
        return hive_name or "registry-source"

    def open_key(self, path: str):
        """Open a key through the real ``Registry.open`` entry point."""
        return self.registry.open(path)


class _Trace(object):
    """Ordered, JSON-serializable call trace for one check item."""

    def __init__(self) -> None:
        self.events: list = []
        self._seq = 0

    def add(self, event: str, **fields: Any) -> dict:
        self._seq += 1
        record = {"seq": self._seq, "event": event}
        record.update(fields)
        self.events.append(record)
        return record


class BaselineChecker(object):
    """Evaluate a batch of :class:`BaselineRule` items against sources."""

    def __init__(self, rules: Optional[Sequence[BaselineRule | Mapping]] = None) -> None:
        self.rules = [self._coerce_rule(rule) for rule in (rules or [])]

    @staticmethod
    def _coerce_rule(rule: BaselineRule | Mapping) -> BaselineRule:
        if isinstance(rule, BaselineRule):
            return rule
        return BaselineRule.from_dict(dict(rule))

    # -- public batch API ----------------------------------------------

    def check_batch(self, sources: Iterable[Any], rules: Optional[Sequence] = None) -> BaselineReport:
        """Evaluate all rules against each source; sources never share state."""
        rule_list = [self._coerce_rule(rule) for rule in (rules if rules is not None else self.rules)]
        results: list = []
        for source in sources:
            source_id, coverage, resolved = self._source_parts(source)
            results.extend(
                self.check_source(
                    resolved,
                    rules=rule_list,
                    source_id=source_id,
                    coverage=coverage,
                )
            )
        return BaselineReport(results=results)

    def check_source(
        self,
        source: Any,
        rules: Optional[Sequence] = None,
        source_id: Optional[str] = None,
        coverage: Optional[CoverageScope] = None,
    ) -> list:
        """Run every rule against one source; returns one result per rule."""
        rule_list = [self._coerce_rule(rule) for rule in (rules if rules is not None else self.rules)]
        sid = source_id or getattr(source, "source_id", None) or "source"
        scope = coverage or getattr(source, "coverage", None) or CoverageScope()
        if not isinstance(scope, CoverageScope):
            scope = CoverageScope(scope if isinstance(scope, (list, tuple)) else [scope])
        return [self.check_one(rule, source, sid, scope) for rule in rule_list]

    def check_one(
        self,
        rule: BaselineRule,
        source: Any,
        source_id: str = "source",
        coverage: Optional[CoverageScope] = None,
    ) -> CheckResult:
        """Evaluate a single (rule, source) pair with full trace capture."""
        scope = coverage or getattr(source, "coverage", None) or CoverageScope()
        if not isinstance(scope, CoverageScope):
            scope = CoverageScope(scope if isinstance(scope, (list, tuple)) else [scope])
        trace = _Trace()
        match = scope.matches(rule.path)
        trace.add(
            "coverage_check",
            path=rule.path,
            covered=match.covered,
            matched_prefix=match.matched_prefix,
            scope_prefixes=list(scope.prefixes),
        )

        base = dict(
            rule_id=rule.id,
            source_id=source_id,
            path=rule.path,
            value_name=rule.value,
            coverage=match.to_dict(),
            trace=trace.events,
            default_value=rule.default,
            expected_value=rule.expected,
        )

        key = None
        try:
            key = source.open_key(rule.path)
        except RegistryKeyNotFoundException as exc:
            trace.add(
                "registry_open",
                path=rule.path,
                ok=False,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            return self._missing_after_open_failure(
                base, rule, match, trace, exc, stage="open"
            )
        except RegistryParse.RegistryStructureDoesNotExist as exc:
            trace.add(
                "registry_open",
                path=rule.path,
                ok=False,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            return self._missing_after_open_failure(
                base, rule, match, trace, exc, stage="open"
            )
        except RegistryParse.ParseException as exc:
            trace.add(
                "registry_open",
                path=rule.path,
                ok=False,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            return self._review(
                base,
                status=CheckStatus.UNREADABLE,
                reason=ReviewReason.NAVIGATION_PARSE_ERROR.value,
                trace=trace,
                error=exc,
            )
        except Exception as exc:  # noqa: BLE001 - batch entry must isolate items
            trace.add(
                "registry_open",
                path=rule.path,
                ok=False,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            return self._review(
                base,
                status=CheckStatus.UNREADABLE,
                reason=ReviewReason.NAVIGATION_PARSE_ERROR.value,
                trace=trace,
                error=exc,
            )

        resolved_path = self._safe_key_path(key)
        trace.add(
            "registry_open",
            path=rule.path,
            ok=True,
            resolved_path=resolved_path,
        )

        value_object = None
        try:
            value_object = key.value(rule.value)
        except RegistryValueNotFoundException as exc:
            trace.add(
                "value_lookup",
                name=rule.value,
                ok=False,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            return self._absent_value(base, rule, match, trace, resolved_path)
        except RegistryParse.RegistryStructureDoesNotExist as exc:
            trace.add(
                "value_lookup",
                name=rule.value,
                ok=False,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            return self._absent_value(base, rule, match, trace, resolved_path)
        except Exception as exc:  # noqa: BLE001 - isolate per item
            trace.add(
                "value_lookup",
                name=rule.value,
                ok=False,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            return self._review(
                base,
                status=CheckStatus.UNREADABLE,
                reason=ReviewReason.LOOKUP_ERROR.value,
                trace=trace,
                error=exc,
                key_path=resolved_path,
            )

        trace.add("value_lookup", name=rule.value, ok=True)
        value_type = self._safe_value_type_str(value_object)
        try:
            actual = value_object.value()
        except Exception as exc:  # noqa: BLE001 - the parser failure double lands here
            trace.add(
                "value_read",
                name=rule.value,
                value_type=value_type,
                ok=False,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            return self._review(
                base,
                status=CheckStatus.UNREADABLE,
                reason=ReviewReason.VALUE_PARSE_ERROR.value,
                trace=trace,
                error=exc,
                key_path=resolved_path,
                actual_type=value_type,
            )

        trace.add(
            "value_read",
            name=rule.value,
            value_type=value_type,
            ok=True,
            value=jsonable(actual),
        )
        return self._present_result(
            base, rule, trace, resolved_path, actual, value_type
        )

    # -- classification helpers ----------------------------------------

    @staticmethod
    def _source_parts(source: Any):
        if isinstance(source, RegistryHiveSource):
            return source.source_id, source.coverage, source
        if isinstance(source, tuple):
            if not source:
                raise ValueError("empty source entry")
            raw = source[0]
            source_id = source[1] if len(source) > 1 else None
            coverage = source[2] if len(source) > 2 else None
            return source_id, coverage, raw
        return getattr(source, "source_id", None), getattr(source, "coverage", None), source

    @staticmethod
    def _safe_key_path(key: Any) -> Optional[str]:
        try:
            path = key.path()
            return str(path) if path else None
        except Exception:
            return None

    @staticmethod
    def _safe_value_type_str(value_object: Any) -> Optional[str]:
        try:
            return str(value_object.value_type_str())
        except Exception:
            return None

    def _present_result(self, base, rule: BaselineRule, trace: _Trace,
                         key_path: Optional[str], actual: Any,
                         value_type: Optional[str]) -> CheckResult:
        compliance = None
        verdict = Verdict.OBSERVED.value
        if rule.expected is not None:
            try:
                compliance = bool(rule.compare(actual))
            except Exception:
                compliance = None
            verdict = (
                Verdict.COMPLIANT.value if compliance else Verdict.NON_COMPLIANT.value
            )
        return CheckResult(
            **base,
            status=CheckStatus.VALUE_PRESENT.value,
            disposition=Disposition.USE_READ_VALUE.value,
            needs_review=False,
            key_path=key_path,
            found=True,
            actual_value=actual,
            actual_type=value_type,
            effective_value=actual,
            compliance_match=compliance,
            verdict=verdict,
        )

    def _absent_value(self, base, rule: BaselineRule, match: CoverageMatch,
                      trace: _Trace, key_path: Optional[str]) -> CheckResult:
        # The key was opened and its values enumerated; the named value is
        # missing.  Coverage decides whether that absence is conclusive.
        if match.covered:
            return self._default_result(
                base, rule, trace, key_path=key_path,
                status=CheckStatus.CONFIRMED_ABSENT,
            )
        return self._review(
            base,
            status=CheckStatus.NOT_COVERED,
            reason=ReviewReason.COLLECTION_NOT_COVERED.value,
            trace=trace,
            key_path=key_path,
            review_message=(
                "value absent in a source whose declared scope does not cover "
                "this key path"
            ),
        )

    def _missing_after_open_failure(self, base, rule: BaselineRule,
                                    match: CoverageMatch, trace: _Trace,
                                    exc: Exception, stage: str) -> CheckResult:
        if match.covered:
            # The declared scope covers the path and the real traversal could
            # not resolve the key: within a completed collection this is the
            # configured-absent state.
            return self._default_result(
                base, rule, trace, key_path=None,
                status=CheckStatus.CONFIRMED_ABSENT,
            )
        return self._review(
            base,
            status=CheckStatus.NOT_COVERED,
            reason=ReviewReason.COLLECTION_NOT_COVERED.value,
            trace=trace,
            error=exc,
            review_message=(
                "path could not be resolved and is outside the source's "
                "declared collection scope"
            ),
        )

    def _default_result(self, base, rule: BaselineRule, trace: _Trace,
                        key_path: Optional[str], status: CheckStatus) -> CheckResult:
        compliance = None
        if rule.expected is not None:
            try:
                compliance = bool(rule.compare(rule.default))
            except Exception:
                compliance = None
        return CheckResult(
            **base,
            status=status.value,
            disposition=Disposition.APPLY_BASELINE_DEFAULT.value,
            needs_review=False,
            review_reason=None,
            key_path=key_path,
            found=False,
            actual_value=None,
            actual_type=None,
            effective_value=rule.default,
            compliance_match=compliance,
            verdict=Verdict.DEFAULT_APPLIED.value,
        )

    def _review(self, base, status: CheckStatus, reason: str, trace: _Trace,
                error: Optional[Exception] = None, key_path: Optional[str] = None,
                actual_type: Optional[str] = None,
                review_message: Optional[str] = None) -> CheckResult:
        error_dict = None
        if error is not None:
            error_dict = {"type": type(error).__name__, "message": str(error)}
        return CheckResult(
            **base,
            status=status.value,
            disposition=Disposition.MANUAL_REVIEW.value,
            needs_review=True,
            review_reason=reason,
            detail=review_message,
            key_path=key_path,
            found=False,
            actual_value=None,
            actual_type=actual_type,
            effective_value=None,
            compliance_match=None,
            verdict=Verdict.REVIEW_REQUIRED.value,
            error=error_dict,
        )


# ---------------------------------------------------------------------------
# Declarative batch jobs and command line entry
# ---------------------------------------------------------------------------

def load_job_spec(spec_path: str) -> Mapping[str, Any]:
    with open(spec_path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def build_report_from_spec(spec: Mapping[str, Any]) -> BaselineReport:
    """Build and run a batch report from a JSON job specification.

    Spec shape::

        {
          "rules": [{"id": ..., "path": ..., "value": ...,
                     "default": ..., "expected": ..., "operator": ...}],
          "sources": [{"id": ..., "hive": "<offline hive path>",
                       "coverage": ["SOFTWARE\\..."]}]
        }
    """
    rules = [BaselineRule.from_dict(item) for item in spec.get("rules", [])]
    sources = []
    for item in spec.get("sources", []):
        coverage = CoverageScope(
            prefixes=item.get("coverage", []),
            note=item.get("coverage_note", item.get("note", "")),
        )
        sources.append(
            RegistryHiveSource(
                path=item["hive"],
                source_id=item.get("id", item.get("source_id")),
                coverage=coverage,
                note=item.get("note", ""),
            )
        )
    return BaselineChecker(rules).check_batch(sources)


def run_batch(rules: Sequence, sources: Iterable[Any]) -> BaselineReport:
    """Convenience functional entry: evaluate rules against sources."""
    return BaselineChecker(rules).check_batch(sources)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m Registry.BaselineCheck",
        description="Batch offline Windows baseline check with three-state "
        "evidence classification (confirmed absent -> default; "
        "not covered / unreadable -> manual review).",
    )
    parser.add_argument("spec", help="path to a JSON job specification")
    parser.add_argument("--output", "-o", dest="output",
                        help="write the JSON report to this file instead of stdout")
    parser.add_argument("--fail-on-review", action="store_true",
                        help="exit with code 2 when any item needs manual review")
    args = parser.parse_args(argv)

    try:
        spec = load_job_spec(args.spec)
        report = build_report_from_spec(spec)
        rendered = report.to_json(indent=2)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(rendered + "\n")
        else:
            sys.stdout.write(rendered + "\n")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write("baseline check failed: %s\n" % exc)
        return 1

    if args.fail_on_review and report.summary()["needs_review"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
