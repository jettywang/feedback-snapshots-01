"""Compare ingested index records against the source-model oracle."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from .model import IndexRecord

MISSING_RECORD = "missing_record"
UNEXPECTED_RECORD = "unexpected_record"
MISSING_FIELD = "missing_field"
VALUE_MISMATCH = "value_mismatch"
MISATTRIBUTION = "misattribution"


@dataclass(frozen=True)
class Mismatch:
    kind: str
    record_id: str
    field: Optional[str]
    expected: Optional[str]
    actual: Optional[str]
    detail: str


def compare_index(
    expected: Sequence[IndexRecord], actual: Sequence[IndexRecord]
) -> List[Mismatch]:
    expected_by_id = {record.record_id: record for record in expected}
    actual_by_id: Dict[str, IndexRecord] = {}
    for record in actual:
        actual_by_id.setdefault(record.record_id, record)
    mismatches: List[Mismatch] = []

    for record in expected:
        if record.record_id not in actual_by_id:
            mismatches.append(
                Mismatch(
                    MISSING_RECORD,
                    record.record_id,
                    None,
                    None,
                    None,
                    "record never emitted",
                )
            )
            continue
        mismatches.extend(
            _compare_fields(record, actual_by_id[record.record_id], actual_by_id)
        )

    for record in actual:
        if record.record_id not in expected_by_id:
            mismatches.append(
                Mismatch(
                    UNEXPECTED_RECORD,
                    record.record_id,
                    None,
                    None,
                    None,
                    "emitted record has no source model counterpart",
                )
            )
    return mismatches


def _compare_fields(
    expected: IndexRecord,
    actual: IndexRecord,
    actual_by_id: Dict[str, IndexRecord],
) -> List[Mismatch]:
    mismatches: List[Mismatch] = []
    for field_tag, expected_value in expected.fields.items():
        actual_value = actual.fields.get(field_tag)
        if actual_value is None:
            mismatches.append(
                Mismatch(
                    MISSING_FIELD,
                    expected.record_id,
                    field_tag,
                    expected_value,
                    None,
                    "field absent from index",
                )
            )
        elif actual_value != expected_value:
            kind, detail = _classify_value(
                expected.record_id,
                field_tag,
                expected_value,
                actual_value,
                actual_by_id,
            )
            mismatches.append(
                Mismatch(
                    kind,
                    expected.record_id,
                    field_tag,
                    expected_value,
                    actual_value,
                    detail,
                )
            )
    return mismatches


def _classify_value(
    record_id: str,
    field_tag: str,
    expected: str,
    actual: str,
    actual_by_id: Dict[str, IndexRecord],
) -> Tuple[str, str]:
    if expected.startswith(actual):
        missing = expected[len(actual):]
        return _report_loss(record_id, field_tag, missing, actual_by_id)
    if actual.startswith(expected):
        extra = actual[len(expected):]
        return (
            VALUE_MISMATCH,
            "gained %d unexpected character(s): %r" % (len(extra), extra),
        )

    common = _common_prefix_length(expected, actual)
    missing = expected[common:]
    foreign = actual[common:]
    host = _find_text_host(record_id, field_tag, foreign, actual_by_id)
    if host is not None:
        host_id, host_field, host_value = host
        return (
            MISATTRIBUTION,
            "lost %d character(s) %r after common prefix; foreign text %r was "
            "assigned to record %s field %s (value %r)"
            % (len(missing), missing, foreign, host_id, host_field, host_value),
        )
    return VALUE_MISMATCH, "full value divergence at offset %d" % common


def _report_loss(
    record_id: str,
    field_tag: str,
    missing: str,
    actual_by_id: Dict[str, IndexRecord],
) -> Tuple[str, str]:
    detail = "lost %d character(s): %r" % (len(missing), missing)
    host = _find_text_host(record_id, field_tag, missing, actual_by_id)
    if host is not None:
        host_id, host_field, host_value = host
        return (
            MISATTRIBUTION,
            "%s; text %r was assigned to record %s field %s (value %r)"
            % (detail, missing, host_id, host_field, host_value),
        )
    return VALUE_MISMATCH, detail


def _common_prefix_length(left: str, right: str) -> int:
    position = 0
    for position, (left_char, right_char) in enumerate(zip(left, right)):
        if left_char != right_char:
            return position
    return min(len(left), len(right))


def _find_text_host(
    missing_record_id: str,
    field_tag: str,
    missing_text: str,
    actual_by_id: Dict[str, IndexRecord],
) -> Optional[Tuple[str, str, str]]:
    """Locate the sibling record/field that received the missing text."""
    needle = missing_text.strip()
    if not needle:
        return None
    for record in actual_by_id.values():
        if record.record_id == missing_record_id:
            continue
        value = record.fields.get(field_tag)
        if value and needle in value:
            return record.record_id, field_tag, value
    return None


def format_mismatches(mismatches: Sequence[Mismatch]) -> str:
    lines: List[str] = []
    for mismatch in mismatches:
        lines.append(
            "[%s] record=%s field=%s: %s"
            % (mismatch.kind, mismatch.record_id, mismatch.field, mismatch.detail)
        )
        lines.append("  expected: %r" % (mismatch.expected,))
        lines.append("  actual:   %r" % (mismatch.actual,))
    return "\n".join(lines)
