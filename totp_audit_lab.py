"""
Audit harness for repeated local TOTP times (FB-20261207-WORK-58546).

The harness keeps the three values that PyOTP actually uses apart:

1. ``submitted_repr`` -- the object handed to ``verify`` /
   ``verify_and_get_timecode`` as ``for_time``.
2. ``submitted_step`` -- the counter returned by ``TOTP.timecode`` during that
   verification call. With ``valid_window`` this is the centre of the window,
   not necessarily the accepted step.
3. ``returned_step`` -- the integer returned by ``verify_and_get_timecode``.
   It is the step that matched, and may differ from ``submitted_step``.

A fourth value, ``derived_step``, is recomputed from the recorded absolute
Unix timestamp independently of the verification call. It lets an reviewer
check that the submitted instant and the submitted step agree.

``display_text`` is never used to derive an instant. A legacy record that
only contains a clock face therefore keeps all time fields unknown and is
marked as not replayable.
"""

from __future__ import annotations

import calendar
import datetime
import os
import sys
from dataclasses import dataclass, replace
from typing import Any, Literal

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

import pyotp  # noqa: E402

SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
INTERVAL = 30
VALID_WINDOW = 2

UTC = datetime.timezone.utc
PLUS_ONE = datetime.timezone(datetime.timedelta(hours=1))

BEFORE_ROLLBACK = datetime.datetime(2026, 10, 25, 1, 30, tzinfo=PLUS_ONE)
AFTER_ROLLBACK = datetime.datetime(2026, 10, 25, 1, 30, tzinfo=UTC)
ORDINARY_UTC = datetime.datetime(2026, 10, 25, 12, 0, tzinfo=UTC)
VERIFIER_NOW = datetime.datetime(2026, 10, 25, 0, 31, tzinfo=UTC)

InputKind = Literal["aware_datetime", "naive_datetime", "unix_timestamp", "display_only"]


class UnreplayableRecordError(ValueError):
    """Raised when a record lacks the evidence needed to recompute its step."""


def offset_seconds(for_time: datetime.datetime) -> int | None:
    offset = for_time.utcoffset()
    return None if offset is None else int(offset.total_seconds())


def format_offset(for_time: datetime.datetime) -> str | None:
    seconds = offset_seconds(for_time)
    if seconds is None:
        return None
    sign = "+" if seconds >= 0 else "-"
    hours, remainder = divmod(abs(seconds), 3600)
    minutes = remainder // 60
    return f"{sign}{hours:02d}:{minutes:02d}"


def describe_input(for_time: int | float | datetime.datetime) -> str:
    if isinstance(for_time, datetime.datetime):
        return for_time.isoformat()
    return repr(for_time)


def absolute_unix_timestamp(for_time: int | float | datetime.datetime) -> int:
    """
    Return the instant PyOTP consumes.

    Aware datetimes are converted through UTC; naive datetimes use the
    process-local interpretation and ``fold``. The caller must retain the
    interpretation zone and fold as separate evidence for naive inputs.
    """
    if isinstance(for_time, datetime.datetime):
        if for_time.tzinfo is not None:
            return calendar.timegm(for_time.utctimetuple())
        return int(for_time.replace(microsecond=0).timestamp())
    return int(for_time)


@dataclass(frozen=True)
class ClockInput:
    record_id: str
    source: str
    display_text: str
    submitted: int | float | datetime.datetime | None
    kind: InputKind
    declared_zone: str | None = None
    interpretation_zone: str | None = None
    fold: int | None = None


@dataclass(frozen=True)
class VerificationTrace:
    submitted_repr: str
    submitted_step: int
    returned_step: int | None
    verify_result: bool
    accepted: bool


@dataclass(frozen=True)
class AuditRecord:
    record_id: str
    source: str
    display_text: str
    kind: InputKind
    submitted_repr: str | None
    declared_zone: str | None
    declared_offset: str | None
    declared_offset_seconds: int | None
    interpretation_zone: str | None
    fold: int | None
    absolute_unix_timestamp: int | None
    derived_step: int | None
    submitted_step: int | None
    returned_step: int | None
    verify_result: bool | None
    accepted: bool | None
    valid_window: int
    evidence_sources: tuple[str, ...]
    replayable: bool
    unresolved: tuple[str, ...]


@dataclass(frozen=True)
class RecordAudit:
    record_id: str
    can_recheck: bool
    recomputed_absolute_unix: int | None
    recomputed_step: int | None
    problems: tuple[str, ...]


@dataclass(frozen=True)
class WindowCheck:
    record_id: str
    current_step: int
    valid_window: int
    lower_step: int
    upper_step: int
    record_step: int | None
    distance: int | None
    in_window: bool | None
    can_recheck: bool
    reason: str


class TracingTOTP(pyotp.TOTP):
    """TOTP that records every ``timecode`` call made by the real methods."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.timecode_calls: list[tuple[int | float | datetime.datetime, int]] = []

    def timecode(self, for_time: int | float | datetime.datetime) -> int:
        step: int = super().timecode(for_time)
        self.timecode_calls.append((for_time, step))
        return step


def run_verification(
    totp: TracingTOTP,
    otp: str,
    for_time: int | float | datetime.datetime,
    *,
    valid_window: int = 0,
) -> VerificationTrace:
    """Submit one code and keep the actual normalisation and return values."""
    totp.timecode_calls.clear()
    try:
        returned_step = totp.verify_and_get_timecode(otp, for_time=for_time, valid_window=valid_window)
    except pyotp.OTPVerificationError:
        returned_step = None
    calls = list(totp.timecode_calls)
    if len(calls) != 1:
        raise AssertionError(f"expected one timecode call during verification, saw {len(calls)}")
    submitted_step = calls[0][1]
    verify_result = totp.verify(otp, for_time=for_time, valid_window=valid_window)
    accepted = returned_step is not None
    if verify_result != accepted:
        raise AssertionError("verify() and verify_and_get_timecode() disagree")
    return VerificationTrace(
        submitted_repr=describe_input(for_time),
        submitted_step=submitted_step,
        returned_step=returned_step,
        verify_result=verify_result,
        accepted=accepted,
    )


def _evidence_sources(clock: ClockInput) -> tuple[str, ...]:
    if clock.kind == "aware_datetime":
        return (
            "submitted aware datetime",
            "declared UTC offset",
            "pyotp timecode trace",
            "verify_and_get_timecode return",
            "verify boolean",
        )
    if clock.kind == "unix_timestamp":
        return (
            "submitted Unix timestamp",
            "pyotp timecode trace",
            "verify_and_get_timecode return",
            "verify boolean",
        )
    if clock.kind == "naive_datetime":
        return (
            "submitted naive datetime",
            "recorded local interpretation zone",
            "recorded fold",
            "pyotp timecode trace",
            "verify_and_get_timecode return",
            "verify boolean",
        )
    return ("legacy log display text",)


def record_authentication(
    clock: ClockInput,
    totp: TracingTOTP,
    *,
    otp: str | None = None,
    valid_window: int = 0,
) -> AuditRecord:
    """Build an audit record from a real PyOTP verification."""
    if clock.kind == "display_only":
        return AuditRecord(
            record_id=clock.record_id,
            source=clock.source,
            display_text=clock.display_text,
            kind=clock.kind,
            submitted_repr=None,
            declared_zone=None,
            declared_offset=None,
            declared_offset_seconds=None,
            interpretation_zone=None,
            fold=None,
            absolute_unix_timestamp=None,
            derived_step=None,
            submitted_step=None,
            returned_step=None,
            verify_result=None,
            accepted=None,
            valid_window=valid_window,
            evidence_sources=_evidence_sources(clock),
            replayable=False,
            unresolved=(
                "missing UTC offset or zone",
                "missing absolute Unix timestamp",
                "missing submitted TOTP step",
            ),
        )

    if clock.submitted is None:
        raise ValueError("non-display records require a submitted time")

    absolute = absolute_unix_timestamp(clock.submitted)
    derived_step = totp.timecode(absolute)
    if otp is None:
        otp = totp.at(clock.submitted)
    trace = run_verification(totp, otp, clock.submitted, valid_window=valid_window)

    # A failed verification is still recheckable: the absolute instant and
    # submitted step recorded here let a reviewer reproduce the rejection.
    replayable = True
    unresolved: tuple[str, ...] = ()
    if clock.kind == "naive_datetime" and clock.interpretation_zone is None:
        replayable = False
        unresolved = ("missing process-local interpretation zone for naive datetime",)

    declared_offset = format_offset(clock.submitted) if isinstance(clock.submitted, datetime.datetime) else None
    declared_offset_seconds = (
        offset_seconds(clock.submitted) if isinstance(clock.submitted, datetime.datetime) else None
    )
    accepted = trace.accepted

    return AuditRecord(
        record_id=clock.record_id,
        source=clock.source,
        display_text=clock.display_text,
        kind=clock.kind,
        submitted_repr=trace.submitted_repr,
        declared_zone=clock.declared_zone,
        declared_offset=declared_offset,
        declared_offset_seconds=declared_offset_seconds,
        interpretation_zone=clock.interpretation_zone,
        fold=clock.fold,
        absolute_unix_timestamp=absolute,
        derived_step=derived_step,
        submitted_step=trace.submitted_step,
        returned_step=trace.returned_step,
        verify_result=trace.verify_result,
        accepted=accepted,
        valid_window=valid_window,
        evidence_sources=_evidence_sources(clock),
        replayable=replayable,
        unresolved=unresolved,
    )


def build_review_records(totp: TracingTOTP) -> list[AuditRecord]:
    """The four records required by the review: two offsets, UTC, display only."""
    clocks = (
        ClockInput(
            record_id="same-face-before-rollback",
            source="authentication request in region A (BST before fall-back)",
            display_text="2026-10-25 01:30",
            submitted=BEFORE_ROLLBACK,
            kind="aware_datetime",
            declared_zone="BST +01:00",
        ),
        ClockInput(
            record_id="same-face-after-rollback",
            source="authentication request in region B (GMT after fall-back)",
            display_text="2026-10-25 01:30",
            submitted=AFTER_ROLLBACK,
            kind="aware_datetime",
            declared_zone="GMT +00:00",
        ),
        ClockInput(
            record_id="ordinary-utc",
            source="unrelated ordinary request",
            display_text="2026-10-25 12:00",
            submitted=ORDINARY_UTC,
            kind="aware_datetime",
            declared_zone="UTC",
        ),
        ClockInput(
            record_id="legacy-display-only",
            source="legacy access log with no offset or zone",
            display_text="01:30",
            submitted=None,
            kind="display_only",
        ),
    )
    return [record_authentication(clock, totp) for clock in clocks]


def code_at(totp: TracingTOTP, for_time: int | float | datetime.datetime) -> str:
    """Generate the test code for a given instant; never persist it in records."""
    return totp.at(for_time)


def replace_step(record: AuditRecord, submitted_step: int) -> AuditRecord:
    """Test helper: return a copy with a tampered submitted step."""
    return replace(record, submitted_step=submitted_step)


def evaluate_record(record: AuditRecord, totp: TracingTOTP) -> RecordAudit:
    """Recompute the step and recheck the recorded verification decision."""
    if not record.replayable or record.absolute_unix_timestamp is None:
        reason = "record lacks an absolute instant and submitted step; the decision cannot be rechecked"
        return RecordAudit(
            record_id=record.record_id,
            can_recheck=False,
            recomputed_absolute_unix=None,
            recomputed_step=None,
            problems=(reason,) + record.unresolved,
        )

    problems: list[str] = []
    absolute = record.absolute_unix_timestamp
    recomputed_absolute = absolute
    recomputed_step = totp.timecode(absolute)

    if record.derived_step != recomputed_step:
        problems.append(f"derived_step {record.derived_step} != recomputed step {recomputed_step}")
    if record.submitted_step != recomputed_step:
        problems.append(f"submitted_step {record.submitted_step} != recomputed step {recomputed_step}")
    if not record.submitted_repr:
        problems.append("submitted input representation is missing")

    if record.declared_offset_seconds is not None:
        local = datetime.datetime.fromtimestamp(
            absolute, datetime.timezone(datetime.timedelta(seconds=record.declared_offset_seconds))
        )
        if local.strftime("%Y-%m-%d %H:%M") != record.display_text:
            problems.append(f"offset {record.declared_offset} does not reproduce display text {record.display_text!r}")

    if record.returned_step is None:
        if record.verify_result or record.accepted:
            problems.append("verification reported success without a returned step")
    elif record.submitted_step is None:
        problems.append("returned step present but submitted step is missing")
    else:
        lower = min(record.submitted_step, record.returned_step) - record.valid_window
        upper = max(record.submitted_step, record.returned_step) + record.valid_window
        if not lower <= record.returned_step <= upper:
            problems.append(f"returned_step {record.returned_step} outside window [{lower}, {upper}]")
        if not record.verify_result or not record.accepted:
            problems.append("returned step present but verification is not marked accepted")

    return RecordAudit(
        record_id=record.record_id,
        can_recheck=not problems,
        recomputed_absolute_unix=recomputed_absolute,
        recomputed_step=recomputed_step,
        problems=tuple(problems),
    )


def replay_step(record: AuditRecord, totp: TracingTOTP) -> int:
    """Recompute a record's submitted step from its recorded absolute instant."""
    if not record.replayable or record.absolute_unix_timestamp is None:
        raise UnreplayableRecordError(f"{record.record_id}: {', '.join(record.unresolved)}")
    return totp.timecode(record.absolute_unix_timestamp)


def window_check(record: AuditRecord, current_step: int, valid_window: int) -> WindowCheck:
    lower = current_step - valid_window
    upper = current_step + valid_window
    # Compare against the step submitted to the verifier, not the step that
    # matched: with valid_window the two can differ by up to valid_window.
    if record.submitted_step is None:
        return WindowCheck(
            record_id=record.record_id,
            current_step=current_step,
            valid_window=valid_window,
            lower_step=lower,
            upper_step=upper,
            record_step=None,
            distance=None,
            in_window=None,
            can_recheck=False,
            reason="missing submitted step; window membership cannot be decided",
        )
    distance = record.submitted_step - current_step
    in_window = lower <= record.submitted_step <= upper
    reason = "inside current approval window" if in_window else "outside current approval window"
    return WindowCheck(
        record_id=record.record_id,
        current_step=current_step,
        valid_window=valid_window,
        lower_step=lower,
        upper_step=upper,
        record_step=record.submitted_step,
        distance=distance,
        in_window=in_window,
        can_recheck=True,
        reason=reason,
    )


def _cell(value: object) -> str:
    return "—" if value is None else str(value)


def render_markdown(records: list[AuditRecord], checks: list[WindowCheck]) -> str:
    checks_by_id = {check.record_id: check for check in checks}
    lines = [
        "| record | display | submitted input | offset/zone | absolute Unix | derived step | submitted step | returned step | verify | accepted | recheckable | window result |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for record in records:
        check = checks_by_id[record.record_id]
        offset = record.declared_offset or record.declared_zone
        if check.in_window is None:
            window = "unknown"
        else:
            window = f"{'in' if check.in_window else 'out'} ({check.distance:+d})"
        lines.append(
            "| {record_id} | {display} | {submitted} | {offset} | {absolute} | {derived} | {submitted_step} | "
            "{returned} | {verify} | {accepted} | {recheck} | {window} |".format(
                record_id=record.record_id,
                display=record.display_text,
                submitted=_cell(record.submitted_repr),
                offset=_cell(offset),
                absolute=_cell(record.absolute_unix_timestamp),
                derived=_cell(record.derived_step),
                submitted_step=_cell(record.submitted_step),
                returned=_cell(record.returned_step),
                verify=_cell(record.verify_result),
                accepted=_cell(record.accepted),
                recheck="yes" if record.replayable else "no",
                window=window,
            )
        )
    return "\n".join(lines)


def main() -> None:
    totp = TracingTOTP(SECRET, interval=INTERVAL)
    records = build_review_records(totp)
    current_step = totp.timecode(VERIFIER_NOW)
    checks = [window_check(record, current_step, VALID_WINDOW) for record in records]
    print("TOTP audit review")
    print(f"verifier now: {VERIFIER_NOW.isoformat()} (step {current_step}, window ±{VALID_WINDOW})")
    print()
    print(render_markdown(records, checks))
    print()
    for record in records:
        audit = evaluate_record(record, totp)
        verdict = "recheckable" if audit.can_recheck else "cannot recheck"
        print(f"{record.record_id}: {verdict}")
        for problem in audit.problems:
            print(f"  - {problem}")


if __name__ == "__main__":
    main()
