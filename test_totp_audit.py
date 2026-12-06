"""
Regression tests for repeated-local-time TOTP audit records
(FB-20261207-WORK-58546).

The tests drive ``totp_audit_lab`` through the real ``pyotp.TOTP`` methods:

* Two aware datetimes show the same clock face (01:30) but carry different
  UTC offsets, so they are 3600 absolute seconds and 120 TOTP steps apart.
  Only the first one is inside the verifier's ±2 window.
* One ordinary UTC record is independent of the repeated clock face.
* One legacy record only contains the display text, so it must not be
  replayable and its window membership must stay unknown.

A test also demonstrates the wrong comparison an operator might make: grouping
only by rendered clock text. The recorded steps and absolute instants must stay
distinct, and tampering a recorded step must be caught by rechecking.
"""

from __future__ import annotations

import datetime
import time

import pytest

import pyotp
import totp_audit_lab as lab

requires_tzset = pytest.mark.skipif(not hasattr(time, "tzset"), reason="needs time.tzset()")


@requires_tzset
def test_two_offsets_on_one_clock_face_land_on_different_steps(monkeypatch: pytest.MonkeyPatch) -> None:
    # Install a POSIX-only zone so the test does not depend on tzdata.
    monkeypatch.setenv("TZ", "GMT0BST,M3.5.0/1,M10.5.0/2")
    time.tzset()
    try:
        totp = lab.TracingTOTP(lab.SECRET, interval=lab.INTERVAL)
        before = lab.record_authentication(
            lab.ClockInput(
                record_id="same-face-before-rollback",
                source="region A",
                display_text="2026-10-25 01:30",
                submitted=lab.BEFORE_ROLLBACK,
                kind="aware_datetime",
                declared_zone="BST +01:00",
            ),
            totp,
        )
        after = lab.record_authentication(
            lab.ClockInput(
                record_id="same-face-after-rollback",
                source="region B",
                display_text="2026-10-25 01:30",
                submitted=lab.AFTER_ROLLBACK,
                kind="aware_datetime",
                declared_zone="GMT +00:00",
            ),
            totp,
        )

        assert before.display_text == after.display_text == "2026-10-25 01:30"
        assert before.declared_offset == "+01:00"
        assert after.declared_offset == "+00:00"
        assert before.absolute_unix_timestamp == 1792888200
        assert after.absolute_unix_timestamp == 1792891800
        assert after.absolute_unix_timestamp - before.absolute_unix_timestamp == 3600
        assert before.derived_step == 59762940
        assert after.derived_step == 59763060
        assert after.derived_step - before.derived_step == 120
        assert before.submitted_step == before.returned_step == 59762940
        assert after.submitted_step == after.returned_step == 59763060
        assert before.verify_result is True
        assert after.verify_result is True
    finally:
        monkeypatch.undo()
        time.tzset()


@requires_tzset
def test_only_one_of_the_same_face_records_is_in_the_approval_window(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TZ", "GMT0BST,M3.5.0/1,M10.5.0/2")
    time.tzset()
    try:
        totp = lab.TracingTOTP(lab.SECRET, interval=lab.INTERVAL)
        records = {record.record_id: record for record in lab.build_review_records(totp)}
        current_step = totp.timecode(lab.VERIFIER_NOW)
        before = lab.window_check(records["same-face-before-rollback"], current_step, lab.VALID_WINDOW)
        after = lab.window_check(records["same-face-after-rollback"], current_step, lab.VALID_WINDOW)
        ordinary = lab.window_check(records["ordinary-utc"], current_step, lab.VALID_WINDOW)

        assert current_step == 59762942
        assert (before.lower_step, before.upper_step) == (59762940, 59762944)
        assert before.in_window is True and before.distance == -2
        assert after.in_window is False and after.distance == 118
        assert ordinary.in_window is False and ordinary.distance == 1378

        assert totp.verify(
            lab.code_at(totp, lab.BEFORE_ROLLBACK), for_time=lab.VERIFIER_NOW, valid_window=lab.VALID_WINDOW
        )
        assert not totp.verify(
            lab.code_at(totp, lab.AFTER_ROLLBACK), for_time=lab.VERIFIER_NOW, valid_window=lab.VALID_WINDOW
        )
    finally:
        monkeypatch.undo()
        time.tzset()


def test_ordinary_utc_record_matches_its_absolute_step() -> None:
    totp = lab.TracingTOTP(lab.SECRET, interval=lab.INTERVAL)
    clock = lab.ClockInput(
        record_id="ordinary-utc",
        source="unrelated ordinary request",
        display_text="2026-10-25 12:00",
        submitted=lab.ORDINARY_UTC,
        kind="aware_datetime",
        declared_zone="UTC",
    )
    record = lab.record_authentication(clock, totp)
    audit = lab.evaluate_record(record, totp)

    assert record.declared_offset == "+00:00"
    assert record.absolute_unix_timestamp == 1792929600
    assert record.derived_step == record.submitted_step == record.returned_step == 59764320
    assert record.returned_step is not None
    assert audit.can_recheck is True
    assert audit.problems == ()

    # The step is also reproducible from the plain Unix timestamp form.
    assert totp.timecode(1792929600) == 59764320
    assert len(totp.at(1792929600)) == 6


def test_legacy_display_only_record_cannot_be_replayed() -> None:
    totp = lab.TracingTOTP(lab.SECRET, interval=lab.INTERVAL)
    record = lab.record_authentication(
        lab.ClockInput(
            record_id="legacy-display-only",
            source="legacy access log",
            display_text="01:30",
            submitted=None,
            kind="display_only",
        ),
        totp,
    )
    audit = lab.evaluate_record(record, totp)
    check = lab.window_check(record, 59762942, lab.VALID_WINDOW)

    assert record.replayable is False
    assert record.absolute_unix_timestamp is None
    assert record.submitted_step is None and record.returned_step is None
    assert audit.can_recheck is False
    assert audit.recomputed_step is None
    assert "missing UTC offset or zone" in audit.problems
    assert check.in_window is None
    assert check.can_recheck is False
    assert check.reason == "missing submitted step; window membership cannot be decided"
    with pytest.raises(lab.UnreplayableRecordError):
        lab.replay_step(record, totp)


@requires_tzset
def test_naive_datetime_keeps_fold_as_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TZ", "GMT0BST,M3.5.0/1,M10.5.0/2")
    time.tzset()
    try:
        totp = lab.TracingTOTP(lab.SECRET, interval=lab.INTERVAL)
        first = datetime.datetime(2026, 10, 25, 1, 30, fold=0)
        second = datetime.datetime(2026, 10, 25, 1, 30, fold=1)
        record_first = lab.record_authentication(
            lab.ClockInput(
                record_id="naive-fold-0",
                source="naive local request",
                display_text="2026-10-25 01:30",
                submitted=first,
                kind="naive_datetime",
                interpretation_zone="Europe/London (BST/GMT rules)",
                fold=0,
            ),
            totp,
        )
        record_second = lab.record_authentication(
            lab.ClockInput(
                record_id="naive-fold-1",
                source="naive local request",
                display_text="2026-10-25 01:30",
                submitted=second,
                kind="naive_datetime",
                interpretation_zone="Europe/London (BST/GMT rules)",
                fold=1,
            ),
            totp,
        )

        assert record_first.absolute_unix_timestamp == 1792888200
        assert record_second.absolute_unix_timestamp == 1792891800
        assert record_first.derived_step == record_first.submitted_step == 59762940
        assert record_second.derived_step == record_second.submitted_step == 59763060
        assert record_first.fold == 0 and record_second.fold == 1
        assert record_first.replayable and record_second.replayable
    finally:
        monkeypatch.undo()
        time.tzset()


def test_display_text_only_comparison_would_be_wrong() -> None:
    totp = lab.TracingTOTP(lab.SECRET, interval=lab.INTERVAL)
    records = {record.record_id: record for record in lab.build_review_records(totp)}
    check = lab.window_check(records["same-face-after-rollback"], 59762942, lab.VALID_WINDOW)
    assert check.in_window is False

    # A naive reviewer that groups by display text would treat both same-face
    # rows as identical; the recorded steps prove they are not.
    same_face = [records["same-face-before-rollback"], records["same-face-after-rollback"]]
    assert {record.display_text for record in same_face} == {"2026-10-25 01:30"}
    assert {record.submitted_step for record in same_face} == {59762940, 59763060}
    assert {record.absolute_unix_timestamp for record in same_face} == {1792888200, 1792891800}

    # Tampering one recorded step is caught when the record is rechecked.
    tampered = lab.replace_step(records["same-face-after-rollback"], 59762940)
    audit = lab.evaluate_record(tampered, totp)
    assert audit.can_recheck is False
    assert any("submitted_step" in problem for problem in audit.problems)


def test_matching_step_may_sit_one_tick_from_submitted_step() -> None:
    totp = lab.TracingTOTP(lab.SECRET, interval=lab.INTERVAL)
    submitted = lab.VERIFIER_NOW - datetime.timedelta(seconds=15)
    code_from_previous_step = lab.code_at(totp, lab.VERIFIER_NOW - datetime.timedelta(seconds=45))
    record = lab.record_authentication(
        lab.ClockInput(
            record_id="submitted-and-matched-differ",
            source="request at the edge of a step",
            display_text="2026-10-25 00:30",
            submitted=submitted,
            kind="aware_datetime",
            declared_zone="UTC",
        ),
        totp,
        otp=code_from_previous_step,
        valid_window=lab.VALID_WINDOW,
    )
    audit = lab.evaluate_record(record, totp)
    check = lab.window_check(record, totp.timecode(lab.VERIFIER_NOW), lab.VALID_WINDOW)

    assert record.submitted_step == 59762941
    assert record.returned_step == 59762940
    assert record.submitted_step != record.returned_step
    assert record.verify_result is True and record.accepted is True
    assert audit.can_recheck is True and audit.problems == ()
    assert check.in_window is True and check.distance == -1


def test_recorded_failed_attempt_is_still_recheckable() -> None:
    totp = lab.TracingTOTP(lab.SECRET, interval=lab.INTERVAL)
    record = lab.record_authentication(
        lab.ClockInput(
            record_id="rejected-in-window",
            source="request using a code from the other rollback occurrence",
            display_text="2026-10-25 00:31",
            submitted=lab.VERIFIER_NOW,
            kind="aware_datetime",
            declared_zone="UTC",
        ),
        totp,
        otp=lab.code_at(totp, lab.AFTER_ROLLBACK),
        valid_window=lab.VALID_WINDOW,
    )
    audit = lab.evaluate_record(record, totp)

    assert record.absolute_unix_timestamp == 1792888260
    assert record.submitted_step == 59762942
    assert record.returned_step is None
    assert record.verify_result is False
    assert record.accepted is False
    assert record.replayable is True
    assert audit.can_recheck is True
    assert audit.problems == ()
    assert audit.recomputed_step == 59762942
    with pytest.raises(pyotp.OTPVerificationError):
        totp.verify_and_get_timecode(
            lab.code_at(totp, lab.AFTER_ROLLBACK), for_time=lab.VERIFIER_NOW, valid_window=lab.VALID_WINDOW
        )


def test_rendered_table_separates_the_three_evidence_classes() -> None:
    totp = lab.TracingTOTP(lab.SECRET, interval=lab.INTERVAL)
    records = lab.build_review_records(totp)
    checks = [lab.window_check(record, 59762942, lab.VALID_WINDOW) for record in records]
    markdown = lab.render_markdown(records, checks)

    assert "| same-face-before-rollback |" in markdown
    assert "| same-face-after-rollback |" in markdown
    assert "| ordinary-utc |" in markdown
    assert "| legacy-display-only |" in markdown
    assert "unknown" in markdown.split("| legacy-display-only |")[1]
    assert "in (-2)" in markdown
    assert "out (+118)" in markdown
