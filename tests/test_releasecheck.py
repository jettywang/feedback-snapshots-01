"""Tests for offline release-condition review in ``packaging.releasecheck``."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from packaging.metadata import Metadata, parse_email
from packaging.pylock import Pylock
from packaging.releasecheck import (
    FieldCategory,
    ReleaseCheckReport,
    TraceStatus,
    check_release,
    check_release_files,
    load_lock,
    load_metadata,
    read_lock,
    read_metadata,
)
from packaging.utils import canonicalize_name

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

FIXTURES = Path(__file__).parent / "releasecheck"
BASELINE = FIXTURES / "auditdemo-1.0.0.metadata"
DESCRIPTION_ONLY = FIXTURES / "auditdemo-1.1.0-description.metadata"
COMPATIBILITY = FIXTURES / "auditdemo-2.0.0-compatibility.metadata"
BAD_FIELD = FIXTURES / "auditdemo-bad-field.metadata"
LOCK = FIXTURES / "auditdemo.pylock.toml"

APPROVAL = "APR-2026-0001"


def _report(
    reviewed: Path, candidate: Path, *, lock: Path | None = None
) -> ReleaseCheckReport:
    return check_release_files(
        reviewed,
        candidate,
        prior_approval=APPROVAL,
        lock_path=lock,
    )


def _by_field(report: ReleaseCheckReport) -> dict[str, object]:
    return {change.field: change for change in report.changed_fields}


def test_readers_use_standard_parsers_and_work_offline() -> None:
    metadata = read_metadata(BASELINE)
    assert metadata.name == "auditdemo"
    assert str(metadata.requires_python) == ">=3.10"

    from_text = load_metadata(BASELINE.read_text())
    assert from_text.version == metadata.version

    lock = read_lock(LOCK)
    assert lock.created_by == "internal-offline-review"
    assert load_lock(LOCK.read_bytes()).lock_version == lock.lock_version


def test_description_change_keeps_prior_approval() -> None:
    report = _report(BASELINE, DESCRIPTION_ONLY, lock=LOCK)

    assert report.package == canonicalize_name("auditdemo")
    assert report.prior_approval == APPROVAL
    assert report.requires_rereview is False
    assert report.rereview_fields == ()
    assert report.affected_targets == ()

    changed = _by_field(report)
    # Only descriptive fields and the version identifier changed; blocking
    # compatibility fields are absent because their values did not change.
    assert set(changed) == {"summary", "keywords", "description", "version"}
    descriptive = {
        change.field
        for change in report.changed_fields
        if change.category is FieldCategory.DESCRIPTIVE
    }
    assert descriptive == {"summary", "keywords", "description"}
    # A version bump identifies the release but cannot on its own invalidate
    # the approval; the blocking conditions (requires-python/dist) are intact.
    assert changed["version"].category is FieldCategory.RELEASE_CONDITION
    assert changed["version"].requires_rereview is False


def test_compatibility_change_flags_rereview_and_targets() -> None:
    report = _report(BASELINE, COMPATIBILITY, lock=LOCK)

    assert report.requires_rereview is True
    assert set(report.rereview_fields) == {
        "requires_python",
        "requires_dist",
    }

    changed = _by_field(report)
    assert changed["requires_python"].category is FieldCategory.RELEASE_CONDITION
    assert changed["requires_python"].old_value == ">=3.10"
    assert changed["requires_python"].new_value == ">=3.12"
    # The descriptive change accompanying the release stays non-blocking.
    assert changed["summary"].requires_rereview is False

    markers = {target.marker for target in report.affected_targets}
    assert markers == {
        'sys_platform == "linux"',
        'sys_platform == "win32"',
    }
    assert {
        target.package for target in report.affected_targets
    } == {"auditdemo"}
    for target in report.affected_targets:
        assert target.environments == (
            'sys_platform == "linux"',
            'sys_platform == "win32"',
        )
        assert target.trace is None
    # The unrelated lock entry never appears as an affected target.
    assert all(
        target.package != "click" for target in report.affected_targets
    )


def test_no_lock_means_no_targets_but_still_flags_rereview() -> None:
    report = _report(BASELINE, COMPATIBILITY)

    assert report.requires_rereview is True
    assert report.affected_targets == ()


def test_unchanged_fields_are_not_reported() -> None:
    report = _report(BASELINE, DESCRIPTION_ONLY)
    assert "license_expression" not in _by_field(report)
    assert "requires_python" not in _by_field(report)


def test_missing_field_is_traced_and_review_is_preserved() -> None:
    raw, _ = parse_email(BASELINE.read_bytes())
    candidate_raw = dict(raw)
    candidate_raw["version"] = "1.0.1"
    del candidate_raw["requires_python"]
    candidate = Metadata.from_raw(candidate_raw, validate=False)
    reviewed = Metadata.from_raw(raw, validate=False)

    report = check_release(
        reviewed,
        candidate,
        prior_approval=APPROVAL,
        lock=read_lock(LOCK),
    )

    changed = _by_field(report)
    missing = changed["requires_python"]
    assert missing.trace is TraceStatus.MISSING_FIELD
    # A missing release condition is not silently approved or denied: it is
    # traced for manual handling while the prior verdict stays in force.
    assert missing.requires_rereview is False
    assert report.prior_approval == APPROVAL
    assert any(
        item.trace is TraceStatus.MISSING_FIELD
        for item in report.trace_items
    )


def test_uninterpretable_value_is_traced_instead_of_guessed() -> None:
    report = _report(BASELINE, BAD_FIELD)

    changed = _by_field(report)
    broken = changed["requires_dist"]
    assert broken.trace is TraceStatus.UNINTERPRETABLE_VALUE
    assert broken.requires_rereview is False
    assert broken.category is FieldCategory.RELEASE_CONDITION
    # The interpretable change in the same candidate is still actionable.
    assert changed["requires_python"].requires_rereview is True
    assert report.prior_approval == APPROVAL


def test_unknown_header_is_uninterpretable_trace() -> None:
    header_only = (
        b"Metadata-Version: 2.4\n"
        b"Name: auditdemo\n"
        b"Version: 1.0.0\n"
        b"X-Internal-Token: abc123\n"
    )
    raw, unparsed = parse_email(header_only)
    assert unparsed  # sanity check: the custom header is not core metadata
    reviewed = Metadata.from_raw(raw, validate=False)
    candidate = Metadata.from_raw(dict(raw), validate=False)

    report = check_release(
        reviewed,
        candidate,
        prior_approval=APPROVAL,
        extra_fields=unparsed,
    )

    token = _by_field(report)["x-internal-token"]
    assert token.category is FieldCategory.UNINTERPRETABLE
    assert token.trace is TraceStatus.UNKNOWN_FIELD
    assert token.requires_rereview is False


def test_broken_lock_is_reported_as_trace_without_losing_report() -> None:
    report = _report(BASELINE, COMPATIBILITY, lock=BASELINE)  # not a TOML lock

    assert report.requires_rereview is True
    assert TraceStatus.UNREADABLE_LOCK in report.lock_trace
    assert report.affected_targets == ()
    assert report.prior_approval == APPROVAL


def test_uninterpretable_target_marker_is_traced() -> None:
    lock_dict = tomllib.loads(LOCK.read_text())
    lock_dict["packages"][0]["marker"] = (
        'python_version < "3.11" or sys_platform == "linux"'
    )
    lock = Pylock.from_dict(lock_dict)

    full = check_release(
        read_metadata(BASELINE),
        read_metadata(COMPATIBILITY),
        prior_approval=APPROVAL,
        lock=lock,
    )

    traced = [
        target
        for target in full.affected_targets
        if target.marker
        == 'python_version < "3.11" or sys_platform == "linux"'
    ]
    assert len(traced) == 1
    assert traced[0].trace is TraceStatus.UNINTERPRETABLE_TARGET
    assert TraceStatus.UNINTERPRETABLE_TARGET in full.lock_trace


def test_equivalent_specifier_spelling_is_not_a_change() -> None:
    raw, _ = parse_email(BASELINE.read_bytes())
    candidate_raw = dict(raw)
    candidate_raw["requires_python"] = (
        ">= 3.10"  # same SpecifierSet, different text
    )
    reviewed = Metadata.from_raw(raw, validate=False)
    candidate = Metadata.from_raw(candidate_raw, validate=False)

    report = check_release(reviewed, candidate, prior_approval=APPROVAL)

    assert "requires_python" not in _by_field(report)
    assert report.requires_rereview is False


@pytest.mark.parametrize(
    ("candidate", "expected"),
    [
        (DESCRIPTION_ONLY, False),
        (COMPATIBILITY, True),
    ],
)
def test_two_candidate_kinds(candidate: Path, expected: bool) -> None:
    assert _report(BASELINE, candidate, lock=LOCK).requires_rereview is expected
