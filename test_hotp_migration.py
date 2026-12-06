"""
Regression tests for the HOTP registration migration (FB-20261207-WORK-58544).

The two old device records are driven through the real ``pyotp.HOTP`` /
``pyotp.parse_uri`` path by ``hotp_migration_lab``:

* ``hardware-token-a`` has an explicit registration counter (100) and five
  steps of business progress (next cursor 5). Its successful verification
  commit is paused; its historical registration is re-imported while the write
  is delayed; the commit then flushes.
* ``hardware-token-b`` was never verified and its registration material has no
  explicit counter, so PyOTP derives the default initial count 0.

The tests inspect the actual ``counter=`` argument handed to ``HOTP.verify``
and the absolute counter fed to ``generate_otp``, the persisted checkpoints,
and the following verification. A deliberately wrong rollback importer is run
through the same scenarios as a control: the behavioral assertions must fail
on it, while a test that only compares the imported object's initial value
would still pass.
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlparse

import pyotp
import pytest

import hotp_migration_lab as lab


def test_registration_material_supplies_initial_count_and_defaults_when_absent() -> None:
    uri_a = lab.registration_uri_a()
    parsed_a = pyotp.parse_uri(uri_a)
    assert isinstance(parsed_a, pyotp.HOTP)
    assert parsed_a.initial_count == lab.REGISTRATION_INITIAL_A
    assert dict(parse_qsl(urlparse(uri_a).query))["counter"] == "100"

    uri_b = lab.registration_uri_b()
    query_b = dict(parse_qsl(urlparse(uri_b).query))
    assert "counter" not in query_b
    parsed_b = pyotp.parse_uri(uri_b)
    assert isinstance(parsed_b, pyotp.HOTP)
    assert parsed_b.initial_count == 0

    # Independent anchors: the unshifted RFC 4226 vector and A's shifted start.
    assert pyotp.HOTP(lab.SECRET_A).at(0) == "755224"
    assert parsed_a.at(0) == "295165"  # generate_otp(100), the URI initial position
    assert lab.code_for(uri_a, lab.BUSINESS_CURSOR_A) == "804168"  # HMAC counter 105
    assert lab.code_for(uri_b, 0) == "702218"  # HMAC counter 0


def test_interleaved_import_preserves_delayed_verified_progress() -> None:
    report = lab.run_interleaved_acceptance(lab.MigrationImporter)
    failures = lab.evaluate_interleaved(report)
    assert failures == [], "acceptance invariants failed:\n" + "\n".join(failures)

    a_observations = [obs for obs in report.observations if obs.device_id == lab.DEVICE_A]
    assert [(obs.passed_counter, obs.hmac_inputs, obs.matched) for obs in a_observations] == [
        (lab.BUSINESS_CURSOR_A, [lab.REGISTRATION_INITIAL_A + lab.BUSINESS_CURSOR_A], True),
        (lab.BUSINESS_CURSOR_A + 1, [lab.REGISTRATION_INITIAL_A + lab.BUSINESS_CURSOR_A + 1], True),
        (lab.BUSINESS_CURSOR_A + 2, [lab.REGISTRATION_INITIAL_A + lab.BUSINESS_CURSOR_A + 2], False),
    ]

    # The import during the paused write preserved the business cursor, and
    # the delayed commit then advanced it exactly once.
    snaps = report.snapshots
    assert snaps["reimport-while-write-paused"][lab.DEVICE_A] == lab.BUSINESS_CURSOR_A
    assert snaps["commit-flushed"][lab.DEVICE_A] == lab.BUSINESS_CURSOR_A + 1
    assert snaps["next-verify-committed"][lab.DEVICE_A] == lab.BUSINESS_CURSOR_A + 2

    # The correct importer records a preserve event, never a rollback.
    assert any(event == "import-preserve:hardware-token-a:cursor=5" for event in report.events)
    assert not any("ROLLBACK" in event for event in report.events)


def test_never_verified_device_without_explicit_counter_starts_at_pyotp_default() -> None:
    store = lab.NewStorage()
    importer = lab.MigrationImporter(store)
    registration_b = lab.LegacyRegistration(
        lab.DEVICE_B, lab.registration_uri_b(), explicit_counter=None
    )

    row = importer.import_registration(registration_b)
    assert row.enrollment_initial == 0  # PyOTP default, not read from material
    assert row.cursor == 0
    assert row.verified is False

    service = lab.VerificationService(store)
    observation = service.verify(lab.DEVICE_B, lab.code_for(lab.registration_uri_b(), 0))
    assert observation.matched is True
    assert observation.initial_count == 0
    assert observation.passed_counter == 0
    assert observation.hmac_inputs == [0]
    assert store.cursor(lab.DEVICE_B) == 1


def test_repeated_import_after_commit_keeps_next_verification_on_track() -> None:
    report = lab.run_post_commit_reimport(lab.MigrationImporter)
    failures = lab.evaluate_post_commit(report)
    assert failures == [], "post-commit duplicate import failed:\n" + "\n".join(failures)

    assert report.cursor_after_commit == lab.BUSINESS_CURSOR_A + 1
    assert report.cursor_after_reimport == lab.BUSINESS_CURSOR_A + 1
    assert report.next_observation.matched is True
    assert report.next_observation.passed_counter == lab.BUSINESS_CURSOR_A + 1
    assert report.next_observation.hmac_inputs == [
        lab.REGISTRATION_INITIAL_A + lab.BUSINESS_CURSOR_A + 1
    ]
    assert lab.weak_initial_value_check(report) is True


def test_wrong_rollback_control_is_caught_by_interleaved_checks() -> None:
    report = lab.run_interleaved_acceptance(lab.WrongRollbackImporter)
    failures = lab.evaluate_interleaved(report)

    # The control mutant must be flagged by the behavioral regression.
    assert failures, "the wrong-rollback importer must violate the acceptance invariants"
    assert any("re-import during the delayed commit must preserve business cursor 5" in item for item in failures)

    # The clobber is directly observable at the checkpoint while the commit is
    # still paused: the import rewrote cursor 5 -> 0.
    assert report.snapshots["reimport-while-write-paused"][lab.DEVICE_A] == 0
    assert any("import-ROLLBACK:hardware-token-a:cursor=0" in event for event in report.events)

    # Provenance parsing itself is still correct on the mutant; the defect is
    # in stored-progress handling, which initial-value comparisons cannot see.
    assert report.import_initial[lab.DEVICE_A] == lab.REGISTRATION_INITIAL_A
    assert report.import_initial[lab.DEVICE_B] == 0


def test_wrong_rollback_control_makes_next_verification_regress() -> None:
    report = lab.run_post_commit_reimport(lab.WrongRollbackImporter)
    failures = lab.evaluate_post_commit(report)
    assert failures, "the post-commit next-verification checks must catch the rollback control"

    # The duplicate import rolled the persisted cursor back to the start.
    assert report.cursor_after_commit == lab.BUSINESS_CURSOR_A + 1
    assert report.cursor_after_reimport == 0

    # The genuine next code (HMAC 106) is checked against counter=0, i.e. the
    # URI initial position HMAC 100, and is rejected: verification regresses.
    assert report.next_observation.matched is False
    assert report.next_observation.passed_counter == 0
    assert report.next_observation.initial_count == lab.REGISTRATION_INITIAL_A
    assert report.next_observation.hmac_inputs == [lab.REGISTRATION_INITIAL_A]

    # The shallow "compare only the imported object's initial value" check is
    # green for the buggy importer, proving it is insufficient on its own.
    assert lab.weak_initial_value_check(report) is True


@pytest.mark.parametrize(
    "factory",
    [lab.MigrationImporter, lab.WrongRollbackImporter],
    ids=["correct", "wrong-rollback-control"],
)
def test_scenario_runs_for_both_importers(factory: type[lab.MigrationImporter]) -> None:
    interleaved = lab.run_interleaved_acceptance(factory)
    post_commit = lab.run_post_commit_reimport(factory)
    assert interleaved.observations
    assert post_commit.next_observation is not None
    if factory is lab.MigrationImporter:
        assert lab.evaluate_interleaved(interleaved) == []
        assert lab.evaluate_post_commit(post_commit) == []
    else:
        assert lab.evaluate_interleaved(interleaved)
        assert lab.evaluate_post_commit(post_commit)
