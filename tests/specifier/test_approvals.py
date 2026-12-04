from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from packaging.version import Version

from dep_logic.approvals import (
    AlreadyRevokedError,
    Approval,
    ApprovalRegistry,
    PrereleasePolicy,
    UnknownApprovalError,
    naive_subtract_from_display,
)

STD_ID = "APR-STD-14"
EMG_ID = "APR-EMG-15"


def build_registry() -> ApprovalRegistry:
    """Adjacent-boundary scenario: a closed standing approval at 1.5 and a
    temporary two-segment emergency exemption that shares the 1.5 point and
    opens at 1.7."""
    return ApprovalRegistry(
        [
            Approval(
                id=STD_ID,
                expression=">=1.4,<=1.5",
                prerelease_policy=PrereleasePolicy.STABLE_ONLY,
            ),
            Approval(
                id=EMG_ID,
                expression=">=1.5,<1.7",
                prerelease_policy=PrereleasePolicy.INCLUDE_IN_RANGE,
            ),
        ]
    )


SAMPLE_EXPECTATIONS = {
    "1.3.9": (False, ()),
    "1.4.0": (True, (STD_ID,)),
    "1.4.9": (True, (STD_ID,)),
    "1.5": (True, (STD_ID, EMG_ID)),
    "1.5.0": (True, (STD_ID, EMG_ID)),
    "1.5.1": (True, (EMG_ID,)),
    "1.6": (True, (EMG_ID,)),
    "1.6.0rc1": (True, (EMG_ID,)),
    "1.5.0rc1": (False, ()),
    "1.7": (False, ()),
    "1.7.0": (False, ()),
}

AFTER_EXPECTATIONS = {
    "1.3.9": (False, ()),
    "1.4.0": (True, (STD_ID,)),
    "1.4.9": (True, (STD_ID,)),
    "1.5": (True, (STD_ID,)),
    "1.5.0": (True, (STD_ID,)),
    "1.5.1": (False, ()),
    "1.6": (False, ()),
    "1.6.0rc1": (False, ()),
    "1.5.0rc1": (False, ()),
    "1.7": (False, ()),
    "1.7.0": (False, ()),
}


def test_original_expression_and_boundary_semantics_are_preserved() -> None:
    registry = build_registry()
    std = registry.specifier(STD_ID)
    emg = registry.specifier(EMG_ID)

    assert str(std) == ">=1.4,<=1.5"
    assert str(emg) == ">=1.5,<1.7"
    assert std.min == Version("1.4") and std.max == Version("1.5")
    assert std.include_min is True and std.include_max is True
    assert emg.min == Version("1.5") and emg.max == Version("1.7")
    assert emg.include_min is True and emg.include_max is False
    # Two-segment and three-segment boundary spellings compare equal.
    assert Version("1.5") == Version("1.5.0")


def test_merged_display_hides_shared_boundary_but_provenance_restores_sources() -> None:
    registry = build_registry()
    provenance = registry.provenance()

    assert registry.display_expression() == ">=1.4,<1.7"
    assert len(provenance.segments) == 1
    segment = provenance.segments[0]
    assert segment.expression == ">=1.4,<1.7"
    assert segment.sources == (STD_ID, EMG_ID)

    shared = dict(provenance.shared_boundaries)
    assert Version("1.5") in shared
    facts = shared[Version("1.5")]
    assert {fact.approval_id for fact in facts} == {STD_ID, EMG_ID}
    assert [(fact.approval_id, fact.render(), fact.inclusive) for fact in facts] == [
        (STD_ID, "<=1.5", True),
        (EMG_ID, ">=1.5", True),
    ]


@pytest.mark.parametrize("version", list(SAMPLE_EXPECTATIONS))
def test_before_revocation_independent_samples(version: str) -> None:
    registry = build_registry()
    verdict = registry.evaluate(version)
    expected_approved, expected_sources = SAMPLE_EXPECTATIONS[version]
    assert verdict.approved is expected_approved
    assert verdict.sources == expected_sources


@pytest.mark.parametrize("version", list(AFTER_EXPECTATIONS))
def test_after_revocation_only_versions_dependent_on_exemption_change(
    version: str,
) -> None:
    registry = build_registry()
    registry.revoke(EMG_ID, reason="early withdrawal")

    assert registry.display_expression() == ">=1.4,<=1.5"
    verdict = registry.evaluate(version)
    expected_approved, expected_sources = AFTER_EXPECTATIONS[version]
    assert verdict.approved is expected_approved
    assert verdict.sources == expected_sources


def test_revocation_keeps_double_sourced_boundary_via_surviving_approval() -> None:
    registry = build_registry()
    registry.revoke(EMG_ID)

    boundary = registry.evaluate("1.5")
    assert boundary.approved is True
    assert boundary.sources == (STD_ID,)
    assert boundary.hit_for(STD_ID) is not None and boundary.hit_for(STD_ID).approved
    assert boundary.hit_for(EMG_ID) is None  # revoked records are not evaluated


def test_naive_subtraction_from_merged_display_drops_shared_boundary() -> None:
    registry = build_registry()
    merged = registry.merged_display()
    naive = naive_subtract_from_display(merged, registry.specifier(EMG_ID))

    # The wrong shortcut yields >=1.4,<1.5 and loses the closed 1.5 point...
    assert str(naive) == ">=1.4,<1.5"
    assert naive.contains(Version("1.5"), prereleases=False) is False
    # ...while source-level re-evaluation after revocation keeps it.
    registry.revoke(EMG_ID)
    assert registry.evaluate("1.5").approved is True


def test_stable_only_policy_rejects_in_range_prereleases() -> None:
    stable_only = ApprovalRegistry(
        [
            Approval(
                id="A",
                expression=">=1.4,<=1.5",
                prerelease_policy=PrereleasePolicy.STABLE_ONLY,
            )
        ]
    )
    hit = stable_only.evaluate("1.4.1rc1").hit_for("A")
    assert hit is not None
    assert hit.approved is False
    assert hit.prerelease_rejected_by_policy is True
    assert stable_only.evaluate("1.4.1").approved is True


def test_include_policy_judges_prereleases_by_original_boundaries() -> None:
    registry = build_registry()
    # Inside the exemption range, the explicit policy admits the rc.
    rc_inside = registry.evaluate("1.6.0rc1")
    assert rc_inside.approved is True
    assert rc_inside.sources == (EMG_ID,)
    emg_hit = rc_inside.hit_for(EMG_ID)
    assert emg_hit is not None and emg_hit.prerelease_rejected_by_policy is False
    # A prerelease below the closed lower boundary is still excluded by ordering.
    rc_boundary = registry.evaluate("1.5.0rc1")
    assert rc_boundary.approved is False
    assert rc_boundary.hit_for(EMG_ID).approved is False


def test_revocation_lifecycle_errors() -> None:
    registry = build_registry()
    with pytest.raises(UnknownApprovalError):
        registry.revoke("NOPE")
    registry.revoke(EMG_ID)
    with pytest.raises(AlreadyRevokedError):
        registry.revoke(EMG_ID)
    with pytest.raises(ValueError, match="already registered"):
        registry.add(Approval(id=STD_ID, expression=">=1.0"))


def test_empty_registry_display_is_empty_and_checks_deny() -> None:
    registry = ApprovalRegistry()
    assert str(registry.merged_display()) == "<empty>"
    assert registry.display_expression() == "<empty>"
    verdict = registry.evaluate("1.2.3")
    assert verdict.approved is False and verdict.sources == ()
    assert registry.provenance().segments == ()


def test_revocation_diff_reports_changes_and_retained() -> None:
    samples = [
        ("1.5", "shared boundary"),
        ("1.5.1", "exemption-only"),
        ("1.4.0", "standing"),
    ]
    registry = build_registry()
    report = registry.revocation_diff(samples, EMG_ID, "withdraw", revoked_at="t")

    changed = {row.version for row in report.changed_rows}
    retained = {row.version for row in report.retained_rows}
    assert changed == {"1.5.1"}
    assert retained == {"1.5", "1.4.0"}
    boundary = next(row for row in report.rows if row.version == "1.5")
    assert boundary.before.sources == (STD_ID, EMG_ID)
    assert boundary.after.sources == (STD_ID,)
    assert report.revocation.approval_id == EMG_ID


def test_demo_checklist_script_runs_and_self_checks() -> None:
    root = Path(__file__).resolve().parents[2]
    script = root / "examples" / "revocable_patch_approvals.py"
    result = subprocess.run(
        [sys.executable, str(script)],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "SELF-CHECK OK" in result.stdout
    assert "APR-STD-14" in result.stdout and "APR-EMG-15" in result.stdout
    assert ">=1.4,<1.7" in result.stdout
