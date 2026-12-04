import itertools
import json
from pathlib import Path

import pytest

from dep_logic.specifiers import parse_version_specifier, reconcile
from dep_logic.specifiers.reconcile import ReconcileReport

FIXTURES = Path(__file__).parent.parent / "fixtures" / "reconcile_cases.json"


def load_cases() -> list[dict]:
    return json.loads(FIXTURES.read_text())["cases"]


@pytest.mark.parametrize("case", load_cases(), ids=lambda c: c["name"])
def test_reconcile_fixture(case: dict) -> None:
    report = reconcile(case["committed"], case["patched"])
    assert isinstance(report, ReconcileReport)
    actual = [
        {"kind": item.kind, "key": item.key, "witnesses": list(item.witnesses)}
        for item in report.items
    ]
    assert actual == case["expected"]
    assert report.is_covered == (not case["expected"])


@pytest.mark.parametrize("case", load_cases(), ids=lambda c: c["name"])
def test_reconcile_items_are_reviewable(case: dict) -> None:
    """Every reported item must trace back to both declarations, and each
    witness version must lie inside the gap: allowed by the committed
    declaration, rejected by the patched declaration."""
    report = reconcile(case["committed"], case["patched"])
    committed_spec = parse_version_specifier(case["committed"])
    patched_spec = parse_version_specifier(case["patched"])
    for item in report.items:
        assert item.committed == case["committed"]
        assert item.patched == case["patched"]
        assert item.witnesses, f"no witness for {item.key}"
        for witness in item.witnesses:
            assert item.range.contains(witness, prereleases=True)
            assert committed_spec.contains(witness, prereleases=True)
            assert witness not in patched_spec


def test_empty_committed_is_covered() -> None:
    report = reconcile("<empty>", ">=1.0")
    assert report.is_covered
    assert report.items == ()
    assert "covered" in report.render()


def test_adjacent_intervals_merge_with_original_semantics() -> None:
    # Normal merging keeps the original semantics: adjacent ranges combine.
    merged = parse_version_specifier(">=1.0,<2.0") | parse_version_specifier(
        ">=2.0,<2.5"
    )
    assert str(merged) == ">=1.0,<2.5"
    # ...so reconciling against adjacent patches leaves only the real gap.
    report = reconcile(">=1.0,<3.0", ">=1.0,<2.0 || >=2.0,<2.5")
    assert report.keys == ("[2.5,3.0)",)
    assert report.items[0].kind == "segment"


def test_exclusion_point_is_a_single_version() -> None:
    report = reconcile(">=1.0,<2.0", ">=1.0,<2.0,!=1.2.3")
    assert report.keys == ("[1.2.3,1.2.3]",)
    item = report.items[0]
    assert item.kind == "version"
    assert item.witnesses == ("1.2.3",)


def test_report_traces_back_to_declarations_and_witnesses() -> None:
    report = reconcile(">=1.0,<2.0", ">=1.0,<2.0,!=1.2.3")
    rendered = report.render()
    assert ">=1.0,<2.0" in rendered
    assert "!=1.2.3" in rendered
    assert "1.2.3" in rendered


def test_equivalent_reordering_does_not_duplicate_items() -> None:
    committed = ">=1.0,<2.0 || >=3.0,<4.0"
    patched = ">=1.0,<1.5,!=1.2.3 || >=3.5"
    base = reconcile(committed, patched)
    assert base.keys == ("[1.2.3,1.2.3]", "[1.5,2.0)", "[3.0,3.5)")
    # No remediation item is filed twice within one report.
    assert len(set(base.keys)) == len(base.keys)
    committed_parts = committed.split(" || ")
    patched_parts = patched.split(" || ")
    for c_perm in itertools.permutations(committed_parts):
        for p_perm in itertools.permutations(patched_parts):
            reordered = reconcile(" || ".join(c_perm), " || ".join(p_perm))
            assert reordered.keys == base.keys
            assert [item.kind for item in reordered.items] == [
                item.kind for item in base.items
            ]
            assert [item.witnesses for item in reordered.items] == [
                item.witnesses for item in base.items
            ]
