from __future__ import annotations

import pytest

from dep_logic.markers import parse_marker

MARKER = "python_version >= '3.8' and (os_name == 'posix' or extra == 'test')"

# Two small environments seen by the offline approval.
ENV_KNOWN_PYTHON_ONLY = {"python_version": "3.10"}
ENV_FAILING_PYTHON = {"python_version": "3.7", "os_name": "posix"}


def test_full_facts_agree_with_boolean_evaluate() -> None:
    marker = parse_marker(MARKER)
    facts = {"python_version": "3.10", "os_name": "posix", "extra": "dev"}
    verdict = marker.evaluate_partial(facts)
    assert verdict.is_decided
    assert verdict.decided == marker.evaluate(facts)
    assert verdict.missing == frozenset()
    assert verdict.remaining.is_any()


def test_simplify_and_evaluate_share_the_same_facts() -> None:
    marker = parse_marker(MARKER)
    verdict = marker.evaluate_partial(ENV_KNOWN_PYTHON_ONLY)
    assert marker.simplify(ENV_KNOWN_PYTHON_ONLY) == verdict.remaining
    assert str(verdict.remaining) == 'os_name == "posix" or extra == "test"'


@pytest.mark.parametrize(
    ("facts", "expected_decided", "expected_missing", "expected_description"),
    [
        (
            ENV_KNOWN_PYTHON_ONLY,
            None,
            {"os_name", "extra"},
            'undecided: provide extra, os_name; remaining criterion: '
            'os_name == "posix" or extra == "test"',
        ),
        (
            ENV_FAILING_PYTHON,
            False,
            set(),
            "decided: False",
        ),
    ],
)
def test_small_environments_original_and_simplified(
    facts: dict[str, str],
    expected_decided: bool | None,
    expected_missing: set[str],
    expected_description: str,
) -> None:
    marker = parse_marker(MARKER)

    # The original expression yields a readable verdict.
    verdict = marker.evaluate_partial(facts)
    assert verdict.decided == expected_decided
    assert verdict.missing == frozenset(expected_missing)
    assert verdict.describe() == expected_description

    # The simplified result walks the same path and agrees with the original.
    simplified = marker.simplify(facts)
    again = simplified.evaluate_partial(facts)
    assert again.decided == verdict.decided
    assert again.missing == verdict.missing
    assert again.describe() == verdict.describe()

    # Any completion of the facts makes the residual match the original.
    completion = {"os_name": "nt", "extra": "docs"}
    full_facts = {**facts, **completion}
    assert simplified.evaluate(full_facts) == marker.evaluate(full_facts)


def test_same_missing_field_different_decidability() -> None:
    # Both markers miss "extra", but only the conjunction stays undecided.
    conjunction = parse_marker("python_version >= '3.8' and extra == 'test'")
    disjunction = parse_marker("python_version >= '3.8' or extra == 'test'")

    conj_verdict = conjunction.evaluate_partial(ENV_KNOWN_PYTHON_ONLY)
    assert conj_verdict.decided is None
    assert conj_verdict.missing == frozenset({"extra"})
    assert conj_verdict.describe() == (
        'undecided: provide extra; remaining criterion: extra == "test"'
    )

    disj_verdict = disjunction.evaluate_partial(ENV_KNOWN_PYTHON_ONLY)
    assert disj_verdict.decided is True
    assert disj_verdict.missing == frozenset()
    assert disj_verdict.describe() == "decided: True"


def test_missing_field_short_circuited_to_false() -> None:
    marker = parse_marker("python_version < '3.8' and extra == 'test'")
    verdict = marker.evaluate_partial(ENV_KNOWN_PYTHON_ONLY)
    assert verdict.decided is False
    assert verdict.missing == frozenset()
    assert verdict.remaining.is_empty()
