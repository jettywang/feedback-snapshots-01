"""Approval regression for the audited Python service extras.

The service ships two feature groups, ``metrics`` and ``tracing``. Each group
on its own only pulls ordinary dependencies; enabling *both* additionally
introduces one managed dependency. These tests pin the real set semantics the
approval decision must rely on instead of an intuitive but wrong
"either feature" reading.

Two declaration shapes are under acceptance:

* the legacy single-item declaration, evaluated one ``extra`` value at a time;
* the multi-extra declaration, where the active registration is a whole set and
  co-occurrence is expressed as a conjunction of two ``extra == ...`` markers
  (singular marker, metadata context) or two ``"x" in extras`` membership tests
  (plural marker, lock-file context).

The empty collection and a missing registration are not the same input:

* an explicit empty collection is a registered, deterministic "nothing
  selected" answer and evaluates cleanly to a denial;
* a missing registration key means no enrollment data was provided. In
  metadata context the singular marker substitutes the empty string so it
  reads as "no extra", while the strict lock-file / requirement contexts raise
  ``KeyError`` and must be treated as "needs confirmation", never silently
  approved.
"""

from __future__ import annotations

from enum import Enum

import pytest

from dep_logic.markers import (
    AnyMarker,
    BaseMarker,
    MarkerUnion,
    MultiMarker,
    parse_marker,
)
from dep_logic.utils import cnf, dnf

METRICS = "metrics"
TRACING = "tracing"
VENDOR = "vendor"
REGISTERED_EXTRAS = frozenset({METRICS, TRACING})

# Original expressions as authored in the component metadata.
LEGACY_METRICS = 'extra == "metrics"'
LEGACY_TRACING = 'extra == "tracing"'
CO_OCCURRENCE_EXPR = 'extra == "metrics" and extra == "tracing"'
EITHER_FEATURE_EXPR = 'extra == "metrics" or extra == "tracing"'
PLURAL_CO_OCCURRENCE_EXPR = '"metrics" in extras and "tracing" in extras'


class Decision(str, Enum):
    APPROVED = "approved"
    DENIED = "denied"
    NEEDS_CONFIRMATION = "needs_confirmation"


# --- Approval policy ---------------------------------------------------------
# A component is approved only when every extra its marker requires is present
# in the registered set. An empty collection denies deterministically. A
# missing registration is escalated rather than guessed.
def decide(marker: BaseMarker, registration: dict[str, object] | None) -> Decision:
    try:
        return Decision.APPROVED if marker.evaluate(registration) else Decision.DENIED
    except KeyError:
        return Decision.NEEDS_CONFIRMATION


# The three local components under audit.
COMPONENTS: dict[str, BaseMarker] = {
    # Legacy single-item component: one feature, one extra.
    "metrics-collector": parse_marker(LEGACY_METRICS),
    # Multi-extra component: satisfied when either feature is selected.
    "telemetry-router": parse_marker(EITHER_FEATURE_EXPR),
    # Managed dependency: only the conjunction (both features together) enables it.
    "managed-correlator": parse_marker(CO_OCCURRENCE_EXPR),
}

# Registration scenarios. ``None`` means no enrollment data was provided.
SCENARIOS: dict[str, dict[str, object] | None] = {
    "missing": None,
    "empty-set": {"extra": set()},
    "empty-string": {"extra": ""},
    "metrics-only": {"extra": {METRICS}},
    "tracing-only": {"extra": {TRACING}},
    "both": {"extra": {METRICS, TRACING}},
    "both-with-vendor": {"extra": {METRICS, TRACING, VENDOR}},
    "vendor-only": {"extra": {VENDOR}},
}

# Independent approval table, cell by cell, matched against real evaluation.
APPROVAL_TABLE: dict[str, dict[str, Decision]] = {
    "metrics-collector": {
        "missing": Decision.DENIED,
        "empty-set": Decision.DENIED,
        "empty-string": Decision.DENIED,
        "metrics-only": Decision.APPROVED,
        "tracing-only": Decision.DENIED,
        "both": Decision.APPROVED,
        "both-with-vendor": Decision.APPROVED,
        "vendor-only": Decision.DENIED,
    },
    "telemetry-router": {
        "missing": Decision.DENIED,
        "empty-set": Decision.DENIED,
        "empty-string": Decision.DENIED,
        "metrics-only": Decision.APPROVED,
        "tracing-only": Decision.APPROVED,
        "both": Decision.APPROVED,
        "both-with-vendor": Decision.APPROVED,
        "vendor-only": Decision.DENIED,
    },
    "managed-correlator": {
        "missing": Decision.DENIED,
        "empty-set": Decision.DENIED,
        "empty-string": Decision.DENIED,
        "metrics-only": Decision.DENIED,
        "tracing-only": Decision.DENIED,
        "both": Decision.APPROVED,
        "both-with-vendor": Decision.APPROVED,
        "vendor-only": Decision.DENIED,
    },
}


# --- Co-occurrence: original expression and every simplification keep both
# business conditions. -------------------------------------------------------
def test_co_occurrence_is_a_conjunction_of_both_extras() -> None:
    raw = parse_marker(CO_OCCURRENCE_EXPR)
    built = parse_marker(LEGACY_METRICS) & parse_marker(LEGACY_TRACING)

    for marker in (raw, built, dnf(raw), cnf(raw)):
        assert isinstance(marker, MultiMarker)
        assert {str(term) for term in marker.markers} == {
            LEGACY_METRICS,
            LEGACY_TRACING,
        }

    # Building through intersection must not collapse one condition away.
    assert raw == built == dnf(raw) == cnf(raw)


def test_co_occurrence_does_not_reduce_to_either_feature() -> None:
    both = parse_marker(CO_OCCURRENCE_EXPR)
    either = parse_marker(EITHER_FEATURE_EXPR)

    assert isinstance(either, MarkerUnion)
    # The managed dependency stays dormant when only a single feature is on.
    assert either.evaluate({"extra": {METRICS}}) is True
    assert both.evaluate({"extra": {METRICS}}) is False
    assert either.evaluate({"extra": {TRACING}}) is True
    assert both.evaluate({"extra": {TRACING}}) is False
    # They agree only once both features are selected together.
    assert both.evaluate({"extra": {METRICS, TRACING}}) is True
    assert either.evaluate({"extra": {METRICS, TRACING}}) is True


def test_original_and_simplified_share_a_truth_table() -> None:
    from itertools import combinations

    raw = parse_marker(CO_OCCURRENCE_EXPR)
    universe = [METRICS, TRACING, VENDOR]
    subsets = [set()] + [
        set(combo) for size in range(1, 4) for combo in combinations(universe, size)
    ]

    for selected in subsets:
        env = {"extra": selected}
        expected = {METRICS, TRACING}.issubset(selected)
        assert raw.evaluate(env) is expected
        assert dnf(raw).evaluate(env) is expected
        assert cnf(raw).evaluate(env) is expected


def test_co_occurrence_ignores_unrelated_extras_and_normalizes_names() -> None:
    marker = parse_marker('extra == "Me.TRICS" and extra == "TRAC-ing"')

    assert marker.evaluate({"extra": {"me-trics", "trac-ing"}}) is True
    # PEP 685 normalization means punctuation/case differences do not matter.
    assert marker.evaluate({"extra": {"Me.TRICS", "TRAC-ing"}}) is True
    assert marker.evaluate({"extra": {"me-trics", "vendor"}}) is False


def test_stripping_extras_removes_the_business_condition() -> None:
    marker = parse_marker(CO_OCCURRENCE_EXPR)

    assert marker.without_extras().is_any()
    assert isinstance(marker.only("extra"), MultiMarker)


# --- Empty collection vs missing registration -------------------------------
@pytest.mark.parametrize(
    "expression",
    [LEGACY_METRICS, LEGACY_TRACING, CO_OCCURRENCE_EXPR, EITHER_FEATURE_EXPR],
)
def test_explicit_empty_collection_denies_deterministically(expression: str) -> None:
    marker = parse_marker(expression)

    assert marker.evaluate({"extra": set()}) is False
    assert marker.evaluate({"extra": ""}) is False
    assert marker.evaluate({"extra": None}) is False


def test_missing_singular_extra_depends_on_context() -> None:
    marker = parse_marker(CO_OCCURRENCE_EXPR)

    # Metadata context substitutes the empty string: missing reads as "none".
    assert marker.evaluate(None, context="metadata") is False
    # Strict contexts have no default and refuse to guess.
    with pytest.raises(KeyError):
        marker.evaluate(None, context="lock_file")
    with pytest.raises(KeyError):
        marker.evaluate(None, context="requirement")


def test_missing_plural_extras_depends_on_context() -> None:
    marker = parse_marker(PLURAL_CO_OCCURRENCE_EXPR)

    # Lock-file context seeds an empty set: missing reads as an empty selection.
    assert marker.evaluate(None, context="lock_file") is False
    assert marker.evaluate({"extras": set()}, context="lock_file") is False
    for context in ("metadata", "requirement"):
        with pytest.raises(KeyError):
            marker.evaluate(None, context=context)


def test_plural_multi_extra_declaration_matches_singular_set_semantics() -> None:
    plural = parse_marker(PLURAL_CO_OCCURRENCE_EXPR)
    singular = parse_marker(CO_OCCURRENCE_EXPR)

    for selected in (
        set(),
        {METRICS},
        {TRACING},
        {METRICS, TRACING},
        {METRICS, TRACING, VENDOR},
    ):
        assert plural.evaluate(
            {"extras": set(selected)}, context="lock_file"
        ) is singular.evaluate({"extra": set(selected)})


# --- Independent approval table for the three components --------------------
@pytest.mark.parametrize("component", sorted(COMPONENTS))
@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_approval_table_matches_real_evaluation(component: str, scenario: str) -> None:
    decision = decide(COMPONENTS[component], SCENARIOS[scenario])

    assert decision is APPROVAL_TABLE[component][scenario]


def test_managed_dependency_is_the_only_combo_requiring_confirmation() -> None:
    managed = COMPONENTS["managed-correlator"]
    triggered = {
        scenario
        for scenario, registration in SCENARIOS.items()
        if decide(managed, registration) is Decision.APPROVED
    }

    # Exactly the "both features together" registrations enable the managed dep.
    assert triggered == {"both", "both-with-vendor"}

    # Every single-feature registration keeps the managed dependency dormant.
    assert decide(managed, SCENARIOS["metrics-only"]) is Decision.DENIED
    assert decide(managed, SCENARIOS["tracing-only"]) is Decision.DENIED


def test_missing_registration_is_escalated_in_strict_context() -> None:
    marker = COMPONENTS["managed-correlator"]

    def strict_decide(registration: dict[str, object] | None) -> Decision:
        try:
            marker.evaluate(registration, context="requirement")
        except KeyError:
            return Decision.NEEDS_CONFIRMATION
        return Decision.APPROVED

    assert strict_decide(None) is Decision.NEEDS_CONFIRMATION
    # An explicit empty selection is still a clean denial, not an escalation.
    assert decide(marker, SCENARIOS["empty-set"]) is Decision.DENIED


# --- Legacy single-item declaration keeps working ---------------------------
def test_legacy_single_item_declaration_still_works() -> None:
    legacy = parse_marker(LEGACY_METRICS)

    # One value at a time, exactly as the traditional config supplies it.
    assert legacy.evaluate({"extra": "metrics"}) is True
    assert legacy.evaluate({"extra": "tracing"}) is False
    assert legacy.evaluate({}) is False
    # Same answer under the set-based multi-extra registration.
    assert legacy.evaluate({"extra": {"metrics", "tracing"}}) is True
    assert legacy.evaluate({"extra": {"tracing"}}) is False


def test_legacy_component_never_triggers_managed_dependency() -> None:
    legacy = COMPONENTS["metrics-collector"]
    managed = COMPONENTS["managed-correlator"]

    # Approving the single-item component must not imply the managed dependency.
    assert decide(legacy, SCENARIOS["metrics-only"]) is Decision.APPROVED
    assert decide(managed, SCENARIOS["metrics-only"]) is Decision.DENIED


def test_any_marker_represents_unconditional_component() -> None:
    # Sanity anchor for the trivial "no extra condition" baseline.
    assert AnyMarker().evaluate(SCENARIOS["empty-set"]) is True
    assert AnyMarker().evaluate(None, context="requirement") is True
