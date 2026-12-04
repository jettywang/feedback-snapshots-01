"""Partial evaluation of markers against incomplete environments.

Offline approval workflows often see only a subset of the release target's
fields.  This module evaluates a marker with exactly the facts at hand:

- combinations that are already determined by the known facts still produce
  a boolean decision;
- genuinely missing key fields are reported together with the remaining
  (simplified) criterion, so the caller knows what to supply.

Simplification and evaluation share the same input facts: ``simplify_with_facts``
returns the residual criterion of ``evaluate_with_facts``.  The boolean
``BaseMarker.evaluate`` path for complete environments is unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from dep_logic.markers.any import AnyMarker
from dep_logic.markers.base import BaseMarker
from dep_logic.markers.empty import EmptyMarker
from dep_logic.markers.multi import MultiMarker
from dep_logic.markers.single import SingleMarker
from dep_logic.markers.union import MarkerUnion

if TYPE_CHECKING:
    from collections.abc import Mapping


@dataclass(frozen=True)
class PartialVerdict:
    """The outcome of evaluating a marker with incomplete facts.

    Attributes:
        decided: The boolean decision if the known facts suffice, else ``None``.
        remaining: The residual criterion after substituting the known facts.
            Evaluating it under any completion of the facts gives the same
            result as the original marker.
        missing: Names of the marker fields that must be supplied to reach
            a decision.  Empty when the verdict is already decided.
    """

    decided: bool | None
    remaining: BaseMarker
    missing: frozenset[str]

    @property
    def is_decided(self) -> bool:
        return self.decided is not None

    def describe(self) -> str:
        """A human-readable criterion for the offline approval report."""
        if self.decided is not None:
            return f"decided: {self.decided}"
        fields = ", ".join(sorted(self.missing))
        return f"undecided: provide {fields}; remaining criterion: {self.remaining}"


def evaluate_with_facts(
    marker: BaseMarker, facts: Mapping[str, str | set[str]]
) -> PartialVerdict:
    """Evaluate ``marker`` with exactly ``facts`` and nothing else.

    Unlike ``BaseMarker.evaluate``, no default environment is consulted:
    fields absent from ``facts`` are treated as unknown.
    """
    if marker.is_any():
        return PartialVerdict(True, marker, frozenset())
    if marker.is_empty():
        return PartialVerdict(False, marker, frozenset())
    if isinstance(marker, SingleMarker):
        if marker.name in facts:
            decided = marker._evaluate(dict(facts))
            remaining: BaseMarker = AnyMarker() if decided else EmptyMarker()
            return PartialVerdict(decided, remaining, frozenset())
        return PartialVerdict(None, marker, frozenset({marker.name}))
    if isinstance(marker, MultiMarker):
        unknown_parts: list[BaseMarker] = []
        missing: set[str] = set()
        for child in marker:
            verdict = evaluate_with_facts(child, facts)
            if verdict.decided is False:
                # False and anything is False, no more facts are needed.
                return PartialVerdict(False, EmptyMarker(), frozenset())
            if verdict.decided is None:
                unknown_parts.append(verdict.remaining)
                missing.update(verdict.missing)
        if not unknown_parts:
            return PartialVerdict(True, AnyMarker(), frozenset())
        return PartialVerdict(
            None, MultiMarker.of(*unknown_parts), frozenset(missing)
        )
    if isinstance(marker, MarkerUnion):
        unknown_parts = []
        missing = set()
        for child in marker:
            verdict = evaluate_with_facts(child, facts)
            if verdict.decided is True:
                # True or anything is True, no more facts are needed.
                return PartialVerdict(True, AnyMarker(), frozenset())
            if verdict.decided is None:
                unknown_parts.append(verdict.remaining)
                missing.update(verdict.missing)
        if not unknown_parts:
            return PartialVerdict(False, EmptyMarker(), frozenset())
        return PartialVerdict(
            None, MarkerUnion.of(*unknown_parts), frozenset(missing)
        )
    raise TypeError(f"Unsupported marker type: {type(marker).__name__}")


def simplify_with_facts(
    marker: BaseMarker, facts: Mapping[str, str | set[str]]
) -> BaseMarker:
    """The residual criterion under the same facts as ``evaluate_with_facts``."""
    return evaluate_with_facts(marker, facts).remaining
