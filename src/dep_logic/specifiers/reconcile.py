"""Optional reconciliation between two version policies.

Given a "committed support" declaration and an "existing patches"
declaration, compute what is committed but not yet patched, broken down
into reviewable items. Each item is either a *segment* (an interval of
versions) or a *version* (a single exact version), carries references to
both original declarations, and lists witness versions that prove the
gap is real.
"""

from __future__ import annotations

import typing as t
from dataclasses import dataclass

from packaging.version import Version

from dep_logic.specifiers.base import BaseSpecifier, InvalidSpecifier
from dep_logic.specifiers.range import RangeSpecifier
from dep_logic.specifiers.special import EmptySpecifier
from dep_logic.specifiers.union import UnionSpecifier


@dataclass(frozen=True)
class GapItem:
    """One remediation item: a contiguous piece of the committed range
    that is not covered by the patched range."""

    kind: t.Literal["segment", "version"]
    key: str
    range: RangeSpecifier
    committed: str
    patched: str
    witnesses: tuple[str, ...]


@dataclass(frozen=True)
class ReconcileReport:
    """The outcome of reconciling a committed-support declaration against
    an existing-patches declaration."""

    committed: str
    patched: str
    items: tuple[GapItem, ...]

    @property
    def is_covered(self) -> bool:
        """True when the patches cover everything that was committed."""
        return not self.items

    @property
    def keys(self) -> tuple[str, ...]:
        """Canonical item keys, stable under equivalent reorderings of the
        input declarations, so the same gap is never filed twice."""
        return tuple(item.key for item in self.items)

    def render(self) -> str:
        if self.is_covered:
            return f"covered: committed={self.committed!r} patched={self.patched!r}"
        lines = []
        for item in self.items:
            witnesses = ",".join(item.witnesses) or "-"
            lines.append(
                f"[{item.kind}] {item.key} committed={item.committed!r} "
                f"patched={item.patched!r} witnesses={witnesses}"
            )
        return "\n".join(lines)


def reconcile(
    committed: str | BaseSpecifier, patched: str | BaseSpecifier
) -> ReconcileReport:
    """Reconcile a committed-support declaration against an existing-patches
    declaration and report what is missing.
    """
    from dep_logic.specifiers import parse_version_specifier

    committed_decl = committed if isinstance(committed, str) else str(committed)
    patched_decl = patched if isinstance(patched, str) else str(patched)
    committed_spec = (
        parse_version_specifier(committed) if isinstance(committed, str) else committed
    )
    patched_spec = (
        parse_version_specifier(patched) if isinstance(patched, str) else patched
    )
    gap = committed_spec & ~patched_spec
    items = tuple(
        GapItem(
            kind=_kind_of(gap_range),
            key=_range_key(gap_range),
            range=gap_range,
            committed=committed_decl,
            patched=patched_decl,
            witnesses=_witnesses(gap_range),
        )
        for gap_range in _to_ranges(gap)
    )
    return ReconcileReport(committed_decl, patched_decl, items)


def _to_ranges(spec: BaseSpecifier) -> list[RangeSpecifier]:
    if isinstance(spec, EmptySpecifier):
        return []
    if isinstance(spec, RangeSpecifier):
        return [spec]
    if isinstance(spec, UnionSpecifier):
        return list(spec.ranges)
    raise InvalidSpecifier(f"Cannot reconcile specifier {spec!r}")


def _kind_of(gap_range: RangeSpecifier) -> t.Literal["segment", "version"]:
    if (
        gap_range.min is not None
        and gap_range.min == gap_range.max
        and gap_range.include_min
        and gap_range.include_max
    ):
        return "version"
    return "segment"


def _range_key(gap_range: RangeSpecifier) -> str:
    """A canonical, simplification-independent key for a range."""
    if gap_range.min is None:
        left = "-inf"
    else:
        left = f"{'[' if gap_range.include_min else '('}{gap_range.min}"
    if gap_range.max is None:
        right = "+inf"
    else:
        right = f"{gap_range.max}{']' if gap_range.include_max else ')'}"
    return f"{left},{right}"


def _witnesses(gap_range: RangeSpecifier) -> tuple[str, ...]:
    """Find a concrete version contained in the range, proving it non-empty."""
    candidates: list[Version] = []
    if gap_range.include_min and gap_range.min is not None:
        candidates.append(gap_range.min)
    if gap_range.include_max and gap_range.max is not None:
        candidates.append(gap_range.max)
    if gap_range.min is None:
        candidates.append(Version("0.dev0"))
    if gap_range.min is not None:
        candidates.append(Version(f"{gap_range.min}.post1"))
    for candidate in candidates:
        if gap_range.contains(candidate, prereleases=True):
            return (str(candidate),)
    return ()
