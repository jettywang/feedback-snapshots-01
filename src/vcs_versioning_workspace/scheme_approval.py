"""Approval gate for ``setuptools_scm.*_scheme`` entry points.

Two vendors may ship the same entry-point name inside one of the scheme
groups (``setuptools_scm.version_scheme`` /
``setuptools_scm.local_scheme``).  The upstream resolver
(``vcs_versioning._entrypoints._get_ep``) takes the first match, so which
implementation a build actually uses depends on metadata enumeration order.

This module gives release engineering an explicit, auditable choice:

* :func:`list_candidates` reads entry-point metadata *without importing
  anything* -- suitable for a maintenance script that only enumerates what
  is installed.
* :func:`approve` / :func:`load_approved` resolve one exact
  ``(distribution, group, name)`` triple and reject ambiguity.  Approval is
  decided from metadata before any candidate module is imported, so a
  rejected build never executes vendor code.
"""

from __future__ import annotations

import argparse
import dataclasses
import importlib.metadata as im
import json
import sys
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any, NamedTuple

__all__ = [
    "SCHEME_GROUPS",
    "SchemeCandidate",
    "AllowRule",
    "SchemeApprovalError",
    "ApprovedScheme",
    "list_candidates",
    "find_candidates",
    "parse_allow",
    "parse_allow_file",
    "approve",
    "load_approved",
    "resolve_build",
    "main",
]

SCHEME_GROUPS: tuple[str, ...] = (
    "setuptools_scm.version_scheme",
    "setuptools_scm.local_scheme",
)

VERSION_SCHEME_GROUP = SCHEME_GROUPS[0]
LOCAL_SCHEME_GROUP = SCHEME_GROUPS[1]


@dataclasses.dataclass(frozen=True)
class SchemeCandidate:
    """One entry point inside a scheme group.

    The fields come purely from distribution metadata; constructing this
    object never imports the referenced module.
    """

    name: str
    group: str
    value: str
    distribution: str
    version: str

    @property
    def module(self) -> str:
        """Module portion of the ``module:attr`` object reference."""
        return self.value.split(":", 1)[0]

    @property
    def attr(self) -> str | None:
        """Attribute portion of the object reference, if given."""
        _, sep, attr = self.value.partition(":")
        return attr if sep else None

    def as_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "group": self.group,
            "value": self.value,
            "distribution": self.distribution,
            "version": self.version,
        }


@dataclasses.dataclass(frozen=True)
class AllowRule:
    """One approval row pinning an entry point to one distribution."""

    group: str
    name: str
    distribution: str

    def __post_init__(self) -> None:
        if self.group not in SCHEME_GROUPS:
            raise ValueError(
                f"unknown scheme group {self.group!r}; expected one of {SCHEME_GROUPS}"
            )

    @classmethod
    def parse(cls, text: str) -> AllowRule:
        """Parse ``group:name:distribution`` text."""
        parts = [part.strip() for part in text.split(":")]
        if len(parts) != 3 or not all(parts):
            raise ValueError(
                f"invalid allow rule {text!r}; expected 'group:name:distribution'"
            )
        return cls(group=parts[0], name=parts[1], distribution=parts[2])

    @classmethod
    def from_mapping(cls, data: dict[str, str]) -> AllowRule:
        try:
            return cls(
                group=data["group"],
                name=data["name"],
                distribution=data["distribution"],
            )
        except KeyError as exc:
            raise ValueError(f"allow rule missing key {exc.args[0]!r}") from exc

    def key(self) -> tuple[str, str]:
        return self.group, self.name

    def matches(self, candidate: SchemeCandidate) -> bool:
        return (
            candidate.group == self.group
            and candidate.name == self.name
            and candidate.distribution == self.distribution
        )

    def as_dict(self) -> dict[str, str]:
        return dataclasses.asdict(self)


class SchemeApprovalError(Exception):
    """Raised when an allow rule cannot resolve to a unique candidate.

    The attached rule and the full candidate set make the failure
    locatable without re-running the build with extra logging.
    """

    def __init__(
        self,
        rule: AllowRule,
        candidates: Sequence[SchemeCandidate],
        reason: str,
    ) -> None:
        self.rule = rule
        self.candidates = tuple(candidates)
        self.reason = reason
        super().__init__(self._render())

    def _render(self) -> str:
        lines = [
            f"{self.reason} for {self.rule.group}/{self.rule.name!r}",
            f"  allowed distribution: {self.rule.distribution!r}",
            "  installed candidates:",
        ]
        if self.candidates:
            for candidate in self.candidates:
                lines.append(
                    "    - "
                    f"{candidate.group}/{candidate.name} from "
                    f"{candidate.distribution}=={candidate.version} "
                    f"-> {candidate.value}"
                )
        else:
            lines.append("    (none installed)")
        return "\n".join(lines)


class ApprovedScheme(NamedTuple):
    """The single entry point an approval selected, pre-import."""

    rule: AllowRule
    candidate: SchemeCandidate
    entry_point: im.EntryPoint

    def load(self) -> Callable[..., Any]:
        """Import the referenced module and return the scheme callable.

        Importing happens here, after approval, never during listing.
        """
        loaded: Callable[..., Any] = self.entry_point.load()
        return loaded


def _iter_metadata_distributions(
    search_path: Sequence[str] | None,
) -> Iterable[im.Distribution]:
    if search_path is None:
        return im.distributions()
    return im.distributions(path=list(search_path))


def _candidates_from(dist: im.Distribution) -> Iterable[SchemeCandidate]:
    name = dist.metadata["Name"]
    version = dist.version
    for ep in dist.entry_points:
        if ep.group in SCHEME_GROUPS:
            yield SchemeCandidate(
                name=ep.name,
                group=ep.group,
                value=ep.value,
                distribution=name,
                version=version,
            )


def find_candidates(
    group: str,
    name: str,
    *,
    search_path: Sequence[str] | None = None,
) -> list[SchemeCandidate]:
    """Return all metadata candidates for ``group``/``name``, unsorted.

    Only metadata is read; no candidate module is imported.  Results keep
    importlib's discovery order, and callers must never rely on it --
    :func:`approve` filters by distribution instead.
    """
    if group not in SCHEME_GROUPS:
        raise ValueError(
            f"unknown scheme group {group!r}; expected one of {SCHEME_GROUPS}"
        )
    found: list[SchemeCandidate] = []
    for dist in _iter_metadata_distributions(search_path):
        for candidate in _candidates_from(dist):
            if candidate.group == group and candidate.name == name:
                found.append(candidate)
    return found


def list_candidates(
    *,
    search_path: Sequence[str] | None = None,
    groups: Sequence[str] = SCHEME_GROUPS,
) -> list[SchemeCandidate]:
    """List every scheme entry point visible on the search path.

    Pure metadata access -- safe to run as a read-only maintenance check.
    """
    unknown = [group for group in groups if group not in SCHEME_GROUPS]
    if unknown:
        raise ValueError(f"unknown scheme groups: {unknown}")
    found: list[SchemeCandidate] = []
    for dist in _iter_metadata_distributions(search_path):
        for candidate in _candidates_from(dist):
            if candidate.group in groups:
                found.append(candidate)
    return found


def parse_allow(rules: Iterable[str]) -> list[AllowRule]:
    """Parse ``group:name:distribution`` strings, rejecting duplicate keys."""
    parsed = [AllowRule.parse(rule) for rule in rules]
    keys = [rule.key() for rule in parsed]
    duplicates = sorted({key for key in keys if keys.count(key) > 1})
    if duplicates:
        raise ValueError(f"duplicate allow rules for {duplicates}")
    return parsed


def parse_allow_file(path: str | Path) -> list[AllowRule]:
    """Load allow rules from a JSON file.

    Format: ``{"allow": [{"group", "name", "distribution"}, ...]}``.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("allow"), list):
        raise ValueError("allow file must contain an 'allow' list")
    rules = [AllowRule.from_mapping(row) for row in data["allow"]]
    keys = [rule.key() for rule in rules]
    duplicates = sorted({key for key in keys if keys.count(key) > 1})
    if duplicates:
        raise ValueError(f"duplicate allow rules for {duplicates}")
    return rules


def approve(
    rule: AllowRule,
    *,
    search_path: Sequence[str] | None = None,
) -> ApprovedScheme:
    """Resolve *rule* to exactly one entry point without importing it.

    Editable installs can expose the same distribution through both an
    ``egg-info`` and a ``dist-info`` record; identical object references at
    the same version are collapsed.  Distinct object references, or two
    installed versions of the pinned distribution, stay ambiguous and raise
    :class:`SchemeApprovalError`, as does the absence of any match.
    """
    candidates = find_candidates(rule.group, rule.name, search_path=search_path)
    matches = [candidate for candidate in candidates if rule.matches(candidate)]
    if not matches:
        raise SchemeApprovalError(
            rule, candidates, "no allowed scheme entry point found"
        )
    distinct = {
        (candidate.value, candidate.version): candidate for candidate in matches
    }
    if len(distinct) > 1:
        raise SchemeApprovalError(
            rule, candidates, "allowed scheme entry point is not unique"
        )
    selected = next(iter(distinct.values()))
    entry_point = im.EntryPoint(
        name=selected.name,
        value=selected.value,
        group=selected.group,
    )
    return ApprovedScheme(rule=rule, candidate=selected, entry_point=entry_point)


def load_approved(
    rule: AllowRule,
    *,
    search_path: Sequence[str] | None = None,
) -> tuple[ApprovedScheme, Callable[..., Any]]:
    """Approve first, then import -- the formal-build code path."""
    approved = approve(rule, search_path=search_path)
    return approved, approved.load()


def resolve_build(
    rules: Sequence[AllowRule],
    *,
    search_path: Sequence[str] | None = None,
    enforce_no_import: bool = False,
) -> list[ApprovedScheme]:
    """Approve a whole build plan before any candidate module is imported.

    The guarantee is structural -- :func:`approve` only reads metadata.
    *enforce_no_import* additionally asserts that none of the approved
    candidate modules were already present in :data:`sys.modules`; built-in
    schemes such as ``vcs_versioning`` are normally pre-imported in a real
    build process, so the check stays opt-in.
    """
    approved: list[ApprovedScheme] = []
    for rule in rules:
        approved.append(approve(rule, search_path=search_path))
    if enforce_no_import:
        preloaded = sorted(
            {
                scheme.candidate.module
                for scheme in approved
                if scheme.candidate.module in sys.modules
            }
        )
        if preloaded:
            raise RuntimeError(
                f"candidate modules imported before approval completed: {preloaded}"
            )
    return approved


def _collisions(candidates: Sequence[SchemeCandidate]) -> list[tuple[str, str]]:
    keys = [(candidate.group, candidate.name) for candidate in candidates]
    return sorted({key for key in keys if keys.count(key) > 1})


def _render_human(candidates: Sequence[SchemeCandidate]) -> str:
    lines = []
    for candidate in sorted(
        candidates, key=lambda item: (item.group, item.name, item.distribution)
    ):
        lines.append(
            f"{candidate.group}/{candidate.name}\t"
            f"{candidate.distribution}=={candidate.version}\t"
            f"{candidate.value}"
        )
    collisions = _collisions(candidates)
    if collisions:
        lines.append("")
        lines.append("collisions (same group/name from several distributions):")
        for group, name in collisions:
            owners = sorted(
                {
                    candidate.distribution
                    for candidate in candidates
                    if candidate.group == group and candidate.name == name
                }
            )
            lines.append(f"  {group}/{name}: {', '.join(owners)}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scheme-approval",
        description=(
            "List and approve setuptools_scm version/local scheme entry points."
        ),
    )
    parser.add_argument(
        "--metadata-path",
        action="append",
        default=None,
        help="distribution search path (repeatable; defaults to the environment)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser(
        "list", help="list candidate entry points from metadata (no imports)"
    )
    list_parser.add_argument("--json", action="store_true", dest="as_json")
    list_parser.add_argument(
        "--fail-on-collision",
        action="store_true",
        help="exit non-zero when one name is provided by several distributions",
    )

    build_parser = subparsers.add_parser(
        "build", help="approve an allow list before any candidate module loads"
    )
    build_parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="GROUP:NAME:DISTRIBUTION",
        help="approval rule (repeatable)",
    )
    build_parser.add_argument("--allow-file", help="JSON file of approval rules")
    build_parser.add_argument(
        "--load",
        action="store_true",
        help="import the approved callables after approval succeeds",
    )
    build_parser.add_argument("--json", action="store_true", dest="as_json")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "list":
        candidates = list_candidates(search_path=args.metadata_path)
        if args.as_json:
            print(json.dumps([item.as_dict() for item in candidates], indent=2))
        else:
            print(_render_human(candidates))
        if args.fail_on_collision and _collisions(candidates):
            return 2
        return 0

    rules = parse_allow(args.allow)
    if args.allow_file:
        rules.extend(parse_allow_file(args.allow_file))
    if not rules:
        parser.error("build requires at least one --allow rule or --allow-file")
    try:
        approved = resolve_build(rules, search_path=args.metadata_path)
        if args.load:
            for scheme in approved:
                scheme.load()
    except (SchemeApprovalError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 3
    payload = [
        {
            "rule": scheme.rule.as_dict(),
            "candidate": scheme.candidate.as_dict(),
        }
        for scheme in approved
    ]
    if args.as_json:
        print(json.dumps(payload, indent=2))
    else:
        for scheme in approved:
            candidate = scheme.candidate
            print(
                f"approved {candidate.group}/{candidate.name} from "
                f"{candidate.distribution}=={candidate.version} -> {candidate.value}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
