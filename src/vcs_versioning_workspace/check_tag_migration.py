"""Decide a tag-format switch from the Git tags, not from the version string.

Two product lines share this repository but release under separate tag
prefixes.  Moving a project from its old tag spelling (``v9.2.2``) to the new
one (``setuptools-scm-v9.2.2``) looks safe whenever both spellings format to
the same version -- and the formatted version is exactly the wrong evidence.
``git describe`` picks the reachable tag nearest by commit count.  A foreign
line's tag can sit closer to ``HEAD``, and a re-tag can land on a later commit
than the old baseline; either way the generated version can stay ``9.2.2``
while the baseline -- and with it every later ``devN`` count -- has moved.

This module reports what each configuration actually resolves in Git:

* the raw tag ``git describe`` selected,
* its commit,
* the distance (commits since that tag),
* the version formatted at that distance, for reference only.

A switch is ``safe`` only when the old and new configurations select the
*same baseline commit* at the same distance, with each tag being that line's
own spelling.  A nearer foreign tag is reported as its own fact: it is what
any configuration that loses its prefix filter would silently select.

A maintenance line whose checked-out commit predates the migration cannot
have new-format tags yet.  :func:`maintenance` re-derives the artifact's
version from the old tag at the *distance recorded when the artifact was
built* -- passed in with ``--shipped-distance`` -- using the respelled tag.
Rebuilding the same commit therefore yields the same version; the current
``HEAD`` distance is only reported, since a maintenance branch legitimately
advances past its release tag.

The selected tag and distance come from the same ``git describe`` command
setuptools-scm runs; the version is rendered by the library.  A release job
can gate on this exit status instead of on the built artifact's version.

API::

    check_tag_migration(Assessment, assess, maintenance, resolve)

CLI::

    uv run check-tag-migration --repo . --new-prefix setuptools-scm-v
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import warnings
from dataclasses import dataclass, field
from pathlib import Path

from vcs_versioning import Configuration, TagConfiguration
from vcs_versioning._backends._git import run_git as _run_git
from vcs_versioning._scm_version import meta, tag_to_version
from vcs_versioning._version_schemes import format_version

DEFAULT_REGEX = TagConfiguration().regex.pattern
"""The tag regex setuptools-scm uses when a project configures none."""

SAFE = "safe"
MIGRATED = "migrated"
BLOCKED = "blocked"
INCOMPLETE = "incomplete"

PASSING = frozenset({SAFE, MIGRATED})


@dataclass(frozen=True)
class TagFormat:
    """How one product line spells its release tags."""

    label: str
    prefix: str
    regex: str = DEFAULT_REGEX

    @property
    def describe_glob(self) -> str:
        """The permissive ``--match`` glob setuptools-scm builds for this prefix."""
        return f"{self.prefix}*[0-9]*"

    def owns(self, tag: str) -> bool:
        """Whether *tag* is this line's spelling of a version tag.

        The prefix must be present *and* the remainder must begin with an
        optional ``v`` followed by a digit.  Requiring a digit immediately is
        what separates namespaces: ``v1.2.3`` and ``vcs-versioning-v1.2.3``
        share their first character, and the default regex happily accepts
        the latter's dashed prefix, so matching the regex alone would call
        another line's tag ours.
        """
        if not tag.startswith(self.prefix):
            return False
        return re.match(r"[vV]?\d", tag[len(self.prefix) :]) is not None

    def belongs(self, tag: str | None) -> bool:
        return tag is not None and self.owns(tag)

    def strip(self, tag: str) -> str | None:
        """``tag`` without this line's prefix, or ``None`` if it is foreign."""
        return tag[len(self.prefix) :] if self.owns(tag) else None


@dataclass
class Resolution:
    """What one configuration resolved in the repository at ``HEAD``."""

    label: str
    prefix: str
    match: str
    tag: str | None = None
    commit: str | None = None
    distance: int | None = None
    base_version: str | None = None
    version: str | None = None
    exact: bool = False
    belongs: bool = False
    error: str | None = None

    @property
    def found(self) -> bool:
        return self.tag is not None and self.error is None

    def as_dict(self) -> dict[str, object]:
        return {
            "prefix": self.prefix,
            "match": self.match,
            "tag": self.tag,
            "commit": self.commit,
            "distance": self.distance,
            "base_version": self.base_version,
            "version": self.version,
            "exact": self.exact,
            "belongs": self.belongs,
            "error": self.error,
        }


@dataclass
class Assessment:
    """Old/new comparison plus the operator instructions it implies."""

    old: Resolution
    new: Resolution
    nearest: Resolution
    verdict: str
    mode: str = "compare"
    reasons: list[str] = field(default_factory=list)
    go_live: list[str] = field(default_factory=list)
    rollback: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "mode": self.mode,
            "verdict": self.verdict,
            "reasons": self.reasons,
            "old_line": self.old.as_dict(),
            "new_line": self.new.as_dict(),
            "nearest_reachable_tag": self.nearest.as_dict(),
            "go_live": self.go_live,
            "rollback": self.rollback,
        }


_DESCRIBE_SUFFIX = re.compile(r"^(?P<tag>.+)-(?P<distance>\d+)-g(?P<node>[0-9a-f]+)$")


def _describe(repo: Path, match: str) -> str | None:
    """Raw ``git describe`` output for *match*, or ``None`` when nothing matches."""
    result = _run_git(
        ["describe", "--tags", "--long", "--abbrev=40", "--match", match], repo
    )
    return result.stdout.strip() or None


def _split_describe(output: str) -> tuple[str, int]:
    """Split ``<tag>-<distance>-g<node>``; a bare tag has distance 0."""
    if match := _DESCRIBE_SUFFIX.match(output):
        return match["tag"], int(match["distance"])
    return output, 0


def _commit_of(repo: Path, tag: str) -> str | None:
    result = _run_git(["rev-parse", f"{tag}^{{commit}}"], repo)
    return result.stdout.strip() or None


def _config(
    repo: Path,
    fmt: TagFormat,
    *,
    version_scheme: str,
    fallback_version: str | None = None,
    describe_match: str | None = None,
) -> Configuration:
    config = Configuration(
        relative_to=str(repo / "pyproject.toml"),
        root=".",
        tag=TagConfiguration(prefix=fmt.prefix, regex=re.compile(fmt.regex)),
        version_scheme=version_scheme,
        local_scheme="no-local-version",
        fallback_version=fallback_version,
    )
    if describe_match is not None:
        config.scm.git.describe_command = [
            "git",
            "describe",
            "--dirty",
            "--tags",
            "--long",
            "--abbrev=40",
            "--match",
            describe_match,
        ]
    return config


def _format_tag(repo: Path, tag: str, fmt: TagFormat) -> str | None:
    """The base version a tag parses to, independent of distance."""
    config = Configuration(
        relative_to=str(repo / "pyproject.toml"),
        root=".",
        tag=TagConfiguration(prefix=fmt.prefix, regex=re.compile(fmt.regex)),
        project_path="",
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            parsed = tag_to_version(tag, config)
        except ValueError:
            return None
    return None if parsed is None else str(parsed)


def resolve(
    repo: Path,
    fmt: TagFormat,
    *,
    version_scheme: str = "guess-next-dev",
    fallback_version: str | None = None,
    match: str | None = None,
) -> Resolution:
    """Describe *repo* with *fmt* and format the version at that distance.

    *match* overrides the ``--match`` pattern; the default is the glob
    setuptools-scm derives from the prefix.
    """
    pattern = fmt.describe_glob if match is None else match
    resolution = Resolution(label=fmt.label, prefix=fmt.prefix, match=pattern)
    if pattern == "":
        resolution.error = "no describe match pattern"
        return resolution

    output = _describe(repo, pattern)
    if output is None:
        resolution.error = f"no reachable tag matches {pattern!r}"
        return resolution

    tag, distance = _split_describe(output)
    resolution.tag = tag
    resolution.distance = distance
    resolution.commit = _commit_of(repo, tag)
    resolution.belongs = fmt.belongs(tag)
    resolution.base_version = _format_tag(repo, tag, fmt)

    config = _config(
        repo,
        fmt,
        version_scheme=version_scheme,
        fallback_version=fallback_version,
        describe_match=pattern,
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            resolution.version = format_version(
                meta(tag, distance=distance, config=config)
            )
            resolution.exact = distance == 0
        except (ValueError, TypeError) as exc:
            resolution.error = f"tag {tag!r} does not format: {exc}"
    return resolution


def _unfiltered() -> TagFormat:
    """The format a configuration without prefix filtering resolves with."""
    return TagFormat(label="unfiltered", prefix="")


def _foreign_to_both(tag: str | None, old: TagFormat, new: TagFormat) -> bool:
    """Whether *tag* belongs to neither product line.

    The unfiltered format accepts anything, so ownership has to be decided by
    the two lines' own spellings: that is exactly the tag an unfiltered
    ``git describe`` can reach without it being either line's release.
    """
    return tag is not None and not (old.belongs(tag) or new.belongs(tag))


def assess(
    repo: Path,
    old: TagFormat,
    new: TagFormat,
    *,
    version_scheme: str = "guess-next-dev",
    fallback_version: str | None = None,
    old_match: str | None = None,
    new_match: str | None = None,
) -> Assessment:
    """Compare what *old* and *new* resolve at ``HEAD`` and judge the switch.

    *old_match* / *new_match* override the ``--match`` pattern for that line;
    the defaults are the globs setuptools-scm derives from each prefix.
    """
    old_res = resolve(
        repo,
        old,
        version_scheme=version_scheme,
        fallback_version=fallback_version,
        match=old_match if old_match is not None else old.describe_glob,
    )
    new_res = resolve(
        repo,
        new,
        version_scheme=version_scheme,
        fallback_version=fallback_version,
        match=new_match if new_match is not None else new.describe_glob,
    )
    nearest_res = resolve(
        repo,
        _unfiltered(),
        version_scheme=version_scheme,
        fallback_version=fallback_version,
        match="*[0-9]*",
    )

    reasons: list[str] = []
    if not old_res.found and new_res.found and new_res.belongs:
        # The migration is already complete: only new-format tags are
        # reachable.  There is no old baseline left to compare against, and a
        # release job on such a history must keep working.
        verdict = MIGRATED
        reasons.append(
            f"no {old.label} tag is reachable; the migration is already complete"
        )
    elif not (old_res.found and new_res.found):
        verdict = INCOMPLETE
        reasons.append("one line matched no tag; nothing to compare")
    elif not old_res.belongs:
        verdict = BLOCKED
        reasons.append(
            f"the old configuration selected {old_res.tag!r}, which is not an"
            f" {old.label} tag; its prefix or pattern is too wide for this"
            " repository"
        )
    elif not new_res.belongs:
        verdict = BLOCKED
        reasons.append(
            f"the new configuration selected {new_res.tag!r}, which is not a"
            f" {new.label} tag; its prefix or pattern is too wide"
        )
    elif new_res.commit != old_res.commit:
        verdict = BLOCKED
        reasons.append(
            f"the new tag is on commit {new_res.commit}, the old baseline on"
            f" {old_res.commit}; switching would move the baseline, not just"
            " respell it"
        )
    elif new_res.distance != old_res.distance:
        verdict = BLOCKED
        reasons.append(
            f"distance differs ({old_res.distance} -> {new_res.distance}) even"
            " though the baseline commit is shared"
        )
    elif new_res.base_version != old_res.base_version:
        verdict = BLOCKED
        reasons.append(
            f"the tags format to different base versions"
            f" ({old_res.base_version!r} vs {new_res.base_version!r})"
        )
    else:
        verdict = SAFE

    nearest_foreign = _foreign_to_both(nearest_res.tag, old, new)
    nearest_res.belongs = not nearest_foreign
    foreign = nearest_res if nearest_foreign else None
    if (
        foreign is not None
        and old_res.distance is not None
        and foreign.distance is not None
        and foreign.distance < old_res.distance
    ):
        reasons.append(
            f"the nearest reachable tag is {foreign.tag!r} at distance"
            f" {foreign.distance}, closer than {old_res.tag!r} at"
            f" {old_res.distance}; any configuration that loses its prefix"
            f" filter selects it and still reports {foreign.base_version}"
        )

    return Assessment(
        old=old_res,
        new=new_res,
        nearest=nearest_res,
        verdict=verdict,
        reasons=reasons,
        go_live=_go_live(new_res, foreign),
        rollback=_rollback(old, new),
    )


def maintenance(
    repo: Path,
    old: TagFormat,
    new: TagFormat,
    *,
    version_scheme: str = "guess-next-dev",
    fallback_version: str | None = None,
    old_match: str | None = None,
    shipped_distance: int | None = None,
    shipped_version: str | None = None,
) -> Assessment:
    """Reproduce the shipped version on a commit that predates the migration.

    The new-format tag cannot exist on such a commit, so both spellings cannot
    be resolved.  Instead, take the version part of the old tag and put the new
    prefix in front of it: that is the tag later commits will carry.  Rendering
    it under the new configuration, at the old distance, must reproduce the
    version the old line already shipped -- byte for byte.  A maintenance
    branch stays releaseable on its own commit without adopting new tags it
    cannot contain.
    """
    old_res = resolve(
        repo,
        old,
        version_scheme=version_scheme,
        fallback_version=fallback_version,
        match=old_match if old_match is not None else old.describe_glob,
    )

    def cannot(verdict: str, reason: str) -> Assessment:
        return Assessment(
            old_res,
            Resolution(
                label=new.label,
                prefix=new.prefix,
                match=new.describe_glob,
                error=reason,
            ),
            old_res,
            verdict,
            mode="maintenance",
            reasons=[reason],
            rollback=_rollback(old, new),
        )

    if not old_res.found:
        return cannot(INCOMPLETE, "the old line matched no tag on this commit")
    if not old_res.belongs:
        return cannot(
            BLOCKED,
            f"the old configuration selected {old_res.tag!r}, not an"
            f" {old.label} tag",
        )

    assert old_res.tag is not None
    version_part = old_res.tag[len(old.prefix) :]
    respelled_tag = f"{new.prefix}{version_part}"

    if not new.owns(respelled_tag):
        return cannot(
            BLOCKED,
            f"{old_res.tag!r} cannot be respelled as {new.prefix!r}<version>;"
            " the new regex does not accept the remainder",
        )

    config = _config(
        repo,
        new,
        version_scheme=version_scheme,
        fallback_version=fallback_version,
        describe_match=new.describe_glob,
    )
    # The artifact version is defined at the distance it was built at, not at
    # HEAD: a maintenance branch advances past its release tag by design.
    if shipped_distance is None and old_res.distance not in (None, 0):
        return cannot(
            BLOCKED,
            f"the old tag is {old_res.distance} commits behind HEAD, so the"
            " shipped artifact was built at a distance this run cannot know;"
            " pass --shipped-distance (and ideally --shipped-version) to"
            " rebuild it",
        )
    distance = 0 if shipped_distance is None else shipped_distance
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            respelled_version = format_version(
                meta(respelled_tag, distance=distance, config=config)
            )
        except (ValueError, TypeError) as exc:
            return cannot(
                BLOCKED, f"respelled tag {respelled_tag!r} does not format: {exc}"
            )

    respelled = Resolution(
        label=new.label,
        prefix=new.prefix,
        match=new.describe_glob,
        tag=respelled_tag,
        commit=old_res.commit,
        distance=distance,
        base_version=old_res.base_version,
        version=respelled_version,
        exact=distance == 0,
        belongs=True,
    )

    # Without a stated artifact version, the only self-consistent expectation
    # is the version at the same distance -- which is what the respelling
    # computes.  That catches a prefix whose regex extracts a different version.
    expected = (
        shipped_version
        if shipped_version is not None
        else _version_at(old_res.tag, old, repo, distance, version_scheme)
    )
    if respelled_version != expected:
        return Assessment(
            old_res,
            respelled,
            old_res,
            BLOCKED,
            mode="maintenance",
            reasons=[
                f"respelled version {respelled_version!r} differs from the"
                f" shipped version {expected!r} at distance {distance}"
            ],
            rollback=_rollback(old, new),
        )

    reasons = [
        f"respelling {old_res.tag!r} as {respelled.tag!r} at distance"
        f" {distance} reproduces the shipped version {expected!r}"
    ]
    if shipped_distance is None and old_res.distance == 0:
        reasons.append(
            "no --shipped-distance given; only valid because the old tag is"
            " exact, where the version does not depend on the distance"
        )
    return Assessment(
        old_res,
        respelled,
        old_res,
        SAFE,
        mode="maintenance",
        reasons=reasons,
        go_live=_go_live(respelled, None),
        rollback=_rollback(old, new),
    )


def _version_at(
    tag: str,
    fmt: TagFormat,
    repo: Path,
    distance: int,
    version_scheme: str,
) -> str:
    """Version *tag* formats to at *distance* under *fmt*."""
    config = _config(
        repo, fmt, version_scheme=version_scheme, describe_match=fmt.describe_glob
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return format_version(meta(tag, distance=distance, config=config))


def _go_live(new: Resolution, foreign: Resolution | None) -> list[str]:
    checks = [
        f"confirm `git describe --tags --long --match {new.match!r}` names"
        f" {new.tag!r} at distance {new.distance}",
        f"confirm {new.tag!r} sits on the old baseline commit {new.commit}",
        "build from that exact commit and check the artifact version equals"
        f" the intended release ({new.base_version})",
    ]
    if foreign is not None and foreign.tag is not None:
        checks.append(
            f"keep the baseline tag separate from {foreign.tag!r}"
            f" ({foreign.distance} commits nearer); it already formats to"
            f" {foreign.base_version}, so a version-only comparison cannot"
            " distinguish the two"
        )
    return checks


def _rollback(old: TagFormat, new: TagFormat) -> list[str]:
    return [
        f"restore tag.prefix = {old.prefix!r} (and the old tag.regex /"
        " scm.git.describe_command) in the project's pyproject.toml",
        f"delete the misplaced tag: `git tag -d {new.prefix}<version>` and"
        " push the deletion",
        "re-tag the old baseline commit:"
        f" `git tag {new.prefix}<version> <baseline commit>` and push it",
        "re-run this check and switch only after a SAFE verdict",
    ]


def render(
    assessment: Assessment, *, repo: Path, old: TagFormat, new: TagFormat
) -> str:
    """Plain text: the evidence first, then the verdict and the actions."""

    def describe(label: str, res: Resolution) -> str:
        if res.found:
            evidence = (
                f"tag={res.tag!r} commit={_short(res.commit)}"
                f" distance={res.distance} base={res.base_version!r}"
                f" version={res.version!r}"
            )
        else:
            evidence = f"(nothing) error={res.error!r}"
        ownership = "own" if res.belongs else "foreign"
        return f"  {label:<12} {evidence} [{ownership}]"

    if assessment.mode == "maintenance":
        heading = (
            f"tag-format respelling for a pre-migration commit:"
            f" {old.prefix!r} -> {new.prefix!r} at {repo}"
        )
        new_label = "respelled"
    else:
        heading = f"tag-format switch: {old.prefix!r} -> {new.prefix!r} at {repo}"
        new_label = "new line"
    lines = [
        heading,
        describe("old line", assessment.old),
        describe(new_label, assessment.new),
        describe("nearest tag", assessment.nearest),
        "",
        f"verdict: {assessment.verdict.upper()}",
    ]
    lines.extend(f"  - {reason}" for reason in assessment.reasons)
    if assessment.verdict in PASSING:
        lines.append("go-live checks:")
        lines.extend(f"  - {check}" for check in assessment.go_live)
    else:
        lines.append("rollback / repair:")
        lines.extend(f"  - {step}" for step in assessment.rollback)
    return "\n".join(lines)


def _short(commit: str | None) -> str:
    return commit[:12] if commit else "-"


def _format(label: str, prefix: str, regex: str | None) -> TagFormat:
    return TagFormat(label=label, prefix=prefix, regex=regex or DEFAULT_REGEX)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="check-tag-migration",
        description="Gate a tag-format switch on the actual Git baseline tag"
        " and commit distance, not on the formatted version.",
    )
    parser.add_argument("-r", "--repo", type=Path, default=Path("."))
    parser.add_argument("--old-prefix", default="v")
    parser.add_argument(
        "--new-prefix",
        required=True,
        help="prefix the switch would adopt, e.g. setuptools-scm-v",
    )
    parser.add_argument("--old-regex", default=None)
    parser.add_argument("--new-regex", default=None)
    parser.add_argument(
        "--old-match",
        default=None,
        help="git describe --match pattern for the old line; default is"
        " derived from --old-prefix",
    )
    parser.add_argument(
        "--new-match",
        default=None,
        help="git describe --match pattern for the new line; default is"
        " derived from --new-prefix",
    )
    parser.add_argument("--version-scheme", default="guess-next-dev")
    parser.add_argument("--fallback-version", default=None)
    parser.add_argument(
        "--shipped-distance",
        type=int,
        default=None,
        help="the distance the shipped artifact was built at; required with"
        " --before-migration once the maintenance branch has advanced past"
        " its release tag",
    )
    parser.add_argument(
        "--shipped-version",
        default=None,
        help="the version string of the existing artifact, to confirm against",
    )
    parser.add_argument(
        "--before-migration",
        action="store_true",
        help="the checked-out commit predates the new tags; reproduce the old"
        " artifact from the old tag instead of comparing two resolutions",
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    old = _format("old", args.old_prefix, args.old_regex)
    new = _format("new", args.new_prefix, args.new_regex)
    run = maintenance if args.before_migration else assess
    assessment = run(
        args.repo,
        old,
        new,
        version_scheme=args.version_scheme,
        fallback_version=args.fallback_version,
        old_match=args.old_match,
        **(
            {
                "shipped_distance": args.shipped_distance,
                "shipped_version": args.shipped_version,
            }
            if args.before_migration
            else {}
        ),
    )

    if args.json:
        json.dump(
            {"repo": str(args.repo), **assessment.as_dict()}, sys.stdout, indent=2
        )
        print()
    else:
        print(render(assessment, repo=args.repo, old=old, new=new))

    return 0 if assessment.verdict in PASSING else 1


if __name__ == "__main__":
    raise SystemExit(main())
