from __future__ import annotations

import dataclasses
import json
import re
import typing as _t
from collections.abc import Container, Mapping, Sequence
from pathlib import Path

from pip._internal.req import InstallRequirement

from ._compat import canonicalize_name
from .utils import as_tuple, is_pinned_requirement, key_from_ireq

_REQUIREMENT_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+")


@dataclasses.dataclass(frozen=True)
class PatchRequest:
    """A ``--patch`` request together with the parsed requirement."""

    raw: str
    ireq: InstallRequirement

    @property
    def name(self) -> str:
        return key_from_ireq(self.ireq)

    @property
    def marker(self) -> str | None:
        return str(self.ireq.markers) if self.ireq.markers is not None else None


@dataclasses.dataclass(frozen=True)
class PinRecord:
    """A resolved or previously pinned package version."""

    name: str
    version: str
    marker: str | None = None

    @classmethod
    def from_ireq(cls, ireq: InstallRequirement) -> PinRecord:
        if is_pinned_requirement(ireq):
            name, version, _ = as_tuple(ireq)
        else:
            name = key_from_ireq(ireq)
            specifier = next(iter(ireq.specifier), None)
            if specifier is not None:
                version = specifier.version
            elif ireq.link is not None:
                version = ireq.link.url_without_fragment
            else:
                version = "unknown"
        return cls(
            name=name,
            version=version,
            marker=str(ireq.markers) if ireq.markers is not None else None,
        )

    def as_dict(self) -> dict[str, str | None]:
        return {"package": self.name, "version": self.version, "marker": self.marker}


@dataclasses.dataclass(frozen=True)
class PinChange:
    """A package pin which changed between two compiles."""

    package: str
    old_version: str
    new_version: str
    kind: str
    direct: bool

    def as_dict(self) -> dict[str, str | bool]:
        return {
            "package": self.package,
            "from": self.old_version,
            "to": self.new_version,
            "kind": self.kind,
            "direct": self.direct,
        }


@dataclasses.dataclass
class ResolutionConflict:
    """A single cause of an unsatisfiable patch plan."""

    requirement: str
    parent: str | None
    suggestion: str | None = None


@dataclasses.dataclass
class PatchReport:
    """The impact of a patch request on the previous lock file."""

    requested: list[PatchRequest] = dataclasses.field(default_factory=list)
    skipped: list[tuple[str, str]] = dataclasses.field(default_factory=list)
    changes: list[PinChange] = dataclasses.field(default_factory=list)
    unchanged: list[PinRecord] = dataclasses.field(default_factory=list)
    removed: list[PinRecord] = dataclasses.field(default_factory=list)
    added: list[PinRecord] = dataclasses.field(default_factory=list)
    discarded: list[tuple[PinRecord, str]] = dataclasses.field(default_factory=list)
    blockers: list[str] = dataclasses.field(default_factory=list)
    resolution_error: str | None = None
    conflicts: list[ResolutionConflict] = dataclasses.field(default_factory=list)

    @property
    def complete(self) -> bool:
        return not self.blockers and self.resolution_error is None

    def format_human(self, output_file: str, preserved: bool) -> str:
        lines = ["Patch impact report:"]

        for request in self.requested:
            marker = f" (marker: {request.marker})" if request.marker else ""
            lines.append(f"  requested: {request.raw}{marker}")

        for raw, reason in self.skipped:
            lines.append(f"  skipped: {raw} ({reason})")

        if self.changes:
            lines.append("  changed pins:")
            for change in self.changes:
                scope = "direct" if change.direct else "indirect"
                lines.append(
                    f"    {change.package}: {change.old_version} -> "
                    f"{change.new_version} ({change.kind}, {scope})"
                )

        if self.discarded:
            lines.append("  relaxed existing constraints:")
            for pin, reason in self.discarded:
                lines.append(f"    {pin.name}=={pin.version} ({reason})")

        if self.removed:
            lines.append(
                "  removed pins: "
                + ", ".join(f"{pin.name}=={pin.version}" for pin in self.removed)
            )
        if self.added:
            lines.append(
                "  added pins: "
                + ", ".join(f"{pin.name}=={pin.version}" for pin in self.added)
            )

        lines.append(f"  unchanged ({len(self.unchanged)}): {self._unchanged_text()}")

        if self.blockers:
            lines.append("  blocked:")
            for blocker in self.blockers:
                for index, part in enumerate(str(blocker).splitlines()):
                    prefix = "    " if index == 0 else "      "
                    lines.append(f"{prefix}{part}")

        if self.resolution_error:
            lines.append("  resolution error:")
            for index, part in enumerate(self.resolution_error.splitlines()):
                prefix = "    " if index == 0 else "      "
                lines.append(f"{prefix}{part}")

        if self.conflicts:
            lines.append("  conflict causes:")
            for conflict in self.conflicts:
                if conflict.parent is None:
                    lines.append(f"    user requested {conflict.requirement}")
                else:
                    lines.append(
                        f"    {conflict.parent} requires {conflict.requirement}"
                    )
            hints = sorted(
                {
                    conflict.suggestion
                    for conflict in self.conflicts
                    if conflict.suggestion
                }
            )
            for hint in hints:
                lines.append(f"    to proceed: {hint}")

        lines.append(f"  result: {'complete' if self.complete else 'blocked'}")
        if preserved:
            lines.append(f"  existing output preserved: {output_file}")
        return "\n".join(lines)

    def _unchanged_text(self) -> str:
        pins = [f"{pin.name}=={pin.version}" for pin in self.unchanged]
        if not pins:
            return "-"
        if len(pins) <= 25:
            return ", ".join(pins)
        return f"{', '.join(pins[:25])}, ... (+{len(pins) - 25} more)"

    def as_dict(self, output_file: str, preserved: bool) -> dict[str, _t.Any]:
        return {
            "status": "complete" if self.complete else "blocked",
            "output_file": output_file,
            "existing_output_preserved": preserved,
            "requested": [
                {
                    "requirement": request.raw,
                    "normalized": str(request.ireq.req),
                    "marker": request.marker,
                }
                for request in self.requested
            ],
            "skipped": [
                {"requirement": raw, "reason": reason}
                for raw, reason in self.skipped
            ],
            "changed": [change.as_dict() for change in self.changes],
            "unchanged": [pin.as_dict() for pin in self.unchanged],
            "removed": [pin.as_dict() for pin in self.removed],
            "added": [pin.as_dict() for pin in self.added],
            "discarded_constraints": [
                {
                    "package": pin.name,
                    "pin": f"{pin.name}=={pin.version}",
                    "reason": reason,
                }
                for pin, reason in self.discarded
            ],
            "blockers": self.blockers,
            "resolution_error": self.resolution_error,
            "conflicts": [dataclasses.asdict(conflict) for conflict in self.conflicts],
        }


def build_patch_report(
    *,
    requested: Sequence[PatchRequest],
    skipped: Sequence[tuple[str, str]],
    original_pins: Mapping[str, InstallRequirement],
    results: set[InstallRequirement] | None,
    direct_keys: Container[str],
    patch_keys: Container[str],
    approved_keys: Container[str],
    upgrade_keys: Container[str],
    discarded: Sequence[tuple[InstallRequirement, str]] = (),
    blockers: Sequence[str] = (),
    resolution_error: str | None = None,
    conflicts: Sequence[tuple[str, str | None]] = (),
) -> PatchReport:
    """Build an impact report for the requested patch constraints."""
    report = PatchReport(
        requested=list(requested),
        skipped=list(skipped),
        discarded=[(PinRecord.from_ireq(ireq), reason) for ireq, reason in discarded],
        blockers=list(blockers),
        resolution_error=resolution_error,
    )
    blocked_names = {
        request.name for request in requested if request.name not in original_pins
    }

    for requirement, parent in conflicts:
        suggestion = None
        bare_name = _REQUIREMENT_NAME_RE.match(requirement)
        requirement_name = (
            canonicalize_name(bare_name.group(0)) if bare_name else requirement
        )
        if parent is not None and parent.split("==")[0] not in approved_keys:
            suggestion = (
                f"pass --patch-allow {parent.split('==')[0]} if moving that "
                "package is acceptable"
            )
        elif requirement_name in blocked_names:
            suggestion = (
                "the package does not appear in the resolved graph; check the "
                "input file and environment markers"
            )
        elif parent is None:
            suggestion = (
                f"the request {requirement} cannot be met by the available "
                "versions"
            )
        report.conflicts.append(
            ResolutionConflict(
                requirement=requirement,
                parent=parent,
                suggestion=suggestion,
            )
        )

    if results is None:
        # Resolution failed. Do not describe a partial result as if it had been
        # written; the caller is required to preserve the existing output file.
        report.unchanged = sorted(
            (PinRecord.from_ireq(ireq) for ireq in original_pins.values()),
            key=lambda pin: pin.name,
        )
        if not report.blockers and not report.skipped:
            report.blockers.append(
                "resolution failed before a result could be produced"
            )
        return report

    result_by_key = {key_from_ireq(ireq): ireq for ireq in results}

    for key, old_ireq in sorted(original_pins.items()):
        old = PinRecord.from_ireq(old_ireq)
        new_ireq = result_by_key.get(key)
        if new_ireq is None:
            # A pin which is no longer reachable simply drops out of the graph.
            # This is ordinary pip-compile behavior and is reported, not gated.
            report.removed.append(old)
            continue

        new = PinRecord.from_ireq(new_ireq)
        if new.version == old.version:
            report.unchanged.append(new)
            continue

        if key in patch_keys:
            kind = "patch target"
        elif key in upgrade_keys:
            kind = "upgrade-package"
        elif key in approved_keys:
            kind = "approved"
        else:
            report.blockers.append(
                f"{old.name}: {old.version} -> {new.version} would change a locked "
                f"package; approve it with --patch-allow {old.name}"
            )
            kind = "unapproved"

        report.changes.append(
            PinChange(
                package=old.name,
                old_version=old.version,
                new_version=new.version,
                kind=kind,
                direct=key in direct_keys,
            )
        )
        if kind in {"approved", "upgrade-package"} and old.name not in {
            pin.name for pin, _ in report.discarded
        }:
            report.discarded.append((old, "changed to satisfy --patch"))

    for key, new_ireq in sorted(result_by_key.items()):
        if key in original_pins:
            continue
        report.added.append(PinRecord.from_ireq(new_ireq))

    for request in requested:
        if request.name in result_by_key or request.name in original_pins:
            continue
        report.blockers.append(
            f"patch target {request.raw} is not present in the resolved dependency "
            "graph; check the input file and its markers"
        )

    report.discarded.sort(key=lambda item: item[0].name)
    report.unchanged.sort(key=lambda pin: pin.name)
    report.removed.sort(key=lambda pin: pin.name)
    report.added.sort(key=lambda pin: pin.name)
    report.changes.sort(key=lambda change: change.package)
    return report


def write_patch_report(
    path: Path,
    report: PatchReport,
    *,
    output_file: str,
    preserved: bool,
) -> None:
    """Write a machine readable impact report."""
    path.write_text(
        json.dumps(report.as_dict(output_file, preserved), indent=2) + "\n",
        encoding="utf-8",
    )
