"""Release approval for bundles of builtin schema materials.

Builtin schemas are not just the main ``*.json`` file.  A schema may reference
companion resources (for example ``kubernetes-definitions.json`` for the Drone
CI schema), and those companions are read while validation runs.

Approval therefore has to follow the content which is actually read, not just
the name of the main file.  This module models that as a "material group":

* the main material (the schema file itself), and
* every companion resource reached through external ``$ref`` values.

Each material is identified by the SHA-256 digest of its raw bytes and by its
origin (package resource path or local file path).  A release decision then
compares the whole group against an approval ledger.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.resources
import json
import pathlib
import posixpath
import typing as t
import urllib.parse

MAIN = "main"
COMPANION = "companion"

STATUS_APPROVED = "approved"
STATUS_PENDING = "pending"
STATUS_UNAPPROVED = "unapproved"
STATUS_LOCAL = "local"

APPROVAL_PATH_BUILTIN = "builtin"
APPROVAL_PATH_LOCAL = "local"


class ApprovalManifestError(ValueError):
    pass


def sha256_hex(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _iter_external_refs(schema: t.Any) -> t.Iterator[str]:
    if isinstance(schema, dict):
        ref = schema.get("$ref")
        if isinstance(ref, str) and not ref.startswith("#"):
            yield ref
        for value in schema.values():
            yield from _iter_external_refs(value)
    elif isinstance(schema, list):
        for value in schema:
            yield from _iter_external_refs(value)


def _is_external_url(ref: str) -> bool:
    split = urllib.parse.urlsplit(ref)
    return bool(split.scheme) or bool(split.netloc)


def _ref_path(ref: str) -> str:
    split = urllib.parse.urlsplit(ref)
    path = split.path if (split.scheme or split.netloc) else ref
    return path.split("#", 1)[0].split("?", 1)[0]


def _ref_basename(ref: str) -> str:
    return posixpath.basename(_ref_path(ref))


@dataclasses.dataclass(frozen=True)
class Material:
    role: str
    name: str
    origin: str
    digest: str | None
    referenced_by: str | None = None
    detail: str | None = None

    @property
    def resolved(self) -> bool:
        return self.digest is not None

    def to_dict(self) -> dict[str, t.Any]:
        return {
            "role": self.role,
            "name": self.name,
            "origin": self.origin,
            "sha256": self.digest,
            "referenced_by": self.referenced_by,
            "detail": self.detail,
        }


@dataclasses.dataclass(frozen=True)
class MaterialGroup:
    name: str
    approval_path: str
    main_name: str
    materials: tuple[Material, ...]

    @property
    def main(self) -> Material:
        return self.materials[0]

    @property
    def companions(self) -> tuple[Material, ...]:
        return tuple(m for m in self.materials if m.role == COMPANION)

    @property
    def unresolved(self) -> tuple[Material, ...]:
        return tuple(m for m in self.materials if not m.resolved)

    def to_dict(self) -> dict[str, t.Any]:
        return {
            "group": self.name,
            "approval_path": self.approval_path,
            "main_name": self.main_name,
            "materials": [material.to_dict() for material in self.materials],
        }


class _ResourceRoot:
    """Read companions from an installed package resource tree.

    A package may be installed from a wheel, so the root stays a
    ``Traversable`` instead of a concrete filesystem path.
    """

    def __init__(self, package: str) -> None:
        self.package = package
        self._base = importlib.resources.files(package)

    def read(self, relative_name: str) -> tuple[bytes, str] | None:
        candidate = self._base.joinpath(relative_name)
        try:
            if not candidate.is_file():
                return None
            return candidate.read_bytes(), f"{self.package}/{relative_name}"
        except (FileNotFoundError, ModuleNotFoundError):
            return None


class _FileRoot:
    def __init__(self, directory: pathlib.Path | str) -> None:
        self.directory = pathlib.Path(directory)

    def read(self, relative_name: str) -> tuple[bytes, str] | None:
        candidate = self.directory.joinpath(relative_name)
        try:
            if not candidate.is_file():
                return None
            return candidate.read_bytes(), str(candidate)
        except OSError:
            return None


MaterialRoot = _ResourceRoot | _FileRoot


class _MaterialCollector:
    def __init__(
        self,
        root: MaterialRoot,
        *,
        allow_basename_fallback: bool,
    ) -> None:
        self._root = root
        self._allow_basename_fallback = allow_basename_fallback
        self._materials: list[Material] = []
        self._seen: set[str] = set()

    def _resolve(self, ref: str) -> tuple[bytes, str] | None:
        # URL references are not read from the local/package tree.  The
        # release audit records them as unresolved rather than pretending
        # remote content was confirmed.
        if _is_external_url(ref):
            return None

        path = _ref_path(ref)
        while path.startswith("/"):
            path = path[1:]

        candidates: list[str] = []
        if self._allow_basename_fallback:
            candidates.append(posixpath.basename(path))
        candidates.append(path)

        for candidate in candidates:
            if not candidate:
                continue
            found = self._root.read(candidate)
            if found is not None:
                return found
        return None

    def add(
        self,
        role: str,
        name: str,
        content: bytes,
        origin: str,
        *,
        referenced_by: str | None = None,
    ) -> None:
        material = Material(
            role=role,
            name=name,
            origin=origin,
            digest=sha256_hex(content),
            referenced_by=referenced_by,
        )
        self._materials.append(material)

        try:
            parsed = json.loads(content)
        except ValueError as err:
            self._materials[-1] = dataclasses.replace(
                material, detail=f"could not parse material as JSON: {err}"
            )
            return

        for ref in _iter_external_refs(parsed):
            companion_name = _ref_basename(ref)
            if companion_name in self._seen:
                continue
            self._seen.add(companion_name)

            found = self._resolve(ref)
            if found is None:
                self._materials.append(
                    Material(
                        role=COMPANION,
                        name=companion_name,
                        origin=ref,
                        digest=None,
                        referenced_by=name,
                        detail="referenced companion resource was not found",
                    )
                )
                continue

            companion_bytes, companion_origin = found
            self.add(
                COMPANION,
                companion_name,
                companion_bytes,
                companion_origin,
                referenced_by=name,
            )

    def finish(
        self, group_name: str, approval_path: str, main_name: str
    ) -> MaterialGroup:
        return MaterialGroup(
            name=group_name,
            approval_path=approval_path,
            main_name=main_name,
            materials=tuple(self._materials),
        )


def collect_material_group(
    *,
    group_name: str,
    approval_path: str,
    main_name: str,
    main_content: bytes,
    main_origin: str,
    root: MaterialRoot,
    allow_basename_fallback: bool,
) -> MaterialGroup:
    collector = _MaterialCollector(
        root, allow_basename_fallback=allow_basename_fallback
    )
    collector._seen.add(main_name)
    collector.add(MAIN, main_name, main_content, main_origin)
    return collector.finish(group_name, approval_path, main_name)


@dataclasses.dataclass(frozen=True)
class ApprovalRelease:
    id: str
    materials: dict[str, str]

    def to_dict(self) -> dict[str, t.Any]:
        return {"id": self.id, "materials": dict(self.materials)}


@dataclasses.dataclass
class ApprovalLedger:
    groups: dict[str, list[ApprovalRelease]] = dataclasses.field(default_factory=dict)
    source: str | None = None

    def releases_for(self, group_name: str) -> list[ApprovalRelease]:
        return list(self.groups.get(group_name, ()))

    def to_dict(self) -> dict[str, t.Any]:
        return {
            "source": self.source,
            "groups": {
                group: [release.to_dict() for release in releases]
                for group, releases in self.groups.items()
            },
        }

    @classmethod
    def from_dict(
        cls, data: t.Any, *, source: str | None = None
    ) -> ApprovalLedger:
        if not isinstance(data, dict):
            raise ApprovalManifestError("approval manifest must be a JSON object")
        groups = data.get("groups")
        if not isinstance(groups, dict):
            raise ApprovalManifestError(
                "approval manifest must contain a 'groups' object"
            )

        parsed: dict[str, list[ApprovalRelease]] = {}
        for group_name, group_data in groups.items():
            if not isinstance(group_name, str):
                raise ApprovalManifestError("approval group names must be strings")
            parsed[group_name] = _parse_releases(group_name, group_data)
        return cls(groups=parsed, source=source)

    @classmethod
    def from_path(cls, path: pathlib.Path | str) -> ApprovalLedger:
        path = pathlib.Path(path)
        try:
            with open(path, encoding="utf-8") as fp:
                data = json.load(fp)
        except OSError as err:
            raise ApprovalManifestError(
                f"approval manifest {path} could not be read: {err}"
            ) from err
        except ValueError as err:
            raise ApprovalManifestError(
                f"approval manifest {path} is not valid JSON: {err}"
            ) from err
        return cls.from_dict(data, source=str(path))


def _parse_releases(group_name: str, group_data: t.Any) -> list[ApprovalRelease]:
    if not isinstance(group_data, dict):
        raise ApprovalManifestError(
            f"approval group {group_name!r} must be a JSON object"
        )
    raw_releases = group_data.get("releases", group_data)

    if isinstance(raw_releases, dict):
        items = list(raw_releases.items())
    elif isinstance(raw_releases, list):
        items = []
        for item in raw_releases:
            if not isinstance(item, dict) or "id" not in item:
                raise ApprovalManifestError(
                    f"approval group {group_name!r} has a release without an 'id'"
                )
            items.append((str(item["id"]), item.get("materials")))
    else:
        raise ApprovalManifestError(
            f"approval group {group_name!r} must define 'releases'"
        )

    releases: list[ApprovalRelease] = []
    for release_id, materials in items:
        if not isinstance(materials, dict):
            raise ApprovalManifestError(
                f"release {release_id!r} in group {group_name!r} must define "
                "'materials'"
            )
        parsed_materials: dict[str, str] = {}
        for name, digest in materials.items():
            if not isinstance(name, str) or not isinstance(digest, str):
                raise ApprovalManifestError(
                    f"release {release_id!r} in group {group_name!r} has a "
                    "non-string material entry"
                )
            parsed_materials[name] = digest.strip().lower()
        releases.append(ApprovalRelease(id=str(release_id), materials=parsed_materials))
    return releases


@dataclasses.dataclass(frozen=True)
class MaterialFinding:
    material: Material
    status: str
    approved_releases: tuple[str, ...]

    def to_dict(self) -> dict[str, t.Any]:
        data = self.material.to_dict()
        data["status"] = self.status
        data["approved_releases"] = list(self.approved_releases)
        return data


@dataclasses.dataclass(frozen=True)
class ReleaseDecision:
    group: str
    approval_path: str
    status: str
    materials: tuple[Material, ...]
    findings: tuple[MaterialFinding, ...]
    matched_releases: tuple[str, ...]
    reason: str

    @property
    def release_ready(self) -> bool:
        return self.status == STATUS_APPROVED

    def to_dict(self) -> dict[str, t.Any]:
        return {
            "group": self.group,
            "approval_path": self.approval_path,
            "status": self.status,
            "release_ready": self.release_ready,
            "matched_releases": list(self.matched_releases),
            "reason": self.reason,
            "materials": [finding.to_dict() for finding in self.findings],
        }


def evaluate_group(group: MaterialGroup, ledger: ApprovalLedger) -> ReleaseDecision:
    releases = ledger.releases_for(group.name)
    findings: list[MaterialFinding] = []

    for material in group.materials:
        if not material.resolved:
            findings.append(
                MaterialFinding(
                    material=material, status=STATUS_PENDING, approved_releases=()
                )
            )
            continue
        approved_in = tuple(
            release.id
            for release in releases
            if release.materials.get(material.name) == material.digest
        )
        findings.append(
            MaterialFinding(
                material=material,
                status=STATUS_APPROVED if approved_in else STATUS_UNAPPROVED,
                approved_releases=approved_in,
            )
        )

    if not releases:
        return ReleaseDecision(
            group=group.name,
            approval_path=group.approval_path,
            status=STATUS_UNAPPROVED,
            materials=group.materials,
            findings=tuple(findings),
            matched_releases=(),
            reason=f"no approved release record for group {group.name!r}",
        )

    unresolved = group.unresolved
    if unresolved:
        names = ", ".join(material.name for material in unresolved)
        return ReleaseDecision(
            group=group.name,
            approval_path=group.approval_path,
            status=STATUS_PENDING,
            materials=group.materials,
            findings=tuple(findings),
            matched_releases=(),
            reason=(
                "used companion material(s) could not be read or confirmed: "
                f"{names}"
            ),
        )

    if findings[0].status != STATUS_APPROVED:
        return ReleaseDecision(
            group=group.name,
            approval_path=group.approval_path,
            status=STATUS_UNAPPROVED,
            materials=group.materials,
            findings=tuple(findings),
            matched_releases=(),
            reason=(
                f"main material {group.main_name!r} does not match any approved "
                f"release for group {group.name!r}"
            ),
        )

    unapproved = [f for f in findings if f.status != STATUS_APPROVED]
    if unapproved:
        names = ", ".join(f.material.name for f in unapproved)
        return ReleaseDecision(
            group=group.name,
            approval_path=group.approval_path,
            status=STATUS_PENDING,
            materials=group.materials,
            findings=tuple(findings),
            matched_releases=(),
            reason=(
                "main material is approved, but companion material(s) are not "
                f"part of that approved release: {names}"
            ),
        )

    matched = tuple(
        release.id
        for release in releases
        if all(
            release.materials.get(material.name) == material.digest
            for material in group.materials
        )
    )
    if matched:
        return ReleaseDecision(
            group=group.name,
            approval_path=group.approval_path,
            status=STATUS_APPROVED,
            materials=group.materials,
            findings=tuple(findings),
            matched_releases=matched,
            reason="all used materials match approved release(s): "
            + ", ".join(matched),
        )

    return ReleaseDecision(
        group=group.name,
        approval_path=group.approval_path,
        status=STATUS_PENDING,
        materials=group.materials,
        findings=tuple(findings),
        matched_releases=(),
        reason=(
            "materials are individually approved but do not all belong to one "
            "approved release (main and companion versions are mixed)"
        ),
    )


def local_decision(group: MaterialGroup, ledger: ApprovalLedger) -> ReleaseDecision:
    """Evaluate an independently specified local schema.

    Without an explicit ledger entry for this group, the local schema keeps its
    own approval path: it validates normally, but is never presented as a
    builtin release approval.
    """
    if group.name in ledger.groups:
        return evaluate_group(group, ledger)

    if group.unresolved:
        names = ", ".join(material.name for material in group.unresolved)
        return ReleaseDecision(
            group=group.name,
            approval_path=APPROVAL_PATH_LOCAL,
            status=STATUS_PENDING,
            materials=group.materials,
            findings=tuple(
                MaterialFinding(
                    material=material,
                    status=(
                        STATUS_PENDING if not material.resolved else STATUS_LOCAL
                    ),
                    approved_releases=(),
                )
                for material in group.materials
            ),
            matched_releases=(),
            reason=(
                "local schema references companion material(s) which could not "
                f"be read: {names}"
            ),
        )

    return ReleaseDecision(
        group=group.name,
        approval_path=APPROVAL_PATH_LOCAL,
        status=STATUS_LOCAL,
        materials=group.materials,
        findings=tuple(
            MaterialFinding(
                material=material,
                status=STATUS_LOCAL,
                approved_releases=(),
            )
            for material in group.materials
        ),
        matched_releases=(),
        reason=(
            "local schema is validated through its own approval path and is not "
            "covered by the builtin release ledger"
        ),
    )


def sidecar_ledger(
    *,
    group_name: str,
    material_names: t.Iterable[str],
    read_sidecar: t.Callable[[str], str | None],
) -> ApprovalLedger:
    """Build a ledger from bundled ``sha256`` sidecar files.

    Sidecars only cover the materials they were written for.  Anything the
    sidecar does not cover has no approved version and must not be treated as
    approved.
    """
    materials: dict[str, str] = {}
    for name in material_names:
        digest = read_sidecar(name)
        if digest is not None:
            materials[name] = digest.strip().lower()

    if not materials:
        return ApprovalLedger()
    return ApprovalLedger(
        groups={group_name: [ApprovalRelease(id="vendored", materials=materials)]},
        source="bundled sha256 sidecar",
    )


def resource_root(package: str) -> _ResourceRoot:
    return _ResourceRoot(package)


def file_root(directory: pathlib.Path | str) -> _FileRoot:
    return _FileRoot(directory)
