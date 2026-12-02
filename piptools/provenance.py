from __future__ import annotations

import dataclasses
import json
import os
import pathlib
import re
import typing as _t
from collections.abc import Iterable, Iterator, Mapping

from pip._internal.req import InstallRequirement
from pip._vendor.packaging.markers import Marker, default_environment

from ._compat import canonicalize_name
from .utils import format_requirement, key_from_ireq, strip_extras

PROVENANCE_FORMAT_VERSION = 1
RECEIPT_PREFIX = "# source receipt: "

_LINE_SUFFIX_RE = re.compile(r" \(line (\d+)\)$")
_REQUIREMENT_PREFIX_RE = re.compile(r"^-[rc] +")


@dataclasses.dataclass(frozen=True)
class SourceDecl:
    """A source declaration which produced (or could have produced) a pin.

    ``active`` records whether its marker matched the environment in which the
    compile happened.  An inactive declaration is never accepted as support for
    a pin; it is recorded under ``not_applicable`` instead.
    """

    declaration: str
    origin: str
    path: str | None
    constraint: bool
    active: bool
    markers: str | None = None

    def as_dict(self) -> dict[str, _t.Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class Edge:
    """A dependency edge that was actually traversed during resolution."""

    parent: str
    parent_version: str | None
    requirement: str
    markers: str | None
    applicable: bool

    def as_dict(self) -> dict[str, _t.Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class CandidateOrigin:
    """Where the selected distribution came from.

    ``candidate_urls`` lists every file the index offered for the selected
    version, so a reviewer can check which candidate the pin was chosen from
    without network access.
    """

    project: str
    version: str
    url: str | None
    hash: str | None
    editable: bool
    source: str
    candidate_urls: tuple[dict[str, _t.Any], ...] = ()

    def as_dict(self) -> dict[str, _t.Any]:
        data = dataclasses.asdict(self)
        data["candidate_urls"] = [dict(item) for item in self.candidate_urls]
        return data


@dataclasses.dataclass
class ProvenanceRecord:
    command: str
    output: str | None = None
    provenance_path: str | None = None
    environment: dict[str, str] = dataclasses.field(default_factory=dict)
    sources: dict[str, list[SourceDecl]] = dataclasses.field(default_factory=dict)
    edges: dict[str, list[Edge]] = dataclasses.field(default_factory=dict)
    candidates: dict[str, CandidateOrigin] = dataclasses.field(default_factory=dict)
    pins: dict[str, str] = dataclasses.field(default_factory=dict)
    hashes: dict[str, list[str]] = dataclasses.field(default_factory=dict)
    not_applicable: dict[str, list[SourceDecl]] = dataclasses.field(
        default_factory=dict
    )
    prior_lock: dict[str, _t.Any] = dataclasses.field(default_factory=dict)
    root_declarations: list[SourceDecl] = dataclasses.field(default_factory=list)
    missing: list[dict[str, _t.Any]] = dataclasses.field(default_factory=list)

    def add_source_decl(self, project: str, decl: SourceDecl) -> None:
        project = strip_extras(canonicalize_name(project))
        bucket = self.sources if decl.active else self.not_applicable
        _append_unique(bucket.setdefault(project, []), decl)

    def add_not_applicable_decl(self, project: str, decl: SourceDecl) -> None:
        """Record a declaration which cannot support any pin."""
        project = strip_extras(canonicalize_name(project))
        decl = dataclasses.replace(decl, active=False)
        _append_unique(self.not_applicable.setdefault(project, []), decl)

    def add_root_decl(self, decl: SourceDecl, project: str | None = None) -> None:
        if project is None:
            name = _name_from_declaration(decl.declaration)
        else:
            name = project
        self.root_declarations.append(decl)
        self.add_source_decl(name, decl)

    def add_edge(self, project: str, edge: Edge) -> None:
        project = strip_extras(canonicalize_name(project))
        _append_unique(self.edges.setdefault(project, []), edge)

    def add_candidate(self, candidate: CandidateOrigin) -> None:
        project = strip_extras(canonicalize_name(candidate.project))
        self.candidates[project] = dataclasses.replace(candidate, project=project)

    def mark_missing(
        self,
        kind: str,
        reason: str,
        *,
        project: str | None = None,
        path: str | None = None,
    ) -> None:
        entry: dict[str, _t.Any] = {"kind": kind, "reason": reason}
        if project is not None:
            entry["project"] = strip_extras(canonicalize_name(project))
        if path is not None:
            entry["path"] = path
        if entry not in self.missing:
            self.missing.append(entry)

    def as_dict(self) -> dict[str, _t.Any]:
        return {
            "format": PROVENANCE_FORMAT_VERSION,
            "command": self.command,
            "output": self.output,
            "provenance_path": self.provenance_path,
            "environment": dict(sorted(self.environment.items())),
            "sources": {
                name: [decl.as_dict() for decl in _sorted_decls(decls)]
                for name, decls in sorted(self.sources.items())
            },
            "edges": {
                name: [edge.as_dict() for edge in _sorted_edges(edges)]
                for name, edges in sorted(self.edges.items())
            },
            "candidates": {
                name: origin.as_dict()
                for name, origin in sorted(self.candidates.items())
            },
            "pins": dict(sorted(self.pins.items())),
            "hashes": {
                name: sorted(values) for name, values in sorted(self.hashes.items())
            },
            "not_applicable": {
                name: [decl.as_dict() for decl in _sorted_decls(decls)]
                for name, decls in sorted(self.not_applicable.items())
            },
            "prior_lock": self.prior_lock,
            "root_declarations": [
                decl.as_dict() for decl in _sorted_decls(self.root_declarations)
            ],
            "missing": _sort_missing(self.missing),
        }

    def dumps(self) -> str:
        return json.dumps(self.as_dict(), indent=2, sort_keys=False) + "\n"

    def write(self, path: str | os.PathLike[str]) -> None:
        path = pathlib.Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.dumps(), encoding="utf-8")


def _sort_missing(missing: Iterable[dict[str, _t.Any]]) -> list[dict[str, _t.Any]]:
    return sorted(
        missing,
        key=lambda item: (
            str(item.get("kind", "")),
            str(item.get("project", "")),
            str(item.get("path", "")),
            str(item.get("reason", "")),
        ),
    )


def _append_unique(lst: list[_t.Any], value: _t.Any) -> None:
    if value not in lst:
        lst.append(value)


def _sorted_decls(decls: Iterable[SourceDecl]) -> list[SourceDecl]:
    return sorted(
        decls,
        key=lambda decl: (
            decl.origin,
            decl.declaration,
            decl.markers or "",
            decl.constraint,
            decl.active,
        ),
    )


def _sorted_edges(edges: Iterable[Edge]) -> list[Edge]:
    return sorted(
        edges,
        key=lambda edge: (
            edge.parent,
            edge.parent_version or "",
            edge.requirement,
            edge.markers or "",
            edge.applicable,
        ),
    )


def source_decl_from_ireq(
    ireq: InstallRequirement, *, active: bool = True
) -> SourceDecl:
    origin = origin_from_ireq(ireq)
    return SourceDecl(
        declaration=str(ireq.req) if ireq.req is not None else str(ireq),
        origin=origin,
        path=origin_path(origin),
        constraint=bool(ireq.constraint),
        active=active,
        markers=str(ireq.markers) if ireq.markers else None,
    )


def origin_from_ireq(ireq: InstallRequirement) -> str:
    comes_from = ireq.comes_from
    if isinstance(comes_from, str):
        return comes_from
    if comes_from is not None:
        return str(key_from_ireq(comes_from))
    return "<unknown>"


def origin_path(origin: str) -> str | None:
    """Return the local file path encoded in a ``comes_from`` origin, if any."""
    if not origin or origin == "<unknown>":
        return None

    match = _REQUIREMENT_PREFIX_RE.match(origin)
    if match:
        candidate = origin[match.end() :]
        # ``-r path (line N)`` / ``-c path (line N)``
        candidate = _LINE_SUFFIX_RE.sub("", candidate)
    else:
        match = re.search(r"\(([^()]+)\)\s*$", origin)
        if match is None:
            return None
        candidate = match.group(1)

    # Build-system origins look like ``pkg (pyproject.toml::...)``.
    candidate = candidate.split("::", 1)[0].strip()
    if not candidate or "://" in candidate:
        return None
    if candidate.startswith(("http:", "https:", "file:")):
        return None

    return os.path.abspath(os.path.expanduser(candidate))


def _name_from_declaration(declaration: str) -> str:
    name = re.split(r"[<>=!~;\[(@ ]", declaration.strip(), maxsplit=1)[0]
    return strip_extras(canonicalize_name(name))


def strip_marker(declaration: str) -> str:
    return declaration.split(";", 1)[0].strip()


def project_from_requirement(requirement: str) -> str:
    if " @ " in requirement:
        name = requirement.split(" @ ", 1)[0]
    else:
        name = re.split(r"[<>=!~;\[@ ]", requirement.strip(), maxsplit=1)[0]
    return strip_extras(canonicalize_name(name))


def markers_apply(markers: str | None) -> bool:
    if not markers:
        return True
    try:
        return bool(Marker(markers).evaluate({"extra": ""}))
    except Exception:  # pragma: no cover - unknown marker syntax is not support
        return False


def marker_environment() -> dict[str, str]:
    env = default_environment()
    keys = (
        "python_version",
        "python_full_version",
        "implementation_name",
        "sys_platform",
        "platform_system",
        "platform_machine",
    )
    return {key: env[key] for key in keys}


def receipt_path_for_output(output_path: str | os.PathLike[str]) -> pathlib.Path:
    """Return the default sidecar provenance path for a compiled lock file."""
    path = pathlib.Path(output_path)
    return path.with_name(path.name + ".provenance.json")


def receipt_line(path: str | os.PathLike[str]) -> str:
    return RECEIPT_PREFIX + str(path)


def parse_receipt_line(line: str) -> str | None:
    stripped = line.strip()
    if not stripped.startswith(RECEIPT_PREFIX):
        return None
    return stripped[len(RECEIPT_PREFIX) :].strip() or None


def read_declared_receipt(path: str | os.PathLike[str]) -> str | None:
    """Read the receipt pointer from an existing lock file, if present."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                receipt = parse_receipt_line(line)
                if receipt:
                    return receipt
    except OSError:
        return None
    return None


def load_record(path: str | os.PathLike[str]) -> dict[str, _t.Any] | None:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def resolve_receipt_path(
    lock_path: str | os.PathLike[str], receipt: str
) -> pathlib.Path:
    path = pathlib.Path(receipt)
    if not path.is_absolute():
        path = pathlib.Path(lock_path).resolve().parent / path
    return path


def _iter_lock_requirements(lock_path: str | os.PathLike[str]) -> Iterator[str]:
    """Yield logical requirement lines that actually appear in a lock file."""
    with open(lock_path, encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            line = raw_line.rstrip("\n")
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if line[:1].isspace():
                # Continuation lines (hashes, annotations, options).
                continue
            if stripped.startswith(("--", "-r ", "-c ", "-f ", "-i ")):
                continue
            if stripped.endswith("\\"):
                stripped = stripped[:-1].rstrip()
            if " --hash=" in stripped:
                # A single-line requirement with an inline hash option; the
                # hash is checked separately against the record.
                stripped = stripped.split(" --hash=", 1)[0].rstrip()
            yield stripped


def _lock_hashes_by_project(
    lock_path: str | os.PathLike[str],
) -> dict[str, list[str]]:
    """Collect the ``--hash`` values declared for each lock line."""
    result: dict[str, list[str]] = {}
    current_project: str | None = None
    with open(lock_path, encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            line = raw_line.rstrip("\n")
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if not line[:1].isspace():
                if stripped.startswith(("--", "-r ", "-c ", "-f ", "-i ")):
                    current_project = None
                    continue
                try:
                    pin_text = stripped.split(" --hash=", 1)[0]
                    if pin_text.endswith("\\"):
                        pin_text = pin_text[:-1].rstrip()
                    current_project, _ = _pin_from_line(pin_text)
                except Exception:
                    current_project = None
                    continue
            for hash_value in re.findall(r"--hash=([^ \\]+)", stripped):
                if current_project is not None:
                    _append_unique(
                        result.setdefault(current_project, []), hash_value
                    )
    return result


def _pin_from_line(line: str) -> tuple[str, str | None]:
    try:
        ireq = _install_req_from_line(line)
    except Exception:
        # Fall back to a name/specifier split so a lock written by another
        # tool can still be checked for whether the record covers its items.
        project = project_from_requirement(line)
        if project:
            match = re.search(r"===?([^;, ]+)", line)
            version = match.group(1) if match else None
            return project, version
        raise
    project = strip_extras(canonicalize_name(key_from_ireq(ireq)))
    version: str | None = None
    if ireq.specifier:
        spec = next(iter(ireq.specifier))
        if spec.operator in {"==", "==="}:
            version = spec.version
    return project, version


def _install_req_from_line(line: str) -> InstallRequirement:
    from pip._internal.req.constructors import install_req_from_line

    return install_req_from_line(line)


def collect_source_decls(
    ireq: InstallRequirement, *, _seen: set[int] | None = None
) -> list[SourceDecl]:
    """
    Collect the file-backed source declarations for ``ireq``.

    Only ``comes_from`` *strings* (``-r file (line N)`` or build metadata
    origins) are source declarations.  A parent ``InstallRequirement`` is a
    dependency edge, not a source declaration; those are recorded separately in
    ``edges`` so the path is explicit instead of flattened into a label.
    """
    if _seen is None:
        _seen = set()
    if id(ireq) in _seen:
        return []
    _seen.add(id(ireq))

    decls: list[SourceDecl] = []
    source_ireqs = getattr(ireq, "_source_ireqs", None)
    if source_ireqs:
        for source_ireq in source_ireqs:
            decls.extend(collect_source_decls(source_ireq, _seen=_seen))
        return decls

    comes_from = ireq.comes_from
    if isinstance(comes_from, str):
        decls.append(
            SourceDecl(
                declaration=str(ireq.req) if ireq.req is not None else str(ireq),
                origin=comes_from,
                path=origin_path(comes_from),
                constraint=bool(ireq.constraint),
                active=markers_apply(str(ireq.markers) if ireq.markers else None),
                markers=str(ireq.markers) if ireq.markers else None,
            )
        )
    return decls


def candidate_files_from_repository(
    repository: _t.Any, project: str, version: str
) -> tuple[dict[str, _t.Any], ...]:
    """Return the files the repository offered for ``project==version``."""
    find_all = getattr(repository, "find_all_candidates", None)
    if find_all is None:
        return ()
    try:
        candidates = find_all(strip_extras(canonicalize_name(project)))
    except Exception:  # pragma: no cover - repository without candidate lookup
        return ()

    files = []
    for candidate in candidates:
        if str(getattr(candidate, "version", "")) != str(version):
            continue
        link = getattr(candidate, "link", None)
        if link is None:
            continue
        entry: dict[str, _t.Any] = {
            "url": getattr(link, "url_without_fragment", None)
            or getattr(link, "url", None),
            "hash": (
                f"{link.hash_name}:{link.hash}"
                if getattr(link, "has_hash", False)
                else None
            ),
            "filename": getattr(link, "filename", None),
        }
        if entry not in files:
            files.append(entry)
    return tuple(sorted(files, key=lambda item: str(item.get("url"))))


def _check_decl_paths(
    project: str,
    decls: Iterable[SourceDecl],
    missing: list[dict[str, _t.Any]],
    *,
    reason: str = "source declaration file is missing",
) -> None:
    for decl in decls:
        if decl.path is None:
            continue
        if not pathlib.Path(decl.path).exists():
            entry: dict[str, _t.Any] = {
                "kind": "source",
                "project": project,
                "path": decl.path,
                "reason": reason,
            }
            if entry not in missing:
                missing.append(entry)


def source_paths(
    project: str,
    edges: Mapping[str, list[dict[str, _t.Any]]],
    sources: Mapping[str, list[dict[str, _t.Any]]],
    *,
    _chain: tuple[dict[str, _t.Any], ...] = (),
    _seen: frozenset[str] = frozenset(),
) -> list[dict[str, _t.Any]]:
    """
    Walk dependency edges back to file-backed source declarations.

    This is the offline answer to "why did this pin enter the release": each
    returned path is a chain of *traversed* edges ending at a recorded source
    declaration.  A pin with no path has no verifiable origin.
    """
    project = strip_extras(canonicalize_name(project))
    if project in _seen:
        return []

    paths: list[dict[str, _t.Any]] = []
    decls = sources.get(project, [])
    for decl in decls:
        if _decl_is_verifiable(decl):
            paths.append({"via": list(_chain), "declaration": decl})

    # Keep walking edges even when a direct declaration exists: a pin can be
    # supported by several dependency paths at the same time, and each of them
    # is evidence a reviewer may need.
    seen = _seen | {project}
    for edge in edges.get(project, []):
        if not edge.get("applicable", True):
            continue
        parent = strip_extras(canonicalize_name(str(edge.get("parent", ""))))
        if not parent or parent == project:
            continue
        paths.extend(
            source_paths(
                parent,
                edges,
                sources,
                _chain=(*_chain, edge),
                _seen=seen,
            )
        )
    return paths


def _decl_is_verifiable(decl: Mapping[str, _t.Any]) -> bool:
    """Whether an offline checker can verify this declaration's origin."""
    origin = str(decl.get("origin", ""))
    if origin == "<unknown>" or origin.startswith("-r -"):
        return False
    return bool(decl.get("path"))


def _paths_without_markers(paths: Iterable[dict[str, _t.Any]]) -> bool:
    for path in paths:
        for edge in path.get("via", []):
            if not edge.get("applicable", True):
                return False
    return True


def verify_lock(lock_path: str | os.PathLike[str]) -> dict[str, _t.Any]:
    """
    Verify a lock file against its recorded provenance receipt.

    The result is offline-checkable: it only reads the lock and the JSON sidecar
    referenced by the ``# source receipt:`` comment.

    :returns: a report with ``ok``, per-pin ``items``, ``missing`` files and
        ``mismatches`` between the lock and the record.
    """
    lock_path = pathlib.Path(lock_path)
    receipt = read_declared_receipt(lock_path)
    report: dict[str, _t.Any] = {
        "ok": False,
        "lock": str(lock_path),
        "receipt": receipt,
        "record": None,
        "environment": None,
        "items": {},
        "missing": [],
        "mismatches": [],
    }
    if receipt is None:
        report["mismatches"].append(
            {"reason": "lock file has no source receipt comment"}
        )
        return report

    record_path = resolve_receipt_path(lock_path, receipt)
    report["record"] = str(record_path)
    record = load_record(record_path)
    if record is None:
        report["missing"].append(
            {
                "kind": "receipt",
                "path": str(record_path),
                "reason": "receipt file is missing or is not valid JSON",
            }
        )
        return report

    record_pins = record.get("pins") or {}
    if not isinstance(record_pins, dict):
        report["mismatches"].append({"reason": "record pins are malformed"})
        return report
    if record.get("format") != PROVENANCE_FORMAT_VERSION:
        report["mismatches"].append(
            {
                "reason": (
                    "record format is "
                    f"{record.get('format')!r}, expected "
                    f"{PROVENANCE_FORMAT_VERSION}"
                )
            }
        )
        return report

    report["environment"] = record.get("environment")
    sources = record.get("sources") or {}
    not_applicable = record.get("not_applicable") or {}
    candidates = record.get("candidates") or {}
    edges = record.get("edges") or {}
    hashes = record.get("hashes") or {}

    locked_hashes = _lock_hashes_by_project(lock_path)
    seen_projects: set[str] = set()
    for line in _iter_lock_requirements(lock_path):
        try:
            project, version = _pin_from_line(line)
        except Exception as exc:  # pragma: no cover - malformed lock line
            report["mismatches"].append(
                {"line": line, "reason": f"cannot parse requirement: {exc}"}
            )
            continue

        seen_projects.add(project)
        recorded_line = record_pins.get(project)
        paths = source_paths(project, edges, sources)
        unverifiable_decls = [
            decl.as_dict()
            for decl in _as_decls(sources.get(project, []))
            if not _decl_is_verifiable(decl.as_dict())
        ]
        item: dict[str, _t.Any] = {
            "pin": line,
            "project": project,
            "version": version,
            "record_pin": recorded_line,
            "sources": list(sources.get(project, [])),
            "unverifiable_sources": unverifiable_decls,
            "paths": paths,
            "has_source_path": bool(paths) and _paths_without_markers(paths),
            "not_applicable": list(not_applicable.get(project, [])),
            "candidate": candidates.get(project),
            "edges": list(edges.get(project, [])),
            "hashes": list(locked_hashes.get(project, [])),
            "record_hashes": list(hashes.get(project, [])),
        }
        if recorded_line is None:
            item["recorded"] = False
            report["mismatches"].append(
                {"line": line, "reason": "lock item is absent from the record"}
            )
        elif strip_marker(recorded_line) != strip_marker(line):
            item["recorded"] = False
            report["mismatches"].append(
                {
                    "line": line,
                    "record_pin": recorded_line,
                    "reason": "lock item does not match the recorded pin",
                }
            )
        else:
            item["recorded"] = True
        recorded_hashes = set(item["record_hashes"])
        actual_hashes = set(item["hashes"])
        if item["recorded"] and recorded_hashes and recorded_hashes != actual_hashes:
            report["mismatches"].append(
                {
                    "line": line,
                    "reason": "lock hashes differ from the recorded hashes",
                }
            )
        if item["recorded"] and not item["has_source_path"]:
            reasons = []
            if item["not_applicable"]:
                reasons.append(
                    "only not-applicable declarations were recorded "
                    "(marker did not match); they cannot support this pin"
                )
            if item["edges"]:
                reasons.append(
                    "recorded dependency edges do not lead to a source declaration"
                )
            entry: dict[str, _t.Any] = {
                "kind": "source-path",
                "project": project,
                "pin": line,
                "reason": (
                    "no applicable dependency path reaches a verifiable "
                    "source declaration"
                    + (f": {'; '.join(reasons)}" if reasons else "")
                ),
            }
            if unverifiable_decls:
                entry["unverifiable_sources"] = unverifiable_decls
            report["missing"].append(entry)
        report["items"][project] = item

    for project, recorded_line in record_pins.items():
        if project not in seen_projects:
            report["mismatches"].append(
                {
                    "project": project,
                    "record_pin": recorded_line,
                    "reason": "recorded pin is absent from the lock file",
                }
            )

    for project in seen_projects:
        _check_decl_paths(
            project, _as_decls(sources.get(project, [])), report["missing"]
        )
        # A not-applicable declaration is evidence that support was *absent*
        # (e.g. a marker which did not hold); its input file still has to exist
        # for the negative claim to be checkable offline.
        _check_decl_paths(
            project,
            _as_decls(not_applicable.get(project, [])),
            report["missing"],
            reason="not-applicable declaration file is missing",
        )

    prior_lock = record.get("prior_lock") or {}
    prior_receipt = prior_lock.get("receipt")
    if prior_receipt:
        prior_path = resolve_receipt_path(lock_path, prior_receipt)
        if not prior_path.exists():
            report["missing"].append(
                {
                    "kind": "prior-receipt",
                    "path": str(prior_path),
                    "reason": "previous lock receipt is missing",
                }
            )

    for entry in record.get("missing") or []:
        if isinstance(entry, dict) and entry not in report["missing"]:
            report["missing"].append(entry)

    report["missing"] = _sort_missing(report["missing"])
    report["ok"] = not report["missing"] and not report["mismatches"]

    # An empty lock can still be fully explained: every declared root was
    # inapplicable.  Surface that explicitly so "nothing in the lock" is not
    # mistaken for "no evidence either way".
    roots = _as_decls(record.get("root_declarations", []))
    omitted = []
    for decl in roots:
        if decl.constraint:
            continue
        if not decl.active and source_paths(
            _name_from_declaration(decl.declaration), edges, sources
        ) == []:
            omitted.append(
                {
                    "declaration": decl.declaration,
                    "markers": decl.markers,
                    "origin": decl.origin,
                    "path": decl.path,
                    "reason": "marker did not match this environment",
                }
            )
    report["not_applicable_roots"] = sorted(
        omitted, key=lambda item: (item["origin"], item["declaration"])
    )
    return report


def _as_decls_from_dict(value: Mapping[str, _t.Any]) -> SourceDecl:
    return SourceDecl(
        declaration=str(value.get("declaration", "")),
        origin=str(value.get("origin", "")),
        path=value.get("path"),
        constraint=bool(value.get("constraint", False)),
        active=bool(value.get("active", True)),
        markers=value.get("markers"),
    )


def _as_decls(values: Iterable[_t.Any]) -> list[SourceDecl]:
    decls = []
    for value in values:
        if isinstance(value, SourceDecl):
            decls.append(value)
        elif isinstance(value, Mapping):
            decls.append(
                SourceDecl(
                    declaration=str(value.get("declaration", "")),
                    origin=str(value.get("origin", "")),
                    path=value.get("path"),
                    constraint=bool(value.get("constraint", False)),
                    active=bool(value.get("active", True)),
                    markers=value.get("markers"),
                )
            )
    return decls


def build_record(
    *,
    command: str,
    output: str | None,
    provenance_path: str | None,
    root_ireqs: Iterable[InstallRequirement],
    repository: _t.Any,
    snapshot: Mapping[str, _t.Any],
    markers: Mapping[str, Marker],
    hashes: Mapping[InstallRequirement, set[str]] | None,
    prior_lock_path: str | None,
    prior_receipt: str | None,
    prior_record: dict[str, _t.Any] | None,
    prior_pins: Iterable[InstallRequirement],
) -> ProvenanceRecord:
    """Assemble the provenance record for a finished compile."""
    record = ProvenanceRecord(
        command=command,
        output=output,
        provenance_path=provenance_path,
        environment=marker_environment(),
    )

    pin_ireqs: Mapping[str, InstallRequirement] = snapshot.get("pins", {})
    emitted_projects = {
        strip_extras(canonicalize_name(project)) for project in pin_ireqs
    }

    for ireq in root_ireqs:
        active = ireq.match_markers(("",))
        decl = source_decl_from_ireq(ireq, active=active)
        project = strip_extras(canonicalize_name(key_from_ireq(ireq)))
        if decl.constraint:
            # Constraints may be unused; they are source evidence, not roots.
            record.add_source_decl(project, decl)
            continue
        record.add_root_decl(decl, project=project)
        if project not in emitted_projects:
            if active:
                record.mark_missing(
                    "pin",
                    "declared source did not produce an emitted pin "
                    "(unsafe package or excluded from the output)",
                    project=project,
                )
            # An inactive root is already recorded under ``not_applicable``;
            # it must never be counted as support.
        elif not active:
            # Roots whose marker did not hold are recorded as not applicable.
            record.add_not_applicable_decl(project, decl)

    candidate_origins: Mapping[str, CandidateOrigin] = snapshot.get(
        "candidates", {}
    )
    edge_values: Iterable[Edge] = snapshot.get("edges", ())

    for project, ireq in pin_ireqs.items():
        key = strip_extras(canonicalize_name(project))
        marker = markers.get(key_from_ireq(ireq)) or ireq.markers
        record.pins[key] = format_requirement(ireq, marker=marker)

        for decl in collect_source_decls(ireq):
            record.add_source_decl(key, decl)

        candidate = candidate_origins.get(key)
        if candidate is not None:
            files = candidate.candidate_urls
            if not files and candidate.version not in {"<unpinned>", ""}:
                files = candidate_files_from_repository(
                    repository, key, candidate.version
                )
            record.add_candidate(dataclasses.replace(candidate, candidate_urls=files))

        if hashes:
            ireq_hashes = set()
            for hash_key, values in hashes.items():
                if strip_extras(canonicalize_name(key_from_ireq(hash_key))) == key:
                    ireq_hashes |= set(values)
            if ireq_hashes:
                record.hashes[key] = sorted(ireq_hashes)

    for edge in edge_values:
        project = project_from_requirement(edge.requirement)
        record.add_edge(project, edge)

    for entry in snapshot.get("missing", ()):
        record.mark_missing(
            str(entry.get("kind", "resolution")),
            str(entry.get("reason", "resolution data unavailable")),
            project=entry.get("project"),
            path=entry.get("path"),
        )

    _record_prior_lock(
        record,
        prior_lock_path=prior_lock_path,
        prior_receipt=prior_receipt,
        prior_record=prior_record,
        prior_pins=list(prior_pins),
        current_pins=snapshot.get("pins", {}),
    )
    return record


def _record_prior_lock(
    record: ProvenanceRecord,
    *,
    prior_lock_path: str | None,
    prior_receipt: str | None,
    prior_record: dict[str, _t.Any] | None,
    prior_pins: list[InstallRequirement],
    current_pins: Mapping[str, InstallRequirement],
) -> None:
    if prior_lock_path is None:
        record.prior_lock = {"status": "absent"}
        return

    if not pathlib.Path(prior_lock_path).exists():
        record.prior_lock = {
            "status": "absent",
            "reason": "previous lock file missing",
        }
        return

    if prior_record is None and prior_receipt is None:
        if not prior_pins:
            # The lock existed but carried only comments: there is nothing to
            # verify and nothing was adopted.  This is a first-class "absent"
            # state rather than a verification failure.
            record.prior_lock = {"status": "absent", "path": prior_lock_path}
            return
        # No receipt at all.  Record the declared pins as unverified input --
        # not as adopted support with a verifiable origin.
        pins = {
            strip_extras(canonicalize_name(key_from_ireq(ireq))): format_requirement(
                ireq, marker=ireq.markers
            )
            for ireq in prior_pins
        }
        current_keys = {
            strip_extras(canonicalize_name(key_from_ireq(ireq)))
            for ireq in current_pins.values()
        }
        record.prior_lock = {
            "status": "unverified",
            "path": prior_lock_path,
            "receipt": None,
            "pins": pins,
            "verified_pins": [],
            # A pin that is also in the new lock was not "verified as adopted";
            # it merely has no evidence tying it back to a source declaration.
            "not_adopted": sorted(set(pins) & current_keys),
            "reason": "previous lock has no source receipt",
            "root_declarations": [],
            "not_applicable": {},
        }
        return

    prior_pin_lines: dict[str, str] = {}
    for ireq in prior_pins:
        project = strip_extras(canonicalize_name(key_from_ireq(ireq)))
        prior_pin_lines[project] = format_requirement(ireq, marker=ireq.markers)

    current_keys = {
        strip_extras(canonicalize_name(key_from_ireq(ireq)))
        for ireq in current_pins.values()
    }

    entry: dict[str, _t.Any] = {
        "status": "unverified",
        "path": prior_lock_path,
        "receipt": prior_receipt,
        "pins": prior_pin_lines,
        "verified_pins": [],
        "not_adopted": [],
        "root_declarations": [],
        "not_applicable": {},
        "source_paths": {},
        "unverified_paths": {},
    }

    def reason_unverified(projects: Iterable[str], reason: str) -> None:
        entry["reason"] = reason
        entry["not_adopted"] = sorted(
            {project for project in projects if project in current_keys}
        )
        record.prior_lock = entry

    prior_record_path = resolve_receipt_path(prior_lock_path, prior_receipt)
    if prior_record is None:
        record.mark_missing(
            "prior-receipt",
            "previous lock receipt is missing or unreadable "
            "(cannot verify its source declarations)",
            path=str(prior_record_path),
        )
        reason_unverified(
            prior_pin_lines,
            "previous lock receipt is missing or unreadable",
        )
        return

    prior_sources = prior_record.get("sources") or {}
    prior_edges = prior_record.get("edges") or {}
    prior_not_applicable = prior_record.get("not_applicable") or {}
    prior_record_pins = prior_record.get("pins") or {}
    prior_root_decls = _as_decls(prior_record.get("root_declarations", []))
    missing_prior: list[dict[str, _t.Any]] = []
    verified: list[str] = []
    unverifiable: list[str] = []

    for project, line in prior_pin_lines.items():
        if project not in current_keys:
            continue
        prior_line = prior_record_pins.get(project)
        if not isinstance(prior_line, str):
            unverifiable.append(project)
            continue
        if strip_marker(prior_line) != strip_marker(line):
            unverifiable.append(project)
            continue
        paths = source_paths(project, prior_edges, prior_sources)
        path_decls = [
            _as_decls_from_dict(path["declaration"]) for path in paths
        ]
        before = len(missing_prior)
        for decl in path_decls:
            _check_decl_paths(project, [decl], missing_prior)
        if not paths:
            missing_prior.append(
                {
                    "kind": "prior-source",
                    "project": project,
                    "reason": (
                        "previous receipt has neither a source declaration "
                        "nor a dependency path reaching one"
                    ),
                }
            )
        if len(missing_prior) == before:
            verified.append(project)
            entry.setdefault("source_paths", {})[project] = paths
        else:
            entry.setdefault("unverified_paths", {})[project] = paths
            unverifiable.append(project)

    # Not-applicable declarations describe absent support, never support; keep
    # them visible in the record but do not count them as adopted evidence.
    entry["not_applicable"] = {
        name: [decl.as_dict() for decl in _as_decls(decls)]
        for name, decls in sorted(prior_not_applicable.items())
    }
    # Root declarations recorded by the previous compile.  They are only used
    # to report the *original* source of a pin when the input file still exists.
    root_missing: list[dict[str, _t.Any]] = []
    for decl in prior_root_decls:
        if decl.path and not pathlib.Path(decl.path).exists():
            root_missing.append(
                {
                    "kind": "prior-source",
                    "path": decl.path,
                    "reason": "previous compile input file is missing",
                }
            )

    entry["root_declarations"] = [decl.as_dict() for decl in prior_root_decls]
    if root_missing:
        for item in root_missing:
            if item not in record.missing:
                record.missing.append(item)

    if missing_prior or root_missing:
        entry["reason"] = (
            "some previous source declarations could not be verified "
            "(missing files or no recorded declaration)"
        )
        for item in missing_prior:
            if item not in record.missing:
                record.missing.append(item)
        entry["not_adopted"] = sorted(
            set(entry["not_adopted"]) | set(unverifiable)
        )
    else:
        entry["status"] = "verified"
        entry["verified_pins"] = sorted(verified)
        entry["not_adopted"] = sorted(set(unverifiable))

    record.prior_lock = entry
