"""CI-usable per-group update admission for ``pipenv update``.

The freeze-window problem this module solves
--------------------------------------------
During a release freeze the team may only update the *development* group
(``[dev-packages]`` -> lock section ``develop``).  The deployment group
(``[packages]`` -> lock section ``default``) and the development group
declare different top-level packages, but their dependency closures can
share an indirect dependency (e.g. ``sharedlib``).  A full solver
candidate therefore changes groups the operator did not ask for, and a
change can be marker-gated so it only takes effect on one target
interpreter / deployment (e.g. a shared release requiring
``python_version >= '3.12'``).

A plain ``pipenv update`` writes ``Pipfile.lock`` and installs before any
human can react.  This module adds a two-phase, CI-friendly gate:

1. **Plan** — resolve the *complete* candidate lock (every Pipfile
   category) without writing anything, compare it against the on-disk
   lock, and classify every group as one of:

   * ``requested``       — the group the update selection asked for;
   * ``impacted``        — not requested, but the solver produced a
                           substantive change (typically a shared
                           indirect dependency);
   * ``cosmetic-only``   — differs only by package/entry ordering or
                           equivalent marker spelling/representation;
   * ``unchanged``.

   Each substantive change records the target deployments on which it is
   effective (marker projection) and its source chain through the offline
   dependency graph when one is supplied.

2. **Admit / commit** — every group with a substantive change must be in
   the approval set (``--admit-group``, ``--admission-file`` or
   ``PIPENV_ADMIT_GROUPS``; approval documents may bind the candidate
   digest).  Until then neither ``Pipfile.lock`` nor the install step is
   touched; the command exits with :data:`BLOCKED_EXIT_CODE` and a
   reproducible report.  Once all affected groups are approved the real
   lockfile write and the normal sync/install run against the same
   candidate the report described.

When no admission input is present :func:`admission_options_from_args`
returns ``None`` and :func:`do_update` keeps its historical path
byte-for-byte.

The pure analysis API (:func:`build_admission_report`,
:func:`evaluate_decision`, :func:`render_admission_report`,
:func:`report_to_dict`) is intentionally side-effect free and usable
directly by verification probes and the offline scenario demo.
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping, Sequence

from pipenv.patched.pip._vendor.packaging.markers import Marker, default_environment
from pipenv.patched.pip._vendor.packaging.specifiers import SpecifierSet
from pipenv.patched.pip._vendor.packaging.version import Version
from pipenv.routines.context import AdmissionOptions
from pipenv.utils.dependencies import pep423_name

SCHEMA = "pipenv-group-admission/1"

#: Exit code used when the candidate has unapproved substantive groups.
BLOCKED_EXIT_CODE = 3

# Group classification buckets (the three-way distinction in the task).
CLASS_REQUESTED = "requested"
CLASS_IMPACTED = "impacted"
CLASS_COSMETIC = "cosmetic-only"
CLASS_UNCHANGED = "unchanged"

# Per-package change classification.
CHANGE_SUBSTANTIVE = "substantive"
CHANGE_COSMETIC = "cosmetic"
CHANGE_IDENTICAL = "identical"

_STATUS_ADDED = "added"
_STATUS_REMOVED = "removed"
_STATUS_CHANGED = "changed"
_STATUS_IDENTICAL = "identical"

# Lock sections that never carry dependency entries.
_META_SECTIONS = {"_meta"}

# Lock-entry identity fields whose change is a real dependency change.
_IDENTITY_KEYS = (
    "version",
    "hashes",
    "extras",
    "git",
    "ref",
    "path",
    "url",
    "subdirectory",
    "editable",
    "index",
    "name",
)


# ---------------------------------------------------------------------------
# Group / target normalization
# ---------------------------------------------------------------------------

def canonical_group(name: str | None) -> str | None:
    """Normalize a Pipfile category, lock section or friendly group alias.

    Returns the canonical *lockfile section* name used by admission
    records.  Unknown custom categories (e.g. ``test``) pass through
    unchanged.
    """
    if name is None:
        return None
    if not isinstance(name, str):
        name = str(name)
    normalized = name.strip().lower().replace("_", "-")
    if normalized in ("dev-packages", "dev", "development", "develop"):
        return "develop"
    if normalized in ("packages", "default", "runtime"):
        return "default"
    # Pipfile custom tables are used verbatim as lock sections.
    return normalized


def split_group_list(raw: str | Sequence[str] | None) -> list[str]:
    """Split ``"develop, default"`` / ``["develop"]`` into canonical groups."""
    if not raw:
        return []
    if isinstance(raw, str):
        pieces = re.split(r"[,\s]+", raw.strip())
    else:
        pieces = []
        for item in raw:
            pieces.extend(re.split(r"[,\s]+", str(item).strip()))
    result = []
    for piece in pieces:
        canonical = canonical_group(piece)
        if canonical and canonical not in result:
            result.append(canonical)
    return result


@dataclass(frozen=True)
class TargetEnvironment:
    """A target deployment interpreter used for marker projection.

    ``name`` is the human/CI deployment identifier (e.g.
    ``deploy-py311``); ``markers`` holds PEP 508 marker variables such
    as ``{"python_version": "3.11", "sys_platform": "linux"}``.
    """

    name: str
    markers: dict[str, str] = field(default_factory=dict)

    def marker_environment(self) -> dict[str, str]:
        env = dict(default_environment())
        for key, value in (self.markers or {}).items():
            env[key] = str(value)
        return env

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "TargetEnvironment":
        if isinstance(data, TargetEnvironment):
            return data
        name = str(data.get("name") or data.get("target") or "target")
        markers = data.get("markers")
        if markers is None:
            markers = data.get("env") or {}
        if isinstance(markers, str):
            markers = parse_marker_vars(markers)
        return cls(name=name, markers={str(k): str(v) for k, v in dict(markers).items()})

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "markers": dict(self.markers or {})}


def parse_marker_vars(spec: str) -> dict[str, str]:
    """Parse ``python_version=3.11,sys_platform=linux`` into a dict."""
    env: dict[str, str] = {}
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk or "=" not in chunk:
            continue
        key, value = chunk.split("=", 1)
        env[key.strip()] = value.strip().strip("'\"")
    return env


def parse_target_spec(spec: str) -> TargetEnvironment:
    """Parse a repeatable ``--target-env`` value.

    Accepted forms::

        deploy-py311
        deploy-py311:python_version=3.11
        deploy-py311:python_version=3.11,sys_platform=linux

    A bare name carries no explicit marker overrides; marker evaluation
    then uses the running interpreter's default environment.
    """
    spec = spec.strip()
    if ":" in spec and "=" in spec.split(":", 1)[1]:
        name, varspec = spec.split(":", 1)
        return TargetEnvironment(name=name.strip(), markers=parse_marker_vars(varspec))
    return TargetEnvironment(name=spec, markers={})


def coerce_targets(targets: Sequence[Any] | None) -> list[TargetEnvironment]:
    result: list[TargetEnvironment] = []
    for target in targets or ():
        if isinstance(target, TargetEnvironment):
            result.append(target)
        elif isinstance(target, Mapping):
            result.append(TargetEnvironment.from_mapping(target))
        elif isinstance(target, str):
            result.append(parse_target_spec(target))
    # De-duplicate by name while preserving order.
    seen: set[str] = set()
    unique: list[TargetEnvironment] = []
    for target in result:
        if target.name in seen:
            continue
        seen.add(target.name)
        unique.append(target)
    return unique


def normalize_marker(marker: str | None) -> str | None:
    """Canonicalize a PEP 508 marker string (quotes/spacing) for comparison."""
    if marker is None:
        return None
    text = str(marker).strip()
    if not text:
        return None
    try:
        return str(Marker(text))
    except Exception:  # noqa: BLE001 — keep the raw text for unparseable markers
        return re.sub(r"\s+", " ", text)


def marker_is_active(marker: str | None, env: Mapping[str, str]) -> bool:
    """Evaluate a marker against *env*; marker-less entries are active."""
    normalized = normalize_marker(marker)
    if not normalized:
        return True
    try:
        return bool(Marker(normalized).evaluate(dict(env)))
    except Exception:  # noqa: BLE001 — never hide a change because of a marker glitch
        return True


# ---------------------------------------------------------------------------
# Lock-entry semantic comparison
# ---------------------------------------------------------------------------

def _normalized_version(version: Any) -> str:
    if not isinstance(version, str):
        return str(version)
    match = re.match(r"^\s*={1,2}\s*(.+?)\s*$", version)
    candidate = match.group(1) if match else version.strip()
    try:
        return f"=={Version(candidate)}"
    except Exception:  # noqa: BLE001
        return version.strip()


def semantic_signature(entry: Any) -> str:
    """Order/quote-insensitive identity signature of one lock entry.

    Hashes and extras are treated as sets (output order is not semantic);
    versions are normalized so ``==1.0`` and ``==1.0.0`` compare equal;
    markers are canonicalized so quote/space rewrites compare equal.
    """
    if not isinstance(entry, Mapping):
        return json.dumps(entry, default=str, sort_keys=True)
    signature: dict[str, Any] = {}
    for key in _IDENTITY_KEYS:
        if key not in entry:
            continue
        value = entry[key]
        if key == "version":
            value = _normalized_version(value)
        elif key in ("hashes", "extras") and isinstance(value, (list, tuple)):
            value = sorted({str(item) for item in value})
        signature[key] = value
    if "markers" in entry:
        signature["markers"] = normalize_marker(entry.get("markers"))
    return json.dumps(signature, sort_keys=True, ensure_ascii=False, default=str)


def _entry_version(entry: Mapping[str, Any] | None) -> str | None:
    if not isinstance(entry, Mapping):
        return None
    version = entry.get("version")
    return str(version) if version is not None else None


def _field_differences(baseline: Mapping[str, Any] | None, candidate: Mapping[str, Any] | None) -> list[str]:
    fields: list[str] = []
    keys = set()
    for entry in (baseline, candidate):
        if isinstance(entry, Mapping):
            keys.update(entry.keys())
    for key in sorted(keys):
        if key == "markers":
            if normalize_marker((baseline or {}).get(key)) != normalize_marker((candidate or {}).get(key)):
                # A condition edit is reported as a marker field change;
                # the target-aware classifier may downgrade it to cosmetic.
                fields.append("markers")
            continue
        if key == "version":
            if _normalized_version((baseline or {}).get(key)) != _normalized_version((candidate or {}).get(key)):
                fields.append("version")
            continue
        old_value = (baseline or {}).get(key)
        new_value = (candidate or {}).get(key)
        if key in ("hashes", "extras") and isinstance(old_value, (list, tuple)) and isinstance(new_value, (list, tuple)):
            if sorted(map(str, old_value)) != sorted(map(str, new_value)):
                fields.append(key)
        elif old_value != new_value:
            fields.append(key)
    return fields


def _representation_reasons(baseline: Mapping[str, Any] | None, candidate: Mapping[str, Any] | None) -> list[str]:
    """Detect purely representational differences between equal entries."""
    reasons: list[str] = []
    if not isinstance(baseline, Mapping) or not isinstance(candidate, Mapping):
        return reasons
    if list(baseline.keys()) != list(candidate.keys()):
        # Key *set* is equal (signatures matched); only serialization order differs.
        if set(baseline.keys()) == set(candidate.keys()):
            reasons.append("entry-key-order")
    old_marker = baseline.get("markers")
    new_marker = candidate.get("markers")
    if old_marker is not None and new_marker is not None and str(old_marker) != str(new_marker):
        if normalize_marker(old_marker) == normalize_marker(new_marker):
            reasons.append("marker-representation")
    for key in ("hashes", "extras"):
        old_value = baseline.get(key)
        new_value = candidate.get(key)
        if isinstance(old_value, list) and isinstance(new_value, list) and old_value != new_value:
            if sorted(map(str, old_value)) == sorted(map(str, new_value)):
                reasons.append(f"{key}-order")
    return reasons


# ---------------------------------------------------------------------------
# Offline dependency graph (provenance + per-target resolution)
# ---------------------------------------------------------------------------

@dataclass
class ProvenancePath:
    """A source chain explaining why a package belongs to a group."""

    group: str
    root: str
    chain: tuple[str, ...]
    edges: tuple[str, ...] = ()
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class OfflineDependencyGraph:
    """Tiny deterministic dependency graph for offline scenario verification.

    JSON/TOML-friendly shape::

        {
          "targets": [{"name": "deploy-py311", "markers": {"python_version": "3.11"}}],
          "states": {
            "baseline":  {"groups": {"develop": {"devtool": ["==1.0.0"]}, ...}},
            "candidate": {"groups": {"develop": {"devtool": ["==2.0.0"]}, ...}}
          },
          "packages": {
            "sharedlib": {"1.4.2": {"requires_python": ">=3.8", "deps": {}},
                          "2.0.0": {"requires_python": ">=3.12",
                                    "deps": {"sharedchild": ">=1"}}}
          }
        }

    Root requirements may be strings (specifier) or
    ``{"spec": "==2.0.0", "marker": "python_version >= '3.12'"}``.
    Dependency edges are ``{name: specifier}``; markers on edges are not
    needed in the current fixture set because interpreter gating is
    expressed through ``requires_python`` on version nodes.
    """

    def __init__(self, data: Mapping[str, Any]):
        self.data = dict(data)
        self.targets = coerce_targets(self.data.get("targets"))
        self.packages: dict[str, dict[str, Any]] = {}
        for raw_name, versions in (self.data.get("packages") or {}).items():
            self.packages[pep423_name(raw_name)] = versions or {}
        # A state may carry its own package catalog (the index snapshot
        # available when the baseline lock was solved); otherwise the
        # top-level (candidate-time) catalog is used.
        self._state_packages: dict[str, dict[str, dict[str, Any]]] = {}
        for state_name, state_data in (self.data.get("states") or {}).items():
            catalog: dict[str, dict[str, Any]] = {}
            state_packages = (state_data or {}).get("packages") or {}
            for raw_name, versions in state_packages.items():
                catalog[pep423_name(raw_name)] = versions or {}
            if catalog:
                self._state_packages[state_name] = catalog

    def _catalog_for(self, state: str) -> dict[str, dict[str, Any]]:
        return self._state_packages.get(state, self.packages)

    @classmethod
    def from_file(cls, path: str | Path) -> "OfflineDependencyGraph":
        path = Path(path)
        if path.suffix.lower() in (".toml",):
            import tomllib

            data = tomllib.loads(path.read_text(encoding="utf-8"))
        else:
            data = json.loads(path.read_text(encoding="utf-8"))
        return cls(data)

    def _version_node(
        self, name: str, version: str, catalog: Mapping[str, Mapping[str, Any]] | None = None
    ) -> Mapping[str, Any] | None:
        catalog = self.packages if catalog is None else catalog
        versions = catalog.get(name, {})
        if version in versions:
            return versions[version]
        # Tolerate "2.0" vs "2.0.0" style pins.
        try:
            wanted = Version(version)
        except Exception:  # noqa: BLE001
            return None
        for candidate_version, node in versions.items():
            try:
                if Version(candidate_version) == wanted:
                    return node
            except Exception:  # noqa: BLE001
                continue
        return None

    def _available_versions(
        self,
        name: str,
        env: Mapping[str, str],
        catalog: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> list[str]:
        catalog = self.packages if catalog is None else catalog
        versions = catalog.get(name, {})
        eligible: list[tuple[Version, str]] = []
        py_version = env.get("python_version", "3.12")
        try:
            py = Version(py_version)
        except Exception:  # noqa: BLE001
            py = Version("3.12")
        for version, node in versions.items():
            requires_python = (node or {}).get("requires_python") if isinstance(node, Mapping) else None
            if requires_python:
                try:
                    if not SpecifierSet(str(requires_python)).contains(py):
                        continue
                except Exception:  # noqa: BLE001
                    pass
            try:
                eligible.append((Version(version), version))
            except Exception:  # noqa: BLE001
                continue
        eligible.sort(key=lambda item: item[0])
        return [version for _, version in eligible]

    @staticmethod
    def _spec_of(requirement: Any) -> tuple[str, str | None]:
        if isinstance(requirement, Mapping):
            return str(requirement.get("spec") or requirement.get("version") or "*"), requirement.get("marker")
        return str(requirement), None

    def expand(self, state: str, group: str, target: TargetEnvironment) -> dict[str, dict[str, Any]]:
        """Resolve one group's closure for *state* under *target*.

        Returns ``{canonical_name: {"version": str, "paths": [ProvenancePath]}}``.
        The mini resolver is constraint-driven and deterministic; the
        fixture graphs are small and always solvable.
        """
        state_data = (self.data.get("states") or {}).get(state) or {}
        groups = state_data.get("groups") or {}
        roots = groups.get(group) or {}
        env = target.marker_environment()
        catalog = self._catalog_for(state)

        # Constraints accumulated per package name: list of SpecifierSet.
        constraints: dict[str, list[SpecifierSet]] = {}
        chosen: dict[str, str] = {}
        # Pending requirements: (name, spec_text, marker, chain, edge_label)
        pending: list[tuple[str, str, str | None, tuple[str, ...], tuple[str, ...]]] = []

        def add_constraint(name: str, spec_text: str) -> None:
            raw = spec_text.strip() or "*"
            if raw in ("*", ""):
                spec = SpecifierSet()
            else:
                # Accept both "==1.0.0" and "1.0.0" / ">=1".
                if re.match(r"^[A-Za-z0-9.*!<>~= ]+$", raw) and not raw.startswith(("=", "<", ">", "!", "~")):
                    raw = f"=={raw}"
                try:
                    spec = SpecifierSet(raw)
                except Exception:  # noqa: BLE001
                    spec = SpecifierSet()
            constraints.setdefault(name, []).append(spec)

        def pick(name: str) -> str | None:
            for version in reversed(self._available_versions(name, env, catalog)):
                ok = True
                for spec in constraints.get(name, []):
                    try:
                        if not spec.contains(Version(version)):
                            ok = False
                            break
                    except Exception:  # noqa: BLE001
                        pass
                if ok:
                    # Also honour the node's own requires_python (already
                    # filtered in _available_versions) — nothing else.
                    return version
            return None

        for root_name, requirements in roots.items():
            root_canonical = pep423_name(root_name)
            for requirement in (requirements if isinstance(requirements, list) else [requirements]):
                spec_text, marker = self._spec_of(requirement)
                if not marker_is_active(marker, env):
                    continue
                add_constraint(root_canonical, spec_text)
                pending.append((root_canonical, spec_text, marker, (root_canonical,), (f"{root_name}{spec_text}",)))

        paths: dict[str, list[ProvenancePath]] = {}

        def record_path(name: str, chain: tuple[str, ...], edges: tuple[str, ...], root: str) -> None:
            source = f"{group}[{root}] > " + " > ".join(chain[1:]) if len(chain) > 1 else f"{group}[{root}]"
            path = ProvenancePath(group=group, root=root, chain=chain, edges=edges, source=source)
            bucket = paths.setdefault(name, [])
            if not any(p.chain == path.chain for p in bucket):
                bucket.append(path)

        # Iterate until the closure is stable.
        guard = 0
        while pending and guard < 200:
            guard += 1
            name, spec_text, _marker, chain, edges = pending.pop(0)
            new_version = pick(name)
            if new_version is None:
                continue
            previous = chosen.get(name)
            chosen[name] = new_version
            root = chain[0]
            record_path(name, chain, edges, root)
            node = self._version_node(name, new_version, catalog) or {}
            deps = node.get("deps") or {}
            for dep_name, dep_spec in deps.items():
                dep_canonical = pep423_name(dep_name)
                add_constraint(dep_canonical, str(dep_spec))
                dep_chain = chain + (dep_canonical,)
                dep_edges = edges + (f"{name}=={new_version} -> {dep_name}{dep_spec}",)
                pending.append((dep_canonical, str(dep_spec), None, dep_chain, dep_edges))
            if previous is not None and previous != new_version:
                # Version moved after a new constraint: re-enqueue its deps
                # by processing the chosen node again (deps were enqueued
                # above for the new version already).
                pass

        return {
            name: {"version": version, "paths": paths.get(name, [])}
            for name, version in chosen.items()
        }

    def target_deltas(
        self, group: str, package: str, targets: Sequence[TargetEnvironment]
    ) -> dict[str, dict[str, Any]]:
        """Per-target baseline→candidate version delta for one package."""
        canonical = pep423_name(package)
        deltas: dict[str, dict[str, Any]] = {}
        for target in targets:
            baseline = self.expand("baseline", group, target).get(canonical)
            candidate = self.expand("candidate", group, target).get(canonical)
            b_version = baseline["version"] if baseline else None
            c_version = candidate["version"] if candidate else None
            deltas[target.name] = {
                "baseline_version": b_version,
                "candidate_version": c_version,
                "changed": b_version != c_version,
                "candidate_paths": (candidate or {}).get("paths", []),
            }
        return deltas


# ---------------------------------------------------------------------------
# Report model
# ---------------------------------------------------------------------------

@dataclass
class PackageChange:
    group: str
    name: str
    display_name: str
    status: str
    classification: str
    fields_changed: list[str] = field(default_factory=list)
    cosmetic_reasons: list[str] = field(default_factory=list)
    baseline_version: str | None = None
    candidate_version: str | None = None
    marker_before: str | None = None
    marker_after: str | None = None
    applies_to: list[str] = field(default_factory=list)
    target_effects: dict[str, dict[str, Any]] = field(default_factory=dict)
    provenance: list[ProvenancePath] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


@dataclass
class GroupImpact:
    group: str
    pipfile_category: str
    requested: bool
    classification: str
    order_changed: bool = False
    cosmetic_reasons: list[str] = field(default_factory=list)
    changes: list[PackageChange] = field(default_factory=list)
    affected_targets: list[str] = field(default_factory=list)

    @property
    def substantive_changes(self) -> list[PackageChange]:
        return [change for change in self.changes if change.classification == CHANGE_SUBSTANTIVE]

    @property
    def cosmetic_changes(self) -> list[PackageChange]:
        return [change for change in self.changes if change.classification == CHANGE_COSMETIC]

    @property
    def has_substantive_change(self) -> bool:
        return bool(self.substantive_changes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "group": self.group,
            "pipfile_category": self.pipfile_category,
            "requested": self.requested,
            "classification": self.classification,
            "order_changed": self.order_changed,
            "cosmetic_reasons": list(self.cosmetic_reasons),
            "affected_targets": list(self.affected_targets),
            "substantive_count": len(self.substantive_changes),
            "cosmetic_count": len(self.cosmetic_changes),
            "changes": [change.to_dict() for change in self.changes],
        }


@dataclass
class AdmissionReport:
    schema: str
    candidate_digest: str
    baseline_digest: str
    targets: list[TargetEnvironment]
    requested_groups: list[str]
    groups: list[GroupImpact]
    generated_at: str | None = None

    @property
    def required_groups(self) -> list[str]:
        """Canonical groups with ≥1 substantive solver change."""
        return [group.group for group in self.groups if group.has_substantive_change]

    @property
    def impacted_groups(self) -> list[str]:
        return [group.group for group in self.groups if group.classification == CLASS_IMPACTED]

    @property
    def cosmetic_groups(self) -> list[str]:
        return [group.group for group in self.groups if group.classification == CLASS_COSMETIC]

    def group(self, name: str) -> GroupImpact | None:
        canonical = canonical_group(name)
        for group in self.groups:
            if group.group == canonical:
                return group
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "candidate_digest": self.candidate_digest,
            "baseline_digest": self.baseline_digest,
            "generated_at": self.generated_at,
            "targets": [target.to_dict() for target in self.targets],
            "requested_groups": list(self.requested_groups),
            "required_groups": self.required_groups,
            "impacted_groups": self.impacted_groups,
            "cosmetic_groups": self.cosmetic_groups,
            "groups": [group.to_dict() for group in self.groups],
        }


def candidate_digest(lockfile: Mapping[str, Any]) -> str:
    """Stable digest over dependency sections only (``_meta`` excluded)."""
    sections = {
        key: value
        for key, value in (lockfile or {}).items()
        if not key.startswith("_") and isinstance(value, Mapping)
    }
    payload = json.dumps(sections, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    return "sha256:" + sha256(payload.encode("utf-8")).hexdigest()


def _dependency_sections(lockfile: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        key: dict(value)
        for key, value in (lockfile or {}).items()
        if not key.startswith("_") and isinstance(value, Mapping)
    }


def _project_target_effects(
    baseline_entry: Mapping[str, Any] | None,
    candidate_entry: Mapping[str, Any] | None,
    targets: Sequence[TargetEnvironment],
) -> dict[str, dict[str, Any]]:
    effects: dict[str, dict[str, Any]] = {}
    for target in targets:
        env = target.marker_environment()
        b_active = baseline_entry is not None and marker_is_active(baseline_entry.get("markers"), env)
        c_active = candidate_entry is not None and marker_is_active(candidate_entry.get("markers"), env)
        # The marker is the activation condition, not part of the installed
        # dependency identity: compare the marker-free lock fact so a marker
        # wording/condition edit that leaves adoption unchanged is neutral.
        b_fact = semantic_signature({k: v for k, v in baseline_entry.items() if k != "markers"}) if b_active else None
        c_fact = semantic_signature({k: v for k, v in candidate_entry.items() if k != "markers"}) if c_active else None
        effects[target.name] = {
            "baseline_version": _entry_version(baseline_entry) if b_active else None,
            "candidate_version": _entry_version(candidate_entry) if c_active else None,
            "baseline_active": b_active,
            "candidate_active": c_active,
            "effective_changed": b_fact != c_fact,
            "marker_gated": bool(candidate_entry is not None and not c_active and baseline_entry is not None and b_active),
        }
    return effects


def _analyze_package(
    group: str,
    baseline_key: str | None,
    baseline_entry: Mapping[str, Any] | None,
    candidate_key: str | None,
    candidate_entry: Mapping[str, Any] | None,
    targets: Sequence[TargetEnvironment],
    graph: OfflineDependencyGraph | None,
) -> PackageChange:
    display_name = candidate_key or baseline_key or ""
    name = pep423_name(display_name)

    if baseline_entry is None and candidate_entry is None:
        return PackageChange(group=group, name=name, display_name=display_name, status=_STATUS_IDENTICAL,
                             classification=CHANGE_IDENTICAL)

    if baseline_entry is None:
        status = _STATUS_ADDED
    elif candidate_entry is None:
        status = _STATUS_REMOVED
    elif dict(baseline_entry) == dict(candidate_entry):
        status = _STATUS_IDENTICAL
    else:
        status = _STATUS_CHANGED

    fields = _field_differences(baseline_entry, candidate_entry) if status == _STATUS_CHANGED else (
        ["package"] if status in (_STATUS_ADDED, _STATUS_REMOVED) else []
    )
    # Representational differences (key/hash order, marker spelling) can be
    # detected even when the mappings compare equal (dict equality ignores
    # insertion order), so run the detector for identical and changed entries.
    reasons = (
        _representation_reasons(baseline_entry, candidate_entry)
        if status in (_STATUS_CHANGED, _STATUS_IDENTICAL)
        else []
    )

    effects = _project_target_effects(baseline_entry, candidate_entry, targets)

    classification = CHANGE_SUBSTANTIVE
    if status == _STATUS_IDENTICAL:
        # Equal mappings: any detected difference is purely serialization
        # order of the entry's own keys (Python dict equality ignores order).
        classification = CHANGE_COSMETIC if reasons else CHANGE_IDENTICAL
    elif status == _STATUS_CHANGED:
        signatures_equal = semantic_signature(baseline_entry) == semantic_signature(candidate_entry)
        marker_only = fields == ["markers"] or (
            "markers" in fields and all(field == "markers" for field in fields)
        )
        marker_neutral_everywhere = targets and all(
            not effect["effective_changed"] for effect in effects.values()
        )
        if signatures_equal:
            # Ordering / quote / hash-order / extras-order rewrites.
            classification = CHANGE_COSMETIC
            if not reasons:
                reasons.append("representation")
        elif marker_only and marker_neutral_everywhere:
            # Marker condition edit that does not change adoption on any
            # supplied target interpreter (the sibling-task trap).
            classification = CHANGE_COSMETIC
            reasons.append("marker-condition-no-effect-on-targets")

    applies_to = [
        target_name
        for target_name, effect in effects.items()
        if effect["effective_changed"] and effect["candidate_active"]
    ]

    provenance: list[ProvenancePath] = []
    graph_applies: set[str] = set()
    if graph is not None:
        deltas = graph.target_deltas(group, name, targets or graph.targets)
        if deltas:
            # Merge graph per-target version facts (authoritative expansion).
            for target_name, delta in deltas.items():
                if target_name in effects:
                    effects[target_name].update(
                        {
                            "baseline_version": delta["baseline_version"],
                            "candidate_version": delta["candidate_version"],
                            "effective_changed": delta["changed"],
                        }
                    )
                # A graph delta only annotates a deployment where the
                # candidate actually selects a (new) version; a resolver
                # gap on an incompatible interpreter is reported via the
                # lock marker projection / marker_gated flag instead.
                if delta["changed"] and delta.get("candidate_version"):
                    graph_applies.add(target_name)
            for delta in deltas.values():
                for path in delta.get("candidate_paths") or []:
                    if not any(p.source == path.source and p.chain == path.chain for p in provenance):
                        provenance.append(path)

    applies_to = sorted(set(applies_to) | graph_applies)

    return PackageChange(
        group=group,
        name=name,
        display_name=display_name,
        status=status,
        classification=classification,
        fields_changed=fields,
        cosmetic_reasons=reasons,
        baseline_version=_entry_version(baseline_entry),
        candidate_version=_entry_version(candidate_entry),
        marker_before=(baseline_entry or {}).get("markers") if isinstance(baseline_entry, Mapping) else None,
        marker_after=(candidate_entry or {}).get("markers") if isinstance(candidate_entry, Mapping) else None,
        applies_to=applies_to,
        target_effects=effects,
        provenance=provenance,
    )


def _ordered_canonical_keys(section: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Return ``[(original_key, canonical_name), ...]`` in file order."""
    return [(str(key), pep423_name(str(key))) for key in section.keys()]


def _analyze_group(
    group: str,
    baseline_section: Mapping[str, Any],
    candidate_section: Mapping[str, Any],
    requested: bool,
    targets: Sequence[TargetEnvironment],
    graph: OfflineDependencyGraph | None,
) -> GroupImpact:
    baseline_order = _ordered_canonical_keys(baseline_section)
    candidate_order = _ordered_canonical_keys(candidate_section)
    baseline_by_name: dict[str, tuple[str, Mapping[str, Any]]] = {}
    for original, canonical in baseline_order:
        baseline_by_name.setdefault(canonical, (original, baseline_section[original]))
    candidate_by_name: dict[str, tuple[str, Mapping[str, Any]]] = {}
    for original, canonical in candidate_order:
        candidate_by_name.setdefault(canonical, (original, candidate_section[original]))

    all_names = sorted(set(baseline_by_name) | set(candidate_by_name))
    changes: list[PackageChange] = []
    for name in all_names:
        b_original, b_entry = baseline_by_name.get(name, (None, None))
        c_original, c_entry = candidate_by_name.get(name, (None, None))
        changes.append(
            _analyze_package(
                group, b_original, b_entry, c_original, c_entry, targets, graph
            )
        )

    cosmetic_reasons: list[str] = []
    baseline_name_sequence = [canonical for _, canonical in baseline_order]
    candidate_name_sequence = [canonical for _, canonical in candidate_order]
    order_changed = baseline_name_sequence != candidate_name_sequence
    if order_changed and set(baseline_name_sequence) == set(candidate_name_sequence):
        cosmetic_reasons.append("package-key-order")

    substantive = [change for change in changes if change.classification == CHANGE_SUBSTANTIVE]
    cosmetic = [change for change in changes if change.classification == CHANGE_COSMETIC]

    if substantive:
        classification = CLASS_REQUESTED if requested else CLASS_IMPACTED
    elif cosmetic or order_changed:
        classification = CLASS_COSMETIC
    else:
        classification = CLASS_UNCHANGED

    affected_targets = sorted({
        target_name
        for change in substantive
        for target_name in change.applies_to
    })

    pipfile_category = group
    if group == "develop":
        pipfile_category = "dev-packages"
    elif group == "default":
        pipfile_category = "packages"

    return GroupImpact(
        group=group,
        pipfile_category=pipfile_category,
        requested=requested,
        classification=classification,
        order_changed=order_changed,
        cosmetic_reasons=cosmetic_reasons,
        changes=changes,
        affected_targets=affected_targets,
    )


def build_admission_report(
    baseline_lock: Mapping[str, Any] | None,
    candidate_lock: Mapping[str, Any] | None,
    *,
    requested_groups: Sequence[str] = (),
    targets: Sequence[Any] | None = (),
    graph: OfflineDependencyGraph | Mapping[str, Any] | None = None,
    generated_at: str | None = None,
) -> AdmissionReport:
    """Compare an existing lock with the full solver candidate.

    Pure and side-effect free.  See module docstring for the classification
    contract.  ``graph`` may be an :class:`OfflineDependencyGraph` or its
    raw mapping.
    """
    target_envs = coerce_targets(targets)
    if graph is not None and not isinstance(graph, OfflineDependencyGraph):
        graph = OfflineDependencyGraph(graph)
    if graph is not None and not target_envs:
        target_envs = list(graph.targets)

    requested = {canonical_group(group) for group in requested_groups if group}
    baseline_sections = _dependency_sections(baseline_lock or {})
    candidate_sections = _dependency_sections(candidate_lock or {})
    all_groups = sorted(set(baseline_sections) | set(candidate_sections))

    groups = [
        _analyze_group(
            group,
            baseline_sections.get(group, {}),
            candidate_sections.get(group, {}),
            group in requested,
            target_envs,
            graph,
        )
        for group in all_groups
    ]

    return AdmissionReport(
        schema=SCHEMA,
        candidate_digest=candidate_digest(candidate_lock or {}),
        baseline_digest=candidate_digest(baseline_lock or {}),
        targets=target_envs,
        requested_groups=sorted(requested),
        groups=groups,
        generated_at=generated_at,
    )


# ---------------------------------------------------------------------------
# Approvals / decision
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ApprovalSet:
    groups: frozenset[str]
    sources: tuple[str, ...] = ()
    candidate_digest: str | None = None
    approver: str | None = None
    document: Mapping[str, Any] | None = None

    def approves(self, group: str) -> bool:
        return canonical_group(group) in self.groups


@dataclass
class AdmissionDecision:
    ready: bool
    required_groups: list[str]
    approved_groups: list[str]
    missing_groups: list[str]
    cosmetic_groups: list[str]
    requested_groups: list[str]
    digest_bound: bool
    digest_matches: bool
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_approval_document(path: str | Path) -> dict[str, Any]:
    """Load a CI approval document (JSON).

    Accepted shapes::

        {"approved_groups": ["develop", "default"],
         "candidate_digest": "sha256:...", "approver": "ci-bot",
         "targets": [...]}

    or the minimal ``{"groups": ["develop"]}``.
    """
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(document, Mapping):
        raise ValueError(f"Admission file {path} must contain a JSON object")
    return dict(document)


def approval_groups_from_document(document: Mapping[str, Any]) -> list[str]:
    raw_groups = (
        document.get("approved_groups")
        or document.get("groups")
        or document.get("approve")
        or []
    )
    if isinstance(raw_groups, str):
        raw_groups = [raw_groups]
    groups: list[str] = []
    for entry in raw_groups:
        if isinstance(entry, Mapping):
            entry_name = entry.get("group") or entry.get("name")
        else:
            entry_name = entry
        canonical = canonical_group(str(entry_name)) if entry_name else None
        if canonical and canonical not in groups:
            groups.append(canonical)
    return groups


def build_approval_set(
    *,
    cli_groups: Sequence[str] = (),
    env_groups: Sequence[str] = (),
    admission_file: str | Path | None = None,
    candidate_digest: str | None = None,
) -> ApprovalSet:
    """Merge CLI / environment / file approvals into one :class:`ApprovalSet`."""
    groups = split_group_list(list(cli_groups) + list(env_groups))
    sources = ["cli", "env"] if (cli_groups or env_groups) else []
    document: dict[str, Any] | None = None
    file_digest: str | None = None
    approver: str | None = None
    if admission_file:
        document = load_approval_document(admission_file)
        for group in approval_groups_from_document(document):
            if group not in groups:
                groups.append(group)
        sources.append(f"file:{admission_file}")
        file_digest = document.get("candidate_digest") or document.get("digest")
        approver = document.get("approver") or document.get("approved_by")
    digest = file_digest or candidate_digest
    return ApprovalSet(
        groups=frozenset(groups),
        sources=tuple(sources),
        candidate_digest=digest,
        approver=approver,
        document=document,
    )


def evaluate_decision(report: AdmissionReport, approval: ApprovalSet) -> AdmissionDecision:
    required = report.required_groups
    approved_required = [group for group in required if approval.approves(group)]
    missing = [group for group in required if not approval.approves(group)]
    digest_bound = approval.candidate_digest is not None
    digest_matches = (
        not digest_bound
        or approval.candidate_digest == report.candidate_digest
    )
    reasons: list[str] = []
    if missing:
        reasons.append(
            "Substantive group change(s) without approval: " + ", ".join(missing)
        )
    if digest_bound and not digest_matches:
        reasons.append(
            "Approval document is bound to a different candidate digest "
            f"(approved={approval.candidate_digest}, candidate={report.candidate_digest}); "
            "re-run the plan and refresh the approval for this candidate."
        )
    ready = not missing and digest_matches
    return AdmissionDecision(
        ready=ready,
        required_groups=list(required),
        approved_groups=approved_required,
        missing_groups=missing,
        cosmetic_groups=report.cosmetic_groups,
        requested_groups=list(report.requested_groups),
        digest_bound=digest_bound,
        digest_matches=digest_matches,
        reasons=reasons,
    )


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def _version_label(entry: Mapping[str, Any] | None) -> str:
    if not isinstance(entry, Mapping):
        return "(absent)"
    version = entry.get("version")
    if version is not None:
        return str(version)
    for key in ("git", "url", "path"):
        if entry.get(key):
            return f"{key}={entry[key]}"
    return "(unknown)"


def render_admission_report(report: AdmissionReport, decision: AdmissionDecision | None = None) -> str:
    """Human-readable, stable-token report for CI logs and approvers."""
    lines: list[str] = []
    lines.append(f"Pipenv group admission report — schema {report.schema}")
    lines.append(f"candidate digest: {report.candidate_digest}")
    lines.append(f"baseline digest:  {report.baseline_digest}")
    if report.targets:
        lines.append("target deployments: " + ", ".join(t.name for t in report.targets))
    lines.append("requested update groups: " + (", ".join(report.requested_groups) or "(selection default)"))

    classification_labels = {
        CLASS_REQUESTED: "REQUESTED — substantive change in requested group",
        CLASS_IMPACTED: "NOT REQUESTED — substantive solver change (shared/indirect)",
        CLASS_COSMETIC: "COSMETIC ONLY — ordering / equivalent marker representation",
        CLASS_UNCHANGED: "UNCHANGED",
    }
    for group in report.groups:
        lines.append("")
        lines.append(
            f"GROUP {group.group} (Pipfile [{group.pipfile_category}]) — "
            f"{classification_labels[group.classification]}"
        )
        if group.requested:
            lines.append("  role: requested by this update invocation")
        if group.affected_targets:
            lines.append("  effective on deployment(s): " + ", ".join(group.affected_targets))
        for reason in group.cosmetic_reasons:
            lines.append(f"  cosmetic: {reason}")
        for change in group.changes:
            if change.classification == CHANGE_SUBSTANTIVE:
                old_version = change.baseline_version or "(absent)"
                new_version = change.candidate_version or "(absent)"
                lines.append(
                    f"  ~ {change.name}: {old_version} -> {new_version} "
                    f"[fields: {', '.join(change.fields_changed) or 'dependency'}]"
                )
                if change.applies_to:
                    lines.append(f"      affects deployment(s): {', '.join(change.applies_to)}")
                for effect_name, effect in change.target_effects.items():
                    if effect.get("marker_gated"):
                        lines.append(
                            f"      marker gate on {effect_name}: new pin "
                            f"{change.candidate_version or '(absent)'} is inactive there; "
                            f"that deployment keeps the old resolution path"
                        )
                for path in change.provenance:
                    lines.append(f"      source: {path.source}")
            elif change.classification == CHANGE_COSMETIC:
                lines.append(
                    f"  = {change.name}: no semantic change "
                    f"[{', '.join(change.cosmetic_reasons) or 'representation'}]"
                )

    lines.append("")
    lines.append("groups requiring approval: " + (", ".join(report.required_groups) or "(none)"))
    lines.append("cosmetic-only groups (no approval required): " + (", ".join(report.cosmetic_groups) or "(none)"))
    if decision is not None:
        lines.append(
            "gate decision: " + ("READY — all affected groups approved" if decision.ready else "BLOCKED")
        )
        for reason in decision.reasons:
            lines.append(f"  ! {reason}")
    return "\n".join(lines)


def report_to_dict(report: AdmissionReport, decision: AdmissionDecision | None = None) -> dict[str, Any]:
    payload = report.to_dict()
    if decision is not None:
        payload["decision"] = decision.to_dict()
    return payload


# ---------------------------------------------------------------------------
# CLI-option bridging
# ---------------------------------------------------------------------------

def _env_truthy(name: str) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return False
    try:
        from pipenv.utils.shell import env_to_bool

        return env_to_bool(raw)
    except ValueError:
        return raw.strip().lower() in {"1", "true", "yes", "on"}


def admission_options_from_args(args: Any) -> AdmissionOptions | None:
    """Build :class:`~pipenv.routines.context.AdmissionOptions` from parsed CLI args.

    Returns ``None`` when no admission surface was used, so the caller keeps
    the legacy update path.  Also honours ``PIPENV_GROUP_ADMISSION`` /
    ``PIPENV_UPDATE_GROUP_ADMISSION`` and ``PIPENV_ADMIT_GROUPS``.
    """
    plan_only = bool(getattr(args, "admission_plan", False))
    json_output = bool(getattr(args, "admission_json", False))
    require = bool(getattr(args, "require_admission", False))

    cli_groups_raw = getattr(args, "admit_groups", None)
    if isinstance(cli_groups_raw, str):
        cli_groups = split_group_list(cli_groups_raw)
    else:
        cli_groups = split_group_list(list(cli_groups_raw or []))

    admission_file = getattr(args, "admission_file", None)
    target_specs = list(getattr(args, "target_envs", None) or [])
    if isinstance(target_specs, str):
        target_specs = [target_specs]

    env_enabled = _env_truthy("PIPENV_GROUP_ADMISSION") or _env_truthy(
        "PIPENV_UPDATE_GROUP_ADMISSION"
    )
    env_groups = split_group_list(os.environ.get("PIPENV_ADMIT_GROUPS"))

    enabled = (
        plan_only
        or json_output
        or require
        or bool(cli_groups)
        or bool(admission_file)
        or env_enabled
        or bool(env_groups)
    )
    if not enabled:
        return None

    groups = list(dict.fromkeys(cli_groups + env_groups))
    return AdmissionOptions(
        enabled=True,
        plan_only=plan_only,
        json_output=json_output,
        require=require,
        admit_groups=tuple(groups),
        admission_file=str(admission_file) if admission_file else None,
        target_specs=tuple(str(spec) for spec in target_specs),
    )


def requested_groups_from_ctx(ctx: Any) -> list[str]:
    """Derive the requested update groups from a :class:`RoutineContext`.

    Mirrors ``pipenv.routines.update._prepare_categories`` for the
    no-package update selection (the admission flow resolves the complete
    candidate independently of this selection).
    """
    sel = ctx.package_selection
    categories = [str(c) for c in (sel.categories or ()) if c]
    if not categories:
        if sel.dev:
            return ["default", "develop"]
        return ["default"]
    prepared: list[str] = []
    for category in categories:
        canonical = canonical_group(category) or category
        if category == "dev-packages":
            prepared.insert(0, "develop")
        elif category == "packages":
            prepared.insert(0, "default")
        elif canonical not in prepared:
            prepared.append(canonical)
    return list(dict.fromkeys(prepared))


# ---------------------------------------------------------------------------
# Orchestration: snapshot -> candidate -> report -> gate -> commit/sync
# ---------------------------------------------------------------------------

def read_lock_snapshot(project: Any) -> dict[str, Any]:
    """Read the on-disk lock as plain JSON without triggering repairs/writes."""
    location = Path(project.lockfile.location)
    if not location.is_file():
        return {}
    try:
        return json.loads(location.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, OSError):
        return {}


def all_lock_categories(project: Any) -> list[str]:
    try:
        categories = list(project.pipfile.get_package_categories(for_lockfile=True))
        if categories:
            return categories
    except Exception:  # noqa: BLE001
        pass
    return ["default", "develop"]


def resolve_candidate_lock(project: Any, ctx: Any, *, categories: Sequence[str] | None = None) -> dict[str, Any]:
    """Run the real lock solver in return-dict mode (never writes).

    Uses :func:`pipenv.routines.lock.do_lock` with ``write=False`` and the
    complete category set, so the candidate is exactly what the solver
    would commit for every group.
    """
    from dataclasses import replace

    from pipenv.routines.lock import do_lock

    lock_categories = list(categories) if categories else all_lock_categories(project)
    candidate_ctx = replace(
        ctx,
        package_selection=replace(ctx.package_selection, categories=tuple(lock_categories)),
        execution_options=replace(ctx.execution_options, write=False),
    )
    candidate = do_lock(project, candidate_ctx)
    return dict(candidate or {})


@dataclass
class AdmissionRunResult:
    status: str  # "planned" | "blocked" | "committed"
    report: AdmissionReport
    decision: AdmissionDecision
    candidate: dict[str, Any]
    approval: ApprovalSet
    sync_calls: int = 0
    committed_groups: list[str] = field(default_factory=list)


def _build_sync_ctx(ctx: Any, project: Any) -> Any:
    from dataclasses import replace

    target = ctx.target_env
    system = target.system
    if getattr(project, "s", None) is not None and getattr(project.s, "PIPENV_USE_SYSTEM", False):
        system = True
    return replace(
        ctx,
        target_env=replace(target, system=system, allow_global=system),
    )


def run_group_admission(
    project: Any,
    ctx: Any,
    options: Any,
    *,
    graph: OfflineDependencyGraph | Mapping[str, Any] | None = None,
    candidate: Mapping[str, Any] | None = None,
    baseline: Mapping[str, Any] | None = None,
    approval: ApprovalSet | None = None,
    sync_runner: Any = None,
) -> AdmissionRunResult:
    """Execute the admission cycle.

    The candidate is resolved (or injected for offline verification), the
    report and decision are built, and — only when the gate is ready — the
    real lockfile is written and the sync/install runner is invoked.

    ``sync_runner`` defaults to :func:`pipenv.routines.sync.do_sync`; tests
    and the offline demo inject a recorder/spy.  The lock write always
    goes through ``project.lockfile.write`` (the real atomic writer).
    """
    targets = coerce_targets(getattr(options, "target_specs", ()))
    requested = requested_groups_from_ctx(ctx)

    if baseline is None:
        baseline = read_lock_snapshot(project)
    if candidate is None:
        candidate = resolve_candidate_lock(project, ctx)
    candidate = dict(candidate)

    if graph is not None and not isinstance(graph, OfflineDependencyGraph):
        graph = OfflineDependencyGraph(graph)
    report = build_admission_report(
        baseline,
        candidate,
        requested_groups=requested,
        targets=targets,
        graph=graph,
    )

    if approval is None:
        approval = build_approval_set(
            cli_groups=getattr(options, "admit_groups", ()),
            admission_file=getattr(options, "admission_file", None),
            candidate_digest=report.candidate_digest,
        )
    decision = evaluate_decision(report, approval)

    if getattr(options, "plan_only", False):
        return AdmissionRunResult(
            status="planned",
            report=report,
            decision=decision,
            candidate=candidate,
            approval=approval,
        )

    if not decision.ready:
        return AdmissionRunResult(
            status="blocked",
            report=report,
            decision=decision,
            candidate=candidate,
            approval=approval,
        )

    # Gate passed: commit the solver's candidate verbatim (plus fresh _meta)
    # through the real lockfile writer, then run the normal sync/install.
    candidate["_meta"] = project.lockfile.meta()
    project.lockfile.write(candidate)

    sync_ctx = _build_sync_ctx(ctx, project)
    if sync_runner is None:
        from pipenv.routines.sync import do_sync as sync_runner

    sync_runner(project, sync_ctx)

    return AdmissionRunResult(
        status="committed",
        report=report,
        decision=decision,
        candidate=candidate,
        approval=approval,
        sync_calls=1,
        committed_groups=list(report.required_groups),
    )


def emit_admission_result(result: AdmissionRunResult, options: Any) -> None:
    """Print the report in the requested format and enforce the block exit."""
    from pipenv.utils import console, err

    as_json = bool(getattr(options, "json_output", False))
    json_payload = json.dumps(
        report_to_dict(result.report, result.decision),
        indent=2,
        ensure_ascii=False,
    )
    text_report = render_admission_report(result.report, result.decision)

    if result.status == "planned":
        if as_json:
            # Plain print: machine-readable JSON must bypass Rich wrapping/markup.
            print(json_payload)
        else:
            # The report contains literal brackets such as ``[fields: ...]``;
            # disable Rich markup so they are emitted verbatim.
            console.print(text_report, markup=False)
        return

    if result.status == "blocked":
        if as_json:
            print(json_payload)
        else:
            err.print(text_report, markup=False)
        err.print(
            f"[red bold]Admission blocked[/red bold]: approve the affected group(s) "
            f"{', '.join(result.decision.missing_groups)} (or bind an admission file "
            f"to candidate {result.report.candidate_digest[:19]}…) before update writes "
            f"Pipfile.lock or installs packages."
        )
        sys.exit(BLOCKED_EXIT_CODE)

    # committed
    if as_json:
        print(json_payload)
    else:
        err.print(
            f"[green bold]Group admission passed[/green bold]; committed candidate "
            f"{result.report.candidate_digest[:19]}… with approved group(s): "
            f"{', '.join(result.decision.approved_groups) or '(none required)'}."
        )


def handle_admitted_update(project: Any, ctx: Any) -> AdmissionRunResult:
    """Entry point used by :func:`pipenv.routines.update.do_update`."""
    options = ctx.admission
    result = run_group_admission(project, ctx, options)
    emit_admission_result(result, options)
    return result
