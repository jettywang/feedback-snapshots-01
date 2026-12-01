"""
Reusable import reconciliation for migrating a raw-name indexed governance
ledger to Package URLs (PURL).

The legacy governance ledger indexes packages by the raw package name used in
each ecosystem (for example ``@babel/core`` on npm and ``python_dateutil`` on
PyPI).  When the index is migrated to PURL, spelling normalization can make
distinct old keys collide.  This module provides the import checking step that:

* keeps every legacy id (``legacy_id``) and every raw coordinate verbatim in
  the report so old references can always be traced back;
* merges raw coordinates into one PURL item only when an ecosystem-defined
  normalization rule proves they are the same item (for example npm
  case-folding or PEP 503 PyPI name normalization);
* carries access qualifications only along proven identity links -- a
  normalization collision never moves access grants onto another package;
* turns unproven look-alikes and cross-ecosystem same-name collisions into
  conflict records that are left for manual handling.

The step is a pure function over plain data objects (or JSON-like dicts) and
returns a :class:`ReconciliationReport` that can be serialized to JSON or
rendered as Markdown.  It has no dependency beyond the standard library and
``packageurl`` itself.

Basic usage::

    >>> from packageurl.contrib.reconcile import reconcile_imports
    >>> report = reconcile_imports(
    ...     coordinates=[
    ...         {"import_ref": "IMP-1", "ecosystem": "pypi", "raw_name": "Requests"},
    ...     ],
    ...     legacy_index=[
    ...         {"legacy_id": "LEG-1", "ecosystem": "pypi", "raw_name": "requests",
    ...          "access": ["team-platform:admin"]},
    ...     ],
    ...     generated_at="2026-12-02T00:00:00Z",
    ... )
    >>> report.summary["items"]
    {'linked': 1, 'merged': 0, 'new': 0, 'pending_review': 0}
    >>> report.items[0].legacy_ids
    ['LEG-1']
    >>> report.items[0].match_basis
    'normalized_equivalent'
    >>> report.items[0].access_grants
    [{'grant': 'team-platform:admin', 'legacy_id': 'LEG-1'}]
    >>> report.merge_records[0].rule_id
    'pypi_pep503_name_normalization'

Running as a command line::

    python -m packageurl.contrib.reconcile \\
        --ledger legacy_ledger.json \\
        --coordinates import_coordinates.json \\
        --json-output report.json --markdown-output report.md
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass
from dataclasses import field
from dataclasses import is_dataclass
from datetime import datetime
from datetime import timezone
from difflib import SequenceMatcher
from enum import Enum
from pathlib import Path
from typing import Any
from typing import Iterable
from typing import Optional
from typing import Union

from packageurl import PackageURL
from packageurl import normalize_type

__all__ = [
    "ConflictKind",
    "ConflictRecord",
    "ConflictStatus",
    "Disposition",
    "ImportBatch",
    "ImportCoordinate",
    "LegacyIndex",
    "LegacyRecord",
    "MatchBasis",
    "MergeRecord",
    "ReconciliationReport",
    "ReconciledItem",
    "TraceStatus",
    "build_canonical_purl",
    "build_purl_string",
    "canonicalize_name",
    "load_import_batch",
    "load_legacy_index",
    "main",
    "name_similarity",
    "reconcile_imports",
]


RULE_NPM_CASE_INSENSITIVE = "npm_case_insensitive"
RULE_PYPI_PEP503 = "pypi_pep503_name_normalization"
RULE_VERBATIM = "raw_coordinate_verbatim"

RULE_DESCRIPTIONS: dict[str, str] = {
    RULE_NPM_CASE_INSENSITIVE: (
        "npm package names and scopes are case-insensitive: fold the scope "
        "(without its leading '@') and the package name to lower case, as "
        "required by the npm PURL type definition."
    ),
    RULE_PYPI_PEP503: (
        "PyPI/PEP 503 name equivalence: lower-case the name and collapse every "
        "run of '-', '_' and '.' separators into a single '-'."
    ),
    RULE_VERBATIM: (
        "No ecosystem normalization proof is registered for this type; the raw "
        "coordinate is compared verbatim after trimming whitespace, so spelling "
        "variants are never treated as the same item automatically."
    ),
}


class Disposition(str, Enum):
    """Final disposition of one imported identity group."""

    LINKED = "linked"
    MERGED = "merged"
    NEW = "new"
    PENDING_REVIEW = "pending_review"


class MatchBasis(str, Enum):
    """How an imported group is linked to a legacy record."""

    EXACT_RAW = "exact_raw"
    NORMALIZED_EQUIVALENT = "normalized_equivalent"


class ConflictKind(str, Enum):
    """Kind of normalization conflict handed to humans."""

    SIMILAR_NAME_UNPROVEN = "similar_name_unproven"
    CROSS_ECOSYSTEM_SAME_NAME = "cross_ecosystem_same_name"


class ConflictStatus(str, Enum):
    """Lifecycle status of a conflict record."""

    PENDING_HUMAN_REVIEW = "pending_human_review"
    SEPARATED_BY_PURL_TYPE = "separated_by_purl_type"


class TraceStatus(str, Enum):
    """Fate of a legacy record in the reconciliation output."""

    INCORPORATED = "incorporated"
    PRESERVED_UNMATCHED = "preserved_unmatched"


# Enum values are plain strings (str, Enum) so they serialize as JSON strings.


@dataclass
class ImportCoordinate:
    """One raw package coordinate from an import batch."""

    import_ref: str
    ecosystem: str
    raw_name: str
    version: Optional[str] = None
    source: Optional[str] = None


@dataclass
class LegacyRecord:
    """One row of the existing governance ledger, indexed by raw package name."""

    legacy_id: str
    ecosystem: str
    raw_name: str
    version: Optional[str] = None
    owner: Optional[str] = None
    access: list[str] = field(default_factory=list)
    note: Optional[str] = None


@dataclass
class LegacyIndex:
    """The existing legacy governance index."""

    entries: list[LegacyRecord]
    ledger_id: Optional[str] = None
    description: Optional[str] = None


@dataclass
class ImportBatch:
    """A batch of coordinates submitted for import checking."""

    coordinates: list[ImportCoordinate]
    batch_id: Optional[str] = None
    description: Optional[str] = None


@dataclass(frozen=True)
class CanonicalName:
    """Proof-canonical form of a raw coordinate within one ecosystem rule."""

    ecosystem: str
    canonical: str
    bare: str
    namespace: Optional[str]
    rule_id: str
    rule_description: str

    @property
    def identity_key(self) -> str:
        return f"{self.ecosystem}:{self.canonical}"


@dataclass
class ReconciledItem:
    """One canonical PURL item with its reconciliation decision."""

    item_key: str
    canonical_purl: Optional[str]
    ecosystem: str
    canonical_name: str
    rule_id: str
    disposition: str
    match_basis: Optional[str]
    rationale: str
    import_refs: list[str]
    raw_coordinates: list[dict[str, Any]]
    legacy_refs: list[dict[str, Any]]
    legacy_ids: list[str]
    access_grants: list[dict[str, str]]
    conflict_ids: list[str]


@dataclass
class MergeRecord:
    """Audit evidence for a proven merge of raw coordinates into one item."""

    merge_id: str
    item_key: str
    canonical_purl: Optional[str]
    rule_id: str
    rule_description: str
    merge_type: str
    members: list[dict[str, Any]]
    consolidated_access: list[dict[str, str]]
    reason: str


@dataclass
class ConflictRecord:
    """A normalization conflict that needs (or has been resolved by) review."""

    conflict_id: str
    kind: str
    status: str
    title: str
    reason: str
    item_key: Optional[str]
    candidates: list[dict[str, Any]]
    recommended_action: str


@dataclass
class ReconciliationReport:
    """Full output of :func:`reconcile_imports`."""

    generated_at: str
    similarity_threshold: float
    summary: dict[str, Any]
    items: list[ReconciledItem]
    merge_records: list[MergeRecord]
    conflicts: list[ConflictRecord]
    legacy_trace: list[dict[str, Any]]
    normalization_rules: list[dict[str, str]]
    issues: list[dict[str, Any]]
    ledger_id: Optional[str] = None
    batch_id: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return _as_dict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False) + "\n"

    def write_json(self, path: Union[str, Path]) -> None:
        Path(path).write_text(self.to_json(), encoding="utf-8")

    def render_markdown(self) -> str:
        return render_markdown(self)

    def render_console_summary(self) -> str:
        return render_console_summary(self)


def _as_dict(obj: Any) -> Any:
    if is_dataclass(obj) and not isinstance(obj, type):
        return {key: _as_dict(value) for key, value in obj.__dict__.items()}
    if isinstance(obj, dict):
        return {key: _as_dict(value) for key, value in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_as_dict(value) for value in obj]
    if isinstance(obj, Enum):
        return obj.value
    return obj


def canonicalize_name(ecosystem: Optional[str], raw_name: str) -> CanonicalName:
    """
    Return the proof-canonical identity of a raw coordinate.

    The canonical form is only used to decide whether two raw coordinates are
    provably the same item.  It is always namespaced by the normalized PURL
    type, so equal names in different ecosystems never compare equal.
    """
    ptype = normalize_type(ecosystem) if ecosystem else None
    ptype = ptype or "unknown"
    raw = raw_name if isinstance(raw_name, str) else str(raw_name)
    trimmed = raw.strip()

    if ptype == "npm":
        scope: Optional[str] = None
        name_part = trimmed
        if trimmed.startswith("@"):
            body = trimmed[1:]
            scope_raw, separator, name_raw = body.partition("/")
            if separator and scope_raw.strip() and name_raw.strip():
                scope = scope_raw.strip().lower()
                name_part = name_raw.strip()
        canonical_name = name_part.lower()
        canonical = f"@{scope}/{canonical_name}" if scope else canonical_name
        return CanonicalName(
            ecosystem=ptype,
            canonical=canonical,
            bare=canonical_name,
            namespace=scope,
            rule_id=RULE_NPM_CASE_INSENSITIVE,
            rule_description=RULE_DESCRIPTIONS[RULE_NPM_CASE_INSENSITIVE],
        )

    if ptype == "pypi":
        canonical_name = re.sub(r"[-_.]+", "-", trimmed.lower())
        return CanonicalName(
            ecosystem=ptype,
            canonical=canonical_name,
            bare=canonical_name,
            namespace=None,
            rule_id=RULE_PYPI_PEP503,
            rule_description=RULE_DESCRIPTIONS[RULE_PYPI_PEP503],
        )

    canonical_name = trimmed
    return CanonicalName(
        ecosystem=ptype,
        canonical=canonical_name,
        bare=canonical_name.split("/")[-1].lstrip("@"),
        namespace=None,
        rule_id=RULE_VERBATIM,
        rule_description=RULE_DESCRIPTIONS[RULE_VERBATIM],
    )


def build_purl_string(
    ecosystem: str,
    raw_name: str,
    version: Optional[str] = None,
) -> str:
    """
    Build the canonical PURL string for a raw ``(ecosystem, raw_name)``
    coordinate using the ``packageurl`` normalization rules.

    npm scopes embedded in ``raw_name`` as ``@scope/name`` are split into the
    PURL namespace so the leading ``@`` is percent-encoded (``%40``).
    """
    ptype = normalize_type(ecosystem)
    if not ptype:
        raise ValueError("A non-empty ecosystem (PURL type) is required.")
    if not raw_name or not str(raw_name).strip():
        raise ValueError("A non-empty raw package name is required.")

    namespace: Optional[str] = None
    name = str(raw_name).strip()
    if ptype == "npm":
        stripped = name
        if stripped.startswith("@"):
            scope_raw, separator, package_name = stripped[1:].partition("/")
            if separator and scope_raw.strip() and package_name.strip():
                namespace = f"@{scope_raw.strip()}"
                name = package_name.strip()

    purl = PackageURL(
        type=ptype,
        namespace=namespace,
        name=name,
        version=version.strip() if version else None,
    )
    return str(purl)


def build_canonical_purl(canon: CanonicalName, version: Optional[str] = None) -> str:
    """
    Build the migration-target PURL from a proof-canonical :class:`CanonicalName`.

    Unlike :func:`build_purl_string`, the ecosystem proof rule is applied before
    constructing the PURL, so every raw spelling proven equivalent converges on
    the same canonical PURL (for example an uppercase npm scope is folded to
    lower case, as required by the npm type definition).  The library is still
    used for PURL construction and percent-encoding.
    """
    namespace: Optional[str] = None
    name = canon.canonical
    if canon.ecosystem == "npm" and canon.namespace:
        namespace = f"@{canon.namespace}"
        name = canon.bare

    purl = PackageURL(
        type=canon.ecosystem,
        namespace=namespace,
        name=name,
        version=version.strip() if version else None,
    )
    return str(purl)


def name_similarity(left: str, right: str) -> float:
    """Return a deterministic ``[0, 1]`` sequence similarity for advisory hints."""
    return SequenceMatcher(
        None,
        (left or "").casefold(),
        (right or "").casefold(),
        autojunk=False,
    ).ratio()


def normalization_rule_catalog() -> list[dict[str, str]]:
    """Return the normalization proof rules known to this step."""
    return [
        {
            "rule_id": RULE_NPM_CASE_INSENSITIVE,
            "ecosystems": "npm",
            "description": RULE_DESCRIPTIONS[RULE_NPM_CASE_INSENSITIVE],
        },
        {
            "rule_id": RULE_PYPI_PEP503,
            "ecosystems": "pypi",
            "description": RULE_DESCRIPTIONS[RULE_PYPI_PEP503],
        },
        {
            "rule_id": RULE_VERBATIM,
            "ecosystems": "*",
            "description": RULE_DESCRIPTIONS[RULE_VERBATIM],
        },
    ]


def _coerce_import(value: Union[ImportCoordinate, dict[str, Any]]) -> ImportCoordinate:
    if isinstance(value, ImportCoordinate):
        return value
    if isinstance(value, dict):
        try:
            return ImportCoordinate(
                import_ref=str(value["import_ref"]),
                ecosystem=str(value["ecosystem"]),
                raw_name=str(value["raw_name"]),
                version=value.get("version"),
                source=value.get("source"),
            )
        except KeyError as exc:
            raise ValueError(
                f"Import coordinate dict is missing {exc.args[0]!r}: {value!r}"
            ) from exc
    raise TypeError(f"Unsupported import coordinate: {value!r}")


def _coerce_legacy(value: Union[LegacyRecord, dict[str, Any]]) -> LegacyRecord:
    if isinstance(value, LegacyRecord):
        return value
    if isinstance(value, dict):
        try:
            access = value.get("access") or []
            return LegacyRecord(
                legacy_id=str(value["legacy_id"]),
                ecosystem=str(value["ecosystem"]),
                raw_name=str(value["raw_name"]),
                version=value.get("version"),
                owner=value.get("owner"),
                access=list(access),
                note=value.get("note"),
            )
        except KeyError as exc:
            raise ValueError(f"Legacy record dict is missing {exc.args[0]!r}: {value!r}") from exc
    raise TypeError(f"Unsupported legacy record: {value!r}")


def _coerce_legacy_index(
    legacy_index: Union[LegacyIndex, Iterable[Union[LegacyRecord, dict[str, Any]]]],
) -> LegacyIndex:
    if isinstance(legacy_index, LegacyIndex):
        return legacy_index
    if isinstance(legacy_index, dict):
        return LegacyIndex(
            entries=[_coerce_legacy(item) for item in legacy_index.get("entries", [])],
            ledger_id=legacy_index.get("ledger_id"),
            description=legacy_index.get("description"),
        )
    return LegacyIndex(entries=[_coerce_legacy(item) for item in legacy_index])


def load_legacy_index(path: Union[str, Path]) -> LegacyIndex:
    """Load a legacy governance index from a JSON file."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(payload, list):
        return LegacyIndex(entries=[_coerce_legacy(item) for item in payload])
    if isinstance(payload, dict):
        return _coerce_legacy_index(payload)
    raise ValueError(f"Unsupported legacy index JSON structure in {path!r}")


def load_import_batch(path: Union[str, Path]) -> ImportBatch:
    """Load an import coordinate batch from a JSON file."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(payload, list):
        return ImportBatch(coordinates=[_coerce_import(item) for item in payload])
    if isinstance(payload, dict):
        coordinates = payload.get("coordinates") or payload.get("items") or []
        return ImportBatch(
            coordinates=[_coerce_import(item) for item in coordinates],
            batch_id=payload.get("batch_id"),
            description=payload.get("description"),
        )
    raise ValueError(f"Unsupported import batch JSON structure in {path!r}")


def _prepare(
    ecosystem: str,
    raw_name: str,
    version: Optional[str],
    issues: list[dict[str, Any]],
    *,
    ref: str,
) -> Optional[dict[str, Any]]:
    try:
        canon = canonicalize_name(ecosystem, raw_name)
    except Exception as exc:  # pragma: no cover - defensive, canonicalizer is total
        issues.append({"ref": ref, "stage": "canonicalize", "error": str(exc)})
        return None
    purl: Optional[str] = None
    try:
        purl = build_canonical_purl(canon, version)
    except (ValueError, TypeError) as exc:
        issues.append(
            {
                "ref": ref,
                "stage": "build_purl",
                "ecosystem": ecosystem,
                "raw_name": raw_name,
                "error": str(exc),
            }
        )
    return {"canon": canon, "key": canon.identity_key, "purl": purl}


def reconcile_imports(
    coordinates: Iterable[Union[ImportCoordinate, dict[str, Any]]],
    legacy_index: Union[LegacyIndex, Iterable[Union[LegacyRecord, dict[str, Any]]]],
    *,
    similarity_threshold: float = 0.70,
    generated_at: Optional[str] = None,
    batch_id: Optional[str] = None,
) -> ReconciliationReport:
    """
    Reconcile an import batch against a raw-name legacy ledger.

    Return a :class:`ReconciliationReport` with one decision per canonical
    imported identity group, proven merge evidence, manual conflict records and
    a full trace of every legacy id.
    """
    batch_coordinates = [_coerce_import(item) for item in coordinates]
    index = _coerce_legacy_index(legacy_index)
    stamp = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    issues: list[dict[str, Any]] = []

    legacy_entries: list[dict[str, Any]] = []
    legacy_groups: dict[str, list[dict[str, Any]]] = {}
    for record in index.entries:
        prepared = _prepare(
            record.ecosystem,
            record.raw_name,
            record.version,
            issues,
            ref=record.legacy_id,
        )
        if prepared is None:
            continue
        entry = {"record": record, **prepared}
        legacy_entries.append(entry)
        legacy_groups.setdefault(prepared["key"], []).append(entry)

    incoming_groups: dict[str, dict[str, Any]] = {}
    group_order: list[str] = []
    for coordinate in batch_coordinates:
        prepared = _prepare(
            coordinate.ecosystem,
            coordinate.raw_name,
            coordinate.version,
            issues,
            ref=coordinate.import_ref,
        )
        if prepared is None:
            continue
        key = prepared["key"]
        if key not in incoming_groups:
            incoming_groups[key] = {"key": key, "prepared": prepared, "rows": []}
            group_order.append(key)
        incoming_groups[key]["rows"].append({"coordinate": coordinate, **prepared})

    items: list[ReconciledItem] = []
    merge_records: list[MergeRecord] = []
    conflicts: list[ConflictRecord] = []
    item_by_key: dict[str, ReconciledItem] = {}
    legacy_conflict_ids: dict[str, list[str]] = {}
    merge_sequence = 0
    conflict_sequence = 0

    for key in group_order:
        group = incoming_groups[key]
        canon: CanonicalName = group["prepared"]["canon"]
        rows: list[dict[str, Any]] = group["rows"]
        matched = legacy_groups.get(key, [])
        canonical_purl = next((row["purl"] for row in rows if row["purl"]), None)

        raw_coordinates_payload = [
            {
                "import_ref": row["coordinate"].import_ref,
                "source": row["coordinate"].source,
                "ecosystem": canon.ecosystem,
                "raw_name": row["coordinate"].raw_name,
                "version": row["coordinate"].version,
                "purl": row["purl"],
                "canonical_name": canon.canonical,
            }
            for row in rows
        ]
        import_refs = [row["coordinate"].import_ref for row in rows]

        if matched:
            legacy_refs: list[dict[str, Any]] = []
            access_grants: list[dict[str, str]] = []
            normalized_links = False

            for leg in matched:
                record: LegacyRecord = leg["record"]
                exact_raw = any(
                    row["coordinate"].raw_name.strip() == record.raw_name.strip()
                    for row in rows
                )
                basis = (
                    MatchBasis.EXACT_RAW.value
                    if exact_raw
                    else MatchBasis.NORMALIZED_EQUIVALENT.value
                )
                if not exact_raw:
                    normalized_links = True
                legacy_refs.append(
                    {
                        "legacy_id": record.legacy_id,
                        "ecosystem": canon.ecosystem,
                        "raw_name": record.raw_name,
                        "raw_coordinate": f"{canon.ecosystem}:{record.raw_name}",
                        "version": record.version,
                        "purl": leg["purl"],
                        "owner": record.owner,
                        "access": list(record.access),
                        "link_basis": basis,
                    }
                )
                for grant in record.access:
                    access_grants.append({"grant": grant, "legacy_id": record.legacy_id})

            disposition = (
                Disposition.MERGED.value if len(matched) > 1 else Disposition.LINKED.value
            )
            item_basis = (
                MatchBasis.NORMALIZED_EQUIVALENT.value
                if normalized_links
                else MatchBasis.EXACT_RAW.value
            )

            evidence_parts = [
                (
                    f"Identity key {key!r} matches {len(matched)} legacy record(s) "
                    f"under proof rule {canon.rule_id!r}."
                )
            ]
            variant_notes: list[str] = []
            for raw in raw_coordinates_payload:
                if raw["raw_name"].strip() != canon.canonical:
                    variant_notes.append(
                        f"import {raw['import_ref']} raw {raw['raw_name']!r}"
                    )
            for legacy_ref in legacy_refs:
                if legacy_ref["raw_name"].strip() != canon.canonical:
                    variant_notes.append(
                        f"legacy {legacy_ref['legacy_id']} raw {legacy_ref['raw_name']!r}"
                    )
            if variant_notes:
                evidence_parts.append(
                    "Raw spelling variants are proven equivalent by the ecosystem "
                    f"normalization rule {canon.rule_id!r} (canonical form "
                    f"{canon.canonical!r}): {'; '.join(variant_notes)}."
                )
            if len(matched) > 1:
                old_ids = ", ".join(ref["legacy_id"] for ref in legacy_refs)
                evidence_parts.append(
                    f"The legacy index stores {len(matched)} distinct old ids "
                    f"({old_ids}) for one proven item; they are consolidated into "
                    "a single PURL item and every old id and raw coordinate is retained."
                )
            if access_grants:
                evidence_parts.append(
                    f"{len(access_grants)} access grant(s) are carried onto the merged "
                    "item with per-grant legacy provenance; no grant is copied from "
                    "a record without a proven identity link."
                )
            rationale = " ".join(evidence_parts)

            item = ReconciledItem(
                item_key=key,
                canonical_purl=canonical_purl,
                ecosystem=canon.ecosystem,
                canonical_name=canon.canonical,
                rule_id=canon.rule_id,
                disposition=disposition,
                match_basis=item_basis,
                rationale=rationale,
                import_refs=import_refs,
                raw_coordinates=raw_coordinates_payload,
                legacy_refs=legacy_refs,
                legacy_ids=[ref["legacy_id"] for ref in legacy_refs],
                access_grants=access_grants,
                conflict_ids=[],
            )

            if len(matched) > 1 or normalized_links:
                merge_sequence += 1
                merge_id = f"MG-{merge_sequence:03d}"
                members: list[dict[str, Any]] = []
                for row in rows:
                    coordinate: ImportCoordinate = row["coordinate"]
                    members.append(
                        {
                            "side": "import",
                            "ref": coordinate.import_ref,
                            "legacy_id": None,
                            "raw_coordinate": f"{canon.ecosystem}:{coordinate.raw_name}",
                            "raw_name": coordinate.raw_name,
                            "canonical_name": canon.canonical,
                            "purl": row["purl"],
                            "basis": "import_variant",
                            "access": [],
                        }
                    )
                for leg, legacy_ref in zip(matched, legacy_refs):
                    record = leg["record"]
                    members.append(
                        {
                            "side": "legacy",
                            "ref": record.legacy_id,
                            "legacy_id": record.legacy_id,
                            "raw_coordinate": legacy_ref["raw_coordinate"],
                            "raw_name": record.raw_name,
                            "canonical_name": canon.canonical,
                            "purl": leg["purl"],
                            "basis": legacy_ref["link_basis"],
                            "access": list(record.access),
                        }
                    )
                merge_type = (
                    "legacy_variant_consolidation"
                    if len(matched) > 1
                    else "normalized_link"
                )
                merge_reason = (
                    f"Rule {canon.rule_id} proves that all listed raw coordinates "
                    f"canonicalize to {canon.canonical!r} in ecosystem "
                    f"{canon.ecosystem!r}; merging is allowed because equivalence is "
                    "deterministic and documented, not inferred from name similarity."
                )
                merge_records.append(
                    MergeRecord(
                        merge_id=merge_id,
                        item_key=key,
                        canonical_purl=canonical_purl,
                        rule_id=canon.rule_id,
                        rule_description=canon.rule_description,
                        merge_type=merge_type,
                        members=members,
                        consolidated_access=list(access_grants),
                        reason=merge_reason,
                    )
                )

        else:
            similar_groups: list[tuple[float, str, list[dict[str, Any]]]] = []
            for legacy_key, legs in legacy_groups.items():
                legacy_canon: CanonicalName = legs[0]["canon"]
                if legacy_canon.ecosystem != canon.ecosystem:
                    continue
                score = name_similarity(canon.canonical, legacy_canon.canonical)
                if score >= similarity_threshold:
                    similar_groups.append((score, legacy_key, legs))
            similar_groups.sort(key=lambda item: (-item[0], item[1]))

            if similar_groups:
                conflict_sequence += 1
                conflict_id = f"CF-{conflict_sequence:03d}"
                candidates: list[dict[str, Any]] = []
                for row in rows:
                    coordinate = row["coordinate"]
                    candidates.append(
                        {
                            "side": "import",
                            "ref": coordinate.import_ref,
                            "legacy_id": None,
                            "ecosystem": canon.ecosystem,
                            "raw_name": coordinate.raw_name,
                            "raw_coordinate": f"{canon.ecosystem}:{coordinate.raw_name}",
                            "version": coordinate.version,
                            "purl": row["purl"],
                            "similarity": None,
                            "access": [],
                        }
                    )
                score_descriptions = []
                for score, legacy_key, legs in similar_groups:
                    score_descriptions.append(f"{legacy_key} (similarity {score:.2f})")
                    for leg in legs:
                        record: LegacyRecord = leg["record"]
                        candidates.append(
                            {
                                "side": "legacy",
                                "ref": record.legacy_id,
                                "legacy_id": record.legacy_id,
                                "ecosystem": canon.ecosystem,
                                "raw_name": record.raw_name,
                                "raw_coordinate": f"{canon.ecosystem}:{record.raw_name}",
                                "version": record.version,
                                "purl": leg["purl"],
                                "similarity": round(score, 4),
                                "access": list(record.access),
                            }
                        )
                        legacy_conflict_ids.setdefault(record.legacy_id, []).append(
                            conflict_id
                        )

                reason = (
                    f"No ecosystem normalization rule equates {key!r} with the "
                    f"similar legacy identity key(s): {'; '.join(score_descriptions)}. "
                    f"Sequence similarity at/above threshold {similarity_threshold} is "
                    "a hint only and is not proof of identity."
                )
                conflict = ConflictRecord(
                    conflict_id=conflict_id,
                    kind=ConflictKind.SIMILAR_NAME_UNPROVEN.value,
                    status=ConflictStatus.PENDING_HUMAN_REVIEW.value,
                    title=(
                        f"Similar names require manual confirmation: "
                        f"{canon.ecosystem}:{canon.canonical}"
                    ),
                    reason=reason,
                    item_key=key,
                    candidates=candidates,
                    recommended_action=(
                        "Keep the coordinates as separate items; do not merge them and "
                        "do not transfer access qualifications. A governance owner "
                        "should confirm whether they are the same package and, if so, "
                        "record an explicit alias/merge decision."
                    ),
                )
                conflicts.append(conflict)
                rationale = (
                    "No proven identity match in the legacy index; one or more similar "
                    "legacy names were found but similarity is not a normalization "
                    "proof, so the group is held for manual review and no legacy access "
                    "is copied onto it."
                )
                item = ReconciledItem(
                    item_key=key,
                    canonical_purl=canonical_purl,
                    ecosystem=canon.ecosystem,
                    canonical_name=canon.canonical,
                    rule_id=canon.rule_id,
                    disposition=Disposition.PENDING_REVIEW.value,
                    match_basis=None,
                    rationale=rationale,
                    import_refs=import_refs,
                    raw_coordinates=raw_coordinates_payload,
                    legacy_refs=[],
                    legacy_ids=[],
                    access_grants=[],
                    conflict_ids=[conflict_id],
                )
            else:
                rationale = (
                    f"No legacy record shares identity key {key!r} under rule "
                    f"{canon.rule_id!r} and no similar legacy name reaches the review "
                    f"threshold {similarity_threshold}; register this as a new "
                    "PURL-governed item with no inherited access."
                )
                item = ReconciledItem(
                    item_key=key,
                    canonical_purl=canonical_purl,
                    ecosystem=canon.ecosystem,
                    canonical_name=canon.canonical,
                    rule_id=canon.rule_id,
                    disposition=Disposition.NEW.value,
                    match_basis=None,
                    rationale=rationale,
                    import_refs=import_refs,
                    raw_coordinates=raw_coordinates_payload,
                    legacy_refs=[],
                    legacy_ids=[],
                    access_grants=[],
                    conflict_ids=[],
                )

        items.append(item)
        item_by_key[key] = item

    # Cross-ecosystem same-name collisions: the PURL type is part of identity,
    # so these are recorded for awareness but always kept separate.
    universe: dict[str, list[dict[str, Any]]] = {}
    for key, group in incoming_groups.items():
        canon: CanonicalName = group["prepared"]["canon"]
        universe.setdefault(canon.canonical, []).append(
            {
                "side": "import_group",
                "ecosystem": canon.ecosystem,
                "key": key,
                "rows": group["rows"],
            }
        )
    for key, legs in legacy_groups.items():
        canon = legs[0]["canon"]
        universe.setdefault(canon.canonical, []).append(
            {"side": "legacy_group", "ecosystem": canon.ecosystem, "key": key, "legs": legs}
        )

    for canonical_name, sides in universe.items():
        ecosystems = sorted({side["ecosystem"] for side in sides})
        if len(ecosystems) < 2:
            continue
        conflict_sequence += 1
        conflict_id = f"CF-{conflict_sequence:03d}"
        candidates: list[dict[str, Any]] = []
        involved_item_keys: list[str] = []
        for side in sides:
            if side["side"] == "import_group":
                for row in side["rows"]:
                    coordinate = row["coordinate"]
                    candidates.append(
                        {
                            "side": "import",
                            "ref": coordinate.import_ref,
                            "legacy_id": None,
                            "ecosystem": side["ecosystem"],
                            "raw_name": coordinate.raw_name,
                            "raw_coordinate": f"{side['ecosystem']}:{coordinate.raw_name}",
                            "version": coordinate.version,
                            "purl": row["purl"],
                            "similarity": None,
                            "access": [],
                        }
                    )
                if side["key"] in item_by_key:
                    involved_item_keys.append(side["key"])
            else:
                for leg in side["legs"]:
                    record: LegacyRecord = leg["record"]
                    candidates.append(
                        {
                            "side": "legacy",
                            "ref": record.legacy_id,
                            "legacy_id": record.legacy_id,
                            "ecosystem": side["ecosystem"],
                            "raw_name": record.raw_name,
                            "raw_coordinate": f"{side['ecosystem']}:{record.raw_name}",
                            "version": record.version,
                            "purl": leg["purl"],
                            "similarity": None,
                            "access": list(record.access),
                        }
                    )
                    legacy_conflict_ids.setdefault(record.legacy_id, []).append(conflict_id)

        conflict = ConflictRecord(
            conflict_id=conflict_id,
            kind=ConflictKind.CROSS_ECOSYSTEM_SAME_NAME.value,
            status=ConflictStatus.SEPARATED_BY_PURL_TYPE.value,
            title=(
                f"Same normalized name across ecosystems: {canonical_name!r} "
                f"({', '.join(ecosystems)})"
            ),
            reason=(
                f"The raw name {canonical_name!r} normalizes to the same name in "
                f"ecosystems {ecosystems}, but a PURL identity always includes its type: "
                f"pkg:{ecosystems[0]}/{canonical_name} and the other type-specific PURLs "
                "are different packages. Name-only normalization would incorrectly "
                "collide them."
            ),
            item_key=None,
            candidates=candidates,
            recommended_action=(
                "Keep each PURL type as an independent item and never move access "
                "qualifications between ecosystems. The record is retained for "
                "governance awareness and name-reuse policy review."
            ),
        )
        conflicts.append(conflict)
        for item_key in involved_item_keys:
            if conflict_id not in item_by_key[item_key].conflict_ids:
                item_by_key[item_key].conflict_ids.append(conflict_id)

    legacy_trace: list[dict[str, Any]] = []
    incorporated_count = 0
    preserved_count = 0
    for entry in legacy_entries:
        record: LegacyRecord = entry["record"]
        key = entry["key"]
        item = item_by_key.get(key)
        if item is not None and item.disposition in (
            Disposition.LINKED.value,
            Disposition.MERGED.value,
        ):
            status = TraceStatus.INCORPORATED.value
            resolved_item_key = key
            incorporated_count += 1
        else:
            status = TraceStatus.PRESERVED_UNMATCHED.value
            resolved_item_key = None
            preserved_count += 1
        legacy_trace.append(
            {
                "legacy_id": record.legacy_id,
                "ecosystem": entry["canon"].ecosystem,
                "raw_name": record.raw_name,
                "raw_coordinate": f"{entry['canon'].ecosystem}:{record.raw_name}",
                "version": record.version,
                "purl": entry["purl"],
                "owner": record.owner,
                "access": list(record.access),
                "identity_key": key,
                "status": status,
                "resolved_item_key": resolved_item_key,
                "related_conflicts": list(legacy_conflict_ids.get(record.legacy_id, [])),
            }
        )

    disposition_counts = {disposition.value: 0 for disposition in Disposition}
    for item in items:
        disposition_counts[item.disposition] = disposition_counts.get(item.disposition, 0) + 1
    pending_count = sum(
        1 for conflict in conflicts if conflict.status == ConflictStatus.PENDING_HUMAN_REVIEW.value
    )
    separated_count = sum(
        1
        for conflict in conflicts
        if conflict.status == ConflictStatus.SEPARATED_BY_PURL_TYPE.value
    )

    effective_batch_id = batch_id or getattr(coordinates, "batch_id", None)
    summary: dict[str, Any] = {
        "batch_id": effective_batch_id,
        "ledger_id": index.ledger_id,
        "import_coordinates": len(batch_coordinates),
        "import_groups": len(items),
        "legacy_records": len(index.entries),
        "items": disposition_counts,
        "proven_merge_records": len(merge_records),
        "conflicts": {
            "total": len(conflicts),
            "pending_human_review": pending_count,
            "separated_by_purl_type": separated_count,
        },
        "legacy_trace": {
            "incorporated": incorporated_count,
            "preserved_unmatched": preserved_count,
        },
        "access_grants_consolidated": sum(len(item.access_grants) for item in items),
        "issues": len(issues),
        "similarity_threshold": similarity_threshold,
    }

    return ReconciliationReport(
        generated_at=stamp,
        similarity_threshold=similarity_threshold,
        summary=summary,
        items=items,
        merge_records=merge_records,
        conflicts=conflicts,
        legacy_trace=legacy_trace,
        normalization_rules=normalization_rule_catalog(),
        issues=issues,
        ledger_id=index.ledger_id,
        batch_id=effective_batch_id,
    )


def _md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def render_markdown(report: ReconciliationReport) -> str:
    lines: list[str] = []
    lines.append("# PURL import reconciliation report")
    lines.append("")
    lines.append("Import check step for migrating a raw-name governance ledger to PURL.")
    lines.append("")
    lines.append(f"- Generated at: `{report.generated_at}`")
    if report.ledger_id:
        lines.append(f"- Legacy index: `{report.ledger_id}`")
    if report.batch_id:
        lines.append(f"- Import batch: `{report.batch_id}`")
    lines.append(f"- Similar-name advisory threshold: `{report.similarity_threshold}`")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| --- | --- |")
    for key, value in report.summary.items():
        if isinstance(value, (dict, list)):
            rendered = json.dumps(value, ensure_ascii=False)
        else:
            rendered = str(value)
        lines.append(f"| {_md_cell(key)} | {_md_cell(rendered)} |")
    lines.append("")

    lines.append("## Reconciled items（导入核对项）")
    for item in report.items:
        lines.append("")
        lines.append(f"### {_md_cell(item.item_key)}")
        lines.append(f"- Canonical PURL: `{item.canonical_purl or ''}`")
        basis = f" (basis: `{item.match_basis}`)" if item.match_basis else ""
        lines.append(f"- Disposition: **{item.disposition}**{basis}")
        lines.append(f"- Proof rule: `{item.rule_id}`")
        lines.append(f"- Import references: {', '.join(f'`{ref}`' for ref in item.import_refs)}")
        if item.raw_coordinates:
            lines.append("- Raw coordinates preserved:")
            for raw in item.raw_coordinates:
                version = f"@{raw['version']}" if raw.get("version") else ""
                lines.append(
                    f"  - `{raw['import_ref']}` {raw['ecosystem']}:{_md_cell(raw['raw_name'])}"
                    f"{version} -> `{raw.get('purl') or ''}`"
                )
        if item.legacy_refs:
            lines.append("- Legacy references (old IDs and raw coordinates retained):")
            for ref in item.legacy_refs:
                version = f"@{ref['version']}" if ref.get("version") else ""
                access = ", ".join(ref.get("access") or []) or "-"
                lines.append(
                    f"  - `{ref['legacy_id']}` `{_md_cell(ref['raw_coordinate'])}`{version}"
                    f" -> `{ref.get('purl') or ''}` [`{ref['link_basis']}`] "
                    f"access: {_md_cell(access)}"
                )
        if item.access_grants:
            lines.append("- Access carried with provenance:")
            for grant in item.access_grants:
                lines.append(f"  - `{grant['grant']}` <- `{grant['legacy_id']}`")
        if item.conflict_ids:
            lines.append(
                "- Related conflicts: "
                + ", ".join(f"`{conflict_id}`" for conflict_id in item.conflict_ids)
            )
        lines.append(f"- Rationale: {_md_cell(item.rationale)}")

    lines.append("")
    lines.append("## Proven merges（相似名称为何合并）")
    if not report.merge_records:
        lines.append("")
        lines.append("No proven merge was required.")
    for merge in report.merge_records:
        lines.append("")
        lines.append(f"### {merge.merge_id} — {_md_cell(merge.item_key)}")
        lines.append(f"- Merge type: `{merge.merge_type}`; proof rule: `{merge.rule_id}`")
        lines.append(f"- Rule: {_md_cell(merge.rule_description)}")
        lines.append(f"- Target PURL: `{merge.canonical_purl or ''}`")
        lines.append("")
        lines.append("| Side | Reference | Raw coordinate | Canonical form | PURL | Basis |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for member in merge.members:
            lines.append(
                "| {side} | {ref} | `{raw}` | `{canonical}` | `{purl}` | {basis} |".format(
                    side=_md_cell(member["side"]),
                    ref=_md_cell(member["ref"]),
                    raw=_md_cell(member["raw_coordinate"]),
                    canonical=_md_cell(member["canonical_name"]),
                    purl=_md_cell(member.get("purl") or ""),
                    basis=_md_cell(member["basis"]),
                )
            )
        if merge.consolidated_access:
            access_text = ", ".join(
                f"`{grant['grant']}` from `{grant['legacy_id']}`"
                for grant in merge.consolidated_access
            )
            lines.append("")
            lines.append(f"- Consolidated access (with legacy provenance): {access_text}")
        lines.append(f"- Reason: {_md_cell(merge.reason)}")

    lines.append("")
    lines.append("## Conflicts for manual handling（为何留待确认）")
    if not report.conflicts:
        lines.append("")
        lines.append("No conflict records.")
    for conflict in report.conflicts:
        lines.append("")
        lines.append(
            f"### {conflict.conflict_id} [{conflict.kind}] {_md_cell(conflict.title)}"
        )
        lines.append(f"- Status: **{conflict.status}**")
        if conflict.item_key:
            lines.append(f"- Related item: `{conflict.item_key}`")
        lines.append(f"- Reason: {_md_cell(conflict.reason)}")
        lines.append("")
        lines.append("| Side | Reference | Ecosystem | Raw coordinate | PURL | Similarity | Access |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for candidate in conflict.candidates:
            access = ", ".join(candidate.get("access") or []) or "-"
            similarity = candidate.get("similarity")
            similarity_text = "-" if similarity is None else f"{similarity:.2f}"
            lines.append(
                "| {side} | {ref} | {eco} | `{raw}` | `{purl}` | {sim} | {access} |".format(
                    side=_md_cell(candidate["side"]),
                    ref=_md_cell(candidate["ref"]),
                    eco=_md_cell(candidate["ecosystem"]),
                    raw=_md_cell(candidate["raw_coordinate"]),
                    purl=_md_cell(candidate.get("purl") or ""),
                    sim=similarity_text,
                    access=_md_cell(access),
                )
            )
        lines.append("")
        lines.append(f"- Recommended action: {_md_cell(conflict.recommended_action)}")

    lines.append("")
    lines.append("## Legacy trace（旧编号与原始坐标回溯）")
    lines.append("")
    lines.append(
        "Every legacy id is listed here with its verbatim raw coordinate and final "
        "fate, so old references can always be queried back from the output."
    )
    lines.append("")
    lines.append(
        "| Legacy id | Raw coordinate | PURL | Status | Resolved item | Related conflicts | Access |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for trace in report.legacy_trace:
        access = ", ".join(trace.get("access") or []) or "-"
        resolved = trace.get("resolved_item_key") or "-"
        related = ", ".join(trace.get("related_conflicts") or []) or "-"
        lines.append(
            "| {legacy_id} | `{raw}` | `{purl}` | {status} | `{resolved}` | {related} | {access} |".format(
                legacy_id=_md_cell(trace["legacy_id"]),
                raw=_md_cell(trace["raw_coordinate"]),
                purl=_md_cell(trace.get("purl") or ""),
                status=_md_cell(trace["status"]),
                resolved=_md_cell(resolved),
                related=_md_cell(related),
                access=_md_cell(access),
            )
        )

    if report.issues:
        lines.append("")
        lines.append("## Issues")
        lines.append("")
        for issue in report.issues:
            lines.append(
                f"- `{issue.get('ref')}` {issue.get('stage')}: "
                f"{_md_cell(issue.get('error'))}"
            )

    lines.append("")
    lines.append("## Normalization rules")
    lines.append("")
    for rule in report.normalization_rules:
        lines.append(
            f"- `{rule['rule_id']}` ({rule['ecosystems']}): "
            f"{_md_cell(rule['description'])}"
        )
    lines.append("")
    return "\n".join(lines)


def render_console_summary(report: ReconciliationReport) -> str:
    summary = report.summary
    lines = [
        "PURL import reconciliation complete",
        f"  import coordinates : {summary['import_coordinates']} -> {summary['import_groups']} groups",
        f"  legacy records     : {summary['legacy_records']}",
        "  item dispositions  : "
        + ", ".join(f"{key}={value}" for key, value in summary["items"].items()),
        f"  proven merges      : {summary['proven_merge_records']}",
        "  conflicts          : "
        + ", ".join(f"{key}={value}" for key, value in summary["conflicts"].items()),
        "  legacy trace       : "
        + ", ".join(f"{key}={value}" for key, value in summary["legacy_trace"].items()),
        f"  grants consolidated: {summary['access_grants_consolidated']}",
        f"  issues             : {summary['issues']}",
    ]
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m packageurl.contrib.reconcile",
        description=(
            "Reconcile raw package coordinates against a legacy raw-name "
            "governance index and emit a PURL migration audit report."
        ),
    )
    parser.add_argument("--ledger", required=True, type=Path, help="Legacy index JSON file")
    parser.add_argument(
        "--coordinates",
        required=True,
        type=Path,
        help="Import coordinate batch JSON file",
    )
    parser.add_argument("--json-output", type=Path, help="Write the full JSON report here")
    parser.add_argument("--markdown-output", type=Path, help="Write the Markdown audit here")
    parser.add_argument(
        "--similarity-threshold",
        type=float,
        default=0.70,
        help="Advisory sequence-similarity threshold for review candidates (default 0.70)",
    )
    parser.add_argument(
        "--fail-on-pending",
        action="store_true",
        help="Exit with status 1 when pending human-review conflicts exist",
    )
    args = parser.parse_args(argv)

    ledger = load_legacy_index(args.ledger)
    batch = load_import_batch(args.coordinates)
    report = reconcile_imports(
        batch.coordinates,
        ledger,
        similarity_threshold=args.similarity_threshold,
        batch_id=batch.batch_id,
    )

    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(report.to_json(), encoding="utf-8")
    if args.markdown_output:
        args.markdown_output.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_output.write_text(report.render_markdown(), encoding="utf-8")

    print(render_console_summary(report))
    if args.json_output:
        print(f"JSON report      : {args.json_output}")
    if args.markdown_output:
        print(f"Markdown report  : {args.markdown_output}")

    if args.fail_on_pending and report.summary["conflicts"]["pending_human_review"]:
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
