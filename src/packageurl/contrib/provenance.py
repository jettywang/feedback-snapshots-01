# -*- coding: utf-8 -*-
#
# SPDX-License-Identifier: MIT
#
# Offline member provenance verification for component ledgers that track
# both a source tree listing and release archive member indexes.

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from dataclasses import field
from enum import Enum
from typing import Optional

from packageurl import PackageURL
from packageurl import normalize_subpath


class ProvenanceVerdict(str, Enum):
    """
    Outcome of an offline member provenance check.
    """

    #: a specific archive member is proven by a confirmed mapping
    ARCHIVE_MEMBER_CONFIRMED = "archive_member_confirmed"
    #: the path exists in the source tree listing only
    SOURCE_PATH_CONFIRMED = "source_path_confirmed"
    #: several sources normalize to the same path and cannot be ranked
    AMBIGUOUS = "ambiguous"
    #: archive identity or mapping is insufficient to decide
    UNDETERMINED = "undetermined"


def normalize_member_path(path: str | None) -> str | None:
    """
    Return a decoded and normalized member or source `path` using the same
    rules as a purl subpath, or None for empty input.
    """
    if not path:
        return None
    return normalize_subpath(path, encode=False)


@dataclass(frozen=True)
class ArchiveManifest:
    """
    Caller-provided identity of one release archive and its member index.
    `members` holds the original member names in index order; the order is
    preserved for traceability but never used to rank candidates.
    """

    archive_id: str
    members: tuple[str, ...]
    commit: Optional[str] = None

    @classmethod
    def from_members(cls, archive_id, members, commit=None):
        return cls(archive_id=archive_id, members=tuple(members), commit=commit)


@dataclass(frozen=True)
class PathMapping:
    """
    A confirmed source path to archive member mapping.
    `basis` records why this mapping is trusted (for instance a checksum
    match or a manual review reference) and is echoed back in the evidence.
    """

    source_path: str
    archive_id: str
    member_name: str
    basis: str


@dataclass
class MemberEvidence:
    """
    One archive member involved in a provenance check, with its original
    name as found in the member index.
    """

    archive_id: str
    member_name: str
    normalized_path: Optional[str] = None
    mapping_basis: Optional[str] = None
    to_dict = dataclasses.asdict


@dataclass
class ProvenanceReport:
    """
    Reviewable attribution evidence for one purl subpath lookup.
    """

    purl: str
    coordinates: dict
    subpath_raw: Optional[str]
    subpath_normalized: Optional[str]
    verdict: ProvenanceVerdict
    reason: str
    source_matches: list = field(default_factory=list)
    member_matches: list = field(default_factory=list)
    collisions: dict = field(default_factory=dict)
    to_dict = dataclasses.asdict


def _index_by_normalized(paths):
    """
    Return a mapping of normalized path to list of original paths.
    """
    index = {}
    for path in paths:
        normalized = normalize_member_path(path)
        if normalized:
            index.setdefault(normalized, []).append(path)
    return index


def verify_member_provenance(purl, source_listing, manifests, mappings):
    """
    Return a ProvenanceReport checking the subpath of the raw `purl` string
    against a component ledger, fully offline:

    - `source_listing`: original paths of the source tree listing.
    - `manifests`: iterable of ArchiveManifest, the caller-provided archive
      identities and member indexes.
    - `mappings`: iterable of PathMapping, the already confirmed source to
      archive path mappings.

    The report distinguishes a specific proven archive member, a path only
    confirmed in the source tree, and cases where the archive identity or
    the mappings are insufficient. When several sources normalize to the
    same path the report is ambiguous and lists every candidate sorted by
    archive identity and member name, never picked by index order.
    """
    purl_obj = PackageURL.from_string(purl)
    subpath_raw = purl.partition("#")[2] or None
    subpath_normalized = purl_obj.subpath

    report = ProvenanceReport(
        purl=purl,
        coordinates=purl_obj.to_dict(),
        subpath_raw=subpath_raw,
        subpath_normalized=subpath_normalized,
        verdict=ProvenanceVerdict.UNDETERMINED,
        reason="",
    )

    if not subpath_normalized:
        report.reason = "the purl carries no subpath to check"
        return report

    source_index = _index_by_normalized(source_listing)
    report.source_matches = sorted(source_index.get(subpath_normalized, []))

    manifests_by_id = {manifest.archive_id: manifest for manifest in manifests}
    member_indexes = {
        archive_id: _index_by_normalized(manifest.members)
        for archive_id, manifest in manifests_by_id.items()
    }

    colliding_sources = source_index.get(subpath_normalized, [])
    if len(colliding_sources) > 1:
        report.collisions[subpath_normalized] = [
            f"source:{path}" for path in sorted(colliding_sources)
        ]

    matching_mappings = [
        mapping
        for mapping in mappings
        if normalize_member_path(mapping.source_path) == subpath_normalized
    ]

    if len(matching_mappings) > 1:
        report.verdict = ProvenanceVerdict.AMBIGUOUS
        report.member_matches = [
            MemberEvidence(
                archive_id=mapping.archive_id,
                member_name=mapping.member_name,
                normalized_path=normalize_member_path(mapping.member_name),
                mapping_basis=mapping.basis,
            )
            for mapping in sorted(
                matching_mappings, key=lambda m: (m.archive_id, m.member_name)
            )
        ]
        report.reason = (
            "several confirmed mappings cover this normalized path; "
            "refusing to pick one by index order"
        )
        return report

    if matching_mappings:
        mapping = matching_mappings[0]
        manifest = manifests_by_id.get(mapping.archive_id)
        if manifest is None:
            report.reason = (
                f"mapping basis {mapping.basis!r} points at archive "
                f"{mapping.archive_id!r} which is not part of the provided "
                "member indexes"
            )
            return report
        if mapping.member_name not in manifest.members:
            report.reason = (
                f"mapped member {mapping.member_name!r} is absent from the "
                f"member index of archive {mapping.archive_id!r}"
            )
            return report
        report.verdict = ProvenanceVerdict.ARCHIVE_MEMBER_CONFIRMED
        report.member_matches = [
            MemberEvidence(
                archive_id=mapping.archive_id,
                member_name=mapping.member_name,
                normalized_path=normalize_member_path(mapping.member_name),
                mapping_basis=mapping.basis,
            )
        ]
        report.reason = (
            f"source path is mapped to member {mapping.member_name!r} of "
            f"archive {mapping.archive_id!r} (basis: {mapping.basis})"
        )
        return report

    candidates = []
    for archive_id, member_index in member_indexes.items():
        for member_name in member_index.get(subpath_normalized, []):
            candidates.append(
                MemberEvidence(
                    archive_id=archive_id,
                    member_name=member_name,
                    normalized_path=subpath_normalized,
                )
            )
    candidates.sort(key=lambda ev: (ev.archive_id, ev.member_name))

    if len(candidates) > 1:
        report.verdict = ProvenanceVerdict.AMBIGUOUS
        report.member_matches = candidates
        report.collisions[subpath_normalized] = [
            f"archive:{ev.archive_id}:{ev.member_name}" for ev in candidates
        ]
        report.reason = (
            "members of several archives normalize to this path and no "
            "confirmed mapping disambiguates them"
        )
        return report

    if report.source_matches:
        report.verdict = ProvenanceVerdict.SOURCE_PATH_CONFIRMED
        report.member_matches = candidates
        report.reason = "path exists in the source tree listing"
        if candidates:
            report.reason += (
                "; a member with the same normalized name exists in archive "
                f"{candidates[0].archive_id!r} but no confirmed mapping "
                "supports it"
            )
        return report

    if candidates:
        report.member_matches = candidates
        report.reason = (
            f"member {candidates[0].member_name!r} of archive "
            f"{candidates[0].archive_id!r} matches by name only; no "
            "confirmed mapping supports it"
        )
        return report

    report.reason = "path is absent from the source listing and every member index"
    return report
