"""Approval registry and Pipfile.lock basis loading."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .model import Approval, LockBasis, LockEntry, canonical_name


def load_lock_basis(lock_path: str | Path) -> LockBasis:
    """Parse a Pipfile.lock into approved versions + declared sources.

    Mirrors the way ``pipenv/routines/clean.py`` reads
    ``project.lockfile.content``: every non-``_meta`` mapping section is a
    lock category whose package names are kept by ``pipenv clean``.
    """
    path = Path(lock_path)
    content = json.loads(path.read_text(encoding="utf-8"))
    sources: dict[str, str] = {}
    meta = content.get("_meta") or {}
    for source in meta.get("sources", []) or []:
        if isinstance(source, dict) and source.get("name"):
            sources[source["name"]] = source.get("url", "")

    basis = LockBasis(path=str(path), sources=sources)
    for section, packages in content.items():
        if section == "_meta" or not isinstance(packages, dict):
            continue
        for raw_name, spec in packages.items():
            if not isinstance(spec, dict):
                continue
            version = str(spec.get("version", "")).lstrip("=").strip()
            hashes = tuple(spec.get("hashes") or ())
            source_name = spec.get("index") or spec.get("source")
            source_url = sources.get(source_name) if source_name else None
            entry = LockEntry(
                section=section,
                name=raw_name,
                canonical=canonical_name(raw_name),
                version=version,
                hashes=hashes,
                source_name=source_name,
                source_url=source_url,
            )
            basis.entries.setdefault(entry.canonical, []).append(entry)
    return basis


class ApprovalRegistry:
    """Patch-baseline approvals keyed by canonical name."""

    def __init__(self, approvals: list[Approval], revoked_source_ids: set[str] | None = None):
        self.approvals = approvals
        self.revoked_source_ids = revoked_source_ids or set()
        self._by_name: dict[str, list[Approval]] = {}
        for approval in approvals:
            self._by_name.setdefault(approval.canonical, []).append(approval)

    @classmethod
    def from_manifest(cls, manifest: dict[str, Any]) -> "ApprovalRegistry":
        approvals = [
            Approval(
                approval_id=item["approval_id"],
                name=item["name"],
                canonical=canonical_name(item["name"]),
                version=item["version"],
                source_id=item["source_id"],
                source_kind=item.get("source_kind", "index"),
                source_url=item.get("source_url"),
                artifact=item.get("artifact"),
                sha256=item.get("sha256"),
                lock_section=item.get("lock_section"),
                source_name=item.get("source_name"),
                issued_by=item.get("issued_by"),
                note=item.get("note"),
            )
            for item in manifest.get("approvals", [])
        ]
        revoked = {
            item["source_id"]
            for item in manifest.get("revoked_sources", [])
            if item.get("source_id")
        }
        return cls(approvals, revoked)

    def for_name(self, canonical: str) -> list[Approval]:
        return self._by_name.get(canonical_name(canonical), [])

    def match(self, dist: Any) -> Approval | None:
        """Return the approval that exactly binds this install identity."""
        for approval in self.for_name(dist.canonical):
            if approval.matches_dist(dist):
                return approval
        return None

    def is_revoked_source(self, source_id: str | None) -> bool:
        return bool(source_id) and source_id in self.revoked_source_ids

    def source_approval_for(self, source_id: str | None) -> Approval | None:
        """Return any approval bound to this source identity (source-level check)."""
        if not source_id:
            return None
        for approval in self.approvals:
            if approval.source_id == source_id:
                return approval
        return None
