"""Approval tracking for internal artifacts across the Pipfile.lock -> pylock migration.

An *approval* records that a human has signed off on a specific distribution
artifact. The sign-off binds two pieces of identity together:

* the index the artifact was approved on (its *index identity*), and
* the content hashes of the approved artifact.

Approvals live in the legacy ``Pipfile.lock`` and are carried into the
PEP 751 ``pylock.toml`` under the ``tool.pipenv.approvals`` table. They are
tool-specific data, so another PEP 751 reader ignores them while pipenv keeps
the sign-off across the round trip.

Three outcomes are possible when an approval is checked against the artifact
actually present in the lock:

``RETAINED``
    The approval has an explicit source, and both the index identity and every
    approved hash are reproduced by the lock entry. The original approval is
    honoured.

``PENDING``
    The approval cannot be fully restored. Either the historical lock entry
    carried no explicit source (only a version and hashes survive), so its
    index identity is unknown, or the conversion dropped the index identity.
    A human must confirm before the artifact may be installed.

``SOURCE_MISMATCH``
    The approval names a source, but the lock entry resolves to a different
    index and/or different hashes. This is never silently accepted.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

# Marker key carried on a reloaded Pipfile.lock entry for an entry that an
# approval did not restore cleanly. The sync entrypoint refuses to install any
# entry carrying it. Underscore-prefixed so plette/toml tooling treats it as
# metadata rather than a pip requirement field.
PENDING_APPROVAL_KEY = "_pending_approval"


class ApprovalStatus(str, Enum):
    """Result of checking an approval against a resolved lock entry."""

    RETAINED = "retained"
    PENDING = "pending"
    SOURCE_MISMATCH = "source-mismatch"


@dataclass
class ApprovalRecord:
    """A single approval, serialised under ``tool.pipenv.approvals``."""

    name: str
    version: str
    hashes: List[str]
    index_url: Optional[str] = None
    index_name: Optional[str] = None
    explicit_source: bool = True

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "name": self.name,
            "version": self.version,
            "hashes": list(self.hashes),
            "explicit-source": self.explicit_source,
        }
        if self.index_url is not None:
            data["index-url"] = self.index_url
        if self.index_name is not None:
            data["index-name"] = self.index_name
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ApprovalRecord":
        return cls(
            name=data["name"],
            version=str(data.get("version", "")),
            hashes=list(data.get("hashes", [])),
            index_url=data.get("index-url"),
            index_name=data.get("index-name"),
            explicit_source=bool(data.get("explicit-source", True)),
        )


@dataclass
class ApprovalResolution:
    """The outcome of checking one approval against a lock entry."""

    record: ApprovalRecord
    status: ApprovalStatus
    reason: str
    package: Optional[Dict[str, Any]] = None

    @property
    def name(self) -> str:
        return self.record.name

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.record.name,
            "version": self.record.version,
            "status": self.status.value,
            "reason": self.reason,
            "index-url": self.record.index_url,
            "index-name": self.record.index_name,
            "explicit-source": self.record.explicit_source,
        }


@dataclass
class ApprovalLedger:
    """All approvals carried by a lock, plus the reconciliation results."""

    records: List[ApprovalRecord] = field(default_factory=list)
    resolutions: List[ApprovalResolution] = field(default_factory=list)

    def to_tool_table(self) -> List[Dict[str, Any]]:
        return [record.to_dict() for record in self.records]

    @classmethod
    def from_tool_table(cls, data: Any) -> "ApprovalLedger":
        if not isinstance(data, list):
            return cls()
        return cls(
            records=[
                ApprovalRecord.from_dict(item)
                for item in data
                if isinstance(item, dict) and "name" in item
            ]
        )

    @property
    def pending(self) -> List[ApprovalResolution]:
        return [
            resolution
            for resolution in self.resolutions
            if resolution.status == ApprovalStatus.PENDING
        ]

    @property
    def blocked_names(self) -> set:
        """Names that must not be selected by the sync entrypoint."""
        return {
            resolution.name
            for resolution in self.resolutions
            if resolution.status in {
                ApprovalStatus.PENDING,
                ApprovalStatus.SOURCE_MISMATCH,
            }
        }


def _name_version_key(name: str, version: str) -> str:
    from pipenv.patched.pip._vendor.packaging.utils import canonicalize_name

    return f"{canonicalize_name(name)}=={version}"


def _normalise_version(version: Any) -> str:
    text = str(version or "").strip()
    return text[2:] if text.startswith("==") else text


def _normalise_hash(value: str) -> str:
    return str(value).strip().lower()


def build_ledger_from_lockfile(
    lockfile_data: Dict[str, Any],
    approved_names: List[str],
) -> ApprovalLedger:
    """Export approvals for ``approved_names`` from a Pipfile.lock.

    The approval is bound to the entry's index identity (when the historical
    lock names one) and its hashes. Entries that only record a version and
    hashes are still read, but flagged ``explicit_source=False`` so the reload
    knows their index identity cannot be restored and asks for confirmation.
    """
    sources = lockfile_data.get("_meta", {}).get("sources", []) or []
    default_source = sources[0] if sources else {}
    url_by_name = {
        source.get("name"): _normalise_index_url(source.get("url", ""))
        for source in sources
        if source.get("name")
    }

    # Approvals are per lock entry, not per name: the same name+version can be
    # approved on two different indexes, so keep every matching entry instead
    # of collapsing the default and develop sections.
    entries: List[tuple] = []
    for section in ("default", "develop"):
        entries.extend((lockfile_data.get(section) or {}).items())

    records: List[ApprovalRecord] = []
    requested = set(approved_names)
    for name, package_data in entries:
        if name not in requested:
            continue
        explicit = "index" in package_data
        index_name = package_data.get("index") if explicit else None
        if explicit and index_name in url_by_name:
            index_url = url_by_name[index_name]
        elif explicit:
            # An index name with no matching _meta source cannot be resolved.
            index_url = None
        else:
            # Historical entry with no explicit source: fall back to the first
            # configured source for readability, but keep explicit_source=False
            # so the identity is not treated as trustworthy.
            index_name = default_source.get("name")
            index_url = _normalise_index_url(default_source.get("url", "")) or None
        records.append(
            ApprovalRecord(
                name=name,
                version=_normalise_version(package_data.get("version")),
                hashes=sorted(
                    _normalise_hash(value)
                    for value in package_data.get("hashes", [])
                ),
                index_url=index_url,
                index_name=index_name,
                explicit_source=explicit,
            )
        )
    return ApprovalLedger(records=records)


def _normalise_index_url(url: Optional[str]) -> str:
    if not url:
        return ""
    return url.rstrip("/") + "/"


def _package_hashes(package: Dict[str, Any]) -> set:
    """All content hashes a pylock package entry pins, across file kinds."""
    hashes = set()
    for wheel in package.get("wheels", []) or []:
        hashes.update(
            _normalise_hash(f"{algorithm}:{digest}")
            for algorithm, digest in (wheel.get("hashes") or {}).items()
        )
    sdist = package.get("sdist")
    if isinstance(sdist, dict):
        hashes.update(
            _normalise_hash(f"{algorithm}:{digest}")
            for algorithm, digest in (sdist.get("hashes") or {}).items()
        )
    archive = package.get("archive")
    if isinstance(archive, dict):
        hashes.update(
            _normalise_hash(f"{algorithm}:{digest}")
            for algorithm, digest in (archive.get("hashes") or {}).items()
        )
    # Hashes that had no matching Simple API file survive in tool.pipenv.
    hashes.update(
        _normalise_hash(value)
        for value in (
            package.get("tool", {}).get("pipenv", {}).get("hashes", []) or []
        )
    )
    return hashes


def reconcile_ledger(
    ledger: ApprovalLedger,
    packages: List[Dict[str, Any]],
) -> ApprovalLedger:
    """Check every approval against the matching pylock package entry."""
    index_by_key: Dict[str, List[Dict[str, Any]]] = {}
    for package in packages:
        key = _name_version_key(package.get("name", ""), package.get("version", ""))
        index_by_key.setdefault(key, []).append(package)

    resolutions: List[ApprovalResolution] = []
    for record in ledger.records:
        key = _name_version_key(record.name, record.version)
        resolutions.append(_resolve_record(record, index_by_key.get(key, [])))
    ledger.resolutions = resolutions
    return ledger


def _resolve_record(
    record: ApprovalRecord,
    candidates: List[Dict[str, Any]],
) -> ApprovalResolution:
    if not candidates:
        return ApprovalResolution(
            record=record,
            status=ApprovalStatus.PENDING,
            reason=(
                "no pylock package entry matches "
                f"{record.name}=={record.version}; identity cannot be restored"
            ),
        )

    # The same name+version can be approved on two indexes. Use the approved
    # index identity to pick the right entry instead of treating it as
    # ambiguous.
    package = None
    if record.explicit_source and record.index_url:
        wanted_url = _normalise_index_url(record.index_url)
        package = next(
            (
                candidate
                for candidate in candidates
                if _normalise_index_url(candidate.get("index")) == wanted_url
            ),
            None,
        )
        if package is None:
            return ApprovalResolution(
                record=record,
                status=ApprovalStatus.SOURCE_MISMATCH,
                package=candidates[0],
                reason=(
                    f"no entry for {record.name}=={record.version} comes from the "
                    f"approved index {record.index_url!r}; found indexes "
                    f"{sorted({candidate.get('index') for candidate in candidates})}"
                ),
            )
    elif len(candidates) == 1:
        package = candidates[0]
    else:
        return ApprovalResolution(
            record=record,
            status=ApprovalStatus.PENDING,
            package=candidates[0],
            reason=(
                f"{len(candidates)} entries share {record.name}=={record.version} and "
                "the approval names no source; the artifact cannot be uniquely identified"
            ),
        )

    actual_index = package.get("index")
    actual_hashes = _package_hashes(package)
    approved_hashes = {_normalise_hash(value) for value in record.hashes}

    if not record.explicit_source or not record.index_url:
        return ApprovalResolution(
            record=record,
            status=ApprovalStatus.PENDING,
            package=package,
            reason=(
                "historical approval recorded version and hashes without an "
                "explicit source; the index identity is unknown and needs "
                "manual confirmation"
            ),
        )

    index_matches = bool(actual_index) and _normalise_index_url(
        actual_index
    ) == _normalise_index_url(record.index_url)
    hash_matches = bool(approved_hashes) and approved_hashes.issubset(actual_hashes)

    if index_matches and hash_matches:
        return ApprovalResolution(
            record=record,
            status=ApprovalStatus.RETAINED,
            package=package,
            reason="index identity and all approved hashes match the lock entry",
        )

    problems = []
    if not index_matches:
        problems.append(
            f"approved index {record.index_url!r} does not match entry index "
            f"{actual_index!r}"
        )
    if not hash_matches:
        missing = sorted(approved_hashes - actual_hashes)
        problems.append(f"approved hashes not present in the entry: {missing}")
    return ApprovalResolution(
        record=record,
        status=ApprovalStatus.SOURCE_MISMATCH,
        package=package,
        reason="; ".join(problems),
    )
