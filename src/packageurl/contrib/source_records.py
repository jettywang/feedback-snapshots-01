# -*- coding: utf-8 -*-
#
# Copyright (c) the purl authors
# SPDX-License-Identifier: MIT
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

# Visit https://github.com/package-url/packageurl-python for support and
# download.

"""
Offline source-record provenance for the URL -> Package URL conversion.

The existing :mod:`packageurl.contrib.url2purl` converter compresses an
observed URL (a download request, a package description page or a navigation
entry) into a canonical Package URL coordinate.  A preservation manifest from
an internal mirror is richer than that coordinate: it bundles the requests
that were actually downloaded together with the files kept on hand and their
accompanying digests, plus description pages that duty officers recorded by
hand.

This module provides an offline registry that:

* keeps every original :class:`SourceObservation` (URL, kind, recorded digest,
  artifact reference and raw manifest payload) verbatim;
* derives the coordinate of each observation with the *existing* converter and
  groups observations by that coordinate;
* evaluates, on demand and entirely offline, whether a download record's
  accompanying digest matches the artifact file on hand;
* preserves description pages, missing-file downloads and digest conflicts as
  first-class observations instead of dropping or merging them away.

The evidence status of a record is a pure function of that record's own
accompanying digest and its own artifact file: withdrawing or altering one
artifact only changes the evidence of the records paired with it.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from dataclasses import field
from enum import Enum
from pathlib import Path
from typing import Any
from typing import Callable
from typing import Iterable
from typing import Mapping
from typing import Optional
from typing import Union

from packageurl import PackageURL
from packageurl.contrib.url2purl import url2purl as default_url2purl

__all__ = [
    "Digest",
    "DigestError",
    "EvidenceStatus",
    "ObservationKind",
    "SourceObservation",
    "ObservationEvidence",
    "CoordinateRecord",
    "ProvenanceReport",
    "SourceRecordRegistry",
    "load_manifest_records",
    "organize_manifest",
    "coordinate_key",
    "compute_bytes_digest",
    "compute_file_digest",
]


# ---------------------------------------------------------------------------
# Manifest field aliases (the preservation lists use a mix of recording styles)
# ---------------------------------------------------------------------------

_ID_KEYS = (
    "record_id",
    "id",
    "observation_id",
    "recordId",
    "uid",
    "记录编号",
)
_URL_KEYS = (
    "url",
    "request_url",
    "requestUrl",
    "observed_url",
    "target_url",
    "link",
    "href",
    "download_url",
    "下载地址",
    "请求地址",
    "链接",
)
_KIND_KEYS = (
    "kind",
    "record_type",
    "recordType",
    "observation_type",
    "category",
    "type",
    "记录类型",
    "类型",
)
_DIGEST_KEYS = (
    "digest",
    "recorded_digest",
    "summary",
    "checksum",
    "digest_value",
    "integrity",
    "hash",
    "sha256",
    "sha512",
    "sha1",
    "md5",
    "digest_summary",
    "摘要",
    "摘要值",
    "校验和",
)
_PATH_KEYS = (
    "artifact_path",
    "artifact",
    "artifact_file",
    "file_path",
    "local_path",
    "local_file",
    "stored_path",
    "path",
    "file",
    "filename",
    "本地文件",
    "文件路径",
    "制品路径",
)
_SOURCE_KEYS = (
    "source",
    "manifest",
    "origin",
    "provenance",
    "batch",
    "来源",
)
_REQUEST_KEYS = ("request", "http_request", "request_info", "http")
_AT_KEYS = ("observed_at", "timestamp", "recorded_at", "collected_at", "time", "时间")
_TITLE_KEYS = ("title", "name", "page_title", "标题")
_NOTE_KEYS = ("note", "notes", "comment", "remarks", "备注", "说明")


def _first(data: Mapping[str, Any], keys: Iterable[str]) -> Any:
    """Return the first non-empty value found for any of ``keys``."""
    for key in keys:
        if key in data and data[key] is not None and data[key] != "":
            return data[key]
    return None


# ---------------------------------------------------------------------------
# Digest handling
# ---------------------------------------------------------------------------


class DigestError(ValueError):
    """Raised when a digest summary cannot be parsed or an algorithm is unknown."""


@dataclass(frozen=True)
class Digest:
    """
    A content digest carrying its algorithm and lowercase hexadecimal value.

    Common manifest spellings are accepted: ``"sha256:<hex>"``,
    ``"sha256=<hex>"``, ``"sha256 <hex>"``, a ``{"algorithm", "value"}``
    mapping or a bare hex digest whose algorithm is guessed from its length
    (MD5/SHA-1/SHA-256/SHA-512).
    """

    algorithm: str
    value: str

    def __post_init__(self) -> None:
        algorithm = self.algorithm.strip().lower().replace("-", "").replace("_", "")
        if not algorithm:
            raise DigestError("Digest algorithm is required.")
        value = self.value.strip().lower()
        if value.startswith("0x"):
            value = value[2:]
        if not value or any(char not in "0123456789abcdef" for char in value):
            raise DigestError(f"Digest value must be hexadecimal: {self.value!r}")
        object.__setattr__(self, "algorithm", algorithm)
        object.__setattr__(self, "value", value)

    @classmethod
    def parse(cls, digest: Union["Digest", str, Mapping[str, Any], None]) -> Optional["Digest"]:
        """Parse a digest, returning ``None`` for empty input."""
        if digest is None:
            return None
        if isinstance(digest, Digest):
            return digest
        if isinstance(digest, Mapping):
            return cls._parse_mapping(digest)
        if isinstance(digest, str):
            return cls._parse_string(digest.strip())
        raise DigestError(f"Unsupported digest representation: {digest!r}")

    @classmethod
    def _parse_mapping(cls, data: Mapping[str, Any]) -> Optional["Digest"]:
        algorithm_keys = (
            "algorithm",
            "algo",
            "hash_algorithm",
            "digest_algorithm",
            "摘要算法",
        )
        for algorithm_key in algorithm_keys:
            algorithm = data.get(algorithm_key)
            for value_key in ("value", "digest", "hash", "checksum", "hex", "摘要值"):
                value = data.get(value_key)
                if algorithm and value:
                    return cls(str(algorithm), str(value))
        for algorithm, value in data.items():
            if isinstance(value, str) and value.strip():
                return cls(str(algorithm), value)
        return None

    @classmethod
    def _parse_string(cls, text: str) -> Optional["Digest"]:
        if not text:
            return None
        for separator in (":", "="):
            if separator in text:
                algorithm, _, value = text.partition(separator)
                algorithm = algorithm.strip().lower()
                value = value.strip()
                if algorithm and value and algorithm not in ("hex", "digest", "hash"):
                    return cls(algorithm, value)
        parts = text.split()
        if len(parts) == 2 and all(char in "0123456789abcdefABCDEF" for char in parts[1]):
            return cls(parts[0], parts[1])
        if all(char in "0123456789abcdefABCDEF" for char in text):
            guessed_algorithm = _guess_algorithm_for_hex(text)
            if guessed_algorithm:
                return cls(guessed_algorithm, text)
        raise DigestError(f"Cannot parse digest summary: {text!r}")

    def to_string(self, separator: str = ":") -> str:
        return f"{self.algorithm}{separator}{self.value}"

    def matches_hex(self, actual_hex: str) -> bool:
        return self.value == actual_hex.strip().lower()

    def verify_bytes(self, data: bytes) -> bool:
        return self.matches_hex(hashlib.new(self.algorithm, data).hexdigest())

    def verify_file(self, path: Union[str, Path], chunk_size: int = 65536) -> bool:
        actual = compute_file_digest(path, self.algorithm, chunk_size)
        return self.matches_hex(actual.value)

    def __str__(self) -> str:
        return self.to_string()


def _guess_algorithm_for_hex(hex_value: str) -> Optional[str]:
    return {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(hex_value))


def compute_bytes_digest(data: bytes, algorithm: str = "sha256") -> Digest:
    """Return the :class:`Digest` of raw ``data`` using ``algorithm``."""
    normalized = algorithm.strip().lower().replace("-", "").replace("_", "")
    return Digest(normalized, hashlib.new(normalized, data).hexdigest())


def compute_file_digest(
    path: Union[str, Path], algorithm: str = "sha256", chunk_size: int = 65536
) -> Digest:
    """Stream a file and return its :class:`Digest`.

    Raise :class:`FileNotFoundError` for a missing file and :class:`DigestError`
    for an unsupported algorithm.
    """
    normalized = algorithm.strip().lower().replace("-", "").replace("_", "")
    try:
        hasher = hashlib.new(normalized)
    except ValueError as exc:
        raise DigestError(f"Unsupported digest algorithm: {algorithm!r}") from exc
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return Digest(normalized, hasher.hexdigest())


# ---------------------------------------------------------------------------
# Observation kinds and evidence states
# ---------------------------------------------------------------------------


class ObservationKind:
    """Canonical kinds of preservation-manifest observations."""

    DOWNLOAD = "download"
    DESCRIPTION_PAGE = "description_page"
    NAVIGATION = "navigation"
    SOURCE_RECORD = "source_record"

    _ALIASES = {
        "download": DOWNLOAD,
        "download_record": DOWNLOAD,
        "downloads": DOWNLOAD,
        "http_download": DOWNLOAD,
        "file": DOWNLOAD,
        "files": DOWNLOAD,
        "artifact": DOWNLOAD,
        "artifact_download": DOWNLOAD,
        "request": DOWNLOAD,
        "下载": DOWNLOAD,
        "下载记录": DOWNLOAD,
        "下载项": DOWNLOAD,
        "制品下载": DOWNLOAD,
        "文件下载": DOWNLOAD,
        "实际下载": DOWNLOAD,
        "文件": DOWNLOAD,
        "description_page": DESCRIPTION_PAGE,
        "description": DESCRIPTION_PAGE,
        "package_description": DESCRIPTION_PAGE,
        "page": DESCRIPTION_PAGE,
        "package_page": DESCRIPTION_PAGE,
        "project_page": DESCRIPTION_PAGE,
        "info_page": DESCRIPTION_PAGE,
        "web_page": DESCRIPTION_PAGE,
        "说明页": DESCRIPTION_PAGE,
        "包说明页": DESCRIPTION_PAGE,
        "描述页": DESCRIPTION_PAGE,
        "页面": DESCRIPTION_PAGE,
        "仓库页面": DESCRIPTION_PAGE,
        "登记页": DESCRIPTION_PAGE,
        "navigation": NAVIGATION,
        "navigation_entry": NAVIGATION,
        "entry": NAVIGATION,
        "entry_point": NAVIGATION,
        "nav": NAVIGATION,
        "导航": NAVIGATION,
        "导航入口": NAVIGATION,
        "入口": NAVIGATION,
        "record": SOURCE_RECORD,
        "observation": SOURCE_RECORD,
        "source": SOURCE_RECORD,
        "记录": SOURCE_RECORD,
        "观察": SOURCE_RECORD,
        "保全记录": SOURCE_RECORD,
    }

    @classmethod
    def normalize(cls, raw: Any) -> str:
        """Map a manifest kind spelling to a canonical kind string."""
        if raw is None:
            return cls.SOURCE_RECORD
        text = str(raw).strip().lower()
        if not text:
            return cls.SOURCE_RECORD
        return cls._ALIASES.get(text, text.replace(" ", "_"))


class EvidenceStatus(str, Enum):
    """
    Evidence verdict for a single observation.

    ``ATTESTED`` is the only state that lets a download record support artifact
    identification: the referenced file is on hand and its digest matches the
    accompanying summary.  Every other state keeps the original source
    observable while making the evidentiary gap explicit.
    """

    ATTESTED = "attested"
    DIGEST_CONFLICT = "digest_conflict"
    MISSING_ARTIFACT = "missing_artifact"
    DIGEST_MISSING = "digest_missing"
    DIGEST_ERROR = "digest_error"
    PAGE_OBSERVATION = "page_observation"
    SOURCE_ONLY = "source_only"
    UNRESOLVED = "unresolved"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class SourceObservation:
    """
    One original observation from a preservation manifest.

    The fields record what was observed; conversion to a Package URL and
    digest verification are derived later and never write back here.  ``raw``
    retains the complete original manifest mapping for audit.
    """

    record_id: str
    url: str
    kind: str = ObservationKind.SOURCE_RECORD
    source: Optional[str] = None
    recorded_digest: Optional[Digest] = None
    artifact_path: Optional[str] = None
    request: Optional[dict[str, Any]] = None
    observed_at: Optional[str] = None
    title: Optional[str] = None
    note: Optional[str] = None
    raw: Optional[dict[str, Any]] = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], index: int = 0) -> "SourceObservation":
        """Build an observation from a manifest mapping with flexible keys."""
        if not isinstance(data, Mapping):
            raise ValueError(f"Observation record must be a mapping, got {type(data).__name__!r}")

        record_id = _first(data, _ID_KEYS) or f"observation-{index:04d}"
        url = _first(data, _URL_KEYS) or ""
        kind = ObservationKind.normalize(_first(data, _KIND_KEYS))
        digest = Digest.parse(_extract_digest(data))
        artifact_path = _first(data, _PATH_KEYS)

        request_data = _first(data, _REQUEST_KEYS)
        request = dict(request_data) if isinstance(request_data, Mapping) else None

        return cls(
            record_id=str(record_id),
            url=str(url),
            kind=kind,
            source=_optional_str(_first(data, _SOURCE_KEYS)),
            recorded_digest=digest,
            artifact_path=str(artifact_path) if artifact_path is not None else None,
            request=request,
            observed_at=_optional_str(_first(data, _AT_KEYS)),
            title=_optional_str(_first(data, _TITLE_KEYS)),
            note=_optional_str(_first(data, _NOTE_KEYS)),
            raw=dict(data),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the preserved observation (digest rendered as ``algo:hex``)."""
        return {
            "record_id": self.record_id,
            "url": self.url,
            "kind": self.kind,
            "source": self.source,
            "recorded_digest": str(self.recorded_digest) if self.recorded_digest else None,
            "artifact_path": self.artifact_path,
            "request": self.request,
            "observed_at": self.observed_at,
            "title": self.title,
            "note": self.note,
            "raw": self.raw,
        }


def _optional_str(value: Any) -> Optional[str]:
    return str(value) if value is not None else None


def _extract_digest(data: Mapping[str, Any]) -> Any:
    for key in _DIGEST_KEYS:
        if key in data and data[key] is not None and data[key] != "":
            return data[key]
    algorithm = data.get("digest_algorithm") or data.get("摘要算法")
    value = data.get("digest_value") or data.get("摘要值")
    if algorithm and value:
        return {"algorithm": algorithm, "value": value}
    return None


@dataclass
class ObservationEvidence:
    """An observation paired with its inferred coordinate and evaluated evidence."""

    observation: SourceObservation
    status: EvidenceStatus
    purl: Optional[str] = None
    coordinate: Optional[PackageURL] = None
    expected_digest: Optional[Digest] = None
    actual_digest: Optional[Digest] = None
    artifact_location: Optional[str] = None
    artifact_exists: bool = False
    detail: str = ""

    @property
    def record_id(self) -> str:
        return self.observation.record_id

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "status": self.status.value,
            "detail": self.detail,
            "purl": self.purl,
            "expected_digest": str(self.expected_digest) if self.expected_digest else None,
            "actual_digest": str(self.actual_digest) if self.actual_digest else None,
            "artifact_path": self.observation.artifact_path,
            "artifact_location": self.artifact_location,
            "artifact_exists": self.artifact_exists,
            "observation": self.observation.to_dict(),
        }


@dataclass
class CoordinateRecord:
    """All observations that the existing converter maps to one PURL coordinate."""

    purl: str
    coordinate: PackageURL
    evidence: list[ObservationEvidence] = field(default_factory=list)

    def add(self, evidence: ObservationEvidence) -> None:
        self.evidence.append(evidence)

    @property
    def record_ids(self) -> list[str]:
        return [item.record_id for item in self.evidence]

    @property
    def observations(self) -> list[SourceObservation]:
        return [item.observation for item in self.evidence]

    def evidence_by_id(self) -> dict[str, ObservationEvidence]:
        return {item.record_id: item for item in self.evidence}

    def evidence_for(self, record_id: str) -> Optional[ObservationEvidence]:
        return self.evidence_by_id().get(record_id)

    def status_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in self.evidence:
            counts[item.status.value] = counts.get(item.status.value, 0) + 1
        return dict(sorted(counts.items()))

    @property
    def attested(self) -> bool:
        """True when at least one paired download record has matching digest evidence."""
        return any(item.status is EvidenceStatus.ATTESTED for item in self.evidence)

    @property
    def attested_evidence(self) -> list[ObservationEvidence]:
        return [item for item in self.evidence if item.status is EvidenceStatus.ATTESTED]

    def to_dict(self) -> dict[str, Any]:
        return {
            "purl": self.purl,
            "coordinate": self.coordinate.to_dict(encode=False),
            "attested": self.attested,
            "status_counts": self.status_counts(),
            "record_ids": self.record_ids,
            "observations": [item.to_dict() for item in self.evidence],
        }


@dataclass
class ProvenanceReport:
    """The organized view: observations grouped by coordinate plus unresolved ones."""

    coordinates: dict[str, CoordinateRecord] = field(default_factory=dict)
    unresolved: list[ObservationEvidence] = field(default_factory=list)
    observations: list[SourceObservation] = field(default_factory=list)

    @property
    def total_observations(self) -> int:
        """Number of ingested observations, including unresolved ones."""
        return len(self.observations)

    def coordinate(self, coordinate: Union[str, PackageURL]) -> Optional[CoordinateRecord]:
        """Return the :class:`CoordinateRecord` for a PURL string or ``PackageURL``."""
        try:
            key = coordinate_key(coordinate)
        except (ValueError, TypeError):
            return None
        return self.coordinates.get(key)

    def observations_for(self, coordinate: Union[str, PackageURL]) -> list[SourceObservation]:
        """Return every original observation grouped under ``coordinate``."""
        record = self.coordinate(coordinate)
        return list(record.observations) if record is not None else []

    def evidence_for(self, coordinate: Union[str, PackageURL]) -> list[ObservationEvidence]:
        record = self.coordinate(coordinate)
        return list(record.evidence) if record is not None else []

    def attested_coordinates(self) -> list[str]:
        return sorted(purl for purl, record in self.coordinates.items() if record.attested)

    def status_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for record in self.coordinates.values():
            for status, count in record.status_counts().items():
                counts[status] = counts.get(status, 0) + count
        for item in self.unresolved:
            counts[item.status.value] = counts.get(item.status.value, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_observations": len(self.observations),
            "coordinate_count": len(self.coordinates),
            "unresolved_count": len(self.unresolved),
            "attested_coordinates": self.attested_coordinates(),
            "status_counts": self.status_counts(),
            "coordinates": {
                purl: record.to_dict() for purl, record in sorted(self.coordinates.items())
            },
            "unresolved": [item.to_dict() for item in self.unresolved],
        }

    def to_json(self, indent: Optional[int] = 2, ensure_ascii: bool = False) -> str:
        """Serialize the report to JSON (fully offline, no network access)."""
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=ensure_ascii)


def coordinate_key(coordinate: Union[str, PackageURL]) -> str:
    """Return the canonical PURL string used as the grouping key."""
    if isinstance(coordinate, PackageURL):
        return str(coordinate)
    if isinstance(coordinate, str):
        return str(PackageURL.from_string(coordinate))
    raise TypeError(f"Coordinate must be a PURL string or PackageURL, got {type(coordinate)!r}")


# ---------------------------------------------------------------------------
# Manifest loading
# ---------------------------------------------------------------------------


def load_manifest_records(manifest_path: Union[str, Path]) -> list[dict[str, Any]]:
    """
    Load raw record mappings from a preservation manifest file.

    Supports a JSON array, a JSON envelope with a ``records``/``observations``/
    ``entries``/``items`` list, a single record mapping, and JSON Lines
    (``.jsonl``/``.ndjson``).
    """
    path = Path(manifest_path)
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    return _records_from_envelope(json.loads(text))


def _records_from_envelope(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [dict(item) for item in payload if isinstance(item, Mapping)]
    if isinstance(payload, Mapping):
        for key in ("records", "observations", "entries", "items", "manifest", "data"):
            value = payload.get(key)
            if isinstance(value, list):
                return [dict(item) for item in value if isinstance(item, Mapping)]
        if _first(payload, _URL_KEYS) is not None or _first(payload, _ID_KEYS) is not None:
            return [dict(payload)]
    raise ValueError(f"Unsupported preservation manifest shape: {type(payload).__name__}")


# ---------------------------------------------------------------------------
# Registry / facade
# ---------------------------------------------------------------------------


class SourceRecordRegistry:
    """
    Offline registry that associates converted Package URLs with observations.

    Ingest :class:`SourceObservation` objects (or raw manifest mappings), then
    call :meth:`organize` to obtain a :class:`ProvenanceReport`.  Evidence is
    evaluated while organizing, so re-running :meth:`organize` after adding,
    removing or changing artifact files reflects the current files on hand.

    The coordinate converter defaults to the existing
    :func:`packageurl.contrib.url2purl.url2purl`; a custom callable may be
    injected for testing or for a private routing table.
    """

    def __init__(
        self,
        *,
        converter: Optional[Callable[[str], Optional[PackageURL]]] = None,
        artifact_root: Union[str, Path, None] = None,
    ) -> None:
        self._converter: Callable[[str], Optional[PackageURL]] = (
            converter if converter is not None else default_url2purl
        )
        self.artifact_root: Optional[Path] = Path(artifact_root) if artifact_root else None
        self._observations: list[SourceObservation] = []

    # -- ingestion ---------------------------------------------------------

    def add(self, observation: SourceObservation) -> None:
        """Append one already-built observation."""
        self._observations.append(observation)

    def add_record(self, data: Mapping[str, Any]) -> SourceObservation:
        """Build and append an observation from a raw manifest mapping."""
        observation = SourceObservation.from_dict(data, index=len(self._observations))
        self.add(observation)
        return observation

    def add_records(self, records: Iterable[Union[SourceObservation, Mapping[str, Any]]]) -> None:
        """Append observations or raw mappings in input order."""
        for item in records:
            if isinstance(item, SourceObservation):
                self.add(item)
            else:
                self.add_record(item)

    @property
    def observations(self) -> list[SourceObservation]:
        """Return the ingested observations in ingestion order (a copy)."""
        return list(self._observations)

    @classmethod
    def from_manifest(
        cls,
        manifest: Union[str, Path, Mapping[str, Any]],
        *,
        converter: Optional[Callable[[str], Optional[PackageURL]]] = None,
        artifact_root: Union[str, Path, None] = None,
    ) -> "SourceRecordRegistry":
        """
        Build a registry from a manifest path or an in-memory manifest mapping.

        For a file manifest, relative ``artifact_path`` values are resolved
        against the manifest's parent directory unless ``artifact_root`` is
        given.
        """
        if isinstance(manifest, Mapping):
            records = _records_from_envelope(manifest)
            root = Path(artifact_root) if artifact_root else None
        else:
            path = Path(manifest)
            records = load_manifest_records(path)
            root = Path(artifact_root) if artifact_root else path.parent
        registry = cls(converter=converter, artifact_root=root)
        registry.add_records(records)
        return registry

    # -- path and conversion helpers --------------------------------------

    def resolve_artifact_path(self, observation: SourceObservation) -> Optional[Path]:
        """Resolve a recorded artifact reference against the artifact root."""
        if not observation.artifact_path:
            return None
        candidate = Path(observation.artifact_path)
        if candidate.is_absolute():
            return candidate
        root = self.artifact_root or Path.cwd()
        return root / candidate

    def convert_url(self, url: str) -> Optional[PackageURL]:
        """Convert an observed URL with the configured existing converter."""
        if not url:
            return None
        return self._converter(url)

    # -- per-record evaluation --------------------------------------------

    def evaluate(self, observation: SourceObservation) -> ObservationEvidence:
        """Derive the coordinate and evidence state for one observation."""
        purl_object: Optional[PackageURL] = None
        purl_text: Optional[str] = None
        conversion_error: Optional[str] = None
        try:
            purl_object = self.convert_url(observation.url)
        except Exception as exc:  # noqa: BLE001 - a routing failure must not lose the source
            conversion_error = f"{type(exc).__name__}: {exc}"
        if purl_object is not None:
            purl_text = str(purl_object)

        status, detail, expected, actual, location, exists = self._evaluate_artifact(observation)

        if purl_text is None:
            if conversion_error:
                detail = f"URL conversion failed ({conversion_error}); {detail}"
            else:
                detail = (
                    f"{detail} URL did not resolve to a Package URL with the existing converter."
                    if detail
                    else "URL did not resolve to a Package URL with the existing converter."
                )
            status = EvidenceStatus.UNRESOLVED

        return ObservationEvidence(
            observation=observation,
            status=status,
            purl=purl_text,
            coordinate=purl_object,
            expected_digest=expected,
            actual_digest=actual,
            artifact_location=location,
            artifact_exists=exists,
            detail=detail,
        )

    def _evaluate_artifact(
        self, observation: SourceObservation
    ) -> tuple[EvidenceStatus, str, Optional[Digest], Optional[Digest], Optional[str], bool]:
        expected = observation.recorded_digest

        # Description pages and navigation entries are observations of a
        # coordinate only; they never claim a local artifact.
        if observation.kind in (ObservationKind.DESCRIPTION_PAGE, ObservationKind.NAVIGATION):
            return (
                EvidenceStatus.PAGE_OBSERVATION,
                "Staff-recorded description page or navigation entry; no artifact file is claimed.",
                expected,
                None,
                None,
                False,
            )

        path = self.resolve_artifact_path(observation)
        if path is None:
            if observation.kind == ObservationKind.DOWNLOAD or expected is not None:
                return (
                    EvidenceStatus.MISSING_ARTIFACT,
                    "Download record carries no local artifact path on hand.",
                    expected,
                    None,
                    None,
                    False,
                )
            return (
                EvidenceStatus.SOURCE_ONLY,
                "Observation carries neither an artifact reference nor a digest.",
                expected,
                None,
                None,
                False,
            )

        location = str(path)
        if not path.is_file():
            return (
                EvidenceStatus.MISSING_ARTIFACT,
                f"Referenced artifact file is missing: {location}",
                expected,
                None,
                location,
                False,
            )

        algorithm = expected.algorithm if expected is not None else "sha256"
        try:
            actual = compute_file_digest(path, algorithm)
        except DigestError as exc:
            return EvidenceStatus.DIGEST_ERROR, str(exc), expected, None, location, True

        if expected is None:
            return (
                EvidenceStatus.DIGEST_MISSING,
                f"Artifact is present ({location}) but the record has no accompanying digest; "
                f"computed {actual}.",
                None,
                actual,
                location,
                True,
            )

        if expected.matches_hex(actual.value):
            return (
                EvidenceStatus.ATTESTED,
                f"Accompanying digest {expected} matches artifact {location}; "
                "the download supports artifact identification.",
                expected,
                actual,
                location,
                True,
            )

        return (
            EvidenceStatus.DIGEST_CONFLICT,
            f"Digest conflict: record summary is {expected} but artifact {location} "
            f"computes to {actual}.",
            expected,
            actual,
            location,
            True,
        )

    # -- organization ------------------------------------------------------

    def organize(self) -> ProvenanceReport:
        """
        Group all ingested observations by converted coordinate and evaluate
        their current evidence state against the files on hand.
        """
        report = ProvenanceReport(observations=list(self._observations))
        for observation in self._observations:
            evidence = self.evaluate(observation)
            if evidence.purl is None:
                report.unresolved.append(evidence)
                continue
            key = evidence.purl
            record = report.coordinates.get(key)
            if record is None:
                coordinate = evidence.coordinate or PackageURL.from_string(key)
                record = CoordinateRecord(purl=key, coordinate=coordinate)
                report.coordinates[key] = record
            record.add(evidence)
        return report


def organize_manifest(
    manifest: Union[str, Path, Mapping[str, Any]],
    *,
    converter: Optional[Callable[[str], Optional[PackageURL]]] = None,
    artifact_root: Union[str, Path, None] = None,
) -> ProvenanceReport:
    """Convenience one-shot: load a manifest and return its organized report."""
    return SourceRecordRegistry.from_manifest(
        manifest, converter=converter, artifact_root=artifact_root
    ).organize()


def main(argv: Optional[list[str]] = None) -> int:
    """Command-line entry point: organize a manifest and print its evidence report."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Associate preservation-manifest observations with Package URL coordinates."
    )
    parser.add_argument(
        "manifest", help="Path to a manifest file (JSON envelope, JSON array or JSONL)."
    )
    parser.add_argument(
        "--artifact-root",
        default=None,
        help="Root for relative artifact paths (defaults to the manifest's directory).",
    )
    parser.add_argument("--json", action="store_true", help="Print the full JSON report.")
    args = parser.parse_args(argv)

    report = organize_manifest(args.manifest, artifact_root=args.artifact_root)
    if args.json:
        print(report.to_json())
        return 0

    print(
        f"observations={report.total_observations} coordinates={len(report.coordinates)} "
        f"unresolved={len(report.unresolved)}"
    )
    print(f"status_counts={report.status_counts()}")
    for purl, record in sorted(report.coordinates.items()):
        verdict = "attested" if record.attested else "not_attested"
        print(f"\n{purl} [{verdict}] counts={record.status_counts()}")
        for evidence in record.evidence:
            print(f"  {evidence.record_id:16s} {evidence.status.value:18s} {evidence.detail}")
    for evidence in report.unresolved:
        print(f"  {evidence.record_id:16s} {evidence.status.value:18s} {evidence.detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
