"""Offline evidence from JWS documents and public key directories.

This module is meant for old approvals that are investigated after the
fact, when the only material left is a JSON Web Signature (possibly
carrying several signatures) and one or more snapshots of a JSON Web Key
Set. It turns that material into a self-describing report that an
auditor can read entry by entry:

* the original container is kept verbatim, and every entry points at
  the signature it describes (JSON Pointer plus index);
* each signature is verified on its own signing input, so two
  signatures over the same payload never stand in for each other;
* a key that is missing from a directory only affects the entry that
  needs it - the remaining entries still produce evidence.

Nothing in this module contacts the network or trusts a key that was
not supplied in a directory (or embedded in a protected header).
"""

import argparse
import hashlib
import json
import sys
from typing import (
    Any,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
    cast,
)

from josepy import errors, json_util, jwa
from josepy.jwk import JWK, JWKSet


class EvidenceStatus:
    """Outcome of checking one signature entry."""

    VERIFIED = "verified"
    KEY_MISSING = "key_missing"
    INVALID_SIGNATURE = "invalid_signature"
    UNSUPPORTED_ALGORITHM = "unsupported_algorithm"
    MALFORMED = "malformed"


class ReportStatus:
    """Outcome of a whole evidence report."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    UNVERIFIED = "unverified"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class KeyDirectory:
    """A labelled snapshot of a public key directory.

    ``label`` is what the auditor should cite (for example
    ``"primary"`` or ``"backup-2026-11-20"``), so that an entry can say
    which snapshot supplied a key and which snapshots lacked it.

    :ivar str label: Human readable name of the snapshot.
    :ivar JWKSet key_set: Keys in the snapshot, in document order.

    """

    __slots__ = ("label", "key_set")

    def __init__(self, label: str, key_set: Union[JWKSet, Mapping[str, Any]]) -> None:
        self.label = label
        self.key_set = key_set if isinstance(key_set, JWKSet) else JWKSet.from_json(key_set)

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, KeyDirectory):
            return NotImplemented
        return self.label == other.label and self.key_set == other.key_set

    def __hash__(self) -> int:
        return hash((KeyDirectory, self.label, self.key_set))

    def __repr__(self) -> str:
        return "KeyDirectory(label={0!r}, key_set={1!r})".format(self.label, self.key_set)


class KeySource:
    """Where an entry's verification key came from.

    :ivar str directory: Label of the snapshot that supplied the key.
    :ivar int entry_index: Position of the key in that snapshot.
    :ivar str kid: ``kid`` of the directory entry, if any.
    :ivar str thumbprint: JWK thumbprint of the key (RFC 7638).
    :ivar bool embedded: Whether the key came from a protected ``jwk``
        header rather than a directory.

    """

    __slots__ = ("directory", "entry_index", "kid", "thumbprint", "embedded")

    def __init__(
        self,
        thumbprint: str,
        directory: Optional[str] = None,
        entry_index: Optional[int] = None,
        kid: Optional[str] = None,
        embedded: bool = False,
    ) -> None:
        self.directory = directory
        self.entry_index = entry_index
        self.kid = kid
        self.thumbprint = thumbprint
        self.embedded = embedded

    def to_dict(self) -> Dict[str, Any]:
        return {
            "directory": self.directory,
            "entry_index": self.entry_index,
            "kid": self.kid,
            "thumbprint": self.thumbprint,
            "embedded": self.embedded,
        }

    def describe(self) -> str:
        if self.embedded:
            return "the key embedded in the signed header (thumbprint {0})".format(self.thumbprint)
        return "key {1} of directory {0!r} (kid {2!r}, thumbprint {3})".format(
            self.directory, self.entry_index, self.kid, self.thumbprint
        )

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, KeySource):
            return NotImplemented
        return self.to_dict() == other.to_dict()

    def __hash__(self) -> int:
        return hash(
            (KeySource, self.directory, self.entry_index, self.kid, self.thumbprint, self.embedded)
        )


class EvidenceEntry:
    """One signature inside the original container.

    Entries are independent: positional metadata (``signature_index``,
    ``pointer``) only says where the signature sits, while
    ``signature_id`` is derived from the signature material itself. Two
    signatures over the same payload therefore stay distinct and cannot
    be used in place of each other.

    """

    __slots__ = (
        "pointer",
        "signature_index",
        "signature_id",
        "payload_b64",
        "payload_sha256",
        "protected_b64",
        "signature_b64",
        "alg",
        "kid",
        "status",
        "detail",
        "signing_input",
        "key_source",
        "missing_from",
        "_signature",
        "_alg",
        "_key",
    )

    def __init__(
        self,
        *,
        pointer: str,
        signature_index: int,
        signature_id: str,
        payload_b64: str,
        payload_sha256: str,
        protected_b64: str,
        signature_b64: str,
        alg: Optional[str],
        kid: Optional[str],
        status: str,
        detail: str,
        signing_input: bytes = b"",
        signature: bytes = b"",
        alg_impl: Optional[jwa.JWASignature] = None,
        key: Optional[JWK] = None,
        key_source: Optional[KeySource] = None,
        missing_from: Sequence[str] = (),
    ) -> None:
        self.pointer = pointer
        self.signature_index = signature_index
        self.signature_id = signature_id
        self.payload_b64 = payload_b64
        self.payload_sha256 = payload_sha256
        self.protected_b64 = protected_b64
        self.signature_b64 = signature_b64
        self.alg = alg
        self.kid = kid
        self.status = status
        self.detail = detail
        self.signing_input = signing_input
        self.key_source = key_source
        self.missing_from = tuple(missing_from)
        self._signature = signature
        self._alg = alg_impl
        self._key = key

    @property
    def verified(self) -> bool:
        """Whether this entry's signature was checked successfully."""
        return self.status == EvidenceStatus.VERIFIED

    @property
    def verification_key(self) -> Optional[JWK]:
        """Public key this entry was checked with, if one was used."""
        if self._key is None:
            return None
        return self._key.public_key()

    def verify_with(self, key: JWK) -> bool:
        """Recheck this signature with ``key``.

        Only this entry's own signing input and signature bytes are
        used; nothing is shared with other entries. This lets an
        auditor supply a key that was missing from every snapshot.

        """
        if self._alg is None:
            raise errors.Error("Unsupported algorithm: {0!r}".format(self.alg))
        try:
            return bool(self._alg.verify(key.public_key().key, self.signing_input, self._signature))
        except (errors.Error, ValueError, TypeError):
            return False

    def recheck_material(self) -> Dict[str, Any]:
        """Describe how to recompute this entry's result offline."""
        material: Dict[str, Any] = {
            "pointer": self.pointer,
            "signature_index": self.signature_index,
            "signature_id": self.signature_id,
            "algorithm": self.alg,
            "protected_b64": self.protected_b64,
            "payload_b64": self.payload_b64,
            "signature_b64": self.signature_b64,
            "signing_input": self.signing_input.decode("ascii") if self.signing_input else None,
            "signing_input_rule": "ASCII(protected_b64) || '.' || ASCII(payload_b64)",
            "kid": self.kid,
            "key_source": self.key_source.to_dict() if self.key_source else None,
            "verified": self.verified,
        }
        material["instruction"] = self.explain()
        return material

    def explain(self) -> str:
        """One plain-language sentence: how to recheck it, or what is missing."""
        if self.verified:
            return "Verify signature {0} ({1}) over signing_input with {2}.".format(
                self.signature_id[:16],
                self.alg,
                self.key_source.describe() if self.key_source else "the key in the header",
            )
        if self.status == EvidenceStatus.KEY_MISSING:
            text = "Cannot be checked: {0}.".format(self.detail)
            if self.missing_from:
                text += " The directory snapshot(s) {0} do not contain this key.".format(
                    ", ".join(repr(label) for label in self.missing_from)
                )
            return text
        return "Not evidence of a valid signature: {0}".format(self.detail)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pointer": self.pointer,
            "signature_index": self.signature_index,
            "signature_id": self.signature_id,
            "status": self.status,
            "verified": self.verified,
            "alg": self.alg,
            "kid": self.kid,
            "payload_sha256": self.payload_sha256,
            "protected_b64": self.protected_b64,
            "signature_b64": self.signature_b64,
            "key_source": self.key_source.to_dict() if self.key_source else None,
            "missing_from": list(self.missing_from),
            "detail": self.detail,
            "recheck": self.recheck_material(),
        }

    def __repr__(self) -> str:
        return "EvidenceEntry(pointer={0!r}, alg={1!r}, kid={2!r}, status={3!r})".format(
            self.pointer, self.alg, self.kid, self.status
        )


class EvidenceReport:
    """Offline evidence for one original JWS container.

    :ivar str container: The container exactly as it was supplied.
    :ivar entries: Evidence entries in container order.
    :ivar directories: Key directory snapshots that were searched.
    :ivar str layout: ``"flat"`` or ``"general"``.

    """

    __slots__ = ("container", "payload_b64", "payload_sha256", "entries", "directories", "layout")

    def __init__(
        self,
        *,
        container: str,
        payload_b64: str,
        entries: Sequence[EvidenceEntry],
        directories: Sequence[KeyDirectory],
        layout: str,
    ) -> None:
        self.container = container
        self.payload_b64 = payload_b64
        self.payload_sha256 = _sha256_hex(json_util.decode_b64jose(payload_b64))
        self.entries: Tuple[EvidenceEntry, ...] = tuple(entries)
        self.directories: Tuple[KeyDirectory, ...] = tuple(directories)
        self.layout = layout

    @property
    def container_bytes(self) -> bytes:
        """UTF-8 encoding of :attr:`container`."""
        return self.container.encode("utf-8")

    @property
    def container_sha256(self) -> str:
        """Digest of :attr:`container_bytes`, for chain-of-custody notes."""
        return _sha256_hex(self.container_bytes)

    @property
    def verified_entries(self) -> Tuple[EvidenceEntry, ...]:
        return tuple(entry for entry in self.entries if entry.verified)

    @property
    def missing_entries(self) -> Tuple[EvidenceEntry, ...]:
        return tuple(entry for entry in self.entries if entry.status == EvidenceStatus.KEY_MISSING)

    @property
    def status(self) -> str:
        if not self.entries:
            return ReportStatus.UNVERIFIED
        if all(entry.verified for entry in self.entries):
            return ReportStatus.COMPLETE
        if any(entry.verified for entry in self.entries):
            return ReportStatus.PARTIAL
        return ReportStatus.UNVERIFIED

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": "josepy-evidence/1",
            "status": self.status,
            "layout": self.layout,
            "container": self.container,
            "container_sha256": self.container_sha256,
            "payload_b64": self.payload_b64,
            "payload_sha256": self.payload_sha256,
            "directories": [
                {
                    "label": directory.label,
                    "entries": len(directory.key_set),
                    "usable": len(directory.key_set.usable()),
                }
                for directory in self.directories
            ],
            "summary": {
                "entries": len(self.entries),
                "verified": len(self.verified_entries),
                "key_missing": len(self.missing_entries),
            },
            "entries": [entry.to_dict() for entry in self.entries],
        }

    def to_json(self, **kwargs: Any) -> str:
        """Serialize the report; ``kwargs`` are passed to :func:`json.dumps`."""
        return json.dumps(self.to_dict(), **kwargs)

    def explain(self) -> List[str]:
        """One line per entry, plus a summary line."""
        lines = [
            "[{0}] {1}: {2}".format(entry.status, entry.pointer or "/", entry.explain())
            for entry in self.entries
        ]
        lines.append(
            "Summary: {0}/{1} entries verified; status {2}.".format(
                len(self.verified_entries), len(self.entries), self.status
            )
        )
        return lines

    def __repr__(self) -> str:
        return "EvidenceReport(status={0!r}, entries={1!r})".format(self.status, self.entries)


DirectoryLike = Union[
    KeyDirectory,
    JWKSet,
    Mapping[str, Any],
    Tuple[str, Union[JWKSet, Mapping[str, Any]]],
]


def _normalize_directories(directories: Any) -> List[KeyDirectory]:
    if directories is None:
        return []
    if isinstance(directories, KeyDirectory):
        return [directories]
    if isinstance(directories, JWKSet):
        return [KeyDirectory("directory-0", directories)]
    if isinstance(directories, Mapping):
        return [KeyDirectory("directory-0", JWKSet.from_json(directories))]
    if (
        isinstance(directories, tuple)
        and len(directories) == 2
        and isinstance(directories[0], str)
        and isinstance(directories[1], (JWKSet, Mapping))
    ):
        return [KeyDirectory(directories[0], directories[1])]
    if isinstance(directories, Sequence):
        normalized: List[KeyDirectory] = []
        for index, directory in enumerate(directories):
            if isinstance(directory, KeyDirectory):
                normalized.append(directory)
            elif isinstance(directory, JWKSet):
                normalized.append(KeyDirectory("directory-{0}".format(index), directory))
            elif isinstance(directory, Mapping):
                normalized.append(
                    KeyDirectory("directory-{0}".format(index), JWKSet.from_json(directory))
                )
            elif (
                isinstance(directory, tuple)
                and len(directory) == 2
                and isinstance(directory[0], str)
            ):
                normalized.append(KeyDirectory(directory[0], directory[1]))
            else:
                raise errors.Error("Unsupported key directory: {0!r}".format(directory))
        return normalized
    raise errors.Error("Unsupported key directories: {0!r}".format(directories))


def _container_text(container: Any) -> str:
    # Imported lazily to avoid a circular import at module load.
    from josepy.jws import JWS

    if isinstance(container, str):
        return container
    if isinstance(container, bytes):
        try:
            return container.decode("utf-8")
        except UnicodeDecodeError as error:
            raise errors.DeserializationError("JWS container is not UTF-8: {0}".format(error))
    if isinstance(container, JWS):
        return container.json_dumps()
    if isinstance(container, Mapping):
        return json.dumps(container)
    raise errors.DeserializationError(
        "JWS container must be text, bytes, mapping or JWS, got {0!r}".format(type(container))
    )


class _Header:
    """Decoded signature headers, with the parameters' protection state."""

    __slots__ = ("combined", "protected", "alg", "kid")

    def __init__(self, protected_b64: str, unprotected: Any) -> None:
        protected: Dict[str, Any] = {}
        if protected_b64:
            try:
                parsed = json.loads(json_util.decode_b64jose(protected_b64))
            except (ValueError, TypeError) as error:
                raise errors.DeserializationError("protected header: {0}".format(error))
            if not isinstance(parsed, dict):
                raise errors.DeserializationError("protected header is not a JSON object")
            protected = parsed

        if unprotected is None:
            unprotected = {}
        if not isinstance(unprotected, dict):
            raise errors.DeserializationError("unprotected header is not a JSON object")
        overlap = set(protected).intersection(unprotected)
        if overlap:
            raise errors.DeserializationError(
                "header parameters both protected and unprotected: {0}".format(
                    ", ".join(sorted(overlap))
                )
            )

        self.protected = protected
        self.combined = dict(protected)
        self.combined.update(unprotected)
        self.alg = self.combined.get("alg")
        self.kid = self.combined.get("kid")

    def is_protected(self, name: str) -> bool:
        return name in self.protected


def _signature_entries(jobj: Mapping[str, Any]) -> Tuple[str, List[Mapping[str, Any]]]:
    if "signature" in jobj and "signatures" in jobj:
        raise errors.DeserializationError("flat and general JWS serializations mixed")
    if "signature" in jobj:
        return "flat", [jobj]
    signatures = jobj.get("signatures")
    if not isinstance(signatures, list):
        raise errors.DeserializationError("JWS is missing 'signatures'")
    for signature in signatures:
        if not isinstance(signature, Mapping):
            raise errors.DeserializationError("signature entry is not an object")
    return "general", list(signatures)


class _Candidate:
    """A key that may have produced a signature, with its provenance."""

    __slots__ = ("key", "source")

    def __init__(self, key: JWK, source: KeySource) -> None:
        self.key = key
        self.source = source


def _thumbprint(key: JWK) -> str:
    return json_util.encode_b64jose(key.public_key().thumbprint())


def _verify(alg: jwa.JWASignature, key: JWK, msg: bytes, signature: bytes) -> bool:
    try:
        return bool(alg.verify(key.public_key().key, msg, signature))
    except (errors.Error, ValueError, TypeError):
        return False


def _candidates_by_kid(
    directories: Sequence[KeyDirectory], kid: str
) -> Tuple[List[_Candidate], List[str], List[str]]:
    """Find keys with ``kid`` across snapshots.

    :returns: candidates, labels of snapshots without the kid, and
        descriptions of entries that had the kid but could not be used.

    """
    candidates: List[_Candidate] = []
    missing_from: List[str] = []
    unusable: List[str] = []
    for directory in directories:
        matched = [entry for entry in directory.key_set if entry.kid == kid]
        if not matched:
            missing_from.append(directory.label)
            continue
        for entry in matched:
            if entry.key is None:
                unusable.append(
                    "{0!r} entry {1}: {2}".format(directory.label, entry.index, entry.error)
                )
                continue
            candidates.append(
                _Candidate(
                    entry.key,
                    KeySource(
                        thumbprint=_thumbprint(entry.key),
                        directory=directory.label,
                        entry_index=entry.index,
                        kid=entry.kid,
                    ),
                )
            )
    return candidates, missing_from, unusable


def _all_candidates(directories: Sequence[KeyDirectory]) -> List[_Candidate]:
    """Every usable key once, in snapshot order (for signatures without kid)."""
    candidates: List[_Candidate] = []
    seen = set()
    for directory in directories:
        for entry in directory.key_set:
            if entry.key is None:
                continue
            thumbprint = _thumbprint(entry.key)
            if thumbprint in seen:
                continue
            seen.add(thumbprint)
            candidates.append(
                _Candidate(
                    entry.key,
                    KeySource(
                        thumbprint=thumbprint,
                        directory=directory.label,
                        entry_index=entry.index,
                        kid=entry.kid,
                    ),
                )
            )
    return candidates


def _make_entry(
    *,
    pointer: str,
    index: int,
    raw: Mapping[str, Any],
    payload_b64: str,
    payload_sha256: str,
    directories: Sequence[KeyDirectory],
) -> EvidenceEntry:
    protected_b64 = raw.get("protected", "")
    signature_b64 = raw.get("signature")

    def entry(**kwargs: Any) -> EvidenceEntry:
        values: Dict[str, Any] = {
            "pointer": pointer,
            "signature_index": index,
            "signature_id": "",
            "payload_b64": payload_b64,
            "payload_sha256": payload_sha256,
            "protected_b64": protected_b64 if isinstance(protected_b64, str) else "",
            "signature_b64": signature_b64 if isinstance(signature_b64, str) else "",
            "alg": None,
            "kid": None,
            "status": EvidenceStatus.MALFORMED,
            "detail": "",
        }
        values.update(kwargs)
        return EvidenceEntry(**values)

    if not isinstance(protected_b64, str):
        return entry(detail="protected header is not a string")
    if not isinstance(signature_b64, str):
        return entry(detail="signature is not a string")

    try:
        signature = json_util.decode_b64jose(signature_b64)
        signing_input = protected_b64.encode("ascii") + b"." + payload_b64.encode("ascii")
    except (errors.DeserializationError, UnicodeEncodeError) as error:
        return entry(detail="not decodable as JWS: {0}".format(error))

    signature_id = _sha256_hex(
        b"josepy-evidence-signature\0"
        + payload_b64.encode("ascii")
        + b"\0"
        + protected_b64.encode("ascii")
        + b"\0"
        + signature_b64.encode("ascii")
    )
    base: Dict[str, Any] = {
        "signature_id": signature_id,
        "signing_input": signing_input,
        "signature": signature,
    }

    try:
        header = _Header(protected_b64, raw.get("header"))
    except errors.DeserializationError as error:
        return entry(detail=str(error), **base)

    if header.kid is not None and not isinstance(header.kid, str):
        return entry(alg=header.alg, detail="'kid' is not a string", **base)
    if not header.alg:
        return entry(kid=header.kid, detail="signature header has no 'alg'", **base)

    alg = jwa.JWASignature.SIGNATURES.get(header.alg)
    if alg is None:
        return entry(
            alg=header.alg,
            kid=header.kid,
            status=EvidenceStatus.UNSUPPORTED_ALGORITHM,
            detail="algorithm {0!r} is not supported by this josepy".format(header.alg),
            **base,
        )

    base.update(alg=header.alg, kid=header.kid, alg_impl=alg)
    if not header.is_protected("alg"):
        # The algorithm is attacker-replaceable, so a "verified" result
        # would overstate what the container proves.
        return entry(
            status=EvidenceStatus.MALFORMED,
            detail="'alg' is not integrity protected (it is in the unprotected header)",
            **base,
        )

    embedded = header.combined.get("jwk")
    if embedded is not None:
        if not header.is_protected("jwk"):
            return entry(
                status=EvidenceStatus.MALFORMED,
                detail="'jwk' is not integrity protected",
                **base,
            )
        try:
            key = cast(JWK, JWK.from_json(embedded))
        except (errors.Error, KeyError, ValueError, TypeError) as error:
            return entry(detail="embedded jwk: {0}".format(error), **base)
        source = KeySource(thumbprint=_thumbprint(key), kid=header.kid, embedded=True)
        if _verify(alg, key, signing_input, signature):
            return entry(
                status=EvidenceStatus.VERIFIED,
                detail="verified with {0}".format(source.describe()),
                key=key,
                key_source=source,
                **base,
            )
        return entry(
            status=EvidenceStatus.INVALID_SIGNATURE,
            detail="signature does not verify with {0}".format(source.describe()),
            key=key,
            key_source=source,
            **base,
        )

    missing_from: List[str] = []
    unusable: List[str] = []
    if header.kid is not None:
        candidates, missing_from, unusable = _candidates_by_kid(directories, header.kid)
        if not candidates:
            detail = "no usable key with kid {0!r}".format(header.kid)
            if directories:
                detail += " in directories {0}".format(
                    ", ".join(repr(directory.label) for directory in directories)
                )
            if unusable:
                detail += "; unusable entries: {0}".format("; ".join(unusable))
            return entry(
                status=EvidenceStatus.KEY_MISSING,
                detail=detail,
                missing_from=missing_from,
                **base,
            )
    else:
        candidates = _all_candidates(directories)
        if not candidates:
            return entry(
                status=EvidenceStatus.KEY_MISSING,
                detail=(
                    "the signature names no key and no usable key was supplied "
                    "in the directories"
                ),
                **base,
            )

    for candidate in candidates:
        if _verify(alg, candidate.key, signing_input, signature):
            detail = "verified with {0}".format(candidate.source.describe())
            if missing_from:
                detail += "; key was absent from {0}".format(
                    ", ".join(repr(label) for label in missing_from)
                )
            if unusable:
                detail += "; unusable directory entries: {0}".format("; ".join(unusable))
            return entry(
                status=EvidenceStatus.VERIFIED,
                detail=detail,
                key=candidate.key,
                key_source=candidate.source,
                missing_from=missing_from,
                **base,
            )

    return entry(
        status=EvidenceStatus.INVALID_SIGNATURE,
        detail="signature does not verify with any of the {0} candidate key(s): {1}".format(
            len(candidates),
            ", ".join(candidate.source.describe() for candidate in candidates),
        ),
        missing_from=missing_from,
        **base,
    )


def collect_evidence(container: Any, key_directories: Any = ()) -> EvidenceReport:
    """Build an offline evidence report for ``container``.

    :param container: Original JWS serialization (text or bytes), a
        decoded JSON mapping, or a :class:`~josepy.jws.JWS`. Text and
        bytes are preserved verbatim in the report.
    :param key_directories: One or more :class:`KeyDirectory`,
        :class:`~josepy.jwk.JWKSet`, JWK Set mappings or
        ``(label, key_set)`` pairs. Directories are searched in order;
        an entry can name the snapshots that lacked its key.

    :raises josepy.errors.DeserializationError: if the container is not
        a readable JWS document.

    """
    text = _container_text(container)
    try:
        jobj = json.loads(text)
    except ValueError as error:
        raise errors.DeserializationError("JWS container: {0}".format(error))
    if not isinstance(jobj, Mapping):
        raise errors.DeserializationError("JWS container is not a JSON object")

    payload_b64 = jobj.get("payload")
    if not isinstance(payload_b64, str):
        raise errors.DeserializationError("JWS container has no 'payload' string")
    try:
        payload = json_util.decode_b64jose(payload_b64)
    except errors.DeserializationError as error:
        raise errors.DeserializationError("JWS payload: {0}".format(error))
    payload_sha256 = _sha256_hex(payload)

    layout, raw_signatures = _signature_entries(jobj)
    directories = _normalize_directories(key_directories)

    entries = [
        _make_entry(
            pointer="" if layout == "flat" else "/signatures/{0}".format(index),
            index=index,
            raw=raw,
            payload_b64=payload_b64,
            payload_sha256=payload_sha256,
            directories=directories,
        )
        for index, raw in enumerate(raw_signatures)
    ]
    return EvidenceReport(
        container=text,
        payload_b64=payload_b64,
        entries=entries,
        directories=directories,
        layout=layout,
    )


class CLI:
    """Command line entry point for offline evidence collection."""

    @classmethod
    def run(cls, args: Optional[List[str]] = None) -> int:
        parser = argparse.ArgumentParser(
            prog="josepy-evidence",
            description=(
                "Collect offline evidence from a JWS container and public key directories."
            ),
        )
        parser.add_argument(
            "container",
            help="path to the original JWS JSON file ('-' for stdin)",
        )
        parser.add_argument(
            "-k",
            "--keys",
            action="append",
            default=[],
            metavar="LABEL=PATH",
            help="labelled key directory snapshot (repeatable)",
        )
        parser.add_argument(
            "--explain",
            action="store_true",
            help="print one human readable line per entry instead of JSON",
        )
        parser.add_argument(
            "--write-keys",
            metavar="PATH",
            help=(
                "write a public key set containing the keys that were used for "
                "verification, so the result can be rechecked without the input files"
            ),
        )
        parsed = parser.parse_args(args)

        if parsed.container == "-":
            text = sys.stdin.read()
        else:
            try:
                with open(parsed.container, encoding="utf-8") as handle:
                    text = handle.read()
            except OSError as error:
                parser.error(str(error))

        directories: List[KeyDirectory] = []
        for index, item in enumerate(parsed.keys):
            if "=" in item:
                label, path = item.split("=", 1)
            else:
                label, path = "directory-{0}".format(index), item
            try:
                with open(path, encoding="utf-8") as handle:
                    directories.append(KeyDirectory(label, json.load(handle)))
            except (OSError, ValueError) as error:
                parser.error(str(error))

        try:
            report = collect_evidence(text, directories)
        except errors.Error as error:
            print(error, file=sys.stderr)
            return 2

        if parsed.write_keys:
            used = []
            seen = set()
            for entry in report.verified_entries:
                key = entry.verification_key
                source = entry.key_source
                if key is None or source is None or source.thumbprint in seen:
                    continue
                seen.add(source.thumbprint)
                used.append(dict(key.to_partial_json(), kid=source.kid))
            try:
                with open(parsed.write_keys, "w", encoding="utf-8") as handle:
                    json.dump({"keys": used}, handle, indent=2, sort_keys=True)
            except OSError as error:
                parser.error(str(error))

        if parsed.explain:
            print("\n".join(report.explain()))
        else:
            print(report.to_json(indent=2))
        return 0 if report.status == ReportStatus.COMPLETE else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(CLI.run())
