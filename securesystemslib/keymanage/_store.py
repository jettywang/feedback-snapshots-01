"""Persistent storage for key records.

A :class:`KeyStore` holds records keyed by their material-derived identity. It
loads and saves JSON configuration files, tolerates old records that contain
only the base key fields, and preserves every extension field that does not
participate in signature verification.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from securesystemslib.signer import SSlibKey

from securesystemslib.keymanage._models import KeyRecord, POLICY_FIELD
from securesystemslib.keymanage.exceptions import (
    IdentityMismatchError,
    KeyPolicyError,
)


class KeyStore:
    """An identity-indexed collection of :class:`KeyRecord` objects."""

    def __init__(self) -> None:
        self._records: dict[str, KeyRecord] = {}

    def __len__(self) -> int:
        return len(self._records)

    def __iter__(self) -> Iterator[KeyRecord]:
        return iter(self._records.values())

    def __contains__(self, identity: object) -> bool:
        return identity in self._records

    def get(self, identity: str) -> KeyRecord:
        try:
            return self._records[identity]
        except KeyError as error:
            raise KeyPolicyError(f"no record for identity {identity}") from error

    def add(self, record: KeyRecord) -> None:
        """Add a record, rejecting different material under the same identity."""
        existing = self._records.get(record.identity)
        if existing is not None and not existing.same_material(record):
            raise IdentityMismatchError(
                f"identity {record.identity} already maps to different key material"
            )
        self._records[record.identity] = record

    def replace(self, record: KeyRecord) -> None:
        """Replace an existing identity's record (used after a migration)."""
        if record.identity not in self._records:
            raise KeyPolicyError(
                f"cannot replace unknown identity {record.identity}"
            )
        self._records[record.identity] = record

    def upsert(self, record: KeyRecord) -> None:
        self._records[record.identity] = record

    def identities(self) -> list[str]:
        return sorted(self._records)

    def to_dict(self) -> dict[str, Any]:
        """Serialize as a mapping of ``identity -> key record``."""
        return {
            identity: record.to_dict()
            for identity, record in sorted(self._records.items())
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KeyStore":
        """Load records from an identity mapping or a plain list of key dicts.

        Both modern (identity-keyed) and legacy list layouts are accepted so
        old configuration files keep loading.
        """
        store = cls()
        if isinstance(data, dict):
            entries: Iterable[tuple[Any, Any]] = data.items()
        elif isinstance(data, list):
            entries = ((None, item) for item in data)
        else:
            raise KeyPolicyError("store must be a mapping or a list of keys")

        for label, key_dict in entries:
            if not isinstance(key_dict, dict):
                raise KeyPolicyError("each key entry must be an object")
            keyid = label if isinstance(label, str) else ""
            record = KeyRecord.from_dict(keyid, key_dict)
            store.add(record)
        return store

    def save(self, path: str | Path) -> None:
        """Write the store to ``path`` as pretty-printed JSON."""
        target = Path(path)
        target.write_text(
            json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    @classmethod
    def load(cls, path: str | Path) -> "KeyStore":
        """Load a store from a JSON file written by :meth:`save` or an old file."""
        source = Path(path)
        data = json.loads(source.read_text(encoding="utf-8"))
        return cls.from_dict(data)


def load_legacy_key(key_dict: dict[str, Any], keyid: str = "") -> KeyRecord:
    """Build a record from an old base-fields-only configuration.

    The record has no purpose history (``is_legacy`` is True) and any extension
    fields besides the policy field are preserved on the underlying key.
    """
    if not {"keytype", "scheme", "keyval"} <= set(key_dict):
        raise KeyPolicyError(
            "legacy key requires 'keytype', 'scheme' and 'keyval' fields"
        )
    return KeyRecord.from_dict(keyid, key_dict)


def strip_policy(key: SSlibKey) -> SSlibKey:
    """Return a copy of ``key`` with the policy extension removed."""
    unrecognized = {
        name: value
        for name, value in key.unrecognized_fields.items()
        if name != POLICY_FIELD
    }
    return SSlibKey(
        key.keyid, key.keytype, key.scheme, dict(key.keyval), unrecognized
    )


def preserve_extensions(source: SSlibKey, target: SSlibKey) -> SSlibKey:
    """Carry non-policy extension fields from ``source`` onto ``target``."""
    for name, value in source.unrecognized_fields.items():
        if name != POLICY_FIELD:
            target.unrecognized_fields.setdefault(name, value)
    return target


__all__ = [
    "KeyRecord",
    "KeyStore",
    "load_legacy_key",
    "preserve_extensions",
    "strip_policy",
]
