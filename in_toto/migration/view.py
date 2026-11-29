# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""A uniform read-only view over both attestation generations.

:class:`MaterialView` is the single object callers use to understand a
material without caring whether it is a Metablock or a DSSE envelope. It
exposes the format, the content identifier, the payload type, every
approval source (signature key ID) and, for migration statements, the
provenance back to the original record.
"""

import dataclasses
import json

import attr

from in_toto.exceptions import InvalidMetadata
from in_toto.models.metadata import Envelope, Metablock
from in_toto.migration.constants import (
    INTOTO_PAYLOAD_TYPE,
    MIGRATION_PAYLOAD_TYPE,
)
from in_toto.migration.identity import content_id, format_name
from in_toto.migration.statement import MigrationStatement


@dataclasses.dataclass(frozen=True)
class ApprovalSource:
    """One cryptographic signature found on a material.

    Attributes:
        keyid: Key ID the signature claims to be from. Trust is decided
            separately by the gateway's trust store.
        envelope_format: Format whose signing input the signature covers.
        role: Caller-supplied role label for ``keyid`` if the trust store
            knows it, otherwise ``None``.
    """

    keyid: str
    envelope_format: str
    role: str | None = None

    def to_dict(self):
        """Returns the JSON-serializable representation."""
        return {
            "keyid": self.keyid,
            "format": self.envelope_format,
            "role": self.role,
        }


@dataclasses.dataclass(frozen=True)
class MaterialView:
    """Format-agnostic description of one attestation material.

    Attributes:
        path: Source path if the material was loaded from disk, else
            ``None``.
        envelope_format: ``"metablock"`` or ``"dsse"``.
        content_identifier: Format-aware content identifier of the signed
            signing input.
        payload_type: In-toto payload type for DSSE, or
            ``"application/vnd.in-toto+json"`` for Metablock.
        payload: The parsed payload (a Link/Layout mapping, or a migration
            statement mapping).
        approvals: Approval sources present on the material.
        migration: Parsed :class:`MigrationStatement` if the DSSE payload
            is a migration statement, else ``None``.
        metadata: The underlying
            :class:`~in_toto.models.metadata.Metadata` object.
    """

    path: str | None
    envelope_format: str
    content_identifier: str
    payload_type: str
    payload: dict
    approvals: tuple
    migration: MigrationStatement | None
    metadata: object

    @property
    def is_migration(self):
        """Whether the material is a DSSE migration statement."""
        return self.migration is not None

    @property
    def approval_keyids(self):
        """Tuple of key IDs that signed the material."""
        return tuple(source.keyid for source in self.approvals)

    def explain(self):
        """Returns a compact, human-readable description of the material."""
        lines = [
            f"format={self.envelope_format}",
            f"content_id={self.content_identifier}",
            f"payload_type={self.payload_type}",
            "approvals="
            + (
                ",".join(
                    source.role or source.keyid for source in self.approvals
                )
                or "<none>"
            ),
        ]
        if self.migration is not None:
            lines.append(
                "migration_source="
                f"{self.migration.source_content_id}"
                f" ({self.migration.integrity})"
            )
        return " ".join(lines)

    def to_dict(self):
        """Returns a JSON-serializable representation safe to log."""
        data = {
            "path": self.path,
            "format": self.envelope_format,
            "contentId": self.content_identifier,
            "payloadType": self.payload_type,
            "approvals": [source.to_dict() for source in self.approvals],
            "isMigration": self.is_migration,
        }
        if self.migration is not None:
            data["migration"] = self.migration.to_dict()
        return data


def _approvals(metadata, envelope_format, roles):
    if isinstance(metadata, Metablock):
        keyids = [sig["keyid"] for sig in metadata.signatures]
    else:
        keyids = list(metadata.signatures)
    return tuple(
        ApprovalSource(
            keyid=keyid,
            envelope_format=envelope_format,
            role=roles.get(keyid),
        )
        for keyid in keyids
    )


def view_metadata(metadata, path=None, roles=None):
    """Builds a :class:`MaterialView` from a parsed metadata object.

    Arguments:
        metadata: A :class:`~in_toto.models.metadata.Metablock` or
            :class:`~in_toto.models.metadata.Envelope`.
        path: Optional path the metadata was loaded from.
        roles: Optional mapping of key ID to human-readable role label.

    Returns:
        A :class:`MaterialView`.
    """
    roles = roles or {}
    envelope_format = format_name(metadata)
    migration = None

    if isinstance(metadata, Metablock):
        payload_type = INTOTO_PAYLOAD_TYPE
        payload = attr.asdict(metadata.signed)
    else:
        payload_type = metadata.payload_type
        payload = json.loads(metadata.payload.decode("utf-8"))
        if payload_type == MIGRATION_PAYLOAD_TYPE:
            migration = MigrationStatement.from_dict(payload)

    return MaterialView(
        path=path,
        envelope_format=envelope_format,
        content_identifier=content_id(metadata),
        payload_type=payload_type,
        payload=payload,
        approvals=_approvals(metadata, envelope_format, roles),
        migration=migration,
        metadata=metadata,
    )


def load_material(path, roles=None):
    """Loads a Metablock or DSSE material from disk into a MaterialView.

    Unlike :meth:`in_toto.models.metadata.Metadata.load`, this also
    accepts DSSE envelopes carrying the migration payload type.

    Arguments:
        path: Path to the JSON material.
        roles: Optional mapping of key ID to role label.

    Raises:
        in_toto.exceptions.InvalidMetadata: If the bytes match neither
            format or cannot be parsed.

    Returns:
        A :class:`MaterialView`.
    """
    with open(path, encoding="utf8") as fp:
        data = json.load(fp)
    metadata = _metadata_from_dict(data)
    return view_metadata(metadata, path=path, roles=roles)


def parse_material(data, roles=None):
    """Builds a :class:`MaterialView` from a JSON/dict mapping.

    DSSE detection is based on the ``payload`` field rather than the
    in-toto payload type, so migration envelopes with their own payload
    type are recognized alongside regular in-toto envelopes.
    """
    metadata = _metadata_from_dict(data)
    return view_metadata(metadata, roles=roles)


def _metadata_from_dict(data):
    """Parses Metablock or DSSE, including migration-payload envelopes."""
    if "payload" in data:
        return Envelope.from_dict(data)
    if "signed" in data:
        return Metablock.from_dict(data)
    raise InvalidMetadata(
        "material has neither a DSSE 'payload' nor a Metablock"
        " 'signed' field"
    )
