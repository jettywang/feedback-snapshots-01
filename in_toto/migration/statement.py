# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Migration statements linking a DSSE envelope to its Metablock source.

Migrating an archive record never re-uses the old signature. Instead the
migrator issues an *independent* DSSE signature over a migration
statement that embeds the untouched Metablock record and references it
by content identifier. The statement is the only place where the two
generations are coupled, which keeps the original signature and content
identifier intact while making the provenance of the new envelope
auditable.
"""

import dataclasses
import enum

from in_toto.exceptions import InvalidMetadata
from in_toto.migration.constants import (
    FORMAT_METABLOCK,
    MIGRATION_STATEMENT_VERSION,
)
from in_toto.migration.identity import canonical_json_id, content_id


class SourceIntegrity(enum.Enum):
    """How the migration statement pins the preserved source record.

    Attributes:
        PRESERVED: The complete Metablock record (including its original
            signatures) is embedded in the statement.
        REFERENCE: Only a content identifier reference to the archived
            record is carried.
    """

    PRESERVED = "preserved"
    REFERENCE = "reference"


@dataclasses.dataclass(frozen=True)
class MigrationStatement:
    """Versioned, independently-signed migration provenance record.

    Attributes:
        source_format: Format of the source record. Always
            :data:`~in_toto.migration.constants.FORMAT_METABLOCK` for the
            current migration path.
        source_content_id: Content identifier of the source Metablock,
            computed over its canonical ``signed`` signing input.
        source_payload_id: Content identifier of the preserved ``signed``
            mapping; equal to ``source_content_id`` for a Metablock.
        source_record: The untouched Metablock JSON dict
            (``{"signed": ..., "signatures": ...}``) when preserved, else
            ``None``.
        original_signatures: Verbatim copy of the source Metablock
            ``signatures`` list, retained for provenance even when the
            full record is referenced rather than embedded.
        integrity: Whether the source is embedded or only referenced.
        migrated_by: Identifier of the migration signer/role (informal
            label; the cryptographic approval comes from the DSSE
            signature).
        note: Optional human-readable migration note.
        version: Migration statement schema version.
    """

    source_format: str
    source_content_id: str
    source_payload_id: str
    source_record: dict | None
    original_signatures: list
    integrity: str
    migrated_by: str
    note: str
    version: int = MIGRATION_STATEMENT_VERSION

    @classmethod
    def from_metablock(cls, metablock, migrated_by, note="", preserve=True):
        """Builds a statement that preserves a Metablock's signature and ID.

        Arguments:
            metablock: The source
                :class:`~in_toto.models.metadata.Metablock`. It is not
                modified.
            migrated_by: Label of the role performing the migration.
            note: Optional human-readable note stored in the statement.
            preserve: If ``True`` (default) the full Metablock record is
                embedded; if ``False`` only content identifiers and the
                original signatures are carried.

        Returns:
            A :class:`MigrationStatement`.

        Raises:
            TypeError: If ``metablock`` is not a Metablock.
        """
        # Imported here to avoid an import cycle at package load time.
        from in_toto.models.metadata import Metablock

        if not isinstance(metablock, Metablock):
            raise TypeError(
                "migration source must be a Metablock, got "
                f"'{type(metablock).__name__}'"
            )

        record = metablock.to_dict()
        signed = record["signed"]
        source_id = content_id(metablock)
        payload_id = canonical_json_id(signed)
        signatures = [dict(sig) for sig in record["signatures"]]

        return cls(
            source_format=FORMAT_METABLOCK,
            source_content_id=source_id,
            source_payload_id=payload_id,
            source_record=record if preserve else None,
            original_signatures=signatures,
            integrity=(
                SourceIntegrity.PRESERVED.value
                if preserve
                else SourceIntegrity.REFERENCE.value
            ),
            migrated_by=migrated_by,
            note=note,
        )

    def to_dict(self):
        """Returns the JSON-serializable dictionary of the statement."""
        data = {
            "_type": "migration-statement",
            "version": self.version,
            "source": {
                "format": self.source_format,
                "contentId": self.source_content_id,
                "payloadId": self.source_payload_id,
                "integrity": self.integrity,
                "originalSignatures": self.original_signatures,
            },
            "migratedBy": self.migrated_by,
            "note": self.note,
        }
        if self.source_record is not None:
            data["source"]["record"] = self.source_record
        return data

    @classmethod
    def from_dict(cls, data):
        """Parses and validates a migration statement from a JSON mapping.

        Raises:
            InvalidMetadata: If a required field is missing or malformed.
        """
        try:
            if data.get("_type") != "migration-statement":
                raise InvalidMetadata(
                    "migration statement requires '_type':"
                    " 'migration-statement'"
                )
            source = data["source"]
            record = source.get("record")
            statement = cls(
                source_format=source["format"],
                source_content_id=source["contentId"],
                source_payload_id=source["payloadId"],
                source_record=record,
                original_signatures=list(source["originalSignatures"]),
                integrity=source["integrity"],
                migrated_by=data["migratedBy"],
                note=data.get("note", ""),
                version=int(data["version"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise InvalidMetadata(
                f"malformed migration statement: {exc}"
            ) from exc

        statement.validate()
        return statement

    def validate(self):
        """Validates structural invariants of the statement.

        Raises:
            InvalidMetadata: If an invariant is violated.
        """
        if self.version != MIGRATION_STATEMENT_VERSION:
            raise InvalidMetadata(
                f"unsupported migration statement version '{self.version}'"
            )
        if self.source_format != FORMAT_METABLOCK:
            raise InvalidMetadata(
                "migration statement source format must be "
                f"'{FORMAT_METABLOCK}'"
            )
        if self.integrity not in {
            SourceIntegrity.PRESERVED.value,
            SourceIntegrity.REFERENCE.value,
        }:
            raise InvalidMetadata(
                f"unknown source integrity mode '{self.integrity}'"
            )
        if not isinstance(self.original_signatures, list):
            raise InvalidMetadata("originalSignatures must be a list")
        if (
            self.integrity == SourceIntegrity.PRESERVED.value
            and self.source_record is None
        ):
            raise InvalidMetadata(
                "preserved migration statement must embed the source record"
            )
        for field_name in (
            "source_content_id",
            "source_payload_id",
            "migrated_by",
        ):
            if not isinstance(getattr(self, field_name), str):
                raise InvalidMetadata(f"'{field_name}' must be a string")
        if self.source_record is not None and not isinstance(
            self.source_record, dict
        ):
            raise InvalidMetadata("embedded source record must be a mapping")
