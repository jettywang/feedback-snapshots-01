# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Phased Metablock-to-DSSE migration facade.

This package gives callers one place to read and verify attestation
materials while a deployment moves from the legacy in-toto Metablock
format to DSSE envelopes:

* :class:`MaterialView` describes each material's format, content
  identifier, payload type and approval sources.
* :func:`migrate_metablock` independently re-signs an archived
  Metablock into a DSSE migration envelope that preserves the original
  signature and content identifier and references the old record.
* :class:`MigrationGateway` is the deployment-chosen verification entry
  point, with explicit :class:`VerificationMode` and
  :class:`VerificationStatus` values (including the
  confirmation-required migration status).
"""

from in_toto.migration.constants import (
    FORMAT_DSSE,
    FORMAT_METABLOCK,
    INTOTO_PAYLOAD_TYPE,
    MIGRATION_PAYLOAD_TYPE,
)
from in_toto.migration.gateway import (
    ConfirmationRecord,
    MigrationConfirmationRequired,
    MigrationGateway,
    VerificationRejection,
    VerificationResult,
)
from in_toto.migration.identity import content_id
from in_toto.migration.migrator import migrate_metablock, wrap_as_dsse
from in_toto.migration.resolver import dict_resolver, directory_resolver
from in_toto.migration.statement import MigrationStatement, SourceIntegrity
from in_toto.migration.status import VerificationMode, VerificationStatus
from in_toto.migration.view import (
    ApprovalSource,
    MaterialView,
    load_material,
    parse_material,
    view_metadata,
)

__all__ = [
    "ApprovalSource",
    "ConfirmationRecord",
    "FORMAT_DSSE",
    "FORMAT_METABLOCK",
    "INTOTO_PAYLOAD_TYPE",
    "MIGRATION_PAYLOAD_TYPE",
    "MaterialView",
    "MigrationConfirmationRequired",
    "MigrationGateway",
    "MigrationStatement",
    "SourceIntegrity",
    "VerificationMode",
    "VerificationRejection",
    "VerificationResult",
    "VerificationStatus",
    "content_id",
    "dict_resolver",
    "directory_resolver",
    "load_material",
    "migrate_metablock",
    "parse_material",
    "view_metadata",
    "wrap_as_dsse",
]
