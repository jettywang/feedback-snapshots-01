# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Constants used by the Metablock-to-DSSE migration facade.

The migration facade deliberately treats the two on-disk attestation
formats as peers so that callers can adopt DSSE step by step while the
archive keeps serving historical Metablock records.
"""

# Payload type of a regular in-toto v1 statement wrapped in DSSE.
INTOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"

# Payload type of a migration statement, see ``migration.statement``.
MIGRATION_PAYLOAD_TYPE = "application/vnd.in-toto.migration+json"

# Version of the migration statement schema produced by this module.
MIGRATION_STATEMENT_VERSION = 1

# Human-readable format identifiers exposed in ``MaterialView.format``.
FORMAT_METABLOCK = "metablock"
FORMAT_DSSE = "dsse"

# Hash algorithm used for the content identifiers computed here. The
# identifier is a local, format-aware integrity reference (not an in-toto
# standard field), which is why it is kept in one well-known algorithm.
CONTENT_ID_ALGORITHM = "sha256"
