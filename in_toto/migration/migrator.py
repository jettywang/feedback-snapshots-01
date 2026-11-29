# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Migration signer: issue independent DSSE envelopes for old records.

The migrator never copies a Metablock signature into the new envelope.
It creates a fresh :class:`securesystemslib.dsse.Envelope` whose payload
is a :class:`~in_toto.migration.statement.MigrationStatement`, and signs
the DSSE Pre-Authentication Encoding with the migration signer. The
source Metablock file on disk is left untouched.
"""

import json

from securesystemslib.dsse import Envelope as SSlibEnvelope
from securesystemslib.signer import Signer

from in_toto.models.metadata import Envelope, Metablock
from in_toto.migration.constants import MIGRATION_PAYLOAD_TYPE
from in_toto.migration.statement import MigrationStatement


def migrate_metablock(metablock, signer, migrated_by, note="", preserve=True):
    """Independently re-issues a Metablock as a signed DSSE migration envelope.

    Arguments:
        metablock: The source
            :class:`~in_toto.models.metadata.Metablock`. It is not
            modified and its signatures are preserved inside the
            migration statement.
        signer: A :class:`securesystemslib.signer.Signer` used to create
            the independent DSSE signature. This is a fresh approval and
            must not be the old Metablock signing key reused implicitly.
        migrated_by: Label of the migration role recorded in the
            statement.
        note: Optional human-readable migration note.
        preserve: If ``True`` (default) the full source record is
            embedded; otherwise only its content identifiers and original
            signatures are carried and the archive is expected to keep
            the record.

    Raises:
        TypeError: If ``metablock`` is not a Metablock or ``signer`` is
            not a securesystemslib ``Signer``.

    Returns:
        A tuple of ``(envelope, statement)`` where ``envelope`` is a
        DSSE :class:`~in_toto.models.metadata.Envelope` carrying one new
        signature and ``statement`` is the embedded
        :class:`MigrationStatement`.
    """
    if not isinstance(metablock, Metablock):
        raise TypeError(
            "migration source must be a Metablock, got "
            f"'{type(metablock).__name__}'"
        )
    if not isinstance(signer, Signer):
        raise TypeError(
            "migration requires a securesystemslib Signer, got "
            f"'{type(signer).__name__}'"
        )

    statement = MigrationStatement.from_metablock(
        metablock, migrated_by=migrated_by, note=note, preserve=preserve
    )
    payload = json.dumps(
        statement.to_dict(), sort_keys=True
    ).encode("utf-8")

    envelope = SSlibEnvelope(
        payload=payload,
        payload_type=MIGRATION_PAYLOAD_TYPE,
        signatures={},
    )
    envelope.sign(signer)

    # Re-wrap as the in-toto Envelope subclass so callers keep one type.
    return Envelope.from_dict(envelope.to_dict()), statement


def wrap_as_dsse(signable, signer):
    """Signs a Link or Layout in a regular in-toto DSSE envelope.

    This is the path used by the build platform for *new* attestations;
    it is separate from :func:`migrate_metablock`, which is reserved for
    converting existing Metablock records with provenance.

    Arguments:
        signable: A :class:`~in_toto.models.common.Signable` (Link or
            Layout).
        signer: A :class:`securesystemslib.signer.Signer`.

    Returns:
        A signed :class:`~in_toto.models.metadata.Envelope` whose
        payload type is :data:`INTOTO_PAYLOAD_TYPE`.
    """
    envelope = Envelope.from_signable(signable)
    envelope.create_signature(signer)
    return envelope
