# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Format-aware content identifiers.

A content identifier pins the exact bytes that were approved when a
record was signed. It is therefore computed over the signing input of
each format rather than over its on-disk JSON encoding:

* Metablock: the canonical JSON bytes of ``signed`` (the same bytes the
  legacy signature is created over).
* DSSE: the Pre-Authentication Encoding (PAE) of the envelope (the same
  bytes the DSSE signature is created over).

Reusing the signing input means the identifier cannot drift from what
the signer actually approved, and a migration statement can prove that
the new envelope references the unchanged original content.
"""

import hashlib

from securesystemslib.formats import encode_canonical

from in_toto.models.metadata import Envelope, Metablock
from in_toto.migration.constants import (
    CONTENT_ID_ALGORITHM,
    FORMAT_DSSE,
    FORMAT_METABLOCK,
)


def _digest(data):
    """Returns the hex digest of ``data`` using the content ID algorithm."""
    return hashlib.new(CONTENT_ID_ALGORITHM, data).hexdigest()


def content_id(metadata):
    """Returns the stable content identifier of signed metadata.

    Arguments:
        metadata: A :class:`~in_toto.models.metadata.Metablock` or
            :class:`~in_toto.models.metadata.Envelope`.

    Returns:
        A ``"<algorithm>:<hex digest>"`` string, e.g.
        ``"sha256:9f86d081..."``.

    Raises:
        TypeError: If ``metadata`` is neither Metablock nor Envelope.
    """
    if isinstance(metadata, Metablock):
        signing_input = metadata.signed.signable_bytes
    elif isinstance(metadata, Envelope):
        signing_input = metadata.pae()
    else:
        raise TypeError(
            "content_id requires a Metablock or Envelope, got "
            f"'{type(metadata).__name__}'"
        )

    return f"{CONTENT_ID_ALGORITHM}:{_digest(signing_input)}"


def canonical_json_id(data):
    """Returns the content identifier of an arbitrary JSON-able mapping.

    Used to identify the preserved ``signed`` payload embedded in a
    migration statement, whose canonical encoding matches the Metablock
    signing input.
    """
    signing_input = encode_canonical(data).encode("utf-8")
    return f"{CONTENT_ID_ALGORITHM}:{_digest(signing_input)}"


def format_name(metadata):
    """Returns the stable format identifier of a metadata object."""
    if isinstance(metadata, Metablock):
        return FORMAT_METABLOCK
    if isinstance(metadata, Envelope):
        return FORMAT_DSSE
    raise TypeError(
        "format_name requires a Metablock or Envelope, got "
        f"'{type(metadata).__name__}'"
    )
