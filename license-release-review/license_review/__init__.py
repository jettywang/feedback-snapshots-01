"""Offline license-approval review prototype.

It correlates, for every artifact metadata file:

* the exact declaration location (file + physical line + header ordinal + raw
  header block),
* the declared Core Metadata version,
* packaging's raw email-header routing (``parse_email`` -> ``raw`` vs
  ``unparsed``),
* the normalized ``License-Expression`` produced by
  :func:`packaging.licenses.canonicalize_license_expression`, and
* packaging's structured, per-metadata-version validation
  (``packaging.metadata.Metadata.from_email``).

The internal rule set only accepts a *structured* ``License-Expression`` that
validates under the artifact's own metadata version and normalizes to the
expression recorded on the prior approval ticket. Free-text ``License`` headers
and every header that packaging routed to ``unparsed`` are emitted as
item-by-item manual confirmations.
"""

from __future__ import annotations

from ._bootstrap import ensure_packaging_on_path

ensure_packaging_on_path()

from .engine import (  # noqa: E402
    RULE_SET_ID,
    ArtifactReview,
    BatchReview,
    Finding,
    ReviewError,
    load_manifest,
    load_ticket,
    review_artifact,
    review_batch,
    review_metadata_text,
)

__all__ = [
    "RULE_SET_ID",
    "ArtifactReview",
    "BatchReview",
    "Finding",
    "ReviewError",
    "load_manifest",
    "load_ticket",
    "review_artifact",
    "review_batch",
    "review_metadata_text",
]

__version__ = "0.1.0"
