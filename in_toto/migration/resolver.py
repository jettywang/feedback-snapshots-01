# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Pluggable resolvers that locate archived source records.

The gateway confirms a migration statement by looking up the original
Metablock through a *resolver*. Deployments with different archive
backends only need to supply a callable; two small local
implementations are provided for tests and incremental roll-outs.
"""

import os

from in_toto.models.metadata import Metablock, Metadata


class DictResolver:
    """Resolves source content IDs from an in-memory mapping.

    Implemented as a callable class rather than a nested function: plain
    functions assigned as class attributes get bound as methods by Python's
    descriptor protocol, which would incorrectly prepend ``self`` on calls.
    """

    def __init__(self, mapping):
        """Stores the ``content_id -> record/path/dict`` mapping."""
        self._mapping = mapping

    def __call__(self, content_id):
        """Returns the archived Metablock for ``content_id`` or ``None``."""
        return _coerce(self._mapping.get(content_id))


class DirectoryResolver:
    """Resolves source records from ``<content-id>.json`` files on disk."""

    def __init__(self, archive_dir):
        """Stores the directory holding archived Metablock JSON files."""
        self._archive_dir = archive_dir

    def __call__(self, content_id):
        """Loads the archived Metablock for ``content_id`` or ``None``."""
        path = os.path.join(
            self._archive_dir, f"{_safe_name(content_id)}.json"
        )
        if not os.path.exists(path):
            return None
        return Metablock.load(path)


def dict_resolver(mapping):
    """Builds a resolver from an in-memory content-id mapping.

    Arguments:
        mapping: Dict whose keys are content identifiers and whose values
            are Metablock instances, parsed dicts, or file paths.

    Returns:
        A resolver callable ``content_id -> Metablock | None``.
    """
    return DictResolver(mapping)


def directory_resolver(archive_dir):
    """Builds a resolver that stores records as ``<content-id>.json``.

    Arguments:
        archive_dir: Directory containing files named after the content
            identifier of each archived Metablock.

    Returns:
        A resolver callable returning ``None`` when no file exists.
    """
    return DirectoryResolver(archive_dir)


def _safe_name(content_id):
    # Content IDs are ``"<algo>:<hex>"``; avoid path separators on disk.
    return content_id.replace(":", "_")


def _coerce(value):
    """Normalizes a resolver hit to a Metablock instance, or ``None``."""
    if value is None or isinstance(value, Metablock):
        return value
    if isinstance(value, str):
        metadata = Metadata.load(value)
    elif isinstance(value, dict):
        metadata = Metadata.from_dict(value)
    else:
        return None
    return metadata if isinstance(metadata, Metablock) else None
