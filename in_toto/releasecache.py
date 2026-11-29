# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  releasecache.py

<Purpose>
  Provides an offline cache for link metadata received on an isolated release
  machine.

  The cache keeps every received link file byte-for-byte unchanged and stores
  a side-car index that binds each cached link to

    * the canonical bytes of the layout that was approved when the link was
      cached, identified by a content hash ("layout id"), and
    * the keyid of the functionary that actually signed the link.

  When a new layout is approved, the index is re-evaluated against that
  layout. Links whose step or signer are no longer authorized are retained as
  historical evidence but marked stale, so that on-call staff can see at a
  glance which links must be re-confirmed. Links that are still valid under
  the new layout keep serving from the cache untouched.

  The cache never modifies, rewrites or deletes cached link files. It only
  reads their bytes and atomically replaces its own index file.
"""

import contextlib
import hashlib
import json
import os
import tempfile

import attr

from in_toto.exceptions import (
    SignatureVerificationError,
    ThresholdVerificationError,
)
from in_toto.models.link import FILENAME_FORMAT
from in_toto.models.metadata import Metadata

# Version of the on-disk index format written by this module
INDEX_FORMAT_VERSION = 1

# Default file name of the side-car cache index, relative to the cache dir
DEFAULT_INDEX_FILENAME = ".release-cache.index.json"

# Cached link states, see ``CacheEntry.status``
STATUS_CURRENT = "current"
STATUS_STALE_STEP = "stale-step-removed"
STATUS_STALE_KEY = "stale-signer-unauthorized"
STATUS_UNVERIFIED = "unverified-signature"
STATUS_TAMPERED = "tampered-bytes"

# States that signal the link can still be used under the current layout
USABLE_STATUSES = (STATUS_CURRENT,)
# States that signal the link must be re-confirmed by on-call staff
RECONFIRM_STATUSES = (
    STATUS_STALE_STEP,
    STATUS_STALE_KEY,
    STATUS_UNVERIFIED,
    STATUS_TAMPERED,
)


class CacheError(Exception):
    """Base class for release cache errors."""


class LayoutMismatchError(CacheError):
    """Raised when an operation expects a different bound layout."""


@attr.s(repr=False)
class CacheEntry:
    """One cached link, as recorded in the side-car index.

    Attributes:
      link_path: Path of the cached link file, relative to the cache dir.
      step_name: Link step name parsed from the link payload.
      signer_keyid: Keyid of the signature actually carried by the link
          file. The first signature's keyid is used; ``None`` if the link
          carries no usable signature.
      layout_id: Content id of the layout that was approved when the link
          was cached.
      sha256: SHA-256 of the cached link file's raw bytes. The hash is the
          integrity anchor that guarantees the original bytes were not
          changed.
      status: One of the ``STATUS_*`` constants, evaluated against the
          currently bound layout.
      detail: Human readable explanation of the status.
    """

    link_path = attr.ib()
    step_name = attr.ib()
    signer_keyid = attr.ib()
    layout_id = attr.ib()
    sha256 = attr.ib()
    status = attr.ib()
    detail = attr.ib(default="")

    def to_dict(self):
        """Returns the JSON-serializable dictionary representation."""
        return attr.asdict(self)

    @classmethod
    def from_dict(cls, data):
        """Creates a ``CacheEntry`` from its dictionary representation."""
        return cls(**data)

    @property
    def usable(self):
        """``True`` if the link is usable under the current layout."""
        return self.status in USABLE_STATUSES

    @property
    def needs_reconfirm(self):
        """``True`` if on-call staff must re-confirm this link."""
        return self.status in RECONFIRM_STATUSES


def layout_id(layout):
    """Returns a stable content id for the given in-toto layout.

    The id is the SHA-256 of the layout's canonical signable bytes. It only
    depends on the approved layout content (steps, authorized functionaries,
    thresholds, expiration, ...), not on the container or its signatures.

    Arguments:
      layout: A ``Layout`` object.

    Returns:
      A hex digest string.
    """
    return hashlib.sha256(layout.signable_bytes).hexdigest()


def _hash_file(path):
    """Returns the SHA-256 hex digest of a file's raw bytes."""
    digest = hashlib.sha256()
    with open(path, "rb") as fp:
        for chunk in iter(lambda: fp.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _expected_link_filename(step_name, keyid):
    """Returns the in-toto link file name for a step and keyid."""
    return FILENAME_FORMAT.format(step_name=step_name, keyid=keyid)


class ReleaseCache:
    """Offline, byte-preserving cache of link metadata.

    The cache directory holds the untouched link files and one side-car
    index. The index binds every link to the approved layout and to the
    functionary that actually signed it, and records whether the link is
    still usable under the currently bound layout.
    """

    def __init__(self, cache_dir, index_filename=DEFAULT_INDEX_FILENAME):
        """Creates a cache handle for ``cache_dir``.

        The directory and index are not touched until ``load``, ``reindex``
        or ``add_link`` is called.

        Arguments:
          cache_dir: Directory that stores the cached link files.
          index_filename: File name of the side-car index, relative to
              ``cache_dir``.
        """
        self.cache_dir = os.path.abspath(cache_dir)
        self.index_path = os.path.join(self.cache_dir, index_filename)
        self._index = {
            "format_version": INDEX_FORMAT_VERSION,
            "layout_id": None,
            "entries": {},
        }

    # ------------------------------------------------------------------
    # Index persistence
    # ------------------------------------------------------------------
    def load(self):
        """Loads the side-car index from disk.

        Raises:
          CacheError: The index is missing or malformed.
        """
        try:
            with open(self.index_path, encoding="utf8") as fp:
                data = json.load(fp)
        except (OSError, json.JSONDecodeError) as exc:
            raise CacheError(
                f"Cannot load cache index '{self.index_path}': {exc}"
            ) from exc

        if (
            not isinstance(data, dict)
            or data.get("format_version") != INDEX_FORMAT_VERSION
            or "layout_id" not in data
            or not isinstance(data.get("entries"), dict)
        ):
            raise CacheError(f"Malformed cache index '{self.index_path}'")

        self._index = {
            "format_version": INDEX_FORMAT_VERSION,
            "layout_id": data["layout_id"],
            "entries": {
                path: CacheEntry.from_dict(entry)
                for path, entry in data["entries"].items()
            },
        }
        return self

    def _write_index(self):
        """Atomically replaces the index file on disk.

        Link files are never opened for writing; only the index is replaced,
        via a temporary file in the same directory and an atomic rename.
        """
        os.makedirs(self.cache_dir, exist_ok=True)
        payload = {
            "format_version": self._index["format_version"],
            "layout_id": self._index["layout_id"],
            "entries": {
                path: entry.to_dict()
                for path, entry in self._index["entries"].items()
            },
        }

        fd, tmp_path = tempfile.mkstemp(
            prefix=".index-", suffix=".tmp", dir=self.cache_dir
        )
        try:
            with os.fdopen(fd, "w", encoding="utf8") as fp:
                json.dump(payload, fp, indent=2, sort_keys=True)
                fp.write("\n")
            os.replace(tmp_path, self.index_path)
        except BaseException:
            # Clean up the temp file if the replace did not happen
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
            raise

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------
    @property
    def bound_layout_id(self):
        """Content id of the currently bound, approved layout."""
        return self._index["layout_id"]

    @property
    def entries(self):
        """Dictionary of relative link path to ``CacheEntry``."""
        return dict(self._index["entries"])

    def get_entry(self, link_path):
        """Returns the ``CacheEntry`` for a relative link path.

        Raises:
          CacheError: No entry exists for the path.
        """
        rel_path = self._lookup_key(link_path)
        try:
            return self._index["entries"][rel_path]
        except KeyError:
            raise CacheError(f"No cached link entry for '{rel_path}'") from None

    def entries_by_status(self, status):
        """Returns all entries with the given status."""
        return {
            path: entry
            for path, entry in self._index["entries"].items()
            if entry.status == status
        }

    def usable_entries(self):
        """Returns entries still usable under the current layout."""
        return {
            path: entry
            for path, entry in self._index["entries"].items()
            if entry.usable
        }

    def reconfirm_entries(self):
        """Returns entries that must be re-confirmed by on-call staff."""
        return {
            path: entry
            for path, entry in self._index["entries"].items()
            if entry.needs_reconfirm
        }

    # ------------------------------------------------------------------
    # Adding links
    # ------------------------------------------------------------------
    def add_link(self, link_path, layout, verify_signature=True):
        """Caches a link file and indexes it against the approved layout.

        The link file is read and copied into the cache without altering its
        bytes. If an identical file (same content hash) is already cached,
        nothing is copied and the existing entry is returned.

        Arguments:
          link_path: Path to the link metadata file to cache.
          layout: The currently approved ``Layout`` object.
          verify_signature: If ``True``, the link signature is verified
              against the layout's functionary keys. A link whose signature
              cannot be verified is cached anyway but marked
              ``unverified-signature`` so the evidence is preserved.

        Raises:
          CacheError: The file is not valid link metadata or is already
              bound to a different layout.

        Returns:
          The ``CacheEntry`` created or already present.
        """
        current_layout_id = layout_id(layout)
        if self._index["layout_id"] is None:
            self._index["layout_id"] = current_layout_id
        elif self._index["layout_id"] != current_layout_id:
            raise LayoutMismatchError(
                "Cache is bound to layout "
                f"'{self._index['layout_id']}', cannot add links under "
                f"different layout '{current_layout_id}'. Call reindex() with"
                " the new layout first."
            )

        metadata = Metadata.load(link_path)
        link = metadata.get_payload()
        if link.type_ != "link":
            raise CacheError(f"'{link_path}' does not contain link metadata")

        signer_keyid = self._signer_keyid(metadata)
        file_hash = _hash_file(link_path)

        for existing in self._index["entries"].values():
            if existing.sha256 == file_hash:
                return existing

        rel_name = _expected_link_filename(link.name, signer_keyid or "unknown")
        target_rel = self._unique_rel_name(rel_name)
        target_abs = os.path.join(self.cache_dir, target_rel)
        os.makedirs(self.cache_dir, exist_ok=True)
        with open(link_path, "rb") as src, open(target_abs, "wb") as dst:
            dst.write(src.read())

        entry = self._evaluate_entry(
            CacheEntry(
                link_path=target_rel,
                step_name=link.name,
                signer_keyid=signer_keyid,
                layout_id=current_layout_id,
                sha256=file_hash,
                status=STATUS_CURRENT,
            ),
            layout,
            target_abs,
            verify_signature=verify_signature,
        )
        self._index["entries"][target_rel] = entry
        self._write_index()
        return entry

    # ------------------------------------------------------------------
    # Layout rollover
    # ------------------------------------------------------------------
    def reindex(self, layout, verify_signature=True):
        """Re-binds the cache to a newly approved layout.

        Every cached link is re-evaluated against ``layout``. Cached link
        files are never modified or deleted; only their index entries and
        the bound layout id change.

        Arguments:
          layout: The newly approved ``Layout`` object.
          verify_signature: If ``True``, link signatures are re-verified
              against the new layout's functionary keys.

        Returns:
          A tuple ``(usable, reconfirm)`` of dictionaries mapping relative
          link paths to ``CacheEntry`` objects, split by whether the links
          are still usable or must be re-confirmed.
        """
        current_layout_id = layout_id(layout)
        for rel_path, entry in list(self._index["entries"].items()):
            abs_path = os.path.join(self.cache_dir, rel_path)
            self._index["entries"][rel_path] = self._evaluate_entry(
                attr.evolve(entry, status=STATUS_CURRENT, detail=""),
                layout,
                abs_path,
                verify_signature=verify_signature,
            )

        self._index["layout_id"] = current_layout_id
        self._write_index()
        return self.usable_entries(), self.reconfirm_entries()

    def _evaluate_entry(self, entry, layout, abs_path, verify_signature):
        """Evaluates an entry against the given layout and returns it.

        The entry's status is set to the first failing precondition, or
        ``current`` if every precondition holds.
        """
        # 1. Original bytes must be unchanged
        try:
            actual_hash = _hash_file(abs_path)
        except OSError:
            entry.status = STATUS_TAMPERED
            entry.detail = "cached link file is missing"
            return entry

        if actual_hash != entry.sha256:
            entry.status = STATUS_TAMPERED
            entry.detail = (
                "file hash does not match index; original bytes changed"
            )
            return entry

        # 2. The step must still exist in the approved layout
        step = layout.get_step_by_name(entry.step_name)
        if step is None:
            entry.status = STATUS_STALE_STEP
            entry.detail = (
                f"step '{entry.step_name}' no longer exists in the layout"
            )
            return entry

        # 3. The actual signer must still be authorized for the step
        if entry.signer_keyid not in step.pubkeys:
            entry.status = STATUS_STALE_KEY
            entry.detail = (
                f"signer '{entry.signer_keyid}' is no longer authorized for"
                f" step '{entry.step_name}'"
            )
            return entry

        # 4. The signature must still verify against the layout's key store
        if verify_signature:
            verification_key = layout.keys.get(entry.signer_keyid)
            if verification_key is None:
                entry.status = STATUS_STALE_KEY
                entry.detail = (
                    f"public key for signer '{entry.signer_keyid}' is not in"
                    " the layout key store"
                )
                return entry
            try:
                metadata = Metadata.load(abs_path)
                metadata.verify_signature(verification_key)
            except (
                SignatureVerificationError,
                OSError,
                ValueError,
                KeyError,
            ) as exc:
                entry.status = STATUS_UNVERIFIED
                entry.detail = f"signature verification failed: {exc}"
                return entry

        entry.status = STATUS_CURRENT
        entry.detail = (
            "valid under current layout"
            if verify_signature
            else "valid under current layout (signature not checked)"
        )
        return entry

    # ------------------------------------------------------------------
    # Historical re-verification
    # ------------------------------------------------------------------
    def verify_against_layout(
        self,
        layout,
        verify_signature=True,
        require_threshold=False,
    ):
        """Re-checks cached links against an arbitrary historical layout.

        This does not modify the index. It allows historical verification to
        reproduce the decision against the premises that were valid at the
        time, by passing the layout that was approved then.

        Arguments:
          layout: A ``Layout`` object (historical or current).
          verify_signature: If ``True``, link signatures are verified with
              the layout's functionary keys.
          require_threshold: If ``True``, each layout step must have at least
              its threshold number of distinct validly signing cached links.

        Raises:
          ThresholdVerificationError: A step has fewer valid links than its
              threshold, only when ``require_threshold`` is ``True``.

        Returns:
          A dictionary mapping relative link paths to ``CacheEntry``-like
          evaluated entries (not persisted in the index).
        """
        evaluated = {}
        per_step = {}
        for rel_path, entry in self._index["entries"].items():
            abs_path = os.path.join(self.cache_dir, rel_path)
            result = self._evaluate_entry(
                attr.evolve(entry, status=STATUS_CURRENT, detail=""),
                layout,
                abs_path,
                verify_signature=verify_signature,
            )
            evaluated[rel_path] = result
            if result.status == STATUS_CURRENT:
                per_step.setdefault(result.step_name, set()).add(
                    result.signer_keyid
                )

        if require_threshold:
            for step in layout.steps:
                count = len(per_step.get(step.name, set()))
                if count < step.threshold:
                    raise ThresholdVerificationError(
                        f"Step '{step.name}' requires '{step.threshold}' links"
                        f" validly signed by different functionaries, only"
                        f" found '{count}' in the cache"
                    )

        return evaluated

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _signer_keyid(metadata):
        """Extracts the actual signer keyid from link metadata.

        Supports traditional Metablock links (``signatures`` list) and DSSE
        envelopes (``signatures`` dict keyed by keyid). Returns ``None`` if
        no signature keyid can be determined.
        """
        signatures = getattr(metadata, "signatures", None)
        if isinstance(signatures, list) and signatures:
            keyid = signatures[0].get("keyid")
            if keyid:
                return keyid
        if isinstance(signatures, dict) and signatures:
            return next(iter(signatures))
        return None

    def _rel_path(self, link_path):
        """Returns the cache-relative path for a given link path."""
        abs_path = os.path.abspath(link_path)
        cache_root = self.cache_dir
        if abs_path == cache_root:
            raise CacheError("Link path must be a file, not the cache dir")
        return os.path.relpath(abs_path, cache_root)

    def _lookup_key(self, link_path):
        """Normalizes an absolute or index-relative link path to a key."""
        if link_path in self._index["entries"]:
            return link_path
        return self._rel_path(link_path)

    def _unique_rel_name(self, name):
        """Returns a non-colliding relative file name in the cache."""
        candidate = name
        counter = 1
        while candidate in self._index["entries"] or os.path.exists(
            os.path.join(self.cache_dir, candidate)
        ):
            root, ext = os.path.splitext(name)
            candidate = f"{root}.{counter}{ext}"
            counter += 1
        return candidate
