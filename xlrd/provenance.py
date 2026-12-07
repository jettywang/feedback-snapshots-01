# Copyright (c) 2005-2012 Stephen John Machin, Lingfo Pty Ltd
# This module is part of the xlrd package, which is released under a
# BSD-style licence.
"""
Stable provenance records for the on-demand worksheet flow.

A :class:`~xlrd.book.Book` opened on demand does not hold every worksheet at
once: the workbook directory is known immediately, but each worksheet is only
materialised when the caller asks for it.  This module records, for every
directory entry and every request, where the bytes actually came from and how
far the request got.

Three statuses are distinguished:

``LISTED``
    The worksheet entry is present in the workbook directory; its contents have
    not been materialised yet (or it has since been unloaded).

``LOADED``
    The worksheet was actually materialised from the source stream and the
    resulting record has been signed off.  This status, once reached, is never
    downgraded by unloading or by any later request.

``UNFULFILLED``
    A request named an index or a worksheet that could not be resolved, so no
    worksheet was delivered.  It is only ever recorded against the request,
    never against an existing directory entry, and therefore can never replace
    an already signed-off record.

The two ways evidence can be delivered are kept apart by :class:`SourceOrigin`:
a workbook read from a local filesystem path (``kind == 'path'``) and a
workbook parsed from bytes handed to the caller (``kind == 'bytes'``).  The
origin identifier embeds the SHA-256 digest of the original archive so that two
same-named files in different directories cannot be confused even when their
worksheet names and indices overlap.
"""

from __future__ import print_function

import hashlib
import os

from .biffh import BaseObject

#: Worksheet entry is listed in the workbook directory but not materialised.
LISTED = "LISTED"
#: Worksheet was materialised from the source stream and signed off.
LOADED = "LOADED"
#: A request could not be resolved to a worksheet; nothing was delivered.
UNFULFILLED = "UNFULFILLED"

#: Evidence was read from a local filesystem path.
ORIGIN_PATH = "path"
#: Evidence was parsed from delivered bytes.
ORIGIN_BYTES = "bytes"

_DIGEST_PREFIX = "sha256:"


def digest_bytes(data):
    """Return the SHA-256 hex digest of ``data``.

    ``data`` may be a :class:`bytes` instance or a memory-mapped/file-like
    object that supports slicing, both of which :mod:`hashlib` can consume.
    """
    return hashlib.sha256(bytes(data)).hexdigest()


class SourceOrigin(BaseObject):
    """Where the bytes of a workbook came from.

    :ivar kind: :data:`ORIGIN_PATH` or :data:`ORIGIN_BYTES`.
    :ivar path: The path supplied by the caller, or ``None`` for a bytes
        origin (any filename is kept only as a label).
    :ivar label: The best available human label for the archive.
    :ivar digest: SHA-256 hex digest of the original archive bytes.
    :ivar size: Number of bytes in the original archive.
    :ivar origin_id: Stable identifier combining kind and digest.
    """

    _repr_these = ["kind", "label", "origin_id"]

    def __init__(self, kind, label, digest, size, path=None):
        self.kind = kind
        self.path = path
        self.label = label
        self.digest = digest
        self.size = size
        self.origin_id = "%s!%s%s" % (kind, _DIGEST_PREFIX, digest)

    @classmethod
    def from_path(cls, filename, archive_bytes):
        digest = digest_bytes(archive_bytes)
        return cls(
            ORIGIN_PATH,
            label=os.path.abspath(os.path.expanduser(filename)),
            digest=digest,
            size=len(archive_bytes),
            path=os.path.abspath(os.path.expanduser(filename)),
        )

    @classmethod
    def from_bytes(cls, file_contents, filename=None):
        digest = digest_bytes(file_contents)
        return cls(
            ORIGIN_BYTES,
            label=filename if filename else "<delivered-bytes>",
            digest=digest,
            size=len(file_contents),
            path=None,
        )

    def as_evidence(self):
        """Return a plain dict snapshot suitable for attaching to results."""
        return {
            "kind": self.kind,
            "path": self.path,
            "label": self.label,
            "digest": self.digest,
            "size": self.size,
            "origin_id": self.origin_id,
        }


class SheetReceipt(BaseObject):
    """Stable, append-only evidence for one directory entry of one workbook.

    A receipt is keyed by the directory position of the worksheet inside its
    own workbook.  It is created as :data:`LISTED` when the directory is read
    and may be signed off exactly once as :data:`LOADED`.  Unloading only flips
    the separate ``loaded`` flag; the signed-off status and the identity of the
    first successful materialisation are retained.

    :ivar index: Worksheet position in ``range(nsheets)``.
    :ivar name: Worksheet name recorded in the directory (BOUNDSHEET).
    :ivar status: :data:`LISTED` or :data:`LOADED`, never :data:`UNFULFILLED`.
    :ivar origin: The :class:`SourceOrigin` of the owning workbook.
    :ivar loaded: Whether a materialised copy is currently held in memory.
    :ivar load_count: How many times the worksheet has been materialised.
    """

    _repr_these = ["index", "name", "status", "loaded"]

    def __init__(self, index, name, origin):
        self.index = index
        self.name = name
        self.origin = origin
        self.status = LISTED
        self.loaded = False
        self.load_count = 0

    def mark_loaded(self):
        """Sign off a successful materialisation.

        Repeated calls record additional materialisations but never overwrite
        the first signed-off evidence.
        """
        self.status = LOADED
        self.loaded = True
        self.load_count += 1

    def mark_unloaded(self):
        """Record that the in-memory copy was released.

        The signed-off :data:`LOADED` status is deliberately preserved.
        """
        self.loaded = False

    def as_evidence(self):
        """Return a plain dict snapshot, including the workbook origin."""
        return {
            "index": self.index,
            "name": self.name,
            "status": self.status,
            "loaded": self.loaded,
            "load_count": self.load_count,
            "origin": self.origin.as_evidence(),
        }


class RequestRecord(BaseObject):
    """One request made through a public worksheet entry point.

    :ivar sequence: Zero-based position among all requests on the workbook.
    :ivar entry_point: ``'index'`` or ``'name'``.
    :ivar selector: The index requested, or the name requested.
    :ivar status: :data:`LOADED` for a request that delivered (or already held)
        a worksheet, :data:`UNFULFILLED` for one that could not be completed.
    :ivar held_before: Whether the worksheet was already materialised when the
        request arrived (``False`` means this request triggered a load).
    :ivar resolved_index: Directory position that delivered the result, or
        ``None`` when the request could not be resolved.
    :ivar resolved_name: Directory name that delivered the result, or ``None``.
    :ivar origin_id: Origin identifier of the workbook that was queried.
    :ivar reason: Short explanation for an :data:`UNFULFILLED` request.
    """

    _repr_these = ["sequence", "entry_point", "selector", "status"]

    def __init__(self, sequence, entry_point, selector, status,
                 resolved_index, resolved_name, origin_id,
                 held_before=False, reason=None):
        self.sequence = sequence
        self.entry_point = entry_point
        self.selector = selector
        self.status = status
        self.resolved_index = resolved_index
        self.resolved_name = resolved_name
        self.origin_id = origin_id
        self.held_before = held_before
        self.reason = reason

    def as_evidence(self):
        return {
            "sequence": self.sequence,
            "entry_point": self.entry_point,
            "selector": self.selector,
            "status": self.status,
            "held_before": self.held_before,
            "resolved_index": self.resolved_index,
            "resolved_name": self.resolved_name,
            "origin_id": self.origin_id,
            "reason": self.reason,
        }


class ProvenanceLedger(BaseObject):
    """Holds every receipt and request record for a single workbook.

    Receipts are indexed by directory position, so the same worksheet name in
    two different workbooks is always resolved against the correct directory
    and origin.  Request records are append-only and numbered with a stable
    monotonic sequence; failed requests are recorded but never mutate a
    receipt.
    """

    _repr_these = ["origin_id", "nsheets"]

    def __init__(self, origin, sheet_names):
        self.origin = origin
        self.origin_id = origin.origin_id
        self._receipts = [
            SheetReceipt(index, name, origin)
            for index, name in enumerate(sheet_names)
        ]
        self._requests = []

    @property
    def nsheets(self):
        return len(self._receipts)

    def sheet_names(self):
        return [receipt.name for receipt in self._receipts]

    # -- directory-level evidence -------------------------------------------

    def receipt(self, index):
        """Return the receipt for a directory position."""
        return self._receipts[index]

    def receipts(self):
        """Return all directory receipts, in workbook order."""
        return self._receipts[:]

    def status_of(self, index):
        """Return the recorded status of a directory position."""
        return self._receipts[index].status

    def is_loaded(self, index):
        """Return whether a materialised copy is currently held."""
        return self._receipts[index].loaded

    # -- materialisation lifecycle ------------------------------------------

    def note_loaded(self, index):
        """Sign off the worksheet at ``index`` after successful materialisation."""
        self._receipts[index].mark_loaded()
        return self._receipts[index]

    def note_unloaded(self, index):
        """Record release of the in-memory copy at ``index``."""
        self._receipts[index].mark_unloaded()

    # -- request resolution --------------------------------------------------

    def _append_request(self, entry_point, selector, status,
                        resolved_index, resolved_name,
                        held_before=False, reason=None):
        record = RequestRecord(
            sequence=len(self._requests),
            entry_point=entry_point,
            selector=selector,
            status=status,
            resolved_index=resolved_index,
            resolved_name=resolved_name,
            origin_id=self.origin_id,
            held_before=held_before,
            reason=reason,
        )
        self._requests.append(record)
        return record

    def resolve_index(self, index):
        """Map an index request to its receipt without recording it.

        Returns the :class:`SheetReceipt`, or ``None`` when the position does
        not exist in this workbook's directory (including non-integer
        selectors, which a list could not index either).  Negative indices are
        normalised from the end of the directory, as a list would do.
        """
        if not isinstance(index, int):
            return None
        if index < 0:
            index += self.nsheets
        if index < 0 or index >= self.nsheets:
            return None
        return self._receipts[index]

    def resolve_name(self, name):
        """Map a name request to its receipt without recording it."""
        for receipt in self._receipts:
            if receipt.name == name:
                return receipt
        return None

    def record_fulfilled(self, entry_point, selector, receipt):
        """Record a completed request against the receipt that delivered it.

        The request is logged as :data:`LOADED` whether it triggered a fresh
        materialisation or reused an already held worksheet; ``held_before``
        tells the two apart.
        """
        return self._append_request(
            entry_point, selector, LOADED,
            receipt.index, receipt.name,
            held_before=receipt.loaded,
        )

    def record_load_request(self, entry_point, selector, receipt, held_before):
        """Record a request that itself triggered a materialisation.

        ``held_before`` is the receipt's loaded flag captured *before* the
        load ran, so a fresh load is distinguishable from a reload.
        """
        return self._append_request(
            entry_point, selector, LOADED,
            receipt.index, receipt.name, held_before=held_before,
        )

    def record_index_failure(self, index):
        """Record an index request that pointed outside the directory."""
        if not isinstance(index, int):
            reason = "sheet index must be an integer, got %r" % (index,)
        else:
            reason = "sheet index %r is outside range(%d)" % (index, self.nsheets)
        return self._append_request(
            "index", index, UNFULFILLED, None, None, reason=reason,
        )

    def record_name_failure(self, name):
        """Record a name request that matched no directory entry."""
        return self._append_request(
            "name", name, UNFULFILLED, None, None,
            reason="no sheet named %r in this workbook" % (name,),
        )

    def record_unfulfilled(self, entry_point, selector, reason):
        """Record an entry point that failed before any delivery."""
        return self._append_request(
            entry_point, selector, UNFULFILLED, None, None, reason=reason,
        )

    def requests(self):
        """Return all request records in submission order."""
        return self._requests[:]

    def unfulfilled_requests(self):
        """Return only the requests that were never completed."""
        return [record for record in self._requests if record.status == UNFULFILLED]

    # -- snapshots -----------------------------------------------------------

    def directory_evidence(self):
        """Return a plain list of receipt snapshots for the whole directory."""
        return [receipt.as_evidence() for receipt in self._receipts]

    def request_evidence(self):
        """Return a plain list of request snapshots."""
        return [record.as_evidence() for record in self._requests]

    def as_evidence(self):
        """Return the full ledger as JSON-serialisable data."""
        return {
            "origin": self.origin.as_evidence(),
            "directory": self.directory_evidence(),
            "requests": self.request_evidence(),
        }
