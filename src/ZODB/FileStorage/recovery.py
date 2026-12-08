##############################################################################
#
# Copyright (c) 2026 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE
#
##############################################################################
"""Crash-safe recovery for the persistent FileStorage index (``*.fs.index``).

The :class:`~ZODB.FileStorage.FileStorage.FileStorage` keeps an in-memory
mapping of OIDs to the offsets of their current data records.  A snapshot of
that mapping is persisted next to the data file as ``<data>.index`` so that
restart does not have to scan the whole transaction log.

That snapshot can be:

* **healthy** -- it was written by a clean shutdown or pack and its anchor
  (the saved ``_pos`` just past the last transaction) is exactly the end of
  the current log;
* a **trustworthy stale index** -- a valid, complete snapshot from an earlier
  point in the *same* log generation (for example a process exited before the
  index could be refreshed while two committed transactions were appended).
  The anchor still names a real committed transaction and every cached
  position still resolves to the expected record, so only the small tail
  range after the anchor has to be scanned;
* a **pre-pack index** -- packing rewrites the data file and changes every
  physical offset.  An index retained from before the pack therefore refers
  to the previous file generation (often preserved as ``<data>.old``).  Its
  positions are not valid in the packed file, so the current log is scanned
  fully and the pack boundary is reconciled;
* a **partially written index** -- the pickle snapshot is torn, truncated or
  otherwise unreadable, or its anchor/cache cannot be verified against the
  data log.  The index is discarded and the whole log is scanned, which is
  always safe.

This module implements the classification and the reconciliation ledger so
that recovery can prove which path it took: the scanned log ranges, the
first committable write offset (the recovered end of log) and the
transaction versions on both sides of a pack switch.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
import struct
import time
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import BinaryIO

from ZODB._compat import FILESTORAGE_MAGIC
from ZODB.FileStorage.format import DATA_HDR_LEN
from ZODB.FileStorage.format import TRANS_HDR_LEN
from ZODB.FileStorage.format import DataHeaderFromString
from ZODB.fsIndex import fsIndex
from ZODB.utils import u64
from ZODB.utils import z64

logger = logging.getLogger("ZODB.FileStorage.recovery")

# Recovery classifications exposed in :class:`RecoveryReport.state`.
INDEX_ABSENT = "absent"
INDEX_PARTIAL = "partial"
INDEX_UNTRUSTED = "untrusted"
INDEX_PRE_PACK = "pre_pack"
INDEX_STALE = "stale"
INDEX_HEALTHY = "healthy"

# How recovery replayed the log.
SCAN_INCREMENTAL_TAIL = "incremental_tail"
SCAN_FULL = "full"
SCAN_NONE = "none"

# Minimum plausible saved anchor: 4 magic bytes + one empty transaction
# header (23 bytes) + its redundant length trailer (8 bytes).
MIN_ANCHOR_POS = 4 + TRANS_HDR_LEN + 8

# Number of cached object positions spot-checked beyond the anchor
# transaction itself.  The anchor transaction is validated record by record;
# this sample proves that the bulk of the position cache belongs to the same
# physical file generation (which matters after a pack rewrites offsets).
DEFAULT_SAMPLE_LIMIT = 32

# Bound on backward skips over historical 'u' (uncertain/undone) transactions.
MAX_UNDO_SKIPS = 8


@dataclass
class AnchorCheck:
    """Result of verifying a saved index anchor against a data file."""

    ok: bool
    reason: str | None = None
    anchor_tid: bytes | None = None
    anchor_tid_hex: str | None = None
    txn_start: int | None = None
    txn_len: int | None = None
    anchor_end: int | None = None
    anchor_status: str | None = None
    records_checked: int = 0
    sample_entries_checked: int = 0
    undone_skips: int = 0
    mismatch_oid: str | None = None
    expected_pos: int | None = None
    actual_pos: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class TxnVersion:
    """A transaction header observed while walking a log."""

    tid: str
    status: str
    start: int
    end: int | None
    tlen: int
    valid: bool = True

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class PackSwitchReport:
    """Reconciliation of the log generations around a pack file switch."""

    data_path: str
    old_path: str | None = None
    old_exists: bool = False
    old_size: int | None = None
    old_txn_count: int = 0
    pre_switch_last_tid: str | None = None
    pre_switch_last_status: str | None = None
    current_size: int | None = None
    current_txn_count: int = 0
    current_packed_txn_count: int = 0
    post_switch_first_tid: str | None = None
    post_switch_last_tid: str | None = None
    post_switch_tids: list[str] = field(default_factory=list)
    head_tid_continuous: bool | None = None
    pack_temp_present: bool = False
    anchor_matches_old_generation: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class RecoveryReport:
    """Ledger describing one storage open/recovery."""

    data_path: str
    index_path: str | None = None
    state: str = INDEX_ABSENT
    scan_mode: str = SCAN_NONE
    index_load_error: str | None = None
    anchor_pos: int | None = None
    anchor_tid: str | None = None
    anchor_txn_start: int | None = None
    anchor_txns_walked: int = 0
    anchor_records_checked: int = 0
    sample_entries_checked: int = 0
    cache_entries: int = 0
    data_size_at_open: int | None = None
    scanned_ranges: list[dict[str, Any]] = field(default_factory=list)
    scanned_bytes: int = 0
    transactions_scanned: int = 0
    records_scanned: int = 0
    truncated_tail_at: int | None = None
    recovered_end_pos: int | None = None
    first_committable_pos: int | None = None
    last_tid: str | None = None
    recovery_seconds: float | None = None
    index_rewritten_at_open: bool = False
    pack_switch: dict[str, Any] | None = None
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent,
                           sort_keys=False)


def new_scan_stats() -> dict[str, Any]:
    """Stats dictionary consumed by :func:`read_index`."""
    return {
        "start": 4,
        "end": 4,
        "transactions": 0,
        "records": 0,
        "truncated_at": None,
        "damaged": False,
    }


def _file_size(file: BinaryIO) -> int:
    try:
        return os.fstat(file.fileno()).st_size
    except (AttributeError, OSError):
        pos = file.tell()
        file.seek(0, os.SEEK_END)
        size = file.tell()
        file.seek(pos)
        return size


def _read_header_at(file: BinaryIO, pos: int) -> bytes:
    file.seek(pos)
    return file.read(TRANS_HDR_LEN)


def check_anchor(
    file: BinaryIO,
    index: fsIndex,
    pos: int,
    file_size: int | None = None,
    *,
    sample_limit: int = DEFAULT_SAMPLE_LIMIT,
) -> AnchorCheck:
    """Verify that a saved index anchor is a real boundary in ``file``.

    The anchor ``pos`` is the ``self._pos`` value persisted with the index,
    i.e. the offset just after the last transaction the index knew about.

    The check walks the redundant length trailer back to the transaction
    header, validates the whole anchor transaction and confirms that every
    data record in it sits at the offset the index caches for its OID.  A
    deterministic sample of older cached positions is then resolved against
    the same file generation.

    Returns an :class:`AnchorCheck`; ``ok`` is False with a machine-readable
    ``reason`` when the index must not be trusted for this file.
    """
    if file_size is None:
        file_size = _file_size(file)

    if not isinstance(pos, int) or isinstance(pos, bool):
        return AnchorCheck(False, reason="anchor_pos_not_int", actual_pos=pos)

    if pos == 4 and file_size == 4:
        # A log containing only the 4-byte format magic has no
        # transactions; an empty index anchored at the magic is trivially
        # consistent (this is the index written for a freshly created,
        # never-committed storage).
        try:
            index_is_empty = len(index) == 0
        except Exception:  # noqa: BLE001
            index_is_empty = False
        if index_is_empty:
            return AnchorCheck(
                True, anchor_tid=z64, anchor_tid_hex=z64.hex(),
                anchor_end=4, records_checked=0,
                sample_entries_checked=0)
        return AnchorCheck(
            False, reason="empty_anchor_with_index_entries", anchor_end=4)

    if pos < MIN_ANCHOR_POS:
        return AnchorCheck(False, reason="anchor_pos_too_small",
                           actual_pos=pos)
    if pos > file_size:
        return AnchorCheck(
            False, reason="anchor_beyond_eof", anchor_end=pos,
            actual_pos=file_size)

    cur_end = pos
    anchor_tid: bytes | None = None
    undone_skips = 0
    records_checked = 0

    while undone_skips <= MAX_UNDO_SKIPS:
        if cur_end - 8 < 4:
            return AnchorCheck(False, reason="anchor_before_log_start",
                               anchor_end=pos)
        file.seek(cur_end - 8)
        trailer = file.read(8)
        if len(trailer) != 8:
            return AnchorCheck(False, reason="anchor_trailer_truncated",
                               anchor_end=cur_end)
        txn_len = u64(trailer)
        if txn_len <= 0:
            return AnchorCheck(False, reason="anchor_bad_txn_length",
                               anchor_end=cur_end, actual_pos=txn_len)
        txn_start = cur_end - txn_len - 8
        if txn_start < 4:
            return AnchorCheck(False, reason="anchor_txn_start_before_magic",
                               anchor_end=pos, txn_start=txn_start)

        header_bytes = _read_header_at(file, txn_start)
        if len(header_bytes) != TRANS_HDR_LEN:
            return AnchorCheck(False, reason="anchor_txn_header_truncated",
                               txn_start=txn_start)
        tid, hlen_field, status_byte = struct.unpack(
            ">8sQc", header_bytes[:17])
        try:
            status = status_byte.decode("ascii")
        except UnicodeDecodeError:
            status = repr(status_byte)
        ulen, dlen, elen = struct.unpack(">HHH", header_bytes[17:23])
        header_len = TRANS_HDR_LEN + ulen + dlen + elen

        if hlen_field != txn_len:
            return AnchorCheck(False, reason="anchor_length_mismatch",
                               anchor_tid=tid, anchor_tid_hex=tid.hex(),
                               txn_start=txn_start, txn_len=txn_len,
                               actual_pos=hlen_field)
        if txn_len < header_len:
            return AnchorCheck(False, reason="anchor_header_longer_than_txn",
                               anchor_tid=tid, txn_start=txn_start,
                               txn_len=txn_len)
        txn_end = txn_start + txn_len
        if txn_end + 8 != cur_end:
            return AnchorCheck(False, reason="anchor_span_mismatch",
                               anchor_tid=tid, txn_start=txn_start,
                               txn_len=txn_len, anchor_end=cur_end)

        if anchor_tid is None:
            anchor_tid = tid

        if status == "u":
            # Undone/uncertain transaction: the index may have been saved
            # with this as the tail marker; search the previous committed txn.
            cur_end = txn_start
            undone_skips += 1
            continue

        if status not in (" ", "p"):
            return AnchorCheck(False, reason="anchor_bad_status",
                               anchor_tid=tid, anchor_tid_hex=tid.hex(),
                               anchor_status=status, txn_start=txn_start)

        # Validate every data record of the anchor transaction against the
        # cached OID -> offset mapping.
        opos = txn_start + header_len
        while opos < txn_end:
            file.seek(opos)
            data_header = file.read(DATA_HDR_LEN)
            if len(data_header) != DATA_HDR_LEN:
                return AnchorCheck(
                    False, reason="anchor_data_header_truncated",
                    anchor_tid=tid.hex(), txn_start=txn_start,
                    actual_pos=opos)
            dh = DataHeaderFromString(data_header)
            record_len = dh.recordlen()
            if opos + record_len > txn_end:
                return AnchorCheck(False, reason="anchor_record_exceeds_txn",
                                   anchor_tid=tid.hex(), txn_start=txn_start,
                                   mismatch_oid=dh.oid.hex(), actual_pos=opos)
            if dh.tloc != txn_start:
                return AnchorCheck(False, reason="anchor_record_tloc_mismatch",
                                   anchor_tid=tid.hex(), txn_start=txn_start,
                                   mismatch_oid=dh.oid.hex(),
                                   actual_pos=dh.tloc, expected_pos=txn_start)
            cached_pos = index.get(dh.oid, None)
            if cached_pos is None or cached_pos != opos:
                return AnchorCheck(
                    False, reason="index_position_mismatch",
                    anchor_tid=tid.hex(), txn_start=txn_start,
                    mismatch_oid=dh.oid.hex(), expected_pos=cached_pos,
                    actual_pos=opos)
            records_checked += 1
            opos += record_len

        if opos != txn_end:
            return AnchorCheck(False, reason="anchor_records_do_not_add_up",
                               anchor_tid=tid.hex(), txn_start=txn_start)

        file.seek(txn_end)
        redundant = file.read(8)
        if len(redundant) != 8 or u64(redundant) != txn_len:
            return AnchorCheck(False, reason="anchor_redundant_length_bad",
                               anchor_tid=tid.hex(), txn_start=txn_start)

        samples = verify_index_samples(file, index, file_size, sample_limit)
        if not samples.ok:
            return AnchorCheck(
                False, reason=samples.reason or "index_sample_mismatch",
                anchor_tid=tid.hex(), anchor_tid_hex=tid.hex(),
                txn_start=txn_start, txn_len=txn_len, anchor_end=pos,
                anchor_status=status, records_checked=records_checked,
                sample_entries_checked=samples.checked,
                mismatch_oid=samples.mismatch_oid,
                expected_pos=samples.expected_pos,
                actual_pos=samples.actual_pos)

        return AnchorCheck(
            True, anchor_tid=tid, anchor_tid_hex=tid.hex(),
            txn_start=txn_start, txn_len=txn_len, anchor_end=pos,
            anchor_status=status, records_checked=records_checked,
            sample_entries_checked=samples.checked,
            undone_skips=undone_skips)

    return AnchorCheck(False, reason="too_many_undone_anchors", anchor_end=pos)


@dataclass
class SampleCheck:
    ok: bool
    checked: int = 0
    reason: str | None = None
    mismatch_oid: str | None = None
    expected_pos: int | None = None
    actual_pos: int | None = None


def verify_index_samples(
    file: BinaryIO,
    index: fsIndex,
    file_size: int,
    sample_limit: int = DEFAULT_SAMPLE_LIMIT,
) -> SampleCheck:
    """Resolve a deterministic stride of cached positions in ``file``.

    Every cached position must point at a data header carrying the same OID
    and at a transaction header whose span fits the file.  This is what
    catches an index whose *anchor tail* happens to parse but whose object
    position cache belongs to a different (pre-pack) physical layout.
    """
    try:
        total = len(index)
    except Exception:  # pragma: no cover - defensive
        return SampleCheck(False, reason="index_len_failed")
    if total == 0 or sample_limit <= 0:
        return SampleCheck(True, checked=0)

    stride = max(1, total // sample_limit)
    checked = 0
    for item_index, (oid, claimed_pos) in enumerate(index.iteritems()):
        if item_index % stride != 0:
            continue
        checked += 1
        # A data record can start as early as offset 4 (magic) plus the
        # minimal transaction header (23 bytes); the 42-byte data header
        # itself may therefore begin well below DATA_HDR_LEN.
        if claimed_pos < 4 + TRANS_HDR_LEN or \
                claimed_pos + DATA_HDR_LEN > file_size:
            return SampleCheck(False, checked=checked,
                               reason="sample_position_out_of_range",
                               mismatch_oid=oid.hex(), actual_pos=claimed_pos)
        file.seek(claimed_pos)
        header = file.read(DATA_HDR_LEN)
        if len(header) != DATA_HDR_LEN:
            return SampleCheck(False, checked=checked,
                               reason="sample_data_header_truncated",
                               mismatch_oid=oid.hex(), actual_pos=claimed_pos)
        dh = DataHeaderFromString(header)
        if dh.oid != oid:
            return SampleCheck(False, checked=checked,
                               reason="sample_oid_mismatch",
                               mismatch_oid=oid.hex(),
                               expected_pos=claimed_pos,
                               actual_pos=dh.oid and int.from_bytes(
                                   dh.oid, "big"))
        tloc = dh.tloc
        if tloc < 4 or tloc + TRANS_HDR_LEN > file_size:
            return SampleCheck(False, checked=checked,
                               reason="sample_tloc_out_of_range",
                               mismatch_oid=oid.hex(),
                               expected_pos=claimed_pos, actual_pos=tloc)
        file.seek(tloc)
        txn_header = file.read(TRANS_HDR_LEN)
        if len(txn_header) != TRANS_HDR_LEN:
            return SampleCheck(False, checked=checked,
                               reason="sample_txn_header_truncated",
                               mismatch_oid=oid.hex(), actual_pos=tloc)
        _tid, txn_len, status_byte = struct.unpack(
            ">8sQc", txn_header[:17])
        if status_byte not in (b" ", b"p", b"u"):
            return SampleCheck(False, checked=checked,
                               reason="sample_bad_txn_status",
                               mismatch_oid=oid.hex(), actual_pos=tloc)
        if txn_len < TRANS_HDR_LEN or tloc + txn_len + 8 > file_size + 0:
            # A cached current record must live inside a complete txn.
            return SampleCheck(False, checked=checked,
                               reason="sample_txn_span_invalid",
                               mismatch_oid=oid.hex(), actual_pos=tloc)
        if checked >= sample_limit:
            break
    return SampleCheck(True, checked=checked)


def summarize_transactions(path: str) -> dict[str, Any]:
    """Walk transaction headers of a FileStorage log without parsing records.

    Returns a dictionary with ``size`` and a list of :class:`TxnVersion`
    dictionaries.  A truncated/torn trailing transaction is reported with
    ``valid=False`` and the walk stops.
    """
    result: dict[str, Any] = {"path": path, "exists": os.path.exists(path),
                              "size": None, "transactions": [], "error": None}
    if not os.path.exists(path):
        return result
    try:
        with open(path, "rb") as file:
            file.seek(0, os.SEEK_END)
            size = file.tell()
            result["size"] = size
            if size < 4:
                return result
            file.seek(0)
            if file.read(4) != FILESTORAGE_MAGIC:
                result["error"] = "bad_magic"
                return result
            pos = 4
            while pos + TRANS_HDR_LEN <= size:
                header = _read_header_at(file, pos)
                if len(header) != TRANS_HDR_LEN:
                    break
                tid_raw, txn_len, status_byte = struct.unpack(
                    ">8sQc", header[:17])
                ulen, dlen, elen = struct.unpack(">HHH", header[17:23])
                header_len = TRANS_HDR_LEN + ulen + dlen + elen
                try:
                    status = status_byte.decode("ascii")
                except UnicodeDecodeError:
                    status = repr(status_byte)
                txn_end = pos + txn_len
                valid = txn_len >= header_len and txn_end + 8 <= size
                result["transactions"].append(TxnVersion(
                    tid=tid_raw.hex(), status=status, start=pos,
                    end=txn_end + 8 if valid else None, tlen=txn_len,
                    valid=valid).to_dict())
                if not valid:
                    break
                pos = txn_end + 8
    except OSError as exc:  # pragma: no cover - filesystem dependent
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def build_pack_switch_report(
    data_path: str,
    *,
    anchor_matches_old_generation: bool | None = None,
) -> PackSwitchReport | None:
    """Reconcile the pre-switch (``.old``) and post-switch logs.

    Returns ``None`` when no pack-era files are present and the current log
    shows no packed transaction status.
    """
    old_path = data_path + ".old"
    pack_temp = data_path + ".pack"
    current = summarize_transactions(data_path)
    current_txns = current["transactions"]
    has_packed_status = any(t["status"] == "p" for t in current_txns)
    if (not os.path.exists(old_path) and not has_packed_status
            and not os.path.exists(pack_temp)):
        return None

    old = (summarize_transactions(old_path)
           if os.path.exists(old_path) else None)
    old_txns = old["transactions"] if old else []
    valid_old = [t for t in old_txns if t.get("valid", True)]
    valid_current = [t for t in current_txns if t.get("valid", True)]

    pre_last = (valid_old[-1] if valid_old
                else (old_txns[-1] if old_txns else None))
    post_first = (valid_current[0] if valid_current
                  else (current_txns[0] if current_txns else None))
    post_last = (valid_current[-1] if valid_current
                 else (current_txns[-1] if current_txns else None))

    continuous = None
    if pre_last is not None and post_last is not None:
        continuous = pre_last["tid"] == post_last["tid"]

    return PackSwitchReport(
        data_path=data_path,
        old_path=old_path if old is not None else None,
        old_exists=old is not None,
        old_size=old["size"] if old else None,
        old_txn_count=len(old_txns),
        pre_switch_last_tid=pre_last["tid"] if pre_last else None,
        pre_switch_last_status=pre_last["status"] if pre_last else None,
        current_size=current["size"],
        current_txn_count=len(current_txns),
        current_packed_txn_count=sum(
            1 for t in current_txns if t["status"] == "p"),
        post_switch_first_tid=post_first["tid"] if post_first else None,
        post_switch_last_tid=post_last["tid"] if post_last else None,
        post_switch_tids=[t["tid"] for t in valid_current],
        head_tid_continuous=continuous,
        pack_temp_present=os.path.exists(pack_temp),
        anchor_matches_old_generation=anchor_matches_old_generation,
    )


def classify_rejected_index(
    data_path: str,
    index: fsIndex | None,
    pos: int | None,
    verdict: AnchorCheck | None,
) -> tuple[str, PackSwitchReport | None, list[str]]:
    """Decide the state for an index that failed verification.

    Returns ``(state, pack_report, warnings)``.
    """
    warnings: list[str] = []
    old_path = data_path + ".old"
    matches_old = False
    if index is not None and isinstance(pos, int) and os.path.exists(old_path):
        try:
            with open(old_path, "rb") as old_file:
                old_size = _file_size(old_file)
                old_verdict = check_anchor(
                    old_file, index, pos, old_size, sample_limit=0)
                matches_old = old_verdict.ok
                if not matches_old:
                    warnings.append(
                        "saved index anchor does not verify against "
                        f"{os.path.basename(old_path)} either "
                        f"({old_verdict.reason})")
        except OSError as exc:  # pragma: no cover - filesystem dependent
            warnings.append(f"could not inspect {old_path}: {exc}")

    pack_report = build_pack_switch_report(
        data_path, anchor_matches_old_generation=matches_old)

    if matches_old:
        warnings.append(
            "index is a complete snapshot of the pre-pack log generation; "
            "pack rewrote physical offsets, so the current log is scanned "
            "in full and the pack boundary is reconciled")
        return INDEX_PRE_PACK, pack_report, warnings

    if verdict is not None and not verdict.ok:
        warnings.append(
            f"index anchor/cache verification failed: {verdict.reason}")
    if pack_report is not None and pack_report.current_packed_txn_count:
        warnings.append(
            "current log contains packed transactions but the index does "
            "not match its offsets; treating the index as untrusted")
        return INDEX_PRE_PACK if pack_report.old_exists else INDEX_PARTIAL, \
            pack_report, warnings

    return INDEX_PARTIAL, pack_report, warnings


def recover(
    path: str,
    *,
    read_only: bool = False,
) -> tuple[Any, RecoveryReport]:
    """Open a FileStorage with the hardened recovery path.

    This is the supported programmatic entry point for offline/online
    recovery tooling.  It returns the opened :class:`FileStorage` and its
    :class:`RecoveryReport`.  The caller owns the storage and must call
    ``close()`` (which refreshes the index for a writable storage).

    The heavy lifting happens in :class:`ZODB.FileStorage.FileStorage`; this
    wrapper exists so tooling and verification scripts have a stable import.
    """
    from ZODB.FileStorage.FileStorage import FileStorage

    storage = FileStorage(path, read_only=read_only)
    report = getattr(storage, "recovery_report", None)
    if report is None:  # pragma: no cover - defensive
        report = RecoveryReport(data_path=path, state=INDEX_UNTRUSTED)
    return storage, report


def main(argv: list[str] | None = None) -> int:
    """Command line entry point: ``python -m ZODB.FileStorage.recovery``."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m ZODB.FileStorage.recovery",
        description="Classify and reconcile a ZODB FileStorage index recovery")
    parser.add_argument("path", help="Path to the FileStorage data file "
                                     "(e.g. Data.fs)")
    parser.add_argument("--read-only", action="store_true",
                        help="Open read-only; do not rewrite the index")
    parser.add_argument("--json", action="store_true",
                        help="Print the recovery ledger as JSON")
    parser.add_argument("--versions", action="store_true",
                        help="Include full transaction version lists for the "
                             "data file and any .old pack predecessor")
    args = parser.parse_args(argv)

    started = time.perf_counter()
    storage, report = recover(args.path, read_only=args.read_only)
    report.recovery_seconds = round(time.perf_counter() - started, 6)
    try:
        if args.versions and report.pack_switch is None:
            pack = build_pack_switch_report(args.path)
            if pack is not None:
                report.pack_switch = pack.to_dict()
        if args.json:
            print(report.to_json())
        else:
            print(format_human_report(report))
    finally:
        storage.close()
    return 0


def format_human_report(report: RecoveryReport) -> str:
    lines = [
        f"FileStorage recovery: {report.data_path}",
        f"  index state      : {report.state}",
        f"  scan mode        : {report.scan_mode}",
        f"  scanned ranges   : "
        + ", ".join(f"[{r['start']},{r['end']}) "
                   f"({r['bytes_scanned']} bytes)"
                   for r in report.scanned_ranges) or "(none)",
        f"  transactions     : {report.transactions_scanned} scanned",
        f"  records          : {report.records_scanned} scanned",
        f"  anchor tid       : {report.anchor_tid}",
        f"  cache entries    : {report.cache_entries}",
        f"  first writable at: {report.first_committable_pos}",
        f"  last transaction : {report.last_tid}",
        f"  recovery seconds : {report.recovery_seconds}",
    ]
    if report.index_load_error:
        lines.append(f"  index load error : {report.index_load_error}")
    if report.truncated_tail_at is not None:
        lines.append(f"  truncated tail at: {report.truncated_tail_at}")
    if report.pack_switch:
        pack = report.pack_switch
        lines.append("  pack switch      :")
        lines.append(f"    .old           : {pack.get('old_path')} "
                     f"({pack.get('old_size')} bytes, "
                     f"{pack.get('old_txn_count')} txns)")
        lines.append(f"    pre-switch head: {pack.get('pre_switch_last_tid')} "
                     f"({pack.get('pre_switch_last_status')})")
        lines.append(f"    post-switch    : {pack.get('current_txn_count')} "
                     f"txns, {pack.get('current_packed_txn_count')} packed, "
                     f"head {pack.get('post_switch_last_tid')}")
        lines.append(f"    head continuous: {pack.get('head_tid_continuous')}")
    for warning in report.warnings:
        lines.append(f"  warning          : {warning}")
    return "\n".join(lines)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
