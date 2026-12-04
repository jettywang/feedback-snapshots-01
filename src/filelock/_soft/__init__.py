"""Marker locks, leases and their shared record formats."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    assert __spec__ is not None

__lazy_modules__ = ["importlib", f"{__spec__.parent}._records"]

from importlib import import_module
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from ._records import (
    MALFORMED_LOCK_AGE_THRESHOLD,
    STRICT_SOFT_SENTINEL_RECORD,
    OwnerMode,
    OwnerRecord,
    encode_marker,
    parse_decimal,
    parse_lock_holder,
    parse_marker,
    read_lock_file,
)

if TYPE_CHECKING:
    from ._exclusive import MarkerSoftFileLock, SoftFileLock
    from ._lease import CompromiseReason, LeaseClaim, LeaseCompromise, LeaseHeartbeat, SoftFileLease
    from ._read_write import (
        AsyncAcquireSoftReadWriteReturnProxy,
        AsyncSoftReadWriteLock,
        DiagnosticComparison,
        GenerationEvidence,
        GenerationReadIssue,
        HeartbeatEvidence,
        LocalHoldEvidence,
        LockDiagnosticReport,
        ParticipantDiagnosis,
        ParticipantTransition,
        SoftReadWriteLock,
        compare_diagnostics,
        diagnose_read_write_lock,
    )
    from ._strict import (
        StrictRelease,
        StrictSoftFileClaim,
        StrictSoftFileClaimState,
        StrictSoftFileLock,
        link_no_follow,
        pin_directories,
        raise_if_hard_links_unsupported,
    )

_EXPORTS: Final[MappingProxyType[str, str]] = MappingProxyType({
    "SoftFileLock": "._exclusive",
    "MarkerSoftFileLock": "._exclusive",
    "SoftFileLease": "._lease",
    "LeaseClaim": "._lease",
    "LeaseHeartbeat": "._lease",
    "LeaseCompromise": "._lease",
    "CompromiseReason": "._lease",
    "AsyncAcquireSoftReadWriteReturnProxy": "._read_write",
    "AsyncSoftReadWriteLock": "._read_write",
    "SoftReadWriteLock": "._read_write",
    "DiagnosticComparison": "._read_write",
    "GenerationEvidence": "._read_write",
    "GenerationReadIssue": "._read_write",
    "HeartbeatEvidence": "._read_write",
    "LocalHoldEvidence": "._read_write",
    "LockDiagnosticReport": "._read_write",
    "ParticipantDiagnosis": "._read_write",
    "ParticipantTransition": "._read_write",
    "compare_diagnostics": "._read_write",
    "diagnose_read_write_lock": "._read_write",
    "StrictRelease": "._strict",
    "StrictSoftFileClaim": "._strict",
    "StrictSoftFileClaimState": "._strict",
    "StrictSoftFileLock": "._strict",
    "link_no_follow": "._strict",
    "pin_directories": "._strict",
    "raise_if_hard_links_unsupported": "._strict",
})


def __getattr__(name: str) -> object:  # simplint: ignore[imprecise-annotation]  # class and type-alias exports
    # Loading an exclusive lock must not import the async reader/writer backend.
    if (module := _EXPORTS.get(name)) is None:
        raise AttributeError(name)
    return getattr(import_module(module, __name__), name)


__all__ = [
    "MALFORMED_LOCK_AGE_THRESHOLD",
    "STRICT_SOFT_SENTINEL_RECORD",
    "AsyncAcquireSoftReadWriteReturnProxy",
    "AsyncSoftReadWriteLock",
    "CompromiseReason",
    "DiagnosticComparison",
    "GenerationEvidence",
    "GenerationReadIssue",
    "HeartbeatEvidence",
    "LeaseClaim",
    "LeaseCompromise",
    "LeaseHeartbeat",
    "LocalHoldEvidence",
    "LockDiagnosticReport",
    "MarkerSoftFileLock",
    "OwnerMode",
    "OwnerRecord",
    "ParticipantDiagnosis",
    "ParticipantTransition",
    "SoftFileLease",
    "SoftFileLock",
    "SoftReadWriteLock",
    "StrictRelease",
    "StrictSoftFileClaim",
    "StrictSoftFileClaimState",
    "StrictSoftFileLock",
    "compare_diagnostics",
    "diagnose_read_write_lock",
    "encode_marker",
    "link_no_follow",
    "parse_decimal",
    "parse_lock_holder",
    "parse_marker",
    "pin_directories",
    "raise_if_hard_links_unsupported",
    "read_lock_file",
]
