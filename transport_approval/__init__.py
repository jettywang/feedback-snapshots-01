"""Backend connection approval built on AnyIO typed transport attributes."""

from transport_approval.approval import (
    ApprovalDecision,
    ApprovalPolicy,
    PermissionRecord,
    approve_connection,
)
from transport_approval.provenance import (
    AttributeEvidence,
    TraceRecord,
    collect_evidence,
    explain_evidence,
    trace_getter_calls,
)

__all__ = (
    "ApprovalDecision",
    "ApprovalPolicy",
    "AttributeEvidence",
    "PermissionRecord",
    "TraceRecord",
    "approve_connection",
    "collect_evidence",
    "explain_evidence",
    "trace_getter_calls",
)
