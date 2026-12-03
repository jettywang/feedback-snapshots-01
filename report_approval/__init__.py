"""RunVar-scoped approval ranges for internal and outgoing reports.

This package is a self-contained reference sample for the feedback scenario
``FB-20261204-WORK-58381``.  It shows the correct lifetime split:

* ``approval_scope_var`` (an :class:`anyio.lowlevel.RunVar`) carries the
  loop-level base approval configuration and nested temporary narrowings;
* each request resolves the scope it actually adopts and freezes the
  projected publication in :class:`ApprovedPublication`;
* later send tasks publish the frozen record, never re-reading the shared
  loop RunVar;
* token context managers / explicit ``reset`` reconcile the variable after
  a temporary override exits normally or fails;
* a new ``anyio.run`` with the same RunVar instance starts from its own
  constructor default.

The executable contract checks live in :mod:`report_approval.acceptance`
and are exercised by ``tests/test_report_approval_scope.py`` and
``python -m report_approval.demo``.
"""

from __future__ import annotations

from .acceptance import (
    lifecycle_scenario,
    run_contract_on_backend,
    verify_cycle_one_acceptance,
    verify_cycle_two_independence,
    verify_lifecycle_facts,
)
from .pipeline import (
    EXTERNAL_REPORT,
    INTERNAL_REPORT,
    CycleLedger,
    InterleavedNarrowingFailed,
    RecordingSender,
    run_interleaved_cycle,
)
from .scope import (
    BASE_CONFIG,
    EXTERNAL_SCOPE_V1,
    EXTERNAL_SCOPE_V2,
    INTERNAL_SCOPE,
    NARROWED_EXTERNAL_SCOPE,
    ApprovalConfig,
    ApprovalScope,
    ApprovedPublication,
    approval_scope_var,
    approve_report,
    resolve_request_scope,
)

__all__ = [
    "BASE_CONFIG",
    "EXTERNAL_REPORT",
    "EXTERNAL_SCOPE_V1",
    "EXTERNAL_SCOPE_V2",
    "INTERNAL_REPORT",
    "INTERNAL_SCOPE",
    "NARROWED_EXTERNAL_SCOPE",
    "ApprovalConfig",
    "ApprovalScope",
    "ApprovedPublication",
    "CycleLedger",
    "InterleavedNarrowingFailed",
    "RecordingSender",
    "approval_scope_var",
    "approve_report",
    "lifecycle_scenario",
    "resolve_request_scope",
    "run_contract_on_backend",
    "run_interleaved_cycle",
    "verify_cycle_one_acceptance",
    "verify_cycle_two_independence",
    "verify_lifecycle_facts",
]
