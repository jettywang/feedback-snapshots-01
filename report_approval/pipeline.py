from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import anyio
from anyio.lowlevel import checkpoint

from .scope import (
    EXTERNAL_SCOPE_V1,
    NARROWED_EXTERNAL_SCOPE,
    approval_scope_var,
    approve_report,
)

if TYPE_CHECKING:
    from .scope import ApprovalScope, ApprovedPublication

__all__ = [
    "EXTERNAL_REPORT",
    "INTERNAL_REPORT",
    "CycleLedger",
    "RecordingSender",
    "InterleavedNarrowingFailed",
    "run_interleaved_cycle",
]


#: Full field bags; the approval scope decides which fields are published.
INTERNAL_REPORT: dict[str, Any] = {
    "report_id": "RPT-INTERNAL-1",
    "title": "内部运维季报",
    "summary": "核心系统季度运行摘要",
    "body": "核心系统完整运行正文，仅内网可见",
    "author": "ops-team",
    "internal_notes": "内部拓扑与值班安排",
    "customer_email": "ops@example.internal",
    "category": "internal-ops",
}

EXTERNAL_REPORT: dict[str, Any] = {
    "report_id": "RPT-EXTERNAL-1",
    "title": "对外安全季报",
    "summary": "可公开的安全运行摘要",
    "body": "含完整细节的正文，不得外发",
    "author": "security-team",
    "internal_notes": "内部评审备注，禁止离开内网",
    "customer_email": "contact@example.com",
    "category": "security",
}


class InterleavedNarrowingFailed(RuntimeError):
    """Raised inside the outgoing report's nested narrowing override."""


@dataclass
class CycleLedger:
    """Facts recorded while one AnyIO loop processes the two reports."""

    cycle_id: str
    startup_default_scope: str = ""
    outer_base_scope: str = ""
    trace: list[str] = field(default_factory=list)
    narrow_observed_scope: str | None = None
    narrow_failure: str | None = None
    recovered_scope: str | None = None
    recovery_restored_outer: bool = False
    runvar_after_outer_reset: str | None = None
    internal_publication: ApprovedPublication | None = None
    external_publication: ApprovedPublication | None = None
    sent: list[ApprovedPublication] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cycle_id": self.cycle_id,
            "startup_default_scope": self.startup_default_scope,
            "outer_base_scope": self.outer_base_scope,
            "trace": list(self.trace),
            "narrow_observed_scope": self.narrow_observed_scope,
            "narrow_failure": self.narrow_failure,
            "recovered_scope": self.recovered_scope,
            "recovery_restored_outer": self.recovery_restored_outer,
            "runvar_after_outer_reset": self.runvar_after_outer_reset,
            "internal_publication": (
                self.internal_publication.as_dict()
                if self.internal_publication is not None
                else None
            ),
            "external_publication": (
                self.external_publication.as_dict()
                if self.external_publication is not None
                else None
            ),
            "sent": [publication.as_dict() for publication in self.sent],
        }


class RecordingSender:
    """In-memory delivery transport recording exactly what is published."""

    def __init__(self) -> None:
        self.sent: list[ApprovedPublication] = []

    async def send(self, publication: ApprovedPublication) -> None:
        # A real send is an awaitable IO point; checkpoint so the two send
        # tasks genuinely interleave after the release gate.
        await checkpoint()
        self.sent.append(publication)


async def run_interleaved_cycle(
    cycle_id: str = "cycle-1",
    *,
    external_base: ApprovalScope = EXTERNAL_SCOPE_V1,
    narrowed_scope: ApprovalScope | None = None,
    install_narrowing: bool = True,
    fail_inner_override: bool = True,
    internal_report: dict[str, Any] | None = None,
    external_report: dict[str, Any] | None = None,
) -> CycleLedger:
    """Run one loop with interleaved internal and outgoing reports.

    Timeline (synchronized with events, no timing sleeps):

    1. The RunVar starts at its constructor default for this fresh loop; the
       process installs the cycle's outer base scope with a token.
    2. The internal report approves its channel default and freezes a send
       publication; its send task is scheduled and parks on the release gate.
    3. The outgoing report waits for that cross-over, enters a nested
       ``RunVar.set`` narrowing, observes the narrowed scope, and (in the
       acceptance scenario) the inner work fails.  The token context manager
       resets the shared slot back to the outer scope even on the exception.
    4. The outgoing report is re-approved under the recovered outer scope and
       its send task is scheduled.
    5. Only after recovery is confirmed does the coordinator release the gate;
       both send tasks then publish their frozen records.
    6. The outer token is reset explicitly, returning the RunVar to its
       constructor default.
    """
    if narrowed_scope is None:
        narrowed_scope = NARROWED_EXTERNAL_SCOPE
    if internal_report is None:
        internal_report = INTERNAL_REPORT
    if external_report is None:
        external_report = EXTERNAL_REPORT

    ledger = CycleLedger(cycle_id=cycle_id)
    trace = ledger.trace

    ledger.startup_default_scope = approval_scope_var.get().name
    trace.append("cycle-start")

    outer_token = approval_scope_var.set(external_base)
    ledger.outer_base_scope = external_base.name
    trace.append("outer-base-set")

    sender = RecordingSender()
    send_gate = anyio.Event()
    internal_ready = anyio.Event()
    narrow_entered = anyio.Event()
    recovery_done = anyio.Event()

    async def deliver(publication: ApprovedPublication) -> None:
        await send_gate.wait()
        await sender.send(publication)
        trace.append(f"sent:{publication.job_id}")

    async def handle_internal() -> None:
        # No request override: the internal call keeps the internal channel
        # base default from the process configuration.
        publication = approve_report(
            internal_report,
            job_id="job-internal-1",
            channel="internal",
        )
        ledger.internal_publication = publication
        trace.append(f"internal-approved:{publication.scope_name}")
        internal_ready.set()

    async def handle_external() -> None:
        # Deterministic cross-over: the internal request has already frozen
        # its scope before the shared RunVar is touched by the narrowing.
        await internal_ready.wait()

        if install_narrowing:
            try:
                with approval_scope_var.set(narrowed_scope):
                    ledger.narrow_observed_scope = approval_scope_var.get().name
                    trace.append("narrow-entered")
                    narrow_entered.set()
                    await checkpoint()
                    if fail_inner_override:
                        raise InterleavedNarrowingFailed(
                            "temporary narrowing rejected by the downstream check"
                        )
            except InterleavedNarrowingFailed as exc:
                ledger.narrow_failure = type(exc).__name__
                trace.append("narrow-override-failed-and-reset")

        recovered_scope = approval_scope_var.get()
        ledger.recovered_scope = recovered_scope.name
        ledger.recovery_restored_outer = recovered_scope == external_base
        trace.append("outer-recovered")

        # The failed narrowing is never committed as the delivery authority;
        # the outgoing result is approved again under the recovered outer
        # scope read from the RunVar.
        publication = approve_report(
            external_report,
            job_id="job-external-1",
            channel="external",
            loop_default=recovered_scope,
        )
        ledger.external_publication = publication
        trace.append(f"external-committed:{publication.scope_name}")
        recovery_done.set()

    try:
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(handle_internal)
            task_group.start_soon(handle_external)

            await internal_ready.wait()
            trace.append("internal-send-task-scheduled")
            task_group.start_soon(deliver, ledger.internal_publication)

            if install_narrowing:
                await narrow_entered.wait()
            await recovery_done.wait()
            trace.append("recovery-confirmed")
            task_group.start_soon(deliver, ledger.external_publication)
            trace.append("external-send-task-scheduled")

            send_gate.set()
            trace.append("send-gate-released")
    finally:
        # Explicit reset of the outer token.  The inner narrowing token was
        # already redeemed by its context-manager exit on both the success
        # and failure paths.
        approval_scope_var.reset(outer_token)
        ledger.runvar_after_outer_reset = approval_scope_var.get().name
        trace.append("outer-token-reset")

    ledger.sent = list(sender.sent)
    return ledger
