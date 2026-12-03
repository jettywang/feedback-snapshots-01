from __future__ import annotations

from functools import partial
from typing import TYPE_CHECKING, Any

import anyio

from .pipeline import EXTERNAL_REPORT, INTERNAL_REPORT, run_interleaved_cycle
from .scope import (
    EXTERNAL_SCOPE_V1,
    EXTERNAL_SCOPE_V2,
    INTERNAL_SCOPE,
    NARROWED_EXTERNAL_SCOPE,
    approval_scope_var,
    approve_report,
)

if TYPE_CHECKING:
    from .pipeline import CycleLedger

__all__ = [
    "lifecycle_scenario",
    "run_contract_on_backend",
    "verify_cycle_one_acceptance",
    "verify_cycle_two_independence",
    "verify_lifecycle_facts",
]


async def lifecycle_scenario() -> dict[str, Any]:
    """Exercise override exit, failure rollback and frozen retention."""
    var = approval_scope_var
    facts: dict[str, Any] = {}

    # Fresh loop: the same RunVar instance starts from its constructor default.
    facts["startup_default"] = var.get().name

    outer_token = var.set(EXTERNAL_SCOPE_V1)
    facts["outer_value"] = var.get().name

    # A successful temporary narrowing exits normally and restores the outer.
    with var.set(NARROWED_EXTERNAL_SCOPE):
        facts["narrow_inside"] = var.get().name
    facts["after_normal_exit"] = var.get().name

    # A failing nested override is rolled back by the token context manager.
    try:
        with var.set(NARROWED_EXTERNAL_SCOPE):
            raise RuntimeError("inner override failed")
    except RuntimeError:
        pass
    facts["after_failed_exit"] = var.get().name

    # The internal request freezes its own wide scope; the explicit outer
    # reset below must not change the already-approved publication.
    internal = approve_report(
        INTERNAL_REPORT,
        job_id="job-internal-late",
        channel="internal",
    )
    facts["frozen_internal_scope"] = internal.scope_name
    facts["frozen_internal_fields"] = list(internal.frozen_fields)
    facts["frozen_internal_notes"] = internal.payload["internal_notes"]

    var.reset(outer_token)
    facts["after_explicit_outer_reset"] = var.get().name
    facts["frozen_after_reset_fields"] = list(internal.frozen_fields)
    facts["frozen_after_reset_notes"] = internal.payload["internal_notes"]
    return facts


def verify_lifecycle_facts(facts: dict[str, Any]) -> None:
    """Reconcile base default, override adoption and explicit reset."""
    assert facts["startup_default"] == EXTERNAL_SCOPE_V1.name
    assert facts["outer_value"] == EXTERNAL_SCOPE_V1.name
    assert facts["narrow_inside"] == NARROWED_EXTERNAL_SCOPE.name
    assert facts["after_normal_exit"] == EXTERNAL_SCOPE_V1.name
    assert facts["after_failed_exit"] == EXTERNAL_SCOPE_V1.name
    assert facts["after_explicit_outer_reset"] == EXTERNAL_SCOPE_V1.name

    assert facts["frozen_internal_scope"] == INTERNAL_SCOPE.name
    assert set(facts["frozen_internal_fields"]) == INTERNAL_SCOPE.fields
    assert facts["frozen_internal_notes"] == INTERNAL_REPORT["internal_notes"]
    # Resetting the loop RunVar cannot erase the request's frozen approval.
    assert facts["frozen_after_reset_fields"] == facts["frozen_internal_fields"]
    assert facts["frozen_after_reset_notes"] == facts["frozen_internal_notes"]


def verify_cycle_one_acceptance(ledger: CycleLedger) -> None:
    """Check the paragraph-3 scenario inside one interleaved loop."""
    # Base configuration and recovered default.
    assert ledger.cycle_id == "loop-1"
    assert ledger.startup_default_scope == EXTERNAL_SCOPE_V1.name
    assert ledger.outer_base_scope == EXTERNAL_SCOPE_V1.name

    # The outgoing inner override really narrowed and then failed.
    assert ledger.narrow_observed_scope == NARROWED_EXTERNAL_SCOPE.name
    assert ledger.narrow_failure == "InterleavedNarrowingFailed"

    # Token rollback restored the outer scope; the post-cycle explicit reset
    # returned the RunVar to its constructor default.
    assert ledger.recovered_scope == EXTERNAL_SCOPE_V1.name
    assert ledger.recovery_restored_outer is True
    assert ledger.runvar_after_outer_reset == EXTERNAL_SCOPE_V1.name

    trace = ledger.trace
    internal_sent = "sent:job-internal-1"
    external_sent = "sent:job-external-1"
    assert internal_sent in trace
    assert external_sent in trace

    # Both sends complete only after outer recovery and gate release.
    assert trace.index("outer-recovered") < trace.index("recovery-confirmed")
    assert trace.index("recovery-confirmed") < trace.index("send-gate-released")
    assert trace.index("send-gate-released") < trace.index(internal_sent)
    assert trace.index("send-gate-released") < trace.index(external_sent)

    assert len(ledger.sent) == 2
    sent = {publication.job_id: publication for publication in ledger.sent}
    internal = sent["job-internal-1"]
    external = sent["job-external-1"]

    # The internal report retains the wide internal scope frozen at request
    # time, despite the shared RunVar being rolled back to the external base.
    assert internal.scope_name == INTERNAL_SCOPE.name
    assert set(internal.payload) == INTERNAL_SCOPE.fields
    assert internal.payload["report_id"] == INTERNAL_REPORT["report_id"]
    assert internal.payload["internal_notes"] == INTERNAL_REPORT["internal_notes"]
    assert internal.payload["customer_email"] == INTERNAL_REPORT["customer_email"]
    assert tuple(internal.frozen_fields) == tuple(sorted(internal.payload))

    # The outgoing send publishes exactly the recovered outer base fields;
    # the failed narrowing is not committed and no internal-only field leaks.
    assert ledger.external_publication is not None
    assert ledger.external_publication.scope_name == EXTERNAL_SCOPE_V1.name
    assert external.scope_name == EXTERNAL_SCOPE_V1.name
    assert set(external.payload) == set(EXTERNAL_SCOPE_V1.fields)
    assert external.payload["report_id"] == EXTERNAL_REPORT["report_id"]
    assert external.payload["summary"] == EXTERNAL_REPORT["summary"]
    for forbidden in ("body", "internal_notes", "customer_email", "category"):
        assert forbidden not in external.payload

    # The transient narrowed scope was observed but never published.
    assert all(
        publication.scope_name != NARROWED_EXTERNAL_SCOPE.name
        for publication in ledger.sent
    )
    assert all(
        set(publication.payload) != {"report_id", "title"}
        for publication in ledger.sent
    )

    # Send records are the frozen records approved during the cycle.
    assert internal == ledger.internal_publication
    assert external == ledger.external_publication


def verify_cycle_two_independence(first: CycleLedger, second: CycleLedger) -> None:
    """Check a second loop reusing the same named RunVar instance."""
    assert second.cycle_id == "loop-2"
    assert approval_scope_var._name == "report_approval_scope"

    # The new loop starts at the RunVar's own constructor default; it does
    # not inherit loop 1's loop-local slot (same instance, same name).
    assert second.startup_default_scope == EXTERNAL_SCOPE_V1.name
    assert second.outer_base_scope == EXTERNAL_SCOPE_V2.name
    assert second.narrow_failure is None
    assert second.recovery_restored_outer is True
    assert second.runvar_after_outer_reset == EXTERNAL_SCOPE_V1.name

    sent = {publication.job_id: publication for publication in second.sent}
    external = sent["job-external-1"]
    internal = sent["job-internal-1"]

    # Loop 2's outgoing calls adopt the base this loop itself configured,
    # which now includes the newly approved ``category`` field.
    assert external.scope_name == EXTERNAL_SCOPE_V2.name
    assert set(external.payload) == set(EXTERNAL_SCOPE_V2.fields)
    assert external.payload["category"] == EXTERNAL_REPORT["category"]

    # The internal channel default is unchanged and still frozen wide.
    assert internal.scope_name == INTERNAL_SCOPE.name
    assert "internal_notes" in internal.payload

    # Loop 1's frozen publications keep the V1 field set; nothing rewrote them.
    first_fields = {
        field_name for publication in first.sent for field_name in publication.payload
    }
    assert "category" not in first_fields


def run_contract_on_backend(
    backend: str,
    backend_options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run the full three-part contract on one AnyIO backend."""
    options = backend_options or {}
    lifecycle_facts = anyio.run(
        lifecycle_scenario, backend=backend, backend_options=options
    )
    first = anyio.run(
        run_interleaved_cycle,
        "loop-1",
        backend=backend,
        backend_options=options,
    )
    second = anyio.run(
        partial(
            run_interleaved_cycle,
            "loop-2",
            external_base=EXTERNAL_SCOPE_V2,
            install_narrowing=False,
        ),
        backend=backend,
        backend_options=options,
    )

    verify_lifecycle_facts(lifecycle_facts)
    verify_cycle_one_acceptance(first)
    verify_cycle_two_independence(first, second)

    return {
        "backend": backend,
        "lifecycle": lifecycle_facts,
        "loop_1": first.to_dict(),
        "loop_2": second.to_dict(),
    }
