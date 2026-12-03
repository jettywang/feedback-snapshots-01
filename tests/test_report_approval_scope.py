"""Acceptance contract for RunVar-scoped report approval ranges.

The scenario described in FB-20261204-WORK-58381:

* a long-lived process starts a fresh AnyIO loop per batch and stores the
  approval range in a single module-level ``RunVar``;
* one loop interleaves an internal report (wide channel default, frozen into
  a deferred send) and an outgoing report whose nested temporary narrowing
  fails;
* the token rollback restores the outer scope, and only then do both send
  tasks publish the fields frozen at their request time;
* a second ``anyio.run`` reusing the same RunVar instance starts from its
  own constructor default / newly configured base.

The tests are synchronous and drive ``anyio.run`` explicitly so the two-loop
boundary is explicit; the AnyIO pytest plugin still parametrizes them over
the repository's configured backends (asyncio debug/eager and trio).
"""

from __future__ import annotations

from functools import partial
from typing import Any

import anyio

from report_approval.acceptance import (
    lifecycle_scenario,
    verify_cycle_one_acceptance,
    verify_cycle_two_independence,
    verify_lifecycle_facts,
)
from report_approval.pipeline import run_interleaved_cycle
from report_approval.scope import EXTERNAL_SCOPE_V2


def test_override_exit_and_failure_restore_outer_default(
    anyio_backend_name: str,
    anyio_backend_options: dict[str, Any],
) -> None:
    """Base default, normal override exit and failed override all reconcile."""
    facts = anyio.run(
        lifecycle_scenario,
        backend=anyio_backend_name,
        backend_options=anyio_backend_options,
    )
    verify_lifecycle_facts(facts)


def test_interleaved_reports_failed_inner_override_then_two_sends(
    anyio_backend_name: str,
    anyio_backend_options: dict[str, Any],
) -> None:
    """Paragraph 3: interleaved internal/external cycle with a failed narrow."""
    ledger = anyio.run(
        run_interleaved_cycle,
        "loop-1",
        backend=anyio_backend_name,
        backend_options=anyio_backend_options,
    )
    verify_cycle_one_acceptance(ledger)


def test_second_loop_same_named_runvar_starts_from_own_base(
    anyio_backend_name: str,
    anyio_backend_options: dict[str, Any],
) -> None:
    """A new loop with the same RunVar name/instance adopts its own base."""
    first = anyio.run(
        run_interleaved_cycle,
        "loop-1",
        backend=anyio_backend_name,
        backend_options=anyio_backend_options,
    )
    second = anyio.run(
        partial(
            run_interleaved_cycle,
            "loop-2",
            external_base=EXTERNAL_SCOPE_V2,
            install_narrowing=False,
        ),
        backend=anyio_backend_name,
        backend_options=anyio_backend_options,
    )

    verify_cycle_one_acceptance(first)
    verify_cycle_two_independence(first, second)
