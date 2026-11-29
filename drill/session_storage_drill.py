"""Local rehearsal for the writable session-storage health evidence.

This drill needs no external service.  It builds a Flask application backed by
an in-memory cache double and walks it through the states an operator has to be
able to tell apart before promoting a deployment:

* read available, write not yet available
* write available, clear failing
* clear available again after the fault is removed

The same probe that gates production is used here, so the drill exercises the
real stage ordering and cleanup behaviour rather than a mock of it.

Run it from the repository root::

    python drill/session_storage_drill.py

The process exits non-zero if any rehearsal step does not produce the expected
evidence.  Use ``--json`` to emit a machine-readable transcript.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from cachelib.simple import SimpleCache
from flask import Flask

import flask_session
from flask_session.health import (
    HealthReport,
    SessionHealthStage,
    SessionStorageHealth,
)


class FaultyCache(SimpleCache):
    """Cache double with independently switchable write and clear faults.

    Reads always work, which is what the pre-existing read-only check observes.
    ``fail_writes`` makes ``set`` silently drop values, modelling a cache that
    answers reads but does not yet accept writes.  ``fail_clears`` makes
    ``delete`` refuse to remove a key, modelling a partially failed rollout.
    """

    def __init__(self) -> None:
        super().__init__(default_timeout=300)
        self.fail_writes = False
        self.fail_clears = False
        self.write_attempts = 0
        self.clear_attempts = 0

    def set(self, key: str, value: Any, timeout: Optional[int] = None):
        self.write_attempts += 1
        if self.fail_writes:
            return False
        return super().set(key, value, timeout)

    def delete(self, key: str) -> bool:
        self.clear_attempts += 1
        if self.fail_clears:
            return False
        return super().delete(key)


@dataclass
class RehearsalStep:
    name: str
    expectation: str
    report: HealthReport
    matched: bool
    notes: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "step": self.name,
            "expectation": self.expectation,
            "matched": self.matched,
            "notes": list(self.notes),
            "details": dict(self.details),
            "report": self.report.as_dict(),
        }


def build_app() -> tuple[Flask, FaultyCache]:
    cache = FaultyCache()
    app = Flask("session-storage-drill")
    app.secret_key = "drill-only-secret"
    app.config.update(
        {
            "SESSION_TYPE": "cachelib",
            "SESSION_CACHELIB": cache,
            "SESSION_PERMANENT": False,
            "SESSION_SERIALIZATION_FORMAT": "json",
        }
    )
    flask_session.Session(app)
    return app, cache


def run_rehearsal() -> List[RehearsalStep]:
    app, cache = build_app()
    steps: List[RehearsalStep] = []

    # 1. The store answers reads, but writes are not available yet.
    cache.fail_writes = True
    report = SessionStorageHealth(app).check()
    steps.append(
        RehearsalStep(
            name="write_unavailable",
            expectation="read passes, write fails, nothing is left behind",
            report=report,
            matched=(
                report.read_step_ok
                and report.failed_stage is SessionHealthStage.WRITE
                and report.cleanup.ok is not False
            ),
            notes=["read-only health would still report the store as available"],
        )
    )

    # 2. Writes recover, but clearing fails.
    cache.fail_writes = False
    cache.fail_clears = True
    report = SessionStorageHealth(app).check()
    leftover = bool(report.cleanup.leftover_store_ids)
    steps.append(
        RehearsalStep(
            name="clear_failing",
            expectation="write and verify pass, clear fails, cleanup reports the leftover",
            report=report,
            matched=(
                report.failed_stage is SessionHealthStage.CLEAR
                and report.client_writable is False
                and leftover
                and report.cleanup.ok is False
            ),
            notes=[
                "store_id is reported so an operator can inspect the record",
                "the probe tries its own cleanup and surfaces what remains",
            ],
        )
    )

    # 3. Clear recovers; explicitly clean the leftover from step 2, then
    #    observe the live client's writable state.
    cache.fail_clears = False
    stale_report = report
    cleanup = SessionStorageHealth(app).cleanup(stale_report)
    recovery = SessionStorageHealth(app).check_recovery()
    steps.append(
        RehearsalStep(
            name="recovered",
            expectation="stale record removed, client writes and clears again",
            report=recovery,
            matched=cleanup.ok is True
            and recovery.ok
            and recovery.client_writable,
            notes=[
                f"cleanup removed stale record: {cleanup.ok}",
                "recovery observes the same client path used by the application",
            ],
        )
    )

    # 4. Final storage inventory: every store key the drill touched must be
    #    absent, including keys left over from failed clear attempts.
    touched = {
        step.report.store_id
        for step in steps
        if step.report.store_id is not None
    }
    touched.update(stale_report.cleanup.leftover_store_ids)
    inventory = {
        key: ("present" if cache.get(key) is not None else "absent")
        for key in sorted(touched)
    }
    remaining = [key for key, state in inventory.items() if state == "present"]
    inventory_report = SessionStorageHealth(app).check()
    steps.append(
        RehearsalStep(
            name="final_inventory",
            expectation="no probe records remain after the drill",
            report=inventory_report,
            matched=not remaining and inventory_report.ok,
            notes=[
                f"store keys inspected: {len(touched)}",
                f"probe records remaining: {remaining or 'none'}",
            ],
            details={"inventory": inventory},
        )
    )
    return steps


def print_human(steps: List[RehearsalStep]) -> None:
    for step in steps:
        status = "PASS" if step.matched else "FAIL"
        print(f"[{status}] {step.name}: {step.expectation}")
        if step.report.failed_stage is not None:
            print(
                f"       stage={step.report.failed_stage.value} "
                f"error={step.report.error}"
            )
        for note in step.notes:
            print(f"       {note}")
        for evidence in step.report.steps:
            mark = "ok" if evidence.ok else "failed"
            print(
                f"       - {evidence.stage.value}: {mark} ({evidence.detail})"
            )
        if step.details.get("inventory"):
            print("       storage inventory:")
            for key, state in step.details["inventory"].items():
                print(f"       - {key}: {state}")
    failed = [step.name for step in steps if not step.matched]
    print()
    if failed:
        print(f"drill failed: {', '.join(failed)}")
    else:
        print("drill passed: all rehearsed states produced the expected evidence")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the rehearsal transcript as JSON.",
    )
    args = parser.parse_args(argv)

    steps = run_rehearsal()
    if args.json:
        print(json.dumps([step.as_dict() for step in steps], indent=2))
    else:
        print_human(steps)
    return 0 if all(step.matched for step in steps) else 1


if __name__ == "__main__":
    raise SystemExit(main())
