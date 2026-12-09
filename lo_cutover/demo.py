"""Narrative demo of the T08 large-object cutover scenario.

Run against the laboratory fixture or the local dual-PostgreSQL harness::

    python -m lo_cutover.demo            # full scenario + thresholds
    python -m lo_cutover.acceptance all  # same runner, explicit entry

The demo prints each phase in the order described by the exercise:
colliding OID backdrop -> streaming 16 MiB RSS check -> short-write latency ->
cancelled halves -> concurrent upload/download/migration with cutover and
rollback -> credential verification -> object-list reconciliation.
"""

from __future__ import annotations

from .acceptance import run_all


def main() -> int:
    ok, report = run_all("all", verbose=True)
    print("\nDemo finished:", "ALL GUARANTEES VERIFIED" if ok else "CHECKS FAILED",
          f"({report['elapsed_seconds']}s)")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
