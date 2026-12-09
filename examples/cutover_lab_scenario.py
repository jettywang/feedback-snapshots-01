#!/usr/bin/env python3
"""Run the dual-broker cutover acceptance scenario against real RabbitMQ.

This is the documented entry point for the FB-20261209-SS-T22 exercise. Inside
the Linux lab the broker coordinates arrive through LAB_OLD_HOST,
LAB_OLD_PORT, LAB_NEW_HOST, LAB_NEW_PORT, LAB_USER and LAB_PASSWORD, so the
plain invocation is::

    python3 examples/cutover_lab_scenario.py

The scenario starts independent publisher processes, blocks the NEW target with
a real disk-resource alarm, overflows to the OLD side, recovers the target
and prints the blocked notifications, business receipts and send-queue
lengths plus a PASS/FAIL verdict. See ``cutover_lab/README.md`` for the full
contract and timing knobs.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cutover_lab.scenario import main

if __name__ == '__main__':
    raise SystemExit(main())
