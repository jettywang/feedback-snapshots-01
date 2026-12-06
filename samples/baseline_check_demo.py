#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""End-to-end offline demo for Registry.BaselineCheck.

Builds two real read-only hive sources in a temporary directory (same paths,
different collection scopes), adds a failure double over the complete source
so one located value fails while parsing, runs the shared baseline rule set
in one batch, and prints the auditable JSON report plus a short narrative.

Run from the repository root with the project virtualenv::

    .venv/bin/python samples/baseline_check_demo.py

The script is fully offline and writes only under the temporary directory.
It exits non-zero if the scenario does not produce the expected three-state
contrast.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests"))

from Registry import RegistryParse  # noqa: E402
from Registry.BaselineCheck import (  # noqa: E402
    BaselineChecker,
    BaselineRule,
    CheckStatus,
    RegistryHiveSource,
)
import baseline_scenario as scenario  # noqa: E402


def main() -> int:
    workdir = tempfile.mkdtemp(prefix="baseline-check-demo-")
    files = scenario.write_scenario(workdir)

    rules = [BaselineRule.from_dict(item) for item in scenario.RULE_DICTS]

    full = RegistryHiveSource(
        path=files.full_hive,
        source_id=scenario.SOURCE_FULL,
        coverage=scenario.FULL_COVERAGE,
        note="完整离线只读来源（hive 内包含完整 Baseline 子树）",
    )
    partial = RegistryHiveSource(
        path=files.partial_hive,
        source_id=scenario.SOURCE_PARTIAL,
        coverage=scenario.PARTIAL_COVERAGE,
        note="局部离线只读来源（仅采集 Settings 分支）",
    )
    fault_error = RegistryParse.ParseException(
        "simulated current-parser failure on located VK record"
    )
    faulty = scenario.FaultInjectingSource(
        full,
        fault_path=scenario.PATH_SETTINGS,
        fault_value="EmptyMessage",
        error=fault_error,
    )

    report = BaselineChecker(rules).check_batch([full, partial, faulty])
    by_key = {(r.source_id, r.rule_id): r for r in report.results}

    print("== Offline Windows baseline check demo ==")
    print("workdir: %s" % workdir)
    print("sources: %s | %s | %s" % (
        scenario.SOURCE_FULL, scenario.SOURCE_PARTIAL, faulty.source_id))
    print()
    print("%-26s %-15s %-20s %-26s %s" % (
        "source", "rule", "status", "disposition", "effective / review"))
    for result in report.results:
        if result.status == CheckStatus.VALUE_PRESENT.value:
            outcome = "value=%r (%s)" % (result.actual_value, result.actual_type)
        elif result.status == CheckStatus.CONFIRMED_ABSENT.value:
            outcome = "default=%r" % (result.effective_value,)
        else:
            outcome = "REVIEW: %s" % result.review_reason
        print("%-26s %-15s %-20s %-26s %s" % (
            result.source_id, result.rule_id, result.status,
            result.disposition, outcome))
    print()

    pivotal_full = by_key[(scenario.SOURCE_FULL, "missing-value")]
    pivotal_partial = by_key[(scenario.SOURCE_PARTIAL, "missing-value")]
    faulty_empty = by_key[(faulty.source_id, "empty-string")]
    zero_full = by_key[(scenario.SOURCE_FULL, "zero-dword")]
    empty_partial = by_key[(scenario.SOURCE_PARTIAL, "empty-string")]

    checks = [
        (pivotal_full.status == CheckStatus.CONFIRMED_ABSENT.value
         and pivotal_full.effective_value == 3,
         "full source: shared missing item -> confirmed absent -> baseline default 3"),
        (pivotal_partial.status == CheckStatus.NOT_COVERED.value
         and pivotal_partial.needs_review,
         "partial source: same item -> collection not covered -> manual review"),
        (pivotal_partial.trace is not pivotal_full.trace,
         "per-source traces are independent (no reused missing conclusion)"),
        (faulty_empty.status == CheckStatus.UNREADABLE.value
         and faulty_empty.review_reason == "value_parse_error",
         "failure double: located value errors while parsing -> manual review"),
        (zero_full.actual_value == 0 and zero_full.disposition == "use_read_value",
         "present DWORD 0 is read as value 0 (no default fallback to 1)"),
        (empty_partial.actual_value == "" and empty_partial.disposition == "use_read_value",
         "present RegSZ empty string is read as '' (no default fallback)"),
    ]
    for ok, description in checks:
        print("[%s] %s" % ("PASS" if ok else "FAIL", description))

    print()
    print("== JSON report ==")
    print(report.to_json(indent=2))

    if not all(ok for ok, _ in checks):
        print("BASELINE CHECK DEMO FAILED")
        return 1
    print("BASELINE CHECK DEMO OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
