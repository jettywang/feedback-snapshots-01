"""Built-in, dependency-free self checks for the review prototype.

Run with:  python review.py selftest
It exercises packaging's real parse/validate/normalize path against the three
drill fixtures plus in-memory edge cases (metadata-version gate, invalid
expression) and verifies raw-header traceability and order invariance.
"""

from __future__ import annotations

import sys
import traceback
from pathlib import Path
from typing import Callable

from packaging.licenses import canonicalize_license_expression

from .drill import compare_batches
from .engine import (
    DECISION_MANUAL,
    DECISION_REUSE,
    REASON_DUPLICATE_HEADER,
    REASON_FREE_TEXT_LICENSE,
    REASON_STRUCTURED_MATCH,
    REASON_VERSION_GATE,
    REASON_EXPRESSION_UNPARSEABLE,
    VERDICT_MANUAL_REVIEW,
    VERDICT_REUSE_APPROVED,
    load_manifest,
    load_ticket,
    review_artifact,
    review_batch,
    review_metadata_text,
)
from .render import render_console_summary, render_markdown

PROTOTYPE_DIR = Path(__file__).resolve().parents[1]
FIXTURES = PROTOTYPE_DIR / "fixtures"

GATE_SNIPPET = """Metadata-Version: 2.3
Name: edge-gate
Version: 9.9.9
License-Expression: MIT

"""

BAD_EXPRESSION_SNIPPET = """Metadata-Version: 2.4
Name: edge-bad-expr
Version: 9.9.9
License-Expression: not-a-real-spdx-license

"""


def _check_packaging_normalization() -> str:
    assert canonicalize_license_expression("mit") == "MIT"
    assert (
        canonicalize_license_expression("mit and (apache-2.0 or bsd-2-clause)")
        == "MIT AND (Apache-2.0 OR BSD-2-Clause)"
    )
    return "canonicalize_license_expression normalizes case/operators as expected"


def _check_drill_decisions() -> tuple[object, object, object]:
    ticket = load_ticket(FIXTURES / "approval_ticket.json")
    manifest_a = load_manifest(FIXTURES / "batches" / "order_original.json")
    manifest_b = load_manifest(FIXTURES / "batches" / "order_swapped.json")
    batch_a = review_batch(manifest_a, ticket)
    batch_b = review_batch(manifest_b, ticket)

    assert batch_a.review_order == [
        "art-wheel-new-expression",
        "art-sdist-legacy-license",
        "art-dual-ambiguous-headers",
    ]
    assert batch_b.review_order == [
        "art-sdist-legacy-license",
        "art-wheel-new-expression",
        "art-dual-ambiguous-headers",
    ]

    wheel = batch_a.artifacts["art-wheel-new-expression"]
    sdist = batch_a.artifacts["art-sdist-legacy-license"]
    dual = batch_a.artifacts["art-dual-ambiguous-headers"]

    # Artifact A: clean structured expression under 2.4 -> reuse.
    assert wheel.verdict == VERDICT_REUSE_APPROVED, wheel.verdict
    assert wheel.packaging_ok is True
    assert wheel.metadata_version == "2.4"
    assert len(wheel.findings) == 1
    finding_a = wheel.findings[0]
    assert finding_a.decision == DECISION_REUSE
    assert finding_a.reason_code == REASON_STRUCTURED_MATCH
    assert finding_a.normalized_expression == "MIT"
    assert finding_a.evidence.line_start == 7
    assert finding_a.evidence.header_original_name == "License-Expression"
    assert finding_a.evidence.raw_header_block == "License-Expression: MIT"

    # Artifact B: byte-identical free-text value -> always manual, even though
    # packaging can normalize the text to the ticket expression.
    assert sdist.verdict == VERDICT_MANUAL_REVIEW
    assert sdist.packaging_ok is True
    assert sdist.metadata_version == "2.1"
    assert len(sdist.findings) == 1
    finding_b = sdist.findings[0]
    assert finding_b.decision == DECISION_MANUAL
    assert finding_b.reason_code == REASON_FREE_TEXT_LICENSE
    assert finding_b.raw_value == "MIT"
    assert finding_b.normalized_expression == "MIT"
    assert finding_b.evidence.line_start == 7
    assert finding_b.upgrade_hint is not None
    assert "License-Expression: MIT" in finding_b.upgrade_hint["target_header"]

    # Artifact C: one reusable expression + two per-occurrence unparsed duplicates.
    assert dual.verdict == VERDICT_MANUAL_REVIEW
    assert dual.packaging_ok is False
    assert any(e["field"] == "license" for e in dual.packaging_errors)
    assert [f.decision for f in dual.findings] == [
        DECISION_REUSE,
        DECISION_MANUAL,
        DECISION_MANUAL,
    ]
    expr_c, dup_one, dup_two = dual.findings
    assert expr_c.reason_code == REASON_STRUCTURED_MATCH
    assert expr_c.normalized_expression == "MIT"
    assert expr_c.evidence.line_start == 7
    assert dup_one.reason_code == REASON_DUPLICATE_HEADER
    assert dup_one.raw_value == "MIT"
    assert dup_one.evidence.line_start == 8
    assert dup_two.raw_value == "Apache-2.0"
    assert dup_two.evidence.line_start == 9
    assert dup_one.related_values == ["MIT", "Apache-2.0"]
    assert dup_two.related_values == ["MIT", "Apache-2.0"]
    # The expression finding must not inherit the duplicate-header error.
    assert expr_c.packaging_errors == []

    # Traceability: every evidence coordinate points at the exact raw line.
    for review in (wheel, sdist, dual):
        source_lines = review.source_text.splitlines()
        for finding in review.findings:
            evidence = finding.evidence
            assert evidence.line_start is not None
            assert evidence.raw_header_block is not None
            assert evidence.raw_header_block.splitlines()[0] == source_lines[
                evidence.line_start - 1
            ]
            if evidence.raw_value is not None and evidence.header_name in {
                "license",
                "license-expression",
            }:
                assert evidence.raw_value in evidence.raw_header_block

    # Order swap invariance, exercised through the same comparison used by drill.
    comparison = compare_batches(batch_a, batch_b)
    assert comparison["order_invariant_pass"] is True, comparison
    for item in comparison["per_artifact"]:
        assert item["verdict_equal"] and item["findings_equal"] and item["full_review_equal"]

    # Renderers must produce the key back-reference content.
    markdown = render_markdown(batch_a)
    assert "art-wheel-new-expression" in markdown
    assert "demo_release-1.4.2-wheel.METADATA:7" in markdown
    assert "demo_release-1.4.2-dual.METADATA:9" in markdown
    assert render_console_summary(batch_a).count("art-") >= 3

    return (
        "A reuses approval; B free-text manual despite identical normalized value; "
        "C has 1 reusable expression + 2 per-occurrence duplicate-License manual items; "
        "traceability and order invariance verified"
    )


def _check_version_gate_snippet() -> str:
    ticket = load_ticket(FIXTURES / "approval_ticket.json")
    review = review_metadata_text(
        GATE_SNIPPET,
        spec={"id": "edge-gate", "kind": "local-metadata"},
        source_label="<in-memory>/gate.METADATA",
        ticket=ticket,
    )
    assert review.verdict == VERDICT_MANUAL_REVIEW
    assert len(review.findings) == 1
    finding = review.findings[0]
    assert finding.reason_code == REASON_VERSION_GATE, finding.reason_code
    assert finding.required_metadata_version == "2.4"
    assert any(e["field"] == "license-expression" for e in review.packaging_errors)
    return "Metadata-Version 2.3 + License-Expression is rejected by the version gate"


def _check_invalid_expression_snippet() -> str:
    ticket = load_ticket(FIXTURES / "approval_ticket.json")
    review = review_metadata_text(
        BAD_EXPRESSION_SNIPPET,
        spec={"id": "edge-bad-expr", "kind": "local-metadata"},
        source_label="<in-memory>/bad.METADATA",
        ticket=ticket,
    )
    assert review.verdict == VERDICT_MANUAL_REVIEW
    finding = review.findings[0]
    assert finding.reason_code == REASON_EXPRESSION_UNPARSEABLE, finding.reason_code
    assert finding.normalized_expression is None
    return "invalid SPDX expression fails canonicalization and is not evidence"


def _check_archive_sources() -> str:
    ticket = load_ticket(FIXTURES / "approval_ticket.json")
    wheel_archive = review_artifact(
        {"id": "arch-wheel", "archive_path": "archives/demo_release-1.4.2-py3-none-any.whl", "kind": "wheel"},
        ticket,
        base_dir=FIXTURES,
    )
    sdist_archive = review_artifact(
        {"id": "arch-sdist", "archive_path": "archives/demo-release-1.4.2.tar.gz", "kind": "sdist"},
        ticket,
        base_dir=FIXTURES,
    )
    wheel_loose = (FIXTURES / "metadata" / "demo_release-1.4.2-wheel.METADATA").read_text(encoding="utf-8")
    sdist_loose = (FIXTURES / "metadata" / "demo-release-1.4.2-sdist.PKG-INFO").read_text(encoding="utf-8")

    assert wheel_archive.source_text == wheel_loose
    assert sdist_archive.source_text == sdist_loose
    assert wheel_archive.verdict == VERDICT_REUSE_APPROVED
    assert sdist_archive.verdict == VERDICT_MANUAL_REVIEW
    assert "demo_release-1.4.2.dist-info/METADATA" in wheel_archive.source_file
    assert "demo-release-1.4.2/PKG-INFO" in sdist_archive.source_file
    assert wheel_archive.findings[0].evidence.line_start == 7
    assert sdist_archive.findings[0].reason_code == REASON_FREE_TEXT_LICENSE
    return "wheel/sdist archive members parse to the same metadata and verdicts as the loose snippets"


CHECKS: list[tuple[str, Callable[[], object]]] = [
    ("packaging normalization", _check_packaging_normalization),
    ("three-fixture drill decisions and traceability", _check_drill_decisions),
    ("metadata-version gate (2.3 vs License-Expression 2.4)", _check_version_gate_snippet),
    ("unparseable expression rejection", _check_invalid_expression_snippet),
    ("wheel/sdist archive source parity", _check_archive_sources),
]


def run_self_tests() -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []
    for name, check in CHECKS:
        try:
            detail = check()
        except Exception as exc:  # noqa: BLE001 - report any failure as a check result
            results.append((name, False, f"{type(exc).__name__}: {exc}"))
            traceback.print_exc()
        else:
            results.append((name, True, str(detail) if detail else "ok"))
    return results


def main() -> int:
    results = run_self_tests()
    print("=" * 72)
    print("License approval review prototype - self tests")
    print("=" * 72)
    for name, ok, detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
        if detail:
            print(f"       {detail}")
    failed = [name for name, ok, _ in results if not ok]
    if failed:
        print(f"\n{len(failed)} check(s) failed: {', '.join(failed)}")
        return 1
    print(f"\nAll {len(results)} self-test group(s) passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
