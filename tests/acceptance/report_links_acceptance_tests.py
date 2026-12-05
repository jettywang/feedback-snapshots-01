# coding=utf-8
"""Safety acceptance tests for the side-by-side Mammoth report page.

These tests are the executable form of the acceptance criteria in the task:

* two small ``.docx`` documents share a bookmark name (``chapter-overview``)
  and both expose an internal TOC link to it;
* the Alpha document additionally carries real Word comments, so Mammoth
  emits converter-generated comment references and anchors;
* one independent export per document keeps the original (empty-prefix)
  locating semantics;
* one side-by-side generation applies user-configured per-report prefixes and
  the final written HTML is link-resolved end to end to target document +
  target type;
* a Beta TOC entry whose target is temporarily missing is reported as a
  structured finding;
* a separate not-found control document (``chapter-ghost``) is flagged.

The tests only exercise the public Mammoth API and the acceptance harness in
``report_link_acceptance.py``; no network, no GUI, no external services.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests.acceptance.report_link_acceptance import (
    DEFAULT_CONFIG,
    REPO_ROOT,
    audit_html_text,
    run_acceptance,
)

ACCEPTANCE_SCRIPT = REPO_ROOT / "tests" / "acceptance" / "report_link_acceptance.py"


@pytest.fixture(scope="module")
def acceptance_result(tmp_path_factory):
    output_dir = tmp_path_factory.mktemp("report-link-acceptance")
    return run_acceptance(output_dir)


def _row(audit, href):
    for row in audit.rows:
        if row.href == href:
            return row
    raise AssertionError("no link row for {0}; rows={1}".format(
        href, [row.href for row in audit.rows]
    ))


def test_all_acceptance_checks_pass(acceptance_result):
    failed = [
        check for check in acceptance_result.checks if not check.ok
    ]
    assert not failed, "\n".join(
        "[{0}] {1}".format(check.check_id, check.detail) for check in failed
    )
    assert acceptance_result.all_checks_passed
    assert {check.check_id for check in acceptance_result.checks} >= {
        "user-prefix-configured",
        "standalone-original-semantics",
        "same-name-bookmark-routing",
        "combined-bookmark-and-comment-audit",
        "no-cross-report-navigation",
        "temporary-missing-target-reported",
        "not-found-control",
        "conversion-messages-clean",
    }


def test_user_configured_prefixes_are_written_into_final_page(acceptance_result):
    result = acceptance_result
    aggregated_html = Path(result.artifacts["aggregated_html"]).read_text(encoding="utf-8")

    saved_config = json.loads(
        Path(result.artifacts["user_config"]).read_text(encoding="utf-8")
    )
    assert {report["id"]: report["prefix"] for report in saved_config["reports"]} == {
        "alpha": "alpha__",
        "beta": "beta__",
    }

    for report in result.config["reports"]:
        prefix = report["prefix"]
        bookmark = report["bookmark_name"]
        assert 'data-report-id="{0}"'.format(report["id"]) in aggregated_html
        assert 'data-id-prefix="{0}"'.format(prefix) in aggregated_html
        assert 'id="{0}{1}"'.format(prefix, bookmark) in aggregated_html
        assert 'href="#{0}{1}"'.format(prefix, bookmark) in aggregated_html


def test_same_named_bookmarks_route_to_each_own_report(acceptance_result):
    result = acceptance_result
    alpha = _row(result.aggregated, "#alpha__chapter-overview")
    beta = _row(result.aggregated, "#beta__chapter-overview")

    assert alpha.status == "resolved"
    assert alpha.source_report == "alpha"
    assert alpha.target_report == "alpha"
    assert alpha.target_id == "alpha__chapter-overview"
    assert alpha.target_type == "body-bookmark"
    assert alpha.target_tag == "a"

    assert beta.status == "resolved"
    assert beta.source_report == "beta"
    assert beta.target_report == "beta"
    assert beta.target_id == "beta__chapter-overview"
    assert beta.target_type == "body-bookmark"
    assert beta.target_tag == "a"

    assert alpha.target_id != beta.target_id
    assert alpha.target_report != beta.target_report


def test_bookmark_links_and_converter_comment_references_are_audited_together(
    acceptance_result,
):
    result = acceptance_result
    audit = result.aggregated

    type_counts = {}
    for row in audit.resolved:
        type_counts[row.target_type] = type_counts.get(row.target_type, 0) + 1
    assert type_counts == {
        "body-bookmark": 2,
        "comment-target": 2,
        "comment-back-reference": 2,
    }

    for comment_id in ("0", "1"):
        target = _row(audit, "#alpha__comment-{0}".format(comment_id))
        assert target.status == "resolved"
        assert target.source_report == "alpha"
        assert target.target_report == "alpha"
        assert target.target_type == "comment-target"
        assert target.target_tag == "dt"
        assert target.target_id == "alpha__comment-{0}".format(comment_id)

        back_link = _row(audit, "#alpha__comment-ref-{0}".format(comment_id))
        assert back_link.status == "resolved"
        assert back_link.source_report == "alpha"
        assert back_link.target_report == "alpha"
        assert back_link.target_type == "comment-back-reference"
        assert back_link.target_tag == "a"
        assert back_link.target_id == "alpha__comment-ref-{0}".format(comment_id)

    # The generated comment anchors really exist in the final DOM index.
    assert "alpha__comment-0" in audit.id_index
    assert "alpha__comment-ref-1" in audit.id_index


def test_every_resolved_aggregated_link_stays_in_its_source_panel(acceptance_result):
    cross_panel = [
        row for row in acceptance_result.aggregated.resolved
        if row.source_report != row.target_report
    ]
    assert cross_panel == []


def test_legal_toc_reference_missing_target_is_reported_gracefully(acceptance_result):
    result = acceptance_result
    missing = result.aggregated.missing
    assert len(missing) == 1
    pending = missing[0]
    assert pending.href == "#beta__chapter-pending"
    assert pending.source_report == "beta"
    assert pending.fragment == "beta__chapter-pending"
    assert pending.status == "missing"
    assert pending.target_id is None
    assert pending.target_report is None

    check = next(
        check for check in result.checks
        if check.check_id == "temporary-missing-target-reported"
    )
    assert check.ok

    # The structured report must serialize (the harness reports rather than raises).
    payload = result.to_jsonable()
    assert payload["aggregated"]["missing"][0]["href"] == "#beta__chapter-pending"
    json.dumps(payload, ensure_ascii=False)


def test_standalone_export_keeps_original_locating_semantics(acceptance_result):
    result = acceptance_result

    alpha_toc = _row(result.standalone["alpha"], "#chapter-overview")
    assert alpha_toc.status == "resolved"
    assert alpha_toc.target_id == "chapter-overview"
    assert alpha_toc.target_report == "alpha"
    assert alpha_toc.target_type == "body-bookmark"

    beta_toc = _row(result.standalone["beta"], "#chapter-overview")
    assert beta_toc.status == "resolved"
    assert beta_toc.target_id == "chapter-overview"
    assert beta_toc.target_report == "beta"

    for comment_id in ("0", "1"):
        comment_target = _row(result.standalone["alpha"], "#comment-{0}".format(comment_id))
        assert comment_target.target_type == "comment-target"
        assert comment_target.target_report == "alpha"
        back_link = _row(
            result.standalone["alpha"], "#comment-ref-{0}".format(comment_id)
        )
        assert back_link.target_type == "comment-back-reference"

    # No aggregation prefix may leak into a single-document external export.
    for report_id, prefix in (("alpha", "alpha__"), ("beta", "beta__")):
        standalone_html = Path(
            result.artifacts["standalone_html_" + report_id]
        ).read_text(encoding="utf-8")
        assert prefix not in standalone_html
        assert 'id="chapter-overview"' in standalone_html
        assert 'href="#chapter-overview"' in standalone_html


def test_separate_not_found_control_is_flagged(acceptance_result):
    control = acceptance_result.control
    assert [row.href for row in control.missing] == ["#chapter-ghost"]

    ghost = _row(control, "#chapter-ghost")
    assert ghost.status == "missing"
    assert ghost.target_id is None

    real = _row(control, "#chapter-real")
    assert real.status == "resolved"
    assert real.target_type == "body-bookmark"
    assert real.target_report == "missing-control"

    check = next(
        check for check in acceptance_result.checks if check.check_id == "not-found-control"
    )
    assert check.ok


def test_conversions_produce_no_messages(acceptance_result):
    assert acceptance_result.conversion_messages == {
        key: [] for key in acceptance_result.conversion_messages
    }


def test_custom_user_prefix_configuration_is_honored(tmp_path):
    custom_config = copy.deepcopy(DEFAULT_CONFIG)
    custom_config["reports"][0]["prefix"] = "dispatch-a_"
    custom_config["reports"][1]["prefix"] = "dispatch-b_"

    result = run_acceptance(tmp_path / "custom-prefix-run", config=custom_config)
    assert result.all_checks_passed

    alpha = _row(result.aggregated, "#dispatch-a_chapter-overview")
    beta = _row(result.aggregated, "#dispatch-b_chapter-overview")
    assert alpha.target_report == "alpha"
    assert alpha.target_id == "dispatch-a_chapter-overview"
    assert beta.target_report == "beta"
    assert beta.target_id == "dispatch-b_chapter-overview"

    alpha_comment = _row(result.aggregated, "#dispatch-a_comment-0")
    assert alpha_comment.target_type == "comment-target"
    assert alpha_comment.target_report == "alpha"


def test_link_resolver_unit_behavior():
    resolved = audit_html_text(
        "<p><a href='#chapter-overview'>目录</a></p>"
        "<a id='chapter-overview'></a>",
        fallback_report="doc",
    )
    row = resolved.rows[0]
    assert row.status == "resolved"
    assert row.target_type == "body-bookmark"
    assert row.target_report == "doc"

    missing = audit_html_text(
        "<p><a href='#chapter-ghost'>幽灵</a></p>",
        fallback_report="doc",
    )
    assert len(missing.rows) == 1
    assert missing.rows[0].status == "missing"
    assert missing.rows[0].target_id is None

    comment = audit_html_text(
        "<sup><a href='#c_comment-0' id='c_comment-ref-0'>[SYS1]</a></sup>"
        "<dl><dt id='c_comment-0'>Comment</dt></dl>"
        "<p><a href='#c_comment-ref-0'>↑</a></p>",
        fallback_report="doc",
        report_prefixes={"doc": "c_"},
    )
    kinds = {row.href: row.target_type for row in comment.rows}
    assert kinds["#c_comment-0"] == "comment-target"
    assert kinds["#c_comment-ref-0"] == "comment-back-reference"


def test_cli_entrypoint_runs_full_acceptance_and_writes_evidence(tmp_path):
    output_dir = tmp_path / "cli-run"
    process = subprocess.run(
        [sys.executable, str(ACCEPTANCE_SCRIPT), "--output-dir", str(output_dir)],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert process.returncode == 0, process.stdout + process.stderr

    report_json = output_dir / "report" / "acceptance-report.json"
    payload = json.loads(report_json.read_text(encoding="utf-8"))
    assert payload["all_checks_passed"] is True
    assert (output_dir / "aggregated" / "report-aggregation.html").is_file()
    assert (output_dir / "exports" / "alpha.standalone.html").is_file()
    assert "验收结论: ACCEPTED" in process.stdout
    assert "#alpha__chapter-overview" in process.stdout
    assert "#chapter-ghost" in process.stdout
