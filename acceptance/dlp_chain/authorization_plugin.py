"""Authorization source for the supplier JUnit export boundary.

Loaded with ``-p authorization_plugin`` by ``acceptance/run_acceptance.py``.

It implements :hook:`pytest_junit_export_authorize` (the extension point of
the real ``_pytest.junitxml`` consumption chain).  For **every concrete
TestReport instance** -- each phase of each parameter instance and each rerun
attempt -- it builds a fresh :class:`ReportExportDecision` from the grant.
No decision or redactor is cached by display name, nodeid string or section
heading: the grant only declares which *node family + phase* is protected,
while the decision is bound to the report object the boundary hands over.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from _pytest.junit_redaction import ReportExportDecision
from _pytest.junit_redaction import RedactionRule

_GRANT: dict[str, Any] | None = None
_DECISION_FH = None


def _out_dir() -> Path:
    raw = os.environ.get("DLP_OUT_DIR")
    if raw:
        return Path(raw)
    return Path(__file__).resolve().parent.parent / "out"


def _grant_path() -> Path:
    raw = os.environ.get("DLP_GRANT_PATH")
    if raw:
        return Path(raw)
    return Path(__file__).resolve().parent / "supplier-grant.json"


def pytest_configure(config: pytest.Config) -> None:
    global _GRANT, _DECISION_FH
    _GRANT = json.loads(_grant_path().read_text(encoding="utf-8"))
    out_dir = _out_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    _DECISION_FH = (out_dir / "authorization-decisions.jsonl").open(
        "w", encoding="utf-8"
    )


def pytest_unconfigure(config: pytest.Config) -> None:
    global _DECISION_FH
    if _DECISION_FH is not None:
        _DECISION_FH.close()
        _DECISION_FH = None


def _grant_node_for(report: pytest.TestReport) -> dict[str, Any] | None:
    assert _GRANT is not None
    # The grant keys the node *family* by ``<test_file>::<test_function>``
    # (the parametrize bracket is stripped and the directory prefix is
    # normalized away so the grant is independent of pytest's rootdir).  This
    # lookup only decides whether the node family is under this authorization;
    # the returned decision is always fresh for the concrete report instance.
    base_nodeid = report.nodeid.split("[", 1)[0]
    file_part, sep, tail = base_nodeid.partition("::")
    normalized = f"{Path(file_part).name}::{tail}" if sep else base_nodeid
    nodes = _GRANT["nodes"]
    if normalized in nodes:
        return nodes[normalized]
    if base_nodeid in nodes:
        return nodes[base_nodeid]
    for key, entry in nodes.items():
        key_base = key.split("[", 1)[0]
        if normalized == key_base or base_nodeid.endswith(key_base):
            return entry
    return None


def _compile_rules(rule_specs: list[dict[str, str]]) -> tuple[RedactionRule, ...]:
    return tuple(
        RedactionRule.create(
            name=rule["name"],
            pattern=rule["pattern"],
            placeholder=rule["placeholder"],
        )
        for rule in rule_specs
    )


def _node_restricted_catalog(node_entry: dict[str, Any]) -> tuple[RedactionRule, ...]:
    """All restricted rules declared for the node family across phases.

    A failure traceback of one phase can embed local/fixture values that also
    belong to another phase (the stacked call+teardown scenario shares a
    fixture object).  For a redacted phase the whole node-scoped secret
    catalog is therefore applied to free-text failure representations and
    captured sections; phase attribution still decides which occurrence each
    section belongs to and setup remains public per its own grant.
    """
    seen: set[tuple[str, str, str]] = set()
    rules: list[RedactionRule] = []
    for phase_entry in node_entry.get("phases", {}).values():
        if phase_entry.get("visibility") != "redact":
            continue
        for rule in _compile_rules(phase_entry.get("rules", ())):
            key = (rule.name, rule.pattern.pattern, rule.placeholder)
            if key not in seen:
                seen.add(key)
                rules.append(rule)
    return tuple(rules)


@pytest.hookimpl
def pytest_junit_export_authorize(
    report: pytest.TestReport,
) -> ReportExportDecision | None:
    node_entry = _grant_node_for(report)
    if node_entry is None:
        # Outside the granted supplier surface: export unchanged.
        decision = ReportExportDecision(
            nodeid=report.nodeid,
            when=report.when,
            rules=(),
            visibility="public",
            reason="no grant entry; default public",
        )
    else:
        phase_entry = node_entry.get("phases", {}).get(
            report.when, _GRANT.get("default_phase", {"visibility": "public", "rules": []})
        )
        visibility = phase_entry.get("visibility", "public")
        if visibility == "redact":
            rules = _node_restricted_catalog(node_entry)
        else:
            rules = _compile_rules(phase_entry.get("rules", ()))
        decision = ReportExportDecision(
            nodeid=report.nodeid,
            when=report.when,
            rules=rules,
            visibility=visibility,
            reason=phase_entry.get("reason", ""),
        )

    if _DECISION_FH is not None:
        _DECISION_FH.write(
            json.dumps(
                {
                    "report_id": id(report),
                    "nodeid": report.nodeid,
                    "when": report.when,
                    "outcome": report.outcome,
                    "visibility": decision.visibility,
                    "reason": decision.reason,
                    "rule_names": [rule.name for rule in decision.rules],
                    "placeholders": [rule.placeholder for rule in decision.rules],
                    "grant_id": (_GRANT or {}).get("grant_id"),
                },
                ensure_ascii=False,
            )
            + "\n"
        )
        _DECISION_FH.flush()
    return decision
