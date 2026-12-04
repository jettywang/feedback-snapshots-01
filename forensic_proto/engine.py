"""Forensic audit engine: turn case snapshots into occurrence-level reports.

The engine never dedups branch occurrences: every lexed WITH pairing and every
bare symbol becomes its own report record with file-level spans, branch
location and the license-expression evidence that supports the pairing.
"""

from __future__ import annotations

import platform
import subprocess
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Any

from .case import CaseBundle, offset_to_line_col
from .lexbridge import (
    Span,
    analyze_expression,
    build_local_licensing,
    plain_symbol_list,
)

REPORT_SCHEMA = "license-forensic-report/v1"
PROTOTYPE_VERSION = "1.0.0"
DEMO_EXCEPTION_KEY = "Forensic-Demo-Exception"


def _contract_label(spec: dict[str, Any] | None) -> str:
    if not spec:
        return "空表达式"
    if spec.get("kind") == "with_pair":
        return f"WITH 配对 {spec['pairing_key']}"
    return f"裸许可 {spec.get('key')}"


def _relative_to_cwd(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(path)


def _tool_environment() -> dict[str, Any]:
    env: dict[str, Any] = {
        "prototype": "forensic_proto",
        "prototype_version": PROTOTYPE_VERSION,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    try:
        env["license_expression_version"] = metadata.version("license-expression")
    except metadata.PackageNotFoundError:
        env["license_expression_version"] = "unknown(local-src)"
    try:
        repo_root = Path(__file__).resolve().parents[1]
        head = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.strip()
        branch = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.strip()
        env["workspace_git_head"] = head
        env["workspace_git_ref"] = branch
    except Exception as exc:  # noqa: BLE001 - git context is best-effort
        env["workspace_git"] = f"unavailable: {type(exc).__name__}"
    return env


def _shift_component(component: dict[str, Any], file_base: int, doc_text: str) -> dict[str, Any]:
    """Shift an expression-relative component span to file offsets and verify."""
    rel_span = component["span"]
    start = file_base + rel_span["start"]
    end = file_base + rel_span["end"]
    surface = component["surface"]
    sliced = doc_text[start : end + 1]
    line, column = offset_to_line_col(doc_text, start)
    result = dict(component)
    result["span"] = Span(start, end).to_dict()
    result["line"] = line
    result["column"] = column
    result["slice_verified"] = sliced == surface
    result["slice"] = sliced
    return result


def _build_occurrence_record(
    occurrence: dict[str, Any],
    *,
    occurrence_id: str,
    branch: str,
    snapshot_id: str,
    doc,
    expression_line,
    lex,
) -> dict[str, Any]:
    file_base = expression_line.file_start
    components = [
        _shift_component(comp, file_base, doc.text)
        for comp in occurrence["components"]
    ]
    expr_span = expression_line.expression_span.to_dict()
    expr_slice_ok = doc.text[expr_span["start"] : expr_span["end"] + 1] == expression_line.text
    start_line, start_col = offset_to_line_col(doc.text, expr_span["start"])

    record = {
        "occurrence_id": occurrence_id,
        "kind": occurrence["kind"],
        "branch": branch,
        "snapshot": snapshot_id,
        "file": doc.relpath,
        "file_sha256": doc.sha256,
        "line": expression_line.line_no,
        "column": start_col,
        "expression_text": expression_line.text,
        "expression_span": expr_span,
        "expression_slice_verified": expr_slice_ok,
        "pairing": {
            "pairing_key": occurrence["pairing_key"],
            "license_key": occurrence["license_key"],
            "exception_key": occurrence["exception_key"],
            "canonical_render": occurrence["ast_render"],
        },
        "components": components,
        "ast": {
            "node_type": occurrence["ast_node_type"],
            "render": occurrence["ast_render"],
            "strict_parse_ok": lex.strict_parse_ok,
            "canonical_expression_render": lex.canonical_render,
            "readable_expression_render": lex.readable_render,
            "structure_consistent": lex.structure_consistent,
        },
        "evidence_basis": lex.basis,
    }
    return record


def _run_equivalence_matrix(case: CaseBundle, licensing) -> dict[str, Any]:
    matrix = case.equivalence_matrix()
    pairing_results = []
    for group in matrix["pairings"]:
        expected_key = group["pairing_key"]
        variant_results = []
        all_stable = True
        for surface in group["variants"]:
            lex = analyze_expression(surface, licensing)
            pair_occs = [o for o in lex.occurrences if o.kind == "with_pair"]
            span_ok = True
            detail_spans = []
            for occ in pair_occs:
                for comp in occ.components:
                    ok = surface[comp.span.start : comp.span.end + 1] == comp.surface
                    span_ok = span_ok and ok
                    detail_spans.append(
                        {
                            "role": comp.role,
                            "surface": comp.surface,
                            "span": comp.span.to_dict(),
                            "slice_verified": ok,
                        }
                    )
            stable = (
                lex.strict_parse_ok
                and lex.canonical_render == expected_key
                and len(pair_occs) == 1
                and pair_occs[0].pairing_key == expected_key
                and lex.structure_consistent
                and span_ok
            )
            all_stable = all_stable and stable
            variant_results.append(
                {
                    "surface": surface,
                    "canonical_render": lex.canonical_render,
                    "pairing_key": pair_occs[0].pairing_key if pair_occs else None,
                    "strict_parse_ok": lex.strict_parse_ok,
                    "structure_consistent": lex.structure_consistent,
                    "span_slice_verified": span_ok,
                    "stable": stable,
                    "component_spans": detail_spans,
                }
            )
        pairing_results.append(
            {
                "expected_pairing_key": expected_key,
                "variant_count": len(variant_results),
                "stable": all_stable,
                "variants": variant_results,
            }
        )
    return {
        "source": "equivalence-variants.json",
        "principle": "别名/大小写/括号/空白只改变表面文本与原文范围；"
        "经 license-expression 词法归一与 render('{symbol.key}') 后逻辑配对保持稳定",
        "pairings": pairing_results,
        "all_stable": all(item["stable"] for item in pairing_results),
    }


def _symbol_counts(records: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for record in records:
        keys: set[str] = set()
        pairing = record["pairing"]
        if record["kind"] == "with_pair":
            if pairing["license_key"]:
                keys.add(pairing["license_key"])
            if pairing["exception_key"]:
                keys.add(pairing["exception_key"])
        else:
            key = pairing["license_key"]
            if key:
                keys.add(key)
        for key in keys:
            counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def _reconcile_approvals(
    case: CaseBundle,
    records: list[dict[str, Any]],
    licensing,
) -> dict[str, Any]:
    ledger = case.ledger()
    ledger_text = case.ledger_text()
    locators = {
        approval["approval_id"]: case.locate_approval_record(approval["approval_id"])
        for approval in ledger["approvals"]
    }

    matched: list[dict[str, Any]] = []
    stale: list[dict[str, Any]] = []
    consumed_occurrence_ids: set[str] = set()

    records_by_branch: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        records_by_branch.setdefault(record["branch"], []).append(record)

    for approval in ledger["approvals"]:
        approval_id = approval["approval_id"]
        branch = approval["branch"]
        recorded = approval["recorded_expression"]
        lex = analyze_expression(recorded, licensing)

        pair_specs = [
            {"kind": "with_pair", "pairing_key": key} for key in lex.ast_pairing_keys
        ]
        bare_specs = [{"kind": "bare_symbol", "key": key} for key in lex.ast_bare_keys]
        # Our ledger records are single-atom expressions; keep the first spec
        # as the matching contract but retain the full parsed structure.
        spec = pair_specs[0] if pair_specs else bare_specs[0] if bare_specs else None

        candidates = records_by_branch.get(branch, [])
        match = None
        if spec is not None:
            for record in candidates:
                if spec["kind"] == "with_pair":
                    if (
                        record["kind"] == "with_pair"
                        and record["pairing"]["pairing_key"] == spec["pairing_key"]
                    ):
                        match = record
                        break
                else:
                    if (
                        record["kind"] == "bare_symbol"
                        and record["pairing"]["license_key"] == spec["key"]
                    ):
                        match = record
                        break

        locator = locators[approval_id]
        if match is not None:
            consumed_occurrence_ids.add(match["occurrence_id"])
            matched.append(
                {
                    "approval_id": approval_id,
                    "branch": branch,
                    "component": approval.get("component"),
                    "recorded_expression": recorded,
                    "parsed_contract": spec,
                    "recorded_source": approval.get("recorded_source"),
                    "match_basis": (
                        "同一分支内，按 license-expression 规范渲染的逻辑配对键匹配；"
                        "WITH 配对与裸许可按出现类型区分，裸 MIT 不会匹配 WITH 中的 MIT"
                    ),
                    "occurrence_id": match["occurrence_id"],
                    "current_location": {
                        "file": match["file"],
                        "branch": match["branch"],
                        "line": match["line"],
                        "column": match["column"],
                        "expression_span": match["expression_span"],
                        "surface_text": match["expression_text"],
                        "pairing_key": match["pairing"]["pairing_key"],
                    },
                    "approval_locator": {
                        "ledger_file": locator["ledger_file"],
                        "line": locator["line"],
                        "column": locator["column"],
                        "end_line": locator["end_line"],
                        "span": locator["span"],
                    },
                }
            )
        else:
            label = _contract_label(spec)
            same_exception_candidates = []
            if spec and spec["kind"] == "with_pair":
                expected_exception = spec["pairing_key"].split(" WITH ", 1)[1]
                for record in candidates:
                    if record["kind"] == "with_pair" and (
                        record["pairing"]["exception_key"] == expected_exception
                    ):
                        same_exception_candidates.append(
                            {
                                "occurrence_id": record["occurrence_id"],
                                "pairing_key": record["pairing"]["pairing_key"],
                                "branch": branch,
                                "file": record["file"],
                                "line": record["line"],
                                "column": record["column"],
                                "expression_span": record["expression_span"],
                                "surface_text": record["expression_text"],
                                "interpretation": (
                                    "同一例外仍在该分支出现，但归属许可已改变"
                                    if record["pairing"]["license_key"]
                                    != spec["pairing_key"].split(" WITH ", 1)[0]
                                    else "同配对表面形式变化"
                                ),
                            }
                        )
            stale.append(
                {
                    "approval_id": approval_id,
                    "branch": branch,
                    "component": approval.get("component"),
                    "decision": approval.get("decision"),
                    "reviewer": approval.get("reviewer"),
                    "approved_at": approval.get("approved_at"),
                    "recorded_expression": recorded,
                    "parsed_contract": spec,
                    "contract_label": label,
                    "recorded_source": approval.get("recorded_source"),
                    "status": "stale_no_matching_current_occurrence",
                    "reason": (
                        f"旧批准 {approval_id} 登记的契约（{label}）在分支 {branch!r} "
                        "当前原文中不存在同类型、同规范配对的出现；该批准不再适用"
                    ),
                    "approval_locator": {
                        "ledger_file": locator["ledger_file"],
                        "line": locator["line"],
                        "column": locator["column"],
                        "end_line": locator["end_line"],
                        "end_column": locator["end_column"],
                        "span": locator["span"],
                        "record_slice_contains_approval_id": approval_id
                        in locator["record_slice"],
                    },
                    "branch_current_occurrences": [
                        {
                            "occurrence_id": record["occurrence_id"],
                            "kind": record["kind"],
                            "pairing_key": record["pairing"]["pairing_key"],
                            "file": record["file"],
                            "line": record["line"],
                            "column": record["column"],
                        }
                        for record in candidates
                    ],
                    "same_exception_attribution_candidates": same_exception_candidates,
                }
            )

    unapproved_current = []
    for record in records:
        if record["occurrence_id"] in consumed_occurrence_ids:
            continue
        unapproved_current.append(
            {
                "occurrence_id": record["occurrence_id"],
                "kind": record["kind"],
                "branch": record["branch"],
                "pairing_key": record["pairing"]["pairing_key"],
                "file": record["file"],
                "line": record["line"],
                "column": record["column"],
                "expression_span": record["expression_span"],
                "surface_text": record["expression_text"],
                "note": "当前原文存在该出现，但台账中没有同分支同契约的批准记录",
            }
        )

    return {
        "ledger_file": "ledger/approvals.json",
        "ledger_approval_count": len(ledger["approvals"]),
        "matched": matched,
        "stale": stale,
        "unapproved_current": unapproved_current,
        "summary": {
            "matched_count": len(matched),
            "stale_count": len(stale),
            "unapproved_current_count": len(unapproved_current),
            "stale_approval_ids": [item["approval_id"] for item in stale],
        },
    }


def build_simple_table(case: CaseBundle, snapshot_id: str, licensing=None) -> dict[str, Any]:
    """Position-free plain symbol table following ``Licensing.license_symbols``."""
    licensing = licensing or build_local_licensing(case.catalog_path)
    snapshot = case.load_snapshot(snapshot_id)
    texts = [
        line.text
        for doc in snapshot.branches.values()
        for line in doc.expression_lines
    ]
    rows = plain_symbol_list(texts, licensing)

    records = audit_snapshot(case, snapshot_id, licensing=licensing, _simple_only=True)[
        "occurrences"
    ]
    counts = _symbol_counts(records)
    branches_by_key: dict[str, list[str]] = {}
    for record in records:
        keys: list[str] = []
        if record["kind"] == "with_pair":
            keys = [
                record["pairing"]["license_key"],
                record["pairing"]["exception_key"],
            ]
        else:
            keys = [record["pairing"]["license_key"]]
        for key in keys:
            bucket = branches_by_key.setdefault(key, [])
            if record["branch"] not in bucket:
                bucket.append(record["branch"])

    table_rows = []
    for index, row in enumerate(rows, start=1):
        table_rows.append(
            {
                "order": index,
                "symbol_key": row["key"],
                "symbol_type": "license-exception" if row["is_exception"] else "license",
                "aliases": row["aliases"],
                "library_api": "Licensing.license_symbols(unique=True, decompose=True)",
                "occurrence_record_count": counts.get(row["key"], 0),
                "branches": branches_by_key.get(row["key"], []),
            }
        )
    return {
        "title": "普通符号简表（无位置要求）",
        "api": "license_expression.Licensing.license_symbols(expression, unique=True, decompose=True)",
        "note": "与库的普通符号清单行为一致：规范键、分解 WITH、去重、按首次出现排序；"
        "不含任何偏移/行号等位置字段。出现记录数来自取证级 occurrence 清单（不去重）。",
        "symbols": table_rows,
    }


def audit_snapshot(
    case: CaseBundle,
    snapshot_id: str,
    licensing=None,
    *,
    _simple_only: bool = False,
) -> dict[str, Any]:
    licensing = licensing or build_local_licensing(case.catalog_path)
    snapshot = case.load_snapshot(snapshot_id)

    records: list[dict[str, Any]] = []
    sequence = 0
    for branch, doc in snapshot.branches.items():
        for expression_line in doc.expression_lines:
            lex = analyze_expression(expression_line.text, licensing)
            for occurrence in lex.occurrences:
                sequence += 1
                records.append(
                    _build_occurrence_record(
                        occurrence.to_dict(),
                        occurrence_id=f"occ-{sequence:04d}",
                        branch=branch,
                        snapshot_id=snapshot_id,
                        doc=doc,
                        expression_line=expression_line,
                        lex=lex,
                    )
                )

    pairing_index: dict[str, dict[str, Any]] = {}
    for record in records:
        if record["kind"] != "with_pair":
            continue
        key = record["pairing"]["pairing_key"]
        entry = pairing_index.setdefault(
            key,
            {
                "pairing_key": key,
                "license_key": record["pairing"]["license_key"],
                "exception_key": record["pairing"]["exception_key"],
                "occurrence_ids": [],
                "branches": [],
            },
        )
        entry["occurrence_ids"].append(record["occurrence_id"])
        if record["branch"] not in entry["branches"]:
            entry["branches"].append(record["branch"])

    exception_groups: dict[str, dict[str, Any]] = {}
    for record in records:
        if record["kind"] != "with_pair":
            continue
        exc_key = record["pairing"]["exception_key"]
        group = exception_groups.setdefault(
            exc_key,
            {
                "exception_key": exc_key,
                "exception_occurrence_ids": [],
                "pairing_keys": [],
                "license_keys_in_order": [],
                "branches": [],
                "count": 0,
            },
        )
        group["exception_occurrence_ids"].append(record["occurrence_id"])
        group["pairing_keys"].append(record["pairing"]["pairing_key"])
        group["license_keys_in_order"].append(record["pairing"]["license_key"])
        group["branches"].append(record["branch"])
        group["count"] += 1
    same_named_exceptions = list(exception_groups.values())

    bare_licenses = [
        {
            "occurrence_id": record["occurrence_id"],
            "license_key": record["pairing"]["license_key"],
            "branch": record["branch"],
            "file": record["file"],
            "line": record["line"],
            "column": record["column"],
            "expression_span": record["expression_span"],
            "surface_text": record["expression_text"],
        }
        for record in records
        if record["kind"] == "bare_symbol"
    ]

    equivalence = _run_equivalence_matrix(case, licensing)

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "tool": _tool_environment(),
        "case": {
            "case_root": str(case.root),
            "case_root_rel": _relative_to_cwd(case.root),
            "catalog": "catalog/local-license-index.json",
            "ledger": "ledger/approvals.json",
            "ticket": case.ledger().get("review_ticket"),
        },
        "snapshot": {
            "snapshot_id": snapshot.snapshot_id,
            "title": snapshot.manifest.get("title"),
            "branches": list(snapshot.manifest["branches"].keys()),
        },
        "catalog_symbols": [
            {
                "key": sym.key,
                "aliases": list(sym.aliases or ()),
                "is_exception": bool(sym.is_exception),
            }
            for sym in licensing.known_symbols.values()
        ],
        "branches_inspected": [
            {
                "branch": doc.branch,
                "file": doc.relpath,
                "sha256": doc.sha256,
                "expression_line_count": len(doc.expression_lines),
            }
            for doc in snapshot.branches.values()
        ],
        "occurrence_count": len(records),
        "occurrences": records,
        "pairing_index": list(pairing_index.values()),
        "same_named_exceptions": same_named_exceptions,
        "bare_licenses": bare_licenses,
        "symbol_occurrence_counts": _symbol_counts(records),
        "equivalence_checks": equivalence,
    }

    if not _simple_only:
        report["reconciliation"] = _reconcile_approvals(case, records, licensing)
        table = build_simple_table(case, snapshot_id, licensing=licensing)
        report["simple_symbol_table"] = {
            "title": table["title"],
            "api": table["api"],
            "note": table["note"],
            "symbols": table["symbols"],
        }
    return report
