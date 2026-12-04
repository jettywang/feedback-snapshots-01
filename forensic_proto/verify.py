"""Re-read verification for a written forensic report.

The CLI writes ``forensic_report.json`` to disk, reads it back and runs these
checks against the re-read object. Every span is re-sliced from the current
original file and every pairing is re-checked against the report's own
lexical/AST evidence. Scenario expectations live next to each snapshot.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .case import CaseBundle, offset_to_line_col
from .engine import REPORT_SCHEMA, build_simple_table
from .lexbridge import build_local_licensing, plain_symbol_list


def _check(checks: list[dict[str, Any]], check_id: str, title: str, ok: bool, detail: Any) -> None:
    checks.append(
        {
            "id": check_id,
            "title": title,
            "ok": bool(ok),
            "detail": detail,
        }
    )


def verify_report(report: dict[str, Any], case: CaseBundle) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    snapshot_id = report.get("snapshot", {}).get("snapshot_id", "?")
    expectations = case.expectations(snapshot_id)

    # 1. schema / round-trip shape -----------------------------------------
    _check(
        checks,
        "report-schema",
        "报告结构与 schema 版本",
        report.get("schema") == REPORT_SCHEMA and isinstance(report.get("occurrences"), list),
        {"schema": report.get("schema"), "expected": REPORT_SCHEMA,
         "occurrence_count": report.get("occurrence_count")},
    )

    records_by_id = {r["occurrence_id"]: r for r in report.get("occurrences", [])}

    # 2. every recorded range re-slices to the claimed current original text --
    span_details = []
    spans_ok = True
    for record in report.get("occurrences", []):
        doc_path = case.root / record["file"]
        text = doc_path.read_text(encoding="utf-8")
        expr_span = record["expression_span"]
        expr_slice = text[expr_span["start"] : expr_span["end"] + 1]
        expr_ok = expr_slice == record["expression_text"]
        comp_results = []
        for comp in record.get("components", []):
            span = comp["span"]
            sliced = text[span["start"] : span["end"] + 1]
            line, column = offset_to_line_col(text, span["start"])
            comp_ok = (
                sliced == comp["surface"]
                and comp.get("slice_verified", True) is True
                and comp.get("line") == line
                and comp.get("column") == column
            )
            comp_results.append(
                {
                    "role": comp["role"],
                    "surface": comp["surface"],
                    "file_line": line,
                    "file_column": column,
                    "slice_ok": comp_ok,
                }
            )
            spans_ok = spans_ok and comp_ok
        rec_ok = expr_ok and all(c["slice_ok"] for c in comp_results)
        spans_ok = spans_ok and rec_ok
        span_details.append(
            {
                "occurrence_id": record["occurrence_id"],
                "file": record["file"],
                "line": record["line"],
                "expression_slice_ok": expr_ok,
                "components": comp_results,
            }
        )
    _check(
        checks,
        "span-reslice-current-original",
        "所有原文范围按当前文件重新切片均与表面文本一致（引用跳到当前原文位置）",
        spans_ok,
        {"checked_occurrences": len(span_details), "details": span_details},
    )

    # 3. lexical grouping and AST structure agree ---------------------------
    ast_ok = all(
        r.get("ast", {}).get("strict_parse_ok")
        and r.get("ast", {}).get("structure_consistent")
        and r.get("expression_slice_verified")
        for r in report.get("occurrences", [])
    )
    _check(
        checks,
        "lex-ast-consistency",
        "词法 WITH 分组与 license-expression AST/渲染结构一致且 strict 解析通过",
        ast_ok,
        [
            {
                "occurrence_id": r["occurrence_id"],
                "strict_parse_ok": r["ast"]["strict_parse_ok"],
                "structure_consistent": r["ast"]["structure_consistent"],
                "canonical_render": r["ast"]["canonical_expression_render"],
            }
            for r in report.get("occurrences", [])
        ],
    )

    # 4. headline: two same-named exceptions read back from the report -------
    two_exp = expectations.get("two_same_named_exceptions")
    if two_exp:
        key = two_exp["exception_key"]
        group = next(
            (g for g in report.get("same_named_exceptions", []) if g["exception_key"] == key),
            None,
        )
        if group is None:
            two_ok = False
            two_detail: Any = {"found": False, "exception_key": key}
        else:
            resolved = [records_by_id[oid] for oid in group["exception_occurrence_ids"]]
            two_ok = (
                group["count"] == two_exp["count"]
                and group["branches"] == two_exp["branches"]
                and group["license_keys_in_order"] == two_exp["license_keys_in_order"]
                and all(r["kind"] == "with_pair" for r in resolved)
                and all(r["pairing"]["exception_key"] == key for r in resolved)
                and len({r["branch"] for r in resolved}) == two_exp["count"]
            )
            two_detail = {
                "exception_key": key,
                "count": group["count"],
                "expected_count": two_exp["count"],
                "records_read_from_report": [
                    {
                        "occurrence_id": r["occurrence_id"],
                        "branch": r["branch"],
                        "file": r["file"],
                        "line": r["line"],
                        "column": r["column"],
                        "pairing": r["pairing"]["pairing_key"],
                        "expression_span": r["expression_span"],
                    }
                    for r in resolved
                ],
            }
        _check(
            checks,
            "two-same-named-exceptions",
            f"从重读报告核对两个同名例外 {key}（分属两个分支、跟随两项许可）",
            two_ok,
            two_detail,
        )

    # 5. headline: the bare license occurrence ------------------------------
    for bare_exp in expectations.get("bare_licenses", []):
        key = bare_exp["license_key"]
        matches = [
            r
            for r in report.get("occurrences", [])
            if r["kind"] == "bare_symbol"
            and r["pairing"]["license_key"] == key
            and r["branch"] == bare_exp["branch"]
        ]
        bare_ok = len(matches) == bare_exp["count"]
        _check(
            checks,
            f"bare-license-{key}",
            f"从重读报告核对裸许可 {key}@{bare_exp['branch']} 的独立出现（不与 WITH 内同名许可合并）",
            bare_ok,
            {
                "license_key": key,
                "branch": bare_exp["branch"],
                "expected_count": bare_exp["count"],
                "actual_count": len(matches),
                "records": [
                    {
                        "occurrence_id": r["occurrence_id"],
                        "file": r["file"],
                        "line": r["line"],
                        "column": r["column"],
                        "surface_text": r["expression_text"],
                        "expression_span": r["expression_span"],
                    }
                    for r in matches
                ],
                "paired_same_key_records_kept_separate": [
                    r["occurrence_id"]
                    for r in report.get("occurrences", [])
                    if r["kind"] == "with_pair" and r["pairing"]["license_key"] == key
                ],
            },
        )

    # 6. totals -------------------------------------------------------------
    if "occurrence_count" in expectations:
        totals_ok = (
            report.get("occurrence_count") == expectations["occurrence_count"]
            and sum(1 for r in report["occurrences"] if r["kind"] == "with_pair")
            == expectations["with_pair_count"]
            and sum(1 for r in report["occurrences"] if r["kind"] == "bare_symbol")
            == expectations["bare_symbol_count"]
        )
        _check(
            checks,
            "occurrence-totals",
            "出现记录总数与类型计数",
            totals_ok,
            {
                "reported": report.get("occurrence_count"),
                "expected": expectations["occurrence_count"],
                "with_pair": sum(1 for r in report["occurrences"] if r["kind"] == "with_pair"),
                "bare_symbol": sum(1 for r in report["occurrences"] if r["kind"] == "bare_symbol"),
            },
        )

    # 7. equivalent reordering stability -----------------------------------
    equiv = report.get("equivalence_checks", {})
    variant_failures = [
        {"pairing": p["expected_pairing_key"], "surface": v["surface"], "stable": v["stable"]}
        for p in equiv.get("pairings", [])
        for v in p.get("variants", [])
        if not v.get("stable")
    ]
    _check(
        checks,
        "equivalence-stability",
        "别名/括号/空白等价重排的逻辑配对稳定且范围可回切",
        bool(equiv.get("all_stable")) and not variant_failures,
        {
            "all_stable": equiv.get("all_stable"),
            "failed_variants": variant_failures,
            "pairing_count": len(equiv.get("pairings", [])),
        },
    )

    # 8. approval reconciliation expectations ------------------------------
    recon = report.get("reconciliation")
    if recon is not None and expectations:
        matched_ids = sorted(m["approval_id"] for m in recon["matched"])
        stale_ids = sorted(s["approval_id"] for s in recon["stale"])
        expected_matched = sorted(expectations.get("matched_approvals", []))
        expected_stale = sorted(expectations.get("stale_approvals", []))

        stale_locator_ok = True
        stale_locator_details = []
        ledger_text = case.ledger_text()
        for stale in recon["stale"]:
            loc = stale["approval_locator"]
            span = loc["span"]
            slice_text = ledger_text[span["start"] : span["end"] + 1]
            loc_ok = (
                stale["approval_id"] in slice_text
                and loc["ledger_file"] == "ledger/approvals.json"
                and loc["record_slice_contains_approval_id"] is True
            )
            stale_locator_ok = stale_locator_ok and loc_ok
            stale_locator_details.append(
                {
                    "approval_id": stale["approval_id"],
                    "ledger_location": f"{loc['ledger_file']}:{loc['line']}-{loc['end_line']}",
                    "span": span,
                    "slice_contains_approval_id": stale["approval_id"] in slice_text,
                    "reason": stale["reason"],
                    "swap_candidates": [
                        {
                            "occurrence_id": c["occurrence_id"],
                            "pairing_key": c["pairing_key"],
                            "location": f"{c['file']}:{c['line']}:{c['column']}",
                        }
                        for c in stale.get("same_exception_attribution_candidates", [])
                    ],
                }
            )

        unapproved_actual = sorted(
            (u["branch"], u["pairing_key"]) for u in recon["unapproved_current"]
        )
        unapproved_expected = sorted(
            (u["branch"], u["pairing_key"])
            for u in expectations.get("unapproved_current", [])
        )
        recon_ok = (
            matched_ids == expected_matched
            and stale_ids == expected_stale
            and stale_locator_ok
            and unapproved_actual == unapproved_expected
        )
        _check(
            checks,
            "approval-reconciliation",
            "旧批准对账：匹配/失效清单与失效批准台账定位符合场景预期",
            recon_ok,
            {
                "matched": matched_ids,
                "expected_matched": expected_matched,
                "stale": stale_ids,
                "expected_stale": expected_stale,
                "stale_locators": stale_locator_details,
                "unapproved_current": unapproved_actual,
                "expected_unapproved_current": unapproved_expected,
            },
        )

    # 9. simple table parity with the library plain symbol list -------------
    try:
        licensing = build_local_licensing(case.catalog_path)
        snapshot = case.load_snapshot(snapshot_id)
        texts = [
            line.text
            for doc in snapshot.branches.values()
            for line in doc.expression_lines
        ]
        library_keys = [s["key"] for s in plain_symbol_list(texts, licensing)]
        report_rows = report.get("simple_symbol_table", {}).get("symbols", [])
        report_keys = [row["symbol_key"] for row in report_rows]
        position_free = all(
            not {"span", "start", "end", "line", "column", "offset"} & set(row.keys())
            for row in report_rows
        )
        table_ok = library_keys == report_keys and position_free and bool(report_rows)
        _check(
            checks,
            "simple-symbol-table-parity",
            "简表与 Licensing.license_symbols 普通符号清单行为一致且无位置字段",
            table_ok,
            {
                "library_order": library_keys,
                "report_order": report_keys,
                "position_free": position_free,
            },
        )
    except Exception as exc:  # noqa: BLE001
        _check(
            checks,
            "simple-symbol-table-parity",
            "简表与普通符号清单一致",
            False,
            {"error": f"{type(exc).__name__}: {exc}"},
        )

    return {
        "ok": all(check["ok"] for check in checks),
        "snapshot_id": snapshot_id,
        "check_count": len(checks),
        "passed_count": sum(1 for c in checks if c["ok"]),
        "checks": checks,
    }


def verify_report_file(report_path: str | Path, case: CaseBundle) -> dict[str, Any]:
    import json

    report_path = Path(report_path)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    return verify_report(report, case)
