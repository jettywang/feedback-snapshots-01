#!/usr/bin/env python3
"""Offline deterministic check: stream segment positions must not change
the reviewed HTML tree / paragraph / figure-caption / table structure.

One command, no network:

    ./.venv/bin/python scripts/check_stream_segments.py

Writes the coverage record to ``reports/stream-segments/`` and, for any
difference, a maintainer triage bundle with the exact input, segment
boundaries, non-streaming reference trees and a minimized repro.
"""

from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import stream_segment_check as check  # noqa: E402, I001
import tinyhtml5  # noqa: E402


def _git_head() -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, timeout=5
        )
        return result.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def _environment() -> dict[str, str]:
    import webencodings

    return {
        "python": platform.python_version(),
        "python_executable": sys.executable,
        "tinyhtml5": getattr(tinyhtml5, "__version__", "unknown"),
        "tinyhtml5_path": str(Path(tinyhtml5.__file__).resolve()),
        "webencodings": getattr(webencodings, "__version__", "unknown"),
        "git_head": _git_head(),
        "command": "./.venv/bin/python scripts/check_stream_segments.py",
    }


def _marker(status: str) -> str:
    return {"pass": "✓", "diff": "✗", "error": "!"}.get(status, "?")


def _write_bundle(result: check.CaseResult, report_dir: Path) -> Path:
    cell = result.cell
    bundle = report_dir / "findings" / f"{cell.case_id}__{result.schedule.schedule_id}"
    bundle.mkdir(parents=True, exist_ok=True)

    if cell.source.kind == "text":
        (bundle / "INPUT.html").write_text(cell.payload, encoding="utf-8")
    else:
        (bundle / "INPUT.bin").write_bytes(cell.payload)
        (bundle / "INPUT.encoding.txt").write_text(f"{cell.source.expected_encoding}\n", encoding="utf-8")
        try:
            decoded = cell.payload.decode(result.encoding_reference or cell.source.expected_encoding, errors="replace")
            (bundle / "INPUT.decoded.html").write_text(decoded, encoding="utf-8")
        except (LookupError, UnicodeDecodeError):
            pass

    boundaries = {
        "case_id": cell.case_id,
        "schedule_id": result.schedule.schedule_id,
        "schedule_rule": result.schedule.rule,
        "payload_unit": cell.payload_unit,
        "payload_length": len(cell.payload),
        "cut_count": result.cut_count,
        "cuts_are_absolute_segment_end_offsets": True,
        "cuts": result.cuts,
    }
    (bundle / "boundaries.json").write_text(json.dumps(boundaries, ensure_ascii=False, indent=2), encoding="utf-8")
    (bundle / "reference.tree.txt").write_text(result.reference_canon, encoding="utf-8")
    (bundle / "streamed.tree.txt").write_text(result.streamed_canon, encoding="utf-8")
    (bundle / "reference.review.json").write_text(
        json.dumps(result.reference_view, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (bundle / "streamed.review.json").write_text(
        json.dumps(result.streamed_view, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    diff_lines = [
        f"case: {cell.case_id}",
        f"schedule: {result.schedule.schedule_id} ({result.schedule.rule})",
        f"encoding reference={result.encoding_reference} streamed={result.encoding_streamed}",
        f"tree_equal={result.tree_equal} review_equal={result.review_equal}",
        "",
        "first tree divergence:",
        json.dumps(result.tree_difference, ensure_ascii=False, indent=2) if result.tree_difference else "<none>",
        "",
        "review value differences:",
        json.dumps(result.review_differences, ensure_ascii=False, indent=2),
        "",
        f"error: {result.error or '<none>'}",
    ]
    (bundle / "DIFF.md").write_text("\n".join(diff_lines), encoding="utf-8")
    (bundle / "repro.command.txt").write_text(
        f"./.venv/bin/python scripts/check_stream_segments.py "
        f"--only {cell.case_id} --schedule {result.schedule.schedule_id}\n",
        encoding="utf-8",
    )
    return bundle


def _write_minimal(bundle: Path, result: check.CaseResult) -> dict[str, Any]:
    cell = result.cell
    minimal_payload, calls = check.minimize_payload(
        cell.payload, cell.source.kind, cell.source.kwargs, result.schedule
    )
    minimal_dir = bundle / "minimal"
    minimal_dir.mkdir(parents=True, exist_ok=True)

    if cell.source.kind == "text":
        (minimal_dir / "MINIMAL.payload").write_text(minimal_payload, encoding="utf-8")
        payload_repr = repr(minimal_payload)
    else:
        (minimal_dir / "MINIMAL.payload").write_bytes(minimal_payload)
        payload_repr = repr(minimal_payload)

    schedule = result.schedule
    cuts = schedule.func(minimal_payload)
    if cell.source.kind == "text":
        segmented = check.SegmentedText(minimal_payload, cuts)
    else:
        segmented = check.SegmentedBytes(minimal_payload, cuts)
    ref_parser = check.HTMLParser()
    stream_parser = check.HTMLParser()
    ref_root = ref_parser.parse(minimal_payload, **cell.source.kwargs)
    stream_root = stream_parser.parse(segmented, **cell.source.kwargs)
    ref_canon = check.canonical_tree(ref_root)
    stream_canon = check.canonical_tree(stream_root)

    (minimal_dir / "boundaries.json").write_text(
        json.dumps(
            {"schedule_id": schedule.schedule_id, "cuts": cuts, "payload_repr": payload_repr},
            ensure_ascii=False, indent=2,
        ),
        encoding="utf-8",
    )
    (minimal_dir / "reference.tree.txt").write_text(ref_canon, encoding="utf-8")
    (minimal_dir / "streamed.tree.txt").write_text(stream_canon, encoding="utf-8")
    notes = [
        "# Minimized repro",
        "",
        f"- original case: `{cell.case_id}` / schedule `{schedule.schedule_id}`",
        f"- minimizer: deterministic greedy single-{cell.payload_unit} deletion, predicate = tree mismatch",
        f"- predicate calls: {calls}",
        f"- minimized length: {len(minimal_payload)} {cell.payload_unit}s",
        f"- payload repr: `{payload_repr}`",
        f"- boundaries: {cuts}",
        f"- reference encoding: {ref_parser.encoding}; streamed encoding: {stream_parser.encoding}",
        "",
        "Non-streaming reference tree (`reference.tree.txt`):",
        "```",
        ref_canon,
        "```",
        "",
        "Segmented tree (`streamed.tree.txt`):",
        "```",
        stream_canon,
        "```",
    ]
    (minimal_dir / "NOTES.md").write_text("\n".join(notes), encoding="utf-8")
    return {
        "length": len(minimal_payload),
        "payload_repr": payload_repr,
        "cuts": cuts,
        "calls": calls,
        "reference_encoding": ref_parser.encoding,
        "streamed_encoding": stream_parser.encoding,
    }


def _render_coverage_md(report: dict[str, Any]) -> str:
    env = report["environment"]
    totals = report["totals"]
    lines: list[str] = []
    lines.append("# 流分段不变性检查 · 用例覆盖记录")
    lines.append("")
    lines.append("## 执行信息")
    lines.append("")
    lines.append(f"- 离线检查命令：`{env['command']}`")
    lines.append(f"- 生成时间（UTC）：{report['generated_at_utc']}")
    lines.append(f"- Python：{env['python']}（`{env['python_executable']}`）")
    lines.append(f"- tinyhtml5：{env['tinyhtml5']}（`{env['tinyhtml5_path']}`）")
    lines.append(f"- webencodings：{env['webencodings']}")
    lines.append(f"- git HEAD：`{env['git_head']}`")
    lines.append(f"- 结果汇总：共 {totals['total']} 个组合；✓ 通过 {totals['pass']}；"
                 f"✗ 差异 {totals['diff']}；! 异常 {totals['error']}")
    if totals["diff"] or totals["error"]:
        lines.append("- 结论：**发现分段相关差异**，分诊包见 `findings/`，每个差异含输入、边界、非流式参照与最小化复现。")
    else:
        lines.append("- 结论：**全部组合一致**——改变流按段返回的位置，不改变实际树结构与审阅值。")
    lines.append("")

    lines.append("## 不变量与评估层级")
    lines.append("")
    lines.append("- 树结构：对 `xml.etree.ElementTree` 做确定性规范化（完整命名空间标签、排序属性、text/tail 全量比较）。")
    lines.append("- 审阅值：抽取段落 `p` 文本、`figcaption` 图形标题、`figure` 子结构、标题与 `table` 的 caption/行列/单元格文本及 `colspan/rowspan`。")
    lines.append("- 参照：每个 `(样例, 换行, 编码来源)` 用整段载荷经 `HTMLParser.parse` 得到非流式参照；所有分段运行使用同一解析器配置与编码参数。")
    lines.append("")

    lines.append("## 样例批次（小规模合法语法）")
    lines.append("")
    lines.append("| 样例 ID | 覆盖结构 | 说明 | GBK 来源 |")
    lines.append("| --- | --- | --- | --- |")
    for sample in check.SAMPLES:
        lines.append(
            f"| `{sample.sample_id}` | {', '.join(sample.structures)} | {sample.label} | "
            f"{'适用' if sample.gbk_safe else '不适用（含非 GBK 字符 😀）'} |"
        )
    lines.append("")
    lines.append("所有样例均含非 ASCII（中文、`café`、中文标点/破折号，emoji 批次含 U+1F600）；")
    lines.append("换行变体由同一 LF 模板确定性派生：`lf` 为 `\\n`，`crlf` 为 `\\r\\n`。")
    lines.append("")

    lines.append("## 编码来源（按约定独立检查）")
    lines.append("")
    lines.append("| 来源 ID | 约定 | 期望编码 | 参照实测 |")
    lines.append("| --- | --- | --- | --- |")
    for source in check.ENCODING_SOURCES:
        observed = report["encoding_reference_seen"].get(source.source_id, "?")
        lines.append(f"| `{source.source_id}` | {source.convention} | `{source.expected_encoding}` | `{observed}` |")
    lines.append("")

    lines.append("## 固定切分策略（切分点固定、可复跑）")
    lines.append("")
    lines.append("| 策略 ID | 规则 |")
    lines.append("| --- | --- |")
    for schedule in check.SCHEDULES:
        lines.append(f"| `{schedule.schedule_id}` | {schedule.rule} |")
    lines.append("")
    lines.append("切分点为每段结束的绝对偏移；文本来源单位为码位，字节来源单位为字节。")
    lines.append("策略是纯函数，可用 `tests/stream_segment_check.py` 中的同一定义确定性重算；")
    lines.append("`coverage.json` 记录每组合的边界数量、首批边界与 SHA-256；差异分诊包的 `boundaries.json` 含完整 cuts。")
    lines.append("")

    lines.append("## 覆盖矩阵（单元格为该调度下的树/值一致性）")
    lines.append("")
    schedule_ids = [schedule.schedule_id for schedule in check.SCHEDULES]
    header = "| 样例 | 换行 | 编码来源 | 编码一致 | " + " | ".join(f"`{sid}`" for sid in schedule_ids) + " |"
    separator = "| --- | --- | --- | --- |" + " --- |" * len(schedule_ids)
    lines.append(header)
    lines.append(separator)
    grid: dict[tuple[str, str, str], dict[str, dict[str, Any]]] = {}
    enc_ok: dict[tuple[str, str, str], bool] = {}
    for record in report["records"]:
        key = (record["sample_id"], record["newline"], record["encoding_source"])
        grid.setdefault(key, {})[record["schedule_id"]] = record
        enc_ok[key] = record["encoding_matches_expected"]
    for sample in check.SAMPLES:
        for newline, newline_label in check.NEWLINE_VARIANTS:
            for source in check.ENCODING_SOURCES:
                if source.gbk_only and not sample.gbk_safe:
                    continue
                key = (sample.sample_id, newline, source.source_id)
                if key not in grid:
                    continue
                cells = []
                for sid in schedule_ids:
                    record = grid[key].get(sid)
                    cells.append(_marker(record["status"]) if record else "–")
                enc_mark = "✓" if enc_ok.get(key) else "✗"
                lines.append(
                    f"| `{sample.sample_id}` | {newline} | `{source.source_id}` | {enc_mark} | "
                    + " | ".join(cells) + " |"
                )
    lines.append("")
    lines.append("图例：✓ 树结构与审阅值均一致；✗ 存在差异（见 `findings/`）；! 解析异常；– 未运行。")
    lines.append("")

    lines.append("## 非流式参照快照")
    lines.append("")
    lines.append("每个 `(样例, 换行, 编码来源)` 的非流式审阅值快照写入 `review-baseline.json`。摘要：")
    lines.append("")
    lines.append("| case_id | 编码 | 段落数 | 图题数 | 表格数 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for case_id, baseline in report["baseline"].items():
        view = baseline["review"]
        lines.append(
            f"| `{case_id}` | `{baseline['encoding']}` | {len(view['paragraphs'])} | "
            f"{len(view['figure_captions'])} | {len(view['tables'])} |"
        )
    lines.append("")

    lines.append("## 差异分诊与最短复现")
    lines.append("")
    findings = report["findings"]
    if not findings:
        lines.append("本次运行未发现差异。维护者可用下列最小合法种子随时单独复核分段不变量：")
    else:
        lines.append(f"本次运行记录 {len(findings)} 个差异组合，完整分诊包目录：`findings/`。")
    lines.append("")
    lines.append("| 差异 | 样例/换行/来源 | 调度 | 首个树分歧 | 分诊包 | 最小化 |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for finding in findings:
        first = finding.get("first_tree_difference") or {}
        first_text = f"L{first.get('line_index')}: {str(first.get('reference'))[:40]} → {str(first.get('streamed'))[:40]}" if first else (finding.get("error") or "review-only")[:60]
        minimal = finding.get("minimal")
        minimal_text = f"{minimal['length']} 单位 `{minimal['payload_repr'][:48]}`" if minimal else "–"
        lines.append(
            f"| {finding['finding_id']} | `{finding['case_id']}` | `{finding['schedule_id']}` | "
            f"{first_text.replace('|', '/')} | `{finding['bundle']}` | {minimal_text.replace('|', '/')} |"
        )
    lines.append("")

    lines.append("## 最小合法复现种子（维护者单独复核）")
    lines.append("")
    lines.append("下列种子已固化为 `tests/test_stream_segments.py` 回归用例；`tree_equal` 反映当前被测解析器：")
    lines.append("")
    lines.append("| repro_id | 输入 | 边界（绝对偏移） | 参照编码 | 分段编码 | 树一致 |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for repro in report["legal_repros"]:
        lines.append(
            f"| `{repro['repro_id']}` | `{repro['payload_repr'][:70]}` | "
            f"`{repro['boundaries'][:12]}{'…' if len(repro['boundaries']) > 12 else ''}` | "
            f"`{repro['reference_encoding']}` | `{repro['streamed_encoding']}` | "
            f"{'✓' if repro['tree_equal'] else '✗'} |"
        )
    lines.append("")

    lines.append("## 单独复核方式")
    lines.append("")
    lines.append("```sh")
    lines.append("# 全量离线检查（生成 coverage.md / coverage.json / findings/）")
    lines.append("./.venv/bin/python scripts/check_stream_segments.py")
    lines.append("")
    lines.append("# 只复跑某个用例 + 某个切分策略（分诊包仍会写入 findings/）")
    lines.append("./.venv/bin/python scripts/check_stream_segments.py \\")
    lines.append("  --only combined-review--crlf--unicode --schedule unit")
    lines.append("")
    lines.append("# pytest 回归（同一矩阵 + 最小合法种子断言）")
    lines.append("./.venv/bin/python -m pytest tests/test_stream_segments.py -q -o addopts=")
    lines.append("```")
    lines.append("")
    lines.append("> 修复前的首次失败基线与完整分诊包保存在 `reports/stream-segments-initial/`；")
    lines.append("> 问题根因与修复说明见 `reports/stream-segments/FINDINGS.md`。")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic stream-segment invariance check (offline).")
    parser.add_argument("--report-dir", default=str(ROOT / "reports" / "stream-segments"),
                        help="Directory for coverage record and finding bundles.")
    parser.add_argument("--only", default=None, help="Substring filter on case_id (sample--newline--source).")
    parser.add_argument("--schedule", action="append", default=None,
                        help="Schedule id to run (repeatable); default: all schedules.")
    parser.add_argument("--no-minimize", action="store_true", help="Skip ddmin minimization of representative findings.")
    parser.add_argument("--json", action="store_true", help="Print a JSON summary to stdout.")
    args = parser.parse_args(argv)

    report_dir = Path(args.report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)

    started = time.perf_counter()
    results = check.run_matrix(only=args.only, schedule_ids=set(args.schedule) if args.schedule else None)
    legal_repros = check.verify_legal_repros()

    records = [result.to_record() for result in results]
    totals = {"total": len(results),
              "pass": sum(r["status"] == "pass" for r in records),
              "diff": sum(r["status"] == "diff" for r in records),
              "error": sum(r["status"] == "error" for r in records)}

    baseline: dict[str, Any] = {}
    encoding_reference_seen: dict[str, str] = {}
    for result in results:
        if result.schedule.schedule_id == "whole" and result.reference_view is not None:
            baseline[result.cell.case_id] = {"encoding": result.encoding_reference, "review": result.reference_view}
            encoding_reference_seen[result.cell.source.source_id] = result.encoding_reference or "?"

    findings: list[dict[str, Any]] = []
    minimized_keys: set[tuple[str, str]] = set()
    for result in results:
        if result.status == "pass":
            continue
        bundle = _write_bundle(result, report_dir)
        finding_id = f"F-{len(findings) + 1:03d}"
        entry: dict[str, Any] = {
            "finding_id": finding_id,
            "case_id": result.cell.case_id,
            "schedule_id": result.schedule.schedule_id,
            "status": result.status,
            "tree_equal": result.tree_equal,
            "review_equal": result.review_equal,
            "first_tree_difference": result.tree_difference,
            "review_differences": result.review_differences[:10],
            "error": result.error,
            "bundle": str(bundle.relative_to(ROOT)) if bundle.is_relative_to(ROOT) else str(bundle),
        }
        key = (result.cell.source.source_id, result.schedule.schedule_id)
        if not args.no_minimize and key not in minimized_keys:
            try:
                entry["minimal"] = _write_minimal(bundle, result)
                minimized_keys.add(key)
            except Exception as exc:  # minimization must not abort the report
                entry["minimize_error"] = f"{type(exc).__name__}: {exc}"
        findings.append(entry)

    report = {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "duration_seconds": round(time.perf_counter() - started, 2),
        "environment": _environment(),
        "filters": {"only": args.only, "schedules": args.schedule},
        "totals": totals,
        "records": records,
        "baseline": baseline,
        "encoding_reference_seen": encoding_reference_seen,
        "legal_repros": legal_repros,
        "findings": findings,
    }

    (report_dir / "coverage.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (report_dir / "review-baseline.json").write_text(
        json.dumps({case_id: value["review"] for case_id, value in baseline.items()}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (report_dir / "legal-repros.json").write_text(
        json.dumps(legal_repros, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (report_dir / "coverage.md").write_text(_render_coverage_md(report), encoding="utf-8")

    if args.json:
        print(json.dumps({"totals": totals, "findings": len(findings),
                          "report_dir": str(report_dir), "duration_seconds": report["duration_seconds"]},
                         ensure_ascii=False, indent=2))
    else:
        print(f"[stream-segment-check] total={totals['total']} pass={totals['pass']} "
              f"diff={totals['diff']} error={totals['error']} ({report['duration_seconds']}s)")
        print(f"[stream-segment-check] coverage record: {report_dir / 'coverage.md'}")
        if findings:
            print(f"[stream-segment-check] triage bundles: {report_dir / 'findings'}")
            for finding in findings:
                print(f"  - {finding['finding_id']} {finding['case_id']} / {finding['schedule_id']} "
                      f"-> {finding['bundle']}")
    return 1 if totals["diff"] or totals["error"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
