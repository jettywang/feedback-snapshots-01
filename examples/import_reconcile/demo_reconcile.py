#!/usr/bin/env python3
"""
Run the reusable PURL import reconciliation step on the bundled demo data.

The demo uses the same fixtures covered by the test suite:

* ``tests/data/reconcile/import_coordinates.json`` -- 14 valid coordinates from
  two ecosystems (npm and PyPI), including case/separator variants, a
  cross-ecosystem same-name pair and two look-alike pairs;
* ``tests/data/reconcile/legacy_ledger.json`` -- one existing governance index
  keyed by raw ecosystem package names, with independent legacy ids and access
  qualifications.

It writes the full machine-readable report and a Markdown audit next to this
script in ``output/`` and prints a Chinese summary of the decisions.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from packageurl.contrib.reconcile import load_import_batch  # noqa: E402
from packageurl.contrib.reconcile import load_legacy_index  # noqa: E402
from packageurl.contrib.reconcile import reconcile_imports  # noqa: E402

FIXTURE_DIR = REPO_ROOT / "tests" / "data" / "reconcile"
OUTPUT_DIR = Path(__file__).resolve().parent / "output"
FIXED_TIMESTAMP = "2026-12-02T00:00:00Z"


def main() -> int:
    ledger = load_legacy_index(FIXTURE_DIR / "legacy_ledger.json")
    batch = load_import_batch(FIXTURE_DIR / "import_coordinates.json")
    report = reconcile_imports(
        batch.coordinates,
        ledger,
        batch_id=batch.batch_id,
        generated_at=FIXED_TIMESTAMP,
    )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    json_path = OUTPUT_DIR / "reconciliation_report.json"
    markdown_path = OUTPUT_DIR / "reconciliation_report.md"
    json_path.write_text(report.to_json(), encoding="utf-8")
    markdown_path.write_text(report.render_markdown(), encoding="utf-8")

    summary = report.summary
    print("=" * 72)
    print("PURL 导入核对演示：原始包名治理台账 -> PURL")
    print("=" * 72)
    print(f"导入坐标 {summary['import_coordinates']} 条，归并为 "
          f"{summary['import_groups']} 个规范项；旧台账 {summary['legacy_records']} 条。")
    print("核对结论：" + "，".join(
        f"{key}={value}" for key, value in summary["items"].items()
    ))
    print(f"已证明合并证据 {summary['proven_merge_records']} 条；"
          f"冲突 {summary['conflicts']['total']} 条"
          f"（待人工确认 {summary['conflicts']['pending_human_review']}，"
          f"按 PURL 类型自动隔离 {summary['conflicts']['separated_by_purl_type']}）。")
    print(f"旧编号回溯：并入 {summary['legacy_trace']['incorporated']} 条，"
          f"原样保留 {summary['legacy_trace']['preserved_unmatched']} 条；"
          f"随证明链接携带的访问资格 {summary['access_grants_consolidated']} 项。")
    print()
    print("为何合并（有确定性归一规则证明）：")
    for merge in report.merge_records:
        legacy_ids = ", ".join(
            member["ref"] for member in merge.members if member["side"] == "legacy"
        )
        print(f"  {merge.merge_id} [{merge.rule_id}] {merge.item_key} "
              f"<- 旧引用 {legacy_ids}")
    print()
    print("为何留待确认 / 显式隔离：")
    for conflict in report.conflicts:
        print(f"  {conflict.conflict_id} [{conflict.kind}/{conflict.status}] "
              f"{conflict.title}")
    print()
    print(f"完整 JSON 报告：{json_path}")
    print(f"Markdown 审计报告：{markdown_path}")
    print("查回旧引用示例：")
    print("  jq '.items[] | select(.item_key==\"pypi:python-dateutil\") | "
          ".legacy_ids' output/reconciliation_report.json")
    print("  jq '.legacy_trace[] | select(.legacy_id==\"LEG-PY-0003\")' "
          "output/reconciliation_report.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
