#!/usr/bin/env python3
"""迁移核对套件入口。

用法：
  .venv/bin/python migration_audit/run_audit.py            # 重建产物并核对
  .venv/bin/python migration_audit/run_audit.py --check    # 仅读回现有产物核对
  .venv/bin/python migration_audit/run_audit.py --out DIR  # 指定输出目录
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from auditkit.pipeline import run_pipeline  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="隐私归档保留策略迁移核对")
    parser.add_argument("--check", action="store_true", help="不重建工作簿，仅读回现有产物核对")
    parser.add_argument("--inputs", default=None, help="输入 JSON 路径")
    parser.add_argument("--out", default=None, help="输出目录")
    args = parser.parse_args(argv)

    report = run_pipeline(
        inputs_path=args.inputs,
        out_dir=args.out,
        rebuild=not args.check,
    )

    passed = sum(1 for c in report["checks"] if c["status"] == "PASS")
    failed = len(report["checks"]) - passed
    print("=" * 72)
    print(f"迁移核对完成：{passed} 项通过 / {failed} 项失败")
    for check in report["checks"]:
        if check["status"] != "PASS":
            print(f"  [FAIL] {check['id']} {check['title']}\n         {check['detail']}")
    print(f"报告：{report['outputs']['report_markdown']}")
    print(f"数据：{report['outputs']['reconciliation_json']}")
    print("=" * 72)
    return 0 if report["all_checks_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
