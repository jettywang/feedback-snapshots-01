"""一键流水线：加载输入 -> 构建工作簿 -> 读回核对 -> 写 JSON/Markdown/CSV。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from .build_workbooks import build_all, load_inputs
from .report import write_report
from .verify import verify_all

KIT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUTS = KIT_ROOT / "inputs" / "migration_inputs.json"
DEFAULT_OUT = KIT_ROOT / "out"


def run_pipeline(
    inputs_path: str | Path | None = None,
    out_dir: str | Path | None = None,
    rebuild: bool = True,
) -> dict[str, Any]:
    inputs_path = Path(inputs_path) if inputs_path else DEFAULT_INPUTS
    out_dir = Path(out_dir) if out_dir else DEFAULT_OUT
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "workbooks").mkdir(parents=True, exist_ok=True)

    inputs = load_inputs(inputs_path)
    built = None
    if rebuild:
        built = build_all(inputs, out_dir / "workbooks")

    report = verify_all(inputs, out_dir)
    report["inputs_path"] = str(inputs_path.resolve())
    if built is not None:
        report["build"] = {
            key: {
                "path": item["path"],
                "epoch": item["epoch"],
                "xlsxwriter_version": item["xlsxwriter_version"],
                "records_written": len(item["rows"]),
            }
            for key, item in built.items()
        }

    json_path = out_dir / "reconciliation.json"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False),
        encoding="utf-8",
    )
    md_path = write_report(inputs, report, out_dir)
    report["outputs"] = {
        "reconciliation_json": str(json_path),
        "report_markdown": str(md_path),
        "workbooks_dir": str(out_dir / "workbooks"),
    }
    # 把 outputs 补充进 JSON（在写完后重写一次，保持单一事实文件）。
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False),
        encoding="utf-8",
    )
    return report
