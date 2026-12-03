"""值班诊断命令行：对一个演练场景目录重放证据并输出恢复判断。

用法（从仓库根目录）::

    .venv/bin/python -m recovery_lab.inspect recovery_lab/runs/latest/02-receipt-lost
    .venv/bin/python -m recovery_lab.inspect recovery_lab/runs/latest/04-naive-retry-contrast SR-xxxx

不传 request_id 时，输出该场景 ``client/requests/`` 下所有请求的诊断。
输出为 JSON，可直接交给值班记录或 jq 处理。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from recovery_lab.pipeline import diagnose


def diagnose_scenario(run_dir: Path, request_id: str | None = None) -> list[dict[str, Any]]:
    """诊断单个请求；未指定时诊断场景内全部请求。"""
    requests_dir = run_dir / "client" / "requests"
    if request_id is not None:
        return [diagnose(run_dir, request_id)]
    if not requests_dir.is_dir():
        return [{"error": f"未找到请求目录: {requests_dir}", "decision_code": "NO_REQUEST_BINDING"}]
    request_ids = sorted(path.name for path in requests_dir.iterdir() if path.is_dir())
    return [diagnose(run_dir, rid) for rid in request_ids]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="重放签发证据台账，输出重试前的恢复判断（本地演练台）"
    )
    parser.add_argument("run_dir", type=Path, help="场景目录（含 client/ 与 services/）")
    parser.add_argument("request_id", nargs="?", default=None, help="可选：指定签发请求 ID")
    args = parser.parse_args(argv)

    if not args.run_dir.exists():
        print(f"场景目录不存在: {args.run_dir}", file=sys.stderr)
        return 2

    results = diagnose_scenario(args.run_dir, args.request_id)
    print(json.dumps(results if args.request_id is None else results[0],
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
