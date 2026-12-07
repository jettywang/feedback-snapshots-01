"""发布复核命令行：run（解析+绑定+回执）、query（查回执）、verify-ledger。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import VERDICT_ICONS, VERDICT_LABELS_ZH, TASK_ID
from .pipeline import run_pipeline
from .receipts import ReceiptStore, filter_receipts
from .scenario import SCENARIO_DIRNAME, repo_root


def _resolve_path(value: str, default_name: str) -> Path:
    path = Path(value)
    if path.exists():
        return path
    repo_candidate = repo_root() / value
    if repo_candidate.exists():
        return repo_candidate
    return Path.cwd() / value


def _print_receipt_table(receipts: list[dict]) -> None:
    if not receipts:
        print("没有匹配的回执。")
        return
    header = f"{'回执ID':<22} {'判定':<26} {'主样式:位置':<34} {'确认的本地材料'}"
    print(header)
    print("-" * 110)
    for receipt in receipts:
        imp = receipt.get("import", {})
        verdict = receipt.get("verdict", "?")
        label = f"{VERDICT_ICONS.get(verdict, '•')} {VERDICT_LABELS_ZH.get(verdict, verdict)}"
        position = f"{imp.get('main_stylesheet', '')}:{imp.get('line', '?')}:{imp.get('column', '?')}"
        confirmed = receipt.get("confirmed_material")
        if confirmed:
            material = (
                f"{confirmed['record_id']} {confirmed['local_path']} "
                f"@ {confirmed['version']} ({confirmed['sha256'][:10]})"
            )
        else:
            record = (receipt.get("material_record") or {}).get("record_id") or \
                     (receipt.get("binding") or {}).get("record_id") or "无绑定"
            material = f"未确认批准材料（记录 {record}，仅预览线索）"
        print(f"{receipt.get('receipt_id', ''):<22} {label:<24} {position:<32} {material}")


def _cmd_run(args: argparse.Namespace) -> int:
    scene = _resolve_path(args.scene, SCENARIO_DIRNAME)
    out = Path(args.out)
    if not out.is_absolute():
        out = Path.cwd() / out
    result = run_pipeline(scene, out, fresh=args.fresh)
    counts = result.summary["verdict_counts"]
    print(f"[{TASK_ID}] 复核运行完成：{result.run_id}")
    print(f"场景目录：{result.scene_root}")
    print(f"解析主样式 {result.summary['stylesheet_count']} 个，导入 {result.summary['total_imports']} 条，"
          f"回执 {result.summary['receipt_count']} 份")
    for verdict, count in sorted(counts.items()):
        print(f"  {VERDICT_ICONS.get(verdict, '•')} {VERDICT_LABELS_ZH.get(verdict, verdict)}: {count}")
    print()
    _print_receipt_table(result.receipts)
    print()
    print(f"Markdown 报告：{result.report_markdown}")
    print(f"最新报告副本：{result.out_dir / 'review-report.md'}")
    print(f"解析报告：{result.parse_report}")
    print(f"绑定报告：{result.binding_report}")
    print(f"回执台账：{result.ledger_path}")
    print("查询回执：python -m release_review query --out", result.out_dir)
    return 0


def _cmd_query(args: argparse.Namespace) -> int:
    out = Path(args.out)
    store = ReceiptStore(out)
    receipts = store.read_ledger()
    if not receipts:
        print(f"台账为空或不存在：{store.ledger_path}\n请先运行 run。", file=sys.stderr)
        return 1
    selected = filter_receipts(
        receipts,
        receipt_id=args.receipt,
        main=args.main,
        record=args.record,
        verdict=args.verdict,
    )
    if args.receipt and selected:
        print(json.dumps(selected[0], ensure_ascii=False, indent=2))
        return 0
    if args.json:
        print(json.dumps(selected, ensure_ascii=False, indent=2))
        return 0
    print(f"台账 {store.ledger_path}：匹配 {len(selected)} / {len(receipts)} 份回执")
    _print_receipt_table(selected)
    if not selected:
        return 1
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    store = ReceiptStore(Path(args.out))
    ok, messages = store.verify()
    for message in messages:
        print(message)
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m release_review",
        description="发布后台样式导入解析、依赖绑定与复核回执工具（tinycss2）",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="解析场景主样式并生成绑定、报告与回执")
    run_parser.add_argument("--scene", default=SCENARIO_DIRNAME, help="场景根目录（默认 ./scenario 或仓库内 scenario/）")
    run_parser.add_argument("--out", default="out", help="输出目录（默认 ./out 或仓库内 out/）")
    run_parser.add_argument("--fresh", action="store_true", help="运行前清空输出目录（重建台账与密钥）")
    run_parser.set_defaults(func=_cmd_run)

    query_parser = sub.add_parser("query", help="查询复核回执（发布人追溯每次确认的本地材料）")
    query_parser.add_argument("--out", default="out", help="输出目录")
    query_parser.add_argument("--receipt", help="按回执编号查看完整回执 JSON")
    query_parser.add_argument("--main", help="按主样式路径片段过滤，如 campaign.css")
    query_parser.add_argument("--record", help="按清单记录 ID / 本地材料路径片段过滤，如 MAT-TOKENS-ALPHA")
    query_parser.add_argument("--verdict", help="按判定过滤，如 verified_approved / declared_only / missing_material")
    query_parser.add_argument("--json", action="store_true", help="以 JSON 输出匹配回执")
    query_parser.set_defaults(func=_cmd_query)

    verify_parser = sub.add_parser("verify-ledger", help="校验回执台账 HMAC 签名与文件一致性")
    verify_parser.add_argument("--out", default="out", help="输出目录")
    verify_parser.set_defaults(func=_cmd_verify)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
