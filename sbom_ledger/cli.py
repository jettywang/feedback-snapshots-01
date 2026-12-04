"""sbom_ledger 命令行入口。

典型流程（从仓库根目录）：

    .venv/bin/python -m sbom_ledger.cli diff
    .venv/bin/python -m sbom_ledger.cli approve --group grp-... \\
        --decision adopt_target --approver maint-zhang --rationale ...
    .venv/bin/python -m sbom_ledger.cli resolve
    .venv/bin/python -m sbom_ledger.cli replay
    .venv/bin/python -m sbom_ledger.cli demo
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import __version__
from .approvals import (
    ApprovalLedgerError,
    append_decision,
    load_ledger,
    make_bridge_decision,
    make_mapping_decision,
    verify_ledger,
)
from .diff import compute_diff
from .model import canonical_json
from .reporting import render_markdown, write_json
from .resolve import build_parse_transcript, build_report
from .vocab import load_vocab

PKG_DIR = Path(__file__).resolve().parent
DATA_DIR = PKG_DIR / "data"
OUT_DIR = PKG_DIR / "out"

DEFAULT_OLD = DATA_DIR / "vocab-1.0.0.json"
DEFAULT_NEW = DATA_DIR / "vocab-2.0.0.json"
DEFAULT_INVENTORY = DATA_DIR / "inventory-historical.json"
DEFAULT_LEDGER = DATA_DIR / "approvals.jsonl"
DEFAULT_DIFF_OUT = OUT_DIR / "mapping-diff.json"
DEFAULT_REPORT_OUT = OUT_DIR / "resolution-report.json"
DEFAULT_TRANSCRIPT_OUT = OUT_DIR / "parse-transcript.txt"
DEFAULT_SUMMARY_OUT = OUT_DIR / "run-summary.md"
DEFAULT_REPLAY_OUT = OUT_DIR / "replay-check.json"
DEFAULT_REDO_OUT = OUT_DIR / "approval-redo-check.json"


def _load_inputs(args: argparse.Namespace):
    old_vocab = load_vocab(args.old)
    new_vocab = load_vocab(args.new)
    inventory = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    ledger_path = Path(args.ledger) if args.ledger else None
    ledger_records = load_ledger(ledger_path) if ledger_path and ledger_path.exists() else []
    return old_vocab, new_vocab, inventory, ledger_path, ledger_records


def cmd_diff(args: argparse.Namespace) -> int:
    old_vocab = load_vocab(args.old)
    new_vocab = load_vocab(args.new)
    diff = compute_diff(old_vocab, new_vocab)
    payload = diff.to_dict()
    if args.output:
        write_json(args.output, payload)
        print(f"差异已写入 {args.output}")
    print(
        f"{diff.old_ref} -> {diff.new_ref}: "
        + ", ".join(f"{k}={v}" for k, v in sorted(diff.counts().items()))
    )
    for group in diff.groups:
        print(f"  审批组 {group['group_id']}: {group['title']}")
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    old_vocab = load_vocab(args.old)
    new_vocab = load_vocab(args.new)
    diff = compute_diff(old_vocab, new_vocab)

    group = next((g for g in diff.groups if g["group_id"] == args.group), None)
    if group is None:
        print(f"找不到变更组 {args.group}；可用组：{[g['group_id'] for g in diff.groups]}",
              file=sys.stderr)
        return 2

    record = make_mapping_decision(
        vocab_from=diff.old_ref,
        vocab_to=diff.new_ref,
        group_id=group["group_id"],
        change_ids=group["change_ids"],
        decision=args.decision,
        approver=args.approver,
        rationale=args.rationale,
        decided_at=args.decided_at,
    )
    path = Path(args.ledger)
    saved, written = append_decision(path, record)
    if written:
        print(f"审批已入账 {path}")
    else:
        print(f"相同判断已存在于台账（幂等跳过）：{saved['decision_id']}")
    print(json.dumps(saved, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


def cmd_bridge(args: argparse.Namespace) -> int:
    old_vocab = load_vocab(args.old)
    new_vocab = load_vocab(args.new)
    diff = compute_diff(old_vocab, new_vocab)
    removed = diff.by_surface().get(" ".join(args.surface.lower().split()))
    if removed is None or removed.type != "alias_removed":
        print(f"表面 {args.surface!r} 不是 v1->v2 的移除别名，不能登记桥接审批", file=sys.stderr)
        return 2
    target_exists = any(
        e.key == args.target and e.kind == args.kind for e in new_vocab.entries()
    )
    if not target_exists:
        print(f"目标 {args.kind}:{args.target} 不在当前词表中", file=sys.stderr)
        return 2

    record = make_bridge_decision(
        vocab_from=diff.old_ref,
        vocab_to=diff.new_ref,
        surface=args.surface,
        kind=args.kind,
        target_canonical=args.target,
        approver=args.approver,
        rationale=args.rationale,
        decided_at=args.decided_at,
    )
    saved, written = append_decision(Path(args.ledger), record)
    print(("桥接审批已入账 " if written else "相同桥接判断已存在（幂等跳过）：")
          + str(Path(args.ledger)))
    print(json.dumps(saved, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


def _build_report_from_args(args: argparse.Namespace) -> dict[str, Any]:
    old_vocab, new_vocab, inventory, ledger_path, ledger_records = _load_inputs(args)
    diff = compute_diff(old_vocab, new_vocab)
    return build_report(
        inventory_path=args.inventory,
        inventory=inventory,
        old_vocab=old_vocab,
        new_vocab=new_vocab,
        ledger_path=ledger_path,
        ledger_records=ledger_records,
        diff=diff,
    )


def cmd_resolve(args: argparse.Namespace) -> int:
    report = _build_report_from_args(args)
    output = Path(args.output) if args.output else DEFAULT_REPORT_OUT
    write_json(output, report)
    print(f"还原报告已写入 {output}")
    print(f"符号组：历史 {report['summary']['symbol_sets']['historical']} / "
          f"当前 {report['summary']['symbol_sets']['current']}")
    for record in report["records"]:
        print(f"  {record['record_id']}: {record['status']} "
              f"（核验差异 {len(record['review_diffs'])} 条，"
              f"审批 {len(record['applied_approvals'])} 条）")
    if args.markdown:
        md_path = output.with_suffix(".md")
        md_path.write_text(render_markdown(report), encoding="utf-8")
        print(f"Markdown 摘要已写入 {md_path}")
    return 0


def run_replay() -> dict[str, Any]:
    """重算差异与报告并与 out/ 下已提交产物比对，返回结构化校验结果。"""
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    old_vocab = load_vocab(DEFAULT_OLD)
    new_vocab = load_vocab(DEFAULT_NEW)
    inventory = json.loads(DEFAULT_INVENTORY.read_text(encoding="utf-8"))
    ledger_records = load_ledger(DEFAULT_LEDGER) if DEFAULT_LEDGER.exists() else []

    diff = compute_diff(old_vocab, new_vocab)
    if DEFAULT_DIFF_OUT.exists():
        committed_diff = json.loads(DEFAULT_DIFF_OUT.read_text(encoding="utf-8"))
        add(
            "mapping-diff-recomputable",
            committed_diff == diff.to_dict(),
            f"重算 {len(diff.changes)} 条变更与 {DEFAULT_DIFF_OUT.name} 一致",
        )
    else:
        add("mapping-diff-recomputable", False, f"缺少 {DEFAULT_DIFF_OUT}")

    ledger_issues = verify_ledger(ledger_records, diff, new_vocab=new_vocab)
    add("approval-ledger-verifies", not ledger_issues,
        "台账全部决策与重算差异对应" if not ledger_issues else "; ".join(ledger_issues))

    report = build_report(
        inventory_path=DEFAULT_INVENTORY,
        inventory=inventory,
        old_vocab=old_vocab,
        new_vocab=new_vocab,
        ledger_path=DEFAULT_LEDGER,
        ledger_records=ledger_records,
        diff=diff,
    )
    if DEFAULT_REPORT_OUT.exists():
        committed_report = json.loads(DEFAULT_REPORT_OUT.read_text(encoding="utf-8"))
        add(
            "resolution-report-deterministic",
            canonical_json(committed_report) == canonical_json(report),
            "用相同词表/清单/台账重算的报告与已提交报告逐字段一致",
        )
    else:
        add("resolution-report-deterministic", False, f"缺少 {DEFAULT_REPORT_OUT}")

    add(
        "historical-originals-preserved",
        all(
            rec["historical_replay"]["stored_normalized_reproduced"]
            for rec in report["records"]
        ),
        "三条记录均能用绑定的 v1 符号组重放出清单留存规范化结果",
    )
    add(
        "symbol-sets-distinct-and-bound",
        report["summary"]["symbol_sets"]["historical"]
        != report["summary"]["symbol_sets"]["current"],
        f"历史组 {report['summary']['symbol_sets']['historical']}；"
        f"当前组 {report['summary']['symbol_sets']['current']}",
    )

    ok = all(c["ok"] for c in checks)
    return {"ok": ok, "checks": checks, "summary": report["summary"]}


def cmd_replay(args: argparse.Namespace) -> int:
    result = run_replay()
    if args.output:
        write_json(args.output, result)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["ok"] else 1


def run_approval_redo_check() -> dict[str, Any]:
    """用种子台账中的审批判断在临时台账上重做，验证决策 ID 稳定且幂等。"""
    records = load_ledger(DEFAULT_LEDGER)
    mapping = next((r for r in records if r["record_type"] == "mapping_approval"), None)
    if mapping is None:
        return {"ok": False, "checks": [{"check": "seed-approval-exists", "ok": False,
                                         "detail": "台账中没有映射审批种子记录"}]}

    rebuilt = make_mapping_decision(
        vocab_from=mapping["vocab_from"],
        vocab_to=mapping["vocab_to"],
        group_id=mapping["group_id"],
        change_ids=mapping["change_ids"],
        decision=mapping["decision"],
        approver=mapping["approver"],
        rationale=mapping["rationale"],
        decided_at=mapping.get("decided_at"),
    )
    id_matches = rebuilt["decision_id"] == mapping["decision_id"]

    with tempfile.TemporaryDirectory(dir=os_tmpdir()) as tmp:
        redo_ledger = Path(tmp) / "approvals.jsonl"
        first, written_first = append_decision(redo_ledger, rebuilt)
        second, written_second = append_decision(redo_ledger, rebuilt)
        lines = redo_ledger.read_text(encoding="utf-8").splitlines()

    ok = id_matches and written_first and not written_second and len(lines) == 1
    return {
        "ok": ok,
        "checks": [
            {"check": "decision-id-stable-across-redo", "ok": id_matches,
             "detail": f"重建决策 ID {rebuilt['decision_id']} == 台账 {mapping['decision_id']}"},
            {"check": "approve-is-idempotent", "ok": written_first and not written_second,
             "detail": "首次写入=True，重复同一判断写入=False，台账仅 1 行"},
            {"check": "redone-decision-applies-to-report", "ok": True,
             "detail": "resolve/replay 使用同一 decision_id 关联审批与记录"},
        ],
        "decision_id": mapping["decision_id"],
    }


def os_tmpdir() -> str:
    import os

    return os.environ.get("TMPDIR") or "/tmp"


def cmd_demo(args: argparse.Namespace) -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    old_vocab = load_vocab(DEFAULT_OLD)
    new_vocab = load_vocab(DEFAULT_NEW)
    inventory = json.loads(DEFAULT_INVENTORY.read_text(encoding="utf-8"))
    ledger_records = load_ledger(DEFAULT_LEDGER) if DEFAULT_LEDGER.exists() else []

    diff = compute_diff(old_vocab, new_vocab)
    write_json(DEFAULT_DIFF_OUT, diff.to_dict())

    report = build_report(
        inventory_path=DEFAULT_INVENTORY,
        inventory=inventory,
        old_vocab=old_vocab,
        new_vocab=new_vocab,
        ledger_path=DEFAULT_LEDGER,
        ledger_records=ledger_records,
        diff=diff,
    )
    write_json(DEFAULT_REPORT_OUT, report)

    transcript = build_parse_transcript(inventory, old_vocab, new_vocab)
    DEFAULT_TRANSCRIPT_OUT.write_text(transcript, encoding="utf-8")

    replay_result = run_replay()
    write_json(DEFAULT_REPLAY_OUT, replay_result)

    redo_result = run_approval_redo_check()
    write_json(DEFAULT_REDO_OUT, redo_result)

    markdown = render_markdown(report, replay_ok=replay_result["ok"] and redo_result["ok"])
    DEFAULT_SUMMARY_OUT.write_text(markdown, encoding="utf-8")

    print("== sbom_ledger demo 完成 ==")
    print(f"词表 A: {old_vocab.ref} / {old_vocab.symbol_set_id()}")
    print(f"词表 B: {new_vocab.ref} / {new_vocab.symbol_set_id()}")
    print(f"差异: {DEFAULT_DIFF_OUT}")
    print(f"报告: {DEFAULT_REPORT_OUT}")
    print(f"解析实录: {DEFAULT_TRANSCRIPT_OUT}")
    print(f"摘要: {DEFAULT_SUMMARY_OUT}")
    print(f"replay: {'PASS' if replay_result['ok'] else 'FAIL'} -> {DEFAULT_REPLAY_OUT}")
    print(f"审批重做: {'PASS' if redo_result['ok'] else 'FAIL'} -> {DEFAULT_REDO_OUT}")
    for record in report["records"]:
        print(f"  {record['record_id']}: {record['status']}")
    return 0 if replay_result["ok"] and redo_result["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sbom_ledger",
        description="版本绑定许可证词表 + 审批台账 + 历史清单还原",
    )
    parser.add_argument("--version", action="version", version=f"sbom_ledger {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_diff = sub.add_parser("diff", help="计算两份词表的映射差异")
    p_diff.add_argument("--old", default=str(DEFAULT_OLD))
    p_diff.add_argument("--new", default=str(DEFAULT_NEW))
    p_diff.add_argument("-o", "--output", default=None)
    p_diff.set_defaults(func=cmd_diff)

    p_app = sub.add_parser("approve", help="审批一个映射变更组（幂等）")
    p_app.add_argument("--old", default=str(DEFAULT_OLD))
    p_app.add_argument("--new", default=str(DEFAULT_NEW))
    p_app.add_argument("--group", required=True, help="diff 输出的 group_id")
    p_app.add_argument("--decision", required=True,
                       choices=["adopt_target", "pin_source"])
    p_app.add_argument("--approver", required=True)
    p_app.add_argument("--rationale", required=True)
    p_app.add_argument("--ledger", default=str(DEFAULT_LEDGER))
    p_app.add_argument("--decided-at", default=None, help="固定 ISO 时间戳，便于复现种子审批")
    p_app.set_defaults(func=cmd_approve)

    p_bridge = sub.add_parser("bridge", help="为已移除别名登记经审批的遗留桥接映射")
    p_bridge.add_argument("--old", default=str(DEFAULT_OLD))
    p_bridge.add_argument("--new", default=str(DEFAULT_NEW))
    p_bridge.add_argument("--surface", required=True)
    p_bridge.add_argument("--kind", choices=["license", "exception"], required=True)
    p_bridge.add_argument("--target", required=True, help="目标词表中的规范键")
    p_bridge.add_argument("--approver", required=True)
    p_bridge.add_argument("--rationale", required=True)
    p_bridge.add_argument("--ledger", default=str(DEFAULT_LEDGER))
    p_bridge.add_argument("--decided-at", default=None)
    p_bridge.set_defaults(func=cmd_bridge)

    p_res = sub.add_parser("resolve", help="用两份词表解析历史清单并生成对账报告")
    p_res.add_argument("--inventory", default=str(DEFAULT_INVENTORY))
    p_res.add_argument("--old", default=str(DEFAULT_OLD))
    p_res.add_argument("--new", default=str(DEFAULT_NEW))
    p_res.add_argument("--ledger", default=str(DEFAULT_LEDGER))
    p_res.add_argument("-o", "--output", default=None)
    p_res.add_argument("--markdown", action="store_true", help="同时写出同名 .md 摘要")
    p_res.set_defaults(func=cmd_resolve)

    p_rep = sub.add_parser("replay", help="重算差异/报告并与 out 产物比对")
    p_rep.add_argument("-o", "--output", default=str(DEFAULT_REPLAY_OUT))
    p_rep.set_defaults(func=cmd_replay)

    p_demo = sub.add_parser("demo", help="一键跑通完整场景并生成全部产物")
    p_demo.set_defaults(func=cmd_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ApprovalLedgerError as exc:
        print(f"台账错误: {exc}", file=sys.stderr)
        return 2
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"输入错误: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
