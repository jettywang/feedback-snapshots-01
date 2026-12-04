"""Command line entry point for the release-gate duty prototype.

Examples (from the repository root):

    python -m release_gate.cli demo
    ./release_gate/run_demo.sh
    python -m release_gate.cli verify
"""

from __future__ import annotations

import argparse
import json
import sys
import types
from pathlib import Path
from typing import Sequence

from release_gate import engine, report, verify as verify_mod
from release_gate.model import (
    DECLARATION,
    EXCEPTION_KEY,
    LOCAL_KEY,
    NEW_EXCEPTION_APPROVAL_ID,
    GateRunResult,
    RecheckRecord,
    VocabEntry,
)
from release_gate.stores import (
    DEFAULT_CASE_DIR,
    DEFAULT_OUT_DIR,
    DEFAULT_STATE_DIR,
    CaseBundle,
    StateStore,
    write_json,
)
from release_gate.vocabulary import load_vocabulary


def _add_common_paths(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--case", default=str(DEFAULT_CASE_DIR), help="Case data directory")
    parser.add_argument("--state", default=str(DEFAULT_STATE_DIR), help="Mutable runtime state dir")
    parser.add_argument("--out", default=str(DEFAULT_OUT_DIR), help="Report output directory")


def _bundle(args: argparse.Namespace) -> tuple[CaseBundle, StateStore, Path]:
    case = CaseBundle(args.case)
    state = StateStore(args.state)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    return case, state, out


def _ensure_state(state: StateStore, case: CaseBundle) -> None:
    state.init_from_case(case, force=False)


def cmd_demo(args: argparse.Namespace) -> int:
    report_obj = engine.run_demo(args.case, args.state, args.out, reset=not args.keep_state)
    write_json(Path(args.out) / "demo-report.json", report_obj.to_dict())
    md_path = report.write_markdown_report(report_obj, args.out)
    print(report.render_terminal_report(report_obj))
    print(f"\n[written] {Path(args.out) / 'demo-report.json'}")
    print(f"[written] {md_path}")
    return 0


def cmd_init_state(args: argparse.Namespace) -> int:
    case = CaseBundle(args.case)
    state = StateStore(args.state)
    state.init_from_case(case, force=args.force)
    print(f"[init-state] case={args.case} state={args.state} force={args.force}")
    print(f"[init-state] company registry seed -> {state.registry_path}")
    print(f"[init-state] approval ledger seed  -> {state.approvals_path}")
    return 0


def cmd_vocab_show(args: argparse.Namespace) -> int:
    case = CaseBundle(args.case)
    state = StateStore(args.state)
    if args.vocab == "company-registry":
        _ensure_state(state, case)
        vocab = state.load_registry()
        source = str(state.registry_path)
    else:
        relative = "vocabulary/partner-vocab-2026-11.json"
        vocab = load_vocabulary(case.vocabulary_path(relative))
        source = relative
    print(f"[vocab-show] {vocab.vocab_id}@{vocab.version} source={source}")
    print(f"  fingerprint: {vocab.fingerprint}")
    for entry in vocab.entries:
        role = "EXCEPTION" if entry.is_exception else "LICENSE"
        aliases = f" aliases={list(entry.aliases)}" if entry.aliases else ""
        print(f"  - [{role}] {entry.key}{aliases}")
    if args.key:
        print(f"  lookup {args.key!r}: {'REGISTERED' if args.key in vocab.entry_keys() else 'UNKNOWN（缺词条）'}")
    return 0


def cmd_vocab_register(args: argparse.Namespace) -> int:
    case = CaseBundle(args.case)
    state = StateStore(args.state)
    _ensure_state(state, case)
    entry = VocabEntry(
        key=args.key,
        aliases=tuple(args.alias or ()),
        is_exception=(args.role == "exception"),
        note=args.note or "CLI 值班补登词条",
    )
    from release_gate.vocabulary import register_entry

    registry = state.load_registry()
    new_vocab = register_entry(registry, entry)
    state.save_registry(new_vocab)
    print(f"[vocab-register] {args.key} as {args.role}")
    print(f"  {registry.vocab_id}@{registry.version} ({registry.fingerprint[:25]}…)")
    print(f"  -> {new_vocab.vocab_id}@{new_vocab.version} ({new_vocab.fingerprint[:25]}…)")
    print(f"  parent fingerprint: {new_vocab.parent_fingerprint}")
    print("  注意：词表登记只让解析器识别标识，不授予任何 WITH 组合授权。")
    return 0


def cmd_gate_run(args: argparse.Namespace) -> int:
    case, state, _out = _bundle(args)
    _ensure_state(state, case)
    result = engine.run_gate(
        case,
        state,
        args.project,
        args.expression,
        round_label=args.round,
    )
    report.print_gate_run(result)
    print(f"[persisted] decision appended -> {state.decisions_path}")
    if args.strict_exit and not result.gate_passed:
        return 2
    return 0


def cmd_approval_grant(args: argparse.Namespace) -> int:
    case, state, _out = _bundle(args)
    _ensure_state(state, case)
    approval = engine.grant_exception_approval(
        case,
        state,
        project_id=args.project,
        declaration=args.expression,
        approval_id=args.approval_id,
        granted_by=args.by,
    )
    print("=" * 92)
    print("[approval-grant] 已打开一项项目级例外批准（写入授权台账，与词表分库保存）")
    for field in (
        "approval_id",
        "project_id",
        "grant_kind",
        "expression",
        "canonical_expression",
        "license_key",
        "exception_key",
        "granted_at",
        "granted_by",
        "status",
        "vocab_version_at_grant",
        "vocab_fingerprint_at_grant",
        "scope_note",
    ):
        print(f"  {field}: {getattr(approval, field)}")
    print(f"[persisted] {state.approvals_path}")
    return 0


def cmd_recheck(args: argparse.Namespace) -> int:
    case, state, _out = _bundle(args)
    _ensure_state(state, case)
    records = engine.recheck_all(case, state)
    for record in records:
        report.print_recheck(record)
    print(f"[persisted] recheck records -> {state.rechecks_path} ({len(records)} 条)")
    return 0


def _dashboard_namespace(case: CaseBundle, state: StateStore):
    decisions = state.load_decisions()
    runs = [GateRunResult.from_dict(item) for item in decisions]
    rechecks = [RecheckRecord(**item) for item in state.load_rechecks()]
    taxonomy = engine.taxonomy_probes(case, state)
    return types.SimpleNamespace(
        declaration=DECLARATION,
        runs=runs,
        rechecks=rechecks,
        taxonomy=taxonomy,
    )


def cmd_dashboard(args: argparse.Namespace) -> int:
    case, state, out = _bundle(args)
    _ensure_state(state, case)
    dashboard = _dashboard_namespace(case, state)
    text = report.render_dashboard(dashboard)
    print(text)
    rows = report.dashboard_rows(dashboard)
    write_json(out / "dashboard.json", {"headers": report.DASHBOARD_HEADERS, "rows": rows})
    (out / "dashboard.md").write_text(
        "# 值班发布门禁看板\n\n```\n" + text + "\n```\n", encoding="utf-8"
    )
    print(f"\n[written] {out / 'dashboard.json'}")
    print(f"[written] {out / 'dashboard.md'}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    """Assemble the consolidated demo-report from an already-run staged state."""
    case, state, out = _bundle(args)
    _ensure_state(state, case)
    decisions = state.load_decisions()
    runs = [GateRunResult.from_dict(item) for item in decisions]
    rechecks = [RecheckRecord(**item) for item in state.load_rechecks()]
    approvals = state.load_approvals()
    taxonomy = engine.taxonomy_probes(case, state)

    seed_vocab = load_vocabulary(case.company_seed_path())
    registry = state.load_registry()
    report_obj = engine.ScenarioReport(
        question_id="FB-20261205-WORK-58481",
        generated_at=engine.now_iso(),
        environment=engine.environment_info(),
        declaration=DECLARATION,
        plain_declaration=LOCAL_KEY,
        local_key=LOCAL_KEY,
        exception_key=EXCEPTION_KEY,
        baseline_vocab={
            "vocab_id": seed_vocab.vocab_id,
            "version": seed_vocab.version,
            "fingerprint": seed_vocab.fingerprint,
            "entry_count": len(seed_vocab.entries),
            "local_key_registered": LOCAL_KEY in seed_vocab.entry_keys(),
        },
        registry_after={
            "vocab_id": registry.vocab_id,
            "version": registry.version,
            "fingerprint": registry.fingerprint,
            "parent_fingerprint": registry.parent_fingerprint,
            "entry_count": len(registry.entries),
            "local_key_registered": LOCAL_KEY in registry.entry_keys(),
        },
        runs=runs,
        rechecks=rechecks,
        approvals=approvals,
        taxonomy=taxonomy,
    )
    write_json(out / "demo-report.json", report_obj.to_dict())
    md_path = report.write_markdown_report(report_obj, out)
    print(f"[report] consolidated report assembled from {len(runs)} decisions, "
          f"{len(rechecks)} rechecks, {len(approvals)} approvals")
    print(f"[written] {out / 'demo-report.json'}")
    print(f"[written] {md_path}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    result = verify_mod.run_verification(
        case_dir=args.case,
        work_dir=args.work_dir or None,
        out_dir=args.out,
    )
    print(verify_mod.format_verification(result))
    print(f"[written] {Path(args.out) / 'verification.json'}")
    return 0 if result["all_passed"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="release_gate",
        description="发布门禁值班原型：区分缺词条、组合未获准与旧批准延续（FB-20261205-WORK-58481）",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="一条命令跑完整个演练并生成报告")
    _add_common_paths(p_demo)
    p_demo.add_argument("--keep-state", action="store_true", help="不重置 state 目录")
    p_demo.set_defaults(func=cmd_demo)

    p_init = sub.add_parser("init-state", help="从 case_data 播种运行时状态")
    _add_common_paths(p_init)
    p_init.add_argument("--force", action="store_true", help="清空并重新播种")
    p_init.set_defaults(func=cmd_init_state)

    p_vshow = sub.add_parser("vocab-show", help="查看词表词条/指纹，或查询某个标识")
    _add_common_paths(p_vshow)
    p_vshow.add_argument("--vocab", choices=["company-registry", "partner"], default="company-registry")
    p_vshow.add_argument("--key", default=None)
    p_vshow.set_defaults(func=cmd_vocab_show)

    p_vreg = sub.add_parser("vocab-register", help="向公司登记词表登记一个词条并升版本")
    _add_common_paths(p_vreg)
    p_vreg.add_argument("--key", required=True)
    p_vreg.add_argument("--role", choices=["license", "exception"], default="license")
    p_vreg.add_argument("--alias", action="append", default=[])
    p_vreg.add_argument("--note", default=None)
    p_vreg.set_defaults(func=cmd_vocab_register)

    p_gate = sub.add_parser("gate-run", help="按指定项目的实际门禁执行一次声明")
    _add_common_paths(p_gate)
    p_gate.add_argument("--project", required=True)
    p_gate.add_argument("--expression", default=DECLARATION)
    p_gate.add_argument("--round", default="r1")
    p_gate.add_argument("--strict-exit", action="store_true", help="BLOCK 时以退出码 2 结束")
    p_gate.set_defaults(func=cmd_gate_run)

    p_appr = sub.add_parser("approval-grant", help="打开一项项目级例外批准并写入台账")
    _add_common_paths(p_appr)
    p_appr.add_argument("--project", default="internal-acme")
    p_appr.add_argument("--expression", default=DECLARATION)
    p_appr.add_argument("--approval-id", default=NEW_EXCEPTION_APPROVAL_ID)
    p_appr.add_argument("--by", default="release-duty-oncall")
    p_appr.set_defaults(func=cmd_approval_grant)

    p_recheck = sub.add_parser("recheck", help="用当前词表版本复核上一份结论与旧批准")
    _add_common_paths(p_recheck)
    p_recheck.set_defaults(func=cmd_recheck)

    p_dash = sub.add_parser("dashboard", help="汇总值班看板并写 dashboard 产物")
    _add_common_paths(p_dash)
    p_dash.set_defaults(func=cmd_dashboard)

    p_report = sub.add_parser("report", help="从已落盘状态汇总 demo-report.json/md")
    _add_common_paths(p_report)
    p_report.set_defaults(func=cmd_report)

    p_verify = sub.add_parser("verify", help="独立校验：重放场景并核对硬编码预期与库契约")
    _add_common_paths(p_verify)
    p_verify.add_argument("--work-dir", default=None)
    p_verify.set_defaults(func=cmd_verify)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
