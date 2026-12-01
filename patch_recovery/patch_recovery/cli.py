"""Command line entry point for the patch-baseline recovery toolkit.

Subcommands:
  drill  Run the fixed-manifest, recording-uninstaller three-scenario drill.
  scan   Reconcile a real Pipfile.lock + a real interpreter + source evidence
         and print the identity-aware item report (read-only).
  plan   Build the gated recovery plan for a real environment (dry-run only;
         execution against real hosts follows the runbook commands).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .approval import ApprovalRegistry, load_lock_basis
from .inventory import scan_python_interpreter
from .model import canonical_name
from .reconcile import (
    annotate_duplicates,
    build_recovery_plan,
    classify_dist,
    load_pending_intents,
)
from .recovery import run_recovery
from .uninstaller import SubprocessUninstaller
from .report import render_markdown

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LOCK = REPO_ROOT / "Pipfile.lock"
DEFAULT_MANIFEST = Path(__file__).resolve().parent.parent / "manifest.json"


def _load_registry(path: str | None) -> ApprovalRegistry:
    if not path:
        return ApprovalRegistry([], set())
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and "approvals" in data:
        return ApprovalRegistry.from_manifest(data)
    approvals = []
    from .model import Approval

    for item in data:
        approvals.append(
            Approval(
                approval_id=item["approval_id"],
                name=item["name"],
                canonical=canonical_name(item["name"]),
                version=item["version"],
                source_id=item["source_id"],
                source_kind=item.get("source_kind", "index"),
                source_url=item.get("source_url"),
                artifact=item.get("artifact"),
                sha256=item.get("sha256"),
                lock_section=item.get("lock_section"),
            )
        )
    return ApprovalRegistry(approvals, set())


def _build_scan_report(args: argparse.Namespace) -> dict[str, Any]:
    lock = load_lock_basis(args.lock) if Path(args.lock).exists() else None
    registry = _load_registry(args.approvals)
    inventory = scan_python_interpreter(args.python, env_id=args.env_id or "real-interpreter")
    classifications = [classify_dist(dist, lock, registry) for dist in inventory.dists]
    annotate_duplicates(inventory, classifications)
    rows = [item.to_row() for item in classifications]
    counts: dict[str, int] = {}
    decisions: dict[str, int] = {}
    for row in rows:
        counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
        decisions[row["decision"]] = decisions.get(row["decision"], 0) + 1
    return {
        "tool": "patch_recovery.scan",
        "ok": True,
        "lock_path": str(args.lock) if lock else None,
        "interpreter": inventory.env.to_dict(),
        "verdict_counts": counts,
        "decision_counts": decisions,
        "items": rows,
        "note": "read-only scan; no uninstall is performed",
    }


def cmd_scan(args: argparse.Namespace) -> int:
    report = _build_scan_report(args)
    if args.format == "json":
        output = json.dumps(report, ensure_ascii=False, indent=2, default=str)
    else:
        lines = [
            "# 真实环境身份核对扫描",
            "",
            f"- 解释器：`{report['interpreter']['python_executable']}` "
            f"({report['interpreter']['python_version']}) prefix `{report['interpreter']['prefix']}`",
            f"- 锁文件：`{report['lock_path']}`",
            f"- 判定计数：{json.dumps(report['verdict_counts'], ensure_ascii=False)}",
            f"- 处置计数：{json.dumps(report['decision_counts'], ensure_ascii=False)}",
            "",
            "| 环境 | 名称 | 版本 | 来源身份 | 判定 | 处置 | 原因 |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for row in report["items"]:
            source = row["source"] or {}
            identity = f"{source.get('source_id') or source.get('url') or '未知'} sha={str(source.get('sha256'))[:12]}"
            reasons = "；".join(row["reasons"])[:160]
            lines.append(
                f"| `{row['env_id']}` | `{row['canonical_name']}` | {row['observed_version']} "
                f"| {identity} | `{row['verdict']}` | `{row['decision']}` | {reasons} |"
            )
        output = "\n".join(lines) + "\n"
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
        print(f"written: {args.out}")
    else:
        print(output)
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    lock = load_lock_basis(args.lock) if Path(args.lock).exists() else None
    registry = _load_registry(args.approvals)
    inventory = scan_python_interpreter(args.python, env_id=args.env_id or "real-interpreter")
    pending = load_pending_intents(args.journal) if args.journal else None
    plan = build_recovery_plan(inventory, lock, registry, pending_intents=pending)
    payload = plan.to_dict()
    payload["dry_run"] = True
    payload["warning"] = (
        "plan only; this CLI never uninstalls against a real interpreter. "
        "Review argv and execute via the runbook commands or the gated API."
    )
    output = json.dumps(payload, ensure_ascii=False, indent=2, default=str)
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
        print(f"written: {args.out}")
    else:
        print(output)
    return 0 if not plan.blocked else 2


def cmd_recover(args: argparse.Namespace) -> int:
    """Identity-gated recovery against a real interpreter.

    Defaults to dry-run (prints the gated plan and the exact argv).  Pass
    ``--execute --confirm-i-understand`` to run the same last-moment-guarded
    path with :class:`SubprocessUninstaller` against ``--python``.
    """
    lock = load_lock_basis(args.lock) if Path(args.lock).exists() else None
    registry = _load_registry(args.approvals)
    inventory = scan_python_interpreter(args.python, env_id=args.env_id or "real-interpreter")
    pending = load_pending_intents(args.journal) if args.journal else None
    plan = build_recovery_plan(inventory, lock, registry, pending_intents=pending)

    if plan.blocked and not args.force:
        payload = {
            "blocked": True,
            "reason": "journal target environment does not match the scanned interpreter",
            "plan": plan.to_dict(),
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
        return 2

    if not args.execute:
        from .recovery import execute_plan

        outcome = execute_plan(plan, inventory, None, lock, registry, dry_run=True)
        payload = {
            "dry_run": True,
            "target_python": args.python,
            "plan": plan.to_dict(),
            "records": [record.to_dict() for record in outcome.records],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
        return 0

    if not args.confirm_i_understand:
        print(
            "Refusing to execute: pass --execute --confirm-i-understand after reviewing "
            "the dry-run plan and confirming --python is the release target venv.",
            file=sys.stderr,
        )
        return 3

    uninstaller = SubprocessUninstaller()
    outcome = run_recovery(
        plan,
        inventory,
        uninstaller,
        lock,
        registry,
        dry_run=False,
        rescan=lambda: scan_python_interpreter(args.python, env_id=args.env_id or "real-interpreter"),
        force=args.force,
    )
    if outcome is None:
        print(json.dumps({"blocked": True, "plan": plan.to_dict()}, ensure_ascii=False, indent=2))
        return 2
    failed = [record for record in outcome.records if record.status == "failed"]
    payload = {
        "dry_run": False,
        "target_python": args.python,
        "records": [record.to_dict() for record in outcome.records],
        "uninstall_argv_calls": [request.argv for request in uninstaller.calls],
        "post_verdicts": [
            {"canonical_name": item.dist.canonical, "verdict": item.verdict,
             "decision": item.decision}
            for item in outcome.post_classifications
        ],
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
    return 1 if failed else 0


def cmd_drill(_args: argparse.Namespace) -> int:
    from .drill import main as drill_main

    return drill_main([])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="patch_recovery",
        description="Identity-aware recovery for interrupted pipenv clean / patch baseline.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_drill = sub.add_parser("drill", help="run the fixed-manifest three-scenario drill")
    p_drill.set_defaults(func=cmd_drill)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--lock", default=str(DEFAULT_LOCK), help="Pipfile.lock path")
    common.add_argument("--python", default=sys.executable, help="target interpreter executable")
    common.add_argument("--approvals", default=None,
                        help="approval registry JSON or the drill manifest.json")
    common.add_argument("--env-id", default=None, help="label for the scanned environment")

    p_scan = sub.add_parser("scan", parents=[common], help="read-only three-basis scan")
    p_scan.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p_scan.add_argument("--out", default=None, help="write output to file instead of stdout")
    p_scan.set_defaults(func=cmd_scan)

    p_plan = sub.add_parser("plan", parents=[common], help="build gated recovery plan (dry-run)")
    p_plan.add_argument("--journal", default=None, help="recording uninstaller JSONL journal")
    p_plan.add_argument("--out", default=None)
    p_plan.set_defaults(func=cmd_plan)

    p_recover = sub.add_parser(
        "recover", parents=[common],
        help="gated recovery for a real interpreter (dry-run by default)",
    )
    p_recover.add_argument("--journal", default=None, help="recording uninstaller JSONL journal")
    p_recover.add_argument("--execute", action="store_true", help="really run uninstall argv")
    p_recover.add_argument(
        "--confirm-i-understand", action="store_true",
        help="required together with --execute",
    )
    p_recover.add_argument("--force", action="store_true", help="override environment block")
    p_recover.set_defaults(func=cmd_recover)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
