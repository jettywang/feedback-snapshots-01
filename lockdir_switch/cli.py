"""命令行入口：preflight / migrate / status / probe / holder。"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path
from typing import Sequence

from . import EXIT_ERROR
from .config import MigrationConfig, build_config, parse_mode
from .engine import run_migrate, run_preflight, run_status
from .inspect import probe_marker
from .model import to_jsonable
from .report import render_human, render_json
from .state import StateError


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", help="JSON 配置文件路径；CLI 参数覆盖文件中的同名项")
    parser.add_argument("--lock-dir", help="文件锁目录（实际目录，会核对其所有权与权限）")
    parser.add_argument("--service-account", help="收窄目标服务账号名（需能在系统中解析，如 svc-lock）")
    parser.add_argument("--service-group", help="目标组名；缺省取服务账号主组")
    parser.add_argument("--dir-mode", type=parse_mode, default=None, help="目录目标权限，八进制如 0750（默认 0750）")
    parser.add_argument("--file-mode", type=parse_mode, default=None, help="标记文件目标权限，八进制如 0640（默认 0640）")
    parser.add_argument(
        "--grace-seconds",
        type=int,
        default=None,
        help="兼容历史持有者的时间窗口秒数（默认 3600），可按值班安排配置",
    )
    parser.add_argument("--poll-interval", type=float, default=None, help="--wait 轮询间隔秒（默认 1.0）")
    parser.add_argument("--state-path", default=None, help="迁移检查点 JSON 路径（默认锁目录同级隐藏文件）")
    parser.add_argument("--marker-glob", action="append", default=None, help="标记文件 glob，可重复（默认 *.lock, *.lck）")
    parser.add_argument("--marker", action="append", default=None, help="额外标记文件路径，可重复")
    parser.add_argument("--allow-active-holders", action="store_true", help="即使仍有活跃锁也强制执行（不推荐）")
    parser.add_argument("--inject-fault", choices=["perm-error"], default=None, help="演练故障注入：权限设置报错")
    parser.add_argument("--json", action="store_true", help="输出机器可读 JSON")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lockdir-switch",
        description="文件锁目录从共享权限收窄到服务账号：本地只读预检 + 可续跑迁移演练",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser("preflight", help="只读核对目录/标记所有权与持有状态，列出影响与切换时间判断")
    _add_common(p_pre)

    p_mig = sub.add_parser("migrate", help="执行权限收窄（带检查点，中断后同检查续跑）")
    _add_common(p_mig)
    p_mig.add_argument("--wait", action="store_true", help="轮询等待旧锁释放/兼容窗口结束后再执行")
    p_mig.add_argument("--dry-run", action="store_true", help="只输出计划与结论，不写状态、不改权限")

    p_status = sub.add_parser("status", help="读取检查点并重新核对读回权限与持有状态")
    _add_common(p_status)

    p_probe = sub.add_parser("probe", help="对单个锁文件做一次 filelock 非阻塞探测")
    p_probe.add_argument("--lock-file", required=True)
    p_probe.add_argument("--json", action="store_true")

    p_holder = sub.add_parser("holder", help="演练用历史持有者：持有 filelock 直到收到 SIGTERM 或到时")
    p_holder.add_argument("--lock-file", required=True)
    p_holder.add_argument("--hold-seconds", type=float, default=30.0)

    return parser


def _emit(envelope: dict, *, as_json: bool, human: str) -> None:
    if as_json:
        print(render_json(envelope))
    else:
        print(human)


def _cmd_preflight(args: argparse.Namespace, config: MigrationConfig) -> int:
    report, decision = run_preflight(config)
    envelope = {
        "command": "preflight",
        "ok": decision.exit_code == 0,
        "config": config.to_dict(),
        "report": to_jsonable(report),
        "decision": to_jsonable(decision),
    }
    human = render_human("preflight（只读）", report, decision)
    _emit(envelope, as_json=args.json, human=human)
    return decision.exit_code


def _cmd_status(args: argparse.Namespace, config: MigrationConfig) -> int:
    report, decision, state = run_status(config)
    envelope = {
        "command": "status",
        "ok": decision.exit_code == 0,
        "config": config.to_dict(),
        "report": to_jsonable(report),
        "decision": to_jsonable(decision),
        "state": state.to_dict() if state is not None else None,
    }
    human = render_human("status（检查点 + 最新读回）", report, decision, state=state.to_dict() if state else None)
    _emit(envelope, as_json=args.json, human=human)
    return decision.exit_code


def _cmd_migrate(args: argparse.Namespace, config: MigrationConfig) -> int:
    def on_poll(report, decision) -> None:  # noqa: ANN001
        if not args.json:
            grace = decision.grace
            remain = f"剩余 {grace.remaining_seconds:.0f}s" if grace and grace.remaining_seconds is not None else ""
            print(
                f"[wait {time.strftime('%H:%M:%S')}] 仍有旧锁 {report.held_markers} "
                f"pids={report.holder_pids} {decision.verdict} {remain}",
                file=sys.stderr,
                flush=True,
            )

    envelope = run_migrate(config, wait=args.wait, dry_run=args.dry_run, on_poll=on_poll)
    decision_dict = envelope["decision"]
    result = envelope["result"]
    report = envelope["report"]
    decision = _decision_from_dict(decision_dict)

    envelope["ok"] = bool(result.get("completed")) or (
        bool(args.dry_run) and decision.exit_code == 0
    )
    human = render_human(
        "migrate --dry-run（演练计划）" if args.dry_run else "migrate（执行收窄）",
        _report_from_dict(report),
        decision,
        state=envelope.get("state"),
        result=result,
        plan=envelope.get("plan"),
    )
    _emit(envelope, as_json=args.json, human=human)

    if args.dry_run:
        return decision.exit_code
    if result.get("completed"):
        return 0
    if result.get("permission_error") or decision.verdict == "PERMISSION_FAILED":
        return 3
    return decision.exit_code if decision.exit_code in (2, 3) else EXIT_ERROR


def _cmd_probe(args: argparse.Namespace) -> int:
    path = Path(args.lock_file)
    hold_state, error, pids, detail = probe_marker(path)
    payload = {
        "command": "probe",
        "lock_file": str(path),
        "hold_state": hold_state,
        "holder_pids": pids,
        "holder_detail": detail,
        "probe_error": error,
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"{path}: {hold_state} pids={pids or '-'} {error or ''}".rstrip())
    return {"free": 0, "held": 2, "unknown": 4}.get(hold_state, EXIT_ERROR)


def _cmd_holder(args: argparse.Namespace) -> int:
    import filelock

    path = Path(args.lock_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = filelock.FileLock(str(path), timeout=-1)
    stop = {"signaled": False}

    def _handle_signal(signum, frame) -> None:  # noqa: ANN001
        stop["signaled"] = True

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    lock.acquire()
    print(f"HOLDER_READY pid={os.getpid()} lock={path}", flush=True)
    deadline = time.monotonic() + float(args.hold_seconds)
    try:
        while not stop["signaled"] and time.monotonic() < deadline:
            time.sleep(0.2)
    finally:
        try:
            lock.release()
        except Exception:  # noqa: BLE001
            pass
    reason = "signal" if stop["signaled"] else "hold-timeout"
    print(f"HOLDER_RELEASED pid={os.getpid()} reason={reason}", flush=True)
    return 0


def _decision_from_dict(data: dict):
    from .model import Decision, GraceInfo

    grace_data = data.get("grace")
    grace = GraceInfo(**grace_data) if grace_data else None
    return Decision(
        verdict=data["verdict"],
        exit_code=data["exit_code"],
        can_apply=data["can_apply"],
        reasons=data.get("reasons", []),
        next_action=data.get("next_action", ""),
        completion_hint=data.get("completion_hint", ""),
        grace=grace,
    )


def _report_from_dict(data: dict):
    from .inspect import InspectionReport
    from .model import MarkerFact, PathFact, PrincipalInfo

    def principal(raw):
        return PrincipalInfo(**raw) if raw else None

    markers = [
        MarkerFact(
            name=m["name"],
            path=m["path"],
            fact=PathFact(**m["fact"]),
            hold_state=m["hold_state"],
            holder_pids=m.get("holder_pids", []),
            holder_detail=m.get("holder_detail"),
            probe_error=m.get("probe_error"),
        )
        for m in data.get("markers", [])
    ]
    return InspectionReport(
        generated_at=data["generated_at"],
        lock_dir=data["lock_dir"],
        lock_dir_fact=PathFact(**data["lock_dir_fact"]),
        markers=markers,
        service_account=principal(data.get("service_account")),
        service_group=principal(data.get("service_group")),
        current_principal=principal(data.get("current_principal")),
        target_dir_mode_octal=data.get("target_dir_mode_octal", "0750"),
        target_file_mode_octal=data.get("target_file_mode_octal", "0640"),
        marker_globs=data.get("marker_globs", []),
        held_markers=data.get("held_markers", []),
        holder_pids=data.get("holder_pids", []),
        capability=data.get("capability", {}),
        impact=data.get("impact", []),
        notes=data.get("notes", []),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "holder":
            return _cmd_holder(args)
        if args.command == "probe":
            return _cmd_probe(args)

        config = build_config(args)
        if args.command == "preflight":
            return _cmd_preflight(args, config)
        if args.command == "status":
            return _cmd_status(args, config)
        if args.command == "migrate":
            return _cmd_migrate(args, config)
        parser.error(f"未知子命令: {args.command}")
    except StateError as exc:
        print(f"错误: 检查点状态不可用：{exc}", file=sys.stderr)
        return EXIT_ERROR
    except ValueError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\n中断：可使用同一 --state-path 重跑 migrate，将按读回继续。", file=sys.stderr)
        return 130
    except ImportError as exc:
        print(f"错误: 缺少依赖 filelock（{exc}）。请在环境中 `pip install filelock`。", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
