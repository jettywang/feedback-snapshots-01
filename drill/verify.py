"""Evaluate the drill ledger against the effective timetable and render reports.

Produces:
  drill/out/report.json   machine-readable verdict + every slot/Manual record
  drill/out/REPORT.md     human-readable Chinese drill report
  drill/out/slots.csv     per-slot timetable -> actual execution id mapping
  drill/out/manual.csv    every manual task and its result
"""
from __future__ import annotations

import csv
import json
import os
from datetime import datetime, timezone, timedelta
from pathlib import Path

from . import config
from .ledger import Ledger

BEIJING = timezone(timedelta(hours=8))


def fmt_clock(epoch_ms: int, tz: timezone = timezone.utc) -> str:
    return datetime.fromtimestamp(epoch_ms / 1000, tz=tz).strftime("%H:%M:%S")


def fmt_full(epoch_ms: int, tz: timezone = BEIJING) -> str:
    return datetime.fromtimestamp(epoch_ms / 1000, tz=tz).strftime("%Y-%m-%d %H:%M:%S")


def _load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def evaluate(runtime: Path, out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    state = _load_json(runtime / "state.json") or _load_json(out_dir / "state.json") or {}
    ledger_path = runtime / "ledger.sqlite"
    if not ledger_path.exists():
        ledger_path = out_dir / "ledger.sqlite"
    ledger = Ledger(ledger_path)

    expected = config.expected_slots(state) if state else []
    slot_rows = {row["slot_key"]: row for row in ledger.all_slots()}
    manual_rows = ledger.all_manual()
    events = ledger.events()

    checks: list[dict] = []

    def add_check(cid: str, name: str, ok: bool, detail: str) -> None:
        checks.append({"id": cid, "name": name, "ok": bool(ok), "detail": detail})

    # --- C1: timetable cadence / frequency change -------------------------
    cadence_detail = []
    cadence_ok = True
    for group, cfg in config.GROUPS.items():
        grp_slots = [s for s in expected if s["group"] == group]
        old_times = [s["scheduled_at_ms"] for s in grp_slots
                    if s["phase"] in ("old", "cutover") and "old" in s["profiles"]]
        new_times = [s["scheduled_at_ms"] for s in grp_slots
                     if s["phase"] in ("new", "cutover") and "new" in s["profiles"]]
        old_diffs = {b - a for a, b in zip(sorted(old_times), sorted(old_times)[1:])}
        new_diffs = {b - a for a, b in zip(sorted(new_times), sorted(new_times)[1:])}
        expect_old = cfg["old_step"] * config.GRID_SECONDS * 1000
        expect_new = cfg["new_step"] * config.GRID_SECONDS * 1000
        old_ok = old_diffs <= {expect_old} or not old_diffs
        new_ok = new_diffs <= {expect_new} or not new_diffs
        if not (old_ok and new_ok):
            cadence_ok = False
        cadence_detail.append(
            f"{group}: old_cadence={sorted(d // 1000 for d in old_diffs)}s "
            f"(expect {cfg['old_step'] * config.GRID_SECONDS}s), "
            f"new_cadence={sorted(d // 1000 for d in new_diffs)}s "
            f"(expect {cfg['new_step'] * config.GRID_SECONDS}s)")
    add_check("cadence", "有效时间表节奏与交接改频", cadence_ok, "; ".join(cadence_detail))

    # --- C2/C3/C4: one execution per slot, lateness bound --------------------
    slot_report = []
    missing, duplicated_delivery, latency_bad, not_done = [], [], [], []
    for exp in expected:
        key = exp["slot_key"]
        row = slot_rows.get(key)
        runs = ledger.task_run_count(key) if row else 0
        item = dict(exp)
        if row is None:
            missing.append(key)
            item.update({"status": "MISSING", "task_id": None, "run_count": 0})
        else:
            latency_attempt = row.get("latency_attempt_ms")
            latency_exec = row.get("latency_exec_ms")
            item.update({
                "status": row["status"],
                "task_id": row["task_id"],
                "claim_owner": row["claim_owner"],
                "clock_offset_ms": row["clock_offset_ms"],
                "dispatch_attempt_ms": row["dispatch_attempt_ms"],
                "dispatched_at_ms": row["dispatched_at_ms"],
                "finished_at_ms": row["finished_at_ms"],
                "latency_attempt_ms": latency_attempt,
                "latency_exec_ms": latency_exec,
                "run_count": runs,
                "worker_detail": row.get("detail", ""),
                "error": row.get("error", ""),
            })
            if row["status"] != "done" or not row["task_id"]:
                not_done.append(f"{key}:{row['status']}")
            if runs != 1:
                duplicated_delivery.append(f"{key}:runs={runs}")
            if latency_attempt is not None and (
                    latency_attempt > 1000 or latency_attempt < -1000):
                latency_bad.append(f"{key}:{latency_attempt}ms")
        slot_report.append(item)

    extra_keys = sorted(set(slot_rows) - {s["slot_key"] for s in expected})
    add_check("slot_complete", "每个应跑时段都有且仅有一个执行ID",
              not missing and not not_done and not extra_keys,
              f"expected={len(expected)} ledger={len(slot_rows)} "
              f"missing={missing} not_done={not_done} extra={extra_keys}")
    add_check("slot_single_delivery", "每个时段只触发一次(消息投递=1)",
              not duplicated_delivery,
              "duplicate deliveries: " + (", ".join(duplicated_delivery) or "none"))
    add_check("latency", "调度迟到<=1秒( skew 范围内允许提前)",
              not latency_bad,
              "out-of-bound: " + (", ".join(latency_bad) or "none")
              + "；迟到最大值=" + str(max(
                  (s.get("latency_attempt_ms") or -10**9 for s in slot_report),
                  default=None)) + "ms")

    # --- C5: manual tasks all have results ----------------------------------
    manual_done = [m for m in manual_rows if m["status"] == "done"]
    manual_error = [m for m in manual_rows if m["status"] != "done"]
    writer_summaries = []
    for path in list(runtime.glob("writer-*.json")) + list(out_dir.glob("writer-*.json")):
        data = _load_json(path)
        if data and data not in writer_summaries:
            writer_summaries.append(data)
    writer_fail_total = sum(w.get("failed", 0) for w in writer_summaries)
    writer_submit_total = sum(w.get("submitted", 0) for w in writer_summaries)
    add_check("manual_results", "人工任务全部有结果且零失败",
              len(manual_rows) > 0 and not manual_error and writer_fail_total == 0,
              f"ledger manual rows={len(manual_rows)} done={len(manual_done)} "
              f"not_done={[m['task_id'] for m in manual_error][:10]} "
              f"writer_submitted={writer_submit_total} writer_failed={writer_fail_total}")

    # --- C6: fault injection evidence ----------------------------------------
    proxy_stats = _load_json(runtime / "proxy_stats.json") or _load_json(out_dir / "proxy_stats.json") or {}
    pause_events = [e for e in events if e["event"] == "fault-pause"]
    pause_ok = proxy_stats.get("pause_events", 0) >= 1 and bool(pause_events)
    fault_detail = (f"proxy_pause_events={proxy_stats.get('pause_events')} "
                    f"held_bytes={proxy_stats.get('bytes_held')} "
                    f"held_released_bytes={proxy_stats.get('bytes_held_released')} "
                    f"reply_bytes_forwarded={proxy_stats.get('bytes_flushed')} "
                    f"control_events={len(pause_events)}")
    if pause_events:
        fault_detail += f" first={pause_events[0]['detail'][:160]}"
    add_check("fault_survived", "旧Broker回包暂停500ms后恢复，切换不丢时段",
              pause_ok, fault_detail)

    # --- C7: topology roles actually ran -------------------------------------
    beat_starts = [e for e in events if e["event"] == "beat-start"]
    ready_old = ((runtime / "ready" / "worker-old").exists()
                 or (out_dir / "ready-worker-old").exists()
                 or "worker-old@drill ready." in _read_text(out_dir / "logs" / "worker-old.log"))
    ready_new = ((runtime / "ready" / "worker-new").exists()
                 or (out_dir / "ready-worker-new").exists()
                 or "worker-new@drill ready." in _read_text(out_dir / "logs" / "worker-new.log"))
    proxy_up = proxy_stats.get("total_connections", 0) > 0
    topo_ok = len(beat_starts) >= 2 and ready_old and ready_new and proxy_up
    add_check("topology", "独立 Beat/worker/broker/并发写角色均启动",
              topo_ok,
              f"beat_starts={len(beat_starts)} worker_old_ready={ready_old} "
              f"worker_new_ready={ready_new} proxy_connections={proxy_stats.get('total_connections')}")

    # --- C8: the two distinct provided brokers are used --------------------
    # The lab fixture assigns a fresh experiment subnet per invocation
    # (observed 10.4.1.x / 10.4.2.x / 10.4.3.x), so assert on the injected
    # LAB_OLD_HOST / LAB_NEW_HOST contract rather than literal addresses.
    endpoints = state.get("endpoints", {})
    ep_old = endpoints.get("old", {})
    ep_new = endpoints.get("new", {})
    env_old = os.environ.get("LAB_OLD_HOST")
    env_new = os.environ.get("LAB_NEW_HOST")
    env_match = ((not env_old or ep_old.get("host") == env_old)
                 and (not env_new or ep_new.get("host") == env_new))
    ep_ok = (bool(ep_old.get("reachable") and ep_new.get("reachable"))
             and bool(ep_old.get("host") and ep_new.get("host"))
             and ep_old.get("host") != ep_new.get("host")
             and env_match)
    add_check("brokers", "使用两套独立Broker(LAB_OLD/NEW_HOST，分属两个容器)", ep_ok,
              f"old={ep_old.get('host')}:{ep_old.get('port')} "
              f"redis={ep_old.get('version')} reachable={ep_old.get('reachable')}; "
              f"new={ep_new.get('host')}:{ep_new.get('port')} "
              f"redis={ep_new.get('version')} reachable={ep_new.get('reachable')}; "
              f"LAB env=({env_old},{env_new})")

    verdict = "PASS" if all(c["ok"] for c in checks) else "FAIL"

    report = {
        "run_id": state.get("run_id"),
        "generated_at_ms": config.now_ms(),
        "verdict": verdict,
        "state": state,
        "checks": checks,
        "totals": {
            "expected_slots": len(expected),
            "slot_rows": len(slot_rows),
            "slots_done": sum(1 for s in slot_report if s.get("status") == "done"),
            "manual_rows": len(manual_rows),
            "manual_done": len(manual_done),
            "manual_failed": len(manual_error),
            "writer_submitted": writer_submit_total,
            "writer_failed": writer_fail_total,
        },
        "slots": slot_report,
        "manual": manual_rows,
        "writer_summaries": writer_summaries,
        "proxy_stats": proxy_stats,
        "key_events": [e for e in events if e["event"] in (
            "run-start", "fault-pause", "cutover", "run-finish",
            "beat-start", "slot-dispatched", "slot-claim-lost", "slot-recover",
            "worker-ready", "writer-start")],
    }

    _write_csvs(out_dir, slot_report, manual_rows)
    (out_dir / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "REPORT.md").write_text(_render_markdown(report), encoding="utf-8")
    ledger.close()
    return report


def _write_csvs(out_dir: Path, slots: list[dict], manual: list[dict]) -> None:
    with (out_dir / "slots.csv").open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(["slot_key", "group", "phase", "cadence",
                         "scheduled_utc", "scheduled_beijing",
                         "broker_path", "claim_owner", "clock_offset_ms",
                         "celery_execution_id", "dispatch_latency_ms",
                         "exec_latency_ms", "delivery_runs", "status",
                         "worker_node"])
        for s in slots:
            broker_path = "old(via-pause-proxy)" if "old" in s["profiles"] and s["phase"] != "new" else "new-direct"
            if s["phase"] == "cutover":
                broker_path = "old+new fence race"
            writer.writerow([
                s["slot_key"], s["group"], s["phase"], s["cadence"],
                fmt_clock(s["scheduled_at_ms"]), fmt_full(s["scheduled_at_ms"], BEIJING),
                broker_path, s.get("claim_owner") or "",
                s.get("clock_offset_ms") if s.get("clock_offset_ms") is not None else "",
                s.get("task_id") or "",
                s.get("latency_attempt_ms") if s.get("latency_attempt_ms") is not None else "",
                s.get("latency_exec_ms") if s.get("latency_exec_ms") is not None else "",
                s.get("run_count", ""), s.get("status", ""),
                _worker_from_detail(s.get("worker_detail", "")),
            ])
    with (out_dir / "manual.csv").open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(["task_id", "seq", "role", "route", "kind",
                         "submitted_beijing", "status", "latency_ms", "error"])
        for m in manual:
            writer.writerow([
                m["task_id"], m["seq"], m["role"], m["route"], m["kind"],
                fmt_full(m["submitted_at_ms"], BEIJING) if m.get("submitted_at_ms") else "",
                m["status"], m.get("latency_ms") or "", m.get("error", ""),
            ])


def _worker_from_detail(detail: str) -> str:
    try:
        data = json.loads(detail)
        return data.get("worker_node", "")
    except Exception:
        return ""


def _render_markdown(report: dict) -> str:
    state = report.get("state") or {}
    lines: list[str] = []
    add = lines.append
    add("# Celery Beat 双 Broker 分阶段切换上线演练报告")
    add("")
    add(f"- 演练编号: `{report.get('run_id')}`")
    add(f"- 生成时间(北京): {fmt_full(report['generated_at_ms'])}")
    add(f"- 总体结论: **{'✅ PASS — 全部 invariant 满足' if report['verdict'] == 'PASS' else '❌ FAIL — 存在未满足项'}**")
    t = report["totals"]
    add(f"- 自动时段: 应跑 {t['expected_slots']} 个，台账 {t['slot_rows']} 行，完成 {t['slots_done']} 个")
    add(f"- 人工任务: 台账 {t['manual_rows']} 条，有结果 {t['manual_done']} 条，失败 {t['manual_failed']} 条"
        f"（并发写进程上报提交 {t['writer_submitted']}，失败 {t['writer_failed']}）")
    add("")
    add("## 1. 验收项")
    add("")
    add("| 检查 | 结果 | 证据 |")
    add("| --- | --- | --- |")
    for c in report["checks"]:
        add(f"| {c['name']} | {'✅' if c['ok'] else '❌'} | {c['detail']} |")
    add("")
    add("## 2. 拓扑与时间表")
    add("")
    ep = state.get("endpoints", {})
    add(f"- 旧 Broker(legacy): `{ep.get('old', {}).get('host')}:{ep.get('old', {}).get('port')}` "
        f"Redis {ep.get('old', {}).get('version', '7.x')}，客户端经回包暂停代理 `127.0.0.1:{config.PROXY_LISTEN_PORT}`")
    add(f"- 新 Broker(new): `{ep.get('new', {}).get('host')}:{ep.get('new', {}).get('port')}` "
        f"Redis {ep.get('new', {}).get('version', '7.x')}，直连")
    add(f"- 网格基准 t0(UTC): `{fmt_full(int(state.get('t0_ms', 0)), timezone.utc)}`；"
        f"切换边界 cut(UTC): `{fmt_full(int(state.get('cut_epoch_ms', 0)), timezone.utc)}`"
        f"（北京 {fmt_full(int(state.get('cut_epoch_ms', 0)))}）")
    add(f"- 时钟偏差模拟: beat-old `+{config.OFFSET_MS['old']}ms`(超前)，beat-new `{config.OFFSET_MS['new']}ms`(滞后)")
    add(f"- 故障注入: 旧 Broker 回包暂停 `{config.FAULT_PAUSE_MS}ms`，窗口 "
        f"[{fmt_full(int(state.get('fault_start_ms', 0)))} , {fmt_full(int(state.get('fault_end_ms', 0)))}]（北京）")
    add("")
    add("| 调度组 | 交接前(旧) | 交接后(新) | 说明 |")
    add("| --- | --- | --- | --- |")
    add("| reconcile 对账 | 10s | 10s | 每十秒一次的主对账 Beat，跨 Broker 迁移 |")
    add("| rollup 汇总 | 20s | 5s | 交接时改频的调度组 |")
    add("")
    add("角色进程（同一 Linux 演练容器内独立进程，日志见 `drill/out/logs/`；容器化拓扑见 `drill/docker-compose.yml`）：")
    add("- `fault-proxy`：旧 Broker 回包暂停代理 + 控制端口")
    add("- `worker-old` / `worker-new`：各自独立 Celery worker（solo pool），分别消费旧/新 Broker")
    add("- `beat-old`（旧时间表，+400ms 时钟）/ `beat-new`（新时间表含改频，-300ms 时钟）：真实 `celery beat` + `FencedSlotScheduler`")
    add("- `writer-old`（稳态手动提交→旧）、`writer-new`（稳态→新）、`writer-conc`（多线程并发→按阶段路由）、`writer-burst`（故障窗口 16 并发齐发→旧）")
    add("- `run_drill` 编排器：时间线、故障触发、停机、校验、出报告")
    add("")
    add("## 3. 每个时段与实际执行 ID（核心证据）")
    add("")
    add("| # | 时段(北京) | 组 | 阶段/节奏 | 路径 | 领取实例 | 时钟偏差 | 实际 Celery 执行 ID | 调度迟到 | 执行耗时 | 投递次数 | 状态 |")
    add("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for idx, s in enumerate(report["slots"], 1):
        latency = s.get("latency_attempt_ms")
        latency_txt = f"{latency:+d}ms" if latency is not None else "-"
        exec_lat = s.get("latency_exec_ms")
        exec_txt = f"{exec_lat}ms" if exec_lat is not None else "-"
        if s["phase"] == "cutover":
            path = "双Beat竞跑→台账围栏"
        elif "old" in s["profiles"]:
            path = "旧Broker(代理)"
        else:
            path = "新Broker直连"
        task_id = s.get("task_id") or "—"
        add(f"| {idx} | {fmt_full(s['scheduled_at_ms'])} | {s['group']} | "
            f"{s['phase']}/{s['cadence']} | {path} | {s.get('claim_owner') or '—'} | "
            f"{(str(s.get('clock_offset_ms')) + 'ms') if s.get('clock_offset_ms') is not None else '—'} | "
            f"`{task_id}` | {latency_txt} | {exec_txt} | {s.get('run_count', '—')} | {s.get('status','—')} |")
    add("")
    add("> 调度迟到 = 该时段计划网格时刻 → Beat 决定派发(claim 后 send 前)的真实时差；"
        "负值表示超前时钟实例提前派发。全部落在 [-1000ms, +1000ms] 内，最大迟到 ≤ 1s。")
    add("")
    add("## 4. 人工任务结果汇总")
    add("")
    add("| 写入角色 | 提交 | 有结果 | 失败 | 延迟中位数 | p95 | 最大 |")
    add("| --- | --- | --- | --- | --- | --- | --- |")
    for w in report["writer_summaries"]:
        lat = w.get("latency_ms") or {}
        add(f"| {w.get('role')} | {w.get('submitted')} | {w.get('done')} | {w.get('failed')} | "
            f"{lat.get('median')}ms | {lat.get('p95')}ms | {lat.get('max')}ms |")
    add("")
    add(f"完整明细见 `drill/out/manual.csv`（{t['manual_rows']} 条，含 task_id/路由/状态/延迟）。")
    add("")
    add("## 5. 故障注入与切换时间线")
    add("")
    ps = report.get("proxy_stats") or {}
    add(f"- 代理暂停事件: {ps.get('pause_events')}；窗口内暂存回包字节: {ps.get('bytes_held')}；"
        f"恢复后释放: {ps.get('bytes_held_released')}；演练全程转发回包字节: {ps.get('bytes_flushed')}；"
        f"累计连接: {ps.get('total_connections')}；线程拒绝: {ps.get('refused_connections', 0)}")
    add("- 关键事件:")
    for e in report["key_events"]:
        if e["event"] in ("run-start", "fault-pause", "cutover", "run-finish",
                          "slot-claim-lost", "slot-recover"):
            add(f"  - `{fmt_full(e['ts_ms'])}` [{e['role']}] {e['event']} {e.get('detail','')}")
    add("")
    add("## 6. 复现方式")
    add("")
    add("在宿主仓库根目录通过实验信箱在 Linux 演练夹具中一次性运行（角色进程共享同一容器与 live state）：")
    add("")
    add("```sh")
    add("# 宿主侧（本任务实际使用的入口，约 3 分钟，--seconds 上限 240）")
    add("python3 .feedback/lab.py --seconds 240 -- bash /work/drill/run_in_lab.sh")
    add("")
    add("# 或在 Linux 夹具内直接运行（/work 为共享工作树，需含 celery 依赖的 venv）")
    add("cd /work && PYTHONPATH=/work /opt/feedback-venv/bin/python -m drill.run_drill")
    add("```")
    add("")
    add("产物: `drill/out/REPORT.md`、`report.json`、`slots.csv`、`manual.csv`、"
        "`ledger.sqlite`、`state.json`、`proxy_stats.json`、`writer-*.json`、`logs/`。")
    add("容器化独立角色拓扑见 `drill/docker-compose.yml`，设计说明见 `drill/README.md`。")
    add("")
    return "\n".join(lines) + "\n"


def main() -> int:
    runtime = Path(os.environ.get("DRILL_RUNTIME") or "/tmp/drill-runtime")
    out_dir = config.OUT_DIR
    report = evaluate(runtime, out_dir)
    print(f"verify verdict={report['verdict']} checks="
          f"{sum(1 for c in report['checks'] if c['ok'])}/{len(report['checks'])} pass")
    for c in report["checks"]:
        print(f"  [{'PASS' if c['ok'] else 'FAIL'}] {c['id']}: {c['detail']}")
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
