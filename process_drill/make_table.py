"""Render the release-desk decision table from the per-backend JSON results."""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).parent
RESULTS = HERE / "results"

# Short, stable labels for the rows, keyed by scenario name.
ROW_ORDER = [
    "run_process(check=False)",
    "run_process(check=True)",
    "open_process, drained correctly",
    "open_process, exit-code-only anti-pattern",
    "open_process, cancel after half warning + cleanup",
    "open_process, forced kill on SIGTERM-immune child",
]


def load(backend: str) -> dict[str, dict]:
    data = json.loads((RESULTS / f"{backend}.json").read_text())
    return {s["scenario"]: s for s in data["scenarios"]}


def yesno(value: object) -> str:
    return "是" if value else "否"


def fact_order(events: list[dict]) -> str:
    names = [e["event"] for e in events]
    label = {
        "process_exit": "进程结束",
        "process_exit_inside_scope": "进程结束",
        "stdout_eof": "stdout EOF",
        "stderr_eof": "stderr EOF",
        "cancellation_caught": "捕获取消",
        "terminate_sent": "SIGTERM",
        "kill_sent": "SIGKILL",
        "controlled_cleanup_done": "清理完成",
        "half_warning_in_hand": "读到半条",
        "archive_snapshot_on_exit_code_only": "凭退出码归档",
        "run_process_returned": "run_process 返回",
        "checked_path_resolved": "异常路径收口",
        "long_child_ready": "子进程就绪",
    }
    parts = [label[n] for n in names if n in label]
    if not parts:
        return "（无可观察流事件）"
    return " → ".join(parts)


def row_for(name: str, s: dict) -> list[str]:
    if name == "run_process(check=False)":
        return [
            str(s["returncode"]),
            "正常返回 CompletedProcess",
            yesno(s["stdout_complete"]),
            yesno(s["stderr_complete"]),
            "无（两路均完整）",
            yesno(s["whole_archive_confirmable"]),
        ]
    if name == "run_process(check=True)":
        return [
            str(s["returncode"]),
            f"抛出 {s['raised']}（output/stderr 已带全量）",
            yesno(s["stdout_complete"]),
            yesno(s["stderr_complete"]),
            "无（异常对象携带完整两路）",
            yesno(s["stderr_complete"] and s["stdout_complete"]),
        ]
    if name == "open_process, drained correctly":
        return [
            str(s["returncode"]),
            "任务组内两路 async for 到 EOF 后退出 with",
            yesno(s["stdout_complete"]),
            yesno(s["stderr_complete"]),
            "无（EOF 后无残留）",
            yesno(s["whole_archive_confirmable"]),
        ]
    if name == "open_process, exit-code-only anti-pattern":
        discarded = s["unread_stderr_bytes_discarded"]
        return [
            str(s["returncode"]),
            "仅凭退出码即归档，未等任何 EOF",
            yesno(s["stdout_matches_full_record"]),
            yesno(s["stderr_matches_full_record"]),
            f"stdout {s['archived_stdout_bytes']}B；stderr 丢 {discarded}B",
            f"不可，反模式命中={yesno(s['anti_pattern_detected'])}",
        ]
    if name.endswith("half warning + cleanup"):
        recovered = s["stderr_bytes_recovered"]
        missing = s["missing_bytes_vs_full_warning"]
        return [
            str(s["returncode_after_cleanup"]),
            f"{s['caught_exception']} → aclose 受控清理（未走 kill）",
            "否（未读取）",
            yesno(not s["half_warning_is_partial"]),
            f"仅恢复半条 {recovered}B，缺 {missing}B",
            f"否（kill={yesno(s['kill_path_taken'])}，只能存增量）",
        ]
    return [
        str(s["returncode_after_cleanup"]),
        f"{s['caught_exception']} → terminate 无效 → kill → wait",
        "不适用",
        "不适用",
        "进程被 SIGKILL，未来得及写的内容不可得",
        f"否（escalated_to_kill={yesno(s['escalated_to_kill'])}）",
    ]


def render(backend: str, scenarios: dict[str, dict]) -> str:
    lines = [
        f"### 后端：{backend}",
        "",
        "| 场景 | 退出码 | 收尾路径 | stdout 完整 | stderr 完整 | 未完成/丢弃内容 | 整段可归档 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name in ROW_ORDER:
        s = scenarios[name]
        cells = row_for(name, s)
        lines.append("| " + " | ".join([name, *cells]) + " |")

    lines += [
        "",
        "**独立观察事实的次序**",
        "",
        "| 场景 | 实测事件次序 |",
        "| --- | --- |",
    ]
    for name in ROW_ORDER:
        s = scenarios[name]
        lines.append(f"| {name} | {fact_order(s['events'])} |")

    return "\n".join(lines)


def main() -> int:
    backends = {}
    for backend in ("asyncio", "trio"):
        backends[backend] = load(backend)

    chunks = [render(backend, scenarios) for backend, scenarios in backends.items()]
    output = "\n\n".join(chunks) + "\n"
    (RESULTS / "decision_table.md").write_text(output)
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
