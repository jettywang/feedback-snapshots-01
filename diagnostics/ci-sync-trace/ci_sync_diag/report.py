"""Render the on-call diagnostic table and supporting artifacts."""

from __future__ import annotations

import csv
import json
import platform
import sys
from pathlib import Path
from typing import Any

from .diagnose import CLASSIFICATION_LABELS, diagnose_case

SCENARIO_ORDER = [
    "baseline-consistent",
    "env-hint-switch",
    "lock-input-swap",
    "partial-install",
]
ORDER_LABELS = {
    "alpha-first": "顺序 A→B（先查 Alpha 项目内环境，再切 Beta 外部环境）",
    "beta-first": "顺序 B→A（调换后先查 Beta 外部环境，再切 Alpha 项目内环境）",
}

_ORDER_RANK = {"alpha-first": 0, "beta-first": 1}
_SCENARIO_RANK = {name: index for index, name in enumerate(SCENARIO_ORDER)}


def _present_orders(diagnoses: list[dict[str, Any]]) -> list[str]:
    orders = sorted({d["order"] for d in diagnoses}, key=lambda o: _ORDER_RANK.get(o, 99))
    return orders


def _ordered_diags_for_order(
    diagnoses: list[dict[str, Any]], order: str
) -> list[dict[str, Any]]:
    return sorted(
        (d for d in diagnoses if d["order"] == order),
        key=lambda d: _SCENARIO_RANK.get(d["scenario"], 99),
    )


def _short(path: str | None, limit: int = 72) -> str:
    if not path:
        return "—"
    text = str(path)
    if len(text) <= limit:
        return text
    return "…" + text[-(limit - 1):]


def build_report_payload(
    *,
    run_id: str,
    run_dir: Path,
    argv: list[str],
    cases: list[dict[str, Any]],
) -> dict[str, Any]:
    diagnoses = [diagnose_case(case) for case in cases]
    try:
        import pipenv

        pipenv_version = getattr(pipenv, "__version__", "unknown")
        pipenv_file = pipenv.__file__
    except Exception as exc:  # noqa: BLE001
        pipenv_version = f"import-error: {exc}"
        pipenv_file = None
    payload = {
        "run_id": run_id,
        "run_dir": str(run_dir),
        "command": argv,
        "environment": {
            "python_executable": sys.executable,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "pipenv_version": pipenv_version,
            "pipenv_file": pipenv_file,
        },
        "orders": sorted({c["order"] for c in cases}),
        "cases": diagnoses,
        "attribution": _attribution_checks(cases, diagnoses),
        "expectation_summary": {
            "total": len(diagnoses),
            "matches": sum(1 for d in diagnoses if d["expectation_matches"]),
            "mismatches": [
                {"case_id": d["case_id"], "classification": d["classification"],
                 "expected": d["expected_classification"]}
                for d in diagnoses
                if not d["expectation_matches"]
            ],
        },
    }
    return payload


def _attribution_checks(cases: list[dict[str, Any]], diagnoses: list[dict[str, Any]]) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    for case, diag in zip(cases, diagnoses):
        event_orders = {e["order"] for e in case["events"]}
        event_case_ids = {e["case_id"] for e in case["events"]}
        checks.append(
            {
                "case_id": case["case_id"],
                "order": case["order"],
                "event_count": len(case["events"]),
                "all_events_carry_order": event_orders == {case["order"]},
                "all_events_carry_case_id": event_case_ids == {case["case_id"]},
                "case_dir_isolated": Path(case["case_dir"]).is_dir(),
                "classification": diag["classification"],
            }
        )
    return {
        "per_case": checks,
        "all_attributable": all(
            c["all_events_carry_order"] and c["all_events_carry_case_id"] and c["event_count"] > 0
            for c in checks
        ),
    }


def write_csv(path: Path, payload: dict[str, Any]) -> Path:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "run_id",
                "order",
                "scenario",
                "origin_project",
                "intruder_project",
                "classification",
                "verdict_label",
                "selection_interpreter",
                "selection_lock_variant",
                "preinstall_interpreter",
                "actual_interpreter_argv0",
                "actual_dependency_source_variant",
                "install_returncode",
                "install_completed_packages",
                "chain_status",
                "expectation_matches",
                "evidence_event_refs",
            ]
        )
        for diag in payload["cases"]:
            f = diag["facts"]
            refs = " ".join(
                f"{phase}#{f[phase_key]['event_seq']}"
                for phase, phase_key in (
                    ("first_selection", "selection"),
                    ("lock_check", "lock_check"),
                    ("pre_install", "pre_install"),
                    ("install_call", "install_call"),
                    ("install_result", "install_result"),
                    ("chain_end", "chain_end"),
                )
                if f.get(phase_key, {}).get("event_seq")
            )
            writer.writerow(
                [
                    payload["run_id"],
                    diag["order"],
                    diag["scenario"],
                    diag["origin_project"],
                    diag["intruder_project"],
                    diag["classification"],
                    CLASSIFICATION_LABELS.get(diag["classification"], diag["classification"]),
                    f["selection"]["interpreter"],
                    f["selection"]["lock_variant"],
                    f["pre_install"]["interpreter_now"],
                    f["install_call"]["interpreter"],
                    f["install_call"]["source_variant_attribution"]["attributed_variant"],
                    f["install_result"]["returncode"],
                    ",".join(f["install_result"]["completed_packages"] or []),
                    f["chain_end"].get("status"),
                    diag["expectation_matches"],
                    refs,
                ]
            )
    return path


def render_markdown(payload: dict[str, Any]) -> str:
    env = payload["environment"]
    lines: list[str] = []
    add = lines.append

    add("# `pipenv sync` 跨项目环境/锁归属诊断报告")
    add("")
    add(f"- 运行 ID：`{payload['run_id']}`")
    add(f"- 运行目录：`{payload['run_dir']}`")
    add(f"- 诊断命令：`{_shell_join(payload['command'])}`")
    add(
        f"- 运行解释器：`{env['python_executable']}`（Python {env['python_version']}，{env['platform']}）"
    )
    add(f"- 被诊断的 pipenv 调用链：`pipenv {env['pipenv_version']}` @ `{env['pipenv_file']}`")
    add("- 方法：驱动仓库内真实 `Project` → `VenvLocator` → `ensure_project` → `do_sync` → "
        "`do_init`/`do_install_dependencies` → 真实锁解析与需求行生成；仅把最终 pip 子进程边界"
        "`pipenv.utils.pip.subprocess_run` 替换为记录型假实现，**不下载、不安装任何真实包**。")
    add("- 两份夹具锁包名完全相同（`diag-kit` / `diag-utils` / `diag-core`），版本与哈希不同；"
        "Alpha 为项目内 `.venv`（`PIPENV_VENV_IN_PROJECT=1`），Beta 为外部活动环境（`VIRTUAL_ENV`）。")
    add("")

    summary = payload["expectation_summary"]
    add("## 结论速览")
    add("")
    add(
        f"共 {summary['total']} 个用例（2 种检查顺序 × 4 种情形），"
        f"与注入预期一致 **{summary['matches']}/{summary['total']}**；"
        f"事件归属检查 `all_attributable={payload['attribution']['all_attributable']}`。"
    )
    if summary["mismatches"]:
        add("")
        add("**与预期不符的用例：**")
        for mismatch in summary["mismatches"]:
            add(
                f"- `{mismatch['case_id']}`：判定 `{mismatch['classification']}`，"
                f"预期 `{mismatch['expected']}`"
            )
    add("")

    add("## 诊断总表（以实际安装调用为准）")
    add("")
    add(
        "证据引用形如 `install_call#7`，对应 `events.jsonl` 中该 `case_id` 内 `seq=7` 的事件；"
        "每个用例的 `case_id = <顺序>--<情形>`，调换顺序后逐条可复核。"
    )
    add("")
    add(
        "| 检查顺序 | 情形 | 原选择→另一输入 | ① 第一次选择 | ② 安装前确认 | ③ 实际安装调用 | 判定 |"
    )
    add("|---|---|---|---|---|---|---|")
    for order in _present_orders(payload["cases"]):
        for diag in _ordered_diags_for_order(payload["cases"], order):
            scenario = diag["scenario"]
            case_id = diag["case_id"]
            f = diag["facts"]
            sel_interp = f["selection"]["interpreter"] or ""
            pre_interp = f["pre_install"]["interpreter_now"] or ""
            actual_interp = f["install_call"]["interpreter"] or ""
            sel = (
                f"`…/{Path(sel_interp).parent.parent.name}/{Path(sel_interp).name}`<br>"
                f"锁归属 `{f['selection']['lock_variant']}` `#{f['selection']['event_seq']}`"
                if sel_interp and not sel_interp.startswith("<")
                else f"`{_short(sel_interp)}`"
            )
            pre = (
                f"解释器 `…/{Path(pre_interp).parent.parent.name}/{Path(pre_interp).name}`<br>"
                f"锁sha `{str(f['pre_install']['lock_sha_now'])[:10]}…` `#{f['pre_install']['event_seq']}`"
                if pre_interp and not pre_interp.startswith("<")
                else f"`{_short(pre_interp)}`"
            )
            call_src = f["install_call"]["source_variant_attribution"]["attributed_variant"]
            actual = (
                f"argv[0] `…/{Path(actual_interp).parent.parent.name}/{Path(actual_interp).name}`<br>"
                f"依赖来源 `{call_src}` rc={f['install_result']['returncode']} "
                f"`#{f['install_call']['event_seq']}`"
                if actual_interp and not actual_interp.startswith("<")
                else "未捕获安装调用"
            )
            origin_intruder = f"`{diag['origin_project']}` → `{diag['intruder_project']}`"
            label = CLASSIFICATION_LABELS.get(diag["classification"], diag["classification"])
            add(
                f"| {order} | {scenario} | {origin_intruder} | {sel} | {pre} | {actual} | "
                f"**{label}** |"
            )
    add("")
    add("> 表中路径只显示 venv 目录名与解释器文件名；完整绝对路径与 argv 见下方逐案证据卡和 `events.jsonl`。")
    add("")

    add("## 每种情形的判定证据")
    add("")
    for order in _present_orders(payload["cases"]):
        add(f"### {ORDER_LABELS.get(order, order)}")
        add("")
        for diag in _ordered_diags_for_order(payload["cases"], order):
            case_id = diag["case_id"]
            f = diag["facts"]
            add(f"#### `{case_id}` — {diag['scenario_title']}")
            add("")
            add(f"- 判定：**{CLASSIFICATION_LABELS.get(diag['classification'], diag['classification'])}**"
                f"（证据驱动分类 `{diag['classification']}`；注入预期 `{diag['expected_classification']}`；"
                f"吻合={diag['expectation_matches']}）")
            for rationale in diag["verdict_rationale"]:
                add(f"  - {rationale}")
            add("")
            add("| 阶段 | 事件 seq | 关键证据 |")
            add("|---|---|---|")
            _evidence_rows(add, diag)
            add("")
            if diag.get("boundary_call_count", 1) > 1:
                extras = "; ".join(
                    f"install_call#{c['call_seq']}（{c['package_count']} 行需求，rc={c['returncode']}，{c['outcome']}）"
                    for c in diag.get("extra_calls", [])
                )
                add(f"- 边界调用共 {diag['boundary_call_count']} 次；判定锚定携带共享包的材料调用，"
                    f"其余调用：{extras}（pipenv 需求文件分组产生的空调用/附带调用，同样记录在 events.jsonl）。")
                add("")
            if f.get("env_hint_switch"):
                sw = f["env_hint_switch"]
                hook_seq = diag.get("hook_event_seqs", {}).get("env_hint_switched")
                add(
                    f"- 环境切换钩子：`VIRTUAL_ENV` `{sw.get('from')!r}` → `{sw.get('to')!r}`"
                    f"（`env_hint_switched#{hook_seq}`）"
                )
            if f.get("lock_swap"):
                lk = f["lock_swap"]
                hook_seq = diag.get("hook_event_seqs", {}).get("lock_input_replaced")
                add(
                    f"- 锁替换钩子 `lock_input_replaced#{hook_seq}`：`{lk.get('lock_path')}` 字节 "
                    f"`{lk.get('before_swap', {}).get('sha256', '')[:16]}…` → "
                    f"`{lk.get('after_swap', {}).get('sha256', '')[:16]}…`"
                )
            ir = f["install_result"]
            if ir.get("receipts"):
                add(f"- 假安装回执（未真实安装）：{', '.join(str(r) for r in ir['receipts'])}")
            ce = f["chain_end"]
            add(f"- 链终点：`{ce.get('status')}`" + (f"，异常 `{ce.get('raised')}`：{_short(ce.get('message'), 200)}" if ce.get("raised") else ""))
            add(f"- 用例工作目录：`cases/{case_id}/`（相对于运行目录，夹具与回执保留）")
            add("")

    add("## 调换检查顺序后的日志归属复核")
    add("")
    add(
        "每次运行生成独立 `run_id`；每条事件同时带 `run_id`、`order`、`scenario`、`case_id`、"
        "`seq`。Alpha→Beta 与 Beta→Alpha 两套用例的夹具各自复制到独立 `cases/<case_id>/` 目录，"
        "锁替换等写操作不会跨用例污染。可用以下命令逐次复核："
    )
    add("")
    add("```sh")
    add(f"RUN_DIR={payload['run_dir']}")
    add("# 只看某一种顺序的全部事件")
    add("grep '\"order\": \"beta-first\"' \"$RUN_DIR/events.jsonl\" | jq -r '.case_id' | sort | uniq -c")
    add("# 只复核一个用例的三阶段调用链")
    add("grep '\"case_id\": \"alpha-first--env-hint-switch\"' \"$RUN_DIR/events.jsonl\" \\")
    add("  | jq -r '[.seq, .phase] | @tsv'")
    add("# 提取实际交给安装调用的解释器与需求来源")
    add("jq -r 'select(.phase==\"install_call\") | [.case_id, .data.interpreter, .data.requirements_file] | @tsv' \\")
    add("  \"$RUN_DIR/events.jsonl\"")
    add("```")
    add("")
    add("| 用例 | 事件数 | order 归属一致 | case_id 归属一致 | 判定 |")
    add("|---|---|---|---|---|")
    for check in payload["attribution"]["per_case"]:
        add(
            f"| `{check['case_id']}` | {check['event_count']} | "
            f"{'✔' if check['all_events_carry_order'] else '✖'} | "
            f"{'✔' if check['all_events_carry_case_id'] else '✖'} | `{check['classification']}` |"
        )
    add("")

    add("## 值班重跑手册")
    add("")
    add("```sh")
    add("# 在仓库根目录（含 .venv 与 pipenv 源码）重跑全部 8 个用例")
    add("diagnostics/ci-sync-trace/run_diagnostic.sh")
    add("")
    add("# 只跑调换后的 B→A 顺序 / 指定输出目录")
    add("diagnostics/ci-sync-trace/run_diagnostic.sh --orders beta-first --out /tmp/ci-sync-diag")
    add("```")
    add("")
    add("对真实 CI 失败日志按同一三阶段口径核对：")
    add("")
    add("1. **第一次选择**：找到日志里 `Found virtualenv` / 定位路径那一行后，记录当时的 "
        "`PIPENV_PIPFILE`、`VIRTUAL_ENV`、`PIPENV_VENV_IN_PROJECT`、`WORKON_HOME` 与解析出的 "
        "venv 路径、解释器路径、`Pipfile.lock` 路径及 sha256。")
    add("2. **安装前确认**：在 `pipenv sync` 真正拉起 pip 前（verbose 日志的 `$ <python> -m pip install ... -r ...` "
        "之前）重新解析 `project.venv_locator.location`（注意 `VIRTUAL_ENV` 分支每次动态读取、且优先于缓存）"
        "并重新哈希锁文件；若此时环境变量或锁字节已变，即为切换点。")
    add("3. **实际安装调用**：以 pip 子进程 argv[0] 解释器和 `-r` 需求文件内容（含 `pkg==版本 --hash=...`）"
        "为准；日志中的 “found virtualenv” 只是阶段一证据，不能替代本次调用。")
    add("")
    add("本工具的 `events.jsonl` 即为上述三阶段的机器可读样板；`report.md` / `diagnostic-table.csv` "
        "可直接贴入值班交接。")
    add("")
    return "\n".join(lines) + "\n"


def _shell_join(argv: list[str]) -> str:
    import shlex

    return " ".join(shlex.quote(str(a)) for a in argv)


def _evidence_rows(add, diag: dict[str, Any]) -> None:
    f = diag["facts"]
    rows = [
        ("first_selection", f["selection"]["event_seq"],
         f"解释器 `{f['selection']['interpreter']}`；定位 `{f['selection']['locator_location']}`；"
         f"锁 `{f['selection']['lock_variant']}` sha `{str(f['selection']['lock_sha256'])[:16]}…`；"
         f"VIRTUAL_ENV=`{f['selection']['env_virtual_env']}`"),
        ("lock_check", f["lock_check"]["event_seq"],
         f"any_exists 守卫通过；锁归属 `{f['lock_check']['lock_variant']}`；"
         f"sha `{str(f['lock_check']['lock_sha256'])[:16]}…`"),
    ]
    hook_seqs = diag.get("hook_event_seqs", {})
    if f.get("location_completed", {}).get("event_seq"):
        rows.append(("location_completed", f["location_completed"]["event_seq"],
                     f"ensure_project 后解释器 `{f['location_completed']['interpreter']}`；"
                     f"PIP_PYTHON_PATH=`{f['location_completed']['pip_python_path']}`"))
    if f.get("env_hint_switch"):
        rows.append(("env_hint_switched", hook_seqs.get("env_hint_switched"),
                     "VIRTUAL_ENV 已切到另一项目活动环境"))
    if f.get("lock_swap"):
        rows.append(("lock_input_replaced", hook_seqs.get("lock_input_replaced"),
                     "被检查锁路径的字节已替换为另一份锁"))
    rows.append(("pre_install", f["pre_install"]["event_seq"],
                 f"安装前实时定位解释器 `{f['pre_install']['interpreter_now']}`；"
                 f"argv0=`{f['pre_install']['argv0']}`；锁 sha `{str(f['pre_install']['lock_sha_now'])[:16]}…`"))
    ic = f["install_call"]
    attr = ic["source_variant_attribution"]
    rows.append(("install_call", ic["event_seq"],
                 f"argv[0]=`{ic['interpreter']}`；`-r`=`{ic['requirements_file']}`；"
                 f"需求 sha `{str(ic['requirements_sha256'])[:16]}…`；来源归属 `{attr['attributed_variant']}`；"
                 f"版本映射 `{attr['call_versions']}`；索引 `{ic['source_index_url']}`"))
    ir = f["install_result"]
    rows.append(("install_result", ir["event_seq"],
                 f"returncode={ir['returncode']} outcome={ir['outcome']}；"
                 f"完成包={ir['completed_packages']}；回执数={len(ir['receipts'] or [])}"))
    ce = f["chain_end"]
    rows.append(("chain_end", ce["event_seq"], f"链状态 `{ce.get('status')}`"))
    for phase, seq, claim in rows:
        add(f"| `{phase}` | {seq} | {claim} |")


def write_report_files(run_dir: Path, payload: dict[str, Any]) -> tuple[Path, Path, Path]:
    run_dir = Path(run_dir)
    json_path = run_dir / "report.json"
    json_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )
    csv_path = write_csv(run_dir / "diagnostic-table.csv", payload)
    md_path = run_dir / "report.md"
    md_path.write_text(render_markdown(payload), encoding="utf-8")
    return md_path, csv_path, json_path
