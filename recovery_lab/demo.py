"""三场景本地替身演练驱动与报告生成。

运行（从仓库根目录）::

    .venv/bin/python -m recovery_lab.demo

产物默认写入 ``recovery_lab/runs/latest/``：

* ``<scenario>/EVENT_ORDER.md`` —— 合并客户端台账与三个服务台账的可核对事件顺序；
* ``<scenario>/result.json`` —— 每一步的诊断、验证报告、服务计数与自检断言；
* ``REPORT.md`` / ``summary.json`` —— 三场景恢复判断总表。

场景：

1. ``01-stop-before-sign`` 签名前停止；
2. ``02-receipt-lost``     日志受理后丢回执（随后证据驱动恢复 + 重复调用）；
3. ``03-success``          完整成功（含重复幂等调用）；
4. ``04-naive-retry-contrast`` 反例：丢回执后换新请求重签，制造重复日志条目。
"""

from __future__ import annotations

import argparse
import json
import platform
import shutil
import sys
from pathlib import Path
from typing import Any

import cryptography

from recovery_lab.doubles import LocalRekor, LocalSigningService, LocalTSA
from recovery_lab.errors import RecoveryLabError
from recovery_lab.evidence import JsonlLedger, sha256_file, utc_now_iso
from recovery_lab.pipeline import (
    DECISION_RECOVER_LOG,
    FaultPlan,
    RecoveryPipeline,
    diagnose,
)

ARTIFACT_BYTES = (
    b"lab-release artifact\n"
    b"name=app-1.2.3\n"
    b"build=20261204-demo\n"
    b"purpose=sigstore-signing-recovery-drill\n"
)
ARTIFACT_NAME = "app-1.2.3.bin"

KIND_LABELS: dict[str, str] = {
    "request_opened": "打开签发请求并绑定原制品",
    "artifact_hashed": "计算原制品 SHA-256 身份",
    "fault_injected": "★ 故障注入：阶段边界停止",
    "signature_confirmed": "签名生成：客户端确认签名材料",
    "signature_reused": "复用已持久化的签名材料",
    "timestamp_confirmed": "时间服务：取得并持久化 TSA 令牌",
    "timestamp_reused": "复用已持久化的 TSA 令牌",
    "timestamp_unavailable": "TSA 不可用（按真实逻辑仅告警）",
    "log_submit_started": "透明日志：提交 hashedrekord 请求",
    "log_recovery_query_empty": "恢复查询：日志中无条目",
    "log_commit_unknown": "★ 日志已提交但回执丢失/受理未知",
    "log_receipt_confirmed": "日志回执核对通过并落盘",
    "receipt_consumed": "登记：该请求消费了此回执",
    "log_receipt_reused": "重复调用：复用已消费回执",
    "bundle_saved": "完整 bundle 原子落盘",
    "recovery_resume_started": "── 值班恢复：新管线（模拟新进程）接手同一请求 ──",
    "repeat_call_started": "── 重复调用：验证回执识别与幂等 ──",
    "signature_issued": "签名服务：签发签名+叶子证书",
    "entry_committed": "Rekor 替身：条目 durable 受理",
    "timestamp_issued": "TSA 替身：签发时间令牌",
}

SOURCE_LABELS = {
    "client": "客户端证据台账",
    "signer": "签名服务台账",
    "rekor": "透明日志台账",
    "tsa": "时间服务台账",
}


# ---------------------------------------------------------------------------
# 时间线合并与渲染
# ---------------------------------------------------------------------------


def _ledger_records(scenario_dir: Path, source: str, rel: str) -> list[dict[str, Any]]:
    path = scenario_dir / rel
    if not path.exists():
        return []
    return JsonlLedger(path).read_all()


def build_timeline(scenario_dir: Path) -> list[dict[str, Any]]:
    """合并四个台账，按单调 perf 计数排序，返回统一事件行。"""
    sources = [
        ("client", Path("client/events.jsonl")),
        ("signer", Path("services/signer/signer-ledger.jsonl")),
        ("rekor", Path("services/rekor/rekor-ledger.jsonl")),
        ("tsa", Path("services/tsa/tsa-ledger.jsonl")),
    ]
    rows: list[tuple[float, int, dict[str, Any], str]] = []
    for source, rel in sources:
        for record in _ledger_records(scenario_dir, source, str(rel)):
            rows.append((float(record.get("perf", 0.0)), int(record.get("seq", 0)), record, source))
    rows.sort(key=lambda item: (item[0], item[1]))
    timeline: list[dict[str, Any]] = []
    for index, (_perf, _seq, record, source) in enumerate(rows, start=1):
        timeline.append({
            "order": index,
            "ts": record.get("ts", ""),
            "source": source,
            "source_label": SOURCE_LABELS[source],
            "kind": record.get("kind", ""),
            "label": KIND_LABELS.get(record.get("kind", ""), record.get("kind", "")),
            "brief": _brief(record),
        })
    return timeline


def _brief(record: dict[str, Any]) -> str:
    kind = record.get("kind", "")
    if kind in {"recovery_resume_started", "repeat_call_started"}:
        return f"request_id={record.get('request_id')} {record.get('detail', '')}"
    if kind == "request_opened":
        return f"request_id={record['request_id']} artifact={record['artifact_name']} sha256={record['artifact_sha256'][:24]}…"
    if kind == "artifact_hashed":
        return f"sha256={record['artifact_sha256'][:32]}…"
    if kind == "fault_injected":
        return f"point={record.get('point')} {record.get('detail', '')}"
    if kind in {"signature_confirmed", "signature_issued"}:
        return f"signature_id={record.get('signature_id')} request={record.get('request_id')}"
    if kind == "signature_reused":
        return f"signature_id={record.get('signature_id')} source={record.get('source')}"
    if kind in {"timestamp_confirmed", "timestamp_issued"}:
        return f"token_id={record.get('token_id')} imprint={str(record.get('imprint_sha256', ''))[:24]}…"
    if kind == "timestamp_reused":
        return f"token_id={record.get('token_id')}"
    if kind == "timestamp_unavailable":
        return record.get("error", "")
    if kind == "log_submit_started":
        return f"entry_key={str(record.get('entry_key', ''))[:24]}…"
    if kind == "log_commit_unknown":
        return f"commit_ref={record.get('service_commit_ref')} {record.get('error', '')}"
    if kind == "entry_committed":
        receipt = record.get("receipt", {})
        return (
            f"uuid={receipt.get('uuid', '')[:20]}… log_index={receipt.get('log_index')} "
            f"entry_key={str(receipt.get('entry_key', ''))[:20]}…"
        )
    if kind in {"log_receipt_confirmed", "receipt_consumed"}:
        return f"uuid={str(record.get('entry_uuid', ''))[:20]}… index={record.get('log_index')} source={record.get('source')}"
    if kind == "log_receipt_reused":
        return f"uuid={str(record.get('entry_uuid', ''))[:20]}…"
    if kind == "bundle_saved":
        return f"bundle={Path(record['bundle_path']).name} sha256={record.get('bundle_sha256', '')[:24]}…"
    if kind == "log_recovery_query_empty":
        return record.get("detail", "")
    return str({k: v for k, v in record.items() if k not in {"seq", "ts", "perf", "kind"}})[:160]


def render_event_order_md(scenario: dict[str, Any]) -> str:
    lines = [
        f"# 事件顺序：{scenario['title_zh']}",
        "",
        f"- 场景目录：`{scenario['dir']}`",
        f"- 制品 SHA-256：`{scenario['artifact_sha256']}`",
        f"- 故障计划：`{scenario['fault']}`",
        f"- 首次尝试：{scenario['attempt1']['outcome']}"
        + (f"（{scenario['attempt1'].get('error_type')}）" if scenario["attempt1"]["outcome"] == "interrupted" else ""),
        f"- 证据诊断：**{scenario['diagnosis_at_interruption']['decision_code']}** "
        f"{scenario['diagnosis_at_interruption']['decision']}",
        f"- 恢复后独立验证：{'全部通过' if scenario['resume']['verify']['ok'] else '存在失败项'}",
        "",
        "## 合并事件时间线（客户端台账 + 三个服务台账，按单调时钟排序）",
        "",
        "| # | UTC 时间 | 证据来源 | 事件 | 关键证据 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in scenario["timeline"]:
        brief = row["brief"].replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {row['order']} | {row['ts'][11:23]} | {row['source_label']} | "
            f"{row['label']} | {brief} |"
        )
    lines += [
        "",
        "## 可核对断言",
        "",
    ]
    for assertion in scenario["assertions"]:
        mark = "PASS" if assertion["ok"] else "FAIL"
        lines.append(f"- [{mark}] {assertion['name']}" + (f" — {assertion['detail']}" if assertion.get("detail") else ""))
    lines += ["", "## 恢复结论", ""]
    lines.append(scenario["conclusion_zh"])
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 计数与场景执行
# ---------------------------------------------------------------------------


def service_counts(scenario_dir: Path) -> dict[str, int]:
    signer = LocalSigningService(scenario_dir / "services" / "signer")
    rekor = LocalRekor(scenario_dir / "services" / "rekor")
    tsa = LocalTSA(scenario_dir / "services" / "tsa")
    return {
        "signer_signature_records": signer.ledger.count_kind("signature_issued"),
        "rekor_entry_records": rekor.entry_count,
        "tsa_token_records": tsa.ledger.count_kind("timestamp_issued"),
        "client_events": RecoveryPipeline(scenario_dir).journal.path.read_text(
            encoding="utf-8"
        ).count("\n") if (scenario_dir / "client/events.jsonl").exists() else 0,
    }


def _write_artifact(scenario_dir: Path) -> Path:
    artifact_dir = scenario_dir / "artifact"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    artifact = artifact_dir / ARTIFACT_NAME
    artifact.write_bytes(ARTIFACT_BYTES)
    return artifact


def _assert(assertions: list[dict[str, Any]], name: str, ok: bool, detail: str = "") -> None:
    assertions.append({"name": name, "ok": bool(ok), "detail": detail})
    if not ok:
        raise AssertionError(f"自检失败：{name} — {detail}")


def _run_recovery_cycle(
    scenario_dir: Path,
    title_zh: str,
    fault: FaultPlan,
    fault_label: str,
    *,
    expect_interruption: bool,
) -> dict[str, Any]:
    """执行“首次尝试（可能故障）→ 中断诊断 → 新进程恢复 → 重复调用”。"""
    assertions: list[dict[str, Any]] = []
    artifact = _write_artifact(scenario_dir)
    artifact_digest = sha256_file(artifact)

    # ---- 首次尝试（携带故障计划的管线对象） ----
    first_pipe = RecoveryPipeline(scenario_dir, fault=fault)
    request = first_pipe.open_request(artifact)
    attempt1: dict[str, Any] = {"outcome": "completed"}
    try:
        first_result = first_pipe.run(request)
        if expect_interruption:
            _assert(assertions, "首次尝试应被故障中断", False, "未抛出预期异常")
    except RecoveryLabError as exc:
        if not expect_interruption:
            raise
        attempt1 = {
            "outcome": "interrupted",
            "error_type": type(exc).__name__,
            "error": str(exc),
            "fault_point": getattr(exc, "point", None) or getattr(exc, "service", None),
        }
        print(f"  [首次尝试中断] {type(exc).__name__}: {exc}")

    counts_after_attempt1 = service_counts(scenario_dir)

    # ---- 中断时的值班诊断（全新管线，只读证据） ----
    diagnosis_at_interruption = diagnose(scenario_dir, request.request_id)
    print(f"  [中断诊断] {diagnosis_at_interruption['decision_code']}: {diagnosis_at_interruption['decision']}")

    # ---- 恢复：模拟新进程，用同一 run_dir 接手同一 request_id ----
    resume_pipe = RecoveryPipeline(scenario_dir)
    resume_pipe.journal.append(
        "recovery_resume_started",
        request_id=request.request_id,
        detail="值班人依据诊断用同一 request_id 重试（新管线对象，磁盘证据共享）",
    )
    resumed_request = resume_pipe.load_request(request.request_id)
    resume_result = resume_pipe.run(resumed_request)
    resume_report = resume_pipe.verify_request(resumed_request, artifact_path=artifact)
    _assert(assertions, "恢复后 bundle 独立验证全部通过", resume_report.ok,
            "; ".join(c.name for c in resume_report.checks if not c.ok))
    counts_after_resume = service_counts(scenario_dir)

    # ---- 重复调用：再次用新管线跑同一请求，必须识别已消费回执 ----
    repeat_pipe = RecoveryPipeline(scenario_dir)
    repeat_pipe.journal.append(
        "repeat_call_started",
        request_id=request.request_id,
        detail="同一请求再次调用，应命中已消费回执且不增加服务记录",
    )
    repeat_request = repeat_pipe.load_request(request.request_id)
    repeat_result = repeat_pipe.run(repeat_request)
    repeat_report = repeat_pipe.verify_request(repeat_request, artifact_path=artifact)
    _assert(assertions, "重复调用后 bundle 验证仍全部通过", repeat_report.ok)
    bundle_hash_equal = repeat_result.bundle_sha256 == resume_result.bundle_sha256
    _assert(assertions, "重复调用产出同一 bundle（哈希一致）", bundle_hash_equal,
            f"{resume_result.bundle_sha256[:16]} vs {repeat_result.bundle_sha256[:16]}")
    counts_after_repeat = service_counts(scenario_dir)

    final_diagnosis = diagnose(scenario_dir, request.request_id)
    _assert(assertions, "恢复后诊断为 BUNDLE_COMPLETE",
            final_diagnosis["decision_code"] == "BUNDLE_COMPLETE",
            final_diagnosis["decision_code"])

    timeline = build_timeline(scenario_dir)

    scenario = {
        "dir": str(scenario_dir.relative_to(scenario_dir.parents[1])),
        "title_zh": title_zh,
        "fault": fault_label,
        "artifact_sha256": artifact_digest,
        "request_id": request.request_id,
        "attempt1": attempt1,
        "diagnosis_at_interruption": diagnosis_at_interruption,
        "resume": {
            "bundle_path": str(resume_result.bundle_path),
            "bundle_sha256": resume_result.bundle_sha256,
            "verify": resume_report.to_dict(),
        },
        "repeat_call": {
            "bundle_sha256_equal": bundle_hash_equal,
            "verify_ok": repeat_report.ok,
            "consumed_receipt": repeat_pipe.consumed_receipt(request.request_id),
        },
        "counts": {
            "after_attempt1": counts_after_attempt1,
            "after_resume": counts_after_resume,
            "after_repeat": counts_after_repeat,
        },
        "timeline": timeline,
        "assertions": assertions,
        "conclusion_zh": "",
    }
    return scenario


def _conclusion_for(code: str, scenario_key: str) -> str:
    if scenario_key == "a":
        return (
            "**恢复判断：`RESTART_FROM_SIGN`（签名前停止）。** 台账只到 "
            "`request_opened`/`artifact_hashed`/`fault_injected`，签名服务、"
            "日志、时间服务均无本请求记录；原制品与请求的关联已落盘。"
            "值班人核对制品 SHA-256 与 `request.json` 一致后，可直接用同一 "
            "request_id 重跑管线——签名服务对该 request_id 的首次签发会正常发生，"
            "日志不会出现重复条目。"
        )
    if scenario_key == "b":
        return (
            "**恢复判断：`RECOVER_LOG_RECEIPT`（日志受理后丢回执）。** "
            "签名材料与 TSA 令牌已持久化，Rekor 台账中存在同一 entry_key 的条目"
            "（含 UUID/log_index/包含证明/SET），但客户端没有 `receipt_consumed`。"
            "恢复时先按签名材料指纹 `retrieve`（或重放提交收 409+Location）取回"
            "**同一个 UUID** 的回执，验 Merkle/Checkpoint/SET 后重建 bundle；"
            "恢复与重复调用后日志条目数保持 1，证明没有重复提交。"
        )
    return (
        "**恢复判断：`BUNDLE_COMPLETE`（完整成功）。** 四个台账按 "
        "请求绑定 → 签名确认 → 时间戳 → 日志受理/回执消费 → bundle_saved "
        "顺序闭合；独立验证全部通过。重复调用命中已消费回执，bundle 哈希不变、"
        "各服务记录数不增加。"
    )


def run_contrast_scenario(scenario_dir: Path) -> dict[str, Any]:
    """反例：场景 B 丢回执后，值班人换了一个新请求重签（错误恢复）。"""
    assertions: list[dict[str, Any]] = []
    artifact = _write_artifact(scenario_dir)
    artifact_digest = sha256_file(artifact)

    # R1：制造“日志受理后丢回执”
    pipe_r1 = RecoveryPipeline(scenario_dir, fault=FaultPlan.log_receipt_lost())
    req_r1 = pipe_r1.open_request(artifact)
    r1_error: str | None = None
    try:
        pipe_r1.run(req_r1)
    except RecoveryLabError as exc:
        r1_error = f"{type(exc).__name__}: {exc}"
    assert r1_error is not None

    diag_r1 = diagnose(scenario_dir, req_r1.request_id)
    _assert(assertions, "R1 中断诊断为 RECOVER_LOG_RECEIPT",
            diag_r1["decision_code"] == DECISION_RECOVER_LOG, diag_r1["decision_code"])

    # 错误做法：不识别 R1 已消费/已受理的回执，而是为同一制品新开 R2 重签
    pipe_r2 = RecoveryPipeline(scenario_dir)
    req_r2 = pipe_r2.open_request(artifact)
    pipe_r2.journal.append(
        "repeat_call_started",
        request_id=req_r2.request_id,
        detail="反例：新请求 R2 重新签名提交（而非恢复 R1 回执）",
    )
    result_r2 = pipe_r2.run(req_r2)
    report_r2 = pipe_r2.verify_request(req_r2, artifact_path=artifact)
    _assert(assertions, "R2 新请求自身的 bundle 验证通过", report_r2.ok)

    rekor = LocalRekor(scenario_dir / "services" / "rekor")
    signer = LocalSigningService(scenario_dir / "services" / "signer")
    tsa = LocalTSA(scenario_dir / "services" / "tsa")
    same_artifact_entries = [
        record["receipt"] for record in rekor.ledger.read_all()
        if record.get("kind") == "entry_committed"
        and record["receipt"].get("artifact_sha256") == artifact_digest
    ]
    _assert(assertions, "同一制品在日志中产生 2 个不同条目（错误重签的代价）",
            len(same_artifact_entries) == 2, f"entries={len(same_artifact_entries)}")
    _assert(assertions, "两个条目的 UUID/材料指纹不同",
            len({e["uuid"] for e in same_artifact_entries}) == 2
            and len({e["entry_key"] for e in same_artifact_entries}) == 2)

    diag_r1_after = diagnose(scenario_dir, req_r1.request_id)
    timeline = build_timeline(scenario_dir)
    scenario = {
        "dir": str(scenario_dir.name),
        "title_zh": "反例对照：丢回执后换新请求重签（错误恢复）",
        "fault": "R1 日志受理后丢回执；随后用新 request_id=R2 重新签名提交",
        "artifact_sha256": artifact_digest,
        "request_id": req_r1.request_id,
        "r2_request_id": req_r2.request_id,
        "attempt1": {"outcome": "interrupted", "error_type": "ReceiptResponseLost", "error": r1_error},
        "diagnosis_at_interruption": diag_r1,
        "resume": {
            "bundle_path": str(result_r2.bundle_path),
            "bundle_sha256": result_r2.bundle_sha256,
            "verify": report_r2.to_dict(),
        },
        "repeat_call": {"bundle_sha256_equal": False, "verify_ok": report_r2.ok,
                        "note": "R2 是全新请求，不消费 R1 回执"},
        "counts": {
            "after_attempt1": {
                "signer_signature_records": signer.ledger.count_kind("signature_issued"),
                "rekor_entry_records": rekor.entry_count,
                "tsa_token_records": tsa.ledger.count_kind("timestamp_issued"),
            },
            "after_naive_retry": {
                "signer_signature_records": signer.ledger.count_kind("signature_issued"),
                "rekor_entry_records": rekor.entry_count,
                "tsa_token_records": tsa.ledger.count_kind("timestamp_issued"),
                "rekor_entries_for_same_artifact": len(same_artifact_entries),
            },
        },
        "timeline": timeline,
        "assertions": assertions,
        "conclusion_zh": (
            "**反例结论：** 同一制品、同一事故里出现了两个互不相干的日志条目："
            f"R1（{req_r1.request_id[:14]}…）的条目已受理但没有 bundle 引用，成为孤儿；"
            f"R2（{req_r2.request_id[:14]}…）用新密钥新签名生成了第二个条目。"
            "这证明“签名前停止”与“日志受理后丢回执”不能用同一种重试结论："
            "前者可直接重来，后者必须先按制品身份+请求关联取回既有回执。"
        ),
    }
    return scenario


# ---------------------------------------------------------------------------
# 总报告
# ---------------------------------------------------------------------------


def run_demo(out_root: Path | str) -> dict[str, Any]:
    out_root = Path(out_root)
    if out_root.exists():
        shutil.rmtree(out_root)
    out_root.mkdir(parents=True)

    print(f"== Sigstore 签发恢复演练 == 输出目录: {out_root}")
    print(f"   Python {platform.python_version()} | cryptography {cryptography.__version__}")

    scenarios: list[dict[str, Any]] = []

    print("\n[场景 1/4] 签名前停止")
    s1 = _run_recovery_cycle(
        out_root / "01-stop-before-sign",
        "场景 A：签名前停止",
        FaultPlan.before_sign_stop(),
        "before_sign（签名生成前注入进程停止）",
        expect_interruption=True,
    )
    s1["conclusion_zh"] = _conclusion_for("RESTART_FROM_SIGN", "a")
    scenarios.append(s1)

    print("\n[场景 2/4] 日志受理后丢回执")
    s2 = _run_recovery_cycle(
        out_root / "02-receipt-lost",
        "场景 B：日志受理后丢回执",
        FaultPlan.log_receipt_lost(),
        "log_receipt_lost（Rekor durable 提交后丢弃回执）",
        expect_interruption=True,
    )
    s2["conclusion_zh"] = _conclusion_for(DECISION_RECOVER_LOG, "b")
    scenarios.append(s2)

    print("\n[场景 3/4] 完整成功")
    s3 = _run_recovery_cycle(
        out_root / "03-success",
        "场景 C：完整成功",
        FaultPlan.none(),
        "无故障",
        expect_interruption=False,
    )
    s3["conclusion_zh"] = _conclusion_for("BUNDLE_COMPLETE", "c")
    scenarios.append(s3)

    print("\n[场景 4/4] 错误重签反例对照")
    s4 = run_contrast_scenario(out_root / "04-naive-retry-contrast")
    scenarios.append(s4)

    # 落盘每个场景的 result.json 与 EVENT_ORDER.md
    for folder, scenario in zip(
        ["01-stop-before-sign", "02-receipt-lost", "03-success", "04-naive-retry-contrast"],
        scenarios,
    ):
        sdir = out_root / folder
        scenario["dir"] = folder
        (sdir / "result.json").write_text(
            json.dumps(scenario, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
        (sdir / "EVENT_ORDER.md").write_text(
            render_event_order_md(scenario), encoding="utf-8"
        )

    all_assertions_ok = all(
        assertion["ok"]
        for scenario in scenarios
        for assertion in scenario["assertions"]
    )
    all_verify_ok = all(
        scenario["resume"]["verify"]["ok"] for scenario in scenarios
    )
    summary = {
        "generated_at": utc_now_iso(),
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
        "out_root": str(out_root),
        "all_assertions_passed": all_assertions_ok,
        "all_bundle_verifications_passed": all_verify_ok,
        "scenarios": [
            {
                "folder": scenario["dir"],
                "title": scenario["title_zh"],
                "fault": scenario["fault"],
                "artifact_sha256": scenario["artifact_sha256"],
                "attempt1": scenario["attempt1"],
                "decision_at_interruption": scenario["diagnosis_at_interruption"]["decision_code"],
                "resume_verify_ok": scenario["resume"]["verify"]["ok"],
                "counts": scenario["counts"],
                "assertions_all_ok": all(a["ok"] for a in scenario["assertions"]),
            }
            for scenario in scenarios
        ],
    }
    (out_root / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_root / "REPORT.md").write_text(render_report_md(summary, scenarios), encoding="utf-8")

    print("\n== 自检结果 ==")
    for scenario in scenarios:
        marks = " ".join(f"[{'PASS' if a['ok'] else 'FAIL'}] {a['name']}" for a in scenario["assertions"])
        print(f"  {scenario['dir']}: {marks}")
    print(f"\n报告: {out_root / 'REPORT.md'}")
    print(f"事件顺序: {out_root / '*/EVENT_ORDER.md'}")
    print(f"总自检通过: {all_assertions_ok and all_verify_ok}")
    return summary


def render_report_md(summary: dict[str, Any], scenarios: list[dict[str, Any]]) -> str:
    lines = [
        "# Sigstore 签发路径恢复演练报告（本地替身）",
        "",
        f"- 生成时间：{summary['generated_at']}",
        f"- 运行环境：Python {summary['python']} / cryptography {summary['cryptography']}",
        f"- 证据目录：`{summary['out_root']}`",
        f"- 全部自检断言：{'通过' if summary['all_assertions_passed'] else '**存在失败**'}",
        f"- 全部 bundle 独立验证：{'通过' if summary['all_bundle_verifications_passed'] else '**存在失败**'}",
        "",
        "## 恢复判断总表",
        "",
        "| 场景 | 故障注入 | 首次尝试 | 首次尝试后证据诊断 | 恢复/重复后验证 | 签名台账 | 日志条目 | TSA 令牌 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for scenario in scenarios:
        counts = scenario["counts"].get("after_repeat") or scenario["counts"].get("after_naive_retry") or scenario["counts"].get("after_resume", {})
        a1 = scenario["attempt1"]
        a1_text = a1["outcome"] + (f"/{a1.get('error_type','')}" if a1["outcome"] == "interrupted" else "")
        verify_text = "通过" if scenario["resume"]["verify"]["ok"] else "失败"
        lines.append(
            f"| {scenario['title_zh']} | {scenario['fault']} | {a1_text} | "
            f"`{scenario['diagnosis_at_interruption']['decision_code']}` | {verify_text} | "
            f"{counts.get('signer_signature_records', '—')} | "
            f"{counts.get('rekor_entry_records', '—')} | "
            f"{counts.get('tsa_token_records', '—')} |"
        )

    lines += [
        "",
        "## 三种情形的核对结论",
        "",
        "1. **签名前停止（01）**：`RESTART_FROM_SIGN`。无任何服务侧签发记录，"
        "制品-请求关联已在 `client/requests/<id>/request.json` 与台账中；核对摘要后同请求重试，"
        "最终签名/日志/TSA 各 1 条记录。",
        "2. **日志受理后丢回执（02）**：`RECOVER_LOG_RECEIPT`。Rekor 台账已有条目，"
        "客户端按材料指纹 retrieve 取回同一 UUID 回执并消费登记；恢复与重复调用后日志仍为 1 条，"
        "bundle 哈希与首次恢复结果一致。",
        "3. **完整成功（03）**：`BUNDLE_COMPLETE`。事件链闭合，重复调用复用已消费回执，"
        "bundle 哈希不变、服务计数不增。",
        "",
        "## 反例：错误重试的代价（04）",
        "",
        "丢回执后若不按 request_id/材料关联恢复，而是为同一制品新开请求重新签名，"
        "日志会出现第二个不同 UUID/entry_key 的条目，R1 的已受理条目成为无 bundle 引用的孤儿。"
        "这就是“签名前停止”与“日志受理后丢回执”不能共用同一重试结论的可核对证据。",
        "",
        "## 证据文件索引",
        "",
    ]
    for scenario in scenarios:
        lines.append(
            f"- `{scenario['dir']}/EVENT_ORDER.md` — {scenario['title_zh']} 的合并事件顺序与断言"
        )
        lines.append(f"- `{scenario['dir']}/result.json` — 完整诊断、验证明细与计数")
        bundle = scenario["resume"].get("bundle_path", "")
        if bundle:
            lines.append(f"- bundle 产物：`{Path(bundle).name}`（位于 `{scenario['dir']}/out/`）")
    lines += [
        "",
        "## 复现命令",
        "",
        "```sh",
        ".venv/bin/python -m recovery_lab.demo",
        ".venv/bin/python -m pytest -q -o addopts= test/unit/test_recovery_lab.py",
        "```",
        "",
        "更完整的值班处置流程与真实 sigstore 代码映射见仓库根目录 `RECOVERY_RUNBOOK.md`。",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sigstore 签发恢复三场景本地演练")
    default_out = Path(__file__).resolve().parent / "runs" / "latest"
    parser.add_argument("--out", default=str(default_out), help="证据输出目录")
    args = parser.parse_args(argv)
    summary = run_demo(Path(args.out))
    return 0 if summary["all_assertions_passed"] and summary["all_bundle_verifications_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
