"""Evaluate the task's acceptance criteria against a comparison report."""

from __future__ import annotations

import json
from pathlib import Path

from .policy import MiB
from .samples import EVIDENCE_DIR


def _row(report: dict, row_id: str) -> dict:
    for row in report["results"]:
        if row.get("id") == row_id:
            return row
    raise KeyError(row_id)


def _check(checks: list[dict], cid: str, title: str, ok: bool, detail: str, **extra) -> None:
    checks.append({"id": cid, "title": title, "pass": bool(ok), "detail": detail, **extra})


def evaluate(report: dict) -> dict:
    manifest = report["manifest"]
    checks: list[dict] = []

    # --- Corpus constraints -------------------------------------------------
    total = manifest["total_data_bytes"]
    _check(
        checks,
        "corpus_total_within_64_mib",
        "测试文件总量 ≤ 64 MiB",
        total <= 64 * MiB,
        f"corpus total={total} bytes ({total / MiB:.3f} MiB), ceiling=64 MiB; "
        f"{len(manifest['samples'])} sample files",
        measured_bytes=total,
        limit_bytes=64 * MiB,
    )
    missing = [s["name"] for s in manifest["samples"] if not Path(s["path"]).exists()]
    _check(
        checks,
        "corpus_files_present",
        "五份合成样本均已落盘且带 SHA-256 清单",
        not missing,
        f"missing={missing or 'none'}; manifest=archive_budget_lab/samples/MANIFEST.json",
    )
    no_worker_fail = all(not r.get("worker_failed") for r in report["results"])
    failed_workers = [r["id"] for r in report["results"] if r.get("worker_failed")]
    _check(
        checks,
        "matrix_workers_healthy",
        "34 个对照单元格的测量子进程全部正常返回",
        no_worker_fail,
        f"cases={report['case_count']}, failed={failed_workers or 'none'}",
    )

    # --- Legal large value through the aligned receiver (default C backend) -
    legal_c = _row(report, "legal_large__budgeted__c")
    legal_meta = next(s for s in manifest["samples"] if s["name"] == "legal_large")
    legal_ok = (
        legal_c.get("error") is None
        and legal_c.get("delivered_count") == legal_meta["record_count"]
        and legal_c.get("delivered_seqs") == legal_meta["expected_seqs"]
        and legal_c.get("big_value", {}).get("matches_manifest") is True
    )
    _check(
        checks,
        "legal_large_c_delivered_complete",
        "合法 8 MiB 大值经短读分批完整接收，序号与 SHA-256 一致",
        legal_ok,
        f"delivered={legal_c.get('delivered_count')}/"
        f"{legal_meta['record_count']}, seqs_match="
        f"{legal_c.get('delivered_seqs') == legal_meta['expected_seqs']}, "
        f"big_hash_match={legal_c.get('big_value', {}).get('matches_manifest')}, "
        f"bytes_fed={legal_c.get('bytes_fed')}",
    )
    mem_ok = (
        legal_c.get("tracemalloc_peak_mib", 1e9) <= 20
        and legal_c.get("input_capacity_peak_mib", 1e9) <= 20
        and legal_c.get("input_live_peak_mib", 1e9) <= 20
    )
    _check(
        checks,
        "legal_large_c_extra_memory_under_20mib",
        "合法流（默认 C 解包入口 + 双预算）额外内存上限 20 MiB",
        mem_ok,
        f"tracemalloc_peak={legal_c.get('tracemalloc_peak_mib')} MiB "
        f"(gate 20); input buffer capacity peak="
        f"{legal_c.get('input_capacity_peak_mib')} MiB; live input peak="
        f"{legal_c.get('input_live_peak_mib')} MiB",
        measured_mib={
            "tracemalloc_peak": legal_c.get("tracemalloc_peak_mib"),
            "buffer_capacity_peak": legal_c.get("input_capacity_peak_mib"),
            "live_input_peak": legal_c.get("input_live_peak_mib"),
            "rss_peak": legal_c.get("rss_peak_mib"),
        },
        limit_mib=20,
    )

    for rid, cid, title in [
        ("legal_large__budgeted__c__chunk257", "legal_large_c_tiny_chunks_under_20mib",
         "257 字节极短读压力下合法流仍完整且内存 ≤ 20 MiB"),
        ("legal_large__budgeted__c__slow_batch", "legal_large_c_slow_batch_ok",
         "批间慢回调不影响完整性与内存边界"),
    ]:
        row = _row(report, rid)
        if cid == "legal_large_c_slow_batch_ok":
            ok = (
                row.get("error") is None
                and row.get("delivered_count") == legal_meta["record_count"]
                and row.get("big_value", {}).get("matches_manifest") is True
                and (row.get("slow_slept_seconds") or 0) > 0
                and row.get("tracemalloc_peak_mib", 1e9) <= 20
            )
            detail = (
                f"delivered={row.get('delivered_count')}, hash="
                f"{row.get('big_value', {}).get('matches_manifest')}, "
                f"slow_slept={row.get('slow_slept_seconds')}s, "
                f"tm_peak={row.get('tracemalloc_peak_mib')} MiB"
            )
        else:
            ok = (
                row.get("error") is None
                and row.get("delivered_count") == legal_meta["record_count"]
                and row.get("big_value", {}).get("matches_manifest") is True
                and row.get("tracemalloc_peak_mib", 1e9) <= 20
                and row.get("input_capacity_peak_mib", 1e9) <= 20
            )
            detail = (
                f"chunk={row.get('chunk_size')}, delivered={row.get('delivered_count')}, "
                f"hash={row.get('big_value', {}).get('matches_manifest')}, "
                f"tm_peak={row.get('tracemalloc_peak_mib')} MiB, "
                f"cap_peak={row.get('input_capacity_peak_mib')} MiB"
            )
        _check(checks, cid, title, ok, detail)

    legal_py = _row(report, "legal_large__budgeted__py")
    py_buf_ok = (
        legal_py.get("error") is None
        and legal_py.get("delivered_count") == legal_meta["record_count"]
        and legal_py.get("big_value", {}).get("matches_manifest") is True
        and legal_py.get("input_capacity_peak_mib", 1e9) <= 20
    )
    _check(
        checks,
        "legal_large_py_budget_semantics_and_buffer",
        "纯 Python 后端同样完整接收合法大值，输入缓冲峰值 ≤ 20 MiB",
        py_buf_ok,
        f"delivered={legal_py.get('delivered_count')}, "
        f"hash={legal_py.get('big_value', {}).get('matches_manifest')}, "
        f"buffer_capacity_peak={legal_py.get('input_capacity_peak_mib')} MiB; "
        f"end-to-end tracemalloc peak={legal_py.get('tracemalloc_peak_mib')} MiB "
        f"(fallback decodes bin via slice+bytes copies, reported for comparison)",
    )

    # --- Short record batches ------------------------------------------------
    short_meta = next(s for s in manifest["samples"] if s["name"] == "short_batches")
    expected_short_seqs = short_meta["expected_seqs"]
    for rid, cid, title in [
        ("short_batches__budgeted__c", "short_batches_c_all_delivered",
         "4000 条短记录（5 批）按序全部交付（4096B 段）"),
        ("short_batches__budgeted__c__chunk64", "short_batches_c_chunk64_all_delivered",
         "64B 极短段 + 64 块/批调度下 4000 条全部按序交付"),
        ("short_batches__budgeted__py__chunk4096", "short_batches_py_all_delivered",
         "纯 Python 后端 4000 条短记录全部按序交付"),
        ("short_batches__unpacker__c", "short_batches_stock_unpacker_delivers_all",
         "对照：原生 Unpacker 流式入口同样交付全部短记录"),
    ]:
        row = _row(report, rid)
        ok = (
            row.get("error") is None
            and row.get("delivered_count") == short_meta["record_count"]
            and row.get("delivered_seqs") == expected_short_seqs
        )
        _check(
            checks,
            cid,
            title,
            ok,
            f"delivered={row.get('delivered_count')}/"
            f"{short_meta['record_count']}, order_match="
            f"{row.get('delivered_seqs') == expected_short_seqs}, "
            f"bytes_read/fed={row.get('source_bytes_read')}",
        )

    # --- Anomaly 1: declared length over the per-value agreement --------------
    over_meta = next(s for s in manifest["samples"] if s["name"] == "anom_value_over_cap")
    for backend in ("c", "py"):
        row = _row(report, f"anom_value_over_cap__budgeted__{backend}")
        ok = (
            row.get("error") == "record_value_too_large"
            and row.get("error_name") == "RecordValueTooLarge"
            and row.get("declared") == over_meta["bad_declared_bytes"]
            and row.get("limit") == manifest["limits"]["max_value_bytes"]
            and row.get("delivered_seqs") == over_meta["prefix_seqs"]
            and (row.get("source_bytes_read") or 0) <= 8192
        )
        _check(
            checks,
            f"overcap_budgeted_{backend}_explicit_early_reject",
            f"超约定 24 MiB 记录在 {backend} 后端报明确值长度错误，"
            "且仅读入首个分段、已交付的 4 条小值不丢失",
            ok,
            f"error={row.get('error_type')} declared={row.get('declared')} "
            f"limit={row.get('limit')}; prefix_seqs={row.get('delivered_seqs')}; "
            f"bytes_read/fed={row.get('source_bytes_read')}; msg='{row.get('error_message', '')[:120]}'",
        )

    stock_over_c = _row(report, "anom_value_over_cap__unpacker__c")
    stock_over_py = _row(report, "anom_value_over_cap__unpacker__py")
    _check(
        checks,
        "contrast_stock_unpacker_default_accepts_overcap",
        "对照红证据：原生 Unpacker 默认 100 MiB 上限会照常收下 24 MiB 越约定记录",
        stock_over_c.get("error") is None
        and stock_over_c.get("delivered_seqs") == [0, 1, 2, 3, 4, 5, 6]
        and stock_over_py.get("error") is None,
        f"C: delivered={stock_over_c.get('delivered_count')} seqs={stock_over_c.get('delivered_seqs')}, "
        f"tm_peak={stock_over_c.get('tracemalloc_peak_mib')} MiB; "
        f"PY: delivered={stock_over_py.get('delivered_count')}, "
        f"tm_peak={stock_over_py.get('tracemalloc_peak_mib')} MiB "
        f"(未配置约定预算时，值长度边界不生效)",
    )

    # --- Anomaly 2: legal-ish declaration but definitive truncation ----------
    trunc_meta = next(s for s in manifest["samples"] if s["name"] == "anom_buffer_truncated")
    for backend in ("c", "py"):
        row = _row(report, f"anom_buffer_truncated__budgeted__{backend}")
        ok = (
            row.get("error") == "archive_truncated"
            and row.get("error_name") == "ArchiveTruncated"
            and row.get("delivered_seqs") == trunc_meta["prefix_seqs"]
            and (row.get("pending_at_end_bytes") or 0) > 0
        )
        _check(
            checks,
            f"truncated_budgeted_{backend}_explicit_eof_error",
            f"声明 12 MiB（约定内）但仅到 2 MiB 即 EOF：{backend} 后端明确报截断，"
            "不挂起、不静默结束，3 条前缀小值已交付",
            ok,
            f"error={row.get('error_type')} pending={row.get('pending_at_end_bytes')}B; "
            f"prefix_seqs={row.get('delivered_seqs')}; msg='{row.get('error_message', '')[:140]}'",
        )
    stock_trunc_c = _row(report, "anom_buffer_truncated__unpacker__c")
    _check(
        checks,
        "contrast_stock_unpacker_silent_truncation",
        "对照红证据：原生 Unpacker 迭代遇截断流静默 StopIteration，"
        "结束时仍有未解析字节（需接收器显式 finish 判定）",
        stock_trunc_c.get("error") is None
        and stock_trunc_c.get("iteration_ended") == "exhausted"
        and (stock_trunc_c.get("pending_at_end_bytes") or 0) > 0
        and stock_trunc_c.get("delivered_seqs") == [0, 1, 2],
        f"iteration_ended={stock_trunc_c.get('iteration_ended')}, "
        f"delivered_seqs={stock_trunc_c.get('delivered_seqs')}, "
        f"pending_at_end={stock_trunc_c.get('pending_at_end_bytes')}B "
        f"(PY row pending={_row(report, 'anom_buffer_truncated__unpacker__py').get('pending_at_end_bytes')}B)",
    )

    # --- Bonus absurd declaration -------------------------------------------
    absurd_meta = next(s for s in manifest["samples"] if s["name"] == "anom_absurd_decl")
    for backend in ("c", "py"):
        row = _row(report, f"anom_absurd_decl__budgeted__{backend}")
        ok = (
            row.get("error") == "record_value_too_large"
            and row.get("declared") == absurd_meta["bad_declared_bytes"]
            and row.get("delivered_seqs") == absurd_meta["prefix_seqs"]
            and (row.get("source_bytes_read") or 0) <= 8192
        )
        _check(
            checks,
            f"absurd_decl_budgeted_{backend}_rejected_at_header",
            f"0xFFFFFFFF（4 GiB-1）畸形声明在 {backend} 后端于头部被拒，不触发巨量分配",
            ok,
            f"declared={row.get('declared')} error={row.get('error_name')}, "
            f"prefix_seqs={row.get('delivered_seqs')}, bytes_read={row.get('source_bytes_read')}",
        )

    # --- The two stock entry points: unpackb cannot walk a record stream ------
    unpackb_rows = [r for r in report["results"] if r.get("kind") == "unpackb"]
    extra_data_rows = [r for r in unpackb_rows if r.get("error_name") == "ExtraData"]
    _check(
        checks,
        "contrast_unpackb_extra_data_on_archive_streams",
        "对照：两份后端的 unpackb 一次性入口对所有多记录归档均抛 ExtraData"
        "（只解出第一条记录，无法逐条交付）",
        len(extra_data_rows) == len(unpackb_rows) == 10,
        f"unpackb cells={len(unpackb_rows)}, ExtraData cells={len(extra_data_rows)}; "
        f"示例 {_row(report, 'legal_large__unpackb__c').get('error_type')}: "
        f"{_row(report, 'legal_large__unpackb__c').get('error_message', '')[:80]}",
    )

    # --- Library parity: patched C backend enforces length at header ---------
    absurd_stock_c = _row(report, "anom_absurd_decl__unpacker__c")
    absurd_stock_py = _row(report, "anom_absurd_decl__unpacker__py")
    parity_ok = (
        absurd_stock_c.get("error_name") == "ValueError"
        and "exceeds max_bin_len" in (absurd_stock_c.get("error_message") or "")
        and absurd_stock_py.get("error_name") == "ValueError"
    )
    _check(
        checks,
        "library_c_backend_early_length_check_parity",
        "msgpack C 解包器已在头部解码声明长度时即拒绝越界（与 fallback 一致），"
        "不再等整值缓冲完才报错",
        parity_ok,
        f"C stock Unpacker absurd: {absurd_stock_c.get('error_type')} "
        f"'{absurd_stock_c.get('error_message', '')[:100]}'; "
        f"PY: {absurd_stock_py.get('error_type')}",
    )

    hard_ids = {
        "corpus_total_within_64_mib",
        "corpus_files_present",
        "matrix_workers_healthy",
        "legal_large_c_delivered_complete",
        "legal_large_c_extra_memory_under_20mib",
        "legal_large_c_tiny_chunks_under_20mib",
        "legal_large_c_slow_batch_ok",
        "legal_large_py_budget_semantics_and_buffer",
        "short_batches_c_all_delivered",
        "short_batches_c_chunk64_all_delivered",
        "short_batches_py_all_delivered",
        "short_batches_stock_unpacker_delivers_all",
        "overcap_budgeted_c_explicit_early_reject",
        "overcap_budgeted_py_explicit_early_reject",
        "truncated_budgeted_c_explicit_eof_error",
        "truncated_budgeted_py_explicit_eof_error",
        "absurd_decl_budgeted_c_rejected_at_header",
        "absurd_decl_budgeted_py_rejected_at_header",
        "contrast_unpackb_extra_data_on_archive_streams",
        "library_c_backend_early_length_check_parity",
    }
    failed = [c for c in checks if not c["pass"]]
    hard_failed = [c for c in failed if c["id"] in hard_ids]
    result = {
        "overall_pass": not hard_failed,
        "total_checks": len(checks),
        "passed": sum(1 for c in checks if c["pass"]),
        "failed": [c["id"] for c in failed],
        "hard_failed": [c["id"] for c in hard_failed],
        "checks": checks,
    }
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    (EVIDENCE_DIR / "criteria.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    )
    (EVIDENCE_DIR / "acceptance-report.md").write_text(render_report(report, result) + "\n")
    return result


def render_report(report: dict, result: dict) -> str:
    lines = [
        "# 验收判据核对（自动生成）",
        "",
        f"总体结论：**{'ACCEPTANCE PASS' if result['overall_pass'] else 'ACCEPTANCE FAIL'}** "
        f"（{result['passed']}/{result['total_checks']} 项检查通过）",
        "",
        "| 检查 | 结果 | 实测 |",
        "| --- | --- | --- |",
    ]
    for check in result["checks"]:
        mark = "✅ PASS" if check["pass"] else "❌ FAIL"
        detail = check["detail"].replace("|", "\\|")
        lines.append(f"| `{check['id']}` {check['title']} | {mark} | {detail} |")
    lines.append("")
    lines.append("## 关键内存/读入字节数据（预算化接收路径）")
    lines.append("")
    lines.append("| 单元格 | 读入/喂入字节 | tm peak MiB | 缓冲容量峰值 MiB | 活输入峰值 MiB | RSS MiB | 错误 |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | --- |")
    focus_ids = [
        "legal_large__budgeted__c",
        "legal_large__budgeted__py",
        "legal_large__budgeted__c__chunk257",
        "legal_large__budgeted__c__slow_batch",
        "short_batches__budgeted__c",
        "anom_value_over_cap__budgeted__c",
        "anom_value_over_cap__budgeted__py",
        "anom_buffer_truncated__budgeted__c",
        "anom_buffer_truncated__budgeted__py",
        "anom_absurd_decl__budgeted__c",
        "anom_absurd_decl__budgeted__py",
        "legal_large__unpackb__c",
        "legal_large__unpacker__c",
        "anom_value_over_cap__unpackb__c",
        "anom_value_over_cap__unpacker__c",
        "anom_buffer_truncated__unpacker__c",
    ]
    for rid in focus_ids:
        try:
            row = _row(report, rid)
        except KeyError:
            continue
        bytes_cell = row.get("source_bytes_read")
        bytes_text = f"{bytes_cell / MiB:.2f} MiB" if isinstance(bytes_cell, int) and bytes_cell >= MiB else str(bytes_cell)
        err = row.get("error") or "ok"
        lines.append(
            f"| `{rid}` | {bytes_text} | {row.get('tracemalloc_peak_mib')} | "
            f"{row.get('input_capacity_peak_mib', '-')} | {row.get('input_live_peak_mib', '-')} | "
            f"{row.get('rss_peak_mib')} | {err} |"
        )
    lines.append("")
    return "\n".join(lines)
