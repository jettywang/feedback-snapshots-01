"""Run the two unpack entry points (and the aligned receiver) over the corpus.

Every matrix cell runs in a fresh ``archive_budget_lab.worker`` subprocess so
memory high-water marks are per-case.  Outputs:

* ``evidence/comparison.json`` -- full machine-readable matrix;
* ``evidence/comparison.md`` -- the comparison table for the review record.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from .policy import MiB
from .samples import EVIDENCE_DIR, LAB_DIR, build_all, load_manifest

REPO_ROOT = LAB_DIR.parent
WORKER_MODULE = "archive_budget_lab.worker"

SAMPLE_ORDER = [
    "legal_large",
    "short_batches",
    "anom_value_over_cap",
    "anom_buffer_truncated",
    "anom_absurd_decl",
]


def build_cases() -> list[dict]:
    cases: list[dict] = []
    for sample in SAMPLE_ORDER:
        for backend in ("c", "py"):
            cases.append(
                {
                    "id": f"{sample}__unpackb__{backend}",
                    "kind": "unpackb",
                    "backend": backend,
                    "sample": sample,
                    "chunk": 4096,
                    "batch_chunks": 32,
                    "slow": False,
                }
            )
            cases.append(
                {
                    "id": f"{sample}__unpacker__{backend}",
                    "kind": "unpacker",
                    "backend": backend,
                    "sample": sample,
                    "chunk": 4096,
                    "batch_chunks": 32,
                    "slow": False,
                }
            )
    for sample in SAMPLE_ORDER:
        for backend in ("c", "py"):
            cases.append(
                {
                    "id": f"{sample}__budgeted__{backend}",
                    "kind": "budgeted",
                    "backend": backend,
                    "sample": sample,
                    "chunk": 4096,
                    "batch_chunks": 32,
                    "slow": False,
                }
            )
    # Delivery-stress variants of the legal / short streams.
    cases.extend(
        [
            {
                "id": "legal_large__budgeted__c__chunk257",
                "kind": "budgeted",
                "backend": "c",
                "sample": "legal_large",
                "chunk": 257,
                "batch_chunks": 16,
                "slow": False,
            },
            {
                "id": "legal_large__budgeted__c__slow_batch",
                "kind": "budgeted",
                "backend": "c",
                "sample": "legal_large",
                "chunk": 4096,
                "batch_chunks": 32,
                "slow": True,
            },
            {
                "id": "short_batches__budgeted__c__chunk64",
                "kind": "budgeted",
                "backend": "c",
                "sample": "short_batches",
                "chunk": 64,
                "batch_chunks": 64,
                "slow": False,
            },
            {
                "id": "short_batches__budgeted__py__chunk4096",
                "kind": "budgeted",
                "backend": "py",
                "sample": "short_batches",
                "chunk": 4096,
                "batch_chunks": 32,
                "slow": False,
            },
        ]
    )
    return cases


def run_worker(case: dict, *, timeout: int = 300) -> dict:
    cmd = [
        sys.executable,
        "-m",
        WORKER_MODULE,
        "--kind",
        case["kind"],
        "--backend",
        case["backend"],
        "--sample",
        case["sample"],
        "--chunk",
        str(case["chunk"]),
        "--batch-chunks",
        str(case["batch_chunks"]),
    ]
    if case.get("slow"):
        cmd.append("--slow")
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUNBUFFERED"] = "1"
    started = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    wall = time.perf_counter() - started
    stdout_lines = [line for line in proc.stdout.splitlines() if line.strip().startswith("{")]
    if proc.returncode != 0 or not stdout_lines:
        return {
            "id": case["id"],
            "case": case,
            "worker_failed": True,
            "returncode": proc.returncode,
            "stderr_tail": proc.stderr[-2000:],
            "stdout_tail": proc.stdout[-2000:],
            "wall_seconds": round(wall, 3),
        }
    try:
        result = json.loads(stdout_lines[-1])
    except json.JSONDecodeError as exc:
        return {
            "id": case["id"],
            "case": case,
            "worker_failed": True,
            "json_error": str(exc),
            "stdout_tail": proc.stdout[-2000:],
            "stderr_tail": proc.stderr[-2000:],
        }
    result["id"] = case["id"]
    result["wall_seconds"] = round(wall, 3)
    return result


def run_matrix(*, regenerate: bool = False) -> dict:
    if regenerate or not (LAB_DIR / "samples" / "MANIFEST.json").exists():
        manifest = build_all()
    else:
        manifest = load_manifest()
    cases = build_cases()
    results = []
    for index, case in enumerate(cases, 1):
        print(f"[{index:02d}/{len(cases)}] {case['id']}", flush=True)
        results.append(run_worker(case))
    import msgpack

    report = {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "repo_root": str(REPO_ROOT),
        "python": sys.version.split()[0],
        "msgpack_version": msgpack.__version__,
        "msgpack_file": msgpack.__file__,
        "default_backend": (
            "cmsgpack" if msgpack.Unpacker.__module__ == "msgpack._cmsgpack" else "fallback"
        ),
        "manifest": manifest,
        "case_count": len(cases),
        "results": results,
    }
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    (EVIDENCE_DIR / "comparison.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    )
    (EVIDENCE_DIR / "comparison.md").write_text(render_markdown(report) + "\n")
    return report


def _fmt_mib(value) -> str:
    if value is None:
        return "-"
    try:
        return f"{float(value):.2f}"
    except (TypeError, ValueError):
        return str(value)


def _error_cell(row: dict) -> str:
    if row.get("worker_failed"):
        return f"WORKER-FAIL rc={row.get('returncode')}"
    if row.get("error"):  # budgeted receiver's ArchiveBudgetError kind
        name = row.get("error_name") or row.get("error", "?")
        kind = row.get("error")
        return f"{name} ({kind})" if kind and kind != name else str(name)
    if row.get("error_type"):  # raw msgpack/other exception in a stock entry
        return row.get("error_name") or row["error_type"].split(".")[-1]
    return "ok"


def render_markdown(report: dict) -> str:
    lines = []
    lines.append("# 两种解包入口对照实验（MessagePack 遥测归档）")
    lines.append("")
    lines.append(
        f"- 生成时间(UTC): `{report['generated_at_utc']}`；Python `{report['python']}`；"
        f"msgpack `{report['msgpack_version']}`，默认后端 `{report['default_backend']}`"
    )
    total = report["manifest"]["total_data_mib"]
    lines.append(
        f"- 语料总量 **{total} MiB**（上限 64 MiB），"
        f"文件数 {len(report['manifest']['samples'])}；矩阵单元格 {report['case_count']}（每格独立子进程）"
    )
    lines.append("- 内存列：`tm peak`=tracemalloc 跟踪的 Python 分配峰值(MiB)；"
                 "`RSS`=子进程 ru_maxrss(MiB)；`bufcap`=解包器内部输入缓冲容量峰值(MiB，仅 C 暴露)；"
                 "`live`=当前仍持有的未解析输入字节峰值(MiB)。")
    lines.append("")
    header = (
        "| 样本 | 入口 | 后端 | 读入字节 | 读次数/批次 | 交付记录 | 错误类型 | "
        "tm peak MiB | RSS MiB | bufcap MiB | live MiB |"
    )
    sep = "| --- | --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |"
    lines.extend([header, sep])
    for row in report["results"]:
        case = row.get("case", {})
        if row.get("worker_failed"):
            lines.append(
                f"| {case.get('sample')} | {case.get('kind')} | {case.get('backend')} | - | - | - | "
                f"**WORKER-FAIL** | - | - | - | - |"
            )
            continue
        bytes_read = row.get("source_bytes_read")
        if bytes_read is None:
            bytes_cell = "-"
        elif bytes_read >= MiB:
            bytes_cell = f"{bytes_read / MiB:.2f}MiB"
        else:
            bytes_cell = f"{bytes_read}B"
        calls = row.get("read_calls")
        if row.get("kind") == "budgeted":
            calls_cell = f"feed={row.get('feed_calls') or calls} / batches={row.get('batch_count')}"
        else:
            calls_cell = str(calls if calls is not None else "-")
        delivered = row.get("delivered_count", "-")
        if row.get("big_value"):
            bv = row["big_value"]
            delivered = f"{delivered} (big {bv['payload_bytes'] // MiB}MiB "
            delivered += "hash✓)" if bv.get("matches_manifest") else "hash✗)"
        cap = row.get("input_capacity_peak_mib")
        live = row.get("input_live_peak_mib")
        lines.append(
            f"| {row.get('sample')} | {row.get('kind')} | {row.get('backend_impl', case.get('backend'))} | "
            f"{bytes_cell} | {calls_cell} | {delivered} | {_error_cell(row)} | "
            f"{_fmt_mib(row.get('tracemalloc_peak_mib'))} | {_fmt_mib(row.get('rss_peak_mib'))} | "
            f"{_fmt_mib(cap)} | {_fmt_mib(live)} |"
        )
    lines.append("")
    lines.append("## 错误明细（非 ok 行）")
    lines.append("")
    for row in report["results"]:
        if row.get("worker_failed"):
            lines.append(f"- `{row['id']}` worker 失败: `{row.get('stderr_tail', '')[-500:]}`")
            continue
        if not row.get("error") and not row.get("error_type"):
            continue
        lines.append(
            f"- `{row['id']}`: **{row.get('error_type') or row.get('error')}** — "
            f"{row.get('error_message', '')[:220]}"
        )
        if row.get("caused_by_type"):
            lines.append(f"  - 包装自 `{row['caused_by_type']}`: {row.get('caused_by_message', '')[:160]}")
        seqs = row.get("delivered_seqs")
        if seqs is not None and len(seqs) <= 12:
            lines.append(f"  - 出错前已交付 seq: {seqs}")
        elif row.get("delivered_count"):
            lines.append(f"  - 出错前已交付记录数: {row.get('delivered_count')}")
        if row.get("unpacked_before_error_seq") is not None:
            lines.append(f"  - unpackb 异常携带的首条记录 seq: {row['unpacked_before_error_seq']}")
        if row.get("pending_at_end_bytes"):
            lines.append(f"  - 结束时缓冲中未解析字节: {row['pending_at_end_bytes']}")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    report = run_matrix()
    print(f"\nmatrix written: {EVIDENCE_DIR / 'comparison.json'}")
    print(f"table written:  {EVIDENCE_DIR / 'comparison.md'}")
    failed = [r["id"] for r in report["results"] if r.get("worker_failed")]
    if failed:
        print("WORKER FAILURES:", failed)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
