#!/usr/bin/env python3
"""End-to-end demonstration of the forensic page-selection review kit.

Story (all fixtures are generated locally, no network):

1. Build two independent small PDFs (alpha = 3 pages, beta = initially 2
   pages) and an investigator checklist with 9 rows, including three repeated
   citations of two pages and one reference to a never-provided third file.
2. First run: 7 records read in checklist order; SEL-006 fails with
   PAGE_OUT_OF_RANGE (beta has only 2 pages); SEL-009 fails with
   SOURCE_FILE_NOT_FOUND (evidence_gamma.pdf absent).
3. Investigator confirms four already-read records (including the duplicate
   SEL-004) into the durable confirmation ledger.
4. Recover the missing beta page: rewrite beta as a 3-page document (the
   original 2-page file is kept as a backup).  Alpha is regenerated
   byte-identically.
5. Re-run the same review with the same review id and a freshly loaded
   ledger: the earlier confirmations are still there with their original
   timestamps and are re-attached; page-level hashes still match; SEL-006
   now reads successfully.
6. Confirm the recovered SEL-006 and render the final preview + comparison.

Running:  .venv/bin/python examples/forensic_review/demo.py
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import pdfplumber  # noqa: E402

from reviewkit.checklist import load_checklist  # noqa: E402
from reviewkit.fixtures import (  # noqa: E402
    write_example_checklist,
    write_example_docs,
)
from reviewkit.identity import sha256_hex  # noqa: E402
from reviewkit.ledger import ConfirmationLedger  # noqa: E402
from reviewkit.report import print_comparison, write_json  # noqa: E402
from reviewkit.runner import run_review  # noqa: E402

REVIEWER = "复核员·周砚"
RUN1_AT = "2026-12-02T09:05:00+08:00"
CONFIRM_AT_1 = "2026-12-02T10:05:00+08:00"
RUN2_AT = "2026-12-02T11:50:00+08:00"
CONFIRM_AT_2 = "2026-12-02T11:46:00+08:00"
RUN3_AT = "2026-12-02T11:55:00+08:00"

CONFIRMED_SEQ_NOTES = {
    1: "A-1 证人陈述，文字与原档一致",
    2: "B-1 登录日志时间线核对无误",
    3: "A-2 监管链记录与签收信息一致",
    4: "重复引用 SEL-001；同一 page_uid，正文指纹相同",
}


def _emit(message: str = "") -> None:
    print(message, flush=True)


def run_demo(root: str | Path | None = None, *, verbose: bool = True) -> dict[str, Any]:
    base = Path(root) if root is not None else HERE
    work_dir = base / "work"
    docs_dir = work_dir / "docs"
    checklist_path = work_dir / "checklist.json"
    output_dir = base / "output"

    checks: list[dict[str, Any]] = []

    def check(name: str, condition: bool, detail: str = "") -> bool:
        checks.append({"name": name, "ok": bool(condition), "detail": detail})
        if verbose:
            _emit(f"  [{'PASS' if condition else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))
        if not condition:
            raise AssertionError(f"demo check failed: {name} ({detail})")
        return True

    if verbose:
        _emit("=" * 78)
        _emit("取证复核示例：两份独立小档 + 重复选择 + 缺页恢复与确认留存")
        _emit("=" * 78)

    # ---- Stage 0: build fixtures (initial beta = 2 pages) ---------------
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    docs_dir.mkdir(parents=True, exist_ok=True)
    write_example_docs(docs_dir, beta_recovered=False)
    beta_v1_backup = docs_dir / "evidence_beta_v1_2pages.pdf"
    shutil.copy2(docs_dir / "evidence_beta.pdf", beta_v1_backup)
    write_example_checklist(checklist_path)
    checklist = load_checklist(checklist_path)
    if verbose:
        _emit(f"\n[stage0] 夹具与清单就绪：{checklist_path}")
        for path in sorted(docs_dir.glob("*.pdf")):
            _emit(f"         - {path.name} ({path.stat().st_size} bytes)")
        _emit(f"         清单 {len(checklist.selections)} 条，review_id={checklist.review_id}")

    ledger_path = output_dir / "confirmations.json"
    ledger = ConfirmationLedger(ledger_path)

    # ---- Stage 1: first run against the incomplete beta ------------------
    if verbose:
        _emit("\n[stage1] 初次按清单顺序读取（beta 仅 2 页，gamma 未入库）")
    run1 = run_review(checklist, output_dir / "run1_initial", ledger=None, at=RUN1_AT)
    s1 = run1.stats
    if verbose:
        _emit(f"         统计: ok={s1['pages_read_ok']} failed={s1['failures']} "
              f"unique_pages={s1['unique_physical_pages']} duplicates={s1['duplicate_citations']}")
        print_comparison(run1.records, sys.stdout)

    check("run1 清单顺序完整保留", [r["seq"] for r in run1.records] == list(range(1, 10)))
    check("run1 成功 7 条 / 失败 2 条",
          s1["pages_read_ok"] == 7 and s1["failures"] == 2, str(s1["failure_codes"]))
    check("run1 去重物理页 5 个 / 重复引用 2 次",
          s1["unique_physical_pages"] == 5 and s1["duplicate_citations"] == 2)
    fail6 = next(f for f in run1.failures if f["seq"] == 6)
    check("SEL-006 失败代码与实际页数",
          fail6["failure"]["code"] == "PAGE_OUT_OF_RANGE" and fail6["failure"]["total_pages"] == 2,
          fail6["failure"]["message"])
    fail9 = next(f for f in run1.failures if f["seq"] == 9)
    check("SEL-009 记为 SOURCE_FILE_NOT_FOUND",
          fail9["failure"]["code"] == "SOURCE_FILE_NOT_FOUND", fail9["failure"]["message"])

    rec1 = run1.record_by_seq(1)
    rec4 = run1.record_by_seq(4)
    rec2 = run1.record_by_seq(2)
    rec8 = run1.record_by_seq(8)
    check("重复引用 SEL-004 与 SEL-001 共享 page_uid 与正文指纹",
          rec4["identity"]["page_uid"] == rec1["identity"]["page_uid"]
          and rec4["extraction"]["content_sha256"] == rec1["extraction"]["content_sha256"])
    check("重复条目拥有各自的 selection-scoped record_id",
          rec4["identity"]["record_id"] != rec1["identity"]["record_id"]
          and rec4["identity"]["review_id"] == rec1["identity"]["review_id"])
    check("重复引用 SEL-008 与 SEL-002 同页同指纹",
          rec8["identity"]["page_uid"] == rec2["identity"]["page_uid"]
          and rec8["extraction"]["content_sha256"] == rec2["extraction"]["content_sha256"])
    check("记录标注 duplicate_of 指回首次条目",
          rec4["duplicate_of"] == {"seq": 1, "item_id": "SEL-001"}
          and rec8["duplicate_of"] == {"seq": 2, "item_id": "SEL-002"})

    with pdfplumber.open(docs_dir / "evidence_alpha.pdf") as pdf:
        direct_text = pdf.pages[0].extract_text()
    check("普通正文提取兼容：record.text == pdfplumber 直接 extract_text()",
          rec1["extraction"]["text"] == direct_text,
          f"record chars={rec1['extraction']['char_count']}, direct chars={len(direct_text)}")

    alpha_sha_run1 = rec1["identity"]["source_sha256"]
    beta_v1_sha = sha256_hex(beta_v1_backup.read_bytes())

    # ---- Stage 2: investigator confirms the already-read records -------
    if verbose:
        _emit("\n[stage2] 调查员确认已读取记录（seq 1/2/3/4，含重复引用 SEL-004）")
    for seq, note in CONFIRMED_SEQ_NOTES.items():
        entry = ledger.confirm(
            run1.record_by_seq(seq), REVIEWER, note=note, at=CONFIRM_AT_1
        )
        if verbose:
            _emit(f"         确认 seq={seq:<2} {entry['record_id']} @ {entry['confirmed_at']}")
    shutil.copy2(ledger.store_path, output_dir / "run1_initial" / "confirmations.json")
    shutil.copy2(ledger.events_path, output_dir / "run1_initial" / "confirmations.events.jsonl")
    saved_confirmations = ledger.all()
    check("台账持久化 4 条确认且含固定时间戳",
          len(saved_confirmations) == 4
          and all(e["confirmed_at"] == CONFIRM_AT_1 for e in saved_confirmations.values()))

    # ---- Stage 3: recover the missing beta page --------------------------
    if verbose:
        _emit("\n[stage3] 恢复缺页：beta 档补入 B-3（2 页 -> 3 页），旧 2 页档留底")
    write_example_docs(docs_dir, beta_recovered=True)
    beta_v2_path = docs_dir / "evidence_beta.pdf"
    beta_v2_sha = sha256_hex(beta_v2_path.read_bytes())
    if verbose:
        _emit(f"         beta 整档 SHA-256  v1={beta_v1_sha[:16]}…  v2={beta_v2_sha[:16]}…")
        _emit(f"         旧档备份: {beta_v1_backup.name}")

    # Simulate a fresh session: reload the ledger from disk.
    ledger_reloaded = ConfirmationLedger(ledger_path)
    check("重开台账后先前确认完整读回（恢复前已保存记录不丢失）",
          ledger_reloaded.all() == saved_confirmations)

    # ---- Stage 4: re-run the same checklist with the ledger --------------
    if verbose:
        _emit("\n[stage4] 同一 review_id、同一份清单重跑；台账自动挂载旧确认")
    run2 = run_review(checklist, output_dir / "run2_recovered", ledger=ledger_reloaded, at=RUN2_AT)
    s2 = run2.stats
    if verbose:
        _emit(f"         统计: ok={s2['pages_read_ok']} failed={s2['failures']} "
              f"unique_pages={s2['unique_physical_pages']} confirmed={s2['confirmed']} "
              f"page_stable={s2['confirmed_recheck_ok']} source_drift={s2['confirmed_source_hash_drift']}")
        print_comparison(run2.records, sys.stdout)

    fail_codes_run2 = {f["failure"]["code"] for f in run2.failures}
    check("恢复后仅 SEL-009 仍失败",
          s2["failures"] == 1 and fail_codes_run2 == {"SOURCE_FILE_NOT_FOUND"})
    rec6_run2 = run2.record_by_seq(6)
    check("SEL-006 缺页恢复后成功读取且含恢复页令牌",
          "BETA-P3-6C2D-2026" in rec6_run2["extraction"]["text"]
          and rec6_run2["provenance"]["pdf_total_pages"] == 3)

    r1_by_id = {r["identity"]["record_id"]: r for r in run1.records if r.get("status") == "ok"}
    identity_stable = all(
        r2["identity"]["record_id"] == r1_by_id[r2["identity"]["record_id"]]["identity"]["record_id"]
        and r2["identity"]["page_uid"] == r1_by_id[r2["identity"]["record_id"]]["identity"]["page_uid"]
        and r2["extraction"]["content_sha256"]
        == r1_by_id[r2["identity"]["record_id"]]["extraction"]["content_sha256"]
        for r2 in run2.records
        if r2.get("status") == "ok" and r2["seq"] != 6
    )
    check("未变化条目跨运行 record_id/page_uid/正文指纹稳定", identity_stable)
    check("alpha 重建后字节一致（整档 SHA 不变）",
          run2.record_by_seq(1)["identity"]["source_sha256"] == alpha_sha_run1)

    preserved = True
    detail_lines = []
    for seq in CONFIRMED_SEQ_NOTES:
        old_entry = saved_confirmations[run1.record_by_seq(seq)["identity"]["record_id"]]
        new_record = run2.record_by_seq(seq)
        attached = new_record.get("confirmation")
        ok = (
            attached is not None
            and attached["confirmed_at"] == CONFIRM_AT_1
            and attached["reviewer"] == REVIEWER
            and attached["note"] == CONFIRMED_SEQ_NOTES[seq]
            and attached["page_object_stable"] is True
        )
        preserved = preserved and ok
        detail_lines.append(f"seq{seq}:{'ok' if ok else 'BAD'}")
    check("先前 4 条确认原样保留并通过页级重验（时间戳/审核人/备注未被重跑覆盖）",
          preserved, ", ".join(detail_lines))
    check("beta 旧页整档指纹随补页变化但页对象仍稳定（预期版本信号）",
          run2.record_by_seq(2)["confirmation"]["recheck"]["source_hash_matches"] is False
          and run2.record_by_seq(2)["confirmation"]["page_object_stable"] is True)
    check("挂载确认不修改台账快照", ledger_reloaded.all() == saved_confirmations)

    # ---- Stage 5: sign the recovered page and render final artifacts -----
    if verbose:
        _emit("\n[stage5] 对恢复后的 SEL-006 补认，然后生成终版预览与机器记录对照")
    new_entry = ledger_reloaded.confirm(
        rec6_run2, REVIEWER,
        note="缺页恢复后补认 B-3，令牌 BETA-P3-6C2D 可对证",
        at=CONFIRM_AT_2,
    )
    check("补认 SEL-006 后台账增至 5 条且旧 4 条不变",
          len(ledger_reloaded) == 5
          and ledger_reloaded.get(new_entry["record_id"])["confirmed_at"] == CONFIRM_AT_2
          and all(ledger_reloaded.get(rid) == entry for rid, entry in saved_confirmations.items()))

    run3 = run_review(checklist, output_dir, ledger=ledger_reloaded, at=RUN3_AT)
    s3 = run3.stats
    if verbose:
        _emit(f"         终版统计: ok={s3['pages_read_ok']} failed={s3['failures']} "
              f"unique_pages={s3['unique_physical_pages']} confirmed={s3['confirmed']} "
              f"page_stable={s3['confirmed_recheck_ok']} verification_all_ok={s3['verification_all_ok']}")
        print_comparison(run3.records, sys.stdout)

    check("终版 8 成功 / 1 失败 / 6 物理页 / 5 确认全部页级一致",
          s3["pages_read_ok"] == 8 and s3["failures"] == 1
          and s3["unique_physical_pages"] == 6 and s3["confirmed"] == 5
          and s3["confirmed_recheck_ok"] == 5)
    check("全部成功记录回原档重验通过", s3["verification_all_ok"] is True)

    artifact_names = [
        "preview.md", "comparison.md", "records.jsonl", "page_objects.jsonl",
        "failures.jsonl", "run_summary.json", "verification_report.json",
        "confirmations.json", "confirmations.events.jsonl",
        "run1_initial/preview.md", "run1_initial/records.jsonl",
        "run1_initial/failures.jsonl", "run2_recovered/preview.md",
        "run2_recovered/records.jsonl", "run2_recovered/failures.jsonl",
    ]
    missing = [name for name in artifact_names if not (output_dir / name).exists()]
    check("预览/机器记录/失败事项/台账/两阶段产物全部落盘", not missing, f"missing={missing}")

    write_json(output_dir / "demo_checks.json", {"review_id": checklist.review_id, "checks": checks})

    if verbose:
        _emit("\n[done] 产物目录结构：")
        for path in sorted(output_dir.rglob("*")):
            if path.is_file():
                _emit(f"         output/{path.relative_to(output_dir)} ({path.stat().st_size} B)")
        _emit("\n关键对照：")
        _emit("  预览        output/preview.md")
        _emit("  对照表      output/comparison.md")
        _emit("  机器记录    output/records.jsonl")
        _emit("  失败事项    output/failures.jsonl")
        _emit("  页对象 registry output/page_objects.jsonl")
        _emit("  确认台账    output/confirmations.json (+ .events.jsonl)")
        _emit("  自检结果    output/demo_checks.json")

    return {
        "base": base,
        "work_dir": work_dir,
        "docs_dir": docs_dir,
        "checklist_path": checklist_path,
        "output_dir": output_dir,
        "ledger_path": ledger_path,
        "run1": run1,
        "run2": run2,
        "final": run3,
        "checks": checks,
    }


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="replace")


def main() -> int:
    _ensure_utf8_stdio()
    result = run_demo()
    failed = [c for c in result["checks"] if not c["ok"]]
    if failed:
        _emit(f"\ndemo finished with {len(failed)} failed checks")
        return 1
    _emit(f"\ndemo finished: {len(result['checks'])} self-checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
