"""Human-facing preview and preview/machine-record comparison rendering."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, TextIO

from .checklist import Checklist
from .identity import short_hash


def write_jsonl(path: str | Path, rows: Iterable[dict[str, Any]]) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, sort_keys=False) + "\n")
    return target


def write_json(path: str | Path, payload: Any) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return target


def _fenced_text(text: str) -> str:
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}text\n{text}\n{fence}"


def _inline(value: Any) -> str:
    return str(value) if value is not None else "-"


def _confirmation_line(record: dict[str, Any]) -> str:
    confirmation = record.get("confirmation")
    if not confirmation:
        return "核对状态：**未确认**（可由确认台账 `confirmations.json` 签认）"
    recheck = confirmation.get("recheck") or {}
    if recheck:
        marks = " ".join(
            f"{name}={'✓' if ok else '✗'}" for name, ok in recheck.items()
        )
        recheck_text = f"；重验（{marks}）"
        if recheck.get("source_hash_matches") is False and confirmation.get("page_object_stable"):
            recheck_text += "；整档 SHA 随补页更新，页身份与正文指纹仍一致（预期版本变化）"
        elif confirmation.get("page_object_stable") is False:
            recheck_text += "；⚠️ 页对象/正文指纹不一致，需重新对证"
    else:
        recheck_text = ""
    note = f"；备注：{confirmation['note']}" if confirmation.get("note") else ""
    return (
        f"核对状态：**已确认** by `{confirmation['reviewer']}` "
        f"@ `{confirmation['confirmed_at']}`（{confirmation.get('verdict', 'confirmed')}）"
        f"{note}{recheck_text}"
    )


def _duplicate_line(record: dict[str, Any]) -> str:
    duplicate_of = record.get("duplicate_of")
    same_seqs = record.get("same_page_seqs") or []
    page_uid = record["identity"]["page_uid"]
    if duplicate_of:
        return (
            f"同页引用：**重复引用**，与 seq {duplicate_of['seq']} "
            f"（`{duplicate_of['item_id']}`）指向同一物理页 `{page_uid}`，"
            "两份机器记录共享页对象与正文指纹，可稳定对证"
        )
    if len(same_seqs) > 1:
        return (
            f"同页引用：本物理页 `{page_uid}` 在清单中被引用 {len(same_seqs)} 次"
            f"（seq {same_seqs}）；本条为首次读取，后续重复条目复用同一页对象"
        )
    return f"同页引用：仅本条引用该物理页 `{page_uid}`"


def render_preview(checklist: Checklist, records: list[dict[str, Any]], stats: dict[str, Any], *, generated_at: str) -> str:
    lines: list[str] = [
        f"# 取证复核预览 · {checklist.title}",
        "",
        f"- 复核批次（该次选择）：`{checklist.review_id}`",
        f"- 调查员：{checklist.investigator or '（未填写）'}",
        f"- 清单提交时间：`{checklist.submitted_at or '（未填写）'}`",
        f"- 生成时间：`{generated_at}`",
        "- 查看顺序：**严格按调查员提交清单的 seq 顺序**；重复引用同一页时逐条保留，不合并、不重排",
        (
            f"- 统计：清单 {stats['selections_total']} 条；成功读取 {stats['pages_read_ok']} 条；"
            f"失败事项 {stats['failures']} 条；去重物理页 {stats['unique_physical_pages']} 个；"
            f"重复引用 {stats['duplicate_citations']} 次；已确认 {stats['confirmed']} 条"
            f"（重验全部一致 {stats['confirmed_recheck_ok']} 条）"
        ),
        "",
        "> 每条正文都是 pdfplumber `Page.extract_text()` 的原样返回；"
        "溯源字段可查回**原档路径、原档 SHA-256 与 PDF 实际页号**；"
        "`record_id` 标识本次选择中的清单条目，`page_uid` 标识原档中的物理页。",
        "",
        "---",
        "",
    ]

    for record in records:
        selection = record["selection"]
        if record["status"] == "failed":
            failure = record["failure"]
            lines.extend(
                [
                    f"## {record['seq']}. {selection['item_id']} · ❌ "
                    f"{selection['source_id']} 请求第 {selection['page']} 页",
                    "",
                    f"- 清单理由：{selection.get('reason') or '（无）'}",
                    f"- 引用文件：`{selection['file']}`",
                    f"- 失败事项代码：`{failure['code']}`",
                    f"- 失败说明：{failure['message']}",
                    f"- 解析路径：`{_inline(failure.get('resolved_path'))}`",
                    f"- 原档实际页数：{_inline(failure.get('total_pages'))}",
                    f"- 记录时间：`{failure['occurred_at']}`",
                    "",
                    "---",
                    "",
                ]
            )
            continue

        identity = record["identity"]
        provenance = record["provenance"]
        extraction = record["extraction"]
        tags = "、".join(selection.get("tags") or []) or "无"
        lines.extend(
            [
                f"## {record['seq']}. {selection['item_id']} · ✅ "
                f"{identity['source_id']} / 实际第 {provenance['pdf_page_number']} "
                f"页（PDF 共 {provenance['pdf_total_pages']} 页）",
                "",
                f"- 清单理由：{selection.get('reason') or '（无）'}",
                f"- 标签：{tags}",
                f"- 原档：`{selection['file']}` → `{provenance['source_path']}`",
                f"- 原档指纹：`{identity['source_sha256']}`（{provenance['source_size']} bytes）",
                f"- 页身份（原档 + 实际页号）：`{identity['page_uid']}`",
                f"- 记录身份（该次选择）：`{identity['record_id']}`"
                f"（review=`{identity['review_id']}`，item=`{identity['item_id']}`）",
                f"- 正文指纹：`{extraction['content_sha256']}`；字符数 {extraction['char_count']}",
                f"- 提取引擎：pdfplumber `{provenance['engine_version']}`，"
                f"extract_text 参数 `{json.dumps(provenance['extract_settings'], ensure_ascii=False)}`",
                f"- {_duplicate_line(record)}",
                f"- {_confirmation_line(record)}",
                "",
                "**正文（pdfplumber 普通提取结果，原样兼容）：**",
                "",
                _fenced_text(extraction["text"]),
                "",
                "---",
                "",
            ]
        )

    return "\n".join(lines) + "\n"


def _table_cell(value: Any, limit: int | None = None) -> str:
    text = str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ⏎ ")
    if limit is not None and len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def comparison_rows(records: list[dict[str, Any]]) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for record in records:
        selection = record["selection"]
        if record["status"] == "failed":
            rows.append(
                {
                    "seq": str(record["seq"]),
                    "item": selection["item_id"],
                    "preview_heading": f"{record['seq']}. {selection['item_id']} · ❌ {record['failure']['code']}",
                    "record_id": "-",
                    "page_uid": "-",
                    "content_hash": "-",
                    "text_first_line": record["failure"]["message"],
                    "status": f"失败 `{record['failure']['code']}`",
                }
            )
            continue
        first_line = record["extraction"]["text"].splitlines()[0] if record["extraction"]["text"] else ""
        confirmation = record.get("confirmation")
        if confirmation:
            status = f"✅ 已确认（{confirmation['reviewer']}）"
            if confirmation.get("recheck_ok") is False:
                status += " ⚠️哈希不一致"
        else:
            status = "✅ 已读取·未确认"
        rows.append(
            {
                "seq": str(record["seq"]),
                "item": selection["item_id"],
                "preview_heading": (
                    f"{record['seq']}. {selection['item_id']} · ✅ "
                    f"{record['identity']['source_id']} p{record['provenance']['pdf_page_number']}"
                ),
                "record_id": record["identity"]["record_id"],
                "page_uid": record["identity"]["page_uid"],
                "content_hash": short_hash(record["extraction"]["content_sha256"], 12),
                "text_first_line": first_line,
                "status": status,
            }
        )
    return rows


def render_comparison(records: list[dict[str, Any]]) -> str:
    rows = comparison_rows(records)
    header = (
        "| seq | 清单条目 | 预览小节标题 | 机器记录 record_id | 页对象 page_uid | "
        "正文指纹(前12) | 正文首行（预览正文） | 状态 |\n"
        "| --- | --- | --- | --- | --- | --- | --- | --- |\n"
    )
    body = "\n".join(
        "| "
        + " | ".join(
            [
                _table_cell(row["seq"], 6),
                _table_cell(row["item"], 12),
                _table_cell(row["preview_heading"], 46),
                _table_cell(row["record_id"], 22),
                _table_cell(row["page_uid"], 22),
                _table_cell(row["content_hash"], 14),
                _table_cell(row["text_first_line"], 48),
                _table_cell(row["status"], 30),
            ]
        )
        + " |"
        for row in rows
    )
    notes = [
        "",
        "**对照读法**",
        "",
        "- 每一行对应调查员清单中的一条选择，`seq` 顺序与 `preview.md` 小节、`records.jsonl` 行序完全一致。",
        "- 预览标题中的 `source_id + 实际页号` 对应机器记录 `identity.page_uid`（原档+实际页号的稳定对象）。",
        "- 预览正文代码块是 `extraction.text` 的原样渲染；`content_hash` 是该文本的 SHA-256 前 12 位。",
        "- 重复引用（SEL-004 同 SEL-001；SEL-008 同 SEL-002）拥有不同 `record_id`，但 `page_uid` 与 `content_hash` 相同。",
        "- 失败行在 `failures.jsonl` 中有完整失败事项；机器记录中 `status=\"failed\"`。",
    ]
    return "# 预览 ↔ 机器记录对照\n\n" + header + body + "\n" + "\n".join(notes) + "\n"


def print_comparison(records: list[dict[str, Any]], stream: TextIO) -> None:
    rows = comparison_rows(records)
    stream.write("\n=== 预览 / 机器记录对照（按清单顺序） ===\n")
    for row in rows:
        stream.write(
            f"[{row['seq']:>2}] {row['item']:<8} | {row['status']:<28} | "
            f"{row['record_id']:<22} {row['page_uid']:<22} {row['content_hash']:<12} | "
            f"{row['text_first_line'][:46]}\n"
        )
    stream.write("")
