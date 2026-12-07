"""Assemble the handoff report, CSV exports and checksum manifest."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os

from common import connect_ro

KEY_MAP_TABLES = [
    ("case_event", "case_event__key_map", ["case_id", "event_seq"]),
    ("access_grant", "access_grant__key_map", ["subject_id", "resource"]),
]


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def export_key_maps(rev, outdir):
    written = []
    for base_table, map_table, key_cols in KEY_MAP_TABLES:
        exists = rev.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (map_table,),
        ).fetchone()
        if not exists:
            written.append((map_table, None, "not present (table copy failed)"))
            continue
        csv_path = os.path.join(outdir, map_table + ".csv")
        rows = rev.execute(
            f"SELECT * FROM {map_table} ORDER BY review_rowno"
        ).fetchall()
        with open(csv_path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(rows[0].keys() if rows else [
                "review_rowno", "source_rowid",
                *["key_" + col for col in key_cols],
                "key_columns_json", "content_sha256",
            ])
            for row in rows:
                writer.writerow(list(row))
        written.append((map_table, csv_path, f"{len(rows)} rows"))
    return written


def render(source_path, failed_db, clean_db, outdir):
    failed = connect_ro(failed_db)
    clean = connect_ro(clean_db)
    src = connect_ro(source_path)
    lines = []
    add = lines.append

    failed_run = failed.execute("SELECT * FROM _copy_job").fetchone()
    clean_run = clean.execute("SELECT * FROM _copy_job").fetchone()

    add("# 只读复核副本归档演练报告")
    add("")
    add(f"- 生成时间(UTC): {clean_run['finished_at']}")
    add(f"- 源库(只读访问): `{source_path}`")
    add(f"- 失败演练副本: `{failed_db}` (run_id `{failed_run['run_id']}`)")
    add(f"- 干净重跑副本(交付复核库): `{clean_db}` "
        f"(run_id `{clean_run['run_id']}`)")
    add("- 原则: 副本行号仅作展示，回查原数据一律使用源表声明的"
        "组合主键；无确认主键的表转人工，绝不按副本顺序推回原行。")
    add("")

    add("## 1. 源表约束")
    for table in ["case_event", "legacy_log", "access_grant"]:
        pk = [row[1] for row in src.execute(
            f'PRAGMA table_info("{table}")'
        ).fetchall() if row[5] > 0]
        add(f"- `{table}`: "
            f"主键 = {pk if pk else '无声明主键 → 人工队列'}")
    add("")

    add("## 2. 每张表的复制结果")
    for label, conn in [("失败演练", failed), ("干净重跑", clean)]:
        add(f"### {label}")
        add("| 表 | 状态 | 确认键 | 复制行数 | 错误/说明 |")
        add("| --- | --- | --- | --- | --- |")
        for job in conn.execute(
            "SELECT * FROM _copy_table_job ORDER BY table_name"
        ):
            add(
                f"| {job['table_name']} | {job['status']} | "
                f"{job['key_columns'] or '—'} | {job['rows_copied']} | "
                f"{job['error'] or '—'} |"
            )
        add("")

    add("## 3. 人工复核队列（无确认主键）")
    for row in clean.execute("SELECT * FROM _manual_review_queue"):
        add(f"- 表 `{row['table_name']}`: {row['reason']}")
        add(f"  - 观测行数 {row['rows_observed']}，样例已随队列保存 "
            "（`_manual_review_queue.sample_rows`），等待人工，不生成键。")
    add("")

    add("## 4. 两条复核记录")
    for conn, tag in [(clean, "干净库"), (failed, "失败库")]:
        for rec in conn.execute(
            "SELECT * FROM _review_record ORDER BY review_id"
        ):
            add(f"### {rec['review_id']} [{tag}] verdict={rec['verdict']}")
            add(f"- {rec['title']}")
            add("")
            add("```json")
            add(rec["detail"])
            add("```")
            add("")

    add("## 5. 复核员按报告回查原组合键的方法")
    add("在交付的只读副本中取组合键，再到源库按键取唯一行（示例键值见 CSV）：")
    add("")
    add("```sql")
    add("-- 注意: 不要用 review_rowno 回查，行号在源库不指向同一行。")
    add("SELECT rowid, * FROM case_event")
    add("WHERE case_id = 'C-100' AND event_seq = 1;")
    add("")
    add("-- 反向: 由源行确认它在副本里的登记位置")
    add("SELECT review_rowno, source_rowid, content_sha256")
    add("FROM case_event__key_map")
    add("WHERE key_case_id = 'C-100' AND key_event_seq = 1;")
    add("```")
    add("")
    add("命令行只读打开（文件已置为 0444，且使用 mode=ro）：")
    add("")
    add("```sh")
    add(f"sqlite3 'file:{clean_db}?mode=ro'")
    add("```")
    add("")

    add("## 6. 复制失败时的证据可用性")
    add("- 失败按表独立事务回滚：`access_grant` 失败后不留半截表；")
    add("- 已提交的 `case_event` 镜像、`case_event__key_map` 映射、")
    add("  `_manual_review_queue` 仍可只读查询（见失败库 RR-002=pass）；")
    add("- 修复后用相同命令重跑即可得到完整干净库，演练可无限重复。")
    add("")

    csv_info = export_key_maps(clean, outdir)
    add("## 7. 导出文件")
    for name, path, note in csv_info:
        add(f"- `{os.path.basename(path) if path else name}`: {note}")
    add("")

    report_path = os.path.join(outdir, "REPORT.md")
    with open(report_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")

    manifest = {
        "source_db": {"path": source_path, "sha256": sha256_file(source_path)},
        "failed_review_db": {
            "path": failed_db, "sha256": sha256_file(failed_db)},
        "clean_review_db": {
            "path": clean_db, "sha256": sha256_file(clean_db)},
    }
    manifest_path = os.path.join(outdir, "MANIFEST.sha256.json")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, ensure_ascii=False, indent=2)

    for conn in (src, failed, clean):
        conn.close()
    print(f"report={report_path}")
    print(f"manifest={manifest_path}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source_path")
    parser.add_argument("failed_review_db")
    parser.add_argument("clean_review_db")
    parser.add_argument("outdir")
    args = parser.parse_args()
    os.makedirs(args.outdir, exist_ok=True)
    render(args.source_path, args.failed_review_db,
           args.clean_review_db, args.outdir)


if __name__ == "__main__":
    main()
