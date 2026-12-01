#!/usr/bin/env python3
"""离线取证批量导出示例。

使用 pdfplumber 现有提取接口,按批次定义逐档逐页导出 PDF 对象清单,
支持中途中断与按"获准原档"恢复。完成状态以 (doc_id, page) 为键,
doc_id 为原档文件的 SHA-256,因此不同原档的同页号互不混淆。

子命令:
  export   全新导出一个批次(可用 --fail-after-pages 模拟中断)
  resume   仅继续指定的那份原档(--only-doc),其余档保持原状
  verify   按 MANIFEST.csv 逐项复核输出文件的 SHA-256
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pdfplumber

OBJECT_ATTRS = ("x0", "top", "x1", "bottom")
STATE_FILE = "state.json"
MANIFEST_JSON = "manifest.json"
MANIFEST_CSV = "MANIFEST.csv"

ROW_FIELDS = ["doc_id", "doc_tag", "page", "seq", "object_type",
              "x0", "top", "x1", "bottom", "text", "sha1"]


class SimulatedInterruption(Exception):
    """模拟导出中断(断电/进程被杀前的最后一致状态)。"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_pages(spec: str) -> list[int]:
    pages: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            pages.extend(range(int(start), int(end) + 1))
        elif part:
            pages.append(int(part))
    return pages


def short_id(doc_id: str) -> str:
    return f"sha256:{doc_id[:12]}"


def canonical_object(obj: dict) -> dict:
    canon = {"object_type": obj.get("object_type")}
    for attr in OBJECT_ATTRS:
        if attr in obj:
            canon[attr] = round(float(obj[attr]), 3)
    if "text" in obj:
        canon["text"] = obj["text"]
    return canon


def object_digest(obj: dict) -> str:
    payload = json.dumps(canonical_object(obj), sort_keys=True, ensure_ascii=False)
    return hashlib.sha1(payload.encode("utf-8")).hexdigest()


def extract_page_rows(doc_id: str, tag: str, page_number: int, page) -> list[dict]:
    rows = []
    objects = page.objects
    for obj_type in ("char", "line", "rect", "curve", "image"):
        for seq, obj in enumerate(objects.get(obj_type, [])):
            canon = canonical_object(obj)
            rows.append(
                {
                    "doc_id": short_id(doc_id),
                    "doc_tag": tag,
                    "page": page_number,
                    "seq": seq,
                    "object_type": obj_type,
                    "x0": canon.get("x0", ""),
                    "top": canon.get("top", ""),
                    "x1": canon.get("x1", ""),
                    "bottom": canon.get("bottom", ""),
                    "text": canon.get("text", ""),
                    "sha1": object_digest(obj),
                }
            )
    rows.sort(key=lambda row: (row["object_type"], row["seq"]))
    return rows


def objects_csv_path(outdir: Path, tag: str) -> Path:
    return outdir / f"objects-{tag}.csv"


def append_rows(csv_path: Path, rows: list[dict]) -> None:
    write_header = not csv_path.exists()
    with open(csv_path, "a", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=ROW_FIELDS)
        if write_header:
            writer.writeheader()
        writer.writerows(rows)


def truncate_csv_to_completed_pages(csv_path: Path, keep_pages: set[int]) -> int:
    """恢复前清理:丢弃上次中断时可能写了一半、但未记入完成状态的页行。"""
    if not csv_path.exists():
        return 0
    with open(csv_path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        kept = [row for row in reader if int(row["page"]) in keep_pages]
    total = sum(1 for _ in open(csv_path, encoding="utf-8")) - 1
    dropped = total - len(kept)
    with open(csv_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=ROW_FIELDS)
        writer.writeheader()
        writer.writerows(kept)
    return dropped


def load_state(outdir: Path) -> dict | None:
    state_path = outdir / STATE_FILE
    if state_path.exists():
        return json.loads(state_path.read_text(encoding="utf-8"))
    return None


def save_state(outdir: Path, state: dict) -> None:
    tmp_path = outdir / (STATE_FILE + ".tmp")
    tmp_path.write_text(json.dumps(state, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    os.replace(tmp_path, outdir / STATE_FILE)


def page_record(rows: list[dict], page_number: int) -> dict:
    joined = "".join(row["sha1"] for row in rows)
    return {
        "page": page_number,
        "objects": len(rows),
        "sha256": hashlib.sha256(joined.encode("ascii")).hexdigest(),
    }


def write_manifest(outdir: Path, batch: dict, state: dict) -> None:
    documents = []
    for doc in batch["documents"]:
        doc_state = state["documents"].get(doc["tag"])
        marked = parse_pages(doc["pages"])
        if doc_state is None:
            documents.append({
                "tag": doc["tag"],
                "source": doc["source"],
                "doc_id": None,
                "marked_pages": marked,
                "pages_completed": [],
                "pending_pages": marked,
                "objects_emitted": 0,
                "status": "pending",
                "page_records": [],
            })
            continue
        completed = sorted(doc_state["pages_completed"])
        documents.append({
            "tag": doc["tag"],
            "source": doc["source"],
            "doc_id": doc_state["doc_id"],
            "marked_pages": marked,
            "pages_completed": completed,
            "pending_pages": [p for p in marked if p not in completed],
            "objects_emitted": sum(r["objects"] for r in doc_state["page_records"]),
            "status": doc_state["status"],
            "page_records": sorted(doc_state["page_records"],
                                   key=lambda r: r["page"]),
        })
    manifest = {
        "batch_id": batch["batch_id"],
        "generated_at": utcnow(),
        "documents": documents,
    }
    (outdir / MANIFEST_JSON).write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")


def write_file_listing(outdir: Path) -> None:
    """生成可逐项复核的文件清单 MANIFEST.csv(不含清单自身)。"""
    rows = []
    for path in sorted(outdir.rglob("*")):
        if not path.is_file() or path.name == MANIFEST_CSV:
            continue
        rows.append({
            "path": path.relative_to(outdir).as_posix(),
            "sha256": sha256_file(path),
            "bytes": path.stat().st_size,
        })
    with open(outdir / MANIFEST_CSV, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["path", "sha256", "bytes"])
        writer.writeheader()
        writer.writerows(rows)


def export_document(outdir: Path, state: dict, doc: dict,
                    fail_counter: dict, fail_after: int | None) -> None:
    tag = doc["tag"]
    source = Path(doc["source"])
    doc_id = sha256_file(source)
    marked = parse_pages(doc["pages"])
    doc_state = state["documents"].setdefault(tag, {
        "doc_id": doc_id,
        "source": doc["source"],
        "pages_completed": [],
        "page_records": [],
        "status": "pending",
    })
    if doc_state["doc_id"] != doc_id:
        raise SystemExit(
            f"拒绝继续: {tag} 的原档哈希与记录不符 "
            f"(记录 {doc_state['doc_id'][:12]}…, 当前 {doc_id[:12]}…),"
            f"原档可能已被调换。")

    completed = set(doc_state["pages_completed"])
    remaining = [p for p in marked if p not in completed]
    if not remaining:
        doc_state["status"] = "complete"
        save_state(outdir, state)
        print(f"[{tag}] 已完成,无需导出。")
        return

    dropped = truncate_csv_to_completed_pages(
        objects_csv_path(outdir, tag), completed)
    if dropped:
        print(f"[{tag}] 清理上次中断残留的 {dropped} 行未确认对象。")

    doc_state["status"] = "in_progress"
    save_state(outdir, state)
    print(f"[{tag}] 待导出页: {remaining}")

    pages_dir = outdir / "pages"
    pages_dir.mkdir(exist_ok=True)
    with pdfplumber.open(source) as pdf:
        for page_number in remaining:
            page = pdf.pages[page_number - 1]
            rows = extract_page_rows(doc_id, tag, page_number, page)
            append_rows(objects_csv_path(outdir, tag), rows)
            text = page.extract_text() or ""
            (pages_dir / f"{tag}-p{page_number}.txt").write_text(
                text, encoding="utf-8")
            doc_state["pages_completed"].append(page_number)
            doc_state["page_records"] = [
                r for r in doc_state["page_records"] if r["page"] != page_number
            ]
            doc_state["page_records"].append(page_record(rows, page_number))
            save_state(outdir, state)
            print(f"[{tag}] 第 {page_number} 页: {len(rows)} 个对象已登记。")
            fail_counter["count"] += 1
            if fail_after is not None and fail_counter["count"] >= fail_after:
                save_state(outdir, state)
                raise SimulatedInterruption(
                    f"模拟中断: 本次运行导出 {fail_counter['count']} 页后停止。")
    doc_state["status"] = "complete"
    save_state(outdir, state)
    print(f"[{tag}] 完成。")


def run_export(batch_path: Path, outdir: Path, only_tag: str | None,
               fail_after: int | None, fresh: bool) -> int:
    batch = json.loads(batch_path.read_text(encoding="utf-8"))
    outdir.mkdir(parents=True, exist_ok=True)

    state = load_state(outdir)
    if fresh:
        if state is not None:
            print(f"拒绝: {outdir} 已有进行中的批次,请用 resume 继续。",
                  file=sys.stderr)
            return 3
        state = {"batch_id": batch["batch_id"], "documents": {}}
    else:
        if state is None:
            print(f"拒绝: {outdir} 没有可恢复的批次状态。", file=sys.stderr)
            return 3
        if only_tag is None:
            print("拒绝: resume 必须用 --only-doc 指定获准恢复的原档。",
                  file=sys.stderr)
            return 3
        if only_tag not in {d["tag"] for d in batch["documents"]}:
            print(f"拒绝: 批次中不存在 {only_tag}。", file=sys.stderr)
            return 3

    fail_counter = {"count": 0}
    try:
        for doc in batch["documents"]:
            if only_tag is not None and doc["tag"] != only_tag:
                continue
            export_document(outdir, state, doc, fail_counter, fail_after)
    except SimulatedInterruption as exc:
        write_manifest(outdir, batch, state)
        write_file_listing(outdir)
        print(f"!! {exc}", file=sys.stderr)
        print("!! 已按最后一致状态登记清单,可用 resume --only-doc 继续。",
              file=sys.stderr)
        return 2

    write_manifest(outdir, batch, state)
    write_file_listing(outdir)
    return 0


def run_verify(outdir: Path) -> int:
    listing = outdir / MANIFEST_CSV
    if not listing.exists():
        print(f"缺少 {listing}", file=sys.stderr)
        return 3
    failures = 0
    with open(listing, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            path = outdir / row["path"]
            if not path.exists():
                print(f"FAIL {row['path']} 缺失")
                failures += 1
                continue
            actual = sha256_file(path)
            if actual != row["sha256"]:
                print(f"FAIL {row['path']} 哈希不符")
                failures += 1
            else:
                print(f"OK   {row['path']}")
    if failures:
        print(f"复核未通过: {failures} 项不符。")
        return 1
    print("复核通过: 全部文件与清单一致。")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_export = sub.add_parser("export", help="全新导出一个批次")
    p_export.add_argument("--batch", type=Path, required=True)
    p_export.add_argument("--outdir", type=Path, required=True)
    p_export.add_argument("--fail-after-pages", type=int, default=None,
                          help="演示用: 导出 N 页后模拟中断")

    p_resume = sub.add_parser("resume", help="仅继续指定的那份获准原档")
    p_resume.add_argument("--batch", type=Path, required=True)
    p_resume.add_argument("--outdir", type=Path, required=True)
    p_resume.add_argument("--only-doc", required=True,
                          help="获准恢复的原档 tag,其余档一律不动")

    p_verify = sub.add_parser("verify", help="按 MANIFEST.csv 逐项复核")
    p_verify.add_argument("--outdir", type=Path, required=True)

    args = parser.parse_args()
    if args.command == "export":
        return run_export(args.batch, args.outdir, only_tag=None,
                          fail_after=args.fail_after_pages, fresh=True)
    if args.command == "resume":
        return run_export(args.batch, args.outdir, only_tag=args.only_doc,
                          fail_after=None, fresh=False)
    return run_verify(args.outdir)


if __name__ == "__main__":
    sys.exit(main())
