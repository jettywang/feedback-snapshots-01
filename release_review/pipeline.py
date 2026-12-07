"""端到端复核管线：实际解析 → 依赖绑定 → 内容核验 → 回执与报告落盘。"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import tinycss2

from . import TASK_ID, __version__
from .binder import review_occurrence
from .css_imports import extract_imports_from_bytes
from .manifest import load_manifest
from .receipts import ReceiptStore, new_receipt_id, new_run_id
from .report import render_markdown


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _json_dump(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


@dataclass
class RunResult:
    run_id: str
    issued_at: datetime
    scene_root: Path
    out_dir: Path
    run_dir: Path
    stylesheets: list[dict[str, Any]]
    decisions: list[dict[str, Any]]
    receipts: list[dict[str, Any]]
    summary: dict[str, Any]
    report_markdown: Path
    parse_report: Path
    binding_report: Path
    summary_path: Path
    ledger_path: Path

    def receipt_index(self) -> dict[str, dict[str, Any]]:
        return {r["receipt_id"]: r for r in self.receipts}


def discover_main_stylesheets(scene_root: Path) -> list[Path]:
    styles_dir = scene_root / "site_styles"
    if not styles_dir.is_dir():
        raise FileNotFoundError(f"站点样式目录不存在: {styles_dir}")
    return sorted(p for p in styles_dir.rglob("*.css") if p.is_file())


def run_pipeline(
    scene_root: str | Path,
    out_dir: str | Path,
    *,
    fresh: bool = False,
    issued_at: datetime | None = None,
    task_id: str = TASK_ID,
) -> RunResult:
    scene_root = Path(scene_root).resolve()
    out_dir = Path(out_dir).resolve()
    issued = issued_at or datetime.now().astimezone()
    if issued.tzinfo is None:
        issued = issued.replace(tzinfo=timezone.utc)
    run_id = new_run_id(issued)
    issued_iso = issued.isoformat(timespec="seconds")

    manifest = load_manifest(scene_root)
    store = ReceiptStore(out_dir, fresh=fresh)
    run_dir = out_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    stylesheet_reports: list[dict[str, Any]] = []
    decisions: list[dict[str, Any]] = []
    receipts: list[dict[str, Any]] = []

    for main_path in discover_main_stylesheets(scene_root):
        main_rel = main_path.relative_to(scene_root).as_posix()
        data = main_path.read_bytes()
        main_sha = hashlib.sha256(data).hexdigest()
        occurrences, encoding = extract_imports_from_bytes(data, main_rel)
        sheet_report = {
            "main_stylesheet": main_rel,
            "absolute_path": str(main_path),
            "sha256": main_sha,
            "encoding": encoding,
            "import_count": len(occurrences),
            "imports": [occ.to_dict() for occ in occurrences],
        }
        stylesheet_reports.append(sheet_report)

        for occ in occurrences:
            decision = review_occurrence(occ, main_rel, manifest, scene_root)
            decision_dict = decision.to_dict()
            decisions.append(decision_dict)

            receipt_body: dict[str, Any] = {
                "schema": "release-review-receipt/1",
                "receipt_id": new_receipt_id(issued),
                "run_id": run_id,
                "task_id": task_id,
                "issued_at": issued_iso,
                "checker": {
                    "name": "release-review-console",
                    "version": __version__,
                    "parser": "tinycss2",
                    "parser_version": getattr(tinycss2, "__version__", "unknown"),
                    "parser_entry": "tinycss2.parse_stylesheet + tinycss2.bytes.decode_stylesheet_bytes",
                },
                "import": {
                    **occ.to_dict(),
                    "main_sha256": main_sha,
                    "encoding": encoding,
                },
                "binding": decision.binding,
                "material_record": decision.record,
                "material_check": decision.check.to_dict(),
                "verdict": decision.verdict,
                "confirmed_material": decision.confirmed_material,
                "preview_clues": decision.preview_clues,
                "finding_zh": decision.finding_zh,
            }
            receipt = store.issue(receipt_body)
            receipts.append(receipt)

    verdict_counts: dict[str, int] = {}
    for decision in decisions:
        verdict_counts[decision["verdict"]] = verdict_counts.get(decision["verdict"], 0) + 1

    # 同名导入文本的跨绑定守卫观测：把同名 import_url 的所有出现及其判定列出。
    same_name_occurrences: dict[str, list[dict[str, Any]]] = {}
    for decision in decisions:
        url = decision["occurrence"].get("import_url")
        if not url:
            continue
        same_name_occurrences.setdefault(url, []).append({
            "main_stylesheet": decision["main_stylesheet"],
            "line": decision["occurrence"]["line"],
            "column": decision["occurrence"]["column"],
            "rule_text": decision["occurrence"]["rule_text"],
            "binding_id": (decision.get("binding") or {}).get("binding_id"),
            "record_id": (decision.get("binding") or {}).get("record_id"),
            "verdict": decision["verdict"],
            "confirmed_local_path": (decision.get("confirmed_material") or {}).get("local_path"),
            "receipt_id": next(
                (r["receipt_id"] for r in receipts
                 if r["import"]["occurrence_id"] == decision["occurrence"]["occurrence_id"]),
                None,
            ),
        })
    same_name_groups = {
        url: occurrences
        for url, occurrences in same_name_occurrences.items()
        if len(occurrences) > 1
    }
    cross_binding_guard_ok = True
    for url, occurrences in same_name_groups.items():
        confirmed_paths = {
            item["confirmed_local_path"] for item in occurrences if item["confirmed_local_path"]
        }
        bound_records = {item["record_id"] for item in occurrences if item["record_id"]}
        if len(bound_records) > 1 and len(confirmed_paths) > 1:
            cross_binding_guard_ok = False

    verified_receipts = [
            {
                "receipt_id": r["receipt_id"],
                "run_id": r["run_id"],
                "main_stylesheet": r["import"]["main_stylesheet"],
                "position": f"{r['import']['line']}:{r['import']['column']}",
                "rule_path": r["import"]["rule_path"],
                "import_url": r["import"]["import_url"],
                "rule_text": r["import"]["rule_text"],
                "material": r["confirmed_material"],
            }
            for r in receipts if r["verdict"] == "verified_approved"
        ]
    name_only_receipts = [
            {
                "receipt_id": r["receipt_id"],
                "main_stylesheet": r["import"]["main_stylesheet"],
                "position": f"{r['import']['line']}:{r['import']['column']}",
                "rule_path": r["import"]["rule_path"],
                "import_url": r["import"]["import_url"],
                "rule_text": r["import"]["rule_text"],
                "verdict": r["verdict"],
                "binding_record_id": (r.get("binding") or {}).get("record_id"),
                "bound_local_path": (
                    (r.get("material_check") or {}).get("resolved_path")
                    or (r.get("material_record") or {}).get("local_path")
                ),
                "reason_zh": r["finding_zh"],
            }
            for r in receipts if r["verdict"] != "verified_approved"
        ]

    summary = {
        "task_id": task_id,
        "run_id": run_id,
        "issued_at": issued_iso,
        "scene_root": str(scene_root),
        "stylesheet_count": len(stylesheet_reports),
        "total_imports": len(decisions),
        "receipt_count": len(receipts),
        "verdict_counts": verdict_counts,
        "reviewed_imports": verified_receipts,
        "name_only_or_preview_imports": name_only_receipts,
        "same_name_manifest_groups": manifest.same_name_groups(),
        "same_name_import_occurrences": same_name_groups,
        "cross_binding_guard_ok": cross_binding_guard_ok,
        "verified_receipts": verified_receipts,
    }

    parse_report = {
        "schema": "release-parse-report/1",
        "run_id": run_id,
        "issued_at": issued_iso,
        "parser": {
            "name": "tinycss2",
            "version": getattr(tinycss2, "__version__", "unknown"),
        },
        "stylesheets": stylesheet_reports,
    }
    binding_report = {
        "schema": "release-binding-report/1",
        "run_id": run_id,
        "issued_at": issued_iso,
        "manifest": manifest.raw,
        "decisions": decisions,
        "summary": summary,
    }
    markdown = render_markdown(
        task_id=task_id,
        run_id=run_id,
        issued_at=issued_iso,
        scene_root=str(scene_root),
        parser_version=getattr(tinycss2, "__version__", "unknown"),
        stylesheets=stylesheet_reports,
        decisions=decisions,
        receipts=receipts,
        manifest_raw=manifest.raw,
        summary=summary,
    )

    parse_path = run_dir / "parse-report.json"
    binding_path = run_dir / "binding-report.json"
    summary_path = run_dir / "run-summary.json"
    markdown_path = run_dir / "review-report.md"
    _json_dump(parse_path, parse_report)
    _json_dump(binding_path, binding_report)
    _json_dump(summary_path, summary)
    markdown_path.write_text(markdown, encoding="utf-8")

    # 最新一次运行的稳定入口副本。
    _json_dump(out_dir / "parse-report.json", parse_report)
    _json_dump(out_dir / "binding-report.json", binding_report)
    _json_dump(out_dir / "summary.json", summary)
    _json_dump(
        out_dir / "audit-result.json",
        {
            "schema": "release-audit-result/1",
            "task_id": task_id,
            "run_id": run_id,
            "issued_at": issued_iso,
            "headline": (
                f"共 {summary['total_imports']} 条导入："
                f"{len(verified_receipts)} 条已用本地批准资料复核，"
                f"{len(name_only_receipts)} 条仅看到名字/声明或只保留预览线索。"
            ),
            "reviewed_imports": verified_receipts,
            "name_only_or_preview_imports": name_only_receipts,
            "cross_binding_guard_ok": cross_binding_guard_ok,
            "receipt_ledger": str(store.ledger_path.relative_to(out_dir))
            if store.ledger_path.is_relative_to(out_dir)
            else str(store.ledger_path),
        },
    )
    (out_dir / "review-report.md").write_text(markdown, encoding="utf-8")

    return RunResult(
        run_id=run_id,
        issued_at=issued,
        scene_root=scene_root,
        out_dir=out_dir,
        run_dir=run_dir,
        stylesheets=stylesheet_reports,
        decisions=decisions,
        receipts=receipts,
        summary=summary,
        report_markdown=markdown_path,
        parse_report=parse_path,
        binding_report=binding_path,
        summary_path=summary_path,
        ledger_path=store.ledger_path,
    )
