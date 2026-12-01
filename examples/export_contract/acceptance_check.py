#!/usr/bin/env python
"""End-to-end acceptance for the source-scoped shared export contract.

Scenario (task FB-20261202-WORK-58263):

* Two synthetic PDFs (``announcement-a`` / ``announcement-b``) share the exact
  announcement text and page layout but differ in the placeholder metadata
  ``Author`` and in the private page annotations.
* Each document is exported through the shared contract as two *public*
  exports (CSV and JSON) and one *internal* export (JSON).
* A third PDF (``announcement-clean``) has no annotations; its processing
  report must explicitly record the empty annotation result and stay
  queryable.

The script regenerates the fixtures, runs the export matrix through
``pdfplumber.export``, exercises the ``pdfplumber`` CLI once, and verifies
that every visible difference between documents A and B matches exactly the
planted metadata/annotation selection. It writes machine-readable evidence to
``out/comparison-result.json`` and exits non-zero on any failed check.

Run from the repository root:

    .venv/bin/python examples/export_contract/acceptance_check.py
"""

from __future__ import annotations

import csv
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Sequence

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import pdfplumber  # noqa: E402
from pdfplumber.export import (  # noqa: E402
    PUBLIC_CSV_COLUMNS,
    load_processing_report,
    write_contract_export,
)
import synthetic_pdf as fixtures  # noqa: E402

FIXTURE_DIR = HERE / "fixtures"
OUT_DIR = HERE / "out"

PUBLIC_EXPORTS = [("public", "csv"), ("public", "json")]
INTERNAL_EXPORTS = [("internal", "json")]


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


CHECKS: List[Check] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    CHECKS.append(Check(name=name, ok=bool(ok), detail=detail))
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {name}" + (f" -- {detail}" if detail else ""))
    return bool(ok)


def diff_paths(x: Any, y: Any, path: str = "") -> List[str]:
    """Return leaf paths where two JSON-ish structures differ."""
    differences: List[str] = []
    if isinstance(x, dict) and isinstance(y, dict):
        for key in sorted(set(x) | set(y)):
            child = f"{path}.{key}" if path else str(key)
            if key not in x or key not in y:
                differences.append(f"{child} (present in only one document)")
            else:
                differences.extend(diff_paths(x[key], y[key], child))
    elif isinstance(x, list) and isinstance(y, list):
        if len(x) != len(y):
            differences.append(f"{path} (list length {len(x)} != {len(y)})")
        for index, (item_x, item_y) in enumerate(zip(x, y)):
            differences.extend(diff_paths(item_x, item_y, f"{path}[{index}]"))
    elif x != y:
        differences.append(path)
    return differences


def read_csv_header(path: Path) -> List[str]:
    with path.open(encoding="utf-8", newline="") as handle:
        return next(csv.reader(handle))


def scan_secrets(text: str, secrets: Sequence[str]) -> List[str]:
    return [secret for secret in secrets if secret in text]


def run_export_matrix(paths: Dict[str, Path]) -> Dict[str, Dict[str, Path]]:
    artifacts: Dict[str, Dict[str, Path]] = {}
    for key, pdf_path in paths.items():
        artifacts[key] = {}
        profiles_formats = PUBLIC_EXPORTS + INTERNAL_EXPORTS
        for profile, fmt in profiles_formats:
            stem = pdf_path.stem
            export_path = OUT_DIR / f"{stem}.{profile}.{fmt}"
            report_path = OUT_DIR / f"{stem}.{profile}.{fmt}.report.json"
            with pdfplumber.open(pdf_path) as pdf:
                write_contract_export(
                    pdf,
                    export_path,
                    profile=profile,
                    fmt=fmt,
                    report_path=report_path,
                )
            artifacts[key][f"{profile}-{fmt}"] = export_path
            artifacts[key][f"{profile}-{fmt}-report"] = report_path
    return artifacts


def cli_smoke(pdf_a: Path) -> None:
    out_csv = OUT_DIR / "cli-smoke-announcement-a.public.csv"
    report_json = OUT_DIR / "cli-smoke-announcement-a.report.json"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pdfplumber.cli",
            str(pdf_a),
            "--profile",
            "public",
            "--format",
            "csv",
            "--out",
            str(out_csv),
            "--report",
            str(report_json),
        ],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    check(
        "cli: pdfplumber --profile public --format csv exits 0",
        proc.returncode == 0,
        proc.stderr.strip()[-500:] if proc.returncode else "CLI contract route OK",
    )
    if out_csv.exists():
        header = read_csv_header(out_csv)
        check(
            "cli: public CSV header matches the format column plan",
            header == PUBLIC_CSV_COLUMNS,
            ",".join(header),
        )
        spec_a = fixtures.FIXTURE_SPECS[0]
        leaks = scan_secrets(out_csv.read_text(encoding="utf-8"), spec_a.secret_strings)
        check("cli: public CSV has no planted secrets", not leaks, f"leaks={leaks}")
    if report_json.exists():
        report = load_processing_report(report_json)
        check(
            "cli: report written and queryable",
            report.get("status") == "completed" and report.get("profile") == "public",
        )


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print("== 1. 生成两份同文异源合成文档（及无注记对照） ==")
    fixture_paths = fixtures.write_fixtures(FIXTURE_DIR)
    for key, path in fixture_paths.items():
        spec = next(s for s in fixtures.FIXTURE_SPECS if s.key == key)
        print(
            f"  - {key}: {path.name} ({path.stat().st_size} bytes) "
            f"author={spec.author!r} notes={sum(len(p) for p in spec.notes)}"
        )

    print("== 2. 执行导出矩阵：两种公开导出（CSV/JSON）+ 一种内部导出（JSON） ==")
    artifacts = run_export_matrix(fixture_paths)

    spec_a = fixtures.FIXTURE_SPECS[0]
    spec_b = fixtures.FIXTURE_SPECS[1]

    csv_a = artifacts["a"]["public-csv"]
    csv_b = artifacts["b"]["public-csv"]
    json_a = artifacts["a"]["public-json"]
    json_b = artifacts["b"]["public-json"]
    internal_a = artifacts["a"]["internal-json"]
    internal_b = artifacts["b"]["internal-json"]
    clean_public_json = artifacts["clean"]["public-json"]
    clean_report = artifacts["clean"]["public-json-report"]
    report_a_public_json = artifacts["a"]["public-json-report"]

    print("== 3. 比对两种公开导出：A/B 必须完全一致且不含受限来源 ==")
    check(
        "public CSV A and B are byte-identical",
        csv_a.read_bytes() == csv_b.read_bytes(),
        f"{csv_a.name} vs {csv_b.name}",
    )
    header_a = read_csv_header(csv_a)
    check(
        "public CSV actual columns follow the format plan",
        header_a == PUBLIC_CSV_COLUMNS,
        ",".join(header_a),
    )
    csv_rows = list(csv.DictReader(csv_a.open(encoding="utf-8", newline="")))
    check(
        "public CSV retains page numbers for both pages",
        [row["page_number"] for row in csv_rows] == ["1", "2"],
        str([row["page_number"] for row in csv_rows]),
    )

    pub_doc_a = json.loads(json_a.read_text(encoding="utf-8"))
    pub_doc_b = json.loads(json_b.read_text(encoding="utf-8"))
    check(
        "public JSON A and B payloads are identical",
        pub_doc_a == pub_doc_b,
    )
    check(
        "public JSON files are byte-identical (identity-free public envelope)",
        json_a.read_bytes() == json_b.read_bytes(),
    )
    check(
        "public JSON exposes only text+structure sections",
        set(pub_doc_a.keys())
        == {"contract", "profile", "format", "columns", "pages", "diagnostics"}
        and all(
            set(page.keys()) == set(PUBLIC_CSV_COLUMNS) for page in pub_doc_a["pages"]
        ),
        f"top={sorted(pub_doc_a.keys())}",
    )
    check(
        "public JSON retains page numbers 1..2",
        [page["page_number"] for page in pub_doc_a["pages"]] == [1, 2],
    )

    all_secrets_ab = list(dict.fromkeys(spec_a.secret_strings + spec_b.secret_strings))
    for label, path in (
        ("public CSV A", csv_a),
        ("public CSV B", csv_b),
        ("public JSON A", json_a),
        ("public JSON B", json_b),
    ):
        leaks = scan_secrets(path.read_text(encoding="utf-8"), all_secrets_ab)
        check(
            f"{label} contains no placeholder author or private note",
            not leaks,
            f"leaks={leaks}" if leaks else "clean",
        )

    # The public processing ledgers carry locators/decisions but never values.
    for label, report_path in (
        ("public report A (JSON)", report_a_public_json),
        ("public report B (CSV)", artifacts["b"]["public-csv-report"]),
    ):
        report_text = report_path.read_text(encoding="utf-8")
        leaks = scan_secrets(report_text, all_secrets_ab)
        check(
            f"{label} ledger has locators but no secret values",
            not leaks,
            f"leaks={leaks}" if leaks else "locator-only ledger",
        )

    print("== 4. 比对一种内部导出：差异必须恰好是种植的作者与私有注记 ==")
    int_doc_a = json.loads(internal_a.read_text(encoding="utf-8"))
    int_doc_b = json.loads(internal_b.read_text(encoding="utf-8"))
    check(
        "internal JSON carries the global metadata Author per document",
        int_doc_a["metadata"].get("Author") == spec_a.author
        and int_doc_b["metadata"].get("Author") == spec_b.author,
        f"A={int_doc_a['metadata'].get('Author')!r} B={int_doc_b['metadata'].get('Author')!r}",
    )
    check(
        "internal JSON preserves the identical announcement text",
        [p["text"] for p in int_doc_a["pages"]]
        == [p["text"] for p in int_doc_b["pages"]]
        == [p["text"] for p in pub_doc_a["pages"]],
    )

    diffs = diff_paths(
        {"metadata": int_doc_a["metadata"], "pages": int_doc_a["pages"]},
        {"metadata": int_doc_b["metadata"], "pages": int_doc_b["pages"]},
    )
    expected_diffs = {
        "metadata.Author",
        "pages[0].annotations[0].title",
        "pages[0].annotations[0].contents",
        "pages[1].annotations[0].title",
        "pages[1].annotations[0].contents",
    }
    check(
        "internal A/B visible diff is exactly the planted selection",
        set(diffs) == expected_diffs,
        "diff=" + json.dumps(diffs, ensure_ascii=False),
    )
    for label, doc, own_spec, other_spec in (
        ("internal A", int_doc_a, spec_a, spec_b),
        ("internal B", int_doc_b, spec_b, spec_a),
    ):
        raw = json.dumps(doc, ensure_ascii=False)
        own_leaks = scan_secrets(raw, own_spec.secret_strings)
        other_leaks = scan_secrets(raw, other_spec.secret_strings)
        check(
            f"{label} contains its own private sources",
            not not own_leaks,
            f"found={own_leaks}",
        )
        check(
            f"{label} does not contain the other document's secrets",
            not other_leaks,
            f"cross-leaks={other_leaks}",
        )

    check(
        "internal JSON embeds the full diagnostics ledger",
        int_doc_a["diagnostics"]["status"] == "completed"
        and int_doc_a["diagnostics"]["profile"] == "internal"
        and int_doc_a["diagnostics"]["sources"]["annotations"]["count"] == 2,
    )

    print("== 5. 无明示注记资料时，处理结果仍可查询 ==")
    clean_report_data = load_processing_report(clean_report)
    annot_source = clean_report_data["sources"]["annotations"]
    check(
        "clean document report explicitly records absent annotations",
        annot_source["present"] is False
        and annot_source["count"] == 0
        and annot_source["result"] == "no_annotation_material"
        and "annotations" in clean_report_data.get("empty_sources", []),
        json.dumps(
            {k: annot_source[k] for k in ("present", "count", "result")},
            ensure_ascii=False,
        ),
    )
    clean_pub = json.loads(clean_public_json.read_text(encoding="utf-8"))
    check(
        "clean document public surface equals A/B public pages",
        clean_pub["pages"] == pub_doc_a["pages"],
    )
    clean_int = json.loads(
        artifacts["clean"]["internal-json"].read_text(encoding="utf-8")
    )
    check(
        "clean document internal pages carry empty annotation lists",
        all(page["annotations"] == [] for page in clean_int["pages"]),
    )
    queried = load_processing_report(clean_report)
    check(
        "processing result is queryable via load_processing_report",
        queried["contract"] == "pdfplumber.shared_export"
        and queried["status"] == "completed",
    )

    print("== 6. CLI 出口冒烟（pdfplumber --profile public --format csv） ==")
    cli_smoke(fixture_paths["a"])

    print("== 7. 写出结构化比对结果 ==")
    result = {
        "scenario": fixtures.CONTRACT_SCENARIO,
        "all_passed": all(check.ok for check in CHECKS),
        "checks": [check.to_dict() for check in CHECKS],
        "internal_diff_paths": diffs,
        "artifacts": {
            key: {name: str(path.relative_to(ROOT)) for name, path in group.items()}
            for key, group in artifacts.items()
        },
    }
    (OUT_DIR / "comparison-result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    passed = sum(1 for check in CHECKS if check.ok)
    print(f"\n比对完成：{passed}/{len(CHECKS)} 项检查通过。")
    if result["all_passed"]:
        print(
            "结论：两种公开导出在 A/B 间完全一致且不含作者/注记；"
            "内部导出的可见差异与种植选择逐项吻合；无注记文档的处理结果可查。"
        )
        return 0
    print("结论：存在未通过检查，请查看 out/comparison-result.json。", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
