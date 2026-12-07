"""End-to-end verification for the customer-id evidence deliverable.

Runs every invariant the task requires and writes
verification/verification_report.json + verification_summary.md.
Exit code is non-zero if any hard check fails.  LibreOffice rendering and the
secondary xlrd 1.2.0 reader are independent compatibility cross-checks.
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

from biff_audit import walk_records, find_cell_record  # noqa: E402
from display_recompute import run_selftest  # noqa: E402
import extract_evidence as ee  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
WS_ROOT = ROOT.parent
FIXTURES = ROOT / "fixtures"
EVIDENCE = ROOT / "evidence"
VERIF = ROOT / "verification"
LO_RENDER = ROOT / "lo-render"

FILE_SPECS = [
    ("workbook_a", FIXTURES / "customer_ids_a.xls"),
    ("workbook_b", FIXTURES / "customer_ids_b.xls"),
    ("workbook_a_mutated_one_format", FIXTURES / "customer_ids_a_mutated_one_format.xls"),
]


class Checks:
    def __init__(self) -> None:
        self.results: List[Dict[str, Any]] = []

    def check(self, name: str, ok: bool, detail: Any = None, hard: bool = True) -> bool:
        self.results.append({
            "name": name, "ok": bool(ok), "hard": hard,
            "detail": detail if isinstance(detail, (str, int, float, bool, type(None)))
            else json.loads(json.dumps(detail, ensure_ascii=False, default=str)),
        })
        return bool(ok)

    @property
    def hard_failures(self) -> List[Dict[str, Any]]:
        return [r for r in self.results if not r["ok"] and r["hard"]]


def index_rows(report: Dict[str, Any], label: str) -> Dict[str, Dict[str, Any]]:
    for f in report["files"]:
        if f.get("file_label") == label:
            return {r["coord"]: r for r in f["comparison_rows"] if r["colx"] == 0}
    raise KeyError(label)


def run_lo_csv_crosscheck(chk: Checks, report: Dict[str, Any]) -> Dict[str, Any]:
    soffice = shutil.which("soffice")
    fallback = Path(
        "/Users/apple/.cache/codex-runtimes/codex-primary-runtime/dependencies/"
        "bin/override/soffice"
    )
    if not soffice and fallback.exists():
        soffice = str(fallback)
    if not soffice:
        chk.check("libreoffice_csv_crosscheck", False, "soffice not found", hard=False)
        return {"status": "skipped", "reason": "soffice unavailable"}

    tmp_dir = Path(os.environ.get("TMPDIR", "/tmp")) / "lo-verify"
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    out_dir = tmp_dir / "csv"
    out_dir.mkdir()
    LO_RENDER.mkdir(parents=True, exist_ok=True)

    cross: Dict[str, Any] = {"status": "ran", "files": {}}
    filter_spec = "csv:Text - txt - csv (StarCalc):44,34,76,1"
    for label, src in FILE_SPECS:
        if not src.exists():
            continue
        staged = tmp_dir / ("%s.xls" % label)
        shutil.copyfile(src, staged)
        proc = subprocess.run(
            [soffice, "--headless", "--norestore",
             "--convert-to", filter_spec, "--outdir", str(out_dir), str(staged)],
            capture_output=True, text=True, timeout=240,
        )
        csv_path = out_dir / ("%s.csv" % label)
        if not csv_path.exists():
            cross["files"][label] = {"ok": False, "error": proc.stderr[-500:]}
            chk.check("lo_csv_render_%s" % label, False, proc.stderr[-300:])
            continue
        rendered_copy = LO_RENDER / ("%s.csv" % label)
        shutil.copyfile(csv_path, rendered_copy)
        with open(csv_path, encoding="utf-8") as handle:
            csv_rows = list(csv.reader(handle))
        id_rows = index_rows(report, label)
        mismatches = []
        compared = []
        for coord, row in id_rows.items():
            excel_row = int(coord[1:]) - 1
            if excel_row >= len(csv_rows):
                mismatches.append({"coord": coord, "problem": "csv missing row"})
                continue
            lo_value = csv_rows[excel_row][0] if csv_rows[excel_row] else ""
            expected = row["display_confirmed"]
            expected_str = "" if expected is None else str(expected)
            ok = lo_value == expected_str
            compared.append({"coord": coord, "xlrd_recompute_or_text": expected_str,
                             "libreoffice_csv": lo_value, "match": ok})
            if not ok:
                mismatches.append({"coord": coord, "expected": expected_str,
                                    "libreoffice": lo_value})
        cross["files"][label] = {
            "ok": not mismatches, "compared": compared, "mismatches": mismatches,
            "csv_copy": str(rendered_copy.relative_to(ROOT)),
        }
        chk.check("libreoffice_csv_display_%s" % label, not mismatches,
                  {"mismatches": mismatches, "compared_count": len(compared)})
    return cross


def run_secondary_reader_check(chk: Checks) -> None:
    probe = ROOT / "src" / "secondary_reader.py"
    paths = [str(p) for _, p in FILE_SPECS if p.exists()]
    # Do not inherit PYTHONPATH (run_all exports the workspace root so the
    # primary reader resolves the in-repo xlrd); the secondary probe must use
    # each interpreter's own installed xlrd to be a genuine second reader.
    child_env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    candidates = [
        "/Users/apple/miniconda3/bin/python",
        "/usr/bin/python3",
    ]
    for py in candidates:
        if not Path(py).exists():
            continue
        try:
            proc = subprocess.run([py, str(probe), *paths], capture_output=True,
                                  text=True, timeout=120,
                                  cwd=os.environ.get("TMPDIR", "/tmp"), env=child_env)
            if proc.returncode == 0 and proc.stdout.strip():
                detail = json.loads(proc.stdout.strip())
                chk.check("secondary_xlrd_reader_%s" % Path(py).parent.parent.name
                          + "_" + Path(py).name, True, detail, hard=False)
            else:
                chk.check("secondary_xlrd_reader_%s" % Path(py).parent.parent.name
                          + "_" + Path(py).name, False,
                          (proc.stderr[-300:] or proc.stdout[-300:]), hard=False)
        except Exception as exc:  # noqa: BLE001
            chk.check("secondary_xlrd_reader_%s" % Path(py).parent.name, False,
                      repr(exc), hard=False)


def main() -> int:
    VERIF.mkdir(parents=True, exist_ok=True)
    chk = Checks()

    selftest = run_selftest()
    chk.check("formatter_selftest_all_pass", selftest["failure_count"] == 0,
              {"passed": selftest["passed_count"], "failures": selftest["failure_count"]})

    report = ee.build_report(FILE_SPECS)
    (EVIDENCE / "evidence_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    ee.write_csv(report, EVIDENCE / "comparison.csv")
    ee.write_markdown(report, EVIDENCE / "comparison.md")

    labels = {f.get("file_label"): f for f in report["files"] if f.get("exists")}
    chk.check("three_fixtures_present",
              all(k in labels for k in ("workbook_a", "workbook_b",
                                        "workbook_a_mutated_one_format")),
              {k: labels.get(k, {}).get("path") for k in
               ("workbook_a", "workbook_b", "workbook_a_mutated_one_format")})

    for label, path in FILE_SPECS:
        magic = path.read_bytes()[:8] if path.exists() else b""
        chk.check("ole_magic_%s" % label, magic == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
                  magic.hex())

    crosswalk = {item["format_key"]: item for item in report["same_index_different_definition"]}
    chk.check("same_index_164_different_zero_padding",
              crosswalk.get(164, {}).get("definition_in_workbook_a") == "00000"
              and crosswalk.get(164, {}).get("definition_in_workbook_b") == "000000"
              and crosswalk[164]["different_definitions"], crosswalk.get(164))
    chk.check("same_index_165_different_prefix_definitions",
              crosswalk.get(165, {}).get("definition_in_workbook_a") == '"CUST-"00000'
              and crosswalk.get(165, {}).get("definition_in_workbook_b") == '"B-"000000',
              crosswalk.get(165))

    a_rows = index_rows(report, "workbook_a")
    b_rows = index_rows(report, "workbook_b")
    m_rows = index_rows(report, "workbook_a_mutated_one_format")

    chk.check("A_A2_text_00123",
              a_rows["A2"]["xlrd_ctype_name"] == "TEXT"
              and a_rows["A2"]["raw_value_repr"] == "'00123'"
              and a_rows["A2"]["display_confirmed"] == "00123"
              and a_rows["A2"]["workbook_format_str"] == "@",
              {k: a_rows["A2"][k] for k in
               ("xlrd_ctype_name", "raw_value_repr", "display_confirmed",
                "workbook_format_key", "workbook_format_str")})
    chk.check("A_A3_number_123_pad5_recomputes_00123",
              a_rows["A3"]["xlrd_ctype_name"] == "NUMBER"
              and a_rows["A3"]["raw_value_repr"] == "123.0"
              and a_rows["A3"]["workbook_format_key"] == 164
              and a_rows["A3"]["workbook_format_str"] == "00000"
              and a_rows["A3"]["display_confirmed"] == "00123"
              and a_rows["A3"]["display_status"] == "confirmed_recomputed_from_workbook_format",
              {k: a_rows["A3"][k] for k in
               ("xlrd_ctype_name", "raw_value_repr", "workbook_format_key",
                "workbook_format_str", "display_confirmed", "display_status")})
    chk.check("A_display_00123_collision_text_vs_number",
              a_rows["A2"]["display_confirmed"] == a_rows["A3"]["display_confirmed"]
              and a_rows["A2"]["source_fingerprint"] != a_rows["A3"]["source_fingerprint"]
              and a_rows["A2"]["xlrd_ctype"] != a_rows["A3"]["xlrd_ctype"],
              {"A2_fp": a_rows["A2"]["source_fingerprint"][:16],
               "A3_fp": a_rows["A3"]["source_fingerprint"][:16]})
    chk.check("A_prefix_format_A5_vs_text_A6",
              a_rows["A5"]["display_confirmed"] == "CUST-00123"
              and a_rows["A5"]["workbook_format_str"] == '"CUST-"00000'
              and a_rows["A6"]["xlrd_ctype_name"] == "TEXT"
              and a_rows["A6"]["raw_value_repr"] == "'CUST-00123'"
              and a_rows["A6"]["display_confirmed"] == "CUST-00123"
              and a_rows["A5"]["source_fingerprint"] != a_rows["A6"]["source_fingerprint"],
              {"A5": a_rows["A5"]["display_confirmed"], "A6": a_rows["A6"]["display_confirmed"]})
    chk.check("A_pad42_collision_A7_A8",
              a_rows["A7"]["display_confirmed"] == a_rows["A8"]["display_confirmed"] == "00042"
              and a_rows["A7"]["xlrd_ctype_name"] == "TEXT"
              and a_rows["A8"]["xlrd_ctype_name"] == "NUMBER",
              {"A7": a_rows["A7"]["raw_value_repr"], "A8": a_rows["A8"]["raw_value_repr"]})

    chk.check("B_A2_text_000123_vs_A3_number_pad6",
              b_rows["A2"]["raw_value_repr"] == "'000123'"
              and b_rows["A2"]["xlrd_ctype_name"] == "TEXT"
              and b_rows["A3"]["raw_value_repr"] == "123.0"
              and b_rows["A3"]["workbook_format_str"] == "000000"
              and b_rows["A3"]["display_confirmed"] == "000123"
              and b_rows["A2"]["display_confirmed"] == b_rows["A3"]["display_confirmed"]
              and b_rows["A2"]["source_fingerprint"] != b_rows["A3"]["source_fingerprint"],
              {"A2": b_rows["A2"]["display_confirmed"], "A3": b_rows["A3"]["display_confirmed"]})
    chk.check("cross_file_same_display_00123_distinct_sources",
              b_rows["A4"]["raw_value_repr"] == "'00123'"
              and b_rows["A4"]["display_confirmed"] == "00123"
              and a_rows["A2"]["display_confirmed"] == "00123"
              and a_rows["A3"]["display_confirmed"] == "00123",
              {"A_A2": "workbook_a!A2 text", "A_A3": "workbook_a!A3 number+fmt164(00000)",
               "B_A4": "workbook_b!A4 text"})

    for label, f in labels.items():
        groups = f["collision_groups_column_a"]
        for group in groups:
            if group["collision"]:
                chk.check("per_file_collision_%s_%s_unique_sources" % (label, group["display"]),
                         group["member_count"] == group["distinct_source_fingerprints"]
                         and group["distinct_source_fingerprints"] > 1,
                         {"display": group["display"],
                          "members": [m["coord"] for m in group["members"]],
                          "fingerprints": group["distinct_source_fingerprints"]})
        fps = [r["source_fingerprint"] for r in f["comparison_rows"]]
        chk.check("all_source_fingerprints_unique_%s" % label, len(fps) == len(set(fps)),
                  {"rows": len(fps), "unique": len(set(fps))})

    for label, f in labels.items():
        snap_n = f["snapshot_without_format_info"]
        none_xf = all(c["cell_xf_index"] is None
                      for s in snap_n["sheets"] for c in s["cells"])
        zero_index_rows = all(s["cell_xf_index_rows"] == 0 for s in snap_n["sheets"])
        chk.check("no_format_read_cell_xf_absent_%s" % label, none_xf and zero_index_rows,
                  {"cell_xf_index_rows": [s["cell_xf_index_rows"] for s in snap_n["sheets"]]})
        snap_f = f["snapshot_with_format_info"]
        type_value_equal = True
        details = []
        fcells = {(s["sheet_index"], c["rowx"], c["colx"]): c
                  for s in snap_f["sheets"] for c in s["cells"]}
        for s in snap_n["sheets"]:
            for c in s["cells"]:
                fc = fcells[(s["sheet_index"], c["rowx"], c["colx"])]
                if fc["ctype"] != c["ctype"] or fc["value_repr"] != c["value_repr"]:
                    type_value_equal = False
                    details.append(c["coord"])
        chk.check("raw_type_value_stable_across_modes_%s" % label, type_value_equal, details)

    gap_rows = [r for r in report["all_rows"]
                if r["mode_no_format"]["display_status"].startswith("EVIDENCE_GAP")]
    chk.check("mode_no_format_gaps_preserved_for_all_numeric_id_cells",
              len(gap_rows) == 11
              and all(r["display_status"] == "confirmed_recomputed_from_workbook_format"
                      for r in gap_rows),
              {"gap_count": len(gap_rows),
               "coords": ["%s!%s" % (r["file_label"], r["coord"]) for r in gap_rows]})

    mut_audit_path = EVIDENCE / "mutation_audit.json"
    mut_audit = json.loads(mut_audit_path.read_text(encoding="utf-8")) if mut_audit_path.exists() else {}
    src_bytes = FILE_SPECS[0][1].read_bytes()
    mut_bytes = FILE_SPECS[2][1].read_bytes()
    direct_diffs = [i for i, (x, y) in enumerate(zip(src_bytes, mut_bytes)) if x != y]
    chk.check("mutation_byte_diff_exactly_one_ixfe_byte",
              len(src_bytes) == len(mut_bytes)
              and direct_diffs == mut_audit.get("byte_diff", {}).get("changed_byte_offsets")
              and len(direct_diffs) == 1,
              {"direct_diffs": direct_diffs,
               "audit_diffs": mut_audit.get("byte_diff", {}).get("changed_byte_offsets")})
    loc = find_cell_record(str(FILE_SPECS[2][1]), "A3")
    chk.check("mutation_patch_offset_matches_A3_ixfe_field",
              loc is not None and direct_diffs and direct_diffs[0]
              == loc["file_offset_of_ixfe_low_byte"],
              {"patched_offsets": direct_diffs,
               "a3_ixfe_low_file_offset": loc["file_offset_of_ixfe_low_byte"] if loc else None,
               "mutated_A3_parsed": loc["record"]["parsed"] if loc else None})

    changed_coords = []
    for coord in a_rows:
        a = a_rows[coord]
        m = m_rows[coord]
        xf_changed = a["cell_xf_index_with_format_info"] != m["cell_xf_index_with_format_info"]
        value_same = (a["xlrd_ctype"] == m["xlrd_ctype"]
                      and a["raw_value_repr"] == m["raw_value_repr"])
        if xf_changed:
            changed_coords.append(coord)
        chk.check("mutation_untouched_value_type_%s" % coord, value_same,
                  {"a": (a["xlrd_ctype_name"], a["raw_value_repr"]),
                   "m": (m["xlrd_ctype_name"], m["raw_value_repr"])})
    chk.check("mutation_only_A3_xf_changed", changed_coords == ["A3"], changed_coords)
    chk.check("mutation_A3_chain_and_display_changed",
              m_rows["A3"]["cell_xf_index_with_format_info"] == 4
              and m_rows["A3"]["workbook_format_key"] == 165
              and m_rows["A3"]["workbook_format_str"] == '"CUST-"00000'
              and m_rows["A3"]["display_confirmed"] == "CUST-00123"
              and a_rows["A3"]["display_confirmed"] == "00123",
              {"before": a_rows["A3"]["display_confirmed"],
               "after": m_rows["A3"]["display_confirmed"]})
    fmt_a = labels["workbook_a"]["snapshot_with_format_info"]["format_map"]
    fmt_m = labels["workbook_a_mutated_one_format"]["snapshot_with_format_info"]["format_map"]
    xf_a = labels["workbook_a"]["snapshot_with_format_info"]["xf_list"]
    xf_m = labels["workbook_a_mutated_one_format"]["snapshot_with_format_info"]["xf_list"]
    chk.check("mutation_format_and_xf_tables_identical", fmt_a == fmt_m and xf_a == xf_m,
              {"format_map_equal": fmt_a == fmt_m, "xf_list_equal": xf_a == xf_m})
    chk.check("mutation_A3_now_shares_display_with_A5_A6_but_distinct_coord",
              m_rows["A3"]["display_confirmed"] == m_rows["A5"]["display_confirmed"]
              == m_rows["A6"]["display_confirmed"] == "CUST-00123"
              and len({m_rows["A3"]["source_fingerprint"],
                       m_rows["A5"]["source_fingerprint"],
                       m_rows["A6"]["source_fingerprint"]}) == 3,
              {"A3_coord": m_rows["A3"]["coord"], "A5_coord": m_rows["A5"]["coord"],
               "A6_coord": m_rows["A6"]["coord"]})

    lo_cross = run_lo_csv_crosscheck(chk, report)
    (EVIDENCE / "lo_render_crosscheck.json").write_text(
        json.dumps(lo_cross, ensure_ascii=False, indent=2), encoding="utf-8")
    run_secondary_reader_check(chk)

    summary = {
        "total_checks": len(chk.results),
        "passed": sum(1 for r in chk.results if r["ok"]),
        "failed": len(chk.hard_failures),
        "soft_failures": [r for r in chk.results if not r["ok"] and not r["hard"]],
        "checks": chk.results,
        "lo_crosscheck_status": lo_cross.get("status"),
    }
    (VERIF / "verification_report.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    md = ["# 验证报告", "",
          "- 检查总数: %d" % summary["total_checks"],
          "- 通过: %d" % summary["passed"],
          "- 硬性失败: %d" % summary["failed"],
          "- 软警告(可选交叉检查): %d" % len(summary["soft_failures"]), "",
          "| 检查 | 结果 | 说明 |", "| --- | --- | --- |"]
    for r in chk.results:
        status = "PASS" if r["ok"] else ("FAIL" if r["hard"] else "SKIP/WARN")
        detail = r["detail"]
        detail_text = json.dumps(detail, ensure_ascii=False) if not isinstance(detail, str) else detail
        detail_text = detail_text.replace("|", "\\|")[:240]
        md.append("| %s | %s | %s |" % (r["name"], status, detail_text))
    (VERIF / "verification_summary.md").write_text("\n".join(md), encoding="utf-8")

    print(json.dumps({k: summary[k] for k in ("total_checks", "passed", "failed")},
                     ensure_ascii=False))
    for r in chk.results:
        if not r["ok"]:
            print(("HARD-FAIL " if r["hard"] else "SOFT-WARN ") + r["name"] +
                  " :: " + json.dumps(r["detail"], ensure_ascii=False)[:300])
    print("wrote verification/verification_report.json and verification_summary.md")
    return 1 if chk.hard_failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
