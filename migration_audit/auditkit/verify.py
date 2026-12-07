"""迁移核对引擎：从保存的 xlsx 读回真实序列，与纪元标志、批准证据对账。

核对链（每一行都落到具体单元格）：
  xl/worksheets/sheetN.xml 的 <v> 原始序列
    -> readback 解析 + workbook.xml 的 date1904 纪元
    -> timecore 独立解码为表面时间
    -> 按写入谱系（本地表面 / UTC 剥离）join 批准证据（地区或偏移）
    -> timecore 独立复算本地日期、保留至与决定
    -> 与工作簿内决定列、输入 oracle、跨产物 parity 比对
"""

from __future__ import annotations

import csv
import json
import platform
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Optional

from . import schema
from . import timecore as tc
from .readback import (
    WorkbookRead,
    cell_by_header,
    header_map,
    is_date_format,
    read_workbook,
)

EXPECTED_EPOCH_DELTA = tc.SERIAL_EPOCH_DELTA_DAYS  # 1462


class CheckList:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []

    def add(self, check_id: str, title: str, ok: bool, detail: str) -> bool:
        self.checks.append(
            {
                "id": check_id,
                "title": title,
                "status": "PASS" if ok else "FAIL",
                "detail": detail,
            }
        )
        return bool(ok)

    @property
    def all_pass(self) -> bool:
        return all(item["status"] == "PASS" for item in self.checks)


def _evidence_map(inputs: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["evidence_id"]: item for item in inputs["evidence"]}


def _record_map(inputs: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["record_id"]: item for item in inputs["records"]}


def _row_index_by_record(
    sheet, headers: dict[str, int], id_header_title: str
) -> dict[str, int]:
    mapping: dict[str, int] = {}
    for row_index in sorted(sheet.rows):
        if row_index == 1:
            continue
        cell = cell_by_header(sheet, row_index, headers, id_header_title)
        if cell is not None and cell.text:
            mapping[cell.text.strip()] = row_index
    return mapping


def _cell_text(cell) -> Optional[str]:
    if cell is None:
        return None
    if cell.text is not None:
        return cell.text
    return cell.raw_text


def _expected_surface_for_artifact(
    record: dict[str, Any], artifact_key: str, evidence: dict[str, Any]
) -> datetime:
    if artifact_key == "legacy":
        return tc.parse_iso_naive(record["legacy"]["surface"])
    if record.get("new_table_surface_source") == "explicit_naive_surface":
        return tc.parse_iso_naive(record["surface"])
    canonical = record.get("canonical_instant_utc")
    if not canonical:
        raise ValueError(f"{record['record_id']} 缺少规范瞬间")
    return tc.instant_to_approved_surface(tc.parse_utc(canonical), evidence)


def _recompute_from_readback(
    record: dict[str, Any],
    evidence: dict[str, Any],
    surface_readback: datetime,
    artifact_key: str,
    as_of: date,
    years: int,
) -> dict[str, Any]:
    """仅用读回表面 + 证据重算时间事实与保留决定。"""
    if evidence.get("basis_type") == "NONE" or evidence.get("status") == "MISSING_SOURCE":
        return {
            "resolved": None,
            "governing_local_date": None,
            "retention_until": None,
            "decision": "HOLD_FOR_AUDIT",
            "reason": "无可靠地区/偏移证据，禁止根据显示猜测",
        }

    if artifact_key == "legacy" and record["legacy"]["lineage"] == (
        "utc_stripped_remove_timezone"
    ):
        resolved = tc.resolve_utc_stripped(surface_readback, evidence)
        lineage_note = "旧序列为 UTC 分量，先还原 UTC 瞬间再按批准地区换算"
    else:
        resolved = tc.surface_to_resolved(surface_readback, evidence)
        lineage_note = "序列即业务本地表面时间，按批准证据附加偏移/地区"

    decision, until = tc.retention_decision(as_of, resolved.local_date, years)
    return {
        "resolved": resolved.to_dict(),
        "governing_local_date": resolved.local_date.isoformat(),
        "retention_until": until.isoformat() if until else None,
        "decision": decision,
        "reason": lineage_note,
    }


def verify_all(inputs: dict[str, Any], out_dir: Path) -> dict[str, Any]:
    out_dir = Path(out_dir)
    wb_dir = out_dir / "workbooks"
    checks = CheckList()
    evidence_by_id = _evidence_map(inputs)
    records_by_id = _record_map(inputs)
    as_of = date.fromisoformat(inputs["task"]["audit_as_of"])
    years = int(inputs["task"]["retention_policy"]["retention_years"])

    reads: dict[str, WorkbookRead] = {}
    artifact_summaries: dict[str, Any] = {}
    for artifact in inputs["artifacts"]:
        path = wb_dir / artifact["filename"]
        if not path.exists():
            raise FileNotFoundError(f"缺少产物工作簿: {path}（请先运行构建）")
        reads[artifact["key"]] = read_workbook(path)
        xr = reads[artifact["key"]]
        artifact_summaries[artifact["key"]] = {
            "filename": artifact["filename"],
            "path": str(path),
            "expected_epoch": artifact["epoch"],
            "xml_date1904": xr.date_1904,
            "date1904_attribute_present": xr.date1904_attribute_present,
            "sheets": [s.name for s in xr.sheets],
            "custom_date_formats": {
                str(k): v for k, v in xr.custom_formats.items()
                if any(token in v.lower() for token in ("yy", "dd", "hh", "ss"))
            },
        }
        expected_flag = artifact["epoch"] == 1904
        checks.add(
            f"C1-{artifact['key']}",
            f"纪元标志一致：{artifact['filename']} 应为 {artifact['epoch']} 纪元",
            xr.date_1904 == expected_flag,
            f"workbook.xml workbookPr@date1904={xr.date_1904!r}（属性存在={xr.date1904_attribute_present}），"
            f"清单纪元={artifact['epoch']}",
        )

    recon_rows: list[dict[str, Any]] = []
    # serials_by_record[key][artifact_key] = raw serial from date cell
    serials: dict[str, dict[str, Optional[float]]] = {
        record["record_id"]: {} for record in inputs["records"]
    }
    decisions_matrix: dict[str, dict[str, str]] = {
        record["record_id"]: {} for record in inputs["records"]
    }
    local_dates_matrix: dict[str, dict[str, Optional[str]]] = {
        record["record_id"]: {} for record in inputs["records"]
    }

    for artifact in inputs["artifacts"]:
        key = artifact["key"]
        xr = reads[key]
        sheet = xr.sheet(artifact["sheet"])
        is_legacy = key == "legacy"
        headers = header_map(sheet)
        id_title = schema.LEGACY_HEADERS[schema.LEGACY_COL_RECORD_ID] if is_legacy else schema.SHORT_TABLE_HEADERS[schema.COL_RECORD_ID]
        surface_title = schema.LEGACY_HEADERS[schema.LEGACY_COL_SURFACE] if is_legacy else schema.SHORT_TABLE_HEADERS[schema.COL_SURFACE]
        mirror_title = "独立编码序列对照"
        row_by_id = _row_index_by_record(sheet, headers, id_title)

        for record in inputs["records"]:
            rid = record["record_id"]
            evidence = evidence_by_id[record["evidence_id"]]
            row_index = row_by_id.get(rid)
            if row_index is None:
                checks.add(
                    f"C-ROW-{key}-{rid}",
                    f"{artifact['filename']} 包含记录 {rid}",
                    False,
                    "按记录编号列未找到该行",
                )
                continue

            surface_cell = cell_by_header(sheet, row_index, headers, surface_title)
            mirror_cell = cell_by_header(sheet, row_index, headers, mirror_title)
            if surface_cell is None or surface_cell.value_float is None:
                checks.add(
                    f"C-CELL-{key}-{rid}",
                    f"{rid} 日期单元格存在数值序列",
                    False,
                    f"surface_cell={surface_cell!r}",
                )
                continue

            raw_serial = surface_cell.value_float
            serial_text = surface_cell.raw_text or ""
            serials[rid][key] = raw_serial

            date_fmt_ok = is_date_format(surface_cell.num_fmt_id, surface_cell.format_code)
            checks.add(
                f"C2-FMT-{key}-{rid}",
                f"{rid} 日期单元格保留日期显示格式",
                date_fmt_ok,
                f"cell={surface_cell.ref} style={surface_cell.style_index} "
                f"numFmtId={surface_cell.num_fmt_id} formatCode={surface_cell.format_code!r}",
            )

            decoded_raw = tc.serial_to_naive(raw_serial, artifact["epoch"])
            # 场景时间均为整秒；XML 浮点序列化带来至多微秒级噪声，核对链按秒对齐。
            decoded = tc.round_to_second(decoded_raw)
            decoded_display = decoded
            expected_surface = _expected_surface_for_artifact(record, key, evidence)
            expected_serial = tc.naive_to_serial(expected_surface, artifact["epoch"])

            serial_match = abs(raw_serial - expected_serial) <= 1e-6
            time_error_seconds = abs(
                (decoded_raw - expected_surface).total_seconds()
            )
            time_match = time_error_seconds <= 0.01
            checks.add(
                f"C3-SERIAL-{key}-{rid}",
                f"{rid} 读回序列可按 {artifact['epoch']} 纪元还原为预期表面时间",
                serial_match and time_match,
                f"XML <v>={serial_text}；独立解码={decoded_raw.isoformat(sep=' ')}"
                f"（秒级对齐 {decoded.isoformat(sep=' ')}，误差 {time_error_seconds:.6f}s）；"
                f"预期表面={expected_surface.isoformat(sep=' ')}；预期序列={expected_serial:.10f}",
            )

            mirror_value = mirror_cell.value_float if mirror_cell is not None else None
            mirror_match = mirror_value is not None and abs(mirror_value - raw_serial) <= 1e-6
            checks.add(
                f"C4-MIRROR-{key}-{rid}",
                f"{rid} 日期单元格序列与独立编码对照列一致",
                mirror_match,
                f"日期单元格序列={raw_serial!r}；对照列={mirror_value!r}",
            )

            recomputed = _recompute_from_readback(
                record, evidence, decoded, key, as_of, years
            )
            decisions_matrix[rid][key] = recomputed["decision"]
            local_dates_matrix[rid][key] = recomputed["governing_local_date"]

            workbook_decision_text = None
            workbook_local_text = None
            workbook_until_text = None
            if not is_legacy:
                decision_cell = cell_by_header(
                    sheet, row_index, headers, schema.SHORT_TABLE_HEADERS[schema.COL_DECISION]
                )
                local_cell = cell_by_header(
                    sheet, row_index, headers, schema.SHORT_TABLE_HEADERS[schema.COL_LOCAL_DATE]
                )
                until_cell = cell_by_header(
                    sheet, row_index, headers, schema.SHORT_TABLE_HEADERS[schema.COL_RETENTION_UNTIL]
                )
                workbook_decision_text = _cell_text(decision_cell)
                workbook_local_text = _cell_text(local_cell)
                workbook_until_text = _cell_text(until_cell)

                decision_col_ok = (
                    workbook_decision_text is not None
                    and workbook_decision_text.startswith(recomputed["decision"])
                )
                checks.add(
                    f"C8-DECCOL-{key}-{rid}",
                    f"{rid} 工作簿决定列与读回复算一致（{key}）",
                    decision_col_ok,
                    f"工作簿决定列={workbook_decision_text!r}；独立复算={recomputed['decision']}",
                )

                if recomputed["governing_local_date"] is None:
                    local_ok = workbook_local_text is not None and "证据不足" in workbook_local_text
                    until_ok = workbook_until_text is not None and "—" in workbook_until_text
                else:
                    local_serial = local_cell.value_float if local_cell is not None else None
                    until_serial = until_cell.value_float if until_cell is not None else None
                    wb_local = (
                        tc.serial_to_naive(local_serial, artifact["epoch"]).date().isoformat()
                        if local_serial is not None else None
                    )
                    wb_until = (
                        tc.serial_to_naive(until_serial, artifact["epoch"]).date().isoformat()
                        if until_serial is not None else None
                    )
                    local_ok = wb_local == recomputed["governing_local_date"]
                    until_ok = wb_until == recomputed["retention_until"]
                    workbook_local_text = wb_local
                    workbook_until_text = wb_until
                checks.add(
                    f"C8-DATES-{key}-{rid}",
                    f"{rid} 工作簿本地日期/保留至列与复算一致（{key}）",
                    local_ok and until_ok,
                    f"工作簿本地日期={workbook_local_text!r}；保留至={workbook_until_text!r}；"
                    f"复算本地={recomputed['governing_local_date']}；复算至={recomputed['retention_until']}",
                )

            recon_rows.append(
                {
                    "artifact_key": key,
                    "artifact_filename": artifact["filename"],
                    "epoch": artifact["epoch"],
                    "sheet": artifact["sheet"],
                    "row_index": row_index,
                    "record_id": rid,
                    "scenario_class": record["scenario_class"],
                    "evidence_id": record["evidence_id"],
                    "basis_type": evidence.get("basis_type"),
                    "basis_status": evidence.get("status"),
                    "region": evidence.get("region"),
                    "offset_minutes": evidence.get("offset_minutes_at_event"),
                    "cell_ref_surface": surface_cell.ref,
                    "raw_serial_text": serial_text,
                    "raw_serial": raw_serial,
                    "surface_decoded": decoded_display.isoformat(sep=" "),
                    "surface_expected": expected_surface.isoformat(sep=" "),
                    "format_code": surface_cell.format_code,
                    "num_fmt_id": surface_cell.num_fmt_id,
                    "mirror_serial": mirror_value,
                    "lineage": (
                        "approved_local_wall" if key != "legacy"
                        else record["legacy"]["lineage"]
                    ),
                    "recomputed": recomputed,
                    "workbook_decision_text": workbook_decision_text,
                    "workbook_local_date_text": workbook_local_text,
                    "workbook_retention_until_text": workbook_until_text,
                }
            )

    # C5：同一记录在两种纪元短表中的序列差必须等于纪元锚点差 1462 天。
    for rid, values in serials.items():
        s1900 = values.get("table_1900")
        s1904 = values.get("table_1904")
        ok = s1900 is not None and s1904 is not None and abs((s1900 - s1904) - EXPECTED_EPOCH_DELTA) <= 1e-6
        checks.add(
            f"C5-EPOCHDELTA-{rid}",
            f"{rid} 两纪元同表面序列差 = {EXPECTED_EPOCH_DELTA} 天",
            ok,
            f"1900 序列={s1900}；1904 序列={s1904}；差值={None if s1900 is None or s1904 is None else round(s1900 - s1904, 6)}",
        )

    # C6：证据解析出的 UTC 瞬间必须与输入规范瞬间（独立 oracle）一致。
    for record in inputs["records"]:
        rid = record["record_id"]
        oracle = record.get("oracle", {})
        canonical = record.get("canonical_instant_utc")
        row_1900 = next(
            (r for r in recon_rows if r["record_id"] == rid and r["artifact_key"] == "table_1900"),
            None,
        )
        if not canonical:
            checks.add(
                f"C6-CANON-{rid}",
                f"{rid} 无规范瞬间（依据不足记录）保持不可解析",
                row_1900 is not None and row_1900["recomputed"]["resolved"] is None,
                "证据 basis_type=NONE，复算结果 resolved=null",
            )
            continue
        resolved = row_1900["recomputed"]["resolved"] if row_1900 else None
        actual_utc = resolved["instant_utc"] if resolved else None
        expected_utc = tc.parse_utc(canonical).isoformat()
        ok = actual_utc == expected_utc
        checks.add(
            f"C6-CANON-{rid}",
            f"{rid} 地区/偏移证据 + 读回序列复算的瞬间与规范瞬间一致",
            ok,
            f"复算 UTC={actual_utc}；规范 UTC={expected_utc}",
        )
        oracle_local = oracle.get("expected_local_date")
        oracle_until = oracle.get("expected_retention_until")
        oracle_decision = oracle.get("expected_decision_at_as_of")
        ok_local = row_1900["recomputed"]["governing_local_date"] == oracle_local if row_1900 else False
        ok_until = row_1900["recomputed"]["retention_until"] == oracle_until if row_1900 else False
        ok_dec = decisions_matrix[rid].get("table_1900") == oracle_decision
        checks.add(
            f"C6-ORACLE-{rid}",
            f"{rid} 复算本地日期/保留至/决定与独立 oracle 一致",
            ok_local and ok_until and ok_dec,
            f"本地 {row_1900['recomputed']['governing_local_date'] if row_1900 else None}"
            f" vs {oracle_local}；保留至 {row_1900['recomputed']['retention_until'] if row_1900 else None}"
            f" vs {oracle_until}；决定 {decisions_matrix[rid].get('table_1900')} vs {oracle_decision}",
        )
        for epoch_key, oracle_serial_key in (
            ("table_1900", "expected_serial_1900"),
            ("table_1904", "expected_serial_1904"),
        ):
            actual_serial = serials[rid].get(epoch_key)
            expected_serial = oracle.get(oracle_serial_key)
            checks.add(
                f"C6-SERIALORACLE-{rid}-{epoch_key}",
                f"{rid} {epoch_key} XML 序列与手算 oracle 锚点一致",
                actual_serial is not None and expected_serial is not None
                and abs(actual_serial - expected_serial) <= 1e-6,
                f"XML 读回={actual_serial}；oracle={expected_serial}",
            )

    # C7：迁移前（旧表）与迁移后（两种纪元短表）决定必须完全一致。
    for rid, matrix in decisions_matrix.items():
        values = set(matrix.values())
        ok = len(values) == 1
        checks.add(
            f"C7-PARITY-{rid}",
            f"{rid} 迁移前后三份产物的保留决定一致",
            ok,
            " / ".join(f"{key}={matrix.get(key)}" for key in ("legacy", "table_1900", "table_1904")),
        )
        date_values = {v for v in local_dates_matrix[rid].values()}
        checks.add(
            f"C7-DATEPARITY-{rid}",
            f"{rid} 迁移前后复算的业务本地日期一致",
            len(date_values) == 1,
            " / ".join(
                f"{key}={local_dates_matrix[rid].get(key)}"
                for key in ("legacy", "table_1900", "table_1904")
            ),
        )

    # C9：依据不足记录在任何产物中都不得产生保留日期或处置结论，且与回拨行同序列。
    notz = records_by_id["REC-LEGACY-NOTZ"]
    notz_rows = [r for r in recon_rows if r["record_id"] == "REC-LEGACY-NOTZ"]
    hygiene_ok = all(
        r["recomputed"]["decision"] == "HOLD_FOR_AUDIT"
        and r["recomputed"]["governing_local_date"] is None
        and r["recomputed"]["retention_until"] is None
        for r in notz_rows
    )
    same_surface_groups = []
    for key in ("table_1900", "table_1904", "legacy"):
        group = [r for r in recon_rows if r["artifact_key"] == key
                 and r["record_id"] in ("REC-DST-NY-1", "REC-DST-NY-2", "REC-LEGACY-NOTZ")]
        serials_in_group = {round(r["raw_serial"], 9) for r in group}
        same_surface_groups.append((key, len(serials_in_group) == 1, sorted(serials_in_group)))
    checks.add(
        "C9-NOTZ-HOLD",
        "无可靠时区来源的旧值在三份产物中均为 HOLD 且无保留日期",
        hygiene_ok,
        f"核对行数={len(notz_rows)}；决定集合={sorted({r['recomputed']['decision'] for r in notz_rows})}",
    )
    for key, ok, vals in same_surface_groups:
        checks.add(
            f"C9-SAMEDISPLAY-{key}",
            f"{key} 中回拨两行与缺证行显示表面/序列完全相同",
            ok,
            f"三条记录的原始序列集合={vals}",
        )

    # C11：边界敏感性——同一跨日瞬间在地区差异下于 2027-01-01 出现决定分叉。
    boundary_rows = []
    for check_date_text in inputs["task"]["retention_policy"]["boundary_check_dates"]:
        check_day = date.fromisoformat(check_date_text)
        row = {"check_date": check_date_text}
        for rid in ("REC-CROSS-SH", "REC-CROSS-LA"):
            record = records_by_id[rid]
            evidence = evidence_by_id[record["evidence_id"]]
            local_day = date.fromisoformat(record["oracle"]["expected_local_date"])
            decision, until = tc.retention_decision(check_day, local_day, years)
            row[rid] = {"decision": decision, "retention_until": until.isoformat()}
        boundary_rows.append(row)
    divergence = next(
        (r for r in boundary_rows if r["check_date"] == "2027-01-01"), None
    )
    boundary_ok = (
        divergence is not None
        and divergence["REC-CROSS-SH"]["decision"] == "RETAIN"
        and divergence["REC-CROSS-LA"]["decision"] == "DISPOSE_ELIGIBLE"
    )
    checks.add(
        "C11-BOUNDARY-DIVERGENCE",
        "边界敏感性：2027-01-01 上海侧仍保留、美西侧到期（地区本地日期相差一天）",
        boundary_ok,
        json.dumps(divergence, ensure_ascii=False) if divergence else "缺少 2027-01-01 检查点",
    )

    # C12：证据三类分离统计。
    kind_counts = {"IANA_REGION": 0, "FIXED_OFFSET": 0, "NONE": 0}
    for evidence in inputs["evidence"]:
        kind_counts[evidence["basis_type"]] = kind_counts.get(evidence["basis_type"], 0) + 1
    checks.add(
        "C12-EVIDENCE-SEPARATION",
        "地区证据、偏移证据、依据不足三类可分开说明且均被 join",
        kind_counts["IANA_REGION"] >= 3 and kind_counts["FIXED_OFFSET"] >= 2 and kind_counts["NONE"] >= 1,
        f"证据计数={kind_counts}；每条短表行均带 evidence_id 并完成 join",
    )

    report = {
        "task": inputs["task"],
        "tool_versions": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "xlsxwriter": _xlsxwriter_version(),
            "time_calculation": "auditkit.timecore（stdlib datetime/zoneinfo，独立于 XlsxWriter）",
            "readback": "auditkit.readback（stdlib zipfile + ElementTree 解析 XML）",
        },
        "as_of_date": inputs["task"]["audit_as_of"],
        "retention_years": years,
        "artifact_summaries": artifact_summaries,
        "checks": checks.checks,
        "all_checks_pass": checks.all_pass,
        "reconciliation": recon_rows,
        "decision_matrix": decisions_matrix,
        "local_date_matrix": local_dates_matrix,
        "serial_matrix": {
            rid: {key: value for key, value in values.items()}
            for rid, values in serials.items()
        },
        "boundary_sensitivity": boundary_rows,
        "evidence_separation": _evidence_separation(inputs),
    }

    _write_csv_outputs(report, out_dir)
    return report


def _xlsxwriter_version() -> str:
    try:
        root = Path(__file__).resolve().parents[2]
        if str(root) not in sys.path:
            sys.path.insert(0, str(root))
        import xlsxwriter  # noqa: WPS433

        return xlsxwriter.__version__
    except Exception as exc:  # pragma: no cover
        return f"unavailable: {exc}"


def _evidence_separation(inputs: dict[str, Any]) -> dict[str, Any]:
    groups: dict[str, list[dict[str, Any]]] = {
        "region": [],
        "fixed_offset": [],
        "insufficient": [],
    }
    for evidence in inputs["evidence"]:
        item = {
            "evidence_id": evidence["evidence_id"],
            "record_id": evidence["record_id"],
            "approved_at": evidence.get("approved_at"),
            "approver_reference": evidence.get("approver_reference"),
            "status": evidence.get("status"),
        }
        if evidence["basis_type"] == "IANA_REGION":
            item["region"] = evidence["region"]
            item["offset_minutes_at_event"] = evidence.get("offset_minutes_at_event")
            item["note"] = evidence.get("offset_note")
            groups["region"].append(item)
        elif evidence["basis_type"] == "FIXED_OFFSET":
            item["offset_minutes_at_event"] = evidence.get("offset_minutes_at_event")
            item["region_hint"] = evidence.get("region_hint")
            item["fold"] = evidence.get("fold")
            item["note"] = evidence.get("offset_note")
            groups["fixed_offset"].append(item)
        else:
            item["note"] = evidence.get("offset_note")
            groups["insufficient"].append(item)
    return groups


def _write_csv_outputs(report: dict[str, Any], out_dir: Path) -> None:
    columns = [
        ("artifact_key", "产物"),
        ("epoch", "纪元"),
        ("record_id", "记录编号"),
        ("scenario_class", "场景类别"),
        ("basis_type", "依据类别"),
        ("evidence_id", "证据编号"),
        ("cell_ref_surface", "日期单元格"),
        ("raw_serial_text", "XML原始序列"),
        ("surface_decoded", "独立解码表面时间"),
        ("lineage", "写入谱系"),
        None,  # recomputed.local_date
        None,  # recomputed.retention_until
        None,  # recomputed.decision
    ]
    for artifact_key, filename in (
        ("table_1900", "short_table_epoch1900_readback.csv"),
        ("table_1904", "short_table_epoch1904_readback.csv"),
        ("legacy", "legacy_readback.csv"),
    ):
        rows = [r for r in report["reconciliation"] if r["artifact_key"] == artifact_key]
        path = out_dir / filename
        with path.open("w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow([title for _, title in columns[:10]] + [
                "复算本地日期", "保留至", "迁移决定"
            ])
            for row in rows:
                rec = row["recomputed"]
                writer.writerow(
                    [
                        row["artifact_key"],
                        row["epoch"],
                        row["record_id"],
                        row["scenario_class"],
                        row["basis_type"],
                        row["evidence_id"],
                        row["cell_ref_surface"],
                        row["raw_serial_text"],
                        row["surface_decoded"],
                        row["lineage"],
                        rec.get("governing_local_date") or "UNKNOWN",
                        rec.get("retention_until") or "—",
                        rec["decision"],
                    ]
                )
