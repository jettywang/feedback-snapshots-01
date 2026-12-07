"""短表与旧表的列约定（构建器与读回核对共用，避免表头漂移）。"""

from __future__ import annotations

# 两种纪元短表的列标题（顺序即列顺序）。
SHORT_TABLE_HEADERS = [
    "记录编号",            # A 文本：记录主键，证据包外键
    "场景类别",            # B 文本：cross_region_date_line / dst_fallback / no_tz / control
    "依据类别",            # C 文本：地区(IANA) / 批准偏移 / 依据不足
    "批准地区或偏移证据",  # D 文本：IANA 名或显式偏移+证据说明
    "工作簿显示表面时间",  # E datetime 单元格（num_format=yyyy-mm-dd hh:mm:ss），其 <v> 即真实序列
    "独立编码序列对照",    # F 数值单元格：timecore 独立编码，应与 E 的 XML 序列一致
    "工作簿纪元",          # G 文本：1900 / 1904（同时由 workbook.xml 的 date1904 承载）
    "批准证据编号",        # H 文本：evidence_id
    "复算本地日期",        # I date 单元格或“证据不足”文本
    "保留至本地日期",      # J date 单元格或“—”文本
    "迁移核对决定",        # K 文本：RETAIN / DISPOSE_ELIGIBLE / HOLD_FOR_AUDIT
    "核对说明",            # L 文本
]

# 短表中各列的 0-based 索引。
COL_RECORD_ID = 0
COL_SCENARIO = 1
COL_BASIS_KIND = 2
COL_BASIS_DETAIL = 3
COL_SURFACE = 4
COL_SERIAL_MIRROR = 5
COL_EPOCH = 6
COL_EVIDENCE_ID = 7
COL_LOCAL_DATE = 8
COL_RETENTION_UNTIL = 9
COL_DECISION = 10
COL_NOTE = 11

LEGACY_HEADERS = [
    "记录编号",                       # A
    "旧表地区自由标注（非权威）",     # B
    "旧表写出时间",                   # C datetime 单元格，<v> 为旧表真实序列
    "独立编码序列对照",               # D 数值
    "写入谱系",                       # E：utc_stripped_remove_timezone / naive_local_wall
    "批准证据编号",                   # F
    "旧表备注",                       # G
]

LEGACY_COL_RECORD_ID = 0
LEGACY_COL_REGION_LABEL = 1
LEGACY_COL_SURFACE = 2
LEGACY_COL_SERIAL_MIRROR = 3
LEGACY_COL_LINEAGE = 4
LEGACY_COL_EVIDENCE_ID = 5
LEGACY_COL_NOTE = 6

BASIS_KIND_TEXT = {
    "IANA_REGION": "地区证据（IANA 时区）",
    "FIXED_OFFSET": "偏移证据（批准显式偏移）",
    "NONE": "依据不足（无地区/偏移来源）",
}

DECISION_TEXT = {
    "RETAIN": "RETAIN 保留",
    "DISPOSE_ELIGIBLE": "DISPOSE_ELIGIBLE 到期可处置",
    "HOLD_FOR_AUDIT": "HOLD_FOR_AUDIT 留内审核对",
}

SHORT_TABLE_SHEET_NOTES = [
    "本表为隐私保留迁移核对短表；E 列按工作簿约定以 yyyy-mm-dd hh:mm:ss 显示，"
    "Excel 底层只保存无时区表面序列。",
    "G 列纪元同时写入 xl/workbook.xml 的 workbookPr@date1904；同表面在 1900/1904 "
    "两表中的序列相差 1462 天，显示文字保持一致。",
    "保留决定不依据显示时间猜测，而是由 H 列批准证据（地区 IANA 或显式偏移）与读回序列"
    "经独立时间计算复算；依据不足的记录一律 HOLD_FOR_AUDIT。",
    "复跑：在仓库根目录执行 .venv/bin/python migration_audit/run_audit.py",
]

LEGACY_SHEET_NOTES = [
    "旧工作簿模拟迁移前状态：XlsxWriter 默认 1900 纪元；部分记录以 aware UTC 写入并在"
    "写入前去除 tzinfo（remove_timezone=True），C 列序列只保留 UTC 分量。",
    "B 列地区为旧表自由文本标注，不能作为权威时区来源；权威依据以迁移证据包中的批准记录为准。",
]
