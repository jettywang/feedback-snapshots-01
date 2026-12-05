"""设备偏好批量 upsert 的 SQLite 冲突路径回归（FB-20261205-WORK-58519）。

验收场景（全部走 ``device_preference_import.import_device_preferences`` 这个
批量入口的正常 Peewee 表达式与真实提交）：

* 同一个文件型 SQLite 库中，一批导入混合 2 条新建设备与 2 条已有设备；
* 两条已有设备带着互不相同的旧备注和非空开关旧值作为对照；
* 三种开关输入形态必须能区分：
  1. 已有设备实际改名，且输入完全没有开关键（稀疏）→ 旧开关保留；
  2. 已有设备改名，开关键显式给 ``None``（明确置空）→ 读回 SQL NULL；
  3. 新建设备输入完全没有开关键 → 走普通默认值（开启）；
* 核对 SQLite 实际执行的 ``ON CONFLICT ... DO UPDATE SET`` 列只有
  ``display_name`` 与 ``notification_enabled``；同一行里的创建字段
  ``notes`` 随 INSERT 进入但绝不进入冲突更新集合，两条旧备注始终保持；
* 用独立的标准库 ``sqlite3`` 连接读取已提交结果，再经 Peewee 模型重读一次；
* 另含一个变异测试：把“所有 insert 字段都转成冲突更新列”的错误实现放进
  同一验收契约，回归断言必须能检出它。
"""

from __future__ import annotations

import re
import sqlite3
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import device_preference_import as dpi  # noqa: E402
from peewee import EXCLUDED, SqliteDatabase  # noqa: E402


# --- 对照数据：两条导入前就存在的设备，备注互不相同、开关均为非空旧值 --------

OLD_DEVICES = [
    {
        "device_id": "dev-existing-rename",
        "old_display_name": "旧设备·一号·导入前名称",
        "old_notes": "旧备注一号：导入前就在库里的维护记录，冲突时必须原样保留。",
        "old_notification_enabled": 0,
    },
    {
        "device_id": "dev-existing-clear",
        "old_display_name": "旧设备·二号·导入前名称",
        "old_notes": "旧备注二号：另一条旧记录上完全不同的备注，用于交叉对照。",
        "old_notification_enabled": 1,
    },
]

# --- 同一个混合批次：2 条已有（冲突）+ 2 条新建 -----------------------------

IMPORT_BATCH = [
    {
        # 情形一：已有设备实际改名；整行完全不含 notification_enabled（稀疏输入）。
        "device_id": "dev-existing-rename",
        "display_name": "新名称·一号·导入后实际改名",
        "notes": "导入行自带的创建备注一号：属于创建字段，冲突更新禁止写入",
    },
    {
        # 情形二：已有设备改名；开关字段存在且显式为 None（明确设成空）。
        "device_id": "dev-existing-clear",
        "display_name": "新名称·二号·开关被明确清空",
        "notes": "导入行自带的创建备注二号：属于创建字段，冲突更新禁止写入",
        "notification_enabled": None,
    },
    {
        # 新建设备：创建时允许填写初始备注，开关显式开启。
        "device_id": "dev-new-with-note",
        "display_name": "新建设备·三号·带初始备注",
        "notes": "新建设备三号的初始备注：INSERT 路径应正常写入",
        "notification_enabled": True,
    },
    {
        # 情形三：新建设备输入完全没有开关键，作为普通默认值对照。
        "device_id": "dev-new-default-switch",
        "display_name": "新建设备·四号·输入无开关字段",
        "notes": "新建设备四号的初始备注：稀疏行也应能创建",
    },
]

EXPECTED_COMMITTED = {
    "dev-existing-rename": {
        "display_name": "新名称·一号·导入后实际改名",
        # 稀疏缺键作用在冲突行：入口回写库内旧值 0，而不是默认值或 NULL。
        "notification_enabled": 0,
        "notes": OLD_DEVICES[0]["old_notes"],
    },
    "dev-existing-clear": {
        "display_name": "新名称·二号·开关被明确清空",
        # 显式 None 必须以 SQL NULL 落库，独立连接读到 Python None。
        "notification_enabled": None,
        "notes": OLD_DEVICES[1]["old_notes"],
    },
    "dev-new-with-note": {
        "display_name": "新建设备·三号·带初始备注",
        "notification_enabled": 1,
        "notes": "新建设备三号的初始备注：INSERT 路径应正常写入",
    },
    "dev-new-default-switch": {
        "display_name": "新建设备·四号·输入无开关字段",
        # 完全缺键的新行使用字段普通默认 True -> SQLite 整数 1。
        "notification_enabled": 1,
        "notes": "新建设备四号的初始备注：稀疏行也应能创建",
    },
}


# --- SQL 文本核对辅助：直接解析 SQLite 实际执行的语句 ------------------------

def _split_top_level_commas(text):
    parts = []
    current = []
    depth = 0
    quote = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote is not None:
            current.append(char)
            if char == quote:
                if index + 1 < len(text) and text[index + 1] == quote:
                    current.append(text[index + 1])
                    index += 2
                    continue
                quote = None
        elif char in ('"', "'", "`"):
            quote = char
            current.append(char)
        elif char == "(":
            depth += 1
            current.append(char)
        elif char == ")":
            depth -= 1
            current.append(char)
        elif char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
        index += 1
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _unquote_identifier(token):
    token = token.strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'", "`"):
        return token[1:-1].replace(token[0] * 2, token[0])
    return token


def conflict_set_columns(sql):
    """提取 ``ON CONFLICT ... DO UPDATE SET`` 左侧被赋值的列名（按顺序）。"""
    match = re.search(
        r"\bON\s+CONFLICT\b.*?\bDO\s+UPDATE\s+SET\s+(.*?)"
        r"(?:\bWHERE\b|\bRETURNING\b|$)",
        sql,
        re.IGNORECASE | re.DOTALL,
    )
    assert match is not None, "语句中找不到 ON CONFLICT DO UPDATE SET：\n%s" % sql
    columns = []
    for assignment in _split_top_level_commas(match.group(1)):
        left_hand_side = assignment.split("=", 1)[0].strip()
        columns.append(_unquote_identifier(left_hand_side))
    return columns


def insert_column_list(sql):
    """提取多行 INSERT 的列清单（创建字段确实随同一语句写入）。"""
    match = re.search(
        r"INSERT\s+INTO\s+[\"`]?device_preferences[\"`]?\s*\((.*?)\)\s*VALUES",
        sql,
        re.IGNORECASE | re.DOTALL,
    )
    assert match is not None, "语句中找不到 device_preferences 的 INSERT 列清单：\n%s" % sql
    return [_unquote_identifier(column) for column in _split_top_level_commas(match.group(1))]


def read_all_via_independent_connection(db_path):
    """用独立于 Peewee 的标准库连接读取已提交行（不经过 ORM 缓存/转换）。"""
    connection = sqlite3.connect(str(db_path))
    try:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT device_id, display_name, notification_enabled, notes "
            "FROM device_preferences ORDER BY device_id"
        ).fetchall()
        return {row["device_id"]: dict(row) for row in rows}
    finally:
        connection.close()


def prepare_database(tmp_path, filename="device_preferences.sqlite3"):
    """建临时文件库、建表、写入两条旧记录，并挂上真实 SQL 事件录制。"""
    db_path = tmp_path / filename
    database = SqliteDatabase(str(db_path))
    dpi.bind_database(database)
    dpi.DevicePreference.create_table()

    with database.atomic():
        for old_device in OLD_DEVICES:
            dpi.DevicePreference.create(
                device_id=old_device["device_id"],
                display_name=old_device["old_display_name"],
                notification_enabled=old_device["old_notification_enabled"],
                notes=old_device["old_notes"],
            )

    events = []
    database.query_hooks.append(lambda event: events.append(event))

    # 第二重取证：直接在 SQLite 连接上挂 trace，记录引擎实际收到的语句文本。
    sqlite_traces = []
    database.connection().set_trace_callback(sqlite_traces.append)
    return database, db_path, events, sqlite_traces


def assert_batch_contract(db_path, events, expected):
    """回归的核心契约：实际更新列白名单 + 独立连接读到的最终状态。"""
    conflict_events = [event for event in events if "ON CONFLICT" in event.sql]
    assert len(conflict_events) == 1, [event.sql for event in events]
    upsert_sql = conflict_events[0].sql

    set_columns = conflict_set_columns(upsert_sql)
    assert set_columns == list(dpi.CONFLICT_UPDATABLE_COLUMNS), (
        "实际提交的冲突更新列必须恰好是 %s，实际为 %s；SQL：%s"
        % (dpi.CONFLICT_UPDATABLE_COLUMNS, set_columns, upsert_sql)
    )

    insert_columns = insert_column_list(upsert_sql)
    assert "notes" in insert_columns, "创建字段 notes 应随同一 INSERT 行存在"
    assert "notes" not in set_columns, "创建字段 notes 不得进入冲突更新集合"
    assert "device_id" not in set_columns, "冲突目标键不得被当作更新列"

    committed = read_all_via_independent_connection(db_path)
    assert set(committed) == set(expected), sorted(committed)

    for device_id, wanted in expected.items():
        actual = committed[device_id]
        assert actual["display_name"] == wanted["display_name"], device_id
        assert actual["notes"] == wanted["notes"], device_id
        if wanted["notification_enabled"] is None:
            assert actual["notification_enabled"] is None, (
                "%s 的通知开关应保持数据库 NULL 语义，实际读到 %r"
                % (device_id, actual["notification_enabled"])
            )
        else:
            assert actual["notification_enabled"] == wanted["notification_enabled"], (
                device_id,
                actual["notification_enabled"],
            )
    return upsert_sql, conflict_events[0].params


# --- 主回归：走批量入口的正常表达式与真实提交 ---------------------------------

def test_mixed_batch_conflict_path_regression(tmp_path):
    database, db_path, events, sqlite_traces = prepare_database(tmp_path)
    try:
        receipt = dpi.import_device_preferences(IMPORT_BATCH, database=database)

        # 同批结果回执：两条已有设备被识别为更新，两条新建设备被识别为创建。
        assert receipt.total == 4
        assert receipt.updated_device_ids == (
            "dev-existing-rename",
            "dev-existing-clear",
        )
        assert receipt.created_device_ids == (
            "dev-new-with-note",
            "dev-new-default-switch",
        )
        assert receipt.conflict_update_columns == (
            "display_name",
            "notification_enabled",
        )

        upsert_sql, params = assert_batch_contract(db_path, events, EXPECTED_COMMITTED)

        # SQLite 引擎 trace 独立确认：实际执行的冲突语句更新列同样只有白名单。
        trace_conflicts = [sql for sql in sqlite_traces if "ON CONFLICT" in sql]
        assert len(trace_conflicts) == 1, sqlite_traces
        assert conflict_set_columns(trace_conflicts[0]) == list(
            dpi.CONFLICT_UPDATABLE_COLUMNS
        )

        # 绑定参数层面也能区分：第二行开关显式 None（位于每行第 3 个绑定位），
        # 第一行稀疏冲突行回写的是旧开关 0。
        params = list(params)
        assert params[2] in (0, False), params
        assert params[6] is None, params
        assert upsert_sql.count("VALUES") == 1

        # 三种情况逐一对照旧记录/默认值，结论必须可区分。
        committed = read_all_via_independent_connection(db_path)

        renamed = committed["dev-existing-rename"]
        assert renamed["display_name"] != OLD_DEVICES[0]["old_display_name"]
        assert renamed["display_name"] == IMPORT_BATCH[0]["display_name"]
        assert renamed["notification_enabled"] == 0, (
            "输入完全没有开关的已有设备应保留旧开关值，而不是被默认值/NULL 覆盖"
        )
        assert renamed["notes"] == OLD_DEVICES[0]["old_notes"]
        assert renamed["notes"] != IMPORT_BATCH[0]["notes"]

        cleared = committed["dev-existing-clear"]
        assert cleared["display_name"] != OLD_DEVICES[1]["old_display_name"]
        assert cleared["notification_enabled"] is None, (
            "显式传入 None 的开关必须经冲突更新写成 SQL NULL"
        )
        assert cleared["notes"] == OLD_DEVICES[1]["old_notes"]
        assert cleared["notes"] != IMPORT_BATCH[1]["notes"]

        new_with_note = committed["dev-new-with-note"]
        assert new_with_note["notes"] == IMPORT_BATCH[2]["notes"]
        assert new_with_note["notification_enabled"] == 1

        new_without_switch = committed["dev-new-default-switch"]
        assert new_without_switch["notification_enabled"] == 1, (
            "输入完全无开关的新设备应使用普通默认值 True"
        )
        assert new_without_switch["notes"] == IMPORT_BATCH[3]["notes"]

        # 两条旧备注本身不同，证明对照不是同一条记录的重复。
        assert OLD_DEVICES[0]["old_notes"] != OLD_DEVICES[1]["old_notes"]

        # 再读一次同批处理结果：经 Peewee 模型重读，与独立连接结论一致。
        reread = {device.device_id: device for device in dpi.DevicePreference.select()}
        assert set(reread) == set(EXPECTED_COMMITTED)
        assert reread["dev-existing-clear"].notification_enabled is None
        assert reread["dev-existing-rename"].notification_enabled == 0
        assert reread["dev-existing-rename"].notes == OLD_DEVICES[0]["old_notes"]
        assert reread["dev-existing-clear"].notes == OLD_DEVICES[1]["old_notes"]
        assert reread["dev-new-default-switch"].notification_enabled == 1
    finally:
        database.close()


# --- 回归的检出力：全字段转冲突更新的错误实现必须被同一契约判失败 -------------

def test_regression_detects_all_insert_fields_as_conflict_update(tmp_path):
    database, db_path, events, _sqlite_traces = prepare_database(
        tmp_path, filename="mutant_device_preferences.sqlite3"
    )
    try:
        def buggy_all_insert_fields_as_update(rows):
            # 题面点名的错误实现：把模型/INSERT 的全部字段（含 notes、device_id）
            # 都转成 ON CONFLICT 的更新列。
            update_columns = {
                field: EXCLUDED[field.name]
                for field in dpi.DevicePreference._meta.sorted_fields
            }
            query = (
                dpi.DevicePreference.insert_many(
                    list(rows),
                    fields=list(dpi.DevicePreference._meta.sorted_fields),
                )
                .on_conflict(
                    conflict_target=(dpi.DevicePreference.device_id,),
                    update=update_columns,
                )
            )
            query.execute()

        with database.atomic():
            buggy_all_insert_fields_as_update(IMPORT_BATCH)

        # 同一套回归契约必须在“更新列白名单”或“备注保持”处失败。
        with pytest.raises(AssertionError):
            assert_batch_contract(db_path, events, EXPECTED_COMMITTED)

        # 并直接固定变异体的实际破坏证据：SQL 的 SET 含 notes，旧备注被导入值覆盖。
        mutant_sql = next(event.sql for event in events if "ON CONFLICT" in event.sql)
        mutant_set_columns = conflict_set_columns(mutant_sql)
        assert "notes" in mutant_set_columns
        assert "device_id" in mutant_set_columns

        mutant_state = read_all_via_independent_connection(db_path)
        assert mutant_state["dev-existing-rename"]["notes"] == IMPORT_BATCH[0]["notes"]
        assert mutant_state["dev-existing-clear"]["notes"] == IMPORT_BATCH[1]["notes"]
    finally:
        database.close()
