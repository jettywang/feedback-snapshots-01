"""设备偏好批量导入入口（Peewee 批量 upsert，SQLite 实际执行）。

写列契约（任务 FB-20261205-WORK-58519）：

* 新设备（``device_id`` 不存在）走 INSERT，允许携带初始 ``notes`` 备注。
* 已存在设备发生冲突时，这批导入只获准更新 ``display_name`` 与
  ``notification_enabled`` 两列；``notes`` 等创建字段即使与更新字段在同一
  行输入里，也不会进入 ``ON CONFLICT ... DO UPDATE SET``，旧备注始终保持。
* ``notification_enabled`` 是可空列，空值语义保持数据库原样：
  - 行内显式给 ``None``（键存在）表示“明确设成空”，提交后为 SQL NULL；
  - 行内完全没有该键属于稀疏输入，表示“本次不表态”：已存在设备保留库内
    现值，新设备使用字段的普通默认值 :data:`DEFAULT_NOTIFICATION_ENABLED`。

测试只通过 :func:`import_device_preferences` 这个批量入口驱动
:func:`build_device_preference_upsert` 生成的正常 Peewee 表达式，并真实提交。
"""

from __future__ import annotations

from dataclasses import dataclass

from peewee import (
    BooleanField,
    CharField,
    DatabaseProxy,
    EXCLUDED,
    Model,
    TextField,
)

#: 冲突路径上唯一获准更新的列；顺序即生成的 DO UPDATE SET 列顺序。
CONFLICT_UPDATABLE_COLUMNS = ("display_name", "notification_enabled")

#: 新设备输入完全缺少通知开关时采用的普通默认值（默认开启通知）。
DEFAULT_NOTIFICATION_ENABLED = True

#: 模块模型默认绑定到代理；测试/调用方用具体 SQLite 数据库初始化该代理。
device_database = DatabaseProxy()


class DevicePreference(Model):
    """设备偏好记录；``device_id`` 是导入幂等键（表主键 / 冲突目标）。"""

    device_id = CharField(primary_key=True, max_length=64)
    display_name = CharField(max_length=128)
    notification_enabled = BooleanField(null=True, default=DEFAULT_NOTIFICATION_ENABLED)
    notes = TextField(null=True)

    class Meta:
        database = device_database
        table_name = "device_preferences"


@dataclass(frozen=True)
class ImportBatchReceipt:
    """同批导入的可核对回执：区分真正创建的键与发生冲突更新的键。"""

    total: int
    created_device_ids: tuple[str, ...]
    updated_device_ids: tuple[str, ...]
    conflict_update_columns: tuple[str, ...] = CONFLICT_UPDATABLE_COLUMNS

    @property
    def created_count(self) -> int:
        return len(self.created_device_ids)

    @property
    def updated_count(self) -> int:
        return len(self.updated_device_ids)


def bind_database(database) -> None:
    """把 :class:`DevicePreference` 绑定到调用方提供的具体 Peewee 数据库。"""
    device_database.initialize(database)


def build_device_preference_upsert(rows):
    """构造批量 upsert 的正常表达式：多行 INSERT 加冲突白名单更新。

    更新字典只包含 :data:`CONFLICT_UPDATABLE_COLUMNS` 对应的两个字段，
    右值统一取本行拟插入的 ``EXCLUDED`` 值；``notes`` 等创建字段刻意不进
    更新集合。
    """
    return (
        DevicePreference.insert_many(list(rows))
        .on_conflict(
            conflict_target=(DevicePreference.device_id,),
            update={
                DevicePreference.display_name: EXCLUDED.display_name,
                DevicePreference.notification_enabled: EXCLUDED.notification_enabled,
            },
        )
    )


def _normalize_row(row: dict, existing: dict) -> dict:
    """把一行输入规整为固定列集合，同时区分稀疏缺键与显式空值。"""
    device_id = row["device_id"]
    normalized = {
        "device_id": device_id,
        "display_name": row["display_name"],
        # 备注是创建字段：新设备写入初始备注；冲突行不会用它更新旧记录。
        "notes": row.get("notes"),
    }
    if "notification_enabled" in row:
        # 键存在就尊重调用方取值；None 原样绑定为 SQL NULL（明确置空）。
        normalized["notification_enabled"] = row["notification_enabled"]
    else:
        # 完全没有开关键：冲突行回写库内现值（净变化为零），新行用普通默认。
        current = existing.get(device_id)
        normalized["notification_enabled"] = (
            current.notification_enabled
            if current is not None
            else DEFAULT_NOTIFICATION_ENABLED
        )
    return normalized


def import_device_preferences(rows, database=None) -> ImportBatchReceipt:
    """批量导入设备偏好，返回带创建/更新键清单的回执。

    :param rows: 字典序列，每项至少含 ``device_id``、``display_name``；
        可选 ``notes`` 与 ``notification_enabled``（后者允许显式 ``None``）。
    :param database: 可选的具体 Peewee 数据库；给出时会绑定模块模型。
    :returns: :class:`ImportBatchReceipt`，批次在单个事务内真实提交。
    """
    if database is not None:
        bind_database(database)

    input_rows = list(rows)
    if not input_rows:
        raise ValueError("device preference import batch must not be empty")

    device_ids = [row.get("device_id") for row in input_rows]
    if any(not isinstance(device_id, str) or not device_id for device_id in device_ids):
        raise ValueError("each device preference row needs a non-empty string device_id")
    if len(set(device_ids)) != len(device_ids):
        raise ValueError("duplicate device_id within one import batch: %r" % device_ids)
    for row in input_rows:
        if "display_name" not in row:
            raise ValueError(
                "device %r is missing display_name" % row.get("device_id")
            )

    with device_database.atomic():
        existing = {
            device.device_id: device
            for device in DevicePreference.select(
                DevicePreference.device_id,
                DevicePreference.notification_enabled,
            )
        }
        payload = [_normalize_row(row, existing) for row in input_rows]
        created_device_ids = tuple(
            row["device_id"] for row in payload if row["device_id"] not in existing
        )
        updated_device_ids = tuple(
            row["device_id"] for row in payload if row["device_id"] in existing
        )
        # 走批量入口的正常 Peewee 表达式，由 SQLite 真实执行 ON CONFLICT 路径。
        build_device_preference_upsert(payload).execute()

    return ImportBatchReceipt(
        total=len(payload),
        created_device_ids=created_device_ids,
        updated_device_ids=updated_device_ids,
    )
