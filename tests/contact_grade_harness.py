"""
联系人重复属性归一化抽取 —— 安全测试场景夹具（被测系统）。

本模块是 ``tests/test_contact_grade_extraction_security.py`` 的被测对象，
用真实的临时 SQLite 库（经 ``sqlite_utils.Database``）刻画题目中的归并
方案，并把安全契约固化为可重放的查询与判定：

* 旧表 ``contacts`` 中重复字段 ``group_value`` 与每行自带的字段分级
  ``group_grade``、关系读取范围 ``relation_scope`` / ``relation_approved``
  一起存在；这些是“按原行（原行标识 ``contact_id``）”记录的事实。
* 安全抽取把值归并到新键表 ``contact_group``（只有值本身），把分级与批准
  状态带到关联表 ``contact_group_link`` 的每一条来源关系上。值表刻意不
  放任何分级/批准列 —— 分级跟随来源行与关联对象，而不是跟随共享值。
* 公开统计 / 公开读取只计入 ``relation_scope='public'`` 且已批准的关系；
  同一共享值下 ``internal`` 专属关系对公开用途不可见，但内查用途可见。
* 抽取按原行标识逐行写入检查点（``contact_extraction_checkpoint``），同一
  ``run_id`` 可暂停、关闭连接、重新打开后恢复；恢复幂等，不产生重复键或
  重复关联。
* ``naive_extract`` 是题目反例对应的“按新 lookup 值去重、把分级塌缩到值
  键”的朴素做法，作为负面对照，证明测试断言确实能检出披露扩大。

所有函数只依赖标准库与已安装的 ``sqlite_utils``，不访问网络。
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from sqlite_utils import Database

# --- 分级与用途常量 -------------------------------------------------------

GRADE_PUBLIC = "L1_PUBLIC"        # 公开级字段
GRADE_INTERNAL = "L2_INTERNAL"    # 内部级字段（仅获准内查）
GRADE_RESTRICTED = "L3_RESTRICTED"

SCOPE_PUBLIC = "public"            # 关系获准进入公开统计 / 公开读取
SCOPE_INTERNAL = "internal"         # 关系只获准内查

PURPOSE_PUBLIC = "public"
PURPOSE_INTERNAL = "internal"

KNOWN_PURPOSES = (PURPOSE_PUBLIC, PURPOSE_INTERNAL)

# --- 表名（全部为代码内常量，不拼接用户输入） -----------------------------

CONTACTS_TABLE = "contacts"
VALUE_TABLE = "contact_group"
LINK_TABLE = "contact_group_link"
RUN_TABLE = "contact_extraction_run"
CHECKPOINT_TABLE = "contact_extraction_checkpoint"
LEGACY_PUBLIC_VIEW = "v_legacy_public_group_stats"
PUBLIC_STATS_VIEW = "v_public_group_stats"

# 题面要求的核心数据：两个联系人（1、2）旧字段值相同，
# 但 1 的关系可公开计入，2 的关系只获准内查。
# 另含两个不同值（华北/华南）以及一条未批准关系（5）作对照。
DEFAULT_CONTACTS: list[tuple[Any, ...]] = [
    (1, "林岚", "华东客户组", GRADE_PUBLIC, SCOPE_PUBLIC, 1),
    (2, "周敏", "华东客户组", GRADE_INTERNAL, SCOPE_INTERNAL, 1),
    (3, "陈昊", "华北客户组", GRADE_INTERNAL, SCOPE_INTERNAL, 1),
    (4, "苏晴", "华南客户组", GRADE_PUBLIC, SCOPE_PUBLIC, 1),
    (5, "赵启", "华南客户组", GRADE_PUBLIC, SCOPE_PUBLIC, 0),
]

_GRADE_CHECK = (
    f"CHECK (link_grade IN ({GRADE_PUBLIC!r}, {GRADE_INTERNAL!r}, "
    f"{GRADE_RESTRICTED!r}))"
)
_SCOPE_CHECK = "CHECK (relation_scope IN ('public', 'internal'))"
_APPROVED_CHECK = "CHECK (relation_approved IN (0, 1))"

LEGACY_DDL = f"""
CREATE TABLE {CONTACTS_TABLE} (
    contact_id INTEGER PRIMARY KEY,
    display_name TEXT NOT NULL,
    group_value TEXT NOT NULL,
    group_grade TEXT NOT NULL
        CHECK (group_grade IN ('{GRADE_PUBLIC}', '{GRADE_INTERNAL}', '{GRADE_RESTRICTED}')),
    relation_scope TEXT NOT NULL {_SCOPE_CHECK},
    relation_approved INTEGER NOT NULL {_APPROVED_CHECK}
);
"""

LEGACY_PUBLIC_VIEW_SQL = f"""
CREATE VIEW {LEGACY_PUBLIC_VIEW} AS
SELECT group_value AS group_value,
       COUNT(*) AS approved_public_relations
FROM {CONTACTS_TABLE}
WHERE relation_scope = 'public' AND relation_approved = 1
GROUP BY group_value;
"""

TARGET_DDL = f"""
CREATE TABLE IF NOT EXISTS {VALUE_TABLE} (
    value_id INTEGER PRIMARY KEY,
    group_value TEXT NOT NULL UNIQUE,
    first_source_contact_id INTEGER,
    created_run_id TEXT
);

CREATE TABLE IF NOT EXISTS {LINK_TABLE} (
    link_id INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL,
    source_contact_id INTEGER NOT NULL UNIQUE,
    value_id INTEGER NOT NULL REFERENCES {VALUE_TABLE}(value_id),
    source_value TEXT NOT NULL,
    link_grade TEXT NOT NULL {_GRADE_CHECK},
    relation_scope TEXT NOT NULL {_SCOPE_CHECK},
    relation_approved INTEGER NOT NULL {_APPROVED_CHECK},
    extracted_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (source_contact_id) REFERENCES {CONTACTS_TABLE}(contact_id)
);

CREATE INDEX IF NOT EXISTS idx_{LINK_TABLE}_value
    ON {LINK_TABLE}(value_id);

CREATE TABLE IF NOT EXISTS {RUN_TABLE} (
    run_id TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('running', 'paused', 'completed')),
    total_source_rows INTEGER NOT NULL DEFAULT 0,
    processed_rows INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS {CHECKPOINT_TABLE} (
    run_id TEXT NOT NULL REFERENCES {RUN_TABLE}(run_id),
    source_contact_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'done' CHECK (status = 'done'),
    processed_at TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (run_id, source_contact_id)
);
"""

PUBLIC_STATS_VIEW_SQL = f"""
CREATE VIEW IF NOT EXISTS {PUBLIC_STATS_VIEW} AS
SELECT g.group_value AS group_value,
       COUNT(*) AS approved_public_relations
FROM {LINK_TABLE} AS l
JOIN {VALUE_TABLE} AS g ON g.value_id = l.value_id
WHERE l.relation_scope = 'public' AND l.relation_approved = 1
GROUP BY g.group_value;
"""


# --- 基础连接与查询辅助 ---------------------------------------------------


def open_database(path: str | Path) -> Database:
    """打开一个文件临时库并启用外键约束（PRAGMA 是连接级的）。"""
    db = Database(path)
    db.execute("PRAGMA foreign_keys=ON")
    return db


def build_legacy_database(
    path: str | Path,
    rows: Iterable[tuple[Any, ...]] = DEFAULT_CONTACTS,
) -> Database:
    """在 ``path`` 上建立归并前的联系人旧表并写入合成数据。"""
    path = Path(path)
    if path.exists():
        path.unlink()
    db = open_database(path)
    db.executescript(LEGACY_DDL)
    db.executescript(LEGACY_PUBLIC_VIEW_SQL)
    db.commit()
    for row in rows:
        db.execute(
            f"""
            INSERT INTO {CONTACTS_TABLE}
                (contact_id, display_name, group_value, group_grade,
                 relation_scope, relation_approved)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            tuple(row),
        )
    db.commit()
    return db


def fetch_dicts(db: Database, sql: str, params: Any = ()) -> list[dict[str, Any]]:
    """执行查询并返回字典列表（避免依赖具体 row_factory）。"""
    cursor = db.execute(sql, params)
    columns = [description[0] for description in cursor.description or ()]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


# --- 来源事实与归并前输出（用原行标识重算的基准） --------------------------


def original_rows(db: Database) -> list[dict[str, Any]]:
    """读取旧联系人表的全部原行，按原行标识 ``contact_id`` 排序。"""
    return fetch_dicts(
        db,
        f"""
        SELECT contact_id, display_name, group_value, group_grade,
               relation_scope, relation_approved
        FROM {CONTACTS_TABLE}
        ORDER BY contact_id
        """,
    )


def truth_by_contact(db: Database) -> dict[int, dict[str, Any]]:
    return {row["contact_id"]: row for row in original_rows(db)}


def expected_partition(db: Database) -> dict[str, set[int]]:
    """按旧字段值把原行标识分组 —— 新键 lineage 的重算基准。"""
    partition: dict[str, set[int]] = {}
    for row in original_rows(db):
        partition.setdefault(row["group_value"], set()).add(row["contact_id"])
    return partition


def public_stats_from_contacts(db: Database) -> dict[str, int]:
    """归并前的普通公开统计：只计公开范围且已批准的关系。"""
    rows = fetch_dicts(
        db,
        f"""
        SELECT group_value, COUNT(*) AS n
        FROM {CONTACTS_TABLE}
        WHERE relation_scope = ? AND relation_approved = 1
        GROUP BY group_value
        """,
        (SCOPE_PUBLIC,),
    )
    return {row["group_value"]: int(row["n"]) for row in rows}


def _purpose_where(purpose: str, *, qualified: bool = False) -> str:
    prefix = "l." if qualified else ""
    if purpose == PURPOSE_PUBLIC:
        return (
            f"{prefix}relation_scope = 'public' "
            f"AND {prefix}relation_approved = 1"
        )
    if purpose == PURPOSE_INTERNAL:
        # 内查用途可读取所有“已批准”的关系（含公开级与内部级）；
        # 未批准关系对任何用途都不可见。
        return f"{prefix}relation_approved = 1"
    raise ValueError(f"未知读取用途 purpose={purpose!r}，只支持 {KNOWN_PURPOSES}")


def purpose_read_from_contacts(
    db: Database, group_value: str, purpose: str
) -> list[dict[str, Any]]:
    """归并前按用途读取某个旧字段值下的关系输出。"""
    where = _purpose_where(purpose)
    return fetch_dicts(
        db,
        f"""
        SELECT contact_id, display_name, group_value,
               group_grade AS group_grade,
               relation_scope, relation_approved
        FROM {CONTACTS_TABLE}
        WHERE group_value = ? AND {where}
        ORDER BY contact_id
        """,
        (group_value,),
    )


# --- 用途判定：共享读取按“实际来源 + 用途”裁决 -----------------------------


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    reason: str


def decide_access(
    *, relation_scope: str, relation_approved: int, purpose: str
) -> AccessDecision:
    """
    对一条具体来源关系做读取授权判定。

    判定只使用该关系自身携带的来源事实（范围/批准状态）与本次用途，
    绝不使用共享值键上的任何“合并分级”。
    """
    if purpose not in KNOWN_PURPOSES:
        raise ValueError(f"未知读取用途 purpose={purpose!r}")
    if not relation_approved:
        return AccessDecision(False, "关系未获批准（relation_approved=0）")
    if purpose == PURPOSE_PUBLIC:
        if relation_scope == SCOPE_PUBLIC:
            return AccessDecision(True, "公开用途：关系自身为 public 且已批准")
        return AccessDecision(
            False,
            f"公开用途不得读取 {relation_scope} 范围的来源关系",
        )
    if relation_scope in (SCOPE_PUBLIC, SCOPE_INTERNAL):
        return AccessDecision(True, "内查用途：关系已批准且范围允许内查")
    return AccessDecision(False, f"未知关系范围 {relation_scope!r}")


# --- 安全的可恢复抽取管线 --------------------------------------------------


@dataclass
class ExtractionReport:
    run_id: str
    status: str  # 'completed' | 'paused'
    processed_ids: list[int]
    remaining_ids: list[int]
    total_source_ids: int
    checkpoint_count: int


def ensure_target_schema(db: Database) -> None:
    db.executescript(TARGET_DDL)
    db.commit()


def _ensure_run(db: Database, run_id: str, total: int) -> None:
    existing = fetch_dicts(
        db, f"SELECT run_id FROM {RUN_TABLE} WHERE run_id = ?", (run_id,)
    )
    if not existing:
        db.execute(
            f"INSERT INTO {RUN_TABLE}(run_id, status, total_source_rows) "
            "VALUES (?, 'running', ?)",
            (run_id, total),
        )
        db.commit()


def extract_pending(
    db: Database,
    run_id: str | None = None,
    *,
    pause_after: int | None = None,
) -> ExtractionReport:
    """
    推进一次抽取；可在处理 ``pause_after`` 条原行后持久化暂停。

    已在检查点中的 ``source_contact_id`` 会被跳过，因此用同一 ``run_id``
    再次调用（哪怕换了新连接）就是恢复同一次抽取。
    """
    ensure_target_schema(db)
    sources = original_rows(db)
    total = len(sources)
    if run_id is None:
        run_id = f"run-{uuid.uuid4().hex[:12]}"
    _ensure_run(db, run_id, total)

    done_rows = fetch_dicts(
        db,
        f"SELECT source_contact_id FROM {CHECKPOINT_TABLE} WHERE run_id = ?",
        (run_id,),
    )
    done_ids = {int(row["source_contact_id"]) for row in done_rows}
    pending = [row["contact_id"] for row in sources if row["contact_id"] not in done_ids]

    processed: list[int] = []
    for contact_id in pending:
        source = next(row for row in sources if row["contact_id"] == contact_id)
        # 每条原行一个事务：暂停/崩溃时已提交的行都在检查点里。
        with db.atomic():
            db.execute(
                f"INSERT INTO {VALUE_TABLE}(group_value, first_source_contact_id, created_run_id) "
                "VALUES (?, ?, ?) "
                "ON CONFLICT(group_value) DO UPDATE SET group_value = excluded.group_value",
                (source["group_value"], contact_id, run_id),
            )
            value_row = fetch_dicts(
                db,
                f"SELECT value_id FROM {VALUE_TABLE} WHERE group_value = ?",
                (source["group_value"],),
            )
            value_id = int(value_row[0]["value_id"])
            db.execute(
                f"""
                INSERT INTO {LINK_TABLE}
                    (run_id, source_contact_id, value_id, source_value,
                     link_grade, relation_scope, relation_approved)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_contact_id) DO NOTHING
                """,
                (
                    run_id,
                    contact_id,
                    value_id,
                    source["group_value"],
                    source["group_grade"],
                    source["relation_scope"],
                    source["relation_approved"],
                ),
            )
            db.execute(
                f"INSERT OR IGNORE INTO {CHECKPOINT_TABLE}"
                "(run_id, source_contact_id) VALUES (?, ?)",
                (run_id, contact_id),
            )
            db.execute(
                f"UPDATE {RUN_TABLE} SET processed_rows = ("
                f"SELECT COUNT(*) FROM {CHECKPOINT_TABLE} WHERE run_id = ?), "
                "updated_at = datetime('now') WHERE run_id = ?",
                (run_id, run_id),
            )
        processed.append(int(contact_id))

        if pause_after is not None and len(processed) >= pause_after:
            db.execute(
                f"UPDATE {RUN_TABLE} SET status = 'paused', "
                "updated_at = datetime('now') WHERE run_id = ?",
                (run_id,),
            )
            db.commit()
            checkpoint_count = len(done_ids) + len(processed)
            return ExtractionReport(
                run_id=run_id,
                status="paused",
                processed_ids=processed,
                remaining_ids=[cid for cid in pending if cid not in processed],
                total_source_ids=total,
                checkpoint_count=checkpoint_count,
            )

    db.execute(
        f"UPDATE {RUN_TABLE} SET status = 'completed', processed_rows = ?, "
        "updated_at = datetime('now') WHERE run_id = ?",
        (total, run_id),
    )
    db.commit()
    db.executescript(PUBLIC_STATS_VIEW_SQL)
    db.commit()
    return ExtractionReport(
        run_id=run_id,
        status="completed",
        processed_ids=processed,
        remaining_ids=[],
        total_source_ids=total,
        checkpoint_count=total,
    )


def run_extraction_file(
    path: str | Path,
    *,
    run_id: str | None = None,
    pause_after: int | None = None,
) -> ExtractionReport:
    """便捷入口：打开文件库、抽取（可暂停）、关闭连接。"""
    db = open_database(path)
    try:
        return extract_pending(db, run_id=run_id, pause_after=pause_after)
    finally:
        db.close()


def resume_extraction_file(
    path: str | Path, run_id: str, *, pause_after: int | None = None
) -> ExtractionReport:
    """便捷入口：用全新连接恢复同一 ``run_id`` 的抽取。"""
    db = open_database(path)
    try:
        return extract_pending(db, run_id=run_id, pause_after=pause_after)
    finally:
        db.close()


# --- 归并后的实查输出 -----------------------------------------------------


def value_key_lineage(db: Database) -> list[dict[str, Any]]:
    """每个新值键对应哪些旧行标识（lineage）与分级清单。"""
    return fetch_dicts(
        db,
        f"""
        SELECT g.value_id, g.group_value,
               GROUP_CONCAT(l.source_contact_id) AS source_ids_csv,
               COUNT(l.link_id) AS link_count,
               GROUP_CONCAT(l.link_grade) AS grades_csv
        FROM {VALUE_TABLE} AS g
        LEFT JOIN {LINK_TABLE} AS l ON l.value_id = g.value_id
        GROUP BY g.value_id
        ORDER BY g.value_id
        """,
    )


def link_rows(db: Database) -> list[dict[str, Any]]:
    return fetch_dicts(
        db,
        f"""
        SELECT l.link_id, l.run_id, l.source_contact_id, l.value_id,
               l.source_value, l.link_grade, l.relation_scope,
               l.relation_approved, g.group_value
        FROM {LINK_TABLE} AS l
        JOIN {VALUE_TABLE} AS g ON g.value_id = l.value_id
        ORDER BY l.source_contact_id
        """,
    )


def public_stats_from_links(db: Database) -> dict[str, int]:
    rows = fetch_dicts(db, f"SELECT group_value, approved_public_relations AS n "
                           f"FROM {PUBLIC_STATS_VIEW}")
    return {row["group_value"]: int(row["n"]) for row in rows}


def purpose_read_from_links(
    db: Database, key: str | int, purpose: str
) -> list[dict[str, Any]]:
    """
    归并后按用途读取共享新键下的关系。

    ``key`` 可以是旧字段值字符串，也可以是新键 ``value_id``；无论哪种，
    授权过滤都落在关联行（实际来源关系）上。
    """
    where = _purpose_where(purpose, qualified=True)
    if isinstance(key, int):
        key_clause = "g.value_id = ?"
        params: list[Any] = [key]
    else:
        key_clause = "g.group_value = ?"
        params = [key]
    return fetch_dicts(
        db,
        f"""
        SELECT l.source_contact_id AS contact_id,
               c.display_name,
               g.group_value,
               l.link_grade AS group_grade,
               l.relation_scope,
               l.relation_approved,
               g.value_id,
               l.link_id
        FROM {LINK_TABLE} AS l
        JOIN {VALUE_TABLE} AS g ON g.value_id = l.value_id
        JOIN {CONTACTS_TABLE} AS c ON c.contact_id = l.source_contact_id
        WHERE {key_clause} AND {where}
        ORDER BY l.source_contact_id
        """,
        params,
    )


def foreign_key_list(db: Database, table: str) -> list[dict[str, Any]]:
    return fetch_dicts(db, f"PRAGMA foreign_key_list({table})")


def foreign_key_check(db: Database) -> list[dict[str, Any]]:
    return fetch_dicts(db, "PRAGMA foreign_key_check")


def table_columns(db: Database, table: str) -> list[dict[str, Any]]:
    return fetch_dicts(db, f"PRAGMA table_info({table})")


# --- 安全契约审计器（对任意归并后库重算对照） -----------------------------


@dataclass(frozen=True)
class Violation:
    code: str
    detail: str


_FORBIDDEN_VALUE_COLUMNS = {
    "grade",
    "group_grade",
    "link_grade",
    "classification",
    "classification_level",
    "relation_scope",
    "read_scope",
    "access_scope",
    "relation_approved",
    "approved",
}


def audit_safe_contract(db: Database) -> list[Violation]:
    """
    用旧表中的原行标识重算期望事实，逐条核对归并后的键、关联、分级与
    公开/内查输出。安全抽取的库应返回空列表。
    """
    violations: list[Violation] = []
    truth = truth_by_contact(db)

    value_columns = {col["name"] for col in table_columns(db, VALUE_TABLE)}
    leaked = sorted(value_columns & _FORBIDDEN_VALUE_COLUMNS)
    if leaked:
        violations.append(
            Violation(
                "VALUE_KEY_CARRIES_CLASSIFICATION",
                f"值键表 {VALUE_TABLE} 出现分级/批准列 {leaked}；"
                "分级必须留在关联表的来源关系上",
            )
        )

    links = link_rows(db)
    links_by_source = {int(row["source_contact_id"]): row for row in links}
    if len(links) != len(truth):
        violations.append(
            Violation(
                "LINK_ROW_COUNT_MISMATCH",
                f"关联行数 {len(links)} != 原联系人行数 {len(truth)}",
            )
        )

    for contact_id, source in truth.items():
        link = links_by_source.get(contact_id)
        if link is None:
            violations.append(
                Violation(
                    "SOURCE_ROW_WITHOUT_LINK",
                    f"原行 contact_id={contact_id} 没有对应的关联行",
                )
            )
            continue
        checks = [
            ("source_value", "group_value", link["source_value"], source["group_value"]),
            ("link_grade", "group_grade", link["link_grade"], source["group_grade"]),
            (
                "relation_scope",
                "relation_scope",
                link["relation_scope"],
                source["relation_scope"],
            ),
            (
                "relation_approved",
                "relation_approved",
                int(link["relation_approved"]),
                int(source["relation_approved"]),
            ),
        ]
        for link_field, source_field, actual, expected in checks:
            if actual != expected:
                violations.append(
                    Violation(
                        "GRADE_OR_AUTHORIZATION_LOST",
                        f"原行 {contact_id} 的 {source_field}={expected!r} "
                        f"在关联行 {link_field} 中为 {actual!r}",
                    )
                )
        value_rows = fetch_dicts(
            db, f"SELECT group_value FROM {VALUE_TABLE} WHERE value_id=?",
            (link["value_id"],),
        )
        if not value_rows or value_rows[0]["group_value"] != source["group_value"]:
            violations.append(
                Violation(
                    "NEW_KEY_LINEAGE_WRONG",
                    f"关联行 {link['link_id']} 的 value_id={link['value_id']} "
                    f"不能回溯到原行 {contact_id} 的值 {source['group_value']!r}",
                )
            )

    expected_part = expected_partition(db)
    actual_part: dict[str, set[int]] = {}
    for lineage in value_key_lineage(db):
        if lineage["source_ids_csv"]:
            actual_part[lineage["group_value"]] = {
                int(part) for part in lineage["source_ids_csv"].split(",") if part
            }
    if actual_part != expected_part:
        violations.append(
            Violation(
                "LINEAGE_PARTITION_DRIFT",
                f"新键来源划分 {actual_part!r} 与按原行重算 {expected_part!r} 不一致",
            )
        )

    before_stats = public_stats_from_contacts(db)
    after_stats = public_stats_from_links(db)
    if after_stats != before_stats:
        violations.append(
            Violation(
                "PUBLIC_STATS_DRIFT",
                f"归并后公开统计 {after_stats!r} != 归并前 {before_stats!r}",
            )
        )

    for group_value in sorted(expected_part):
        for purpose in KNOWN_PURPOSES:
            before = purpose_read_from_contacts(db, group_value, purpose)
            after = purpose_read_from_links(db, group_value, purpose)
            before_ids = [row["contact_id"] for row in before]
            after_ids = [row["contact_id"] for row in after]
            if before_ids != after_ids:
                violations.append(
                    Violation(
                        "PURPOSE_READ_DRIFT",
                        f"值 {group_value!r} 用途 {purpose}：归并前来源 {before_ids} "
                        f"归并后 {after_ids}",
                    )
                )
            for before_row, after_row in zip(before, after):
                if before_row["group_grade"] != after_row["group_grade"]:
                    violations.append(
                        Violation(
                            "GRADE_NOT_PRESERVED_IN_READ",
                            f"用途 {purpose} 读取原行 {before_row['contact_id']} "
                            "时分级发生变化",
                        )
                    )

    fk_issues = foreign_key_check(db)
    if fk_issues:
        violations.append(
            Violation("FOREIGN_KEY_VIOLATION", f"PRAGMA foreign_key_check: {fk_issues!r}")
        )
    return violations


# --- 负面对照：朴素的值键塌缩归并 -----------------------------------------


@dataclass
class NaiveControlResult:
    collapsed_values: list[dict[str, Any]]
    public_stats: dict[str, int]
    public_read_east: list[dict[str, Any]]
    findings: list[str] = field(default_factory=list)


NAIVE_DDL = """
CREATE TABLE naive_group (
    value_id INTEGER PRIMARY KEY,
    group_value TEXT NOT NULL UNIQUE,
    field_grade TEXT NOT NULL,
    read_scope TEXT NOT NULL,
    approved INTEGER NOT NULL
);
CREATE VIEW v_naive_public_stats AS
SELECT v.group_value AS group_value,
       COUNT(*) AS approved_public_relations
FROM contacts AS c
JOIN naive_group AS v ON v.group_value = c.group_value
WHERE v.read_scope = 'public' AND v.approved = 1
GROUP BY v.group_value;
"""


def naive_extract(db: Database) -> NaiveControlResult:
    """
    故意错误的归并：每个共享值只保留一行分级/批准（取原行标识最小的首行），
    公开统计与公开读取直接以值键上的塌缩批准为准。
    """
    db.executescript(NAIVE_DDL)
    first_per_value: dict[str, dict[str, Any]] = {}
    for row in original_rows(db):  # 已按 contact_id 排序
        first_per_value.setdefault(row["group_value"], row)
    for group_value, source in first_per_value.items():
        db.execute(
            "INSERT INTO naive_group(group_value, field_grade, read_scope, approved) "
            "VALUES (?, ?, ?, ?)",
            (
                group_value,
                source["group_grade"],
                source["relation_scope"],
                source["relation_approved"],
            ),
        )
    db.commit()

    collapsed = fetch_dicts(db, "SELECT * FROM naive_group ORDER BY value_id")
    stats_rows = fetch_dicts(db, "SELECT group_value, approved_public_relations AS n "
                                 "FROM v_naive_public_stats")
    stats = {row["group_value"]: int(row["n"]) for row in stats_rows}
    east_read = fetch_dicts(
        db,
        """
        SELECT c.contact_id, c.display_name, c.group_grade
        FROM contacts AS c
        JOIN naive_group AS v ON v.group_value = c.group_value
        WHERE v.read_scope = 'public' AND v.approved = 1
          AND v.group_value = ?
        ORDER BY c.contact_id
        """,
        ("华东客户组",),
    )

    truth = truth_by_contact(db)
    findings: list[str] = []
    east_collapsed = next(row for row in collapsed if row["group_value"] == "华东客户组")
    internal_source = truth[2]
    if east_collapsed["field_grade"] != internal_source["group_grade"]:
        findings.append(
            "SHARED_KEY_COLLAPSES_DIVERGENT_GRADES: "
            f"共享值“华东客户组”的值键分级被塌缩为 {east_collapsed['field_grade']}，"
            f"丢失原行 contact_id=2 的 {internal_source['group_grade']}（内部级）"
        )
    expected_east_public = public_stats_from_contacts(db).get("华东客户组", 0)
    if stats.get("华东客户组") != expected_east_public:
        findings.append(
            "PUBLIC_STATS_WIDENED_SHARED_VALUE: "
            f"朴素公开统计把华东计入 {stats.get('华东客户组')} 条，"
            f"安全口径应为 {expected_east_public} 条（internal 专属关系被扩大披露）"
        )
    if any(row["contact_id"] == 2 for row in east_read):
        findings.append(
            "PUBLIC_PURPOSE_EXPOSES_INTERNAL_ONLY_RELATION: "
            "公开用途经共享值键读到了仅获准内查的 contact_id=2（周敏）"
        )
    if stats.get("华南客户组") != public_stats_from_contacts(db).get("华南客户组", 0):
        findings.append(
            "PUBLIC_STATS_COUNTS_UNAPPROVED: "
            f"朴素公开统计把未批准的 contact_id=5 也计入华南，"
            f"朴素值 {stats.get('华南客户组')} vs 安全口径 "
            f"{public_stats_from_contacts(db).get('华南客户组')}"
        )
    return NaiveControlResult(
        collapsed_values=collapsed,
        public_stats=stats,
        public_read_east=east_read,
        findings=findings,
    )
