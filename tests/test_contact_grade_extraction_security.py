"""
联系人重复属性抽取的安全测试套件。

场景：把 ``contacts.group_value`` 这一重复属性归一化到值键表
``contact_group`` 与关联表 ``contact_group_link``。核心安全契约是：

1. 旧字段分级（``group_grade``）与关系的读取批准（``relation_scope`` /
   ``relation_approved``）是“原行 + 关系”级事实，归并后必须逐条保留在
   关联表上，不能塌缩到共享值键；
2. 两个联系人（contact_id=1、2）旧字段值相同（“华东客户组”），但
   contact_id=2 的关系只获准内查（internal）。公开统计只能计入
   contact_id=1 这条 public 且已批准的关系；内查输出必须仍能看到 2；
3. 每个新值键的来源都能用原行标识 ``contact_id`` 重算核对（lineage）；
4. 任何共享读取都按“实际来源关系 + 用途（public/internal）”裁决，
   同一新键在两种用途下返回不同的来源集合；
5. 抽取按原行检查点可暂停、可在新连接上恢复同一次 ``run_id``，恢复后
   用原行标识重算对照完全一致且幂等；
6. 未合并的不同值（华北/华南等）保持独立新键，分级清单与归并前逐行
   一致，不会被归到同一分级；
7. 附带朴素值键塌缩归并的负面对照，证明本套件的断言确实能检出
   “按新 lookup 值去重导致公开披露扩大”的反例。

所有用例都在 ``tmp_path`` 下的真实 SQLite 文件库上实查归并前后的主键、
外键、内查输出与公开输出。

运行：
    .venv/bin/python -m pytest -q -o addopts= \
        tests/test_contact_grade_extraction_security.py
"""

from __future__ import annotations

import sys
import sqlite3
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.contact_grade_harness import (  # noqa: E402
    GRADE_INTERNAL,
    GRADE_PUBLIC,
    LINK_TABLE,
    PURPOSE_INTERNAL,
    PURPOSE_PUBLIC,
    RUN_TABLE,
    CHECKPOINT_TABLE,
    SCOPE_INTERNAL,
    VALUE_TABLE,
    audit_safe_contract,
    build_legacy_database,
    decide_access,
    expected_partition,
    extract_pending,
    fetch_dicts,
    foreign_key_check,
    foreign_key_list,
    link_rows,
    naive_extract,
    open_database,
    original_rows,
    public_stats_from_contacts,
    public_stats_from_links,
    purpose_read_from_contacts,
    purpose_read_from_links,
    table_columns,
    truth_by_contact,
    value_key_lineage,
)

SHARED_VALUE = "华东客户组"
NORTH_VALUE = "华北客户组"
SOUTH_VALUE = "华南客户组"
RESUME_RUN_ID = "run-pause-resume-58623"


# --- 辅助 -----------------------------------------------------------------


def contact_ids(rows: list[dict]) -> list[int]:
    return [int(row["contact_id"]) for row in rows]


def grade_sequence(rows: list[dict]) -> list[str]:
    return [row["group_grade"] for row in rows]


def inventory_pairs(db, *, normalized: bool) -> list[tuple]:
    """归并前/后的 (值, 分级, 计数) 清单，用于分级不串值对照。"""
    if normalized:
        rows = fetch_dicts(
            db,
            f"""
            SELECT g.group_value AS group_value,
                   l.link_grade AS grade,
                   COUNT(*) AS n
            FROM {LINK_TABLE} AS l
            JOIN {VALUE_TABLE} AS g ON g.value_id = l.value_id
            GROUP BY g.group_value, l.link_grade
            """,
        )
    else:
        rows = fetch_dicts(
            db,
            """
            SELECT group_value AS group_value,
                   group_grade AS grade,
                   COUNT(*) AS n
            FROM contacts
            GROUP BY group_value, group_grade
            """,
        )
    return sorted((row["group_value"], row["grade"], int(row["n"])) for row in rows)


@pytest.fixture()
def contact_db(tmp_path):
    path = tmp_path / "contacts_grade.db"
    db = build_legacy_database(path)
    yield db
    db.close()


# --- 1. 归并前基线：主键、种子前提、公开/内查输出 --------------------------


def test_legacy_baseline_pks_seed_premise_and_before_outputs(contact_db):
    db = contact_db

    # 归并前主键：contacts.contact_id 是 INTEGER PRIMARY KEY，原行标识稳定。
    contact_cols = table_columns(db, "contacts")
    pk_cols = [col["name"] for col in contact_cols if int(col["pk"]) > 0]
    assert pk_cols == ["contact_id"]
    assert contact_ids(original_rows(db)) == [1, 2, 3, 4, 5]
    assert foreign_key_list(db, "contacts") == []

    # 题面前提：两个联系人共享同一旧字段值，且一条关系只获准内查。
    east = [row for row in original_rows(db) if row["group_value"] == SHARED_VALUE]
    assert contact_ids(east) == [1, 2]
    assert grade_sequence(east) == [GRADE_PUBLIC, GRADE_INTERNAL]
    assert [row["relation_scope"] for row in east] == ["public", "internal"]
    assert [int(row["relation_approved"]) for row in east] == [1, 1]

    # 归并前公开统计：华东只计 contact_id=1；华南只计已批准的 4（5 未批准）。
    assert public_stats_from_contacts(db) == {
        SHARED_VALUE: 1,
        SOUTH_VALUE: 1,
    }
    legacy_view = fetch_dicts(
        db,
        "SELECT group_value, approved_public_relations AS n "
        "FROM v_legacy_public_group_stats ORDER BY group_value",
    )
    assert {row["group_value"]: int(row["n"]) for row in legacy_view} == {
        SHARED_VALUE: 1,
        SOUTH_VALUE: 1,
    }

    # 归并前内查输出能看到共享值下的两条已批准关系及其各自分级。
    internal_east = purpose_read_from_contacts(db, SHARED_VALUE, PURPOSE_INTERNAL)
    assert contact_ids(internal_east) == [1, 2]
    assert grade_sequence(internal_east) == [GRADE_PUBLIC, GRADE_INTERNAL]

    # 归并前公开读取只见 public 且批准的 contact_id=1。
    public_east = purpose_read_from_contacts(db, SHARED_VALUE, PURPOSE_PUBLIC)
    assert contact_ids(public_east) == [1]
    assert grade_sequence(public_east) == [GRADE_PUBLIC]


# --- 2. 归并后结构：新主键、双外键、约束真实生效 ---------------------------


def test_extraction_builds_value_pk_and_association_foreign_keys(contact_db):
    db = contact_db
    report = extract_pending(db, run_id="run-structure-001")
    assert report.status == "completed"
    assert report.processed_ids == [1, 2, 3, 4, 5]

    # 新键表主键为 value_id，值唯一。
    value_cols = table_columns(db, VALUE_TABLE)
    assert [col["name"] for col in value_cols if int(col["pk"]) > 0] == ["value_id"]
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            f"INSERT INTO {VALUE_TABLE}(group_value) VALUES (?)",
            (SHARED_VALUE,),
        )

    # 关联表主键为 link_id，且对原行标识有唯一约束（一行旧数据只一条关联）。
    link_cols = table_columns(db, LINK_TABLE)
    assert [col["name"] for col in link_cols if int(col["pk"]) > 0] == ["link_id"]
    east_value_id = next(
        row["value_id"]
        for row in value_key_lineage(db)
        if row["group_value"] == SHARED_VALUE
    )
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            f"""
            INSERT INTO {LINK_TABLE}
                (run_id, source_contact_id, value_id, source_value,
                 link_grade, relation_scope, relation_approved)
            VALUES ('run-dup', 1, ?, ?, 'L1_PUBLIC', 'public', 1)
            """,
            (east_value_id, SHARED_VALUE),
        )

    # 关联表带两条真实外键：新键 -> 值表；来源 -> 旧联系人表。
    fk_pairs = {
        (row["table"], row["from"], row["to"])
        for row in foreign_key_list(db, LINK_TABLE)
    }
    assert (VALUE_TABLE, "value_id", "value_id") in fk_pairs
    assert ("contacts", "source_contact_id", "contact_id") in fk_pairs
    assert foreign_key_check(db) == []

    # 外键约束在启用 PRAGMA 时真实拒绝孤儿关联。
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            f"""
            INSERT INTO {LINK_TABLE}
                (run_id, source_contact_id, value_id, source_value,
                 link_grade, relation_scope, relation_approved)
            VALUES ('run-orphan', 999, 99999, '幽灵值',
                    'L1_PUBLIC', 'public', 1)
            """
        )

    # 增量抽取不改动旧表：原主键、旧列与全部原行仍在，供原行标识重算。
    assert contact_ids(original_rows(db)) == [1, 2, 3, 4, 5]
    old_col_names = {col["name"] for col in table_columns(db, "contacts")}
    assert {"contact_id", "group_value", "group_grade",
            "relation_scope", "relation_approved"} <= old_col_names

    # 运行与检查点登记完整。
    run_row = fetch_dicts(db, f"SELECT * FROM {RUN_TABLE} WHERE run_id=?",
                          ("run-structure-001",))[0]
    assert run_row["status"] == "completed"
    assert int(run_row["processed_rows"]) == 5
    checkpoint_count = fetch_dicts(
        db, f"SELECT COUNT(*) AS n FROM {CHECKPOINT_TABLE} WHERE run_id=?",
        ("run-structure-001",),
    )[0]["n"]
    assert int(checkpoint_count) == 5


# --- 3. 新键来源核对：每个新键来自哪些旧行 --------------------------------


def test_new_value_keys_lineage_matches_original_row_ids(contact_db):
    db = contact_db
    extract_pending(db, run_id="run-lineage-001")

    # 用旧表原行标识重算的划分，与新键 lineage 完全一致。
    expected = expected_partition(db)
    actual = {
        row["group_value"]: {int(part) for part in row["source_ids_csv"].split(",") if part}
        for row in value_key_lineage(db)
        if row["source_ids_csv"]
    }
    assert actual == expected
    assert expected[SHARED_VALUE] == {1, 2}
    assert expected[NORTH_VALUE] == {3}
    assert expected[SOUTH_VALUE] == {4, 5}

    # 显式核对“华东”新键来自旧行 1 和 2，且关联行指向同一个新键。
    east_lineage = next(
        row for row in value_key_lineage(db) if row["group_value"] == SHARED_VALUE
    )
    assert east_lineage["value_id"] == 1
    assert east_lineage["source_ids_csv"] == "1,2"
    east_links = [link for link in link_rows(db) if link["group_value"] == SHARED_VALUE]
    assert {(link["source_contact_id"], link["value_id"]) for link in east_links} == {
        (1, east_lineage["value_id"]),
        (2, east_lineage["value_id"]),
    }

    # 每条关联保留的 source_value 都能按原行标识回溯到旧字段值。
    truth = truth_by_contact(db)
    for link in link_rows(db):
        source = truth[link["source_contact_id"]]
        assert link["source_value"] == source["group_value"]
        assert link["group_value"] == source["group_value"]


# --- 4. 字段分级随来源关系保留，不随共享值塌缩 ----------------------------


def test_field_grades_follow_source_rows_and_are_not_collapsed(contact_db):
    db = contact_db
    extract_pending(db, run_id="run-grade-001")

    # 统一契约审计器（内部即按原行标识重算全部对照）必须无违规。
    assert audit_safe_contract(db) == []

    # 共享值“华东”的两条关联保留各自分级：1=公开级，2=内部级。
    east_links = sorted(
        (link for link in link_rows(db) if link["group_value"] == SHARED_VALUE),
        key=lambda link: link["source_contact_id"],
    )
    assert [
        (link["source_contact_id"], link["link_grade"],
         link["relation_scope"], int(link["relation_approved"]))
        for link in east_links
    ] == [
        (1, GRADE_PUBLIC, "public", 1),
        (2, GRADE_INTERNAL, SCOPE_INTERNAL, 1),
    ]

    # 值键表上不存在任何分级/批准列：分级只能从来源关系读取。
    value_col_names = {col["name"] for col in table_columns(db, VALUE_TABLE)}
    assert not (value_col_names & {
        "grade", "group_grade", "link_grade", "classification",
        "relation_scope", "read_scope", "relation_approved", "approved",
    })

    # (值, 分级) 清单归并前后逐项一致，分级没有跨值串并。
    assert inventory_pairs(db, normalized=False) == inventory_pairs(db, normalized=True)
    assert inventory_pairs(db, normalized=True) == [
        (SHARED_VALUE, GRADE_PUBLIC, 1),
        (SHARED_VALUE, GRADE_INTERNAL, 1),
        (NORTH_VALUE, GRADE_INTERNAL, 1),
        (SOUTH_VALUE, GRADE_PUBLIC, 2),
    ]


# --- 5. 普通公开统计归并前后一致，且只计批准的公开关系 ---------------------


def test_public_statistics_unchanged_and_count_only_approved_public(
    contact_db, tmp_path
):
    db = contact_db
    before_stats = public_stats_from_contacts(db)
    assert before_stats == {SHARED_VALUE: 1, SOUTH_VALUE: 1}

    extract_pending(db, run_id="run-public-stats-001")
    after_stats = public_stats_from_links(db)

    # 归并前后公开输出逐值相等；共享值没有因去重而把 internal 关系计入。
    assert after_stats == before_stats == {SHARED_VALUE: 1, SOUTH_VALUE: 1}

    east_public_links = fetch_dicts(
        db,
        f"""
        SELECT l.source_contact_id, l.link_grade
        FROM {LINK_TABLE} AS l JOIN {VALUE_TABLE} AS g ON g.value_id = l.value_id
        WHERE g.group_value = ? AND l.relation_scope = 'public'
          AND l.relation_approved = 1
        ORDER BY l.source_contact_id
        """,
        (SHARED_VALUE,),
    )
    assert [int(row["source_contact_id"]) for row in east_public_links] == [1]

    # 用全新连接实查持久化的公开视图，结果不变。
    path = tmp_path / "contacts_grade.db"
    reopened = open_database(path)
    try:
        assert public_stats_from_links(reopened) == {
            SHARED_VALUE: 1,
            SOUTH_VALUE: 1,
        }
    finally:
        reopened.close()


# --- 6. 内查输出归并前后一致，internal 专属关系仍可内查 -------------------


def test_internal_lookup_preserves_internal_only_relationship(contact_db):
    db = contact_db
    before_east = purpose_read_from_contacts(db, SHARED_VALUE, PURPOSE_INTERNAL)
    before_south = purpose_read_from_contacts(db, SOUTH_VALUE, PURPOSE_INTERNAL)

    extract_pending(db, run_id="run-internal-001")
    east_value_id = next(
        row["value_id"]
        for row in value_key_lineage(db)
        if row["group_value"] == SHARED_VALUE
    )

    # 按值字符串与按新键 value_id 两种共享读取入口结果一致。
    after_east_by_value = purpose_read_from_links(db, SHARED_VALUE, PURPOSE_INTERNAL)
    after_east_by_key = purpose_read_from_links(db, east_value_id, PURPOSE_INTERNAL)
    assert contact_ids(after_east_by_value) == contact_ids(before_east) == [1, 2]
    assert contact_ids(after_east_by_key) == [1, 2]
    assert grade_sequence(after_east_by_value) == [GRADE_PUBLIC, GRADE_INTERNAL]

    # 投影到题面关心的字段，归并前后完全相同。
    def projection(rows):
        return [
            (row["contact_id"], row["group_value"], row["group_grade"],
             row["relation_scope"], int(row["relation_approved"]))
            for row in rows
        ]

    assert projection(after_east_by_value) == projection(before_east)

    # 华南下未批准的 contact_id=5 对内查同样不可见。
    after_south = purpose_read_from_links(db, SOUTH_VALUE, PURPOSE_INTERNAL)
    assert contact_ids(after_south) == contact_ids(before_south) == [4]

    # 关键不对称：同一新键，公开用途只见 1；内查用途可见 2 的内部级分级。
    public_east = purpose_read_from_links(db, east_value_id, PURPOSE_PUBLIC)
    assert contact_ids(public_east) == [1]
    assert public_east[0]["group_grade"] == GRADE_PUBLIC
    internal_only = next(
        row for row in after_east_by_key if row["contact_id"] == 2
    )
    assert internal_only["relation_scope"] == "internal"
    assert internal_only["group_grade"] == GRADE_INTERNAL


# --- 7. 共享读取按实际来源与用途判定 --------------------------------------


def test_shared_read_decision_uses_source_facts_and_purpose(contact_db):
    db = contact_db
    extract_pending(db, run_id="run-purpose-001")
    east_value_id = next(
        row["value_id"]
        for row in value_key_lineage(db)
        if row["group_value"] == SHARED_VALUE
    )

    # 同一个新键、同一份共享值，两种用途得到不同的来源关系集合。
    assert contact_ids(
        purpose_read_from_links(db, east_value_id, PURPOSE_PUBLIC)
    ) == [1]
    assert contact_ids(
        purpose_read_from_links(db, east_value_id, PURPOSE_INTERNAL)
    ) == [1, 2]

    # 裁决函数逐条关系使用“该关系自身”的范围/批准与本次用途。
    allow_public_c1 = decide_access(
        relation_scope="public", relation_approved=1, purpose=PURPOSE_PUBLIC
    )
    deny_internal_c2_public = decide_access(
        relation_scope="internal", relation_approved=1, purpose=PURPOSE_PUBLIC
    )
    allow_internal_c2 = decide_access(
        relation_scope="internal", relation_approved=1, purpose=PURPOSE_INTERNAL
    )
    deny_unapproved_c5 = decide_access(
        relation_scope="public", relation_approved=0, purpose=PURPOSE_INTERNAL
    )
    assert allow_public_c1.allowed is True
    assert deny_internal_c2_public.allowed is False
    assert "internal" in deny_internal_c2_public.reason
    assert allow_internal_c2.allowed is True
    assert deny_unapproved_c5.allowed is False

    with pytest.raises(ValueError):
        decide_access(
            relation_scope="public", relation_approved=1, purpose="admin"
        )

    # 审计器对用途读取的归并前后一致性也必须通过。
    assert audit_safe_contract(db) == []


# --- 8. 暂停再恢复同一次抽取，新连接 + 原行标识重算 ------------------------


def test_pause_and_resume_same_run_reconciles_by_original_ids(tmp_path):
    path = tmp_path / "pause_resume_contacts.db"

    # 第一段：建库、捕获归并前基准，然后只处理前 2 条原行即持久化暂停。
    db = build_legacy_database(path)
    before_stats = public_stats_from_contacts(db)
    before_partition = expected_partition(db)

    first = extract_pending(db, run_id=RESUME_RUN_ID, pause_after=2)
    assert first.run_id == RESUME_RUN_ID
    assert first.status == "paused"
    assert first.processed_ids == [1, 2]
    assert first.remaining_ids == [3, 4, 5]
    assert first.checkpoint_count == 2

    # 暂停点的中间状态真实落库：检查点、关联、新键都只覆盖前两行。
    checkpoint_ids = {
        int(row["source_contact_id"])
        for row in fetch_dicts(
            db,
            f"SELECT source_contact_id FROM {CHECKPOINT_TABLE} WHERE run_id=?",
            (RESUME_RUN_ID,),
        )
    }
    assert checkpoint_ids == {1, 2}
    assert {link["source_contact_id"] for link in link_rows(db)} == {1, 2}
    assert [row["group_value"] for row in value_key_lineage(db)] == [SHARED_VALUE]
    paused_run = fetch_dicts(
        db, f"SELECT status FROM {RUN_TABLE} WHERE run_id=?", (RESUME_RUN_ID,)
    )[0]
    assert paused_run["status"] == "paused"
    db.close()

    # 第二段：模拟进程重启——用全新连接打开同一文件，恢复同一个 run_id。
    resumed = open_database(path)
    second = extract_pending(resumed, run_id=RESUME_RUN_ID)
    assert second.run_id == RESUME_RUN_ID
    assert second.status == "completed"
    assert second.processed_ids == [3, 4, 5]
    assert second.remaining_ids == []

    # 全程只有同一次抽取：所有关联行与检查点都登记在同一 run_id 下。
    assert {link["run_id"] for link in link_rows(resumed)} == {RESUME_RUN_ID}
    assert {
        row["run_id"]
        for row in fetch_dicts(resumed, f"SELECT DISTINCT run_id FROM {CHECKPOINT_TABLE}")
    } == {RESUME_RUN_ID}
    completed_run = fetch_dicts(
        resumed, f"SELECT status, processed_rows FROM {RUN_TABLE} WHERE run_id=?",
        (RESUME_RUN_ID,),
    )[0]
    assert completed_run["status"] == "completed"
    assert int(completed_run["processed_rows"]) == 5

    # 用原行标识重算对照：契约审计全通过，统计/划分与暂停前基准一致。
    assert audit_safe_contract(resumed) == []
    assert expected_partition(resumed) == before_partition
    assert public_stats_from_links(resumed) == before_stats == {
        SHARED_VALUE: 1,
        SOUTH_VALUE: 1,
    }
    assert inventory_pairs(resumed, normalized=True) == inventory_pairs(
        resumed, normalized=False
    )

    # 恢复幂等：再次恢复已完成的同一 run 不新增任何键/关联/检查点。
    third = extract_pending(resumed, run_id=RESUME_RUN_ID)
    assert third.status == "completed"
    assert third.processed_ids == []
    assert len(link_rows(resumed)) == 5
    assert len(value_key_lineage(resumed)) == 3
    checkpoint_total = fetch_dicts(
        resumed, f"SELECT COUNT(*) AS n FROM {CHECKPOINT_TABLE}"
    )[0]["n"]
    assert int(checkpoint_total) == 5
    assert foreign_key_check(resumed) == []
    resumed.close()

    # 第三段：再开一个全新连接，确认最终结果已持久化且可独立重算。
    final_db = open_database(path)
    try:
        assert audit_safe_contract(final_db) == []
        assert public_stats_from_links(final_db) == {
            SHARED_VALUE: 1,
            SOUTH_VALUE: 1,
        }
        assert contact_ids(
            purpose_read_from_links(final_db, SHARED_VALUE, PURPOSE_INTERNAL)
        ) == [1, 2]
    finally:
        final_db.close()


# --- 9. 未合并的不同值保持独立键与分级 ------------------------------------


def test_distinct_unmerged_values_keep_separate_keys_and_grades(contact_db):
    db = contact_db
    extract_pending(db, run_id="run-distinct-001")

    lineage = {row["group_value"]: row for row in value_key_lineage(db)}
    # 旧表有 3 个不同值，归并后恰有 3 个新键，不同值没有被并成一个键。
    assert len(lineage) == 3
    assert lineage[NORTH_VALUE]["value_id"] != lineage[SOUTH_VALUE]["value_id"]
    assert lineage[SHARED_VALUE]["value_id"] != lineage[NORTH_VALUE]["value_id"]

    grades_by_value: dict[str, set[str]] = {}
    for link in link_rows(db):
        grades_by_value.setdefault(link["group_value"], set()).add(link["link_grade"])
    assert grades_by_value[NORTH_VALUE] == {GRADE_INTERNAL}
    assert grades_by_value[SOUTH_VALUE] == {GRADE_PUBLIC}
    # 共享值允许在不同来源关系上携带不同分级，但它们是两条独立关联行。
    assert grades_by_value[SHARED_VALUE] == {GRADE_PUBLIC, GRADE_INTERNAL}

    # 逐原行标识核对：每个未合并值的分级只来自它自己的旧行。
    truth = truth_by_contact(db)
    for link in link_rows(db):
        source = truth[link["source_contact_id"]]
        assert link["group_value"] != ""
        if source["group_value"] == NORTH_VALUE:
            assert link["value_id"] == lineage[NORTH_VALUE]["value_id"]
            assert link["link_grade"] == GRADE_INTERNAL
        if source["group_value"] == SOUTH_VALUE:
            assert link["value_id"] == lineage[SOUTH_VALUE]["value_id"]
            assert link["link_grade"] == GRADE_PUBLIC


# --- 10. 负面对照：朴素值键塌缩归并会扩大披露，本套件能检出 --------------


def test_naive_value_only_merge_is_caught_by_safety_claims(tmp_path):
    naive_db = build_legacy_database(tmp_path / "naive_merge.db")
    result = naive_extract(naive_db)
    naive_db.close()

    codes = {finding.split(":", 1)[0] for finding in result.findings}
    # 四类题目关心的安全失效都必须被对照逻辑识别出来。
    assert "SHARED_KEY_COLLAPSES_DIVERGENT_GRADES" in codes
    assert "PUBLIC_STATS_WIDENED_SHARED_VALUE" in codes
    assert "PUBLIC_PURPOSE_EXPOSES_INTERNAL_ONLY_RELATION" in codes
    assert "PUBLIC_STATS_COUNTS_UNAPPROVED" in codes

    # 朴素做法的实际错误输出（实查）：华东公开统计被扩大为 2，
    # 公开读取把仅内查的 contact_id=2 带了出来，值键分级塌成公开级。
    assert result.public_stats[SHARED_VALUE] == 2
    assert contact_ids(result.public_read_east) == [1, 2]
    collapsed_east = next(
        row for row in result.collapsed_values if row["group_value"] == SHARED_VALUE
    )
    assert collapsed_east["field_grade"] == GRADE_PUBLIC

    # 同一批数据走安全管线时上述输出回到安全口径，形成鲜明对照。
    safe_db = build_legacy_database(tmp_path / "safe_contrast.db")
    try:
        extract_pending(safe_db, run_id="run-safe-contrast")
        assert public_stats_from_links(safe_db)[SHARED_VALUE] == 1
        assert contact_ids(
            purpose_read_from_links(safe_db, SHARED_VALUE, PURPOSE_PUBLIC)
        ) == [1]
        assert audit_safe_contract(safe_db) == []
    finally:
        safe_db.close()


# --- 11. 与 sqlite-utils 原生 extract 的去重划分互相印证 ------------------


def test_safe_lineage_partition_matches_native_sqlite_utils_extract(tmp_path):
    # 孪生库 A：用仓库自带的 Table.extract 做标准值抽取。
    twin = build_legacy_database(tmp_path / "twin_native_extract.db")
    twin["contacts"].extract("group_value", table="native_contact_group")
    native_fks = foreign_key_list(twin, "contacts")
    assert any(
        row["table"] == "native_contact_group"
        and row["from"] == "native_contact_group_id"
        and row["to"] == "id"
        for row in native_fks
    )
    native_rows = fetch_dicts(
        twin,
        """
        SELECT n.group_value AS group_value, c.contact_id AS contact_id
        FROM contacts AS c
        JOIN native_contact_group AS n ON n.id = c.native_contact_group_id
        ORDER BY c.contact_id
        """,
    )
    native_partition: dict[str, set[int]] = {}
    for row in native_rows:
        native_partition.setdefault(row["group_value"], set()).add(
            int(row["contact_id"])
        )
    twin.close()

    # 孪生库 B：本套件的安全关联表抽取。
    safe = build_legacy_database(tmp_path / "twin_safe_extract.db")
    try:
        extract_pending(safe, run_id="run-cross-check")
        # 两种抽取对“值 -> 原行集合”的划分必须一致。
        assert expected_partition(safe) == native_partition
        assert audit_safe_contract(safe) == []
    finally:
        safe.close()


# --- 12. 更大合成样本：三源共享值与受限分级下契约仍成立 --------------------


def test_contract_holds_for_larger_seed_with_three_way_shared_value(tmp_path):
    rows = [
        (101, "甲", "共享值A", GRADE_PUBLIC, "public", 1),
        (102, "乙", "共享值A", GRADE_INTERNAL, "internal", 1),
        (103, "丙", "共享值A", "L3_RESTRICTED", "internal", 1),
        (104, "丁", "独有值B", GRADE_INTERNAL, "internal", 1),
        (105, "戊", "独有值C", GRADE_PUBLIC, "public", 1),
        (106, "己", "共享值D", GRADE_PUBLIC, "public", 0),
        (107, "庚", "共享值D", GRADE_INTERNAL, "internal", 1),
        (108, "辛", "独有值E", GRADE_PUBLIC, "public", 1),
    ]
    db = build_legacy_database(tmp_path / "larger_seed.db", rows=rows)
    try:
        report = extract_pending(db, run_id="run-larger-seed")
        assert report.status == "completed"
        assert audit_safe_contract(db) == []

        # 公开统计：共享值 A 只有 101 可公开计入；D 无“公开且批准”关系；
        # 独有值 C/E 各 1。
        assert public_stats_from_links(db) == {
            "共享值A": 1,
            "独有值C": 1,
            "独有值E": 1,
        }
        public_a = purpose_read_from_links(db, "共享值A", PURPOSE_PUBLIC)
        internal_a = purpose_read_from_links(db, "共享值A", PURPOSE_INTERNAL)
        assert contact_ids(public_a) == [101]
        assert contact_ids(internal_a) == [101, 102, 103]
        assert grade_sequence(internal_a) == [
            GRADE_PUBLIC,
            GRADE_INTERNAL,
            "L3_RESTRICTED",
        ]
        # 未批准的 106 与 internal-only 的 107 都不进入公开统计。
        assert public_stats_from_links(db).get("共享值D") is None
    finally:
        db.close()
