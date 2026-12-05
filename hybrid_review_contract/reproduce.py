#!/usr/bin/env python3
"""Rerunnable verification record for the hybrid review-permission contract.

Runs the real reference scenario against an in-memory SQLite database, compares
the Python single-record path with the SQL list-filter path for the three
permission groups (associated+authorized / relation missing / relation exists
but unauthorized), and stores a reproducible record in a LOCAL SMALL PEEWEE
MODEL store (SQLite) plus JSON and Markdown reports.

Usage (from the repository root):

    .venv/bin/python hybrid_review_contract/reproduce.py

Options (mainly used by tests to redirect artifacts into a temp dir):

    --record-db PATH   SQLite file for the Peewee record models
    --json PATH        Machine-readable evidence record
    --md PATH          Human-readable Markdown report
    --no-store         Do not write the Peewee record store
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[0]
# Make the repository checkout importable even without an editable install.
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from peewee import (  # noqa: E402
    BooleanField,
    CharField,
    DateTimeField,
    ForeignKeyField,
    IntegerField,
    Model,
    SqliteDatabase,
    TextField,
)

from hybrid_review_contract.contract_scenario import (  # noqa: E402
    RECORDS_DIR,
    build_scenario,
    run_cross_check,
)


# --- The local small-model record store ("本地小模型上存可复跑记录"). --------
def build_record_store(db_path: Path):
    db_path.parent.mkdir(parents=True, exist_ok=True)
    record_db = SqliteDatabase(str(db_path))

    class RecordRun(Model):
        run_id = CharField(primary_key=True)
        started_at = DateTimeField()
        command = TextField()
        python_version = CharField()
        peewee_version = CharField()
        sqlite_version = CharField()
        aligned = BooleanField()
        python_positive = TextField()
        sql_selected = TextField()

        class Meta:
            database = record_db
            table_name = 'hybrid_contract_run'

    class RecordCase(Model):
        run = ForeignKeyField(RecordRun, backref='cases',
                              on_delete='CASCADE')
        code = CharField()
        group = CharField()
        group_zh = CharField()
        expected = BooleanField()
        association_input = TextField()
        python_value = BooleanField()
        sql_scalar = IntegerField(null=True)
        sql_selected = BooleanField()
        aligned = BooleanField()
        explanation = TextField()

        class Meta:
            database = record_db
            table_name = 'hybrid_contract_case'

    class RecordSqlEvidence(Model):
        run = ForeignKeyField(RecordRun, backref='sql_evidence',
                              on_delete='CASCADE')
        label = CharField()
        sql_text = TextField()
        params = TextField()

        class Meta:
            database = record_db
            table_name = 'hybrid_contract_sql'

    record_db.create_tables([RecordRun, RecordCase, RecordSqlEvidence])
    return record_db, RecordRun, RecordCase, RecordSqlEvidence


def persist_records(report: dict, record_db_path: Path, command: str):
    record_db, RecordRun, RecordCase, RecordSqlEvidence = build_record_store(
        record_db_path)
    started = datetime.now(timezone.utc)
    run_id = 'run-%s-%s' % (started.strftime('%Y%m%dT%H%M%SZ'),
                            uuid.uuid4().hex[:8])
    with record_db.atomic():
        run = RecordRun.create(
            run_id=run_id,
            started_at=started,
            command=command,
            python_version=report['versions']['python'],
            peewee_version=report['versions']['peewee'],
            sqlite_version=report['versions']['sqlite'],
            aligned=report['aligned'],
            python_positive=json.dumps(report['python_positive_codes'],
                                       ensure_ascii=False),
            sql_selected=json.dumps(report['sql_selected_codes'],
                                    ensure_ascii=False),
        )
        for case in report['cases']:
            RecordCase.create(
                run=run,
                code=case['code'],
                group=case['group'],
                group_zh=case['group_zh'],
                expected=case['expected'],
                association_input=json.dumps(case['association_input'],
                                             ensure_ascii=False),
                python_value=case['python_value'],
                sql_scalar=case['sql_scalar'],
                sql_selected=case['sql_selected'],
                aligned=case['aligned'],
                explanation=case['explanation'],
            )
        for label, key in (('filter', 'filter'),
                           ('scalar_projection', 'scalar_projection'),
                           ('join_evidence', 'join_evidence')):
            evidence = report['sql'][key]
            RecordSqlEvidence.create(
                run=run,
                label=label,
                sql_text=evidence['sql'],
                params=json.dumps(evidence['params'], ensure_ascii=False,
                                  default=str),
            )
    record_db.close()
    return run_id


def render_markdown(report: dict, run_id: str, command: str) -> str:
    lines = []
    add = lines.append
    add('# Hybrid 复核权限：Python / SQL 两路径可复跑核对记录')
    add('')
    add('- 题目：`%s`（%s）' % (report['question_id'], report['title']))
    add('- 运行记录 ID：`%s`' % run_id)
    add('- 生成时间（UTC）：%s' % report['generated_at'])
    add('- 复跑命令：`%s`' % command)
    add('- 环境：Python %s / Peewee %s / SQLite %s' % (
        report['versions']['python'], report['versions']['peewee'],
        report['versions']['sqlite']))
    add('- 结论：**%s**（Python 选中集合 %s；SQL 选中集合 %s；集合一致=%s）'
        % ('全部对齐 ✅' if report['aligned'] else '存在差异 ❌',
           report['python_positive_codes'], report['sql_selected_codes'],
           report['sets_agree']))
    add('')
    add('## 权限清单（两边唯一政策来源）')
    add('')
    checklist = report['checklist']
    add('- 必需权限：`%s`' % checklist['required_permission'])
    add('- 角色权限映射：`%s`' % json.dumps(checklist['role_permissions'],
                                            ensure_ascii=False))
    add('- 有效状态：`%s`' % checklist['effective_statuses'])
    add('- 获准角色（SQL `IN` 列表）：`%s`' % checklist['authorized_roles'])
    add('- 关联别名：`%s`；连接类型：`%s`' % (checklist['alias'],
                                            checklist['join_type']))
    add('- Python 取值契约：%s' % checklist['python_contract'])
    add('- SQL 取值契约：%s' % checklist['sql_contract'])
    add('')
    add('## 真实列表筛选 SQL（正版别名入口自动生成）')
    add('')
    add('```sql')
    add(report['sql']['filter']['sql'])
    add('```')
    add('')
    add('绑定参数：`%s`' % json.dumps(report['sql']['filter']['params'],
                                     ensure_ascii=False, default=str))
    add('')
    add('标量投影 SQL（核对每行归一化取值）：')
    add('')
    add('```sql')
    add(report['sql']['scalar_projection']['sql'])
    add('```')
    add('')
    add('关联现场 SQL（实际选中的关联输入，含缺失行的 NULL）：')
    add('')
    add('```sql')
    add(report['sql']['join_evidence']['sql'])
    add('```')
    add('')
    add('绑定参数：`%s`' % json.dumps(report['sql']['join_evidence']['params'],
                                     ensure_ascii=False, default=str))
    add('')
    add('## 三组结果逐项核对')
    add('')
    add('| 工单 | 分组 | 关联输入 | Python `can_review` | SQL 标量 | SQL 筛选选中 | 预期 | 对齐 |')
    add('|---|---|---|---|---|---|---|---|')
    for case in report['cases']:
        inputs = case['association_input']
        input_text = '空' if not inputs else '; '.join(
            '%s/%s' % (row['role'], row['status']) for row in inputs)
        add('| `%s` | %s（%s） | %s | %s | %s | %s | %s | %s |' % (
            case['code'], case['group_zh'], case['group'], input_text,
            _bool(case['python_value']),
            case['sql_scalar'] if case['sql_scalar'] is not None else '—',
            _bool(case['sql_selected']), _bool(case['expected']),
            '✅' if case['aligned'] else '❌'))
    add('')
    add('## 差异解释（真实 SQL、关联输入与实际选中对象）')
    add('')
    for case in report['cases']:
        add('### %s · %s' % (case['code'], case['group_zh']))
        add('')
        add('- 关联输入：`%s`' % json.dumps(case['association_input'],
                                           ensure_ascii=False))
        add('- 实际 join 行：`%s`' % json.dumps(case['joined_rows'],
                                                 ensure_ascii=False,
                                                 default=str))
        add('- Python 判定：`%s`；SQL 归一化标量序列：`%s`；SQL 筛选选中：`%s`'
            % (_bool(case['python_value']), case['sql_scalar_values'],
               _bool(case['sql_selected'])))
        add('- 解释：%s' % case['explanation'])
        add('')
    add('## 接入契约要点（两边同样适用）')
    add('')
    add('1. 权限清单只定义一次，Python getter 与 SQL 表达式都从同一份角色/'
        '状态常量推导，禁止在 SQL 里另抄一份角色名单。')
    add('2. 两边对外取值都是严格 `bool`；SQL 必须用 '
        '`CASE WHEN <清单谓词> THEN TRUE ELSE FALSE END`（或 '
        '`COALESCE(..., 0)`）消除 LEFT JOIN 缺失行的三值 NULL。')
    add('3. 关联通过 `Related.alias("review_grant")` 取得稳定别名，同一个别名'
        '句柄同时用于 SQL 表达式和 `@prop.join(handle, on=...)`；结构关联条件'
        '（外键=主键）放在 ON，权限谓词放在 hybrid 表达式/WHERE。')
    add('4. 默认 `LEFT OUTER JOIN`：关系缺失的工单仍留在不带筛选的列表里；'
        '“关系缺失”与“已有关系但未获准”取值都是 `False`，差异由记录中的关联'
        '输入与 join 现场解释，而不是靠不同的布尔值。')
    add('5. 一个工单多条关联时筛选是“存在命中行”语义；标量投影可能扇出，'
        '列表对比以工单 ID 集合为准，需要单行标量时加 `DISTINCT`/`GROUP BY`。')
    add('')
    add('完整契约见 `hybrid_review_contract/CONTRACT.md`；结构化记录见 '
        '`records/verification_record.json` 与本地小模型库 '
        '`records/repro_records.sqlite3`（表 `hybrid_contract_run/case/sql`）。')
    add('')
    return '\n'.join(lines)


def _bool(value):
    return 'True' if value else 'False'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    default_records = RECORDS_DIR
    parser.add_argument('--record-db', type=Path,
                        default=default_records / 'repro_records.sqlite3')
    parser.add_argument('--json', dest='json_path', type=Path,
                        default=default_records / 'verification_record.json')
    parser.add_argument('--md', dest='md_path', type=Path,
                        default=default_records / 'verification_report.md')
    parser.add_argument('--no-store', action='store_true',
                        help='Skip writing the Peewee record store.')
    args = parser.parse_args(argv)

    command = 'python hybrid_review_contract/reproduce.py'
    scenario = build_scenario()
    report = run_cross_check(scenario)
    report['generated_at'] = datetime.now(timezone.utc).isoformat()

    run_id = 'no-store'
    if not args.no_store:
        run_id = persist_records(report, args.record_db, command)

    args.json_path.parent.mkdir(parents=True, exist_ok=True)
    args.json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, default=str),
        encoding='utf-8')

    markdown = render_markdown(report, run_id, command)
    args.md_path.parent.mkdir(parents=True, exist_ok=True)
    args.md_path.write_text(markdown, encoding='utf-8')

    print('run_id: %s' % run_id)
    print('aligned: %s' % report['aligned'])
    print('python positive: %s' % report['python_positive_codes'])
    print('sql selected:    %s' % report['sql_selected_codes'])
    for case in report['cases']:
        print('  [%s] %-24s py=%-5s sql_scalar=%s sql_selected=%-5s aligned=%s'
              % (case['group'], case['code'], _bool(case['python_value']),
                 case['sql_scalar'], _bool(case['sql_selected']),
                 case['aligned']))
    print('records: %s' % args.record_db)
    print('json:    %s' % args.json_path)
    print('report:  %s' % args.md_path)

    return 0 if report['aligned'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
