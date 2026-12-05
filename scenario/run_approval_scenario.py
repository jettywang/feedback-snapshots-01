#!/usr/bin/env python3
"""
End-to-end scenario for the approval-gated Dataset column migration.

Narrative (matches the task acceptance evidence):

1. A historical supplier (SUP-01, 2023 Chinese-header CSV) is read through its
   own versioned mapping into the existing formal table
   ``supplier_delivery`` - old records keep loading under their old dialect.
2. A plan is computed from the *physical* SQLite table and the next batch
   (SUP-02, 2026) whose CSV adds ``tax_reg_no``.  The diff proposes one new
   nullable column together with the ADD DDL and a DROP rollback proposal.
3. The column is explicitly approved BEFORE any DDL or write.
4. The approved column enters a phased SchemaMigrator migration
   (transactional ADD COLUMN), the Dataset cache is refreshed, and the
   approved batch is loaded with the new column populated.
5. The runner switches to a second input awaiting verification (SUP-03,
   Chinese short headers plus ``quality_cert_code``).  Its core columns are
   read via the SUP-03 mapping; the unapproved header is saved as a diagnostic
   finding only and never enters the formal schema.
6. The stored rollback proposal for the applied step is executed against a
   copy of the database to prove it matches the decision; the primary database
   keeps the approved state.

Outputs (written next to this script under ``out/``):

* ``supplier_intake.db``      - the evidence SQLite database
* ``rollback_check.db``       - copy used to validate the rollback proposal
* ``migration_report.json``   - every plan, decision, snapshot and check

Run:  .venv/bin/python scenario/run_approval_scenario.py
"""

import json
import sqlite3
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from peewee import SqliteDatabase  # noqa: E402
from playhouse.dataset import DataSet  # noqa: E402
from playhouse.dataset_approval import (  # noqa: E402
    ApprovalWorkflow,
    MappingRegistry,
    render_drop_column_sql,
)
from playhouse.migrate import SchemaMigrator, migrate  # noqa: E402

SCENARIO_DIR = Path(__file__).resolve().parent
FIXTURES = SCENARIO_DIR / 'fixtures'
DEFAULT_OUT = SCENARIO_DIR / 'out'

TABLE = 'supplier_delivery'
MAPPINGS_FILE = FIXTURES / 'mappings' / 'supplier_mappings.json'
HIST_CSV = FIXTURES / 'csv' / 'historical_SUP-01_2023.csv'
APPROVED_CSV = FIXTURES / 'csv' / 'approved_SUP-02_2026.csv'
PENDING_CSV = FIXTURES / 'csv' / 'pending_SUP-03_2026.csv'

BASE_DDL = """
CREATE TABLE supplier_delivery (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_no TEXT NOT NULL UNIQUE,
    supplier_code TEXT NOT NULL,
    sku TEXT NOT NULL,
    product_name TEXT,
    quantity INTEGER,
    delivered_on TEXT
)
"""

SUP02_EXTENDED_MAP = {
    'delivery_no': 'delivery_no',
    'supplier_code': 'supplier_code',
    'sku': 'sku',
    'product_name': 'product_name',
    'quantity': 'quantity',
    'delivered_on': 'delivered_on',
    'tax_reg_no': 'tax_reg_no',
}


def _reconfigure_stdout():
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except (AttributeError, ValueError):
        pass


def run_scenario(out_dir=None):
    _reconfigure_stdout()
    out_dir = Path(out_dir or DEFAULT_OUT)
    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = out_dir / 'supplier_intake.db'
    rollback_path = out_dir / 'rollback_check.db'
    report_path = out_dir / 'migration_report.json'

    for path in (db_path, rollback_path):
        for suffix in ('', '-wal', '-shm'):
            candidate = Path(str(path) + suffix)
            if candidate.exists():
                candidate.unlink()

    checks = []
    stages = []

    def expect(condition, label, detail=None):
        checks.append({'label': label, 'ok': bool(condition),
                       'detail': detail})
        print('  [%s] %s' % ('PASS' if condition else 'FAIL', label))
        if not condition and detail is not None:
            print('         detail: %r' % detail)
        return bool(condition)

    def stage(title):
        print('\n== %s ==' % title)

    def snapshot(wf, name, label):
        state = wf.confirm_state(TABLE)
        stages.append({'name': name, 'label': label, 'state': state})
        return state

    print('Scenario: approval-gated Dataset column migration (UID 58522)')
    print('Output directory: %s' % out_dir)

    # ------------------------------------------------------------------
    # Stage 0: physical formal table + mapping registry + workflow
    # ------------------------------------------------------------------
    stage('阶段 0：建立正式表与版本化供方映射')
    db = SqliteDatabase(str(db_path))
    db.connect()
    db.execute_sql(BASE_DDL)
    ds = DataSet(db)
    registry = MappingRegistry.load(MAPPINGS_FILE)
    wf = ApprovalWorkflow(ds, mappings=registry)

    base_names = [col['name'] for col in wf.table_info(TABLE)]
    expect(base_names == ['id', 'delivery_no', 'supplier_code', 'sku',
                          'product_name', 'quantity', 'delivered_on'],
           '正式表初始为 7 个基础列（旧程序字段）', base_names)
    expect(len(wf.confirm_mappings()) == 3,
           '三份历史供方映射已落库并可确认',
           [m['supplier_id'] + ':' + m['mapping_version']
            for m in wf.confirm_mappings()])
    snapshot(wf, '00_initial', '初始正式表与映射登记')

    try:
        # ----------------------------------------------------------------
        # Stage 1: historical batch read via its own legacy mapping
        # ----------------------------------------------------------------
        stage('阶段 1：历史供方 SUP-01 老 CSV 按各自映射读入')
        plan_old = wf.plan_batch(
            TABLE, str(HIST_CSV), supplier_id='SUP-01',
            source_batch='batch-2023-historical')
        expect(not plan_old.has_changes,
               '历史批次与正式表无列差异（6 个中文表头全部命中映射）',
               plan_old.new_columns)
        expect(len(plan_old.resolved) == 6,
               '历史批次 6 个表头均解析到正式列', plan_old.resolved)

        load_old = wf.load_batch(
            TABLE, str(HIST_CSV), supplier_id='SUP-01',
            source_batch='batch-2023-historical')
        expect(load_old['rows_loaded'] == 3, '历史记录写入 3 行', load_old)
        expect(wf.row_count(TABLE) == 3, '正式表业务行数 = 3')
        old_rows = wf.business_rows(TABLE)
        expect([r['delivery_no'] for r in old_rows] ==
               ['DL-2023-0001', 'DL-2023-0002', 'DL-2023-0003'],
               '旧映射正确读出送货单号', old_rows)
        expect(all(isinstance(r['quantity'], int) for r in old_rows),
               '数量列按 INTEGER 转换为整数', [r['quantity'] for r in old_rows])
        snapshot(wf, '01_legacy_loaded', '历史批次按旧映射导入完成')

        # ----------------------------------------------------------------
        # Stage 2: plan the approved batch from the REAL physical table
        # ----------------------------------------------------------------
        stage('阶段 2：根据实际表结构与 SUP-02 新批次计算差异（获准列候选）')
        plan_appr = wf.plan_batch(
            TABLE, str(APPROVED_CSV), supplier_id='SUP-02',
            source_batch='batch-2026-approved-tax')
        expect(len(plan_appr.new_columns) == 1,
               'SUP-02 批次仅发现 1 个新列 tax_reg_no',
               [c.raw_header for c in plan_appr.new_columns])
        approved_proposal = plan_appr.new_columns[0]
        expect(approved_proposal.raw_header == 'tax_reg_no' and
               approved_proposal.column_name == 'tax_reg_no',
               '候选列名与表头一致', approved_proposal.to_dict())
        expect(approved_proposal.field_type == 'TextField',
               '类型推断为 TEXT（CSV 字符串采样）',
               approved_proposal.field_type)
        expect('ADD COLUMN "tax_reg_no" TEXT' in approved_proposal.proposal_ddl,
               '计划给出 ADD COLUMN DDL', approved_proposal.proposal_ddl)
        expect('DROP COLUMN "tax_reg_no"' in approved_proposal.rollback_sql,
               '计划同时给出回滚提议 DROP COLUMN',
               approved_proposal.rollback_sql)
        approved_step_id = approved_proposal.step_id
        expect(approved_step_id is not None, '差异已登记为待批准迁移步骤')

        schema_at_plan = [c['name'] for c in wf.table_info(TABLE)]
        expect('tax_reg_no' not in schema_at_plan,
               '计划阶段不改动正式表结构（仍为 7 列）', schema_at_plan)
        snapshot(wf, '02_plan_approved_batch', '获准批次差异已计划、尚未批准')

        # ----------------------------------------------------------------
        # Stage 3: explicit approval decision (before any DDL/write)
        # ----------------------------------------------------------------
        stage('阶段 3：明确批准 tax_reg_no 列迁移（先决定，后 DDL）')
        approved_step = wf.approve(
            approved_step_id,
            approver='ops-lead@supply-team',
            note='SUP-02 统一社会信用代码为供方合规字段；批准新增可空列，'
                 '按“批准→迁移→导入”分阶段执行，并保留 DROP COLUMN 回滚提议。')
        expect(approved_step['status'] == 'approved',
               '迁移步骤状态变为 approved', approved_step['status'])
        expect(approved_step['approver'] == 'ops-lead@supply-team' and
               bool(approved_step['decided_at']),
               '批准人、批准时间与理由已记录')
        proposal = wf.rollback_proposal(approved_step_id)
        expect(proposal['rollback_sql'] == approved_proposal.rollback_sql,
               '持久化回滚提议与计划 DDL 的逆操作一致', proposal)
        expect(proposal['rollback_operations'][0]['op'] == 'drop_column',
               '回滚提议包含 drop_column 操作')

        schema_at_approval = [c['name'] for c in wf.table_info(TABLE)]
        expect('tax_reg_no' not in schema_at_approval,
               '仅批准尚未执行 DDL：正式表仍为 7 列', schema_at_approval)
        snapshot(wf, '03_approved_before_ddl', '已批准但未应用：结构不变')

        # ----------------------------------------------------------------
        # Stage 4: phased migration via SchemaMigrator
        # ----------------------------------------------------------------
        stage('阶段 4：分阶段迁移应用（SchemaMigrator 事务内 ADD COLUMN）')
        applied_step = wf.apply(approved_step_id)
        expect(applied_step['status'] == 'applied',
               '迁移步骤状态变为 applied', applied_step['status'])
        expect('ALTER TABLE "supplier_delivery" ADD COLUMN "tax_reg_no" TEXT'
               in applied_step['applied_ddl'],
               '记录实际执行的 ADD COLUMN DDL', applied_step['applied_ddl'])

        schema_after_apply = wf.table_info(TABLE)
        names_after_apply = [c['name'] for c in schema_after_apply]
        expect('tax_reg_no' in names_after_apply,
               'SQLite 物理表已出现 tax_reg_no 列', names_after_apply)
        tax_col = next(c for c in schema_after_apply
                       if c['name'] == 'tax_reg_no')
        expect(tax_col['type'].upper() == 'TEXT' and tax_col['notnull'] == 0,
               '新列为可空 TEXT（分阶段先加可空列）', tax_col)

        mapping_row = wf.register_mapping(
            'SUP-02', 'csv-2026-with-tax', SUP02_EXTENDED_MAP,
            description='SUP-02 列迁移获批后的映射版本，纳入 tax_reg_no。',
            source_batch='batch-2026-approved-tax',
            approved_step_id=approved_step_id)
        expect(mapping_row['header_map'].get('tax_reg_no') == 'tax_reg_no',
               '获批列已作为新映射版本登记，旧版本映射保留')
        snapshot(wf, '04_migration_applied', '批准列已进入物理表')

        # ----------------------------------------------------------------
        # Stage 5: load the approved batch into the extended table
        # ----------------------------------------------------------------
        stage('阶段 5：获准批次导入，新列业务行落库')
        load_appr = wf.load_batch(
            TABLE, str(APPROVED_CSV), supplier_id='SUP-02',
            source_batch='batch-2026-approved-tax')
        expect(load_appr['rows_loaded'] == 3, 'SUP-02 批次写入 3 行', load_appr)
        expect('tax_reg_no' in load_appr['columns_written'],
               '导入写入了获批新列', load_appr['columns_written'])
        expect(load_appr['ignored_headers'] == [],
               '获准批次无被忽略表头', load_appr['ignored_headers'])

        all_rows = wf.business_rows(TABLE)
        expect(wf.row_count(TABLE) == 6, '正式表业务行总数 = 6',
               wf.row_count(TABLE))
        appr_rows = {r['delivery_no']: r for r in all_rows
                     if r['supplier_code'] == 'SUP-02'}
        expect(appr_rows['DL-2026-1001']['tax_reg_no'] ==
               '91310000MA1FL2XQ4A', '首行税号正确落库',
               appr_rows['DL-2026-1001'])
        expect(appr_rows['DL-2026-1003']['tax_reg_no'] ==
               '91320100MA2H8K7P2B', '第三行税号正确落库',
               appr_rows['DL-2026-1003'])
        old_with_null_tax = [r for r in all_rows
                             if r['supplier_code'] == 'SUP-01']
        expect(all(r['tax_reg_no'] is None for r in old_with_null_tax),
               '历史行在新列上保持 NULL（旧记录不受迁移影响）')
        snapshot(wf, '05_approved_rows_loaded', '获准批次业务行已保存')

        # ----------------------------------------------------------------
        # Stage 6: switch to the pending-verification input
        # ----------------------------------------------------------------
        stage('阶段 6：换一条待核对输入 SUP-03（未批准新列只存诊断）')
        plan_pend = wf.plan_batch(
            TABLE, str(PENDING_CSV), supplier_id='SUP-03',
            source_batch='batch-2026-pending-quality')
        expect(len(plan_pend.new_columns) == 1,
               'SUP-03 批次仅 1 个未映射新列 quality_cert_code',
               [c.raw_header for c in plan_pend.new_columns])
        pending_proposal = plan_pend.new_columns[0]
        expect(pending_proposal.raw_header == 'quality_cert_code',
               '待审批列确认为 quality_cert_code',
               pending_proposal.to_dict())
        pending_step_id = pending_proposal.step_id

        # Deliberately do NOT approve the pending step.
        load_pend = wf.load_batch(
            TABLE, str(PENDING_CSV), supplier_id='SUP-03',
            source_batch='batch-2026-pending-quality')
        expect(load_pend['rows_loaded'] == 3,
               '待核对批次的核心字段仍按 SUP-03 映射写入 3 行', load_pend)
        expect(load_pend['ignored_headers'] == ['quality_cert_code'],
               '未批准表头被挡在正式写入之外', load_pend['ignored_headers'])

        final_names = [c['name'] for c in wf.table_info(TABLE)]
        expect('quality_cert_code' not in final_names,
               '正式表结构不含待审批列 quality_cert_code', final_names)
        expect('tax_reg_no' in final_names,
               '已批准列 tax_reg_no 仍在正式表中', final_names)

        all_rows_after_pending = wf.business_rows(TABLE)
        expect(wf.row_count(TABLE) == 9, '正式表业务行总数 = 9',
               wf.row_count(TABLE))
        pend_rows = {r['delivery_no']: r for r in all_rows_after_pending
                     if r['supplier_code'] == 'SUP-03'}
        expect(set(pend_rows) == {'DL-2026-2001', 'DL-2026-2002',
                                  'DL-2026-2003'},
               'SUP-03 三行核心业务键齐全', sorted(pend_rows))
        expect(pend_rows['DL-2026-2001']['sku'] == 'SKU-C300' and
               pend_rows['DL-2026-2001']['quantity'] == 24 and
               pend_rows['DL-2026-2001']['delivered_on'] == '2026-02-01',
               '中文短表头映射正确读入（货号/件数/日期）',
               pend_rows['DL-2026-2001'])

        findings = wf.list_findings(TABLE)
        quality_findings = [f for f in findings
                            if f['raw_header'] == 'quality_cert_code']
        expect(len(quality_findings) == 1,
               '待审批列保存为 1 条诊断记录', quality_findings)
        qf = quality_findings[0]
        expect(qf['status'] == 'pending_approval' and
               qf['step_id'] == pending_step_id,
               '诊断状态为 pending_approval 并关联待批步骤', qf['status'])
        expect(set(['QC-2026-7781', 'QC-2026-7782', 'QC-2026-7783'])
               .issubset(set(qf['samples'])),
               '诊断保留待审批列的样例值可追查', qf['samples'])
        expect(qf['occurrence_rows'] == 3,
               '诊断记录覆盖 3 行出现次数', qf['occurrence_rows'])
        mapped_headers_without_findings = [
            f['raw_header'] for f in findings
            if f['source_batch'] == 'batch-2026-pending-quality'
            and f['raw_header'] in ('单号', '供方', '货号', '品名',
                                    '件数', '日期')]
        expect(mapped_headers_without_findings == [],
               '已映射的旧方言表头不产生待批诊断',
               mapped_headers_without_findings)

        pending_step = wf.get_step(pending_step_id)
        expect(pending_step['status'] == 'planned',
               '待核对步骤保持 planned（未被批准/应用）',
               pending_step['status'])
        expect(bool(pending_step['rollback_sql']) and
               'DROP COLUMN "quality_cert_code"' in pending_step['rollback_sql'],
               '待批步骤也已预存回滚提议', pending_step['rollback_sql'])
        snapshot(wf, '06_pending_diagnostic_only',
                 '待核对输入：核心行入库，新列仅入诊断')

        # ----------------------------------------------------------------
        # Stage 7: validate the approved step's rollback proposal on a copy
        # ----------------------------------------------------------------
        stage('阶段 7：在数据库副本上验证已批准步骤的回滚提议')
        ds.close()
        db = None

        with sqlite3.connect(str(db_path)) as source_conn:
            with sqlite3.connect(str(rollback_path)) as dest_conn:
                source_conn.backup(dest_conn)

        rb_db = SqliteDatabase(str(rollback_path))
        rb_db.connect()
        rb_migrator = SchemaMigrator.from_database(rb_db)
        proposal_sql = wf.rollback_proposal(approved_step_id)['rollback_sql']
        executed_rollback_sql = '; '.join(
            render_drop_column_sql(rb_migrator, TABLE, 'tax_reg_no'))
        migrate(rb_migrator.drop_column(TABLE, 'tax_reg_no'))

        quoted_table = '"%s"' % TABLE.replace('"', '""')
        rb_info = rb_db.execute_sql(
            'PRAGMA table_info(%s)' % quoted_table).fetchall()
        rb_names = [row[1] for row in rb_info]
        rb_count = rb_db.execute_sql(
            'SELECT COUNT(*) FROM %s' % quoted_table).fetchone()[0]
        rb_new_business = rb_db.execute_sql(
            'SELECT COUNT(*) FROM %s WHERE delivery_no LIKE ?'
            % quoted_table, ('DL-2026-%',)).fetchone()[0]
        rb_db.close()

        rollback_verification = {
            'step_id': approved_step_id,
            'proposal_sql': proposal_sql,
            'executed_sql_on_copy': executed_rollback_sql,
            'sql_matches_proposal': executed_rollback_sql == proposal_sql,
            'copy_db': str(rollback_path),
            'tax_reg_no_present_after_rollback': 'tax_reg_no' in rb_names,
            'row_count_after_rollback': rb_count,
            'approved_batch_rows_intact': rb_new_business == 6,
        }
        expect(rollback_verification['sql_matches_proposal'],
               '副本上执行的回滚 SQL 与持久化提议完全一致',
               rollback_verification)
        expect(rollback_verification['tax_reg_no_present_after_rollback'] is
               False,
               '回滚后副本表结构移除 tax_reg_no', rb_names)
        expect(rollback_verification['row_count_after_rollback'] == 9 and
               rollback_verification['approved_batch_rows_intact'],
               '回滚 DROP COLUMN 不删除业务行（9 行仍在，6 行 2026 单完整）',
               rollback_verification)

        # Primary evidence DB must still reflect the approved decision.
        main_check = sqlite3.connect(str(db_path))
        main_names = [row[1] for row in main_check.execute(
            'PRAGMA table_info(%s)' % quoted_table).fetchall()]
        main_count = main_check.execute(
            'SELECT COUNT(*) FROM %s' % quoted_table).fetchone()[0]
        main_steps = main_check.execute(
            'SELECT column_name, status FROM dataset_migration_step '
            'ORDER BY seq').fetchall()
        main_check.close()
        expect('tax_reg_no' in main_names and
               'quality_cert_code' not in main_names,
               '主库最终结构与决定吻合：含已批准列、不含待批列', main_names)
        expect(main_count == 9, '主库业务行保持 9 行', main_count)
        expect(('tax_reg_no', 'applied') in main_steps and
               ('quality_cert_code', 'planned') in main_steps,
               '主库迁移台账状态与每步决定吻合', main_steps)

    finally:
        try:
            ds.close()
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Report
    # ------------------------------------------------------------------
    report = {
        'question_id': 'FB-20261205-WORK-58522',
        'title': '导入数据触发列迁移的审批 - 分阶段迁移场景证据',
        'generated_at': _now(),
        'formal_table': TABLE,
        'db_path': str(db_path),
        'rollback_check_db': str(rollback_path),
        'fixtures': {
            'mappings': str(MAPPINGS_FILE),
            'historical_batch': str(HIST_CSV),
            'approved_batch': str(APPROVED_CSV),
            'pending_batch': str(PENDING_CSV),
        },
        'plans': {
            'historical': plan_old.to_dict(),
            'approved_batch': plan_appr.to_dict(),
            'pending_batch': plan_pend.to_dict(),
        },
        'load_results': {
            'historical': load_old,
            'approved_batch': load_appr,
            'pending_batch': load_pend,
        },
        'decisions': {
            'approved_step': applied_step,
            'approval_decision': approved_step,
            'pending_step': pending_step,
        },
        'rollback_verification': rollback_verification,
        'stages': stages,
        'final_schema': None,
        'final_business_rows': None,
        'ledger_steps': None,
        'diagnostic_findings': None,
        'mapping_registry': None,
        'checks': checks,
        'all_passed': all(c['ok'] for c in checks),
    }

    # Final schema + rows straight from the evidence DB.
    final_conn = sqlite3.connect(str(db_path))
    final_conn.row_factory = sqlite3.Row
    final_quoted = '"%s"' % TABLE.replace('"', '""')
    report['final_schema'] = [dict(row) for row in final_conn.execute(
        'PRAGMA table_info(%s)' % final_quoted).fetchall()]
    report['final_business_rows'] = [
        dict(row) for row in final_conn.execute(
            'SELECT * FROM %s ORDER BY id' % final_quoted).fetchall()]
    report['ledger_steps'] = [
        dict(row) for row in final_conn.execute(
            'SELECT step_id, seq, table_name, column_name, raw_header, '
            'supplier_id, source_batch, field_type, status, approver, '
            'decided_at, applied_ddl, rollback_sql, rollback_proposal_json, '
            'rollback_executed_sql, rolled_back_at '
            'FROM dataset_migration_step ORDER BY seq').fetchall()]
    report['diagnostic_findings'] = [
        dict(row) for row in final_conn.execute(
            'SELECT finding_id, table_name, source_batch, supplier_id, '
            'raw_header, canonical_name, inferred_type, samples_json, '
            'occurrence_rows, status, step_id, first_seen_at, updated_at '
            'FROM dataset_column_finding ORDER BY first_seen_at').fetchall()]
    report['mapping_registry'] = [
        dict(row) for row in final_conn.execute(
            'SELECT supplier_id, mapping_version, description, header_map_json, '
            'source_batch, approved_step_id, created_at '
            'FROM dataset_column_mapping ORDER BY id').fetchall()]
    final_conn.close()

    with open(report_path, 'w', encoding='utf-8') as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)

    print('\n== 结果 ==')
    print('检查项 %d 条，全部通过: %s' %
          (len(checks), report['all_passed']))
    print('证据数据库: %s' % db_path)
    print('回滚验证副本: %s' % rollback_path)
    print('结构化报告: %s' % report_path)
    if not report['all_passed']:
        failed = [c['label'] for c in checks if not c['ok']]
        raise AssertionError('Scenario checks failed: %s' % failed)
    return report


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(
        description='Run the approval-gated Dataset migration scenario.')
    parser.add_argument('--out', default=None,
                        help='output directory (default: scenario/out)')
    args = parser.parse_args(argv)
    report = run_scenario(args.out)
    return 0 if report['all_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
