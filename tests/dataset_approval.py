import importlib.util
import json
import sqlite3
from pathlib import Path

import pytest

from peewee import SqliteDatabase
from playhouse.dataset import DataSet, guess_field_type
from playhouse.dataset_approval import (
    ApprovalError,
    ApprovalWorkflow,
    MappingRegistry,
    MigrationNotApproved,
    SupplierMapping,
    normalize_identifier,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
SCENARIO_RUNNER = REPO_ROOT / 'scenario' / 'run_approval_scenario.py'
MAPPINGS_FIXTURE = REPO_ROOT / 'scenario' / 'fixtures' / 'mappings' / \
    'supplier_mappings.json'

TABLE_DDL = """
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

LEGACY_MAP = {
    '送货单号': 'delivery_no',
    '供应商编码': 'supplier_code',
    '商品编码': 'sku',
    '商品名称': 'product_name',
    '数量': 'quantity',
    '送货日期': 'delivered_on',
}

PENDING_MAP = {
    '单号': 'delivery_no',
    '供方': 'supplier_code',
    '货号': 'sku',
    '品名': 'product_name',
    '件数': 'quantity',
    '日期': 'delivered_on',
}


@pytest.fixture()
def workflow(tmp_path):
    db_path = tmp_path / 'approval_test.db'
    db = SqliteDatabase(str(db_path))
    db.connect()
    db.execute_sql(TABLE_DDL)
    dataset = DataSet(db)
    registry = MappingRegistry([
        SupplierMapping('SUP-01', 'legacy-2023', LEGACY_MAP),
        SupplierMapping('SUP-03', 'legacy-2026', PENDING_MAP),
    ])
    wf = ApprovalWorkflow(dataset, mappings=registry)
    yield wf
    dataset.close()


def write_csv(path, header, rows):
    lines = [','.join(header)] + [','.join(row) for row in rows]
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return path


def test_guess_field_type_matches_dataset_inference():
    from playhouse.dataset import Table
    assert guess_field_type('abc').__name__ == 'TextField'
    assert guess_field_type(1).__name__ == 'IntegerField'
    assert guess_field_type(1.5).__name__ == 'FloatField'
    assert guess_field_type(True).__name__ == 'BooleanField'
    assert Table._guess_field_type(None, 'x').__name__ == 'TextField'
    assert normalize_identifier('First Name') == 'First_Name'


def test_mapping_registry_merges_versions_and_loads_fixture():
    registry = MappingRegistry.load(MAPPINGS_FIXTURE)
    assert registry.resolve('SUP-01', '送货单号') == 'delivery_no'
    assert registry.resolve('SUP-03', '件数') == 'quantity'
    assert registry.resolve('SUP-02', 'delivery_no') == 'delivery_no'

    registry.register('SUP-02', 'v2', {'tax_reg_no': 'tax_reg_no'})
    merged = registry.effective_header_map('SUP-02')
    assert merged['delivery_no'] == 'delivery_no'
    assert merged['tax_reg_no'] == 'tax_reg_no'
    assert len(registry.versions('SUP-02')) == 2


def test_plan_diff_against_physical_table_and_persists_plan(workflow, tmp_path):
    csv_path = write_csv(
        tmp_path / 'approved.csv',
        ['delivery_no', 'supplier_code', 'sku', 'quantity',
         'delivered_on', 'tax_reg_no'],
        [['D1', 'SUP-02', 'SKU1', '3', '2026-01-01', 'TAX-1']])

    plan = workflow.plan_batch(
        'supplier_delivery', csv_path, supplier_id='SUP-02',
        source_batch='batch-approved')

    assert plan.existing_columns == [
        'id', 'delivery_no', 'supplier_code', 'sku', 'product_name',
        'quantity', 'delivered_on']
    assert set(plan.resolved) == {
        'delivery_no', 'supplier_code', 'sku', 'quantity', 'delivered_on'}
    assert len(plan.new_columns) == 1
    proposal = plan.new_columns[0]
    assert proposal.raw_header == 'tax_reg_no'
    assert proposal.column_name == 'tax_reg_no'
    assert proposal.field_type == 'TextField'
    assert 'ADD COLUMN "tax_reg_no" TEXT' in proposal.proposal_ddl
    assert 'DROP COLUMN "tax_reg_no"' in proposal.rollback_sql
    assert proposal.step_id

    # Planning must not touch the physical schema.
    assert 'tax_reg_no' not in workflow.physical_columns('supplier_delivery')

    steps = workflow.list_steps('supplier_delivery')
    assert len(steps) == 1
    assert steps[0]['status'] == 'planned'
    assert steps[0]['rollback_sql'] == proposal.rollback_sql

    findings = workflow.list_findings('supplier_delivery')
    assert len(findings) == 1
    assert findings[0]['status'] == 'pending_approval'
    assert findings[0]['step_id'] == proposal.step_id
    assert findings[0]['samples'] == ['TAX-1']


def test_legacy_batch_loads_through_own_mapping_without_diff(workflow, tmp_path):
    csv_path = write_csv(
        tmp_path / 'legacy.csv',
        ['送货单号', '供应商编码', '商品编码', '商品名称', '数量', '送货日期'],
        [['DL-1', 'SUP-01', 'SKU-A', '法兰', '120', '2023-03-12'],
         ['DL-2', 'SUP-01', 'SKU-B', '螺栓', '480', '2023-03-14']])

    plan = workflow.plan_batch(
        'supplier_delivery', csv_path, supplier_id='SUP-01',
        source_batch='batch-legacy')
    assert not plan.has_changes

    result = workflow.load_batch(
        'supplier_delivery', csv_path, supplier_id='SUP-01',
        source_batch='batch-legacy')
    assert result['rows_loaded'] == 2
    assert result['ignored_headers'] == []

    rows = workflow.business_rows('supplier_delivery')
    assert [r['delivery_no'] for r in rows] == ['DL-1', 'DL-2']
    assert rows[0]['quantity'] == 120
    assert rows[0]['product_name'] == '法兰'
    assert workflow.row_count('supplier_delivery') == 2
    assert workflow.list_findings('supplier_delivery') == []


def test_apply_requires_explicit_approval(workflow, tmp_path):
    csv_path = write_csv(
        tmp_path / 'new.csv',
        ['delivery_no', 'tax_reg_no'],
        [['D1', 'TAX-1']])
    plan = workflow.plan_batch(
        'supplier_delivery', csv_path, supplier_id='SUP-02',
        source_batch='batch-new')
    step_id = plan.new_columns[0].step_id

    with pytest.raises(MigrationNotApproved):
        workflow.apply(step_id)
    assert 'tax_reg_no' not in workflow.physical_columns('supplier_delivery')

    workflow.approve(step_id, approver='lead', note='ok')
    applied = workflow.apply(step_id)
    assert applied['status'] == 'applied'
    assert 'ADD COLUMN "tax_reg_no" TEXT' in applied['applied_ddl']
    assert 'tax_reg_no' in workflow.physical_columns('supplier_delivery')


def test_approved_column_migrates_in_phases_and_rows_land(workflow, tmp_path):
    csv_path = write_csv(
        tmp_path / 'approved.csv',
        ['delivery_no', 'supplier_code', 'sku', 'quantity',
         'delivered_on', 'tax_reg_no'],
        [['DL-100', 'SUP-02', 'SKU-B', '6', '2026-01-08', 'TAX-A'],
         ['DL-101', 'SUP-02', 'SKU-C', '4', '2026-01-09', 'TAX-B']])

    plan = workflow.plan_batch(
        'supplier_delivery', csv_path, supplier_id='SUP-02',
        source_batch='batch-approved')
    step_id = plan.new_columns[0].step_id
    workflow.approve(step_id, approver='ops', note='approved')
    workflow.apply(step_id)

    # The approval decision carries the rollback proposal before load.
    proposal = workflow.rollback_proposal(step_id)
    assert proposal['rollback_sql'] == \
        'ALTER TABLE "supplier_delivery" DROP COLUMN "tax_reg_no"'
    assert proposal['approved_by'] == 'ops'

    result = workflow.load_batch(
        'supplier_delivery', csv_path, supplier_id='SUP-02',
        source_batch='batch-approved')
    assert result['rows_loaded'] == 2
    assert 'tax_reg_no' in result['columns_written']

    rows = {r['delivery_no']: r for r in
            workflow.business_rows('supplier_delivery')}
    assert rows['DL-100']['tax_reg_no'] == 'TAX-A'
    assert rows['DL-101']['tax_reg_no'] == 'TAX-B'
    assert rows['DL-100']['quantity'] == 6

    finding = workflow.list_findings(
        'supplier_delivery', status='approved')[0]
    assert finding['raw_header'] == 'tax_reg_no'


def test_pending_input_is_diagnostic_only_and_old_mapping_still_reads(
        workflow, tmp_path):
    pending_csv = write_csv(
        tmp_path / 'pending.csv',
        ['单号', '供方', '货号', '品名', '件数', '日期', 'quality_cert_code'],
        [['DL-200', 'SUP-03', 'SKU-C', '轴承', '24', '2026-02-01', 'QC-1'],
         ['DL-201', 'SUP-03', 'SKU-D', '阀门', '12', '2026-02-02', 'QC-2']])

    plan = workflow.plan_batch(
        'supplier_delivery', pending_csv, supplier_id='SUP-03',
        source_batch='batch-pending')
    assert [c.raw_header for c in plan.new_columns] == ['quality_cert_code']
    pending_step = plan.new_columns[0].step_id

    # No approval, no apply.
    result = workflow.load_batch(
        'supplier_delivery', pending_csv, supplier_id='SUP-03',
        source_batch='batch-pending')
    assert result['rows_loaded'] == 2
    assert result['ignored_headers'] == ['quality_cert_code']

    columns = workflow.physical_columns('supplier_delivery')
    assert 'quality_cert_code' not in columns
    assert columns == ['id', 'delivery_no', 'supplier_code', 'sku',
                       'product_name', 'quantity', 'delivered_on']

    rows = {r['delivery_no']: r for r in
            workflow.business_rows('supplier_delivery')}
    assert rows['DL-200']['sku'] == 'SKU-C'
    assert rows['DL-200']['quantity'] == 24
    assert rows['DL-200']['delivered_on'] == '2026-02-01'

    findings = workflow.list_findings('supplier_delivery')
    qf = [f for f in findings if f['raw_header'] == 'quality_cert_code'][0]
    assert qf['status'] == 'pending_approval'
    assert qf['step_id'] == pending_step
    assert qf['samples'] == ['QC-1', 'QC-2']
    assert qf['occurrence_rows'] == 2

    assert workflow.get_step(pending_step)['status'] == 'planned'
    pending_record = workflow.get_step(pending_step)
    assert pending_record['rollback_proposal'] is not None
    assert pending_record['rollback_proposal']['rollback_operations'][0][
        'op'] == 'drop_column'
    assert 'DROP COLUMN "quality_cert_code"' in \
        pending_record['rollback_proposal']['rollback_sql']


def test_reject_blocks_migration(workflow, tmp_path):
    csv_path = write_csv(
        tmp_path / 'reject.csv',
        ['delivery_no', 'unwanted_col'],
        [['D1', 'x']])
    plan = workflow.plan_batch(
        'supplier_delivery', csv_path, supplier_id='SUP-02',
        source_batch='batch-reject')
    step_id = plan.new_columns[0].step_id
    workflow.reject(step_id, approver='lead', note='not needed')
    assert workflow.get_step(step_id)['status'] == 'rejected'
    with pytest.raises(MigrationNotApproved):
        workflow.apply(step_id)
    assert 'unwanted_col' not in workflow.physical_columns('supplier_delivery')


def test_rollback_proposal_executes_and_records(workflow, tmp_path):
    csv_path = write_csv(
        tmp_path / 'approved.csv',
        ['delivery_no', 'supplier_code', 'sku', 'tax_reg_no'],
        [['D1', 'SUP-02', 'SKU-1', 'TAX-1']])
    plan = workflow.plan_batch(
        'supplier_delivery', csv_path, supplier_id='SUP-02',
        source_batch='batch-approved')
    step_id = plan.new_columns[0].step_id
    workflow.approve(step_id, approver='lead')
    workflow.apply(step_id)
    workflow.load_batch(
        'supplier_delivery', csv_path, supplier_id='SUP-02',
        source_batch='batch-approved')
    assert 'tax_reg_no' in workflow.physical_columns('supplier_delivery')

    rolled_back = workflow.rollback(step_id)
    assert rolled_back['status'] == 'rolled_back'
    assert 'DROP COLUMN "tax_reg_no"' in rolled_back['rollback_executed_sql']
    assert 'tax_reg_no' not in workflow.physical_columns('supplier_delivery')
    # Business rows survive the column rollback.
    assert workflow.row_count('supplier_delivery') == 1


def test_bookkeeping_tables_are_inspectable_in_sqlite(workflow):
    state = workflow.confirm_state('supplier_delivery')
    assert state['table_name'] == 'supplier_delivery'
    assert [c['name'] for c in state['columns']] == [
        'id', 'delivery_no', 'supplier_code', 'sku', 'product_name',
        'quantity', 'delivered_on']
    assert {m['supplier_id'] for m in state['mappings']} == {
        'SUP-01', 'SUP-03'}

    raw = sqlite3.connect(workflow.db.database)
    table_names = {
        row[0] for row in raw.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
    assert {'dataset_migration_step', 'dataset_column_finding',
            'dataset_column_mapping'}.issubset(table_names)
    raw.close()


def test_scenario_runner_end_to_end(tmp_path):
    spec = importlib.util.spec_from_file_location(
        'approval_scenario_runner', SCENARIO_RUNNER)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)

    out_dir = tmp_path / 'scenario-out'
    report = runner.run_scenario(out_dir)

    assert report['all_passed'] is True
    assert all(check['ok'] for check in report['checks'])

    db_path = out_dir / 'supplier_intake.db'
    assert db_path.exists()
    assert (out_dir / 'rollback_check.db').exists()
    assert (out_dir / 'migration_report.json').exists()

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    names = [row[1] for row in conn.execute(
        'PRAGMA table_info(supplier_delivery)')]
    assert 'tax_reg_no' in names
    assert 'quality_cert_code' not in names

    assert conn.execute(
        'SELECT COUNT(*) FROM supplier_delivery').fetchone()[0] == 9
    statuses = dict(conn.execute(
        'SELECT column_name, status FROM dataset_migration_step').fetchall())
    assert statuses['tax_reg_no'] == 'applied'
    assert statuses['quality_cert_code'] == 'planned'

    pending = conn.execute(
        "SELECT status, samples_json FROM dataset_column_finding "
        "WHERE raw_header = 'quality_cert_code'").fetchone()
    assert pending['status'] == 'pending_approval'
    assert 'QC-2026-7781' in json.loads(pending['samples_json'])

    mapping_count = conn.execute(
        'SELECT COUNT(*) FROM dataset_column_mapping').fetchone()[0]
    assert mapping_count == 4
    conn.close()

    rollback_conn = sqlite3.connect(str(out_dir / 'rollback_check.db'))
    rb_names = [row[1] for row in rollback_conn.execute(
        'PRAGMA table_info(supplier_delivery)')]
    assert 'tax_reg_no' not in rb_names
    assert rollback_conn.execute(
        'SELECT COUNT(*) FROM supplier_delivery').fetchone()[0] == 9
    rollback_conn.close()


def test_plan_requires_existing_formal_table(workflow, tmp_path):
    workflow.db.execute_sql('DROP TABLE supplier_delivery')
    csv_path = write_csv(
        tmp_path / 'missing.csv', ['delivery_no'], [['D1']])
    with pytest.raises(ApprovalError):
        workflow.plan_batch(
            'supplier_delivery', csv_path, supplier_id='SUP-01',
            source_batch='batch-missing-table')
