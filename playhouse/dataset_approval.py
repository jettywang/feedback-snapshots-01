"""
Approval-gated, phased column migration for DataSet CSV intake.

The stock :class:`~playhouse.dataset.DataSet` import path infers columns from
the incoming rows and applies :class:`~playhouse.migrate.SchemaMigrator` DDL
immediately inside ``Table._migrate_new_columns``.  That is convenient for
ad-hoc tables, but a team ingesting historical CSV batches from several
suppliers needs column expansion to be an explicit, *approved* migration step:

* the migration plan is computed from the **physical table** (the columns
  reported by the database) and the headers of a concrete input batch;
* per-supplier column mappings keep legacy records readable through each
  supplier's own header dialect ("old records are still read via their own
  mappings");
* discovered columns that are still awaiting approval are persisted as
  diagnostics and never appear in the formal table schema;
* an approved column is applied in phases through ``SchemaMigrator`` inside a
  transactional migration context, and every decision records the DDL that
  was proposed/applied together with a rollback proposal.

The workflow is opt-in.  The default :class:`~playhouse.dataset.DataSet`
behaviour is unchanged, so existing ``thaw`` calls and older programs keep
reading exactly as before.

Typical flow::

    ds = DataSet('sqlite:///supplier.db')
    registry = MappingRegistry.load('supplier_mappings.json')
    workflow = ApprovalWorkflow(ds, mappings=registry)

    plan = workflow.plan_batch('supplier_delivery', 'batch-2026.csv',
                               supplier_id='SUP-02')
    step_id = plan.new_columns[0].step_id
    workflow.approve(step_id, approver='ops-lead', note='approved')
    workflow.apply(step_id)
    workflow.load_batch('supplier_delivery', 'batch-2026.csv',
                        supplier_id='SUP-02')

    # A later batch with an unapproved header is loaded through the mapping
    # while the extra column is only kept as a diagnostic finding.
    workflow.plan_batch('supplier_delivery', 'batch-pending.csv',
                        supplier_id='SUP-03')
    workflow.load_batch('supplier_delivery', 'batch-pending.csv',
                        supplier_id='SUP-03')
"""

import csv
import json
import uuid
from datetime import datetime, timezone

from peewee import BooleanField
from peewee import DateField
from peewee import DateTimeField
from peewee import DecimalField
from peewee import FloatField
from peewee import IntegerField
from peewee import BigIntegerField
from peewee import SmallIntegerField
from peewee import TextField
from peewee import TimeField
from peewee import _StringField
from playhouse.dataset import guess_field_type
from playhouse.migrate import Operation


MAPPING_TABLE = 'dataset_column_mapping'
STEP_TABLE = 'dataset_migration_step'
FINDING_TABLE = 'dataset_column_finding'

# Lifecycle of a column-expansion decision.
STEP_PLANNED = 'planned'
STEP_APPROVED = 'approved'
STEP_APPLIED = 'applied'
STEP_ROLLED_BACK = 'rolled_back'
STEP_REJECTED = 'rejected'

# Lifecycle of a discovered-but-not-yet-formal column diagnostic.
FINDING_PENDING = 'pending_approval'
FINDING_APPROVED = 'approved'
FINDING_REJECTED = 'rejected'

FIELD_CLASSES = {
    'TextField': TextField,
    'IntegerField': IntegerField,
    'BigIntegerField': BigIntegerField,
    'SmallIntegerField': SmallIntegerField,
    'FloatField': FloatField,
    'BooleanField': BooleanField,
    'DateTimeField': DateTimeField,
    'DateField': DateField,
    'TimeField': TimeField,
    'DecimalField': DecimalField,
}


class ApprovalError(Exception):
    """Base class for approval-workflow errors."""


class UnknownMigrationStep(ApprovalError):
    """No migration step exists with the given id."""


class MigrationNotApproved(ApprovalError):
    """A migration step was applied before an explicit approval decision."""


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def new_step_id():
    return 'MIG-%s' % uuid.uuid4().hex[:12]


def new_finding_id():
    return 'FND-%s' % uuid.uuid4().hex[:12]


def quote_identifier(name):
    """Quote a SQL identifier for SQLite (double-quote escaping)."""
    return '"%s"' % str(name).replace('"', '""')


def normalize_identifier(header):
    """Best-effort canonical physical column name for a raw CSV header.

    Peewee's reflection uses a similar coercion when exposing literal column
    names as Python field names (e.g. ``First Name`` -> ``First_Name``).
    """
    chars = []
    for ch in str(header).strip():
        if ch.isalnum() or ch == '_':
            chars.append(ch)
        else:
            chars.append('_')
    normalized = ''.join(chars)
    while '__' in normalized:
        normalized = normalized.replace('__', '_')
    return normalized.strip('_') or 'column'


def render_operation_sql(operation):
    """Render a :class:`~playhouse.migrate.Operation` to ``(sql, params)``.

    Rendering builds the same SQL contexts the migrator would execute but
    never touches the database, which lets us store rollback proposals and
    proposed DDL alongside the approval decision.
    """
    statements = []

    def collect(result):
        if isinstance(result, Operation):
            collect(result.fn(result.migrator, *result.args, **result.kwargs))
        elif isinstance(result, (list, tuple)):
            for item in result:
                collect(item)
        elif hasattr(result, 'query') and hasattr(result, 'sql'):
            sql, params = result.query()
            statements.append((sql, list(params or ())))

    collect(operation)
    return statements


def render_add_column_sql(migrator, table_name, column_name, field):
    operation = migrator.add_column(table_name, column_name, field)
    return [sql for sql, _ in render_operation_sql(operation)]


def render_drop_column_sql(migrator, table_name, column_name):
    operation = migrator.drop_column(table_name, column_name)
    return [sql for sql, _ in render_operation_sql(operation)]


def build_rollback_proposal(step_id, table_name, column_name, rollback_sql,
                            approved_by=None, generated_at=None):
    """Structured inverse proposal for an add-column step.

    Stored with every decision so the rollback path is confirmable before the
    migration is applied and stays aligned with the recorded DDL.
    """
    return {
        'step_id': step_id,
        'table_name': table_name,
        'column_name': column_name,
        'change': 'add_column',
        'rollback_operations': [{
            'op': 'drop_column',
            'table_name': table_name,
            'column_name': column_name,
        }],
        'rollback_sql': rollback_sql,
        'approved_by': approved_by,
        'generated_at': generated_at or now_iso(),
    }


class SupplierMapping(object):
    """One version of a supplier's CSV-header to formal-column mapping."""

    def __init__(self, supplier_id, mapping_version, header_map,
                 description=None, source_batch=None, approved_step_id=None,
                 created_at=None):
        self.supplier_id = supplier_id
        self.mapping_version = mapping_version
        self.header_map = dict(header_map or {})
        self.description = description
        self.source_batch = source_batch
        self.approved_step_id = approved_step_id
        self.created_at = created_at or now_iso()

    def to_dict(self):
        return {
            'supplier_id': self.supplier_id,
            'mapping_version': self.mapping_version,
            'description': self.description,
            'header_map': dict(self.header_map),
            'source_batch': self.source_batch,
            'approved_step_id': self.approved_step_id,
            'created_at': self.created_at,
        }

    @classmethod
    def from_dict(cls, data):
        return cls(
            supplier_id=data['supplier_id'],
            mapping_version=data['mapping_version'],
            header_map=data.get('header_map') or {},
            description=data.get('description'),
            source_batch=data.get('source_batch'),
            approved_step_id=data.get('approved_step_id'),
            created_at=data.get('created_at'))


class MappingRegistry(object):
    """Versioned per-supplier header mappings.

    Multiple mapping versions may exist for one supplier; resolution merges
    them in registration order so a newly approved column mapping extends the
    legacy dialect without removing the old aliases.
    """

    def __init__(self, mappings=None):
        self._mappings = {}
        for mapping in mappings or []:
            self.add(mapping)

    @classmethod
    def load(cls, path, encoding='utf-8'):
        with open(path, 'r', encoding=encoding) as handle:
            payload = json.load(handle)
        mappings = [SupplierMapping.from_dict(item)
                    for item in payload.get('mappings', [])]
        return cls(mappings)

    def add(self, mapping):
        versions = self._mappings.setdefault(mapping.supplier_id, [])
        for index, existing in enumerate(versions):
            if existing.mapping_version == mapping.mapping_version:
                versions[index] = mapping
                return mapping
        versions.append(mapping)
        return mapping

    def register(self, supplier_id, mapping_version, header_map, **kwargs):
        mapping = SupplierMapping(
            supplier_id, mapping_version, header_map, **kwargs)
        return self.add(mapping)

    def versions(self, supplier_id):
        return list(self._mappings.get(supplier_id, []))

    def effective_header_map(self, supplier_id):
        merged = {}
        for mapping in self.versions(supplier_id):
            merged.update(mapping.header_map)
        return merged

    def resolve(self, supplier_id, header):
        if not supplier_id:
            return None
        return self.effective_header_map(supplier_id).get(header)

    def all(self):
        for versions in self._mappings.values():
            for mapping in versions:
                yield mapping

    def to_list(self):
        return [mapping.to_dict() for mapping in self.all()]


class ColumnProposal(object):
    """A single new column discovered while planning a batch."""

    def __init__(self, raw_header, column_name, field_type, samples,
                 proposal_ddl, rollback_sql, step_id=None):
        self.raw_header = raw_header
        self.column_name = column_name
        self.field_type = field_type
        self.samples = samples
        self.proposal_ddl = proposal_ddl
        self.rollback_sql = rollback_sql
        self.step_id = step_id

    def to_dict(self):
        return {
            'raw_header': self.raw_header,
            'column_name': self.column_name,
            'field_type': self.field_type,
            'samples': self.samples,
            'proposal_ddl': self.proposal_ddl,
            'rollback_sql': self.rollback_sql,
            'step_id': self.step_id,
        }


class BatchPlan(object):
    """Diff between the physical table and one input batch's headers."""

    def __init__(self, table_name, source_batch, supplier_id, headers,
                 existing_columns, resolved, new_columns,
                 mapping_versions=None):
        self.table_name = table_name
        self.source_batch = source_batch
        self.supplier_id = supplier_id
        self.headers = list(headers)
        self.existing_columns = list(existing_columns)
        self.resolved = dict(resolved)
        self.new_columns = list(new_columns)
        self.mapping_versions = mapping_versions or []

    @property
    def has_changes(self):
        return bool(self.new_columns)

    def to_dict(self):
        return {
            'table_name': self.table_name,
            'source_batch': self.source_batch,
            'supplier_id': self.supplier_id,
            'mapping_versions': self.mapping_versions,
            'headers': self.headers,
            'existing_columns': self.existing_columns,
            'resolved_headers': self.resolved,
            'new_columns': [column.to_dict() for column in self.new_columns],
        }


class ApprovalWorkflow(object):
    """Plan -> explicit approval -> phased DDL -> gated load, with evidence."""

    def __init__(self, dataset, mappings=None, create_bookkeeping=True):
        self.dataset = dataset
        self.db = dataset._database
        self.migrator = dataset._migrator
        self.mappings = mappings or MappingRegistry()
        if create_bookkeeping:
            self._ensure_bookkeeping_tables()
            self._sync_mappings()

    # ------------------------------------------------------------------
    # Bookkeeping schema (decisions, diagnostics, confirmable mappings)
    # ------------------------------------------------------------------

    def _execute(self, sql, params=None):
        return self.db.execute_sql(sql, params or ())

    def _ensure_bookkeeping_tables(self):
        self._execute(
            'CREATE TABLE IF NOT EXISTS %s ('
            'id INTEGER PRIMARY KEY AUTOINCREMENT, '
            'supplier_id TEXT NOT NULL, '
            'mapping_version TEXT NOT NULL, '
            'description TEXT, '
            'header_map_json TEXT NOT NULL, '
            'source_batch TEXT, '
            'approved_step_id TEXT, '
            'created_at TEXT NOT NULL, '
            'UNIQUE(supplier_id, mapping_version))' % MAPPING_TABLE)

        self._execute(
            'CREATE TABLE IF NOT EXISTS %s ('
            'step_id TEXT PRIMARY KEY, '
            'seq INTEGER, '
            'table_name TEXT NOT NULL, '
            'column_name TEXT NOT NULL, '
            'raw_header TEXT, '
            'supplier_id TEXT, '
            'source_batch TEXT, '
            'field_type TEXT NOT NULL, '
            'samples_json TEXT, '
            'proposal_ddl TEXT, '
            'rollback_sql TEXT, '
            'rollback_proposal_json TEXT, '
            'status TEXT NOT NULL, '
            'approver TEXT, '
            'approval_note TEXT, '
            'decided_at TEXT, '
            'applied_ddl TEXT, '
            'applied_at TEXT, '
            'rollback_executed_sql TEXT, '
            'rolled_back_at TEXT, '
            'created_at TEXT NOT NULL, '
            'updated_at TEXT NOT NULL)' % STEP_TABLE)

        self._execute(
            'CREATE TABLE IF NOT EXISTS %s ('
            'finding_id TEXT PRIMARY KEY, '
            'table_name TEXT NOT NULL, '
            'source_batch TEXT, '
            'supplier_id TEXT, '
            'raw_header TEXT NOT NULL, '
            'canonical_name TEXT, '
            'inferred_type TEXT, '
            'samples_json TEXT, '
            'occurrence_rows INTEGER NOT NULL DEFAULT 0, '
            'status TEXT NOT NULL, '
            'step_id TEXT, '
            'first_seen_at TEXT NOT NULL, '
            'updated_at TEXT NOT NULL, '
            'UNIQUE(table_name, source_batch, raw_header))' % FINDING_TABLE)

    def _upsert_mapping_row(self, mapping):
        row = self._execute(
            'SELECT id FROM %s WHERE supplier_id = ? AND mapping_version = ?'
            % MAPPING_TABLE,
            (mapping.supplier_id, mapping.mapping_version)).fetchone()
        payload = (
            mapping.description,
            json.dumps(mapping.header_map, ensure_ascii=False, sort_keys=True),
            mapping.source_batch,
            mapping.approved_step_id,
        )
        if row is None:
            self._execute(
                'INSERT INTO %s (supplier_id, mapping_version, description, '
                'header_map_json, source_batch, approved_step_id, created_at) '
                'VALUES (?, ?, ?, ?, ?, ?, ?)' % MAPPING_TABLE,
                (mapping.supplier_id, mapping.mapping_version) + payload +
                (mapping.created_at,))
        else:
            self._execute(
                'UPDATE %s SET description = ?, header_map_json = ?, '
                'source_batch = ?, approved_step_id = ? '
                'WHERE supplier_id = ? AND mapping_version = ?'
                % MAPPING_TABLE,
                payload + (mapping.supplier_id, mapping.mapping_version))

    def _sync_mappings(self):
        for mapping in self.mappings.all():
            self._upsert_mapping_row(mapping)

    def register_mapping(self, supplier_id, mapping_version, header_map,
                         description=None, source_batch=None,
                         approved_step_id=None):
        """Register (and persist) a new supplier mapping version."""
        mapping = self.mappings.register(
            supplier_id, mapping_version, header_map,
            description=description, source_batch=source_batch,
            approved_step_id=approved_step_id)
        self._upsert_mapping_row(mapping)
        return mapping.to_dict()

    def confirm_mappings(self):
        cursor = self._execute(
            'SELECT supplier_id, mapping_version, description, header_map_json, '
            'source_batch, approved_step_id, created_at FROM %s '
            'ORDER BY id' % MAPPING_TABLE)
        result = []
        for supplier_id, version, description, header_json, batch, step_id, created in cursor.fetchall():
            result.append({
                'supplier_id': supplier_id,
                'mapping_version': version,
                'description': description,
                'header_map': json.loads(header_json),
                'source_batch': batch,
                'approved_step_id': step_id,
                'created_at': created,
            })
        return result

    # ------------------------------------------------------------------
    # Physical schema inspection (the plan is diffed against reality)
    # ------------------------------------------------------------------

    def physical_columns(self, table_name):
        return [column.name for column in self.db.get_columns(table_name)]

    def table_info(self, table_name):
        cursor = self._execute(
            'PRAGMA table_info(%s)' % quote_identifier(table_name))
        return [{
            'cid': cid,
            'name': name,
            'type': column_type,
            'notnull': bool(notnull),
            'default': default,
            'pk': pk,
        } for cid, name, column_type, notnull, default, pk in
            cursor.fetchall()]

    def row_count(self, table_name):
        cursor = self._execute(
            'SELECT COUNT(*) FROM %s' % quote_identifier(table_name))
        return cursor.fetchone()[0]

    def business_rows(self, table_name):
        return [dict(row) for row in self.dataset[table_name].find()]

    def confirm_state(self, table_name):
        return {
            'table_name': table_name,
            'columns': self.table_info(table_name),
            'row_count': self.row_count(table_name),
            'steps': self.list_steps(table_name),
            'findings': self.list_findings(table_name),
            'mappings': self.confirm_mappings(),
        }

    # ------------------------------------------------------------------
    # CSV reading and header resolution
    # ------------------------------------------------------------------

    @staticmethod
    def read_csv_rows(source, encoding='utf-8', delimiter=','):
        if hasattr(source, 'read'):
            handle = source
            close_handle = False
        else:
            handle = open(source, 'r', encoding=encoding, newline='')
            close_handle = True
        try:
            reader = csv.reader(handle, delimiter=delimiter)
            rows = [row for row in reader if row]
        finally:
            if close_handle:
                handle.close()
        if not rows:
            return [], []
        return rows[0], rows[1:]

    def _resolve_header(self, table_name, header, supplier_id, existing):
        mapped = self.mappings.resolve(supplier_id, header)
        if mapped is not None:
            return mapped, 'supplier_mapping'
        if header in existing:
            return header, 'physical_column'
        normalized = normalize_identifier(header)
        if normalized != header and normalized in existing:
            return normalized, 'normalized_header'
        return None, None

    @staticmethod
    def _sample_values(data_rows, index, limit=5, scan_limit=None):
        samples = []
        non_empty = 0
        scanned = 0
        for row in data_rows:
            scanned += 1
            if scan_limit is not None and scanned > scan_limit:
                break
            value = row[index] if index < len(row) else ''
            if value is None or value == '':
                continue
            non_empty += 1
            if len(samples) < limit:
                samples.append(value)
        return samples, non_empty

    # ------------------------------------------------------------------
    # Planning: diff physical table vs. batch headers
    # ------------------------------------------------------------------

    def plan_batch(self, table_name, source, supplier_id=None,
                   source_batch=None, encoding='utf-8', delimiter=',',
                   persist=True):
        if table_name not in self.db.get_tables():
            raise ApprovalError(
                'Formal table "%s" does not exist; create the formal table '
                '(and its baseline mapping) before planning column '
                'expansion.' % table_name)
        headers, data_rows = self.read_csv_rows(
            source, encoding=encoding, delimiter=delimiter)
        existing = self.physical_columns(table_name)

        mapping_versions = [m.mapping_version
                            for m in self.mappings.versions(supplier_id)] \
            if supplier_id else []

        resolved = {}
        proposals = []
        seq_row = self._execute(
            'SELECT COALESCE(MAX(seq), 0) FROM %s WHERE table_name = ?'
            % STEP_TABLE, (table_name,)).fetchone()
        seq = seq_row[0]

        for index, header in enumerate(headers):
            if header is None or str(header).strip() == '':
                continue
            header = str(header)
            target, how = self._resolve_header(
                table_name, header, supplier_id, existing)
            if target is not None and target in existing:
                resolved[header] = target
                continue

            # Unresolved header: a candidate column expansion.  The proposed
            # canonical name prefers an explicit mapping target (e.g. a
            # dialect header mapped to the future formal name), otherwise a
            # normalized identifier.
            column_name = target or normalize_identifier(header)
            samples, occurrence = self._sample_values(data_rows, index)
            representative = samples[0] if samples else ''
            field_class = guess_field_type(representative)
            field_type = field_class.__name__
            field = field_class(null=True)

            proposal_ddl = '; '.join(render_add_column_sql(
                self.migrator, table_name, column_name, field))
            rollback_sql = '; '.join(render_drop_column_sql(
                self.migrator, table_name, column_name))

            proposal = ColumnProposal(
                raw_header=header,
                column_name=column_name,
                field_type=field_type,
                samples=samples,
                proposal_ddl=proposal_ddl,
                rollback_sql=rollback_sql)

            if persist:
                seq += 1
                step_id = new_step_id()
                proposal.step_id = step_id
                timestamp = now_iso()
                rollback_proposal = build_rollback_proposal(
                    step_id, table_name, column_name, rollback_sql,
                    generated_at=timestamp)
                self._execute(
                    'INSERT INTO %s (step_id, seq, table_name, column_name, '
                    'raw_header, supplier_id, source_batch, field_type, '
                    'samples_json, proposal_ddl, rollback_sql, '
                    'rollback_proposal_json, status, created_at, updated_at) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
                    % STEP_TABLE,
                    (step_id, seq, table_name, column_name, header,
                     supplier_id, source_batch, field_type,
                     json.dumps(samples, ensure_ascii=False),
                     proposal_ddl, rollback_sql,
                     json.dumps(rollback_proposal, ensure_ascii=False),
                     STEP_PLANNED, timestamp, timestamp))
                self.upsert_finding(
                    table_name=table_name, source_batch=source_batch,
                    supplier_id=supplier_id, raw_header=header,
                    canonical_name=column_name, inferred_type=field_type,
                    samples=samples, occurrence_rows=occurrence,
                    status=FINDING_PENDING, step_id=step_id)

            proposals.append(proposal)

        return BatchPlan(
            table_name=table_name, source_batch=source_batch,
            supplier_id=supplier_id, headers=headers,
            existing_columns=existing, resolved=resolved,
            new_columns=proposals, mapping_versions=mapping_versions)

    # ------------------------------------------------------------------
    # Diagnostics
    # ------------------------------------------------------------------

    def upsert_finding(self, table_name, raw_header, canonical_name=None,
                       inferred_type=None, samples=None, occurrence_rows=0,
                       status=FINDING_PENDING, step_id=None,
                       source_batch=None, supplier_id=None):
        samples = list(samples or [])
        timestamp = now_iso()
        existing = self._execute(
            'SELECT finding_id, samples_json, occurrence_rows FROM %s '
            'WHERE table_name = ? AND COALESCE(source_batch, "") = '
            'COALESCE(?, "") AND raw_header = ?' % FINDING_TABLE,
            (table_name, source_batch, raw_header)).fetchone()
        if existing is None:
            finding_id = new_finding_id()
            self._execute(
                'INSERT INTO %s (finding_id, table_name, source_batch, '
                'supplier_id, raw_header, canonical_name, inferred_type, '
                'samples_json, occurrence_rows, status, step_id, '
                'first_seen_at, updated_at) '
                'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
                % FINDING_TABLE,
                (finding_id, table_name, source_batch, supplier_id,
                 raw_header, canonical_name, inferred_type,
                 json.dumps(samples, ensure_ascii=False), occurrence_rows,
                 status, step_id, timestamp, timestamp))
            return finding_id

        finding_id, old_samples_json, old_count = existing
        try:
            old_samples = json.loads(old_samples_json or '[]')
        except ValueError:
            old_samples = []
        merged_samples = list(old_samples)
        for sample in samples:
            if sample not in merged_samples and len(merged_samples) < 5:
                merged_samples.append(sample)
        new_count = max(int(old_count or 0), int(occurrence_rows or 0))
        self._execute(
            'UPDATE %s SET canonical_name = COALESCE(?, canonical_name), '
            'inferred_type = COALESCE(?, inferred_type), samples_json = ?, '
            'occurrence_rows = ?, status = ?, step_id = COALESCE(?, step_id), '
            'supplier_id = COALESCE(?, supplier_id), updated_at = ? '
            'WHERE finding_id = ?' % FINDING_TABLE,
            (canonical_name, inferred_type,
             json.dumps(merged_samples, ensure_ascii=False), new_count,
             status, step_id, supplier_id, timestamp, finding_id))
        return finding_id

    def list_findings(self, table_name=None, status=None):
        sql = 'SELECT finding_id, table_name, source_batch, supplier_id, '
        sql += 'raw_header, canonical_name, inferred_type, samples_json, '
        sql += 'occurrence_rows, status, step_id, first_seen_at, '
        sql += 'updated_at FROM %s WHERE 1 = 1' % FINDING_TABLE
        params = []
        if table_name:
            sql += ' AND table_name = ?'
            params.append(table_name)
        if status:
            sql += ' AND status = ?'
            params.append(status)
        sql += ' ORDER BY first_seen_at, finding_id'
        cursor = self._execute(sql, params)
        columns = ['finding_id', 'table_name', 'source_batch', 'supplier_id',
                   'raw_header', 'canonical_name', 'inferred_type',
                   'samples_json', 'occurrence_rows', 'status', 'step_id',
                   'first_seen_at', 'updated_at']
        result = []
        for row in cursor.fetchall():
            item = dict(zip(columns, row))
            item['samples'] = json.loads(item.pop('samples_json') or '[]')
            result.append(item)
        return result

    # ------------------------------------------------------------------
    # Approval decisions
    # ------------------------------------------------------------------

    def _step_row(self, step_id):
        cursor = self._execute(
            'SELECT step_id, seq, table_name, column_name, raw_header, '
            'supplier_id, source_batch, field_type, samples_json, '
            'proposal_ddl, rollback_sql, rollback_proposal_json, status, '
            'approver, approval_note, decided_at, applied_ddl, applied_at, '
            'rollback_executed_sql, rolled_back_at, created_at, updated_at '
            'FROM %s WHERE step_id = ?' % STEP_TABLE, (step_id,))
        row = cursor.fetchone()
        if row is None:
            return None
        columns = ['step_id', 'seq', 'table_name', 'column_name',
                   'raw_header', 'supplier_id', 'source_batch', 'field_type',
                   'samples_json', 'proposal_ddl', 'rollback_sql',
                   'rollback_proposal_json', 'status', 'approver',
                   'approval_note', 'decided_at', 'applied_ddl',
                   'applied_at', 'rollback_executed_sql', 'rolled_back_at',
                   'created_at', 'updated_at']
        item = dict(zip(columns, row))
        item['samples'] = json.loads(item.pop('samples_json') or '[]')
        proposal_json = item.pop('rollback_proposal_json')
        item['rollback_proposal'] = (
            json.loads(proposal_json) if proposal_json else None)
        return item

    def get_step(self, step_id):
        step = self._step_row(step_id)
        if step is None:
            raise UnknownMigrationStep('Unknown migration step: %s' % step_id)
        return step

    def list_steps(self, table_name=None):
        sql = 'SELECT step_id FROM %s' % STEP_TABLE
        params = []
        if table_name:
            sql += ' WHERE table_name = ?'
            params.append(table_name)
        sql += ' ORDER BY seq, created_at'
        return [self.get_step(row[0]) for row in self._execute(sql, params)]

    def approve(self, step_id, approver='unknown', note=''):
        step = self.get_step(step_id)
        if step['status'] != STEP_PLANNED:
            raise ApprovalError(
                'Step %s is in status %s; only %s steps can be approved.'
                % (step_id, step['status'], STEP_PLANNED))
        timestamp = now_iso()
        rollback_proposal = build_rollback_proposal(
            step_id, step['table_name'], step['column_name'],
            step['rollback_sql'], approved_by=approver,
            generated_at=timestamp)
        self._execute(
            'UPDATE %s SET status = ?, approver = ?, approval_note = ?, '
            'decided_at = ?, rollback_proposal_json = ?, updated_at = ? '
            'WHERE step_id = ?' % STEP_TABLE,
            (STEP_APPROVED, approver, note, timestamp,
             json.dumps(rollback_proposal, ensure_ascii=False),
             timestamp, step_id))
        self._execute(
            'UPDATE %s SET status = ?, updated_at = ? WHERE step_id = ?'
            % FINDING_TABLE,
            (FINDING_APPROVED, timestamp, step_id))
        return self.get_step(step_id)

    def reject(self, step_id, approver='unknown', note=''):
        step = self.get_step(step_id)
        if step['status'] != STEP_PLANNED:
            raise ApprovalError(
                'Step %s is in status %s; only %s steps can be rejected.'
                % (step_id, step['status'], STEP_PLANNED))
        timestamp = now_iso()
        self._execute(
            'UPDATE %s SET status = ?, approver = ?, approval_note = ?, '
            'decided_at = ?, updated_at = ? WHERE step_id = ?' % STEP_TABLE,
            (STEP_REJECTED, approver, note, timestamp, timestamp, step_id))
        self._execute(
            'UPDATE %s SET status = ?, updated_at = ? WHERE step_id = ?'
            % FINDING_TABLE,
            (FINDING_REJECTED, timestamp, step_id))
        return self.get_step(step_id)

    # ------------------------------------------------------------------
    # Phased application via SchemaMigrator
    # ------------------------------------------------------------------

    def _field_for_type(self, field_type):
        try:
            return FIELD_CLASSES[field_type]
        except KeyError:
            raise ApprovalError('Unsupported inferred field type: %s'
                                % field_type)

    def apply(self, step_id):
        """Apply an approved step: nullable ADD COLUMN inside a DDL txn."""
        step = self.get_step(step_id)
        if step['status'] == STEP_APPLIED:
            raise ApprovalError('Step %s has already been applied.' % step_id)
        if step['status'] != STEP_APPROVED:
            raise MigrationNotApproved(
                'Step %s was decided as %s; explicit approval is required '
                'before the column can be added.' % (step_id, step['status']))

        field = self._field_for_type(step['field_type'])(null=True)
        operation = self.migrator.add_column(
            step['table_name'], step['column_name'], field)
        applied_statements = render_operation_sql(operation)
        applied_ddl = '; '.join(sql for sql, _ in applied_statements)

        # Phase: transactional DDL through the upstream SchemaMigrator.
        with self.migrator.migration_context(atomic=True):
            self.migrator.migrate(operation)

        # Refresh the Dataset introspected model so subsequent gated inserts
        # recognise the approved column instead of triggering another migration.
        self.dataset.update_cache(step['table_name'])

        timestamp = now_iso()
        self._execute(
            'UPDATE %s SET status = ?, applied_ddl = ?, applied_at = ?, '
            'updated_at = ? WHERE step_id = ?' % STEP_TABLE,
            (STEP_APPLIED, applied_ddl, timestamp, timestamp, step_id))
        return self.get_step(step_id)

    def rollback_proposal(self, step_id):
        step = self.get_step(step_id)
        if step['rollback_proposal'] is not None:
            return step['rollback_proposal']
        return build_rollback_proposal(
            step_id, step['table_name'], step['column_name'],
            step['rollback_sql'])

    def rollback(self, step_id):
        """Execute the stored inverse proposal (DROP COLUMN) for an applied
        step and record the result."""
        step = self.get_step(step_id)
        if step['status'] != STEP_APPLIED:
            raise ApprovalError(
                'Only applied steps can be rolled back; step %s is %s.'
                % (step_id, step['status']))
        operation = self.migrator.drop_column(
            step['table_name'], step['column_name'])
        executed = '; '.join(sql for sql, _ in render_operation_sql(operation))
        with self.migrator.migration_context(atomic=True):
            self.migrator.migrate(operation)
        self.dataset.update_cache(step['table_name'])

        timestamp = now_iso()
        self._execute(
            'UPDATE %s SET status = ?, rollback_executed_sql = ?, '
            'rolled_back_at = ?, updated_at = ? WHERE step_id = ?'
            % STEP_TABLE,
            (STEP_ROLLED_BACK, executed, timestamp, timestamp, step_id))
        return self.get_step(step_id)

    # ------------------------------------------------------------------
    # Gated loading: only formal/mapped columns are written
    # ------------------------------------------------------------------

    @staticmethod
    def _coerce_value(field, value):
        if value is None:
            return None
        if value == '' and not isinstance(field, _StringField):
            return None
        if isinstance(field, BooleanField):
            return str(value).lower() in ('1', 't', 'true', 'y', 'yes')
        try:
            return field.python_value(value)
        except (TypeError, ValueError):
            return value

    def load_batch(self, table_name, source, supplier_id=None,
                   source_batch=None, encoding='utf-8', delimiter=','):
        headers, data_rows = self.read_csv_rows(
            source, encoding=encoding, delimiter=delimiter)
        existing = set(self.physical_columns(table_name))
        table = self.dataset[table_name]
        model = table.model_class
        fields_by_name = dict(model._meta.fields)
        fields_by_column = dict(model._meta.columns)

        rows_loaded = 0
        used_columns = set()
        ignored_headers = set()
        unknown_values = {}

        for row in data_rows:
            obj = {}
            for index, header in enumerate(headers):
                if header is None or str(header).strip() == '':
                    continue
                header = str(header)
                value = row[index] if index < len(row) else ''
                target, _how = self._resolve_header(
                    table_name, header, supplier_id, existing)
                if target is not None and target in existing:
                    field = fields_by_name.get(target) or \
                        fields_by_column.get(target)
                    if field is not None:
                        key = field.name
                        obj[key] = self._coerce_value(field, value)
                    else:
                        key = target
                        obj[key] = value
                    used_columns.add(key)
                else:
                    ignored_headers.add(header)
                    bucket = unknown_values.setdefault(header, [])
                    if value != '' and len(bucket) < 5 and value not in bucket:
                        bucket.append(value)

            if obj:
                table.insert(**obj)
                rows_loaded += 1

        for header, samples in unknown_values.items():
            target, _ = self._resolve_header(
                table_name, header, supplier_id, existing)
            column_name = target or normalize_identifier(header)
            _, occurrence = self._sample_values(data_rows, headers.index(header))
            self.upsert_finding(
                table_name=table_name, source_batch=source_batch,
                supplier_id=supplier_id, raw_header=header,
                canonical_name=column_name,
                inferred_type=guess_field_type(samples[0] if samples else '').__name__,
                samples=samples, occurrence_rows=occurrence,
                status=FINDING_PENDING)

        return {
            'table_name': table_name,
            'source_batch': source_batch,
            'supplier_id': supplier_id,
            'rows_seen': len(data_rows),
            'rows_loaded': rows_loaded,
            'columns_written': sorted(used_columns),
            'ignored_headers': sorted(ignored_headers),
            'diagnostic_headers': sorted(unknown_values.keys()),
        }
