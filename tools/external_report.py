#!/usr/bin/env python3
"""Emit one case file as both an internal database and external reports.

The internal SQLite database is the access-controlled copy: it keeps the
original (placeholder, in the demo) values. The external artifacts apply the
shared policy in :mod:`pyhindsight.redaction` so the XLSX and the review SQLite
carry identical, redacted content. A field-mapping manifest and a stable-ID
reconciliation record are written alongside them.

Run from the repository root:

    python tools/external_report.py \
        --case tests/fixtures/external_report/sample_case.json \
        --out-dir tests/fixtures/external_report/out \
        --granularity hour
"""

import argparse
import csv
import datetime
import json
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import xlsxwriter

from pyhindsight import redaction

# Stable column order for the external timeline. Only allow-listed, non-
# restricted fields appear here; the policy audits this exact header set.
EXTERNAL_COLUMNS = [
    'record_id', 'row_number', 'source_category', 'timestamp', 'row_type',
    'data_type', 'browser', 'visit_count', 'typed_count', 'transition',
    'visit_duration', 'received_bytes', 'total_bytes', 'file_size',
    'mime_type', 'body_sha256', 'file_sha256', 'etag_format', 'state_friendly',
    'visit_id', 'from_visit', 'opener_visit', 'tab_id', 'window_id',
    'session_id',
]

# Internal database columns: the full record, including restricted fields, plus
# the same stable record_id so it can be joined to the external copy.
INTERNAL_TABLE = 'evidence_timeline'


def load_case(path):
    with open(path, encoding='utf-8') as handle:
        case = json.load(handle)
    return case['case_id'], case['records']


def collect_restricted_values(records):
    """Every raw restricted string that must never appear in external output.

    Only complete restricted scalars and the account-directory path segments are
    collected. Free-text fragments are not split apart, otherwise short tokens
    (a number, a date component) would produce false positives against unrelated
    structural cells such as the timestamp.
    """
    values = set()
    for record in records:
        for field in redaction.RESTRICTED_FIELDS:
            value = record.get(field)
            if value:
                values.add(str(value))
        for path_field in redaction.PATH_FIELDS:
            path = record.get(path_field)
            if not path:
                continue
            segments = str(path).replace('\\', '/').split('/')
            for index, segment in enumerate(segments):
                if not segment or segment in redaction._NON_PERSONAL_PATH_SEGMENTS:
                    continue
                if index > 0 and segments[index - 1] in redaction._OS_ACCOUNT_MARKERS:
                    values.add(segment)
    return values


def write_internal_database(records, out_path):
    if os.path.exists(out_path):
        os.remove(out_path)
    connection = sqlite3.connect(out_path)
    columns = sorted({key for record in records for key in record})
    if 'record_id' not in columns:
        columns.append('record_id')
    ddl = (f'CREATE TABLE {INTERNAL_TABLE} ('
           + ', '.join(f'"{column}" TEXT' for column in columns) + ')')
    connection.execute(ddl)
    placeholders = ', '.join('?' for _ in columns)
    for record in records:
        row = dict(record)
        row['record_id'] = redaction.stable_record_id(record)
        connection.execute(
            f'INSERT INTO {INTERNAL_TABLE} ({", ".join(chr(34) + c + chr(34) for c in columns)}) '
            f'VALUES ({placeholders})',
            [_scalar(row.get(column)) for column in columns])
    connection.commit()
    connection.close()
    return columns


def _scalar(value):
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def build_external_rows(records, policy):
    rows = []
    for record in records:
        projected = policy.apply(record, record['row_number'])
        rows.append([projected.get(column) for column in EXTERNAL_COLUMNS])
    return rows


def write_external_database(rows, out_path, policy):
    policy.audit_headers(EXTERNAL_COLUMNS)
    if os.path.exists(out_path):
        os.remove(out_path)
    connection = sqlite3.connect(out_path)
    ddl = ('CREATE TABLE external_timeline ('
           + ', '.join(f'"{column}" TEXT' for column in EXTERNAL_COLUMNS) + ')')
    connection.execute(ddl)
    placeholders = ', '.join('?' for _ in EXTERNAL_COLUMNS)
    for row in rows:
        connection.execute(
            f'INSERT INTO external_timeline VALUES ({placeholders})',
            [_scalar(cell) for cell in row])
    connection.commit()
    connection.close()


def write_external_xlsx(rows, out_path, policy):
    policy.audit_headers(EXTERNAL_COLUMNS)
    workbook = xlsxwriter.Workbook(out_path, {'in_memory': True,
                                               'strings_to_urls': False})
    sheet = workbook.add_worksheet('external_timeline')
    header_format = workbook.add_format({'bold': True})
    for col, header in enumerate(EXTERNAL_COLUMNS):
        sheet.write_string(0, col, header, header_format)
    for row_index, row in enumerate(rows, start=1):
        for col, cell in enumerate(row):
            if cell is None:
                sheet.write_blank(row_index, col, None)
            elif isinstance(cell, (int, float)):
                sheet.write_number(row_index, col, cell)
            else:
                sheet.write_string(row_index, col, str(cell))
    sheet.freeze_panes(1, 0)
    sheet.autofilter(0, 0, len(rows), len(EXTERNAL_COLUMNS) - 1)
    workbook.close()


def write_external_jsonl(rows, out_path, policy):
    policy.audit_headers(EXTERNAL_COLUMNS)
    with open(out_path, 'w', encoding='utf-8') as handle:
        for row in rows:
            record = {column: cell for column, cell in
                      zip(EXTERNAL_COLUMNS, row) if cell is not None}
            handle.write(json.dumps(record, ensure_ascii=False))
            handle.write('\n')


def write_field_mapping(records, internal_columns, out_path, policy):
    """One row per case field: where it lands internally vs. externally."""
    all_fields = sorted({key for record in records for key in record})
    with open(out_path, 'w', newline='', encoding='utf-8') as handle:
        writer = csv.writer(handle)
        writer.writerow([
            'case_field', 'classification', 'internal_database_column',
            'external_treatment', 'external_column'])
        for field in all_fields:
            classification, treatment, external_column = _field_disposition(field, policy)
            writer.writerow([
                field, classification,
                field if field in internal_columns else '(n/a)',
                treatment, external_column])
        writer.writerow(['record_id', 'derived identifier', 'record_id',
                         'stable hash over structural fields', 'record_id'])


def _field_disposition(field, policy):
    if field in redaction.PATH_FIELDS:
        return 'restricted: path', 'masked; withheld from external timeline', ''
    if field in redaction.IDENTIFIER_FIELDS:
        return 'restricted: identifier', 'redacted placeholder; never emitted', ''
    if field in redaction.FREE_TEXT_PII_FIELDS:
        return 'restricted: free text', 'redacted placeholder; never emitted', ''
    if field in EXTERNAL_COLUMNS:
        return 'allowed', 'retained as-is', field
    if field in redaction.ALLOWED_EXTERNAL_FIELDS:
        return 'allowed', 'retained as-is', field
    return 'unclassified (deny by default)', 'withheld externally; kept internally', ''


def write_reconciliation(records, rows, out_path):
    """Stable-ID record an external reviewer uses to cross-check both outputs."""
    internal_by_id = {redaction.stable_record_id(record): record for record in records}
    with open(out_path, 'w', newline='', encoding='utf-8') as handle:
        writer = csv.writer(handle)
        writer.writerow(['record_id', 'row_number', 'source_category',
                         'external_timestamp', 'internal_row_type',
                         'match_in_internal_db', 'match_in_external_xlsx'])
        for row in rows:
            record_id = row[EXTERNAL_COLUMNS.index('record_id')]
            internal = internal_by_id.get(record_id)
            writer.writerow([
                record_id,
                row[EXTERNAL_COLUMNS.index('row_number')],
                row[EXTERNAL_COLUMNS.index('source_category')],
                row[EXTERNAL_COLUMNS.index('timestamp')],
                internal.get('row_type') if internal else '',
                'yes' if internal else 'no',
                'yes',
            ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', required=True)
    parser.add_argument('--out-dir', required=True)
    parser.add_argument('--granularity', default=redaction.DEFAULT_GRANULARITY,
                        choices=redaction.GRANULARITIES)
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    case_id, records = load_case(args.case)
    policy = redaction.RedactionPolicy(granularity=args.granularity)

    internal_path = os.path.join(args.out_dir, f'{case_id}.internal.sqlite')
    external_db_path = os.path.join(args.out_dir, f'{case_id}.external.sqlite')
    external_xlsx_path = os.path.join(args.out_dir, f'{case_id}.external.xlsx')
    external_jsonl_path = os.path.join(args.out_dir, f'{case_id}.external.jsonl')
    mapping_path = os.path.join(args.out_dir, f'{case_id}.field_mapping.csv')
    reconciliation_path = os.path.join(args.out_dir, f'{case_id}.reconciliation.csv')

    internal_columns = write_internal_database(records, internal_path)
    external_rows = build_external_rows(records, policy)

    restricted_values = collect_restricted_values(records)
    policy.audit_headers(EXTERNAL_COLUMNS)
    policy.audit_rows(EXTERNAL_COLUMNS, external_rows, restricted_values)

    write_external_database(external_rows, external_db_path, policy)
    write_external_xlsx(external_rows, external_xlsx_path, policy)
    write_external_jsonl(external_rows, external_jsonl_path, policy)
    write_field_mapping(records, internal_columns, mapping_path, policy)
    write_reconciliation(records, external_rows, reconciliation_path)

    print(json.dumps({
        'case_id': case_id,
        'granularity': args.granularity,
        'records': len(records),
        'outputs': {
            'internal_database': internal_path,
            'external_database': external_db_path,
            'external_spreadsheet': external_xlsx_path,
            'external_jsonl': external_jsonl_path,
            'field_mapping': mapping_path,
            'reconciliation': reconciliation_path,
        },
    }, indent=2))


if __name__ == '__main__':
    main()
