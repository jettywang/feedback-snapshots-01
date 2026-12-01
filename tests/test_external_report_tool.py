import csv
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASE = os.path.join(
    REPO_ROOT, 'tests', 'fixtures', 'external_report', 'sample_case.json')
TOOL = os.path.join(REPO_ROOT, 'tools', 'external_report.py')

from pyhindsight import redaction


class TestExternalReportTool(unittest.TestCase):
    def run_tool(self, out_dir, granularity='hour'):
        subprocess.run(
            [sys.executable, TOOL, '--case', CASE, '--out-dir', out_dir,
             '--granularity', granularity],
            check=True, capture_output=True, text=True, cwd=REPO_ROOT)

    def test_end_to_end_internal_and_external_reconcile(self):
        with tempfile.TemporaryDirectory() as out_dir:
            self.run_tool(out_dir)
            case_id = json.load(open(CASE))['case_id']
            internal = sqlite3.connect(os.path.join(
                out_dir, f'{case_id}.internal.sqlite'))
            external = sqlite3.connect(os.path.join(
                out_dir, f'{case_id}.external.sqlite'))

            internal_cols = {r[1] for r in internal.execute(
                'PRAGMA table_info(evidence_timeline)')}
            external_cols = {r[1] for r in external.execute(
                'PRAGMA table_info(external_timeline)')}

            # Internal keeps restricted fields; external exposes none.
            self.assertTrue(
                {'name', 'profile', 'source_path', 'value'} <= internal_cols)
            self.assertEqual(external_cols & redaction.RESTRICTED_FIELDS, set())

            internal_ids = {r[0] for r in internal.execute(
                'SELECT record_id FROM evidence_timeline')}
            external_ids = {r[0] for r in external.execute(
                'SELECT record_id FROM external_timeline')}
            self.assertEqual(internal_ids, external_ids)

            # Row number and source category survive in the external report.
            rows = external.execute(
                'SELECT row_number, source_category, timestamp '
                'FROM external_timeline ORDER BY row_number').fetchall()
            self.assertEqual([int(r[0]) for r in rows], [1, 2, 3, 4, 5])
            self.assertEqual(
                [r[1] for r in rows],
                ['url', 'download', 'cookie', 'autofill', 'login'])
            # Hour granularity: minutes/seconds truncated.
            self.assertTrue(all(r[2].endswith(':00:00+00:00') for r in rows))

            # Reconciliation CSV resolves every external ID on both sides.
            with open(os.path.join(
                    out_dir, f'{case_id}.reconciliation.csv')) as handle:
                recon = list(csv.DictReader(handle))
            self.assertEqual(len(recon), 5)
            self.assertTrue(all(r['match_in_internal_db'] == 'yes' for r in recon))
            self.assertTrue(all(r['match_in_external_xlsx'] == 'yes' for r in recon))

            # Field mapping classifies every field and names a stable ID row.
            with open(os.path.join(
                    out_dir, f'{case_id}.field_mapping.csv')) as handle:
                mapping = {r['case_field']: r for r in csv.DictReader(handle)}
            self.assertEqual(mapping['profile']['classification'],
                             'restricted: path')
            self.assertEqual(mapping['record_id']['external_column'],
                             'record_id')

            # XLSX and JSONL exist; neither carries a restricted header/value.
            xlsx_path = os.path.join(out_dir, f'{case_id}.external.xlsx')
            self.assertTrue(os.path.exists(xlsx_path))
            jsonl_path = os.path.join(out_dir, f'{case_id}.external.jsonl')
            with open(jsonl_path) as handle:
                jsonl_records = [json.loads(line) for line in handle if line.strip()]
            self.assertEqual(len(jsonl_records), 5)
            for record in jsonl_records:
                self.assertEqual(set(record) & redaction.RESTRICTED_FIELDS, set())
                self.assertTrue(record['record_id'].startswith('HSID-'))
            self.assertEqual(
                {r['record_id'] for r in jsonl_records}, external_ids)

    def test_day_granularity_truncates_to_midnight(self):
        with tempfile.TemporaryDirectory() as out_dir:
            self.run_tool(out_dir, granularity='day')
            case_id = json.load(open(CASE))['case_id']
            external = sqlite3.connect(os.path.join(
                out_dir, f'{case_id}.external.sqlite'))
            timestamps = [r[0] for r in external.execute(
                'SELECT timestamp FROM external_timeline')]
            self.assertTrue(all(t.endswith('T00:00:00+00:00') for t in timestamps))


if __name__ == '__main__':
    unittest.main()
