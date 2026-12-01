import datetime
import unittest

from pyhindsight import redaction


UTC = datetime.timezone.utc


def sample_record():
    return {
        'row_number': 1,
        'row_type': 'url',
        'data_type': 'chrome:history:visit',
        'timestamp': datetime.datetime(2026, 11, 28, 9, 14, 37, 482000, tzinfo=UTC),
        'url': 'https://login.example.com/',
        'title': 'Inbox for Alice Example',
        'name': 'Alice Example',
        'value': 'Alice Example webmail',
        'visit_count': 7,
        'transition': 'LINK',
        'profile': '/Users/alice/Library/Application Support/Google/Chrome/Default',
        'source_path': '/Users/alice/Library/Application Support/Google/Chrome/Default/History',
        'source_item': 'History:urls/101',
        'visit_id': 101,
        'tab_id': 't1',
        'browser': 'Chrome',
    }


class TestPathMasking(unittest.TestCase):
    def test_account_segment_is_masked_but_structure_remains(self):
        masked = redaction.mask_path(
            '/Users/alice/Library/Application Support/Google/Chrome/Default/History')
        self.assertNotIn('alice', masked)
        self.assertTrue(masked.startswith('/Users/[REDACTED]/Library/Application Support'))
        self.assertTrue(masked.endswith('/Chrome/Default/History'))

    def test_windows_account_segment_masked(self):
        masked = redaction.mask_path(
            r'C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\History')
        self.assertNotIn('alice', masked)
        self.assertIn('/Users/[REDACTED]/', masked)
        self.assertIn('User Data/Default/History', masked)

    def test_personal_file_keeps_extension_for_evidence_role(self):
        masked = redaction.mask_path('/Users/alice/Downloads/report-2026.pdf')
        self.assertNotIn('report-2026', masked)
        self.assertTrue(masked.endswith('[REDACTED].pdf'))

    def test_none_passes_through(self):
        self.assertIsNone(redaction.mask_path(None))


class TestTimestampTruncation(unittest.TestCase):
    INSTANT = datetime.datetime(2026, 11, 28, 9, 14, 37, 482000, tzinfo=UTC)

    def test_minute_drops_seconds_and_micros(self):
        result = redaction.truncate_timestamp(self.INSTANT, 'minute')
        self.assertEqual(result, datetime.datetime(2026, 11, 28, 9, 14, tzinfo=UTC))

    def test_hour_truncates_without_rounding(self):
        result = redaction.truncate_timestamp(self.INSTANT, 'hour')
        self.assertEqual(result, datetime.datetime(2026, 11, 28, 9, 0, tzinfo=UTC))

    def test_day_truncates_to_midnight(self):
        result = redaction.truncate_timestamp(self.INSTANT, 'day')
        self.assertEqual(result, datetime.datetime(2026, 11, 28, 0, 0, tzinfo=UTC))

    def test_none_granularity_drops_value(self):
        self.assertIsNone(redaction.truncate_timestamp(self.INSTANT, 'none'))

    def test_unknown_granularity_rejected(self):
        with self.assertRaises(ValueError):
            redaction.truncate_timestamp(self.INSTANT, 'second')

    def test_naive_timestamp_assumed_utc(self):
        naive = datetime.datetime(2026, 11, 28, 9, 14, 37)
        result = redaction.truncate_timestamp(naive, 'minute')
        self.assertEqual(result.utcoffset(), datetime.timedelta(0))


class TestStableRecordId(unittest.TestCase):
    def test_deterministic_and_prefixed(self):
        record = sample_record()
        first = redaction.stable_record_id(record)
        second = redaction.stable_record_id(dict(record))
        self.assertEqual(first, second)
        self.assertTrue(first.startswith(f'{redaction.RECORD_ID_PREFIX}-'))

    def test_id_ignores_row_number_but_changes_on_structural_change(self):
        record = sample_record()
        reordered = dict(record)
        reordered['row_number'] = 99
        self.assertEqual(
            redaction.stable_record_id(record),
            redaction.stable_record_id(reordered))
        changed = dict(record)
        changed['visit_count'] = 8
        self.assertNotEqual(
            redaction.stable_record_id(record),
            redaction.stable_record_id(changed))

    def test_id_does_not_contain_name_or_path(self):
        record = sample_record()
        record_id = redaction.stable_record_id(record)
        self.assertNotIn('alice', record_id.lower())
        self.assertNotIn('history', record_id.lower())


class TestRedactionProjection(unittest.TestCase):
    def test_restricted_fields_absent_and_core_fields_kept(self):
        policy = redaction.RedactionPolicy('hour')
        external = policy.apply(sample_record(), 1)
        for restricted in ('name', 'value', 'title', 'profile', 'source_path',
                           'source_item', 'url'):
            self.assertNotIn(restricted, external)
        self.assertEqual(external['row_number'], 1)
        self.assertEqual(external['source_category'], 'url')
        self.assertEqual(external['timestamp'], '2026-11-28T09:00:00+00:00')
        self.assertTrue(external['record_id'].startswith(redaction.RECORD_ID_PREFIX))

    def test_deny_by_default_drops_unclassified_field(self):
        policy = redaction.RedactionPolicy('day')
        external = policy.apply(sample_record(), 1)
        self.assertNotIn('url', external)

    def test_category_from_data_type_when_row_type_generic(self):
        policy = redaction.RedactionPolicy('hour')
        record = {'row_type': 'cookie (created)',
                  'data_type': 'chrome:cookie:created',
                  'timestamp': datetime.datetime(2026, 11, 28, 10, 5, tzinfo=UTC)}
        self.assertEqual(policy.apply(record, 3)['source_category'], 'cookie')

    def test_iso_string_timestamp_is_truncated(self):
        policy = redaction.RedactionPolicy('day')
        record = {'row_type': 'login', 'timestamp': '2026-11-28T12:31:44.250000+00:00'}
        self.assertEqual(policy.apply(record, 5)['timestamp'],
                         '2026-11-28T00:00:00+00:00')


class TestAudits(unittest.TestCase):
    POLICY = redaction.RedactionPolicy('hour')

    def test_clean_header_set_passes(self):
        headers = ['record_id', 'row_number', 'source_category', 'timestamp']
        self.assertEqual(self.POLICY.audit_headers(headers), sorted(headers))

    def test_restricted_header_rejected_even_if_renamed_role(self):
        with self.assertRaises(ValueError):
            self.POLICY.audit_headers(['record_id', 'profile', 'source_path'])

    def test_audit_rows_catches_leaked_account_name(self):
        headers = ['record_id', 'summary']
        rows = [['HSID-1', 'activity for alice']]
        with self.assertRaises(ValueError):
            self.POLICY.audit_rows(headers, rows, {'alice'})

    def test_audit_rows_passes_when_values_clean(self):
        headers = ['record_id', 'source_category']
        rows = [['HSID-1', 'url'], ['HSID-2', 'download']]
        self.assertTrue(self.POLICY.audit_rows(headers, rows, {'alice'}))


if __name__ == '__main__':
    unittest.main()
