"""
"""

# Created on 2026.11.30
#
# This file is part of ldap3.
#
# ldap3 is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# ldap3 is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# Lesser General Public License for more details.
#
# If not, see <http://www.gnu.org/licenses/>.

# Eligibility proof for paged searches (RFC 2696 simple paged results).
#
# Scenario: an authorization service issues paged directory queries and
# requires the server to apply the query control that scopes the result
# set. These tests verify that the default Connection API and the
# high-level paged_search helper return enough evidence (per-page
# controls, result fields, cookie chain integrity) to carry that proof
# back to the caller, and that a small eligibility check distinguishes
# three states:
#
#   VERIFIED     - the server echoed the paged results control and the
#                  cookie chain is consistent with the page position
#   UNSUPPORTED  - the server returned entries without confirming the
#                  control (service does not apply the constraint)
#   PARTIAL      - the control was confirmed but the page is incomplete
#                  (error result, or cookie chain broken mid-sequence)
#
# All traffic is generated with normal requests against the in-memory
# MOCK_SYNC strategy; the missing-confirmation cases are additionally
# built as pure in-memory result dicts so the judgment basis can be
# re-run without any directory server.

import unittest

from ldap3 import Server, Connection, MOCK_SYNC, SUBTREE
from ldap3.core.results import RESULT_SUCCESS, RESULT_SIZE_LIMIT_EXCEEDED

PAGED_RESULTS_OID = '1.2.840.113556.1.4.319'  # simple paged results, RFC 2696

VERIFIED = 'verified'
UNSUPPORTED = 'unsupported'
PARTIAL = 'partial'

# result fields the caller needs to keep, page by page, as proof
REQUIRED_RESULT_FIELDS = ('result', 'description', 'dn', 'message', 'referrals')


def check_page_eligibility(result, continuation_expected=None):
    """
    Classify one searchResDone result dict (as found in connection.result).

    continuation_expected: True when more pages must follow, False when
    this must be the last page, None when unknown.

    Returns (status, evidence) where evidence records the observed key
    control values that justify the status.
    """
    missing_fields = [field for field in REQUIRED_RESULT_FIELDS if field not in result]
    if missing_fields:
        return PARTIAL, {'missing_fields': missing_fields}

    if result['result'] != RESULT_SUCCESS:
        return PARTIAL, {'result': result['result'], 'description': result['description']}

    controls = result.get('controls') or {}
    if PAGED_RESULTS_OID not in controls:
        return UNSUPPORTED, {'observed_controls': sorted(controls)}

    value = controls[PAGED_RESULTS_OID]['value']
    evidence = {'size': value['size'], 'cookie': value['cookie']}
    cookie = value['cookie']
    if continuation_expected is True and not cookie:
        evidence['reason'] = 'server ended the page set before the entries were exhausted'
        return PARTIAL, evidence
    if continuation_expected is False and cookie:
        evidence['reason'] = 'server kept a cookie alive past the expected last page'
        return PARTIAL, evidence
    return VERIFIED, evidence


def make_done(result_code=RESULT_SUCCESS, description='success', cookie=None, with_control=True):
    """Build an in-memory searchResDone result dict, mimicking a server response."""
    result = {'result': result_code,
              'description': description,
              'dn': '',
              'message': '',
              'referrals': None,
              'type': 'searchResDone'}
    if with_control:
        result['controls'] = {PAGED_RESULTS_OID: {'description': 'LDAP Simple Paged Results',
                                                  'criticality': False,
                                                  'value': {'size': 5, 'cookie': cookie or b''}}}
    return result


class Test(unittest.TestCase):
    def setUp(self):
        server = Server('dummy')  # no schema, in-memory DIT
        self.connection = Connection(server, user='cn=user1,ou=test,o=lab', password='test1111', client_strategy=MOCK_SYNC)
        for index in range(5):
            self.connection.strategy.add_entry('cn=user%d,o=lab' % index,
                                               {'userPassword': 'test%d' % index, 'sn': 'user%d_sn' % index, 'revision': index})
        self.connection.bind()

    def tearDown(self):
        self.connection.unbind()
        self.assertFalse(self.connection.bound)

    def walk_pages(self, paged_size=2):
        """Issue normal paged requests page by page, keeping per-page evidence."""
        pages = []
        cookie = None
        while True:
            self.connection.search('o=lab', '(cn=*)', search_scope=SUBTREE,
                                   attributes=['cn', 'revision'],
                                   paged_size=paged_size, paged_criticality=True,
                                   paged_cookie=cookie)
            pages.append({'result': dict(self.connection.result),
                          'entries': list(self.connection.response)})
            cookie = self.connection.result['controls'][PAGED_RESULTS_OID]['value']['cookie']
            if not cookie:
                break
        return pages

    def test_default_connection_result_carries_constraint_proof(self):
        # one normal paged request: the result dict must expose the key
        # control and every field needed to bring the proof back
        self.connection.search('o=lab', '(cn=*)', search_scope=SUBTREE,
                               attributes=['cn', 'revision'],
                               paged_size=2, paged_criticality=True)
        result = self.connection.result
        for field in REQUIRED_RESULT_FIELDS:
            self.assertIn(field, result)
        self.assertEqual(result['description'], 'success')
        self.assertIn(PAGED_RESULTS_OID, result['controls'])
        control_value = result['controls'][PAGED_RESULTS_OID]['value']
        self.assertEqual(control_value['size'], 5)  # server estimate of the full result set
        self.assertTrue(control_value['cookie'])  # continuation cookie for the next page
        self.assertEqual(len(self.connection.response), 2)  # first page only

    def test_page_walk_keeps_controls_fields_and_integrity(self):
        # walk the whole set: every page must verify and the cookie chain
        # must stay intact until the server closes it with an empty cookie
        pages = self.walk_pages(paged_size=2)
        self.assertEqual(len(pages), 3)  # 5 entries, 2 per page
        collected = []
        for index, page in enumerate(pages):
            last_page = index == len(pages) - 1
            status, evidence = check_page_eligibility(page['result'], continuation_expected=not last_page)
            self.assertEqual(status, VERIFIED, evidence)
            collected.extend(entry['dn'] for entry in page['entries'])
        self.assertEqual(len(collected), 5)
        self.assertEqual(len(set(collected)), 5)  # no duplicates, no gaps

    def test_high_level_helper_return_path_suffices(self):
        # the extend.standard.paged_search generator only yields entries,
        # but connection.result after each yield still carries the page
        # proof, so the constraint evidence is recoverable
        seen_cookies = []
        entries = 0
        for entry in self.connection.extend.standard.paged_search('o=lab', '(cn=*)', search_scope=SUBTREE,
                                                                  attributes=['cn', 'revision'],
                                                                  paged_size=2, paged_criticality=True):
            entries += 1
            cookie = self.connection.result['controls'][PAGED_RESULTS_OID]['value']['cookie']
            if cookie not in seen_cookies:
                seen_cookies.append(cookie)
        self.assertEqual(entries, 5)  # historical calls still get their entries
        self.assertEqual(len(seen_cookies), 3)  # one proof per page
        self.assertEqual(seen_cookies[-1], b'')  # chain closed by the server

    def test_missing_control_confirmation_is_unsupported_but_entries_flow(self):
        # a plain search (server never confirms the paged constraint):
        # entries are still returned for historical callers, but the new
        # eligibility check must flag the page as unsupported
        self.connection.search('o=lab', '(cn=*)', search_scope=SUBTREE, attributes=['cn', 'revision'])
        self.assertEqual(len(self.connection.response), 5)
        status, evidence = check_page_eligibility(self.connection.result)
        self.assertEqual(status, UNSUPPORTED)
        self.assertEqual(evidence['observed_controls'], [])

    def test_in_memory_success_set(self):
        # successful paged sequence, built as in-memory responses
        first = make_done(cookie=b'page-2-ticket')
        last = make_done(cookie=b'')
        self.assertEqual(check_page_eligibility(first, continuation_expected=True)[0], VERIFIED)
        self.assertEqual(check_page_eligibility(last, continuation_expected=False)[0], VERIFIED)

    def test_in_memory_missing_confirmation_set(self):
        # service not supported: success result without the control
        status, _ = check_page_eligibility(make_done(with_control=False))
        self.assertEqual(status, UNSUPPORTED)

        # partial page: server cut the set with sizeLimitExceeded
        status, evidence = check_page_eligibility(make_done(result_code=RESULT_SIZE_LIMIT_EXCEEDED,
                                                            description='sizeLimitExceeded',
                                                            cookie=b'page-2-ticket'))
        self.assertEqual(status, PARTIAL)
        self.assertEqual(evidence['description'], 'sizeLimitExceeded')

        # partial page: cookie chain broken before the expected last page
        status, evidence = check_page_eligibility(make_done(cookie=b''), continuation_expected=True)
        self.assertEqual(status, PARTIAL)
        self.assertIn('reason', evidence)

        # partial page: cookie alive past the expected last page
        status, _ = check_page_eligibility(make_done(cookie=b'stuck'), continuation_expected=False)
        self.assertEqual(status, PARTIAL)


if __name__ == '__main__':
    unittest.main()
