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
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with ldap3 in the COPYING and COPYING.LESSER files.
# If not, see <http://www.gnu.org/licenses/>.

import unittest

from ldap3 import Server, Connection, MOCK_SYNC, ObjectDef, Reader, Writer
from ldap3.abstract.receipt import (receipt_from_changes, commit_receipts,
                                    WRITE_CONFIRMED, WRITE_UNVERIFIED, WRITE_REFUSED, WRITE_NOT_ATTEMPTED,
                                    WRITE_AMBIGUOUS, NEXT_DONE, NEXT_REREAD, NEXT_RESUBMIT, NEXT_RESOLVE)
from ldap3.core.exceptions import LDAPResponseTimeoutError
from ldap3.protocol.rfc4512 import SchemaInfo, DsaInfo
from ldap3.protocol.schemas.edir914 import edir_9_1_4_schema, edir_9_1_4_dsa_info


GROUP_BASE = 'ou=permissions,o=test'


class TestWriteReceipt(unittest.TestCase):
    TEAM_A = 'cn=team-a,ou=permissions,o=test'
    TEAM_B = 'cn=team-b,ou=permissions,o=test'

    def setUp(self):
        schema = SchemaInfo.from_json(edir_9_1_4_schema)
        info = DsaInfo.from_json(edir_9_1_4_dsa_info, schema)
        self.server = Server.from_definition('MockSyncServer', info, schema)
        self.connection = Connection(self.server, user='cn=admin,o=test', password='secret',
                                     client_strategy=MOCK_SYNC, check_names=True)
        for dn, attributes in [
                ('cn=admin,o=test', {'objectClass': 'inetOrgPerson', 'sn': 'admin', 'userPassword': 'secret'}),
                ('ou=permissions,o=test', {'objectClass': 'organizationalUnit', 'ou': 'permissions'}),
                ('cn=team-a,ou=permissions,o=test', {'objectClass': 'groupOfNames', 'cn': 'team-a',
                                                     'member': ['cn=ann,ou=people,o=test']}),
                ('cn=team-b,ou=permissions,o=test', {'objectClass': 'groupOfNames', 'cn': 'team-b',
                                                     'member': ['cn=bob,ou=people,o=test']}),
                ('cn=ann,ou=people,o=test', {'objectClass': 'inetOrgPerson', 'cn': 'ann', 'sn': 'ann'}),
                ('cn=bob,ou=people,o=test', {'objectClass': 'inetOrgPerson', 'cn': 'bob', 'sn': 'bob'})]:
            self.connection.strategy.add_entry(dn, attributes)
        self.connection.bind()
        self.object_def = ObjectDef('groupOfNames', self.connection)
        self.write_mode = 'ok'  # ok, refuse, accepted_but_timeout
        self.read_mode = 'ok'  # ok, timeout
        self._patch_connection()

    def tearDown(self):
        self.connection.unbind()

    def _patch_connection(self):
        """Wrap the bound callbacks so a test can decide the write/read boundary without a real server."""
        test = self
        strategy = self.connection.strategy
        original_single = strategy.post_send_single_response
        original_search = strategy.post_send_search

        def post_send_single_response(payload):
            message_id, message_type = payload[0], payload[1]
            if message_type in ['modifyRequest', 'addRequest', 'delRequest', 'modDNRequest']:
                if test.write_mode == 'refuse':
                    result = {'result': 50, 'description': 'insufficientAccessRights', 'message': 'ACL denies write',
                              'dn': '', 'referrals': None, 'type': 'modifyResponse'}
                    strategy.connection.result = result
                    strategy.connection.response = [result]
                    return [result]
                if test.write_mode == 'accepted_but_timeout':
                    original_single(payload)  # the write really lands in the mock DIT
                    raise LDAPResponseTimeoutError('local timeout waiting for the write result')
            return original_single(payload)

        def post_send_search(payload):
            if test.read_mode == 'timeout':
                raise LDAPResponseTimeoutError('local timeout while reading back')
            return original_search(payload)

        self.connection.post_send_single_response = post_send_single_response
        self.connection.post_send_search = post_send_search
        self.connection.strategy.post_send_single_response = post_send_single_response
        self.connection.strategy.post_send_search = post_send_search

    def _writer(self):
        reader = Reader(self.connection, self.object_def, GROUP_BASE, '(cn=team-*)')
        reader.search()
        return Writer.from_cursor(reader)

    def _entry(self, writer, dn):
        for entry in writer.entries:
            if entry.entry_dn == dn:
                return entry
        raise AssertionError(dn + ' not in writer')

    def _touch(self, writer, dn, value):
        self._entry(writer, dn).member += value

    def test_receipt_from_pending_changes_tracks_each_attribute(self):
        writer = self._writer()
        entry = self._entry(writer, self.TEAM_A)
        entry.member += 'cn=dave,ou=people,o=test'
        entry.description = 'permission batch'
        receipt = receipt_from_changes(entry.entry_dn, entry._changes)
        self.assertEqual(set(['member', 'description']), set(receipt.attributes.keys()))
        self.assertEqual('MODIFY_ADD', receipt.attributes['member'].operation)
        self.assertEqual('MODIFY_REPLACE', receipt.attributes['description'].operation)
        self.assertEqual(WRITE_NOT_ATTEMPTED, receipt.attributes['member'].outcome)
        self.assertEqual(NEXT_RESUBMIT, receipt.next_action)

    def test_plain_writer_commit_still_returns_bool_and_refreshes(self):
        writer = self._writer()
        entry = self._entry(writer, self.TEAM_A)
        entry.member += 'cn=dave,ou=people,o=test'
        # the other (unchanged) entry makes commit() return False, as it always did
        self.assertFalse(writer.commit())
        self.assertIn('cn=ann,ou=people,o=test', entry.member.values)
        self.assertEqual('Committed', entry.entry_status)
        self.assertEqual(0, writer.operations[-1].result['result'])

    def test_explicit_refusal_is_per_attribute_and_resubmittable(self):
        self.write_mode = 'refuse'
        writer = self._writer()
        self._touch(writer, self.TEAM_A, 'cn=dave,ou=people,o=test')
        result = writer.commit_with_receipts()
        self.assertEqual(NEXT_RESUBMIT, result.next_action)
        self.assertTrue(all(outcome.outcome == WRITE_REFUSED for outcome in result.receipt(self.TEAM_A).attributes.values()))
        self.assertEqual(50, result.receipt(self.TEAM_A).entry_result['result'])
        self.assertEqual('refused', result.receipt(self.TEAM_A).entry_state)

    def test_write_acknowledged_then_read_back_times_out_stays_unverified(self):
        writer = self._writer()
        entry = self._entry(writer, self.TEAM_A)
        entry.member += 'cn=dave,ou=people,o=test'
        self.read_mode = 'timeout'
        result = writer.commit_with_receipts(refresh=True)
        self.assertEqual(WRITE_UNVERIFIED, result.receipt(self.TEAM_A).attributes['member'].outcome)
        self.assertEqual(NEXT_REREAD, result.receipt(self.TEAM_A).next_action)
        # ldap3 itself already marks the entry Committed even though the read-back failed
        self.assertEqual('Committed', entry.entry_status)

    def test_observation_turns_unverified_into_confirmed(self):
        writer = self._writer()
        self._touch(writer, self.TEAM_A, 'cn=dave,ou=people,o=test')
        result = writer.commit_with_receipts(refresh=False)
        receipt = result.receipt(self.TEAM_A)
        self.assertEqual(WRITE_UNVERIFIED, receipt.attributes['member'].outcome)
        self.assertTrue(writer.observe(receipt))
        self.assertEqual(WRITE_CONFIRMED, receipt.attributes['member'].outcome)
        self.assertEqual(NEXT_DONE, receipt.next_action)

    def test_local_timeout_before_write_is_ambiguous_and_stops_batch(self):
        self.write_mode = 'accepted_but_timeout'
        writer = self._writer()
        self._touch(writer, self.TEAM_A, 'cn=dave,ou=people,o=test')
        self._touch(writer, self.TEAM_B, 'cn=erin,ou=people,o=test')
        result = writer.commit_with_receipts(refresh=False)
        self.assertTrue(result.canceled)
        # Writer entries are not ordered by DN; find which one was submitted first
        first, later = (self.TEAM_A, self.TEAM_B) if result.receipt(self.TEAM_A).attributes['member'].outcome == WRITE_AMBIGUOUS else (self.TEAM_B, self.TEAM_A)
        self.assertEqual(WRITE_AMBIGUOUS, result.receipt(first).attributes['member'].outcome)
        self.assertEqual(NEXT_RESOLVE, result.receipt(first).next_action)
        # the later item was not submitted and keeps its own untouched state
        self.assertEqual(WRITE_NOT_ATTEMPTED, result.receipt(later).attributes['member'].outcome)
        self.assertEqual(NEXT_RESUBMIT, result.receipt(later).next_action)

    def test_ambiguous_write_that_did_land_is_confirmed_by_read(self):
        self.write_mode = 'accepted_but_timeout'
        writer = self._writer()
        self._touch(writer, self.TEAM_A, 'cn=dave,ou=people,o=test')
        result = writer.commit_with_receipts(refresh=False)
        self.write_mode = 'ok'
        self.assertTrue(writer.observe(result.receipt(self.TEAM_A)))
        self.assertEqual(WRITE_CONFIRMED, result.receipt(self.TEAM_A).attributes['member'].outcome)

    def test_ambiguous_write_that_did_not_land_is_resubmittable(self):
        self.write_mode = 'accepted_but_timeout'
        writer = self._writer()
        self._touch(writer, self.TEAM_A, 'cn=dave,ou=people,o=test')
        result = writer.commit_with_receipts(refresh=False)
        # the value was removed from the DIT to model a request that never reached it
        self.connection.server.dit[self.TEAM_A]['member'] = [b'cn=ann,ou=people,o=test']
        self.write_mode = 'ok'
        self.assertFalse(writer.observe(result.receipt(self.TEAM_A)))
        self.assertEqual(WRITE_REFUSED, result.receipt(self.TEAM_A).attributes['member'].outcome)
        self.assertEqual(NEXT_RESUBMIT, result.receipt(self.TEAM_A).next_action)

    def test_later_receipt_after_cancel_is_readable(self):
        self.write_mode = 'accepted_but_timeout'
        writer = self._writer()
        self._touch(writer, self.TEAM_A, 'cn=dave,ou=people,o=test')
        self._touch(writer, self.TEAM_B, 'cn=erin,ou=people,o=test')
        result = writer.commit_with_receipts(refresh=False)
        self.write_mode = 'ok'
        later = self.TEAM_A if result.receipt(self.TEAM_A).attributes['member'].outcome == WRITE_NOT_ATTEMPTED else self.TEAM_B
        # the later entry was never submitted, so a read shows its original value and keeps it resubmittable
        self.assertFalse(writer.observe(result.receipt(later)))
        self.assertEqual(WRITE_NOT_ATTEMPTED, result.receipt(later).attributes['member'].outcome)
        self.assertEqual(NEXT_RESUBMIT, result.receipt(later).next_action)

    def test_all_confirmed_reports_done(self):
        writer = self._writer()
        self._touch(writer, self.TEAM_A, 'cn=dave,ou=people,o=test')
        result = writer.commit_with_receipts(refresh=True)
        self.assertEqual(NEXT_DONE, result.receipt(self.TEAM_A).next_action)
        self.assertEqual(WRITE_CONFIRMED, result.receipt(self.TEAM_A).attributes['member'].outcome)

    def test_batch_keeps_each_entry_state(self):
        writer = self._writer()
        self._touch(writer, self.TEAM_A, 'cn=dave,ou=people,o=test')
        self._touch(writer, self.TEAM_B, 'cn=erin,ou=people,o=test')
        result = writer.commit_with_receipts(refresh=True)
        self.assertEqual(NEXT_DONE, result.next_action)
        self.assertEqual('confirmed', result.receipt(self.TEAM_A).entry_state)
        self.assertEqual('confirmed', result.receipt(self.TEAM_B).entry_state)

    def test_receipt_serialization_carries_observed_and_written_values(self):
        writer = self._writer()
        self._touch(writer, self.TEAM_A, 'cn=dave,ou=people,o=test')
        result = writer.commit_with_receipts(refresh=True)
        payload = result.as_dict()
        attribute = result.receipt(self.TEAM_A).as_dict()['attributes']['member']
        self.assertEqual(WRITE_CONFIRMED, attribute['outcome'])
        self.assertIn('cn=dave,ou=people,o=test', attribute['written_values'])
        self.assertIn('cn=dave,ou=people,o=test', attribute['observed_values'])

    def test_standalone_commit_receipts_does_not_alter_writer_commit(self):
        writer = self._writer()
        entry = self._entry(writer, self.TEAM_A)
        entry.member += 'cn=dave,ou=people,o=test'
        result = commit_receipts(writer.entries, connection=self.connection, refresh=False)
        self.assertEqual(WRITE_UNVERIFIED, result.receipt(self.TEAM_A).attributes['member'].outcome)
        self.assertEqual(NEXT_REREAD, result.next_action)
        self.assertEqual('Committed', entry.entry_status)


    def test_write_result_survives_live_refresh(self):
        writer = self._writer()
        entry = self._entry(writer, self.TEAM_A)
        entry.member += 'cn=dave,ou=people,o=test'
        # refresh=True runs a read after the write; the receipt must still see the write result
        result = writer.commit_with_receipts(refresh=True)
        receipt = result.receipt(self.TEAM_A)
        self.assertEqual(0, receipt.entry_result['result'])
        self.assertEqual('modifyResponse', receipt.entry_result['type'])
        self.assertEqual(WRITE_CONFIRMED, receipt.attributes['member'].outcome)

    def test_mixed_add_and_delete_requires_both_halves(self):
        writer = self._writer()
        entry = self._entry(writer, self.TEAM_A)
        entry.member += 'cn=dave,ou=people,o=test'
        entry.member -= 'cn=ann,ou=people,o=test'
        receipt = receipt_from_changes(entry.entry_dn, entry._changes)
        outcome = receipt.attributes['member']
        self.assertEqual(['cn=dave,ou=people,o=test'], outcome.written_values)
        self.assertEqual(['cn=ann,ou=people,o=test'], outcome.deleted_values)
        result = writer.commit_with_receipts(refresh=True)
        self.assertEqual(WRITE_CONFIRMED, result.receipt(self.TEAM_A).attributes['member'].outcome)
        self.assertIn('cn=dave,ou=people,o=test', entry.member.values)
        self.assertNotIn('cn=ann,ou=people,o=test', entry.member.values)

    def test_raise_exceptions_refusal_is_still_definitive(self):
        self.write_mode = 'refuse'
        self.connection.raise_exceptions = True
        writer = self._writer()
        self._touch(writer, self.TEAM_A, 'cn=dave,ou=people,o=test')
        result = writer.commit_with_receipts(refresh=False)
        receipt = result.receipt(self.TEAM_A)
        self.assertEqual(WRITE_REFUSED, receipt.attributes['member'].outcome)
        self.assertEqual(50, receipt.entry_result['result'])
