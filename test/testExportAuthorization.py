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

import json
import os
import unittest

from ldap3 import Server, Connection, MOCK_SYNC, ExportAuthorization, ExportGrant, \
    EXPORT_VIEW, EXPORT_SUMMARIZE, EXPORT_JSON, EXPORT_LDIF, EXPORT_FILE, EXPORT_MEMBERSHIP_COUNT
from ldap3.core.exceptions import LDAPExportAuthorizationDeniedError
from ldap3.protocol.rfc4512 import SchemaInfo, DsaInfo
from ldap3.protocol.schemas.edir914 import edir_9_1_4_schema, edir_9_1_4_dsa_info

BASE = 'ou=export,o=lab'
GROUP_DN = 'cn=team,' + BASE
U1 = 'cn=user1,' + BASE
U2 = 'cn=user2,' + BASE
U3 = 'cn=user3,' + BASE


def directory_server():
    schema = SchemaInfo.from_json(edir_9_1_4_schema)
    info = DsaInfo.from_json(edir_9_1_4_dsa_info, schema)
    return Server.from_definition('MockExportServer', info, schema)


class ExportAuthorizationTest(unittest.TestCase):
    def setUp(self):
        self.server = directory_server()
        self.admin = Connection(self.server, user='cn=admin,' + BASE, password='adminpw', client_strategy=MOCK_SYNC)
        self.admin.strategy.add_entry('cn=admin,' + BASE, {'userPassword': 'adminpw', 'objectClass': ['inetOrgPerson'], 'sn': ['admin'], 'cn': ['admin']})
        self.admin.strategy.add_entry(U1, {'objectClass': ['inetOrgPerson'], 'cn': ['user1'], 'sn': ['one'], 'mail': ['user1@example.com'], 'telephoneNumber': ['111']})
        self.admin.strategy.add_entry(U2, {'objectClass': ['inetOrgPerson'], 'cn': ['user2'], 'sn': ['two'], 'mail': ['user2@example.com'], 'telephoneNumber': ['222']})
        self.admin.strategy.add_entry(U3, {'objectClass': ['inetOrgPerson'], 'cn': ['user3'], 'sn': ['three'], 'mail': ['user3@example.com'], 'telephoneNumber': ['333']})
        self.admin.strategy.add_entry(GROUP_DN, {'objectClass': ['groupOfNames'], 'cn': ['team'], 'member': [U1, U2, U3]})
        self.assertTrue(self.admin.bind())

    def tearDown(self):
        self.admin.unbind()

    # helpers
    def _connection(self, authorization=None, membership_attribute='member'):
        connection = Connection(self.server,
                                user='cn=admin,' + BASE,
                                password='adminpw',
                                client_strategy=MOCK_SYNC,
                                export_authorization=authorization,
                                export_membership_attribute=membership_attribute)
        self.assertTrue(connection.bind())
        return connection

    def _search_group(self, connection):
        self.assertTrue(connection.search(BASE, '(cn=team)', attributes=['cn', 'member']))
        return connection.response

    def _search_people(self, connection):
        self.assertTrue(connection.search(BASE, '(objectClass=inetOrgPerson)', attributes=['cn', 'sn', 'mail', 'telephoneNumber']))
        return connection.response

    def _snapshot(self, response):
        return json.dumps(response, sort_keys=True, default=lambda value: list(value) if isinstance(value, (set, tuple)) else str(value))

    def _file_export(self, connection, **kwargs):
        path = os.path.join(os.environ.get('TMPDIR', '/tmp'), 'ldap3-export-test-%s.json' % id(self))
        try:
            connection.response_to_file(path, **kwargs)
            with open(path) as exported:
                return json.load(exported)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def _entry_by_cn(self, exported, cn):
        for entry in exported['entries']:
            if entry['attributes'].get('cn') == [cn]:
                return entry
        self.fail('entry ' + cn + ' not found')

    def _first_people_fields(self, exported):
        return self._entry_by_cn(exported, 'user1')['attributes']

    # view-only grants
    def test_json_view_grant_returns_full_fields(self):
        grant = ExportGrant(purposes=[EXPORT_VIEW], formats=[EXPORT_JSON])
        connection = self._connection(ExportAuthorization([grant]))
        response = self._search_people(connection)
        before = self._snapshot(response)
        exported = json.loads(connection.response_to_json())
        fields = self._first_people_fields(exported)
        self.assertEqual(fields['cn'], ['user1'])
        self.assertEqual(fields['mail'], ['user1@example.com'])
        self.assertEqual(fields['telephoneNumber'], ['111'])
        self.assertEqual(self._snapshot(response), before)

    def test_ldif_view_grant_returns_full_fields(self):
        grant = ExportGrant(purposes=[EXPORT_VIEW], formats=[EXPORT_LDIF])
        connection = self._connection(ExportAuthorization([grant]))
        response = self._search_people(connection)
        before = self._snapshot(response)
        ldif = connection.response_to_ldif()
        self.assertIn('cn: user1', ldif)
        self.assertIn('mail: user1@example.com', ldif)
        self.assertIn('telephoneNumber: 111', ldif)
        self.assertEqual(self._snapshot(response), before)

    def test_file_view_grant_returns_full_fields(self):
        grant = ExportGrant(purposes=[EXPORT_VIEW], formats=[EXPORT_FILE])
        connection = self._connection(ExportAuthorization([grant]))
        self._search_people(connection)
        exported = self._file_export(connection)
        fields = self._first_people_fields(exported)
        self.assertEqual(fields['cn'], ['user1'])
        self.assertEqual(fields['mail'], ['user1@example.com'])

    # summarize-only grants
    def test_json_summarize_grant_returns_only_member_count(self):
        grant = ExportGrant(purposes=[EXPORT_SUMMARIZE], formats=[EXPORT_JSON])
        connection = self._connection(ExportAuthorization([grant]))
        response = self._search_group(connection)
        before = self._snapshot(response)
        exported = json.loads(connection.response_to_json())
        fields = exported['entries'][0]['attributes']
        self.assertEqual(fields, {EXPORT_MEMBERSHIP_COUNT: [3]})
        self.assertNotIn('member', fields)
        self.assertEqual(self._snapshot(response), before)

    def test_ldif_summarize_grant_returns_only_member_count(self):
        grant = ExportGrant(purposes=[EXPORT_SUMMARIZE], formats=[EXPORT_LDIF])
        connection = self._connection(ExportAuthorization([grant]))
        self._search_group(connection)
        ldif = connection.response_to_ldif()
        self.assertIn(EXPORT_MEMBERSHIP_COUNT + ': 3', ldif)
        self.assertNotIn('member:', ldif)

    def test_file_summarize_grant_returns_only_member_count(self):
        grant = ExportGrant(purposes=[EXPORT_SUMMARIZE], formats=[EXPORT_FILE])
        connection = self._connection(ExportAuthorization([grant]))
        self._search_group(connection)
        exported = self._file_export(connection)
        self.assertEqual(exported['entries'][0]['attributes'], {EXPORT_MEMBERSHIP_COUNT: [3]})

    # combined grants
    def test_combined_grant_view_includes_full_fields(self):
        grant = ExportGrant(purposes=[EXPORT_VIEW, EXPORT_SUMMARIZE])
        connection = self._connection(ExportAuthorization([grant]))
        self._search_group(connection)
        exported = json.loads(connection.response_to_json())
        fields = exported['entries'][0]['attributes']
        self.assertEqual(sorted(fields['member']), sorted([U1, U2, U3]))
        self.assertEqual(fields['cn'], ['team'])

    def test_combined_grant_can_choose_summary(self):
        grant = ExportGrant(purposes=[EXPORT_VIEW, EXPORT_SUMMARIZE], formats=[EXPORT_JSON])
        connection = self._connection(ExportAuthorization([grant]))
        self._search_group(connection)
        view_output = json.loads(connection.response_to_json(purpose=EXPORT_VIEW))
        summary_output = json.loads(connection.response_to_json(purpose=EXPORT_SUMMARIZE))
        self.assertEqual(view_output['entries'][0]['attributes']['cn'], ['team'])
        self.assertEqual(summary_output['entries'][0]['attributes'], {EXPORT_MEMBERSHIP_COUNT: [3]})

    # view grant scoped to attributes
    def test_view_grant_restricted_to_attributes(self):
        grant = ExportGrant(purposes=[EXPORT_VIEW], formats=[EXPORT_JSON], attributes=['cn', 'mail'])
        connection = self._connection(ExportAuthorization([grant]))
        self._search_people(connection)
        exported = json.loads(connection.response_to_json())
        fields = self._first_people_fields(exported)
        self.assertEqual(sorted(fields), ['cn', 'mail'])
        self.assertEqual(fields['mail'], ['user1@example.com'])

    # read without export permission
    def test_read_without_export_permission_is_denied(self):
        connection = self._connection(ExportAuthorization([]))
        response = self._search_people(connection)
        self.assertTrue(response[0]['attributes']['mail'])
        with self.assertRaises(LDAPExportAuthorizationDeniedError):
            connection.response_to_json()
        with self.assertRaises(LDAPExportAuthorizationDeniedError):
            connection.response_to_ldif()
        with self.assertRaises(LDAPExportAuthorizationDeniedError):
            connection.response_to_file(os.path.join(os.environ.get('TMPDIR', '/tmp'), 'forbidden.json'))

    def test_export_format_grant_does_not_leak_to_other_format(self):
        grant = ExportGrant(purposes=[EXPORT_VIEW], formats=[EXPORT_JSON])
        connection = self._connection(ExportAuthorization([grant]))
        self._search_people(connection)
        self.assertTrue(connection.response_to_json())
        with self.assertRaises(LDAPExportAuthorizationDeniedError):
            connection.response_to_ldif()

    def test_summarize_grant_does_not_reveal_view_fields(self):
        grant = ExportGrant(purposes=[EXPORT_SUMMARIZE], formats=[EXPORT_JSON])
        connection = self._connection(ExportAuthorization([grant]))
        self._search_people(connection)
        exported = json.loads(connection.response_to_json())
        self.assertEqual(exported['entries'][0]['attributes'], {EXPORT_MEMBERSHIP_COUNT: [0]})

    # entry level exports
    def test_entry_exports_follow_connection_grant(self):
        grant = ExportGrant(purposes=[EXPORT_SUMMARIZE], formats=[EXPORT_JSON, EXPORT_LDIF])
        connection = self._connection(ExportAuthorization([grant]))
        self._search_group(connection)
        entry = connection.entries[0]
        entry_json = json.loads(entry.entry_to_json())
        self.assertEqual(entry_json['attributes'], {EXPORT_MEMBERSHIP_COUNT: [3]})
        entry_ldif = entry.entry_to_ldif()
        self.assertIn(EXPORT_MEMBERSHIP_COUNT + ': 3', entry_ldif)
        self.assertNotIn('member:', entry_ldif)

    def test_entry_exports_view_grant(self):
        grant = ExportGrant(purposes=[EXPORT_VIEW], attributes=['cn'])
        connection = self._connection(ExportAuthorization([grant]))
        self._search_group(connection)
        entry = connection.entries[0]
        entry_json = json.loads(entry.entry_to_json())
        self.assertEqual(sorted(entry_json['attributes']), ['cn'])

    # formatter does not modify the original response
    def test_export_does_not_modify_response_and_repeats_naturally(self):
        grant = ExportGrant(purposes=[EXPORT_VIEW, EXPORT_SUMMARIZE])
        connection = self._connection(ExportAuthorization([grant]))
        response = self._search_group(connection)
        before = self._snapshot(response)
        first = connection.response_to_json()
        second = connection.response_to_ldif()
        self.assertTrue(first)
        self.assertTrue(second)
        self.assertEqual(self._snapshot(response), before)
        # a second json export matches the first
        self.assertEqual(connection.response_to_json(), first)

    def test_summarize_after_view_keeps_original_values(self):
        grant = ExportGrant(purposes=[EXPORT_VIEW, EXPORT_SUMMARIZE], formats=[EXPORT_JSON])
        connection = self._connection(ExportAuthorization([grant]))
        response = self._search_people(connection)
        before = self._snapshot(response)
        full = json.loads(connection.response_to_json(purpose=EXPORT_VIEW))
        summary = json.loads(connection.response_to_json(purpose=EXPORT_SUMMARIZE))
        self.assertEqual(self._first_people_fields(full)['mail'], ['user1@example.com'])
        self.assertEqual(summary['entries'][0]['attributes'], {EXPORT_MEMBERSHIP_COUNT: [0]})
        self.assertEqual(self._snapshot(response), before)

    def test_no_authorization_preserves_legacy_behaviour(self):
        connection = self._connection(None)
        self._search_people(connection)
        exported = json.loads(connection.response_to_json())
        self.assertEqual(self._first_people_fields(exported)['mail'], ['user1@example.com'])

    def test_view_grant_without_requested_attribute_fails_closed(self):
        grant = ExportGrant(purposes=[EXPORT_VIEW], formats=[EXPORT_JSON], attributes=['cn'])
        connection = self._connection(ExportAuthorization([grant]))
        self._search_people(connection)
        with self.assertRaises(LDAPExportAuthorizationDeniedError):
            connection.response_to_json(attributes=['mail'])


if __name__ == '__main__':
    unittest.main()
