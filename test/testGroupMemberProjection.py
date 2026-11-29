"""
"""

# Created on 2026.11.30
#
# Author: Giovanni Cannata
#
# Copyright 2026 Giovanni Cannata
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
from copy import deepcopy

from ldap3 import BASE, MOCK_SYNC, AttrDef, Connection, MODIFY_REPLACE, ObjectDef, Server, Writer
from ldap3.core.results import RESULT_SUCCESS
from ldap3.protocol.rfc4512 import DsaInfo, SchemaInfo
from ldap3.protocol.schemas.slapd24 import slapd_2_4_dsa_info, slapd_2_4_schema
from ldap3.utils.conv import to_unicode

GROUP_A = 'cn=team-a,ou=groups,dc=example,dc=com'
GROUP_B = 'cn=team-b,ou=groups,dc=example,dc=com'
ALICE = 'cn=alice,ou=people,dc=example,dc=com'
BOB = 'cn=bob,ou=people,dc=example,dc=com'
CAROL = 'cn=carol,ou=people,dc=example,dc=com'
DAVE = 'cn=dave,ou=people,dc=example,dc=com'
ADMIN_DN = 'cn=admin,dc=example,dc=com'

MEMBERS = 'members'
CONFIRMED_EMPTY = 'confirmed_empty'
UNKNOWN = 'unknown'

PROJECTED_VALUES = 'projected_member_values'
PROJECTED_EMPTY = 'projected_member_empty'
PROJECTED_ABSENT = 'projected_member_absent'
MEMBER_NOT_PROJECTED = 'member_not_projected'
TYPES_ONLY_SUMMARY = 'types_only_summary'
PARTIAL_RANGE = 'partial_range'
SEARCH_FAILED = 'search_failed'
ENTRY_NOT_RETURNED = 'entry_not_returned'

SET_ROLE = 'set'
CLEAR_ROLE = 'clear'
KEEP_ROLE = 'keep'

SEARCH_SUCCESS = {'result': RESULT_SUCCESS,
                  'description': 'success',
                  'message': '',
                  'dn': '',
                  'referrals': None,
                  'type': 'searchResDone'}


def _server_definition():
    schema = SchemaInfo.from_json(slapd_2_4_schema)
    info = DsaInfo.from_json(slapd_2_4_dsa_info, schema)
    return Server.from_definition('MockSyncServer', info, schema)


class MemberRead(object):
    def __init__(self, dn, state, members, source):
        self.dn = dn
        self.state = state
        self.members = frozenset(members)
        self.source = source


class SearchRecord(object):
    def __init__(self, dn, request, response, result):
        self.dn = dn
        self.request = deepcopy(request)
        self.response = deepcopy(response)
        self.result = deepcopy(result)


class RecordingConnection(object):
    """Records the actual request, response and result of every search.

    A prepared response can be queued for a DN to emulate a directory that only
    returns a subset of the values (for example a ranged or truncated read).
    """

    def __init__(self, connection):
        self.connection = connection
        self.records = []
        self._queued_responses = []

    def queue_response(self, dn, response, result=None):
        self._queued_responses.append((dn.lower(), deepcopy(response), deepcopy(result or SEARCH_SUCCESS)))

    def search(self, search_base, *args, **kwargs):
        status = self.connection.search(search_base, *args, **kwargs)
        request = deepcopy(self.connection.request)
        response = deepcopy(self.connection.response)
        result = deepcopy(self.connection.result)
        for index, (queued_dn, queued_response, queued_result) in enumerate(self._queued_responses):
            if queued_dn == str(search_base).lower():
                del self._queued_responses[index]
                response = queued_response
                result = queued_result
                self.connection.response = deepcopy(response)
                self.connection.result = deepcopy(result)
                break
        self.records.append(SearchRecord(search_base, request, response, result))
        return status

    def __getattr__(self, name):
        return getattr(self.connection, name)


def classify_member_read(record):
    """Decide whether a search result is enough to change a local role mapping.

    Only a complete projection of a successful entry read can confirm that a
    group has no members. A summary read, a partial range, a missing entry or a
    failed search leave the previous mapping untouched.
    """
    request = record.request or {}
    attributes = tuple(request.get('attributes') or ())
    requested = set(attribute.split(';')[0].lower() for attribute in attributes)
    member_requested = 'member' in requested
    if record.result.get('result') != RESULT_SUCCESS:
        return MemberRead(record.dn, UNKNOWN, (), SEARCH_FAILED)
    if not member_requested:
        return MemberRead(record.dn, UNKNOWN, (), MEMBER_NOT_PROJECTED)
    if request.get('typesOnly'):
        return MemberRead(record.dn, UNKNOWN, (), TYPES_ONLY_SUMMARY)
    entries = [entry for entry in record.response or [] if entry.get('type') == 'searchResEntry']
    if len(entries) != 1:
        return MemberRead(record.dn, UNKNOWN, (), ENTRY_NOT_RETURNED)
    raw_attributes = entries[0].get('raw_attributes') or {}
    if any(attribute.lower().startswith('member;') for attribute in raw_attributes):
        return MemberRead(record.dn, UNKNOWN, (), PARTIAL_RANGE)
    member_key = next((attribute for attribute in raw_attributes if attribute.lower() == 'member'), None)
    if member_key is None:  # complete projection, protocol says no values: empty group
        return MemberRead(record.dn, CONFIRMED_EMPTY, (), PROJECTED_ABSENT)
    members = frozenset(to_unicode(value) for value in raw_attributes[member_key] or ())
    if members:
        return MemberRead(record.dn, MEMBERS, members, PROJECTED_VALUES)
    return MemberRead(record.dn, CONFIRMED_EMPTY, (), PROJECTED_EMPTY)


class GroupRoleSync(object):
    """Minimal reference of a permission sync service: only a confirmed empty
    projection removes the local mapping of a group, everything else keeps it.
    """

    def __init__(self, connection):
        self.connection = connection
        self.roles = {}
        self.commits = []

    def sync_group(self, dn, projection=('member',), types_only=False):
        self.connection.search(dn, '(objectClass=*)', search_scope=BASE,
                               attributes=list(projection), types_only=types_only)
        read = classify_member_read(self.connection.records[-1])
        if read.state == MEMBERS:
            self.roles[dn] = set(read.members)
            self.commits.append((dn, SET_ROLE))
        elif read.state == CONFIRMED_EMPTY:
            self.roles.pop(dn, None)
            self.commits.append((dn, CLEAR_ROLE))
        else:
            self.commits.append((dn, KEEP_ROLE))
        return read

    def sync(self, group_dns, projection=('member',)):
        return [self.sync_group(dn, projection=projection) for dn in group_dns]


def entry_from_record(connection, record):
    definition = ObjectDef(schema=connection.server.schema)
    definition += AttrDef('cn')
    definition += AttrDef('objectClass')
    definition += AttrDef('member', default=[])
    writer = Writer.from_response(connection, definition, response=record.response)
    return writer.entries[0]


def partial_response(dn, range_key='member;range=0-0', values=(ALICE,)):
    return [{'type': 'searchResEntry',
             'dn': dn,
             'raw_dn': dn.encode('utf-8'),
             'raw_attributes': {range_key: [value.encode('utf-8') for value in values]},
             'attributes': {range_key: list(values)}}]


class TestGroupMemberProjection(unittest.TestCase):
    def setUp(self):
        self.connection = Connection(_server_definition(), user=ADMIN_DN, password='secret',
                                     client_strategy=MOCK_SYNC, return_empty_attributes=True)
        self.connection.strategy.add_entry(ADMIN_DN, {'objectClass': 'inetOrgPerson', 'userPassword': 'secret', 'sn': 'admin'})
        self.connection.bind()
        self.connection.strategy.add_entry(GROUP_A, {'objectClass': 'groupOfNames', 'member': [ALICE, BOB]})
        self.connection.strategy.add_entry(GROUP_B, {'objectClass': 'groupOfNames', 'member': [CAROL]})
        self.recorder = RecordingConnection(self.connection)
        self.sync = GroupRoleSync(self.recorder)

    def tearDown(self):
        self.connection.unbind()

    def test_only_confirmed_empty_projection_clears_local_role(self):
        read = self.sync.sync_group(GROUP_A)
        self.assertEqual(read.state, MEMBERS)
        self.assertEqual(read.source, PROJECTED_VALUES)
        self.assertEqual(self.sync.roles[GROUP_A], {ALICE, BOB})
        full_record = self.recorder.records[-1]
        self.assertEqual(full_record.request['attributes'], ['member'])
        self.assertFalse(full_record.request['typesOnly'])
        self.assertEqual(full_record.result['result'], RESULT_SUCCESS)
        self.assertEqual(full_record.response[0]['raw_attributes']['member'], [ALICE.encode(), BOB.encode()])
        full_entry = entry_from_record(self.connection, full_record)
        self.assertEqual(full_entry.member.values, [ALICE, BOB])
        self.assertEqual(full_entry.entry_raw_attribute('member'), [ALICE.encode(), BOB.encode()])

        read = self.sync.sync_group(GROUP_A, projection=('cn',))
        self.assertEqual(read.state, UNKNOWN)
        self.assertEqual(read.source, MEMBER_NOT_PROJECTED)
        self.assertEqual(self.sync.roles[GROUP_A], {ALICE, BOB})
        unprojected_record = self.recorder.records[-1]
        self.assertEqual(unprojected_record.request['attributes'], ['cn'])
        self.assertNotIn('member', unprojected_record.response[0]['raw_attributes'])
        unprojected_entry = entry_from_record(self.connection, unprojected_record)
        self.assertEqual(unprojected_entry.member.values, [])
        self.assertIsNone(unprojected_entry.member.raw_values)
        self.assertIsNone(unprojected_entry.entry_raw_attribute('member'))
        self.assertNotIn('member', unprojected_entry.entry_raw_attributes)

        self.recorder.queue_response(GROUP_A, partial_response(GROUP_A))
        read = self.sync.sync_group(GROUP_A)
        self.assertEqual(read.state, UNKNOWN)
        self.assertEqual(read.source, PARTIAL_RANGE)
        self.assertEqual(self.sync.roles[GROUP_A], {ALICE, BOB})
        partial_record = self.recorder.records[-1]
        self.assertEqual(partial_record.request['attributes'], ['member'])
        self.assertNotIn('member', partial_record.response[0]['raw_attributes'])
        self.assertEqual(partial_record.response[0]['raw_attributes']['member;range=0-0'], [ALICE.encode()])
        partial_entry = entry_from_record(self.connection, partial_record)
        self.assertEqual(partial_entry.member.values, [])
        self.assertIsNone(partial_entry.member.raw_values)
        self.assertIsNone(partial_entry.entry_raw_attribute('member'))
        self.assertEqual(partial_entry.entry_raw_attributes['member;range=0-0'], [ALICE.encode()])

        self.assertTrue(self.connection.modify(GROUP_A, {'member': [(MODIFY_REPLACE, [])]}))
        read = self.sync.sync_group(GROUP_A)
        self.assertEqual(read.state, CONFIRMED_EMPTY)
        self.assertEqual(read.source, PROJECTED_EMPTY)
        self.assertNotIn(GROUP_A, self.sync.roles)
        empty_record = self.recorder.records[-1]
        self.assertEqual(empty_record.request['attributes'], ['member'])
        self.assertFalse(empty_record.request['typesOnly'])
        self.assertEqual(empty_record.result['result'], RESULT_SUCCESS)
        self.assertIn('member', empty_record.response[0]['raw_attributes'])
        self.assertEqual(empty_record.response[0]['raw_attributes']['member'], [])
        empty_entry = entry_from_record(self.connection, empty_record)
        self.assertEqual(empty_entry.member.values, [])
        self.assertEqual(empty_entry.member.raw_values, [])
        self.assertEqual(empty_entry.entry_raw_attribute('member'), [])

        self.assertEqual([action for _, action in self.sync.commits], [SET_ROLE, KEEP_ROLE, KEEP_ROLE, CLEAR_ROLE])

    def test_types_only_summary_is_not_a_confirmed_empty_group(self):
        self.sync.sync_group(GROUP_A)
        read = self.sync.sync_group(GROUP_A, types_only=True)
        self.assertEqual(read.state, UNKNOWN)
        self.assertEqual(read.source, TYPES_ONLY_SUMMARY)
        self.assertEqual(self.sync.roles[GROUP_A], {ALICE, BOB})
        record = self.recorder.records[-1]
        self.assertEqual(record.request['attributes'], ['member'])
        self.assertTrue(record.request['typesOnly'])
        self.assertIsNone(record.response[0]['raw_attributes']['member'])
        self.assertEqual(record.response[0]['attributes']['member'], [])
        entry = entry_from_record(self.connection, record)
        self.assertEqual(entry.member.values, [])
        self.assertIsNone(entry.member.raw_values)
        self.assertIn('member', entry.entry_raw_attributes)
        self.assertIsNone(entry.entry_raw_attribute('member'))
        self.assertEqual([action for _, action in self.sync.commits], [SET_ROLE, KEEP_ROLE])

    def test_complete_empty_projection_without_fabricated_attribute_clears_role(self):
        self.connection.modify(GROUP_A, {'member': [(MODIFY_REPLACE, [])]})
        connection = Connection(self.connection.server, user=ADMIN_DN, password='secret',
                                client_strategy=MOCK_SYNC, return_empty_attributes=False)
        connection.bind()
        recorder = RecordingConnection(connection)
        sync = GroupRoleSync(recorder)
        sync.roles[GROUP_A] = {ALICE, BOB}
        sync.roles[GROUP_B] = {CAROL}

        read = sync.sync_group(GROUP_A)
        self.assertEqual(read.state, CONFIRMED_EMPTY)
        self.assertEqual(read.source, PROJECTED_ABSENT)
        self.assertNotIn(GROUP_A, sync.roles)
        record = recorder.records[-1]
        self.assertEqual(record.request['attributes'], ['member'])
        self.assertFalse(record.request['typesOnly'])
        self.assertEqual(record.result['result'], RESULT_SUCCESS)
        self.assertEqual(record.response[0]['raw_attributes'], {})
        entry = entry_from_record(connection, record)
        self.assertEqual(entry.member.values, [])
        self.assertIsNone(entry.member.raw_values)
        self.assertIsNone(entry.entry_raw_attribute('member'))
        self.assertNotIn('member', entry.entry_raw_attributes)

        read = sync.sync_group(GROUP_B)
        self.assertEqual(read.state, MEMBERS)
        self.assertEqual(read.source, PROJECTED_VALUES)
        self.assertEqual(sync.roles[GROUP_B], {CAROL})
        self.assertEqual([action for _, action in sync.commits], [CLEAR_ROLE, SET_ROLE])
        connection.unbind()

    def test_unknown_group_does_not_affect_other_group_in_same_batch(self):
        self.sync.sync_group(GROUP_A)
        self.sync.sync_group(GROUP_B)
        self.assertEqual(self.sync.roles[GROUP_A], {ALICE, BOB})
        self.assertEqual(self.sync.roles[GROUP_B], {CAROL})

        self.assertTrue(self.connection.modify(GROUP_B, {'member': [(MODIFY_REPLACE, [CAROL, DAVE])]}))
        self.recorder.queue_response(GROUP_A, partial_response(GROUP_A, 'member;range=0-1', (ALICE, BOB)))
        reads = self.sync.sync([GROUP_A, GROUP_B])

        self.assertEqual(reads[0].state, UNKNOWN)
        self.assertEqual(reads[0].source, PARTIAL_RANGE)
        self.assertEqual(reads[1].state, MEMBERS)
        self.assertEqual(reads[1].source, PROJECTED_VALUES)
        self.assertEqual(self.sync.roles[GROUP_A], {ALICE, BOB})
        self.assertEqual(self.sync.roles[GROUP_B], {CAROL, DAVE})
        self.assertEqual(self.sync.commits[-2:], [(GROUP_A, KEEP_ROLE), (GROUP_B, SET_ROLE)])
        partial_record, normal_record = self.recorder.records[-2:]
        self.assertEqual(partial_record.dn, GROUP_A)
        self.assertEqual(partial_record.request['attributes'], ['member'])
        self.assertEqual(partial_record.response[0]['raw_attributes']['member;range=0-1'], [ALICE.encode(), BOB.encode()])
        self.assertEqual(normal_record.dn, GROUP_B)
        self.assertEqual(normal_record.request['attributes'], ['member'])
        self.assertEqual(normal_record.response[0]['raw_attributes']['member'], [CAROL.encode(), DAVE.encode()])


if __name__ == '__main__':
    unittest.main()
