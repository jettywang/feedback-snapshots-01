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

from ldap3 import Server, Connection, MOCK_SYNC, MOCK_ASYNC
from ldap3.protocol.rfc4512 import SchemaInfo, DsaInfo
from ldap3.protocol.schemas.edir914 import edir_9_1_4_dsa_info, edir_9_1_4_schema
from ldap3.extend.standard.identity import verify_authorization_identity, IDENTITY_MATCHED, IDENTITY_ANONYMOUS, \
    IDENTITY_MISMATCH, IDENTITY_UNAVAILABLE, IDENTITY_UNBOUND

WHO_AM_I_OID = '1.3.6.1.4.1.4203.1.11.3'
USER_DN = 'cn=user1,ou=test,o=lab'
USER_PASSWORD = 'test1'


def build_server(with_who_am_i):
    schema = SchemaInfo.from_json(edir_9_1_4_schema)
    info = DsaInfo.from_json(edir_9_1_4_dsa_info, schema)
    if with_who_am_i:
        info.supported_extensions = list(info.supported_extensions) + [(WHO_AM_I_OID, 'Who am I', 'RFC4532')]
    return Server.from_definition('MockWhoAmIServer', info, schema)


def build_connection(server, strategy=MOCK_SYNC, user=USER_DN, raise_exceptions=False):
    connection = Connection(server,
                            user=user,
                            password=USER_PASSWORD if user else None,
                            client_strategy=strategy,
                            check_names=False,
                            raise_exceptions=raise_exceptions)
    if user:
        connection.strategy.add_entry(USER_DN, {'userPassword': USER_PASSWORD})
    return connection


class TestMockWhoAmI(unittest.TestCase):
    def test_matched_identity_is_evidence_for_claim(self):
        connection = build_connection(build_server(True))
        connection.bind()
        state, authzid = connection.extend.standard.verify_identity(USER_DN)
        self.assertEqual(IDENTITY_MATCHED, state)
        self.assertEqual(USER_DN, authzid)
        connection.unbind()

    def test_claim_is_compared_case_insensitively(self):
        connection = build_connection(build_server(True))
        connection.bind()
        state, authzid = connection.extend.standard.verify_identity(' CN=User1 , OU=Test , O=Lab ')
        self.assertEqual(IDENTITY_MATCHED, state)
        self.assertEqual(USER_DN, authzid)
        connection.unbind()

    def test_no_claim_returns_authenticated_session_evidence(self):
        connection = build_connection(build_server(True))
        connection.bind()
        state, authzid = connection.extend.standard.verify_identity()
        self.assertEqual(IDENTITY_MATCHED, state)
        self.assertEqual(USER_DN, authzid)
        connection.unbind()

    def test_mismatch_distinct_from_anonymous_and_unavailable(self):
        connection = build_connection(build_server(True))
        connection.bind()
        state, authzid = connection.extend.standard.verify_identity('cn=someone-else,o=lab')
        self.assertEqual(IDENTITY_MISMATCH, state)
        self.assertEqual(USER_DN, authzid)
        connection.unbind()

    def test_anonymous_session_returns_anonymous_state(self):
        connection = build_connection(build_server(True), user=None, raise_exceptions=True)
        connection.bind()
        # RFC4532 anonymous evidence is an empty authorization identity
        self.assertFalse(connection.extend.standard.who_am_i())
        state, authzid = connection.extend.standard.verify_identity()
        self.assertEqual(IDENTITY_ANONYMOUS, state)
        self.assertFalse(authzid)
        connection.unbind()

    def test_extension_unavailable_when_raise_exceptions_enabled(self):
        connection = build_connection(build_server(False), raise_exceptions=True)
        connection.bind()
        state, authzid = connection.extend.standard.verify_identity(USER_DN)
        self.assertEqual(IDENTITY_UNAVAILABLE, state)
        self.assertIsNone(authzid)
        connection.unbind()

    def test_extension_unavailable_when_raise_exceptions_disabled(self):
        connection = build_connection(build_server(False), raise_exceptions=False)
        connection.bind()
        state, authzid = connection.extend.standard.verify_identity(USER_DN)
        self.assertEqual(IDENTITY_UNAVAILABLE, state)
        self.assertIsNone(authzid)
        connection.unbind()

    def test_unbound_session_evidence_is_expired(self):
        connection = build_connection(build_server(True))
        connection.bind()
        connection.unbind()
        self.assertFalse(connection.bound)
        state, authzid = connection.extend.standard.verify_identity(USER_DN)
        self.assertEqual(IDENTITY_UNBOUND, state)
        self.assertIsNone(authzid)

    def test_module_level_helper_matches_container_method(self):
        connection = build_connection(build_server(True))
        connection.bind()
        self.assertEqual(verify_authorization_identity(connection, USER_DN),
                         connection.extend.standard.verify_identity(USER_DN))
        connection.unbind()

    def test_states_are_distinct_and_actionable(self):
        states = {IDENTITY_MATCHED, IDENTITY_ANONYMOUS, IDENTITY_MISMATCH, IDENTITY_UNAVAILABLE, IDENTITY_UNBOUND}
        self.assertEqual(5, len(states))
        # each state maps to a normal caller action (a member of this set)
        actionable = {
            IDENTITY_MATCHED: lambda: 'proceed',
            IDENTITY_ANONYMOUS: lambda: 'reject-or-bind',
            IDENTITY_MISMATCH: lambda: 'abort',
            IDENTITY_UNAVAILABLE: lambda: 'fallback',
            IDENTITY_UNBOUND: lambda: 'rebind',
        }
        for state in states:
            self.assertTrue(callable(actionable[state]))


class TestMockWhoAmIAsync(unittest.TestCase):
    def test_async_matched_and_unbound_states(self):
        connection = build_connection(build_server(True), strategy=MOCK_ASYNC)
        connection.bind()
        state, authzid = connection.extend.standard.verify_identity(USER_DN)
        self.assertEqual(IDENTITY_MATCHED, state)
        self.assertEqual(USER_DN, authzid)
        connection.unbind()
        state, authzid = connection.extend.standard.verify_identity(USER_DN)
        self.assertEqual(IDENTITY_UNBOUND, state)
        self.assertIsNone(authzid)

    def test_async_anonymous_state(self):
        connection = build_connection(build_server(True), strategy=MOCK_ASYNC, user=None, raise_exceptions=True)
        connection.bind()
        state, authzid = connection.extend.standard.verify_identity()
        self.assertEqual(IDENTITY_ANONYMOUS, state)
        self.assertFalse(authzid)
        connection.unbind()

    def test_async_extension_unavailable(self):
        connection = build_connection(build_server(False), strategy=MOCK_ASYNC, raise_exceptions=True)
        connection.bind()
        state, authzid = connection.extend.standard.verify_identity(USER_DN)
        self.assertEqual(IDENTITY_UNAVAILABLE, state)
        self.assertIsNone(authzid)
        connection.unbind()


if __name__ == '__main__':
    unittest.main()
