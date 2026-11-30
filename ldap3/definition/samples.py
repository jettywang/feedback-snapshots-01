"""
"""

# Created on 2026.12.01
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

from ..core.server import Server
from ..protocol.schemas.edir914 import edir_9_1_4_schema, edir_9_1_4_dsa_info
from ..protocol.schemas.slapd24 import slapd_2_4_schema, slapd_2_4_dsa_info
from .promotion import build_candidate_definition

HQ_DIRECTORY = {'host': 'ldap-hq.example.internal', 'port': 389, 'display_name': 'corp-schema'}
BRANCH_DIRECTORY = {'host': 'ldap-branch.example.internal', 'port': 389, 'display_name': 'corp-schema'}

# Both directories publish the same display names ('corp-schema', 'corpAccessTier' and
# 'corpAccessProfile') but with different meanings. A candidate must never be selected by
# those display names alone.

HQ_TIER_ATTRIBUTE = "( 1.3.6.1.4.1.55555.1.10 NAME 'corpAccessTier' DESC 'HQ access tier label' " \
                    "EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch " \
                    "SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )"
HQ_SCOPE_ATTRIBUTE = "( 1.3.6.1.4.1.55555.1.12 NAME 'corpAccessScope' DESC 'HQ access scope label' " \
                     "EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )"
HQ_PROFILE_CLASS = "( 1.3.6.1.4.1.55555.1.11 NAME 'corpAccessProfile' DESC 'HQ access profile' " \
                   "AUXILIARY MAY ( corpAccessTier corpAccessScope ) )"

BRANCH_TIER_ATTRIBUTE = "( 1.3.6.1.4.1.55555.2.10 NAME 'corpAccessTier' DESC 'Branch numeric access tier' " \
                        "EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )"
BRANCH_PROFILE_CLASS = "( 1.3.6.1.4.1.55555.2.11 NAME 'corpAccessProfile' DESC 'Branch access profile' " \
                       "AUXILIARY MAY corpAccessTier )"

HQ_EVIDENCE = {
    'dn': 'cn=alice,ou=people,o=test',
    'attribute': 'corpAccessTier',
    'values': [b'gold'],
}

BRANCH_EVIDENCE = {
    'dn': 'cn=bob,ou=people,o=test',
    'attribute': 'corpAccessTier',
    'values': [b'7'],
}


def _from_bundled(bundled_schema, bundled_info, host, schema_entry, create_timestamp, modify_timestamp,
                  attribute_definitions, object_class_definitions, port=None):
    schema, info = build_candidate_definition(bundled_schema,
                                              schema_entry=schema_entry,
                                              create_timestamp=create_timestamp,
                                              modify_timestamp=modify_timestamp,
                                              attribute_definitions=attribute_definitions,
                                              object_class_definitions=object_class_definitions,
                                              bundled_info=bundled_info)
    return Server.from_definition(host, info, schema, port=port)


def headquarters_current_server():
    """OpenLDAP sample, current HQ schema with the string-valued HQ access tier."""
    return _from_bundled(slapd_2_4_schema, slapd_2_4_dsa_info,
                         HQ_DIRECTORY['host'], 'cn=corp-schema', '20260101090000Z', '20260101120000Z',
                         [HQ_TIER_ATTRIBUTE, HQ_SCOPE_ATTRIBUTE], [HQ_PROFILE_CLASS], port=HQ_DIRECTORY['port'])


def headquarters_candidate_server():
    """Next HQ schema: adds the HQ access scope attribute and keeps the tier string-valued."""
    schema, info = headquarters_candidate_definition()
    return Server.from_definition(HQ_DIRECTORY['host'], info, schema, port=HQ_DIRECTORY['port'])


def headquarters_candidate_definition():
    """Candidate for HQ: same display names, new modify timestamp and a new scope attribute."""
    schema, info = build_candidate_definition(slapd_2_4_schema,
                                              schema_entry='cn=corp-schema',
                                              create_timestamp='20260101090000Z',
                                              modify_timestamp='20261201100000Z',
                                              attribute_definitions=[HQ_TIER_ATTRIBUTE, HQ_SCOPE_ATTRIBUTE],
                                              object_class_definitions=[HQ_PROFILE_CLASS],
                                              bundled_info=slapd_2_4_dsa_info)
    return schema, info


def branch_current_server():
    """eDirectory sample at the branch, same display names but numeric tier."""
    return _from_bundled(edir_9_1_4_schema, edir_9_1_4_dsa_info,
                         BRANCH_DIRECTORY['host'], 'cn=corp-schema', '20260101090000Z', '20260101120000Z',
                         [BRANCH_TIER_ATTRIBUTE], [BRANCH_PROFILE_CLASS], port=BRANCH_DIRECTORY['port'])


def branch_candidate_definition():
    """Candidate for the branch: same display names, numeric tier and a newer timestamp."""
    schema, info = build_candidate_definition(edir_9_1_4_schema,
                                              schema_entry='cn=corp-schema',
                                              create_timestamp='20260101090000Z',
                                              modify_timestamp='20261201103000Z',
                                              attribute_definitions=[BRANCH_TIER_ATTRIBUTE],
                                              object_class_definitions=[BRANCH_PROFILE_CLASS],
                                              bundled_info=edir_9_1_4_dsa_info)
    return schema, info


def branch_candidate_server():
    schema, info = branch_candidate_definition()
    return Server.from_definition(BRANCH_DIRECTORY['host'], info, schema, port=BRANCH_DIRECTORY['port'])


# aliases kept readable for drills
headquarters_server = headquarters_current_server
branch_server = branch_current_server
headquarters_candidate = headquarters_candidate_server
branch_candidate = branch_candidate_server
