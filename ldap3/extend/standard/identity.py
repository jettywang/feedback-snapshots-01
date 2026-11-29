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

# implements the authorization identity verification on top of RFC4532 (Who Am I?)
from ...core.exceptions import LDAPException
from ...core.results import RESULT_SUCCESS
from ...utils.conv import to_unicode
from ...utils.dn import parse_dn

# OID of the RFC4532 "Who Am I?" extended operation
WHO_AM_I_OID = '1.3.6.1.4.1.4203.1.11.3'

# verification states returned by verify_authorization_identity()
# the caller decides how much each piece of evidence is worth
IDENTITY_MATCHED = 'matched'
IDENTITY_ANONYMOUS = 'anonymous'
IDENTITY_MISMATCH = 'mismatch'
IDENTITY_UNAVAILABLE = 'unavailable'
IDENTITY_UNBOUND = 'unbound'


def _normalize_identity(identity):
    """Normalize an authorization identity for comparison.

    DNs are compared case-insensitively (attribute types and values), ignoring
    surrounding whitespace. Values that are not parseable DNs fall back to a
    plain case-insensitive comparison so that non-DN authzids still match.
    """
    if identity is None:
        return None
    identity = identity.strip()
    try:
        return tuple((attribute_type.lower(), attribute_value.lower())
                     for attribute_type, attribute_value, _ in parse_dn(identity, escape=True, strip=True))
    except Exception:
        return identity.lower()


def _request_who_am_i(connection, controls):
    """Issue the raw RFC4532 Who Am I? operation and return its result dict.

    Using the low-level extended operation (instead of the WhoAmI wrapper)
    keeps access to the LDAP result code in both synchronous and asynchronous
    strategies, so an anonymous empty authzid can be told apart from a
    service that does not provide the capability.
    """
    response = connection.extended(WHO_AM_I_OID, None, controls)
    if connection.strategy.sync:
        return connection.result
    _, result = connection.get_response(response)
    return result


def verify_authorization_identity(connection, claimed_user=None, controls=None):
    """Verify the authorization identity of the currently bound session.

    The username passed at bind time is only a claim. This method gathers
    evidence by issuing the RFC4532 "Who Am I?" extended operation and uses it
    together with the current bind state of the connection. The caller keeps
    the decision on how strict the verification must be through the returned
    state.

    :param connection: a bound Connection object
    :param claimed_user: the identity the caller expects (the bind username).
        When provided it is compared against the server-reported authzid; when
        omitted only the bind/anonymous/unavailable evidence is returned.
    :param controls: optional LDAP controls sent with the extended operation
    :return: a tuple ``(state, authzid)`` where ``state`` is one of
        ``IDENTITY_MATCHED``, ``IDENTITY_ANONYMOUS``, ``IDENTITY_MISMATCH``,
        ``IDENTITY_UNAVAILABLE`` or ``IDENTITY_UNBOUND`` and ``authzid`` is
        the authorization identity reported by the server (``None`` when no
        evidence could be collected).

    States map to the actions a caller can take:
        * ``IDENTITY_MATCHED`` - server evidence confirms the claimed identity
        * ``IDENTITY_ANONYMOUS`` - the server returned an anonymous identity
        * ``IDENTITY_MISMATCH`` - server evidence contradicts the claim
        * ``IDENTITY_UNAVAILABLE`` - the server does not provide Who Am I
        * ``IDENTITY_UNBOUND`` - no bound session, the evidence is not valid
    """
    if not connection.bound:
        # once unbound the previous evidence is no longer valid (RFC4511 4.3)
        return IDENTITY_UNBOUND, None

    try:
        result = _request_who_am_i(connection, controls)
    except LDAPException:
        # the service does not expose the Who Am I capability (or refuses it)
        return IDENTITY_UNAVAILABLE, None

    if not result or result.get('result') != RESULT_SUCCESS:
        # a non-success result (e.g. unwillingToPerform) means the capability
        # is not provided; distinct from an anonymous success with empty value
        return IDENTITY_UNAVAILABLE, None

    authzid = to_unicode(result.get('responseValue')) if result.get('responseValue') else None

    # RFC4532 returns an empty authorization identity for an anonymous session
    if not authzid:
        return IDENTITY_ANONYMOUS, authzid

    if claimed_user is None:
        # no claim to check, the authenticated session is the only evidence
        return IDENTITY_MATCHED, authzid

    if _normalize_identity(authzid) == _normalize_identity(claimed_user):
        return IDENTITY_MATCHED, authzid

    return IDENTITY_MISMATCH, authzid

