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

from copy import deepcopy

from .. import STRING_TYPES, SEQUENCE_TYPES
from ..core.exceptions import LDAPExportAuthorizationDeniedError, LDAPDefinitionError

# export purposes (the use the caller has already confirmed)
EXPORT_VIEW = 'view'
EXPORT_SUMMARIZE = 'summarize'
ALL_EXPORT_PURPOSES = (EXPORT_VIEW, EXPORT_SUMMARIZE)

# export entry points
EXPORT_JSON = 'json'
EXPORT_LDIF = 'ldif'
EXPORT_FILE = 'file'
ALL_EXPORT_FORMATS = (EXPORT_JSON, EXPORT_LDIF, EXPORT_FILE)

# synthetic attribute returned by a summarize export
EXPORT_MEMBERSHIP_COUNT = 'memberCount'

# attributes inspected, in order, when computing a membership count
DEFAULT_MEMBERSHIP_ATTRIBUTES = ('member', 'uniqueMember', 'memberUid')

_PURPOSE_ALIASES = {'read': EXPORT_VIEW,
                    'look': EXPORT_VIEW,
                    'count': EXPORT_SUMMARIZE,
                    'aggregate': EXPORT_SUMMARIZE,
                    'summary': EXPORT_SUMMARIZE,
                    'members': EXPORT_SUMMARIZE}


def normalize_purpose(purpose):
    if purpose is None:
        return None
    if not isinstance(purpose, STRING_TYPES):
        raise LDAPDefinitionError('invalid export purpose ' + str(purpose))
    purpose = purpose.strip().lower()
    purpose = _PURPOSE_ALIASES.get(purpose, purpose)
    if purpose not in ALL_EXPORT_PURPOSES:
        raise LDAPDefinitionError('invalid export purpose ' + str(purpose))
    return purpose


def normalize_format(export_format):
    if export_format is None:
        return None
    if not isinstance(export_format, STRING_TYPES):
        raise LDAPDefinitionError('invalid export format ' + str(export_format))
    export_format = export_format.strip().lower()
    if export_format not in ALL_EXPORT_FORMATS:
        raise LDAPDefinitionError('invalid export format ' + str(export_format))
    return export_format


def _normalize_purposes(purposes):
    if purposes is None:
        return set()
    if isinstance(purposes, STRING_TYPES):
        purposes = [purposes]
    if not isinstance(purposes, SEQUENCE_TYPES):
        raise LDAPDefinitionError('invalid export purposes ' + str(purposes))
    return set(normalize_purpose(purpose) for purpose in purposes if purpose is not None)


def _normalize_formats(formats):
    if formats is None:
        return set(ALL_EXPORT_FORMATS)
    if isinstance(formats, STRING_TYPES):
        formats = [formats]
    if not isinstance(formats, SEQUENCE_TYPES):
        raise LDAPDefinitionError('invalid export formats ' + str(formats))
    return set(normalize_format(export_format) for export_format in formats if export_format is not None)


def _normalize_attributes(attributes):
    if attributes is None:
        return None
    if isinstance(attributes, STRING_TYPES):
        attributes = [attributes]
    if not isinstance(attributes, SEQUENCE_TYPES):
        raise LDAPDefinitionError('invalid attribute list ' + str(attributes))
    normalized = set()
    for attribute in attributes:
        if not isinstance(attribute, STRING_TYPES):
            raise LDAPDefinitionError('invalid attribute ' + str(attribute))
        normalized.add(attribute_name(attribute))
    return normalized


def attribute_name(attribute):
    """Normalized attribute name, ignoring transfer options and case."""
    return attribute.split(';')[0].strip().lower() if isinstance(attribute, STRING_TYPES) else attribute


class ExportGrant(object):
    """A single export delegation.

    ``purposes`` are the purposes granted (``EXPORT_VIEW`` to emit the fields
    of the response, ``EXPORT_SUMMARIZE`` to emit only a membership count).
    ``formats`` limits the entry points covered by the grant; when omitted the
    grant covers JSON, LDIF and file output. ``attributes`` limits the
    attributes a view grant may emit; ``None`` means every attribute.
    """

    def __init__(self,
                 purposes=None,
                 formats=None,
                 attributes=None,
                 membership_attribute=None,
                 name=None,
                 scopes=None):
        if purposes is None:
            purposes = scopes
        elif scopes is not None:
            if isinstance(scopes, STRING_TYPES):
                scopes = [scopes]
            if isinstance(purposes, STRING_TYPES):
                purposes = [purposes]
            purposes = list(purposes) + [scope for scope in scopes if scope not in purposes]
        self.purposes = _normalize_purposes(purposes)
        self.formats = _normalize_formats(formats)
        self.attributes = _normalize_attributes(attributes)
        self.membership_attribute = membership_attribute
        self.name = name

    @property
    def scopes(self):
        return set(self.purposes)

    def allows_purpose(self, purpose):
        return purpose in self.purposes

    def allows_format(self, purpose, export_format):
        return self.allows_purpose(purpose) and export_format in self.formats

    def allows_attribute(self, purpose, attribute):
        if not self.allows_purpose(purpose):
            return False
        if purpose != EXPORT_VIEW:
            return True
        return self.attributes is None or attribute_name(attribute) in self.attributes

    def __repr__(self):
        return 'ExportGrant(name=%r, purposes=%r, formats=%r, attributes=%r)' % (
            self.name, sorted(self.purposes), sorted(self.formats), self.attributes)

    __str__ = __repr__


class ExportAuthorization(object):
    """Export permissions for one caller.

    Read authorization (being allowed to run a search and receive its full
    response) is deliberately independent from export authorization. A caller
    that can read an entry still needs an :class:`ExportGrant` covering the
    export entry point and purpose it is using.
    """

    def __init__(self, grants=None, membership_attribute=None):
        self._grants = []
        self.membership_attribute = membership_attribute
        if grants is not None:
            if isinstance(grants, (ExportGrant, dict, STRING_TYPES)):
                grants = [grants]
            elif not isinstance(grants, SEQUENCE_TYPES):
                raise LDAPDefinitionError('invalid export grants ' + str(grants))
            for grant in grants:
                self.add_grant(grant)

    def add_grant(self, grant):
        if not isinstance(grant, ExportGrant):
            if isinstance(grant, dict):
                grant = ExportGrant(**grant)
            else:
                grant = ExportGrant(grant)
        self._grants.append(grant)
        return grant

    grant = add_grant

    @property
    def grants(self):
        return list(self._grants)

    def can(self, purpose, export_format):
        purpose = normalize_purpose(purpose)
        export_format = normalize_format(export_format)
        return any(grant.allows_format(purpose, export_format) for grant in self._grants)

    def covers(self, purpose, export_format, attributes=None):
        purpose = normalize_purpose(purpose)
        export_format = normalize_format(export_format)
        attributes = _normalize_attributes(attributes)
        for grant in self._grants:
            if not grant.allows_format(purpose, export_format):
                continue
            if attributes is None or all(grant.allows_attribute(purpose, attribute) for attribute in attributes):
                return True
        return False

    def require(self, purpose, export_format, attributes=None):
        if not self.covers(purpose, export_format, attributes):
            raise LDAPExportAuthorizationDeniedError(
                'export authorization denied for purpose <%s> and format <%s>' % (
                    normalize_purpose(purpose), normalize_format(export_format)))
        return True

    def allowed_attributes(self, export_format, requested=None):
        """Attributes a view grant may emit.

        Returns ``None`` when the grant is unrestricted, otherwise a set of
        normalized attribute names (restricted to ``requested`` when given).
        """
        export_format = normalize_format(export_format)
        view_grants = [grant for grant in self._grants if grant.allows_format(EXPORT_VIEW, export_format)]
        if not view_grants:
            return set()
        requested = _normalize_attributes(requested)
        if any(grant.attributes is None for grant in view_grants):
            return None if requested is None else set(requested)
        allowed = set()
        for grant in view_grants:
            allowed.update(grant.attributes)
        return allowed if requested is None else allowed & requested

    def __repr__(self):
        return 'ExportAuthorization(grants=%r)' % self._grants

    __str__ = __repr__


def _lookup(attributes, name):
    if not attributes:
        return None
    name = attribute_name(name)
    for key in attributes:
        if attribute_name(key) == name:
            return attributes[key]
    return None


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, SEQUENCE_TYPES):
        return list(value)
    return [value]


def response_entry_attributes(entry):
    """Names of the attributes present in a search response entry."""
    names = []
    for source in ('attributes', 'raw_attributes'):
        attributes = entry.get(source)
        if attributes:
            for name in attributes:
                if name not in names:
                    names.append(name)
    return names


class ExportSession(object):
    """Effective export decision for one call to an export entry point."""

    def __init__(self, authorization, export_format, purpose=None, membership_attribute=None):
        if not isinstance(authorization, ExportAuthorization):
            if isinstance(authorization, dict) and 'grants' in authorization:
                authorization = ExportAuthorization(**authorization)
            else:
                authorization = ExportAuthorization(authorization)
        self.authorization = authorization
        self.export_format = normalize_format(export_format)
        self.purpose = normalize_purpose(purpose)
        self.membership_attribute = membership_attribute or authorization.membership_attribute

    def can_view(self):
        return self.authorization.can(EXPORT_VIEW, self.export_format)

    def can_summarize(self):
        return self.authorization.can(EXPORT_SUMMARIZE, self.export_format)

    def effective_purpose(self):
        if self.purpose is not None:
            self.authorization.require(self.purpose, self.export_format)
            return self.purpose
        if self.can_view():
            return EXPORT_VIEW
        if self.can_summarize():
            return EXPORT_SUMMARIZE
        raise LDAPExportAuthorizationDeniedError(
            'no export authorization for format <%s>' % self.export_format)

    def allowed_attributes(self, requested=None):
        if self.effective_purpose() != EXPORT_VIEW:
            return {EXPORT_MEMBERSHIP_COUNT.lower()}
        return self.authorization.allowed_attributes(self.export_format, requested)

    def membership_count(self, entry):
        candidates = []
        if self.membership_attribute:
            candidates.append(self.membership_attribute)
        candidates.extend(DEFAULT_MEMBERSHIP_ATTRIBUTES)
        for name in candidates:
            for source in ('attributes', 'raw_attributes'):
                values = _lookup(entry.get(source), name)
                if values is not None:
                    values = _as_list(values)
                    if values:
                        return len(values)
        return 0

    def summarize_entry(self, entry):
        count = self.membership_count(entry)
        summary = {'type': entry.get('type', 'searchResEntry'),
                   'dn': entry.get('dn', ''),
                   'attributes': {EXPORT_MEMBERSHIP_COUNT: [count]},
                   'raw_attributes': {EXPORT_MEMBERSHIP_COUNT: [str(count).encode('utf-8')]}}
        if 'raw_dn' in entry:
            summary['raw_dn'] = entry['raw_dn']
        return summary

    def project_entry(self, entry, requested=None):
        """Export-safe copy of a single search response entry."""
        if not isinstance(entry, dict):
            raise LDAPDefinitionError('a search response entry must be a dict')
        if entry.get('type') != 'searchResEntry':
            return dict(entry)
        purpose = self.effective_purpose()
        if purpose == EXPORT_SUMMARIZE:
            if requested is not None:
                self.authorization.require(EXPORT_VIEW, self.export_format, requested)
            return self.summarize_entry(entry)
        if requested is not None:
            # an explicitly requested attribute set must be fully authorized
            self.authorization.require(EXPORT_VIEW, self.export_format, requested)
        allowed = self.authorization.allowed_attributes(self.export_format, requested)
        if allowed is None:
            return dict(entry)
        projected = dict(entry)
        for source in ('attributes', 'raw_attributes'):
            original = entry.get(source)
            if original is not None:
                projected[source] = dict((name, deepcopy(value)) for name, value in original.items()
                                         if attribute_name(name) in allowed)
        return projected

    def project(self, response, attributes=None):
        """Export-safe copy of a search response; the input is never modified."""
        if not isinstance(response, SEQUENCE_TYPES):
            raise LDAPDefinitionError('a sequence of search response entries is required')
        return [self.project_entry(entry, attributes) for entry in response]


def resolve_session(authorization, export_format, purpose=None, membership_attribute=None):
    """Build an :class:`ExportSession` or return ``None`` when no export
    authorization is configured (preserving the historical behaviour)."""
    if authorization is None:
        if purpose is not None:
            raise LDAPExportAuthorizationDeniedError('no export authorization configured')
        return None
    return ExportSession(authorization, export_format, purpose, membership_attribute)


__all__ = ['EXPORT_VIEW', 'EXPORT_SUMMARIZE', 'ALL_EXPORT_PURPOSES',
           'EXPORT_JSON', 'EXPORT_LDIF', 'EXPORT_FILE', 'ALL_EXPORT_FORMATS',
           'EXPORT_MEMBERSHIP_COUNT', 'DEFAULT_MEMBERSHIP_ATTRIBUTES',
           'ExportGrant', 'ExportAuthorization', 'ExportSession',
           'normalize_purpose', 'normalize_format', 'attribute_name',
           'response_entry_attributes', 'resolve_session']

