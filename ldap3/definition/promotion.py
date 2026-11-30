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

import hashlib
import json

from .. import SEQUENCE_TYPES, STRING_TYPES
from ..core.server import Server
from ..core.exceptions import LDAPDefinitionError, LDAPDefinitionIdentityError, LDAPDefinitionNotApprovedError, \
    LDAPDefinitionActiveError, LDAPDefinitionEvidenceError
from ..protocol.formatters.standard import find_attribute_validator, format_attribute_values
from ..protocol.rfc4512 import SchemaInfo, DsaInfo
from ..utils.conv import to_unicode, to_raw

SCHEMA_DEFINITION_KEYS = (
    'attributeTypes',
    'objectClasses',
    'matchingRules',
    'matchingRuleUse',
    'ldapSyntaxes',
    'dITContentRules',
    'dITStructureRules',
    'nameForms',
)

INFO_DEFINITION_KEYS = (
    'namingContexts',
    'vendorName',
    'vendorVersion',
    'supportedLDAPVersion',
    # stable DSE attributes that identify the actual directory instance
    'dsaName',
    'dsServiceName',
    'serverName',
    'dnsHostName',
    'defaultNamingContext',
    'rootDomainNamingContext',
    'schemaNamingContext',
    'configurationNamingContext',
    'directoryTreeName',
)

INFO_ATTRIBUTE_ALIASES = {
    'namingContexts': 'naming_contexts',
    'vendorName': 'vendor_name',
    'vendorVersion': 'vendor_version',
    'supportedLDAPVersion': 'supported_ldap_versions',
}


def _text_value(value):
    if isinstance(value, bytes):
        return to_unicode(value, from_server=True)
    if value is None:
        return None
    return str(value)


def _text_list(value):
    if value is None:
        return []
    if isinstance(value, (bytes, bytearray)) or isinstance(value, STRING_TYPES):
        return [_text_value(value)]
    if isinstance(value, SEQUENCE_TYPES):
        return [_text_value(element) for element in value if element is not None]
    return [_text_value(value)]


def _canonical_json(payload):
    return json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


class DirectoryKey(object):
    """Identity of the actual directory a definition is bound to.

    A display name (for example ``cn=corp-schema`` or the short name of a
    schema element) is never used as an identity: two directories can expose
    the same display name while being different directories.
    """

    def __init__(self, host, port):
        host = _text_value(host).strip().lower() if host is not None else ''
        if not host:
            raise LDAPDefinitionIdentityError('directory host is mandatory')
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise LDAPDefinitionIdentityError('directory port must be an integer')
        if port < 1 or port > 65535:
            raise LDAPDefinitionIdentityError('directory port out of range')
        self.host = host
        self.port = port

    @property
    def as_string(self):
        return self.host + ':' + str(self.port)

    def to_dict(self):
        return {'host': self.host, 'port': self.port}

    def __eq__(self, other):
        return isinstance(other, DirectoryKey) and self.host == other.host and self.port == other.port

    def __ne__(self, other):
        return not self == other

    def __hash__(self):
        return hash((self.host, self.port))

    def __repr__(self):
        return 'DirectoryKey(' + self.as_string + ')'


def _validate_definition(server):
    schema = getattr(server, 'schema', None)
    info = getattr(server, 'info', None)
    if not schema or not isinstance(schema, SchemaInfo) or not schema.is_valid():
        raise LDAPDefinitionError('server has no valid schema definition')
    if not info or not isinstance(info, DsaInfo):
        raise LDAPDefinitionError('server has no valid DSA info definition')
    return schema, info


def definition_fingerprint(schema, info, directory):
    """Digest that binds a definition to a directory and a schema version.

    The fingerprint covers directory identity, schema metadata and the raw
    schema definitions. It deliberately does not cover display names alone:
    a definition copied from another directory keeps the same display names
    but changes the fingerprint.
    """
    if not isinstance(directory, DirectoryKey):
        directory = DirectoryKey(directory.host, directory.port)
    payload = {
        'directory': directory.to_dict(),
        'schema_entry': _text_value(schema.schema_entry),
        'create_timestamp': _text_list(getattr(schema, 'create_time_stamp', None)),
        'modify_timestamp': _text_list(getattr(schema, 'modify_time_stamp', None)),
        'definitions': {},
        'info': {},
    }
    for key in SCHEMA_DEFINITION_KEYS:
        payload['definitions'][key] = _text_list(schema.raw.get(key))
    for key in INFO_DEFINITION_KEYS:
        alias = INFO_ATTRIBUTE_ALIASES.get(key)
        value = getattr(info, alias, None) if alias else None
        if value is None:
            value = info.raw.get(key)
        if value is not None:
            payload['info'][key] = _text_list(value)
    return hashlib.sha256(_canonical_json(payload).encode('utf-8')).hexdigest()


class DefinitionVersion(object):
    """A schema/info pair bound to one actual directory and one version."""

    def __init__(self, server, label=None):
        schema, info = _validate_definition(server)
        self.directory = DirectoryKey(getattr(server, 'host', None), getattr(server, 'port', None))
        self.schema = schema
        self.info = info
        self.schema_entry = _text_value(schema.schema_entry)
        self.modify_timestamp = _text_list(schema.modify_time_stamp)
        self.create_timestamp = _text_list(schema.create_time_stamp)
        self.label = _text_value(label) if label is not None else self._default_label()
        if not self.label or not self.label.strip():
            raise LDAPDefinitionError('definition version label is mandatory')
        self.fingerprint = definition_fingerprint(schema, info, self.directory)

    def _default_label(self):
        timestamp = ''.join(self.modify_timestamp) if self.modify_timestamp else 'unversioned'
        return (self.schema_entry or 'schema') + '@' + timestamp

    def attribute_identity(self, attribute_name):
        attribute_type = self.schema.attribute_types[attribute_name] if self.schema.attribute_types else None
        if not attribute_type:
            return None
        return {'name': attribute_name, 'oid': attribute_type.oid, 'syntax': attribute_type.syntax,
                'single_value': attribute_type.single_value}

    def object_class_identity(self, object_class_name):
        object_class = self.schema.object_classes[object_class_name] if self.schema.object_classes else None
        if not object_class:
            return None
        return {'name': object_class_name, 'oid': object_class.oid, 'kind': getattr(object_class, 'kind', None)}

    def verify_server(self, server):
        """Return the reasons why a live server is not this version's directory."""
        reasons = []
        try:
            directory = DirectoryKey(getattr(server, 'host', None), getattr(server, 'port', None))
        except LDAPDefinitionIdentityError as error:
            return [str(error)]
        if directory != self.directory:
            reasons.append('definition is bound to ' + self.directory.as_string + ' but server is ' + directory.as_string)
        try:
            schema, info = _validate_definition(server)
        except LDAPDefinitionError as error:
            return reasons + [str(error)]
        if definition_fingerprint(schema, info, directory) != self.fingerprint:
            reasons.append('server definition fingerprint does not match version ' + self.label)
        return reasons

    def matches_server(self, server):
        """True when the presented server rebuilds to exactly this version.

        The comparison uses the server's own schema/info, so a live server
        that already fetched a newer schema does not match this version.
        """
        return not self.verify_server(server)

    @classmethod
    def from_bundled(cls, bundled_schema, bundled_info, host, port=389, label=None, **candidate_options):
        """Build a version directly from a bundled schema JSON sample."""
        schema, info = build_candidate_definition(bundled_schema, bundled_info=bundled_info, **candidate_options)
        if info is None:
            raise LDAPDefinitionError('bundled_info is required to build a definition version')
        return cls(Server.from_definition(host, info, schema, port=port), label=label)

    def to_definition(self, host=None, port=None):
        """Return a Server built with Server.from_definition() for this version."""
        return Server.from_definition(host or self.directory.host, self.info, self.schema,
                                      port=port or self.directory.port)

    def to_dict(self, include_fingerprint=True):
        result = {
            'label': self.label,
            'directory': self.directory.to_dict(),
            'schema_entry': self.schema_entry,
            'modify_timestamp': self.modify_timestamp,
            'create_timestamp': self.create_timestamp,
        }
        if include_fingerprint:
            result['fingerprint'] = self.fingerprint
        return result

    def __repr__(self):
        return 'DefinitionVersion(' + repr(self.label) + ' @ ' + self.directory.as_string + ', ' + \
               self.fingerprint[:16] + ')'


class ApprovalRecord(object):
    """Tamper-evident approval for one candidate version of one directory.

    The seal covers the approval identifiers, the directory identity and the
    candidate fingerprint. An approval copied from another directory (even
    when both directories share the same display name) does not verify.
    """

    def __init__(self, directory, definition_fingerprint, definition_label, approval_id, approved_by, approved_at,
                 note=None, seal=None):
        if not isinstance(directory, DirectoryKey):
            raise LDAPDefinitionIdentityError('approval directory must be a DirectoryKey')
        self.directory = directory
        self.definition_fingerprint = definition_fingerprint
        self.definition_label = definition_label
        self.approval_id = _text_value(approval_id)
        self.approved_by = _text_value(approved_by)
        self.approved_at = _text_value(approved_at)
        self.note = _text_value(note)
        if not self.approval_id or not self.approved_by or not self.approved_at:
            raise LDAPDefinitionNotApprovedError('approval id, approver and approval time are mandatory')
        self.seal = seal if seal is not None else self._compute_seal()

    @classmethod
    def for_version(cls, version, approval_id, approved_by, approved_at, note=None):
        return cls(version.directory, version.fingerprint, version.label, approval_id, approved_by, approved_at,
                   note=note)

    @classmethod
    def from_dict(cls, payload):
        """Reload an approval record, for example from an approval ledger."""
        if not isinstance(payload, dict) or 'directory' not in payload or 'seal' not in payload:
            raise LDAPDefinitionNotApprovedError('invalid approval record')
        return cls(DirectoryKey(payload['directory'].get('host'), payload['directory'].get('port')),
                   payload.get('definition_fingerprint'), payload.get('definition_label'),
                   payload.get('approval_id'), payload.get('approved_by'), payload.get('approved_at'),
                   note=payload.get('note'), seal=payload.get('seal'))

    def _payload(self):
        return {
            'directory': self.directory.to_dict(),
            'definition_fingerprint': self.definition_fingerprint,
            'definition_label': self.definition_label,
            'approval_id': self.approval_id,
            'approved_by': self.approved_by,
            'approved_at': self.approved_at,
            'note': self.note,
        }

    def _compute_seal(self):
        return hashlib.sha256(_canonical_json(self._payload()).encode('utf-8')).hexdigest()

    def verify_for(self, version):
        reasons = []
        if self.directory != version.directory:
            reasons.append('approval ' + self.approval_id + ' was issued for ' + self.directory.as_string +
                           ', not for ' + version.directory.as_string)
        if self.definition_fingerprint != version.fingerprint:
            reasons.append('approval ' + self.approval_id + ' covers a different candidate fingerprint')
        if self.definition_label != version.label:
            reasons.append('approval ' + self.approval_id + ' covers version ' + self.definition_label +
                           ', not ' + version.label)
        if self.seal != self._compute_seal():
            reasons.append('approval seal is invalid for approval ' + self.approval_id)
        return reasons

    def to_dict(self):
        result = self._payload()
        result['seal'] = self.seal
        return result

    def __repr__(self):
        return 'ApprovalRecord(' + repr(self.approval_id) + ' by ' + repr(self.approved_by) + ' for ' + \
               repr(self.definition_label) + ')'


class EvidenceRecord(object):
    """Raw evidence interpreted by one definition version.

    Evidence keeps the raw values and the version that accepted them, so a
    later failed update never erases the interpretation the old version
    already provided.
    """

    def __init__(self, dn, attribute, raw_values, recorded_version):
        self.dn = _text_value(dn)
        self.attribute = _text_value(attribute)
        self.raw_values = list(raw_values)
        self.recorded_version_label = recorded_version.label
        self.recorded_fingerprint = recorded_version.fingerprint
        self.recorded_directory = recorded_version.directory
        self.fingerprint = evidence_fingerprint(self)

    def to_dict(self):
        return {
            'dn': self.dn,
            'attribute': self.attribute,
            'raw_values': [_text_value(value) for value in self.raw_values],
            'recorded_version': self.recorded_version_label,
            'recorded_fingerprint': self.recorded_fingerprint,
            'fingerprint': self.fingerprint,
        }

    def __repr__(self):
        return 'EvidenceRecord(' + self.dn + ', ' + self.attribute + ', ' + self.recorded_version_label + ')'


def evidence_fingerprint(evidence):
    payload = {
        'dn': evidence.dn,
        'attribute': evidence.attribute,
        'raw_values': [_text_value(value) for value in evidence.raw_values],
        'recorded_fingerprint': evidence.recorded_fingerprint,
    }
    return hashlib.sha256(_canonical_json(payload).encode('utf-8')).hexdigest()


def evidence_identifiers(evidence):
    """Return the identifiers that tie evidence to its recording version."""
    return {
        'dn': evidence.dn,
        'attribute': evidence.attribute,
        'recorded_version': evidence.recorded_version_label,
        'recorded_fingerprint': evidence.recorded_fingerprint,
        'fingerprint': evidence.fingerprint,
    }


def interpret_evidence(version, evidence):
    """Interpret raw evidence with a version; raise if the version cannot."""
    if not isinstance(version, DefinitionVersion):
        raise LDAPDefinitionError('interpretation requires a DefinitionVersion')
    if not isinstance(evidence, EvidenceRecord):
        raise LDAPDefinitionError('interpretation requires an EvidenceRecord')
    attributes = version.schema.attribute_types
    if not attributes or evidence.attribute not in attributes:
        raise LDAPDefinitionEvidenceError('attribute ' + evidence.attribute + ' is not defined in version ' +
                                          version.label)
    validator = find_attribute_validator(version.schema, evidence.attribute, None)
    for value in evidence.raw_values:
        try:
            valid = validator(value)
        except Exception as error:
            raise LDAPDefinitionEvidenceError('value for ' + evidence.attribute + ' cannot be validated by version ' +
                                              version.label + ': ' + str(error))
        if valid is False:
            raise LDAPDefinitionEvidenceError('value ' + repr(_text_value(value)) + ' for ' + evidence.attribute +
                                              ' is not valid in version ' + version.label)
    formatted = format_attribute_values(version.schema, evidence.attribute, evidence.raw_values, None)
    if isinstance(formatted, list):
        return formatted
    return [formatted]


class CheckResult(object):
    def __init__(self, name, ok, detail):
        self.name = name
        self.ok = bool(ok)
        self.detail = _text_value(detail)

    def to_dict(self):
        return {'check': self.name, 'ok': self.ok, 'detail': self.detail}

    def __repr__(self):
        return ('PASS ' if self.ok else 'FAIL ') + self.name + ': ' + self.detail


class PrecheckReport(object):
    """Result of prechecking one candidate against one directory."""

    def __init__(self, directory, candidate, current, last_applied, approval, checks):
        self.directory = directory
        self.candidate = candidate
        self.current = current
        self.last_applied = last_applied
        self.approval = approval
        self.checks = list(checks)

    @property
    def can_apply(self):
        return all(check.ok for check in self.checks)

    @property
    def reasons(self):
        return [check.detail for check in self.checks if not check.ok]

    @property
    def approved(self):
        return self.approval is not None and not self.approval.verify_for(self.candidate)

    def to_dict(self):
        return {
            'directory': self.directory.to_dict(),
            'candidate': self.candidate.to_dict(),
            'current': self.current.to_dict() if self.current else None,
            'last_applied': self.last_applied.to_dict() if self.last_applied else None,
            'approved': self.approved,
            'can_apply': self.can_apply,
            'checks': [check.to_dict() for check in self.checks],
            'reasons': self.reasons,
        }

    def __repr__(self):
        lines = ['PrecheckReport(' + self.directory.as_string + ', ' + self.candidate.label + ', ' +
                 ('ready' if self.can_apply else 'refused') + ')']
        lines.extend(['  ' + repr(check) for check in self.checks])
        return '\n'.join(lines)


class PromotionResult(object):
    def __init__(self, applied, status, report, previous=None, current=None, reasons=None):
        self.applied = bool(applied)
        self.status = status
        self.report = report
        self.previous = previous
        self.current = current
        self.reasons = list(reasons) if reasons else []

    def to_dict(self):
        return {
            'applied': self.applied,
            'status': self.status,
            'reasons': self.reasons,
            'previous': self.previous.to_dict() if self.previous else None,
            'current': self.current.to_dict() if self.current else None,
            'precheck': self.report.to_dict() if self.report else None,
        }

    def __repr__(self):
        return 'PromotionResult(' + self.status + ', ' + (self.current.label if self.current else 'none') + ')'


class DefinitionView(object):
    """Current, candidates and previously applied versions for one directory."""

    def __init__(self, directory, current, candidates, last_applied, history):
        self.directory = directory
        self.current = current
        self.candidates = list(candidates)
        self.last_applied = last_applied
        self.history = list(history)

    def to_dict(self):
        return {
            'directory': self.directory.to_dict(),
            'current': self.current.to_dict() if self.current else None,
            'candidates': [dict(candidate) for candidate in self.candidates],
            'last_applied': self.last_applied.to_dict() if self.last_applied else None,
            'history': list(self.history),
        }

    def __repr__(self):
        lines = ['DefinitionView(' + self.directory.as_string + ')',
                 '  current: ' + (self.current.label if self.current else 'none')]
        for candidate in self.candidates:
            approval = 'approved' if candidate.get('approved') else 'no approval'
            lines.append('  candidate: ' + candidate['label'] + ' [' + approval + ']')
        lines.append('  last applied: ' + (self.last_applied.label if self.last_applied else 'none'))
        return '\n'.join(lines)


class RecoveryReport(object):
    """How existing evidence is interpreted after a refused or failed update."""

    def __init__(self, directory, used_version, fallback, records, failures):
        self.directory = directory
        self.used_version = used_version
        self.fallback = bool(fallback)
        self.records = list(records)
        self.failures = list(failures)

    @property
    def success(self):
        return not self.failures

    def to_dict(self):
        return {
            'directory': self.directory.to_dict(),
            'used_version': self.used_version.to_dict() if self.used_version else None,
            'fallback': self.fallback,
            'success': self.success,
            'records': list(self.records),
            'failures': list(self.failures),
        }

    def __repr__(self):
        if self.used_version:
            prefix = 'fallback ' if self.fallback else ''
            outcome = 'recovered' if self.success else 'failed'
            return 'RecoveryReport(' + prefix + self.used_version.label + ' ' + outcome + ')'
        return 'RecoveryReport(no version)'


class DefinitionRegistry(object):
    """In-memory registry of directory-bound schema definitions and evidence.

    Every directory is keyed by its actual address, never by its display
    name. Candidates need an approval record sealed for this directory and
    this candidate fingerprint before they can be applied.
    """

    def __init__(self):
        self._directories = {}

    def _entry(self, directory):
        key = DirectoryKey(directory.host, directory.port)
        if key not in self._directories:
            self._directories[key] = {
                'active': None,
                'candidates': {},
                'approvals': {},
                'last_applied': None,
                'history': [],
                'evidence': [],
            }
        return self._directories[key]

    def _active_for(self, source):
        key = _directory_of(source)
        entry = self._entry(key)
        if not entry['active']:
            raise LDAPDefinitionError('no active definition registered for ' + key.as_string)
        return entry['active']

    def _resolve(self, source):
        if isinstance(source, DefinitionVersion):
            entry = self._entry(source.directory)
            if source.fingerprint in entry['candidates']:
                return entry['candidates'][source.fingerprint]
            if entry['active'] and entry['active'].fingerprint == source.fingerprint:
                return entry['active']
            raise LDAPDefinitionError('definition ' + source.label + ' is not registered for ' +
                                      source.directory.as_string)
        if hasattr(source, 'schema') and hasattr(source, 'host'):
            version = DefinitionVersion(source)
            entry = self._entry(version.directory)
            for candidate in entry['candidates'].values():
                if candidate.fingerprint == version.fingerprint:
                    return candidate
            if entry['active'] and entry['active'].fingerprint == version.fingerprint:
                return entry['active']
            raise LDAPDefinitionError('server definition ' + version.label + ' is not registered for ' +
                                      version.directory.as_string)
        raise LDAPDefinitionError('expected a Server or a DefinitionVersion')

    def register_active(self, server, label=None, applied_by=None, applied_at=None):
        version = server if isinstance(server, DefinitionVersion) else DefinitionVersion(server, label)
        entry = self._entry(version.directory)
        if entry['active']:
            if entry['active'].fingerprint == version.fingerprint:
                return entry['active']
            raise LDAPDefinitionActiveError('directory ' + version.directory.as_string +
                                            ' already has an active definition')
        entry['active'] = version
        entry['history'].append({
            'label': version.label,
            'fingerprint': version.fingerprint,
            'action': 'registered',
            'applied_by': _text_value(applied_by),
            'applied_at': _text_value(applied_at),
        })
        return version

    def stage_candidate(self, server, label=None, approval=None):
        """Stage a candidate for a directory; an approval is kept for precheck.

        The approval is not validated here: ``precheck()`` validates it and
        reports why an unapproved or foreign approval cannot be used.
        """
        version = server if isinstance(server, DefinitionVersion) else DefinitionVersion(server, label)
        entry = self._entry(version.directory)
        entry['candidates'][version.fingerprint] = version
        if approval is not None:
            entry['approvals'][version.fingerprint] = approval
        return version

    def _approval_for(self, entry, version):
        return entry['approvals'].get(version.fingerprint)

    def precheck(self, source, presented_server=None):
        version = self._resolve(source)
        entry = self._entry(version.directory)
        checks = []

        reasons = version.verify_server(presented_server) if presented_server is not None else []
        if presented_server is not None:
            checks.append(CheckResult('directory-binding', not reasons,
                                      'candidate is bound to ' + version.directory.as_string +
                                      ' and matches the presented server' if not reasons else '; '.join(reasons)))
        else:
            checks.append(CheckResult('directory-binding', True,
                                      'candidate is bound to ' + version.directory.as_string +
                                      ' (host and port, not display name)'))

        recomputed = definition_fingerprint(version.schema, version.info, version.directory)
        checks.append(CheckResult('fingerprint-binding', recomputed == version.fingerprint,
                                  'fingerprint ' + version.fingerprint[:16] + ' covers ' +
                                  version.schema_entry + ', ' + version.directory.as_string + ' and raw definitions'))

        approval = self._approval_for(entry, version)
        if approval is None:
            checks.append(CheckResult('approval-record', False,
                                      'candidate has no approval record for ' + version.directory.as_string))
        else:
            approval_reasons = approval.verify_for(version)
            checks.append(CheckResult('approval-record', not approval_reasons,
                                      'approval ' + approval.approval_id + ' by ' + approval.approved_by +
                                      ' verifies' if not approval_reasons else '; '.join(approval_reasons)))

        active = entry['active']
        check_ok = active is None or active.fingerprint != version.fingerprint
        checks.append(CheckResult('not-already-active', check_ok,
                                  'candidate differs from the active version' if check_ok else
                                  'candidate is already the active version'))

        evidence_failures = []
        for evidence in entry['evidence']:
            try:
                interpret_evidence(version, evidence)
            except LDAPDefinitionEvidenceError as error:
                evidence_failures.append(str(error))
        checks.append(CheckResult('evidence-interpretation', not evidence_failures,
                                  'all ' + str(len(entry['evidence'])) + ' evidence records remain interpretable' if
                                  not evidence_failures else '; '.join(evidence_failures)))

        return PrecheckReport(version.directory, version, active, entry['last_applied'], approval, checks)

    def apply(self, source, presented_server=None):
        version = self._resolve(source)
        entry = self._entry(version.directory)
        report = self.precheck(version, presented_server=presented_server)
        if not report.can_apply:
            return PromotionResult(False, 'refused', report, previous=entry['active'],
                                   current=entry['active'], reasons=report.reasons)
        previous = entry['active']
        entry['active'] = version
        entry['last_applied'] = previous
        entry['candidates'].pop(version.fingerprint, None)
        entry['approvals'].pop(version.fingerprint, None)
        entry['history'].append({
            'label': version.label,
            'fingerprint': version.fingerprint,
            'action': 'applied',
            'replaced': previous.label if previous else None,
            'approval_id': report.approval.approval_id if report.approval else None,
        })
        return PromotionResult(True, 'applied', report, previous=previous, current=version)

    def view(self, source):
        key = _directory_of(source)
        entry = self._entry(key)
        candidates = []
        for candidate in entry['candidates'].values():
            approval = self._approval_for(entry, candidate)
            candidate_info = candidate.to_dict()
            candidate_info['approved'] = approval is not None and not approval.verify_for(candidate)
            candidate_info['approval_id'] = approval.approval_id if approval else None
            candidates.append(candidate_info)
        candidates.sort(key=lambda item: item['label'])
        return DefinitionView(key, entry['active'], candidates, entry['last_applied'], entry['history'])

    def record_evidence(self, source, dn, attribute, values):
        version = self._active_for(source)
        if not isinstance(values, SEQUENCE_TYPES):
            values = [values]
        raw_values = [to_raw(value) for value in values]
        for value in raw_values:
            if not isinstance(value, bytes):
                raise LDAPDefinitionEvidenceError('evidence values for ' + attribute + ' must be bytes')
        attributes = version.schema.attribute_types
        if not attributes or attribute not in attributes:
            raise LDAPDefinitionEvidenceError('attribute ' + attribute + ' is not defined in version ' + version.label)
        validator = find_attribute_validator(version.schema, attribute, None)
        for value in raw_values:
            try:
                valid = validator(value)
            except Exception as error:
                raise LDAPDefinitionEvidenceError('value for ' + attribute + ' cannot be validated: ' + str(error))
            if valid is False:
                raise LDAPDefinitionEvidenceError('value ' + repr(_text_value(value)) + ' for ' + attribute +
                                                  ' is not valid in version ' + version.label)
        evidence = EvidenceRecord(dn, attribute, raw_values, version)
        self._entry(version.directory)['evidence'].append(evidence)
        return evidence

    def explanation_versions(self, source):
        """Versions still able to explain the evidence already held.

        Returns the active version first, then the last applied version and
        then the registered history, skipping any version that cannot
        interpret every evidence record.
        """
        key = _directory_of(source)
        entry = self._entry(key)
        candidates = []
        if entry['active']:
            candidates.append(entry['active'])
        if entry['last_applied']:
            candidates.append(entry['last_applied'])
        for history_item in reversed(entry['history']):
            version = self._version_by_label(entry, history_item.get('label'))
            if version:
                candidates.append(version)
        explainers = []
        for version in candidates:
            if version in explainers:
                continue
            report = self._recover_with(version, entry['evidence'])
            if not report['failures']:
                explainers.append(version)
        return explainers

    @staticmethod
    def _version_by_label(entry, label):
        if entry['active'] and entry['active'].label == label:
            return entry['active']
        if entry['last_applied'] and entry['last_applied'].label == label:
            return entry['last_applied']
        return None

    def recover(self, source, version=None):
        key = _directory_of(source)
        entry = self._entry(key)
        target = version if version is not None else entry['active']
        if target is None:
            raise LDAPDefinitionError('no definition available for ' + key.as_string)
        fallback = False
        report = self._recover_with(target, entry['evidence'])
        if report['failures'] and version is None and entry['last_applied'] and \
                entry['last_applied'].fingerprint != target.fingerprint:
            target = entry['last_applied']
            fallback = True
            report = self._recover_with(target, entry['evidence'])
        return RecoveryReport(key, target, fallback, report['records'], report['failures'])

    @staticmethod
    def _recover_with(version, evidence):
        records = []
        failures = []
        for record in evidence:
            try:
                values = interpret_evidence(version, record)
            except LDAPDefinitionEvidenceError as error:
                failures.append(str(error))
                continue
            item = record.to_dict()
            item['values'] = values
            item['interpreted_by'] = version.label
            records.append(item)
        return {'records': records, 'failures': failures}


def restore_evidence(registry, source, version=None):
    """Recovery routine: re-interpret existing evidence with the applicable version."""
    if not isinstance(registry, DefinitionRegistry):
        raise LDAPDefinitionError('restore_evidence requires a DefinitionRegistry')
    return registry.recover(source, version=version)


def build_candidate_definition(bundled_schema, schema_entry=None, modify_timestamp=None, create_timestamp=None,
                               attribute_definitions=None, object_class_definitions=None, bundled_info=None,
                               info_updates=None):
    """Build a candidate SchemaInfo/DsaInfo pair from a bundled schema JSON sample.

    Attribute and object class definitions are appended to the raw RFC4512
    definitions, so the candidate remains a real definition that can be
    loaded with Server.from_definition().
    """
    definition = json.loads(bundled_schema.to_json() if isinstance(bundled_schema, SchemaInfo) else bundled_schema)
    if 'raw' not in definition:
        raise LDAPDefinitionError('invalid bundled schema definition')
    raw = definition['raw']
    for timestamp_key in ('createTimestamp', 'modifyTimestamp'):
        raw.pop(timestamp_key, None)
    if create_timestamp is not None:
        raw['createTimestamp'] = [create_timestamp]
    if modify_timestamp is not None:
        raw['modifyTimestamp'] = [modify_timestamp]
    raw['attributeTypes'] = list(raw.get('attributeTypes', [])) + list(attribute_definitions or [])
    raw['objectClasses'] = list(raw.get('objectClasses', [])) + list(object_class_definitions or [])
    if schema_entry is not None:
        definition['schema_entry'] = schema_entry
        raw['subschemaSubentry'] = [schema_entry]
    schema = SchemaInfo.from_json(json.dumps(definition))
    if bundled_info is None:
        return schema, None
    info_definition = json.loads(bundled_info.to_json() if isinstance(bundled_info, DsaInfo) else bundled_info)
    if info_updates:
        info_definition['raw'] = dict(info_definition.get('raw', {}))
        info_definition['raw'].update(info_updates)
    info = DsaInfo.from_json(json.dumps(info_definition), schema)
    return schema, info


def _directory_of(source):
    if isinstance(source, DirectoryKey):
        return source
    if isinstance(source, DefinitionVersion):
        return source.directory
    if hasattr(source, 'host') and hasattr(source, 'port'):
        return DirectoryKey(source.host, source.port)
    raise LDAPDefinitionIdentityError('cannot determine directory identity from ' + repr(source))
