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


from .. import MODIFY_DELETE, MODIFY_REPLACE
from ..core.results import RESULT_SUCCESS, RESULT_CANCELED, RESULT_CANNOT_CANCEL, RESULT_TIME_LIMIT_EXCEEDED
from ..utils.conv import to_raw, to_unicode


# per-attribute outcome, ordered from strongest to weakest evidence
WRITE_CONFIRMED = 'write_confirmed'  # the server said success and a fresh read showed the value(s)
WRITE_UNVERIFIED = 'write_unverified'  # the server said success, but the value has not been observed since
WRITE_REFUSED = 'write_refused'  # the server explicitly refused the attribute (definitive failure)
WRITE_NOT_ATTEMPTED = 'write_not_attempted'  # no write was issued (local validation or short circuit)
WRITE_AMBIGUOUS = 'write_ambiguous'  # the request may have been executed but no result was received (cancel/timeout)
WRITE_OBSERVED = 'write_observed'  # no write result, but a fresh read already shows the value (pre-existing or applied elsewhere)

# next action for the caller
NEXT_DONE = 'done'  # every attribute is confirmed by a fresh read; no further write or read is needed
NEXT_REREAD = 'reread'  # the server reported success; read again to observe it, never resubmit
NEXT_RESUBMIT = 'resubmit'  # definitive failure or never attempted; the value is not in the DIT
NEXT_RESOLVE = 'resolve'  # outcome unknown; re-read first and resubmit only if the value is absent

ATTRIBUTE_OUTCOMES = [WRITE_CONFIRMED,
                      WRITE_UNVERIFIED,
                      WRITE_REFUSED,
                      WRITE_NOT_ATTEMPTED,
                      WRITE_AMBIGUOUS,
                      WRITE_OBSERVED]

NEXT_ACTIONS = [NEXT_DONE,
                NEXT_REREAD,
                NEXT_RESUBMIT,
                NEXT_RESOLVE]

_CANCELED_RESULTS = [RESULT_CANCELED, RESULT_CANNOT_CANCEL, RESULT_TIME_LIMIT_EXCEEDED]  # ambiguous, never a success


def _normalize_attribute(name):
    return ''.join(str(name).split()).lower() if name is not None else None


def _normalize_value(value):
    """Return a comparable form of a value written to (or read from) the DIT."""
    if isinstance(value, (bytes, bytearray)):
        try:
            return to_unicode(bytes(value), from_server=True)
        except UnicodeError:
            return bytes(value)
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value
    try:
        return to_raw(value)
    except Exception:
        return value


def _values_for_comparison(values):
    if values is None:
        return set()
    if isinstance(values, (bytes, str)):
        values = [values]
    try:
        return set(_normalize_value(value) for value in values)
    except TypeError:
        return set([_normalize_value(values)])


def _read_matches_write(written_values, deleted_values, observed_values):
    observed = _values_for_comparison(observed_values)
    written = _values_for_comparison(written_values)
    deleted = _values_for_comparison(deleted_values)
    return not (deleted & observed) and written.issubset(observed)


class AttributeOutcome(object):
    """Tracks one attribute of one entry across a write attempt and later observation."""

    def __init__(self, attribute, operation, written_values, deleted_values=None):
        self.attribute = attribute
        self.operation = operation  # MODIFY_ADD, MODIFY_REPLACE, MODIFY_DELETE (None for a new entry)
        self.written_values = list(written_values) if written_values is not None else []
        self.deleted_values = list(deleted_values) if deleted_values is not None else []
        self.outcome = WRITE_NOT_ATTEMPTED
        self.result = None  # result dict of the write, when available
        self.observed_values = None  # values seen on the latest read, None if never read after the write
        self.confirmed_at = None

    def __repr__(self):
        return 'AttributeOutcome(%r, %s, %s)' % (self.attribute, self.operation, self.outcome)

    @property
    def next_action(self):
        if self.outcome in [WRITE_CONFIRMED, WRITE_OBSERVED]:
            return NEXT_DONE  # the observation answered the question
        if self.outcome in [WRITE_REFUSED, WRITE_NOT_ATTEMPTED]:
            return NEXT_RESUBMIT
        return NEXT_RESOLVE

    def write_succeeded(self, result=None):
        self.result = result
        self.outcome = WRITE_UNVERIFIED
        self.observed_values = None

    def write_refused(self, result=None):
        self.result = result
        self.outcome = WRITE_REFUSED
        self.observed_values = None

    def write_ambiguous(self, result=None):
        self.result = result
        self.outcome = WRITE_AMBIGUOUS
        self.observed_values = None

    def observe(self, values):
        """Record what a fresh read returned for this attribute and update the outcome."""
        self.observed_values = list(values) if values is not None else []
        if self.outcome == WRITE_REFUSED:
            return  # a refusal is definitive, a later race cannot turn it into a success
        if self._read_matches_write():
            if self.outcome == WRITE_NOT_ATTEMPTED:
                # no write was issued, but the value is already there: report it as observed
                self.outcome = WRITE_OBSERVED
            else:
                self.outcome = WRITE_CONFIRMED
        elif self.outcome == WRITE_UNVERIFIED:
            # success was reported but the read does not show it (yet); keep it unverified
            self.outcome = WRITE_UNVERIFIED
        elif self.outcome == WRITE_AMBIGUOUS:
            # the write may not have landed, the fresh read is the authority
            self.outcome = WRITE_REFUSED

    def _read_matches_write(self):
        return _read_matches_write(self.written_values, self.deleted_values, self.observed_values)


class WriteReceipt(object):
    """One association record for a batch entry.

    It keeps, for every attribute touched by the write, the strongest fact known about it:
    an explicit success (server result), an explicit refusal, an ambiguous local outcome,
    or a fresh observation. Entries that were never reached keep WRITE_NOT_ATTEMPTED so a
    later item in the batch is not silently marked as written.
    """

    def __init__(self, dn, entry_index=None):
        self.dn = dn
        self.entry_index = entry_index
        self.attributes = dict()  # normalized attribute name -> AttributeOutcome
        self.entry_result = None  # entry-level result dict, if any
        self.entry_state = 'not_attempted'  # not_attempted, attempted, confirmed, refused, ambiguous
        self.started_at = None
        self.finished_at = None
        self.exception = None

    def __repr__(self):
        return 'WriteReceipt(%r, %s)' % (self.dn, self.entry_state)

    def plan_attribute(self, attribute, operation, values, deleted_values=None):
        key = _normalize_attribute(attribute)
        if key not in self.attributes:
            self.attributes[key] = AttributeOutcome(attribute, operation, values, deleted_values)
        else:
            self.attributes[key].operation = operation
            self.attributes[key].written_values = list(values) if values is not None else []
            self.attributes[key].deleted_values = list(deleted_values) if deleted_values is not None else []

    def mark_attempted(self):
        if self.entry_state == 'not_attempted':
            self.entry_state = 'attempted'

    def mark_entry_success(self, result=None):
        self.entry_result = result
        if self.entry_state != 'confirmed':
            self.entry_state = 'attempted'

    def mark_entry_refused(self, result=None):
        self.entry_result = result
        self.entry_state = 'refused'
        for outcome in self.attributes.values():
            if outcome.outcome == WRITE_NOT_ATTEMPTED:
                outcome.write_refused(result)

    def mark_entry_ambiguous(self, result=None, exception=None):
        self.entry_result = result
        self.exception = exception
        self.entry_state = 'ambiguous'
        for outcome in self.attributes.values():
            if outcome.outcome in [WRITE_NOT_ATTEMPTED, WRITE_UNVERIFIED]:
                outcome.write_ambiguous(result)

    def mark_attribute_success(self, attribute, result=None):
        key = _normalize_attribute(attribute)
        if key in self.attributes:
            self.attributes[key].write_succeeded(result)

    def mark_attribute_refused(self, attribute, result=None):
        key = _normalize_attribute(attribute)
        if key in self.attributes:
            self.attributes[key].write_refused(result)

    def observe(self, attribute, values):
        key = _normalize_attribute(attribute)
        if key in self.attributes:
            self.attributes[key].observe(values)
            if self.attributes and all(outcome.outcome in [WRITE_CONFIRMED, WRITE_OBSERVED] for outcome in self.attributes.values()):
                self.entry_state = 'confirmed'

    def observe_entry(self, attributes):
        """Observe every planned attribute from a freshly read entry or attribute mapping."""
        for outcome in list(self.attributes.values()):
            values = []
            try:
                if hasattr(attributes, 'get'):
                    values = attributes.get(outcome.attribute)
                else:
                    values = attributes[outcome.attribute]
            except (KeyError, TypeError):
                values = []
            self.observe(outcome.attribute, _extract_values(values))

    @property
    def pending_attributes(self):
        return [outcome for outcome in self.attributes.values() if outcome.outcome in [WRITE_UNVERIFIED, WRITE_AMBIGUOUS]]

    @property
    def next_action(self):
        """The caller's next step for this entry.

        - done: every attribute is confirmed by observation; do not submit again
        - resubmit: every attribute is a definitive failure or was never attempted
        - resolve: at least one attribute is written-but-unobserved or ambiguous; reread first
        """
        if not self.attributes:
            return NEXT_DONE  # nothing was pending
        outcomes = set(outcome.outcome for outcome in self.attributes.values())
        if outcomes.issubset(set([WRITE_CONFIRMED, WRITE_OBSERVED])):
            return NEXT_DONE
        if outcomes.issubset(set([WRITE_REFUSED, WRITE_NOT_ATTEMPTED])):
            return NEXT_RESUBMIT
        if outcomes.issubset(set([WRITE_UNVERIFIED])):
            return NEXT_REREAD
        return NEXT_RESOLVE

    def as_dict(self):
        return {'dn': self.dn,
                'entry_index': self.entry_index,
                'entry_state': self.entry_state,
                'next_action': self.next_action,
                'attributes': dict((key, {'attribute': outcome.attribute,
                                          'operation': outcome.operation,
                                          'outcome': outcome.outcome,
                                          'next_action': outcome.next_action,
                                          'written_values': list(outcome.written_values),
                                          'deleted_values': list(outcome.deleted_values),
                                          'observed_values': None if outcome.observed_values is None else list(outcome.observed_values),
                                          'result': outcome.result})
                                   for key, outcome in self.attributes.items())}


def _extract_values(attribute):
    if attribute is None:
        return []
    if hasattr(attribute, 'values'):
        return attribute.values
    if isinstance(attribute, (bytes, str)):
        return [attribute]
    return attribute


def classify_write_result(result):
    """Map a connection result dict to an entry-level outcome."""
    if not result:
        return 'ambiguous'
    code = result.get('result')
    if code == RESULT_SUCCESS:
        return 'success'
    if code in _CANCELED_RESULTS:
        return 'ambiguous'
    return 'refused'


def receipt_from_changes(dn, changes, entry_index=None):
    """Build a receipt from the pending changes of a WritableEntry before commit.

    A single attribute may carry several operations (ADD + DELETE in one commit). The receipt
    records every value that will be added/replaced and every value that will be deleted, so
    either half of the change can be observed after a read.
    """
    receipt = WriteReceipt(dn, entry_index)
    if not changes:
        return receipt
    for attribute in changes:
        change_list = changes[attribute]
        if not change_list:
            continue
        written = []
        deleted = []
        for operation, values in change_list:
            if operation == MODIFY_DELETE:
                deleted.extend(_sequence(values))
            elif operation == MODIFY_REPLACE:
                written = _sequence(values)  # REPLACE discards earlier values
            else:
                written.extend(_sequence(values))
        receipt.plan_attribute(attribute, change_list[-1][0], written, deleted)
    return receipt


def _sequence(values):
    if values is None:
        return []
    if isinstance(values, (bytes, str)):
        return [values]
    try:
        return list(values)
    except TypeError:
        return [values]


def _entry_changes(entry):
    changes = getattr(entry, '_changes', None)
    return changes if changes else dict()


def _result_from_connection(connection):
    if connection is None:
        return None
    result = getattr(connection, 'result', None)
    return result if isinstance(result, dict) else None


def _result_from_operation_history(entry, start):
    """The write result lives in the cursor history; connection.result may already be a refresh."""
    cursor = getattr(entry, 'entry_cursor', None)
    history = getattr(cursor, '_operation_history', None) if cursor is not None else None
    if not history:
        return None
    for operation in reversed(history[start:]):
        result = getattr(operation, 'result', None)
        if isinstance(result, dict) and result.get('type') not in ['searchResDone', 'searchResEntry']:
            return result
    return None


def _result_from_exception(error):
    """LDAPOperationResult carries the result dict fields; normalise them for the receipt."""
    if error is None or not hasattr(error, 'result'):
        return None
    code = getattr(error, 'result', None)
    if not isinstance(code, int):
        return None
    return {'result': code,
            'description': getattr(error, 'description', None),
            'message': getattr(error, 'message', None),
            'dn': getattr(error, 'dn', None),
            'type': getattr(error, 'type', None)}


class BatchCommitResult(object):
    """Result of :func:`commit_receipts`: one receipt per submitted entry."""

    def __init__(self, receipts=None):
        self.receipts = list(receipts) if receipts else []
        self.canceled = False

    def __iter__(self):
        return iter(self.receipts)

    def __len__(self):
        return len(self.receipts)

    def __getitem__(self, item):
        return self.receipts[item]

    def receipt(self, dn):
        """Return the receipt for a DN (case-insensitive), or None if it was not in the batch."""
        wanted = _normalize_attribute(dn)
        for receipt in self.receipts:
            if _normalize_attribute(receipt.dn) == wanted:
                return receipt
        return None

    def __repr__(self):
        return 'BatchCommitResult(%s)' % ', '.join(repr(receipt) for receipt in self.receipts)

    @property
    def next_action(self):
        """Batch-level guidance:
        reread if any write succeeded, resubmit only if every entry is a definitive failure.
        """
        if not self.receipts:
            return NEXT_DONE
        actions = set(receipt.next_action for receipt in self.receipts)
        if actions == set([NEXT_DONE]):
            return NEXT_DONE
        if actions.issubset(set([NEXT_RESUBMIT, NEXT_DONE])):
            return NEXT_RESUBMIT if NEXT_RESUBMIT in actions else NEXT_DONE
        if actions.issubset(set([NEXT_REREAD, NEXT_DONE])):
            return NEXT_REREAD
        return NEXT_RESOLVE

    def pending_receipts(self):
        return [receipt for receipt in self.receipts if receipt.pending_attributes]

    def as_dict(self):
        return {'next_action': self.next_action,
                'canceled': self.canceled,
                'receipts': [receipt.as_dict() for receipt in self.receipts]}


def commit_receipts(entries, connection=None, refresh=False, observer=None, changes_mapper=None):
    """Commit a batch of WritableEntry objects while recording per-attribute certainty.

    ``refresh`` is *not* forwarded to ``entry_commit_changes()``: the point of the receipt is
    to keep a written-but-unobserved value distinct from a confirmed one. When ``observer`` is
    supplied it is called as ``observer(entry, receipt)`` after each explicit success; the
    caller can read the entry back and call ``receipt.observe_entry(...)``. A local cancel or
    timeout is recorded as WRITE_AMBIGUOUS and stops further submissions; later entries keep
    their own not-attempted state. ``changes_mapper(entry)`` can translate change attribute
    names to the keys exposed by the entry (friendly AttrDef names).

    This is an optional layer; plain ``Writer.commit()`` keeps its existing behaviour.
    """
    receipts = []
    canceled = False
    for index, entry in enumerate(entries):
        changes = changes_mapper(entry) if changes_mapper is not None else _entry_changes(entry)
        receipt = receipt_from_changes(entry.entry_dn, changes, entry_index=index)
        receipts.append(receipt)
        if canceled:
            continue  # a local cancel stops new submissions; later entries keep their own state

        if not receipt.attributes and getattr(entry, 'entry_status', None) not in ['Ready for deletion', 'Ready for moving', 'Ready for renaming']:
            continue  # nothing pending, nothing to record

        receipt.mark_attempted()
        history_length = len(getattr(entry.entry_cursor, '_operation_history', []))
        try:
            committed = entry.entry_commit_changes(refresh=False, controls=None, clear_history=False)
        except Exception as error:  # local cancel, timeout, transport failure or raise_exceptions
            result = _result_from_exception(error) or _result_from_connection(connection)
            if result is not None and classify_write_result(result) == 'refused':
                receipt.mark_entry_refused(result)
            else:
                receipt.mark_entry_ambiguous(result=result, exception=error)
                canceled = isinstance(error, (KeyboardInterrupt, GeneratorExit)) or _is_local_stop(error)
            continue

        result = _result_from_operation_history(entry, history_length) or _result_from_connection(connection)
        if committed and classify_write_result(result) == 'success':
            receipt.mark_entry_success(result)
            for outcome in receipt.attributes.values():
                outcome.write_succeeded(result)
            if refresh and observer is not None:
                observer(entry, receipt)
        elif committed:
            # the operation returned True but no explicit success result was captured
            receipt.mark_entry_ambiguous(result=result)
        else:
            receipt.mark_entry_refused(result)

    result = BatchCommitResult(receipts)
    result.canceled = canceled
    return result


def _is_local_stop(error):
    from ..core.exceptions import LDAPResponseTimeoutError, LDAPCommunicationError
    return isinstance(error, (LDAPResponseTimeoutError, LDAPCommunicationError))
