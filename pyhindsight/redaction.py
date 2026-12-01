"""Shared output policy for external Hindsight review reports.

Every external format (XLSX spreadsheet, SQLite review database, JSONL export)
is produced through the same policy so that a row an external reviewer can cite
still lines up with the evidence, while names and account-bearing paths from the
browser profile never leave the machine.

The split is deliberate:

* The local, access-controlled database keeps the original values. Authorized
  reviewers join it back to the source artifacts to read a raw field.
* The external report keeps only what is needed to corroborate a finding: the
  row number, the source category, and timestamps at the approved granularity.
  Restricted fields are replaced by stable placeholders, never reconstructed in
  a header, a summary, or a join/association column.

A record keeps a stable identifier (:func:`stable_record_id`) in both worlds, so
the same finding can be located in the internal database and the external sheet
without either side carrying the other's restricted values.
"""

import datetime
import hashlib
import os
import re

from pyhindsight import __version__

# Placeholder substituted for any restricted scalar. It is intentionally the
# same token for every record: distinct placeholders would themselves become a
# join key that re-links rows to one person, which the policy forbids in
# association columns.
REDACTED = '[REDACTED]'

# Record identifier prefix, namespaced so an external reader knows what it is and
# that it is not a row number.
RECORD_ID_PREFIX = 'HSID'

# Approved time granularities for external reports. Coarser buckets are derived
# by truncation, never by rounding, so a reported minute always contains the
# real instant. 'none' drops the timestamp entirely (kept as an empty cell).
GRANULARITIES = ('minute', 'hour', 'day', 'none')
DEFAULT_GRANULARITY = 'hour'

# Source categories an external report is allowed to show. These are artifact
# classes, not the files or profiles they came from, so they carry no path or
# account information.
SOURCE_CATEGORIES = (
    'url',
    'download',
    'cookie',
    'autofill',
    'bookmark',
    'login',
    'storage',
    'extension',
    'preference',
    'cache',
    'session',
)

# Fields whose raw value embeds a filesystem location. In Hindsight these hold
# the profile path (which on macOS/Windows contains the OS account name) or the
# on-disk path of the source artifact. They are path-masked, not blanked, so the
# reviewer still sees the evidence's shape (depth and file role).
PATH_FIELDS = frozenset((
    'profile',
    'profile_path',
    'source_path',
    'source_item',
    'full_path',
    'target_path',
    'cache_path',
    'display_profile_path',
    'display_cache_path',
))

# Fields that identify a person or account directly. They carry no evidentiary
# structure worth preserving externally, so they collapse to the placeholder.
IDENTIFIER_FIELDS = frozenset((
    'name',
    'username',
    'user_name',
    'account',
    'account_name',
    'author',
    'profile_name',
    'display_name',
    'email',
    'login',
))

# Free-text fields that can contain typed personal data. Masked as scalars; the
# column itself stays so the row's presence and type are still reviewable.
FREE_TEXT_PII_FIELDS = frozenset((
    'value',
    'data',
    'message',
    'title',
    'field_name',
    'cookie_name',
))

# Every field the policy restricts. Used to prove a header set exposes nothing
# restricted under a different label.
RESTRICTED_FIELDS = frozenset().union(PATH_FIELDS, IDENTIFIER_FIELDS, FREE_TEXT_PII_FIELDS)

# Columns that are safe to publish because they are structural, categorical, or
# measurements Hindsight computed rather than personal source values. Anything
# not listed here is treated as restricted by default (deny-by-default), which
# keeps newly added artifact fields from leaking before they are classified.
ALLOWED_EXTERNAL_FIELDS = frozenset((
    'record_id',
    'row_number',
    'source_category',
    'timestamp',
    'row_type',
    'data_type',
    'visit_count',
    'typed_count',
    'visit_duration',
    'transition',
    'received_bytes',
    'total_bytes',
    'file_size',
    'mime_type',
    'body_sha256',
    'file_sha256',
    'etag_format',
    'state_friendly',
    'browser',
))

# Columns whose only job is to join rows together. They must hold stable IDs,
# never a name or path, so external association cannot rebuild an identity.
ASSOCIATION_FIELDS = frozenset((
    'record_id',
    'visit_id',
    'from_visit',
    'opener_visit',
    'tab_id',
    'window_id',
    'session_id',
))

# Filesystem path components that describe Hindsight's own fixed locations rather
# than a person, and may therefore stay visible inside a masked path.
_NON_PERSONAL_PATH_SEGMENTS = frozenset((
    '', 'Users', 'home', 'Library', 'Application Support', 'AppData', 'Local',
    'Roaming', 'Google', 'Mozilla', 'Firefox', 'Chromium', 'Chrome', 'Microsoft',
    'Edge', 'BraveSoftware', 'Brave-Browser', 'Vivaldi', 'User Data', 'Default',
    'Profiles', 'Cache', 'cache2', 'History', 'Cookies', 'Network', 'Storage',
    'Web Data', 'Login Data', 'Bookmarks', 'Favicons', 'Sessions', 'Local Storage',
    'Session Storage', 'IndexedDB', 'File System', 'Preferences', 'Local State',
))

_OS_ACCOUNT_MARKERS = ('Users', 'home', 'Documents and Settings')


def stable_record_id(record):
    """Return the stable identifier shared by the internal and external copy.

    The ID is a hash over the record's canonical content, not over its row
    position, so it survives re-sorting and re-export and matches across the
    database and spreadsheet. Only structural fields are included; restricted
    values deliberately are not, so the ID cannot be brute-forced into a name.
    """
    basis = _hash_basis(record)
    digest = hashlib.sha256(basis.encode('utf-8')).hexdigest()[:16]
    return f'{RECORD_ID_PREFIX}-{digest}'


def _hash_basis(record):
    parts = []
    for key in sorted(record):
        if key in RESTRICTED_FIELDS or key in ('record_id', 'row_number'):
            continue
        value = record[key]
        if isinstance(value, datetime.datetime):
            value = value.astimezone(datetime.timezone.utc).isoformat()
        parts.append(f'{key}={value!r}')
    return '|'.join(parts)


def mask_path(path):
    """Mask a filesystem path while preserving its depth and structural role.

    Non-personal, fixed browser/OS directory names remain so a reviewer can tell
    which artifact family a row came from. Any segment that is an OS account
    name (the segment under ``Users``/``home``) or otherwise personal is
    replaced by :data:`REDACTED`. The result never contains an account name.
    """
    if path is None:
        return None
    text = str(path)
    if not text:
        return text

    normalized = text.replace('\\', '/')
    segments = normalized.split('/')
    masked = []
    for index, segment in enumerate(segments):
        if segment == '':
            masked.append(segment)
            continue
        if segment in _NON_PERSONAL_PATH_SEGMENTS:
            masked.append(segment)
            continue
        # The directory directly beneath an OS home marker is the account name.
        if index > 0 and segments[index - 1] in _OS_ACCOUNT_MARKERS:
            masked.append(REDACTED)
            continue
        # Anything else personal (a profile label, a file with a name in it) is
        # masked but keeps its extension to show the artifact role.
        masked.append(_mask_segment_keep_extension(segment))
    result = '/'.join(masked)
    # Preserve a trailing slash so directory-vs-file shape is not lost.
    if text.endswith(('/', '\\')) and not result.endswith('/'):
        result += '/'
    return result


def _mask_segment_keep_extension(segment):
    root, extension = os.path.splitext(segment)
    if extension and root:
        return f'{REDACTED}{extension}'
    return REDACTED


def truncate_timestamp(value, granularity):
    """Truncate a datetime to the approved granularity (no rounding)."""
    if granularity == 'none' or value is None:
        return None
    if granularity not in GRANULARITIES:
        raise ValueError(
            f'unsupported granularity {granularity!r}; expected one of {GRANULARITIES}')
    if not isinstance(value, datetime.datetime):
        return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=datetime.timezone.utc)
    if granularity == 'minute':
        return value.replace(second=0, microsecond=0)
    if granularity == 'hour':
        return value.replace(minute=0, second=0, microsecond=0)
    if granularity == 'day':
        return value.replace(hour=0, minute=0, second=0, microsecond=0)
    return value


class RedactionPolicy:
    """One policy object used by every external writer.

    Construct once per run with the approved granularity, then pass the same
    instance to each format's writer. Sharing one instance guarantees the
    spreadsheet, SQLite review copy, and JSONL apply identical substitutions.
    """

    def __init__(self, granularity=DEFAULT_GRANULARITY):
        if granularity not in GRANULARITIES:
            raise ValueError(
                f'unsupported granularity {granularity!r}; expected one of {GRANULARITIES}')
        self.granularity = granularity
        self.parser = f'hindsight/{__version__}'

    def apply(self, record, row_number):
        """Return the external, redacted projection of one internal record.

        The output keeps ``record_id``, ``row_number``, ``source_category`` and
        the truncated timestamp, plus any field on the allow-list. Restricted
        fields never appear by their original value or under a new label.
        """
        external = {
            'record_id': stable_record_id(record),
            'row_number': row_number,
            'source_category': self._category(record),
            'timestamp': self._external_timestamp(record),
        }
        for field, value in record.items():
            if field in external or field in RESTRICTED_FIELDS:
                continue
            if field not in ALLOWED_EXTERNAL_FIELDS:
                # Deny-by-default: an unclassified field is withheld rather than
                # guessed safe. The internal database still holds it.
                continue
            external[field] = value
        return external

    def apply_path_field(self, field, value):
        """Redact a single path field (used when a writer emits a path column)."""
        if value is None:
            return None
        if field in PATH_FIELDS:
            return mask_path(value)
        if field in IDENTIFIER_FIELDS or field in FREE_TEXT_PII_FIELDS:
            return REDACTED if value not in (None, '') else value
        return value

    def _category(self, record):
        declared = record.get('source_category') or record.get('row_type') or ''
        head = str(declared).split(' ', 1)[0].split(':', 1)[0].lower()
        for category in SOURCE_CATEGORIES:
            if head == category or head.startswith(category):
                return category
        # Fall back to the artifact family encoded in data_type when row_type is
        # unhelpful, e.g. "chrome:cookie:created".
        data_type = str(record.get('data_type', '')).lower()
        for category in SOURCE_CATEGORIES:
            if f':{category}' in data_type:
                return category
        return 'other'

    def _external_timestamp(self, record):
        raw = record.get('timestamp') or record.get('datetime')
        if isinstance(raw, str):
            raw = _parse_iso(raw)
        truncated = truncate_timestamp(raw, self.granularity)
        if truncated is None:
            return None
        return truncated.isoformat()

    def audit_headers(self, headers):
        """Reject a header set that exposes a restricted field under any label.

        Writers call this before emitting a table. It catches the policy's main
        failure mode: a restricted value reintroduced through a renamed column,
        a summary sheet, or an association/join column.
        """
        normalized = {str(header).strip().lower() for header in headers}
        leaked = normalized & RESTRICTED_FIELDS
        if leaked:
            raise ValueError(
                f'external header set exposes restricted field(s): {sorted(leaked)}')
        for header in normalized & ASSOCIATION_FIELDS:
            # Association columns are permitted only as stable/structural IDs,
            # never as a name or path; audit_rows enforces the value side.
            if header in RESTRICTED_FIELDS:
                raise ValueError(f'association column carries a restricted field: {header!r}')
        return sorted(normalized)

    def audit_rows(self, headers, rows, restricted_values):
        """Confirm no restricted value appears anywhere in external rows.

        ``restricted_values`` is the set of raw strings that must never survive
        (account names, full paths). Scans every cell, including summary and
        join columns, so a value cannot be reconstructed by concatenation.
        """
        forbidden = [str(value) for value in restricted_values if value]
        for row_index, row in enumerate(rows, start=1):
            for header, cell in zip(headers, row):
                text = '' if cell is None else str(cell)
                for secret in forbidden:
                    if secret and secret in text:
                        raise ValueError(
                            f'restricted value leaked at row {row_index}, '
                            f'column {header!r}')
        return True


_ISO_RE = re.compile(r'\.\d+')


def _parse_iso(text):
    try:
        return datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
