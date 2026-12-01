"""Cross-source correlation of download records for investigation exports.

Hindsight parses downloads from several independent data sources.  A single
download can leave a trace in more than one of them -- Chrome's History SQLite
``downloads`` table and the ``shared_proto_db`` DownloadMetadata LevelDB are
the two Chrome sources this module joins -- and the same URL can legitimately
be downloaded twice as two separate tasks.  The question the export answers
is therefore: *for this link, how many real downloads happened, and which
original records evidence each one?*

The module keeps the sources separate on purpose:

* every trace retains its source's own field names and values (``native_fields``)
  and the raw timestamp integers with their unit, epoch and precision;
* traces are joined only on stable download identifiers that are shared by the
  sources (the browser download GUID, and the profile they came from).  URL
  equality never merges records; same-URL traces without a shared stable id are
  reported as separate events, with a conservative "possible link" suggestion
  that an investigator must verify;
* a source that was read only partially is still represented by the traces that
  were recovered, and every event touching that URL group is marked
  ``pending_verification`` with the exact unparsed source and reason.

The correlation core is pure and deterministic: feeding the same traces in a
different order produces the same report.  The session/profile adapters at the
bottom feed it Hindsight's parsed ``DownloadItem`` objects and the run's
``ArtifactResult`` readiness records.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import pathlib
import sys
import urllib.parse
from typing import Any, Iterable, Sequence

try:  # version stamp is nice to have; the module must stay importable standalone
    import pyhindsight
    _TOOL_VERSION = getattr(pyhindsight, '__version__', 'unknown')
except Exception:  # pragma: no cover - running from a source tree without the package
    _TOOL_VERSION = 'unknown'


# ---------------------------------------------------------------------------
# Source registry
# ---------------------------------------------------------------------------

SOURCE_CHROME_HISTORY = 'chrome.history.downloads'
SOURCE_CHROME_PROTO_DB = 'chrome.shared_proto_db.downloads'
SOURCE_FIREFOX_PLACES = 'firefox.places.downloads'

#: ArtifactResult keys (the ``count_key`` passed to ProcessingDisplay.run) that
#: carry download readiness, per browser family.
ARTIFACT_KEY_TO_SOURCE = {
    'History_downloads': SOURCE_CHROME_HISTORY,
    'shared_proto_db downloads': SOURCE_CHROME_PROTO_DB,
    'places.sqlite_downloads': SOURCE_FIREFOX_PLACES,
}

SOURCE_META: dict[str, dict[str, str]] = {
    SOURCE_CHROME_HISTORY: {
        'title': 'Chrome/Chromium History — downloads table (SQLite)',
        'store': 'sqlite',
        'time_encoding': 'Chromium base::Time / PRTime: microseconds since 1601-01-01T00:00:00Z',
        'time_precision': 'microsecond',
        'locator_hint': 'profile/History -> table downloads -> row id (and downloads_url_chains)',
    },
    SOURCE_CHROME_PROTO_DB: {
        'title': 'Chrome shared_proto_db — DownloadDBEntry protobuf (LevelDB)',
        'store': 'leveldb-protobuf',
        'time_encoding': 'DownloadInfo.in_progress_info start/end_time: Chromium PRTime '
                         'microseconds since 1601-01-01T00:00:00Z',
        'time_precision': 'microsecond',
        'locator_hint': 'profile/shared_proto_db LevelDB -> key "21_<guid>" -> record sequence',
    },
    SOURCE_FIREFOX_PLACES: {
        'title': 'Firefox places.sqlite — moz_annos download annotations',
        'store': 'sqlite',
        'time_encoding': 'moz_annos dateAdded/lastModified: microseconds since 1970-01-01T00:00:00Z',
        'time_precision': 'microsecond',
        'locator_hint': 'profile/places.sqlite -> moz_annos (downloads/destinationFileURI) -> place id',
    },
}

# Raw timestamp units, with the epoch each integer is measured against.
UNIT_CHROME_PRTIME_US = 'chromium_prtime_microseconds_since_1601'
UNIT_CHROME_PRTIME_MS = 'chromium_prtime_milliseconds_since_1601'
UNIT_CHROME_PRTIME_S = 'chromium_prtime_seconds_since_1601'
UNIT_UNIX_US = 'unix_microseconds_since_1970'
UNIT_UNIX_MS = 'unix_milliseconds_since_1970'
UNIT_UNIX_S = 'unix_seconds_since_1970'
UNIT_ISO = 'iso8601'
UNIT_UNKNOWN = 'unknown'

_EPOCHS = {
    UNIT_CHROME_PRTIME_US: '1601-01-01T00:00:00Z',
    UNIT_CHROME_PRTIME_MS: '1601-01-01T00:00:00Z',
    UNIT_CHROME_PRTIME_S: '1601-01-01T00:00:00Z',
    UNIT_UNIX_US: '1970-01-01T00:00:00Z',
    UNIT_UNIX_MS: '1970-01-01T00:00:00Z',
    UNIT_UNIX_S: '1970-01-01T00:00:00Z',
    UNIT_ISO: None,
    UNIT_UNKNOWN: None,
}

PRECISION_BY_UNIT = {
    UNIT_CHROME_PRTIME_US: 'microsecond',
    UNIT_UNIX_US: 'microsecond',
    UNIT_CHROME_PRTIME_MS: 'millisecond',
    UNIT_UNIX_MS: 'millisecond',
    UNIT_CHROME_PRTIME_S: 'second',
    UNIT_UNIX_S: 'second',
    UNIT_ISO: 'unspecified',
    UNIT_UNKNOWN: 'unknown',
}

# Event / source status vocabulary.
STATUS_COMPLETE = 'complete'
STATUS_PARTIAL = 'partial'
STATUS_FAILED = 'failed'
STATUS_SKIPPED = 'skipped'
STATUS_UNKNOWN = 'unknown'

EVENT_CONFIRMED_CROSS_SOURCE = 'confirmed_cross_source'
EVENT_CROSS_SOURCE_PENDING = 'cross_source_pending_verification'
EVENT_SINGLE_COMPLETE = 'single_source_trace'
EVENT_SINGLE_PENDING = 'single_source_trace_pending_verification'

URL_GROUP_TWO_OR_MORE = 'two_or_more_distinct_downloads'
URL_GROUP_ONE_MULTI_TRACE = 'one_download_multiple_source_traces'
URL_GROUP_ONE_SINGLE_TRACE = 'one_download_single_trace'


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def json_safe_value(value: Any) -> Any:
    """Coerce evidence values into JSON-native, lossless-ish forms.

    Bytes are rendered as hex (the raw evidence is preserved as text rather
    than lossy utf-8 replacement); datetimes become ISO strings; sets become
    sorted lists; arbitrary objects expose their ``__dict__``.
    """
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return '0x' + bytes(value).hex()
    if isinstance(value, _dt.datetime):
        return value.isoformat()
    if isinstance(value, _dt.date):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): json_safe_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [json_safe_value(v) for v in value]
    if hasattr(value, '__dict__'):
        return {str(k): json_safe_value(v) for k, v in vars(value).items()
                if not k.startswith('_')}
    return str(value)


def infer_time_unit(raw: Any) -> str:
    """Infer the integer timestamp encoding from its magnitude.

    The thresholds mirror ``pyhindsight.utils.to_datetime`` so the export labels
    a raw value the same way the parser's conversion would treat it.  Explicit
    source hints always take precedence over this inference.
    """
    if isinstance(raw, bool):
        return UNIT_UNKNOWN
    if isinstance(raw, int):
        value = abs(raw)
    elif isinstance(raw, str):
        try:
            value = abs(int(raw))
        except ValueError:
            return UNIT_ISO
    else:
        return UNIT_UNKNOWN

    if value > 12_000_000_000_000_000:          # 17 digits: Chromium PRTime microseconds
        return UNIT_CHROME_PRTIME_US
    if 2_500_000_000_000_000 > value > 1_280_000_000_000_000:  # 16 digits: Unix microseconds
        return UNIT_UNIX_US
    if 2_500_000_000_000 > value > 1_280_000_000_000:          # 13 digits: Unix ms
        return UNIT_UNIX_MS
    if 15_000_000_000_000 > value > 12_906_777_600_000:        # 14 digits: WebKit ms
        return UNIT_CHROME_PRTIME_MS
    if 15_000_000_000 > value >= 12_900_000_000:              # 11 digits: WebKit seconds
        return UNIT_CHROME_PRTIME_S
    return UNIT_UNIX_S


def time_reading(raw: Any, *, unit: str | None = None,
                 precision: str | None = None, utc: str | None = None) -> dict[str, Any] | None:
    """Build the preserved reading of one source-native timestamp field.

    The raw integer/string is kept verbatim; ``unit``/``precision`` describe the
    source encoding instead of silently flattening everything to one clock.
    ``utc`` is the parser-normalised instant (ISO-8601, UTC) when available.
    """
    if raw is None:
        return None
    resolved_unit = unit or infer_time_unit(raw)
    return {
        'raw': raw if isinstance(raw, (int, str, float, bool)) else str(raw),
        'raw_type': type(raw).__name__,
        'unit': resolved_unit,
        'epoch': _EPOCHS.get(resolved_unit),
        'precision': precision or PRECISION_BY_UNIT.get(resolved_unit, 'unknown'),
        'utc': utc,
    }


def datetime_to_utc_iso(value: Any) -> str | None:
    if not isinstance(value, _dt.datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=_dt.timezone.utc)
    return value.astimezone(_dt.timezone.utc).isoformat()


def normalize_url(url: str | None) -> str:
    """Normalise a URL only for *display grouping* of the same link.

    Correlation never uses this to merge records; it only lets the report show
    that ``https://Example.COM:443/a`` and ``https://example.com/a`` are the
    same link spelling.  The exact stored URL remains on every trace.
    """
    if not url:
        return ''
    try:
        parsed = urllib.parse.urlsplit(url.strip())
        scheme = (parsed.scheme or 'http').lower()
        host = (parsed.hostname or '').lower()
        port = parsed.port
        if (scheme == 'http' and port == 80) or (scheme == 'https' and port == 443):
            port = None
        netloc = host + (f':{port}' if port else '')
        path = parsed.path or '/'
        query = parsed.query
        return urllib.parse.urlunsplit((scheme, netloc, path, query, ''))
    except (ValueError, AttributeError):
        return url.strip()


def path_basename(path: str | None) -> str:
    if not path:
        return ''
    return os.path.basename(path.replace('\\', '/').rstrip('/'))


def _iso_sort_key(iso_text: str | None) -> tuple[int, _dt.datetime]:
    if not iso_text:
        return (1, _dt.datetime.max.replace(tzinfo=_dt.timezone.utc))
    try:
        return (0, _dt.datetime.fromisoformat(iso_text))
    except ValueError:
        return (0, _dt.datetime.max.replace(tzinfo=_dt.timezone.utc))


# ---------------------------------------------------------------------------
# Trace extraction from Hindsight items
# ---------------------------------------------------------------------------

def identify_source(item: Any) -> str | None:
    """Best-effort source id for a parsed DownloadItem without explicit provenance."""
    row_type = getattr(item, 'row_type', '') or ''
    class_module = type(item).__module__ or ''
    source_item = getattr(item, 'source_item', None) or ''
    if 'shared_proto_db' in row_type or 'shared_proto_db' in str(source_item):
        return SOURCE_CHROME_PROTO_DB
    if 'firefox' in class_module.lower() or 'places.sqlite' in str(source_item):
        return SOURCE_FIREFOX_PLACES
    if row_type.startswith('download'):
        return SOURCE_CHROME_HISTORY
    return None


def _fallback_native_fields(item: Any) -> dict[str, Any]:
    """Preserve an item's own fields when the parser attached no raw record."""
    fields: dict[str, Any] = {}
    for key, value in vars(item).items():
        if key.startswith('_') or key in ('download_provenance',):
            continue
        if key in ('timestamp',):
            continue
        fields[key] = json_safe_value(value)
    return fields


def trace_from_item(item: Any) -> dict[str, Any]:
    """Convert one parsed download record into a source-preserving evidence trace."""
    provenance = getattr(item, 'download_provenance', None) or {}
    source_id = provenance.get('source_id') or identify_source(item) or 'unknown-source'

    timestamps: dict[str, Any] = {}
    raw_times = provenance.get('raw_timestamps') or {}
    # Map the parser's normalized datetime attributes back onto each raw reading.
    normalized_attrs = {
        'start_time': getattr(item, 'start_time', None),
        'end_time': getattr(item, 'end_time', None),
        'last_access_time': getattr(item, 'last_access_time', None),
    }
    for field_name, reading in raw_times.items():
        normalized_utc = datetime_to_utc_iso(normalized_attrs.get(field_name))
        if isinstance(reading, dict):
            reading = dict(reading)
            # The parser-built reading may carry utc=None; the parsed item's
            # datetime is the authoritative normalized instant, so fill/refresh it.
            if normalized_utc or not reading.get('utc'):
                reading['utc'] = normalized_utc
            timestamps[field_name] = reading
        else:
            timestamps[field_name] = time_reading(
                reading, utc=normalized_utc)
    if not timestamps:
        # No raw capture (e.g. third-party callers): keep the normalized times
        # with their source precision marker if the datetime carries one.
        for field_name, dt_value in normalized_attrs.items():
            if dt_value is None:
                continue
            precision = getattr(dt_value, 'precision', None)
            timestamps[field_name] = {
                'raw': datetime_to_utc_iso(dt_value),
                'raw_type': type(dt_value).__name__,
                'unit': UNIT_ISO,
                'epoch': None,
                'precision': precision or 'unspecified',
                'utc': datetime_to_utc_iso(dt_value),
            }

    native_fields = provenance.get('raw_fields')
    if native_fields is None:
        native_fields = _fallback_native_fields(item)
    else:
        native_fields = json_safe_value(native_fields)

    stable_ids = dict(provenance.get('stable_ids') or {})
    if not stable_ids.get('guid') and getattr(item, 'guid', None):
        stable_ids['guid'] = item.guid
    if not stable_ids and getattr(item, 'download_id', None) is not None:
        # The proto parser already uses the GUID as download_id; History uses the
        # SQLite row id.  Keep the namespace explicit so they never collide.
        if source_id == SOURCE_CHROME_PROTO_DB:
            stable_ids.setdefault('leveldb_key', f'21_{item.download_id}')
        else:
            stable_ids.setdefault('source_row_id', item.download_id)

    target = (getattr(item, 'target_path', None) or getattr(item, 'current_path', None)
              or getattr(item, 'full_path', None) or getattr(item, 'value', None))
    start_utc = (timestamps.get('start_time') or {}).get('utc') \
        if isinstance(timestamps.get('start_time'), dict) else None

    return {
        'source_id': source_id,
        'source_title': SOURCE_META.get(source_id, {}).get('title', source_id),
        'profile': getattr(item, 'profile', None),
        'artifact_path': provenance.get('artifact_path') or getattr(item, 'source_item', None),
        'artifact_kind': provenance.get('artifact_kind') or SOURCE_META.get(source_id, {}).get('store'),
        'locator': provenance.get('locator') or {
            'kind': 'item',
            'row_type': getattr(item, 'row_type', None),
            'download_id': json_safe_value(getattr(item, 'download_id', None)),
        },
        'row_type': getattr(item, 'row_type', None),
        'stable_ids': {k: json_safe_value(v) for k, v in stable_ids.items() if v is not None},
        'url': getattr(item, 'url', None) or '',
        'url_chain': [u for u in (getattr(item, 'url_chain', None) or []) if u],
        'native_fields': native_fields,
        'timestamps': timestamps,
        'evidence_summary': {
            'target_path': target,
            'target_basename': path_basename(target),
            'state': getattr(item, 'state', None),
            'state_friendly': getattr(item, 'state_friendly', None),
            'received_bytes': getattr(item, 'received_bytes', None),
            'total_bytes': getattr(item, 'total_bytes', None),
            'referrer': getattr(item, 'referrer', None),
            'mime_type': getattr(item, 'mime_type', None),
            'start_utc': start_utc,
        },
    }


def is_canonical_download_item(item: Any) -> bool:
    """True for primary download records, excluding timeline alias copies.

    The History parser emits a second ``download (opened)`` row for the
    last-access time; that is a time-view alias of the same record, not another
    trace, and must not be counted as separate evidence.
    """
    row_type = getattr(item, 'row_type', '') or ''
    if not row_type.startswith('download'):
        return False
    return '(opened)' not in row_type


def traces_from_items(items: Iterable[Any], *, include_opened_aliases: bool = False) -> list[dict[str, Any]]:
    traces = []
    for item in items:
        if not include_opened_aliases and not is_canonical_download_item(item):
            continue
        traces.append(trace_from_item(item))
    return traces


# ---------------------------------------------------------------------------
# Source readiness (partial reads)
# ---------------------------------------------------------------------------

def normalize_readiness(readiness: Sequence[dict[str, Any]] | dict[str, dict[str, Any]] | None
                        ) -> dict[tuple[str | None, str], dict[str, Any]]:
    """Normalise readiness input into ``{(profile, source_id): entry}``.

    Accepts either a list of readiness dicts (each may carry ``profile``) or a
    mapping of ``source_id -> entry`` for the single-profile / direct-API case.
    """
    index: dict[tuple[str | None, str], dict[str, Any]] = {}
    if readiness is None:
        return index
    if isinstance(readiness, dict):
        iterable = [dict(entry, source_id=sid) if isinstance(entry, dict)
                    else {'source_id': sid, 'status': entry}
                    for sid, entry in readiness.items()]
    else:
        iterable = list(readiness)
    for entry in iterable:
        if not isinstance(entry, dict):
            continue
        source_id = entry.get('source_id')
        if not source_id:
            continue
        profile = entry.get('profile')
        index[(profile, source_id)] = entry
        # Also index the source alone when no profile is pinned, so direct
        # callers and single-profile runs match.
        index.setdefault((None, source_id), entry)
    return index


def _readiness_for(trace: dict[str, Any], readiness_index) -> dict[str, Any] | None:
    return readiness_index.get((trace.get('profile'), trace['source_id'])) \
        or readiness_index.get((None, trace['source_id']))


def readiness_from_session(session: Any, traces: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build source readiness entries from an AnalysisSession's ArtifactResults.

    The session records one ArtifactResult per profile per artifact key, including
    the propagated unparsed-source details (exact file and reason) when a source
    was read partially.
    """
    entries: list[dict[str, Any]] = []
    results_by_profile = getattr(session, 'artifact_results', None) or {}
    seen = set()
    trace_sources = {(t.get('profile'), t['source_id']) for t in traces}

    for profile, results in results_by_profile.items():
        for key, result in (results or {}).items():
            source_id = ARTIFACT_KEY_TO_SOURCE.get(key)
            if source_id is None:
                continue
            details_sources = []
            for pair in getattr(result, 'unparsed_source_details', None) or []:
                name, reason = (pair if isinstance(pair, (list, tuple)) else (pair, ''))
                relative = name
                if profile and isinstance(name, str) and name.startswith(profile):
                    relative = os.path.relpath(name, profile)
                details_sources.append({'name': name, 'relative_path': relative, 'reason': reason})
            details_records = []
            for pair in getattr(result, 'unparsed_record_details', None) or []:
                name, reason = (pair if isinstance(pair, (list, tuple)) else (pair, ''))
                details_records.append({'name': name, 'reason': reason})

            status = getattr(result, 'status', None)
            if status == 'partial' or result.is_partial:
                status = STATUS_PARTIAL
            elif status == 'failed':
                status = STATUS_FAILED
            elif status == 'skipped':
                status = STATUS_SKIPPED
            else:
                status = STATUS_COMPLETE

            entry = {
                'profile': profile,
                'source_id': source_id,
                'source_title': SOURCE_META.get(source_id, {}).get('title', source_id),
                'artifact_key': key,
                'status': status,
                'records_parsed': getattr(result, 'count', None),
                'unparsed_sources': details_sources,
                'unparsed_records': getattr(result, 'unparsed_records', 0) or 0,
                'unparsed_record_details': details_records,
                'detail': getattr(result, 'detail', None),
            }
            entries.append(entry)
            seen.add((profile, source_id))

    # Sources that produced traces but have no ArtifactResult (direct item lists
    # or callers that bypassed the driver) are reported as read, with the caveat
    # that no read-completeness probe ran.
    for profile, source_id in sorted(trace_sources, key=lambda x: (str(x[0]), x[1])):
        if (profile, source_id) in seen:
            continue
        entries.append({
            'profile': profile,
            'source_id': source_id,
            'source_title': SOURCE_META.get(source_id, {}).get('title', source_id),
            'artifact_key': None,
            'status': STATUS_COMPLETE,
            'records_parsed': None,
            'unparsed_sources': [],
            'unparsed_records': 0,
            'unparsed_record_details': [],
            'detail': None,
            'completeness_note': 'No parser readiness record was available; completeness is '
                                 'inferred from the traces supplied.',
        })

    # ParseResult carries counts but not the per-file failure detail (its shape is
    # part of the parser/driver contract), so re-probe the incomplete download
    # sources through the same shared readers to name the exact file and reason.
    for entry in entries:
        if entry.get('status') not in (STATUS_PARTIAL, STATUS_FAILED):
            continue
        if entry.get('unparsed_sources'):
            continue
        entry['unparsed_sources'] = probe_source_failures(entry)

    return entries


def probe_source_failures(entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Re-run the read-only damage probe for one incomplete download source.

    Uses Hindsight's own LevelDB iteration helper so the reported file name and
    reason match what the parser logged.  Any probe failure is itself recorded as
    a source problem rather than swallowed.
    """
    source_id = entry.get('source_id')
    profile = entry.get('profile')
    if not profile:
        if entry.get('detail'):
            return [{'name': entry.get('artifact_key') or source_id,
                     'relative_path': None, 'reason': str(entry['detail'])}]
        return []

    if source_id == SOURCE_CHROME_PROTO_DB:
        ldb_dir = os.path.join(str(profile), 'shared_proto_db')
        if not os.path.isdir(ldb_dir):
            return [{'name': ldb_dir, 'relative_path': 'shared_proto_db',
                     'reason': entry.get('detail') or 'shared_proto_db directory missing'}]
        try:
            from pyhindsight.browsers.webbrowser import ParseFailures
            from pyhindsight.lib.ccl_chromium_reader.storage_formats import ccl_leveldb
            from pyhindsight import utils

            failures = ParseFailures('shared_proto_db downloads')
            raw_db = ccl_leveldb.RawLevelDb(pathlib.Path(ldb_dir))
            try:
                for _record in utils.iterate_leveldb_records(raw_db, failures):
                    pass
            finally:
                raw_db.close()
            return [{'name': name,
                     'relative_path': os.path.relpath(name, profile) if os.path.exists(name) else name,
                     'reason': reason}
                    for name, reason in failures.sources] or [
                {'name': ldb_dir, 'relative_path': 'shared_proto_db',
                 'reason': entry.get('detail') or 'reported partial read without a located file'}]
        except Exception as exc:  # pragma: no cover - defensive probe path
            return [{'name': ldb_dir, 'relative_path': 'shared_proto_db',
                     'reason': f'failure probe errored: {exc}'}]

    if entry.get('detail'):
        relative = 'History' if source_id == SOURCE_CHROME_HISTORY else (
            'places.sqlite' if source_id == SOURCE_FIREFOX_PLACES else None)
        return [{'name': entry.get('artifact_key') or relative or source_id,
                 'relative_path': relative, 'reason': str(entry['detail'])}]
    return []


# ---------------------------------------------------------------------------
# Correlation engine (pure, order-independent)
# ---------------------------------------------------------------------------

class _UnionFind:
    def __init__(self, size):
        self.parent = list(range(size))
        self.rank = [0] * size

    def find(self, node):
        while self.parent[node] != node:
            self.parent[node] = self.parent[self.parent[node]]
            node = self.parent[node]
        return node

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        if self.rank[ra] < self.rank[rb]:
            ra, rb = rb, ra
        self.parent[rb] = ra
        if self.rank[ra] == self.rank[rb]:
            self.rank[ra] += 1


def _identity_keys(trace: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Stable identifiers a trace shares with other records.

    URL is deliberately absent.  GUID is the cross-source key (History
    ``downloads.guid`` == proto ``DownloadInfo.guid`` == LevelDB key suffix);
    source-local row ids/keys are namespaced so they never join across sources
    by coincidence.
    """
    profile = trace.get('profile') or ''
    ids = trace.get('stable_ids') or {}
    keys = []
    guid = ids.get('guid')
    if guid:
        keys.append(('guid', profile, str(guid)))
    row_id = ids.get('history_row_id') or ids.get('source_row_id')
    if row_id is not None:
        keys.append(('history-row-id', profile, f'{trace["source_id"]}:{row_id}'))
    leveldb_key = ids.get('leveldb_key')
    if leveldb_key:
        keys.append(('leveldb-key', profile, str(leveldb_key)))
    proto_id = ids.get('download_info_id')
    if proto_id is not None and guid:
        # Corroborating only: Chrome's DownloadInfo.id is the download-system id
        # and is recorded as native evidence; it is not used as a cross-source
        # merge key on its own.
        keys.append(('proto-download-id', profile, f'{guid}:{proto_id}'))
    return keys


def _trace_start_dt(trace: dict[str, Any]) -> _dt.datetime:
    reading = (trace.get('timestamps') or {}).get('start_time')
    utc = reading.get('utc') if isinstance(reading, dict) else None
    return _iso_sort_key(utc)[1]


def _source_problem_text(entry: dict[str, Any]) -> str:
    parts = []
    for source in entry.get('unparsed_sources') or []:
        location = source.get('relative_path') or source.get('name') or 'unknown source'
        reason = source.get('reason') or 'unreadable'
        parts.append(f'{location} ({reason})')
    if entry.get('unparsed_records'):
        parts.append(f"{entry['unparsed_records']} undecoded record(s)")
    if entry.get('detail') and not parts:
        parts.append(str(entry['detail']))
    return '; '.join(parts) or f"source status {entry.get('status')}"


def correlate_traces(traces: Sequence[dict[str, Any]],
                     readiness: Sequence[dict[str, Any]] | dict[str, dict[str, Any]] | None = None,
                     *, generated_at: str | None = None,
                     inputs: Sequence[str] | None = None,
                     timezone_name: str = 'UTC',
                     tool_version: str | None = None) -> dict[str, Any]:
    """Cluster traces into candidate download events and build the export report."""
    trace_list = [dict(t) for t in traces]

    # Stable trace ids, assigned in a canonical order so input order cannot move
    # an id or change a conclusion.
    trace_list.sort(key=lambda t: (
        str(t.get('profile') or ''), str(t.get('source_id') or ''),
        str(t.get('artifact_path') or ''),
        json.dumps(t.get('locator') or {}, sort_keys=True, default=str),
        str(t.get('url') or '')))
    for index, trace in enumerate(trace_list, start=1):
        trace['trace_id'] = f'TR-{index:03d}'

    readiness_index = normalize_readiness(readiness)

    # --- Cluster on shared stable identifiers only -----------------------
    uf = _UnionFind(len(trace_list))
    key_owners: dict[tuple[str, str, str], list[int]] = {}
    for index, trace in enumerate(trace_list):
        for key in _identity_keys(trace):
            key_owners.setdefault(key, []).append(index)
    shared_basis: dict[int, list[dict[str, Any]]] = {}
    for key, owners in key_owners.items():
        if len(owners) < 2:
            continue
        id_type, profile, value = key
        for owner in owners[1:]:
            uf.union(owners[0], owner)
        sources = sorted({trace_list[i]['source_id'] for i in owners})
        basis = {
            'identifier': id_type,
            'value': value,
            'profile': profile or None,
            'sources': sources,
            'strength': 'strong' if id_type in ('guid', 'leveldb-key') else 'corroborating',
            'why': 'shared stable download identifier; URL was not used',
        }
        for owner in owners:
            shared_basis.setdefault(owner, []).append(basis)

    clusters: dict[int, list[int]] = {}
    for index in range(len(trace_list)):
        clusters.setdefault(uf.find(index), []).append(index)

    # --- Build events in a deterministic time/identity order --------------
    event_members = []
    for members in clusters.values():
        members.sort(key=lambda i: trace_list[i]['trace_id'])
        event_members.append(members)
    event_members.sort(key=lambda members: (
        _trace_start_dt(trace_list[members[0]]),
        next((str((trace_list[i].get('stable_ids') or {}).get('guid') or '') for i in members), ''),
        trace_list[members[0]].get('url') or '',
    ))

    events = []
    trace_to_event: dict[str, str] = {}
    for event_index, members in enumerate(event_members, start=1):
        event_id = f'DL-{event_index:03d}'
        member_traces = [trace_list[i] for i in members]
        for trace in member_traces:
            trace_to_event[trace['trace_id']] = event_id

        source_ids = sorted({t['source_id'] for t in member_traces})
        cross_source = len(source_ids) > 1

        # Match basis, de-duplicated by (identifier, value).
        basis_seen = set()
        match_basis = []
        for member_index in members:
            for basis in shared_basis.get(member_index, []):
                marker = (basis['identifier'], basis['value'])
                if marker in basis_seen:
                    continue
                basis_seen.add(marker)
                match_basis.append(basis)
        match_basis.sort(key=lambda b: (b['identifier'] != 'guid', b['identifier'], b['value']))

        start_readings = [
            (t.get('timestamps') or {}).get('start_time') for t in member_traces
        ]
        start_utc_values = [r.get('utc') for r in start_readings if isinstance(r, dict) and r.get('utc')]
        time_span_seconds = None
        if len(start_utc_values) >= 2:
            dts = [_iso_sort_key(v)[1] for v in start_utc_values]
            time_span_seconds = abs((max(dts) - min(dts)).total_seconds())

        target_names = {t['evidence_summary'].get('target_basename') for t in member_traces
                        if t['evidence_summary'].get('target_basename')}
        byte_sizes = {t['evidence_summary'].get('total_bytes') for t in member_traces
                      if t['evidence_summary'].get('total_bytes') is not None}

        member_readiness = [_readiness_for(t, readiness_index) for t in member_traces]
        partial_entries = [r for r in member_readiness if r and r.get('status') in
                           (STATUS_PARTIAL, STATUS_FAILED)]

        pending_reasons = []
        for entry in partial_entries:
            pending_reasons.append(
                f"source {entry.get('source_id')} is {entry.get('status')}: "
                f"{_source_problem_text(entry)}; recovered traces are shown, but the "
                f"unreadable region may hold additional records for this download")

        if cross_source and not partial_entries:
            status = EVENT_CONFIRMED_CROSS_SOURCE
        elif cross_source:
            status = EVENT_CROSS_SOURCE_PENDING
        elif partial_entries:
            status = EVENT_SINGLE_PENDING
        else:
            status = EVENT_SINGLE_COMPLETE

        events.append({
            'event_id': event_id,
            'status': status,
            'cross_source': cross_source,
            'member_trace_ids': [t['trace_id'] for t in member_traces],
            'source_ids': source_ids,
            'url': member_traces[0].get('url'),
            'match_basis': match_basis,
            'local_corroboration': {
                'same_profile': len({t.get('profile') for t in member_traces}) == 1,
                'target_filenames': sorted(n for n in target_names if n),
                'target_filename_agrees': len(target_names) == 1 and bool(target_names),
                'total_bytes_values': sorted(byte_sizes, key=str),
                'start_time_span_seconds': time_span_seconds,
                'note': 'Local evidence supports the stable-id match; it is never the '
                        'sole basis for joining two sources.',
            },
            'time_readings': [
                {'trace_id': t['trace_id'], 'source_id': t['source_id'],
                 'start_time': (t.get('timestamps') or {}).get('start_time'),
                 'end_time': (t.get('timestamps') or {}).get('end_time')}
                for t in member_traces
            ],
            'pending_verification': bool(pending_reasons),
            'pending_reasons': pending_reasons,
        })

    # --- URL groups: the question the investigator asked ------------------
    url_groups_map: dict[str, list[str]] = {}
    for trace in trace_list:
        url_groups_map.setdefault(trace.get('url') or '', []).append(trace['trace_id'])

    url_groups = []
    verification_queue = []
    for url in sorted(url_groups_map, key=lambda u: (normalize_url(u), u)):
        trace_ids = url_groups_map[url]
        group_event_ids = sorted({trace_to_event[tid] for tid in trace_ids},
                                key=lambda eid: int(eid.split('-')[1]))
        group_traces = [next(t for t in trace_list if t['trace_id'] == tid) for tid in trace_ids]

        group_partial_sources = []
        for trace in group_traces:
            entry = _readiness_for(trace, readiness_index)
            if entry and entry.get('status') in (STATUS_PARTIAL, STATUS_FAILED):
                marker = (entry.get('profile'), entry.get('source_id'))
                if marker not in {(e.get('profile'), e.get('source_id')) for e in group_partial_sources}:
                    group_partial_sources.append(entry)

        # Same-URL traces that landed in different events: this is the
        # "second download" answer.  Traces inside one event are the multi-source
        # traces of a single download.
        distinct_events = len(group_event_ids)
        group_event_objects = [next(e for e in events if e['event_id'] == eid)
                               for eid in group_event_ids]
        cross_event_count = sum(1 for e in group_event_objects if e['cross_source'])
        if distinct_events >= 2:
            conclusion = URL_GROUP_TWO_OR_MORE
            multi_source_note = (f'; {cross_event_count} of them span multiple sources'
                                 if cross_event_count else '')
            headline = (f'{distinct_events} distinct download tasks share this URL '
                        f'(their stable download identifiers differ, so URL equality did '
                        f'not merge them){multi_source_note}.')
        else:
            only_event = group_event_objects[0]
            if only_event['cross_source']:
                conclusion = URL_GROUP_ONE_MULTI_TRACE
                sources = ' + '.join(only_event['source_ids'])
                headline = (f'One download left {len(trace_ids)} traces across '
                            f'{len(only_event["source_ids"])} sources ({sources}); the '
                            f'stable GUID joins the original records.')
            else:
                conclusion = URL_GROUP_ONE_SINGLE_TRACE
                headline = 'One download is evidenced by a single source trace.'

        # A partial source anywhere in the group puts a verification caveat on
        # every event of the group: absence of a counterpart trace is not proof.
        group_pending = bool(group_partial_sources)
        for event_id in group_event_ids:
            event = next(e for e in events if e['event_id'] == event_id)
            if group_pending and not event['pending_verification']:
                event['pending_verification'] = True
                event['status'] = (EVENT_SINGLE_PENDING
                                   if event['status'] == EVENT_SINGLE_COMPLETE
                                   else EVENT_CROSS_SOURCE_PENDING)
            for entry in group_partial_sources:
                reason = (f'URL group shares incomplete source {entry.get("source_id")}: '
                          f'{_source_problem_text(entry)}')
                if reason not in event['pending_reasons']:
                    event['pending_reasons'].append(reason)

        # Conservative suggestions for same-URL traces not joined by a stable id.
        suggestions = []
        by_event: dict[str, list[dict[str, Any]]] = {}
        for trace in group_traces:
            by_event.setdefault(trace_to_event[trace['trace_id']], []).append(trace)
        event_lists = list(by_event.values())
        for i in range(len(event_lists)):
            for j in range(i + 1, len(event_lists)):
                for left in event_lists[i]:
                    for right in event_lists[j]:
                        score_notes = []
                        if left.get('profile') and left.get('profile') == right.get('profile'):
                            score_notes.append('same profile')
                        lb = left['evidence_summary'].get('target_basename')
                        rb = right['evidence_summary'].get('target_basename')
                        if lb and rb and lb == rb:
                            score_notes.append('same target filename')
                        lt = _trace_start_dt(left)
                        rt = _trace_start_dt(right)
                        if lt != _dt.datetime.max.replace(tzinfo=_dt.timezone.utc) and \
                                rt != _dt.datetime.max.replace(tzinfo=_dt.timezone.utc):
                            delta = abs((lt - rt).total_seconds())
                            if delta <= 5:
                                score_notes.append(f'start times {delta:.0f}s apart')
                        lbytes = left['evidence_summary'].get('total_bytes')
                        rbytes = right['evidence_summary'].get('total_bytes')
                        if lbytes and rbytes and lbytes == rbytes:
                            score_notes.append('same total bytes')
                        suggestions.append({
                            'trace_ids': [left['trace_id'], right['trace_id']],
                            'event_ids': [trace_to_event[left['trace_id']],
                                          trace_to_event[right['trace_id']]],
                            'url': url,
                            'local_evidence': score_notes,
                            'action': 'Do not merge on URL. Compare stable identifiers and '
                                      'the original records; the local evidence above is '
                                      'corroboration only and stays pending verification.',
                        })

        url_groups.append({
            'url': url,
            'normalized_url': normalize_url(url),
            'conclusion': conclusion,
            'headline': headline,
            'event_ids': group_event_ids,
            'trace_ids': trace_ids,
            'trace_count': len(trace_ids),
            'source_ids': sorted({t['source_id'] for t in group_traces}),
            'incomplete_sources': [
                {'profile': e.get('profile'), 'source_id': e.get('source_id'),
                 'problem': _source_problem_text(e)}
                for e in group_partial_sources],
            'pending_verification': group_pending,
            'possible_links': suggestions,
        })

        for entry in group_partial_sources:
            verification_queue.append({
                'kind': 'incomplete_source',
                'url': url,
                'source_id': entry.get('source_id'),
                'profile': entry.get('profile'),
                'problem': _source_problem_text(entry),
                'action': 'Re-extract or repair the source named above and re-run the '
                          'correlation; recover any records in the unparsed region before '
                          'closing the count of traces for this link.',
            })
        for suggestion in suggestions:
            verification_queue.append({
                'kind': 'same_url_not_joined',
                'url': url,
                'trace_ids': suggestion['trace_ids'],
                'action': suggestion['action'],
                'local_evidence': suggestion['local_evidence'],
            })

    for event in events:
        if event['pending_verification'] and not any(
                q.get('kind') == 'event_pending' and q.get('event_id') == event['event_id']
                for q in verification_queue):
            verification_queue.append({
                'kind': 'event_pending',
                'event_id': event['event_id'],
                'url': event['url'],
                'reasons': event['pending_reasons'],
                'action': 'Verify the missing/incomplete source traces cited below before '
                          'stating this event as a complete reconstruction.',
            })

    # --- Source readiness section (all sources seen) ---------------------
    sources_section = []
    seen_sources = set()
    for trace in trace_list:
        entry = _readiness_for(trace, readiness_index)
        key = (trace.get('profile'), trace['source_id'])
        if key in seen_sources:
            continue
        seen_sources.add(key)
        if entry is None:
            entry = {'profile': trace.get('profile'), 'source_id': trace['source_id'],
                     'source_title': trace.get('source_title'), 'status': STATUS_UNKNOWN,
                     'unparsed_sources': [], 'unparsed_records': 0}
        sources_section.append(entry)
    # Include readiness entries for sources with no traces (e.g. a failed read).
    for entry in readiness_index.values():
        key = (entry.get('profile'), entry.get('source_id'))
        if key not in seen_sources and (entry.get('status') in (STATUS_PARTIAL, STATUS_FAILED)):
            seen_sources.add(key)
            sources_section.append(entry)
    sources_section.sort(key=lambda e: (str(e.get('profile') or ''), str(e.get('source_id') or '')))

    cross_source_events = sum(1 for e in events if e['cross_source'])
    pending_events = sum(1 for e in events if e['pending_verification'])
    partial_sources = sum(1 for s in sources_section if s.get('status') in
                         (STATUS_PARTIAL, STATUS_FAILED))

    report = {
        'report_type': 'hindsight-download-correlation',
        'format_version': '1.0',
        'generated_at': generated_at or _dt.datetime.now(_dt.timezone.utc).isoformat(),
        'tool': {'name': 'Hindsight', 'version': tool_version or _TOOL_VERSION},
        'time_policy': {
            'display_timezone': timezone_name,
            'preserve_native_values_and_precision': True,
            'rule': 'Raw source timestamp integers and their unit/epoch/precision are kept '
                    'per trace; normalized UTC instants are derived, never substituted.',
        },
        'correlation_rules': [
            'Join traces only on shared stable download identifiers (GUID) within the same profile.',
            'URL equality groups the question but never merges records by itself.',
            'A partially read source keeps its recovered traces and marks affected events pending_verification.',
            'Input order does not affect ids, grouping or conclusions.',
        ],
        'inputs': list(inputs or []),
        'sources': sources_section,
        'traces': trace_list,
        'events': events,
        'url_groups': url_groups,
        'verification_queue': verification_queue,
        'summary': {
            'url_groups': len(url_groups),
            'distinct_download_events': len(events),
            'evidence_traces': len(trace_list),
            'cross_source_events': cross_source_events,
            'single_source_events': len(events) - cross_source_events,
            'pending_events': pending_events,
            'incomplete_sources': partial_sources,
            'same_url_unjoined_pairs': sum(len(g['possible_links']) for g in url_groups),
        },
    }
    return report


def build_report_from_items(items: Iterable[Any],
                           readiness: Sequence[dict[str, Any]] | dict[str, dict[str, Any]] | None = None,
                           **kwargs: Any) -> dict[str, Any]:
    """Convenience entry: Hindsight DownloadItem objects in, report dict out."""
    return correlate_traces(traces_from_items(items), readiness, **kwargs)


# ---------------------------------------------------------------------------
# Session adapter
# ---------------------------------------------------------------------------

def report_from_session(session: Any, *, generated_at: str | None = None) -> dict[str, Any]:
    """Build the correlation report from a finished ``AnalysisSession``."""
    from pyhindsight.browsers.webbrowser import WebBrowser

    items = [item for item in getattr(session, 'parsed_artifacts', [])
             if isinstance(item, WebBrowser.DownloadItem)]
    traces = traces_from_items(items)
    readiness = readiness_from_session(session, traces)

    timezone = getattr(session, 'timezone', None)
    timezone_name = 'UTC'
    if isinstance(timezone, _dt.tzinfo):
        timezone_name = getattr(timezone, 'key', None) or str(timezone)
    elif isinstance(timezone, str) and timezone:
        timezone_name = timezone

    inputs = list(getattr(session, 'profile_paths', None) or [])
    if not inputs and getattr(session, 'input_path', None):
        inputs = [session.input_path]

    return correlate_traces(
        traces, readiness,
        generated_at=generated_at,
        inputs=inputs,
        timezone_name=timezone_name,
        tool_version=getattr(session, 'hindsight_version', None) or _TOOL_VERSION)


# ---------------------------------------------------------------------------
# Renderers / writers
# ---------------------------------------------------------------------------

def report_to_json(report: dict[str, Any], *, indent: int = 2) -> str:
    return json.dumps(report, ensure_ascii=False, indent=indent, default=str, sort_keys=False)


def write_json_report(report: dict[str, Any], path: str) -> str:
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(report_to_json(report))
        handle.write('\n')
    return os.path.abspath(path)


def _md_escape(text: Any) -> str:
    if text is None:
        return ''
    return str(text).replace('|', '\\|').replace('\n', ' ')


def _md_time_reading(reading: dict[str, Any] | None) -> str:
    if not isinstance(reading, dict):
        return ''
    raw = reading.get('raw')
    unit = reading.get('unit', '')
    precision = reading.get('precision', '')
    utc = reading.get('utc') or ''
    return f'raw `{raw}` ({unit}, {precision}); UTC {utc}'


def report_to_markdown(report: dict[str, Any]) -> str:
    """Human-readable investigation export that walks evidence to originals."""
    lines: list[str] = []
    add = lines.append

    add('# Hindsight download-chain correlation report')
    add('')
    add(f"- Generated: {report['generated_at']}")
    add(f"- Tool: Hindsight {report['tool']['version']}")
    add(f"- Display timezone policy: native values/precision preserved; normalized times in UTC")
    for source_input in report.get('inputs', []):
        add(f"- Input profile: `{source_input}`")
    add('')

    summary = report['summary']
    add('## Bottom line')
    add('')
    add(f"- Same-link groups: **{summary['url_groups']}**")
    add(f"- Distinct download events: **{summary['distinct_download_events']}**")
    add(f"- Original evidence traces: **{summary['evidence_traces']}**")
    add(f"- Events evidenced by multiple sources: **{summary['cross_source_events']}**")
    add(f"- Events with pending verification: **{summary['pending_events']}**")
    add(f"- Incomplete sources: **{summary['incomplete_sources']}**")
    add('')
    for group in report['url_groups']:
        add(f"### Link `{group['url']}`")
        add('')
        add(f"- Verdict: **{group['conclusion']}**")
        add(f"- {group['headline']}")
        add(f"- Events: {', '.join(group['event_ids'])}; traces: {group['trace_count']} "
            f"from sources {', '.join(group['source_ids'])}")
        if group['incomplete_sources']:
            for source in group['incomplete_sources']:
                add(f"- ⚠️ Incomplete source `{source['source_id']}`: {source['problem']} "
                    f"— traces already recovered are retained; this group stays **pending verification**.")
        for suggestion in group['possible_links']:
            add(f"- Possible (not merged) link between {', '.join(suggestion['trace_ids'])}: "
                f"{', '.join(suggestion['local_evidence']) or 'no local corroboration'}; "
                f"URL alone is not a merge key.")
        add('')

    add('## Source readability (which source is incomplete)')
    add('')
    add('| Source | Profile | Status | Parsed | Unparsed sources | Unparsed records |')
    add('| --- | --- | --- | --- | --- | --- |')
    for source in report['sources']:
        problems = '<br>'.join(
            f"{_md_escape(s.get('relative_path') or s.get('name'))}: {_md_escape(s.get('reason'))}"
            for s in source.get('unparsed_sources') or []) or _md_escape(source.get('detail') or '')
        add(f"| {_md_escape(source.get('source_title') or source.get('source_id'))} "
            f"({_md_escape(source.get('source_id'))}) "
            f"| `{_md_escape(source.get('profile') or '')}` "
            f"| **{_md_escape(source.get('status'))}** "
            f"| {source.get('records_parsed') if source.get('records_parsed') is not None else '—'} "
            f"| {problems or '—'} | {source.get('unparsed_records', 0)} |")
    add('')
    for source in report['sources']:
        for problem in source.get('unparsed_sources') or []:
            add(f"- Incomplete source detail: `{problem.get('name')}` — {problem.get('reason')}")
    add('')

    add('## Download events (candidate real downloads)')
    add('')
    for event in report['events']:
        add(f"### {event['event_id']} — {event['status']}")
        add('')
        add(f"- URL: `{event['url']}`")
        add(f"- Sources: {', '.join(event['source_ids'])}; traces: {', '.join(event['member_trace_ids'])}")
        if event['match_basis']:
            for basis in event['match_basis']:
                add(f"- Joined on **{basis['identifier']}** = `{_md_escape(basis['value'])}` "
                    f"across {', '.join(basis['sources'])} ({basis['strength']})")
        corr = event['local_corroboration']
        span = corr['start_time_span_seconds']
        span_text = f'{span}s' if span is not None else '—'
        add(f"- Local corroboration: target filename agrees={corr['target_filename_agrees']} "
            f"{corr['target_filenames']}; total bytes={corr['total_bytes_values']}; "
            f"start spread={span_text}")
        for reading in event['time_readings']:
            add(f"  - {reading['trace_id']} ({reading['source_id']}) start: "
                f"{_md_time_reading(reading['start_time'])}")
        if event['pending_reasons']:
            for reason in event['pending_reasons']:
                add(f"- ⚠️ Pending verification: {_md_escape(reason)}")
        add('')

    add('## Evidence traces — locate the original records')
    add('')
    add('Each trace below is one source record.  `locator` is the path back to the '
        'original row/key; `native_fields` preserves that source\'s own columns and '
        'values; `timestamps` preserves the raw integer and precision.')
    add('')
    for trace in report['traces']:
        add(f"### {trace['trace_id']} — {trace['source_id']}")
        add('')
        add(f"- Source: {trace.get('source_title') or trace['source_id']}")
        add(f"- Profile: `{_md_escape(trace.get('profile') or '')}`")
        add(f"- Artifact path (relative to profile): `{_md_escape(trace.get('artifact_path') or '')}`")
        add(f"- Locator: `{_md_escape(json.dumps(trace.get('locator') or {}, ensure_ascii=False, sort_keys=True))}`")
        add(f"- Stable identifiers: `{_md_escape(json.dumps(trace.get('stable_ids') or {}, ensure_ascii=False, sort_keys=True))}`")
        summary = trace.get('evidence_summary') or {}
        add(f"- Recovered value: target `{_md_escape(summary.get('target_path') or '')}`; "
            f"state={_md_escape(summary.get('state_friendly') or summary.get('state'))}; "
            f"bytes={summary.get('received_bytes')}/{summary.get('total_bytes')}")
        for field_name, reading in (trace.get('timestamps') or {}).items():
            add(f"- Timestamp `{field_name}`: {_md_time_reading(reading)}")
        add('- Native source fields:')
        add('')
        add('```json')
        add(json.dumps(trace.get('native_fields') or {}, ensure_ascii=False, indent=2, default=str))
        add('```')
        add('')

    add('## Verification queue')
    add('')
    if not report['verification_queue']:
        add('- None: every link group is fully joined and every source read cleanly.')
    for item in report['verification_queue']:
        add(f"- **{item.get('kind')}** ({item.get('event_id') or item.get('source_id') or item.get('url')}): "
            f"{_md_escape(item.get('action') or item.get('problem') or '')}")
        if item.get('problem'):
            add(f"  - Problem: {_md_escape(item['problem'])}")
    add('')
    add('---')
    add('Generated by Hindsight `pyhindsight.download_correlation`. '
        'URL equality groups the question; stable identifiers answer it.')
    return '\n'.join(lines) + '\n'


def write_markdown_report(report: dict[str, Any], path: str) -> str:
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(report_to_markdown(report))
    return os.path.abspath(path)


def write_reports(report: dict[str, Any], output_basename: str,
                  formats: Sequence[str] = ('json', 'markdown')) -> dict[str, str]:
    """Write ``<basename>.correlation.json`` / ``.correlation.md``."""
    written = {}
    if 'json' in formats:
        written['json'] = write_json_report(report, output_basename + '.correlation.json')
    if 'markdown' in formats or 'md' in formats:
        written['markdown'] = write_markdown_report(report, output_basename + '.correlation.md')
    return written


# ---------------------------------------------------------------------------
# Command line entry point: python -m pyhindsight.download_correlation
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='python -m pyhindsight.download_correlation',
        description='Correlate download records across Hindsight data sources and write '
                    'an evidence-linked investigation export (JSON + Markdown).')
    parser.add_argument('-i', '--input', required=True,
                        help='Browser profile directory (or a directory containing profiles).')
    parser.add_argument('-o', '--output', default='download-correlation',
                        help='Output basename; writes <output>.correlation.json and '
                             '<output>.correlation.md (default: download-correlation).')
    parser.add_argument('--format', choices=('json', 'markdown', 'both'), default='both',
                        help='Which export(s) to write (default: both).')
    parser.add_argument('-t', '--timezone', default='UTC',
                        help='Display timezone for normalized times (default UTC).')
    parser.add_argument('-l', '--log', default=None, help='Log file path.')
    parser.add_argument('--temp_dir', default=None, help='Temp directory for copied DBs.')
    parser.add_argument('--no_copy', action='store_true',
                        help='Read databases in place instead of copying them first.')
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    # Imported here so the pure correlation module stays lightweight and the
    # CLI shares Hindsight's real parse path (artifact filter + partial tracking).
    from pyhindsight.analysis import AnalysisSession
    from pyhindsight.artifact_filter import ArtifactFilter
    from pyhindsight.logging_setup import configure_logging
    from pyhindsight.utils import default_work_dir, parse_timezone

    output_dir = os.path.dirname(os.path.abspath(args.output)) or '.'
    os.makedirs(output_dir, exist_ok=True)
    log_path = args.log or os.path.join(output_dir, 'download-correlation.log')
    try:
        configure_logging(log_path, 'INFO')
    except Exception:
        # Logging setup must never block the export itself.
        pass

    timezone = parse_timezone(args.timezone) or _dt.timezone.utc
    temp_dir = args.temp_dir or os.path.join(default_work_dir(), 'hindsight-temp')

    session = AnalysisSession(
        input_path=os.path.abspath(args.input),
        timezone=timezone,
        no_copy=args.no_copy,
        temp_dir=temp_dir,
        log_path=log_path,
        artifact_filter=ArtifactFilter.from_selectors(['downloads']),
    )
    if not session.run():
        print(f"Correlation run failed: {session.fatal_error or 'unknown error'}", file=sys.stderr)
        return 1

    report = report_from_session(session)
    formats = ('json', 'markdown') if args.format == 'both' else (
        ('json',) if args.format == 'json' else ('markdown',))
    written = write_reports(report, os.path.abspath(args.output), formats=formats)

    summary = report['summary']
    print('Download correlation export complete:')
    print(f"  same-link groups:      {summary['url_groups']}")
    print(f"  distinct downloads:    {summary['distinct_download_events']}")
    print(f"  evidence traces:       {summary['evidence_traces']}")
    print(f"  cross-source events:   {summary['cross_source_events']}")
    print(f"  pending verification:  {summary['pending_events']} events, "
          f"{summary['incomplete_sources']} incomplete source(s)")
    for kind, path in written.items():
        print(f'  {kind}: {path}')
    for group in report['url_groups']:
        print(f"  link {group['url']}: {group['conclusion']} -> {', '.join(group['event_ids'])}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
