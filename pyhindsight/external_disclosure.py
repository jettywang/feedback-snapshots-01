"""External-facing representation of cache entries.

A cooperating unit is sometimes told only *whether* a given cache entry exists --
never which URL was fetched, which host held the profile, or what the query string
carried. The ordinary Hindsight output is built for the local investigator and keeps
all of that; this module builds the second representation the disclosure policy
allows to leave the building.

The transform is one-way and the local copy is untouched:

* the URL, the cache key, headers, ETag/Last-Modified and on-disk locations never
  cross the boundary. The entry keeps an opaque, salted id derived from its identity
  instead, so the same entry can be matched across two disclosures without anyone
  reconstructing the URL from the id;
* what can be *verified* survives: a body SHA-256 when Hindsight could establish one,
  the body size, and the content type, each read off the original record;
* whether a read finished survives. An entry whose body or metadata was not
  recovered, and a cache whose walk stopped part way, are marked rather than quietly
  presented as complete;
* only cache rows are emitted. History, cookies, logins and the rest describe
  browsing rather than the existence of a cached resource, so none of them belong in
  an existence disclosure.

The semantics are browser-neutral: Chrome's HTTP cache, its secondary cache
directories, Firefox's cache2 and the Firefox Cache API all become the same record
shape, with the originating browser named on ``record_source``.
"""

import datetime
import hashlib
import hmac
import logging
import secrets

from pyhindsight.browsers.webbrowser import (
    ARTIFACT_STATUS_FAILED,
    ARTIFACT_STATUS_PARTIAL,
    ARTIFACT_STATUS_SKIPPED,
    WebBrowser,
)

log = logging.getLogger(__name__)

# Prefix so an entry id is visibly what it is and never confused with a URL or with
# one of the raw digests (which are 64 hex characters with no prefix).
ENTRY_ID_PREFIX = 'hce_'
ENTRY_ID_DIGEST_LENGTH = 32

# Read-state vocabulary. "complete" is deliberately not the default spelling of a
# clean entry: partners reconcile on these strings, so they are fixed here rather
# than assembled per call and allowed to drift.
READ_STATE_COMPLETE = 'complete'
READ_STATE_PARTIAL = 'partial'
READ_STATE_UNREADABLE = 'unreadable'

# How an entry-level incompleteness presents. Kept separate from the read-state
# vocabulary above: cached_state says what is on disk, read_state says how much of
# it Hindsight recovered.
CACHED_STATE_CACHED = 'cached'
CACHED_STATE_EVICTED = 'evicted'

DATA_TYPE = 'hindsight:cache:disclosure'
MANIFEST_DATA_TYPE = 'hindsight:cache:disclosure_manifest'


def generate_salt():
    """Return a fresh random salt as 32 hex characters (16 random bytes)."""
    return secrets.token_hex(16)


def normalize_salt(salt):
    """Turn a user-supplied salt into the bytes HMAC expects.

    A salt passed on the command line is hex when ``--external-salt`` is used to make
    two runs comparable, but treating arbitrary text as UTF-8 keeps the option usable
    without forcing an encoding decision on the caller. Invalid hex simply falls back
    to the text form.
    """
    if salt is None:
        return None
    if isinstance(salt, bytes):
        return salt
    try:
        return bytes.fromhex(salt)
    except ValueError:
        return str(salt).encode('utf-8')


def entry_id(salt, identity):
    """Derive the stable, opaque id for one cache entry.

    HMAC rather than a plain hash of the URL: a partner holding the salt can confirm
    an id they were given, but cannot try candidate URLs against a disclosed file
    unless the salt was disclosed to them, and it never is.
    """
    digest = hmac.new(salt, identity.encode('utf-8'), hashlib.sha256).hexdigest()
    return ENTRY_ID_PREFIX + digest[:ENTRY_ID_DIGEST_LENGTH]


def browser_family(item, profile_families):
    """Name the engine family a record came from, without using its file paths.

    The variant Hindsight detected is the primary source; the item's own class is the
    fallback when a session was assembled without running profile detection (the
    unit tests build sessions that way). Paths are deliberately never consulted:
    they carry usernames and directory layouts that must not leave the boundary.
    """
    variant = profile_families.get(item.profile)
    if variant:
        return variant.lower()
    # Imported here rather than at module load to avoid an import cycle: the browser
    # modules import WebBrowser from webbrowser and never import this module.
    from pyhindsight.browsers.chrome import Chrome
    from pyhindsight.browsers.firefox import Firefox

    if isinstance(item, Firefox.CacheItem):
        return 'firefox'
    if isinstance(item, Chrome.CacheItem):
        return 'chrome'
    return 'unknown'


def content_type_of(item):
    """Extract a content type without touching the metadata object.

    Chrome's cache keeps headers on a ccl metadata object; Firefox's were already
    rendered into ``data_summary``. The summary is the one field both browsers fill,
    so it is the common source -- its " (N bytes)" tail is stripped, leaving just the
    type, or None when no type was recorded. A summary that is only a size
    ("123 bytes") has no type to give.
    """
    summary = item.data_summary or ''
    if not summary or summary.startswith('<'):
        return None
    type_part = summary.split(' (', 1)[0].strip()
    if not type_part or type_part.endswith(' bytes'):
        return None
    return type_part


def cached_state_of(item):
    """Say whether the entry still has a body on disk."""
    if item.data_summary == '<no data>' or item.data_summary == '<no body>':
        return CACHED_STATE_EVICTED
    if item.body_size:
        return CACHED_STATE_CACHED
    # No size and no explicit eviction marker: nothing was recovered to measure, so
    # this is reported as an evicted/body-less entry rather than inventing a body.
    return CACHED_STATE_EVICTED


def entry_read_state(item):
    """Read state derivable from the record itself.

    A withheld body hash does not make an entry partial: Hindsight still has the
    whole record and chose not to hash bytes it could not prove were the resource.
    Partial means the record is missing something that was expected to exist --
    headers that did not survive alongside a body, or a body that was never recovered.
    An evicted entry is not itself a partial read: the browser removed the body, so a
    record carrying only the entry's identity is a complete account of what remains.
    """
    if cached_state_of(item) == CACHED_STATE_EVICTED:
        return READ_STATE_COMPLETE
    # A body on disk with neither a metadata object (Chrome) nor rendered headers
    # (Firefox) means the response metadata was lost; the entry's description is
    # incomplete even though the bytes survived.
    if not item.metadata and not item.http_headers_str:
        return READ_STATE_PARTIAL
    return READ_STATE_COMPLETE


def _profile_read_state(profile, artifact_results):
    """Map the cache artifact's recorded outcome to a disclosure read state."""
    result = artifact_results.get(profile, {}).get('cache')
    if result is None:
        return READ_STATE_COMPLETE
    if result.status == ARTIFACT_STATUS_FAILED:
        return READ_STATE_UNREADABLE
    if result.status == ARTIFACT_STATUS_SKIPPED:
        return READ_STATE_COMPLETE
    if result.status == ARTIFACT_STATUS_PARTIAL or result.unparsed_sources or result.unparsed_records:
        return READ_STATE_PARTIAL
    return READ_STATE_COMPLETE


PROFILE_ID_PREFIX = 'hcp_'
PROFILE_ID_DIGEST_LENGTH = 16


def profile_id(salt, profile):
    """Stable, opaque id for a profile, independent of row order.

    A positional index would shift when two runs happened to enumerate profiles in
    different orders, or when one profile's cache failed to produce rows, so the same
    profile could get different ids across disclosures. The profile's own path names
    a user and a machine and cannot be disclosed, so -- like an entry -- it gets an
    HMAC id instead.
    """
    digest = hmac.new(salt, str(profile).encode('utf-8'), hashlib.sha256).hexdigest()
    return PROFILE_ID_PREFIX + digest[:PROFILE_ID_DIGEST_LENGTH]


def _identity(salt, profile, item):
    """The string an entry id is derived from.

    The profile's opaque id joins the identity rather than its path, so the identity
    input itself holds no internal path. The row type joins the URL because the same
    resource in the HTTP cache and in a recovered/secondary cache is a distinct record.
    The raw cache key is deliberately not used: Chrome's is a ccl object whose repr
    carries a per-process memory address, so hashing it would give the same evidence
    different ids on two runs.
    """
    return '\x1f'.join((
        profile_id(salt, profile),
        item.row_type or '',
        item.url or '',
    ))


def build_disclosure(session, salt=None):
    """Build the external cache-existence records for an AnalysisSession.

    Returns a list of plain dicts ready to serialize as JSONL: one manifest record
    first, then one record per cache entry. Nothing here mutates ``session``; the
    full parsed artifacts remain available to the ordinary outputs.
    """
    salt_bytes = normalize_salt(salt) if salt is not None else normalize_salt(generate_salt())
    generated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    profile_families = getattr(session, 'detected_profile_families', {}) or {}
    artifact_results = getattr(session, 'artifact_results', {}) or {}

    # Opaque, stable profile ids derived from the salt. Every profile that produced a
    # cache row or has a recorded cache outcome gets a summary; the set is sorted so
    # the manifest is byte-stable across runs regardless of artifact ordering.
    cache_profiles = {
        item.profile for item in session.parsed_artifacts
        if isinstance(item, WebBrowser.CacheItem)
    }
    cache_profiles.update(
        profile for profile, per_artifact in artifact_results.items()
        if 'cache' in per_artifact)

    profile_summaries = [
        {
            'profile_id': profile_id(salt_bytes, profile),
            'record_source': (profile_families.get(profile) or 'unknown').lower(),
            'read_state': _profile_read_state(profile, artifact_results),
        }
        for profile in sorted(cache_profiles, key=lambda value: profile_id(salt_bytes, value))
    ]

    records = []
    entry_count = 0
    partial_entries = 0

    for item in session.parsed_artifacts:
        if not isinstance(item, WebBrowser.CacheItem):
            continue
        state = entry_read_state(item)
        if state != READ_STATE_COMPLETE:
            partial_entries += 1
        entry_count += 1

        record = {
            'data_type': DATA_TYPE,
            'entry_id': entry_id(salt_bytes, _identity(salt_bytes, item.profile, item)),
            'profile_id': profile_id(salt_bytes, item.profile),
            'record_source': browser_family(item, profile_families),
            'cache_type': item.row_type,
            'cached_state': cached_state_of(item),
            'read_state': state,
            'body_size': item.body_size,
            'body_sha256': item.body_sha256,
            'content_type': content_type_of(item),
            'datetime': item.timestamp.isoformat() if item.timestamp else None,
            'timestamp_desc': 'Last Visit Time' if item.timestamp is not None else 'Not a time',
            'message': f'Cache entry exists ({state})',
        }
        # None values are omitted so an absent digest or size reads as absent, the
        # same convention the ordinary JSONL encoder uses.
        records.append({key: value for key, value in record.items() if value is not None})

    manifest = {
        'data_type': MANIFEST_DATA_TYPE,
        'generated_at': generated_at,
        'salt': salt_bytes.hex(),
        'entry_count': entry_count,
        'partial_entry_count': partial_entries,
        'profiles': profile_summaries,
        'message': 'Cache entry existence disclosure; URLs and internal fields withheld',
    }
    return [manifest] + records


def write_disclosure_jsonl(session, output_file, salt=None):
    """Write the external disclosure representation as one JSON object per line."""
    import json

    records = build_disclosure(session, salt=salt)
    with open(output_file, mode='w', encoding='utf-8') as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False))
            handle.write('\n')
    entry_count = records[0]['entry_count']
    log.info(f'Wrote external cache disclosure with {entry_count} cache '
             f'{"entry" if entry_count == 1 else "entries"} to {output_file}')
    return output_file
