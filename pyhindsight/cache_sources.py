# -*- coding: utf-8 -*-
"""The route Hindsight took to find a moved Firefox profile's cache.

When a Firefox profile is collected from a moved machine -- a different user
name, a different OS layout, or a cache whose parent directory was overridden
with ``browser.cache.disk.parent_directory`` -- the cache Hindsight needs is
often not next to the profile. Today the resolver tries a fixed order of
candidates and returns the first directory that exists; everything else is
silent. A forensic report built that way cannot answer the questions the
investigator has afterwards:

* which cache sources were actually attempted;
* for every source that produced no rows, whether the directory was absent
  (``missing``), the run asked for the cache to be left out (``omitted``), or
  the directory was there and held no cache records (``no_records``);
* which candidate came from a *redirect record inside the evidence* (a pref, an
  OS-layout rewrite rule, a symlink) versus which directory was actually
  found on disk.

This module is the answer. It is deliberately filesystem-light at the edges:

* :func:`build_cache_source_trail` derives the ordered candidate route from the
  profile, the explicit ``--cache`` path, the preference redirect records in
  ``prefs.js``/``user.js`` and the cross-OS layout rewrites, then checks each
  candidate *inside the collected root*.
* Every candidate becomes a :class:`CacheSourceAttempt` with a stable
  ``logical_path`` (POSIX-style, relative to the collection root) alongside
  the spelling the evidence carried (``requested_path``) and the absolute
  host path that was checked (``path``). The manifest therefore survives the
  collection tree being mounted somewhere else: :meth:`CacheSourceTrail.rebase`
  joins the logical routes onto a new root and re-checks them.

Reads are confined to the collected root when one is supplied. A redirect
record that names an absolute path from the original machine is kept verbatim
as a :class:`CacheRedirect`, but the path actually probed is a root-relative
remapping; a recorded target with no corresponding subtree under the root is
reported ``missing`` with ``confinement='outside_root_not_followed'`` rather
than reading the analyst's own machine.

The status vocabulary is shared by the CLI manifest (``<output>.cache-sources.json``)
and by ``python -m pyhindsight.cache_sources`` for re-checking a saved route.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import os
import re
from typing import Any, Dict, List, Optional, Sequence

SCHEMA = 'hindsight.cache-sources/v1'

# Outcome of one attempted cache source. The three "no results" reasons the
# investigation brief asks for are MISSING / OMITTED / NO_RECORDS; FOUND is the
# positive case and UNREADABLE covers a directory that exists but cannot be
# listed or parsed.
SOURCE_FOUND = 'found'
SOURCE_NO_RECORDS = 'no_records'
SOURCE_MISSING = 'missing'
SOURCE_OMITTED = 'omitted'
SOURCE_UNREADABLE = 'unreadable'

# Kind of a redirect *record*: something in the evidence (or a Hindsight rule)
# that says the cache used to live somewhere other than the profile directory.
REDIRECT_PREFERENCE = 'preference'   # browser.cache.disk.parent_directory in prefs.js/user.js
REDIRECT_LAYOUT = 'layout'           # OS layout rewrite (Windows Roaming->Local, macOS Support->Caches)
REDIRECT_SYMLINK = 'symlink'         # a candidate directory that is a symlink

# The Firefox preference that overrides the disk-cache parent directory.
PREF_DISK_CACHE_PARENT = 'browser.cache.disk.parent_directory'

# Route roles, in resolution order. The order is the historical
# ``Firefox._resolve_cache_dir`` order (explicit --cache, profile-local, then
# OS-layout redirects) with preference redirect records appended as additional
# evidence-backed candidates. Every candidate is evaluated even after one
# succeeds, so the report keeps the whole attempted route.
ROLE_CLI_CACHE = 'cli_cache'
ROLE_PROFILE_LOCAL = 'profile_local'
ROLE_LAYOUT_REDIRECT = 'layout_redirect'
ROLE_PREF_REDIRECT = 'pref_redirect'
ROLE_SYMLINK = 'symlink_target'

# Maximum record references embedded in a trail manifest. The full record list
# stays in the JSONL/SQLite report; the trail carries enough to cross-check
# status against the record list without bloating a huge case.
DEFAULT_RECORD_REF_LIMIT = 200


# ---------------------------------------------------------------------------
# Path helpers (pure string / small filesystem primitives)
# ---------------------------------------------------------------------------

def _posix(path: str) -> str:
    """Return ``path`` with both separator styles folded to ``/``."""
    return path.replace('\\', '/')


def path_components(path: str) -> List[str]:
    """Split a path written with either separator style into components.

    A Windows drive prefix (``C:``) is dropped: it belongs to the original
    machine's spelling and has no meaning once the tree is collected under a
    root on another host.
    """
    components = [part for part in re.split(r'[\\/]+', path or '')
                  if part not in ('', '.')]
    if components and re.fullmatch(r'[A-Za-z]:', components[0]):
        components = components[1:]
    return components


def is_within(child: str, parent: str) -> bool:
    """True when ``child`` is ``parent`` or a directory beneath it."""
    try:
        return os.path.commonpath([os.path.abspath(child),
                                   os.path.abspath(parent)]) == os.path.abspath(parent)
    except ValueError:
        # Different drives on Windows, or an empty path.
        return False


def planned_entries_path(base: Optional[str]) -> Optional[str]:
    """Return the ``cache2/entries`` directory that a cache base stands for.

    Mirrors the normalization in ``Firefox._resolve_cache_dir``: a path that
    already ends in ``entries`` is the entries directory; one ending in
    ``cache2`` has ``entries`` appended; anything else is treated as the
    cache parent and gets ``cache2/entries``.
    """
    if not base:
        return None
    trimmed = base.rstrip('\\/')
    base_name = os.path.basename(trimmed).lower()
    if base_name == 'entries':
        return base
    if base_name == 'cache2':
        return os.path.join(base, 'entries')
    return os.path.join(base, 'cache2', 'entries')


def map_into_root(raw_path: Optional[str], root: Optional[str],
                  explicit: bool = False) -> tuple:
    """Map a path carried by the evidence onto the collected ``root``.

    Returns ``(logical_posix_relative, host_check_path, confinement)``. The
    returned host path is always inside ``root`` when a root is given (unless
    ``explicit`` names a user-supplied ``--cache`` path, which the analyst
    directed Hindsight to read).

    A recorded absolute path from the original machine is remapped by its
    longest suffix that already exists as a directory under the root -- a
    collected tree commonly preserves just the tail that holds the cache
    (for example ``firefox-cache/redir.default``). When no suffix matches, the
    full component tail is planned under the root and the later existence check
    reports it missing; the raw outside path is never probed.
    """
    if not raw_path:
        return None, None, None
    if root is None:
        # No collection boundary was declared (direct library use / unit
        # tests on a real tree): preserve the historical unbounded behavior.
        return None, raw_path, 'unbounded'

    root_abs = os.path.abspath(root)

    if os.path.isabs(raw_path):
        candidate = os.path.abspath(raw_path)
        if is_within(candidate, root_abs):
            return (_posix(os.path.relpath(candidate, root_abs)),
                    candidate, 'inside_root')
        if explicit:
            return None, candidate, 'outside_root_explicit'

    components = path_components(raw_path)

    # Longest matching suffix first: the most specific preserved subtree wins.
    for index in range(len(components)):
        suffix = components[index:]
        candidate = os.path.join(root_abs, *suffix)
        if os.path.isdir(candidate):
            logical = _posix(os.path.relpath(candidate, root_abs))
            return logical, candidate, 'remapped'

    candidate = os.path.join(root_abs, *components)
    return (_posix(os.path.relpath(candidate, root_abs)),
            candidate, 'root_relative_planned')


# ---------------------------------------------------------------------------
# Redirect records
# ---------------------------------------------------------------------------

# The cross-OS cache relocation rules shared with
# ``pyhindsight.browsers.firefox.redirected_cache_paths``. Kept here as the
# single implementation; firefox re-exports it under the historical name.
_CACHE_REDIRECTS = (
    ('/roaming/mozilla/firefox/', '/Local/Mozilla/Firefox/'),
    ('/library/application support/firefox/', '/Library/Caches/Firefox/'),
)


def redirected_cache_paths(profile_path: str) -> List[str]:
    """Yield the out-of-profile cache locations implied by ``profile_path``.

    Pure string work: it says where to look, not whether anything is there.
    These describe where the *evidence* keeps its cache, so they must not
    depend on the OS Hindsight is running on. Windows profiles get parsed on
    Linux and the reverse.

    Searched in a forward-slashed copy because one path can mix separators
    (the input is however the user typed it, everything discovered below it is
    joined with os.sep). Replacing backslashes is one character for one, so
    offsets map straight back onto the original, and the separator already at
    the match keeps the rebuilt path in the style the rest of it uses.
    """
    produced = []
    probe = profile_path.replace('\\', '/').lower()
    for needle, replacement in _CACHE_REDIRECTS:
        start = probe.find(needle)
        if start < 0:
            continue
        separator = profile_path[start]
        produced.append(
            profile_path[:start]
            + replacement.replace('/', separator)
            + profile_path[start + len(needle):])
    return produced


_PREF_LINE_RE = re.compile(
    r'^\s*user_pref\s*\(\s*["\'](?P<name>[^"\']+)["\']\s*,'
    r'\s*(?:"(?P<double>(?:\\.|[^"\\])*)"'
    r"|'(?P<single>(?:\\.|[^'\\])*)')\s*\)\s*;?\s*(?://.*)?$"
)


def _js_unescape(value: str) -> str:
    """Decode the small JS string escape set used inside prefs.js values."""
    out: List[str] = []
    index = 0
    simple = {'n': '\n', 'r': '\r', 't': '\t', 'b': '\b',
              'f': '\f', '\\': '\\', '"': '"', "'": "'"}
    while index < len(value):
        char = value[index]
        if char == '\\' and index + 1 < len(value):
            nxt = value[index + 1]
            if nxt in simple:
                out.append(simple[nxt])
                index += 2
            elif nxt == 'u' and index + 5 <= len(value):
                try:
                    out.append(chr(int(value[index + 2:index + 6], 16)))
                    index += 6
                except ValueError:
                    out.append(nxt)
                    index += 2
            else:
                out.append(nxt)
                index += 2
        else:
            out.append(char)
            index += 1
    return ''.join(out)


def read_preference_redirects(profile_path: str) -> List["CacheRedirect"]:
    """Read ``browser.cache.disk.parent_directory`` records from the profile.

    ``prefs.js`` is the live profile preferences file; ``user.js`` is the
    administrator/reset override and may carry the same setting. Every record
    is returned with its source file and line so the report can point at the
    exact redirect evidence. Values are decoded back to the path Firefox would
    have used (so a doubled backslash in the file becomes one separator).
    """
    records: List[CacheRedirect] = []
    seen = set()
    for source_name in ('prefs.js', 'user.js'):
        source_path = os.path.join(profile_path, source_name)
        if not os.path.isfile(source_path):
            continue
        try:
            with open(source_path, 'r', encoding='utf-8', errors='replace') as handle:
                lines = handle.read().splitlines()
        except OSError:
            continue
        for line_number, line in enumerate(lines, start=1):
            match = _PREF_LINE_RE.match(line)
            if not match or match.group('name') != PREF_DISK_CACHE_PARENT:
                continue
            raw_js = match.group('double') if match.group('double') is not None \
                else match.group('single')
            value = _js_unescape(raw_js or '')
            dedupe_key = (source_name, value)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            records.append(CacheRedirect(
                id=f'pref-{len(records) + 1}',
                kind=REDIRECT_PREFERENCE,
                source=source_name,
                pref=PREF_DISK_CACHE_PARENT,
                raw_value=value,
                detail=f'{source_name}:{line_number}',
            ))
    return records


def read_layout_redirects(profile_path: str) -> List["CacheRedirect"]:
    """Turn the OS-layout path rewrites into annotated redirect records."""
    probe = profile_path.replace('\\', '/').lower()
    if '/roaming/mozilla/firefox/' in probe:
        rule = 'Windows layout: AppData/Roaming profile -> AppData/Local cache'
    elif '/library/application support/firefox/' in probe:
        rule = 'macOS layout: Application Support profile -> Caches cache'
    else:
        rule = 'Cross-OS profile/cache layout rewrite'
    records: List[CacheRedirect] = []
    for destination in redirected_cache_paths(profile_path):
        records.append(CacheRedirect(
            id=f'layout-{len(records) + 1}',
            kind=REDIRECT_LAYOUT,
            source='path-layout-rule',
            rule=rule,
            raw_value=profile_path,
            to_path=destination,
            detail='Hindsight rewrites the profile path to the OS cache layout',
        ))
    return records


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class CacheRedirect:
    """One redirect record found in the evidence or applied as a path rule."""

    id: str
    kind: str
    source: Optional[str] = None
    pref: Optional[str] = None
    rule: Optional[str] = None
    # The value the record carried (a pref path, or the source profile path
    # for a layout rewrite), in the original machine's spelling.
    raw_value: Optional[str] = None
    # The destination a layout rule derived.
    to_path: Optional[str] = None
    detail: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CacheRedirect":
        known = {field.name for field in dataclasses.fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in known})


@dataclasses.dataclass
class CacheSourceAttempt:
    """One cache source the resolver planned and checked, with its outcome."""

    id: str
    order: int
    role: str
    label: str
    # Path spelling as supplied by the caller / carried by the redirect record.
    requested_path: Optional[str] = None
    # POSIX-style path relative to the collection root; the reroot-stable key.
    logical_path: Optional[str] = None
    # Absolute host path actually stat'd / read for this run.
    path: Optional[str] = None
    status: str = SOURCE_MISSING
    redirect_id: Optional[str] = None
    exists: Optional[bool] = None
    entry_file_count: Optional[int] = None
    record_count: Optional[int] = None
    parse_skipped: Optional[int] = None
    # inside_root | remapped | root_relative_planned | unbounded |
    # outside_root_explicit | symlink_outside_root
    confinement: Optional[str] = None
    reason: Optional[str] = None
    symlink_target: Optional[str] = None
    record_refs: List[Dict[str, Any]] = dataclasses.field(default_factory=list)
    record_refs_truncated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CacheSourceAttempt":
        known = {field.name for field in dataclasses.fields(cls)}
        kwargs = {key: value for key, value in data.items() if key in known}
        kwargs.setdefault('record_refs', [])
        return cls(**kwargs)

    @property
    def has_directory(self) -> bool:
        return self.status in (SOURCE_FOUND, SOURCE_NO_RECORDS)


@dataclasses.dataclass
class CacheSourceTrail:
    """The complete ordered route for one Firefox profile's cache resolution."""

    profile_path: str
    root: Optional[str] = None
    cache_path: Optional[str] = None
    excluded: bool = False
    exclusion_reason: Optional[str] = None
    redirects: List[CacheRedirect] = dataclasses.field(default_factory=list)
    attempts: List[CacheSourceAttempt] = dataclasses.field(default_factory=list)
    selected_attempt_id: Optional[str] = None
    schema: str = SCHEMA
    generated_at: Optional[str] = None
    hindsight_version: Optional[str] = None
    artifact_status: Optional[str] = None
    artifact_detail: Optional[str] = None
    rebased_from: Optional[str] = None
    rechecked_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            'schema': self.schema,
            'generated_at': self.generated_at,
            'hindsight_version': self.hindsight_version,
            'profile_path': self.profile_path,
            'root': self.root,
            'cache_path': self.cache_path,
            'excluded': self.excluded,
            'exclusion_reason': self.exclusion_reason,
            'artifact_status': self.artifact_status,
            'artifact_detail': self.artifact_detail,
            'rebased_from': self.rebased_from,
            'rechecked_at': self.rechecked_at,
            'redirects': [item.to_dict() for item in self.redirects],
            'attempts': [item.to_dict() for item in self.attempts],
            'selected_attempt_id': self.selected_attempt_id,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CacheSourceTrail":
        trail = cls(
            profile_path=data.get('profile_path', ''),
            root=data.get('root'),
            cache_path=data.get('cache_path'),
            excluded=bool(data.get('excluded', False)),
            exclusion_reason=data.get('exclusion_reason'),
            schema=data.get('schema', SCHEMA),
            generated_at=data.get('generated_at'),
            hindsight_version=data.get('hindsight_version'),
            artifact_status=data.get('artifact_status'),
            artifact_detail=data.get('artifact_detail'),
            rebased_from=data.get('rebased_from'),
            rechecked_at=data.get('rechecked_at'),
            selected_attempt_id=data.get('selected_attempt_id'),
            redirects=[CacheRedirect.from_dict(item)
                       for item in data.get('redirects', [])],
            attempts=[CacheSourceAttempt.from_dict(item)
                      for item in data.get('attempts', [])],
        )
        return trail

    @classmethod
    def from_json(cls, text: str) -> "CacheSourceTrail":
        return cls.from_dict(json.loads(text))

    def attempt(self, attempt_id: Optional[str]) -> Optional[CacheSourceAttempt]:
        if not attempt_id:
            return None
        for attempt in self.attempts:
            if attempt.id == attempt_id:
                return attempt
        return None

    def selected_attempt(self) -> Optional[CacheSourceAttempt]:
        """The first candidate whose entries directory exists."""
        selected = self.attempt(self.selected_attempt_id)
        if selected is not None and selected.has_directory:
            return selected
        for attempt in self.attempts:
            if attempt.has_directory:
                return attempt
        return None

    def selected_entries_path(self) -> Optional[str]:
        selected = self.selected_attempt()
        return selected.path if selected is not None else None

    def status_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for attempt in self.attempts:
            counts[attempt.status] = counts.get(attempt.status, 0) + 1
        return counts

    def finalize_cache_parse(self, result=None, *, count: Optional[int] = None,
                             skipped: int = 0, file_count: Optional[int] = None,
                             refs: Optional[Sequence[Dict[str, Any]]] = None,
                             ref_limit: int = DEFAULT_RECORD_REF_LIMIT) -> "CacheSourceTrail":
        """Attach what the actual cache parser produced to the selected source.

        ``result`` may be a :class:`~pyhindsight.browsers.webbrowser.ArtifactResult`
        (or any object with ``count``/``status``/``detail``). The trail's
        pre-parse ``found`` means "a directory with entry files"; the parse
        refines it to ``no_records`` when zero records came out.
        """
        if result is not None:
            count = getattr(result, 'count', count)
            self.artifact_status = getattr(result, 'status', None)
            self.artifact_detail = getattr(result, 'detail', None)
        selected = self.selected_attempt()
        if selected is None:
            return self

        if self.artifact_status == 'skipped':
            # The driver never called the parser; the route stays omitted.
            return self
        if self.artifact_status == 'failed':
            selected.status = SOURCE_UNREADABLE
            selected.reason = self.artifact_detail or 'cache parser could not read the source'
            return self

        if count is not None:
            selected.record_count = count
        selected.parse_skipped = skipped
        if file_count is not None:
            selected.entry_file_count = file_count
        if refs:
            refs = list(refs)
            selected.record_refs = refs[:ref_limit]
            selected.record_refs_truncated = len(refs) > ref_limit

        if count is not None and count > 0:
            selected.status = SOURCE_FOUND
            if not selected.reason:
                selected.reason = None
        elif selected.entry_file_count:
            selected.status = SOURCE_NO_RECORDS
            detail = f'{selected.entry_file_count} cache entry file(s) present but no cache records produced'
            if skipped:
                detail += f'; {skipped} unparseable file(s)'
            selected.reason = detail
        else:
            selected.status = SOURCE_NO_RECORDS
            selected.reason = 'cache2/entries directory is empty'
        return self

    def rebase(self, new_root: str, *, recheck: bool = True,
               now: Optional[datetime.datetime] = None) -> "CacheSourceTrail":
        """Re-query this route against a different collection root.

        The logical (root-relative) routes are joined onto ``new_root``;
        redirect records are evidence and carry over unchanged. When
        ``recheck`` is true every non-omitted candidate is stat'd again so the
        statuses describe the new tree. Parse-derived counts and record refs
        are historical results of the original run and are cleared: a rebase
        re-checks *sources*, and the caller can re-parse the selected directory
        to re-confirm the record list.
        """
        new_root_abs = os.path.abspath(new_root)
        rebased = CacheSourceTrail.from_dict(self.to_dict())
        rebased.rebased_from = self.root
        rebased.root = new_root_abs
        rebased.generated_at = self.generated_at
        rebased.rechecked_at = (now or datetime.datetime.now(datetime.timezone.utc)
                                ).strftime('%Y-%m-%dT%H:%M:%SZ')
        # Symlink annotations describe the old tree; re-derived on recheck.
        rebased.redirects = [r for r in rebased.redirects
                             if r.kind != REDIRECT_SYMLINK]

        for attempt in rebased.attempts:
            attempt.record_count = None
            attempt.parse_skipped = None
            attempt.record_refs = []
            attempt.record_refs_truncated = False
            attempt.exists = None
            attempt.entry_file_count = None
            attempt.symlink_target = None
            if attempt.logical_path:
                attempt.path = os.path.join(
                    new_root_abs, *attempt.logical_path.split('/'))
            elif attempt.role == ROLE_CLI_CACHE and attempt.requested_path:
                attempt.path = attempt.requested_path
            if recheck and attempt.status != SOURCE_OMITTED:
                _evaluate_attempt(attempt, new_root_abs)

        existing = [a for a in rebased.attempts if a.has_directory]
        rebased.selected_attempt_id = existing[0].id if existing else None
        return rebased

    def render_text(self) -> str:
        """Human-readable route block for logs and the verification report."""
        lines = [
            f'Cache source route for profile: {self.profile_path}',
            f'  collection root: {self.root or "(not bounded)"}',
        ]
        if self.excluded:
            lines.append(f'  cache artifact OMITTED by request: {self.exclusion_reason}')
        if self.redirects:
            lines.append('  redirect records:')
            for redirect in self.redirects:
                where = redirect.source or redirect.kind
                if redirect.kind == REDIRECT_PREFERENCE:
                    lines.append(
                        f'    - [{redirect.kind}] {redirect.pref} in {where} '
                        f'({redirect.detail}): {redirect.raw_value!r}')
                elif redirect.kind == REDIRECT_LAYOUT:
                    lines.append(
                        f'    - [{redirect.kind}] {redirect.rule}: '
                        f'{redirect.raw_value} -> {redirect.to_path}')
                else:
                    lines.append(f'    - [{redirect.kind}] {where}: {redirect.raw_value}')
        lines.append('  attempted sources:')
        for attempt in self.attempts:
            logical = f' (root-relative: {attempt.logical_path})' if attempt.logical_path else ''
            counts = []
            if attempt.entry_file_count is not None:
                counts.append(f'{attempt.entry_file_count} entry file(s)')
            if attempt.record_count is not None:
                counts.append(f'{attempt.record_count} record(s)')
            count_text = f' [{", ".join(counts)}]' if counts else ''
            lines.append(
                f'    {attempt.order:>2}. {attempt.role:<16} {attempt.status:<12} '
                f'{attempt.path or attempt.requested_path}{logical}{count_text}')
            if attempt.reason:
                lines.append(f'         reason: {attempt.reason}')
        selected = self.selected_attempt()
        if selected is not None:
            lines.append(f'  selected: {selected.id} ({selected.role}) -> {selected.path}')
        else:
            lines.append('  selected: none')
        return '\n'.join(lines)


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------

def cache_exclusion_reason(artifact_filter: Any) -> Optional[str]:
    """Explain why the ``cache`` artifact is excluded by a filter, if it is."""
    if artifact_filter is None:
        return None
    skip = getattr(artifact_filter, 'skip', None) or set()
    only = getattr(artifact_filter, 'only', None)
    if 'cache' in skip:
        return "artifact 'cache' excluded by --skip/--exclude"
    if only is not None and 'cache' not in only:
        return "artifact 'cache' not selected by --only"
    if not artifact_filter.should_parse('cache'):
        return 'artifact filter excludes cache'
    return None


def _make_spec(order: int, role: str, label: str, requested_base: Optional[str],
               root_abs: Optional[str], redirect_id: Optional[str] = None,
               explicit: bool = False) -> CacheSourceAttempt:
    """Build a planned attempt: the entries path to check for one base."""
    requested_entries = planned_entries_path(requested_base)
    logical, check_path, confinement = map_into_root(
        requested_entries, root_abs, explicit=explicit)
    return CacheSourceAttempt(
        id=f'attempt-{order}',
        order=order,
        role=role,
        label=label,
        requested_path=requested_entries,
        logical_path=logical,
        path=check_path,
        status=SOURCE_MISSING,
        redirect_id=redirect_id,
        confinement=confinement,
    )


def _evaluate_attempt(attempt: CacheSourceAttempt, root_abs: Optional[str]) -> None:
    """Stat/list one planned candidate and set its outcome in place."""
    path = attempt.path
    attempt.exists = False
    if not path:
        attempt.status = SOURCE_MISSING
        if not attempt.reason:
            attempt.reason = 'no root-bounded candidate could be derived from the redirect record'
        return

    try:
        is_directory = os.path.isdir(path)
    except OSError as exc:
        attempt.status = SOURCE_UNREADABLE
        attempt.reason = f'cannot stat candidate: {exc}'
        return

    if not is_directory:
        attempt.status = SOURCE_MISSING
        attempt.reason = 'candidate path is absent or is not a directory'
        return

    if os.path.islink(path):
        try:
            attempt.symlink_target = os.readlink(path)
        except OSError:
            attempt.symlink_target = None
        real_target = os.path.realpath(path)
        if root_abs and not is_within(real_target, root_abs):
            attempt.status = SOURCE_MISSING
            attempt.confinement = 'symlink_outside_root'
            attempt.reason = (f'symlink resolves outside the collected root '
                              f'({real_target}); not followed')
            return

    attempt.exists = True
    try:
        names = os.listdir(path)
    except OSError as exc:
        attempt.status = SOURCE_UNREADABLE
        attempt.reason = f'cannot list cache entries directory: {exc}'
        return

    file_count = sum(1 for name in names
                     if os.path.isfile(os.path.join(path, name)))
    attempt.entry_file_count = file_count
    if file_count == 0:
        attempt.status = SOURCE_NO_RECORDS
        attempt.reason = 'cache2/entries directory exists but contains no entry files'
    else:
        attempt.status = SOURCE_FOUND
        attempt.reason = None


def build_cache_source_trail(profile_path: str,
                            root: Optional[str] = None,
                            cache_path: Optional[str] = None,
                            artifact_filter: Any = None,
                            excluded: Optional[bool] = None,
                            exclusion_reason: Optional[str] = None,
                            hindsight_version: Optional[str] = None,
                            now: Optional[datetime.datetime] = None) -> CacheSourceTrail:
    """Resolve the full Firefox cache-source route for one profile.

    Parameters
    ----------
    profile_path:
        The Firefox profile directory Hindsight is parsing.
    root:
        The collected local directory the run is bounded to (typically the
        ``-i/--input`` directory). When given, redirect-record targets are
        remapped beneath it and nothing outside it is read automatically.
    cache_path:
        The explicit ``--cache`` directory, if the analyst supplied one.
    artifact_filter:
        The active :class:`~pyhindsight.artifact_filter.ArtifactFilter`. When
        it excludes the ``cache`` artifact the route is planned but every
        attempt is marked ``omitted`` and candidate directories are not
        probed -- the source was left out by request, not missing.
    excluded / exclusion_reason:
        Explicit overrides for callers that already know the cache is off.
    """
    if profile_path:
        profile_path = os.path.abspath(profile_path)
    root_abs = os.path.abspath(root) if root else None

    if excluded is None:
        excluded = cache_exclusion_reason(artifact_filter) is not None
    if excluded and exclusion_reason is None:
        exclusion_reason = cache_exclusion_reason(artifact_filter) \
            or 'cache artifact excluded by the active selection'

    preference_redirects = read_preference_redirects(profile_path or '')
    layout_redirects = read_layout_redirects(profile_path or '')
    redirects = preference_redirects + layout_redirects

    specs: List[CacheSourceAttempt] = []
    order = 0

    if cache_path:
        order += 1
        specs.append(_make_spec(order, ROLE_CLI_CACHE,
                                'Explicit cache path (--cache)',
                                cache_path, root_abs, explicit=True))

    order += 1
    specs.append(_make_spec(order, ROLE_PROFILE_LOCAL,
                            'Cache inside the profile (cache2/entries)',
                            profile_path, root_abs))

    for redirect in layout_redirects:
        order += 1
        specs.append(_make_spec(order, ROLE_LAYOUT_REDIRECT,
                                f'OS layout relocation ({redirect.rule or "rule"})',
                                redirect.to_path or redirect.raw_value,
                                root_abs, redirect_id=redirect.id))

    for redirect in preference_redirects:
        order += 1
        specs.append(_make_spec(order, ROLE_PREF_REDIRECT,
                                f'Configured cache parent ({redirect.pref} in '
                                f'{redirect.source})',
                                redirect.raw_value, root_abs,
                                redirect_id=redirect.id))

    generated_at = (now or datetime.datetime.now(datetime.timezone.utc)
                    ).strftime('%Y-%m-%dT%H:%M:%SZ')
    trail = CacheSourceTrail(
        profile_path=profile_path or '',
        root=root_abs,
        cache_path=cache_path,
        excluded=bool(excluded),
        exclusion_reason=exclusion_reason,
        redirects=redirects,
        attempts=specs,
        generated_at=generated_at,
        hindsight_version=hindsight_version,
    )

    if excluded:
        # The parser is never invoked for the cache artifact. Keep the planned
        # route (paths and redirect records) but do not touch candidate dirs.
        for attempt in trail.attempts:
            attempt.status = SOURCE_OMITTED
            attempt.exists = None
            attempt.reason = exclusion_reason
        trail.selected_attempt_id = None
        return trail

    for attempt in trail.attempts:
        _evaluate_attempt(attempt, root_abs)
        if os.path.islink(attempt.path or ''):
            # Attach a symlink redirect record for the separate annotation.
            redirect_id = f'symlink-{attempt.id}'
            if not any(r.id == redirect_id for r in trail.redirects):
                trail.redirects.append(CacheRedirect(
                    id=redirect_id,
                    kind=REDIRECT_SYMLINK,
                    source=attempt.logical_path or attempt.path,
                    raw_value=attempt.symlink_target,
                    detail='cache candidate is a symbolic link',
                ))
                attempt.redirect_id = redirect_id

    existing = [attempt for attempt in trail.attempts if attempt.has_directory]
    trail.selected_attempt_id = existing[0].id if existing else None
    return trail


def manifest_document(trails: Sequence[CacheSourceTrail], *,
                      root: Optional[str] = None,
                      hindsight_version: Optional[str] = None) -> Dict[str, Any]:
    """Build the top-level ``<output>.cache-sources.json`` report document."""
    return {
        'schema': SCHEMA,
        'generated_at': datetime.datetime.now(datetime.timezone.utc)
        .strftime('%Y-%m-%dT%H:%M:%SZ'),
        'hindsight_version': hindsight_version,
        'root': os.path.abspath(root) if root else None,
        'profile_count': len(trails),
        'trails': [trail.to_dict() for trail in trails],
    }


def write_manifest(path: str, trails: Sequence[CacheSourceTrail], *,
                   root: Optional[str] = None,
                   hindsight_version: Optional[str] = None) -> str:
    """Write the route manifest as JSON and return its absolute path."""
    document = manifest_document(trails, root=root,
                                 hindsight_version=hindsight_version)
    absolute = os.path.abspath(path)
    directory = os.path.dirname(absolute)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory, exist_ok=True)
    with open(absolute, 'w', encoding='utf-8') as handle:
        json.dump(document, handle, indent=2, ensure_ascii=False)
        handle.write('\n')
    return absolute


# ---------------------------------------------------------------------------
# Standalone re-query entry point: python -m pyhindsight.cache_sources ...
# ---------------------------------------------------------------------------

def _main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog='python -m pyhindsight.cache_sources',
        description='Trace and re-check Firefox cache-source routes.')
    subparsers = parser.add_subparsers(dest='command', required=True)

    resolve = subparsers.add_parser('resolve',
                                    help='Build the attempted cache-source route for a profile.')
    resolve.add_argument('-p', '--profile', '-i', '--input', dest='profile',
                        required=True,
                        help='Firefox profile directory (the collected copy).')
    resolve.add_argument('--root',
                         help='Collection root the reads are confined to; defaults to unbounded.')
    resolve.add_argument('-c', '--cache',
                        help='Explicit cache directory, as Hindsight --cache.')
    resolve.add_argument('--skip-cache', action='store_true',
                        help='Model a run that excludes the cache artifact (--skip cache).')
    resolve.add_argument('-o', '--output',
                         help='Write the trail JSON here instead of stdout.')

    recheck = subparsers.add_parser('recheck',
                                   help='Rebase a saved route manifest onto a new root and re-check it.')
    recheck.add_argument('manifest', help='A <output>.cache-sources.json or trail JSON file.')
    recheck.add_argument('--root', required=True, help='New collection root.')
    recheck.add_argument('-o', '--output', help='Write the rebased trail JSON here.')

    args = parser.parse_args(argv)

    if args.command == 'resolve':
        artifact_filter = None
        if args.skip_cache:
            from pyhindsight.artifact_filter import ArtifactFilter
            artifact_filter = ArtifactFilter(skip={'cache'})
        trail = build_cache_source_trail(
            args.profile, root=args.root, cache_path=args.cache,
            artifact_filter=artifact_filter)
        payload = trail.to_json()
        if args.output:
            with open(args.output, 'w', encoding='utf-8') as handle:
                handle.write(payload + '\n')
            print(trail.render_text())
            print(f'\nWrote route manifest: {os.path.abspath(args.output)}')
        else:
            print(payload)
        return 0

    with open(args.manifest, 'r', encoding='utf-8') as handle:
        document = json.load(handle)
    # Accept both a top-level manifest ({trails: [...]}) and a single trail.
    trail_data = None
    if isinstance(document, dict) and document.get('schema') == SCHEMA \
            and 'attempts' in document:
        trail_data = document
    elif isinstance(document, dict) and isinstance(document.get('trails'), list):
        if not document['trails']:
            parser.error('manifest contains no trails')
        trail_data = document['trails'][0]
    else:
        parser.error('unrecognized cache-source manifest format')
    trail = CacheSourceTrail.from_dict(trail_data).rebase(args.root)
    payload = trail.to_json()
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as handle:
            handle.write(payload + '\n')
        print(trail.render_text())
        print(f'\nWrote rebased route: {os.path.abspath(args.output)}')
    else:
        print(payload)
    return 0


if __name__ == '__main__':
    raise SystemExit(_main())
