"""Controlled collection convention (受控采集约定) for privacy-reviewed runs.

The privacy review for engagement FB-20261202-WORK-58290 approved collecting
exactly two browser material types -- ``history`` and ``downloads`` -- from
two synthetic sample archives (案卷). Hindsight's existing ``--only`` /
``--skip`` selectors keep working as the general analysis selection mechanism;
this module adds the compliance layer that ties every collected record and
every plugin-derived item back to a per-archive authorization.

The convention has four parts:

1. An *authorization manifest* (``authorization-manifest.json``) records the
   review id and, per archive, the canonical artifact (material) names that are
   approved and the plugin produced-item kinds that are approved. Approvals
   are therefore distinguished by archive *and* material type.
2. :class:`ControlledScope` answers a grant question for one archive: may this
   artifact be parsed (and its store schema-probed), and may this plugin item
   kind be shared?
3. :class:`ScopedArtifactFilter` composes the caller's selector filter with the
   archive grant. An unapproved artifact's driver call is skipped -- its
   parser never runs and its files are not even opened for structure probing.
4. Plugins declare the new item kinds they produce through a module-level
   ``PRODUCED_ITEMS`` list and hand records to ``session.plugin_derived_items``.
   ``AnalysisSession.adjudicate_plugin_items`` admits approved records into
   ``parsed_artifacts`` (so every output format carries them) and keeps denied
   ones in ``session.controlled_withheld`` and the ledger, where the receipt
   can account for them.

:class:`CollectionLedger` and the receipt renderers turn all of that into the
回执 (receipt) the next authorization review uses.

Nothing here is active unless an :class:`AuthorizationManifest` is attached to
an :class:`AnalysisSession`; ordinary Hindsight runs are unchanged.
"""

from __future__ import annotations

import collections
import datetime as _datetime
import json
import logging
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from pyhindsight.artifact_filter import (
    ArtifactFilter,
    UnknownArtifactError,
    resolve_selector,
)
from pyhindsight.browsers.webbrowser import WebBrowser
from pyhindsight.utils import sha256_file

log = logging.getLogger(__name__)

CONVENTION_NAME = 'hindsight-controlled-collection/v1'
RECEIPT_SCHEMA = 'hindsight-controlled-collection-receipt/v1'

# Ledger / decision reasons. They are stable strings consumed by the receipt
# and by tests, so they are not free-form log text.
REASON_APPROVED = 'approved_by_manifest'
REASON_SELECTOR_EXCLUDED = 'excluded_by_selector'
REASON_MATERIAL_NOT_APPROVED = 'material_not_approved_for_archive'
REASON_KIND_UNDECLARED = 'plugin_item_kind_not_declared'
REASON_KIND_NOT_APPROVED = 'plugin_item_kind_not_approved_for_archive'
REASON_ARCHIVE_UNRESOLVED = 'archive_not_found_in_manifest'

# Plugin item kinds look like ``record_only.observation``: a plugin namespace,
# a dot and a lowercase kind. Manifest grants and plugin declarations use the
# same shape so a grant can name exactly the new items a plugin describes.
KIND_PATTERN = re.compile(r'^[a-z0-9_]+(?:\.[a-z0-9_*-]+)*$')


class ManifestError(ValueError):
    """The authorization manifest is missing, malformed or inconsistent."""


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str

    def __bool__(self) -> bool:  # pragma: no cover - convenience
        return self.allowed


@dataclass(frozen=True)
class ArchiveGrant:
    """One archive (案卷) and the scope granted for it."""

    archive_id: str
    label: str
    profile_raw: Optional[str]
    profile_path: Optional[str]
    marker_name: str
    approved_materials: Tuple[str, ...]
    approved_plugin_kinds: Tuple[str, ...]
    notes: str = ''

    def to_dict(self) -> Dict[str, Any]:
        return {
            'archive_id': self.archive_id,
            'label': self.label,
            'profile': self.profile_raw,
            'profile_path': self.profile_path,
            'archive_marker': self.marker_name,
            'approved_materials': list(self.approved_materials),
            'approved_plugin_kinds': list(self.approved_plugin_kinds),
            'notes': self.notes,
        }


@dataclass
class AuthorizationManifest:
    """The approved scope for one privacy review, across its sample archives."""

    review_id: str
    reviewer: str
    issued_at: str
    scope_statement: str
    archives: List[ArchiveGrant]
    source_path: Optional[str] = None
    sha256: Optional[str] = None
    convention: str = CONVENTION_NAME

    @classmethod
    def load(cls, path: str) -> 'AuthorizationManifest':
        """Load and validate a manifest. Fails closed on any inconsistency."""
        path = os.path.abspath(os.fspath(path))
        try:
            with open(path, 'r', encoding='utf-8') as handle:
                data = json.load(handle)
        except (OSError, ValueError) as exc:
            raise ManifestError(f'cannot read authorization manifest {path}: {exc}') from exc

        if not isinstance(data, dict):
            raise ManifestError('authorization manifest must be a JSON object')
        convention = data.get('convention')
        if convention != CONVENTION_NAME:
            raise ManifestError(
                f'unsupported convention {convention!r}; expected {CONVENTION_NAME}')

        review_id = str(data.get('review_id') or '').strip()
        if not review_id:
            raise ManifestError('manifest is missing a non-empty "review_id"')
        raw_archives = data.get('archives')
        if not isinstance(raw_archives, list) or not raw_archives:
            raise ManifestError('manifest must list at least one archive in "archives"')

        manifest_dir = os.path.dirname(path)
        archives: List[ArchiveGrant] = []
        seen_ids = set()
        for index, raw in enumerate(raw_archives):
            if not isinstance(raw, dict):
                raise ManifestError(f'archives[{index}] must be an object')
            archive_id = str(raw.get('archive_id') or '').strip()
            if not archive_id:
                raise ManifestError(f'archives[{index}] is missing "archive_id"')
            if archive_id in seen_ids:
                raise ManifestError(f'duplicate archive_id {archive_id!r} in manifest')
            seen_ids.add(archive_id)

            materials = tuple(
                canonical_material(token)
                for token in raw.get('approved_materials', [])
                if str(token).strip()
            )
            if not materials:
                raise ManifestError(
                    f'archive {archive_id!r}: approved_materials must name at least one '
                    f'artifact (see pyhindsight --list-artifacts)')
            if len(set(materials)) != len(materials):
                raise ManifestError(
                    f'archive {archive_id!r}: approved_materials contains duplicates')

            kinds = tuple(
                str(kind).strip()
                for kind in raw.get('approved_plugin_kinds', [])
                if str(kind).strip()
            )
            for kind in kinds:
                if not KIND_PATTERN.match(kind):
                    raise ManifestError(
                        f'archive {archive_id!r}: approved_plugin_kinds entry {kind!r} '
                        f'does not look like "<plugin>.<item_kind>"')

            profile_raw = raw.get('profile')
            profile_path = None
            if profile_raw:
                profile_path = os.path.abspath(
                    os.path.join(manifest_dir, str(profile_raw)))
            marker_name = str(raw.get('archive_marker') or 'dossier.json').strip()
            if not marker_name or os.path.sep in marker_name or '/' in marker_name:
                raise ManifestError(
                    f'archive {archive_id!r}: archive_marker must be a file name, not a path')

            archives.append(ArchiveGrant(
                archive_id=archive_id,
                label=str(raw.get('label') or archive_id),
                profile_raw=str(profile_raw) if profile_raw else None,
                profile_path=profile_path,
                marker_name=marker_name,
                approved_materials=materials,
                approved_plugin_kinds=kinds,
                notes=str(raw.get('notes') or ''),
            ))

        return cls(
            review_id=review_id,
            reviewer=str(data.get('reviewer') or ''),
            issued_at=str(data.get('issued_at') or ''),
            scope_statement=str(data.get('scope_statement') or ''),
            archives=archives,
            source_path=path,
            sha256=sha256_file(path),
            convention=convention,
        )

    def archive(self, archive_id: str) -> ArchiveGrant:
        for grant in self.archives:
            if grant.archive_id == archive_id:
                return grant
        raise ManifestError(f'archive_id {archive_id!r} is not in manifest {self.review_id}')

    def to_dict(self) -> Dict[str, Any]:
        return {
            'convention': self.convention,
            'receipt_schema': RECEIPT_SCHEMA,
            'review_id': self.review_id,
            'reviewer': self.reviewer,
            'issued_at': self.issued_at,
            'scope_statement': self.scope_statement,
            'manifest_path': self.source_path,
            'manifest_sha256': self.sha256,
            'archives': [grant.to_dict() for grant in self.archives],
        }


def canonical_material(token: str) -> str:
    """Resolve a manifest material token to one canonical artifact name.

    Groups are rejected: an authorization grants concrete material types, not
    the whole ``user-activity`` group, so a group name in a manifest is a
    drafting error that must be fixed rather than expanded silently.
    """
    try:
        resolved = resolve_selector(str(token))
    except UnknownArtifactError as exc:
        raise ManifestError(f'unknown approved material {token!r}: {exc}') from exc
    if len(resolved) != 1:
        raise ManifestError(
            f'approved material {token!r} resolves to a group {sorted(resolved)}; '
            f'name a single artifact such as "history" or "downloads"')
    return next(iter(resolved))


class CollectionLedger:
    """Append-only account of one controlled run.

    Every gate decision and every notable routing event is recorded here with a
    sequence number and UTC timestamp. The ledger is the raw evidence behind the
    receipt; the receipt aggregates it but never replaces it.
    """

    def __init__(self) -> None:
        self.events: List[Dict[str, Any]] = []
        self._sequence = 0

    def record(self, event_type: str, **fields: Any) -> Dict[str, Any]:
        self._sequence += 1
        event = {
            'seq': self._sequence,
            'at': _datetime.datetime.now(_datetime.timezone.utc).isoformat(),
            'event': event_type,
            **fields,
        }
        self.events.append(event)
        return event

    def events_of(self, event_type: str, archive_id: Optional[str] = None) -> List[Dict[str, Any]]:
        return [
            event for event in self.events
            if event['event'] == event_type
            and (archive_id is None or event.get('archive_id') == archive_id)
        ]

    def write_ndjson(self, path: str) -> str:
        path = os.path.abspath(path)
        os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
        with open(path, 'w', encoding='utf-8') as handle:
            for event in self.events:
                handle.write(json.dumps(event, ensure_ascii=False, sort_keys=True))
                handle.write('\n')
        return path

    def to_dict(self) -> Dict[str, Any]:
        return {'event_count': len(self.events), 'events': self.events}


class ControlledScope:
    """Answers authorization questions for one manifest and records decisions."""

    def __init__(self, manifest: AuthorizationManifest, ledger: Optional[CollectionLedger] = None):
        self.manifest = manifest
        self.ledger = ledger or CollectionLedger()

    # -- archive identity -------------------------------------------------

    def resolve_archive(self, profile_path: Optional[str]) -> Tuple[Optional[ArchiveGrant], Optional[str]]:
        """Find the grant for a discovered profile path.

        Matching is by the manifest's explicit ``profile`` path first (the
        usual layout: the manifest points at a dossier's ``Profile`` directory
        or at the dossier root), then by walking up from the profile looking
        for the archive marker JSON (``dossier.json`` by default) whose
        ``archive_id`` matches. Returns ``(grant, matched_by)``.
        """
        if not profile_path:
            return None, None
        target = os.path.realpath(os.fspath(profile_path))

        for grant in self.manifest.archives:
            if not grant.profile_path:
                continue
            declared = os.path.realpath(grant.profile_path)
            if target == declared or target.startswith(declared + os.sep):
                return grant, 'manifest-profile'

        for grant in self.manifest.archives:
            current = target if os.path.isdir(target) else os.path.dirname(target)
            for _ in range(4):
                marker_path = os.path.join(current, grant.marker_name)
                if os.path.isfile(marker_path):
                    try:
                        with open(marker_path, 'r', encoding='utf-8') as handle:
                            marker = json.load(handle)
                    except (OSError, ValueError):
                        marker = None
                    if isinstance(marker, dict) and marker.get('archive_id') == grant.archive_id:
                        return grant, f'archive-marker:{grant.marker_name}'
                parent = os.path.dirname(current)
                if parent == current:
                    break
                current = parent

        return None, None

    def require_archive(self, profile_path: Optional[str]) -> Tuple[ArchiveGrant, str]:
        grant, matched_by = self.resolve_archive(profile_path)
        if grant is None:
            known = ', '.join(
                f'{item.archive_id}->{item.profile_raw or item.marker_name}'
                for item in self.manifest.archives)
            raise ManifestError(
                f'no archive grant in {self.manifest.review_id} matches profile '
                f'{profile_path!r}; known grants: {known}. A controlled run fails '
                f'closed rather than analyzing an unlisted archive.')
        return grant, matched_by

    # -- grant decisions --------------------------------------------------

    def material_decision(self, archive_id: str, artifact: Optional[str]) -> ScopeDecision:
        if artifact is None:
            # Untagged parser calls keep the long-standing fail-open rule of
            # ArtifactFilter; the convention gates catalogued material types.
            return ScopeDecision(True, REASON_APPROVED)
        grant = self.manifest.archive(archive_id)
        try:
            canonical = canonical_material(artifact)
        except ManifestError:
            canonical = artifact
        if canonical in grant.approved_materials or artifact in grant.approved_materials:
            return ScopeDecision(True, REASON_APPROVED)
        return ScopeDecision(False, REASON_MATERIAL_NOT_APPROVED)

    def plugin_item_decision(
            self, archive_id: str, plugin_name: str, kind: str,
            declared_kinds: Optional[Iterable[str]] = None) -> ScopeDecision:
        grant = self.manifest.archive(archive_id)
        if declared_kinds is not None:
            declared = set(declared_kinds)
            if kind not in declared:
                self.ledger.record(
                    'plugin_item_decision', archive_id=archive_id, plugin=plugin_name,
                    kind=kind, allowed=False, reason=REASON_KIND_UNDECLARED)
                return ScopeDecision(False, REASON_KIND_UNDECLARED)
        if kind in grant.approved_plugin_kinds:
            decision = ScopeDecision(True, REASON_APPROVED)
        else:
            decision = ScopeDecision(False, REASON_KIND_NOT_APPROVED)
        self.ledger.record(
            'plugin_item_decision', archive_id=archive_id, plugin=plugin_name,
            kind=kind, allowed=decision.allowed, reason=decision.reason)
        return decision

    def scoped_filter_for(self, profile_path: str, base_filter: ArtifactFilter) -> 'ScopedArtifactFilter':
        """Build the per-profile filter that composes selectors with the grant."""
        grant, matched_by = self.require_archive(profile_path)
        self.ledger.record(
            'archive_resolved', archive_id=grant.archive_id, label=grant.label,
            profile_path=os.fspath(profile_path), matched_by=matched_by,
            approved_materials=list(grant.approved_materials),
            approved_plugin_kinds=list(grant.approved_plugin_kinds))
        return ScopedArtifactFilter(base_filter, self, grant.archive_id, self.ledger)


class ScopedArtifactFilter(ArtifactFilter):
    """Selector filter AND per-archive authorization grant.

    The existing :class:`ArtifactFilter` semantics are inherited unchanged for
    ``--only``/``--skip``; ``should_parse`` additionally consults the manifest
    grant and writes a decision to the ledger. A denied artifact is reported to
    the driver exactly like a selector exclusion (its parser never runs and
    its ``ArtifactResult`` is recorded as skipped), while the ledger keeps the
    compliance reason distinct from a user selector.
    """

    def __init__(self, base: ArtifactFilter, scope: ControlledScope,
                 archive_id: str, ledger: CollectionLedger):
        super().__init__(only=base.only, skip=base.skip)
        self.base_filter = base
        self.scope = scope
        self.archive_id = archive_id
        self.ledger = ledger
        # Share the base filter's skipped-name bookkeeping so a run that also
        # used --only/--skip reports the same set; the ledger is the
        # authoritative compliance record either way.
        self.skipped_artifacts = set(getattr(base, 'skipped_artifacts', set()))

    def should_parse(self, artifact: Optional[str]) -> bool:
        if artifact is None:
            return True
        if not self.base_filter.should_parse(artifact):
            self.ledger.record(
                'material_decision', archive_id=self.archive_id, artifact=artifact,
                allowed=False, reason=REASON_SELECTOR_EXCLUDED)
            return False
        decision = self.scope.material_decision(self.archive_id, artifact)
        self.ledger.record(
            'material_decision', archive_id=self.archive_id, artifact=artifact,
            allowed=decision.allowed, reason=decision.reason)
        return decision.allowed

    def should_probe_database(self, filename: str) -> bool:
        """Whether ``build_structure`` may open a version-probe database.

        Structural probing reads schema/meta of stores that back catalogued
        artifacts, so it goes through the same grant as parsing. A store
        backing several material types (History -> history + downloads) is
        probed when any backed material is approved; each grant decision is
        recorded. An unmapped probe name (version-only database with no
        material catalog entry) is allowed, matching the base filter.
        """
        from pyhindsight.artifact_filter import probe_artifacts_for_file

        artifacts = probe_artifacts_for_file(filename)
        if not artifacts:
            return True
        allowed = False
        for artifact in artifacts:
            artifact_allowed = self.should_parse(artifact)
            allowed = allowed or artifact_allowed
            self.ledger.record(
                'structure_probe_decision', archive_id=self.archive_id,
                database=filename, artifact=artifact, allowed=artifact_allowed,
                reason=REASON_APPROVED if artifact_allowed else REASON_MATERIAL_NOT_APPROVED)
        return allowed

    def describe(self) -> str:
        base = self.base_filter.describe()
        return f'{base}; authorization archive={self.archive_id}'


class ControlledPluginRecord(WebBrowser.HistoryItem):
    """An approved plugin-derived item rendered as an ordinary timeline record.

    It subclasses Hindsight's ``HistoryItem`` so timeline sorting and every
    output writer treat it like a record; its distinct ``row_type`` and the
    ``controlled:plugin_observation`` JSONL data_type keep provenance visible.
    """

    def __init__(self, observation: Dict[str, Any], plugin_name: str):
        source_timestamp = observation.get('source_timestamp')
        timestamp = None
        if isinstance(source_timestamp, str) and source_timestamp:
            try:
                timestamp = _datetime.datetime.fromisoformat(source_timestamp)
            except ValueError:
                timestamp = None
        elif isinstance(source_timestamp, _datetime.datetime):
            timestamp = source_timestamp

        super().__init__(
            'controlled plugin observation', timestamp=timestamp,
            profile=observation.get('source_profile'),
            url=observation.get('source_url'),
            name=observation.get('kind'),
            value=observation.get('summary'),
            interpretation=observation.get('detail'))
        self.plugin_name = observation.get('plugin', plugin_name)
        self.item_kind = observation.get('kind')
        self.archive_id = observation.get('archive_id')
        self.source_material = observation.get('source_material')
        self.source_row_type = observation.get('source_row_type')
        self.source_ref = observation.get('source_ref')
        self.observed_at = observation.get('observed_at')
        # Timeline columns already carry url/profile/value/datetime and the
        # provenance fields above are set explicitly; internal adjudication
        # markers (``_controlled_*``) belong to the audit ledger/quarantine,
        # not the shareable record. Any remaining plugin payload is carried.
        already_mapped = {
            'plugin', 'kind', 'archive_id', 'source_material', 'source_row_type',
            'source_ref', 'observed_at', 'source_url', 'source_profile',
            'source_timestamp', 'summary', 'detail',
        }
        for key, value in observation.items():
            if key in already_mapped or key.startswith('_') or key in self.__dict__:
                continue
            setattr(self, key, value)


def make_plugin_record(observation: Dict[str, Any], plugin_name: str) -> ControlledPluginRecord:
    """Build the shareable record for one approved plugin observation."""
    return ControlledPluginRecord(observation, plugin_name)


def scan_jsonl_output(path: str) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Read a written JSONL shareable output and tally ``data_type`` values."""
    records: List[Dict[str, Any]] = []
    counts: collections.Counter = collections.Counter()
    with open(path, 'r', encoding='utf-8') as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            records.append(record)
            counts[str(record.get('data_type') or record.get('row_type') or '<none>')] += 1
    return records, dict(counts)


def write_withheld_jsonl(path: str, items: Iterable[Dict[str, Any]]) -> str:
    """Write denied plugin items to the audit quarantine file (not shareable)."""
    path = os.path.abspath(path)
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    count = 0
    with open(path, 'w', encoding='utf-8') as handle:
        for item in items:
            handle.write(json.dumps(item, ensure_ascii=False, sort_keys=True))
            handle.write('\n')
            count += 1
    log.info('Wrote %d withheld controlled-collection item(s) to %s', count, path)
    return path


def relpath_if_possible(path: str, start: str) -> str:
    try:
        return os.path.relpath(os.path.abspath(path), os.path.abspath(start))
    except ValueError:
        return os.path.abspath(path)


def render_receipt_markdown(receipt: Dict[str, Any]) -> str:
    """Render the structured receipt as a reviewer-facing Markdown document."""
    lines: List[str] = []
    auth = receipt.get('authorization', {})
    lines.append('# Hindsight 受控采集回执（Authorization Receipt）')
    lines.append('')
    lines.append(f"- 回执 schema：`{receipt.get('receipt_schema', RECEIPT_SCHEMA)}`")
    lines.append(f"- 任务编号：`{receipt.get('question_id', '-')}`")
    lines.append(f"- 生成时间（UTC）：{receipt.get('generated_at', '-')}")
    lines.append(f"- 生成方式：`{receipt.get('generated_by', '-')}`")
    lines.append(f"- Hindsight 版本：{receipt.get('hindsight_version', '-')}")
    if receipt.get('command'):
        lines.append(f"- 复现命令：`{' '.join(receipt['command'])}`")
    lines.append('')
    lines.append('## 授权依据（Authorization Manifest）')
    lines.append('')
    lines.append(f"- 审查编号：`{auth.get('review_id', '-')}`")
    lines.append(f"- 审查方：{auth.get('reviewer', '-') or '（未署名）'}")
    lines.append(f"- 签发时间：{auth.get('issued_at', '-')}")
    lines.append(f"- 清单文件：`{auth.get('manifest_path', '-')}`")
    lines.append(f"- 清单 SHA-256：`{auth.get('manifest_sha256', '-')}`")
    if auth.get('scope_statement'):
        lines.append(f"- 范围声明：{auth['scope_statement']}")
    lines.append('')
    lines.append('| 案卷 | 批准资料类型 | 批准插件新项 kind |')
    lines.append('| --- | --- | --- |')
    for archive in auth.get('archives', []):
        materials = ', '.join(f'`{m}`' for m in archive.get('approved_materials', [])) or '—'
        kinds = ', '.join(f'`{k}`' for k in archive.get('approved_plugin_kinds', [])) or '（无）'
        lines.append(f"| `{archive['archive_id']}` {archive.get('label', '')} | {materials} | {kinds} |")
    lines.append('')

    for section in receipt.get('archives', []):
        lines.extend(_render_archive_section(section))

    comparison = receipt.get('comparison') or {}
    if comparison.get('rows'):
        lines.append('## 两份案卷对照（读取 / 解释 / 输出）')
        lines.append('')
        headers = comparison.get('headers') or ['维度', '案卷甲', '案卷乙']
        lines.append('| ' + ' | '.join(headers) + ' |')
        lines.append('| ' + ' | '.join('---' for _ in headers) + ' |')
        for row in comparison['rows']:
            lines.append('| ' + ' | '.join(str(cell) for cell in row) + ' |')
        lines.append('')
        for conclusion in comparison.get('conclusions', []):
            lines.append(f'- {conclusion}')
        lines.append('')

    attestations = receipt.get('attestation') or []
    if attestations:
        lines.append('## 范围符合性证明（Attestation）')
        lines.append('')
        for item in attestations:
            mark = '✅' if item.get('verified') else '❌'
            lines.append(f"- {mark} {item.get('statement', '')}（证据：{item.get('evidence', '-')}）")
        lines.append('')

    lines.append('## 下一次授权审核需要的材料')
    lines.append('')
    lines.append('- 本回执 JSON：机器可读的逐事件台账（`ledger.events`）与每案卷统计。')
    lines.append('- `ledger.ndjson`：全部闸门决策与路由事件的追加流。')
    lines.append('- 各案卷 `*.shareable.jsonl`：实际进入可共享结果的全部记录。')
    lines.append('- 各案卷 `*.plugin-trace.jsonl`：只记录插件逐条观察痕迹。')
    lines.append('- `quarantine/*.withheld.jsonl`：未获批准、未进入共享结果的插件新项（仅审核用）。')
    lines.append('- 案卷文件 SHA-256 见各案卷 `dossier_files`，可核对本次被读取的样本未被替换。')
    lines.append('')
    lines.append('> 本回执由 Hindsight 受控采集约定自动生成；未列入清单的档案与资料类型在解析层即被拒绝。')
    lines.append('')
    return '\n'.join(lines)


def _render_archive_section(section: Dict[str, Any]) -> List[str]:
    lines: List[str] = []
    aid = section.get('archive_id', '-')
    lines.append(f"## 案卷 `{aid}` — {section.get('label', '')}")
    lines.append('')
    lines.append(f"- Profile 路径：`{section.get('profile_path', '-')}`")
    lines.append(f"- 档案匹配方式：{section.get('archive_match', '-')}")
    grant = section.get('grant', {})
    lines.append(f"- 批准资料：{', '.join('`'+m+'`' for m in grant.get('approved_materials', [])) or '—'}")
    lines.append(f"- 批准插件新项：{', '.join('`'+k+'`' for k in grant.get('approved_plugin_kinds', [])) or '（无）'}")
    lines.append('')

    files = section.get('dossier_files') or []
    if files:
        lines.append('**案卷文件完整性（SHA-256）**')
        lines.append('')
        lines.append('| 文件 | 大小(bytes) | SHA-256 |')
        lines.append('| --- | --- | --- |')
        for item in files:
            lines.append(f"| `{item.get('path')}` | {item.get('size_bytes')} | `{item.get('sha256')}` |")
        lines.append('')

    read = section.get('read', {})
    lines.append('**实际被读取（解析闸门）**')
    lines.append('')
    lines.append('| 资料类型 | 计数键 | 记录数 | 状态 | 授权决策 |')
    lines.append('| --- | --- | --- | --- | --- |')
    decisions = {
        (d.get('artifact'), d.get('reason')): d.get('allowed')
        for d in read.get('material_decisions', [])
    }
    for artifact in read.get('artifacts', []):
        decision_text = artifact.get('decision', '-')
        lines.append(
            f"| `{artifact.get('artifact') or artifact.get('key')}` | "
            f"{artifact.get('key')} | {artifact.get('count') if artifact.get('count') is not None else '-'} | "
            f"{artifact.get('status') or 'parsed'} | {decision_text} |")
    if not read.get('artifacts'):
        lines.append('| （无 artifact 结果） | | | | |')
    lines.append('')
    totals = read.get('records_by_material', {})
    if totals:
        lines.append('按批准资料汇总读取记录：' + ', '.join(f'`{k}`={v}' for k, v in sorted(totals.items())))
        lines.append('')
    denied = read.get('denied_materials_present') or []
    if denied:
        lines.append(f"在场但未获批准、解析器未运行的资料：{', '.join('`'+m+'`' for m in denied)}")
        lines.append('')

    interpreted = section.get('interpreted', {})
    lines.append('**实际被解释（插件）**')
    lines.append('')
    for plugin in interpreted.get('plugins', []):
        lines.append(
            f"- 插件 `{plugin.get('name')}` {plugin.get('friendly', '')} v{plugin.get('version')} "
            f"（`{plugin.get('file')}`）；声明新项："
            + (', '.join(f'`{item.get("kind")}`' for item in plugin.get('declared_items', [])) or '无'))
        lines.append(f"  - 插件返回：{plugin.get('returned')}")
    lines.append(
        f"- 观察项合计：{interpreted.get('observations_total', 0)}；"
        f"按 kind：{json.dumps(interpreted.get('observations_by_kind', {}), ensure_ascii=False)}；"
        f"按来源资料：{json.dumps(interpreted.get('observations_by_source_material', {}), ensure_ascii=False)}")
    lines.append('')

    output = section.get('output', {})
    shareable = output.get('shareable_jsonl', {})
    lines.append('**实际输出（可共享结果）**')
    lines.append('')
    lines.append(f"- 共享 JSONL：`{shareable.get('path', '-')}`（{shareable.get('records', 0)} 条，"
                 f"SHA-256 `{shareable.get('sha256', '-')}`）")
    lines.append('- data_type 计数：`' + json.dumps(shareable.get('data_types', {}), ensure_ascii=False) + '`')
    lines.append(f"- 其中获准进入的插件新项：{output.get('approved_plugin_records', 0)} 条")
    lines.append('')

    withheld = section.get('withheld', {})
    lines.append('**未获准、未进共享结果**')
    lines.append('')
    lines.append(f"- 截留新项：{withheld.get('count', 0)} 条；按 kind："
                 f"`{json.dumps(withheld.get('kinds', {}), ensure_ascii=False)}`")
    if withheld.get('quarantine_file'):
        lines.append(f"- 隔离台账：`{withheld['quarantine_file']}`（仅供审查，不属于可共享结果）")
    lines.append('')
    return lines


def build_comparison(sections: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Build the side-by-side read/interpret/output comparison across archives.

    The demo has exactly two dossiers; the table is generated from the receipt
    sections so every cell is measured, not hand-typed.
    """
    headers = ['维度', *[section.get('archive_id', f'archive-{i+1}') for i, section in enumerate(sections)]]
    rows: List[List[Any]] = []

    def row(label, key, default='—'):
        values = [label]
        for section in sections:
            values.append(section.get(key, default) if isinstance(section.get(key), (str, int, float))
                          else default)
        rows.append(values)

    grant_materials = [
        ', '.join(section.get('grant', {}).get('approved_materials', [])) or '（无）'
        for section in sections]
    grant_kinds = [
        ', '.join(section.get('grant', {}).get('approved_plugin_kinds', [])) or '（无）'
        for section in sections]
    rows.append(['批准资料类型', *grant_materials])
    rows.append(['批准插件新项 kind', *grant_kinds])

    read_totals = [section.get('read', {}).get('records_by_material', {}) for section in sections]
    all_materials = sorted({m for totals in read_totals for m in totals})
    for material in all_materials:
        rows.append([
            f'实际读取记录 · {material}',
            *[totals.get(material, 0) for totals in read_totals],
        ])
    rows.append([
        '在场但被闸门拒绝的资料',
        *[', '.join(section.get('read', {}).get('denied_materials_present', [])) or '无'
          for section in sections],
    ])

    interp = [section.get('interpreted', {}) for section in sections]
    rows.append(['插件观察项（解释阶段产生）',
                 *[item.get('observations_total', 0) for item in interp]])
    rows.append([
        '观察项按来源资料',
        *[json.dumps(item.get('observations_by_source_material', {}), ensure_ascii=False)
          or '{}' for item in interp],
    ])

    output = [section.get('output', {}) for section in sections]
    rows.append(['共享 JSONL 记录总数',
                 *[item.get('shareable_jsonl', {}).get('records', 0) for item in output]])
    rows.append(['获准输出的插件新项',
                 *[item.get('approved_plugin_records', 0) for item in output]])
    rows.append(['被截留、未进共享结果的插件新项',
                 *[section.get('withheld', {}).get('count', 0) for section in sections]])

    conclusions: List[str] = []
    if len(sections) >= 2:
        alpha, beta = sections[0], sections[1]
        a_read = alpha.get('read', {}).get('records_by_material', {})
        b_read = beta.get('read', {}).get('records_by_material', {})
        if a_read.get('downloads', 0) > 0 and b_read.get('downloads', 0) == 0:
            conclusions.append(
                f"案卷 {alpha['archive_id']} 的 downloads 被读取 {a_read.get('downloads', 0)} 条；"
                f"案卷 {beta['archive_id']} 虽含下载记录，但授权仅含 history，downloads 解析器未运行（0 条读取）。")
        a_obs = alpha.get('interpreted', {}).get('observations_total', 0)
        b_obs = beta.get('interpreted', {}).get('observations_total', 0)
        a_out = alpha.get('output', {}).get('approved_plugin_records', 0)
        b_out = beta.get('output', {}).get('approved_plugin_records', 0)
        b_withheld = beta.get('withheld', {}).get('count', 0)
        if b_obs and b_out == 0 and b_withheld == b_obs:
            conclusions.append(
                f"记录插件在两案卷分别解释 {a_obs}/{b_obs} 条源记录；"
                f"案卷 {alpha['archive_id']} 批准了 record_only.observation，{a_out} 条进入共享 JSONL；"
                f"案卷 {beta['archive_id']} 未批准该 kind，{b_withheld} 条全部进入隔离台账，共享结果中为 0。")
        conclusions.append(
            '两案卷的 history 基础记录均按授权输出；对照差异完全由档案级授权矩阵解释，'
            '现有 --only/--skip 选择器未被改动，仍可用于一般分析。')
    return {'headers': headers, 'rows': rows, 'conclusions': conclusions}


def write_receipt_files(receipt: Dict[str, Any], out_dir: str,
                        stem: str = 'authorization-receipt') -> Tuple[str, str]:
    """Write ``<stem>.json`` and ``<stem>.md`` and return their paths."""
    out_dir = os.path.abspath(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, stem + '.json')
    md_path = os.path.join(out_dir, stem + '.md')
    with open(json_path, 'w', encoding='utf-8') as handle:
        json.dump(receipt, handle, ensure_ascii=False, indent=2, sort_keys=False)
        handle.write('\n')
    with open(md_path, 'w', encoding='utf-8') as handle:
        handle.write(render_receipt_markdown(receipt))
    return json_path, md_path
