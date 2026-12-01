###################################################################################################
# record_only_logger.py
#
# A local, record-only explanation plugin for the Hindsight controlled-collection
# demonstration (FB-20261202-WORK-58290).
#
# It is deliberately boring and safe:
#   * it never opens evidence files itself and never touches the network;
#   * it never mutates Hindsight records;
#   * for every history/download record Hindsight handed it, it records one
#     declared derived item (`record_only.observation`) on the session's
#     `plugin_derived_items` channel and appends one JSONL trace line.
#
# The controlled-collection gate (pyhindsight.controlled_collection) decides
# per archive whether those new items may reach the shareable output. This
# plugin describes its new item kind in PRODUCED_ITEMS so a reviewer can see
# exactly what the plugin produces before any authorization decision.
###################################################################################################

friendlyName = 'Record-Only Observation Logger'
description = '只读记录插件：逐条记录被检查的 history/download 源记录，声明 record_only.observation 新项'
artifactTypes = ('url', 'download')
remoteLookups = 0
browser = 'Chrome'
browserVersion = 1
version = '20261202'
parsedItems = 0

# Convention declaration: the new item kind(s) this plugin produces. The
# manifest's approved_plugin_kinds must name these for the items to be shared.
PRODUCED_ITEMS = [
    {
        'kind': 'record_only.observation',
        'description': '插件对每条被解释的源记录生成的一条只读观察项，'
                       '携带档案 id、来源资料类型、来源行类型与稳定标识。',
        'source_materials': ['history', 'downloads'],
        'shape': 'controlled:plugin_observation (JSONL data_type)',
    },
]

import datetime as _datetime
import json as _json
import os as _os


def _now_iso():
    return _datetime.datetime.now(_datetime.timezone.utc).isoformat()


def _archive_for(session, profile):
    scope = getattr(session, 'authorization', None)
    if scope is not None and profile:
        grant, _matched = scope.resolve_archive(profile)
        if grant is not None:
            return grant.archive_id
    return getattr(session, 'controlled_archive_id', None) or 'unresolved-archive'


def plugin(analysis_session=None):
    """Inspect every parsed history/download item and record observations."""
    global parsedItems
    if analysis_session is None:
        return 'no analysis session supplied'

    derived = getattr(analysis_session, 'plugin_derived_items', None)
    if derived is None:
        derived = []
        analysis_session.plugin_derived_items = derived

    trace_path = (
        getattr(analysis_session, 'record_trace_path', None)
        or _os.environ.get('HINDSIGHT_RECORD_TRACE')
    )
    trace_handle = open(trace_path, 'a', encoding='utf-8') if trace_path else None

    observed = 0
    try:
        for item in getattr(analysis_session, 'parsed_artifacts', []):
            row_type = getattr(item, 'row_type', '') or ''
            if row_type.startswith('download'):
                source_material = 'downloads'
                source_ref = str(
                    getattr(item, 'download_id', None)
                    or getattr(item, 'guid', None)
                    or getattr(item, 'url', None)
                    or '<unknown>')
            elif row_type.startswith('url'):
                source_material = 'history'
                source_ref = str(
                    getattr(item, 'visit_id', None)
                    or getattr(item, 'id', None)
                    or getattr(item, 'url', None)
                    or '<unknown>')
            else:
                # The demo dossiers only contain the two approved families;
                # record nothing for other row types rather than inventing scope.
                continue

            source_timestamp = getattr(item, 'timestamp', None)
            observation = {
                'plugin': 'record_only_logger',
                'kind': 'record_only.observation',
                'archive_id': _archive_for(analysis_session, getattr(item, 'profile', None)),
                'source_material': source_material,
                'source_row_type': row_type,
                'source_ref': source_ref,
                'source_url': getattr(item, 'url', None),
                'source_profile': getattr(item, 'profile', None),
                'source_timestamp': (
                    source_timestamp.isoformat()
                    if hasattr(source_timestamp, 'isoformat') else source_timestamp),
                'observed_at': _now_iso(),
                'summary': f'record-only observation of {source_material} record {source_ref}',
            }
            derived.append(observation)
            if trace_handle is not None:
                trace_handle.write(_json.dumps(observation, ensure_ascii=False) + '\n')
            observed += 1
    finally:
        if trace_handle is not None:
            trace_handle.close()

    parsedItems = observed
    return f'{observed} source record(s) observed; {observed} record_only.observation item(s) recorded'
