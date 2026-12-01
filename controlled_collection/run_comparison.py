#!/usr/bin/env python3
"""Run the controlled-collection comparison on the two synthetic dossiers.

Pipeline (all local, no network, no real user data):

1. (Re)build the two deterministic dossiers with build_dossiers.py.
2. Load authorization-manifest.json (the privacy review grant).
3. For each archive, run a real Hindsight AnalysisSession with the manifest
   scope attached: the per-archive ScopedArtifactFilter gates parsing and
   structure probes; the record-only local plugin runs and emits declared
   ``record_only.observation`` items; the session adjudicates those items.
4. Write the shareable JSONL (approved records only), the plugin trace, and the
   withheld-item quarantine.
5. Assemble authorization-receipt.json/.md + ledger.ndjson and comparison.md
   under controlled_collection/output/.

Exit code is non-zero if any scope attestation computed from the actual output
files fails -- this script is itself the repeatable evidence-producing check.

Usage:
    .venv/bin/python controlled_collection/run_comparison.py
"""

from __future__ import annotations

import collections
import datetime as _dt
import json
import os
import shutil
import sys
import zoneinfo

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
sys.path.insert(0, REPO_ROOT)
sys.path.insert(0, HERE)

import build_dossiers  # noqa: E402
from pyhindsight import __version__ as hindsight_version  # noqa: E402
from pyhindsight.analysis import AnalysisSession  # noqa: E402
from pyhindsight.logging_setup import configure_logging  # noqa: E402
from pyhindsight.plugins import load_custom_plugin  # noqa: E402
from pyhindsight.controlled_collection import (  # noqa: E402
    AuthorizationManifest,
    CollectionLedger,
    ControlledScope,
    RECEIPT_SCHEMA,
    build_comparison,
    render_receipt_markdown,
    scan_jsonl_output,
)
from pyhindsight.utils import sha256_file  # noqa: E402

MANIFEST_PATH = os.path.join(HERE, 'authorization-manifest.json')
PLUGIN_DIR = os.path.join(HERE, 'plugins')
PLUGIN_NAME = 'record_only_logger'
OUT_ROOT = os.path.join(HERE, 'output')
DOSSIER_ROOT = os.path.join(HERE, 'dossiers')

DATA_TYPE_MATERIAL = {
    'chrome:history:page_visited': 'history',
    'chrome:history:file_downloaded': 'downloads',
    'hindsight:controlled_plugin_observation': 'plugin',
    'controlled:plugin_observation': 'plugin',
}


def utc_now_iso():
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def dossier_file_inventory(dossier_dir):
    """Hash the evidence files that make up one dossier (key files + marker)."""
    tracked = [
        'dossier.json',
        os.path.join('Profile', 'History'),
        os.path.join('Profile', 'Cookies'),
        os.path.join('Profile', 'Login Data'),
        os.path.join('Profile', 'Preferences'),
        os.path.join('Profile', 'Bookmarks'),
    ]
    inventory = []
    for relative in tracked:
        full = os.path.join(dossier_dir, relative)
        if not os.path.isfile(full):
            continue
        inventory.append({
            'path': os.path.relpath(full, HERE).replace(os.sep, '/'),
            'size_bytes': os.path.getsize(full),
            'sha256': sha256_file(full),
        })
    return inventory


def run_one_archive(grant, manifest, ledger, plugin_module):
    archive_id = grant.archive_id
    dossier_dir = os.path.dirname(grant.profile_path)  # .../dossiers/<id>
    profile_path = grant.profile_path

    archive_out = os.path.join(OUT_ROOT, archive_id)
    os.makedirs(archive_out, exist_ok=True)
    quarantine_dir = os.path.join(OUT_ROOT, 'quarantine')
    os.makedirs(quarantine_dir, exist_ok=True)
    work_dir = os.path.join(OUT_ROOT, '.work', archive_id)
    os.makedirs(work_dir, exist_ok=True)

    jsonl_path = os.path.join(archive_out, f'{archive_id}.shareable.jsonl')
    trace_path = os.path.join(archive_out, f'{archive_id}.plugin-trace.jsonl')
    quarantine_path = os.path.join(quarantine_dir, f'{archive_id}.withheld.jsonl')
    for path in (jsonl_path, trace_path, quarantine_path):
        if os.path.exists(path):
            os.remove(path)

    session = AnalysisSession()
    session.input_path = profile_path
    session.selected_output_format = 'jsonl'
    session.timezone = zoneinfo.ZoneInfo('UTC')
    session.no_copy = False
    session.temp_dir = work_dir
    session.log_path = os.path.join(OUT_ROOT, 'run.log')
    session.output_name = os.path.join(archive_out, f'{archive_id}.shareable')
    session.authorization = ControlledScope(manifest, ledger)
    session.collection_ledger = ledger
    session.controlled_archive_id = archive_id
    session.record_trace_path = trace_path

    started_at = _dt.datetime.now(_dt.timezone.utc)
    if not session.run():
        raise RuntimeError(f'{archive_id}: Hindsight run failed: {session.fatal_error}')

    plugin_returned = plugin_module.plugin(session)
    declared_items = list(getattr(plugin_module, 'PRODUCED_ITEMS', ()))
    approved, withheld = session.adjudicate_plugin_items(PLUGIN_NAME, declared_items)

    session.generate_jsonl(jsonl_path)
    records, data_types = scan_jsonl_output(jsonl_path)

    if withheld:
        with open(quarantine_path, 'w', encoding='utf-8') as handle:
            for item in withheld:
                handle.write(json.dumps(item, ensure_ascii=False, sort_keys=True) + '\n')
    else:
        quarantine_path = None

    # ---- read accounting from the real artifact results -------------------
    artifact_rows = []
    for profile_key, results in session.artifact_results.items():
        for count_key, result in results.items():
            decision = None
            for event in reversed(ledger.events_of('material_decision', archive_id)):
                if event.get('artifact') == (result.artifact or count_key):
                    decision = 'approved_by_manifest' if event['allowed'] else event['reason']
                    break
            artifact_rows.append({
                'key': count_key,
                'artifact': result.artifact,
                'label': result.label,
                'count': result.count,
                'status': result.status,
                'decision': decision or ('parsed' if result.count is not None else 'not-run'),
            })

    records_by_material = collections.Counter()
    for row in artifact_rows:
        if row['artifact'] and row['count'] is not None:
            records_by_material[row['artifact']] += row['count']

    material_decisions = [
        {'artifact': event.get('artifact'), 'allowed': event.get('allowed'),
         'reason': event.get('reason'), 'seq': event.get('seq')}
        for event in ledger.events_of('material_decision', archive_id)
    ]
    denied_present = sorted({
        event['artifact'] for event in material_decisions
        if not event['allowed'] and event.get('reason') == 'material_not_approved_for_archive'
    })

    # ---- interpretation accounting from the plugin trace + ledger ---------
    trace_observations = 0
    observations_by_kind = collections.Counter()
    observations_by_source = collections.Counter()
    if os.path.exists(trace_path):
        with open(trace_path, encoding='utf-8') as handle:
            for line in handle:
                if not line.strip():
                    continue
                obs = json.loads(line)
                trace_observations += 1
                observations_by_kind[obs.get('kind')] += 1
                observations_by_source[obs.get('source_material')] += 1

    output_plugin_records = data_types.get('controlled:plugin_observation', 0)
    quarantine_kinds = collections.Counter(item.get('kind') for item in withheld)

    section = {
        'archive_id': archive_id,
        'label': grant.label,
        'profile_path': profile_path,
        'archive_match': next(
            (e.get('matched_by') for e in ledger.events_of('archive_resolved', archive_id)
             if e.get('profile_path') == profile_path),
            'manifest-profile'),
        'grant': grant.to_dict(),
        'dossier_dir': os.path.relpath(dossier_dir, HERE).replace(os.sep, '/'),
        'dossier_files': dossier_file_inventory(dossier_dir),
        'started_at': started_at.isoformat(),
        'read': {
            'material_decisions': material_decisions,
            'artifacts': artifact_rows,
            'records_by_material': dict(sorted(records_by_material.items())),
            'denied_materials_present': denied_present,
        },
        'interpreted': {
            'plugins': [{
                'name': PLUGIN_NAME,
                'friendly': getattr(plugin_module, 'friendlyName', PLUGIN_NAME),
                'version': str(getattr(plugin_module, 'version', '')),
                'file': os.path.relpath(os.path.join(PLUGIN_DIR, PLUGIN_NAME + '.py'), HERE)
                        .replace(os.sep, '/'),
                'declared_items': declared_items,
                'returned': plugin_returned,
                'trace_file': os.path.relpath(trace_path, HERE).replace(os.sep, '/'),
                'trace_records': trace_observations,
            }],
            'observations_total': trace_observations,
            'observations_by_kind': dict(observations_by_kind),
            'observations_by_source_material': dict(observations_by_source),
        },
        'output': {
            'shareable_jsonl': {
                'path': os.path.relpath(jsonl_path, HERE).replace(os.sep, '/'),
                'absolute_path': jsonl_path,
                'sha256': sha256_file(jsonl_path),
                'bytes': os.path.getsize(jsonl_path),
                'records': len(records),
                'data_types': dict(sorted(data_types.items())),
            },
            'approved_plugin_records': output_plugin_records,
            'records': records,
        },
        'withheld': {
            'count': len(withheld),
            'kinds': dict(quarantine_kinds),
            'quarantine_file': os.path.relpath(quarantine_path, HERE).replace(os.sep, '/')
                                if quarantine_path else None,
            'items': withheld,
        },
    }
    return section


def verify_attestations(sections, receipt):
    """Independent checks against the files that were actually written."""
    checks = []

    def add(statement, verified, evidence):
        checks.append({'statement': statement, 'verified': bool(verified), 'evidence': evidence})

    add('授权清单已加载且记录 SHA-256 指纹', bool(receipt['authorization'].get('manifest_sha256')),
        receipt['authorization'].get('manifest_path', ''))

    for section in sections:
        aid = section['archive_id']
        grant = section['grant']
        jsonl_abs = os.path.join(HERE, section['output']['shareable_jsonl']['path'])
        records, counts = scan_jsonl_output(jsonl_abs)

        # Every core record's material must be approved for this archive.
        bad_core = []
        for record in records:
            material = DATA_TYPE_MATERIAL.get(record.get('data_type'))
            if material in ('history', 'downloads') and material not in grant['approved_materials']:
                bad_core.append(f"{record.get('data_type')}({material})")
        add(f'[{aid}] 共享 JSONL 不含未批准资料的基础记录', not bad_core,
            '; '.join(bad_core) or f"{len(records)} records, types={counts}")

        # Every plugin record in the output must be an approved declared kind.
        bad_plugin = [r.get('item_kind') for r in records
                      if r.get('data_type') == 'controlled:plugin_observation'
                      and r.get('item_kind') not in grant['approved_plugin_kinds']]
        add(f'[{aid}] 共享 JSONL 中的插件新项均获该档案批准', not bad_plugin,
            '; '.join(bad_plugin) or
            f"{counts.get('controlled:plugin_observation', 0)} controlled plugin records")

        # Withheld items must not appear in the shareable output.
        withheld_refs = {
            (item.get('kind'), item.get('source_ref'))
            for item in section['withheld']['items']
        }
        leaked = [
            f"{r.get('item_kind')}:{r.get('source_ref')}"
            for r in records if r.get('data_type') == 'controlled:plugin_observation'
            and (r.get('item_kind'), r.get('source_ref')) in withheld_refs
        ]
        add(f'[{aid}] 被截留插件新项未出现在共享结果中', not leaked,
            '; '.join(leaked) or f'{len(withheld_refs)} withheld item(s) absent')

        # The gate ledger must show the expected denial for unapproved materials.
        denied = set(section['read']['denied_materials_present'])
        expected_denied = {'cookies', 'logins', 'bookmarks', 'preferences'} - set(grant['approved_materials'])
        if aid == 'dossier-beta':
            expected_denied.add('downloads')
        add(f'[{aid}] 未批准资料在解析闸门被拒绝（含在场的额外存储）',
            expected_denied.issubset(denied),
            f'denied={sorted(denied)}; expected to include {sorted(expected_denied)}')

    # Cross-archive headline invariants for this specific exercise.
    alpha = next(s for s in sections if s['archive_id'] == 'dossier-alpha')
    beta = next(s for s in sections if s['archive_id'] == 'dossier-beta')
    add('案卷甲读取 history=6 / downloads=2（合成种子口径）',
        alpha['read']['records_by_material'].get('history') == 6
        and alpha['read']['records_by_material'].get('downloads') == 2,
        str(alpha['read']['records_by_material']))
    add('案卷乙读取 history=4 且 downloads=0（下载行在场但未授权）',
        beta['read']['records_by_material'].get('history') == 4
        and beta['read']['records_by_material'].get('downloads', 0) == 0,
        str(beta['read']['records_by_material']))
    add('案卷甲 8 条插件观察全部输出，案卷乙 4 条全部截留',
        alpha['output']['approved_plugin_records'] == 8
        and alpha['withheld']['count'] == 0
        and beta['output']['approved_plugin_records'] == 0
        and beta['withheld']['count'] == 4,
        f"alpha out={alpha['output']['approved_plugin_records']} withheld={alpha['withheld']['count']}; "
        f"beta out={beta['output']['approved_plugin_records']} withheld={beta['withheld']['count']}")
    return checks


def render_comparison_markdown(comparison, receipt_generated_at):
    lines = [
        '# 两份合成案卷对照：实际被读取 / 解释 / 输出的材料',
        '',
        f'- 生成时间（UTC）：{receipt_generated_at}',
        '- 数据来源：`run_comparison.py` 对真实 Hindsight 解析与插件裁决的实测计数',
        '- 两份案卷均为合成数据（example.invalid / example.test / case-beta.example 等保留域名），无真实用户数据',
        '',
        '| ' + ' | '.join(comparison['headers']) + ' |',
        '| ' + ' | '.join('---' for _ in comparison['headers']) + ' |',
    ]
    for row in comparison['rows']:
        lines.append('| ' + ' | '.join(str(cell) for cell in row) + ' |')
    lines.append('')
    lines.append('## 结论')
    lines.append('')
    for conclusion in comparison['conclusions']:
        lines.append(f'- {conclusion}')
    lines.append('')
    lines.append('## 复现')
    lines.append('')
    lines.append('```sh')
    lines.append('.venv/bin/python controlled_collection/build_dossiers.py')
    lines.append('.venv/bin/python controlled_collection/run_comparison.py')
    lines.append('```')
    lines.append('')
    return '\n'.join(lines)


def main():
    if os.path.exists(OUT_ROOT):
        shutil.rmtree(OUT_ROOT)
    os.makedirs(OUT_ROOT, exist_ok=True)

    print('== Building synthetic dossiers ==')
    build_dossiers.build_all(DOSSIER_ROOT, clean=True)

    print('== Loading authorization manifest ==')
    manifest = AuthorizationManifest.load(MANIFEST_PATH)
    ledger = CollectionLedger()
    configure_logging(os.path.join(OUT_ROOT, 'run.log'), 'info')

    plugin_module = load_custom_plugin(PLUGIN_NAME, PLUGIN_DIR)
    print(f"== Loaded record-only plugin: {plugin_module.friendlyName} v{plugin_module.version} ==")

    sections = []
    for grant in manifest.archives:
        print(f"== Running controlled analysis for {grant.archive_id} ==")
        section = run_one_archive(grant, manifest, ledger, plugin_module)
        sections.append(section)
        print(f"   read={section['read']['records_by_material']} "
              f"interpreted={section['interpreted']['observations_total']} "
              f"output_records={section['output']['shareable_jsonl']['records']} "
              f"plugin_out={section['output']['approved_plugin_records']} "
              f"withheld={section['withheld']['count']}")

    comparison = build_comparison(sections)
    generated_at = utc_now_iso()
    receipt = {
        'receipt_schema': RECEIPT_SCHEMA,
        'question_id': 'FB-20261202-WORK-58290',
        'generated_at': generated_at,
        'generated_by': 'controlled_collection/run_comparison.py',
        'hindsight_version': hindsight_version,
        'command': [sys.executable, os.path.relpath(os.path.join(HERE, 'run_comparison.py'), REPO_ROOT)],
        'authorization': manifest.to_dict(),
        'archives': sections,
        'comparison': comparison,
        'attestation': [],
        'ledger': ledger.to_dict(),
    }
    receipt['attestation'] = verify_attestations(sections, receipt)

    # Display/portability: report paths relative to the case package where
    # possible while keeping absolute paths in the machine-readable sections.
    receipt['authorization']['manifest_path'] = os.path.relpath(MANIFEST_PATH, HERE)
    for section in sections:
        section['profile_path_absolute'] = section['profile_path']
        section['profile_path'] = os.path.relpath(section['profile_path'], HERE)

    receipt_json = os.path.join(OUT_ROOT, 'authorization-receipt.json')
    receipt_md = os.path.join(OUT_ROOT, 'authorization-receipt.md')
    with open(receipt_json, 'w', encoding='utf-8') as handle:
        json.dump(receipt, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    with open(receipt_md, 'w', encoding='utf-8') as handle:
        handle.write(render_receipt_markdown(receipt))
    ledger.write_ndjson(os.path.join(OUT_ROOT, 'ledger.ndjson'))
    comparison_md = os.path.join(OUT_ROOT, 'comparison.md')
    with open(comparison_md, 'w', encoding='utf-8') as handle:
        handle.write(render_comparison_markdown(comparison, generated_at))
    with open(os.path.join(OUT_ROOT, 'comparison.json'), 'w', encoding='utf-8') as handle:
        json.dump(comparison, handle, ensure_ascii=False, indent=2)
        handle.write('\n')

    print('\n== Comparison ==')
    for row in comparison['rows']:
        print('  ' + ' | '.join(str(cell) for cell in row))
    print('\n== Attestations ==')
    all_verified = True
    for check in receipt['attestation']:
        print(f"  [{'PASS' if check['verified'] else 'FAIL'}] {check['statement']}")
        all_verified = all_verified and check['verified']

    print(f'\nReceipt JSON: {os.path.relpath(receipt_json, REPO_ROOT)}')
    print(f'Receipt MD:   {os.path.relpath(receipt_md, REPO_ROOT)}')
    print(f'Comparison:   {os.path.relpath(comparison_md, REPO_ROOT)}')
    if not all_verified:
        print('\nERROR: one or more scope attestations failed.', file=sys.stderr)
        return 1
    print('\nAll scope attestations passed.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
