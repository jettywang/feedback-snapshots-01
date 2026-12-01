#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Verify the Firefox cache-source route trail on three small profiles.

This is the acceptance script for the cache-source tracing request. It:

1. (Re)builds the three synthetic profiles under
   ``tests/fixtures/firefox_cache_sources/cases/``:
   - ``redirect`` -- a prefs.js redirect record points at a cache preserved
     elsewhere under the same collected root (Windows spelling on purpose);
   - ``empty``    -- an existing but empty ``cache2/entries`` directory;
   - ``excluded`` -- a real cache that a ``--skip cache`` run must omit.
2. Resolves each route through ``build_cache_source_trail`` and parses the
   selected source with the real Firefox cache2 parser, comparing status with
   the record list.
3. Re-runs the redirect route against a copied tree at a brand-new root
   (``CacheSourceTrail.rebase`` and the ``python -m pyhindsight.cache_sources
   recheck`` CLI) and re-parses it, proving the route is re-queryable after a
   root change.
4. Drives the actual ``hindsight.py`` CLI (JSONL) for every scenario, including
   the explicit-exclusion run, and checks the written
   ``<output>.cache-sources.json`` manifest.
5. Writes ``verification/cache-sources/route-report.md`` (Chinese对照) and
   ``route-results.json`` with the full attempted routes.

Run from the repository root:

    .venv/bin/python tools/verify_cache_source_cases.py

Exit code 0 means every expectation held.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, REPO_ROOT)
FIXTURE_PKG = os.path.join(REPO_ROOT, 'tests', 'fixtures',
                           'firefox_cache_sources')
sys.path.insert(0, FIXTURE_PKG)

import cases_builder as builder  # noqa: E402
from pyhindsight.browsers.firefox import Firefox  # noqa: E402
from pyhindsight.cache_sources import (  # noqa: E402
    PREF_DISK_CACHE_PARENT,
    SOURCE_FOUND,
    SOURCE_NO_RECORDS,
    SOURCE_OMITTED,
    SOURCE_MISSING,
    CacheSourceTrail,
    build_cache_source_trail,
)
from pyhindsight.artifact_filter import ArtifactFilter  # noqa: E402

VERIFY_DIR = os.path.join(REPO_ROOT, 'verification', 'cache-sources')
RUNS_DIR = os.path.join(VERIFY_DIR, 'runs')
CASES_DIR = os.path.join(FIXTURE_PKG, 'cases')

EXPECTED_URLS = {
    'redirect': 'https://cache.example.test/redirected-report',
    'empty': None,
    'excluded': 'https://cache.example.test/excluded-report',
}


class Checker:
    def __init__(self):
        self.failures = []
        self.checks = 0

    def expect(self, condition, message):
        self.checks += 1
        if condition:
            print(f'  PASS  {message}')
        else:
            self.failures.append(message)
            print(f'  FAIL  {message}')

    def check(self, label, condition, message):
        print(f'[{label}]')
        self.expect(condition, message)


def parse_selected_records(profile, trail):
    """Parse the trail's selected entries dir with the real cache2 parser."""
    selected = trail.selected_attempt()
    if selected is None or not selected.path:
        return []
    ff = Firefox(profile, no_copy=True, temp_dir=tempfile.mkdtemp(dir=os.environ.get('TMPDIR')))
    ff.get_cache(selected.path)
    return [{'entry': getattr(item, 'locations', ''),
             'url': getattr(item, 'url', None),
             'row_type': getattr(item, 'row_type', None)}
            for item in ff.parsed_artifacts]


def summarize_trail(trail_dict):
    trail = CacheSourceTrail.from_dict(trail_dict)
    return {
        'profile': trail.profile_path,
        'root': trail.root,
        'excluded': trail.excluded,
        'exclusion_reason': trail.exclusion_reason,
        'artifact_status': trail.artifact_status,
        'redirects': [r.to_dict() for r in trail.redirects],
        'attempts': [
            {'order': a.order, 'role': a.role, 'status': a.status,
             'requested_path': a.requested_path, 'logical_path': a.logical_path,
             'path': a.path, 'confinement': a.confinement,
             'entry_file_count': a.entry_file_count,
             'record_count': a.record_count, 'reason': a.reason,
             'redirect_id': a.redirect_id}
            for a in trail.attempts],
        'selected_attempt_id': trail.selected_attempt_id,
        'record_refs': (trail.selected_attempt().record_refs
                        if trail.selected_attempt() else []),
        'text': trail.render_text(),
    }


def run_cli(case_info, extra_args, run_name, checker):
    run_dir = os.path.join(RUNS_DIR, run_name)
    os.makedirs(run_dir, exist_ok=True)
    out_base = os.path.join(run_dir, 'out')
    cmd = [sys.executable, os.path.join(REPO_ROOT, 'hindsight.py'),
           '-i', case_info['root'], '-o', out_base, '-f', 'jsonl',
           '-l', os.path.join(run_dir, 'hindsight.log'),
           '--temp_dir', os.path.join(run_dir, 'temp'),
           '--log-level', 'warning', *extra_args]
    proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True,
                           text=True, timeout=600)
    checker.expect(proc.returncode == 0,
                   f'CLI {run_name} exits 0 (rc={proc.returncode}); '
                   + (proc.stderr[-800:] if proc.returncode else ''))
    manifest_path = out_base + '.cache-sources.json'
    checker.expect(os.path.isfile(manifest_path),
                   f'CLI {run_name} wrote {os.path.relpath(manifest_path, REPO_ROOT)}')
    jsonl_path = out_base + '.jsonl'
    checker.expect(os.path.isfile(jsonl_path),
                   f'CLI {run_name} wrote out.jsonl')
    if not os.path.isfile(manifest_path):
        return None, proc
    with open(manifest_path, encoding='utf-8') as handle:
        document = json.load(handle)
    checker.expect(document.get('schema') == 'hindsight.cache-sources/v1',
                   f'CLI {run_name} manifest schema is v1')
    checker.expect(len(document.get('trails', [])) == 1,
                   f'CLI {run_name} manifest has exactly one profile trail')
    return document, proc


def main():
    os.makedirs(VERIFY_DIR, exist_ok=True)
    os.makedirs(RUNS_DIR, exist_ok=True)
    checker = Checker()
    results = {'cases': {}, 'reroot': {}, 'cli': {}}

    print('== Building three small profiles ==')
    built = builder.build_all(CASES_DIR)
    for case, info in built.items():
        print(f'  {case:<9} root={info["root"]}')

    # ---- Step 1: in-process route resolution + real parsing per case ----
    print('\n== Route resolution and record lists ==')
    trails = {}
    for case in builder.CASES:
        info = built[case]
        filt = ArtifactFilter(skip={'cache'}) if case == 'excluded' else None
        trail = build_cache_source_trail(
            info['profile'], root=info['root'], artifact_filter=filt)
        trails[case] = trail

        if case == 'excluded':
            # The explicit-exclusion profile is checked in two modes: the
            # required omitted run, and a normal run proving records exist.
            omitted_summary = summarize_trail(trail.to_dict())
            results['cases'][case] = {'omitted_run': omitted_summary}
            checker.check(f'case:{case}:omitted',
                          trail.excluded and trail.exclusion_reason,
                          'excluded case is marked excluded with a reason')
            checker.expect(all(a.status == SOURCE_OMITTED for a in trail.attempts),
                           'every attempt is status omitted when cache is skipped')
            checker.expect(trail.selected_attempt() is None,
                           'no source is selected while omitted')

            normal = build_cache_source_trail(info['profile'], root=info['root'])
            refs = parse_selected_records(info['profile'], normal)
            normal.finalize_cache_parse(count=len(refs), refs=refs)
            results['cases'][case]['normal_run'] = summarize_trail(normal.to_dict())
            sel = normal.selected_attempt()
            checker.check(f'case:{case}:normal',
                          sel is not None and sel.status == SOURCE_FOUND
                          and sel.record_count == 1
                          and refs[0]['url'] == EXPECTED_URLS[case],
                          f'without exclusion the same profile yields one record '
                          f'({[r["url"] for r in refs]})')
            continue

        refs = parse_selected_records(info['profile'], trail)
        stats = {'entry_files': len(info['entry_paths'])}
        trail.finalize_cache_parse(count=len(refs),
                                   file_count=stats['entry_files'], refs=refs)
        summary = summarize_trail(trail.to_dict())
        results['cases'][case] = {'run': summary}

        if case == 'redirect':
            checker.check('case:redirect',
                          any(r.kind == 'preference'
                              and r.pref == PREF_DISK_CACHE_PARENT
                              for r in trail.redirects),
                          'redirect case keeps the preference redirect record separately')
            pref_attempt = next(a for a in trail.attempts
                                if a.role == 'pref_redirect')
            profile_attempt = next(a for a in trail.attempts
                                   if a.role == 'profile_local')
            checker.expect(profile_attempt.status == SOURCE_MISSING,
                           'profile-local cache2 is missing (the moved profile has no cache beside it)')
            checker.expect(pref_attempt.status == SOURCE_FOUND,
                           'preference redirect target under the collected root is found')
            checker.expect(pref_attempt.confinement == 'remapped',
                           f'redirect target is root-remapped (confinement={pref_attempt.confinement})')
            checker.expect(pref_attempt.logical_path ==
                           builder.REDIRECT_LOGICAL_TAIL.replace(os.sep, '/')
                           + '/cache2/entries',
                           f'logical route is root-relative: {pref_attempt.logical_path}')
            checker.expect(pref_attempt.record_count == 1
                           and refs[0]['url'] == EXPECTED_URLS['redirect'],
                           f'redirected source record list matches: {[r["url"] for r in refs]}')
            checker.expect(os.path.samefile(pref_attempt.path, info['entries_dir']),
                           'the found directory is the actually collected redirect target')
        elif case == 'empty':
            sel = trail.selected_attempt()
            checker.check('case:empty',
                          sel is not None and sel.role == 'profile_local'
                          and sel.status == SOURCE_NO_RECORDS
                          and sel.entry_file_count == 0
                          and sel.record_count == 0 and refs == [],
                          'empty cache2/entries is classified no_records with an empty record list')

    # ---- Step 2: reroot re-query for the redirect case ----
    print('\n== Reroot re-query (copy tree to a new root) ==')
    old_trail = trails['redirect']
    old_manifest = os.path.join(VERIFY_DIR, 'redirect-trail.original.json')
    with open(old_manifest, 'w', encoding='utf-8') as handle:
        handle.write(old_trail.to_json() + '\n')

    reroot_parent = tempfile.mkdtemp(prefix='hindsight-reroot-',
                                     dir=os.environ.get('TMPDIR'))
    new_root = os.path.join(reroot_parent, 'redirect-root')
    shutil.copytree(built['redirect']['root'], new_root)

    rebased = old_trail.rebase(new_root)
    rebased_json = os.path.join(VERIFY_DIR, 'redirect-trail.rebased.json')
    with open(rebased_json, 'w', encoding='utf-8') as handle:
        handle.write(rebased.to_json() + '\n')

    old_statuses = [(a.role, a.logical_path, a.status) for a in old_trail.attempts]
    new_statuses = [(a.role, a.logical_path, a.status) for a in rebased.attempts]
    checker.check('reroot:api', old_statuses == new_statuses,
                  'logical routes and statuses are unchanged after rebase')
    pref_new = next(a for a in rebased.attempts if a.role == 'pref_redirect')
    checker.expect(pref_new.path.startswith(os.path.abspath(new_root)),
                   'rebased absolute paths point under the new root')
    checker.expect(pref_new.status == SOURCE_FOUND,
                   'rebased redirect source is found at the new root')

    new_profile = os.path.join(new_root, 'profiles', builder.PROFILE_DIRNAMES['redirect'])
    new_refs = parse_selected_records(new_profile, rebased)
    checker.expect([r['url'] for r in new_refs] == [EXPECTED_URLS['redirect']],
                   f're-parsing the rebased route yields the same record: {[r["url"] for r in new_refs]}')
    results['reroot'] = {
        'old_root': old_trail.root, 'new_root': os.path.abspath(new_root),
        'statuses_before': old_statuses, 'statuses_after': new_statuses,
        'rebased_record_urls': [r['url'] for r in new_refs],
        'cli_recheck': None,
    }

    # Exercise the standalone re-query CLI too.
    recheck_out = os.path.join(VERIFY_DIR, 'redirect-trail.cli-recheck.json')
    cmd = [sys.executable, '-m', 'pyhindsight.cache_sources', 'recheck',
           old_manifest, '--root', new_root, '-o', recheck_out]
    proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True,
                          timeout=120)
    checker.expect(proc.returncode == 0,
                   f'`python -m pyhindsight.cache_sources recheck` exits 0'
                   + (f'\n{proc.stderr[-800:]}' if proc.returncode else ''))
    if os.path.isfile(recheck_out):
        with open(recheck_out, encoding='utf-8') as handle:
            cli_rebased = CacheSourceTrail.from_dict(json.load(handle))
        cli_pref = next(a for a in cli_rebased.attempts
                        if a.role == 'pref_redirect')
        checker.expect(cli_pref.status == SOURCE_FOUND
                       and cli_pref.logical_path.endswith('cache2/entries'),
                       'CLI recheck classifies the moved route as found')
        results['reroot']['cli_recheck'] = {
            'returncode': proc.returncode,
            'pref_status': cli_pref.status,
            'pref_path': cli_pref.path,
        }

    # ---- Step 3: real CLI runs + manifest checks ----
    print('\n== CLI end-to-end runs ==')
    cli_redirect, _ = run_cli(built['redirect'], [],
                              'redirect', checker)
    cli_empty, _ = run_cli(built['empty'], [], 'empty', checker)
    cli_excluded, _ = run_cli(built['excluded'], ['--skip', 'cache'],
                              'excluded-skip-cache', checker)
    cli_excluded_normal, _ = run_cli(built['excluded'], [],
                                     'excluded-normal', checker)

    def trail_of(document):
        return CacheSourceTrail.from_dict(document['trails'][0]) if document else None

    t = trail_of(cli_redirect)
    if t:
        results['cli']['redirect'] = summarize_trail(t.to_dict())
        pref = next((a for a in t.attempts if a.role == 'pref_redirect'), None)
        checker.expect(t.root == os.path.abspath(built['redirect']['root']),
                       'CLI manifest records the input collection root')
        checker.expect(pref is not None and pref.status == SOURCE_FOUND
                       and pref.record_count == 1
                       and any(r['url'] == EXPECTED_URLS['redirect']
                               for r in (pref.record_refs or [])),
                       'CLI redirect manifest: pref source found with the record list')
        checker.expect(any(r.kind == 'preference' for r in t.redirects),
                       'CLI manifest separates redirect records from attempts')

    t = trail_of(cli_empty)
    if t:
        results['cli']['empty'] = summarize_trail(t.to_dict())
        sel = t.selected_attempt()
        checker.expect(sel is not None and sel.status == SOURCE_NO_RECORDS
                       and sel.record_count == 0,
                       'CLI empty manifest: source present, zero records (no_records)')

    t = trail_of(cli_excluded)
    if t:
        results['cli']['excluded-skip'] = summarize_trail(t.to_dict())
        checker.expect(t.excluded and t.artifact_status == 'skipped'
                       and all(a.status == SOURCE_OMITTED for a in t.attempts),
                       'CLI --skip cache manifest: route omitted and Cache artifact skipped')

    t = trail_of(cli_excluded_normal)
    if t:
        results['cli']['excluded-normal'] = summarize_trail(t.to_dict())
        sel = t.selected_attempt()
        checker.expect(sel is not None and sel.status == SOURCE_FOUND
                       and sel.record_count == 1,
                       'CLI normal run on the excluded-case profile finds its cache')

    # ---- Step 4: write structured results + Chinese markdown report ----
    results['checks'] = {'total': checker.checks, 'failures': checker.failures}
    with open(os.path.join(VERIFY_DIR, 'route-results.json'), 'w',
              encoding='utf-8') as handle:
        json.dump(results, handle, indent=2, ensure_ascii=False)

    write_markdown_report(results, checker)

    print(f'\n== {checker.checks} checks, {len(checker.failures)} failures ==')
    print(f'Report: {os.path.relpath(os.path.join(VERIFY_DIR, "route-report.md"), REPO_ROOT)}')
    if checker.failures:
        for failure in checker.failures:
            print('FAILED:', failure)
        return 1
    print('All cache-source route checks passed.')
    return 0


def _status_cn(status):
    return {'found': '找到且有记录',
            'no_records': '目录存在但无记录',
            'missing': '缺失',
            'omitted': '按要求省略',
            'unreadable': '不可读'}.get(status, status)


def write_markdown_report(results, checker):
    lines = [
        '# Firefox 缓存来源路线核对报告',
        '',
        '本报告由 `tools/verify_cache_source_cases.py` 生成，使用三个小型档案分别核对：',
        '',
        '| 档案 | 核对场景 | 期望状态 | 记录列表 |',
        '| --- | --- | --- | --- |',
        '| `redirect` | prefs.js 重定向到收集根内别处的缓存 | 重定向记录单独标注；pref 来源 `found` | `https://cache.example.test/redirected-report`（1 条） |',
        '| `empty` | `cache2/entries` 空目录 | 来源 `no_records`（确实没记录） | 空 |',
        '| `excluded` | `--skip cache` 明确排除 | 路线全部 `omitted`；Cache 产物 `skipped` | 不解析、无缓存记录 |',
        '',
        '另外对 `redirect` 档案把整个收集根复制到 `$TMPDIR` 下的新根目录，',
        '用 `CacheSourceTrail.rebase` 与 `python -m pyhindsight.cache_sources recheck`',
        '换根重查：逻辑路线与状态不变，新根下重新解析得到同一条记录。',
        '',
        '## 实际尝试路线（API 核对）',
        '',
    ]
    case_titles = {
        'redirect': '档案一：重定向（redirect）',
        'empty': '档案二：空目录（empty）',
        'excluded': '档案三：明确排除（excluded）',
    }
    for case, title in case_titles.items():
        block = results['cases'].get(case, {})
        run = block.get('run') or block.get('omitted_run') or {}
        lines += [f'### {title}', '',
                  f"- profile: `{run.get('profile', '')}`",
                  f"- root: `{run.get('root', '')}`"]
        if run.get('excluded'):
            lines.append(f"- 排除原因: {run.get('exclusion_reason')}")
        redirects = run.get('redirects', [])
        if redirects:
            lines.append('- 重定向记录（与实际目录分开标注）:')
            for r in redirects:
                if r['kind'] == 'preference':
                    lines.append(
                        f"  - `[{r['kind']}]` `{r.get('pref')}` @ `{r.get('source')}`"
                        f"（{r.get('detail')}）原始值 `{r.get('raw_value')}`")
                elif r['kind'] == 'layout':
                    lines.append(
                        f"  - `[{r['kind']}]` {r.get('rule')}: "
                        f"`{r.get('raw_value')}` → `{r.get('to_path')}`")
                else:
                    lines.append(f"  - `[{r['kind']}]` {r.get('source')}: {r.get('raw_value')}")
        lines.append('- 尝试路线与状态:')
        lines.append('')
        lines.append('| # | 角色 | 状态 | 根相对逻辑路径 | 实际检查路径 | 条目/记录 | 说明 |')
        lines.append('| --- | --- | --- | --- | --- | --- | --- |')
        for a in run.get('attempts', []):
            counts = []
            if a.get('entry_file_count') is not None:
                counts.append(f"文件 {a['entry_file_count']}")
            if a.get('record_count') is not None:
                counts.append(f"记录 {a['record_count']}")
            lines.append(
                f"| {a['order']} | `{a['role']}` | {a['status']}（{_status_cn(a['status'])}）"
                f" | `{a.get('logical_path') or ''}` | `{a.get('path') or ''}`"
                f" | {', '.join(counts)} | {a.get('reason') or ''} |")
        refs = run.get('record_refs') or []
        if refs:
            lines.append('')
            lines.append('- 对照记录列表:')
            for ref in refs:
                lines.append(f"  - `{ref.get('entry')}` → {ref.get('url')} (`{ref.get('row_type')}`)")
        if case == 'excluded' and block.get('normal_run'):
            normal = block['normal_run']
            selected_id = normal.get('selected_attempt_id')
            sel = next((a for a in normal['attempts']
                        if f"attempt-{a['order']}" == selected_id), None)
            lines.append('')
            lines.append(f"- 同档案不加排除的对照运行: 选中 `{sel['role'] if sel else '-'}` "
                         f"状态 `{sel['status'] if sel else '-'}`，"
                         f"记录 {len(normal.get('record_refs', []))} 条 "
                         f"（{[r['url'] for r in normal.get('record_refs', [])]}），"
                         '证明无结果确由“按要求省略”导致。')
        lines.append('')

    reroot = results.get('reroot', {})
    if reroot:
        lines += [
            '## 换根重查',
            '',
            f"- 原根: `{reroot.get('old_root')}`",
            f"- 新根: `{reroot.get('new_root')}`",
            f"- 重解析记录: {reroot.get('rebased_record_urls')}",
            f"- 独立 CLI `recheck`: {json.dumps(reroot.get('cli_recheck'), ensure_ascii=False)}",
            '',
            '| 角色 | 逻辑路径 | 原状态 | 新根状态 |',
            '| --- | --- | --- | --- |',
        ]
        before = { (r[0], r[1]): r[2] for r in reroot.get('statuses_before', []) }
        for role, logical, status in reroot.get('statuses_after', []):
            lines.append(f"| `{role}` | `{logical}` | {before.get((role, logical))} | {status}（{_status_cn(status)}） |")
        lines.append('')

    lines += [
        '## CLI 端到端清单',
        '',
        '| 运行 | 清单关键字段 |',
        '| --- | --- |',
    ]
    for name, doc in results.get('cli', {}).items():
        selected_id = doc.get('selected_attempt_id')
        selected = next((a for a in doc['attempts'] if f"attempt-{a['order']}" == selected_id), None)
        sel_text = (f"selected={selected['role']}/{selected['status']}/records={selected['record_count']}"
                    if selected else f"excluded={doc.get('excluded')}/artifact={doc.get('artifact_status')}")
        lines.append(f"| `{name}` | excluded={doc.get('excluded')}, artifact_status={doc.get('artifact_status')}, {sel_text} |")
    lines += [
        '',
        '## 核对结论',
        '',
        f"- 检查项 {checker.checks} 个，失败 {len(checker.failures)} 个。",
        '- 三个档案分别覆盖重定向、空目录、明确排除；每次运行的实际尝试路线、'
        '重定向记录与实际目录均在 `route-results.json` 和各 `runs/*/out.cache-sources.json` 中留痕。',
        '- 路线清单使用根相对逻辑路径，可在换根后通过 '
        '`python -m pyhindsight.cache_sources recheck <manifest> --root <新根>` 重查。',
        '',
    ]
    with open(os.path.join(VERIFY_DIR, 'route-report.md'), 'w',
              encoding='utf-8') as handle:
        handle.write('\n'.join(lines))


if __name__ == '__main__':
    raise SystemExit(main())
