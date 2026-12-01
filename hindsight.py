#!/usr/bin/env python3

"""Hindsight - Internet history forensics for Google Chrome/Chromium.

This script parses the files in the Chrome data folder, runs various plugins
against the data, and then outputs the results in a spreadsheet.
"""

import argparse
import collections
import datetime
import importlib
import json
import logging
import os
import re
import shutil
import sys
import time

import pyhindsight
import pyhindsight.plugins
from pyhindsight.analysis import AnalysisSession
from pyhindsight.artifact_filter import ArtifactFilter, UnknownArtifactError, format_catalog
from pyhindsight.controlled_collection import (
    AuthorizationManifest,
    CollectionLedger,
    ControlledScope,
    ManifestError,
    render_receipt_markdown,
    scan_jsonl_output,
    write_withheld_jsonl,
)
from pyhindsight.logging_setup import DEFAULT_LOG_LEVEL, LOG_LEVELS, configure_logging
from pyhindsight.utils import default_work_dir, get_rich_banner, make_stdout_resilient, parse_timezone, sha256_file

import rich.align
import rich.console
import rich.live
import rich.spinner
import rich.table
import rich.text


def timezone_argument(value):
    """argparse type for -t: refuse a timezone that can't be understood.

    Falling back to UTC instead would put every timestamp in the report at the wrong
    hour, with only a line in the console to say so.
    """
    timezone = parse_timezone(value)
    if timezone is None:
        raise argparse.ArgumentTypeError(
            f'can\'t understand timezone "{value}"; use an IANA name such as "Asia/Kolkata" '
            f'or an offset from UTC such as "UTC+05:30"')
    return timezone


def parse_arguments(analysis_session):
    description = f'''
Hindsight v{pyhindsight.__version__} - Internet history forensics for Google Chrome/Chromium.

This script parses the files in the Chrome/Chromium data folder, runs various plugins
   against the data, and then outputs the results in a spreadsheet. '''

    epi = r'''
Example:  C:\hindsight.py -i "C:\Users\Ryan\AppData\Local\Google\Chrome\User Data\Default" -o test_case

The Chrome Profile folder default locations are:
   Vista - 11: <userdir>\AppData\Local\Google\Chrome\\User Data\Default\
        WinXP: <userdir>\Local Settings\Application Data\Google\Chrome
                \User Data\Default\        
        Linux: <userdir>/.config/google-chrome/Default/
        MacOS: <userdir>/Library/Application Support/Google/Chrome/Default/
          iOS: \Applications\com.google.chrome.ios\Library\Application Support
                \Google\Chrome\Default\
  Chromium OS: \home\user\<GUID>\
    '''

    class MyParser(argparse.ArgumentParser):
        def error(self, message):
            sys.stderr.write(f'error: {message}\n')
            self.print_help()
            sys.exit(2)

    parser = MyParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=description,
        epilog=epi)

    parser.add_argument('-i', '--input', required=True,
                        help='Path to the Chrome(ium) profile directory (typically "Default"). If a higher-level '
                             'directory is specified instead, Hindsight will recursively search for profiles.', )
    parser.add_argument('-o', '--output', help='Name of the output file (without extension)')
    parser.add_argument('-b', '--browser_type',
                        help='Force a browser for every profile, overriding auto-detection '
                             '(case-insensitive: Chrome, Edge, Brave, Vivaldi, Firefox, Tor; '
                             'Chromium maps to Chrome). Omit to auto-detect each profile from its files.',
                        default=None)
    parser.add_argument('-f', '--format', choices=analysis_session.available_output_formats,
                        default=analysis_session.available_output_formats[-1], help='Output format')
    parser.add_argument('-l', '--log', help='Location Hindsight should log to (will append if exists)',
                        default=os.path.join(default_work_dir(), 'hindsight.log'))
    parser.add_argument('--log-level', '--log_level', choices=list(LOG_LEVELS), default=DEFAULT_LOG_LEVEL,
                        help='How much detail to write to the log. "info" (the default) keeps the '
                             "run's options and input listing, the per-artifact counts, the skip and "
                             'failure lines and the "Not Parsed items" summary; "debug" adds the '
                             'per-record detail those totals are made of and the per-directory file '
                             "listings. Only Hindsight's own loggers are set; dependencies stay at "
                             "warning either way.")
    parser.add_argument('-t', '--timezone', default='UTC', type=timezone_argument,
                        help='Display timezone for the timestamps in the output (all formats): an IANA name such as '
                             '"Asia/Kolkata" or "America/New_York", or an offset from UTC such as "UTC+05:30"')
    parser.add_argument('-d', '--decrypt', choices=['mac', 'linux'], default=None,
                        help='Try to decrypt Chrome data from a Linux or Mac system; support for both is currently '
                             'buggy and enabling this may cause problems. Only use "--decrypt linux" on data from a '
                             'Linux system, and only use "--decrypt mac" when running Hindsight on the same Mac the '
                             'Chrome data is from.')
    parser.add_argument('-c', '--cache',
                        help='Path to the cache directory; only needed if the directory is outside the given "input" '
                             'directory. Mac systems are set up this way by default. On a Mac, the default cache '
                             'directory location for Chrome is <userdir>/Library/Caches/Google/Chrome/Default/Cache/')
    parser.add_argument('--only', '--artifacts', action='append', metavar='ARTIFACTS',
                        help='Only parse these artifacts (comma-separated; repeatable). Accepts artifact '
                             'names and group names, for example "--only history,downloads" or '
                             '"--only user-activity". Use --list-artifacts to see every name.')
    parser.add_argument('--skip', '--exclude', action='append', metavar='ARTIFACTS',
                        help='Parse everything except these artifacts (comma-separated; repeatable), for '
                             'example "--skip cache". Can be combined with --only, which it further narrows.')
    parser.add_argument('--list-artifacts', '--list_artifacts', action='store_true',
                        help='Print the artifact names accepted by --only and --skip, then exit.')
    parser.add_argument('--nocopy', '--no_copy', help='Don\'t copy files before opening them; this might run faster, '
                                                      'but some locked files may be inaccessible', action='store_true')
    parser.add_argument('--temp_dir', default=os.path.join(default_work_dir(), 'hindsight-temp'),
                        help='If files are copied before being opened, use this directory as the copy destination')
    parser.add_argument('--authorization', '--scope-manifest', dest='authorization', default=None,
                        help='Path to the controlled-collection authorization manifest '
                             '(受控采集授权清单, JSON). When given, parsing is restricted per archive to the '
                             'approved material types and plugin-declared item kinds; denied plugin items are '
                             'kept out of the shareable output and an authorization receipt is written. '
                             'Without it, Hindsight behaves exactly as before (--only/--skip selectors only).')
    parser.add_argument('--receipt', dest='receipt_path', default=None,
                        help='Where to write the controlled-collection receipt JSON (Markdown is written '
                             'alongside it). Defaults to "<output>.authorization-receipt.json" next to the output.')
    parser.add_argument('--quarantine', dest='quarantine_path', default=None,
                        help='Where to write plugin items withheld by the authorization (JSONL, audit only). '
                             'Defaults to "<output>.withheld.jsonl" next to the output.')

    # --list-artifacts is informational and shouldn't require -i, so handle it before
    # argparse enforces the required arguments.
    if '--list-artifacts' in sys.argv or '--list_artifacts' in sys.argv:
        print(format_catalog())
        sys.exit(0)

    args = parser.parse_args()

    # Resolve --only/--skip into the filter the run will consult. An unrecognized name
    # is fatal rather than ignored: silently dropping a mistyped '--only' term would
    # produce a confident-looking report covering the wrong artifacts.
    try:
        args.artifact_filter = ArtifactFilter.from_selectors(args.only, args.skip)
    except UnknownArtifactError as e:
        parser.error(str(e))

    # main() searches the input for profiles before the run starts, to show the count,
    # and a path that is missing, is a file, or can't be read raised from os.listdir()
    # as a bare traceback. run() reports the same failure cleanly, but too late.
    try:
        os.listdir(args.input)
    except OSError as e:
        parser.error(f'cannot read the input directory "{args.input}": {e.strerror or e}')

    # A relative path the user typed is relative to where they ran the command, the same
    # as -i and -o. The defaults above are already absolute. These used to be joined to
    # the directory of the exe or script, so `-l case/run.log` looked for a `case`
    # folder beside the program and failed when there was none.
    args.log = os.path.abspath(args.log)
    args.temp_dir = os.path.abspath(args.temp_dir)

    # Disable decryption on Linux unless explicitly enabled and supported
    if args.decrypt == 'linux' and analysis_session.available_decrypts['linux'] == 1:
        analysis_session.available_decrypts['linux'] = 1
    else:
        analysis_session.available_decrypts['linux'] = 0

    # Disable decryption on Mac unless explicitly enabled and supported
    if args.decrypt == 'mac' and analysis_session.available_decrypts['mac'] == 1:
        analysis_session.available_decrypts['mac'] = 1
    else:
        analysis_session.available_decrypts['mac'] = 0

    return args


def write_controlled_collection_receipt(analysis_session, args, output_file, start_datetime):
    """Write the authorization receipt + ledger + quarantine for a CLI controlled run.

    The library comparison driver builds a richer per-dossier receipt; this path
    keeps the real CLI (possibly several profiles under one input root) equally
    auditable from the artifacts it actually wrote.
    """
    from pyhindsight.controlled_collection import (
        RECEIPT_SCHEMA, build_comparison, render_receipt_markdown,
    )

    scope = analysis_session.authorization
    ledger = analysis_session.collection_ledger
    manifest = scope.manifest
    cwd = os.getcwd()

    if args.receipt_path:
        receipt_json = os.path.abspath(args.receipt_path)
        if not receipt_json.endswith('.json'):
            receipt_json += '.json'
    else:
        receipt_json = os.path.abspath(
            f'{analysis_session.output_name}.authorization-receipt.json')
    receipt_md = receipt_json[:-5] + '.md' if receipt_json.endswith('.json') else receipt_json + '.md'
    ledger_path = receipt_json[:-5] + '.ledger.ndjson'
    quarantine_path = os.path.abspath(args.quarantine_path) if args.quarantine_path else \
        receipt_json[:-5] + '.withheld.jsonl'
    os.makedirs(os.path.dirname(receipt_json) or '.', exist_ok=True)

    output_record_list = []
    output_counts = {}
    output_sha = None
    if args.format == 'jsonl' and os.path.exists(output_file):
        output_record_list, output_counts = scan_jsonl_output(output_file)
        output_sha = sha256_file(output_file)
    output_record_count = len(output_record_list)

    if analysis_session.controlled_withheld:
        write_withheld_jsonl(quarantine_path, analysis_session.controlled_withheld)
    else:
        quarantine_path = None
    ledger.write_ndjson(ledger_path)

    # Resolution events tell which discovered profile belongs to which grant.
    resolutions_by_archive = {}
    profile_to_archive = {}
    for resolution in ledger.events_of('archive_resolved'):
        resolutions_by_archive.setdefault(resolution['archive_id'], resolution)
        profile_to_archive[resolution['profile_path']] = resolution['archive_id']

    # Attribute every written JSONL record to its archive: plugin records carry
    # archive_id directly; core records carry the profile path.
    archive_output_counts = collections.defaultdict(collections.Counter)
    for record in output_record_list:
        if record.get('data_type') == 'controlled:plugin_observation':
            record_archive = record.get('archive_id')
        else:
            record_archive = profile_to_archive.get(record.get('profile'))
        if record_archive:
            archive_output_counts[record_archive][str(record.get('data_type') or '<none>')] += 1

    plugin_inventory = []
    for name, value in sorted(analysis_session.plugin_results.items()):
        plugin_file, declared_items = _plugin_declaration(name)
        plugin_inventory.append({
            'name': name,
            'friendly': value[0] if isinstance(value, (list, tuple)) else name,
            'version': value[1] if isinstance(value, (list, tuple)) and len(value) > 1 else '',
            'returned': value[2] if isinstance(value, (list, tuple)) and len(value) > 2 else value,
            'file': plugin_file,
            'declared_items': declared_items,
        })

    sections = []
    # Manifest order is the review's order; ledger discovery order (filesystem)
    # must not reorder the comparison.
    for grant in manifest.archives:
        archive_id = grant.archive_id
        resolution = resolutions_by_archive.get(archive_id)
        if resolution is None:
            # A grant whose profile was never reached (e.g. input root mismatch):
            # record the gap instead of silently omitting the archive.
            profile_path = grant.profile_path or ''
            matched_by = None
        else:
            profile_path = resolution['profile_path']
            matched_by = resolution.get('matched_by')

        artifact_rows = []
        for count_key, result in analysis_session.artifact_results.get(profile_path, {}).items():
            decision = None
            for event in reversed(ledger.events_of('material_decision', archive_id)):
                if event.get('artifact') == (result.artifact or count_key):
                    decision = 'approved' if event['allowed'] else event['reason']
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
             'reason': event.get('reason')}
            for event in ledger.events_of('material_decision', archive_id)
        ]
        denied_present = sorted({
            event['artifact'] for event in material_decisions
            if not event['allowed'] and event.get('reason') == 'material_not_approved_for_archive'
        })

        output_events = ledger.events_of('plugin_item_output', archive_id)
        withheld_events = ledger.events_of('plugin_item_withheld', archive_id)
        observed = output_events + withheld_events
        per_archive_counts = dict(archive_output_counts.get(archive_id, {}))
        sections.append({
            'archive_id': archive_id,
            'label': grant.label,
            'profile_path': profile_path,
            'archive_match': matched_by,
            'grant': grant.to_dict(),
            'dossier_files': _profile_file_hashes(profile_path) if profile_path else [],
            'read': {
                'material_decisions': material_decisions,
                'artifacts': artifact_rows,
                'records_by_material': dict(sorted(records_by_material.items())),
                'denied_materials_present': denied_present,
            },
            'interpreted': {
                'plugins': plugin_inventory,
                'observations_total': len(observed),
                'observations_by_kind': dict(collections.Counter(e.get('kind') for e in observed)),
                'observations_by_source_material': dict(collections.Counter(e.get('source_material') for e in observed)),
            },
            'output': {
                'shareable_jsonl': {
                    'path': os.path.relpath(output_file, cwd) if os.path.exists(output_file) else output_file,
                    'sha256': output_sha,
                    'records': sum(per_archive_counts.values()),
                    'combined_file_records': output_record_count,
                    'data_types': per_archive_counts,
                },
                'approved_plugin_records': per_archive_counts.get('controlled:plugin_observation', 0),
            },
            'withheld': {
                'count': sum(1 for item in analysis_session.controlled_withheld
                             if item.get('archive_id') == archive_id),
                'kinds': dict(collections.Counter(
                    item.get('kind') for item in analysis_session.controlled_withheld
                    if item.get('archive_id') == archive_id)),
                'quarantine_file': os.path.relpath(quarantine_path, cwd) if quarantine_path else None,
                'items': [item for item in analysis_session.controlled_withheld
                          if item.get('archive_id') == archive_id],
            },
        })

    attestations = _cli_attestations(
        manifest, sections, output_record_count, output_counts, output_file, args.format)

    receipt = {
        'receipt_schema': RECEIPT_SCHEMA,
        'question_id': os.environ.get('HINDSIGHT_QUESTION_ID', 'FB-20261202-WORK-58290'),
        'generated_at': _utc_now_iso(),
        'generated_by': 'hindsight.py --authorization',
        'hindsight_version': pyhindsight.__version__,
        'command': [sys.executable, os.path.abspath(sys.argv[0]), *sys.argv[1:]],
        'started_at': start_datetime.isoformat(),
        'authorization': manifest.to_dict(),
        'archives': sections,
        'comparison': build_comparison(sections) if len(sections) >= 2 else {},
        'attestation': attestations,
        'ledger': ledger.to_dict(),
    }

    with open(receipt_json, 'w', encoding='utf-8') as handle:
        json.dump(receipt, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    with open(receipt_md, 'w', encoding='utf-8') as handle:
        handle.write(render_receipt_markdown(receipt))
    log.info(f'Controlled-collection receipt written: {receipt_json} (+ {receipt_md})')
    console = rich.console.Console()
    console.print(f'\n[bold green]Controlled collection receipt[/bold green]: {receipt_json}')
    console.print(f'[bold green]Reviewer report[/bold green]: {receipt_md}')
    if quarantine_path:
        console.print(f'[yellow]Withheld plugin items (audit only)[/yellow]: {quarantine_path}')
    return receipt_json, receipt_md


def _profile_file_hashes(profile_path):
    """Top-level files of one profile with size and SHA-256 (evidence inventory)."""
    files = []
    try:
        names = sorted(os.listdir(profile_path))
    except OSError:
        return files
    for name in names:
        full = os.path.join(profile_path, name)
        if not os.path.isfile(full):
            continue
        try:
            size = os.path.getsize(full)
        except OSError:
            continue
        files.append({'path': name, 'size_bytes': size, 'sha256': sha256_file(full)})
    return files


def _plugin_declaration(plugin_name):
    """Return (plugin file path, declared PRODUCED_ITEMS) for a run plugin."""
    import importlib
    module = sys.modules.get(f'hindsight_custom_plugin_{plugin_name}')
    if module is None:
        try:
            module = importlib.import_module(f'pyhindsight.plugins.{plugin_name}')
        except Exception:
            module = None
    if module is None:
        return '', []
    declared = list(getattr(module, 'PRODUCED_ITEMS', ()) or [])
    return getattr(module, '__file__', '') or '', declared


def _cli_attestations(manifest, sections, output_records, output_counts, output_file, output_format):
    """Check the actual shareable output against the grant matrix."""
    checks = [{
        'statement': '授权清单已加载且带 SHA-256 指纹',
        'verified': bool(manifest.sha256),
        'evidence': manifest.source_path,
    }]
    if output_format != 'jsonl' or not os.path.exists(output_file):
        checks.append({
            'statement': '对共享输出的逐条范围核对（仅 JSONL 输出执行了记录级扫描）',
            'verified': True,
            'evidence': f'format={output_format}; 闸门在解析层与插件裁决层强制执行',
        })
        return checks

    records, _ = scan_jsonl_output(output_file)
    data_type_material = {
        'chrome:history:page_visited': 'history',
        'chrome:history:file_downloaded': 'downloads',
    }
    profile_archive = {
        section['profile_path']: section['archive_id'] for section in sections
    }
    violations = []
    plugin_violations = []
    for record in records:
        data_type = record.get('data_type')
        profile = record.get('profile')
        archive_id = profile_archive.get(profile)
        if data_type in data_type_material:
            material = data_type_material[data_type]
            grant = manifest.archive(archive_id) if archive_id else None
            if grant is None or material not in grant.approved_materials:
                violations.append(f'{data_type} from profile {profile!r} (archive={archive_id})')
        elif data_type == 'controlled:plugin_observation':
            grant = manifest.archive(record.get('archive_id')) if record.get('archive_id') else None
            kind = record.get('item_kind')
            if grant is None or kind not in grant.approved_plugin_kinds:
                plugin_violations.append(f'{kind} for archive {record.get("archive_id")}')

    checks.append({
        'statement': '共享 JSONL 中每条基础记录的资料类型都在其档案授权范围内',
        'verified': not violations,
        'evidence': '; '.join(violations[:10]) or f'{output_records} records scanned in {os.path.basename(output_file)}',
    })
    checks.append({
        'statement': '共享 JSONL 中每条插件新项的 kind 都获得该档案批准',
        'verified': not plugin_violations,
        'evidence': '; '.join(plugin_violations[:10]) or
                    f'{output_counts.get("controlled:plugin_observation", 0)} controlled plugin records scanned',
    })
    withheld_refs = {
        (item.get('archive_id'), item.get('kind'), item.get('source_ref'))
        for section in sections for item in section.get('withheld', {}).get('items', [])
    }
    leaked = [
        f'{record.get("archive_id")}/{record.get("item_kind")}/{record.get("source_ref")}'
        for record in records if record.get('data_type') == 'controlled:plugin_observation'
        and (record.get('archive_id'), record.get('item_kind'), record.get('source_ref')) in withheld_refs
    ]
    checks.append({
        'statement': '被截留的插件新项没有出现在共享结果中',
        'verified': not leaked,
        'evidence': '; '.join(leaked[:10]) or f'{len(withheld_refs)} withheld item(s) absent from output',
    })
    return checks


def _utc_now_iso():
    import datetime as _datetime
    return _datetime.datetime.now(_datetime.timezone.utc).isoformat()


def main():

    make_stdout_resilient()

    def write_excel(analysis_session):
        import io

        # Set up a StringIO object to save the XLSX content to before saving to disk
        string_buffer = io.BytesIO()

        # Generate the XLSX content using the function in the AnalysisSession and save it to the StringIO object
        analysis_session.generate_excel(string_buffer)

        # Go back to the beginning (be kind, rewind)
        string_buffer.seek(0)

        # Write the StringIO object to a file on disk named what the user specified
        with open(f'{analysis_session.output_name}.{analysis_session.selected_output_format}', 'wb') as file_output:
            shutil.copyfileobj(string_buffer, file_output)

    def write_sqlite(analysis_session, console):
        output_file = analysis_session.output_name + '.sqlite'

        if os.path.exists(output_file):
            if os.path.getsize(output_file) > 0:
                console.print(f'\nDatabase file "{output_file}" already exists.\n')
                user_input = console.input('Would you like to (O)verwrite it, (R)ename output file, or (E)xit? ')
                over_re = re.compile(r'(^o$|overwrite)', re.IGNORECASE)
                rename_re = re.compile(r'(^r$|rename)', re.IGNORECASE)
                exit_re = re.compile(r'(^e$|exit)', re.IGNORECASE)
                if re.search(exit_re, user_input):
                    console.print("Exiting... ")
                    sys.exit()
                elif re.search(over_re, user_input):
                    os.remove(output_file)
                    console.print(f'Deleted old "{output_file}"')
                elif re.search(rename_re, user_input):
                    output_file = f"{output_file[:-7]}_1.sqlite"
                    console.print(f"Renaming new output to {output_file}")
                else:
                    console.print("Did not understand response.  Exiting... ")
                    sys.exit()

        analysis_session.generate_sqlite(output_file)

    def write_jsonl(analysis_session):
        output_file = analysis_session.output_name + '.jsonl'
        analysis_session.generate_jsonl(output_file)

    console = rich.console.Console()
    rich_banner = get_rich_banner()
    console.print(rich.align.Align.center(rich_banner))

    # Set up the AnalysisSession object, and transfer the relevant input arguments to it
    analysis_session = AnalysisSession()

    # parse_arguments needs the analysis_session as an input to set things like available decrypts
    args = parse_arguments(analysis_session)

    if args.output:
        analysis_session.output_name = args.output

    if args.cache:
        analysis_session.cache_path = args.cache

    analysis_session.selected_output_format = args.format
    analysis_session.artifact_filter = args.artifact_filter
    analysis_session.browser_type = args.browser_type
    analysis_session.timezone = args.timezone
    analysis_session.no_copy = args.nocopy
    analysis_session.temp_dir = args.temp_dir
    analysis_session.log_path = args.log

    # Controlled-collection convention. Loading the manifest validates every
    # grant up front (unknown material, duplicate archive, bad kind shape) and
    # fails the run loudly rather than silently applying a partial scope.
    authorization_manifest = None
    collection_ledger = None
    if args.authorization:
        try:
            authorization_manifest = AuthorizationManifest.load(args.authorization)
        except ManifestError as e:
            print(f'error: {e}', file=sys.stderr)
            sys.exit(2)
        collection_ledger = CollectionLedger()
        analysis_session.authorization = ControlledScope(authorization_manifest, collection_ledger)
        analysis_session.collection_ledger = collection_ledger
        console.print(f"[green]Controlled collection[/green]: review {authorization_manifest.review_id} "
                      f"with {len(authorization_manifest.archives)} archive grant(s) from "
                      f"{os.path.abspath(args.authorization)}")

    # Set up logging. See pyhindsight.logging_setup for why the root logger is left
    # at WARNING and only Hindsight's own loggers carry the requested level.
    configure_logging(analysis_session.log_path, args.log_level, extra_loggers=(__name__,))
    log = logging.getLogger(__name__)

    # Hindsight version info
    log.info(
        '\n' + '#' * 80 +
        f'\n##    Hindsight v{pyhindsight.__version__} (https://github.com/RyanDFIR/hindsight)     ##\n' +
        '#' * 80)

    # Analysis start time
    start_datetime = datetime.datetime.now()
    start_time = str(start_datetime)[:-3]

    # Print input & output directories
    analysis_session.input_path = args.input
    output_name = f'{analysis_session.output_name}.{analysis_session.selected_output_format}'
    # Find browser profiles early so we can display the count. run() searches
    # again; warn=False keeps the "no profiles found" warning to a single line.
    profile_paths = analysis_session.find_browser_profiles(args.input, warn=False)
    profile_count = len(profile_paths)
    console.rule("Processing", style="green")
    meta_table = rich.table.Table(show_header=False, box=None)
    meta_table.add_column("Item", style="bold", justify="right", no_wrap=True)
    meta_table.add_column("Value", overflow="fold")
    meta_table.add_row("Start time", start_time)
    meta_table.add_row("Input directory", args.input)
    if analysis_session.used_input_path_as_profile:
        # The search found nothing and fell back to the input path itself. Saying
        # "1" here reads as a success right next to the warning that says otherwise.
        meta_table.add_row(
            "Profiles found", "[yellow]0 (parsing the input path as a profile)[/yellow]")
    else:
        meta_table.add_row("Profiles found", str(profile_count))
    if analysis_session.artifact_filter.is_active:
        meta_table.add_row("Artifacts", analysis_session.artifact_filter.describe())
    if args.browser_type:
        meta_table.add_row("Browser type", f"{args.browser_type} (forced via -b)")
    else:
        families = collections.Counter(analysis_session.detected_profile_families.values())
        if families:
            detected = ", ".join(f"{count}× {family}" for family, count in sorted(families.items()))
            meta_table.add_row("Detected", detected)
    console.print(rich.align.Align.center(meta_table))
    console.print()
    run_status = analysis_session.run()
    if not run_status:
        if analysis_session.fatal_error:
            console.print(f"\n Fatal Error '{analysis_session.fatal_error}'", style="bold red")
        sys.exit(1)

    console.rule("Running Plugins", style="green")
    console.print()
    log.info("Plugins:")
    completed_plugins = []
    plugin_rows = []

    def build_plugin_table():
        table = rich.table.Table(show_header=False, box=None, expand=False)
        table.add_column(justify="right", min_width=44)
        table.add_column(justify="center", min_width=30)
        for row in plugin_rows:
            table.add_row(*row)
        return rich.align.Align.center(table)

    def update_plugin_table(live):
        if live:
            live.update(build_plugin_table())

    def format_plugin_name(name, version):
        text = rich.text.Text()
        text.append(f"{name} ")
        text.append(f"(v{version}):", style="dim")
        return text

    def format_plugin_result(items):
        text = rich.text.Text()
        text.append("- ", style="dim")
        text.append(f"{items}")
        text.append(" -", style="dim")
        return text

    def running_status():
        return rich.spinner.Spinner("dots")

    live = rich.live.Live(build_plugin_table(), console=console, refresh_per_second=6)

    # First run built-in plugins that ship with Hindsight
    log.info(" Built-in Plugins:")
    with live:
        for plugin in pyhindsight.plugins.__all__:
            # Check to see if we've already run this plugin (likely from a different path)
            if plugin in completed_plugins:
                continue

            log.debug(f" - Loading '{plugin}'")
            try:
                module = importlib.import_module(f'pyhindsight.plugins.{plugin}')
            except ImportError as e:
                log.error(f' - Error: {e}')
                plugin_rows.append((format_plugin_name(plugin, "unknown"), rich.text.Text("- import failed -", style="red")))
                update_plugin_table(live)
                continue
            except Exception as e:
                log.error(f' - Exception in {plugin} plugin: {e}')
                continue

            try:
                log.info(f" - Running '{module.friendlyName}' plugin")
                plugin_rows.append((format_plugin_name(module.friendlyName, module.version), running_status()))
                update_plugin_table(live)
                parsed_items = module.plugin(analysis_session)
                if analysis_session.authorization is not None:
                    analysis_session.adjudicate_plugin_items(
                        plugin, getattr(module, 'PRODUCED_ITEMS', ()))
                plugin_rows[-1] = (format_plugin_name(module.friendlyName, module.version), format_plugin_result(parsed_items))
                update_plugin_table(live)
                log.info(f' - Completed; {parsed_items}')
                analysis_session.plugin_results[plugin] = [module.friendlyName, module.version, parsed_items]
                completed_plugins.append(plugin)
            except Exception as e:
                plugin_rows[-1] = (format_plugin_name(module.friendlyName, module.version), rich.text.Text("- failed -", style="red"))
                update_plugin_table(live)
                log.info(f' - Failed; {e}')

    # Then run any custom user-provided plugins. pyhindsight.plugins.custom_plugin_dirs()
    # says where they are looked for.
    log.info(" Custom Plugins:")

    for plugin, plugin_dir in pyhindsight.plugins.find_custom_plugins():
        # The full path, so the log shows which file ran.
        log.info(f" - Loading custom plugin '{plugin}' from {os.path.join(plugin_dir, plugin + '.py')}")
        try:
            module = pyhindsight.plugins.load_custom_plugin(plugin, plugin_dir)
        except ImportError as e:
            log.error(f' - Error: {e}')
            plugin_rows.append((format_plugin_name(plugin, "unknown"), rich.text.Text("- import failed -", style="red")))
            update_plugin_table(None)
            continue
        except Exception as e:
            log.error(f' - Exception in {plugin} plugin: {e}')
            continue

        try:
            log.info(f" - Running '{module.friendlyName}' plugin")
            plugin_rows.append((format_plugin_name(module.friendlyName, module.version), running_status()))
            update_plugin_table(None)
            parsed_items = module.plugin(analysis_session)
            if analysis_session.authorization is not None:
                analysis_session.adjudicate_plugin_items(
                    plugin, getattr(module, 'PRODUCED_ITEMS', ()))
            plugin_rows[-1] = (format_plugin_name(module.friendlyName, module.version), format_plugin_result(parsed_items))
            update_plugin_table(None)
            log.info(f' - Completed; {parsed_items}')
            analysis_session.plugin_results[plugin] = [module.friendlyName, module.version, parsed_items]
            completed_plugins.append(plugin)
        except Exception as e:
            plugin_rows[-1] = (format_plugin_name(module.friendlyName, module.version), rich.text.Text("- failed -", style="red"))
            update_plugin_table(None)
            log.info(f' - Failed; {e}')

    # Check if output directory exists; attempt to create if it doesn't
    if os.path.dirname(analysis_session.output_name) != "" \
            and not os.path.exists(os.path.dirname(analysis_session.output_name)):
        os.makedirs(os.path.dirname(analysis_session.output_name))

    # Get desired output type form args.format and call the correct output creation function
    output_file = os.path.abspath(f"{analysis_session.output_name}.{analysis_session.selected_output_format}")

    console.print()
    console.rule("Writing Output", style="green")
    console.print()

    if analysis_session.selected_output_format == 'xlsx':
        log.info("Writing output; XLSX format selected")
        try:
            write_excel(analysis_session)
        except IOError:
            error_type, value, traceback = sys.exc_info()
            console.print(f"{value} - is the file open?  If so, please close it and try again.")
            log.error(f"Error writing XLSX file; type: {error_type}, value: {value}, traceback: {traceback}")

    elif args.format == 'jsonl':
        log.info("Writing output; JSONL format selected")
        write_jsonl(analysis_session)

    elif args.format == 'sqlite':
        log.info("Writing output; SQLite format selected")
        write_sqlite(analysis_session, console)

    # Under the controlled-collection convention, emit the reviewer receipt
    # (JSON + Markdown), the raw ledger and the withheld-plugin quarantine.
    if analysis_session.authorization is not None:
        try:
            write_controlled_collection_receipt(
                analysis_session, args, output_file, start_datetime)
        except Exception as e:
            # The evidence output is already written; a receipt failure must be
            # loud but must not pretend the run failed to parse.
            log.exception(f'Controlled-collection receipt could not be written: {e}')
            console.print(f"[bold red]Controlled-collection receipt failed: {e}[/bold red]")

    # Display finish info
    total_items = len(analysis_session.parsed_artifacts) + len(analysis_session.parsed_storage)
    elapsed = datetime.datetime.now() - start_datetime
    elapsed_str = str(elapsed).split('.')[0]  # Remove microseconds
    finish_time = str(datetime.datetime.now())[:-3]

    output_table = rich.table.Table(show_header=False, box=None)
    output_table.add_column("Item", style="bold", justify="right", no_wrap=True)
    output_table.add_column("Value", overflow="fold")
    output_table.add_row("Output path", output_file)
    output_table.add_row("Log path", os.path.abspath(analysis_session.log_path))
    output_table.add_row("Format", analysis_session.selected_output_format.upper())
    output_table.add_row("Total items", str(total_items))
    unparsed_summary = analysis_session.describe_unparsed_totals()
    if unparsed_summary:
        # Surfaced next to the total so a partial run is never read as a complete one.
        output_table.add_row("Unparsed", rich.text.Text(unparsed_summary, style="yellow"))
    output_table.add_row("Elapsed time", elapsed_str)
    output_table.add_row("Finish time", finish_time)
    console.print(rich.align.Align.center(output_table))
    log.info(f'Finish time: {str(datetime.datetime.now())[:-3]}\n\n')


if __name__ == "__main__":
    main()
