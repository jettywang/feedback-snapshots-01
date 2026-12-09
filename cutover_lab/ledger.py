"""Attribution ledger and acceptance evaluation for a cutover run.

Every publisher process appends JSON Lines records to its own files, so no
cross-process locking is needed. The driver's consumers append delivery
records. ``evaluate_run`` merges the per-process ledgers by the shared kernel
monotonic clock (all processes run in one lab container) and decides whether
the exercise contract holds.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from cutover_lab.window import PENDING_MEMORY_LIMIT_BYTES


class JsonlWriter:
    """Append-only JSON Lines writer with a lock and immediate flush."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._fh = self.path.open('a', encoding='utf-8')

    def write(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False, sort_keys=True)
        with self._lock:
            self._fh.write(line + '\n')
            self._fh.flush()

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()


def now_wall() -> str:
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime()) + 'Z'


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not path.is_file():
        return records
    with path.open('r', encoding='utf-8') as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def read_json(path: Path, default: Any = None) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (json.JSONDecodeError, OSError):
        return default


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + '.tmp')
    tmp.write_text(json.dumps(payload,
                              ensure_ascii=False,
                              indent=2,
                              sort_keys=True),
                   encoding='utf-8')
    tmp.replace(path)


def _load_run_records(run_dir: Path) -> dict[str, list[dict[str, Any]]]:
    records: dict[str, list[dict[str, Any]]] = {
        'produced': [],
        'receipts': [],
        'events': [],
        'stats': [],
        'deliveries_old': [],
        'deliveries_new': [],
    }
    for path in sorted(run_dir.glob('produced-peer-*.jsonl')):
        records['produced'].extend(read_jsonl(path))
    for path in sorted(run_dir.glob('receipts-peer-*.jsonl')):
        records['receipts'].extend(read_jsonl(path))
    for path in sorted(run_dir.glob('events-peer-*.jsonl')):
        records['events'].extend(read_jsonl(path))
    for path in sorted(run_dir.glob('stats-peer-*.jsonl')):
        records['stats'].extend(read_jsonl(path))
    records['deliveries_old'] = read_jsonl(run_dir / 'deliveries-old.jsonl')
    records['deliveries_new'] = read_jsonl(run_dir / 'deliveries-new.jsonl')
    return records


def _new_block_interval(
        events: list[dict[str, Any]]) -> tuple[float | None, float | None]:
    """Pair new-side blocked/unblocked events per peer into one interval."""
    starts: list[float] = []
    ends: list[float] = []
    open_since: dict[int, float] = {}
    for event in sorted(events, key=lambda item: item.get('ts_mono', 0.0)):
        if event.get('side') != 'new':
            continue
        kind = event.get('event')
        peer = event.get('peer', -1)
        ts = event.get('ts_mono')
        if not isinstance(ts, (int, float)):
            continue
        if kind == 'blocked':
            open_since[peer] = float(ts)
            starts.append(float(ts))
        elif kind == 'unblocked':
            since = open_since.pop(peer, None)
            if since is not None:
                ends.append(float(ts))
            else:
                ends.append(float(ts))
    block_start = min(starts) if starts else None
    unblock_end = max(ends) if ends else None
    return block_start, unblock_end


def evaluate_run(run_dir: Path) -> dict[str, Any]:
    """Analyze a completed run directory and return the verdict payload."""
    run_dir = Path(run_dir)
    records = _load_run_records(run_dir)
    timeline = read_json(run_dir / 'timeline.json', default={}) or {}
    mem_files = sorted(run_dir.glob('mem-peer-*.json'))
    mem_reports = [read_json(path, default={}) or {} for path in mem_files]

    produced = records['produced']
    receipts = records['receipts']
    events = records['events']
    deliveries = records['deliveries_old'] + records['deliveries_new']

    produced_ids = sorted(
        {item['msg_id'] for item in produced if 'msg_id' in item})
    ack_receipts = [r for r in receipts if r.get('result') == 'ack']
    nack_receipts = [r for r in receipts if r.get('result') == 'nack']
    acked_ids = {r['msg_id'] for r in ack_receipts if 'msg_id' in r}

    delivery_by_id: dict[str, list[str]] = {}
    for delivery in deliveries:
        msg_id = delivery.get('msg_id')
        if msg_id is None:
            continue
        delivery_by_id.setdefault(msg_id, []).append(delivery.get('side', '?'))

    block_start, unblock_end = _new_block_interval(events)
    milestones = timeline.get('milestones', {}) if isinstance(timeline,
                                                              dict) else {}
    if block_start is None and isinstance(milestones.get('filler_blocked'),
                                          (int, float)):
        block_start = float(milestones['filler_blocked'])
    if unblock_end is None and isinstance(milestones.get('purge'),
                                          (int, float)):
        # The purge starts recovery; the broker's Unblocked frame follows.
        unblock_end = float(milestones['purge']) + 12.0

    def mono_ts(record: dict[str, Any]) -> float | None:
        value = record.get('ts_mono')
        return float(value) if isinstance(value, (int, float)) else None

    def within(ts: float | None,
               low: float | None,
               high: float | None,
               margin: float = 0.5) -> bool:
        if ts is None or low is None or high is None:
            return False
        return low - margin <= ts <= high + margin

    new_acks = [r for r in ack_receipts if r.get('side') == 'new']
    old_acks = [r for r in ack_receipts if r.get('side') == 'old']
    new_pre = [
        r for r in new_acks if mono_ts(r) is not None and
        block_start is not None and mono_ts(r) < block_start - 1.0
    ]
    new_during = [
        r for r in new_acks if within(mono_ts(r), block_start, unblock_end)
    ]
    new_post = [
        r for r in new_acks if mono_ts(r) is not None and
        unblock_end is not None and mono_ts(r) > unblock_end + 1.0
    ]
    old_during = [
        r for r in old_acks if within(mono_ts(r), block_start, unblock_end)
    ]

    blocked_events = [
        e for e in events
        if e.get('event') == 'blocked' and e.get('side') == 'new'
    ]
    unblocked_events = [
        e for e in events
        if e.get('event') == 'unblocked' and e.get('side') == 'new'
    ]
    publish_errors = [e for e in events if e.get('event') == 'publish_error']
    children = timeline.get('children', []) if isinstance(timeline,
                                                          dict) else []
    expected_peers = int(timeline.get('publishers', 0) or 0)

    memory_violations: list[dict[str, Any]] = []
    memory_summary: list[dict[str, Any]] = []
    for report in mem_reports:
        peak = int(report.get('pending_peak_bytes', 0) or 0)
        memory_summary.append({
            'peer': report.get('peer'),
            'pending_peak_bytes': peak,
            'pending_peak_mib': round(peak / (1024 * 1024), 3),
            'rss_peak_kib': report.get('rss_peak_kib'),
            'limit_mib': PENDING_MEMORY_LIMIT_BYTES // (1024 * 1024),
        })
        if peak >= PENDING_MEMORY_LIMIT_BYTES:
            memory_violations.append(report)

    duplicated_delivery_ids = sorted(
        msg_id for msg_id, sides in delivery_by_id.items()
        if len(set(sides)) > 1 or len(sides) > 1)
    missing_delivery_ids = sorted(set(produced_ids) - set(delivery_by_id))
    extra_delivery_ids = sorted(set(delivery_by_id) - set(produced_ids))
    unconfirmed_ids = sorted(set(produced_ids) - acked_ids)

    nack_unresolved = sorted({
        r['msg_id'] for r in nack_receipts if r.get('msg_id') not in acked_ids
    })

    checks: list[dict[str, Any]] = [
        {
            'name': 'messages_produced',
            'ok': len(produced_ids) > 0,
            'detail': f'unique produced messages: {len(produced_ids)}',
        },
        {
            'name':
                'every_produced_message_confirmed',
            'ok':
                not unconfirmed_ids and len(acked_ids) == len(produced_ids),
            'detail':
                f'acked unique: {len(acked_ids)}, unconfirmed: {len(unconfirmed_ids)}',
        },
        {
            'name':
                'nacks_resolved_by_republish',
            'ok':
                not nack_unresolved,
            'detail':
                f'nack receipts: {len(nack_receipts)}, unresolved: {len(nack_unresolved)}',
        },
        {
            'name':
                'deliveries_match_production',
            'ok': (not missing_delivery_ids and not extra_delivery_ids and
                   not duplicated_delivery_ids and
                   len(deliveries) == len(produced)),
            'detail': (
                f'deliveries: {len(deliveries)}, missing: {len(missing_delivery_ids)}, '
                f'extra: {len(extra_delivery_ids)}, '
                f'duplicated: {len(duplicated_delivery_ids)}'),
        },
        {
            'name':
                'target_block_notification_seen',
            'ok':
                bool(blocked_events and unblocked_events),
            'detail': (f'new blocked events: {len(blocked_events)}, '
                       f'unblocked events: {len(unblocked_events)}'),
        },
        {
            'name':
                'old_end_kept_confirming_during_block',
            'ok':
                len(old_during) >= 10,
            'detail':
                f'old-side acks inside the block window: {len(old_during)}',
        },
        {
            'name': 'new_confirms_before_recovery_attributed',
            'ok': len(new_pre) >= 10,
            'detail': f'new-side acks before block: {len(new_pre)}',
        },
        {
            'name': 'new_confirms_after_recovery_attributed',
            'ok': len(new_post) >= 10,
            'detail': f'new-side acks after unblock: {len(new_post)}',
        },
        {
            'name':
                'pending_memory_under_12mib_per_process',
            'ok':
                not memory_violations and bool(mem_reports),
            'detail':
                '; '.join(
                    f"peer {item['peer']}: {item['pending_peak_mib']} MiB pending"
                    for item in memory_summary) or 'no memory reports',
        },
        {
            'name':
                'publisher_processes_exited_zero',
            'ok':
                (bool(children) and expected_peers == len(children) and
                 all(int(child.get('exitcode', 1)) == 0 for child in children)),
            'detail':
                'child exit codes: ' +
                ','.join(str(child.get('exitcode')) for child in children),
        },
        {
            'name': 'no_publish_errors',
            'ok': len(publish_errors) == 0,
            'detail': f'publish error events: {len(publish_errors)}',
        },
    ]
    passed = all(check['ok'] for check in checks)

    side_counts = {
        'old_acks_total':
            sum(1 for r in ack_receipts if r.get('side') == 'old'),
        'new_acks_total':
            sum(1 for r in ack_receipts if r.get('side') == 'new'),
        'old_acks_during_block':
            len(old_during),
        'new_acks_before_block':
            len(new_pre),
        'new_acks_during_block':
            len(new_during),
        'new_acks_after_recovery':
            len(new_post),
        'delivery_old':
            len(records['deliveries_old']),
        'delivery_new':
            len(records['deliveries_new']),
        'block_start_mono':
            block_start,
        'unblock_end_mono':
            unblock_end,
    }
    verdict = {
        'run_dir': str(run_dir),
        'passed': passed,
        'checks': checks,
        'counts': side_counts,
        'memory': memory_summary,
        'timeline': timeline,
    }
    write_json(run_dir / 'verdict.json', verdict)
    return verdict


def format_report(verdict: dict[str, Any]) -> str:
    lines = ['', '=== CUTOVER LAB VERDICT ===']
    counts = verdict.get('counts', {})
    lines.extend(f'  {key}: {value}' for key, value in counts.items())
    lines.append('  memory per publisher process:')
    lines.extend(
        f"    peer {item.get('peer')}: pending peak {item.get('pending_peak_mib')} MiB "
        f"(limit {item.get('limit_mib')} MiB), RSS peak {item.get('rss_peak_kib')} KiB"
        for item in verdict.get('memory', []))
    lines.append('  checks:')
    for check in verdict.get('checks', []):
        marker = 'PASS' if check['ok'] else 'FAIL'
        lines.append(f"    [{marker}] {check['name']}: {check['detail']}")
    lines.append('')
    lines.append('CUTOVER_VERIFY_PASS' if verdict.
                 get('passed') else 'CUTOVER_VERIFY_FAIL')
    return '\n'.join(lines)


def latest_run_dir(base: Path) -> Path | None:
    base = Path(base)
    if not base.is_dir():
        return None
    runs = [
        path for path in base.iterdir()
        if path.is_dir() and (path / 'verdict.json').is_file()
    ]
    if not runs:
        runs = [path for path in base.iterdir() if path.is_dir()]
    return max(runs, key=lambda path: path.stat().st_mtime) if runs else None
