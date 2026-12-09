"""Unit tests for the cutover scenario's bounded queues and attribution."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from cutover_lab.ledger import evaluate_run
from cutover_lab.router import SideState, choose_side
from cutover_lab.window import (
    PENDING_MEMORY_LIMIT_BYTES,
    BoundedWindow,
    PendingItem,
    PendingRegistry,
)


def _item(msg_id: str, tag: int, bytes_: int = 100) -> PendingItem:
    return PendingItem(msg_id=msg_id,
                       tag=tag,
                       charged_bytes=bytes_,
                       enqueued_mono=time.monotonic(),
                       epoch=1,
                       peer=0)


def test_window_respects_message_and_byte_caps() -> None:
    window = BoundedWindow(max_messages=2, max_bytes=1000)
    window.acquire(100)
    window.acquire(100)
    assert window.depth == 2
    assert window.pending_bytes == 200
    with pytest.raises(TimeoutError):
        window.acquire(10, timeout=0.05)
    window.release(1, 100)
    window.acquire(10)
    assert window.peak_messages == 2
    assert window.peak_bytes == 200


def test_window_blocks_producer_until_confirm_releases() -> None:
    window = BoundedWindow(max_messages=1, max_bytes=10_000)
    window.acquire(50)
    result: list[bool] = []

    def producer() -> None:
        window.acquire(50, timeout=5)
        result.append(True)

    thread = threading.Thread(target=producer)
    thread.start()
    time.sleep(0.15)
    assert result == []
    window.release(1, 50)
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert result == [True]


def test_registry_resolves_single_and_multiple_acks() -> None:
    registry = PendingRegistry()
    for tag in range(1, 5):
        registry.remember(_item(f'm{tag}', tag))
    single = registry.resolve(2, multiple=False)
    assert [item.msg_id for item in single] == ['m2']
    assert registry.depth() == 3
    multiple = registry.resolve(3, multiple=True)
    assert [item.msg_id for item in multiple] == ['m1', 'm3']
    assert registry.depth() == 1
    assert registry.resolve(4, False)[0].msg_id == 'm4'
    assert registry.depth() == 0


def test_registry_discard_all_returns_everything() -> None:
    registry = PendingRegistry()
    registry.remember(_item('a', 1))
    registry.remember(_item('b', 2, 200))
    items = registry.discard_all()
    assert [item.msg_id for item in items] == ['a', 'b']
    assert registry.depth() == 0


def test_choose_side_prefers_healthy_primary_then_fallback() -> None:
    states = {
        'old': SideState(open=True, blocked=False),
        'new': SideState(open=True, blocked=False),
    }
    assert choose_side('new', states) == 'new'
    states['new'] = SideState(open=True, blocked=True)
    assert choose_side('new', states) == 'old'
    states['old'] = SideState(open=False, blocked=False)
    assert choose_side('old', states) is None
    states['old'] = SideState(open=True, blocked=True)
    assert choose_side('old', states) is None


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.write_text('\n'.join(json.dumps(r) for r in records) + '\n',
                    encoding='utf-8')


def _well_formed_run(run_dir: Path, *, memory_bytes: int = 200_000) -> dict:
    """Build a synthetic but internally consistent run ledger."""
    run_dir.mkdir(parents=True, exist_ok=True)
    block_start = 1100.0
    unblock_end = 1140.0
    produced: list[dict] = []
    receipts: list[dict] = []
    deliveries_old: list[dict] = []
    deliveries_new: list[dict] = []

    # Bucket assignment per message id across two peers.
    buckets = (
        [('new', 1050.0 + i) for i in range(30)] +  # new before block
        [('old', 1101.0 + i * 0.8) for i in range(40)] +  # old during block
        [('new', 1142.0 + i) for i in range(50)] +  # new after recovery
        [('old', 1000.0 + i) for i in range(10)]  # old before cutover
    )
    for index, (side, ts) in enumerate(buckets):
        peer = index % 2
        msg_id = f'p{peer}-{index:08d}'
        epoch = 0 if ts < block_start else 1
        produced.append({
            'kind': 'produced',
            'peer': peer,
            'msg_id': msg_id,
            'seq': index,
            'epoch': epoch,
            'intended_side': side,
            'ts_mono': ts - 5,
            'ts_wall': 't',
            'body_bytes': 512
        })
        receipts.append({
            'kind': 'receipt',
            'peer': peer,
            'msg_id': msg_id,
            'epoch': epoch,
            'side': side,
            'tag': index + 1,
            'result': 'ack',
            'blocked_at_confirm': False,
            'attempt': 1,
            'body_bytes': 512,
            'latency_ms': 1.0,
            'ts_mono': ts,
            'ts_wall': 't'
        })
        delivery = {
            'kind': 'delivery',
            'side': side,
            'msg_id': msg_id,
            'peer': peer,
            'epoch': epoch,
            'body_bytes': 512,
            'ts_mono': ts + 0.1,
            'ts_wall': 't'
        }
        (deliveries_old if side == 'old' else deliveries_new).append(delivery)

    _write_jsonl(run_dir / 'produced-peer-0.jsonl', produced[0::2])
    _write_jsonl(run_dir / 'produced-peer-1.jsonl', produced[1::2])
    _write_jsonl(run_dir / 'receipts-peer-0.jsonl', receipts[0::2])
    _write_jsonl(run_dir / 'receipts-peer-1.jsonl', receipts[1::2])
    _write_jsonl(run_dir / 'deliveries-old.jsonl', deliveries_old)
    _write_jsonl(run_dir / 'deliveries-new.jsonl', deliveries_new)
    events = [
        {
            'kind': 'event',
            'event': 'blocked',
            'peer': 0,
            'side': 'new',
            'ts_mono': block_start,
            'ts_wall': 't'
        },
        {
            'kind': 'event',
            'event': 'unblocked',
            'peer': 0,
            'side': 'new',
            'ts_mono': unblock_end,
            'ts_wall': 't'
        },
        {
            'kind': 'event',
            'event': 'blocked',
            'peer': 1,
            'side': 'new',
            'ts_mono': block_start + 0.4,
            'ts_wall': 't'
        },
        {
            'kind': 'event',
            'event': 'unblocked',
            'peer': 1,
            'side': 'new',
            'ts_mono': unblock_end - 0.3,
            'ts_wall': 't'
        },
    ]
    _write_jsonl(run_dir / 'events-peer-0.jsonl', events[:2])
    _write_jsonl(run_dir / 'events-peer-1.jsonl', events[2:])
    for peer in range(2):
        (run_dir / f'mem-peer-{peer}.json').write_text(json.dumps({
            'peer': peer,
            'rss_peak_kib': 40_000,
            'pending_peak_bytes': memory_bytes,
            'pending_peak_mib': round(memory_bytes / 1048576, 3),
            'limit_bytes': PENDING_MEMORY_LIMIT_BYTES,
        }),
                                                       encoding='utf-8')
    timeline = {
        'run_id':
            'synthetic',
        'publishers':
            2,
        'milestones': {
            'filler_blocked_mono': block_start
        },
        'children': [{
            'peer': 0,
            'pid': 1,
            'exitcode': 0
        }, {
            'peer': 1,
            'pid': 2,
            'exitcode': 0
        }],
    }
    (run_dir / 'timeline.json').write_text(json.dumps(timeline),
                                           encoding='utf-8')
    return {'receipts': receipts, 'produced': produced}


def test_evaluate_run_passes_complete_attribution(tmp_path: Path) -> None:
    run_dir = tmp_path / 'run'
    _well_formed_run(run_dir)
    verdict = evaluate_run(run_dir)
    assert verdict['passed'] is True, [
        c for c in verdict['checks'] if not c['ok']
    ]
    counts = verdict['counts']
    assert counts['old_acks_during_block'] == 40
    assert counts['new_acks_before_block'] == 30
    assert counts['new_acks_after_recovery'] == 50
    assert (run_dir / 'verdict.json').is_file()


def test_evaluate_run_fails_when_message_unconfirmed(tmp_path: Path) -> None:
    run_dir = tmp_path / 'run'
    _well_formed_run(run_dir)
    # Drop one ack receipt but keep its produced and delivery records.
    receipts_path = run_dir / 'receipts-peer-0.jsonl'
    records = [
        json.loads(line) for line in receipts_path.read_text().splitlines()
    ]
    if records:
        records.pop(0)
    _write_jsonl(receipts_path, records)
    verdict = evaluate_run(run_dir)
    assert verdict['passed'] is False
    failed = {check['name'] for check in verdict['checks'] if not check['ok']}
    assert 'every_produced_message_confirmed' in failed


def test_evaluate_run_fails_on_memory_breach(tmp_path: Path) -> None:
    run_dir = tmp_path / 'run'
    _well_formed_run(run_dir, memory_bytes=PENDING_MEMORY_LIMIT_BYTES + 1)
    verdict = evaluate_run(run_dir)
    assert verdict['passed'] is False
    failed = {check['name'] for check in verdict['checks'] if not check['ok']}
    assert 'pending_memory_under_12mib_per_process' in failed


def test_evaluate_run_fails_without_block_attribution(tmp_path: Path) -> None:
    run_dir = tmp_path / 'run'
    _well_formed_run(run_dir)
    # Remove all new-side block/unblock events so the window is unknown.
    for path in run_dir.glob('events-peer-*.jsonl'):
        path.unlink()
    verdict = evaluate_run(run_dir)
    assert verdict['passed'] is False
    failed = {check['name'] for check in verdict['checks'] if not check['ok']}
    assert 'target_block_notification_seen' in failed
    assert 'old_end_kept_confirming_during_block' in failed
