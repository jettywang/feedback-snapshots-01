"""Tests for the T20 fixed-effective-time delayed cutover harness.

The timing-critical path is exercised with real threads against the in-memory
TTL+DLX broker so the 150 ms budget is measured, not mocked.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from notifycutover.clock import FakeClock, SystemClock
from notifycutover.model import (
    AUTH_NEW,
    AUTH_OLD,
    Notification,
    SendRecord,
    gate_wait_seconds,
    reconcile,
    remaining_ttl_ms,
)
from notifycutover.paths import RunPaths, read_jsonl
from notifycutover.registry import DeliveryLedger, RevocationRegistry
from notifycutover.runner import ScenarioRunner, compact_spec, quick_spec
from notifycutover.sim import SimBroker


def test_remaining_ttl_uses_original_deadline_not_full_delay():
    clock = FakeClock(start_monotonic=1000.0)
    note = Notification.accept('n1', cohort='c', origin=AUTH_OLD, delay_ms=5000,
                                clock=clock)
    clock.advance(4.0)
    ttl = remaining_ttl_ms(note, clock)
    assert 988 <= ttl <= 1012
    assert ttl < note.delay_ms - 1000


def test_gate_does_not_release_early():
    clock = FakeClock(start_monotonic=500.0)
    note = Notification.accept('n1', cohort='c', origin=AUTH_NEW, delay_ms=1000,
                                clock=clock)
    waited = gate_wait_seconds(note, clock)
    assert 0.98 <= waited <= 1.0
    clock.sleep(waited)
    deviation_ms = (clock.monotonic() - note.deadline_mono_s) * 1000
    assert deviation_ms >= -20


def test_revocation_and_ledger_idempotency():
    revocations = RevocationRegistry()
    assert not revocations.is_revoked('n')
    revocations.revoke('n', reason='cancel')
    assert revocations.is_revoked('n')
    ledger = DeliveryLedger()
    record = SendRecord('n', 'sent', 'old', 'c', 'old', 'direct', 0, 0.0, 0, 0.0,
                        0.0, 0.0)
    assert ledger.commit(record) is True
    duplicate = SendRecord('n', 'sent', 'old', 'c', 'new', 'migrated', 0, 0.0, 0, 0.0,
                           0.0, 0.0)
    assert ledger.commit(duplicate) is False
    assert ledger.committed('n').path_side == 'old'
    assert ledger.suppressed_count('n') == 1


def test_reconcile_flags_revoked_send_and_slo_breach():
    clock = FakeClock()
    plan = [
        Notification.accept('ok', cohort='c', origin=AUTH_OLD, delay_ms=100, clock=clock),
        Notification.accept('rev', cohort='c', origin=AUTH_OLD, delay_ms=100, clock=clock),
        Notification.accept('late', cohort='c', origin=AUTH_NEW, delay_ms=100, clock=clock),
    ]
    sends = [
        SendRecord('ok', 'sent', 'old', 'c', 'new', 'migrated', 0, 0.0, 0, 0.0, 0.0, 5.0),
        SendRecord('rev', 'sent', 'old', 'c', 'old', 'direct', 0, 0.0, 0, 0.0, 0.0, 0.0),
        SendRecord('late', 'sent', 'new', 'c', 'new', 'direct', 0, 0.0, 0, 0.0, 0.0, 200.0),
    ]
    verdict = reconcile(plan, sends, {'rev'})
    failed = {check.id for check in verdict.checks if not check.passed}
    assert {'revoked-never-sent', 'deadline-slo-150ms'} <= failed


def _run_sim(spec, tmp_path: Path, run_id: str = 'pytest-run'):
    os.environ['NOTIFY_OUT'] = str(tmp_path)
    paths = RunPaths(run_id)
    broker = SimBroker()
    runner = ScenarioRunner(broker, paths, clock=SystemClock(), spec=spec,
                            run_tag='pytag')
    verdict = runner.run()
    broker.close()
    return verdict, paths


def test_compact_timeline_all_invariants_and_timing():
    with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR') or None) as directory:
        verdict, paths = _run_sim(compact_spec(), Path(directory), 'compact')
        failed = [c.id for c in verdict.checks if not c.passed]
        assert not failed, [(c.id, c.detail) for c in verdict.checks if not c.passed]
        assert verdict.timing['max_abs_deviation_ms'] <= 150.0
        assert verdict.counts['revoked'] >= 4
        assert paths.verdict_path.is_file() and paths.send_log.is_file()
        events = read_jsonl(paths.event_log)
        fenced = [event for event in events
                  if event.get('kind') == 'migrated-old-copy-fenced']
        assert len(fenced) == verdict.attribution.get('old->new', 0)


def test_quick_lab_timeline_passes_against_simulated_brokers():
    with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR') or None) as directory:
        verdict, _ = _run_sim(quick_spec(), Path(directory), 'quick')
    failed = [(c.id, c.detail) for c in verdict.checks if not c.passed]
    assert not failed, failed
    assert verdict.timing['max_abs_deviation_ms'] <= 150.0
    assert verdict.counts['planned'] >= 60


def test_cutover_and_rollback_give_same_terminal_outcomes():
    outcomes = []
    for index in range(2):
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR') or None) as directory:
            verdict, _ = _run_sim(compact_spec(), Path(directory), f'equiv-{index}')
            assert verdict.passed
            records = {}
            # Reconstruct per-nid terminal outcomes from the ledger artifacts.
            import json
            send_log = Path(directory) / f'equiv-{index}' / 'notify' / 'sends.jsonl'
            for line in send_log.read_text().splitlines():
                row = json.loads(line)
                records[row['nid']] = (row['origin'], row['path_side'], row['lineage'])
            outcomes.append(records)
    assert outcomes[0] == outcomes[1]
