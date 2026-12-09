"""Offline self-checks: pure timing/reconciliation rules plus a real-thread
run of the full cutover/rollback timeline against the in-memory TTL+DLX broker.

Run with ``python -m notifycutover.selftest`` from the repository root. It needs
only the standard library; pika is imported lazily by the live transport.
"""
from __future__ import annotations

import json
from typing import List

from .clock import FakeClock, SystemClock
from .model import (
    AUTH_NEW,
    AUTH_OLD,
    Notification,
    SendRecord,
    gate_wait_seconds,
    reconcile,
    remaining_ttl_ms,
)
from .paths import RunPaths
from .registry import DeliveryLedger, RevocationRegistry
from .runner import ScenarioRunner, compact_spec
from .sim import SimBroker


def _check(condition: bool, message: str, failures: List[str]) -> None:
    print(('PASS ' if condition else 'FAIL ') + message)
    if not condition:
        failures.append(message)


def _pure_checks(failures: List[str]) -> None:
    clock = FakeClock(start_monotonic=1000.0, start_wall=1_700_000_000.0)
    note = Notification.accept('n1', cohort='c', origin=AUTH_OLD, delay_ms=5000,
                                clock=clock)
    # 1200 ms of the original wait already consumed; relocation must schedule
    # the remaining ~3800 ms, never the full 5000 ms.
    clock.advance(1.2)
    ttl = remaining_ttl_ms(note, clock)
    _check(3788 <= ttl <= 3812, f'migration TTL is remaining wait ({ttl} ms)', failures)
    full_reset = note.delay_ms
    _check(ttl < full_reset - 1000, 'migration does not reset to the full delay', failures)

    # The gate never sends before the fixed deadline.
    early_clock = FakeClock(start_monotonic=2000.0, start_wall=1.0)
    early = Notification.accept('n2', cohort='c', origin=AUTH_NEW, delay_ms=1000,
                                 clock=early_clock)
    waited = gate_wait_seconds(early, early_clock)
    _check(0.98 <= waited <= 1.0, f'gate waits ~deadline ({waited:.3f}s)', failures)
    early_clock.sleep(waited)
    deviation = (early_clock.monotonic() - early.deadline_mono_s) * 1000
    _check(-20 <= deviation <= 5, f'gate releases at deadline (deviation {deviation:.1f} ms)',
           failures)

    # Revocation set and idempotent ledger.
    revocations = RevocationRegistry()
    revocations.revoke('r1')
    _check(revocations.is_revoked('r1'), 'revocation registry records cancel', failures)
    ledger = DeliveryLedger()
    record = SendRecord(nid='d1', outcome='sent', origin='old', cohort='c',
                        path_side='old', lineage='direct', effective_wall_ms=1,
                        deadline_mono_s=1.0, send_wall_ms=2, send_mono_s=1.0,
                        deviation_ms=0.0, deviation_mono_ms=0.0)
    _check(ledger.commit(record) is True, 'first send commits', failures)
    duplicate = SendRecord(nid='d1', outcome='sent', origin='old', cohort='c',
                           path_side='new', lineage='migrated', effective_wall_ms=1,
                           deadline_mono_s=1.0, send_wall_ms=3, send_mono_s=2.0,
                           deviation_ms=0.0, deviation_mono_ms=0.0)
    _check(ledger.commit(duplicate) is False, 'redelivered send is suppressed', failures)
    _check(ledger.committed('d1').path_side == 'old', 'first delivery owns the record',
           failures)

    # Reconciliation: revoked id with a send fails; a >150 ms deviation fails.
    plan = [
        Notification.accept('ok', cohort='c', origin='old', delay_ms=100, clock=clock),
        Notification.accept('rev', cohort='c', origin='old', delay_ms=100, clock=clock),
        Notification.accept('late', cohort='c', origin='new', delay_ms=100, clock=clock),
    ]
    sends = [
        SendRecord('ok', 'sent', 'old', 'c', 'new', 'migrated', 0, 0, 0, 0, 0.0, 5.0),
        SendRecord('rev', 'sent', 'old', 'c', 'old', 'direct', 0, 0, 0, 0, 0.0, 0.0),
        SendRecord('late', 'sent', 'new', 'c', 'new', 'direct', 0, 0, 0, 0, 0.0, 200.0),
    ]
    verdict = reconcile(plan, sends, {'rev'}, publish_failures=0)
    failed_ids = {c.id for c in verdict.checks if not c.passed}
    _check('revoked-never-sent' in failed_ids, 'reconcile catches revoked sent', failures)
    _check('deadline-slo-150ms' in failed_ids, 'reconcile catches 200 ms deviation',
           failures)
    _check('all-accepted-terminated' not in failed_ids, 'termination accounting is sane',
           failures)


def _sim_e2e(failures: List[str]) -> int:
    paths = RunPaths('selftest-compact')
    broker = SimBroker()
    runner = ScenarioRunner(broker, paths, clock=SystemClock(), spec=compact_spec())
    verdict = runner.run()
    broker.close()
    print('selftest verdict:')
    for check in verdict.checks:
        print(f"  [{'PASS' if check.passed else 'FAIL'}] {check.id}: {check.detail}")
    print('counts=' + json.dumps(verdict.counts, ensure_ascii=False))
    print('timing=' + json.dumps(verdict.timing, ensure_ascii=False))
    _check(verdict.passed, 'compact sim cutover/rollback timeline passes all checks',
           failures)
    _check(verdict.timing['max_abs_deviation_ms'] <= 150.0,
           f"real-thread max deviation {verdict.timing['max_abs_deviation_ms']} ms <= 150",
           failures)
    _check(verdict.counts['revoked'] >= 4,
           f"revoked notifications terminally suppressed ({verdict.counts['revoked']})",
           failures)
    # Artifacts were written for the reviewer/replay.
    _check(paths.verdict_path.is_file() and paths.send_log.is_file(),
           'verdict and send log artifacts exist', failures)
    return 0 if verdict.passed else 1


def run_selftest() -> int:
    failures: List[str] = []
    print('== pure logic ==')
    _pure_checks(failures)
    print('== in-memory broker end to end (real timing) ==')
    sim_code = _sim_e2e(failures)
    if failures:
        print(f'SELFTEST FAIL: {len(failures)} check(s) failed')
        for message in failures:
            print(' - ' + message)
        return 1
    print('SELFTEST OK: timing, attribution, revocation, migration and '
          'cutover/rollback consistency all pass')
    return sim_code


if __name__ == '__main__':
    raise SystemExit(run_selftest())
