"""Shared cutover scenario orchestration.

The same runner drives the real pika transport in the Linux lab and the
in-memory TTL+DLX simulation in offline self-checks. The timeline exercises
every acceptance invariant from the task:

* old commitments still waiting in the old delay queue are relocated with the
  *remaining* wait to the preserved effective instant;
* commitments that mature on the old broker after the switch stay old-attributed
  late deliveries drained by the old consumer;
* new notifications accepted after the switch carry their own full delay and
  ``origin=new``;
* revocations are checked before and after the deadline gate and never send;
* cutover -> rollback -> re-cutover only changes where new accepts are routed,
  never the fixed deadlines of accepted notifications.
"""
from __future__ import annotations

import json
import os
import socket
import threading
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, List, Optional

from .clock import Clock, SystemClock
from .model import (
    AUTH_NEW,
    AUTH_OLD,
    LINEAGE_MIGRATED,
    Notification,
    SendRecord,
    Verdict,
    gate_wait_seconds,
    mono_deviation_ms,
    reconcile,
    remaining_ttl_ms,
    wall_deviation_ms,
)
from .paths import JsonlRecorder, RunPaths, read_jsonl, wait_for_json, write_json_atomic
from .registry import DeliveryLedger, RevocationRegistry


@dataclass
class TimelineSpec:
    """Relative offsets (seconds) and counts for one scenario run."""

    scale: float = 1.0
    cutover_at: float = 2.4
    rollback_at: float = 8.4
    recut_at: float = 12.9
    end_at: float = 20.5
    old_due_count: int = 6
    old_late_count: int = 4
    old_near_count: int = 10
    old_long_count: int = 4
    new_burst_count: int = 12
    rollback_burst_count: int = 6
    recut_burst_count: int = 6
    internal_rate: float = 8.0
    internal_until: float = 17.0
    pressure_seconds: float = 24.0
    wait_pressure_timeout: float = 40.0
    use_rollback: bool = True
    use_recut: bool = True

    def s(self, value: float) -> float:
        return value * self.scale


def quick_spec() -> TimelineSpec:
    return TimelineSpec()


def compact_spec() -> TimelineSpec:
    # Real-time but shorter and with fewer messages for the offline suite.
    return TimelineSpec(scale=0.55, cutover_at=1.5, rollback_at=4.6,
                        recut_at=6.6, end_at=9.0,
                        old_due_count=3, old_late_count=2, old_near_count=4,
                        old_long_count=2, new_burst_count=5,
                        rollback_burst_count=3, recut_burst_count=3,
                        internal_rate=4.0, internal_until=7.5,
                        pressure_seconds=0, wait_pressure_timeout=1)


class AuthorityState:
    """Current acceptance authority with a monotonic epoch per era."""

    def __init__(self, initial: str = AUTH_OLD):
        self._lock = threading.RLock()
        self.authority = initial
        self.epoch = 0 if initial == AUTH_OLD else 1
        self.history: List[Dict[str, Any]] = []

    def switch(self, authority: str, *, mono: float, wall: float, reason: str) -> Dict[str, Any]:
        with self._lock:
            previous = self.authority
            if authority != previous:
                self.epoch += 1
            self.authority = authority
            event = {'kind': 'authority-switch', 'from': previous, 'to': authority,
                     'epoch': self.epoch, 'reason': reason,
                     'ts_mono': mono, 'ts_wall': wall}
            self.history.append(event)
            return event

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {'authority': self.authority, 'epoch': self.epoch,
                    'history': list(self.history)}


class ScenarioRunner:
    def __init__(self, broker: Any, paths: RunPaths, *, clock: Optional[Clock] = None,
                 spec: Optional[TimelineSpec] = None, run_tag: Optional[str] = None,
                 send_effect: Optional[Callable[[Notification], None]] = None):
        self.broker = broker
        self.paths = paths
        self.clock: Clock = clock or SystemClock()
        self.spec = spec or quick_spec()
        self.tag = run_tag or paths.run_id[-12:]
        self.send_effect = send_effect
        self.registry = RevocationRegistry(paths.revocation_log)
        self.ledger = DeliveryLedger()
        self.send_recorder = JsonlRecorder(paths.send_log)
        self.event_recorder = JsonlRecorder(paths.event_log)
        self.migration_recorder = JsonlRecorder(paths.migration_log)
        self.metric_recorder = JsonlRecorder(paths.metric_log)
        self.plan: List[Notification] = []
        self.publish_failures = 0
        self._failure_lock = threading.Lock()
        self.authority = AuthorityState(AUTH_OLD)
        self._stop = threading.Event()
        self._generator_thread: Optional[threading.Thread] = None
        self._metric_thread: Optional[threading.Thread] = None
        self._publisher: Any = None
        self.cohort_ids: Dict[str, List[str]] = {}
        # Notification ids whose old-broker original was relocated to new. The
        # old copy is fenced at delivery; the relocated copy owns the send.
        self.migrated_nids: set = set()
        self._migration_lock = threading.Lock()
        self.hostname = socket.gethostname()

    # -- recording helpers ------------------------------------------------
    def event(self, kind: str, **fields: Any) -> Dict[str, Any]:
        return self.event_recorder.write(kind, **fields)

    @staticmethod
    def _event_fields(event: Dict[str, Any]) -> Dict[str, Any]:
        return {key: value for key, value in event.items() if key != 'kind'}

    def _record_plan(self, note: Notification) -> None:
        self.plan.append(note)
        self.cohort_ids.setdefault(note.cohort, []).append(note.nid)

    def _count_publish_failure(self, error: BaseException, context: str) -> None:
        with self._failure_lock:
            self.publish_failures += 1
        self.event('publish-failure', context=context,
                   error=f'{type(error).__name__}: {error}'[:300])

    def _publish_note(self, note: Notification, side: str, *, ttl_ms: Optional[int] = None,
                      headers: Optional[Dict[str, Any]] = None) -> bool:
        """Publish one confirmed delayed message; return success."""
        assert self._publisher is not None
        try:
            self._publisher.publish_delay(
                side, note, note.delay_ms if ttl_ms is None else ttl_ms,
                headers=headers or {'nid': note.nid, 'cohort': note.cohort,
                                    'origin': note.origin})
            return True
        except Exception as exc:  # broker outage or confirm nack: counted, not silent
            self._count_publish_failure(exc, f'publish:{note.nid}:{side}')
            return False

    def _sleep_until(self, target_mono: float) -> None:
        delay = target_mono - self.clock.monotonic()
        if delay > 0:
            self.clock.sleep(delay)

    # -- delivery path (runs on broker consumer threads) ------------------
    def on_delivery(self, delivery: Any) -> None:
        try:
            note = Notification.from_json(delivery.body)
        except Exception as exc:
            self.event('malformed-message', side=getattr(delivery, 'side', '?'),
                       error=str(exc)[:200])
            delivery.ack()
            return
        side = delivery.side
        if self.registry.is_revoked(note.nid):
            self.event('revoked-suppressed-at-gate', nid=note.nid, side=side,
                       cohort=note.cohort)
            delivery.ack()
            return
        if side == 'old' and self._is_migrated(note.nid):
            # The relocated copy on new owns this commitment; the untouched old
            # original matures on its original TTL and is fenced here.
            self.event('migrated-old-copy-fenced', nid=note.nid, side=side,
                       cohort=note.cohort)
            delivery.ack()
            return
        waited = gate_wait_seconds(note, self.clock)
        if waited > 0:
            self.clock.sleep(waited)
        # Revocation arriving while the gate was waiting still wins.
        if self.registry.is_revoked(note.nid):
            self.event('revoked-suppressed-after-gate', nid=note.nid, side=side,
                       cohort=note.cohort)
            delivery.ack()
            return
        existing = self.ledger.committed(note.nid)
        if existing is not None:
            self.ledger.suppress(note.nid)
            self.event('duplicate-suppressed', nid=note.nid, side=side,
                       cohort=note.cohort,
                       suppressed=self.ledger.suppressed_count(note.nid))
            delivery.ack()
            return
        send_mono = self.clock.monotonic()
        send_wall_ms = int(round(self.clock.wall() * 1000.0))
        deviation_mono = mono_deviation_ms(note, send_mono)
        deviation_wall = wall_deviation_ms(note, send_wall_ms)
        if self.send_effect is not None:
            try:
                self.send_effect(note)
            except Exception as exc:
                self.event('send-effect-error', nid=note.nid,
                           error=f'{type(exc).__name__}: {exc}'[:200])
                delivery.nack(requeue=True)
                return
        record = SendRecord(
            nid=note.nid, outcome='sent', origin=note.origin, cohort=note.cohort,
            path_side=side, lineage=note.lineage,
            effective_wall_ms=note.effective_wall_ms,
            deadline_mono_s=note.deadline_mono_s,
            send_wall_ms=send_wall_ms, send_mono_s=send_mono,
            deviation_ms=round(deviation_wall, 3),
            deviation_mono_ms=round(deviation_mono, 3))
        first = self.ledger.commit(record)
        if not first:
            delivery.ack()
            return
        self.send_recorder.write('send', **record.to_dict())
        self.event('sent', nid=note.nid, side=side, cohort=note.cohort,
                   origin=note.origin, lineage=note.lineage,
                   deviation_mono_ms=round(deviation_mono, 2))
        delivery.ack()

    # -- timeline phases --------------------------------------------------
    def _accept_seed_cohort(self, name: str, count: int, offset: float, delay_s: float,
                            origin: str, side: str, epoch: int, *,
                            migrate: bool = False, lineage: str = 'direct',
                            path_hint: Optional[str] = None,
                            delay_jitter_s: float = 0.0) -> List[Notification]:
        ids: List[Notification] = []
        for index in range(count):
            self._sleep_until(self._t0 + self.spec.s(offset) + self.spec.s(delay_jitter_s * index))
            delay_ms = int(round(self.spec.s(delay_s) * 1000))
            nid = f'{self.tag}-{name}-{index:02d}'
            note = Notification.accept(
                nid, cohort=name, origin=origin, delay_ms=delay_ms, clock=self.clock,
                epoch=epoch, lineage=lineage,
                payload={'path_hint': path_hint or side, 'migrate': migrate})
            self._record_plan(note)
            headers = {'nid': nid, 'cohort': name, 'origin': origin}
            if migrate:
                headers['x-migrate-on-cutover'] = '1'
            if not self._publish_note(note, side, headers=headers):
                # A failed seed publish means the acceptance did not commit;
                # drop it from the plan so reconciliation reports the gap.
                self.plan.remove(note)
            ids.append(note)
        return ids

    def _revoke(self, nids: List[str], offset: float, reason: str) -> None:
        self._sleep_until(self._t0 + self.spec.s(offset))
        for nid in nids:
            record = self.registry.revoke(nid, reason=reason,
                                          at_mono=self.clock.monotonic(),
                                          at_wall=self.clock.wall())
            self.event('revoke', nid=nid, reason=reason, at_mono=record['at_mono'])

    def _mark_migrated(self, nid: str) -> None:
        with self._migration_lock:
            self.migrated_nids.add(nid)

    def _is_migrated(self, nid: str) -> bool:
        with self._migration_lock:
            return nid in self.migrated_nids

    def _migrate_old_to_new(self) -> Dict[str, int]:
        """Relocate marked old delay commitments without disturbing the queue.

        The old delay queue is peeked non-destructively. Each selected, still
        valid notification is republished to ``new`` with a TTL equal to the
        remaining wait to its original deadline. On success the id is fenced so
        the untouched old copy is suppressed at its own delivery; the ledger
        is the final duplicate guard. Revoked candidates are left on the old
        path where the delivery gate suppresses them.
        """
        relocated = revoked_skipped = failed = left_unmarked = 0
        self.event('migration-start', from_side='old', to_side='new',
                   at_mono=self.clock.monotonic())
        for peek in self.broker.peek_delay('old'):
            note = peek.note
            if peek.headers.get('x-migrate-on-cutover') != '1':
                left_unmarked += 1
                continue
            if self.registry.is_revoked(note.nid):
                revoked_skipped += 1
                self.migration_recorder.write('migrate-revoke-left', nid=note.nid)
                continue
            ttl_ms = remaining_ttl_ms(note, self.clock)
            relocated_note = replace(note, lineage=LINEAGE_MIGRATED)
            headers = {'nid': note.nid, 'cohort': note.cohort, 'origin': note.origin,
                       'lineage': LINEAGE_MIGRATED, 'x-migrated-from': 'old',
                       'x-original-effective-wall-ms': str(note.effective_wall_ms),
                       'x-relocated-ttl-ms': str(ttl_ms)}
            if self._publish_note(relocated_note, 'new', ttl_ms=ttl_ms, headers=headers):
                self._mark_migrated(note.nid)
                relocated += 1
                self.migration_recorder.write(
                    'relocated', nid=note.nid, cohort=note.cohort,
                    ttl_ms=ttl_ms, effective_wall_ms=note.effective_wall_ms,
                    now_mono=round(self.clock.monotonic(), 3))
            else:
                failed += 1
        summary = {'relocated': relocated, 'revoked_left_on_old': revoked_skipped,
                   'failed': failed, 'left_unmarked': left_unmarked}
        self.event('migration-done', **summary)
        return summary

    def _authority_file(self) -> None:
        payload = dict(self.authority.snapshot())
        payload['updated_wall_ms'] = int(round(self.clock.wall() * 1000))
        write_json_atomic(self.paths.authority, payload)

    def _internal_generator(self) -> None:
        publisher = self.broker.open_publisher(f'internal-{threading.get_ident()}')
        seq = 0
        period = 1.0 / max(0.1, self.spec.internal_rate)
        end = self._t0 + self.spec.s(self.spec.internal_until)
        try:
            while not self._stop.is_set() and self.clock.monotonic() < end:
                authority = self.authority.authority
                side = authority  # authority values are the broker side names
                epoch = self.authority.epoch
                seq += 1
                nid = f'{self.tag}-steady-internal-{seq:05d}'
                note = Notification.accept(
                    nid, cohort='steady-internal', origin=authority, delay_ms=800,
                    clock=self.clock, epoch=epoch,
                    payload={'path_hint': side})
                self._record_plan(note)
                if not self._publish_note(note, side) and note in self.plan:
                    self.plan.remove(note)
                next_at = self.clock.monotonic() + period
                while not self._stop.is_set() and self.clock.monotonic() < next_at:
                    self.clock.sleep(min(0.05, next_at - self.clock.monotonic()))
        finally:
            publisher.close()

    def _metric_loop(self) -> None:
        while not self._stop.is_set():
            sample = {'ts_mono': self.clock.monotonic(),
                      'ts_wall': self.clock.wall()}
            for side in ('old', 'new'):
                try:
                    sample[side] = self.broker.snapshot(side)
                except Exception as exc:
                    sample[side] = {'error': str(exc)[:200]}
            self.metric_recorder.write('sample', **sample)
            self.clock.sleep(0.25)

    # -- main sequence ----------------------------------------------------
    def run(self) -> Verdict:
        self.broker.declare_topology()
        write_json_atomic(self.paths.topology_ready, {
            'ready_wall_ms': int(round(self.clock.wall() * 1000)),
            'hostname': self.hostname, 'sides': list(self.broker.sides),
            'run_id': self.paths.run_id})
        self.broker.consume_ready('old', self.on_delivery)
        self.broker.consume_ready('new', self.on_delivery)
        self._publisher = self.broker.open_publisher('timeline')
        self._t0 = self.clock.monotonic()
        self.event('run-start', spec=self.spec.__dict__, hostname=self.hostname,
                   pid=os.getpid(), sides=list(self.broker.sides),
                   env_old=os.environ.get('LAB_OLD_HOST'),
                   env_new=os.environ.get('LAB_NEW_HOST'))

        self._metric_thread = threading.Thread(target=self._metric_loop, daemon=True)
        self._metric_thread.start()
        if self.spec.internal_rate > 0:
            self._generator_thread = threading.Thread(target=self._internal_generator,
                                                      name='internal-pressure', daemon=True)
            self._generator_thread.start()

        migration_summary = self._seed_old_era_and_cutover()
        self._new_burst_phase()
        if self.spec.use_rollback:
            self._rollback_phase()
        if self.spec.use_recut:
            self._recut_phase()

        # Let every fixed deadline mature and every queue settle.
        self._sleep_until(self._t0 + self.spec.s(self.spec.end_at))
        self._stop.set()
        if self._generator_thread is not None:
            self._generator_thread.join(timeout=5)
        if self._metric_thread is not None:
            self._metric_thread.join(timeout=2)

        # An independent pressure peer (LAB_PEER=1) finishes around the same
        # window; wait for its summary so its accepts enter reconciliation.
        pressure_notes = self._collect_pressure_plan()
        self._wait_brokers_settled()
        snapshots = {side: self.broker.snapshot(side) for side in ('old', 'new')}
        write_json_atomic(self.paths.snapshots_path, snapshots)
        write_json_atomic(self.paths.plan_path,
                          [n.to_dict() for n in self.plan + pressure_notes])
        if self._publisher is not None:
            self._publisher.close()

        switch_consistency = self._switch_consistency(pressure_notes)
        activity = {side: snapshots[side] for side in ('old', 'new')}
        verdict = reconcile(
            self.plan + pressure_notes, self.ledger.records(), self.registry.ids(),
            publish_failures=self.publish_failures, broker_activity=activity,
            switch_consistency=switch_consistency)
        report = render_report(verdict, self.paths, self, migration_summary, snapshots)
        self.paths.report_path.write_text(report, encoding='utf-8')
        write_json_atomic(self.paths.verdict_path, verdict.to_dict())
        self.event('run-finished', passed=verdict.passed,
                   checks_failed=[c.id for c in verdict.checks if not c.passed])
        self.send_recorder.close()
        self.event_recorder.close()
        self.migration_recorder.close()
        self.metric_recorder.close()
        return verdict

    def _seed_old_era_and_cutover(self) -> Dict[str, int]:
        """Seed legacy commitments, place revocations, then relocate and switch."""
        old_late = self._accept_seed_cohort(
            'old-late', self.spec.old_late_count, 0.3, 2.6, AUTH_OLD, 'old', 0)
        self._accept_seed_cohort(
            'old-due', self.spec.old_due_count, 0.2, 0.35, AUTH_OLD, 'old', 0)
        self._accept_seed_cohort(
            'old-near', self.spec.old_near_count, 0.4, 2.8, AUTH_OLD, 'old', 0,
            migrate=True, path_hint='new')
        old_long = self._accept_seed_cohort(
            'old-long', self.spec.old_long_count, 0.5, 6.0, AUTH_OLD, 'old', 0,
            migrate=True, path_hint='new')

        if old_long:
            self._revoke([old_long[0].nid, old_long[1 % len(old_long)].nid], 1.5,
                         'user cancelled long-dated notification')
        if old_late:
            self._revoke([old_late[0].nid], 2.5,
                         'user cancelled near-due old delivery')

        self._sleep_until(self._t0 + self.spec.s(self.spec.cutover_at))
        cutover_event = self.authority.switch(AUTH_NEW, mono=self.clock.monotonic(),
                                               wall=self.clock.wall(), reason='cutover')
        self.event('cutover-declared', **self._event_fields(cutover_event))
        migration_summary = self._migrate_old_to_new()
        self._authority_file()
        return migration_summary

    def _new_burst_phase(self) -> None:
        new_burst = self._accept_seed_cohort(
            'new-burst', self.spec.new_burst_count, self.spec.cutover_at + 0.1, 6.0,
            AUTH_NEW, 'new', self.authority.epoch,
            delay_jitter_s=0.06, path_hint='new')
        if len(new_burst) >= 2:
            self._revoke([new_burst[0].nid, new_burst[1].nid],
                         self.spec.cutover_at + 1.6, 'user cancelled new notification')

    def _rollback_phase(self) -> None:
        self._sleep_until(self._t0 + self.spec.s(self.spec.rollback_at))
        rollback_event = self.authority.switch(
            AUTH_OLD, mono=self.clock.monotonic(), wall=self.clock.wall(),
            reason='rollback to legacy authority')
        self.event('rollback-declared', **self._event_fields(rollback_event))
        self._authority_file()
        self._accept_seed_cohort(
            'rollback-burst', self.spec.rollback_burst_count,
            self.spec.rollback_at + 0.2, 2.2, AUTH_OLD, 'old',
            self.authority.epoch, path_hint='old')

    def _recut_phase(self) -> None:
        self._sleep_until(self._t0 + self.spec.s(self.spec.recut_at))
        recut_event = self.authority.switch(
            AUTH_NEW, mono=self.clock.monotonic(), wall=self.clock.wall(),
            reason='re-cutover after rollback')
        self.event('recut-declared', **self._event_fields(recut_event))
        self._authority_file()
        self._accept_seed_cohort(
            'recut-burst', self.spec.recut_burst_count,
            self.spec.recut_at + 0.2, 2.0, AUTH_NEW, 'new',
            self.authority.epoch, path_hint='new')

    def _wait_brokers_settled(self) -> None:
        for side in ('old', 'new'):
            wait_settled = getattr(self.broker, 'wait_settled', None)
            if wait_settled is None:
                continue
            try:
                wait_settled(side, timeout=8)
            except Exception:
                pass

    def _pressure_peer_expected(self) -> bool:
        raw = os.environ.get('LAB_PEERS')
        try:
            return int(raw or 0) >= 2
        except ValueError:
            return False

    def _collect_pressure_plan(self) -> List[Notification]:
        log_exists = self.paths.pressure_send_log.exists()
        if not self._pressure_peer_expected() and not log_exists:
            return []
        wait_timeout = (self.spec.wait_pressure_timeout
                         if self._pressure_peer_expected() else 2.0)
        summary = wait_for_json(self.paths.pressure_summary,
                                timeout=wait_timeout, poll=0.5)
        rows = read_jsonl(self.paths.pressure_send_log)
        notes: List[Notification] = []
        seen = {n.nid for n in self.plan}
        for row in rows:
            if row.get('kind') != 'accept':
                continue
            data = row.get('note')
            if not isinstance(data, dict) or data.get('nid') in seen:
                continue
            try:
                note = Notification.from_dict(data)
            except Exception:
                continue
            seen.add(note.nid)
            notes.append(note)
        if summary is not None and int(summary.get('confirm_failures', 0)):
            with self._failure_lock:
                self.publish_failures += int(summary['confirm_failures'])
        return notes

    def _switch_consistency(self, pressure_notes: List[Notification]) -> Dict[str, Any]:
        records = {r.nid: r for r in self.ledger.records()}
        mismatches: List[Dict[str, str]] = []
        checked = 0
        for note in self.plan + pressure_notes:
            record = records.get(note.nid)
            if record is None or record.outcome != 'sent':
                continue
            expected = note.payload.get('path_hint')
            checked += 1
            if expected and record.path_side != expected:
                mismatches.append({'nid': note.nid, 'expected_side': expected,
                                   'actual_side': record.path_side,
                                   'cohort': note.cohort})
        events = self.authority.history
        has_cutover = any(e['to'] == AUTH_NEW for e in events)
        sequence_ok = all(
            events[i]['epoch'] <= events[i + 1]['epoch']
            for i in range(len(events) - 1))
        passed = not mismatches and has_cutover and sequence_ok
        return {
            'passed': passed,
            'detail': f'path-attribution checked={checked} mismatches={len(mismatches)} '
                      f'authority_events={len(events)} sequence_monotonic={sequence_ok}',
            'mismatches': mismatches[:20],
            'authority_history': events,
        }


def render_report(verdict: Verdict, paths: RunPaths, runner: ScenarioRunner,
                  migration_summary: Dict[str, int], snapshots: Dict[str, Any]) -> str:
    lines = [
        '# Notification delayed-delivery cutover verification',
        '',
        f"- run_id: `{paths.run_id}`",
        f"- passed: **{verdict.passed}**",
        f"- python: `{os.sys.version.split()[0]}` pika: `{_pika_version()}`",
        f"- hostname: `{runner.hostname}`",
        f"- counts: {json.dumps(verdict.counts, ensure_ascii=False)}",
        f"- timing: {json.dumps(verdict.timing, ensure_ascii=False)}",
        f"- attribution: {json.dumps(verdict.attribution, ensure_ascii=False)}",
        f"- migration: {json.dumps(migration_summary, ensure_ascii=False)}",
        f"- broker snapshots: {json.dumps(snapshots, ensure_ascii=False, default=str)[:1200]}",
        '',
        '## Checks',
        '',
        '| check | result | detail |',
        '| --- | --- | --- |',
    ]
    for check in verdict.checks:
        detail = check.detail.replace('|', '\\|')
        lines.append(f"| `{check.id}` | {'PASS' if check.passed else 'FAIL'} | {detail} |")
    lines += ['', '## Reproduce', '',
              '```sh',
              'python3 .feedback/lab.py --peers 2 --seconds 120 -- \\',
              '  python -m notifycutover.experiment --quick',
              '```',
              '']
    return '\n'.join(lines)


def _pika_version() -> str:
    try:
        import pika
        return getattr(pika, '__version__', 'unknown')
    except Exception:
        return 'not-imported'
