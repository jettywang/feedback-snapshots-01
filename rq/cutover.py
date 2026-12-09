"""Online migration, cutover and rollback for RQ between two independent Redis.

The module coordinates moving a queue's state from one Redis instance to another
while producers and workers keep operating on both sides.  It is built on the
attempt fence in :mod:`rq.attempt_fence` and follows these rules:

* Job hashes, failure ledgers and registry/queue memberships are copied with
  their retry budget and scheduled scores preserved -- retry timing is never
  reset by a copy.  Job hashes contain compressed binary ``data``, so copies
  use raw bytes while only the small text fields are decoded for classification.
* A job whose retry quota is exhausted (terminal ``FAILED`` /
  ``FailedJobRegistry``) is moved to the target's failed registry only.  It is
  never placed on the live queue or scheduled set, and reconciliation evicts
  stray entries (the "exhausted job re-entered the new queue" incident).
* Failure notifications for an older attempt are rejected by the fence and
  never rewrite a newer execution's result, status or budget; the same attempt
  delivered twice is applied at most once.
* ``cutover`` and ``rollback`` are symmetric, idempotent and safe to repeat
  under continued traffic.  :meth:`Cutover.stabilize` repairs the authoritative
  retry queue until it matches the persisted job states (the 2-second handover
  SLA is asserted by the drill).

The two Redis clients are independent (no replication).  The coordinator is the
routing/authority point: clients and workers choose which side to talk to;
the authority marker key records the current generation for audits.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from redis import Redis

from .attempt_fence import apply_failure_report, failure_ledger_key, recorded_attempts
from .defaults import DEFAULT_FAILURE_TTL, RQ_KEY_PREFIX
from .job import Job, JobStatus
from .queue import Queue
from .registry import (
    CanceledJobRegistry,
    DeferredJobRegistry,
    FailedJobRegistry,
    FinishedJobRegistry,
    ScheduledJobRegistry,
    StartedJobRegistry,
)
from .utils import now, parse_composite_key

logger = logging.getLogger('rq.cutover')

SIDES = ('old', 'new')

REGISTRY_CLASSES: dict[str, type] = {
    'failed': FailedJobRegistry,
    'scheduled': ScheduledJobRegistry,
    'started': StartedJobRegistry,
    'finished': FinishedJobRegistry,
    'deferred': DeferredJobRegistry,
    'canceled': CanceledJobRegistry,
}


def _text(value: Any) -> str:
    if value is None:
        return ''
    return value.decode('utf-8', 'replace') if isinstance(value, bytes) else str(value)


def _int(value: Any, default: int | None = None) -> int | None:
    try:
        return int(_text(value))
    except (TypeError, ValueError):
        return default


@dataclass
class JobRow:
    job_id: str
    classification: str = 'unknown'
    old: dict[str, Any] = field(default_factory=dict)
    new: dict[str, Any] = field(default_factory=dict)
    actions: list[str] = field(default_factory=list)
    fence: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            'job_id': self.job_id,
            'classification': self.classification,
            'old': self.old,
            'new': self.new,
            'actions': self.actions,
            'fence': self.fence,
        }


@dataclass
class MigrationReport:
    operation: str
    source: str
    target: str
    generation: int = 0
    authority: str = ''
    jobs_seen: int = 0
    hashes_copied: int = 0
    hashes_skipped_newer: int = 0
    registry_members_copied: int = 0
    queue_members_ensured: int = 0
    repairs: list[str] = field(default_factory=list)
    fence_decisions: list[dict[str, Any]] = field(default_factory=list)
    convergence_seconds: float | None = None
    rows: list[JobRow] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            'operation': self.operation,
            'source': self.source,
            'target': self.target,
            'generation': self.generation,
            'authority': self.authority,
            'jobs_seen': self.jobs_seen,
            'hashes_copied': self.hashes_copied,
            'hashes_skipped_newer': self.hashes_skipped_newer,
            'registry_members_copied': self.registry_members_copied,
            'queue_members_ensured': self.queue_members_ensured,
            'repairs': self.repairs,
            'fence_decisions': self.fence_decisions,
            'convergence_seconds': self.convergence_seconds,
            'rows': [row.as_dict() for row in self.rows],
        }

    def summary(self) -> str:
        lines = [
            f"== cutover {self.operation}: {self.source} -> {self.target} "
            f"generation={self.generation} authority={self.authority} ==",
            f"jobs={self.jobs_seen} hashes_copied={self.hashes_copied} "
            f"skipped_newer={self.hashes_skipped_newer} "
            f"registry_members={self.registry_members_copied} "
            f"queue_ensured={self.queue_members_ensured} "
            f"repairs={len(self.repairs)} fence={len(self.fence_decisions)}",
        ]
        for row in self.rows:
            lines.append(
                f"  {row.job_id:<24} {row.classification:<14} "
                f"old[att={row.old.get('attempt')} left={row.old.get('retries_left')} "
                f"status={row.old.get('status')} sets={row.old.get('sets')}] "
                f"new[att={row.new.get('attempt')} left={row.new.get('retries_left')} "
                f"status={row.new.get('status')} sets={row.new.get('sets')}]"
            )
            for action in row.actions:
                lines.append(f"      - {action}")
        if self.repairs:
            lines.append('  repairs:')
            lines.extend(f'    * {item}' for item in self.repairs)
        if self.fence_decisions:
            lines.append('  fence decisions:')
            lines.extend(
                f"    * {d.get('job_id')} attempt={d.get('attempt')} -> {d.get('decision')}"
                for d in self.fence_decisions
            )
        if self.convergence_seconds is not None:
            lines.append(f'  retry queue converged in {self.convergence_seconds * 1000:.1f} ms')
        return '\n'.join(lines)


class Cutover:
    """Coordinates RQ state migration between two independent Redis servers."""

    def __init__(self, old: Redis, new: Redis, queue: str = 'default', ledger_ttl: int = 0):
        self.sides: dict[str, Redis] = {'old': old, 'new': new}
        self.qname = queue
        self.ledger_ttl = ledger_ttl

    # ------------------------------------------------------------------ keys
    def client(self, side: str) -> Redis:
        return self.sides[side]

    def queue_obj(self, side: str) -> Queue:
        return Queue(self.qname, connection=self.sides[side])

    def queue_key(self, side: str) -> str:
        return self.queue_obj(side).key

    def registry_key(self, side: str, kind: str) -> str:
        return REGISTRY_CLASSES[kind](name=self.qname, connection=self.sides[side]).key

    def authority_key(self) -> str:
        return f'{RQ_KEY_PREFIX}:cutover:{self.qname}:state'

    # ------------------------------------------------------------- snapshots
    def job_hash_raw(self, side: str, job_id: str) -> dict[bytes, bytes]:
        return self.sides[side].hgetall(Job.key_for(job_id))

    @staticmethod
    def job_fields(raw: dict[bytes, bytes]) -> dict[str, str]:
        """Decode the small text fields of a job hash; binary data is ignored."""
        return {
            _text(key): _text(value)
            for key, value in raw.items()
            if _text(key) in ('status', 'retries_left', 'attempt', 'retry_intervals', 'origin')
        }

    def job_fields_view(self, side: str, job_id: str) -> dict[str, str]:
        return self.job_fields(self.job_hash_raw(side, job_id))

    def side_state(self, side: str, job_id: str) -> dict[str, Any]:
        conn = self.sides[side]
        data = self.job_fields_view(side, job_id)
        sets: list[str] = []
        scores: dict[str, float] = {}
        for kind in REGISTRY_CLASSES:
            key = self.registry_key(side, kind)
            if kind == 'started':
                members = conn.zrange(key, 0, -1, withscores=True)
                for member, score in members:
                    if self._composite_job_id(_text(member)) == job_id:
                        sets.append(kind)
                        scores[kind] = float(score)
                        break
            else:
                score = conn.zscore(key, job_id)
                if score is not None:
                    sets.append(kind)
                    scores[kind] = float(score)
        if conn.lpos(self.queue_key(side), job_id) is not None:
            sets.append('queue')
        return {
            'attempt': _int(data.get('attempt'), 0) or 0,
            'retries_left': _int(data.get('retries_left')),
            'status': data.get('status', ''),
            'sets': sorted(sets),
            'scores': scores,
            'in_queue': 'queue' in sets,
            'ledger': recorded_attempts(conn, job_id),
        }

    @staticmethod
    def _composite_job_id(member: str) -> str:
        try:
            job_id, _execution = parse_composite_key(member)
            return job_id
        except Exception:  # noqa: BLE001 - plain id or unexpected format
            return member.rsplit(':', 1)[0] if ':' in member else member

    @staticmethod
    def classify(hash_data: dict[str, str], sets: set[str]) -> str:
        status = hash_data.get('status', '')
        if 'failed' in sets or status == JobStatus.FAILED.value:
            return 'terminal_failed'
        if 'scheduled' in sets or status == JobStatus.SCHEDULED.value:
            return 'scheduled'
        if 'started' in sets or status == JobStatus.STARTED.value:
            return 'in_flight'
        if 'queue' in sets or status == JobStatus.QUEUED.value:
            return 'queued'
        if 'finished' in sets or status == JobStatus.FINISHED.value:
            return 'finished'
        if 'deferred' in sets or status == JobStatus.DEFERRED.value:
            return 'deferred'
        if 'canceled' in sets or status == JobStatus.CANCELED.value:
            return 'canceled'
        return 'unknown'

    # ------------------------------------------------------------ low-level
    def _copy_hash(self, source: str, target: str, key: str) -> bool:
        data = self.sides[source].hgetall(key)
        if not data:
            return False
        self.sides[target].hset(key, mapping=data)
        return True

    def _copy_auxiliary(self, source: str, target: str, job_id: str) -> int:
        """Copy the failure ledger, dependency sets and execution hashes."""
        copied = 0
        src, dst = self.sides[source], self.sides[target]
        if self._copy_hash(source, target, failure_ledger_key(job_id)):
            copied += 1
        job_ref = Job(job_id, connection=src)
        for set_key in (job_ref.dependents_key, job_ref.dependencies_key):
            members = src.smembers(set_key)
            if members:
                dst.delete(set_key)
                dst.sadd(set_key, *members)
                copied += 1
        pattern = f'{RQ_KEY_PREFIX}:execution:{job_id}:*'
        for exec_key in src.scan_iter(match=pattern, count=200):
            exec_key_text = _text(exec_key)
            if self._copy_hash(source, target, exec_key_text):
                ttl = src.ttl(exec_key_text)
                if ttl and ttl > 0:
                    dst.expire(exec_key_text, ttl)
                copied += 1
        return copied

    def _copy_registry_members(self, source: str, target: str, report: MigrationReport) -> None:
        """Bulk-copy every registry zset with preserved scores (merge, idempotent)."""
        src, dst = self.sides[source], self.sides[target]
        for kind in REGISTRY_CLASSES:
            skey, tkey = self.registry_key(source, kind), self.registry_key(target, kind)
            members = src.zrange(skey, 0, -1, withscores=True)
            if members:
                dst.zadd(tkey, {member: float(score) for member, score in members})
                report.registry_members_copied += len(members)

    def _inventory(self, side: str) -> dict[str, dict[str, Any]]:
        """Collect every job id reachable from the side's queue structures."""
        conn = self.sides[side]
        inventory: dict[str, dict[str, Any]] = {}

        def entry(job_id: str) -> dict[str, Any]:
            return inventory.setdefault(job_id, {'kinds': set(), 'scores': {}})

        for job_id_raw in conn.lrange(self.queue_key(side), 0, -1):
            item = entry(_text(job_id_raw))
            item['kinds'].add('queue')

        for kind in REGISTRY_CLASSES:
            key = self.registry_key(side, kind)
            for member, score in conn.zrange(key, 0, -1, withscores=True):
                member_text = _text(member)
                jid = self._composite_job_id(member_text) if kind == 'started' else member_text
                item = entry(jid)
                item['kinds'].add(kind)
                item['scores'][kind] = float(score)
        return inventory

    # ------------------------------------------------------------- mutation
    def _enforce_target_membership(
        self,
        target: str,
        job_id: str,
        classification: str,
        source_scores: dict[str, float],
        actions: list[str],
        repairs: list[str],
    ) -> None:
        """Make the target's live structures match the classified state."""
        conn = self.sides[target]
        qkey = self.queue_key(target)
        failed_key = self.registry_key(target, 'failed')
        scheduled_key = self.registry_key(target, 'scheduled')
        started_key = self.registry_key(target, 'started')

        def remove_from_queue() -> bool:
            removed = conn.lrem(qkey, 0, job_id)
            if removed:
                actions.append(f'removed {job_id} from target queue list ({removed} occurrence(s))')
                repairs.append(f'{target}: evicted {job_id} from live queue ({classification})')
            return bool(removed)

        if classification == 'terminal_failed':
            remove_from_queue()
            if conn.zscore(scheduled_key, job_id) is not None:
                conn.zrem(scheduled_key, job_id)
                actions.append(f'removed {job_id} from target scheduled set')
                repairs.append(f'{target}: evicted exhausted job {job_id} from scheduled set')
            if conn.zscore(started_key, job_id) is not None:
                conn.zrem(started_key, job_id)
            if conn.zscore(failed_key, job_id) is None:
                score = source_scores.get('failed', now().timestamp() + DEFAULT_FAILURE_TTL)
                conn.zadd(failed_key, {job_id: score})
                actions.append(f'added {job_id} to target FailedJobRegistry score={score:.0f}')
            else:
                actions.append(f'{job_id} already terminal in target FailedJobRegistry')
            conn.hset(Job.key_for(job_id), 'status', JobStatus.FAILED.value)

        elif classification == 'scheduled':
            remove_from_queue()
            if conn.zscore(failed_key, job_id) is not None:
                conn.zrem(failed_key, job_id)
            score = source_scores.get('scheduled') or (now().timestamp() + 1)
            conn.zadd(scheduled_key, {job_id: score})
            conn.hset(Job.key_for(job_id), 'status', JobStatus.SCHEDULED.value)
            actions.append(f'ensured {job_id} in target scheduled set at score={score:.0f}')

        elif classification == 'queued':
            if conn.zscore(failed_key, job_id) is not None:
                conn.zrem(failed_key, job_id)
            if conn.zscore(scheduled_key, job_id) is not None:
                conn.zrem(scheduled_key, job_id)
            if conn.lpos(qkey, job_id) is None:
                conn.rpush(qkey, job_id)
                actions.append(f'ensured {job_id} in target queue list')
            else:
                actions.append(f'{job_id} already in target queue list')

        elif classification == 'in_flight':
            # The real started composite member and execution hash were copied
            # verbatim in the bulk pass; the owning worker finishes the run and
            # reconciliation picks up the outcome.
            actions.append(f'preserved in-flight {job_id} started registration (copied verbatim)')

        elif classification == 'finished':
            remove_from_queue()
            score = source_scores.get('finished', now().timestamp() + 500)
            conn.zadd(self.registry_key(target, 'finished'), {job_id: score})

        elif classification == 'deferred':
            deferred_key = self.registry_key(target, 'deferred')
            if conn.zscore(deferred_key, job_id) is None:
                conn.zadd(deferred_key, {job_id: source_scores.get('deferred', now().timestamp())})

    def migrate(self, source: str = 'old', target: str = 'new') -> MigrationReport:
        """Copy and reconcile all RQ state for ``queue`` from source to target.

        Idempotent: repeating it after continued writes converges the target to
        the source's newest attempt state without duplicating queue members.
        """
        if source not in SIDES or target not in SIDES or source == target:
            raise ValueError(f'migrate expects two different sides in {SIDES}, got {source!r}/{target!r}')
        report = MigrationReport(operation=f'migrate-{source}-to-{target}', source=source, target=target)
        logger.info('Cutover migrate %s -> %s queue=%s', source, target, self.qname)

        self._copy_registry_members(source, target, report)
        inventory = self._inventory(source)
        report.jobs_seen = len(inventory)

        for job_id in sorted(inventory):
            item = inventory[job_id]
            actions: list[str] = []
            src_raw = self.job_hash_raw(source, job_id)
            dst_raw = self.job_hash_raw(target, job_id)
            src_data = self.job_fields(src_raw)
            dst_data = self.job_fields(dst_raw)
            src_attempt = _int(src_data.get('attempt'), 0) or 0
            dst_attempt = _int(dst_data.get('attempt'), 0) or 0

            if dst_raw and dst_attempt > src_attempt:
                report.hashes_skipped_newer += 1
                actions.append(
                    f'target attempt {dst_attempt} is newer than source {src_attempt}; keeping target hash'
                )
                winning_hash = dst_data
            else:
                if src_raw:
                    if self._copy_hash(source, target, Job.key_for(job_id)):
                        report.hashes_copied += 1
                    actions.append(
                        f'copied job hash attempt={src_data.get("attempt")} '
                        f'retries_left={src_data.get("retries_left")} status={src_data.get("status")}'
                    )
                self._copy_auxiliary(source, target, job_id)
                winning_hash = src_data or dst_data

            classification = self.classify(winning_hash, set(item['kinds']))
            if classification == 'unknown':
                classification = self.classify(dst_data, set(self.side_state(target, job_id)['sets']))

            row = JobRow(job_id=job_id, classification=classification)
            row.old = self.side_state('old', job_id)
            row.new = self.side_state('new', job_id)
            before_repairs = len(report.repairs)
            self._enforce_target_membership(
                target, job_id, classification, item['scores'], actions, report.repairs
            )
            if len(report.repairs) > before_repairs:
                report.queue_members_ensured += 1
            row.actions = actions
            row.fence = [
                {'job_id': job_id, 'attempt': attempt, 'decision': 'ledger-copied', 'execution_id': token}
                for attempt, token in recorded_attempts(self.sides[target], job_id).items()
            ]
            report.rows.append(row)

        self._write_authority(target, report)
        return report

    # ------------------------------------------------------------ reconcile
    def reconcile_target(self, side: str = 'new') -> list[str]:
        """Repair drift on one authoritative side from its persisted job states."""
        conn = self.sides[side]
        repairs: list[str] = []
        qkey = self.queue_key(side)
        failed_key = self.registry_key(side, 'failed')
        scheduled_key = self.registry_key(side, 'scheduled')

        for job_id_raw in conn.lrange(qkey, 0, -1):
            job_id = _text(job_id_raw)
            data = self.job_fields_view(side, job_id)
            sets = set(self.side_state(side, job_id)['sets'])
            if self.classify(data, sets) == 'terminal_failed':
                conn.lrem(qkey, 0, job_id)
                if conn.zscore(scheduled_key, job_id) is not None:
                    conn.zrem(scheduled_key, job_id)
                if conn.zscore(failed_key, job_id) is None:
                    conn.zadd(failed_key, {job_id: now().timestamp() + DEFAULT_FAILURE_TTL})
                conn.hset(Job.key_for(job_id), 'status', JobStatus.FAILED.value)
                repairs.append(f'{side}: evicted exhausted job {job_id} from retry/queue structures')

        for member, _score in conn.zrange(failed_key, 0, -1, withscores=True):
            job_id = _text(member)
            data = self.job_fields_view(side, job_id)
            if data and data.get('status') != JobStatus.FAILED.value:
                conn.hset(Job.key_for(job_id), 'status', JobStatus.FAILED.value)
                repairs.append(f'{side}: restored FAILED status for terminal job {job_id}')
            if conn.lpos(qkey, job_id) is not None:
                conn.lrem(qkey, 0, job_id)
                repairs.append(f'{side}: removed terminal job {job_id} from queue list')
            if conn.zscore(scheduled_key, job_id) is not None:
                conn.zrem(scheduled_key, job_id)
                repairs.append(f'{side}: removed terminal job {job_id} from scheduled set')

        for member, _score in conn.zrange(scheduled_key, 0, -1, withscores=True):
            job_id = _text(member)
            data = self.job_fields_view(side, job_id)
            if data.get('status') == JobStatus.FAILED.value or conn.zscore(failed_key, job_id) is not None:
                conn.zrem(scheduled_key, job_id)
                if conn.lpos(qkey, job_id) is not None:
                    conn.lrem(qkey, 0, job_id)
                repairs.append(f'{side}: moved exhausted scheduled job {job_id} to terminal failed state')

        ids = [_text(x) for x in conn.lrange(qkey, 0, -1)]
        counts: dict[str, int] = {}
        for job_id in ids:
            counts[job_id] = counts.get(job_id, 0) + 1
        for job_id, count in counts.items():
            if count > 1:
                conn.lrem(qkey, count - 1, job_id)
                repairs.append(f'{side}: deduplicated queue member {job_id} ({count} -> 1)')
        return repairs

    def drift_count(self, side: str = 'new') -> int:
        """Number of queue/scheduled members contradicting persisted state."""
        conn = self.sides[side]
        qkey = self.queue_key(side)
        failed_key = self.registry_key(side, 'failed')
        scheduled_key = self.registry_key(side, 'scheduled')
        drift = 0
        for job_id_raw in conn.lrange(qkey, 0, -1):
            job_id = _text(job_id_raw)
            data = self.job_fields_view(side, job_id)
            if data.get('status') == JobStatus.FAILED.value or conn.zscore(failed_key, job_id) is not None:
                drift += 1
        for member in conn.zrange(scheduled_key, 0, -1):
            job_id = _text(member)
            data = self.job_fields_view(side, job_id)
            if data.get('status') == JobStatus.FAILED.value or conn.zscore(failed_key, job_id) is not None:
                drift += 1
        ids = [_text(x) for x in conn.lrange(qkey, 0, -1)]
        drift += len(ids) - len(set(ids))
        return drift

    def stabilize(self, side: str = 'new', timeout: float = 2.0, interval: float = 0.02) -> float:
        """Reconcile until the retry queue is stable or ``timeout``; return seconds."""
        deadline = time.monotonic() + timeout
        started = time.monotonic()
        last_repairs: list[str] = []
        while True:
            last_repairs = self.reconcile_target(side)
            if self.drift_count(side) == 0:
                return time.monotonic() - started
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f'retry queue on {side} did not stabilize within {timeout}s; '
                    f'last repairs={last_repairs}; drift={self.drift_count(side)}'
                )
            time.sleep(interval)

    # ------------------------------------------------------------ cut/rollback
    def cutover(self) -> MigrationReport:
        """Migrate old -> new and reconcile the new authoritative side."""
        report = self.migrate('old', 'new')
        report.operation = 'cutover'
        report.authority = 'new'
        report.repairs.extend(self.reconcile_target('new'))
        report.convergence_seconds = self._time_stabilize('new')
        return report

    def rollback(self) -> MigrationReport:
        """Migrate new -> old and reconcile the old side (symmetric cutover)."""
        report = self.migrate('new', 'old')
        report.operation = 'rollback'
        report.authority = 'old'
        report.repairs.extend(self.reconcile_target('old'))
        report.convergence_seconds = self._time_stabilize('old')
        return report

    def _time_stabilize(self, side: str) -> float:
        started = time.monotonic()
        self.reconcile_target(side)
        if self.drift_count(side) == 0:
            return time.monotonic() - started
        return self.stabilize(side, timeout=2.0)

    def _write_authority(self, authority: str, report: MigrationReport) -> None:
        key = self.authority_key()
        generation = _int(self.old.hget(key, 'generation'), 0) or 0
        generation += 1
        payload = {
            'authority': authority,
            'generation': str(generation),
            'queue': self.qname,
            'updated_at': now().isoformat(),
            'experiment': os.environ.get('LAB_EXPERIMENT', ''),
        }
        for conn in self.sides.values():
            conn.hset(key, mapping=payload)
        report.generation = generation
        report.authority = authority

    def authority(self) -> dict[str, str]:
        return {_text(k): _text(v) for k, v in self.old.hgetall(self.authority_key()).items()}

    # ------------------------------------------------- late notification feed
    def relay_failure(
        self,
        target_side: str,
        job_id: str,
        attempt: int | None,
        execution_id: str | None = None,
        exc_string: str = 'late failure notification',
    ) -> dict[str, Any]:
        """Apply a (possibly late/duplicate) failure notification on one side."""
        conn = self.sides[target_side]
        before = self.job_fields_view(target_side, job_id)
        rl_before = _int(before.get('retries_left'))
        intervals = None
        if before.get('retry_intervals'):
            try:
                intervals = json.loads(before['retry_intervals'])
            except (ValueError, TypeError):
                intervals = None
        interval_before = self._interval_for(rl_before, intervals)

        decision = apply_failure_report(conn, job_id, attempt, execution_id, self.ledger_ttl)
        event: dict[str, Any] = {
            'job_id': job_id,
            'attempt': attempt,
            'execution_id': execution_id,
            'decision': decision.status,
            'remaining_retries': decision.remaining_retries,
            'target': target_side,
        }

        if decision.status == 'retried':
            job = Job.fetch(job_id, connection=conn)
            if interval_before:
                self.queue_obj(target_side).schedule_job(job, now() + timedelta(seconds=interval_before))
                event['scheduled_in_seconds'] = interval_before
            else:
                self.queue_obj(target_side)._enqueue_job(job)
                event['requeued_immediately'] = True
            self.reconcile_target(target_side)
        elif decision.status == 'terminal':
            job = Job.fetch(job_id, connection=conn)
            FailedJobRegistry(name=self.qname, connection=conn).add(
                job, ttl=job.failure_ttl or DEFAULT_FAILURE_TTL, exc_string=exc_string
            )
            from .results import Result

            Result.create_failure(
                job,
                job.failure_ttl or DEFAULT_FAILURE_TTL,
                exc_string=exc_string,
                execution_id=execution_id,
            )
            self.reconcile_target(target_side)
        self.reconcile_target(target_side)
        return event

    @staticmethod
    def _interval_for(retries_left: int | None, intervals: list[int] | None) -> int:
        if not intervals:
            return 0
        if retries_left is None:
            return intervals[0]
        index = max(len(intervals) - retries_left, 0)
        return intervals[min(index, len(intervals) - 1)]

    def reconcile_late_notifications(self, source_side: str, target_side: str) -> list[dict[str, Any]]:
        """Replay every ledgered failure round from source onto target (fence-safe)."""
        events: list[dict[str, Any]] = []
        prefix = Job.redis_job_namespace_prefix
        for ledger_key in self.sides[source_side].scan_iter(
            match=f'{RQ_KEY_PREFIX}:job:*:failure-ledger', count=200
        ):
            key_text = _text(ledger_key)
            body = key_text[len(prefix):] if key_text.startswith(prefix) else key_text
            job_id = body[: -len(':failure-ledger')] if body.endswith(':failure-ledger') else body
            for attempt, token in recorded_attempts(self.sides[source_side], job_id).items():
                events.append(
                    self.relay_failure(target_side, job_id, attempt, token,
                                       exc_string=f'replayed {source_side} attempt {attempt}')
                )
        return events

    # -------------------------------------------------------------- reporting
    def diagnose(self) -> list[JobRow]:
        ids: set[str] = set()
        for side in SIDES:
            ids.update(self._inventory(side).keys())
        rows: list[JobRow] = []
        for job_id in sorted(ids):
            old = self.side_state('old', job_id)
            new = self.side_state('new', job_id)
            hash_data = self.job_fields_view('new', job_id) or self.job_fields_view('old', job_id)
            sets = set(new['sets']) if new['sets'] else set(old['sets'])
            classification = self.classify(hash_data, sets)
            rows.append(JobRow(job_id=job_id, classification=classification, old=old, new=new))
        return rows

    def report_text(self) -> str:
        report = MigrationReport(operation='diagnose', source='old', target='new')
        report.rows = self.diagnose()
        report.authority = self.authority().get('authority', '')
        return report.summary()


class ReconcilerThread(threading.Thread):
    """Background loop that keeps one side's retry queue reconciled."""

    def __init__(self, cutover: Cutover, side: str = 'new', interval: float = 0.2):
        super().__init__(name=f'rq-cutover-reconciler-{side}', daemon=True)
        self.cutover = cutover
        self.side = side
        self.interval = interval
        self._stop = threading.Event()
        self.repairs: list[str] = []

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        self.join(timeout=timeout)

    def run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.repairs.extend(self.cutover.reconcile_target(self.side))
            except Exception:  # noqa: BLE001 - reconciliation must not kill the loop
                logger.exception('cutover reconciler iteration failed on %s', self.side)


def _client_from_args(host: str | None, port: int | None, side: str) -> Redis:
    host = host or os.environ.get(f'LAB_{side.upper()}_HOST') or side
    port = port or int(os.environ.get(f'LAB_{side.upper()}_PORT', '6379'))
    return Redis(host=host, port=port, socket_timeout=5, socket_connect_timeout=5)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='RQ two-Redis failed-queue cutover coordinator')
    parser.add_argument('--queue', default=os.environ.get('CUTOVER_QUEUE', 'default'))
    parser.add_argument('--old-host', default=None)
    parser.add_argument('--old-port', type=int, default=None)
    parser.add_argument('--new-host', default=None)
    parser.add_argument('--new-port', type=int, default=None)
    parser.add_argument('action', choices=('cutover', 'rollback', 'reconcile-new', 'reconcile-old',
                                          'stabilize-new', 'stabilize-old', 'report'))
    args = parser.parse_args(argv)

    cutover = Cutover(
        _client_from_args(args.old_host, args.old_port, 'old'),
        _client_from_args(args.new_host, args.new_port, 'new'),
        queue=args.queue,
    )
    if args.action == 'cutover':
        report = cutover.cutover()
        print(report.summary())
        print(json.dumps(report.as_dict(), ensure_ascii=False, default=str))
    elif args.action == 'rollback':
        report = cutover.rollback()
        print(report.summary())
        print(json.dumps(report.as_dict(), ensure_ascii=False, default=str))
    elif args.action in ('reconcile-new', 'reconcile-old'):
        side = 'new' if args.action.endswith('new') else 'old'
        print('\n'.join(cutover.reconcile_target(side)) or f'{side} already consistent')
    elif args.action in ('stabilize-new', 'stabilize-old'):
        side = 'new' if args.action.endswith('new') else 'old'
        elapsed = cutover.stabilize(side)
        print(f'{side} stable in {elapsed * 1000:.1f} ms')
    else:
        print(cutover.report_text())
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
