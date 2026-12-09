"""Pure domain model and reconciliation for fixed-time notification delivery.

A notification is *accepted* once with an immutable promise:

* ``accepted_*`` is when the service took it;
* ``delay_ms`` is the promised waiting period;
* ``effective_wall_ms`` / ``deadline_mono_s`` is the fixed instant it must be
  sent.

Migration between brokers only ever recomputes the remaining wait
(``remaining_ttl_ms``) from that deadline. Re-publishing the original full
delay is the reset-timer defect this package exists to prevent.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

ORIGIN_OLD = 'old'
ORIGIN_NEW = 'new'
ORIGINS = (ORIGIN_OLD, ORIGIN_NEW)

AUTH_OLD = 'old'
AUTH_NEW = 'new'
AUTHORITIES = (AUTH_OLD, AUTH_NEW)

LINEAGE_DIRECT = 'direct'
LINEAGE_MIGRATED = 'migrated'
LINEAGE_DUAL = 'dual'

OUTCOME_SENT = 'sent'
OUTCOME_REVOKED = 'revoked'

SLO_LIMIT_MS = 150.0
# The final gate wakes slightly before the deadline so broker/thread latency is
# absorbed on the late side; sends are never allowed meaningfully early.
EARLY_GATE_EPS_S = 0.012


@dataclass(frozen=True)
class Notification:
    """One accepted notification and its fixed effective instant."""

    nid: str
    cohort: str
    origin: str
    accepted_wall_ms: int
    accepted_mono_s: float
    delay_ms: int
    effective_wall_ms: int
    deadline_mono_s: float
    epoch: int = 0
    lineage: str = LINEAGE_DIRECT
    payload: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def accept(cls, nid: str, *, cohort: str, origin: str, delay_ms: int,
              clock: Any, epoch: int = 0, lineage: str = LINEAGE_DIRECT,
              payload: Optional[Dict[str, Any]] = None) -> 'Notification':
        """Create the immutable acceptance record against ``clock``."""
        delay_ms = int(delay_ms)
        accepted_wall_ms = int(round(clock.wall() * 1000.0))
        accepted_mono_s = float(clock.monotonic())
        return cls(
            nid=nid,
            cohort=cohort,
            origin=origin,
            accepted_wall_ms=accepted_wall_ms,
            accepted_mono_s=accepted_mono_s,
            delay_ms=delay_ms,
            effective_wall_ms=accepted_wall_ms + delay_ms,
            deadline_mono_s=accepted_mono_s + delay_ms / 1000.0,
            epoch=epoch,
            lineage=lineage,
            payload=dict(payload or {}),
        )

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, separators=(',', ':'))

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'Notification':
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})

    @classmethod
    def from_json(cls, raw: bytes | str) -> 'Notification':
        if isinstance(raw, bytes):
            raw = raw.decode('utf-8')
        return cls.from_dict(json.loads(raw))


@dataclass
class SendRecord:
    """Terminal delivery record for one notification (the actual send)."""

    nid: str
    outcome: str
    origin: str
    cohort: str
    path_side: str
    lineage: str
    effective_wall_ms: int
    deadline_mono_s: float
    send_wall_ms: int
    send_mono_s: float
    deviation_ms: float
    deviation_mono_ms: float
    attempt: int = 1
    duplicate_suppressed: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


def remaining_ttl_ms(note: Notification, clock: Any, *, floor_ms: int = 1) -> int:
    """TTL for a relocated copy: the wait left until the fixed deadline.

    Uses the monotonic deadline so a wall-clock step during cutover cannot
    stretch or shrink the relocated wait.
    """
    remaining_ms = (note.deadline_mono_s - clock.monotonic()) * 1000.0
    return max(int(floor_ms), int(round(remaining_ms)))


def wall_deviation_ms(note: Notification, now_wall_ms: int) -> float:
    return float(now_wall_ms - note.effective_wall_ms)


def mono_deviation_ms(note: Notification, now_mono_s: float) -> float:
    return (now_mono_s - note.deadline_mono_s) * 1000.0


def gate_wait_seconds(note: Notification, clock: Any,
                      eps_s: float = EARLY_GATE_EPS_S) -> float:
    """Seconds the send gate must still wait so the send is not early."""
    return max(0.0, note.deadline_mono_s - clock.monotonic() - eps_s)


@dataclass
class Check:
    id: str
    passed: bool
    detail: str
    metric: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class Verdict:
    passed: bool
    checks: List[Check]
    counts: Dict[str, int]
    timing: Dict[str, Any]
    attribution: Dict[str, int]
    meta: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'passed': self.passed,
            'checks': [c.to_dict() for c in self.checks],
            'counts': self.counts,
            'timing': self.timing,
            'attribution': self.attribution,
            'meta': self.meta,
        }


def _evaluate_planned(plan: List[Notification], by_id: Dict[str, List[SendRecord]],
                      revoked_ids: set[str], slo_limit_ms: float) -> Dict[str, Any]:
    missing: List[str] = []
    revoked_but_sent: List[str] = []
    duplicates: List[str] = []
    timing_violations: List[Dict[str, Any]] = []
    attribution_mismatch: List[str] = []
    early_sends: List[Dict[str, Any]] = []
    deviations: List[float] = []

    for note in plan:
        nid = note.nid
        committed = [r for r in by_id.get(nid, []) if r.outcome == OUTCOME_SENT]
        if nid in revoked_ids:
            if committed:
                revoked_but_sent.append(nid)
            continue
        if not committed:
            missing.append(nid)
            continue
        if len(committed) > 1:
            duplicates.append(nid)
        record = committed[0]
        deviation = record.deviation_mono_ms
        deviations.append(abs(deviation))
        if abs(deviation) > slo_limit_ms:
            timing_violations.append({'nid': nid, 'deviation_mono_ms': round(deviation, 2)})
        if deviation < -EARLY_GATE_EPS_S * 1000.0 - 1.0:
            early_sends.append({'nid': nid, 'deviation_mono_ms': round(deviation, 2)})
        if record.origin != note.origin:
            attribution_mismatch.append(nid)

    return {
        'missing': missing, 'revoked_but_sent': revoked_but_sent,
        'duplicates': duplicates, 'timing_violations': timing_violations,
        'attribution_mismatch': attribution_mismatch, 'early_sends': early_sends,
        'deviations': deviations,
    }


def reconcile(plan: List[Notification], sends: List[SendRecord],
              revoked_ids: set[str], *, publish_failures: int = 0,
              broker_activity: Optional[Dict[str, Dict[str, int]]] = None,
              switch_consistency: Optional[Dict[str, Any]] = None,
              slo_limit_ms: float = SLO_LIMIT_MS) -> Verdict:
    """Reconcile the acceptance plan against terminal send records.

    ``sends`` contains one committed record per actual send; the ledger keeps
    only the first commit per ``nid`` and counts suppressed redeliveries on the
    record. Revoked ids must have no send. Every non-revoked planned id must
    have exactly one send within the timing budget and matching attribution.
    """
    checks: List[Check] = []
    by_id: Dict[str, List[SendRecord]] = {}
    for record in sends:
        by_id.setdefault(record.nid, []).append(record)

    evaluation = _evaluate_planned(plan, by_id, revoked_ids, slo_limit_ms)
    missing = evaluation['missing']
    revoked_but_sent = evaluation['revoked_but_sent']
    duplicates = evaluation['duplicates']
    timing_violations = evaluation['timing_violations']
    attribution_mismatch = evaluation['attribution_mismatch']
    early_sends = evaluation['early_sends']
    deviations = evaluation['deviations']

    extra = sorted(set(by_id) - {n.nid for n in plan} - set(revoked_ids))
    # Revoked ids never reach the ledger as sends; any record under a revoked id
    # is already captured by revoked_but_sent.
    unexpected_revoked_records = [nid for nid in revoked_ids if by_id.get(nid)]

    max_abs = max(deviations) if deviations else 0.0
    ordered = sorted(deviations)
    p99_index = min(len(ordered) - 1, int(round(0.99 * (len(ordered) - 1))))
    p99 = ordered[p99_index] if ordered else 0.0

    sent_count = sum(1 for n in plan if n.nid not in revoked_ids and n.nid in by_id)
    revoked_count = sum(1 for n in plan if n.nid in revoked_ids)
    attribution: Dict[str, int] = {}
    for record in sends:
        key = f'{record.origin}->{record.path_side}'
        attribution[key] = attribution.get(key, 0) + 1

    checks.append(Check(
        'all-accepted-terminated',
        not missing and not extra,
        f'planned={len(plan)} sent={sent_count} revoked={revoked_count} '
        f'missing={len(missing)} extra={len(extra)}',
        {'missing': missing[:20], 'extra': extra[:20]}))
    checks.append(Check(
        'revoked-never-sent',
        not revoked_but_sent and not unexpected_revoked_records,
        f'revoked={revoked_count} revoked-but-sent={len(revoked_but_sent)}',
        {'ids': revoked_but_sent[:20]}))
    checks.append(Check(
        'exactly-once-send',
        not duplicates,
        f'duplicate-commits={len(duplicates)}',
        {'ids': duplicates[:20]}))
    checks.append(Check(
        'deadline-slo-150ms',
        not timing_violations and not early_sends,
        f'max_abs_deviation_ms={max_abs:.2f} p99_abs_ms={p99:.2f} '
        f'limit={slo_limit_ms} violations={len(timing_violations)} '
        f'early={len(early_sends)}',
        {'max_abs_deviation_ms': round(max_abs, 2), 'p99_abs_ms': round(p99, 2),
         'violations': timing_violations[:20], 'early': early_sends[:20]}))
    checks.append(Check(
        'attribution-matches-acceptance',
        not attribution_mismatch,
        f'mismatches={len(attribution_mismatch)} attribution={attribution}',
        {'ids': attribution_mismatch[:20], 'attribution': attribution}))
    checks.append(Check(
        'normal-send-zero-failures',
        publish_failures == 0,
        f'publish_failures={publish_failures}'))
    if broker_activity is not None:
        inactive = {side: stats for side, stats in broker_activity.items()
                    if stats.get('publish', 0) <= 0 or stats.get('deliver', 0) <= 0
                    or stats.get('ack', 0) <= 0}
        checks.append(Check(
            'both-brokers-commit-and-consume',
            not inactive and len(broker_activity) == 2,
            f'activity={broker_activity} inactive={inactive}',
            {'broker_activity': broker_activity}))
    if switch_consistency is not None:
        checks.append(Check(
            'cutover-rollback-consistent',
            bool(switch_consistency.get('passed')),
            str(switch_consistency.get('detail', '')),
            switch_consistency))

    passed = all(c.passed for c in checks)
    counts = {
        'planned': len(plan),
        'sent': len(sends),
        'revoked': revoked_count,
        'missing': len(missing),
        'duplicate_commits': len(duplicates),
        'publish_failures': publish_failures,
    }
    timing = {
        'max_abs_deviation_ms': round(max_abs, 3),
        'p99_abs_deviation_ms': round(p99, 3),
        'slo_limit_ms': slo_limit_ms,
        'samples': len(deviations),
    }
    return Verdict(passed=passed, checks=checks, counts=counts, timing=timing,
                   attribution=attribution)
